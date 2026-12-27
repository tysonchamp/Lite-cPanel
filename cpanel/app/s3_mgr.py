"""Object Storage (S3 / Spaces / R2 / MinIO) management engine for Lite-cPanel."""

from datetime import datetime
import json
import mimetypes
import os
import posixpath
import re
import time
import urllib.parse
import uuid

import cluster_mgr

S3_PROVIDERS = {
    "aws": {"label": "AWS S3", "default_endpoint": "", "default_region": "us-east-1"},
    "do_spaces": {"label": "DigitalOcean Spaces", "default_endpoint": "https://sfo3.digitaloceanspaces.com", "default_region": "sfo3"},
    "cloudflare_r2": {"label": "Cloudflare R2", "default_endpoint": "https://<ACCOUNT_ID>.r2.cloudflarestorage.com", "default_region": "auto"},
    "wasabi": {"label": "Wasabi", "default_endpoint": "https://s3.wasabisys.com", "default_region": "us-east-1"},
    "backblaze_b2": {"label": "Backblaze B2", "default_endpoint": "https://s3.us-west-004.backblazeb2.com", "default_region": "us-west-004"},
    "minio": {"label": "MinIO / Self-Hosted", "default_endpoint": "http://127.0.0.1:9000", "default_region": "us-east-1"},
    "custom": {"label": "Custom S3-Compatible", "default_endpoint": "", "default_region": "us-east-1"},
}

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_REGION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_TEXT_EXTENSIONS = {
    ".txt", ".md", ".json", ".xml", ".yml", ".yaml", ".env", ".ini", ".conf", ".cfg",
    ".log", ".csv", ".tsv", ".html", ".htm", ".css", ".scss", ".js", ".mjs", ".ts",
    ".tsx", ".jsx", ".py", ".php", ".sh", ".sql", ".svg", ".toml", ".htaccess",
}
_ALLOWED_SERVER_ROOTS = ("/var/www", "/backup")


def _s3_conn():
    conn = cluster_mgr._db_conn()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cluster_s3_storages (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT 'custom',
            endpoint_url TEXT,
            region TEXT,
            bucket TEXT,
            base_prefix TEXT,
            access_key_enc TEXT NOT NULL,
            secret_key_enc TEXT NOT NULL,
            tags TEXT,
            last_status TEXT NOT NULL DEFAULT 'unknown',
            last_error TEXT,
            last_stats_json TEXT,
            last_checked REAL DEFAULT 0,
            created_at REAL NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def _mask_secret(value):
    s = (value or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}{'*' * min(12, len(s) - 8)}{s[-4:]}"


def _format_size(num_bytes):
    n = float(num_bytes or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} B" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024.0
    return f"{int(num_bytes)} B"


def _validate_endpoint(url):
    u = (url or "").strip()
    if not u:
        return True, ""
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, "Endpoint URL must be a valid http:// or https:// URL."
    return True, u.rstrip("/")


def _validate_bucket_name(bucket, allow_empty=True):
    b = (bucket or "").strip()
    if not b:
        return (True, "") if allow_empty else (False, "Bucket name is required.")
    if not _BUCKET_RE.match(b) or ".." in b:
        return False, "Bucket name must be 3-63 lowercase letters, digits, dots, or hyphens."
    return True, b


def list_storages():
    """List configured S3 storage profiles (without raw decrypted credentials)."""
    with cluster_mgr._LOCK:
        conn = _s3_conn()
        try:
            rows = conn.execute("SELECT * FROM cluster_s3_storages ORDER BY created_at ASC").fetchall()
        finally:
            conn.close()

    items = []
    for r in rows:
        d = dict(r)
        ak_enc = d.pop("access_key_enc", "")
        d.pop("secret_key_enc", "")
        ak_plain = cluster_mgr._decrypt_secret(ak_enc)
        d["masked_access_key"] = _mask_secret(ak_plain)
        d["provider_label"] = S3_PROVIDERS.get(d.get("provider") or "custom", {}).get("label", "S3 Storage")
        try:
            d["stats"] = json.loads(d.get("last_stats_json") or "{}")
        except (ValueError, TypeError):
            d["stats"] = {}
        d["total_size_str"] = _format_size(d["stats"].get("total_size_bytes", 0))
        ts = d.get("last_checked") or 0
        if ts:
            try:
                d["last_checked_str"] = datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
            except (TypeError, ValueError, OSError):
                d["last_checked_str"] = ""
        else:
            d["last_checked_str"] = ""
        items.append(d)
    return items


def _get_storage_raw(storage_id):
    with cluster_mgr._LOCK:
        conn = _s3_conn()
        try:
            row = conn.execute(
                "SELECT * FROM cluster_s3_storages WHERE id = ?",
                (str(storage_id or "").strip(),),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()


def get_storage_public(storage_id):
    """Return a single storage profile dict safe for templates (no raw secrets)."""
    for item in list_storages():
        if item["id"] == str(storage_id or "").strip():
            return item
    return None


def add_storage(name, provider="custom", endpoint_url="", region="", bucket="", base_prefix="", access_key="", secret_key="", tags=""):
    clean_name = str(name or "").strip()[:80]
    if not clean_name:
        return False, "Storage profile name is required."

    prov = str(provider or "custom").strip().lower()
    if prov not in S3_PROVIDERS:
        prov = "custom"

    ok_ep, clean_ep = _validate_endpoint(endpoint_url)
    if not ok_ep:
        return False, clean_ep

    clean_region = str(region or "").strip()
    if clean_region and not _REGION_RE.match(clean_region):
        return False, "Invalid S3 region format."

    ok_bk, clean_bucket = _validate_bucket_name(bucket, allow_empty=True)
    if not ok_bk:
        return False, clean_bucket

    clean_prefix = str(base_prefix or "").strip().strip("/")
    ak = str(access_key or "").strip()
    sk = str(secret_key or "").strip()
    if not ak or not sk:
        return False, "Both S3 Access Key and Secret Key are required."

    try:
        ak_enc = cluster_mgr._encrypt_secret(ak)
        sk_enc = cluster_mgr._encrypt_secret(sk)
    except RuntimeError as exc:
        return False, f"Unable to encrypt S3 keys: {exc}"

    sid = uuid.uuid4().hex[:12]
    with cluster_mgr._LOCK:
        conn = _s3_conn()
        try:
            conn.execute(
                """
                INSERT INTO cluster_s3_storages (
                    id, name, provider, endpoint_url, region, bucket, base_prefix,
                    access_key_enc, secret_key_enc, tags, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (sid, clean_name, prov, clean_ep, clean_region, clean_bucket, clean_prefix, ak_enc, sk_enc, str(tags or "").strip()[:120], time.time()),
            )
            conn.commit()
        finally:
            conn.close()
    return True, f"Object storage '{clean_name}' added."


def update_storage(storage_id, name, provider="custom", endpoint_url="", region="", bucket="", base_prefix="", access_key="", secret_key="", tags=""):
    existing = _get_storage_raw(storage_id)
    if not existing:
        return False, "Object storage profile not found."

    clean_name = str(name or "").strip()[:80]
    if not clean_name:
        return False, "Storage profile name is required."

    prov = str(provider or "custom").strip().lower()
    if prov not in S3_PROVIDERS:
        prov = "custom"

    ok_ep, clean_ep = _validate_endpoint(endpoint_url)
    if not ok_ep:
        return False, clean_ep

    clean_region = str(region or "").strip()
    if clean_region and not _REGION_RE.match(clean_region):
        return False, "Invalid S3 region format."

    ok_bk, clean_bucket = _validate_bucket_name(bucket, allow_empty=True)
    if not ok_bk:
        return False, clean_bucket

    clean_prefix = str(base_prefix or "").strip().strip("/")
    ak = str(access_key or "").strip()
    sk = str(secret_key or "").strip()

    try:
        ak_enc = cluster_mgr._encrypt_secret(ak) if ak else existing["access_key_enc"]
        sk_enc = cluster_mgr._encrypt_secret(sk) if sk else existing["secret_key_enc"]
    except RuntimeError as exc:
        return False, f"Unable to encrypt S3 keys: {exc}"

    with cluster_mgr._LOCK:
        conn = _s3_conn()
        try:
            conn.execute(
                """
                UPDATE cluster_s3_storages
                SET name=?, provider=?, endpoint_url=?, region=?, bucket=?, base_prefix=?, access_key_enc=?, secret_key_enc=?, tags=?
                WHERE id=?
                """,
                (clean_name, prov, clean_ep, clean_region, clean_bucket, clean_prefix, ak_enc, sk_enc, str(tags or "").strip()[:120], str(storage_id).strip()),
            )
            conn.commit()
        finally:
            conn.close()
    return True, f"Object storage '{clean_name}' updated."


def delete_storage(storage_id):
    with cluster_mgr._LOCK:
        conn = _s3_conn()
        try:
            cur = conn.execute("DELETE FROM cluster_s3_storages WHERE id = ?", (str(storage_id or "").strip(),))
            conn.commit()
            return (cur.rowcount > 0), ("Object storage removed." if cur.rowcount else "Object storage not found.")
        finally:
            conn.close()


def _build_boto_client(raw):
    try:
        import boto3
    except ImportError:
        raise RuntimeError("boto3 is not installed. Run 'pip install boto3' first.")

    ak = cluster_mgr._decrypt_secret(raw.get("access_key_enc") or "")
    sk = cluster_mgr._decrypt_secret(raw.get("secret_key_enc") or "")
    if not ak or not sk:
        raise RuntimeError("Stored S3 credentials could not be decrypted.")

    endpoint = (raw.get("endpoint_url") or "").strip() or None
    region = (raw.get("region") or "").strip() or None
    session = boto3.session.Session()
    return session.client(
        "s3",
        region_name=region,
        endpoint_url=endpoint,
        aws_access_key_id=ak,
        aws_secret_access_key=sk,
    )


def _resolve_bucket(raw, requested_bucket=None):
    ok_bk, clean_req = _validate_bucket_name(requested_bucket, allow_empty=True)
    if not ok_bk:
        raise ValueError(clean_req)
    bucket = clean_req or (raw.get("bucket") or "").strip()
    if not bucket:
        raise ValueError("No bucket selected. Configure a default bucket or pick one from the bucket list.")
    return bucket


def _normalize_key(key):
    clean = str(key or "").replace("\\", "/").lstrip("/")
    if not clean or ".." in clean.split("/"):
        raise ValueError("Invalid S3 object key.")
    return clean


def _normalize_prefix(prefix):
    clean = str(prefix or "").replace("\\", "/").strip("/")
    if not clean:
        return ""
    if ".." in clean.split("/"):
        raise ValueError("Invalid S3 folder prefix.")
    return clean + "/"


def check_storage_health(storage_id):
    """Test connectivity against S3 / Spaces / R2 / MinIO and gather object/bucket stats."""
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found.", {}

    now = time.time()
    stats = {"bucket_count": 0, "object_count": 0, "total_size_bytes": 0, "truncated": False, "buckets": []}
    status = "error"
    err_msg = ""

    try:
        client = _build_boto_client(raw)
        default_bucket = (raw.get("bucket") or "").strip()
        try:
            bresp = client.list_buckets()
            buckets = [b.get("Name") for b in (bresp.get("Buckets") or []) if b.get("Name")]
            stats["buckets"] = buckets
            stats["bucket_count"] = len(buckets)
        except Exception:
            buckets = []

        target_bucket = default_bucket or (buckets[0] if buckets else "")
        if not target_bucket:
            raise ValueError("Connection succeeded, but no bucket was found or specified.")

        client.head_bucket(Bucket=target_bucket)
        if not stats["bucket_count"]:
            stats["bucket_count"] = 1
            stats["buckets"] = [target_bucket]

        prefix = _normalize_prefix(raw.get("base_prefix") or "")
        kw = {"Bucket": target_bucket, "MaxKeys": 1000}
        if prefix:
            kw["Prefix"] = prefix
        resp = client.list_objects_v2(**kw)
        objs = resp.get("Contents") or []
        stats["object_count"] = len(objs)
        stats["total_size_bytes"] = sum(int(o.get("Size") or 0) for o in objs)
        stats["truncated"] = bool(resp.get("IsTruncated"))
        status = "connected"
    except Exception as exc:
        err_msg = str(exc)

    with cluster_mgr._LOCK:
        conn = _s3_conn()
        try:
            conn.execute(
                "UPDATE cluster_s3_storages SET last_status=?, last_error=?, last_stats_json=?, last_checked=? WHERE id=?",
                (status, err_msg[:300], json.dumps(stats), now, str(storage_id).strip()),
            )
            conn.commit()
        finally:
            conn.close()

    return (status == "connected"), err_msg, stats


def list_accessible_buckets(storage_id):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return []
    client = _build_boto_client(raw)
    buckets = []
    try:
        resp = client.list_buckets()
        buckets = [b["Name"] for b in (resp.get("Buckets") or []) if b.get("Name")]
    except Exception:
        pass
    default_b = (raw.get("bucket") or "").strip()
    if default_b and default_b not in buckets:
        buckets.insert(0, default_b)
    return buckets


def create_bucket(storage_id, bucket_name):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    ok_bk, clean_bk = _validate_bucket_name(bucket_name, allow_empty=False)
    if not ok_bk:
        return False, clean_bk

    try:
        client = _build_boto_client(raw)
        region = (raw.get("region") or "").strip()
        kwargs = {"Bucket": clean_bk}
        if region and region not in ("us-east-1", "auto"):
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
        client.create_bucket(**kwargs)
        check_storage_health(storage_id)
        return True, f"Bucket '{clean_bk}' created."
    except Exception as exc:
        return False, f"Failed to create bucket '{clean_bk}': {exc}"


def list_objects(storage_id, bucket=None, prefix="", search="", continuation_token=None, max_keys=200):
    """Browse S3 folders & objects cleanly with delimiter pagination.

    When `search` is non-empty, scans recursively across pages under `prefix`
    (up to 50 pages / 50,000 objects per request) instead of filtering only
    the first 200 items.
    """
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found.", {}

    try:
        client = _build_boto_client(raw)
        buckets = list_accessible_buckets(storage_id)
        target_bucket = (bucket or "").strip() or (raw.get("bucket") or "").strip() or (buckets[0] if buckets else "")
        if not target_bucket:
            return False, "No bucket configured or accessible for this storage profile.", {"buckets": []}
        ok_bk, clean_bk = _validate_bucket_name(target_bucket, allow_empty=False)
        if not ok_bk:
            return False, clean_bk, {"buckets": buckets}

        clean_prefix = _normalize_prefix(prefix)
        term = (search or "").strip().lower()
        limit = max(1, min(int(max_keys or 200), 1000))

        folders = []
        seen_folders = set()
        files = []
        scanned = 0
        is_truncated = False
        next_token = ""

        if term:
            token = continuation_token or None
            max_pages = 50
            for _ in range(max_pages):
                kw = {
                    "Bucket": clean_bk,
                    "Prefix": clean_prefix,
                    "MaxKeys": 1000,
                }
                if token:
                    kw["ContinuationToken"] = token
                resp = client.list_objects_v2(**kw)
                contents = resp.get("Contents") or []
                scanned += len(contents)

                for obj in contents:
                    key = obj.get("Key") or ""
                    if not key or key == clean_prefix:
                        continue
                    rel_name = key[len(clean_prefix):] if key.startswith(clean_prefix) else key
                    if key.endswith("/"):
                        label = rel_name.rstrip("/")
                        if term in label.lower() and key not in seen_folders:
                            seen_folders.add(key)
                            folders.append({"name": label, "prefix": key})
                        continue
                    if term not in rel_name.lower():
                        continue
                    ext = posixpath.splitext(rel_name.lower())[1]
                    size = int(obj.get("Size") or 0)
                    lm = obj.get("LastModified")
                    files.append({
                        "key": key,
                        "name": rel_name,
                        "size": size,
                        "size_str": _format_size(size),
                        "last_modified": lm.strftime("%Y-%m-%d %H:%M:%S") if lm else "",
                        "etag": (obj.get("ETag") or "").strip('"'),
                        "storage_class": obj.get("StorageClass") or "STANDARD",
                        "is_text": ext in _TEXT_EXTENSIONS,
                    })

                is_truncated = bool(resp.get("IsTruncated"))
                next_token = (resp.get("NextContinuationToken") or "") if is_truncated else ""
                if not is_truncated or (len(files) + len(folders)) >= limit:
                    break
                token = next_token
        else:
            kw = {
                "Bucket": clean_bk,
                "Prefix": clean_prefix,
                "Delimiter": "/",
                "MaxKeys": limit,
            }
            if continuation_token:
                kw["ContinuationToken"] = continuation_token

            resp = client.list_objects_v2(**kw)

            for cp in resp.get("CommonPrefixes") or []:
                p = cp.get("Prefix") or ""
                if not p:
                    continue
                label = p[len(clean_prefix):].rstrip("/") if p.startswith(clean_prefix) else p.rstrip("/")
                folders.append({"name": label, "prefix": p})

            contents = resp.get("Contents") or []
            scanned = len(contents)
            for obj in contents:
                key = obj.get("Key") or ""
                if not key or key == clean_prefix:
                    continue
                name = key[len(clean_prefix):] if key.startswith(clean_prefix) else key
                ext = posixpath.splitext(name.lower())[1]
                size = int(obj.get("Size") or 0)
                lm = obj.get("LastModified")
                files.append({
                    "key": key,
                    "name": name,
                    "size": size,
                    "size_str": _format_size(size),
                    "last_modified": lm.strftime("%Y-%m-%d %H:%M:%S") if lm else "",
                    "etag": (obj.get("ETag") or "").strip('"'),
                    "storage_class": obj.get("StorageClass") or "STANDARD",
                    "is_text": ext in _TEXT_EXTENSIONS,
                })

            is_truncated = bool(resp.get("IsTruncated"))
            next_token = (resp.get("NextContinuationToken") or "") if is_truncated else ""

        return True, "OK", {
            "bucket": clean_bk,
            "buckets": buckets if clean_bk in buckets else [clean_bk] + buckets,
            "prefix": clean_prefix,
            "folders": folders,
            "files": files,
            "scanned_count": scanned,
            "is_truncated": is_truncated,
            "next_token": next_token,
        }
    except Exception as exc:
        return False, f"Failed to list S3 objects: {exc}", {}


def upload_fileobj(storage_id, bucket, prefix, filename, file_stream):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        clean_prefix = _normalize_prefix(prefix)
        clean_name = os.path.basename(str(filename or "").replace("\\", "/")).strip()
        if not clean_name or clean_name in (".", ".."):
            return False, "Invalid upload filename."
        key = f"{clean_prefix}{clean_name}"
        ctype, _ = mimetypes.guess_type(clean_name)
        extra = {"ContentType": ctype} if ctype else None
        client = _build_boto_client(raw)
        if extra:
            client.upload_fileobj(file_stream, target_bucket, key, ExtraArgs=extra)
        else:
            client.upload_fileobj(file_stream, target_bucket, key)
        return True, f"Uploaded '{key}'."
    except Exception as exc:
        return False, f"Upload failed: {exc}"


def create_folder(storage_id, bucket, prefix):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        folder_key = _normalize_prefix(prefix)
        if not folder_key:
            return False, "Folder name is required."
        client = _build_boto_client(raw)
        client.put_object(Bucket=target_bucket, Key=folder_key, Body=b"")
        return True, f"Folder '{folder_key}' created."
    except Exception as exc:
        return False, f"Failed to create folder: {exc}"


def read_text_object(storage_id, bucket, key, max_bytes=2 * 1024 * 1024):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found.", ""
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        clean_key = _normalize_key(key)
        client = _build_boto_client(raw)
        head = client.head_object(Bucket=target_bucket, Key=clean_key)
        size = int(head.get("ContentLength") or 0)
        if size > max_bytes:
            return False, f"File is too large for inline editor ({_format_size(size)} > {_format_size(max_bytes)}).", ""
        obj = client.get_object(Bucket=target_bucket, Key=clean_key)
        body = obj["Body"].read()
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return False, "Binary file cannot be opened in text editor.", ""
        return True, "OK", text
    except Exception as exc:
        return False, f"Failed to read object: {exc}", ""


def write_text_object(storage_id, bucket, key, content):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        clean_key = _normalize_key(key)
        ctype, _ = mimetypes.guess_type(clean_key)
        client = _build_boto_client(raw)
        client.put_object(
            Bucket=target_bucket,
            Key=clean_key,
            Body=(content or "").encode("utf-8"),
            ContentType=ctype or "text/plain; charset=utf-8",
        )
        return True, f"Saved '{clean_key}'."
    except Exception as exc:
        return False, f"Failed to save object: {exc}"


def open_object_stream(storage_id, bucket, key):
    raw = _get_storage_raw(storage_id)
    if not raw:
        raise ValueError("Object storage not found.")
    target_bucket = _resolve_bucket(raw, bucket)
    clean_key = _normalize_key(key)
    client = _build_boto_client(raw)
    resp = client.get_object(Bucket=target_bucket, Key=clean_key)
    filename = posixpath.basename(clean_key) or "download"
    return resp["Body"], resp.get("ContentType") or "application/octet-stream", resp.get("ContentLength"), filename


def generate_presigned_url(storage_id, bucket, key, expires_in=3600):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found.", ""
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        clean_key = _normalize_key(key)
        ttl = max(60, min(int(expires_in or 3600), 7 * 86400))
        client = _build_boto_client(raw)
        url = client.generate_presigned_url(
            "get_object",
            Params={"Bucket": target_bucket, "Key": clean_key},
            ExpiresIn=ttl,
        )
        return True, f"Presigned URL valid for {ttl}s.", url
    except Exception as exc:
        return False, f"Failed to generate presigned URL: {exc}", ""


def copy_or_move_object(storage_id, bucket, src_key, dst_key, move=False):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        src = _normalize_key(src_key)
        dst = _normalize_key(dst_key)
        if src == dst:
            return False, "Source and destination keys are identical."
        client = _build_boto_client(raw)
        client.copy_object(Bucket=target_bucket, CopySource={"Bucket": target_bucket, "Key": src}, Key=dst)
        if move:
            client.delete_object(Bucket=target_bucket, Key=src)
        return True, f"{'Moved' if move else 'Copied'} '{src}' to '{dst}'."
    except Exception as exc:
        return False, f"Operation failed: {exc}"


def set_object_acl(storage_id, bucket, key, acl):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    if acl not in ("private", "public-read"):
        return False, "ACL must be 'private' or 'public-read'."
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        clean_key = _normalize_key(key)
        client = _build_boto_client(raw)
        client.put_object_acl(Bucket=target_bucket, Key=clean_key, ACL=acl)
        return True, f"ACL set to '{acl}' for '{clean_key}'."
    except Exception as exc:
        return False, f"Failed to update object ACL: {exc}"


def delete_objects(storage_id, bucket, keys=None, prefixes=None):
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        client = _build_boto_client(raw)
        to_delete = []
        for k in keys or []:
            to_delete.append(_normalize_key(k))

        for p in prefixes or []:
            clean_p = _normalize_prefix(p)
            if not clean_p:
                continue
            paginator = client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=target_bucket, Prefix=clean_p):
                for obj in page.get("Contents") or []:
                    if obj.get("Key"):
                        to_delete.append(obj["Key"])

        # Deduplicate while keeping order
        unique_keys = list(dict.fromkeys(to_delete))
        if not unique_keys:
            return False, "No objects selected to delete."

        deleted = 0
        for i in range(0, len(unique_keys), 1000):
            batch = [{"Key": k} for k in unique_keys[i:i + 1000]]
            resp = client.delete_objects(Bucket=target_bucket, Delete={"Objects": batch, "Quiet": True})
            errors = resp.get("Errors") or []
            if errors:
                return False, f"Delete error on '{errors[0].get('Key')}': {errors[0].get('Message')}"
            deleted += len(batch)

        return True, f"Deleted {deleted} object(s) from '{target_bucket}'."
    except Exception as exc:
        return False, f"Failed to delete objects: {exc}"


def _resolve_allowed_server_path(path, must_exist=True):
    raw_p = str(path or "").strip()
    if not raw_p or ".." in raw_p.replace("\\", "/").split("/"):
        return None
    real_p = os.path.realpath(raw_p)
    allowed = any(
        real_p == os.path.realpath(root) or os.path.commonpath([os.path.realpath(root), real_p]) == os.path.realpath(root)
        for root in _ALLOWED_SERVER_ROOTS
    )
    if not allowed:
        return None
    if must_exist and not os.path.exists(real_p):
        return None
    return real_p


def sync_server_and_s3(storage_id, bucket, direction, server_path, s3_prefix_or_key):
    """Upload from `/var/www` or `/backup` to S3, or download S3 object to local server directory."""
    raw = _get_storage_raw(storage_id)
    if not raw:
        return False, "Object storage not found."
    try:
        target_bucket = _resolve_bucket(raw, bucket)
        client = _build_boto_client(raw)

        if direction == "push":
            safe_src = _resolve_allowed_server_path(server_path, must_exist=True)
            if not safe_src:
                return False, "Server path must exist inside /var/www or /backup."
            base_prefix = _normalize_prefix(s3_prefix_or_key) if s3_prefix_or_key else ""
            if os.path.isfile(safe_src):
                key = f"{base_prefix}{os.path.basename(safe_src)}"
                ctype, _ = mimetypes.guess_type(safe_src)
                if ctype:
                    client.upload_file(safe_src, target_bucket, key, ExtraArgs={"ContentType": ctype})
                else:
                    client.upload_file(safe_src, target_bucket, key)
                return True, f"Uploaded '{safe_src}' to 's3://{target_bucket}/{key}'."
            count = 0
            for root, _, files in os.walk(safe_src):
                for fn in files:
                    fp = os.path.join(root, fn)
                    rel = os.path.relpath(fp, safe_src).replace("\\", "/")
                    key = f"{base_prefix}{os.path.basename(safe_src)}/{rel}"
                    ctype, _ = mimetypes.guess_type(fp)
                    if ctype:
                        client.upload_file(fp, target_bucket, key, ExtraArgs={"ContentType": ctype})
                    else:
                        client.upload_file(fp, target_bucket, key)
                    count += 1
            return True, f"Uploaded {count} file(s) from '{safe_src}' to 's3://{target_bucket}/{base_prefix}'."

        if direction == "pull":
            clean_key = _normalize_key(s3_prefix_or_key)
            safe_dst_dir = _resolve_allowed_server_path(server_path, must_exist=False)
            if not safe_dst_dir:
                return False, "Destination path must be inside /var/www or /backup."
            os.makedirs(safe_dst_dir, exist_ok=True)
            dst_file = os.path.join(safe_dst_dir, posixpath.basename(clean_key))
            client.download_file(target_bucket, clean_key, dst_file)
            return True, f"Downloaded 's3://{target_bucket}/{clean_key}' to '{dst_file}'."

        return False, "Unsupported sync direction."
    except Exception as exc:
        return False, f"Server sync failed: {exc}"

