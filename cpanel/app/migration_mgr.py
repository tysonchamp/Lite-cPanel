"""Lite-cPanel to Lite-cPanel server & domain/database migration engine.

Supports:
1. Direct SSH Server-to-Server transfer (rsync/tar pull + MySQL/MongoDB/SSL/VHost/FTP/CI-CD/Cron sync).
2. Portable .tar.gz Migration Bundle export and import for offline/air-gapped moves.
"""

import grp
import json
import logging
import os
import pwd
import re
import shlex
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.request
import uuid
from datetime import datetime

import backup_mgr
import cicd_mgr
import cron_mgr
import database_mgr
import domains_mgr
import ftp_mgr
import mongodb_mgr

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if os.geteuid() == 0:
    MIGRATION_DATA_DIR = "/var/lib/lite-cpanel/migration"
    MIGRATION_BUNDLES_DIR = "/backup/migrations"
    MIGRATION_LOG_FILE = "/var/log/lite-cpanel-migration.log"
else:
    MIGRATION_DATA_DIR = os.path.join(BASE_DIR, "data", "migration")
    MIGRATION_BUNDLES_DIR = os.path.join(BASE_DIR, "data", "migrations")
    MIGRATION_LOG_FILE = os.path.join(BASE_DIR, "data", "lite-cpanel-migration.log")

MIGRATION_KEY_PATH = os.path.join(MIGRATION_DATA_DIR, "id_ed25519")
MIGRATION_PUBKEY_PATH = os.path.join(MIGRATION_DATA_DIR, "id_ed25519.pub")
KNOWN_HOSTS_PATH = os.path.join(MIGRATION_DATA_DIR, "known_hosts")

NGINX_AVAIL = "/etc/nginx/sites-available"
NGINX_ENABLED = "/etc/nginx/sites-enabled"
APACHE_AVAIL = "/etc/apache2/sites-available"
APACHE_ENABLED = "/etc/apache2/sites-enabled"
LETSENCRYPT_DIR = "/etc/letsencrypt"

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")
_SAFE_SSH_USER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$")
_SAFE_BUNDLE_RE = re.compile(r"^[A-Za-z0-9._-]+\.(?:tar\.gz|tgz)$")
_SAFE_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])$")
_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")
_SAFE_FTP_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SYSTEM_DBS = {"information_schema", "performance_schema", "mysql", "sys", "phpmyadmin"}

_JOBS = {}
_JOBS_LOCK = threading.Lock()


def _is_valid_domain(domain):
    d = (domain or "").strip().lower()
    if not d or ".." in d or "/" in d or d in ("html", "default"):
        return False
    return bool(_SAFE_DOMAIN_RE.match(d))


def _ensure_migration_dirs():
    os.makedirs(MIGRATION_DATA_DIR, mode=0o700, exist_ok=True)
    os.makedirs(MIGRATION_BUNDLES_DIR, mode=0o750, exist_ok=True)
    if os.geteuid() == 0:
        try:
            os.chmod(MIGRATION_DATA_DIR, 0o700)
        except OSError:
            pass


def _append_log(msg, job_id=None):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        os.makedirs(os.path.dirname(MIGRATION_LOG_FILE), exist_ok=True)
        with open(MIGRATION_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass

    if job_id:
        with _JOBS_LOCK:
            job = _JOBS.get(job_id)
            if job is not None:
                job["logs"].append(line)
                if len(job["logs"]) > 2000:
                    job["logs"] = job["logs"][-2000:]


def get_migration_log_tail(max_lines=250):
    if not os.path.exists(MIGRATION_LOG_FILE):
        return ""
    try:
        with open(MIGRATION_LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        return "".join(lines[-max_lines:])
    except OSError as exc:
        return f"Unable to read migration log: {exc}"


def _update_job(job_id, **fields):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is not None:
            job.update(fields)


def _prune_old_jobs(max_jobs=25):
    with _JOBS_LOCK:
        if len(_JOBS) <= max_jobs:
            return
        ordered = sorted(_JOBS.items(), key=lambda kv: kv[1].get("created_at", 0))
        for jid, info in ordered:
            if len(_JOBS) <= max_jobs:
                break
            if info.get("status") in ("completed", "failed"):
                _JOBS.pop(jid, None)


def get_job_status(job_id):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return None
        copy = dict(job)
        copy["logs"] = list(job.get("logs", []))
        copy["results"] = list(job.get("results", []))
        copy["warnings"] = list(job.get("warnings", []))
        return copy


def get_or_create_migration_ssh_key(regenerate=False):
    """Return (ok, public_key_str, message) for this server's Ed25519 migration keypair."""
    _ensure_migration_dirs()
    if regenerate:
        for p in (MIGRATION_KEY_PATH, MIGRATION_PUBKEY_PATH):
            if os.path.exists(p):
                os.remove(p)

    if not os.path.exists(MIGRATION_KEY_PATH) or not os.path.exists(MIGRATION_PUBKEY_PATH):
        try:
            subprocess.run(
                [
                    "ssh-keygen",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "lite-cpanel-migration",
                    "-f",
                    MIGRATION_KEY_PATH,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            os.chmod(MIGRATION_KEY_PATH, 0o600)
            os.chmod(MIGRATION_PUBKEY_PATH, 0o644)
        except Exception as exc:
            return False, "", f"Failed to generate SSH keypair: {exc}"

    try:
        with open(MIGRATION_PUBKEY_PATH, "r", encoding="utf-8") as f:
            pub = f.read().strip()
        return True, pub, "Migration SSH key ready."
    except OSError as exc:
        return False, "", f"Unable to read migration public key: {exc}"


def validate_ssh_params(host, port=22, ssh_user="root", auth_mode="password", password="", private_key=""):
    """Validate SSH connection inputs without logging sensitive credentials."""
    host = (host or "").strip()
    if not host or host.startswith("-") or not _SAFE_HOST_RE.match(host):
        return False, None, "Invalid source server IP or hostname."

    try:
        port_num = int(port or 22)
    except (TypeError, ValueError):
        return False, None, "SSH port must be a valid integer (1-65535)."
    if port_num < 1 or port_num > 65535:
        return False, None, "SSH port must be between 1 and 65535."

    ssh_user = (ssh_user or "root").strip()
    if not _SAFE_SSH_USER_RE.match(ssh_user) or ssh_user.startswith("-"):
        return False, None, "Invalid SSH username."

    auth_mode = (auth_mode or "password").strip()
    if auth_mode not in ("password", "private_key", "server_key"):
        return False, None, "Unsupported SSH authentication mode."

    if auth_mode == "password":
        if not password:
            return False, None, "SSH password is required for password authentication."
        if "\x00" in password or "\n" in password or "\r" in password:
            return False, None, "SSH password contains invalid control characters."
    elif auth_mode == "private_key":
        if not (private_key or "").strip():
            return False, None, "SSH private key is required."
    elif auth_mode == "server_key":
        ok, _, msg = get_or_create_migration_ssh_key()
        if not ok:
            return False, None, msg

    return True, {
        "host": host,
        "port": port_num,
        "ssh_user": ssh_user,
        "auth_mode": auth_mode,
        "password": password,
        "private_key": private_key,
    }, ""


class _SSHContext:
    """Secure context manager for non-interactive SSH & rsync transfers."""

    def __init__(self, params, reset_host_key=False):
        self.host = params["host"]
        self.port = params["port"]
        self.ssh_user = params["ssh_user"]
        self.auth_mode = params["auth_mode"]
        self.password = params.get("password", "")
        self.private_key = params.get("private_key", "")
        self.reset_host_key = bool(reset_host_key)
        self._tmp_dir = None
        self._askpass_path = None
        self._key_path = None

    def __enter__(self):
        _ensure_migration_dirs()
        self._tmp_dir = tempfile.mkdtemp(prefix="lite_mig_ssh_")
        os.chmod(self._tmp_dir, 0o700)

        if self.reset_host_key and os.path.exists(KNOWN_HOSTS_PATH):
            for target in (self.host, f"[{self.host}]:{self.port}"):
                subprocess.run(
                    ["ssh-keygen", "-R", target, "-f", KNOWN_HOSTS_PATH],
                    capture_output=True,
                    text=True,
                )

        if self.auth_mode == "password":
            self._askpass_path = os.path.join(self._tmp_dir, "askpass.sh")
            with open(self._askpass_path, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nprintf '%s\\n' \"$LITE_MIG_SSH_PASS\"\n")
            os.chmod(self._askpass_path, 0o700)
        elif self.auth_mode == "private_key":
            self._key_path = os.path.join(self._tmp_dir, "id_mig")
            key_text = self.private_key.replace("\r\n", "\n").strip() + "\n"
            with open(self._key_path, "w", encoding="utf-8") as f:
                f.write(key_text)
            os.chmod(self._key_path, 0o600)
        elif self.auth_mode == "server_key":
            self._key_path = MIGRATION_KEY_PATH
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._tmp_dir and os.path.isdir(self._tmp_dir):
            shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def _base_ssh_options(self):
        opts = [
            "-p",
            str(self.port),
            "-o",
            "ConnectTimeout=15",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=6",
            "-o",
            f"UserKnownHostsFile={KNOWN_HOSTS_PATH}",
            "-o",
            "StrictHostKeyChecking=accept-new",
        ]
        if self.auth_mode == "password":
            opts.extend([
                "-o",
                "PreferredAuthentications=password,keyboard-interactive",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "NumberOfPasswordPrompts=1",
            ])
        else:
            opts.extend([
                "-i",
                self._key_path,
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
            ])
        return opts

    def _build_env(self):
        env = os.environ.copy()
        if self.auth_mode == "password":
            env["DISPLAY"] = "lite-cpanel:0"
            env["SSH_ASKPASS"] = self._askpass_path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["LITE_MIG_SSH_PASS"] = self.password
        return env

    @property
    def target(self):
        return f"{self.ssh_user}@{self.host}"

    def run_ssh(self, remote_cmd, stdin_data=None, timeout=300):
        cmd = ["ssh"] + self._base_ssh_options() + [self.target, remote_cmd]
        return subprocess.run(
            cmd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=self._build_env(),
            start_new_session=True,
        )

    def run_remote_python(self, py_script, args_dict=None, timeout=300):
        """Execute a Python 3 script over SSH with JSON arguments injected cleanly."""
        args_json = json.dumps(args_dict or {})
        payload = f"import json\n_MIG_ARGS = json.loads({args_json!r})\n" + py_script
        return self.run_ssh("python3 -", stdin_data=payload, timeout=timeout)

    def pull_tar_stream(self, remote_dir, local_dir, timeout=1800):
        """Stream a remote directory via `tar` over SSH and safely extract locally."""
        os.makedirs(local_dir, exist_ok=True)
        remote_cmd = f"tar -czf - -C {shlex.quote(remote_dir)} ."
        cmd = ["ssh"] + self._base_ssh_options() + [self.target, remote_cmd]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self._build_env(),
            start_new_session=True,
        )
        tmp_tgz = os.path.join(self._tmp_dir, f"stream_{uuid.uuid4().hex[:8]}.tar.gz")
        try:
            with open(tmp_tgz, "wb") as out_f:
                shutil.copyfileobj(proc.stdout, out_f, length=1024 * 1024)
            _, stderr_bytes = proc.communicate(timeout=timeout)
            if proc.returncode != 0:
                err = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"SSH tar stream failed: {err or f'exit {proc.returncode}'}")
            _safe_extract_tar(tmp_tgz, local_dir)
        finally:
            if os.path.exists(tmp_tgz):
                os.remove(tmp_tgz)

    def pull_directory(self, remote_dir, local_dir, excludes=None, timeout=3600):
        """Sync remote_dir to local_dir via rsync (or tar-over-SSH fallback)."""
        os.makedirs(local_dir, exist_ok=True)
        excludes = excludes or []
        if shutil.which("rsync"):
            ssh_rsh = " ".join(["ssh"] + [shlex.quote(x) for x in self._base_ssh_options()])
            cmd = [
                "rsync",
                "-a",
                "--numeric-ids",
                "-e",
                ssh_rsh,
            ]
            for pat in excludes:
                cmd.extend(["--exclude", pat])
            src = remote_dir.rstrip("/") + "/"
            dst = local_dir.rstrip("/") + "/"
            cmd.extend([f"{self.target}:{src}", dst])
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=self._build_env(),
                start_new_session=True,
            )
            if res.returncode == 0:
                return True, "rsync completed"
            if res.returncode == 24:
                return True, "rsync completed (some transient files vanished during transfer)"
            err = (res.stderr or res.stdout or "").strip()
            if res.returncode != 127 and "rsync: command not found" not in err:
                return False, f"rsync failed (exit {res.returncode}): {err}"

        exclude_args = " ".join(f"--exclude={shlex.quote(p)}" for p in excludes)
        remote_cmd = f"tar {exclude_args} -czf - -C {shlex.quote(remote_dir)} ."
        cmd = ["ssh"] + self._base_ssh_options() + [self.target, remote_cmd]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self._build_env(),
            start_new_session=True,
        )
        tmp_tgz = os.path.join(self._tmp_dir, f"site_{uuid.uuid4().hex[:8]}.tar.gz")
        try:
            with open(tmp_tgz, "wb") as out_f:
                shutil.copyfileobj(proc.stdout, out_f, length=1024 * 1024)
            _, stderr_bytes = proc.communicate(timeout=timeout)
            if proc.returncode != 0:
                err = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()
                return False, f"tar transfer failed: {err}"
            _safe_extract_tar(tmp_tgz, local_dir, preserve_symlinks=True)
            return True, "tar transfer completed"
        finally:
            if os.path.exists(tmp_tgz):
                os.remove(tmp_tgz)


def _safe_extract_tar(archive_path, dest_dir, preserve_symlinks=False):
    """Extract tar/tar.gz archive safely, blocking Zip/Tar-Slip traversal."""
    dest_abs = os.path.abspath(dest_dir)
    os.makedirs(dest_abs, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        for member in members:
            raw_name = member.name.replace("\\", "/")
            raw_parts = raw_name.split("/")
            if os.path.isabs(raw_name) or ".." in raw_parts:
                raise ValueError(f"Unsafe archive member path blocked: {member.name}")
            rel = raw_name[2:] if raw_name.startswith("./") else raw_name
            if not rel or rel == ".":
                continue
            target_path = os.path.abspath(os.path.join(dest_abs, rel))
            if os.path.commonpath([dest_abs, target_path]) != dest_abs:
                raise ValueError(f"Archive path escapes destination: {member.name}")
            if not preserve_symlinks and (member.issym() or member.islnk()):
                raise ValueError(f"Unexpected link in metadata archive: {member.name}")
        extract_kwargs = {"members": members}
        if hasattr(tarfile, "fully_trusted_filter"):
            extract_kwargs["filter"] = "fully_trusted"
        tf.extractall(dest_abs, **extract_kwargs)


# ---------------------------------------------------------------------------
# Self-contained remote scripts (run on any Lite-cPanel server via SSH)
# ---------------------------------------------------------------------------

_REMOTE_SCAN_SCRIPT = r"""
import json, os, re, shutil, socket, subprocess, tempfile

def run_cmd(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except Exception:
        return None

def dir_size_bytes(path):
    if not os.path.isdir(path):
        return 0
    res = run_cmd(["du", "-sb", path])
    if res and res.returncode == 0 and res.stdout.strip():
        try:
            return int(res.stdout.strip().split()[0])
        except ValueError:
            pass
    return 0

def detect_primary_ip():
    res = run_cmd(["ip", "-4", "route", "get", "1.1.1.1"])
    if res and res.returncode == 0:
        m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", res.stdout)
        if m:
            return m.group(1)
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return ""

def detect_os():
    if os.path.exists("/etc/os-release"):
        try:
            for line in open("/etc/os-release"):
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
        except Exception:
            pass
    return "Linux"

def detect_php_versions():
    vers = []
    if os.path.isdir("/etc/php"):
        for d in sorted(os.listdir("/etc/php")):
            if re.match(r"^\d+\.\d+$", d):
                vers.append(d)
    default_php = ""
    res = run_cmd(["php", "-r", "echo PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION;"])
    if res and res.returncode == 0:
        default_php = res.stdout.strip()
    return vers, default_php

def scan_vhosts():
    vhosts = {}
    for base, is_nginx in (("/etc/nginx/sites-available", True), ("/etc/apache2/sites-available", False)):
        if not os.path.isdir(base):
            continue
        for fn in sorted(os.listdir(base)):
            if fn in ("default", "000-default.conf", "default-ssl.conf", "default-modsecurity.conf"):
                continue
            dom = fn if is_nginx else (fn[:-len("-le-ssl.conf")] if fn.endswith("-le-ssl.conf") else fn.replace(".conf", ""))
            fp = os.path.join(base, fn)
            if not os.path.isfile(fp):
                continue
            try:
                content = open(fp, errors="replace").read()
            except Exception:
                content = ""
            vtype = "domain"
            if "# NEXTJS_APP" in content:
                vtype = "nextjs"
            elif "# DOCKER_APP" in content:
                vtype = "docker"
            info = vhosts.setdefault(dom, {
                "domain": dom,
                "type": vtype,
                "has_ssl": os.path.exists(f"/etc/letsencrypt/live/{dom}/fullchain.pem"),
                "size_bytes": dir_size_bytes(f"/var/www/{dom}"),
                "has_var_www": os.path.isdir(f"/var/www/{dom}"),
                "servers": [],
            })
            srv_lbl = "Nginx" if is_nginx else "Apache"
            if srv_lbl not in info["servers"]:
                info["servers"].append(srv_lbl)
            if vtype != "domain":
                info["type"] = vtype
    return sorted(vhosts.values(), key=lambda x: x["domain"])

def scan_mysql_dbs():
    cli = shutil.which("mysql") or shutil.which("mariadb")
    if not cli:
        return []
    pw = ""
    if os.path.isfile("/var/lib/lite-cpanel/.passwords"):
        for line in open("/var/lib/lite-cpanel/.passwords", errors="replace"):
            if line.startswith("MySQL Root Password:"):
                pw = line.split(":", 1)[1].strip()
                break
    cmd = [cli, "-u", "root"] + ([f"-p{pw}"] if pw else []) + ["-N", "-B", "-e", "SHOW DATABASES;"]
    res = run_cmd(cmd)
    if not res or res.returncode != 0:
        return []
    sys_dbs = {"information_schema", "performance_schema", "mysql", "sys", "phpmyadmin"}
    dbs = []
    for line in res.stdout.splitlines():
        name = line.strip()
        if not name or name.lower() in sys_dbs:
            continue
        size_mb = 0.0
        sres = run_cmd([cli, "-u", "root"] + ([f"-p{pw}"] if pw else []) + [
            "-N", "-B", "-e",
            f"SELECT ROUND(IFNULL(SUM(data_length + index_length), 0) / 1048576, 2) FROM information_schema.TABLES WHERE table_schema = '{name.replace(chr(39), '')}';"
        ])
        if sres and sres.returncode == 0 and sres.stdout.strip():
            try:
                size_mb = float(sres.stdout.strip().splitlines()[0])
            except Exception:
                pass
        dbs.append({"name": name, "size_mb": size_mb})
    return dbs

def scan_mongodb_dbs():
    try:
        import pymongo
        cli = pymongo.MongoClient("mongodb://127.0.0.1:27017/", serverSelectionTimeoutMS=2000)
        return sorted([d for d in cli.list_database_names() if d not in ("admin", "local", "config")])
    except Exception:
        return []

def scan_ftp_users():
    users = []
    for pf in ("/etc/pure-ftpd/pureftpd.passwd", "/etc/pureftpd.passwd"):
        if os.path.isfile(pf):
            for line in open(pf, errors="replace"):
                if not line.strip() or ":" not in line:
                    continue
                parts = line.split(":")
                users.append({
                    "username": parts[0].strip(),
                    "directory": (parts[5].strip().replace("/./", "/").rstrip("/")) if len(parts) >= 6 else "/var/www",
                })
            break
    return users

def scan_cicd_repos():
    fp = "/var/lib/lite-cpanel/cicd/repos.json"
    if not os.path.isfile(fp):
        return []
    try:
        data = json.load(open(fp))
        return [
            {
                "repo_id": k,
                "name": v.get("domain") or v.get("app_name") or k,
                "repo_url": v.get("repo_url", ""),
                "branch": v.get("branch", "main"),
                "app_type": v.get("app_type", "domain"),
            }
            for k, v in data.items()
        ]
    except Exception:
        return []

def count_crons():
    res = run_cmd(["crontab", "-l"])
    if not res or res.returncode != 0:
        return 0
    return len([l for l in res.stdout.splitlines() if l.strip() and not l.strip().startswith("#")])

php_vers, def_php = detect_php_versions()
out = {
    "ok": True,
    "is_root": os.geteuid() == 0,
    "server": {
        "hostname": socket.gethostname(),
        "os": detect_os(),
        "ip": detect_primary_ip(),
        "php_versions": php_vers,
        "default_php": def_php,
        "has_mysql": shutil.which("mysqldump") is not None or shutil.which("mariadb-dump") is not None,
        "has_mongodb": shutil.which("mongod") is not None,
        "has_pureftpd": shutil.which("pure-pw") is not None,
        "has_nginx": shutil.which("nginx") is not None,
        "has_apache": shutil.which("apache2") is not None,
        "has_docker": shutil.which("docker") is not None,
        "has_rsync": shutil.which("rsync") is not None,
    },
    "domains": scan_vhosts(),
    "databases": scan_mysql_dbs(),
    "mongodb": scan_mongodb_dbs(),
    "ftp_users": scan_ftp_users(),
    "cicd_repos": scan_cicd_repos(),
    "cron_count": count_crons(),
    "has_backup_config": os.path.isfile("/var/lib/lite-cpanel/backup_config.json"),
    "has_csf": os.path.isdir("/etc/csf"),
}
print(json.dumps(out))
"""


_REMOTE_EXPORT_SCRIPT = r"""
import gzip, json, os, re, shutil, socket, subprocess, tempfile

STAGING_DIR = _MIG_ARGS["staging_dir"]
SELECTED_DOMAINS = set(_MIG_ARGS.get("domains") or [])
SELECTED_DBS = set(_MIG_ARGS.get("databases") or [])
SELECTED_MONGODB = set(_MIG_ARGS.get("mongodb") or [])
OPTS = _MIG_ARGS.get("options") or {}

def ensure_dir(p):
    os.makedirs(p, exist_ok=True)
    return p

def get_mysql_cnf():
    pw = ""
    if os.path.exists("/var/lib/lite-cpanel/.passwords"):
        for line in open("/var/lib/lite-cpanel/.passwords", errors="replace"):
            if line.startswith("MySQL Root Password:"):
                pw = line.split(":", 1)[1].strip()
                break
    sock = None
    for s in ("/var/run/mysqld/mysqld.sock", "/tmp/mysql.sock"):
        if os.path.exists(s):
            sock = s
            break
    fd, path = tempfile.mkstemp(prefix="mig_my_", suffix=".cnf")
    lines = ["[client]", "user=root"]
    if pw:
        esc = pw.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'password="{esc}"')
    if sock:
        lines.append(f"socket={sock}")
    else:
        lines.append("host=localhost")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, 0o600)
    return path

def run_mysql_query(cnf_path, sql):
    cli = shutil.which("mysql") or shutil.which("mariadb")
    if not cli:
        return None
    res = subprocess.run([cli, f"--defaults-extra-file={cnf_path}", "-N", "-B", "-e", sql], capture_output=True, text=True)
    return res.stdout if res.returncode == 0 else None

def dump_mysql_db(cnf_path, db_name, out_gz_path):
    dumper = shutil.which("mysqldump") or shutil.which("mariadb-dump")
    if not dumper:
        return False, "mysqldump not found"
    cmd = [dumper, f"--defaults-extra-file={cnf_path}", "--single-transaction", "--quick", "--routines", "--triggers", "--events", db_name]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with gzip.open(out_gz_path, "wb") as gz_f:
        shutil.copyfileobj(proc.stdout, gz_f, length=1024 * 1024)
    _, err = proc.communicate()
    if proc.returncode != 0:
        if os.path.exists(out_gz_path):
            os.remove(out_gz_path)
        return False, err.decode("utf-8", errors="replace").strip()
    return True, "ok"

def export_mysql_users_for_dbs(cnf_path, dbs):
    if not dbs:
        return []
    users_data = []
    seen = set()
    dbs_sql = ",".join("'" + d.replace("'", "''") + "'" for d in dbs)
    raw = run_mysql_query(cnf_path, f"SELECT DISTINCT User, Host FROM mysql.db WHERE Db IN ({dbs_sql})")
    if not raw:
        return []
    sys_users = {"root", "mysql", "mariadb.sys", "mysql.sys", "mysql.session", "mysql.infoschema", "debian-sys-maint", "admin", "phpmyadmin"}
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        u, h = parts[0].strip(), parts[1].strip()
        if not u or u.lower() in sys_users or (u, h) in seen:
            continue
        seen.add((u, h))
        u_esc, h_esc = u.replace("'", "''"), h.replace("'", "''")
        cu_raw = run_mysql_query(cnf_path, f"SHOW CREATE USER '{u_esc}'@'{h_esc}'")
        gr_raw = run_mysql_query(cnf_path, f"SHOW GRANTS FOR '{u_esc}'@'{h_esc}'")
        create_sql = cu_raw.strip().splitlines()[0] if cu_raw and cu_raw.strip() else ""
        grants = [g.strip() for g in (gr_raw or "").splitlines() if g.strip() and not g.strip().upper().startswith("GRANT USAGE ON *.*")]
        users_data.append({"user": u, "host": h, "create_sql": create_sql, "grants": grants})
    return users_data

def collect_vhosts_for_domain(domain):
    out = {}
    candidates = {
        "nginx": f"/etc/nginx/sites-available/{domain}",
        "apache": f"/etc/apache2/sites-available/{domain}.conf",
        "apache_ssl": f"/etc/apache2/sites-available/{domain}-le-ssl.conf",
    }
    for kind, p in candidates.items():
        if os.path.isfile(p):
            enabled_dir = "/etc/nginx/sites-enabled" if kind == "nginx" else "/etc/apache2/sites-enabled"
            out[kind] = {
                "filename": os.path.basename(p),
                "enabled": os.path.lexists(os.path.join(enabled_dir, os.path.basename(p))),
                "content": open(p, "r", encoding="utf-8", errors="replace").read(),
            }
    return out

def copy_ssl_for_domain(domain, ssl_dst_root):
    arch_dir = f"/etc/letsencrypt/archive/{domain}"
    live_dir = f"/etc/letsencrypt/live/{domain}"
    ren_file = f"/etc/letsencrypt/renewal/{domain}.conf"
    if os.path.isdir(arch_dir):
        shutil.copytree(arch_dir, os.path.join(ssl_dst_root, "archive", domain), symlinks=False, dirs_exist_ok=True)
    if os.path.isdir(live_dir):
        dst_live = os.path.join(ssl_dst_root, "live", domain)
        os.makedirs(dst_live, exist_ok=True)
        for fn in os.listdir(live_dir):
            src_f = os.path.join(live_dir, fn)
            if os.path.islink(src_f):
                open(os.path.join(dst_live, fn + ".symlink"), "w").write(os.readlink(src_f))
            elif os.path.isfile(src_f):
                shutil.copy2(src_f, os.path.join(dst_live, fn))
    if os.path.isfile(ren_file):
        os.makedirs(os.path.join(ssl_dst_root, "renewal"), exist_ok=True)
        shutil.copy2(ren_file, os.path.join(ssl_dst_root, "renewal", f"{domain}.conf"))

ensure_dir(STAGING_DIR)
ssl_root = ensure_dir(os.path.join(STAGING_DIR, "ssl"))
ip_res = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True)
source_ip = ""
if ip_res.returncode == 0:
    m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", ip_res.stdout)
    if m:
        source_ip = m.group(1)

manifest = {
    "version": 1,
    "exported_at": subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], capture_output=True, text=True).stdout.strip(),
    "source_hostname": socket.gethostname(),
    "source_ip": source_ip,
    "domains": [],
    "mysql": {"dumps": [], "users": []},
    "mongodb": {"dumps": []},
    "ftp_entries": [],
    "cron_jobs": [],
    "cicd_repos": [],
    "server_extras": {},
    "warnings": [],
}

for dom in sorted(SELECTED_DOMAINS):
    vhosts = collect_vhosts_for_domain(dom)
    if OPTS.get("transfer_ssl", True):
        copy_ssl_for_domain(dom, ssl_root)
    manifest["domains"].append({
        "domain": dom,
        "vhosts": vhosts,
        "has_var_www": os.path.isdir(f"/var/www/{dom}"),
    })

if OPTS.get("transfer_mysql", True) and SELECTED_DBS:
    cnf = get_mysql_cnf()
    try:
        my_dir = ensure_dir(os.path.join(STAGING_DIR, "mysql"))
        for db in sorted(SELECTED_DBS):
            out_gz = os.path.join(my_dir, f"{db}.sql.gz")
            ok, msg = dump_mysql_db(cnf, db, out_gz)
            if ok:
                manifest["mysql"]["dumps"].append({"db": db, "file": f"mysql/{db}.sql.gz"})
            else:
                manifest["warnings"].append(f"MySQL dump failed for {db}: {msg}")
        manifest["mysql"]["users"] = export_mysql_users_for_dbs(cnf, sorted(SELECTED_DBS))
    finally:
        if os.path.exists(cnf):
            os.remove(cnf)

if OPTS.get("transfer_mongodb", True) and SELECTED_MONGODB and shutil.which("mongodump"):
    mg_dir = ensure_dir(os.path.join(STAGING_DIR, "mongodb"))
    for mdb in sorted(SELECTED_MONGODB):
        arc = os.path.join(mg_dir, f"{mdb}.archive.gz")
        res = subprocess.run(["mongodump", f"--db={mdb}", f"--archive={arc}", "--gzip"], capture_output=True, text=True)
        if res.returncode == 0 and os.path.isfile(arc):
            manifest["mongodb"]["dumps"].append({"db": mdb, "file": f"mongodb/{mdb}.archive.gz"})
        else:
            manifest["warnings"].append(f"MongoDB dump failed for {mdb}: {res.stderr.strip()}")

if OPTS.get("transfer_ftp", True):
    for pf in ("/etc/pure-ftpd/pureftpd.passwd", "/etc/pureftpd.passwd"):
        if os.path.isfile(pf):
            for ln in open(pf, errors="replace"):
                if not ln.strip() or ":" not in ln:
                    continue
                u = ln.split(":", 1)[0].strip()
                manifest["ftp_entries"].append({"username": u, "line": ln.strip()})
            break

if OPTS.get("transfer_cron", True):
    res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "run_backup.py" in s or "run_os_autoupdate.py" in s:
                continue
            if s.startswith("@"):
                parts = s.split(None, 1)
                if len(parts) == 2:
                    manifest["cron_jobs"].append({"schedule": parts[0], "command": parts[1]})
            else:
                parts = s.split(None, 5)
                if len(parts) == 6:
                    manifest["cron_jobs"].append({"schedule": " ".join(parts[:5]), "command": parts[5]})

if OPTS.get("transfer_cicd", True):
    cicd_file = "/var/lib/lite-cpanel/cicd/repos.json"
    if os.path.isfile(cicd_file):
        try:
            repos = json.load(open(cicd_file))
            keys_dst = ensure_dir(os.path.join(STAGING_DIR, "cicd_keys"))
            for rid, rdata in repos.items():
                manifest["cicd_repos"].append(rdata)
                kpath = rdata.get("ssh_key_path") or f"/var/lib/lite-cpanel/cicd/keys/{rid}"
                for kp in (kpath, kpath + ".pub"):
                    if kp and os.path.isfile(kp):
                        shutil.copy2(kp, os.path.join(keys_dst, os.path.basename(kp)))
        except Exception as e:
            manifest["warnings"].append(f"CI/CD export warning: {e}")

if OPTS.get("include_backup_config") and os.path.isfile("/var/lib/lite-cpanel/backup_config.json"):
    try:
        manifest["server_extras"]["backup_config"] = json.load(open("/var/lib/lite-cpanel/backup_config.json"))
    except Exception:
        pass

if OPTS.get("include_csf"):
    csf_data = {}
    for fn in ("csf.allow", "csf.deny", "csf.ignore"):
        fp = f"/etc/csf/{fn}"
        if os.path.isfile(fp):
            csf_data[fn] = open(fp, "r", errors="replace").read()
    if csf_data:
        manifest["server_extras"]["csf"] = csf_data

with open(os.path.join(STAGING_DIR, "manifest.json"), "w", encoding="utf-8") as mf:
    json.dump(manifest, mf, indent=2)
print("EXPORT_OK")
"""


# ---------------------------------------------------------------------------
# Local Server Inspection & Catalog
# ---------------------------------------------------------------------------

def _detect_server_ip():
    try:
        res = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", res.stdout)
            if m:
                return m.group(1)
    except Exception:
        pass
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=3) as resp:
            return resp.read().decode("utf-8").strip()
    except Exception:
        return ""


def _detect_php_versions_local():
    vers = []
    if os.path.isdir("/etc/php"):
        for d in sorted(os.listdir("/etc/php")):
            if re.match(r"^\d+\.\d+$", d):
                vers.append(d)
    default_php = ""
    try:
        res = subprocess.run(["php", "-r", "echo PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION;"], capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            default_php = res.stdout.strip()
    except Exception:
        pass
    return vers, default_php


def get_local_inventory():
    local_domains = {vh["domain"] for vh in (domains_mgr.get_virtual_hosts(include_docker_domains=True) or [])}
    local_dbs = set(database_mgr.get_databases() or [])
    local_mongo = set(mongodb_mgr.get_databases() or []) if mongodb_mgr.check_mongodb_installed() else set()
    local_ftp = {u.get("username") for u in (ftp_mgr.get_ftp_users() or []) if u.get("username")}
    php_vers, default_php = _detect_php_versions_local()
    return {
        "ip": _detect_server_ip(),
        "domains": sorted(local_domains),
        "databases": sorted(local_dbs),
        "mongodb": sorted(local_mongo),
        "ftp_users": sorted(local_ftp),
        "php_versions": php_vers,
        "default_php": default_php,
        "has_mongodb": mongodb_mgr.check_mongodb_installed(),
        "has_pureftpd": ftp_mgr.check_pureftpd_installed(),
    }


def _annotate_conflicts(scan_data, local_inv):
    local_doms = set(local_inv["domains"])
    local_dbs = set(local_inv["databases"])
    local_mongo = set(local_inv["mongodb"])

    for dom in scan_data.get("domains", []):
        dom["exists_locally"] = dom["domain"] in local_doms
    for db in scan_data.get("databases", []):
        db["exists_locally"] = db["name"] in local_dbs
    scan_data["mongodb_items"] = [
        {"name": m, "exists_locally": m in local_mongo}
        for m in scan_data.get("mongodb", [])
    ]
    scan_data["local_server"] = {
        "ip": local_inv["ip"],
        "php_versions": local_inv["php_versions"],
        "default_php": local_inv["default_php"],
        "has_mongodb": local_inv["has_mongodb"],
        "has_pureftpd": local_inv["has_pureftpd"],
    }
    return scan_data


def scan_remote_server(host, port=22, ssh_user="root", auth_mode="password", password="", private_key="", reset_host_key=False):
    """Connect to source Lite-cPanel server via SSH and return inventory + local conflict status."""
    ok, params, err = validate_ssh_params(host, port, ssh_user, auth_mode, password, private_key)
    if not ok:
        return False, None, err

    try:
        with _SSHContext(params, reset_host_key=reset_host_key) as ctx:
            res = ctx.run_ssh("python3 -c 'import sys; print(sys.version_info[0])'", timeout=30)
            if res.returncode != 0:
                err_msg = (res.stderr or res.stdout or "SSH connection failed").strip()
                return False, None, f"SSH connection failed: {err_msg}"

            scan_res = ctx.run_remote_python(_REMOTE_SCAN_SCRIPT, timeout=90)
            if scan_res.returncode != 0:
                err_msg = (scan_res.stderr or scan_res.stdout or "Remote scan failed").strip()
                return False, None, f"Remote scan failed: {err_msg}"

            data = json.loads(scan_res.stdout.strip().splitlines()[-1])
            if not data.get("ok"):
                return False, None, data.get("error", "Remote inspection failed.")
            if not data.get("is_root"):
                return False, None, "Connected SSH user does not have root privileges on the source server."

            local_inv = get_local_inventory()
            _annotate_conflicts(data, local_inv)
            return True, data, "Source server scanned successfully."
    except subprocess.TimeoutExpired:
        return False, None, "SSH connection timed out."
    except json.JSONDecodeError as exc:
        return False, None, f"Failed to parse remote server inventory: {exc}"
    except Exception as exc:
        return False, None, f"Scan error: {exc}"


# ---------------------------------------------------------------------------
# Import / Apply Engine (shared by SSH & Bundle transfers)
# ---------------------------------------------------------------------------

def _rewrite_ip_in_text(text, old_ip, new_ip):
    if not text or not old_ip or not new_ip or old_ip == new_ip:
        return text
    return re.sub(rf"(?<![0-9.]){re.escape(old_ip)}(?![0-9.])", new_ip, text)


def _adapt_vhost_content(content, installed_php=None, default_php=None, old_ip=None, new_ip=None, warnings=None, domain=""):
    if old_ip and new_ip and old_ip != new_ip:
        content = _rewrite_ip_in_text(content, old_ip, new_ip)

    if installed_php is not None and default_php:
        def _replace_php_sock(match):
            ver = match.group(1)
            if ver in installed_php or not default_php:
                return match.group(0)
            if warnings is not None:
                warnings.append(f"[{domain}] PHP {ver} is not installed locally; remapped socket to PHP {default_php}.")
            return match.group(0).replace(ver, default_php)

        content = re.sub(r"php(\d+\.\d+)-fpm\.sock", _replace_php_sock, content)
    return content


def _restore_ssl_certs_for_domain(domain, ssl_src_root, overwrite=False, log_fn=None):
    arch_src = os.path.join(ssl_src_root, "archive", domain)
    live_src = os.path.join(ssl_src_root, "live", domain)
    ren_src = os.path.join(ssl_src_root, "renewal", f"{domain}.conf")
    if not (os.path.isdir(arch_src) or os.path.isdir(live_src)):
        return False

    live_dst = os.path.join(LETSENCRYPT_DIR, "live", domain)
    arch_dst = os.path.join(LETSENCRYPT_DIR, "archive", domain)
    ren_dst = os.path.join(LETSENCRYPT_DIR, "renewal", f"{domain}.conf")

    if os.path.exists(os.path.join(live_dst, "fullchain.pem")) and not overwrite:
        if log_fn:
            log_fn(f"SSL certificate for '{domain}' already exists locally; keeping existing.")
        return True

    if os.path.isdir(arch_src):
        os.makedirs(arch_dst, mode=0o755, exist_ok=True)
        shutil.copytree(arch_src, arch_dst, symlinks=False, dirs_exist_ok=True)

    if os.path.isdir(live_src):
        os.makedirs(live_dst, mode=0o755, exist_ok=True)
        for fn in os.listdir(live_src):
            src_f = os.path.join(live_src, fn)
            if fn.endswith(".symlink"):
                link_name = fn[:-len(".symlink")]
                dst_link = os.path.join(live_dst, link_name)
                target = open(src_f, "r", encoding="utf-8").read().strip()
                if target.startswith(f"../../archive/{domain}/") and ".." not in os.path.basename(target):
                    if os.path.lexists(dst_link):
                        os.remove(dst_link)
                    os.symlink(target, dst_link)
            else:
                shutil.copy2(src_f, os.path.join(live_dst, fn))

    if os.path.isfile(ren_src):
        os.makedirs(os.path.dirname(ren_dst), mode=0o755, exist_ok=True)
        shutil.copy2(ren_src, ren_dst)
    return True


def _write_vhosts_for_domain(domain, vhosts_dict, installed_php, default_php, old_ip, new_ip, overwrite, warnings):
    for kind, vdata in (vhosts_dict or {}).items():
        filename = vdata.get("filename") or ""
        if not filename or "/" in filename or ".." in filename:
            continue
        content = _adapt_vhost_content(
            vdata.get("content", ""),
            installed_php=installed_php,
            default_php=default_php,
            old_ip=old_ip,
            new_ip=new_ip,
            warnings=warnings,
            domain=domain,
        )
        if kind == "nginx":
            avail_dir, en_dir = NGINX_AVAIL, NGINX_ENABLED
        else:
            avail_dir, en_dir = APACHE_AVAIL, APACHE_ENABLED

        if not os.path.isdir(avail_dir):
            continue
        avail_path = os.path.join(avail_dir, filename)
        en_path = os.path.join(en_dir, filename)
        if os.path.exists(avail_path) and not overwrite:
            continue
        with open(avail_path, "w", encoding="utf-8") as f:
            f.write(content)
        if vdata.get("enabled", True) and os.path.isdir(en_dir):
            if kind == "apache_ssl" or "443" in content:
                cert_path = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
                if "/etc/letsencrypt/live/" in content and not os.path.exists(cert_path):
                    warnings.append(f"[{domain}] SSL certificate missing; skipped enabling SSL vhost '{filename}'.")
                    continue
            if not os.path.lexists(en_path):
                os.symlink(avail_path, en_path)


def _fix_web_ownership(target_dir):
    try:
        pw = pwd.getpwnam("www-data")
        uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        return
    if os.geteuid() != 0 or not os.path.isdir(target_dir):
        return
    os.lchown(target_dir, uid, gid)
    for root, dirs, files in os.walk(target_dir, topdown=True, followlinks=False):
        for name in dirs + files:
            p = os.path.join(root, name)
            try:
                os.lchown(p, uid, gid)
            except OSError:
                pass


def _restore_mysql_data(staging_dir, mysql_info, overwrite, log_fn, warnings, results):
    dumps = mysql_info.get("dumps") or []
    users = mysql_info.get("users") or []
    if not dumps and not users:
        return

    conn = database_mgr.get_mysql_connection()
    if not conn:
        warnings.append("MySQL/MariaDB server unavailable; skipped MySQL import.")
        return

    mysql_cli = shutil.which("mysql") or shutil.which("mariadb")
    cnf_path = backup_mgr._create_mysql_defaults_file() if dumps else None
    try:
        for item in dumps:
            db = item.get("db", "")
            rel_file = item.get("file", "")
            if not db or not _DB_NAME_RE.match(db) or db.lower() in _SYSTEM_DBS:
                continue
            src_path = os.path.abspath(os.path.join(staging_dir, rel_file))
            if os.path.commonpath([os.path.abspath(staging_dir), src_path]) != os.path.abspath(staging_dir):
                continue
            if not os.path.isfile(src_path) or not mysql_cli:
                continue

            with conn.cursor() as cur:
                cur.execute("SHOW DATABASES LIKE %s", (db,))
                exists = bool(cur.fetchone())
                if exists and not overwrite:
                    msg = f"MySQL database '{db}' already exists (skipped)."
                    log_fn(msg)
                    results.append({"item": f"DB: {db}", "status": "skipped", "detail": msg})
                    continue
                cur.execute(f"CREATE DATABASE IF NOT EXISTS `{db.replace('`', '``')}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
            conn.commit()

            log_fn(f"Importing MySQL database '{db}'...")
            proc = subprocess.Popen(
                [mysql_cli, f"--defaults-extra-file={cnf_path}", "--max-allowed-packet=512M", "--default-character-set=utf8mb4", db],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                backup_mgr._stream_sql_to_mysql(src_path, proc.stdin, disable_fk=True)
                proc.stdin.close()
                _, err_b = proc.communicate(timeout=3600)
                if proc.returncode != 0:
                    err_txt = err_b.decode("utf-8", errors="replace").strip()
                    warnings.append(f"MySQL import warning for '{db}': {err_txt[:300]}")
                    results.append({"item": f"DB: {db}", "status": "warning", "detail": f"Imported with warnings: {err_txt[:150]}"})
                else:
                    results.append({"item": f"DB: {db}", "status": "success", "detail": "Database imported cleanly."})
            except Exception as exc:
                proc.kill()
                warnings.append(f"MySQL import failed for '{db}': {exc}")
                results.append({"item": f"DB: {db}", "status": "failed", "detail": str(exc)})

        if users:
            with conn.cursor() as cur:
                for uobj in users:
                    u = uobj.get("user", "")
                    h = uobj.get("host", "localhost")
                    if not u or u.lower() in database_mgr.SYSTEM_USERS:
                        continue
                    create_sql = (uobj.get("create_sql") or "").strip()
                    if create_sql.upper().startswith("CREATE USER "):
                        if not create_sql.upper().startswith("CREATE USER IF NOT EXISTS "):
                            create_sql = "CREATE USER IF NOT EXISTS " + create_sql[len("CREATE USER "):]
                        try:
                            cur.execute(create_sql)
                        except Exception as exc:
                            warnings.append(f"MySQL user '{u}'@'{h}' auth warning: {exc}")
                            try:
                                cur.execute("CREATE USER IF NOT EXISTS %s@%s", (u, h))
                            except Exception:
                                pass
                    for gsql in uobj.get("grants") or []:
                        try:
                            cur.execute(gsql.replace("%", "%%"))
                        except Exception as exc:
                            warnings.append(f"Grant replay warning for '{u}'@'{h}': {exc}")
                cur.execute("FLUSH PRIVILEGES")
            conn.commit()
    finally:
        conn.close()
        if cnf_path and os.path.exists(cnf_path):
            os.remove(cnf_path)


def _restore_mongodb_data(staging_dir, mongo_info, overwrite, log_fn, warnings, results):
    dumps = mongo_info.get("dumps") or []
    if not dumps:
        return
    if not mongodb_mgr.check_mongodb_installed() or not shutil.which("mongorestore"):
        warnings.append("MongoDB/mongorestore not installed locally; skipped MongoDB restore.")
        return
    for item in dumps:
        db = item.get("db", "")
        rel_file = item.get("file", "")
        src_path = os.path.abspath(os.path.join(staging_dir, rel_file))
        if os.path.commonpath([os.path.abspath(staging_dir), src_path]) != os.path.abspath(staging_dir):
            continue
        if not os.path.isfile(src_path):
            continue
        log_fn(f"Restoring MongoDB database '{db}'...")
        cmd = ["mongorestore", "--gzip", f"--archive={src_path}", f"--nsInclude={db}.*"]
        if overwrite:
            cmd.append("--drop")
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        if res.returncode != 0:
            warnings.append(f"MongoDB restore warning for '{db}': {res.stderr.strip()[:250]}")
            results.append({"item": f"MongoDB: {db}", "status": "warning", "detail": res.stderr.strip()[:150]})
        else:
            results.append({"item": f"MongoDB: {db}", "status": "success", "detail": "MongoDB archive restored."})


def _restore_pureftpd_entries(ftp_entries, overwrite, log_fn):
    if not ftp_entries or not ftp_mgr.check_pureftpd_installed():
        return 0
    passwd_file = "/etc/pure-ftpd/pureftpd.passwd"
    os.makedirs(os.path.dirname(passwd_file), exist_ok=True)
    existing_lines = open(passwd_file, "r", encoding="utf-8", errors="replace").read().splitlines() if os.path.isfile(passwd_file) else []
    existing_map = {}
    ordered_keys = []
    for ln in existing_lines:
        if not ln.strip() or ":" not in ln:
            continue
        u = ln.split(":", 1)[0].strip()
        if u not in existing_map:
            ordered_keys.append(u)
        existing_map[u] = ln

    restored = 0
    for entry in ftp_entries:
        ftp_u = entry.get("username", "")
        raw_line = entry.get("line", "")
        if not ftp_u or not _SAFE_FTP_USER_RE.match(ftp_u) or not raw_line or ":" not in raw_line:
            continue
        if ftp_u in existing_map and not overwrite:
            continue
        parts = raw_line.split(":")
        if len(parts) >= 6:
            parts[2] = "33"
            parts[3] = "33"
            if ftp_u not in existing_map:
                ordered_keys.append(ftp_u)
            existing_map[ftp_u] = ":".join(parts)
            restored += 1

    if restored:
        with open(passwd_file, "w", encoding="utf-8") as f:
            for k in ordered_keys:
                f.write(existing_map[k] + "\n")
        os.chmod(passwd_file, 0o600)
        subprocess.run(["pure-pw", "mkdb", "/etc/pure-ftpd/pureftpd.pdb"], capture_output=True, text=True)
        subprocess.run(["systemctl", "restart", "pure-ftpd"], capture_output=True, text=True)
        log_fn(f"Restored {restored} Pure-FTPd user(s).")
    return restored


def _restore_cicd_data(staging_dir, repos, overwrite, log_fn):
    if not repos:
        return 0
    existing = cicd_mgr.get_cicd_repos()
    keys_src = os.path.join(staging_dir, "cicd_keys")
    cicd_mgr._ensure_directories()
    count = 0
    for rdata in repos:
        rid = rdata.get("repo_id")
        if not rid or (rid in existing and not overwrite):
            continue
        for suffix in ("", ".pub"):
            src_k = os.path.join(keys_src, f"{rid}{suffix}")
            if os.path.isfile(src_k):
                dst_k = os.path.join(cicd_mgr.KEYS_DIR, f"{rid}{suffix}")
                shutil.copy2(src_k, dst_k)
                os.chmod(dst_k, 0o600 if suffix == "" else 0o644)
                rdata["ssh_key_path"] = os.path.join(cicd_mgr.KEYS_DIR, rid)
        cicd_mgr.save_cicd_repo(rdata)
        count += 1
    if count:
        log_fn(f"Restored {count} Git CI/CD repo config(s).")
    return count


def _apply_staging_to_local(staging_dir, manifest, options, ssh_ctx=None, job_id=None, progress_base=20, progress_span=75):
    warnings = list(manifest.get("warnings") or [])
    results = []
    overwrite = options.get("conflict_mode", "skip") == "overwrite"
    old_ip = (manifest.get("source_ip") or "").strip()
    new_ip = (options.get("new_ip") or "").strip() if options.get("rewrite_ip", True) else ""

    def log(msg, prog=None, step=None):
        _append_log(msg, job_id=job_id)
        if job_id:
            upd = {}
            if prog is not None:
                upd["progress"] = int(prog)
            if step is not None:
                upd["current_step"] = step
            if upd:
                _update_job(job_id, **upd)

    local_inv = get_local_inventory()
    installed_php = set(local_inv["php_versions"])
    default_php = local_inv["default_php"]
    ssl_src_root = os.path.join(staging_dir, "ssl")

    # 1. Server extras
    extras = manifest.get("server_extras") or {}
    if extras.get("backup_config") and options.get("include_backup_config"):
        log("Restoring backup configuration...", step="Backup config")
        backup_mgr.save_backup_settings(extras["backup_config"])

    if extras.get("csf") and options.get("include_csf") and os.path.isdir("/etc/csf"):
        log("Merging CSF Firewall lists...", step="CSF Firewall")
        for fn, content in extras["csf"].items():
            if fn not in ("csf.allow", "csf.deny", "csf.ignore"):
                continue
            dst_f = f"/etc/csf/{fn}"
            existing_set = {ln.strip() for ln in open(dst_f, errors="replace") if ln.strip()} if os.path.isfile(dst_f) else set()
            to_add = [ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#") and ln.strip() not in existing_set]
            if to_add:
                with open(dst_f, "a", encoding="utf-8") as f:
                    f.write("\n# Migrated from source server\n" + "\n".join(to_add) + "\n")
        subprocess.run(["csf", "-r"], capture_output=True, text=True)

    # 2. Domains & Web Apps (/var/www/<domain> + Nginx/Apache vhosts + SSL)
    domains = manifest.get("domains") or []
    local_domains_set = set(local_inv["domains"])
    total_doms = max(len(domains), 1)
    for idx, dentry in enumerate(domains):
        dom = dentry.get("domain", "")
        pct = progress_base + int((idx / total_doms) * (progress_span * 0.55))
        if not _is_valid_domain(dom):
            warnings.append(f"Skipped invalid domain name '{dom}'.")
            continue
        if dom in local_domains_set and not overwrite:
            msg = f"Domain '{dom}' already exists locally (skipped)."
            log(msg, prog=pct, step=f"Skipping {dom}")
            results.append({"item": f"Site: {dom}", "status": "skipped", "detail": msg})
            continue

        log(f"Migrating website '{dom}' ({idx + 1}/{len(domains)})...", prog=pct, step=f"Migrating {dom}")
        dom_warnings = []
        try:
            dst_www = f"/var/www/{dom}"
            if options.get("transfer_files", True) and dentry.get("has_var_www"):
                excludes = ["node_modules", ".next/cache"] if options.get("exclude_node_modules") else []
                if ssh_ctx is not None:
                    ok_sync, sync_msg = ssh_ctx.pull_directory(dst_www, dst_www, excludes=excludes)
                    if not ok_sync:
                        raise RuntimeError(sync_msg)
                else:
                    src_www = os.path.join(staging_dir, "var_www", dom)
                    if os.path.isdir(src_www):
                        shutil.copytree(src_www, dst_www, symlinks=True, dirs_exist_ok=True)
                _fix_web_ownership(dst_www)

            if options.get("transfer_ssl", True):
                _restore_ssl_certs_for_domain(dom, ssl_src_root, overwrite=overwrite, log_fn=lambda m: log(m))

            _write_vhosts_for_domain(
                dom,
                dentry.get("vhosts") or {},
                installed_php=installed_php,
                default_php=default_php,
                old_ip=old_ip,
                new_ip=new_ip,
                overwrite=overwrite,
                warnings=dom_warnings,
            )
            warnings.extend(dom_warnings)
            results.append({
                "item": f"Site: {dom}",
                "status": "warning" if dom_warnings else "success",
                "detail": "Website files, vhosts, and SSL synced." + (f" ({len(dom_warnings)} warning(s))" if dom_warnings else ""),
            })
        except Exception as exc:
            err_msg = f"Failed to migrate '{dom}': {exc}"
            warnings.append(err_msg)
            results.append({"item": f"Site: {dom}", "status": "failed", "detail": str(exc)})

    # 3. MySQL & MongoDB
    if options.get("transfer_mysql", True):
        log("Restoring MySQL databases & users...", prog=progress_base + int(progress_span * 0.65), step="Restoring MySQL")
        _restore_mysql_data(staging_dir, manifest.get("mysql") or {}, overwrite, lambda m: log(m), warnings, results)

    if options.get("transfer_mongodb", True):
        log("Restoring MongoDB databases...", prog=progress_base + int(progress_span * 0.8), step="Restoring MongoDB")
        _restore_mongodb_data(staging_dir, manifest.get("mongodb") or {}, overwrite, lambda m: log(m), warnings, results)

    # 4. FTP, Cron, CI/CD
    if options.get("transfer_ftp", True):
        _restore_pureftpd_entries(manifest.get("ftp_entries") or [], overwrite, lambda m: log(m))

    if options.get("transfer_cicd", True):
        _restore_cicd_data(staging_dir, manifest.get("cicd_repos") or [], overwrite, lambda m: log(m))

    if options.get("transfer_cron", True):
        existing_crons = {(j.get("schedule"), j.get("command")) for j in cron_mgr.get_cron_jobs() if not j.get("is_comment")}
        added_crons = 0
        for job in manifest.get("cron_jobs") or []:
            sched = (job.get("schedule") or "").strip()
            cmd = (job.get("command") or "").strip()
            if sched and cmd and (sched, cmd) not in existing_crons:
                ok_c, msg_c = cron_mgr.add_cron_job(sched, cmd)
                if ok_c:
                    added_crons += 1
                else:
                    warnings.append(f"Cron restore warning ({sched}): {msg_c}")
        if added_crons:
            log(f"Restored {added_crons} cron job(s).")

    # 5. Validate & reload web servers
    log("Validating and reloading Nginx / Apache...", prog=96, step="Reloading services")
    if shutil.which("nginx"):
        nt = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
        if nt.returncode == 0:
            subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, text=True)
        else:
            warnings.append(f"nginx -t reported issues after migration: {nt.stderr.strip()}")
    if shutil.which("apache2ctl"):
        at = subprocess.run(["apache2ctl", "configtest"], capture_output=True, text=True)
        if at.returncode == 0:
            subprocess.run(["systemctl", "reload", "apache2"], capture_output=True, text=True)
        else:
            warnings.append(f"apache2ctl configtest reported issues: {at.stderr.strip()}")

    return results, warnings


# ---------------------------------------------------------------------------
# Background Job Starters & Bundle Management
# ---------------------------------------------------------------------------

def start_ssh_migration_job(ssh_params, selection, options, reset_host_key=False):
    ok, params, err = validate_ssh_params(
        ssh_params.get("host"),
        ssh_params.get("port", 22),
        ssh_params.get("ssh_user", "root"),
        ssh_params.get("auth_mode", "password"),
        ssh_params.get("password", ""),
        ssh_params.get("private_key", ""),
    )
    if not ok:
        return False, None, err

    domains = [d for d in (selection.get("domains") or []) if _is_valid_domain(d)]
    databases = [db for db in (selection.get("databases") or []) if _DB_NAME_RE.match(db)]
    mongo_dbs = [m for m in (selection.get("mongodb") or []) if _DB_NAME_RE.match(m)]
    has_extras = any(options.get(k) for k in ("transfer_ftp", "transfer_cron", "transfer_cicd", "include_csf", "include_backup_config"))

    if not domains and not databases and not mongo_dbs and not has_extras:
        return False, None, "Please select at least one domain, database, or server item to migrate."

    _prune_old_jobs()
    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "type": "ssh_transfer",
            "status": "running",
            "progress": 5,
            "current_step": "Connecting to source server",
            "message": "Starting server-to-server migration...",
            "logs": [],
            "results": [],
            "warnings": [],
            "created_at": time.time(),
        }

    def _worker():
        local_staging = tempfile.mkdtemp(prefix="lite_mig_local_")
        remote_staging = f"/tmp/lite_cpanel_mig_{job_id}"
        try:
            _append_log(f"Connecting to {params['ssh_user']}@{params['host']}:{params['port']}...", job_id=job_id)
            with _SSHContext(params, reset_host_key=reset_host_key) as ctx:
                _update_job(job_id, progress=10, current_step="Exporting metadata & databases on source server")
                _append_log("Running exporter on source server...", job_id=job_id)
                exp_res = ctx.run_remote_python(
                    _REMOTE_EXPORT_SCRIPT,
                    args_dict={
                        "staging_dir": remote_staging,
                        "domains": domains,
                        "databases": databases,
                        "mongodb": mongo_dbs,
                        "options": options,
                    },
                    timeout=3600,
                )
                if exp_res.returncode != 0 or "EXPORT_OK" not in exp_res.stdout:
                    err_txt = (exp_res.stderr or exp_res.stdout or "Remote export failed").strip()
                    raise RuntimeError(f"Source export failed: {err_txt}")

                _update_job(job_id, progress=20, current_step="Downloading metadata & database dumps")
                _append_log("Pulling exported metadata and database dumps via SSH...", job_id=job_id)
                ctx.pull_tar_stream(remote_staging, local_staging, timeout=3600)

                with open(os.path.join(local_staging, "manifest.json"), "r", encoding="utf-8") as f:
                    manifest = json.load(f)

                results, warnings = _apply_staging_to_local(
                    local_staging,
                    manifest,
                    options,
                    ssh_ctx=ctx,
                    job_id=job_id,
                    progress_base=25,
                    progress_span=70,
                )

                _append_log("Cleaning up temporary staging directory on source server...", job_id=job_id)
                ctx.run_ssh(f"rm -rf {shlex.quote(remote_staging)}", timeout=60)

                has_fail = any(r.get("status") == "failed" for r in results)
                summary = f"Migration finished: {len(results)} item(s) processed, {len(warnings)} warning(s)."
                _append_log(summary, job_id=job_id)
                _update_job(
                    job_id,
                    status="completed",
                    progress=100,
                    current_step="Completed",
                    message=summary + (" Review failed items in summary." if has_fail else ""),
                    results=results,
                    warnings=warnings,
                )
        except Exception as exc:
            err_msg = f"Migration failed: {exc}"
            _append_log(err_msg, job_id=job_id)
            _update_job(job_id, status="failed", progress=100, current_step="Failed", message=err_msg)
        finally:
            shutil.rmtree(local_staging, ignore_errors=True)

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, "Migration started."


def list_migration_bundles():
    _ensure_migration_dirs()
    bundles = []
    for fn in sorted(os.listdir(MIGRATION_BUNDLES_DIR), reverse=True):
        if not _SAFE_BUNDLE_RE.match(fn):
            continue
        fp = os.path.join(MIGRATION_BUNDLES_DIR, fn)
        if not os.path.isfile(fp):
            continue
        st = os.stat(fp)
        bundles.append({
            "filename": fn,
            "size_mb": round(st.st_size / (1024 * 1024), 2),
            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
        })
    return bundles


def resolve_bundle_path(filename):
    _ensure_migration_dirs()
    raw = (filename or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw or not _SAFE_BUNDLE_RE.match(raw):
        return None
    full = os.path.abspath(os.path.join(MIGRATION_BUNDLES_DIR, raw))
    if os.path.commonpath([os.path.abspath(MIGRATION_BUNDLES_DIR), full]) != os.path.abspath(MIGRATION_BUNDLES_DIR):
        return None
    return full


def delete_migration_bundle(filename):
    path = resolve_bundle_path(filename)
    if not path or not os.path.isfile(path):
        return False, "Migration bundle not found."
    try:
        os.remove(path)
        return True, f"Deleted bundle '{os.path.basename(path)}'."
    except OSError as exc:
        return False, f"Failed to delete bundle: {exc}"


def inspect_bundle_manifest(bundle_path):
    if not bundle_path or not os.path.isfile(bundle_path):
        return False, None, "Bundle file not found."
    try:
        with tarfile.open(bundle_path, "r:*") as tf:
            member = next((m for m in tf.getmembers() if m.name.lstrip("./") == "manifest.json"), None)
            if not member:
                return False, None, "Invalid migration archive: manifest.json missing."
            manifest = json.load(tf.extractfile(member))
        local_inv = get_local_inventory()
        return True, {
            "source_hostname": manifest.get("source_hostname", ""),
            "source_ip": manifest.get("source_ip", ""),
            "exported_at": manifest.get("exported_at", ""),
            "domains": [d.get("domain") for d in manifest.get("domains") or []],
            "databases": [d.get("db") for d in (manifest.get("mysql") or {}).get("dumps") or []],
            "mongodb": [d.get("db") for d in (manifest.get("mongodb") or {}).get("dumps") or []],
            "ftp_count": len(manifest.get("ftp_entries") or []),
            "cron_count": len(manifest.get("cron_jobs") or []),
            "cicd_count": len(manifest.get("cicd_repos") or []),
            "local_ip": local_inv["ip"],
        }, "Bundle inspected."
    except Exception as exc:
        return False, None, f"Unable to inspect bundle: {exc}"


def start_bundle_export_job(selection, options):
    _ensure_migration_dirs()
    _prune_old_jobs()
    domains = [d for d in (selection.get("domains") or []) if _is_valid_domain(d)]
    databases = [db for db in (selection.get("databases") or []) if _DB_NAME_RE.match(db)]
    mongo_dbs = [m for m in (selection.get("mongodb") or []) if _DB_NAME_RE.match(m)]
    if not domains and not databases and not mongo_dbs:
        return False, None, "Select at least one domain or database to export."

    job_id = uuid.uuid4().hex[:12]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    bundle_name = f"lite-cpanel-migration-{ts}.tar.gz"
    bundle_path = os.path.join(MIGRATION_BUNDLES_DIR, bundle_name)

    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "type": "bundle_export",
            "status": "running",
            "progress": 5,
            "current_step": "Preparing export",
            "message": f"Building migration bundle {bundle_name}...",
            "logs": [],
            "results": [],
            "warnings": [],
            "bundle_filename": bundle_name,
            "created_at": time.time(),
        }

    def _worker():
        staging_dir = tempfile.mkdtemp(prefix="lite_mig_exp_")
        try:
            _append_log(f"Starting migration bundle export: {bundle_name}", job_id=job_id)
            args = {
                "staging_dir": staging_dir,
                "domains": domains,
                "databases": databases,
                "mongodb": mongo_dbs,
                "options": dict(options or {}),
            }
            ns = {"_MIG_ARGS": args}
            exec(compile(_REMOTE_EXPORT_SCRIPT, "<local_exporter>", "exec"), ns)

            with open(os.path.join(staging_dir, "manifest.json"), "r", encoding="utf-8") as f:
                manifest = json.load(f)

            if options.get("transfer_files", True) and domains:
                www_dir = os.path.join(staging_dir, "var_www")
                os.makedirs(www_dir, exist_ok=True)
                for dom in domains:
                    src_w = f"/var/www/{dom}"
                    if os.path.isdir(src_w):
                        _append_log(f"Archiving /var/www/{dom}...", job_id=job_id)
                        ignore = shutil.ignore_patterns("node_modules", ".next/cache") if options.get("exclude_node_modules") else None
                        shutil.copytree(src_w, os.path.join(www_dir, dom), symlinks=True, ignore=ignore, dirs_exist_ok=True)

            _update_job(job_id, progress=75, current_step="Compressing archive")
            _append_log(f"Compressing bundle to {bundle_path}...", job_id=job_id)
            with tarfile.open(bundle_path, "w:gz") as tf:
                tf.add(staging_dir, arcname=".")
            os.chmod(bundle_path, 0o600)
            size_mb = round(os.path.getsize(bundle_path) / (1024 * 1024), 2)
            msg = f"Export complete: {bundle_name} ({size_mb} MB)."
            _append_log(msg, job_id=job_id)
            _update_job(
                job_id,
                status="completed",
                progress=100,
                current_step="Completed",
                message=msg,
                warnings=manifest.get("warnings", []),
            )
        except Exception as exc:
            if os.path.exists(bundle_path):
                os.remove(bundle_path)
            err_msg = f"Bundle export failed: {exc}"
            _append_log(err_msg, job_id=job_id)
            _update_job(job_id, status="failed", progress=100, current_step="Failed", message=err_msg)
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, "Bundle export started."


def start_bundle_import_job(bundle_path, options, cleanup_source=False):
    if not bundle_path or not os.path.isfile(bundle_path):
        return False, None, "Migration bundle file not found."

    _prune_old_jobs()
    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "type": "bundle_import",
            "status": "running",
            "progress": 5,
            "current_step": "Extracting migration archive",
            "message": "Extracting migration bundle...",
            "logs": [],
            "results": [],
            "warnings": [],
            "created_at": time.time(),
        }

    def _worker():
        staging_dir = tempfile.mkdtemp(prefix="lite_mig_imp_")
        try:
            _append_log(f"Extracting migration bundle {os.path.basename(bundle_path)}...", job_id=job_id)
            _safe_extract_tar(bundle_path, staging_dir, preserve_symlinks=True)
            manifest_path = os.path.join(staging_dir, "manifest.json")
            if not os.path.isfile(manifest_path):
                raise ValueError("Invalid migration archive: manifest.json missing.")
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)

            results, warnings = _apply_staging_to_local(
                staging_dir,
                manifest,
                options,
                ssh_ctx=None,
                job_id=job_id,
                progress_base=20,
                progress_span=76,
            )
            summary = f"Bundle import complete: {len(results)} item(s) processed, {len(warnings)} warning(s)."
            _append_log(summary, job_id=job_id)
            _update_job(
                job_id,
                status="completed",
                progress=100,
                current_step="Completed",
                message=summary,
                results=results,
                warnings=warnings,
            )
        except Exception as exc:
            err_msg = f"Bundle import failed: {exc}"
            _append_log(err_msg, job_id=job_id)
            _update_job(job_id, status="failed", progress=100, current_step="Failed", message=err_msg)
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)
            if cleanup_source and os.path.isfile(bundle_path):
                try:
                    os.remove(bundle_path)
                except OSError:
                    pass

    threading.Thread(target=_worker, daemon=True).start()
    return True, job_id, "Bundle import started."
