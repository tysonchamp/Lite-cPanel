import os
import shutil
import subprocess

ROOT_DIR = '/'
FORBIDDEN = ['/proc', '/sys', '/dev', '/run', '/boot']


def _is_within(path, base):
    """Return True if path equals or resides inside base."""
    try:
        return os.path.commonpath([path, base]) == base
    except ValueError:
        return False


def _validate_entry_name(name):
    """Validate a single filename or folder name (no slashes, control chars, or dot-links)."""
    if not name or not isinstance(name, str):
        return False
    if '/' in name or '\\' in name or '\x00' in name:
        return False
    if name in ('.', '..'):
        return False
    return True


def _safe_path(path):
    """Resolve and validate path against ROOT_DIR and FORBIDDEN system directories."""
    if not path or not isinstance(path, str) or '\x00' in path:
        return None
    resolved = os.path.realpath(os.path.abspath(path))
    if not _is_within(resolved, ROOT_DIR):
        return None
    for f in FORBIDDEN:
        if _is_within(resolved, f):
            return None
    return resolved


def list_dir(path):
    safe = _safe_path(path)
    if not safe or not os.path.isdir(safe):
        return None, "Invalid or inaccessible path."
    try:
        entries = []
        for name in sorted(os.listdir(safe)):
            full = os.path.join(safe, name)
            try:
                stat = os.lstat(full)
                is_link = os.path.islink(full)
                is_dir = os.path.isdir(full) and not is_link
                entries.append({
                    'name': name,
                    'path': full,
                    'is_dir': is_dir,
                    'is_link': is_link,
                    'size': stat.st_size if not is_dir else None,
                    'mtime': stat.st_mtime,
                    'perms': oct(stat.st_mode)[-3:],
                })
            except Exception:
                continue
        parent = safe if safe == ROOT_DIR else os.path.dirname(safe)
        return {'path': safe, 'entries': entries, 'parent': parent}, None
    except PermissionError:
        return None, "Permission denied."


def list_subdirs(path):
    """List subdirectories inside a validated directory for the Copy/Move destination browser."""
    safe = _safe_path(path)
    if not safe or not os.path.isdir(safe):
        return None, "Invalid or inaccessible path."
    try:
        dirs = []
        for name in sorted(os.listdir(safe)):
            full = os.path.join(safe, name)
            if os.path.isdir(full) and not os.path.islink(full):
                if _safe_path(full):
                    dirs.append({'name': name, 'path': full})
        parent = safe if safe == ROOT_DIR else os.path.dirname(safe)
        return {
            'current_path': safe,
            'parent_path': parent,
            'root_path': ROOT_DIR,
            'dirs': dirs,
        }, None
    except PermissionError:
        return None, "Permission denied."


_TEXT_CONTROL_BYTES = frozenset({7, 8, 9, 10, 12, 13, 27})


def _decode_text_if_non_binary(raw):
    """Return decoded text if `raw` bytes look like text, or None if binary."""
    if not raw:
        return ""
    if b'\x00' in raw:
        return None

    try:
        text = raw.decode('utf-8')
        ctrl_count = sum(1 for ch in text if ord(ch) < 32 and ord(ch) not in _TEXT_CONTROL_BYTES)
        if ctrl_count > max(2, int(len(text) * 0.01)):
            return None
        return text
    except UnicodeDecodeError:
        sample = raw[:8192]
        ctrl_count = sum(1 for b in sample if b < 32 and b not in _TEXT_CONTROL_BYTES)
        high_count = sum(1 for b in sample if b >= 128)
        if ctrl_count > max(2, int(len(sample) * 0.02)) or high_count > int(len(sample) * 0.30):
            return None
        return raw.decode('utf-8', errors='replace')


def read_file(path):
    """Read a text/config file for editing using content-based binary detection."""
    safe = _safe_path(path)
    if not safe or not os.path.isfile(safe):
        return None, "File not found."
    if os.path.getsize(safe) > 2 * 1024 * 1024:
        return None, "File too large to edit (>2MB)."
    try:
        with open(safe, 'rb') as f:
            raw = f.read()
    except PermissionError:
        return None, "Permission denied."
    except Exception as e:
        return None, str(e)

    text = _decode_text_if_non_binary(raw)
    if text is None:
        return None, "Binary file — cannot edit."
    return text, None

def write_file(path, content):
    safe = _safe_path(path)
    if not safe:
        return False, "Invalid path."
    try:
        with open(safe, 'w') as f:
            f.write(content)
        return True, "File saved."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)

def create_folder(parent, name):
    safe_parent = _safe_path(parent)
    if not safe_parent:
        return False, "Invalid path."
    name = os.path.basename(name)
    target = os.path.join(safe_parent, name)
    try:
        os.makedirs(target, exist_ok=True)
        return True, "Folder created."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)

def rename_entry(path, new_name):
    safe = _safe_path(path)
    if not safe:
        return False, "Invalid path."
    new_name = os.path.basename(new_name)
    dest = os.path.join(os.path.dirname(safe), new_name)
    try:
        os.rename(safe, dest)
        return True, "Renamed successfully."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)

def delete_entry(path):
    safe = _safe_path(path)
    if not safe or safe == '/':
        return False, "Invalid path."
    try:
        if os.path.islink(path):
            os.unlink(path)
        elif os.path.isdir(safe):
            shutil.rmtree(safe)
        else:
            os.remove(safe)
        return True, "Deleted successfully."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)

def delete_entries(parent, names):
    """Bulk-delete selected files/folders inside parent directory."""
    safe_parent = _safe_path(parent)
    if not safe_parent or not os.path.isdir(safe_parent):
        return False, "Invalid path."

    if not names:
        return False, "No files or folders selected."

    deleted_count = 0
    errors = []

    for name in names:
        clean_name = os.path.basename(name or '')
        if not clean_name or clean_name in ('.', '..'):
            errors.append(f"Invalid item: {name}")
            continue

        full = os.path.join(safe_parent, clean_name)
        if os.path.islink(full):
            try:
                os.unlink(full)
                deleted_count += 1
            except Exception as e:
                errors.append(f"{clean_name}: {e}")
            continue

        if not os.path.exists(full):
            errors.append(f"Not found: {clean_name}")
            continue

        ok, msg = delete_entry(full)
        if ok:
            deleted_count += 1
        else:
            errors.append(f"{clean_name}: {msg}")

    if errors:
        prefix = f"Deleted {deleted_count} item(s), {len(errors)} failed" if deleted_count else "Bulk delete failed"
        return False, f"{prefix}: {'; '.join(errors[:3])}"
    return True, f"Deleted {deleted_count} item(s) successfully."

def save_upload(parent, file_storage):
    safe_parent = _safe_path(parent)
    if not safe_parent:
        return False, "Invalid path."
    filename = os.path.basename(file_storage.filename)
    if not filename:
        return False, "Invalid filename."
    dest = os.path.join(safe_parent, filename)
    try:
        file_storage.save(dest)
        return True, f"'{filename}' uploaded."
    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, str(e)

def _resolve_source_entries(source_dir, names):
    """Validate source_dir and each requested entry name inside it."""
    safe_src_dir = _safe_path(source_dir)
    if not safe_src_dir or not os.path.isdir(safe_src_dir):
        return None, None, "Invalid source directory."

    if not names:
        return None, None, "No files or folders selected."

    resolved = []
    for name in names:
        if not _validate_entry_name(name):
            return None, None, f"Invalid item name: {name}"
        raw_item = os.path.join(safe_src_dir, name)
        if os.path.islink(raw_item):
            return None, None, f"Symlinks cannot be transferred: {name}"
        safe_item = _safe_path(raw_item)
        if not safe_item or safe_item == ROOT_DIR or not os.path.exists(safe_item):
            return None, None, f"Invalid or missing item: {name}"
        resolved.append((name, safe_item))
    return safe_src_dir, resolved, None


def _transfer_entries(source_dir, names, dest_dir, mode, overwrite=False):
    """Shared implementation for copy_entries and move_entries."""
    safe_src_dir, items, err = _resolve_source_entries(source_dir, names)
    if err:
        return False, err

    safe_dest_dir = _safe_path(dest_dir)
    if not safe_dest_dir or not os.path.isdir(safe_dest_dir):
        return False, "Invalid or inaccessible destination directory."

    if os.path.abspath(safe_src_dir) == os.path.abspath(safe_dest_dir):
        return False, "Source and destination folders are the same."

    # Pre-validate every item before mutating the filesystem so partial states are minimized
    planned = []
    for name, src in items:
        dst = os.path.abspath(os.path.join(safe_dest_dir, name))
        if not _safe_path(dst):
            return False, f"Destination path not allowed for '{name}'."
        if os.path.isdir(src) and _is_within(dst, src):
            return False, f"Cannot {mode} '{name}' into itself or its subdirectory."
        if os.path.lexists(dst) and not overwrite:
            return False, f"'{name}' already exists in destination. Enable overwrite to replace it."
        planned.append((name, src, dst))

    completed = 0
    for name, src, dst in planned:
        try:
            if os.path.lexists(dst):
                if os.path.isdir(dst) and not os.path.islink(dst):
                    shutil.rmtree(dst)
                else:
                    os.remove(dst)

            if mode == 'copy':
                if os.path.isdir(src):
                    shutil.copytree(src, dst, symlinks=False)
                else:
                    shutil.copy2(src, dst)
            else:
                shutil.move(src, dst)
            completed += 1
        except PermissionError:
            return False, f"Permission denied while attempting to {mode} '{name}'."
        except Exception as e:
            return False, f"Failed to {mode} '{name}': {str(e)}"

    verb = "Copied" if mode == 'copy' else "Moved"
    label = "item" if completed == 1 else "items"
    return True, f"{verb} {completed} {label} to {safe_dest_dir}."


def copy_entries(source_dir, names, dest_dir, overwrite=False):
    """Copy selected files/folders from source_dir into dest_dir."""
    return _transfer_entries(source_dir, names, dest_dir, mode='copy', overwrite=overwrite)


def move_entries(source_dir, names, dest_dir, overwrite=False):
    """Move selected files/folders from source_dir into dest_dir."""
    return _transfer_entries(source_dir, names, dest_dir, mode='move', overwrite=overwrite)


def compress_entries(parent, names, archive_name, fmt):
    """Compress selected files/folders into an archive inside parent dir."""
    safe_parent = _safe_path(parent)
    if not safe_parent or not os.path.isdir(safe_parent):
        return False, "Invalid path."

    if not names:
        return False, "No files or folders selected."

    archive_name = os.path.basename(archive_name)
    if not archive_name:
        return False, "Invalid archive name."

    # Validate all targets
    targets = []
    for name in names:
        full = os.path.join(safe_parent, os.path.basename(name))
        safe = _safe_path(full)
        if not safe or not os.path.exists(safe):
            return False, f"Invalid or missing: {name}"
        t_name = os.path.basename(safe)
        targets.append(f"./{t_name}" if t_name.startswith('-') else t_name)

    dest = os.path.join(safe_parent, archive_name)

    try:
        if fmt == 'zip':
            if not archive_name.endswith('.zip'):
                dest += '.zip'
            if shutil.which('zip'):
                cmd = ['zip', '-r', dest] + targets
            else:
                # Fallback to Python's zipfile when the 'zip' CLI utility is not installed
                import zipfile
                with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as zf:
                    for t in targets:
                        rel_root = t[2:] if t.startswith('./') else t
                        src = os.path.join(safe_parent, rel_root)
                        if os.path.isdir(src):
                            for root, dirs, files in os.walk(src):
                                if not files and not dirs:
                                    arc_dir = os.path.relpath(root, safe_parent) + '/'
                                    zf.write(root, arc_dir)
                                for f in files:
                                    full_f = os.path.join(root, f)
                                    zf.write(full_f, os.path.relpath(full_f, safe_parent))
                        else:
                            zf.write(src, os.path.relpath(src, safe_parent))
                return True, f"Archive created: {os.path.basename(dest)}"
        elif fmt == 'tar.gz':
            if not archive_name.endswith('.tar.gz'):
                dest += '.tar.gz'
            cmd = ['tar', '-czf', dest] + targets
        elif fmt == 'tar.bz2':
            if not archive_name.endswith('.tar.bz2'):
                dest += '.tar.bz2'
            cmd = ['tar', '-cjf', dest] + targets
        elif fmt == 'tar.xz':
            if not archive_name.endswith('.tar.xz'):
                dest += '.tar.xz'
            cmd = ['tar', '-cJf', dest] + targets
        else:
            return False, "Unsupported format."

        res = subprocess.run(cmd, capture_output=True, text=True, cwd=safe_parent)
        if res.returncode != 0:
            return False, res.stderr.strip() or "Compression failed."
        return True, f"Archive created: {os.path.basename(dest)}"
    except Exception as e:
        return False, str(e)


def decompress_entry(path, dest_dir=None):
    """Extract an archive into dest_dir (defaults to same directory)."""
    safe = _safe_path(path)
    if not safe or not os.path.isfile(safe):
        return False, "File not found."

    extract_to = _safe_path(dest_dir) if dest_dir else os.path.dirname(safe)
    if not extract_to:
        return False, "Invalid destination."

    name = safe.lower()
    try:
        if name.endswith('.zip'):
            cmd = ['unzip', '-o', safe, '-d', extract_to]
        elif name.endswith('.tar.gz') or name.endswith('.tgz'):
            cmd = ['tar', '-xzf', safe, '-C', extract_to]
        elif name.endswith('.tar.bz2'):
            cmd = ['tar', '-xjf', safe, '-C', extract_to]
        elif name.endswith('.tar.xz'):
            cmd = ['tar', '-xJf', safe, '-C', extract_to]
        elif name.endswith('.tar'):
            cmd = ['tar', '-xf', safe, '-C', extract_to]
        elif name.endswith('.gz'):
            cmd = ['gzip', '-dk', safe]
        elif name.endswith('.bz2'):
            cmd = ['bzip2', '-dk', safe]
        elif name.endswith('.xz'):
            cmd = ['xz', '-dk', safe]
        else:
            return False, "Unsupported archive format."

        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            return False, res.stderr.strip() or "Extraction failed."
        return True, "Extracted successfully."
    except Exception as e:
        return False, str(e)


ARCHIVE_EXTS = ('.zip', '.tar.gz', '.tgz', '.tar.bz2', '.tar.xz', '.tar', '.gz', '.bz2', '.xz')

def is_archive(name):
    n = name.lower()
    return any(n.endswith(ext) for ext in ARCHIVE_EXTS)
