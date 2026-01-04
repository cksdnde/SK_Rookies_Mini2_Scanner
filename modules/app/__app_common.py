import posixpath
import stat


DEFAULT_EXCLUDE_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", "dist", "build", ".idea", ".vscode",
}


def resolve_app_path(target_info):
    for key in ("app_path", "source_path", "webapp_path", "app_root", "path"):
        value = target_info.get(key)
        if value:
            return value
    return None


def require_app_path(client, target_info):
    app_path = resolve_app_path(target_info)
    if not app_path:
        raise ValueError("app_path not provided in serverList.xml")
    if not (is_file(client, app_path) or is_dir(client, app_path)):
        raise ValueError(f"app_path not found or inaccessible: {app_path}")
    return app_path


def _sftp_stat(client, path, follow_symlinks=True):
    try:
        sftp = client.open_sftp()
        try:
            if follow_symlinks:
                st = sftp.stat(path)
            else:
                st = sftp.lstat(path)
        finally:
            sftp.close()
        return st
    except Exception:
        return None


def path_exists(client, path):
    return _sftp_stat(client, path) is not None


def is_file(client, path):
    st = _sftp_stat(client, path)
    return bool(st and stat.S_ISREG(st.st_mode))


def is_dir(client, path):
    st = _sftp_stat(client, path)
    return bool(st and stat.S_ISDIR(st.st_mode))


def read_remote_file(client, path, max_bytes=1024 * 1024):
    try:
        sftp = client.open_sftp()
        try:
            fh = sftp.file(path, "r")
            try:
                data = fh.read(max_bytes + 1)
            finally:
                fh.close()
        finally:
            sftp.close()
        if data is None:
            return ""
        if len(data) > max_bytes:
            data = data[:max_bytes]
        return data.decode("utf-8", "ignore")
    except Exception:
        return None


def walk_remote(client, root, max_depth=12, exclude_dirs=None, max_entries=20000):
    exclude_dirs = set(exclude_dirs or [])
    sftp = None
    count = 0
    try:
        sftp = client.open_sftp()
        stack = [(root, 0)]
        while stack:
            current, depth = stack.pop()
            try:
                entries = sftp.listdir_attr(current)
            except Exception:
                continue
            for entry in entries:
                name = entry.filename
                full = posixpath.join(current, name)
                is_dir_flag = stat.S_ISDIR(entry.st_mode)
                count += 1
                if count > max_entries:
                    return
                yield full, entry, is_dir_flag
                if is_dir_flag and depth < max_depth and name not in exclude_dirs:
                    stack.append((full, depth + 1))
    finally:
        if sftp:
            try:
                sftp.close()
            except Exception:
                pass


def list_source_files(client, base_path, extensions, max_depth=12, max_files=5000, exclude_dirs=None):
    if is_file(client, base_path):
        ext = posixpath.splitext(base_path)[1].lower()
        return [base_path] if ext in extensions else []
    if not is_dir(client, base_path):
        return []

    results = []
    for path, _entry, is_dir_flag in walk_remote(
        client, base_path, max_depth=max_depth, exclude_dirs=exclude_dirs or DEFAULT_EXCLUDE_DIRS
    ):
        if is_dir_flag:
            continue
        ext = posixpath.splitext(path)[1].lower()
        if ext in extensions:
            results.append(path)
            if len(results) >= max_files:
                break
    return results


def find_files_by_extensions(client, base_path, extensions, max_depth=12, max_files=5000, exclude_dirs=None):
    if not is_dir(client, base_path):
        return []

    results = []
    for path, _entry, is_dir_flag in walk_remote(
        client, base_path, max_depth=max_depth, exclude_dirs=exclude_dirs or DEFAULT_EXCLUDE_DIRS
    ):
        if is_dir_flag:
            continue
        ext = posixpath.splitext(path)[1].lower()
        if ext in extensions:
            results.append(path)
            if len(results) >= max_files:
                break
    return results
