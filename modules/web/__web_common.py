import posixpath
import shlex
import stat

NGINX_CONFIG_PATHS = [
    "/etc/nginx/nginx.conf",
    "/usr/local/nginx/conf/nginx.conf",
    "/usr/local/etc/nginx/nginx.conf",
]

NGINX_SITES_PATHS = [
    "/etc/nginx/sites-enabled",
    "/etc/nginx/conf.d",
    "/usr/local/nginx/conf/sites-enabled",
]

WEB_ROOT_PATHS = [
    "/var/www/html",
    "/usr/share/nginx/html",
    "/var/www",
    "/usr/local/nginx/html",
]

LOG_DIRECTORY_PATHS = [
    "/var/log/nginx",
    "/usr/local/nginx/logs",
    "/var/log/nginx-access",
    "/var/log/nginx-error",
]


def run_command(client, command, timeout=10):
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", "ignore")
        err = stderr.read().decode("utf-8", "ignore")
        exit_status = stdout.channel.recv_exit_status()
        return out, err, exit_status
    except Exception:
        return "", "", 1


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


def get_stat(client, path, follow_symlinks=True):
    return _sftp_stat(client, path, follow_symlinks)


def path_exists(client, path):
    return _sftp_stat(client, path) is not None


def is_file(client, path):
    st = _sftp_stat(client, path)
    return bool(st and stat.S_ISREG(st.st_mode))


def is_dir(client, path):
    st = _sftp_stat(client, path)
    return bool(st and stat.S_ISDIR(st.st_mode))


def is_symlink(client, path):
    st = _sftp_stat(client, path, follow_symlinks=False)
    return bool(st and stat.S_ISLNK(st.st_mode))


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


def list_dir(client, path):
    try:
        sftp = client.open_sftp()
        try:
            return sftp.listdir(path)
        finally:
            sftp.close()
    except Exception:
        return []


def iter_nginx_config_files(client):
    files = []
    for path in NGINX_CONFIG_PATHS:
        if is_file(client, path):
            files.append(path)
    sites_path = find_nginx_sites(client)
    if sites_path and is_dir(client, sites_path):
        for name in list_dir(client, sites_path):
            full = posixpath.join(sites_path, name)
            if is_file(client, full):
                files.append(full)
    return files


def find_nginx_config(client):
    for path in NGINX_CONFIG_PATHS:
        if is_file(client, path):
            return path
    return None


def find_nginx_sites(client):
    for path in NGINX_SITES_PATHS:
        if is_dir(client, path):
            return path
    return None


def find_web_roots(client):
    roots = []
    for path in WEB_ROOT_PATHS:
        if is_dir(client, path):
            roots.append(path)
    return roots


def walk_remote(client, root, max_depth=3):
    sftp = None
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
                is_link_flag = stat.S_ISLNK(entry.st_mode)
                yield full, entry, is_dir_flag, is_link_flag
                if is_dir_flag and depth < max_depth:
                    stack.append((full, depth + 1))
    finally:
        if sftp:
            try:
                sftp.close()
            except Exception:
                pass


def process_running(client, process_name):
    cmd = "pgrep -x " + shlex.quote(process_name)
    out, _, status = run_command(client, cmd)
    if status == 0 and out.strip():
        return True
    out, _, _ = run_command(client, "ps -eo comm | grep -w " + shlex.quote(process_name))
    return bool(out.strip())
