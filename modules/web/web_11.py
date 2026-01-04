import re
import stat

from .__web_common import get_stat, iter_nginx_config_files, process_running, read_remote_file


DANGEROUS_PREFIXES = [
    "/root", "/home", "/etc", "/var", "/usr", "/bin", "/sbin",
    "/tmp", "/dev", "/proc", "/sys",
]


SAFE_PREFIXES = {"/var/www", "/var/www/html"}


def _extract_web_paths(content):
    paths = []
    root_paths = re.findall(r"root\s+([^;]+);", content, re.IGNORECASE)
    paths.extend([p.strip().strip("\"").strip("'") for p in root_paths])
    alias_paths = re.findall(r"alias\s+([^;]+);", content, re.IGNORECASE)
    paths.extend([p.strip().strip("\"").strip("'") for p in alias_paths])
    return paths


def _is_dangerous_path(path):
    for danger in DANGEROUS_PREFIXES:
        if path.startswith(danger) and path not in SAFE_PREFIXES:
            return True
    return False


def _has_permission_issue(client, path):
    st = get_stat(client, path)
    if not st:
        return False
    mode = st.st_mode & 0o777
    if mode in (0o777, 0o776, 0o666, 0o667):
        return True
    if st.st_mode & stat.S_IWOTH:
        return True
    return False


def check(client, target_info):
    code = "WEB-11"
    item_name = "웹 서비스 경로 설정"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    all_paths = set()
    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content:
            all_paths.update(_extract_web_paths(content))

    for path in all_paths:
        if _is_dangerous_path(path):
            details.append(f"위험한 경로 설정 발견 ({path})")
            break
        if _has_permission_issue(client, path):
            details.append(f"웹 경로 권한 과도 ({path})")
            break

    return severity, code, item_name, details
