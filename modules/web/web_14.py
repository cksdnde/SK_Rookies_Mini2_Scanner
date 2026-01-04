import re
import stat

from .__web_common import find_web_roots, iter_nginx_config_files, process_running, read_remote_file, walk_remote


def _has_access_control(content):
    patterns = [
        r"allow\s+",
        r"deny\s+",
        r"auth_basic\s+",
    ]
    for pattern in patterns:
        if re.search(pattern, content, re.IGNORECASE):
            return True
    return False


def _has_permission_issue(client, directory):
    for path, entry, is_dir, _ in walk_remote(client, directory, max_depth=2):
        if is_dir:
            continue
        if entry.st_mode & stat.S_IWOTH:
            return path
    return None


def check(client, target_info):
    code = "WEB-14"
    item_name = "파일 접근 통제"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    has_access_control = False
    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content and _has_access_control(content):
            has_access_control = True
            break

    if not has_access_control:
        details.append("접근 통제 설정 미흡")
        return severity, code, item_name, details

    for web_root in find_web_roots(client):
        issue_path = _has_permission_issue(client, web_root)
        if issue_path:
            details.append(f"웹 루트에 world-writable 파일 존재 ({issue_path})")
            break

    return severity, code, item_name, details
