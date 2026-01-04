import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file


def _check_parent_path_restriction(content):
    blocking_patterns = [
        r"location\s+~\s+\\\.\\\.",
        r"if.*\$uri.*\.\.",
        r"deny.*\.\.",
    ]

    for pattern in blocking_patterns:
        if re.search(pattern, content, re.IGNORECASE):
            return True

    alias_blocks = re.findall(r"location\s+([^\{]+)\s*\{[^\}]*alias\s+([^;]+);", content, re.DOTALL)
    for location, alias in alias_blocks:
        location = location.strip()
        alias = alias.strip().strip("\"").strip("'")
        if location.endswith("/") and not alias.endswith("/"):
            return False
        if not location.endswith("/") and alias.endswith("/"):
            return False

    return True


def check(client, target_info):
    code = "WEB-06"
    item_name = "상위 디렉터리 접근 제한"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content is None:
            continue
        if not _check_parent_path_restriction(content):
            details.append(f"상위 경로 접근 제한 설정 미흡 ({path})")
            break

    return severity, code, item_name, details
