import re

from .__web_common import iter_nginx_config_files, process_running, path_exists, read_remote_file


SYSTEM_PREFIXES = ("/etc", "/bin", "/sbin", "/root")


def _check_virtual_directories(content, client):
    aliases = []
    pattern = r"location\s+([^\{]+)\s*\{[^\}]*alias\s+([^;]+);"
    matches = re.findall(pattern, content, re.DOTALL)
    for location, alias_path in matches:
        location = location.strip()
        alias_path = alias_path.strip().strip("\"").strip("'")
        if not path_exists(client, alias_path):
            aliases.append((location, alias_path, "not_exist"))
        elif alias_path.startswith(SYSTEM_PREFIXES):
            aliases.append((location, alias_path, "system"))
    return aliases


def check(client, target_info):
    code = "WEB-17"
    item_name = "가상 디렉터리 삭제"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content:
            aliases = _check_virtual_directories(content, client)
            for location, alias_path, reason in aliases:
                details.append(f"가상 디렉터리 설정 문제 ({location} -> {alias_path}, {reason})")
            if details:
                break

    return severity, code, item_name, details
