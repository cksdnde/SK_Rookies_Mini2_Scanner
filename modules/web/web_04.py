import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file


def check(client, target_info):
    code = "WEB-04"
    item_name = "디렉터리 리스팅 방지"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    pattern = re.compile(r"^\s*autoindex\s+on", re.MULTILINE | re.IGNORECASE)
    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content and pattern.search(content):
            details.append(f"autoindex on 설정 발견 ({path})")
            break

    return severity, code, item_name, details
