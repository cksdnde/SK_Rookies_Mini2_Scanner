import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file


def _check_error_page_config(content):
    pattern = r"error_page\s+([0-9\s]+)\s+([^;]+);"
    matches = re.findall(pattern, content, re.IGNORECASE)
    configured_codes = []
    for codes, _page in matches:
        configured_codes.extend(codes.strip().split())
    return configured_codes


def check(client, target_info):
    code = "WEB-22"
    item_name = "에러 페이지 관리"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    all_codes = set()
    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content:
            all_codes.update(_check_error_page_config(content))

    important_codes = {"400", "403", "404", "500", "502", "503"}
    if not (all_codes & important_codes):
        details.append("커스텀 에러 페이지 설정 미흡")

    return severity, code, item_name, details
