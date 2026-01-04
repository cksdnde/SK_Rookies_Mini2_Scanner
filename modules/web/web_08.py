import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file


def _parse_size_to_bytes(size_str):
    size_str = size_str.strip().lower()
    if size_str == "0":
        return 0
    units = {"k": 1024, "m": 1024 * 1024, "g": 1024 * 1024 * 1024}
    for unit, multiplier in units.items():
        if size_str.endswith(unit):
            try:
                num = float(size_str[:-1])
                return int(num * multiplier)
            except Exception:
                return None
    try:
        return int(size_str)
    except Exception:
        return None


def _check_upload_limit(content):
    pattern = r"client_max_body_size\s+([^;]+);"
    matches = re.findall(pattern, content, re.IGNORECASE)
    for size_str in matches:
        size_bytes = _parse_size_to_bytes(size_str)
        if size_bytes == 0 or (size_bytes and size_bytes > 10 * 1024 * 1024):
            return True
    return False


def check(client, target_info):
    code = "WEB-08"
    item_name = "파일 업로드/다운로드 용량 제한"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content and _check_upload_limit(content):
            details.append(f"client_max_body_size 과도/무제한 설정 ({path})")
            break

    return severity, code, item_name, details
