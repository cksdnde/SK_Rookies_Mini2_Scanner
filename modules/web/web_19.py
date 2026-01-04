import re

from .__web_common import find_web_roots, iter_nginx_config_files, process_running, read_remote_file, walk_remote


def _check_ssi_config(content):
    return bool(re.search(r"ssi\s+on", content, re.IGNORECASE))


def _scan_ssi_files(client, directory):
    ssi_exts = (".shtml", ".shtm", ".stm")
    for path, _, is_dir, _ in walk_remote(client, directory, max_depth=2):
        if is_dir:
            continue
        if path.lower().endswith(ssi_exts):
            return path
    return None


def check(client, target_info):
    code = "WEB-19"
    item_name = "SSI 사용 제한"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content and _check_ssi_config(content):
            details.append(f"SSI 활성화 설정 발견 ({path})")
            return severity, code, item_name, details

    for web_root in find_web_roots(client):
        ssi_file = _scan_ssi_files(client, web_root)
        if ssi_file:
            details.append(f"SSI 파일 발견 ({ssi_file})")
            break

    return severity, code, item_name, details
