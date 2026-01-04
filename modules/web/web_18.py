import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file, run_command


def _check_webdav_module(client):
    _, err, _ = run_command(client, "nginx -V")
    return "--with-http_dav_module" in err


def _check_webdav_config(content):
    return bool(re.search(r"dav_methods", content, re.IGNORECASE))


def check(client, target_info):
    code = "WEB-18"
    item_name = "WebDAV 비활성화"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    if _check_webdav_module(client):
        for path in iter_nginx_config_files(client):
            content = read_remote_file(client, path)
            if content and _check_webdav_config(content):
                details.append(f"WebDAV 활성화 설정 발견 ({path})")
                break

    return severity, code, item_name, details
