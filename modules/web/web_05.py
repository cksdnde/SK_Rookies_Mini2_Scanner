import re

from .__web_common import find_web_roots, iter_nginx_config_files, process_running, read_remote_file, walk_remote


def _config_has_cgi(content):
    patterns = [
        r"fastcgi_pass",
        r"location\s+~.*\.(cgi|pl|py|sh)",
    ]
    for pattern in patterns:
        if re.search(pattern, content, re.IGNORECASE):
            return True
    return False


def _scan_cgi_files(client, web_roots):
    cgi_exts = (".cgi", ".pl", ".py", ".sh")
    for root in web_roots:
        for path, _, is_dir, _ in walk_remote(client, root, max_depth=3):
            if is_dir:
                continue
            if path.lower().endswith(cgi_exts):
                return path
    return None


def check(client, target_info):
    code = "WEB-05"
    item_name = "CGI 실행 제한"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content and _config_has_cgi(content):
            details.append(f"CGI 관련 설정 발견 ({path})")
            return severity, code, item_name, details

    found_file = _scan_cgi_files(client, find_web_roots(client))
    if found_file:
        details.append(f"CGI 파일 발견 ({found_file})")

    return severity, code, item_name, details
