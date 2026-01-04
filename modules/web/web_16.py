import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file, run_command


def _check_server_tokens(content):
    if re.search(r"server_tokens\s+off", content, re.IGNORECASE):
        return True
    if re.search(r"server_tokens\s+on", content, re.IGNORECASE):
        return False
    return None


def _test_server_header(client):
    out, _, _ = run_command(client, "curl -I -s http://localhost", timeout=5)
    for line in out.splitlines():
        if line.lower().startswith("server:"):
            return "/" in line
    return False


def check(client, target_info):
    code = "WEB-16"
    item_name = "웹 서비스 헤더 정보 노출 제한"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    has_config = False
    vulnerable = False

    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content:
            tokens_off = _check_server_tokens(content)
            if tokens_off is True:
                has_config = True
            elif tokens_off is False:
                vulnerable = True

    if not has_config or _test_server_header(client):
        vulnerable = True

    if vulnerable:
        details.append("Server 헤더 정보 노출 가능")

    return severity, code, item_name, details
