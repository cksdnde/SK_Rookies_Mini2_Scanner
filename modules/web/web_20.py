import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file, run_command


def _check_ssl_config(content):
    has_443 = bool(re.search(r"listen\s+.*443.*ssl", content, re.IGNORECASE))
    has_cert = bool(re.search(r"ssl_certificate\s+", content, re.IGNORECASE))
    return has_443 and has_cert


def _check_port_443(client):
    out, _, status = run_command(client, "ss -tlnp")
    if status != 0:
        out, _, _ = run_command(client, "netstat -tln")
    return ":443" in out


def check(client, target_info):
    code = "WEB-20"
    item_name = "SSL/TLS 활성화"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    has_ssl = False
    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content and _check_ssl_config(content):
            has_ssl = True
            break

    if has_ssl and not _check_port_443(client):
        has_ssl = False

    if not has_ssl:
        details.append("HTTPS(443) 설정 미흡")

    return severity, code, item_name, details
