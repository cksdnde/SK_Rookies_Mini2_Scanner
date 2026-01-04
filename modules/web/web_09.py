import re

from .__web_common import iter_nginx_config_files, process_running, read_remote_file, run_command


def _check_user_directive(content):
    pattern = r"^\s*user\s+(root|administrator|admin)\s*;"
    return bool(re.search(pattern, content, re.MULTILINE | re.IGNORECASE))


def _check_process_user(client):
    out, _, _ = run_command(client, "ps -eo user,args")
    for line in out.splitlines():
        if "nginx: worker" in line:
            user = line.split(None, 1)[0] if line.split() else ""
            if user.lower() in ("root", "administrator", "admin"):
                return True
    return False


def check(client, target_info):
    code = "WEB-09"
    item_name = "웹 서비스 프로세스 권한 제한"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content and _check_user_directive(content):
            details.append(f"user 디렉티브에 root 계정 사용 ({path})")
            return severity, code, item_name, details

    if _check_process_user(client):
        details.append("nginx worker가 root 권한으로 실행 중")

    return severity, code, item_name, details
