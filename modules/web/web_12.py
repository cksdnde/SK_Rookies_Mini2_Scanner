import re

from .__web_common import find_web_roots, iter_nginx_config_files, process_running, read_remote_file, walk_remote


def _check_symlink_restriction(content):
    if re.search(r"disable_symlinks\s+on", content, re.IGNORECASE):
        return True
    if re.search(r"disable_symlinks\s+off", content, re.IGNORECASE):
        return False
    return None


def _find_symlinks(client, directory):
    for path, _, is_dir, is_link in walk_remote(client, directory, max_depth=3):
        if is_link:
            return path
    return None


def check(client, target_info):
    code = "WEB-12"
    item_name = "웹 서비스 링크 사용 제한"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    has_restriction = False
    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content:
            restriction = _check_symlink_restriction(content)
            if restriction is True:
                has_restriction = True
            elif restriction is False:
                details.append(f"disable_symlinks off 설정 발견 ({path})")
                return severity, code, item_name, details

    if not has_restriction:
        for web_root in find_web_roots(client):
            link_path = _find_symlinks(client, web_root)
            if link_path:
                details.append(f"심볼릭 링크 발견 ({link_path})")
                break

    return severity, code, item_name, details
