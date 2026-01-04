import re
import stat

from .__web_common import get_stat, iter_nginx_config_files, path_exists, process_running, read_remote_file


COMMON_UPLOAD_PATHS = [
    "/var/www/html/uploads",
    "/var/www/html/upload",
    "/var/www/uploads",
    "/usr/share/nginx/html/uploads",
]


def _extract_root_paths(content):
    pattern = r"root\s+([^;]+);"
    matches = re.findall(pattern, content, re.IGNORECASE)
    return [m.strip().strip("\"").strip("'") for m in matches]


def _check_upload_path_security(client, upload_dir, root_paths):
    for root_path in root_paths:
        if upload_dir.startswith(root_path):
            return False
    st = get_stat(client, upload_dir)
    if st and (st.st_mode & stat.S_IWOTH):
        return False
    return True


def check(client, target_info):
    code = "WEB-24"
    item_name = "업로드 경로 사용 및 권한 설정"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    root_paths = []
    for path in iter_nginx_config_files(client):
        content = read_remote_file(client, path)
        if content:
            root_paths.extend(_extract_root_paths(content))

    upload_dirs = [p for p in COMMON_UPLOAD_PATHS if path_exists(client, p)]
    for upload_dir in upload_dirs:
        if not _check_upload_path_security(client, upload_dir, root_paths):
            details.append(f"업로드 디렉터리 보안 미흡 ({upload_dir})")
            break

    return severity, code, item_name, details
