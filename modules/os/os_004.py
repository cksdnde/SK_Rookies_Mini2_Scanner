# 1.4 비밀번호 파일 보호
# /etc/shadow 파일 권한 및 소유자 점검

# modules/os/os_004.py
from .os_common import get_file_stat, safe_os_target

def check(target_info):
    code = "OS-004"
    item_name = "1.4 비밀번호 파일 보호"
    severity = "H"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    stat = get_file_stat(target_info, "/etc/shadow", use_sudo=True)
    
    if not stat:
        details.append("/etc/shadow 파일 정보 조회 실패")
        return severity, code, item_name, details
    
    if stat['owner'] != 'root':
        details.append(f"/etc/shadow 소유자 취약 (현재: {stat['owner']}, 권장: root)")
    
    if stat['perm'] not in ['400', '000']:
        details.append(f"/etc/shadow 권한 취약 (현재: {stat['perm']}, 권장: 400)")

    return severity, code, item_name, details