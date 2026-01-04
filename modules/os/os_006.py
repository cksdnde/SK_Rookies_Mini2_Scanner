# 1.6 사용자 계정 su 기능 제한
# su 명령어 사용 제한 (pam_wheel.so) 점검

# modules/os/os_006.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-006"
    item_name = "1.6 사용자 계정 su 기능 제한"
    severity = "H"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    pam_su = read_file(target_info, "/etc/pam.d/su", use_sudo=True)
    
    if not pam_su:
        details.append("/etc/pam.d/su 파일 조회 실패")
        return severity, code, item_name, details
    
    has_wheel = False
    for line in pam_su.split('\n'):
        line = line.strip()
        if line.startswith('#'):
            continue
        if 'pam_wheel.so' in line and 'use_uid' in line:
            has_wheel = True
            break
    
    if not has_wheel:
        details.append("su 명령어 사용 제한 미설정 (pam_wheel.so use_uid 미사용)")

    return severity, code, item_name, details