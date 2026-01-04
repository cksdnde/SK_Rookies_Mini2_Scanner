# 1.5 root 이외의 UID가 '0' 금지
# root 외 UID 0 계정 존재 여부

# modules/os/os_005.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-005"
    item_name = "1.5 root 이외의 UID가 '0' 금지"
    severity = "H"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    passwd = read_file(target_info, "/etc/passwd", use_sudo=True)
    
    if not passwd:
        details.append("/etc/passwd 파일 조회 실패")
        return severity, code, item_name, details
    
    for line in passwd.split('\n'):
        if not line or line.startswith('#'):
            continue
        
        parts = line.split(':')
        if len(parts) >= 3:
            user, uid = parts[0], parts[2]
            if uid == '0' and user != 'root':
                details.append(f"root 외 UID 0 계정 존재 ({user})")

    return severity, code, item_name, details