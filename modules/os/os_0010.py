# 1.10 동일한 UID 금지
# 중복 UID 사용 여부

# modules/os/os_010.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-010"
    item_name = "1.10 동일한 UID 금지"
    severity = "M"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    passwd = read_file(target_info, "/etc/passwd", use_sudo=True)
    
    if not passwd:
        details.append("/etc/passwd 파일 조회 실패")
        return severity, code, item_name, details
    
    uid_map = {}
    
    for line in passwd.split('\n'):
        if not line or line.startswith('#'):
            continue
        
        parts = line.split(':')
        if len(parts) >= 3:
            user, uid = parts[0], parts[2]
            if uid in uid_map:
                details.append(f"중복 UID 발견 (UID={uid}: {uid_map[uid]}, {user})")
            else:
                uid_map[uid] = user

    return severity, code, item_name, details