# 1.8 관리자 그룹에 최소한의 계정 포함
# wheel, sudo 등 관리자 그룹 멤버 과다 점검

# modules/os/os_008.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-008"
    item_name = "1.8 관리자 그룹에 최소한의 계정 포함"
    severity = "M"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    group_file = read_file(target_info, "/etc/group", use_sudo=True)
    
    if not group_file:
        details.append("/etc/group 파일 조회 실패")
        return severity, code, item_name, details
    
    admin_groups = ['root', 'wheel', 'adm', 'sudo']
    
    for line in group_file.split('\n'):
        if not line or line.startswith('#'):
            continue
        
        parts = line.split(':')
        if len(parts) >= 4:
            grp, members = parts[0], parts[3].split(',') if parts[3] else []
            if grp in admin_groups and len(members) > 0:
                details.append(f"관리자 그룹에 계정 포함 ({grp}: {', '.join(members)})")

    return severity, code, item_name, details