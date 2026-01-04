# 1.9 계정이 존재하지 않는 GID 금지
# /etc/group에 없는 GID 사용 여부

# modules/os/os_009.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-009"
    item_name = "1.9 계정이 존재하지 않는 GID 금지"
    severity = "L"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    group_file = read_file(target_info, "/etc/group", use_sudo=True)
    passwd_file = read_file(target_info, "/etc/passwd", use_sudo=True)
    
    if not group_file or not passwd_file:
        details.append("파일 조회 실패")
        return severity, code, item_name, details
    
    valid_gids = set()
    for line in group_file.split('\n'):
        if not line or line.startswith('#'):
            continue
        parts = line.split(':')
        if len(parts) >= 3:
            valid_gids.add(parts[2])
    
    for line in passwd_file.split('\n'):
        if not line or line.startswith('#'):
            continue
        parts = line.split(':')
        if len(parts) >= 4:
            user, gid = parts[0], parts[3]
            if gid not in valid_gids:
                details.append(f"존재하지 않는 GID 사용 ({user}: GID={gid})")

    return severity, code, item_name, details