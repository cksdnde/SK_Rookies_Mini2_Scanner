# 1.11 사용자 Shell 점검
# 시스템 계정에 로그인 Shell 설정 여부

# modules/os/os_011.py
from .os_common import read_file, safe_os_target

def check(client, target_info):
    code = "OS-011"
    item_name = "1.11 사용자 Shell 점검"
    severity = "L"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    passwd = read_file(client, target_info, "/etc/passwd", use_sudo=True)
    
    if not passwd:
        return severity, code, item_name, details
    
    sys_accounts = ['daemon', 'bin', 'sys', 'adm', 'listen', 'nobody', 'noaccess', 'ftp', 'games']
    safe_shells = {'/bin/false', '/usr/bin/false', '/sbin/nologin', '/usr/sbin/nologin', '/bin/nologin'}
    
    for line in passwd.split('\n'):
        if not line or line.startswith('#'):
            continue
        
        parts = line.split(':')
        if len(parts) >= 7:
            user, shell = parts[0], parts[6]
            if user in sys_accounts and shell not in safe_shells:
                details.append(f"시스템 계정에 로그인 Shell 설정 ({user}: {shell})")

    return severity, code, item_name, details 
