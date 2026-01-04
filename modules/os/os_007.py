# 1.7 불필요한 계정 제거
# 미사용 기본 계정(lp, uucp 등) 존재 여부

# modules/os/os_007.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-007"
    item_name = "1.7 불필요한 계정 제거"
    severity = "L"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    passwd = read_file(target_info, "/etc/passwd", use_sudo=True)
    
    if not passwd:
        details.append("/etc/passwd 파일 조회 실패")
        return severity, code, item_name, details
    
    unnecessary = ['lp', 'uucp', 'nuucp']
    
    for line in passwd.split('\n'):
        if not line or line.startswith('#'):
            continue
        user = line.split(':')[0]
        if user in unnecessary:
            details.append(f"불필요한 계정 존재 ({user})")

    return severity, code, item_name, details