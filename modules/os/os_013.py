# 1.13 안전한 비밀번호 암호화 알고리즘 사용
# /etc/shadow에서 MD5, DES 등 취약 알고리즘 점검

# modules/os/os_013.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-013"
    item_name = "1.13 안전한 비밀번호 암호화 알고리즘 사용"
    severity = "M"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    shadow = read_file(target_info, "/etc/shadow", use_sudo=True)
    
    if not shadow:
        details.append("/etc/shadow 파일 조회 실패")
        return severity, code, item_name, details
    
    for line in shadow.split('\n'):
        if not line or line.startswith('#'):
            continue
        
        parts = line.split(':')
        if len(parts) >= 2:
            user, pwd = parts[0], parts[1]
            
            if not pwd or pwd in ['!', '*', '!!']:
                continue
            
            # $1$=MD5, $5$=SHA-256, $6$=SHA-512
            if pwd.startswith('$1$'):
                details.append(f"취약 암호화 알고리즘 사용 ({user}: MD5)")
            elif not pwd.startswith('$5$') and not pwd.startswith('$6$') and not pwd.startswith('$'):
                details.append(f"취약 암호화 알고리즘 사용 ({user}: DES 추정)")

    return severity, code, item_name, details