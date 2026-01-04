# 1.2 비밀번호 관리정책 설정
# 비밀번호 길이, 만료 주기, 복잡성 점검

# modules/os/os_002.py
from .os_common import read_file, safe_os_target

def check(client, target_info):
    code = "OS-002"
    item_name = "1.2 비밀번호 관리정책 설정"
    severity = "H"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    login_defs = read_file(client, target_info, "/etc/login.defs", use_sudo=True)
    
    if login_defs:
        for line in login_defs.split('\n'):
            line = line.strip()
            if line.startswith('#') or not line:
                continue
            
            if line.startswith('PASS_MAX_DAYS'):
                val = line.split()[1] if len(line.split()) > 1 else None
                if val and int(val) > 90:
                    details.append(f"비밀번호 최대 사용 기간 초과 (PASS_MAX_DAYS={val}, 권장 90일)")
            
            if line.startswith('PASS_MIN_LEN'):
                val = line.split()[1] if len(line.split()) > 1 else None
                if val and int(val) < 8:
                    details.append(f"비밀번호 최소 길이 부족 (PASS_MIN_LEN={val}, 권장 8자)")
    
    # PAM 복잡성 정책 확인
    pam_pwd = read_file(client, target_info, "/etc/pam.d/common-password", use_sudo=True)
    if not pam_pwd:
        pam_pwd = read_file(client, target_info, "/etc/pam.d/system-auth", use_sudo=True)
    
    if pam_pwd:
        if 'pam_pwquality' not in pam_pwd and 'pam_cracklib' not in pam_pwd:
            details.append("비밀번호 복잡성 정책 미설정")

    return severity, code, item_name, details