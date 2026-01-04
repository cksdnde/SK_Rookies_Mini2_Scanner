# 1.3 계정 잠금 임계값 설정
# 로그인 실패 시 계정 잠금 정책 점검

# modules/os/os_003.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-003"
    item_name = "1.3 계정 잠금 임계값 설정"
    severity = "H"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    pam_auth = read_file(target_info, "/etc/pam.d/common-auth", use_sudo=True)
    if not pam_auth:
        pam_auth = read_file(target_info, "/etc/pam.d/system-auth", use_sudo=True)
    
    if not pam_auth:
        details.append("PAM 인증 설정 파일 조회 실패")
        return severity, code, item_name, details
    
    has_lock = False
    for line in pam_auth.split('\n'):
        if 'pam_faillock' in line or 'pam_tally2' in line:
            has_lock = True
            if 'deny=' in line:
                for part in line.split():
                    if part.startswith('deny='):
                        val = part.split('=')[1]
                        if int(val) > 5:
                            details.append(f"계정 잠금 임계값 과다 (deny={val}, 권장 5회)")
            else:
                details.append("계정 잠금 설정에 deny 값 미지정")
            break
    
    if not has_lock:
        details.append("계정 잠금 정책 미설정")

    return severity, code, item_name, details