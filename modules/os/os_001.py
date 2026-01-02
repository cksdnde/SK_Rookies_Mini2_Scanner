# 1.1 root 계정 원격 접속 제한
# SSH에서 PermitRootLogin 설정 점검

# modules/os/os_001.py
from .os_common import read_file, safe_os_target

def check(target_info):
    code = "OS-001"
    item_name = "1.1 root 계정 원격 접속 제한"
    severity = "H"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    ssh_config = read_file(target_info, "/etc/ssh/sshd_config", use_sudo=True)
    
    if not ssh_config:
        details.append("SSH 설정 파일 조회 실패")
        return severity, code, item_name, details
    
    permit_found = False
    for line in ssh_config.split('\n'):
        line = line.strip()
        if line.startswith('#') or not line:
            continue
        if line.startswith('PermitRootLogin'):
            permit_found = True
            val = line.split()[1].lower() if len(line.split()) > 1 else ""
            if val not in ['no', 'prohibit-password', 'without-password']:
                details.append(f"SSH root 직접 접속 허용 (PermitRootLogin {val})")
            break
    
    if not permit_found:
        details.append("PermitRootLogin 설정 미존재(기본값으로 허용 가능 )")

    return severity, code, item_name, details 
