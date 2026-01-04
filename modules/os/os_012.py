# 1.12 세션 종료 시간 설정
# TMOUT 환경변수 설정 점검

# modules/os/os_012.py
from .os_common import read_file, safe_os_target

def check(client, target_info):
    code = "OS-012"
    item_name = "1.12 세션 종료 시간 설정"
    severity = "L"
    details = []

    if not safe_os_target(target_info):
        return severity, code, item_name, details

    profile = read_file(client, target_info, "/etc/profile", use_sudo=True)
    bashrc = read_file(client, target_info, "/etc/bashrc", use_sudo=True)
    if not bashrc:
        bashrc = read_file(client, target_info, "/etc/bash.bashrc", use_sudo=True)
    
    has_tmout = False
    
    for config in [profile, bashrc]:
        if not config:
            continue
        
        for line in config.split('\n'):
            line = line.strip()
            if line.startswith('#'):
                continue
            
            if 'TMOUT=' in line:
                has_tmout = True
                val = line.split('=')[1].split()[0]
                try:
                    timeout = int(val)
                    if timeout > 600 or timeout == 0:
                        details.append(f"세션 타임아웃 부적절 (TMOUT={timeout}, 권장 600 이하)")
                except:
                    pass
                break
        if has_tmout:
            break
    
    if not has_tmout:
        details.append("세션 타임아웃 미설정")

    return severity, code, item_name, details