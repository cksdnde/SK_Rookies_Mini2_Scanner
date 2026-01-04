# modules/os/os_common.py
import paramiko

def _connect(target_info):
    """SSH 연결"""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=target_info["host"],
        port=int(target_info.get("port", 22)),
        username=target_info["user"],
        password=target_info["password"],
        timeout=10
    )
    return client

def exec_cmd(target_info, command, use_sudo=False):
    """명령어 실행"""
    client = _connect(target_info)
    try:
        if use_sudo:
            pwd = target_info["password"]
            command = f"echo {pwd} | sudo -S {command} 2>&1"
        
        stdin, stdout, stderr = client.exec_command(command)
        out = stdout.read().decode('utf-8', errors='ignore').strip()
        
        # sudo 프롬프트 제거
        if use_sudo and '[sudo]' in out:
            out = '\n'.join([line for line in out.split('\n') if '[sudo]' not in line]).strip()
        
        return out
    finally:
        client.close()

def read_file(target_info, filepath, use_sudo=False):
    """파일 내용 읽기"""
    cmd = f"cat {filepath} 2>/dev/null || echo 'FILE_NOT_FOUND'"
    out = exec_cmd(target_info, cmd, use_sudo=use_sudo)
    return None if 'FILE_NOT_FOUND' in out else out

def get_file_stat(target_info, filepath, use_sudo=False):
    """파일 정보 조회 (owner, group, permission)"""
    cmd = f"stat -c '%U %G %a' {filepath} 2>/dev/null || echo 'FILE_NOT_FOUND'"
    out = exec_cmd(target_info, cmd, use_sudo=use_sudo)
    
    if 'FILE_NOT_FOUND' in out or not out:
        return None
    
    parts = out.split()
    if len(parts) >= 3:
        return {'owner': parts[0], 'group': parts[1], 'perm': parts[2]}
    return None

def safe_os_target(target_info):
    """Linux만 점검 대상으로 처리"""
    return target_info.get("os_type", "").lower() == "linux"