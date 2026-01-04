# modules/os/os_common.py
import re
import shlex

def _get_sudo_password(target_info):
    if not target_info:
        return None
    return target_info.get("pwd") or target_info.get("password")

def exec_cmd(client, target_info, command, use_sudo=False):
    """명령어 실행"""
    if client is None:
        return ""

    if use_sudo:
        pwd = _get_sudo_password(target_info)
        if pwd:
            command = f"echo {shlex.quote(pwd)} | sudo -S {command} 2>&1"
        else:
            command = f"sudo -n {command} 2>&1"

    try:
        stdin, stdout, stderr = client.exec_command(command, get_pty=use_sudo)
        out = stdout.read().decode('utf-8', errors='ignore').strip()
        err = stderr.read().decode('utf-8', errors='ignore').strip()
    except Exception:
        return ""

    if err:
        out = f"{out}\n{err}".strip() if out else err

    if out:
        # Drop control characters that can corrupt output parsing/logs.
        out = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', '', out)

    # sudo 프롬프트 제거
    if use_sudo and out and '[sudo]' in out:
        out = '\n'.join([line for line in out.split('\n') if '[sudo]' not in line]).strip()

    return out

def read_file(client, target_info, filepath, use_sudo=False):
    """파일 내용 읽기"""
    cmd = f"cat {filepath} 2>/dev/null || echo 'FILE_NOT_FOUND'"
    out = exec_cmd(client, target_info, cmd, use_sudo=use_sudo)
    if not out:
        return None
    if 'FILE_NOT_FOUND' in out:
        return None
    if 'sudo:' in out:
        return None
    return out

def get_file_stat(client, target_info, filepath, use_sudo=False):
    """파일 정보 조회 (owner, group, permission)"""
    cmd = f"stat -c '%U %G %a' {filepath} 2>/dev/null || echo 'FILE_NOT_FOUND'"
    out = exec_cmd(client, target_info, cmd, use_sudo=use_sudo)
    
    if not out or 'FILE_NOT_FOUND' in out:
        return None
    if 'sudo:' in out:
        return None
    
    parts = out.split()
    if len(parts) >= 3:
        return {'owner': parts[0], 'group': parts[1], 'perm': parts[2]}
    return None

def safe_os_target(target_info):
    """Linux만 점검 대상으로 처리"""
    os_type = (target_info.get("os_type") or target_info.get("os") or "").strip().lower()
    if not os_type:
        return False
    if os_type == "linux":
        return True
    return "linux" in os_type or os_type in {"ubuntu", "debian", "centos", "rhel", "redhat", "fedora"}
