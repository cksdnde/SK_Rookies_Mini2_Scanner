import os
import re
import subprocess
from web.nginx_utils import find_nginx_config

def check_user_directive(file_path):
    """user 디렉티브에서 root/administrator 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        pattern = r'^\s*user\s+(root|administrator|admin)\s*;'
        return bool(re.search(pattern, content, re.MULTILINE | re.IGNORECASE))
    except Exception:
        return False

def check_process_user():
    """실행 중인 nginx worker 프로세스 확인"""
    try:
        result = subprocess.run(['ps', 'aux'], capture_output=True, text=True)
        grep_result = subprocess.run(['grep', 'nginx: worker'], 
                                    input=result.stdout, 
                                    capture_output=True, text=True)
        
        for line in grep_result.stdout.split('\n'):
            if 'nginx: worker' in line and line.split()[0] in ['root', 'administrator']:
                return True
        return False
    except Exception:
        return False

def main():
    vulnerable = False
    
    # 설정 파일 확인
    config_path = find_nginx_config()
    if config_path and check_user_directive(config_path):
        vulnerable = True
    
    # 실행 중인 프로세스 확인
    if not vulnerable and check_process_user():
        vulnerable = True
    
    if vulnerable:
        print("[취약] 웹 서비스 프로세스 권한 제한 : root 권한으로 실행 중")
    else:
        print("[양호] 웹 서비스 프로세스 권한 제한 : 비특권 사용자로 실행 중")
