import os
import re
import subprocess
from web.nginx_utils import find_nginx_config, find_nginx_sites

def check_webdav_module():
    """WebDAV 모듈 컴파일 여부 확인"""
    try:
        result = subprocess.run(['nginx', '-V'], capture_output=True, text=True)
        output = result.stderr
        
        return '--with-http_dav_module' in output
    except Exception:
        return False

def check_webdav_config(file_path):
    """WebDAV 설정 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        return bool(re.search(r'dav_methods', content, re.IGNORECASE))
    except Exception:
        return False

def main():
    vulnerable = False
    
    # WebDAV 모듈 확인
    if check_webdav_module():
        # 모듈이 있으면 설정 확인
        for config_path in [find_nginx_config(), find_nginx_sites()]:
            if config_path and check_webdav_config(config_path):
                vulnerable = True
                break
    
    if vulnerable:
        print("[취약] WebDAV 비활성화 : WebDAV가 활성화되어 있음")
    else:
        print("[양호] WebDAV 비활성화 : WebDAV가 비활성화되어 있음")
