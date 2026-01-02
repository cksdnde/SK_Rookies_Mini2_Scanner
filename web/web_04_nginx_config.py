import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites

def check_autoindex(file_path):
    """autoindex on 설정 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        pattern = r'^\s*autoindex\s+on'
        return bool(re.search(pattern, content, re.MULTILINE | re.IGNORECASE))
    except Exception:
        return False

def main():
    vulnerable = False
    
    # 메인 설정 파일
    config_path = find_nginx_config()
    if config_path and check_autoindex(config_path):
        vulnerable = True
    
    # sites-enabled
    sites_path = find_nginx_sites()
    if sites_path and not vulnerable:
        try:
            for filename in os.listdir(sites_path):
                if check_autoindex(os.path.join(sites_path, filename)):
                    vulnerable = True
                    break
        except Exception:
            pass
    
    if vulnerable:
        print("[취약] 웹 서비스 디렉터리 리스팅 방지 설정 : autoindex on 설정 발견")
    else:
        print("[양호] 웹 서비스 디렉터리 리스팅 방지 설정 : autoindex가 비활성화됨")
