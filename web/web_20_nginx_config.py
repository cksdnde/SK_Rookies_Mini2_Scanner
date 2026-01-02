import os
import re
import subprocess
from web.nginx_utils import find_nginx_config, find_nginx_sites

def check_ssl_config(file_path):
    """SSL/TLS 설정 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # listen 443 ssl 확인
        has_443 = bool(re.search(r'listen\s+.*443.*ssl', content, re.IGNORECASE))
        # ssl_certificate 확인
        has_cert = bool(re.search(r'ssl_certificate\s+', content, re.IGNORECASE))
        
        return has_443 and has_cert
    except Exception:
        return False

def check_port_443():
    """포트 443 리스닝 확인"""
    try:
        result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
        return ':443' in result.stdout
    except Exception:
        return False

def main():
    has_ssl = False
    
    # 설정 파일 확인
    config_path = find_nginx_config()
    if config_path and check_ssl_config(config_path):
        has_ssl = True
    
    sites_path = find_nginx_sites()
    if sites_path and not has_ssl:
        try:
            for filename in os.listdir(sites_path):
                if check_ssl_config(os.path.join(sites_path, filename)):
                    has_ssl = True
                    break
        except Exception:
            pass
    
    # 포트 확인
    if has_ssl and not check_port_443():
        has_ssl = False
    
    if has_ssl:
        print("[양호] SSL/TLS 활성화 : HTTPS가 활성화되어 있음")
    else:
        print("[취약] SSL/TLS 활성화 : HTTPS가 설정되지 않음")
