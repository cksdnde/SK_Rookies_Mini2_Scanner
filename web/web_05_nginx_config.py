import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites, find_web_roots

def check_cgi_config(file_path):
    """CGI 관련 설정 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # fastcgi_pass 또는 CGI location 블록 확인
        patterns = [
            r'fastcgi_pass',
            r'location\s+~.*\.(cgi|pl|py|sh)',
        ]
        
        for pattern in patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        return False
    except Exception:
        return False

def scan_cgi_files(directory):
    """CGI 파일 스캔"""
    cgi_extensions = ['.cgi', '.pl', '.py', '.sh']
    
    if not os.path.exists(directory):
        return []
    
    try:
        found = []
        for root, dirs, files in os.walk(directory):
            if root.replace(directory, '').count(os.sep) > 3:
                continue
            for file in files:
                if any(file.lower().endswith(ext) for ext in cgi_extensions):
                    found.append(os.path.join(root, file))
        return found
    except Exception:
        return []

def main():
    has_cgi = False
    
    # 설정 파일 확인
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path and check_cgi_config(config_path):
            has_cgi = True
            break
    
    # CGI 파일 존재 확인
    if not has_cgi:
        for web_root in find_web_roots():
            if scan_cgi_files(web_root):
                has_cgi = True
                break
    
    if has_cgi:
        print("[취약] 지정하지 않은 CGI 실행 제한 : CGI 설정 또는 파일이 발견됨")
    else:
        print("[양호] 지정하지 않은 CGI 실행 제한 : CGI가 비활성화됨")
