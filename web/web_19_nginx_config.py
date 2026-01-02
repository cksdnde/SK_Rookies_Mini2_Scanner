import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites, find_web_roots

def check_ssi_config(file_path):
    """SSI 설정 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # ssi on 설정 확인
        return bool(re.search(r'ssi\s+on', content, re.IGNORECASE))
    except Exception:
        return False

def scan_ssi_files(directory):
    """SSI 파일 스캔"""
    ssi_exts = ['.shtml', '.shtm', '.stm']
    
    if not os.path.exists(directory):
        return []
    
    try:
        found = []
        for root, dirs, files in os.walk(directory):
            if root.replace(directory, '').count(os.sep) > 2:
                continue
            
            for file in files:
                if any(file.lower().endswith(ext) for ext in ssi_exts):
                    found.append(os.path.join(root, file))
        
        return found
    except Exception:
        return []

def main():
    ssi_enabled = False
    ssi_files = []
    
    # SSI 설정 확인
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path and check_ssi_config(config_path):
            ssi_enabled = True
            break
    
    # SSI 파일 확인
    for web_root in find_web_roots():
        files = scan_ssi_files(web_root)
        ssi_files.extend(files)
    
    # SSI가 활성화되어 있거나 SSI 파일이 있으면 취약
    if ssi_enabled or ssi_files:
        print("[취약] SSI 사용 제한 : SSI가 활성화되어 있거나 SSI 파일 존재")
    else:
        print("[양호] SSI 사용 제한 : SSI가 비활성화되어 있음")
