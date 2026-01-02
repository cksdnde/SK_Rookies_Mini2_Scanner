import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites, find_web_roots

def check_symlink_restriction(file_path):
    """disable_symlinks 설정 확인"""
    if not os.path.isfile(file_path):
        return None
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        if re.search(r'disable_symlinks\s+on', content, re.IGNORECASE):
            return True
        elif re.search(r'disable_symlinks\s+off', content, re.IGNORECASE):
            return False
        
        return None  # 설정 없음
    except Exception:
        return None

def find_symlinks(directory):
    """심볼릭 링크 찾기"""
    symlinks = []
    
    if not os.path.exists(directory):
        return symlinks
    
    try:
        for root, dirs, files in os.walk(directory):
            if root.replace(directory, '').count(os.sep) > 3:
                continue
            
            for name in dirs + files:
                path = os.path.join(root, name)
                if os.path.islink(path):
                    symlinks.append(path)
        
        return symlinks
    except Exception:
        return symlinks

def main():
    vulnerable = False
    has_restriction = False
    
    # 설정 파일에서 disable_symlinks 확인
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path:
            restriction = check_symlink_restriction(config_path)
            if restriction is True:
                has_restriction = True
            elif restriction is False:
                vulnerable = True
    
    # 실제 심볼릭 링크 존재 확인
    if not has_restriction:
        for web_root in find_web_roots():
            if find_symlinks(web_root):
                vulnerable = True
                break
    
    if vulnerable:
        print("[취약] 웹 서비스 링크 사용 금지 : 심볼릭 링크가 허용되거나 존재함")
    else:
        print("[양호] 웹 서비스 링크 사용 금지 : 심볼릭 링크가 제한됨")
