import os
import re
import stat
from web.nginx_utils import find_nginx_config, find_nginx_sites, find_web_roots

def check_access_control(file_path):
    """접근 통제 설정 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # allow/deny 또는 auth_basic 설정 확인
        patterns = [
            r'allow\s+',
            r'deny\s+',
            r'auth_basic\s+',
        ]
        
        for pattern in patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        
        return False
    except Exception:
        return False

def check_file_permissions(directory):
    """파일 권한 확인"""
    if not os.path.exists(directory):
        return False
    
    try:
        for root, dirs, files in os.walk(directory):
            if root.replace(directory, '').count(os.sep) > 2:
                continue
            
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    st = os.stat(file_path)
                    
                    # other에게 쓰기 권한이 있으면 취약
                    if st.st_mode & stat.S_IWOTH:
                        return True
                except:
                    continue
        
        return False
    except Exception:
        return False

def main():
    has_access_control = False
    has_permission_issue = False
    
    # 접근 통제 설정 확인
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path and check_access_control(config_path):
            has_access_control = True
            break
    
    # 파일 권한 확인
    for web_root in find_web_roots():
        if check_file_permissions(web_root):
            has_permission_issue = True
            break
    
    if not has_access_control or has_permission_issue:
        print("[취약] 파일 접근 통제 : 접근 통제 미흡 또는 과도한 권한")
    else:
        print("[양호] 파일 접근 통제 : 적절한 접근 통제 설정")
