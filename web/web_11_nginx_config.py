import os
import re
import stat
from web.nginx_utils import find_nginx_config, find_nginx_sites

def extract_web_paths(file_path):
    """root 및 alias 경로 추출"""
    if not os.path.isfile(file_path):
        return []
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        paths = []
        
        # root 경로
        root_paths = re.findall(r'root\s+([^;]+);', content, re.IGNORECASE)
        paths.extend([p.strip().strip('"').strip("'") for p in root_paths])
        
        # alias 경로
        alias_paths = re.findall(r'alias\s+([^;]+);', content, re.IGNORECASE)
        paths.extend([p.strip().strip('"').strip("'") for p in alias_paths])
        
        return paths
    except Exception:
        return []

def is_dangerous_path(path):
    """위험한 시스템 경로인지 확인"""
    dangerous = ['/root', '/home', '/etc', '/var', '/usr', '/bin', '/sbin', 
                '/tmp', '/dev', '/proc', '/sys']
    
    for danger in dangerous:
        if path.startswith(danger) and path not in ['/var/www', '/var/www/html']:
            return True
    return False

def check_path_permissions(path):
    """경로 권한 확인"""
    if not os.path.exists(path):
        return False
    
    try:
        st = os.stat(path)
        mode = oct(st.st_mode)[-3:]
        
        # 777, 776, 666 등 과도한 권한
        if mode in ['777', '776', '666', '667']:
            return True
        
        # other에게 쓰기 권한
        if st.st_mode & stat.S_IWOTH:
            return True
        
        return False
    except Exception:
        return False

def main():
    vulnerable = False
    all_paths = set()
    
    # 모든 설정에서 경로 추출
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path:
            paths = extract_web_paths(config_path)
            all_paths.update(paths)
    
    # sites-enabled 디렉터리의 모든 파일
    sites_path = find_nginx_sites()
    if sites_path and os.path.exists(sites_path):
        try:
            for filename in os.listdir(sites_path):
                file_path = os.path.join(sites_path, filename)
                if os.path.isfile(file_path):
                    paths = extract_web_paths(file_path)
                    all_paths.update(paths)
        except Exception:
            pass
    
    # 경로 검증
    for path in all_paths:
        # 위험한 시스템 경로
        if is_dangerous_path(path):
            vulnerable = True
            break
        
        # 과도한 권한
        if check_path_permissions(path):
            vulnerable = True
            break
    
    if vulnerable:
        print("[취약] 웹 서비스 경로 설정 : 부적절한 경로 또는 권한 설정")
    else:
        print("[양호] 웹 서비스 경로 설정 : 적절한 경로와 권한 설정")
