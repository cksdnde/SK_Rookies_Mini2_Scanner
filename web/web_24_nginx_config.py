import os
import re
import stat
from web.nginx_utils import find_nginx_config, find_nginx_sites

def extract_root_paths(file_path):
    """root 경로 추출"""
    if not os.path.isfile(file_path):
        return []
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        pattern = r'root\s+([^;]+);'
        matches = re.findall(pattern, content, re.IGNORECASE)
        return [m.strip().strip('"').strip("'") for m in matches]
    except Exception:
        return []

def find_upload_directories():
    """업로드 디렉터리 찾기"""
    common_paths = [
        '/var/www/html/uploads',
        '/var/www/html/upload',
        '/var/www/uploads',
        '/usr/share/nginx/html/uploads'
    ]
    
    found = []
    for path in common_paths:
        if os.path.exists(path):
            found.append(path)
    
    return found

def check_upload_path_security(upload_dir, root_paths):
    """업로드 경로 보안 검증"""
    # 웹 루트 내부에 있으면 취약
    for root_path in root_paths:
        if upload_dir.startswith(root_path):
            return False
    
    # 권한 확인
    try:
        st = os.stat(upload_dir)
        # other 쓰기 권한이 있으면 취약
        if st.st_mode & stat.S_IWOTH:
            return False
    except:
        pass
    
    return True

def main():
    vulnerable = False
    
    # 웹 루트 경로 추출
    root_paths = []
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path:
            root_paths.extend(extract_root_paths(config_path))
    
    # 업로드 디렉터리 확인
    upload_dirs = find_upload_directories()
    
    if not upload_dirs:
        # 업로드 디렉터리가 없으면 양호
        vulnerable = False
    else:
        for upload_dir in upload_dirs:
            if not check_upload_path_security(upload_dir, root_paths):
                vulnerable = True
                break
    
    if vulnerable:
        print("[취약] 업로드 경로 사용 및 권한 설정 : 부적절한 업로드 경로 또는 권한")
    else:
        print("[양호] 업로드 경로 사용 및 권한 설정 : 적절한 업로드 경로 및 권한")
