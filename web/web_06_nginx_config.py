import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites

def check_parent_path_restriction(file_path):
    """상위 디렉터리 접근 제한 확인"""
    if not os.path.isfile(file_path):
        return True  # 파일 없으면 안전
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # .. 경로 차단 확인
        blocking_patterns = [
            r'location\s+~\s+\\\.\\\.',  # location ~ \.\.
            r'if.*\$uri.*\.\.',           # if ($uri ~ ..)
            r'deny.*\.\.',                # deny all with ..
        ]
        
        for pattern in blocking_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        
        # alias 설정에서 취약점 확인 (trailing slash 불일치)
        alias_blocks = re.findall(r'location\s+([^\{]+)\s*\{[^\}]*alias\s+([^;]+);', 
                                  content, re.DOTALL)
        
        for location, alias in alias_blocks:
            location = location.strip()
            alias = alias.strip().strip('"').strip("'")
            
            # location이 /로 끝나는데 alias가 /로 안 끝나면 취약
            if location.endswith('/') and not alias.endswith('/'):
                return False
            # 반대 경우도 취약
            if not location.endswith('/') and alias.endswith('/'):
                return False
        
        return True
    except Exception:
        return True

def main():
    vulnerable = False
    
    # 메인 설정
    config_path = find_nginx_config()
    if config_path and not check_parent_path_restriction(config_path):
        vulnerable = True
    
    # sites-enabled
    sites_path = find_nginx_sites()
    if sites_path and not vulnerable:
        try:
            for filename in os.listdir(sites_path):
                file_path = os.path.join(sites_path, filename)
                if not check_parent_path_restriction(file_path):
                    vulnerable = True
                    break
        except Exception:
            pass
    
    if vulnerable:
        print("[취약] 상위 디렉터리 접근 제한 : 상위 경로 접근이 차단되지 않음")
    else:
        print("[양호] 상위 디렉터리 접근 제한 : 상위 경로 접근이 차단됨")
