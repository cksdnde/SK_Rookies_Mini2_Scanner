import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites

def check_virtual_directories(file_path):
    """가상 디렉터리(alias) 설정 확인"""
    if not os.path.isfile(file_path):
        return []
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # alias 설정 찾기
        aliases = []
        pattern = r'location\s+([^\{]+)\s*\{[^\}]*alias\s+([^;]+);'
        matches = re.findall(pattern, content, re.DOTALL)
        
        for location, alias_path in matches:
            location = location.strip()
            alias_path = alias_path.strip().strip('"').strip("'")
            
            # 경로가 존재하지 않거나 시스템 디렉터리면 취약
            if not os.path.exists(alias_path):
                aliases.append((location, alias_path, 'not_exist'))
            elif alias_path.startswith(('/etc', '/bin', '/sbin', '/root')):
                aliases.append((location, alias_path, 'system'))
            
        return aliases
    except Exception:
        return []

def main():
    vulnerable_aliases = []
    
    # 메인 설정
    config_path = find_nginx_config()
    if config_path:
        vulnerable_aliases.extend(check_virtual_directories(config_path))
    
    # sites-enabled
    sites_path = find_nginx_sites()
    if sites_path and os.path.exists(sites_path):
        try:
            for filename in os.listdir(sites_path):
                file_path = os.path.join(sites_path, filename)
                vulnerable_aliases.extend(check_virtual_directories(file_path))
        except Exception:
            pass
    
    if vulnerable_aliases:
        print("[취약] 가상 디렉터리 삭제 : 불필요하거나 위험한 가상 디렉터리 존재")
    else:
        print("[양호] 가상 디렉터리 삭제 : 가상 디렉터리가 적절히 관리됨")
