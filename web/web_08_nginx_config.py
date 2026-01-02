import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites

def parse_size_to_bytes(size_str):
    """크기 문자열을 바이트로 변환 (예: 10m -> 10485760)"""
    size_str = size_str.strip().lower()
    
    if size_str == '0':
        return 0  # 무제한
    
    units = {'k': 1024, 'm': 1024*1024, 'g': 1024*1024*1024}
    
    for unit, multiplier in units.items():
        if size_str.endswith(unit):
            try:
                num = float(size_str[:-1])
                return int(num * multiplier)
            except:
                return None
    
    try:
        return int(size_str)
    except:
        return None

def check_upload_limit(file_path):
    """업로드 크기 제한 확인"""
    if not os.path.isfile(file_path):
        return False
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # client_max_body_size 확인
        pattern = r'client_max_body_size\s+([^;]+);'
        matches = re.findall(pattern, content, re.IGNORECASE)
        
        for size_str in matches:
            size_bytes = parse_size_to_bytes(size_str)
            
            # 무제한(0) 또는 10MB 초과
            if size_bytes == 0 or (size_bytes and size_bytes > 10 * 1024 * 1024):
                return True
        
        return False
    except Exception:
        return False

def main():
    vulnerable = False
    
    # 메인 설정
    config_path = find_nginx_config()
    if config_path and check_upload_limit(config_path):
        vulnerable = True
    
    # sites-enabled
    sites_path = find_nginx_sites()
    if sites_path and not vulnerable:
        try:
            for filename in os.listdir(sites_path):
                file_path = os.path.join(sites_path, filename)
                if check_upload_limit(file_path):
                    vulnerable = True
                    break
        except Exception:
            pass
    
    if vulnerable:
        print("[취약] 파일 업로드 다운로드 용량 제한 : 과도한 크기 또는 무제한 설정")
    else:
        print("[양호] 파일 업로드 다운로드 용량 제한 : 적절한 크기 제한 설정")