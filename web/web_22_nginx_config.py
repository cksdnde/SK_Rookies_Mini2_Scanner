import os
import re
from web.nginx_utils import find_nginx_config, find_nginx_sites

def check_error_page_config(file_path):
    """에러 페이지 설정 확인"""
    if not os.path.isfile(file_path):
        return []
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # error_page 설정 찾기
        pattern = r'error_page\s+([0-9\s]+)\s+([^;]+);'
        matches = re.findall(pattern, content, re.IGNORECASE)
        
        configured_codes = []
        for codes, page in matches:
            configured_codes.extend(codes.strip().split())
        
        return configured_codes
    except Exception:
        return []

def main():
    all_codes = set()
    
    # 설정 파일에서 error_page 확인
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path:
            codes = check_error_page_config(config_path)
            all_codes.update(codes)
    
    # 주요 에러 코드 확인
    important_codes = {'400', '403', '404', '500', '502', '503'}
    
    if all_codes & important_codes:  # 교집합이 있으면
        print("[양호] 에러 페이지 관리 : 커스텀 에러 페이지가 설정됨")
    else:
        print("[취약] 에러 페이지 관리 : 커스텀 에러 페이지가 설정되지 않음")
