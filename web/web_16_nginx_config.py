import os
import re
import subprocess
from web.nginx_utils import find_nginx_config, find_nginx_sites

def check_server_tokens(file_path):
    """server_tokens off 설정 확인"""
    if not os.path.isfile(file_path):
        return None
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        if re.search(r'server_tokens\s+off', content, re.IGNORECASE):
            return True
        elif re.search(r'server_tokens\s+on', content, re.IGNORECASE):
            return False
        return None  # 설정 없음
    except Exception:
        return None

def test_server_header():
    """실제 HTTP 응답 헤더 테스트"""
    try:
        result = subprocess.run(['curl', '-I', '-s', 'http://localhost'],
                              capture_output=True, text=True, timeout=5)
        
        for line in result.stdout.split('\n'):
            if line.lower().startswith('server:'):
                # 버전 정보 포함 여부 확인
                return '/' in line
        return False
    except Exception:
        return False

def main():
    vulnerable = False
    has_config = False
    
    # 설정 파일 확인
    for config_path in [find_nginx_config(), find_nginx_sites()]:
        if config_path:
            tokens_off = check_server_tokens(config_path)
            if tokens_off is True:
                has_config = True
            elif tokens_off is False:
                vulnerable = True
    
    # 실제 헤더 테스트
    if not has_config or test_server_header():
        vulnerable = True
    
    if vulnerable:
        print("[취약] 웹 서비스 헤더 정보 노출 제한 : 서버 정보가 노출됨")
    else:
        print("[양호] 웹 서비스 헤더 정보 노출 제한 : 서버 정보가 제한됨")
