"""
Nginx 진단 공통 유틸리티 함수
"""
import os

# Nginx 설정 파일 경로
NGINX_CONFIG_PATHS = [
    '/etc/nginx/nginx.conf',
    '/usr/local/nginx/conf/nginx.conf',
    '/usr/local/etc/nginx/nginx.conf'
]

# Nginx sites-enabled 디렉터리 경로
NGINX_SITES_PATHS = [
    '/etc/nginx/sites-enabled',
    '/etc/nginx/conf.d',
    '/usr/local/nginx/conf/sites-enabled'
]

# 일반적인 웹 루트 경로
WEB_ROOT_PATHS = [
    '/var/www/html',
    '/usr/share/nginx/html',
    '/var/www',
    '/usr/local/nginx/html'
]

# 일반적인 로그 디렉터리 경로
LOG_DIRECTORY_PATHS = [
    '/var/log/nginx',
    '/usr/local/nginx/logs',
    '/var/log/nginx-access',
    '/var/log/nginx-error'
]


def find_nginx_config():
    """Nginx 설정 파일 경로 찾기"""
    for path in NGINX_CONFIG_PATHS:
        if os.path.exists(path):
            return path
    return None


def find_nginx_sites():
    """Nginx sites-enabled 디렉터리 찾기"""
    for path in NGINX_SITES_PATHS:
        if os.path.exists(path):
            return path
    return None


def find_web_roots():
    """존재하는 웹 루트 디렉터리 목록 반환"""
    existing_roots = []
    for path in WEB_ROOT_PATHS:
        if os.path.exists(path):
            existing_roots.append(path)
    return existing_roots


def find_log_directories():
    """존재하는 로그 디렉터리 목록 반환"""
    existing_dirs = []
    for path in LOG_DIRECTORY_PATHS:
        if os.path.exists(path):
            existing_dirs.append(path)
    return existing_dirs
