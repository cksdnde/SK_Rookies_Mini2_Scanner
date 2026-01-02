import os
from web.nginx_utils import find_web_roots

def scan_unnecessary_files(directory):
    """불필요한 파일 스캔"""
    unnecessary_extensions = [
        '.bak', '.old', '.backup', '.tmp', '.swp', '.log',
        '.conf', '.config', '.ini', '.cfg'
    ]
    
    unnecessary_names = [
        'readme', 'install', 'license', 'changelog',
        'todo', 'test', 'demo', 'sample'
    ]
    
    if not os.path.exists(directory):
        return []
    
    try:
        found = []
        for root, dirs, files in os.walk(directory):
            if root.replace(directory, '').count(os.sep) > 3:
                continue
            
            for file in files:
                file_lower = file.lower()
                
                # 확장자 체크
                if any(file_lower.endswith(ext) for ext in unnecessary_extensions):
                    found.append(os.path.join(root, file))
                    continue
                
                # 파일명 체크
                if any(name in file_lower for name in unnecessary_names):
                    found.append(os.path.join(root, file))
                    continue
                
                # 숨김 파일 체크 (.git, .env 등)
                if file.startswith('.') and file not in ['.', '..']:
                    found.append(os.path.join(root, file))
        
        return found
    except Exception:
        return []

def main():
    found_files = []
    
    for web_root in find_web_roots():
        files = scan_unnecessary_files(web_root)
        found_files.extend(files)
    
    if found_files:
        print("[취약] 불필요한 파일 제거 : 불필요한 파일이 발견됨")
    else:
        print("[양호] 불필요한 파일 제거 : 불필요한 파일이 없음")
