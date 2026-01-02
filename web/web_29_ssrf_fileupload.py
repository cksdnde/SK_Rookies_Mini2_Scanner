#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
웹 애플리케이션 진단 모듈 29: SSRF 및 파일 업로드 점검
- SF: Server-Side Request Forgery (서버사이드 요청 위조)
- FU: File Upload (악성 파일 업로드)

2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 기준
"""

import os
import re
import sys
from pathlib import Path
from typing import List, Dict

class SSRFFileUploadChecker:
    """SSRF 및 파일 업로드 취약점 점검 클래스"""
    
    def __init__(self, target_path: str):
        self.target_path = Path(target_path)
        self.results = {
            'SF': [],  # Server-Side Request Forgery
            'FU': []   # File Upload
        }
        
        self.code_extensions = {
            '.java', '.jsp', '.php', '.py', '.cs', '.aspx',
            '.js', '.ts', '.go', '.rb'
        }
        
        # 위험한 파일 확장자
        self.dangerous_extensions = {
            '.jsp', '.jspx', '.php', '.phtml', '.asp', '.aspx',
            '.exe', '.dll', '.bat', '.sh', '.cmd', '.ps1',
            '.py', '.rb', '.pl', '.cgi'
        }
    
    def run_all_checks(self) -> Dict:
        """모든 점검 실행"""
        print("=" * 70)
        print("웹 애플리케이션 진단 모듈 29: SSRF 및 파일 업로드 점검")
        print("=" * 70)
        
        source_files = self._find_source_files()
        
        for file_path in source_files:
            self._check_ssrf(file_path)
            self._check_file_upload(file_path)
        
        # 업로드된 위험 파일 스캔
        if self.target_path.is_dir():
            self._scan_uploaded_files()
        
        self._print_results()
        return self.results
    
    def _find_source_files(self) -> List[Path]:
        """소스 코드 파일 찾기"""
        source_files = []
        
        if self.target_path.is_file():
            if self.target_path.suffix in self.code_extensions:
                source_files.append(self.target_path)
        else:
            for ext in self.code_extensions:
                source_files.extend(self.target_path.rglob(f'*{ext}'))
        
        return source_files
    
    # ========== SF: SSRF 점검 ==========
    def _check_ssrf(self, file_path: Path):
        """SF: SSRF 취약점 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # HTTP 요청 관련 패턴
            http_request_patterns = [
                # Java
                r'URL\s*\([^)]*request\.',
                r'HttpClient.*execute\s*\(',
                r'RestTemplate.*getForObject',
                r'\.get\s*\([^)]*request\.',
                
                # PHP
                r'file_get_contents\s*\(\s*\$_(GET|POST|REQUEST)',
                r'curl_exec\s*\(',
                r'fopen\s*\(\s*\$_(GET|POST|REQUEST)',
                
                # Python
                r'requests\.(get|post)\s*\([^)]*request\.',
                r'urllib.*urlopen\s*\([^)]*request\.',
                r'httplib.*request\s*\(',
                
                # ASP.NET
                r'WebClient.*DownloadString\s*\(',
                r'HttpWebRequest\s*\(',
                
                # JavaScript/Node.js
                r'axios\.(get|post)\s*\(',
                r'fetch\s*\(',
                r'http\.get\s*\(',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in http_request_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # URL 검증이 있는지 확인
                        if not self._has_url_validation(lines, i-1):
                            self.results['SF'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': 'SSRF 가능성 - 사용자 입력 URL 검증 필요'
                            })
            
            # 내부 서비스 접근 패턴
            internal_access_patterns = [
                r'localhost',
                r'127\.0\.0\.1',
                r'0\.0\.0\.0',
                r'192\.168\.',
                r'10\.\d+\.',
                r'172\.(1[6-9]|2[0-9]|3[01])\.',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in internal_access_patterns:
                    if re.search(pattern, line):
                        # 하드코딩된 내부 IP 사용
                        if any(req_pattern in line for req_pattern in ['http', 'url', 'request']):
                            self.results['SF'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '중',
                                'description': '내부 네트워크 주소 하드코딩 - SSRF 위험'
                            })
        
        except Exception as e:
            print(f"[오류] SF 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== FU: File Upload 점검 ==========
    def _check_file_upload(self, file_path: Path):
        """FU: 악성 파일 업로드 취약점 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 파일 업로드 관련 패턴
            upload_patterns = [
                # Java
                r'MultipartFile',
                r'\.transferTo\s*\(',
                r'FileUpload',
                r'\.write\s*\([^)]*file',
                
                # PHP
                r'\$_FILES',
                r'move_uploaded_file\s*\(',
                r'copy\s*\(\s*\$_FILES',
                
                # Python
                r'request\.files',
                r'\.save\s*\(',
                r'FileStorage',
                
                # ASP.NET
                r'HttpPostedFile',
                r'\.SaveAs\s*\(',
                r'Upload.*File',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in upload_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        issues = []
                        
                        # 1. 확장자 검증 확인
                        if not self._has_extension_validation(lines, i-1):
                            issues.append('확장자 검증 미흡')
                        
                        # 2. MIME 타입 검증 확인
                        if not self._has_mime_validation(lines, i-1):
                            issues.append('MIME 타입 검증 미흡')
                        
                        # 3. 파일 크기 제한 확인
                        if not self._has_size_limit(lines, i-1):
                            issues.append('파일 크기 제한 미흡')
                        
                        # 4. 파일명 검증 확인
                        if not self._has_filename_sanitization(lines, i-1):
                            issues.append('파일명 정규화 미흡')
                        
                        if issues:
                            self.results['FU'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': f"파일 업로드 보안 미흡: {', '.join(issues)}"
                            })
            
            # 위험한 업로드 경로 패턴
            dangerous_upload_paths = [
                r'upload.*\.\.',  # 경로 순회
                r'upload.*[/\\]\.\.', 
                r'\.\./',
                r'\.\.[/\\]',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in dangerous_upload_paths:
                    if re.search(pattern, line):
                        self.results['FU'].append({
                            'file': str(file_path),
                            'line': i,
                            'code': line.strip(),
                            'severity': '상',
                            'description': '업로드 경로 순회 공격 가능성'
                        })
        
        except Exception as e:
            print(f"[오류] FU 점검 중 에러 발생 ({file_path}): {e}")
    
    def _scan_uploaded_files(self):
        """업로드된 위험 파일 스캔"""
        # 일반적인 업로드 디렉터리 패턴
        upload_dir_patterns = [
            'upload', 'uploads', 'files', 'attachments',
            'resources', 'static', 'public'
        ]
        
        for dir_pattern in upload_dir_patterns:
            upload_dirs = list(self.target_path.rglob(f'*{dir_pattern}*'))
            
            for upload_dir in upload_dirs:
                if upload_dir.is_dir():
                    # 위험한 파일 확장자 스캔
                    for ext in self.dangerous_extensions:
                        dangerous_files = list(upload_dir.rglob(f'*{ext}'))
                        
                        for dangerous_file in dangerous_files:
                            self.results['FU'].append({
                                'file': str(dangerous_file),
                                'line': 0,
                                'code': dangerous_file.name,
                                'severity': '상',
                                'description': f'위험한 실행 파일 업로드됨: {ext}'
                            })
    
    # ========== 헬퍼 메서드 ==========
    def _has_url_validation(self, lines: List[str], line_idx: int) -> bool:
        """URL 검증 존재 여부"""
        start = max(0, line_idx - 10)
        end = min(len(lines), line_idx + 10)
        context = '\n'.join(lines[start:end])
        
        validation_patterns = [
            r'whitelist',
            r'allowed.*url',
            r'valid.*url',
            r'check.*url',
            r'validate.*url',
            r'startsWith\s*\(\s*["\']http',
            r'matches.*http',
        ]
        
        for pattern in validation_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        
        # 내부 IP 차단 패턴
        block_patterns = [
            r'127\.0\.0\.1',
            r'localhost',
            r'192\.168\.',
            r'10\.\d+\.',
        ]
        
        for pattern in block_patterns:
            if re.search(r'(block|deny|reject|prevent).*' + pattern, context, re.IGNORECASE):
                return True
        
        return False
    
    def _has_extension_validation(self, lines: List[str], line_idx: int) -> bool:
        """확장자 검증 존재 여부"""
        start = max(0, line_idx - 15)
        end = min(len(lines), line_idx + 15)
        context = '\n'.join(lines[start:end])
        
        patterns = [
            r'(allowed|permitted).*extension',
            r'extension.*whitelist',
            r'getExtension\s*\(',
            r'endsWith\s*\(',
            r'matches.*\.(jpg|png|pdf)',
            r'in_array.*extension',
            r'\.contains.*extension',
        ]
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_mime_validation(self, lines: List[str], line_idx: int) -> bool:
        """MIME 타입 검증 존재 여부"""
        start = max(0, line_idx - 15)
        end = min(len(lines), line_idx + 15)
        context = '\n'.join(lines[start:end])
        
        patterns = [
            r'mime.*type',
            r'content.*type',
            r'getContentType\s*\(',
            r'image/(jpeg|png|gif)',
            r'application/pdf',
        ]
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_size_limit(self, lines: List[str], line_idx: int) -> bool:
        """파일 크기 제한 존재 여부"""
        start = max(0, line_idx - 15)
        end = min(len(lines), line_idx + 15)
        context = '\n'.join(lines[start:end])
        
        patterns = [
            r'(file|upload).*size',
            r'max.*size',
            r'getSize\s*\(',
            r'length\s*[<>]',
            r'size.*limit',
        ]
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_filename_sanitization(self, lines: List[str], line_idx: int) -> bool:
        """파일명 정규화 존재 여부"""
        start = max(0, line_idx - 15)
        end = min(len(lines), line_idx + 15)
        context = '\n'.join(lines[start:end])
        
        patterns = [
            r'normalize.*filename',
            r'sanitize.*filename',
            r'clean.*filename',
            r'replace.*filename',
            r'UUID',
            r'random.*name',
            r'generate.*filename',
        ]
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    # ========== 결과 출력 ==========
    def _print_results(self):
        """점검 결과 출력"""
        print("\n" + "=" * 70)
        print("점검 결과 요약")
        print("=" * 70)
        
        total_issues = sum(len(issues) for issues in self.results.values())
        
        print(f"\n[SF] Server-Side Request Forgery: {len(self.results['SF'])}건")
        print(f"[FU] File Upload: {len(self.results['FU'])}건")
        print(f"\n총 {total_issues}건의 취약점이 발견되었습니다.")
        
        # 상세 결과
        for vuln_type, issues in self.results.items():
            if issues:
                print(f"\n{'=' * 70}")
                print(f"[{vuln_type}] 상세 내역")
                print('=' * 70)
                
                for idx, issue in enumerate(issues, 1):
                    print(f"\n{idx}. 취약점")
                    print(f"   파일: {issue['file']}")
                    if issue.get('line', 0) > 0:
                        print(f"   라인: {issue['line']}")
                    print(f"   심각도: {issue['severity']}")
                    print(f"   설명: {issue['description']}")
                    if issue.get('code'):
                        print(f"   코드: {issue['code'][:100]}")

def main():
    """메인 함수"""
    if len(sys.argv) < 2:
        print("사용법: python web_29_ssrf_fileupload.py <점검대상경로>")
        sys.exit(1)
    
    target_path = sys.argv[1]
    
    if not os.path.exists(target_path):
        print(f"[오류] 경로를 찾을 수 없습니다: {target_path}")
        sys.exit(1)
    
    checker = SSRFFileUploadChecker(target_path)
    results = checker.run_all_checks()

if __name__ == "__main__":
    main()
