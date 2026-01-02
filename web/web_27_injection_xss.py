#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
웹 애플리케이션 진단 모듈 27: 인젝션 및 정보 누출 점검
- CI: Code Injection (코드 인젝션)
- SI: SQL Injection (SQL 인젝션)
- XS: Cross-Site Scripting (크로스사이트 스크립트)
- IL: Information Leakage (정보 누출)

2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 기준
"""

import os
import re
import sys
from pathlib import Path
from typing import List, Dict, Tuple

class InjectionXSSChecker:
    """인젝션 및 XSS, 정보 누출 취약점 점검 클래스"""
    
    def __init__(self, target_path: str):
        self.target_path = Path(target_path)
        self.results = {
            'CI': [],  # Code Injection
            'SI': [],  # SQL Injection
            'XS': [],  # Cross-Site Scripting
            'IL': []   # Information Leakage
        }
        
        # 점검 대상 확장자
        self.code_extensions = {
            '.java', '.jsp', '.php', '.py', '.cs', '.aspx', 
            '.js', '.ts', '.go', '.rb'
        }
        
        # 백업 파일 확장자 (IL 점검용)
        self.backup_extensions = {
            '.bak', '.backup', '.org', '.old', '.zip', '.log',
            '.sql', '.new', '.txt', '.tmp', '.temp', '.!'
        }
    
    def run_all_checks(self) -> Dict:
        """모든 점검 실행"""
        print("=" * 70)
        print("웹 애플리케이션 진단 모듈 27: 인젝션 및 정보 누출 점검")
        print("=" * 70)
        
        # 소스 파일 스캔
        source_files = self._find_source_files()
        
        for file_path in source_files:
            self._check_code_injection(file_path)
            self._check_sql_injection(file_path)
            self._check_xss(file_path)
            self._check_information_leakage(file_path)
        
        # 백업 파일 스캔
        self._check_backup_files()
        
        # 결과 출력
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
    
    # ========== CI: Code Injection 점검 ==========
    def _check_code_injection(self, file_path: Path):
        """CI: 코드 인젝션 취약점 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 1. LDAP Injection 패턴
            ldap_patterns = [
                r'new\s+LdapContext\s*\(',
                r'ctx\.search\s*\([^)]*\+',
                r'SearchControls\s*\(',
            ]
            
            # 2. OS Command Injection 패턴
            os_command_patterns = [
                r'Runtime\.getRuntime\(\)\.exec\s*\(',
                r'ProcessBuilder\s*\(',
                r'exec\s*\(',
                r'system\s*\(',
                r'shell_exec\s*\(',
                r'passthru\s*\(',
                r'popen\s*\(',
                r'subprocess\.',
            ]
            
            # 3. SSTI (Server-Side Template Injection) 패턴
            ssti_patterns = [
                r'render_template_string\s*\([^)]*\+',
                r'Template\s*\([^)]*\+',
                r'eval\s*\(',
            ]
            
            # 4. XPath Injection 패턴
            xpath_patterns = [
                r'xpath\.evaluate\s*\([^)]*\+',
                r'selectNodes\s*\([^)]*\+',
            ]
            
            all_patterns = {
                'LDAP Injection': ldap_patterns,
                'OS Command Injection': os_command_patterns,
                'SSTI': ssti_patterns,
                'XPath Injection': xpath_patterns
            }
            
            for injection_type, patterns in all_patterns.items():
                for i, line in enumerate(lines, 1):
                    for pattern in patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            # 입력값 검증이 있는지 확인
                            if not self._has_input_validation(lines, i-1):
                                self.results['CI'].append({
                                    'file': str(file_path),
                                    'line': i,
                                    'type': injection_type,
                                    'code': line.strip(),
                                    'severity': '상',
                                    'description': f'{injection_type} 가능성 - 입력값 검증 필요'
                                })
        
        except Exception as e:
            print(f"[오류] CI 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== SI: SQL Injection 점검 ==========
    def _check_sql_injection(self, file_path: Path):
        """SI: SQL 인젝션 취약점 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # SQL 쿼리 패턴 (문자열 연결 사용)
            sql_concat_patterns = [
                r'(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s+.*\+',
                r'(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s+.*\&',
                r'(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s+.*\.',
                r'executeQuery\s*\([^)]*\+',
                r'executeUpdate\s*\([^)]*\+',
                r'createStatement\s*\(',
                r'mysql_query\s*\([^)]*\$',
                r'mysqli_query\s*\([^)]*\$',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in sql_concat_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # Prepared Statement 사용 여부 확인
                        if not self._uses_prepared_statement(lines, i-1):
                            self.results['SI'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': 'SQL Injection 가능성 - Prepared Statement 사용 필요'
                            })
        
        except Exception as e:
            print(f"[오류] SI 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== XS: Cross-Site Scripting 점검 ==========
    def _check_xss(self, file_path: Path):
        """XS: 크로스사이트 스크립트 취약점 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # XSS 취약점 패턴
            xss_patterns = [
                # JSP/Java
                r'out\.print(ln)?\s*\([^)]*request\.getParameter',
                r'response\.getWriter\(\)\.write\s*\([^)]*request\.getParameter',
                r'\$\{.*param\.',
                
                # PHP
                r'echo\s+\$_(GET|POST|REQUEST|COOKIE)',
                r'print\s+\$_(GET|POST|REQUEST|COOKIE)',
                
                # ASP.NET
                r'Response\.Write\s*\([^)]*Request\[',
                
                # JavaScript
                r'innerHTML\s*=\s*.*',
                r'document\.write\s*\(',
                
                # Python
                r'render_template\s*\([^)]*request\.',
                r'return\s+.*request\.',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in xss_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # HTML 인코딩 함수 사용 여부 확인
                        if not self._has_html_encoding(lines, i-1):
                            self.results['XS'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': 'XSS 가능성 - HTML 인코딩 처리 필요'
                            })
        
        except Exception as e:
            print(f"[오류] XS 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== IL: Information Leakage 점검 ==========
    def _check_information_leakage(self, file_path: Path):
        """IL: 정보 누출 취약점 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 1. 주석 내 민감 정보 패턴
            sensitive_patterns = [
                r'(password|pwd|passwd)\s*[:=]\s*[\'"]?\w+',
                r'(api[_-]?key|apikey)\s*[:=]\s*[\'"]?\w+',
                r'(secret|token)\s*[:=]\s*[\'"]?\w+',
                r'\d{6}-\d{7}',  # 주민등록번호
                r'\d{4}-\d{4}-\d{4}-\d{4}',  # 카드번호
                r'\d{2,3}-\d{3,4}-\d{4}',  # 전화번호
            ]
            
            # 2. 디버그 코드 패턴
            debug_patterns = [
                r'console\.log\s*\(',
                r'System\.out\.print(ln)?\s*\(',
                r'print_r\s*\(',
                r'var_dump\s*\(',
                r'printStackTrace\s*\(',
                r'echo\s+.*\$_',
            ]
            
            for i, line in enumerate(lines, 1):
                # 주석 확인
                if '//' in line or '/*' in line or '#' in line or '<!--' in line:
                    for pattern in sensitive_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            self.results['IL'].append({
                                'file': str(file_path),
                                'line': i,
                                'type': '주석 내 민감정보',
                                'code': line.strip()[:100],
                                'severity': '상',
                                'description': '주석에 민감한 정보 노출'
                            })
                
                # 디버그 코드 확인
                for pattern in debug_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        self.results['IL'].append({
                            'file': str(file_path),
                            'line': i,
                            'type': '디버그 코드',
                            'code': line.strip()[:100],
                            'severity': '중',
                            'description': '운영 환경에서 디버그 코드 제거 필요'
                        })
        
        except Exception as e:
            print(f"[오류] IL 점검 중 에러 발생 ({file_path}): {e}")
    
    def _check_backup_files(self):
        """IL: 백업 파일 존재 여부 점검"""
        if not self.target_path.is_dir():
            return
        
        for ext in self.backup_extensions:
            backup_files = list(self.target_path.rglob(f'*{ext}'))
            for backup_file in backup_files:
                self.results['IL'].append({
                    'file': str(backup_file),
                    'line': 0,
                    'type': '백업 파일',
                    'code': backup_file.name,
                    'severity': '상',
                    'description': f'불필요한 백업 파일 존재 - 삭제 필요'
                })
    
    # ========== 헬퍼 메서드 ==========
    def _has_input_validation(self, lines: List[str], line_idx: int) -> bool:
        """입력값 검증 여부 확인"""
        # 앞뒤 5줄 내에서 검증 로직 확인
        start = max(0, line_idx - 5)
        end = min(len(lines), line_idx + 6)
        context = '\n'.join(lines[start:end])
        
        validation_patterns = [
            r'validate',
            r'sanitize',
            r'escape',
            r'filter',
            r'Pattern\.matches',
            r'preg_match',
            r're\.match',
        ]
        
        for pattern in validation_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _uses_prepared_statement(self, lines: List[str], line_idx: int) -> bool:
        """Prepared Statement 사용 여부 확인"""
        start = max(0, line_idx - 10)
        end = min(len(lines), line_idx + 3)
        context = '\n'.join(lines[start:end])
        
        prepared_patterns = [
            r'prepareStatement',
            r'PreparedStatement',
            r'mysqli_prepare',
            r'PDO::prepare',
            r'\?\s*,',
            r'setString',
            r'setInt',
        ]
        
        for pattern in prepared_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_html_encoding(self, lines: List[str], line_idx: int) -> bool:
        """HTML 인코딩 함수 사용 여부 확인"""
        start = max(0, line_idx - 5)
        end = min(len(lines), line_idx + 3)
        context = '\n'.join(lines[start:end])
        
        encoding_patterns = [
            r'escapeHtml',
            r'htmlspecialchars',
            r'htmlentities',
            r'encodeForHTML',
            r'sanitizeInput',
            r'HtmlEncode',
            r'escape\(',
        ]
        
        for pattern in encoding_patterns:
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
        
        print(f"\n[CI] Code Injection: {len(self.results['CI'])}건")
        print(f"[SI] SQL Injection: {len(self.results['SI'])}건")
        print(f"[XS] Cross-Site Scripting: {len(self.results['XS'])}건")
        print(f"[IL] Information Leakage: {len(self.results['IL'])}건")
        print(f"\n총 {total_issues}건의 취약점이 발견되었습니다.")
        
        # 상세 결과
        for vuln_type, issues in self.results.items():
            if issues:
                print(f"\n{'=' * 70}")
                print(f"[{vuln_type}] 상세 내역")
                print('=' * 70)
                
                for idx, issue in enumerate(issues, 1):
                    print(f"\n{idx}. {issue.get('type', vuln_type)}")
                    print(f"   파일: {issue['file']}")
                    if issue.get('line', 0) > 0:
                        print(f"   라인: {issue['line']}")
                    print(f"   심각도: {issue['severity']}")
                    print(f"   설명: {issue['description']}")
                    if issue.get('code'):
                        print(f"   코드: {issue['code']}")

def main():
    """메인 함수"""
    if len(sys.argv) < 2:
        print("사용법: python web_27_injection_xss.py <점검대상경로>")
        sys.exit(1)
    
    target_path = sys.argv[1]
    
    if not os.path.exists(target_path):
        print(f"[오류] 경로를 찾을 수 없습니다: {target_path}")
        sys.exit(1)
    
    checker = InjectionXSSChecker(target_path)
    results = checker.run_all_checks()
    
    # 결과를 파일로 저장 (선택적)
    # import json
    # with open('web27_results.json', 'w', encoding='utf-8') as f:
    #     json.dump(results, f, ensure_ascii=False, indent=2)

if __name__ == "__main__":
    main()
