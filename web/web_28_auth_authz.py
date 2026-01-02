#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
웹 애플리케이션 진단 모듈 28: 인증 및 권한 점검
- IA: Insufficient Authentication (불충분한 인증 절차)
- IN: Insufficient Authorization (불충분한 권한 검증)
- CF: Cross-Site Request Forgery (CSRF)
- IS: Insufficient Session Management (불충분한 세션 관리)
- BF: Brute Force (약한 비밀번호 정책)
- PR: Password Recovery (취약한 비밀번호 복구 절차)

2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 기준
"""

import os
import re
import sys
from pathlib import Path
from typing import List, Dict

class AuthAuthorizationChecker:
    """인증 및 권한 취약점 점검 클래스"""
    
    def __init__(self, target_path: str):
        self.target_path = Path(target_path)
        self.results = {
            'IA': [],  # Insufficient Authentication
            'IN': [],  # Insufficient Authorization
            'CF': [],  # CSRF
            'IS': [],  # Insufficient Session Management
            'BF': [],  # Brute Force
            'PR': []   # Password Recovery
        }
        
        self.code_extensions = {
            '.java', '.jsp', '.php', '.py', '.cs', '.aspx',
            '.js', '.ts', '.go', '.rb'
        }
    
    def run_all_checks(self) -> Dict:
        """모든 점검 실행"""
        print("=" * 70)
        print("웹 애플리케이션 진단 모듈 28: 인증 및 권한 점검")
        print("=" * 70)
        
        source_files = self._find_source_files()
        
        for file_path in source_files:
            self._check_authentication(file_path)
            self._check_authorization(file_path)
            self._check_csrf(file_path)
            self._check_session_management(file_path)
            self._check_password_policy(file_path)
            self._check_password_recovery(file_path)
        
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
    
    # ========== IA: Insufficient Authentication 점검 ==========
    def _check_authentication(self, file_path: Path):
        """IA: 불충분한 인증 절차 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 1. 로그인 없이 접근 가능한 페이지 패턴
            sensitive_functions = [
                r'function\s+(delete|remove|update|modify|admin)',
                r'def\s+(delete|remove|update|modify|admin)',
                r'public\s+\w+\s+(delete|remove|update|modify|admin)',
            ]
            
            # 2. 인증 체크 패턴 (있어야 함)
            auth_check_patterns = [
                r'if\s*\(\s*!.*session',
                r'if\s*\(\s*!.*authenticated',
                r'if\s*\(\s*!.*logged',
                r'@login_required',
                r'@authenticated',
                r'checkAuth',
                r'isAuthenticated',
                r'requireAuth',
            ]
            
            for i, line in enumerate(lines, 1):
                # 민감한 함수 발견 시
                for pattern in sensitive_functions:
                    if re.search(pattern, line, re.IGNORECASE):
                        # 주변에 인증 체크가 있는지 확인
                        if not self._has_auth_check(lines, i-1, auth_check_patterns):
                            self.results['IA'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': '인증 절차 없이 민감한 기능 접근 가능'
                            })
            
            # 3. 2차 인증 미사용 점검 (관리자 페이지)
            admin_patterns = [
                r'/admin',
                r'admin\.php',
                r'admin\.jsp',
                r'AdminController',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in admin_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        if not self._has_two_factor_auth(lines, i-1):
                            self.results['IA'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '중',
                                'description': '관리자 페이지 2차 인증 미사용'
                            })
        
        except Exception as e:
            print(f"[오류] IA 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== IN: Insufficient Authorization 점검 ==========
    def _check_authorization(self, file_path: Path):
        """IN: 불충분한 권한 검증 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 권한 검증이 필요한 기능
            privileged_operations = [
                r'(delete|remove).*user',
                r'(update|modify).*role',
                r'grant.*permission',
                r'admin.*action',
            ]
            
            # 권한 체크 패턴
            authz_patterns = [
                r'hasRole',
                r'hasPermission',
                r'checkPermission',
                r'isAdmin',
                r'canAccess',
                r'authorize',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in privileged_operations:
                    if re.search(pattern, line, re.IGNORECASE):
                        if not self._has_authorization_check(lines, i-1, authz_patterns):
                            self.results['IN'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': '권한 검증 없이 특권 작업 수행 가능'
                            })
        
        except Exception as e:
            print(f"[오류] IN 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== CF: CSRF 점검 ==========
    def _check_csrf(self, file_path: Path):
        """CF: CSRF 취약점 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # POST 요청 처리 패턴
            post_patterns = [
                r'method\s*=\s*["\']post["\']',
                r'@PostMapping',
                r'@POST',
                r'\$_POST',
                r'request\.method\s*==\s*["\']POST["\']',
            ]
            
            # CSRF 토큰 검증 패턴
            csrf_patterns = [
                r'csrf_token',
                r'csrfToken',
                r'_token',
                r'@CsrfToken',
                r'verifyCsrf',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in post_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        if not self._has_csrf_protection(lines, i-1, csrf_patterns):
                            self.results['CF'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': 'CSRF 토큰 검증 없는 POST 요청'
                            })
        
        except Exception as e:
            print(f"[오류] CF 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== IS: Insufficient Session Management 점검 ==========
    def _check_session_management(self, file_path: Path):
        """IS: 불충분한 세션 관리 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            issues = []
            
            # 1. 세션 타임아웃 설정 확인
            if 'session.timeout' in content or 'session_timeout' in content:
                timeout_patterns = [
                    r'timeout\s*[:=]\s*(\d+)',
                    r'maxInactiveInterval\s*\(\s*(\d+)',
                ]
                
                for i, line in enumerate(lines, 1):
                    for pattern in timeout_patterns:
                        match = re.search(pattern, line, re.IGNORECASE)
                        if match:
                            timeout_value = int(match.group(1))
                            # 30분(1800초) 이상이면 취약
                            if timeout_value > 1800:
                                self.results['IS'].append({
                                    'file': str(file_path),
                                    'line': i,
                                    'code': line.strip(),
                                    'severity': '중',
                                    'description': f'세션 타임아웃이 너무 김 ({timeout_value}초)'
                                })
            
            # 2. 세션 ID 재생성 확인
            login_patterns = [
                r'login\s*\(',
                r'authenticate\s*\(',
                r'doLogin',
            ]
            
            session_regenerate_patterns = [
                r'session\.regenerate',
                r'session_regenerate_id',
                r'regenerateSessionId',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in login_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        if not self._has_session_regeneration(lines, i-1, session_regenerate_patterns):
                            self.results['IS'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '중',
                                'description': '로그인 시 세션 ID 재생성 미사용'
                            })
            
            # 3. 쿠키 보안 속성 확인
            cookie_patterns = [
                r'setcookie\s*\(',
                r'Cookie\s*\(',
                r'addCookie\s*\(',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in cookie_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        if not self._has_secure_cookie_flags(lines, i-1):
                            self.results['IS'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': '쿠키에 HttpOnly, Secure, SameSite 속성 미설정'
                            })
        
        except Exception as e:
            print(f"[오류] IS 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== BF: Brute Force 점검 ==========
    def _check_password_policy(self, file_path: Path):
        """BF: 약한 비밀번호 정책 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 비밀번호 검증 패턴
            password_validation_patterns = [
                r'password.*length',
                r'validatePassword',
                r'checkPassword',
                r'password.*pattern',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in password_validation_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # 약한 정책 확인
                        if re.search(r'length\s*[<>=]+\s*[1-7]', line):
                            self.results['BF'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '중',
                                'description': '비밀번호 최소 길이가 너무 짧음 (8자 이상 권장)'
                            })
            
            # 로그인 실패 제한 확인
            login_attempt_patterns = [
                r'login.*attempt',
                r'failed.*login',
                r'login.*fail',
            ]
            
            has_rate_limit = False
            for line in lines:
                for pattern in login_attempt_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        has_rate_limit = True
                        break
            
            if not has_rate_limit and any('login' in line.lower() for line in lines):
                self.results['BF'].append({
                    'file': str(file_path),
                    'line': 0,
                    'code': '',
                    'severity': '상',
                    'description': '로그인 실패 횟수 제한 미적용'
                })
        
        except Exception as e:
            print(f"[오류] BF 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== PR: Password Recovery 점검 ==========
    def _check_password_recovery(self, file_path: Path):
        """PR: 취약한 비밀번호 복구 절차 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 비밀번호 복구 관련 패턴
            recovery_patterns = [
                r'reset.*password',
                r'forgot.*password',
                r'recover.*password',
            ]
            
            # 안전한 복구 절차 패턴
            safe_recovery_patterns = [
                r'token',
                r'verification',
                r'otp',
                r'two.*factor',
                r'email.*verify',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in recovery_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        if not self._has_safe_recovery(lines, i-1, safe_recovery_patterns):
                            self.results['PR'].append({
                                'file': str(file_path),
                                'line': i,
                                'code': line.strip(),
                                'severity': '상',
                                'description': '안전하지 않은 비밀번호 복구 절차 (토큰/인증 미사용)'
                            })
        
        except Exception as e:
            print(f"[오류] PR 점검 중 에러 발생 ({file_path}): {e}")
    
    # ========== 헬퍼 메서드 ==========
    def _has_auth_check(self, lines: List[str], line_idx: int, patterns: List[str]) -> bool:
        """인증 체크 존재 여부"""
        start = max(0, line_idx - 10)
        end = min(len(lines), line_idx + 5)
        context = '\n'.join(lines[start:end])
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_two_factor_auth(self, lines: List[str], line_idx: int) -> bool:
        """2차 인증 존재 여부"""
        start = max(0, line_idx - 20)
        end = min(len(lines), line_idx + 10)
        context = '\n'.join(lines[start:end])
        
        patterns = [r'otp', r'2fa', r'two.*factor', r'mfa']
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_authorization_check(self, lines: List[str], line_idx: int, patterns: List[str]) -> bool:
        """권한 체크 존재 여부"""
        start = max(0, line_idx - 10)
        end = min(len(lines), line_idx + 5)
        context = '\n'.join(lines[start:end])
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_csrf_protection(self, lines: List[str], line_idx: int, patterns: List[str]) -> bool:
        """CSRF 보호 존재 여부"""
        start = max(0, line_idx - 15)
        end = min(len(lines), line_idx + 15)
        context = '\n'.join(lines[start:end])
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_session_regeneration(self, lines: List[str], line_idx: int, patterns: List[str]) -> bool:
        """세션 재생성 존재 여부"""
        start = max(0, line_idx - 5)
        end = min(len(lines), line_idx + 10)
        context = '\n'.join(lines[start:end])
        
        for pattern in patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_secure_cookie_flags(self, lines: List[str], line_idx: int) -> bool:
        """쿠키 보안 플래그 존재 여부"""
        start = max(0, line_idx - 2)
        end = min(len(lines), line_idx + 5)
        context = '\n'.join(lines[start:end])
        
        # HttpOnly, Secure, SameSite 중 하나라도 있으면 OK
        flags = ['httponly', 'secure', 'samesite']
        for flag in flags:
            if flag in context.lower():
                return True
        return False
    
    def _has_safe_recovery(self, lines: List[str], line_idx: int, patterns: List[str]) -> bool:
        """안전한 복구 절차 존재 여부"""
        start = max(0, line_idx - 10)
        end = min(len(lines), line_idx + 20)
        context = '\n'.join(lines[start:end])
        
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
        
        print(f"\n[IA] Insufficient Authentication: {len(self.results['IA'])}건")
        print(f"[IN] Insufficient Authorization: {len(self.results['IN'])}건")
        print(f"[CF] Cross-Site Request Forgery: {len(self.results['CF'])}건")
        print(f"[IS] Insufficient Session Management: {len(self.results['IS'])}건")
        print(f"[BF] Brute Force: {len(self.results['BF'])}건")
        print(f"[PR] Password Recovery: {len(self.results['PR'])}건")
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
                        print(f"   코드: {issue['code']}")

def main():
    """메인 함수"""
    if len(sys.argv) < 2:
        print("사용법: python web_28_auth_authz.py <점검대상경로>")
        sys.exit(1)
    
    target_path = sys.argv[1]
    
    if not os.path.exists(target_path):
        print(f"[오류] 경로를 찾을 수 없습니다: {target_path}")
        sys.exit(1)
    
    checker = AuthAuthorizationChecker(target_path)
    results = checker.run_all_checks()

if __name__ == "__main__":
    main()
