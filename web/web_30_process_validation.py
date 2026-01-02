#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
웹 애플리케이션 진단 모듈 30: 프로세스 검증 점검
- PV: Process Validation (프로세스 검증 누락)

2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 기준
"""

import os
import re
import sys
from pathlib import Path
from typing import List, Dict

class ProcessValidationChecker:
    """프로세스 검증 취약점 점검 클래스"""
    
    def __init__(self, target_path: str):
        self.target_path = Path(target_path)
        self.results = {
            'PV': []  # Process Validation
        }
        
        self.code_extensions = {
            '.java', '.jsp', '.php', '.py', '.cs', '.aspx',
            '.js', '.ts', '.go', '.rb'
        }
    
    def run_all_checks(self) -> Dict:
        """모든 점검 실행"""
        print("=" * 70)
        print("웹 애플리케이션 진단 모듈 30: 프로세스 검증 점검")
        print("=" * 70)
        
        source_files = self._find_source_files()
        
        for file_path in source_files:
            self._check_process_flow_validation(file_path)
            self._check_price_validation(file_path)
            self._check_step_validation(file_path)
            self._check_referer_validation(file_path)
        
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
    
    # ========== PV: 프로세스 흐름 검증 ==========
    def _check_process_flow_validation(self, file_path: Path):
        """프로세스 흐름 검증 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 단계별 프로세스가 필요한 기능 패턴
            multi_step_patterns = [
                r'(step|phase|stage)\s*[=:]\s*["\']?\d+',
                r'checkout',
                r'payment',
                r'order',
                r'purchase',
                r'register',
                r'wizard',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in multi_step_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # 이전 단계 검증이 있는지 확인
                        if not self._has_previous_step_check(lines, i-1):
                            self.results['PV'].append({
                                'file': str(file_path),
                                'line': i,
                                'type': '프로세스 흐름',
                                'code': line.strip(),
                                'severity': '상',
                                'description': '이전 단계 완료 여부 검증 없이 다음 단계 진행 가능'
                            })
        
        except Exception as e:
            print(f"[오류] 프로세스 흐름 검증 중 에러 발생 ({file_path}): {e}")
    
    # ========== PV: 가격 변조 검증 ==========
    def _check_price_validation(self, file_path: Path):
        """가격 변조 검증 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # 가격 관련 파라미터 패턴
            price_patterns = [
                r'(price|amount|cost|total)\s*=\s*request\.',
                r'(price|amount|cost|total)\s*=\s*\$_(GET|POST|REQUEST)',
                r'(price|amount|cost|total)\s*=\s*params\[',
                r'getParameter\s*\(\s*["\']price',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in price_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # 서버 사이드 가격 검증이 있는지 확인
                        if not self._has_server_side_price_check(lines, i-1):
                            self.results['PV'].append({
                                'file': str(file_path),
                                'line': i,
                                'type': '가격 변조',
                                'code': line.strip(),
                                'severity': '상',
                                'description': '클라이언트에서 전달받은 가격을 서버에서 재검증하지 않음'
                            })
        
        except Exception as e:
            print(f"[오류] 가격 검증 중 에러 발생 ({file_path}): {e}")
    
    # ========== PV: 단계 검증 ==========
    def _check_step_validation(self, file_path: Path):
        """단계별 검증 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # URL 직접 접근 가능한 중요 기능
            protected_functions = [
                r'confirm',
                r'complete',
                r'finalize',
                r'submit',
                r'approve',
                r'delete',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in protected_functions:
                    # 함수 정의나 라우팅 패턴 확인
                    if re.search(r'(function|def|@RequestMapping|@GetMapping|@PostMapping|Route)\s+.*' + pattern, 
                                line, re.IGNORECASE):
                        # 세션이나 토큰 검증이 있는지 확인
                        if not self._has_state_validation(lines, i-1):
                            self.results['PV'].append({
                                'file': str(file_path),
                                'line': i,
                                'type': '단계 검증',
                                'code': line.strip(),
                                'severity': '상',
                                'description': 'URL 직접 접근 가능 - 세션/토큰 기반 프로세스 검증 필요'
                            })
        
        except Exception as e:
            print(f"[오류] 단계 검증 중 에러 발생 ({file_path}): {e}")
    
    # ========== PV: Referer 검증 ==========
    def _check_referer_validation(self, file_path: Path):
        """Referer 헤더 검증 점검"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # Referer 검증 사용 패턴
            referer_patterns = [
                r'getHeader\s*\(\s*["\']referer',
                r'\$_SERVER\s*\[\s*["\']HTTP_REFERER',
                r'request\.headers\[.referer',
            ]
            
            for i, line in enumerate(lines, 1):
                for pattern in referer_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        # Referer만으로 검증하는 경우 (취약)
                        if self._only_uses_referer(lines, i-1):
                            self.results['PV'].append({
                                'file': str(file_path),
                                'line': i,
                                'type': 'Referer 검증',
                                'code': line.strip(),
                                'severity': '중',
                                'description': 'Referer 헤더만으로 검증 - 우회 가능 (토큰 기반 검증 권장)'
                            })
        
        except Exception as e:
            print(f"[오류] Referer 검증 중 에러 발생 ({file_path}): {e}")
    
    # ========== 헬퍼 메서드 ==========
    def _has_previous_step_check(self, lines: List[str], line_idx: int) -> bool:
        """이전 단계 검증 존재 여부"""
        start = max(0, line_idx - 15)
        end = min(len(lines), line_idx + 10)
        context = '\n'.join(lines[start:end])
        
        validation_patterns = [
            r'session.*step',
            r'session.*completed',
            r'if.*!.*session',
            r'check.*previous',
            r'validate.*step',
            r'step.*validation',
            r'prerequisite',
        ]
        
        for pattern in validation_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_server_side_price_check(self, lines: List[str], line_idx: int) -> bool:
        """서버 사이드 가격 검증 존재 여부"""
        start = max(0, line_idx - 10)
        end = min(len(lines), line_idx + 20)
        context = '\n'.join(lines[start:end])
        
        validation_patterns = [
            r'(database|db|repository).*getPrice',
            r'fetchPrice.*from',
            r'SELECT.*price.*FROM',
            r'calculatePrice\s*\(',
            r'getProductPrice\s*\(',
            r'price.*!=.*expected',
            r'validatePrice\s*\(',
        ]
        
        for pattern in validation_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _has_state_validation(self, lines: List[str], line_idx: int) -> bool:
        """상태 검증 존재 여부 (세션, 토큰)"""
        start = max(0, line_idx - 15)
        end = min(len(lines), line_idx + 15)
        context = '\n'.join(lines[start:end])
        
        validation_patterns = [
            r'session\.',
            r'Session\[',
            r'\$_SESSION',
            r'token',
            r'csrf',
            r'state',
            r'nonce',
            r'checkState\s*\(',
            r'validateToken\s*\(',
        ]
        
        for pattern in validation_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return True
        return False
    
    def _only_uses_referer(self, lines: List[str], line_idx: int) -> bool:
        """Referer만 사용하는지 확인 (다른 검증 수단이 없는지)"""
        start = max(0, line_idx - 10)
        end = min(len(lines), line_idx + 10)
        context = '\n'.join(lines[start:end])
        
        # 다른 검증 수단이 있는지 확인
        other_validation_patterns = [
            r'token',
            r'csrf',
            r'session',
            r'nonce',
        ]
        
        for pattern in other_validation_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return False  # 다른 검증 수단이 있으면 OK
        
        # Referer 검증만 있으면 취약
        return True
    
    # ========== 결과 출력 ==========
    def _print_results(self):
        """점검 결과 출력"""
        print("\n" + "=" * 70)
        print("점검 결과 요약")
        print("=" * 70)
        
        total_issues = len(self.results['PV'])
        
        print(f"\n[PV] Process Validation: {total_issues}건")
        print(f"\n총 {total_issues}건의 취약점이 발견되었습니다.")
        
        # 취약점 타입별 통계
        if total_issues > 0:
            type_stats = {}
            for issue in self.results['PV']:
                issue_type = issue.get('type', 'Unknown')
                type_stats[issue_type] = type_stats.get(issue_type, 0) + 1
            
            print("\n[취약점 유형별 통계]")
            for issue_type, count in type_stats.items():
                print(f"  - {issue_type}: {count}건")
        
        # 상세 결과
        if self.results['PV']:
            print(f"\n{'=' * 70}")
            print("[PV] 상세 내역")
            print('=' * 70)
            
            for idx, issue in enumerate(self.results['PV'], 1):
                print(f"\n{idx}. {issue['type']}")
                print(f"   파일: {issue['file']}")
                if issue.get('line', 0) > 0:
                    print(f"   라인: {issue['line']}")
                print(f"   심각도: {issue['severity']}")
                print(f"   설명: {issue['description']}")
                if issue.get('code'):
                    print(f"   코드: {issue['code']}")
                
                # 조치 권고사항
                print(f"   조치: {self._get_recommendation(issue['type'])}")
    
    def _get_recommendation(self, issue_type: str) -> str:
        """취약점 유형별 조치 권고사항"""
        recommendations = {
            '프로세스 흐름': '세션에 단계 완료 여부를 저장하고 다음 단계 진행 전 검증',
            '가격 변조': '서버 데이터베이스에서 가격을 조회하여 클라이언트 입력값과 비교 검증',
            '단계 검증': '세션 또는 토큰 기반으로 프로세스 진행 상태를 검증',
            'Referer 검증': 'Referer 대신 CSRF 토큰이나 상태 토큰 사용 권장'
        }
        return recommendations.get(issue_type, '적절한 검증 로직 구현 필요')

def main():
    """메인 함수"""
    if len(sys.argv) < 2:
        print("사용법: python web_30_process_validation.py <점검대상경로>")
        sys.exit(1)
    
    target_path = sys.argv[1]
    
    if not os.path.exists(target_path):
        print(f"[오류] 경로를 찾을 수 없습니다: {target_path}")
        sys.exit(1)
    
    checker = ProcessValidationChecker(target_path)
    results = checker.run_all_checks()

if __name__ == "__main__":
    main()
