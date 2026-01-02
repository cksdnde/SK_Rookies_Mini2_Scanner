#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
웹 애플리케이션 소스코드 진단 도구
2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 기준

진단 범위: WEB-27 ~ WEB-30 (소스코드 취약점만)
"""

import sys
import os

# 현재 디렉토리를 sys.path에 추가
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import web_27_injection_xss
import web_28_auth_authz
import web_29_ssrf_fileupload
import web_30_process_validation

def main():
    print("=" * 80)
    print("주요정보통신기반시설 기술적 취약점 분석·평가 상세가이드 기반")
    print("웹 애플리케이션 소스코드 진단 Python 스크립트")
    print("ShieldUs Team 28 - 일부 구성원 담당")
    print("=" * 80)
    print("")
    
    # 웹 애플리케이션 소스코드 경로 확인
    if len(sys.argv) < 2:
        print("사용법: python source_diagnosis.py <웹_애플리케이션_소스코드_경로>")
        print("예시: python source_diagnosis.py C:\\Users\\user\\Desktop\\myproject\\routes")
        print("")
        print("※ 이 스크립트는 소스코드 진단만 수행합니다 (WEB-27~30)")
        print("   Nginx 설정 점검은 remote_diagnosis.py를 사용하세요")
        print("   전체 진단은 full_diagnosis.py를 사용하세요")
        sys.exit(1)
    
    webapp_path = sys.argv[1]
    print(f"웹 애플리케이션 소스코드 경로: {webapp_path}")
    print("=" * 80)
    print("")

    # ========== 웹 애플리케이션 진단 (WEB-27 ~ WEB-30) ==========
    print("[웹 애플리케이션 소스코드 진단 (WEB-27 ~ WEB-30)]")
    print(f"대상: {webapp_path}")
    print("-" * 80)
    
    # 각 모듈에 소스코드 경로를 전달
    original_argv = sys.argv.copy()
    sys.argv = ['', webapp_path]
    
    try:
        web_27_injection_xss.main()
        print("")
        web_28_auth_authz.main()
        print("")
        web_29_ssrf_fileupload.main()
        print("")
        web_30_process_validation.main()
    finally:
        sys.argv = original_argv

    print("")
    print("=" * 80)
    print("소스코드 진단 완료")
    print("=" * 80)
    print("")

if __name__ == "__main__":
    main()
