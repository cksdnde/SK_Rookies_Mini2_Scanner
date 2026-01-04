# Linux OS 보안 취약점 자동 진단 모듈

## 개요
주요정보통신기반시설 기술적 취약점 분석·평가 가이드(2026)의 Unix 서버 진단 항목을 자동화한 모듈입니다.

## 진단 항목 (총 67개)

### 1. 계정 관리 (OS-001 ~ OS-013) - 13개
- OS-001: root 계정 원격 접속 제한
- OS-002: 비밀번호 관리정책 설정
- OS-003: 계정 잠금 임계값 설정
- OS-004: 비밀번호 파일 보호
- OS-005: root 이외의 UID가 '0' 금지
- OS-006: 사용자 계정 su 기능 제한
- OS-007: 불필요한 계정 제거
- OS-008: 관리자 그룹에 최소한의 계정 포함
- OS-009: 계정이 존재하지 않는 GID 금지
- OS-010: 동일한 UID 금지
- OS-011: 사용자 Shell 점검
- OS-012: 세션 종료 시간 설정
- OS-013: 안전한 비밀번호 암호화 알고리즘 사용

### 2. 파일 및 디렉터리 관리 (OS-014 ~ OS-033) - 20개
*(추후 구현)*

### 3. 서비스 관리 (OS-034 ~ OS-063) - 30개
*(추후 구현)*

### 4. 패치 관리 (OS-064) - 1개
*(추후 구현)*

### 5. 로그 관리 (OS-065 ~ OS-067) - 3개
*(추후 구현)*

## 설치 및 환경 설정

### 필수 패키지 설치
OS 진단 모듈은 **Paramiko** 라이브러리만 필요합니다.
```bash
# Paramiko 설치 (SSH 원격 연결용)
pip install paramiko --break-system-packages
```

### 설치 확인
```bash
python -c "import paramiko; print('Paramiko 설치 완료!')"
```

### 사용하는 라이브러리

#### 기본 내장 라이브러리 (설치 불필요)
- `os`: 운영체제 기능
- `sys`: 시스템 관련
- `argparse`: 명령행 인자 처리
- `logging`: 로그 기록
- `datetime`: 날짜/시간 처리
- `importlib.util`: 모듈 동적 로딩
- `xml.etree.ElementTree`: XML 파싱

#### 외부 라이브러리 (설치 필요)
- `paramiko`: SSH 원격 연결 및 명령 실행

## 사용 방법

### serverList.xml 설정 예시
```xml
<?xml version="1.0" encoding="UTF-8"?>
<Servers>
    <Server id="1">
        <host>192.168.1.100</host>
        <port>22</port>
        <user>admin</user>
        <password>password123</password>
        <os_type>linux</os_type>
    </Server>
</Servers>
```

### 실행 명령어
```bash
# 전체 OS 진단 실행
python main.py --xml serverList.xml --category os

# 특정 항목만 실행
python main.py --xml serverList.xml --category os --code os_001
```

## 모듈 구조
```
modules/os/
├── __init__.py          # 패키지 초기화
├── os_common.py         # 공통 함수 (SSH 연결, 파일 읽기 등)
├── os_001.py            # root 계정 원격 접속 제한
├── os_002.py            # 비밀번호 관리정책 설정
├── os_003.py            # 계정 잠금 임계값 설정
├── os_004.py            # 비밀번호 파일 보호
├── os_005.py            # root 이외의 UID가 '0' 금지
├── os_006.py            # 사용자 계정 su 기능 제한
├── os_007.py            # 불필요한 계정 제거
├── os_008.py            # 관리자 그룹에 최소한의 계정 포함
├── os_009.py            # 계정이 존재하지 않는 GID 금지
├── os_010.py            # 동일한 UID 금지
├── os_011.py            # 사용자 Shell 점검
├── os_012.py            # 세션 종료 시간 설정
└── os_013.py            # 안전한 비밀번호 암호화 알고리즘 사용
```

## 진단 함수 반환값
모든 진단 모듈의 `check()` 함수는 동일한 형식으로 반환합니다:
```python
return severity, code, item_name, details
```

- **severity**: 중요도 (`"H"`: 상, `"M"`: 중, `"L"`: 하)
- **code**: 항목 코드 (예: `"OS-001"`)
- **item_name**: 진단 항목명
- **details**: 취약점 상세 내용 리스트 (취약점 없으면 빈 리스트 `[]`)

## 주의사항
1. SSH 접속이 가능한 Linux 서버만 진단 가능
2. `sudo` 권한이 필요한 파일 접근 시 비밀번호 필요
3. `os_type`이 `"linux"`인 서버만 진단 수행
4. 방화벽에서 SSH 포트(22) 허용 필요
5. **네트워크 연결 필수**: 원격 서버에 SSH로 접속하므로 인터넷/내부망 연결 필요

## 로그 출력 예시
```
2026-01-02 09:30:15 [INFO] === 진단 시작: 분야[os] 대상파일[serverList.xml] ===
2026-01-02 09:30:16 [INFO] --- 진단 대상: Server_1(192.168.1.100) 시작 ---
2026-01-02 09:30:17 [CRITICAL] [HIGH] [OS-001] root 계정 원격 접속 제한 : SSH root 직접 접속 허용 (PermitRootLogin yes)
2026-01-02 09:30:18 [CRITICAL] [HIGH] [OS-002] 비밀번호 관리정책 설정 : 비밀번호 최소 길이 부족 (PASS_MIN_LEN=6, 권장 8자)
2026-01-02 09:30:19 [INFO] === 모든 진단이 완료되었습니다. 결과는 result 폴더를 확인하세요. ===
```

## 트러블슈팅

### 1. Paramiko 설치 오류
```bash
# --break-system-packages 옵션 사용
pip install paramiko --break-system-packages

# 또는 가상환경 사용
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install paramiko
```

### 2. SSH 연결 실패
- 서버 IP, 포트 확인
- 방화벽 설정 확인 (SSH 포트 22 허용 여부)
- 계정 정보(user/password) 확인

### 3. sudo 권한 오류
- serverList.xml에 입력한 계정이 sudo 권한을 가지고 있는지 확인
- `/etc/sudoers`에서 NOPASSWD 설정 또는 비밀번호 입력 권한 확인

## 작성자
보안 취약점 진단 자동화 프로젝트

## 라이선스
교육용 목적으로 작성됨