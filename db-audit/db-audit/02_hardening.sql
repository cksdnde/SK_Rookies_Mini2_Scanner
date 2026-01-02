-- [1.3] 비밀번호 정책 강화 (가능한 환경에서만)
SET GLOBAL validate_password.policy=STRONG;
SET GLOBAL validate_password.length=10;
SET GLOBAL validate_password.mixed_case_count=1;
SET GLOBAL validate_password.number_count=1;
SET GLOBAL validate_password.special_char_count=1;

-- 비밀번호 만료 정책(예: 90일)
SET GLOBAL default_password_lifetime = 90;

-- [1.2] 익명 계정 제거 (존재 시)
-- DROP USER ''@'localhost';
-- DROP USER ''@'%';

-- [2.1] root 원격 접속 차단 (존재 시)
-- DROP USER 'root'@'%';

-- [3.5] GRANT OPTION 회수 (서비스 계정 기준)
-- REVOKE GRANT OPTION FROM 'app_user'@'localhost';

-- [2.2] 시스템 테이블 접근 회수
-- REVOKE SELECT ON mysql.* FROM 'app_user'@'localhost';
