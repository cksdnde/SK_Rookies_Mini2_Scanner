-- [4.3] DBMS 버전 확인
SELECT '4.3_version' AS item, VERSION() AS result;

-- [1.2][2.1] 계정 및 접속 위치 확인
SELECT user, host, account_locked
FROM mysql.user
ORDER BY user, host;

-- [2.1] root 원격 접속 허용 여부
SELECT user, host
FROM mysql.user
WHERE user='root' AND host <> 'localhost';

-- [1.3] 비밀번호 정책 확인
SHOW VARIABLES LIKE 'validate_password%';
SHOW VARIABLES LIKE 'default_password_lifetime';

-- 익명 계정 확인
SELECT user, host
FROM mysql.user
WHERE user='';
