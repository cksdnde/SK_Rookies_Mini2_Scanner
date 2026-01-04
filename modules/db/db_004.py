# 1.4 관리자 권한 최소화
# 서비스/일반 계정에 과도한 권한(SUPER, ALL PRIVILEGES 등) 존재 여부

# modules/db/db_004.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-004"
    item_name = "1.4 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 허용"
    severity = "H"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    # MySQL 8+ 에서는 mysql.user 권한 컬럼이 달라질 수 있어서 grants를 직접 확인하는 방식 사용
    # 'GRANTEE' 형식: `'user'@'host'`
    sql = """
        SELECT GRANTEE, PRIVILEGE_TYPE
        FROM information_schema.USER_PRIVILEGES
        WHERE PRIVILEGE_TYPE IN ('SUPER', 'ALL PRIVILEGES', 'SYSTEM_USER', 'SHUTDOWN', 'RELOAD')
        ORDER BY GRANTEE, PRIVILEGE_TYPE
    """
    rows = query_all(target_info, sql)

    for r in rows:
        details.append(f"관리자급 권한 부여 확인 ({r.get('GRANTEE')} - {r.get('PRIVILEGE_TYPE')})")

    return severity, code, item_name, details
