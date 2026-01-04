# 2.2 시스템 테이블 접근 통제
# 일반/서비스 계정이 mysql.* 같은 시스템 DB에 접근 권한을 가졌는지 확인

# modules/db/db_007.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-007"
    item_name = "2.2 DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정"
    severity = "H"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    # mysql 스키마(시스템 DB)에 대한 권한 확인
    sql = """
        SELECT GRANTEE, TABLE_SCHEMA, PRIVILEGE_TYPE
        FROM information_schema.SCHEMA_PRIVILEGES
        WHERE TABLE_SCHEMA IN ('mysql', 'information_schema', 'performance_schema', 'sys')
        ORDER BY GRANTEE, TABLE_SCHEMA, PRIVILEGE_TYPE
    """
    rows = query_all(target_info, sql)

    # root는 시스템 접근이 당연하므로 제외하고 의심 계정만 기록(단, 환경에 따라 조정 가능)
    for r in rows:
        grantee = r.get("GRANTEE", "")
        if "'root'@" in grantee:
            continue
        details.append(f"시스템 스키마 권한 부여 확인 ({grantee} on {r.get('TABLE_SCHEMA')} : {r.get('PRIVILEGE_TYPE')})")

    return severity, code, item_name, details
