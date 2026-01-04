# 3.5 GRANT OPTION 제한
# 권한을 재부여할 수 있는 권한(GRANT OPTION)이 일반 계정에 있으면 취약

# modules/db/db_008.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-008"
    item_name = "3.5 인가되지 않은 GRANT OPTION 사용 제한"
    severity = "H"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    sql = """
        SELECT GRANTEE, PRIVILEGE_TYPE, IS_GRANTABLE
        FROM information_schema.USER_PRIVILEGES
        WHERE IS_GRANTABLE = 'YES'
        ORDER BY GRANTEE, PRIVILEGE_TYPE
    """
    rows = query_all(target_info, sql)

    for r in rows:
        grantee = r.get("GRANTEE", "")
        # root는 제외(관리자)
        if "'root'@" in grantee:
            continue
        details.append(f"GRANT OPTION 가능 계정 확인 ({grantee} - {r.get('PRIVILEGE_TYPE')})")

    return severity, code, item_name, details
