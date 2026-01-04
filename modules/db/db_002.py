# 1.2 불필요 계정 제거/잠금
# 익명계정, test 계정 등 존재 여부 점검

# modules/db/db_002.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-002"
    item_name = "1.2 데이터베이스의 불필요 계정을 제거하거나, 잠금설정 후 사용"
    severity = "H"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    sql = """
        SELECT user, host, account_locked
        FROM mysql.user
        WHERE user='' OR user IN ('test')
        ORDER BY user, host
    """
    rows = query_all(target_info, sql)

    for r in rows:
        u = r.get("user", "")
        h = r.get("host", "")
        locked = r.get("account_locked", "N/A")
        details.append(f"불필요/의심 계정 존재 ({u or '[anonymous]'}@{h}, locked={locked})")

    return severity, code, item_name, details
