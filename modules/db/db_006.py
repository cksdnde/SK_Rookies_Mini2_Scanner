# 2.1 원격 접속(IP/Host) 제한 
# host='%' 계정 존재 여부(원격 전체 허용)

# modules/db/db_006.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-006"
    item_name = "2.1 원격에서 DB 서버로의 접속 제한"
    severity = "H"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    sql = """
        SELECT user, host
        FROM mysql.user
        WHERE host = '%%'
        ORDER BY user
    """
    rows = query_all(target_info, sql)

    for r in rows:
        details.append(f"원격 전체 허용 계정 존재 ({r.get('user')}@{r.get('host')})")

    return severity, code, item_name, details
