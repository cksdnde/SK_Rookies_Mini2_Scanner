# 1.6 사용자 계정 개별화
# 서비스 계정이 별도로 존재하는지(공유 root만 쓰는지) 확인

# modules/db/db_005.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-005"
    item_name = "1.6 DB 사용자 계정을 개별적으로 부여하여 사용"
    severity = "M"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    sql = """
        SELECT user, host
        FROM mysql.user
        ORDER BY user, host
    """
    rows = query_all(target_info, sql)

    users = {(r.get("user"), r.get("host")) for r in rows}

    # 예시 기준: app_user 같은 서비스 계정 존재 유무 체크(환경에 맞게 이름 바꿔도 됨)
    has_app = any(u for (u, h) in users if u and u not in ("root",))
    if not has_app:
        details.append("root 외 별도 서비스/사용자 계정이 확인되지 않음(계정 공유 가능성)")

    # root가 여러 host로 존재하면 공유/원격 가능성 증가
    root_hosts = [h for (u, h) in users if u == "root"]
    if len(root_hosts) > 1:
        details.append(f"root 계정이 여러 host에 존재({root_hosts}) - 계정 분리/통제 필요")

    return severity, code, item_name, details
