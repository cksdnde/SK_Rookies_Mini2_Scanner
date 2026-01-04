# 4.3 안전한 버전 사용(패치)
# 버전 확인 후 구버전이면 취약(실습용 기준: 5.x는 취약으로 처리)

# modules/db/db_009.py
from .db_common import query_one, safe_db_target

def check(client, target_info):
    code = "DB-009"
    item_name = "4.3 보안에 취약하지 않은 버전의 데이터베이스를 사용"
    severity = "H"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    row = query_one(target_info, "SELECT VERSION() AS v;")
    v = (row.get("v") if row else "") or ""

    if v.startswith("5."):
        details.append(f"MySQL 구버전 사용 중 (VERSION={v})")
    elif not v:
        details.append("VERSION 조회 실패(접속/권한/DB 상태 확인 필요)")

    return severity, code, item_name, details
