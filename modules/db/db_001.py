# 1.1 기본 계정 패스워드/정책 변경
# root 같은 기본 계정이 원격 허용/위험 상태면 취약(실습에서는 “기본 계정 통제”를 이렇게 판정)

# modules/db/db_001.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-001"
    item_name = "1.1 기본 계정의 패스워드/정책 등을 변경하여 사용"
    severity = "H"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    sql = """
        SELECT user, host
        FROM mysql.user
        WHERE user IN ('root')
        ORDER BY host
    """
    rows = query_all(target_info, sql)

    if not rows:
        details.append("root 계정이 존재하지 않음(환경에 따라 정상일 수 있으나 확인 필요)")
        return severity, code, item_name, details

    for r in rows:
        if r.get("host") == "%":
            details.append("root 계정이 모든 호스트(%)에서 접속 가능 - 기본 계정 통제 미흡")

    return severity, code, item_name, details
