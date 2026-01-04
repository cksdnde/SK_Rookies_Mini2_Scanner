# 1.3 비밀번호 사용기간/복잡도 정책
# validate_password / 만료 정책 확인

# modules/db/db_003.py
from .db_common import query_all, safe_db_target

def check(client, target_info):
    code = "DB-003"
    item_name = "1.3 패스워드의 사용기간 및 복잡도를 기관 정책에 맞도록 설정"
    severity = "M"
    details = []

    if not safe_db_target(target_info):
        return severity, code, item_name, details

    vars_sql = "SHOW VARIABLES LIKE 'validate_password%%';"
    rows = query_all(target_info, vars_sql)

    if not rows:
        details.append("validate_password 관련 설정을 조회할 수 없음(플러그인 미사용/권한 제한 가능)")
    else:
        # 최소 길이 점검(없으면 취약으로 기록)
        length = None
        policy = None
        for r in rows:
            if r.get("Variable_name") == "validate_password.length":
                length = int(r.get("Value", 0))
            if r.get("Variable_name") == "validate_password.policy":
                policy = r.get("Value")

        if length is not None and length < 10:
            details.append(f"비밀번호 최소 길이 미흡 (validate_password.length={length}, 권장 10 이상)")
        if policy is not None and str(policy).upper() in ("LOW", "0"):
            details.append(f"비밀번호 정책 강도 낮음 (validate_password.policy={policy})")

    life_sql = "SHOW VARIABLES LIKE 'default_password_lifetime';"
    life = query_all(target_info, life_sql)
    if life:
        val = str(life[0].get("Value", ""))
        # 0이면 만료 없음
        if val == "0":
            details.append("비밀번호 만료 정책 미설정(default_password_lifetime=0)")
    else:
        details.append("default_password_lifetime 조회 불가(권한/버전 차이 가능)")

    return severity, code, item_name, details
