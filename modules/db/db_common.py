# modules/db/db_common.py
import pymysql

def _connect(target_info):
    return pymysql.connect(
        host=target_info["host"],
        port=int(target_info.get("port", 3306)),
        user=target_info["user"],
        password=target_info["password"],
        database=target_info.get("database", "mysql"),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=5,
        read_timeout=10,
        write_timeout=10,
    )

def query_all(target_info, sql, params=None):
    conn = _connect(target_info)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            return cur.fetchall()
    finally:
        conn.close()

def query_one(target_info, sql, params=None):
    rows = query_all(target_info, sql, params)
    return rows[0] if rows else None

def safe_db_target(target_info):
    # MySQL만 점검 대상으로 처리
    return target_info.get("db_type", "").lower() == "mysql"
