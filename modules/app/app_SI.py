import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

SQL_CONCAT_PATTERNS = [
    r"(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s+.*\+",
    r"(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s+.*\&",
    r"(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s+.*\.",
    r"executeQuery\s*\([^)]*\+",
    r"executeUpdate\s*\([^)]*\+",
    r"createStatement\s*\(",
    r"mysql_query\s*\([^)]*\$",
    r"mysqli_query\s*\([^)]*\$",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _uses_prepared_statement(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 3)
    context = "\n".join(lines[start:end])

    prepared_patterns = [
        r"prepareStatement",
        r"PreparedStatement",
        r"mysqli_prepare",
        r"PDO::prepare",
        r"\?\s*,",
        r"setString",
        r"setInt",
    ]

    for pattern in prepared_patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def check(client, target_info):
    code = "SI"
    item_name = "SQL 인젝션(SQL Injection)"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in SQL_CONCAT_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _uses_prepared_statement(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} SQL Injection 가능성 - Prepared Statement 사용 필요 | {line.strip()}"
                        )

    return severity, code, item_name, details
