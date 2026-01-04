import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

PRIVILEGED_OPERATIONS = [
    r"(delete|remove).*user",
    r"(update|modify).*role",
    r"grant.*permission",
    r"admin.*action",
]

AUTHZ_PATTERNS = [
    r"hasRole",
    r"hasPermission",
    r"checkPermission",
    r"isAdmin",
    r"canAccess",
    r"authorize",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_authorization_check(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 5)
    context = "\n".join(lines[start:end])
    for pattern in AUTHZ_PATTERNS:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def check(client, target_info):
    code = "IN"
    item_name = "불충분한 권한 검증"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in PRIVILEGED_OPERATIONS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_authorization_check(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 권한 검증 없이 특권 작업 수행 가능 | {line.strip()}"
                        )
                    break

    return severity, code, item_name, details
