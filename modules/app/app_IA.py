import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

SENSITIVE_FUNCTIONS = [
    r"function\s+(delete|remove|update|modify|admin)",
    r"def\s+(delete|remove|update|modify|admin)",
    r"public\s+\w+\s+(delete|remove|update|modify|admin)",
]

AUTH_CHECK_PATTERNS = [
    r"if\s*\(\s*!.*session",
    r"if\s*\(\s*!.*authenticated",
    r"if\s*\(\s*!.*logged",
    r"@login_required",
    r"@authenticated",
    r"checkAuth",
    r"isAuthenticated",
    r"requireAuth",
]

ADMIN_PATTERNS = [
    r"/admin",
    r"admin\.php",
    r"admin\.jsp",
    r"AdminController",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_auth_check(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 5)
    context = "\n".join(lines[start:end])
    for pattern in AUTH_CHECK_PATTERNS:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _has_two_factor_auth(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])
    two_factor_patterns = [r"otp", r"two.*factor", r"2fa", r"sms", r"email"]
    for pattern in two_factor_patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def check(client, target_info):
    code = "IA"
    item_name = "불충분한 인증 절차"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in SENSITIVE_FUNCTIONS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_auth_check(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 인증 절차 없이 민감 기능 접근 가능 | {line.strip()}"
                        )
                    break

        for i, line in enumerate(lines, 1):
            for pattern in ADMIN_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_two_factor_auth(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 관리자 페이지 2차 인증 미사용 | {line.strip()}"
                        )
                    break

    return severity, code, item_name, details
