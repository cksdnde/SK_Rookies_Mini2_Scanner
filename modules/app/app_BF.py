import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

PASSWORD_VALIDATION_PATTERNS = [
    r"password.*length",
    r"validatePassword",
    r"checkPassword",
    r"password.*pattern",
]

LOGIN_ATTEMPT_PATTERNS = [
    r"login.*attempt",
    r"failed.*login",
    r"login.*fail",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def check(client, target_info):
    code = "BF"
    item_name = "약한 비밀번호 정책"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        content = read_remote_file(client, file_path)
        if content is None:
            continue
        lines = content.splitlines()

        for i, line in enumerate(lines, 1):
            for pattern in PASSWORD_VALIDATION_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if re.search(r"length\s*[<>=]+\s*[1-7]", line):
                        details.append(
                            f"{file_path}:{i} 비밀번호 최소 길이가 너무 짧음 | {line.strip()}"
                        )
                    break

        has_rate_limit = False
        for line in lines:
            for pattern in LOGIN_ATTEMPT_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    has_rate_limit = True
                    break
            if has_rate_limit:
                break

        if not has_rate_limit and any("login" in line.lower() for line in lines):
            details.append(f"{file_path} 로그인 실패 횟수 제한 미적용")

    return severity, code, item_name, details
