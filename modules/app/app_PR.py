import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

RECOVERY_PATTERNS = [
    r"reset.*password",
    r"forgot.*password",
    r"recover.*password",
]

SAFE_RECOVERY_PATTERNS = [
    r"token",
    r"verification",
    r"otp",
    r"two.*factor",
    r"email.*verify",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_safe_recovery(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])
    for pattern in SAFE_RECOVERY_PATTERNS:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def check(client, target_info):
    code = "PR"
    item_name = "취약한 비밀번호 복구 절차"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in RECOVERY_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_safe_recovery(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 비밀번호 복구 절차에 토큰/인증 미사용 | {line.strip()}"
                        )
                    break

    return severity, code, item_name, details
