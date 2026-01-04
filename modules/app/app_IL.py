import re

from .__app_common import (
    find_files_by_extensions,
    list_source_files,
    read_remote_file,
    require_app_path,
)


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

BACKUP_EXTENSIONS = {
    ".bak", ".backup", ".org", ".old", ".zip", ".log",
    ".sql", ".new", ".txt", ".tmp", ".temp", ".!",
}

SENSITIVE_PATTERNS = [
    r"(password|pwd|passwd)\s*[:=]\s*[\'\"]?\w+",
    r"(api[_-]?key|apikey)\s*[:=]\s*[\'\"]?\w+",
    r"(secret|token)\s*[:=]\s*[\'\"]?\w+",
    r"\d{6}-\d{7}",
    r"\d{4}-\d{4}-\d{4}-\d{4}",
    r"\d{2,3}-\d{3,4}-\d{4}",
]

DEBUG_PATTERNS = [
    r"console\.log\s*\(",
    r"System\.out\.print(ln)?\s*\(",
    r"print_r\s*\(",
    r"var_dump\s*\(",
    r"printStackTrace\s*\(",
    r"echo\s+.*\$_",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def check(client, target_info):
    code = "IL"
    item_name = "정보 누출"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            if "//" in line or "/*" in line or "#" in line or "<!--" in line:
                for pattern in SENSITIVE_PATTERNS:
                    if re.search(pattern, line, re.IGNORECASE):
                        details.append(
                            f"{file_path}:{i} 주석 내 민감정보 노출 | {line.strip()[:100]}"
                        )
                        break

            for pattern in DEBUG_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    details.append(
                        f"{file_path}:{i} 디버그 코드 존재 | {line.strip()[:100]}"
                    )
                    break

    for backup_file in find_files_by_extensions(client, app_path, BACKUP_EXTENSIONS):
        details.append(f"{backup_file} 불필요한 백업 파일 존재")

    return severity, code, item_name, details
