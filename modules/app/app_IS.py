import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

LOGIN_PATTERNS = [
    r"login\s*\(",
    r"authenticate\s*\(",
    r"doLogin",
]

SESSION_REGENERATE_PATTERNS = [
    r"session\.regenerate",
    r"session_regenerate_id",
    r"regenerateSessionId",
]

COOKIE_PATTERNS = [
    r"setcookie\s*\(",
    r"Cookie\s*\(",
    r"addCookie\s*\(",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_session_regeneration(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])
    for pattern in SESSION_REGENERATE_PATTERNS:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _has_secure_cookie_flags(lines, line_idx):
    start = max(0, line_idx - 5)
    end = min(len(lines), line_idx + 5)
    context = "\n".join(lines[start:end])
    flags = ["HttpOnly", "Secure", "SameSite"]
    return all(flag.lower() in context.lower() for flag in flags)


def check(client, target_info):
    code = "IS"
    item_name = "불충분한 세션 관리"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        content = read_remote_file(client, file_path)
        if content is None:
            continue
        lines = content.splitlines()

        if "session.timeout" in content or "session_timeout" in content:
            timeout_patterns = [
                r"timeout\s*[:=]\s*(\d+)",
                r"maxInactiveInterval\s*\(\s*(\d+)",
            ]
            for i, line in enumerate(lines, 1):
                for pattern in timeout_patterns:
                    match = re.search(pattern, line, re.IGNORECASE)
                    if match:
                        timeout_value = int(match.group(1))
                        if timeout_value > 1800:
                            details.append(
                                f"{file_path}:{i} 세션 타임아웃이 너무 김 ({timeout_value}초)"
                            )

        for i, line in enumerate(lines, 1):
            for pattern in LOGIN_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_session_regeneration(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 로그인 시 세션 ID 재생성 미사용 | {line.strip()}"
                        )
                    break

        for i, line in enumerate(lines, 1):
            for pattern in COOKIE_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_secure_cookie_flags(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 쿠키 보안 속성(HttpOnly/Secure/SameSite) 미설정 | {line.strip()}"
                        )
                    break

    return severity, code, item_name, details
