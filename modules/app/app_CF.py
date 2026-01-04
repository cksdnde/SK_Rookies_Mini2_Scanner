import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

POST_PATTERNS = [
    r"method\s*=\s*[\"']post[\"']",
    r"@PostMapping",
    r"@POST",
    r"\$_POST",
    r"request\.method\s*==\s*[\"']POST[\"']",
]

CSRF_PATTERNS = [
    r"csrf_token",
    r"csrfToken",
    r"_token",
    r"@CsrfToken",
    r"verifyCsrf",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_csrf_protection(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])
    for pattern in CSRF_PATTERNS:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def check(client, target_info):
    code = "CF"
    item_name = "크로스사이트 요청 위조(CSRF)"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in POST_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_csrf_protection(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} CSRF 토큰 검증 없는 POST 요청 | {line.strip()}"
                        )
                    break

    return severity, code, item_name, details
