import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

XSS_PATTERNS = [
    r"out\.print(ln)?\s*\([^)]*request\.getParameter",
    r"response\.getWriter\(\)\.write\s*\([^)]*request\.getParameter",
    r"\$\{.*param\.",
    r"echo\s+\$_(GET|POST|REQUEST|COOKIE)",
    r"print\s+\$_(GET|POST|REQUEST|COOKIE)",
    r"Response\.Write\s*\([^)]*Request\[",
    r"innerHTML\s*=\s*.*",
    r"document\.write\s*\(",
    r"render_template\s*\([^)]*request\.",
    r"return\s+.*request\.",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_html_encoding(lines, line_idx):
    start = max(0, line_idx - 5)
    end = min(len(lines), line_idx + 3)
    context = "\n".join(lines[start:end])

    encoding_patterns = [
        r"escapeHtml",
        r"htmlspecialchars",
        r"htmlentities",
        r"encodeForHTML",
        r"sanitizeInput",
        r"HtmlEncode",
        r"escape\(",
    ]

    for pattern in encoding_patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def check(client, target_info):
    code = "XS"
    item_name = "크로스사이트 스크립트"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in XSS_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_html_encoding(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} XSS 가능성 - HTML 인코딩 처리 필요 | {line.strip()}"
                        )

    return severity, code, item_name, details
