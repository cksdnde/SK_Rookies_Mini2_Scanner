import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

INJECTION_PATTERNS = {
    "LDAP Injection": [
        r"new\s+LdapContext\s*\(",
        r"ctx\.search\s*\([^)]*\+",
        r"SearchControls\s*\(",
    ],
    "OS Command Injection": [
        r"Runtime\.getRuntime\(\)\.exec\s*\(",
        r"ProcessBuilder\s*\(",
        r"exec\s*\(",
        r"system\s*\(",
        r"shell_exec\s*\(",
        r"passthru\s*\(",
        r"popen\s*\(",
        r"subprocess\.",
    ],
    "SSTI": [
        r"render_template_string\s*\([^)]*\+",
        r"Template\s*\([^)]*\+",
        r"eval\s*\(",
    ],
    "XPath Injection": [
        r"xpath\.evaluate\s*\([^)]*\+",
        r"selectNodes\s*\([^)]*\+",
    ],
}


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_input_validation(lines, line_idx):
    start = max(0, line_idx - 5)
    end = min(len(lines), line_idx + 6)
    context = "\n".join(lines[start:end])

    validation_patterns = [
        r"validate",
        r"sanitize",
        r"escape",
        r"filter",
        r"Pattern\.matches",
        r"preg_match",
        r"re\.match",
    ]

    for pattern in validation_patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def check(client, target_info):
    code = "CI"
    item_name = "코드 인젝션(Code Injection)"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for injection_type, patterns in INJECTION_PATTERNS.items():
            for i, line in enumerate(lines, 1):
                for pattern in patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        if not _has_input_validation(lines, i - 1):
                            details.append(
                                f"{file_path}:{i} {injection_type} 가능성 - 입력값 검증 필요 | {line.strip()}"
                            )

    return severity, code, item_name, details
