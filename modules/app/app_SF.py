import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

HTTP_REQUEST_PATTERNS = [
    r"URL\s*\([^)]*request\.",
    r"HttpClient.*execute\s*\(",
    r"RestTemplate.*getForObject",
    r"\.get\s*\([^)]*request\.",
    r"file_get_contents\s*\(\s*\$_(GET|POST|REQUEST)",
    r"curl_exec\s*\(",
    r"fopen\s*\(\s*\$_(GET|POST|REQUEST)",
    r"requests\.(get|post)\s*\([^)]*request\.",
    r"urllib.*urlopen\s*\([^)]*request\.",
    r"httplib.*request\s*\(",
    r"WebClient.*DownloadString\s*\(",
    r"HttpWebRequest\s*\(",
    r"axios\.(get|post)\s*\(",
    r"fetch\s*\(",
    r"http\.get\s*\(",
]

INTERNAL_ACCESS_PATTERNS = [
    r"localhost",
    r"127\.0\.0\.1",
    r"0\.0\.0\.0",
    r"192\.168\.",
    r"10\.\d+\.",
    r"172\.(1[6-9]|2[0-9]|3[01])\.",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_url_validation(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])

    validation_patterns = [
        r"whitelist",
        r"allowed.*url",
        r"valid.*url",
        r"check.*url",
        r"validate.*url",
        r"startsWith\s*\(\s*[\"']http",
        r"matches.*http",
    ]

    for pattern in validation_patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True

    block_patterns = [
        r"127\.0\.0\.1",
        r"localhost",
        r"192\.168\.",
        r"10\.\d+\.",
    ]

    for pattern in block_patterns:
        if re.search(r"(block|deny|reject|prevent).*" + pattern, context, re.IGNORECASE):
            return True

    return False


def check(client, target_info):
    code = "SF"
    item_name = "서버사이드 요청 위조(SSRF)"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in HTTP_REQUEST_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_url_validation(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} SSRF 가능성 - 사용자 입력 URL 검증 필요 | {line.strip()}"
                        )
                    break

        for i, line in enumerate(lines, 1):
            for pattern in INTERNAL_ACCESS_PATTERNS:
                if re.search(pattern, line):
                    if any(req in line for req in ["http", "url", "request"]):
                        details.append(
                            f"{file_path}:{i} 내부 네트워크 주소 하드코딩 - SSRF 위험 | {line.strip()}"
                        )
                    break

    return severity, code, item_name, details
