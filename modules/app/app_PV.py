import re

from .__app_common import list_source_files, read_remote_file, require_app_path


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

MULTI_STEP_PATTERNS = [
    r"(step|phase|stage)\s*[=:]\s*[\"']?\d+",
    r"checkout",
    r"payment",
    r"order",
    r"purchase",
    r"register",
    r"wizard",
]

PRICE_PATTERNS = [
    r"(price|amount|cost|total)\s*=\s*request\.",
    r"(price|amount|cost|total)\s*=\s*\$_(GET|POST|REQUEST)",
    r"(price|amount|cost|total)\s*=\s*params\['",
    r"getParameter\s*\(\s*[\"']price",
]

PROTECTED_FUNCTIONS = [
    r"confirm",
    r"complete",
    r"finalize",
    r"submit",
    r"approve",
    r"delete",
]

REFERER_PATTERNS = [
    r"getHeader\s*\(\s*[\"']referer",
    r"\$_SERVER\s*\[\s*[\"']HTTP_REFERER",
    r"request\.headers\[.referer",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_previous_step_check(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])

    patterns = [
        r"previous.*step",
        r"check.*step",
        r"validate.*step",
        r"session\.get",
        r"stepCompleted",
        r"isValidStep",
    ]

    for pattern in patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _has_server_side_price_check(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])

    patterns = [
        r"calculate",
        r"compute",
        r"validate",
        r"server.*price",
        r"getPrice",
        r"loadPrice",
    ]

    for pattern in patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _has_state_validation(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])

    patterns = [
        r"session",
        r"token",
        r"csrf",
        r"state",
        r"nonce",
        r"validate",
    ]

    for pattern in patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _only_uses_referer(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])

    referer_only_patterns = [
        r"HTTP_REFERER",
        r"referer",
    ]

    token_patterns = [
        r"csrf",
        r"token",
        r"nonce",
    ]

    referer_only = any(re.search(p, context, re.IGNORECASE) for p in referer_only_patterns)
    token_used = any(re.search(p, context, re.IGNORECASE) for p in token_patterns)
    return referer_only and not token_used


def check(client, target_info):
    code = "PV"
    item_name = "프로세스 검증 누락"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in MULTI_STEP_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_previous_step_check(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 이전 단계 완료 여부 검증 없이 다음 단계 진행 가능 | {line.strip()}"
                        )
                    break

        for i, line in enumerate(lines, 1):
            for pattern in PRICE_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if not _has_server_side_price_check(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} 클라이언트 가격을 서버에서 재검증하지 않음 | {line.strip()}"
                        )
                    break

        for i, line in enumerate(lines, 1):
            for pattern in PROTECTED_FUNCTIONS:
                if re.search(
                    r"(function|def|@RequestMapping|@GetMapping|@PostMapping|Route)\s+.*" + pattern,
                    line,
                    re.IGNORECASE,
                ):
                    if not _has_state_validation(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} URL 직접 접근 가능 - 세션/토큰 기반 검증 필요 | {line.strip()}"
                        )
                    break

        for i, line in enumerate(lines, 1):
            for pattern in REFERER_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    if _only_uses_referer(lines, i - 1):
                        details.append(
                            f"{file_path}:{i} Referer 헤더만으로 검증 - 우회 가능 | {line.strip()}"
                        )
                    break

    return severity, code, item_name, details
