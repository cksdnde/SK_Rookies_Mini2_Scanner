import posixpath
import re

from .__app_common import (
    DEFAULT_EXCLUDE_DIRS,
    list_source_files,
    read_remote_file,
    require_app_path,
    walk_remote,
)


CODE_EXTENSIONS = {
    ".java", ".jsp", ".php", ".py", ".cs", ".aspx",
    ".js", ".ts", ".go", ".rb",
}

DANGEROUS_EXTENSIONS = {
    ".jsp", ".jspx", ".php", ".phtml", ".asp", ".aspx",
    ".exe", ".dll", ".bat", ".sh", ".cmd", ".ps1",
    ".py", ".rb", ".pl", ".cgi",
}

UPLOAD_PATTERNS = [
    r"MultipartFile",
    r"\.transferTo\s*\(",
    r"FileUpload",
    r"\.write\s*\([^)]*file",
    r"\$_FILES",
    r"move_uploaded_file\s*\(",
    r"copy\s*\(\s*\$_FILES",
    r"request\.files",
    r"\.save\s*\(",
    r"FileStorage",
    r"HttpPostedFile",
    r"\.SaveAs\s*\(",
    r"Upload.*File",
]

DANGEROUS_UPLOAD_PATHS = [
    r"upload.*\.\.",
    r"upload.*[/\\]\.\.",
    r"\.\./",
    r"\.\.[/\\]",
]


def _read_lines(client, file_path):
    content = read_remote_file(client, file_path)
    if content is None:
        return None
    return content.splitlines()


def _has_extension_validation(lines, line_idx):
    start = max(0, line_idx - 15)
    end = min(len(lines), line_idx + 15)
    context = "\n".join(lines[start:end])

    patterns = [
        r"(allowed|permitted).*extension",
        r"extension.*whitelist",
        r"getExtension\s*\(",
        r"endsWith\s*\(",
        r"matches.*\.(jpg|png|pdf)",
        r"in_array.*extension",
        r"\.contains.*extension",
    ]

    for pattern in patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _has_mime_validation(lines, line_idx):
    start = max(0, line_idx - 15)
    end = min(len(lines), line_idx + 15)
    context = "\n".join(lines[start:end])

    patterns = [
        r"mime.*type",
        r"contentType",
        r"getContentType",
        r"allowedMime",
        r"content-type",
    ]

    for pattern in patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _has_size_limit(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])

    patterns = [
        r"size.*limit",
        r"max.*size",
        r"contentLength",
        r"request\.content_length",
        r"\.length\(\)",
    ]

    for pattern in patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _has_filename_sanitization(lines, line_idx):
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 10)
    context = "\n".join(lines[start:end])

    patterns = [
        r"sanitize",
        r"replace",
        r"basename",
        r"Path\.getFileName",
        r"secure_filename",
    ]

    for pattern in patterns:
        if re.search(pattern, context, re.IGNORECASE):
            return True
    return False


def _scan_uploaded_files(client, base_path, details):
    upload_dir_patterns = [
        "upload", "uploads", "files", "attachments",
        "resources", "static", "public",
    ]

    for path, _entry, is_dir_flag in walk_remote(
        client, base_path, max_depth=6, exclude_dirs=DEFAULT_EXCLUDE_DIRS
    ):
        if not is_dir_flag:
            continue
        dir_name = posixpath.basename(path).lower()
        if not any(pattern in dir_name for pattern in upload_dir_patterns):
            continue

        for file_path, _entry, is_dir_flag in walk_remote(
            client, path, max_depth=4, exclude_dirs=DEFAULT_EXCLUDE_DIRS
        ):
            if is_dir_flag:
                continue
            ext = posixpath.splitext(file_path)[1].lower()
            if ext in DANGEROUS_EXTENSIONS:
                details.append(
                    f"{file_path} 위험한 실행 파일 업로드됨: {ext}"
                )


def check(client, target_info):
    code = "FU"
    item_name = "악성 파일 업로드"
    severity = "H"
    details = []

    app_path = require_app_path(client, target_info)
    for file_path in list_source_files(client, app_path, CODE_EXTENSIONS):
        lines = _read_lines(client, file_path)
        if lines is None:
            continue

        for i, line in enumerate(lines, 1):
            for pattern in UPLOAD_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    issues = []
                    if not _has_extension_validation(lines, i - 1):
                        issues.append("확장자 검증 미흡")
                    if not _has_mime_validation(lines, i - 1):
                        issues.append("MIME 타입 검증 미흡")
                    if not _has_size_limit(lines, i - 1):
                        issues.append("파일 크기 제한 미흡")
                    if not _has_filename_sanitization(lines, i - 1):
                        issues.append("파일명 정규화 미흡")

                    if issues:
                        details.append(
                            f"{file_path}:{i} 파일 업로드 보안 미흡: {', '.join(issues)} | {line.strip()}"
                        )
                    break

        for i, line in enumerate(lines, 1):
            for pattern in DANGEROUS_UPLOAD_PATHS:
                if re.search(pattern, line):
                    details.append(
                        f"{file_path}:{i} 업로드 경로 순회 공격 가능성 | {line.strip()}"
                    )
                    break

    _scan_uploaded_files(client, app_path, details)

    return severity, code, item_name, details
