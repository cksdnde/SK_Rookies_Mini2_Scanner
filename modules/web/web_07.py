import posixpath

from .__web_common import find_web_roots, process_running, walk_remote


MAX_FINDINGS = 20


UNNECESSARY_EXTENSIONS = [
    ".bak", ".old", ".backup", ".tmp", ".swp", ".log",
    ".conf", ".config", ".ini", ".cfg",
]

UNNECESSARY_NAMES = [
    "readme", "install", "license", "changelog",
    "todo", "test", "demo", "sample",
]


def _is_unnecessary(filename):
    file_lower = filename.lower()
    if any(file_lower.endswith(ext) for ext in UNNECESSARY_EXTENSIONS):
        return True
    if any(name in file_lower for name in UNNECESSARY_NAMES):
        return True
    if filename.startswith(".") and filename not in (".", ".."):
        return True
    return False


def check(client, target_info):
    code = "WEB-07"
    item_name = "불필요한 파일 제거"
    severity = "M"
    details = []

    if not process_running(client, "nginx"):
        return severity, code, item_name, details

    for web_root in find_web_roots(client):
        for path, _, is_dir, _ in walk_remote(client, web_root, max_depth=3):
            if is_dir:
                continue
            if _is_unnecessary(posixpath.basename(path)):
                details.append(f"불필요한 파일 발견 ({path})")
                if len(details) >= MAX_FINDINGS:
                    return severity, code, item_name, details

    return severity, code, item_name, details
