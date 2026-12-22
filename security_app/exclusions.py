"""Paths the operator leaves out of one source scan (simplified .gitignore patterns).

The list comes from the scan request, never from a file inside the scanned project: a project
must not be able to hide its own code from the review. Excluded paths are reported as unscanned.

Pattern rules:
- no slash inside (``tests``, ``tests/``, ``*.min.js``): matches a folder or file name at any depth.
- a slash inside (``src/legacy``, ``docs/*.md``): a path from the project root. For uploads the root
  folder of the upload (``security/`` in ``security/tests``) may be left out.
"""
import fnmatch
import pathlib
import re

MAX_PATTERNS = 50
MAX_LENGTH = 200
PATTERN_RE = re.compile(r"[\w.*?\[\]!/ -]+")


def clean(value):
    """Validate a list (or newline-separated text) of patterns and return them normalized."""
    if value in (None, "", []):
        return []
    if isinstance(value, str):
        value = value.splitlines()
    if not isinstance(value, list) or len(value) > 500 or not all(isinstance(x, str) for x in value):
        raise ValueError("점검 제외 경로는 줄마다 하나씩 입력하세요.")
    out = []
    for raw in value:
        p = raw.strip().replace("\\", "/")
        if not p or p.startswith("#"):
            continue
        while p.startswith("./"):
            p = p[2:]
        p = p.strip("/")
        parts = p.split("/")
        if (not p or len(p) > MAX_LENGTH or not PATTERN_RE.fullmatch(p) or ".." in parts
                or any(not part for part in parts) or p in ("*", "**")):
            raise ValueError("점검 제외 경로가 올바르지 않습니다: " + raw.strip()[:80])
        if p not in out:
            out.append(p)
    if len(out) > MAX_PATTERNS:
        raise ValueError(f"점검 제외 경로는 최대 {MAX_PATTERNS}개입니다.")
    return out


class Matcher:
    def __init__(self, patterns=()):
        self.patterns = list(patterns)
        self.names = [p for p in self.patterns if "/" not in p]
        self.paths = [p for p in self.patterns if "/" in p]

    def __bool__(self):
        return bool(self.patterns)

    def match(self, relative):
        """True when ``relative`` (a path from the scan root, file or folder) is excluded."""
        if not self.patterns or not relative:
            return False
        parts = pathlib.PurePosixPath(str(relative).replace("\\", "/")).parts
        if any(fnmatch.fnmatchcase(part, name) for part in parts for name in self.names):
            return True
        for start in (0, 1):
            sub = "/".join(parts[start:])
            if sub and any(sub == p or sub.startswith(p + "/") or fnmatch.fnmatchcase(sub, p) for p in self.paths):
                return True
        return False

    def under(self, source, path):
        """``match`` for an absolute ``path`` inside ``source``."""
        try:
            return self.match(pathlib.Path(path).relative_to(source).as_posix())
        except ValueError:
            return False
