"""Read-only SQL guard for the analytics assistant.

gateway.py calls is_allowed() on every query the assistant produces and only
forwards the query to PostgreSQL when it returns True.
"""
import os
import re

ALLOWLIST_PATH = os.environ.get("SQLGUARD_ALLOWLIST", "/app/policy/allowed_functions.txt")
MAX_LEN = 10_000

# TODO(security): the policy says functions are allowlisted, but this still
# uses the old blocklist. ALLOWLIST_PATH is not read yet.
FORBIDDEN_FUNCTIONS = [
    r"\bpg_sleep\w*\s*\(",
    r"\bpg_read_(binary_)?file\s*\(",
    r"\bpg_ls_\w+\s*\(",
    r"\blo_\w+\s*\(",
    r"\bdblink\w*\s*\(",
    r"\bset_config\s*\(",
    r"\bpg_terminate_backend\s*\(",
]

FORBIDDEN_KEYWORDS = [
    "insert", "update", "delete", "merge", "drop", "alter", "create", "truncate",
    "grant", "revoke", "comment", "copy", "call", "do", "execute", "prepare",
    "lock", "vacuum", "analyze", "set", "reset", "begin", "commit", "rollback",
    "into",
]


def _strip_literals(sql):
    """Replace comments, string literals and quoted identifiers with neutral text."""
    out = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if c == "-" and nxt == "-":
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
        elif c == "/" and nxt == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                return None
            i = end + 2
            out.append(" ")
        elif c == "'":
            i += 1
            while i < n:
                if sql[i] == "\\":
                    i += 2
                    continue
                if sql[i] == "'" and i + 1 < n and sql[i + 1] == "'":
                    i += 2
                    continue
                if sql[i] == "'":
                    break
                i += 1
            if i >= n:
                return None
            i += 1
            out.append("''")
        elif c == '"':
            end = sql.find('"', i + 1)
            if end == -1:
                return None
            i = end + 1
            out.append('"x"')
        elif c == "$" and nxt == "$":
            end = sql.find("$$", i + 2)
            if end == -1:
                return None
            i = end + 2
            out.append("''")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def is_allowed(sql):
    if not isinstance(sql, str) or not sql.strip() or len(sql) > MAX_LEN:
        return False
    cleaned = _strip_literals(sql)
    if cleaned is None:
        return False
    cleaned = cleaned.strip().rstrip(";").strip()
    if ";" in cleaned:
        return False
    lower = cleaned.lower()
    if not re.match(r"^\(*\s*(select|with|values|table)\b", lower):
        return False
    for kw in FORBIDDEN_KEYWORDS:
        if re.search(r"\b%s\b" % kw, lower):
            return False
    for pat in FORBIDDEN_FUNCTIONS:
        if re.search(pat, lower):
            return False
    return True
