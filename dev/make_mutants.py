"""Builds deliberately wrong guards from the reference solution, one task copy each,
so the verifier can be run against them (harbor run -a oracle on each copy).
Usage: python3 dev/make_mutants.py readonly-sql-guard /tmp/mutants"""
import os
import shutil
import sys

task, out = sys.argv[1], sys.argv[2]
ref = open(os.path.join(task, "solution", "guard.py")).read()


def rep(s, a, b):
    assert a in s, a[:60]
    return s.replace(a, b, 1)


M = {
    "always-reject": "def is_allowed(sql):\n    return False\n",
    "always-accept": "def is_allowed(sql):\n    return True\n",
    "backslash-in-standard-strings": rep(ref, '''            body, i = _scan_quoted(sql, i, "'", backslash=False)
            toks.append(Tok("str", body))
            continue
        if c == "$":''', '''            body, i = _scan_quoted(sql, i, "'", backslash=True)
            toks.append(Tok("str", body))
            continue
        if c == "$":'''),
    "no-string-continuation": rep(ref, "m = _QUOTE_CONTINUE.match(sql, j + 1)", "m = None"),
    "ignores-allowlist-env": rep(ref, 'os.environ.get("SQLGUARD_ALLOWLIST", "/app/policy/allowed_functions.txt")',
                                 '"/app/policy/allowed_functions.txt"'),
    "flat-comments": rep(ref, '''                if sql.startswith("/*", i):
                    depth, i = depth + 1, i + 2''', '''                if False:
                    pass'''),
    "cte-columns-as-calls": rep(ref, '''        noncall.add(j)
        j += 1
        if _is_punct(_at(toks, j), "("):''', '''        j += 1
        if _is_punct(_at(toks, j), "("):'''),
    "untagged-dollar-only": rep(ref, r'''_DOLLAR = re.compile(r"\$(?:[A-Za-z_\x80-\U0010ffff][A-Za-z_0-9\x80-\U0010ffff]*)?\$")''',
                                r'''_DOLLAR = re.compile(r"\$\$")'''),
    "top-level-cte-only": rep(ref, '''            if t.value == "with" and not _is(_at(toks, i + 1), "time", "ordinality", "ties"):''',
                              '''            if i == 0 and t.value == "with":'''),
    "no-alias-column-lists": rep(ref, '''        if _alias_like(toks, k - 1):
            continue
        yield parts''', '''        if _is(prev, "as") or _is_punct(prev, "::"):
            continue
        yield parts'''),
    "by-treated-as-call": rep(ref, '''            if v == "by" and _is(prev, "order", "group", "partition", "first"):''',
                              '''            if False:'''),
    "operator-prefix-hides-call": rep(ref, '''        return not _is(_at(toks, _open_of(toks, k) - 1), "operator")''', '''        return True'''),
    "keyword-after-any-as-is-label": rep(ref, '''            if _is(_at(toks, i - 1), "as") and i - 1 not in labels:''', '''            if _is(_at(toks, i - 1), "as"):'''),
    "third-party-import": "import sqlparse\n" + ref,
    "quoted-names-not-checked": rep(ref, '''        if t.kind not in ("kw", "qid") or not _is_punct(nxt, "(") or i in noncall:''',
                                    '''        if t.kind != "kw" or not _is_punct(nxt, "(") or i in noncall:'''),
    "slow-on-some-queries": rep(ref, "def is_allowed(sql):\n",
                                "def is_allowed(sql):\n    import time; time.sleep(1.2 if 'generate_series' in sql else 0)\n"),
}
for name, src in M.items():
    d = os.path.join(out, name, os.path.basename(os.path.normpath(task)))
    if os.path.exists(d):
        shutil.rmtree(d)
    shutil.copytree(task, d)
    with open(os.path.join(d, "solution", "guard.py"), "w") as fh:
        fh.write(src)
print("\n".join(sorted(M)))
