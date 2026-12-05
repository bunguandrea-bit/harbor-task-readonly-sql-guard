import sys, os, random
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from label_pglast import label, load_allow
ap = sys.argv[1]; os.environ['SQLGUARD_ALLOWLIST'] = ap
sys.path.insert(0, sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, '..', 'readonly-sql-guard', 'solution'))
import guard
allow = load_allow(ap)
random.seed(int(os.environ.get('SEED', 1)))
ATOMS = ["'", "''", "\\", "E'", "e'", "$$", "$a$", "$b$", "$a", "\"", "\"\"", "U&\"", "U&'", " UESCAPE '!' ", " UESCAPE E'!' ", " OPERATOR(pg_catalog.+) ", " AS AS ", " AS ", " INTO ", "!0070",
         "\\0070", "/*", "*/", "--", "\n", ";", " ", ",", "(", ")", "pg_sleep(1)", "count(1)", "md5('x')", "x", "1",
         " DELETE FROM t ", " FOR UPDATE ", " INTO t ", ".", "pg_catalog.", "::", " AS ", " WITH w AS (SELECT 1) ", "a$", "\n'", "' \n '", "\r", " -- c\n", "\\''", "\f", "\t"]
n = int(os.environ.get('N', 50000)); checked = mism = 0; shown = 0
for _ in range(n):
    body = ''.join(random.choice(ATOMS) for _ in range(random.randint(1, 9)))
    q = random.choice(["SELECT ", "SELECT 1, ", "VALUES (", "WITH c AS (SELECT 1) SELECT "]) + body + random.choice(["", ")", " FROM t", "'", "*/", "$a$", "\""])
    l = label(q, allow)
    if l is None: continue
    checked += 1
    g = guard.is_allowed(q)
    if g != l:
        mism += 1
        if shown < 20: shown += 1; print('MISMATCH label=%s guard=%s %r' % (l, g, q))
print('checked', checked, 'mismatches', mism)
