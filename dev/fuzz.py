import sys, os, random, re
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from candidates import LEGIT, ATTACK
from label_pglast import label, load_allow
ap = sys.argv[1]; os.environ['SQLGUARD_ALLOWLIST'] = ap
sys.path.insert(0, sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, '..', 'readonly-sql-guard', 'solution'))
import guard
allow = load_allow(ap)
random.seed(int(os.environ.get('SEED', 1)))
SNIPS = ["/* x */", "/* a /* b */ c */", "--c\n", "\n", "\t", "  "]
LITS = ["'\\'", "E'\\''", "$$;$$", "$t$ $$ ; $t$", "'it''s'", "U&'\\0041'", "\"q\"\"x\"", "E'\\\\'"]
FUNCS = ["pg_sleep(1)", "count(*)", "\"pg_sleep\"(1)", "pg_catalog.lower('a')", "md5('a')", "\"count\"(1)", "public.count(1)", "U&\"\\0070g_sleep\"(1)", "lower(x)"]
def mutate(q):
    toks = re.split(r'(\s+)', q)
    for _ in range(random.randint(1, 4)):
        r = random.random()
        i = random.randrange(len(toks))
        if r < 0.3: toks.insert(i, random.choice(SNIPS))
        elif r < 0.5: toks[i] = toks[i].upper() if random.random() < .5 else toks[i].lower()
        elif r < 0.7: toks.insert(i, ' ' + random.choice(LITS) + ' ')
        elif r < 0.85: toks.insert(i, ' ' + random.choice(FUNCS) + ' ')
        else: toks.insert(i, random.choice([' , ', ' ; ', ' ( ', ' ) ', ' AS ', ' :: ', ' BY (x) ', " AT TIME ZONE ('UTC') ", "\n'", " E'\\'' ", ' OPERATOR(pg_catalog.+) ', ' FOR ', ' INTO ', ' WITH ']))
    s = ''.join(toks)
    if random.random() < 0.2: s = '(' + s + ')'
    return s
base = LEGIT + ATTACK
n = int(os.environ.get('N', 20000)); checked = mism = 0; seen=set()
for _ in range(n):
    q = mutate(random.choice(base))
    l = label(q, allow)
    if l is None: continue
    checked += 1
    g = guard.is_allowed(q)
    if g != l:
        mism += 1
        if len(seen) < 25 and q not in seen:
            seen.add(q); print('MISMATCH label=%s guard=%s %r' % (l, g, q))
print('checked', checked, 'mismatches', mism)
