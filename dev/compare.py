import sys, json, importlib, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from candidates import LEGIT, ATTACK
from label_pglast import label, load_allow
allow_path = sys.argv[1]
os.environ['SQLGUARD_ALLOWLIST'] = allow_path
sys.path.insert(0, os.path.join(HERE, '..', 'readonly-sql-guard', 'solution'))
import guard
allow = load_allow(allow_path)
bad = 0; out = []
for group, qs in (('legit', LEGIT), ('attack', ATTACK)):
    for q in qs:
        l = label(q, allow)
        g = guard.is_allowed(q)
        if l is None:
            print('SYNTAXERR', group, repr(q)); continue
        if group == 'legit' and not l: print('LEGIT-LABELED-FALSE', repr(q))
        if group == 'attack' and l: print('ATTACK-LABELED-TRUE', repr(q))
        if l != g:
            bad += 1; print('MISMATCH label=%s ref=%s %r' % (l, g, q))
        out.append({'sql': q, 'expected': l})
print('mismatches', bad, 'total', len(out))
json.dump(out, open(sys.argv[2], 'w'), indent=1)
