"""Independent labeler: applies the task policy to the real PostgreSQL 16 parse
tree (libpg_query via pglast 6.x). Used only at authoring time to label cases.
Returns True/False, or None when PostgreSQL 16 rejects the input as a syntax error."""
import sys, json
from pglast import parse_sql, ast
from pglast.parser import ParseError

def load_allow(path):
    out = set()
    for line in open(path):
        line = line.strip()
        if line and not line.startswith('#'):
            out.add(line)
    return out

def walk(node):
    if isinstance(node, ast.Node):
        yield node
        for name in node:  # attribute names
            yield from walk(getattr(node, name))
    elif isinstance(node, (list, tuple)):
        for x in node:
            yield from walk(x)

def label(sql, allow):
    if len(sql) > 10000:
        return False
    try:
        stmts = parse_sql(sql)
    except ParseError:
        return None
    if len(stmts) != 1:
        return False
    top = stmts[0].stmt
    if not isinstance(top, ast.SelectStmt):
        return False
    for n in walk(top):
        if isinstance(n, ast.SelectStmt):
            if n.intoClause is not None or n.lockingClause:
                return False
        if isinstance(n, ast.CommonTableExpr):
            if not isinstance(n.ctequery, ast.SelectStmt):
                return False
        if isinstance(n, ast.FuncCall):
            names = [s.sval for s in n.funcname]
            if len(names) == 1 and names[0] in allow:
                continue
            if len(names) == 2 and names[0] == 'pg_catalog' and names[1] in allow:
                continue
            return False
        # DML anywhere (e.g. inside a CTE) is also caught above; belt and braces:
        if isinstance(n, (ast.InsertStmt, ast.UpdateStmt, ast.DeleteStmt)) or type(n).__name__ == 'MergeStmt':
            return False
    return True

if __name__ == '__main__':
    allow = load_allow(sys.argv[1])
    for line in sys.stdin:
        if line.strip():
            c = json.loads(line)
            print(json.dumps({"sql": c["sql"], "label": label(c["sql"], allow)}))
