# Harbor task sample: readonly-sql-guard

A Terminal-Bench style task in the [Harbor](https://github.com/laude-institute/harbor) format, plus the tools I used to test it.

```
readonly-sql-guard/        the task (instruction.md, task.toml, environment/, solution/, tests/)
dev/                       authoring tools, not part of the task
  label_pglast.py          labels queries by applying the policy to the real PostgreSQL 16 parse tree (libpg_query via pglast 6.17)
  candidates.py            the hand-written queries that make up the hidden battery
  compare.py               labels candidates and checks the reference solution agrees
  fuzz.py, fuzz_lex.py     random mutation fuzzers: reference solution vs. the real parser
  make_mutants.py          builds deliberately wrong guards to check the verifier rejects them
  allow_variant.txt        second allowlist used by the verifier
```

## The task in one paragraph

An analytics assistant sends SQL through a gateway that runs anything the guard accepts on a PostgreSQL 16 role that can still write. The guard is a regex/blocklist filter with real bypasses (backslash handling in standard strings, tagged dollar quotes, quoted and `U&` function names, function blocklist instead of allowlist) and false rejections of ordinary reporting SQL. The agent must make `is_allowed(sql)` implement a precise policy exactly as the PostgreSQL parser reads the query, using the Python standard library only. Category: Security. Expert time estimate: 3 hours.

## How it is verified

- Separate verifier container. Only `/app/sqlguard/` comes from the agent; the guard runs as `nobody` under `python3 -I -S`, and the runner only receives SQL strings, never the expected answers.
- Two passes: 169 queries with the task allowlist (77 must be accepted, 92 rejected) and 22 with a different allowlist, which catches hard-coded allowlists. Reward is 1 only if all 191 answers are right and each takes under a second.
- Every label comes from the real PostgreSQL 16 parser, and an independent, standard-library reference implementation agrees with all of them. Every case is valid PostgreSQL 16 syntax.

## Testing done

| Check | Result |
|---|---|
| `harbor run -a oracle -e docker -k 10` on the final version | 10/10 reward 1 |
| `harbor run -a nop` (original guard) | reward 0 (38 wrong answers) |
| 16 deliberately wrong guards (`dev/make_mutants.py`) | all reward 0 |
| Reference solution vs. real parser on random mutations | 0 disagreements on the final version (about 126,000 valid random queries) |

Fuzzing found real bugs during development, both in the reference solution (string continuation across newlines keeps `E''` escape mode, `OPERATOR(schema.op) f(x)` hiding a call, keywords used as labels after `AS AS`) and in the verifier (a guard without nested-comment support scored 1 until two cases were added). Each one became a hidden test case and a wrong guard in `make_mutants.py`.

## Run it

```bash
uv tool install harbor
harbor run -p readonly-sql-guard -a oracle -e docker -k 5     # expect reward 1
harbor run -p readonly-sql-guard -a nop -e docker             # original guard, expect reward 0
python3 dev/make_mutants.py readonly-sql-guard /tmp/mutants   # then harbor run -a oracle on each copy, expect 0
```

The dev tools need `pip install pglast==6.17` (PostgreSQL 16 grammar).

Author: Andrea Bungu. Built with help from an AI coding agent (Claude); I reviewed the design, the policy and the test results.
