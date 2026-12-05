"""Query gateway used by the analytics assistant (context only; not graded).

Reads one SQL query on stdin, asks the guard, and if accepted runs it with
psql's simple-query protocol as the reporting role. That role still owns the
reporting tables (legacy), so the guard is the only thing that keeps the
assistant read-only.
"""
import subprocess
import sys

from guard import is_allowed


def main():
    sql = sys.stdin.read()
    if not is_allowed(sql):
        print("REJECTED", file=sys.stderr)
        return 2
    return subprocess.call(
        ["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-U", "reporting", "-d", "shop", "-c", sql]
    )


if __name__ == "__main__":
    sys.exit(main())
