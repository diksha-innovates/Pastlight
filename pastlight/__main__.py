"""Command line entry point: python3 -m pastlight [REPO]."""

import argparse
import json
import sys

from .rules import redact
from .scanner import IN_HEAD, GitError, scan_repo


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pastlight",
                                 description="Find secrets in git history.")
    ap.add_argument("repo", nargs="?", default=".", help="path to a git repository")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    args = ap.parse_args(argv)
    try:
        findings = scan_repo(args.repo)
    except (GitError, OSError) as exc:
        print("pastlight: error: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([to_dict(f) for f in findings], indent=2))
    else:
        print_text(findings)
    return 1 if findings else 0


def to_dict(f):
    """JSON-safe view of a finding; the secret itself is always redacted."""
    return {
        "rule_id": f.rule_id,
        "description": f.description,
        "redacted": redact(f.secret),
        "status": f.status,
        "first_seen": {"commit": f.commit, "author": f.author, "date": f.date,
                       "file": f.file, "line": f.line},
        "commits": list(f.commits),
        "head_files": list(f.head_files),
    }


def print_text(findings):
    for f in findings:
        print("%s  %s  [%s]" % (f.rule_id, redact(f.secret), f.status))
        print("  first seen: %s  %s  %s" % (f.commit[:12], f.date, f.author))
        print("  file: %s:%d" % (f.file, f.line))
        if len(f.commits) > 1:
            print("  added in %d commits" % len(f.commits))
        if f.head_files:
            print("  still in HEAD: %s" % ", ".join(f.head_files))
    in_head = sum(1 for f in findings if f.status == IN_HEAD)
    print("%d secret(s) found, %d still in HEAD, %d only in history"
          % (len(findings), in_head, len(findings) - in_head))


if __name__ == "__main__":
    sys.exit(main())
