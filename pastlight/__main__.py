"""Command line entry point: python3 -m pastlight [REPO]."""

import argparse
import sys

from .rules import redact
from .scanner import GitError, scan_repo


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pastlight",
                                 description="Find secrets in git history.")
    ap.add_argument("repo", nargs="?", default=".", help="path to a git repository")
    args = ap.parse_args(argv)
    try:
        findings = scan_repo(args.repo)
    except (GitError, OSError) as exc:
        print("pastlight: error: %s" % exc, file=sys.stderr)
        return 2
    for f in findings:
        print("%s  %s" % (f.rule_id, redact(f.secret)))
        print("  first seen: %s  %s  %s" % (f.commit[:12], f.date, f.author))
        print("  file: %s:%d" % (f.file, f.line))
    print("%d secret(s) found" % len(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
