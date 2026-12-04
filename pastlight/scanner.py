"""Walk git history with `git log -p` and record where each secret first appeared."""

import subprocess
from collections import namedtuple

from .rules import find_secrets

Finding = namedtuple("Finding", "rule_id description secret commit author date file line")

_MARK = "\x1epastlight-commit\x1f"
_FORMAT = _MARK + "%H\x1f%an\x1f%aI"


class GitError(RuntimeError):
    pass


def _git_log(repo):
    cmd = ["git", "-C", repo, "-c", "core.quotepath=off", "log", "-p",
           "--reverse", "--no-color", "--no-ext-diff", "--no-textconv",
           "--unified=0", "--format=" + _FORMAT]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", "replace").strip()
        if "does not have any commits" in msg:
            return ""
        raise GitError(msg or "git log failed")
    return proc.stdout.decode("utf-8", "replace")


def parse_log(text):
    """Yield (commit, author, date, file, line_no, added_line) for added lines."""
    commit = author = date = path = None
    line_no = 0
    for raw in text.split("\n"):
        if raw.startswith(_MARK):
            commit, author, date = raw[len(_MARK):].split("\x1f", 2)
            path = None
            continue
        if raw.startswith("diff --git "):
            path = None
            continue
        if raw.startswith("+++ "):
            target = raw[4:]
            path = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            continue
        if raw.startswith("@@ "):
            try:
                new = raw.split(" ")[2]  # "+start[,count]"
                line_no = int(new[1:].split(",")[0])
            except (IndexError, ValueError):
                line_no = 0
            continue
        if path and raw.startswith("+") and not raw.startswith("+++"):
            yield commit, author, date, path, line_no, raw[1:]
            line_no += 1


def scan_repo(repo="."):
    """Return one Finding per distinct secret value, at its first-seen commit.

    Rules are tried in table order, so a specific rule beats the generic one."""
    seen = {}
    for commit, author, date, path, line_no, text in parse_log(_git_log(repo)):
        for rule, secret in find_secrets(text):
            key = secret
            if key not in seen:
                seen[key] = Finding(rule.rule_id, rule.description, secret,
                                    commit, author, date, path, line_no)
    return list(seen.values())
