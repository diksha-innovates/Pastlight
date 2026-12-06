# Pastlight

Find secrets in git history and the commit that first introduced them.

**Status:** early. History scan with first-seen commit, author, date and file, HEAD presence classification, deduplication and JSON output work.

## Problem it solves

Deleting a leaked key in a new commit does not remove it from history. Pastlight
walks every commit on the current branch and tells you where each secret first
appeared, who committed it and when, so you know what to rotate and how long it
was exposed.

## How it works

- Runs `git log -p --reverse --unified=0` on the repository and reads only added lines.
- Matches each added line against Pastlight's own rule table (`pastlight/rules.py`):
  AWS access key IDs, GitHub tokens, Slack tokens, Stripe live keys, Google API
  keys, PEM private key headers and hard-coded `password`/`secret`/`token` assignments.
- Keeps the oldest occurrence of each distinct secret value and reports its
  commit, author, author date, file and line.
- Deduplicates by secret value: the same secret added in several commits or
  files is one finding, with every commit that added it listed.
- Classifies each finding as `in-head` (the value is still in some text file of
  the `HEAD` tree, found with `git grep -F HEAD`) or `history-only` (removed,
  but still recoverable from history: rotate it).
- Output is redacted (first 4 characters at most), in text and in JSON. No network calls; it never
  checks whether a key is live.

## Build and run

Python 3.9+ and `git` on `PATH`. Standard library only, nothing to install.

```
python3 -m pastlight /path/to/repo
python3 -m pastlight --json /path/to/repo
```

JSON output is a list of objects with `rule_id`, `description`, `redacted`,
`status`, `first_seen` (`commit`, `author`, `date`, `file`, `line`), `commits`
and `head_files`. The raw secret is never printed.

Exit code: `0` no secrets, `1` secrets found, `2` error (for example, not a git repository).

## Tests

```
python3 -m unittest discover -s tests -q
```

19 tests; each scan test builds a throwaway git repository in a temp directory.
Fake tokens in the tests are assembled from string pieces at runtime.

## Known limitations

- Scans only history reachable from `HEAD`; other branches and tags are skipped.
- Merge commit diffs are not shown by `git log -p` by default, so a secret
  introduced only while resolving a merge conflict is missed.
- Binary files are skipped (git prints no text diff for them).
- Line-based regexes: secrets split across lines, or private key bodies, are not matched.
- The generic assignment rule can produce false positives on test data or placeholders.
- The `HEAD` check looks at the committed `HEAD` tree only, not uncommitted
  working-tree changes, and skips binary files.
- The `HEAD` check runs one `git grep` per distinct secret, so repositories
  with very many findings are slower.
- Deduplication is by exact value; the same key with different quoting or
  encoding counts as separate findings.

## Roadmap

- [x] Walk history with `git log -p` and report first-seen commit, author, date, file
- [x] Own rule table with redacted output
- [x] Report whether each secret is still present in `HEAD`
- [ ] Scan all branches and tags (`--all`)
- [x] Deduplicate the same secret across commits and files
- [x] JSON output
- [ ] Allowlist for known false positives

## License

MIT, see [LICENSE](LICENSE).
