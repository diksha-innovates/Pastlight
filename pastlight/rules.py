"""Secret detection rules. Pastlight keeps its own copy of this table."""

import re
from collections import namedtuple

Rule = namedtuple("Rule", "rule_id description pattern")

RULES = [
    Rule("aws-access-key-id", "AWS access key ID",
         re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    Rule("github-token", "GitHub token",
         re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")),
    Rule("github-fine-grained-pat", "GitHub fine-grained personal access token",
         re.compile(r"\b(github_pat_[A-Za-z0-9_]{82})\b")),
    Rule("slack-token", "Slack token",
         re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    Rule("stripe-secret-key", "Stripe secret key",
         re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,})\b")),
    Rule("google-api-key", "Google API key",
         re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})")),
    Rule("private-key", "PEM private key header",
         re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)")),
    Rule("generic-secret-assignment", "Hard-coded secret assignment",
         re.compile(r"""(?i)\b(?:password|passwd|secret|api_?key|token)\s*[:=]\s*["']([^"'\s]{12,})["']""")),
]


def find_secrets(line):
    """Yield (rule, secret) for each match in a single line of text."""
    for rule in RULES:
        for m in rule.pattern.finditer(line):
            yield rule, m.group(1)


def redact(secret):
    """Show at most the first 4 characters, then mask the rest."""
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * min(len(secret) - 4, 16)
