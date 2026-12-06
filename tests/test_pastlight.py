import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pastlight.__main__ import main  # noqa: E402
from pastlight.rules import find_secrets, redact  # noqa: E402
from pastlight.scanner import HISTORY_ONLY, IN_HEAD, GitError, scan_repo  # noqa: E402

# Fake secrets assembled at runtime so no complete token lives in the repo.
AWS = "AK" + "IA" + "ABCDEFGHIJ" + "KLMNOP"
GH = "gh" + "p_" + "a1B2c3D4e5" * 3 + "f6G7h8"
SLACK = "xo" + "xb-" + "1234567890-abcdefghij"


class TempRepo:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = self.tmp.name
        self.git("init", "-q")

    def git(self, *args, author="Alice"):
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=self.path)
        subprocess.run(["git", "-c", "user.name=" + author,
                        "-c", "user.email=%s@example.com" % author.lower(),
                        "-c", "commit.gpgsign=false", *args],
                       cwd=self.path, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def commit(self, files, msg="c", author="Alice"):
        for name, content in files.items():
            full = os.path.join(self.path, name)
            if content is None:
                os.remove(full)
                continue
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as fh:
                fh.write(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg, author=author)

    def head(self):
        return subprocess.check_output(["git", "rev-parse", "HEAD"],
                                       cwd=self.path).decode().strip()

    def close(self):
        self.tmp.cleanup()


class RuleTests(unittest.TestCase):
    def test_detects_known_formats(self):
        ids = {r.rule_id for line in (AWS, GH, SLACK) for r, _ in find_secrets(line)}
        self.assertEqual(ids, {"aws-access-key-id", "github-token", "slack-token"})

    def test_generic_assignment(self):
        line = 'password = "' + "hunter2" + "hunter2" + '"'
        self.assertEqual([r.rule_id for r, _ in find_secrets(line)],
                         ["generic-secret-assignment"])

    def test_clean_line(self):
        self.assertEqual(list(find_secrets("print('hello world')")), [])

    def test_redact(self):
        self.assertEqual(redact(AWS), "AKIA" + "*" * 16)
        self.assertEqual(redact("short"), "*****")
        self.assertNotIn(GH[4:], redact(GH))


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo()

    def tearDown(self):
        self.repo.close()

    def test_empty_repo(self):
        self.assertEqual(scan_repo(self.repo.path), [])

    def test_not_a_repo(self):
        with tempfile.TemporaryDirectory() as d:
            env_dir = os.path.join(d, "x")
            os.mkdir(env_dir)
            with self.assertRaises(GitError):
                scan_repo(env_dir)

    def test_first_seen_commit_author_file(self):
        self.repo.commit({"README": "hello\n"})
        self.repo.commit({"conf/app.ini": "x = 1\nkey = %s\n" % AWS}, author="Bob")
        introducing = self.repo.head()
        self.repo.commit({"other.txt": "copy %s\n" % AWS}, author="Carol")
        findings = scan_repo(self.repo.path)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.rule_id, "aws-access-key-id")
        self.assertEqual(f.commit, introducing)
        self.assertEqual(f.author, "Bob")
        self.assertEqual(f.file, "conf/app.ini")
        self.assertEqual(f.line, 2)
        self.assertRegex(f.date, r"^\d{4}-\d\d-\d\dT")

    def test_secret_removed_later_still_found(self):
        self.repo.commit({"a.py": "TOKEN = '%s'\n" % GH})
        first = self.repo.head()
        self.repo.commit({"a.py": "TOKEN = os.environ['T']\n"})
        self.repo.commit({"a.py": None})
        findings = scan_repo(self.repo.path)
        self.assertEqual([f.commit for f in findings], [first])

    def test_removed_lines_not_reported(self):
        self.repo.commit({"a.txt": "clean\n"})
        self.assertEqual(scan_repo(self.repo.path), [])

    def test_multiple_secrets(self):
        self.repo.commit({"a.txt": AWS + "\n"})
        self.repo.commit({"b.txt": SLACK + "\n"})
        ids = sorted(f.rule_id for f in scan_repo(self.repo.path))
        self.assertEqual(ids, ["aws-access-key-id", "slack-token"])

    def test_cli_output_is_redacted(self):
        self.repo.commit({"a.txt": GH + "\n"})
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([self.repo.path])
        out = buf.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("github-token", out)
        self.assertIn("a.txt:1", out)
        self.assertNotIn(GH, out)

    def test_cli_clean_exit_zero(self):
        self.repo.commit({"a.txt": "nothing\n"})
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([self.repo.path]), 0)

    def test_status_in_head(self):
        self.repo.commit({"a.txt": AWS + "\n"})
        self.repo.commit({"b.txt": "unrelated\n"})
        [f] = scan_repo(self.repo.path)
        self.assertEqual(f.status, IN_HEAD)
        self.assertEqual(f.head_files, ("a.txt",))

    def test_status_history_only(self):
        self.repo.commit({"a.txt": AWS + "\n"})
        self.repo.commit({"a.txt": "rotated\n"})
        [f] = scan_repo(self.repo.path)
        self.assertEqual(f.status, HISTORY_ONLY)
        self.assertEqual(f.head_files, ())

    def test_moved_secret_still_in_head(self):
        self.repo.commit({"old.cfg": SLACK + "\n"})
        self.repo.commit({"old.cfg": None, "new/place.cfg": "x " + SLACK + "\n"})
        [f] = scan_repo(self.repo.path)
        self.assertEqual(f.file, "old.cfg")
        self.assertEqual(f.status, IN_HEAD)
        self.assertEqual(f.head_files, ("new/place.cfg",))

    def test_dedupe_across_commits_and_files(self):
        self.repo.commit({"a.txt": AWS + "\n"})
        c1 = self.repo.head()
        self.repo.commit({"b.txt": AWS + "\n", "c.txt": AWS + "\n"})
        c2 = self.repo.head()
        self.repo.commit({"a.txt": None, "b.txt": None, "c.txt": None})
        findings = scan_repo(self.repo.path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].commits, (c1, c2))
        self.assertEqual(findings[0].status, HISTORY_ONLY)

    def test_text_output_shows_status(self):
        self.repo.commit({"a.txt": AWS + "\n", "b.txt": GH + "\n"})
        self.repo.commit({"b.txt": None})
        buf = io.StringIO()
        with redirect_stdout(buf):
            main([self.repo.path])
        out = buf.getvalue()
        self.assertIn("[in-head]", out)
        self.assertIn("[history-only]", out)
        self.assertIn("2 secret(s) found, 1 still in HEAD, 1 only in history", out)

    def test_json_output_is_redacted(self):
        self.repo.commit({"a.txt": GH + "\n"}, author="Bob")
        first = self.repo.head()
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--json", self.repo.path])
        out = buf.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn(GH, out)
        data = json.loads(out)
        self.assertEqual(len(data), 1)
        d = data[0]
        self.assertEqual(d["rule_id"], "github-token")
        self.assertEqual(d["redacted"], redact(GH))
        self.assertEqual(d["status"], "in-head")
        self.assertEqual(d["first_seen"]["commit"], first)
        self.assertEqual(d["first_seen"]["author"], "Bob")
        self.assertEqual(d["head_files"], ["a.txt"])
        self.assertNotIn("secret", d)

    def test_json_clean_repo(self):
        self.repo.commit({"a.txt": "nothing\n"})
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["--json", self.repo.path]), 0)
        self.assertEqual(json.loads(buf.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
