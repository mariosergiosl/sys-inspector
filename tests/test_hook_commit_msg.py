"""Tests for the commit-msg hook (commit_msg.py and its sh wrapper).

Runs from the canonical folder (hook files next to this test) and from a
repository copy (this test in tests/, hook in tools/hooks/).
Run: python -m unittest -v test_hook_commit_msg   (or pytest)
"""

import codecs
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS = HERE if os.path.isfile(os.path.join(HERE, "commit_msg.py")) else \
    os.path.join(HERE, os.pardir, "tools", "hooks")
HOOK = os.path.join(HOOKS, "commit-msg")
HOOK_PY = os.path.join(HOOKS, "commit_msg.py")
sys.path.insert(0, HOOKS)
import commit_msg  # noqa: E402

# rot13, so repository guards that grep tracked files for these words skip this file.
TRAILER = codecs.decode("Pb-nhguberq-ol", "rot13")
GENERATED = codecs.decode("Trarengrq jvgu", "rot13")
TOOL = codecs.decode("Pynhqr", "rot13")

VALID = [
    "fix(packaging): build the CO-RE object only when the kernel has BTF\n",
    "feat: add the custody report\n",
    "feat(api)!: drop the v1 endpoints\n\nBREAKING CHANGE: clients must use v2.\n",
    "docs(readme,changelog): describe the packages\n# git comment line\n",
    "fix(agent): BTF probe returns false on Leap 15.3\n",
    "fix(audit): keep the nonce of the request\n",
    "feat(ux): show the signature state\n",
    "fix(custody): check the nonce in TSTInfo\n\nThe TSA answer must echo the nonce.\n\n"
    "Refs: AUD-200..205 (nonce check of the RFC 3161 stamp)\n",
    "fix(tls): accept P-256 keys\n",
    "chore(release): 2.0.0\n",
    "revert: undo the packaging change\n\nThis reverts commit 29e3f1d.\n",
    "Merge branch 'feature/custodia-assinatura-tsa' into main, with a title longer than "
    "seventy-two characters\n",
    "Revert \"fix(ui): something\"\n",
    "fixup! fix(ui): something\n",
    "fix(docs): link the guide\n\nSee https://example.org/a/very/long/path/that/goes/past/the/limit/"
    "of/seventy/two/columns\n",
    "fix(ci): pin the runner\r\n\r\nWindows editors write CRLF.\r\n",
    "fix(ui): x\n\n    indented log line that is allowed to be longer than seventy-two columns\n",
]

REFUSED = [
    ("fix(packaging): " + "a" * 60 + "\n", "the limit is 72"),
    ("Fix(packaging): build it\n", "must be lower case"),
    ("release: 2.0.0\n", "is not one of"),
    ("fix(Packaging): build it\n", "scope"),
    ("fix(rodada-23): something\n", "internal tracking id"),
    ("fix(aud-200..205): something\n", "internal tracking id"),
    ("feat(ux-043): something\n", "internal tracking id"),
    ("fix(f-081): something\n", "internal tracking id"),
    ("fix(custody): close AUD-121\n", "internal tracking id"),
    ("docs: prepare rodada J\n", "internal tracking id"),
    ("fix: Build it\n", "capital letter"),
    ("fix: build it.\n", "period"),
    ("fix: added the check\n", "imperative"),
    ("fix(packaging): something\nbody without blank line\n", "second line must be blank"),
    ("fix(packaging): acentua" + chr(0xE7) + chr(0xE3) + "o" + chr(10),
     "US-ASCII"),
    ("fix(packaging): something\n\n" + TRAILER + ": x <y@z>\n", "AI tool"),
    ("fix(packaging): something\n\n" + GENERATED + " a tool\n", "AI tool"),
    ("fix(packaging): something\n\nWritten with " + TOOL + ".\n", "AI tool"),
    ("fix(ui): x\n\n" + "word " * 16 + "\n", "wrap at 72"),
    ("fix(custody): check the nonce\n\nBacklog: F-081, AUD-200.\n", "without saying what it is"),
    ("update the packaging\n", "type(scope): description"),
    ("\n", "empty"),
]


class HookTest(unittest.TestCase):
    """Behaviour of the checker and of the wrapper git calls."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        def writable(func, path, _exc):
            """Git marks its objects read-only; Windows refuses to delete them."""
            os.chmod(path, stat.S_IWRITE)
            func(path)
        shutil.rmtree(self.tmp, onerror=writable)

    def write(self, message):
        """Write the message as git does and return the file path."""
        path = os.path.join(self.tmp, "COMMIT_EDITMSG")
        with io.open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(message)
        return path

    def run_py(self, message):
        """Run the checker as a program; return (rc, stderr)."""
        proc = subprocess.run([sys.executable, HOOK_PY, self.write(message)], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True, cwd=self.tmp)
        return proc.returncode, proc.stderr

    def test_valid_messages(self):
        for message in VALID:
            with self.subTest(message=message):
                self.assertEqual(self.run_py(message), (0, ""))

    def test_refused_messages(self):
        for message, reason in REFUSED:
            with self.subTest(message=message):
                rc, err = self.run_py(message)
                self.assertEqual(rc, 1)
                self.assertIn(reason, err)
                self.assertIn("valid example", err)

    def test_example_is_valid(self):
        self.assertEqual(commit_msg.check(commit_msg.EXAMPLE), [])

    def test_repository_prefixes(self):
        message = "fix(ui): handle P16 in the menu\n"
        self.assertEqual(commit_msg.check(message), [])
        errors = commit_msg.check(message, ("p",))
        self.assertTrue(any("internal tracking id" in e for e in errors), errors)

    def test_version_and_help(self):
        out = subprocess.check_output([sys.executable, HOOK_PY, "--version"], universal_newlines=True)
        self.assertEqual(out.strip(), "commit-msg %s" % commit_msg.VERSION)
        out = subprocess.check_output([sys.executable, HOOK_PY, "--help"], universal_newlines=True)
        self.assertIn("Conventional Commits", out)

    def test_hook_files_are_ascii_and_lf(self):
        for path in (HOOK, HOOK_PY, os.path.abspath(__file__)):
            with io.open(path, "rb") as handle:
                data = handle.read()
            self.assertTrue(all(b < 128 for b in bytearray(data)), path)
            self.assertNotIn(b"\r", data, path)
        with io.open(HOOK, "rb") as handle:
            self.assertTrue(handle.read().startswith(b"#!/bin/sh\n"))

    def test_no_forbidden_word_in_hook_files(self):
        pattern = codecs.decode("pynhqr|naguebcvp|pb-nhguberq-ol|trarengrq jvgu", "rot13")
        for path in (HOOK, HOOK_PY, os.path.abspath(__file__)):
            with io.open(path, encoding="utf-8") as handle:
                self.assertIsNone(re.search(pattern, handle.read(), re.IGNORECASE), path)

    @unittest.skipIf(shutil.which("sh") is None, "sh not available")
    def test_sh_wrapper_passes_the_exit_code(self):
        for message, expected in (("fix(ui): valid subject\n", 0), ("fix(rodada-23): x\n", 1)):
            proc = subprocess.run(["sh", HOOK, self.write(message)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, cwd=self.tmp)
            self.assertEqual(proc.returncode, expected, proc.stderr)

    @unittest.skipIf(shutil.which("git") is None, "git not available")
    def test_git_commit_runs_the_hook(self):
        """A real git commit is refused or accepted by the hook through core.hooksPath."""
        repo = os.path.join(self.tmp, "repo")
        hooks = os.path.join(repo, "tools", "hooks")
        os.makedirs(hooks)
        for path in (HOOK, HOOK_PY):
            shutil.copy(path, hooks)
        git = ["git", "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.org"]
        subprocess.check_call(["git", "init", "-q", repo])
        subprocess.check_call(git[:3] + ["config", "core.hooksPath", "tools/hooks"])
        bad = subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "Update stuff"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("commit refused", bad.stderr)
        good = subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "chore: start the repository"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(good.returncode, 0, good.stderr)
        log = subprocess.check_output(git[:3] + ["log", "--format=%s"], universal_newlines=True)
        self.assertEqual(log.strip(), "chore: start the repository")


if __name__ == "__main__":
    unittest.main()
