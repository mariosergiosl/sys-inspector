"""Tests for client_data_guard.py, with fictitious patterns and temporary repositories (real data never touched).

Runs from the canonical folder (guard next to this file) or from a repository copy (this test in tests/, guard
in tools/hooks/).
"""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "check": False, "universal_newlines": True}
HOOKS = HERE if os.path.isfile(os.path.join(HERE, "client_data_guard.py")) else \
    os.path.join(HERE, os.pardir, "tools", "hooks")
sys.path.insert(0, HOOKS)
import client_data_guard as guard  # noqa: E402

PATTERNS = "\n".join([
    "# test patterns",
    r"allow   node-doc    \bnode-0\d{3}\b",
    r"deny    ip-10       \bnode-[1-9]\d{3}\b",
    r"deny    matricula   \bop-\d{7}\b",
    r"deny-all dominio    intracorp",
    "file    pacote      *.rpm",
    "file    interna     internal/*",
    "",
])


def writable(func, path, _exc):
    """Clear the read-only flag git puts on objects, then retry (needed on Windows)."""
    os.chmod(path, stat.S_IWRITE)
    func(path)


class GuardTest(unittest.TestCase):
    """Pattern logic, and real git commits and pushes through the hook wrappers."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.patterns = os.path.join(self.tmp, "patterns.txt")
        with open(self.patterns, "w", encoding="utf-8") as handle:
            handle.write(PATTERNS)
        self.hooks = os.path.join(self.tmp, "hooks")
        os.makedirs(self.hooks)
        for name in ("pre-commit", "pre-push", "client_data_guard.py"):
            shutil.copy(os.path.join(HOOKS, name), self.hooks)
        self.repo = os.path.join(self.tmp, "repo")
        self.remote = os.path.join(self.tmp, "remote.git")
        self.git(self.tmp, "init", "-q", "--bare", self.remote)
        self.git(self.tmp, "init", "-q", "-b", "main", self.repo)
        for key, value in (("user.name", "t"), ("user.email", "t@example.com"), ("core.hooksPath", self.hooks),
                           ("hooks.clientPatterns", self.patterns), ("core.autocrlf", "false")):
            self.git(self.repo, "config", key, value)
        self.git(self.repo, "remote", "add", "origin", self.remote)

    def tearDown(self):
        shutil.rmtree(self.tmp, onerror=writable)

    def git(self, cwd, *args):
        """Run git and return the completed process (no exception on failure)."""
        return subprocess.run(["git", "-C", cwd] + list(args), **RUN)

    def commit(self, path, text, message="chore: add file", binary=False):
        """Write a file, stage it and commit; return the git result."""
        full = os.path.join(self.repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as handle:
            handle.write(text if binary else text.encode("utf-8"))
        self.git(self.repo, "add", "-f", path)
        return self.git(self.repo, "commit", "-q", "-m", message)

    def compiled(self, extra_allow=(), extra_files=()):
        """Return the test patterns compiled."""
        return guard.parse_patterns(PATTERNS, extra_allow, extra_files)

    def test_text_binary_and_allow(self):
        """Deny patterns hit text, only deny-all hits binary, allow removes the example."""
        p = self.compiled()
        self.assertEqual([n for n, _v in guard.find_in_content(b"host node-9087 ok", p)], ["ip-10"])
        self.assertEqual(guard.find_in_content(b"host node-0010 ok", p), [])
        self.assertEqual([n for n, _v in guard.find_in_content(b"op op-7654321", p)], ["matricula"])
        # Binary: only deny-all runs (random bytes would match the numeric patterns).
        self.assertEqual([n for n, _v in guard.find_in_content(b"\0\0 node-1011 host.intracorp", p)], ["dominio"])
        self.assertEqual([n for n, _v in guard.find_in_content(b"x\nlog node-1011", self.compiled([r"node-1011"]))],
                         [])

    def test_mask_hides_the_value(self):
        """The report shows only the first three characters."""
        self.assertEqual(guard.mask(b"op-7654321"), "op-*******")
        self.assertNotIn("7654321", guard.mask(b"op-7654321"))

    def test_forbidden_files(self):
        """File globs forbid packages and internal/, unless allowed in the repository."""
        p = self.compiled()
        self.assertEqual(guard.forbidden_file("rpm/x.rpm", p), "pacote")
        self.assertEqual(guard.forbidden_file("internal\\README.md", p), "interna")
        self.assertIsNone(guard.forbidden_file("src/a.py", p))
        self.assertIsNone(guard.forbidden_file("rpm/x.rpm", self.compiled(extra_files=["rpm/*.rpm"])))

    def test_invalid_patterns_file(self):
        """A malformed patterns file is refused."""
        with self.assertRaises(ValueError):
            guard.parse_patterns("deny only-two")
        with self.assertRaises(ValueError):
            guard.parse_patterns("block x y")
        with self.assertRaises(ValueError):
            guard.parse_patterns("deny x (")

    def test_commit_refused_with_client_data(self):
        """A commit with client data is refused and nothing is recorded."""
        result = self.commit("hosts.py", "HOST = 'node-9087'\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ip-10", result.stderr)
        self.assertNotIn("node-9087", result.stderr)
        self.assertEqual(self.git(self.repo, "rev-list", "--all").stdout, "")

    def test_commit_accepted_with_fictitious_data(self):
        """A commit with an allowed fictitious value passes."""
        self.assertEqual(self.commit("hosts.py", "HOST = 'node-0010'\n").returncode, 0)

    def test_commit_refused_for_package_and_internal(self):
        """Packages and internal/ are refused until allowed."""
        self.assertNotEqual(self.commit("rpm/x.rpm", b"\0rpm", binary=True).returncode, 0)
        self.assertNotEqual(self.commit("internal/notes.md", "ok\n").returncode, 0)
        self.git(self.repo, "reset", "-q")
        self.git(self.repo, "config", "--add", "hooks.clientAllowFiles", "rpm/*.rpm")
        self.assertEqual(self.commit("rpm/x.rpm", b"\0rpm", binary=True).returncode, 0)

    def test_binary_with_internal_host_refused(self):
        """A binary carrying an internal host name is refused."""
        # 2026-12-15: KMPs built on the client VDI carried its host name in the RPM header.
        self.git(self.repo, "config", "--add", "hooks.clientAllowFiles", "*.rpm")
        result = self.commit("rpm/k.rpm", b"\0\0BUILDHOST vdi01.intracorp\0", binary=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dominio", result.stderr)

    def test_missing_patterns_file_fails_closed(self):
        """Without the patterns file the commit is refused."""
        self.git(self.repo, "config", "hooks.clientPatterns", os.path.join(self.tmp, "missing.txt"))
        result = self.commit("a.txt", "nothing here\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("patterns file not found", result.stderr)

    def test_push_refuses_old_history_with_client_data(self):
        """A push --all is refused for client data in old commits."""
        # 2026-12-15: old local branches kept the history with client data; a push --all would publish it.
        self.assertEqual(self.commit("a.txt", "clean\n").returncode, 0)
        self.assertEqual(self.git(self.repo, "push", "-q", "origin", "main").returncode, 0)
        self.git(self.repo, "checkout", "-q", "-b", "feature/old")
        self.git(self.repo, "config", "core.hooksPath", os.path.join(self.tmp, "none"))
        self.commit("old.py", "IP = 'node-6054'\n", "chore: operator op-7654321")
        # The client data sits in an older commit, not at the tip of the branch.
        self.commit("old.py", "IP = 'node-0041'\n", "fix: neutralize the address")
        self.git(self.repo, "config", "core.hooksPath", self.hooks)
        result = self.git(self.repo, "push", "--all", "origin")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ip-10", result.stderr)
        self.assertIn("message of", result.stderr)
        self.assertNotIn("feature/old", self.git(self.remote, "branch").stdout)

    def test_push_refuses_tag_message(self):
        """A push is refused for client data in an annotated tag message."""
        self.commit("a.txt", "clean\n")
        self.git(self.repo, "tag", "-a", "v1.0.0", "-m", "release for op-7654321")
        result = self.git(self.repo, "push", "origin", "v1.0.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tag message", result.stderr)

    def test_clean_push_passes(self):
        """A clean push of a branch and a tag passes, twice in a row."""
        self.commit("a.txt", "clean node-0001\n")
        self.git(self.repo, "tag", "-a", "v1.0.0", "-m", "release 1.0.0")
        self.assertEqual(self.git(self.repo, "push", "-q", "origin", "main", "v1.0.0").returncode, 0)
        self.commit("b.txt", "more\n")
        self.assertEqual(self.git(self.repo, "push", "-q", "origin", "main").returncode, 0)
        self.assertEqual(self.git(self.remote, "rev-list", "--count", "main").stdout.strip(), "2")

    def test_scan_finds_history(self):
        """The scan mode reports data removed from the tree but kept in history."""
        self.git(self.repo, "config", "core.hooksPath", os.path.join(self.tmp, "none"))
        self.commit("a.py", "IP = 'node-1023'\n")
        self.commit("a.py", "IP = 'node-0003'\n", "fix: neutralize op-7654321")
        result = subprocess.run([sys.executable, os.path.join(HOOKS, "client_data_guard.py"), "scan", self.repo],
                                **RUN)
        self.assertEqual(result.returncode, 1)
        self.assertIn("ip-10", result.stdout)
        self.assertIn("matricula", result.stdout)
        self.assertIn("findings=2", result.stdout)

    def test_tree_reads_tracked_files_from_disk(self):
        """The tree mode reads tracked files from disk and ignores untracked ones."""
        self.assertEqual(self.commit("a.py", "IP = 'node-0003'\n").returncode, 0)
        with open(os.path.join(self.repo, "a.py"), "w") as handle:
            handle.write("IP = 'node-1023'\n")
        with open(os.path.join(self.repo, "untracked.py"), "w") as handle:
            handle.write("OP = 'op-7654321'\n")
        found = guard.tracked_tree(self.repo, guard.load_patterns(self.repo))
        self.assertEqual([(f[1], f[2]) for f in found], [("a.py", "ip-10")])

    def test_versioned_allow_file(self):
        """The versioned allow file accepts examples and refuses any deny line."""
        allow = os.path.join(self.repo, "tools", "hooks")
        os.makedirs(allow)
        with open(os.path.join(allow, "client-data-allow.txt"), "w") as handle:
            handle.write("# test values\nallow test-ip \\bnode-1000\\b\nallow-file test-rpm rpm/*.rpm\n")
        self.assertEqual(self.commit("t.py", "IP = 'node-1000'\n").returncode, 0)
        self.assertEqual(self.commit("rpm/x.rpm", b"\0rpm", binary=True).returncode, 0)
        self.assertNotEqual(self.commit("u.py", "IP = 'node-1001'\n").returncode, 0)
        with open(os.path.join(allow, "client-data-allow.txt"), "a", encoding="utf-8") as handle:
            handle.write("deny other x\n")
        self.git(self.repo, "reset", "-q")
        result = self.commit("v.txt", "clean\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("only 'allow", result.stderr)

    def generic_test(self, **env):
        """Copy the generic test and the guard into the repository and run it; return the result."""
        os.makedirs(os.path.join(self.repo, "tests"), exist_ok=True)
        os.makedirs(os.path.join(self.repo, "tools", "hooks"), exist_ok=True)
        shutil.copy(os.path.join(HERE, "test_client_data.py"), os.path.join(self.repo, "tests"))
        shutil.copy(os.path.join(HOOKS, "client_data_guard.py"), os.path.join(self.repo, "tools", "hooks"))
        environment = dict(os.environ)
        environment.pop("CLIENT_DATA_GUARD_SKIP", None)
        environment.update(env)
        return subprocess.run([sys.executable, "-m", "unittest", "tests.test_client_data", "-v"], cwd=self.repo,
                              **RUN, env=environment)

    def test_generic_test_passes_and_fails(self):
        """The generic repository test passes clean and fails with client data."""
        self.commit("a.py", "IP = 'node-0003'\n")
        self.git(self.repo, "add", "tests", "tools")
        self.assertEqual(self.generic_test().returncode, 0)
        with open(os.path.join(self.repo, "a.py"), "w", encoding="utf-8") as handle:
            handle.write("IP = 'node-1023'\n")
        result = self.generic_test()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("a.py: ip-10", result.stderr)
        self.assertNotIn("node-1023", result.stderr)

    def test_generic_test_without_patterns_fails_unless_skipped(self):
        """Without patterns the generic test fails, unless skipped on purpose."""
        self.commit("a.py", "clean\n")
        self.git(self.repo, "config", "hooks.clientPatterns", os.path.join(self.tmp, "missing.txt"))
        result = self.generic_test()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("patterns file not found", result.stderr)
        result = self.generic_test(CLIENT_DATA_GUARD_SKIP="1")
        self.assertEqual(result.returncode, 0)
        self.assertIn("skipped on purpose", result.stderr)

    def test_version_and_help(self):
        """The guard answers --version and --help."""
        out = subprocess.run([sys.executable, os.path.join(HOOKS, "client_data_guard.py"), "--version"],
                             **RUN).stdout
        self.assertIn(guard.VERSION, out)
        self.assertEqual(subprocess.run([sys.executable, os.path.join(HOOKS, "client_data_guard.py"), "--help"],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False).returncode, 0)

    def test_hook_files_are_ascii_and_lf(self):
        """Hook and test files are US-ASCII with LF line ends."""
        for name in ("pre-commit", "pre-push", "client_data_guard.py", "test_client_data_guard.py",
                     "test_client_data.py"):
            with open(os.path.join(HERE if name.startswith("test_") else HOOKS, name), "rb") as handle:
                data = handle.read()
            self.assertNotIn(b"\r", data, name)
            self.assertTrue(all(byte < 128 for byte in data), name)


if __name__ == "__main__":
    unittest.main()
