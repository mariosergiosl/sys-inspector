"""Every file tracked by this repository passes the client-data guard (tools/hooks/client_data_guard.py).

Same file in every repository of the author; copy it unchanged from the canonical git-hooks folder.
The patterns are never in the repository (they are client data themselves). They come from:
- git config hooks.clientPatterns, or the environment variable CLIENT_DATA_PATTERNS (path of the file);
- else the default paths known by the guard (the workstation, and the shared folder seen inside the lab VMs);
- in CI, a secret written to a file whose path goes in CLIENT_DATA_PATTERNS.
Without the patterns the test fails. CLIENT_DATA_GUARD_SKIP=1 skips it on purpose, and the skip is printed.
Fictitious examples are accepted through tools/hooks/client-data-allow.txt (versioned, allow lines only).

Run: python3 -m unittest tests.test_client_data -v
"""

import importlib.util
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, "tools", "hooks", "client_data_guard.py")


def load_guard():
    """Import the guard of this repository from tools/hooks."""
    spec = importlib.util.spec_from_file_location("client_data_guard", GUARD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def in_git_checkout():
    """Return True when ROOT is a git working tree (a source tarball is not)."""
    result = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-inside-work-tree"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return result.returncode == 0 and result.stdout.strip() == b"true"


class ClientDataTest(unittest.TestCase):
    """No client data in the tracked files."""

    def test_tracked_files_have_no_client_data(self):
        if os.environ.get("CLIENT_DATA_GUARD_SKIP") == "1":
            self.skipTest("CLIENT_DATA_GUARD_SKIP=1: client-data scan skipped on purpose")
        if not in_git_checkout():
            self.skipTest("not a git checkout")
        self.assertTrue(os.path.isfile(GUARD), "missing " + GUARD)
        guard = load_guard()
        try:
            patterns = guard.load_patterns(ROOT)
        except SystemExit as exc:
            self.fail("%s\nSet CLIENT_DATA_PATTERNS, or CLIENT_DATA_GUARD_SKIP=1 to skip on purpose." % exc)
        findings = guard.tracked_tree(ROOT, patterns)
        lines = ["%s: %s %s" % (path, pattern, value) for _where, path, pattern, value in findings]
        self.assertEqual(lines, [], "client data in tracked files:\n" + "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
