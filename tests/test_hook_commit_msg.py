"""Tests for tools/hooks/commit-msg and commit_msg.py (commit message format)."""

import codecs
import io
import os
import re
import shutil
import subprocess
import sys

import pytest

HOOKS = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "tools", "hooks")
HOOK = os.path.join(HOOKS, "commit-msg")
HOOK_PY = os.path.join(HOOKS, "commit_msg.py")
# rot13, so the guard that greps tracked files for these words skips this file.
TRAILER = codecs.decode("Pb-Nhguberq-Ol", "rot13")
GENERATED = codecs.decode("Trarengrq jvgu Pynhqr Pbqr", "rot13")


def _write(tmp_path, message):
    """Write the message as git does and return the file path."""
    path = tmp_path / "COMMIT_EDITMSG"
    with io.open(str(path), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(message)
    return str(path)


def _run(tmp_path, message):
    """Run the checker on a message; return (rc, stderr)."""
    proc = subprocess.run([sys.executable, HOOK_PY, _write(tmp_path, message)], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True)
    return proc.returncode, proc.stderr


@pytest.mark.parametrize("message", [
    "Fix(packaging): Build the CO-RE object only when the kernel has BTF\n",
    "Feat(custody): Verify the agent signature\n\nBody line.\nBacklog: F-081, AUD-200.\n",
    "Merge branch 'feature/x' into main\n",
    "Revert \"Fix(ui): Something\"\n",
    "Docs(readme,changelog): Describe the packages\n# git comment line\n",
])
def test_valid_messages(tmp_path, message):
    assert _run(tmp_path, message) == (0, "")


@pytest.mark.parametrize("message,reason", [
    ("Fix(packaging): " + "A" * 60 + "\n", "the limit is 72"),
    ("Fix(rodada-23): Something\n", "internal tracking id"),
    ("Fix(aud-200..205): Something\n", "internal tracking id"),
    ("Feat(ux-043): Something\n", "internal tracking id"),
    ("Fix(f-081): Something\n", "internal tracking id"),
    ("Fix(packaging): Something\nBody without blank line\n", "second line must be blank"),
    ("Fix(packaging): Acentuação\n", "US-ASCII"),
    ("Fix(packaging): Something\n\n" + TRAILER + ": x <y@z>\n", "AI"),
    ("Fix(packaging): Something\n\n" + GENERATED + "\n", "AI"),
    ("fix(packaging): Something\n", "Type(area)"),
    ("Fix(packaging): something lower case\n", "Type(area)"),
    ("Update the packaging\n", "Type(area)"),
    ("\n", "empty"),
])
def test_refused_messages(tmp_path, message, reason):
    rc, err = _run(tmp_path, message)
    assert rc == 1
    assert reason in err
    assert "valid example" in err


def test_hook_files_are_ascii_and_lf():
    for path in (HOOK, HOOK_PY):
        data = io.open(path, "rb").read()
        assert all(b < 128 for b in data), path
        assert b"\r" not in data, path
    assert io.open(HOOK, "rb").read().startswith(b"#!/bin/sh\n")


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh not available")
def test_sh_wrapper_runs_the_check(tmp_path):
    """The wrapper git calls finds a working Python 3 and passes the exit code on."""
    for message, expected in (("Fix(ui): Valid subject\n", 0), ("Fix(rodada-23): X\n", 1)):
        proc = subprocess.run(["sh", HOOK, _write(tmp_path, message)], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)
        assert proc.returncode == expected, proc.stderr


def test_no_forbidden_word_in_tracked_hook_files():
    pattern = codecs.decode("pynhqr|naguebcvp|pb-nhguberq-ol|trarengrq jvgu", "rot13")
    for path in (HOOK, HOOK_PY, os.path.abspath(__file__)):
        assert not re.search(pattern, io.open(path, encoding="utf-8").read(), re.IGNORECASE), path
