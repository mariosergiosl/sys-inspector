# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_unsafe_path_evasion.py
# DESCRIPTION: Detection of execution from an unsafe directory, including when the payload runs through an interpreter.
#
# Regression seen in the distributed lab test: eight "/bin/bash /dev/shm/miner.sh" processes ran at the same time and
# only
# one was marked UNSAFE. The checks looked at the start of the command line or at /proc/PID/exe, and in both cases what
# appears is the interpreter (/bin/bash), not the payload in /dev/shm. Calling the code through an interpreter is the
# simplest evasion there is.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.collectors.process_tree import unsafe_path_in_cmdline


def test_detects_payload_run_by_an_interpreter():
    """The case that escaped: the payload is in an argument, not in the executable."""
    assert unsafe_path_in_cmdline("/bin/bash /dev/shm/miner.sh") == "/dev/shm/miner.sh"
    assert unsafe_path_in_cmdline("python3 /tmp/implant.py") == "/tmp/implant.py"
    assert unsafe_path_in_cmdline("/usr/bin/perl /var/tmp/x.pl") == "/var/tmp/x.pl"


def test_detects_direct_execution():
    """The simple case is still detected."""
    assert unsafe_path_in_cmdline("/tmp/evil.sh --daemon") == "/tmp/evil.sh"


def test_detects_payload_in_a_later_argument():
    """The path may be at any position of the line."""
    assert unsafe_path_in_cmdline("bash -c -x /dev/shm/p.sh") == "/dev/shm/p.sh"


def test_ignores_legitimate_command_lines():
    """Normal system commands do not become an alert."""
    for cmd in ("/usr/lib/systemd/systemd --switched-root --system",
                "/usr/sbin/sshd -D", "/usr/bin/python3 /usr/bin/app.py",
                "nginx: worker process"):
        assert unsafe_path_in_cmdline(cmd) is None, cmd


def test_does_not_match_similar_directory_names():
    """"/tmpfs" or "/var/tmpdata" are not the unsafe directories."""
    assert unsafe_path_in_cmdline("/opt/tmpdata/app") is None
    assert unsafe_path_in_cmdline("/tmpfs/x") is None


def test_handles_quotes_and_missing_input():
    """A quoted argument and an empty input do not break detection."""
    assert unsafe_path_in_cmdline('bash "/tmp/x.sh"') == "/tmp/x.sh"
    assert unsafe_path_in_cmdline("") is None
    assert unsafe_path_in_cmdline(None) is None
