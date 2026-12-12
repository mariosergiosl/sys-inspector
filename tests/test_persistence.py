# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_persistence.py
# DESCRIPTION: Tests the persistence collector heuristic: detection of unsafe paths, severity escalation by forensic
# indicators and robustness of the complete collector.
#
# NOTE: uses temporary files; runs on Linux (VM/CI).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import time
import tempfile

from src.collectors import persistence as P
from src.core.findings import SEV_INFO, SEV_MEDIUM, SEV_HIGH, SRC_PERSISTENCE


# ------------------------------------------------------------------------------
# Unsafe path detection
# ------------------------------------------------------------------------------
def test_detects_unsafe_execution_paths():
    """References to user-writable directories are detected."""
    assert P._has_unsafe_path("ExecStart=/tmp/evil.sh") == "/tmp/evil.sh"
    assert P._has_unsafe_path("* * * * * root /dev/shm/x.py") == "/dev/shm/x.py"
    assert P._has_unsafe_path("bash /var/tmp/backdoor") == "/var/tmp/backdoor"


def test_returns_only_the_path_not_surrounding_text():
    """The finding returns the path, without the directive before it."""
    assert P._has_unsafe_path("ExecStart=/tmp/evil.sh") == "/tmp/evil.sh"


def test_prefix_must_be_on_a_path_boundary():
    """
    '/tmp' must not match inside '/var/tmp/...', otherwise the finding would report a path that does not exist on the
    host.
    """
    assert P._has_unsafe_path("bash /var/tmp/backdoor") == "/var/tmp/backdoor"
    assert P._has_unsafe_path("/opt/mytmp/app") is None


def test_ignores_legitimate_system_paths():
    """Normal system paths do not trigger an alert (avoids a false positive)."""
    assert P._has_unsafe_path("ExecStart=/usr/bin/sshd -D") is None
    assert P._has_unsafe_path("ExecStart=/usr/lib/systemd/systemd-logind") is None
    assert P._has_unsafe_path("") is None
    assert P._has_unsafe_path(None) is None


# ------------------------------------------------------------------------------
# Severity escalation
# ------------------------------------------------------------------------------
def test_world_writable_raises_to_high():
    """A persistence file writable by any user is critical enough."""
    severity, reasons = P._escalate({"path": "/etc/x", "world_writable": True})
    assert severity == SEV_HIGH
    assert "world-writable" in reasons


def test_hidden_name_raises_to_high():
    """A hidden name in a persistence mechanism is an evasion indicator."""
    severity, reasons = P._escalate({"path": "/etc/cron.d/.hidden"})
    assert severity == SEV_HIGH
    assert "hidden name" in reasons


def test_recent_modification_raises_from_low_to_medium():
    """A change in the last 24h raises attention on the item."""
    severity, reasons = P._escalate({"path": "/etc/x", "mtime": time.time()})
    assert severity == SEV_MEDIUM
    assert any("24h" in r for r in reasons)


def test_old_untouched_file_stays_at_base():
    """An old file without indicators stays at the base severity."""
    old = time.time() - (90 * 24 * 3600)
    severity, reasons = P._escalate({"path": "/etc/x", "mtime": old}, base=SEV_INFO)
    assert severity == SEV_INFO
    assert reasons == []


# ------------------------------------------------------------------------------
# Metadados forenses
# ------------------------------------------------------------------------------
def test_stat_info_collects_forensic_metadata():
    """MAC times, owner and permissions are captured for the custody chain."""
    fd, path = tempfile.mkstemp()
    os.close(fd)
    meta = P._stat_info(path)
    for key in ("path", "size", "uid", "gid", "mode", "mtime", "ctime", "atime"):
        assert key in meta
    os.unlink(path)


def test_symlink_is_not_reported_world_writable():
    """
    On Linux every symlink has mode 0777. The permission must be evaluated on the TARGET, otherwise every unit enabled
    in
    /etc/systemd/system (symlink to /usr/lib) would become a "world-writable" false positive.
    """
    tmpdir = tempfile.mkdtemp()
    target = os.path.join(tmpdir, "real.conf")
    with open(target, "w") as handle:
        handle.write("x")
    os.chmod(target, 0o644)
    link = os.path.join(tmpdir, "link.conf")
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        return  # symlink unavailable (e.g. Windows without privilege)

    meta = P._stat_info(link)
    assert meta["is_symlink"] is True
    assert meta["world_writable"] is False
    assert P._escalate(meta, base=SEV_INFO)[0] != SEV_HIGH


def test_masked_systemd_unit_is_not_flagged():
    """
    A masked unit (symlink to /dev/null) is a DISABLED service. Since /dev/null has mode 0666, without handling it
    would show
    as "world-writable" and become a false positive.
    """
    if not os.path.exists("/dev/null"):
        return  # environment without /dev/null (Windows)
    tmpdir = tempfile.mkdtemp()
    link = os.path.join(tmpdir, "masked.service")
    try:
        os.symlink("/dev/null", link)
    except (OSError, NotImplementedError):
        return

    meta = P._stat_info(link)
    assert meta["link_target"] == "/dev/null"
    # The collector must skip this case; here we ensure the data needed to recognize it is present in the metadata.
    assert meta["is_symlink"] is True


def test_stat_info_on_missing_path_is_empty():
    """A nonexistent path does not break the collector."""
    assert P._stat_info("/nonexistent/path/xyz") == {}


def test_read_text_is_truncated_and_safe():
    """The read is bounded, so as not to inflate the capture payload."""
    fd, path = tempfile.mkstemp()
    with os.fdopen(fd, "w") as handle:
        handle.write("A" * 50000)
    assert len(P._read_text(path, limit=100)) == 100
    os.unlink(path)
    assert P._read_text("/nonexistent/file") == ""


# ------------------------------------------------------------------------------
# Coletor completo
# ------------------------------------------------------------------------------
def test_collect_persistence_runs_and_returns_findings():
    """The collector runs on the host without raising an exception and produces Findings."""
    findings = P.collect_persistence()
    assert isinstance(findings, list)
    for f in findings:
        assert f.source == SRC_PERSISTENCE
        assert f.severity in ("Info", "Low", "Medium", "High", "Critical")
        assert f.title
