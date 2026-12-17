# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_integrity.py
# DESCRIPTION: Tests file provenance and integrity: who the owner (package) is and whether the content still matches
#              what
# was installed.
#
# The case that motivated the module: bootmsg.service showed as Critical for referencing /dev/shm, being a symlink to
# /usr/lib/systemd/system/klog.service, which belongs to the syslog-service package. Asking rpm about the LINK answers
# "no
# owner"; the path must be resolved first.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

import pytest

from src.collectors import integrity
from src.collectors.persistence import _apply_provenance
from src.core.findings import (Finding, SEV_INFO, SEV_LOW, SEV_CRITICAL,
                               SRC_PERSISTENCE)


@pytest.fixture(autouse=True)
def _clean_cache():
    """Each test starts without memoization of previous queries."""
    integrity.clear_cache()


def _finding(severity=SEV_CRITICAL):
    return Finding(title="t", severity=severity, source=SRC_PERSISTENCE,
                   description="Base description.")


# ------------------------------------------------------------------------------
# Package manager query
# ------------------------------------------------------------------------------
def test_unknown_path_has_no_owner():
    """Caminho inexistente nao pertence a pacote nenhum."""
    assert integrity.package_owner("/nonexistent/xyz/file") is None


def test_empty_path_is_safe():
    """Entrada vazia nao quebra a consulta."""
    assert integrity.package_owner("") is None
    assert integrity.package_owner(None) is None
    assert integrity.verify_file("") is None


def test_temp_file_is_not_packaged():
    """A file created now cannot belong to a package."""
    fd, path = tempfile.mkstemp()
    os.close(fd)
    try:
        assert integrity.package_owner(path) is None
    finally:
        os.unlink(path)


@pytest.mark.skipif(not integrity.has_package_manager(),
                    reason="requer um gerenciador de pacotes (rpm ou dpkg)")
def test_system_binary_is_owned_by_a_package():
    """
    At least one system binary has an identifiable owner.

    Tests several candidates instead of stopping at the first that exists: /bin/sh is an alternatives symlink that,
    under
    usrmerge, dpkg does not always resolve, and locking only on it would give a false negative on a host where other
    binaries
    have an owner.
    """
    candidatos = [c for c in ("/usr/bin/env", "/bin/cat", "/bin/sh",
                              "/usr/bin/python3", "/bin/ls")
                  if os.path.exists(c)]
    if not candidatos:
        pytest.skip("nenhum binario de sistema encontrado")

    donos = {c: integrity.package_owner(c) for c in candidatos}
    assert any(donos.values()), "nenhum binario de sistema tem dono: %r" % donos


@pytest.mark.skipif(not integrity.has_package_manager(),
                    reason="requer um gerenciador de pacotes (rpm ou dpkg)")
def test_symlink_resolves_to_the_real_owner():
    """
    The owner is queried on the symlink TARGET. Without that, every unit enabled in /etc/systemd/system would answer
    "no
    owner" (that was the cause of the false positive).
    """
    target = None
    for candidate in ("/bin/sh", "/bin/cat", "/usr/bin/env"):
        if os.path.exists(candidate):
            target = candidate
            break
    if not target:
        pytest.skip("nenhum binario de sistema encontrado")

    tmpdir = tempfile.mkdtemp()
    link = os.path.join(tmpdir, "link")
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlink indisponivel")

    assert integrity.package_owner(link) == integrity.package_owner(target)


# ------------------------------------------------------------------------------
# Effect on the finding
# ------------------------------------------------------------------------------
def test_unpackaged_artifact_keeps_its_severity():
    """
    An artifact that does not belong to a package is the meaningful signal: it keeps the severity and the description
    records that it was placed outside package management.
    """
    fd, path = tempfile.mkstemp()
    os.close(fd)
    try:
        finding = _apply_provenance(_finding(SEV_CRITICAL), path)
        assert finding.severity == SEV_CRITICAL
        assert "does not belong to any installed package" in finding.description
        assert finding.evidence["provenance"]["packaged"] is False
    finally:
        os.unlink(path)


@pytest.mark.skipif(not integrity.has_package_manager(),
                    reason="requer um gerenciador de pacotes (rpm ou dpkg)")
def test_packaged_intact_artifact_is_downgraded():
    """
    A file that belongs to a package and matches it is expected software: it is no longer Critical. Fixes the
    bootmsg.service case.
    """
    target = None
    for candidate in ("/bin/cat", "/bin/sh", "/usr/bin/env"):
        if os.path.exists(candidate) and integrity.package_owner(candidate):
            target = candidate
            break
    if not target:
        pytest.skip("nenhum binario empacotado encontrado")

    finding = _apply_provenance(_finding(SEV_CRITICAL), target)
    prov = finding.evidence["provenance"]
    assert prov["packaged"] is True
    if prov["verified"] is True:
        assert finding.severity == SEV_LOW
        assert "expected system software" in finding.description
    else:
        # Host without verification (dpkg, like CI on Ubuntu). Until 2026-11-20 this case was also downgraded and got
        # the text
        # "matches the package", without anything having been checked.
        assert prov["verified"] is None
        assert finding.severity == SEV_CRITICAL
        assert "could not be verified" in finding.description
        assert "expected system software" not in finding.description


def test_info_findings_are_not_annotated():
    """An informational finding does not get needless provenance text."""
    fd, path = tempfile.mkstemp()
    os.close(fd)
    try:
        finding = _apply_provenance(_finding(SEV_INFO), path)
        assert "does not belong" not in finding.description
    finally:
        os.unlink(path)


def test_provenance_is_attached_as_evidence():
    """Provenance goes with the finding as auditable evidence."""
    fd, path = tempfile.mkstemp()
    os.close(fd)
    try:
        finding = _apply_provenance(_finding(), path)
        prov = finding.evidence["provenance"]
        for key in ("package", "packaged", "verified", "issues"):
            assert key in prov
    finally:
        os.unlink(path)


def test_describe_provenance_never_raises():
    """A descricao de proveniencia e resiliente a caminhos invalidos."""
    for path in ("", None, "/nonexistent/a/b/c", "\x00bad"):
        info = integrity.describe_provenance(path)
        assert "packaged" in info
