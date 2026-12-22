# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_login_e_sudo_sem_falso_alarme.py
# DESCRIPTION: A running sudo and an SSH login are not findings; an impostor with the same name still is.
#
# WHY: On 2026-12-22 a running "sudo" produced a High finding, and each SSH login on a host with OpenSSH 10 produced
#      two: the programs sshd-session and sshd-auth were unknown to the mediator list. Twelve High findings of a lab
#      capture were six logins.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.collectors import integrity
from src.collectors import process_security as P

CAPS = {"caps_altas": ["CAP_SYS_ADMIN"], "cap_eff": "x"}


@pytest.fixture(autouse=True)
def _pacotes(monkeypatch):
    """Package query: everything under /usr belongs to a package, except what is named here."""
    sem_dono = ("/usr/bin/sudoedit", "/usr/lib/x/sudo")
    monkeypatch.setattr(integrity, "package_owner",
                        lambda p: None if p in sem_dono or not p.startswith("/usr/") else "pacote-1")


def _titulos(proc):
    return [a.title.split(" (PID")[0] for a in P.collect_process_security({"10": proc})]


@pytest.mark.parametrize("exe", ["/usr/bin/sudo", "/usr/bin/su", "/usr/libexec/ssh/sshd-auth",
                                 "/usr/libexec/ssh/sshd-session", "/usr/lib/ssh/sshd-session"])
def test_mediador_instalado_nao_e_achado(exe):
    """FAILS on 2.0.3."""
    assert _titulos({"uid": 1000, "cmd": "x", "exe_path": exe, "seguranca": CAPS}) == []


@pytest.mark.parametrize("exe", [
    "/tmp/sudo", "/dev/shm/sshd-session", "/usr/lib/x/sudo", "/usr/bin/sudoedit", "/memfd:sudo (deleted)",
    "/usr/bin/sudo (deleted)", "/usr/bin/bash", "/usr/bin/python3.11", "", None])
def test_impostor_continua_achado(exe):
    """Setuid copy, no package, no path or another program: name alone proves nothing."""
    assert _titulos({"uid": 1000, "cmd": "sudo sleep 60", "exe_path": exe, "seguranca": CAPS}) == [
        "Non-root process holds high-impact capabilities"]


@pytest.mark.parametrize("exe,achados", [("/usr/libexec/ssh/sshd-session", 0), ("/usr/sbin/sshd", 0),
                                         ("/usr/sbin/runuser", 0), ("/tmp/runuser", 1),
                                         ("/tmp/sshd-session", 1), ("/usr/bin/cat", 1)])
def test_login_le_o_shadow_sem_achado(exe, achados):
    """FAILS on 2.0.3 in the first case."""
    assert len(_titulos({"uid": 0, "cmd": "sshd-session: ana", "exe_path": exe,
                         "open_files": ["/etc/shadow"], "seguranca": {}})) == achados


def test_uid_efetivo_guardado():
    seg = P.ler_status_seguranca("Uid:\t1000\t0\t0\t0\nCapEff:\t0000000000200000\n")
    assert seg["uid_efetivo"] == 0
    assert P.ler_status_seguranca("CapEff:\t0\n")["uid_efetivo"] is None
