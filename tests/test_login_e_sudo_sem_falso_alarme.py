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

import os
import time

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


@pytest.mark.parametrize("exe, efetivo, extra, achados", [
    ("/usr/sbin/exim4", 0, {}, 0),
    ("/usr/sbin/exim4", 101, {}, 1),                      # the power did not come from the bit
    ("/usr/sbin/exim4", 0, {"root_sem_oficio": 1000}, 1),
    ("/usr/sbin/exim4 (deleted)", 0, {}, 1),
    ("/usr/lib/x/sudo", 0, {}, 1),                        # in the list, and of no package
    ("/usr/sbin/outro", 0, {}, 1)])                       # of a package, and not in the list: bit turned on later
def test_correio_do_debian_nao_e_achado(monkeypatch, exe, efetivo, extra, achados):
    """[F-885] FAILS on be8aeb9 in the first case: each local mail was a High finding on Debian."""
    from src.core import vigilancia
    monkeypatch.setattr(vigilancia, "_setuid_do_host", {(8, 1, 1): "/usr/sbin/exim4", (8, 2, 1): "/usr/lib/x/sudo"})
    proc = dict({"uid": 101, "loginuid": None, "cmd": "/usr/sbin/exim4 -Mc 1", "exe_path": exe,
                 "seguranca": dict(CAPS, uid_efetivo=efetivo, uid_real=101)}, **extra)
    assert _titulos(proc).count("Non-root process holds high-impact capabilities") == achados


def test_filho_do_sudo_que_terminou_antes_da_leitura():
    """[F-885] FAILS on be8aeb9: the child sudo makes to ask for the password was a High finding."""
    proc = {"uid": 1000, "cmd": "sudo", "exe_path": "", "seguranca": CAPS}
    assert len(_titulos(proc)) == 1
    assert _titulos(dict(proc, programa_provado="/usr/bin/sudo")) == []
    assert len(_titulos(dict(proc, programa_provado="/usr/bin/bash"))) == 1
    assert len(_titulos(dict(proc, programa_provado="/usr/bin/sudo", exe_path="/tmp/x"))) == 1


@pytest.mark.parametrize("extra, efetivo, severidade", [
    ({}, 0, "Info"), ({"exited": False}, 0, "High"), ({"exec_path": "/usr/bin/id"}, 0, "High"), ({}, 1000, "High"),
    ({"exe_path": "/tmp/x"}, 0, "High"), ({"orfao_de_setuid": ""}, 0, "High"), ({"orfao_de_setuid": "/tmp/sudo"}, 0, "High")])
def test_filho_que_o_sudo_deixou_e_informacao(extra, efetivo, severidade):
    """[F-887] FAILS on 9830fab in the first case. It is not proved, so it is said, as information."""
    proc = dict({"uid": 1000, "cmd": "sudo", "exe_path": "", "exited": True, "orfao_de_setuid": "/usr/bin/sudo",
                 "seguranca": dict(CAPS, uid_efetivo=efetivo, uid_real=1000)}, **extra)
    assert [a.severity for a in P.collect_process_security({"10": proc})] == [severidade]


@pytest.mark.skipif(not os.path.exists("/proc/self/exe"), reason="Linux only")
def test_filho_so_herda_o_programa_que_o_pai_ja_executava(monkeypatch):
    """A parent that forks and only then runs sudo lends nothing to the child."""
    pt = pytest.importorskip("src.collectors.process_tree")
    monkeypatch.setattr(pt.ProcessNode, "update_static_info", lambda self: None)
    por_segundo = os.sysconf("SC_CLK_TCK")
    agora = time.clock_gettime(time.CLOCK_BOOTTIME)
    parado = agora - time.monotonic()
    monkeypatch.setattr(pt, "ticks_de_inicio", lambda pid: int(agora * por_segundo) if pid == 4000001 else 1)

    def filho(exec_em, antes=False, exe="/usr/bin/sudo"):
        arvore = pt.ProcessTree()
        arvore.pids_de_antes = {1, 4000001} if antes else {1}
        pai = arvore.add_or_update(4000000, 1, "x", 1000, 120)
        pai.exe_path, pai._exec_em = exe, int((exec_em - parado) * 1e9) if exec_em else 0
        return arvore.add_or_update(4000001, 4000000, "sudo", 1000, 120, troca_identidade=False).programa_provado
    assert filho(agora - 1) == "/usr/bin/sudo"
    assert filho(None) == "/usr/bin/sudo"                    # no execve in the capture: the same image
    assert filho(agora + 1) == ""                            # sudo came after the fork
    assert filho(agora - 1, antes=True) == ""
    assert filho(agora - 1, exe="") == ""


def test_uid_efetivo_guardado():
    seg = P.ler_status_seguranca("Uid:\t1000\t0\t0\t0\nCapEff:\t0000000000200000\n")
    assert seg["uid_efetivo"] == 0
    assert P.ler_status_seguranca("CapEff:\t0\n")["uid_efetivo"] is None
