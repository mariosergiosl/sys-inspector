# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_fatos_do_chamador.py
# DESCRIPTION: What the probes read of the caller in the kernel (F-593, F-594, F-797), in the
#              two engines, with the probes loaded: a setuid program that is not one of the
#              system, a refused module load and a process that was already root.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

from src.core import vigilancia as V
from src.core.identidade_do_programa import identidade, mesmo_programa
from tests.test_programas_de_32_bits import _motor

COMUM = 65534
SO_ROOT = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="loading probes needs root")


def _comum():
    os.setgid(COMUM)
    os.setuid(COMUM)


def _da_volta():
    os.setresuid(COMUM, COMUM, 0)
    os.setresuid(0, 0, 0)


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_o_kernel_diz_quem_chamou(nome):
    """FAILS on 6a05f87: the events carried nothing of the caller besides its name and uid."""
    # Not tmp_path: each pytest that starts closes the folder of them all to the other users. The one of
    # the session is closed too.
    pasta = tempfile.mkdtemp(prefix="si-chamador-", dir="/tmp")
    try:
        os.chmod(pasta, 0o755)
        _confere_quem_chamou(pasta, nome)
    finally:
        shutil.rmtree(pasta)


def _confere_quem_chamou(pasta, nome):
    plantado = os.path.join(pasta, "sudo")
    shutil.copy(shutil.which("true"), plantado)
    os.chmod(plantado, 0o4755)
    if os.statvfs(plantado).f_flag & os.ST_NOSUID:
        pytest.skip("temporary folder without setuid")
    vistos = collections.defaultdict(list)
    b = _motor(nome)
    b.carregar()
    try:
        b.abrir_canais({"events": lambda e: vistos[e.pid].append(
            dict((c, getattr(e, c)) for c in ("type_id", "marcas", "exe_ino", "exe_dev", "exe_ger", "uid", "new_uid", "new_euid",
                                              "inicio", "quando")))}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        antes = time.time()
        finit = "import ctypes; ctypes.CDLL(None).syscall(%d, 3, 0, 0)" % {
            "x86_64": 313, "aarch64": 273}.get(os.uname().machine, 313)
        setuid = subprocess.Popen([plantado], preexec_fn=_comum)
        recusa = subprocess.Popen([sys.executable, "-c", finit], preexec_fn=_comum)
        volta = subprocess.Popen([shutil.which("true")], preexec_fn=_da_volta)
        with open("/proc/%d/stat" % recusa.pid) as arq:
            ticks = int(arq.read().rsplit(")", 1)[1].split()[19])
        for p in (setuid, recusa, volta):
            p.wait()
        while time.time() - antes < 4:
            b.sondar(100)
    finally:
        b.descarregar()
    troca, = [e for e in vistos[setuid.pid] if e["type_id"] == b"S" and e["new_euid"] == 0]
    assert (troca["uid"], troca["new_uid"], troca["marcas"]) == (COMUM, COMUM, V.M_PROG_SETUID)
    # [F-799] The kernel and /proc give the same identity, in the file system of this host.
    assert mesmo_programa((troca["exe_dev"], troca["exe_ino"], troca["exe_ger"]), identidade(plantado))
    assert (troca["exe_dev"], troca["exe_ino"]) == identidade(plantado)[:2]
    registro = V.registro_do_evento("S", setuid.pid, 1, COMUM, "sudo", uid_novo=COMUM, euid_novo=0,
                                    marcas=troca["marcas"], exe_ino=troca["exe_ino"],
                                    exe_dev=troca["exe_dev"], exe_ger=troca["exe_ger"])
    assert V.regra_disparada(registro) == "root_sem_trocador"
    pedido, = [e for e in vistos[recusa.pid] if e["type_id"] == b"M"]
    assert pedido["marcas"] == 0 and pedido["uid"] == COMUM
    assert pedido["inicio"] // (10 ** 9 // os.sysconf("SC_CLK_TCK")) == ticks
    monotonico = ctypes.c_uint64(int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e9)).value
    assert 0 < monotonico - pedido["quando"] < 60 * 10 ** 9
    de_volta = [e for e in vistos[volta.pid] if e["type_id"] == b"S" and e["uid"] == COMUM and e["new_uid"] == 0]
    assert len(de_volta) == 1 and de_volta[0]["marcas"] & V.M_PRIVILEGIADO
    # The kernel comes to commit_creds for groups and keyrings too: only a change of uid is an event.
    assert all(e["uid"] != e["new_uid"] or e["new_euid"] != e["uid"] or e["marcas"] & V.M_PRIVILEGIADO
               for p in (setuid, recusa, volta) for e in vistos[p.pid] if e["type_id"] == b"S")


# ------------------------------------------------------------------------------
# [F-799] The inode number repeats between file systems and subvolumes
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("dispositivo, geracao, regra", [
    (27, 9, None), (28, 9, "root_sem_trocador"), (27, 10, "root_sem_trocador")])
def test_mesmo_inode_em_outro_dispositivo_nao_e_o_programa_do_sistema(monkeypatch, dispositivo, geracao, regra):
    """FAILS on 6a05f87 and on d00d923: only the inode was compared, for sudo and for PID 1."""
    monkeypatch.setattr(V, "_setuid_do_host", {(27, 257, 9): "/usr/bin/sudo"})
    monkeypatch.setattr(V, "_programas_do_pid_1", [(27, 300, 9)])
    monkeypatch.setattr(V, "_tem_o_inode", lambda *_a: False)
    for comm, ppid, ino, marcas in (("sudo", 77, 257, V.M_PROG_SETUID), ("(x)", 1, 300, V.M_CAP_SETUID)):
        registro = V.registro_do_evento("S", 9, ppid, 1000, comm, uid_novo=0, euid_novo=0, marcas=marcas,
                                        exe_ino=ino, exe_dev=dispositivo, exe_ger=geracao)
        assert V.regra_disparada(registro) == regra, comm


def test_geracao_que_o_sistema_de_arquivos_nao_diz_nao_impede_a_comparacao():
    assert mesmo_programa((1, 2, None), (1, 2, 7)) and mesmo_programa((1, 2, 7), (1, 2, 7))
    assert not mesmo_programa((1, 2, 7), (1, 2, 8)) and not mesmo_programa((1, 0, 7), (1, 0, 7))
    assert not mesmo_programa(None, (1, 2, 7))


@SO_ROOT
def test_identidade_e_a_do_superbloco():
    caminho = shutil.which("sudo") or shutil.which("passwd")
    dispositivo, inode, _geracao, st = identidade(caminho)
    assert inode == st.st_ino == os.stat(caminho).st_ino
    with open("/proc/self/mountinfo") as f:
        montados = set(linha.split()[2] for linha in f)
    assert "%d:%d" % (dispositivo >> 20, dispositivo & 0xfffff) in montados
    assert identidade("/proc/1/exe", "/proc/1/mountinfo") is not None and identidade("/nao/existe") is None
    assert (dispositivo, inode) in set(p[:2] for p in V.programas_setuid())
