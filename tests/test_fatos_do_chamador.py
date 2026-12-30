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
import time

import pytest

from src.core import vigilancia as V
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
def test_o_kernel_diz_quem_chamou(tmp_path, nome):
    """FAILS on 6a05f87: the events carried nothing of the caller besides its name and uid."""
    os.chmod(str(tmp_path), 0o755)
    for pai in tmp_path.parents:
        if str(pai).startswith("/tmp/") or "pytest" in str(pai):
            os.chmod(str(pai), 0o755)
    plantado = str(tmp_path / "sudo")
    shutil.copy(shutil.which("true"), plantado)
    os.chmod(plantado, 0o4755)
    if os.statvfs(plantado).f_flag & os.ST_NOSUID:
        pytest.skip("temporary folder without setuid")
    vistos = collections.defaultdict(list)
    b = _motor(nome)
    b.carregar()
    try:
        b.abrir_canais({"events": lambda e: vistos[e.pid].append(
            dict((c, getattr(e, c)) for c in ("type_id", "marcas", "exe_ino", "uid", "new_uid", "new_euid",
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
    assert troca["exe_ino"] == os.stat(plantado).st_ino
    registro = V.registro_do_evento("S", setuid.pid, 1, COMUM, "sudo", uid_novo=COMUM, euid_novo=0,
                                    marcas=troca["marcas"], exe_ino=troca["exe_ino"])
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
