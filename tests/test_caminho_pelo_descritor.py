# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_caminho_pelo_descritor.py
# DESCRIPTION: [F-402] futimens and ftruncate act through a descriptor; the probes
#              now read the path from it (CO-RE crosses mount points, BCC stops at
#              the root of the mounted file system and marks it), and the agent
#              shows the path instead of "descritor N".
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes
import io
import os
import re

import pytest

from src.core import eventfmt as F

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _segmentos(*nomes):
    """Name first, each parent after it, 32 bytes each (as the probe writes)."""
    return b"".join(n.encode().ljust(32, b"\0") for n in nomes).ljust(256, b"\0")


def test_segmentos_viram_caminho_absoluto():
    assert F.caminho_do_descritor(_segmentos("auth.log", "log", "var"), 2) == "/var/log/auth.log"


def test_segmento_vazio_e_ponto_de_montagem_atravessado():
    bruto = _segmentos("b.txt", "sub", "", "si-f402-mnt", "tmp")
    assert F.caminho_do_descritor(bruto, 2) == "/tmp/si-f402-mnt/sub/b.txt"


def test_caminho_cortado_comeca_com_reticencias():
    assert F.caminho_do_descritor(_segmentos("c.txt", "seis"), 6) == ".../seis/c.txt"


def test_sem_segmento_devolve_vazio():
    assert F.caminho_do_descritor(b"\0" * 256, 2) == ""


class _Evento(ctypes.Structure):
    _fields_ = [("filename", ctypes.c_char * 256), ("prio", ctypes.c_int),
                ("valor", ctypes.c_uint64), ("proto", ctypes.c_uint32)]


def _ev(bruto, prio=3, valor=0, proto=2):
    ev = _Evento(prio=prio, valor=valor, proto=proto)
    ctypes.memmove(ctypes.addressof(ev), bruto, len(bruto))
    return ev


def test_motor_mostra_o_caminho_no_touch_e_no_truncate():
    E = pytest.importorskip("src.core.engine", reason="engine importa bcc")
    motor = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    bruto = _segmentos("auth.log", "log", "var")
    assert motor._texto_do_evento(_ev(bruto), "H", "auth.log") == "/var/log/auth.log"
    assert motor._texto_do_evento(_ev(bruto), "J", "auth.log") == "/var/log/auth.log (zerado)"
    # probe of an older object, without the mark: the descriptor as before
    assert motor._texto_do_evento(_ev(b"\0" * 256, proto=0), "J", "") == "descritor 3 (zerado)"
    # mark without segment (file closed in between): the descriptor
    assert motor._texto_do_evento(_ev(b"\0" * 256), "H", "") == "descritor 3"


def _fonte(*partes):
    return io.open(os.path.join(RAIZ, *partes), encoding="utf-8").read()


def _corpo(fonte, inicio):
    i = fonte.index(inicio)
    return fonte[i:fonte.index("\n}\n", i)]


def test_as_duas_sondas_leem_o_caminho_do_descritor():
    core = _fonte("src", "probes", "core", "base_trace.bpf.c")
    assert "read_fd_path(dfd, data)" in _corpo(core, "static __always_inline int si_data_alterada")
    for nome in ("utimensat", "futimesat"):     # [F-816] the calls of the same effect share the body
        assert "return si_data_alterada(" in _corpo(core, "int BPF_KPROBE_SYSCALL(si_sys_%s" % nome), nome
    assert "read_fd_path((int)fd, data)" in _corpo(core, "int BPF_KPROBE_SYSCALL(si_sys_ftruncate")
    assert "mnt_mountpoint" in _corpo(core, "static __noinline void read_fd_path")
    bcc = _fonte("src", "probes", "base_trace.c")
    assert "si_caminho_do_fd(dfd, data)" in _corpo(bcc, "int si_c_utimensat")
    assert "si_caminho_do_fd((int)fd, data)" in _corpo(bcc, "int si_c_ftruncate")


def test_constantes_iguais_nas_sondas_e_no_agente():
    comum = _fonte("src", "probes", "core", "common.h")
    bcc = _fonte("src", "probes", "base_trace.c")
    for fonte in (comum, bcc):
        valores = dict(re.findall(r"#define (SI_FD_\w+) (\d+)", fonte))
        assert valores == {"SI_FD_SEGS": str(F.SEGMENTOS_DO_DESCRITOR), "SI_FD_SEG_LEN": str(F.TAMANHO_DO_SEGMENTO),
                           "SI_FD_PATH": str(F.MARCA_CAMINHO_DO_FD), "SI_FD_PATH_CUT": str(F.MARCA_CAMINHO_CORTADO),
                           "SI_FD_PATH_HOST": str(F.MARCA_CAMINHO_DO_HOST)}


def test_dentry_ou_montagem_nula_encerra_a_leitura():
    """[AUD-265] Neither pointer is followed when null."""
    with io.open(os.path.join(RAIZ, "src/probes/core/base_trace.bpf.c"), encoding="utf-8") as fh:
        corpo = _corpo(fh.read(), "static __noinline void read_fd_path")
    assert corpo.index("if (!de || !vfs)") < corpo.index("container_of(vfs")
