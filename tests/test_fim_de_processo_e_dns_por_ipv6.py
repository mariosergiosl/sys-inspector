# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_fim_de_processo_e_dns_por_ipv6.py
# DESCRIPTION: Two probe defects of the review of 2026-12-29, measured in the kernel by the CO-RE and by the BCC
# engine: a live process whose secondary thread ended was reported as ended, and a DNS query sent to an IPv6 server
# was not recorded. Also checks, in the source, that both engines have the same rule.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import io
import os
import re
import subprocess
import sys
import time

import pytest

from src.core.eventfmt import nome_dns
from src.probes import backend, backend_core

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# A live process: a secondary thread ends and the main one goes on.
VIVO = ("import threading,time\nt=threading.Thread(target=lambda: None);t.start();t.join()\n"
        "print('pronto',flush=True);time.sleep(30)\n")
# The main thread ends first, through pthread_exit; the other goes on for one second.
LIDER_SAI = ("import ctypes,threading,time,os\n"
             "def f():\n    time.sleep(1)\n    %s\n"
             "threading.Thread(target=f).start()\nprint('pronto',flush=True)\n"
             "ctypes.CDLL(None).pthread_exit(None)\n")
# Three secondary threads alive when the process asks to end with code 7.
GRUPO = ("import threading,time,os\n"
         "for _ in range(3): threading.Thread(target=time.sleep,args=(30,),daemon=True).start()\n"
         "print('pronto',flush=True);time.sleep(0.3);os._exit(7)\n")
DNS = r"""
import socket, struct
def q(n): return struct.pack('>HHHHHH',7,256,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in n.split('.'))+b'\0\0\1\0\1'
def s(f): return socket.socket(f,socket.SOCK_DGRAM)
s(socket.AF_INET).sendto(q('quatro.exemplo.test'),('127.0.0.1',53))
s(socket.AF_INET6).sendto(q('seis.exemplo.test'),('::1',53))
c=s(socket.AF_INET6);c.connect(('::1',53));c.send(q('seisligado.exemplo.test'))
s(socket.AF_INET6).sendto(q('mapeado.exemplo.test'),('::ffff:127.0.0.1',53))
c=s(socket.AF_INET6);c.connect(('::ffff:127.0.0.1',53));c.send(q('mapeadoligado.exemplo.test'))
s(socket.AF_INET6).sendto(q('outraporta.exemplo.test'),('::1',5353))
"""
# In a network namespace of its own, so a host with IPv6 turned off is measured and not changed.
REDE = ("for i in all lo; do echo 0 > /proc/sys/net/ipv6/conf/$i/disable_ipv6; done; ip link set lo up; "
        "exec \"$0\" -c \"$1\"")


def _fonte(nome):
    return io.open(os.path.join(RAIZ, "src", "probes", *nome.split("/")), encoding="utf-8").read()


def test_os_dois_motores_tem_as_duas_regras():
    for fonte in ("base_trace.c", "core/base_trace.bpf.c"):
        texto = _fonte(fonte)
        assert "si_kp_udpv6_sendmsg" in texto and "live.counter" in texto, fonte
        assert re.search(r"SIGNAL_GROUP_EXIT\)", texto) and "group_leader" in texto, fonte
    assert "udpv6_sendmsg" in [f[0] for f in backend.FUNCOES_OPCIONAIS]
    assert ("si_kp_udpv6_sendmsg", "udpv6_sendmsg") in [
        (p[0], p[1]) for lista in vars(backend_core).values() if isinstance(lista, tuple)
        for p in lista if isinstance(p, tuple) and len(p) == 4]


def _motor(nome):
    if nome == "core":
        pode, motivo = backend_core.disponivel()
        if not pode:
            pytest.skip("CO-RE: " + motivo)
        return backend_core.BackendCore(log=lambda *_a: None)
    pytest.importorskip("bcc")
    return backend.BackendBcc(log=lambda *_a: None)


def _inicia(codigo):
    p = subprocess.Popen([sys.executable, "-c", codigo], stdout=subprocess.PIPE)
    assert p.stdout.readline().strip() == b"pronto"
    return p


@pytest.fixture(scope="module", params=["core", "bcc"])
def medido(request):
    """One load of each engine: what it recorded of the four processes and of the queries."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        pytest.skip("loading probes needs root")
    fins, nomes, abertos, m = collections.defaultdict(list), [], [], {}
    b = _motor(request.param)
    b.carregar()
    try:
        b.abrir_canais({
            "events": lambda e: fins[e.pid].append(int(e.exit_code)) if e.type_id == b"X" else None,
            "args_events": lambda e: None, "tls_events": lambda e: None,
            "dns_events": lambda e: nomes.append(nome_dns(e.payload, e.payload_len))}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)

        def _espera(quando, limite=10):
            fim = time.time() + limite
            while time.time() < fim and not quando():
                b.sondar(100)

        def _por(segundos):
            fim = time.time() + segundos
            _espera(lambda: time.time() > fim)

        vivo = _inicia(VIVO)
        lider, lider_codigo = _inicia(LIDER_SAI % "pass"), _inicia(LIDER_SAI % "os._exit(5)")
        grupo = _inicia(GRUPO)
        abertos += [vivo, lider, lider_codigo, grupo]
        _por(0.5)
        m["lider_ainda_vivo"] = list(fins[lider.pid])
        _espera(lambda: all(p.poll() is not None for p in (lider, lider_codigo, grupo)))
        _por(0.5)
        m["vivo"] = (vivo.poll(), list(fins[vivo.pid]))
        m["fins"] = [(p.poll(), set(fins[p.pid])) for p in (lider, lider_codigo, grupo)]
        vivo.kill()
        vivo.wait()
        _espera(lambda: 9 in fins[vivo.pid], 5)
        m["morto"] = fins[vivo.pid][len(m["vivo"][1]):]
        if os.path.exists("/proc/net/if_inet6"):
            subprocess.check_call(["unshare", "-n", "sh", "-c", REDE, sys.executable, DNS])
            _por(1.5)
            m["nomes"] = sorted(n[:-len(".exemplo.test")] for n in nomes if n and n.endswith(".exemplo.test"))
    finally:
        for p in abertos:
            if p.poll() is None:
                p.kill()
                p.wait()
        b.descarregar()
    return m


def test_fim_do_processo_so_no_ultimo_do_grupo(medido):
    """FAILS on 4a01a49: the live process, and the one whose main thread ended first, were given as ended."""
    assert medido["vivo"] == (None, [])
    assert medido["lider_ainda_vivo"] == []
    # The code wait() returns, whoever was the last thread.
    assert medido["fins"] == [(0, {0}), (5, {5 << 8}), (7, {7 << 8})]
    assert medido["morto"] and set(medido["morto"]) == {9}, "the end by signal is still recorded"


def test_consulta_dns_a_servidor_ipv6(medido):
    """FAILS on 4a01a49: 'seis' and 'seisligado' did not come."""
    if "nomes" not in medido:
        pytest.skip("kernel without IPv6")
    # Each name once: the mapped addresses go through both kernel functions.
    assert medido["nomes"] == ["mapeado", "mapeadoligado", "quatro", "seis", "seisligado"]
