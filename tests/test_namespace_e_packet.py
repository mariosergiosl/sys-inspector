# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_namespace_e_packet.py
# DESCRIPTION: [C-205] Process in its own user namespace holding an AF_PACKET
#              socket, read from /proc at capture time; the host namespace and a
#              process without the socket stay out.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src.detections import Contexto
from src.detections import namespace_e_packet as M

pytestmark = pytest.mark.skipif(os.name == "nt", reason="symbolic links of a fake /proc")

CAB = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n"


def _proc(raiz, pid, user, net, sockets=(), packet=()):
    base = os.path.join(str(raiz), "proc", str(pid))
    os.makedirs(os.path.join(base, "ns"))
    os.makedirs(os.path.join(base, "fd"))
    os.makedirs(os.path.join(base, "net"))
    os.symlink("user:[%s]" % user, os.path.join(base, "ns", "user"))
    os.symlink("net:[%s]" % net, os.path.join(base, "ns", "net"))
    for n, inode in enumerate(sockets):
        os.symlink("socket:[%s]" % inode, os.path.join(base, "fd", str(n + 3)))
    os.symlink("/dev/null", os.path.join(base, "fd", "0"))
    with open(os.path.join(base, "net", "packet"), "w") as arq:
        arq.write(CAB + "".join("0000000000000000 2      3    0000   0     0 0      0      %s\n" % i for i in packet))


@pytest.fixture
def raiz(tmp_path):
    _proc(tmp_path, 1, 100, 200)
    _proc(tmp_path, 50, 100, 200, sockets=["900"], packet=["900"])               # dhclient on the host
    _proc(tmp_path, 60, 101, 201, sockets=["33456122", "777"], packet=["33456122"])  # unshare -Urn
    _proc(tmp_path, 70, 102, 202, sockets=["555"])                               # namespace, no packet
    return str(tmp_path)


def _nos():
    return {"50": {"pid": 50, "uid": 0, "exe_path": "/sbin/dhclient"},
            "60": {"pid": 60, "uid": 1001, "exe_path": "/usr/bin/python3.6", "ns_changes": 1},
            "70": {"pid": 70, "uid": 1001, "exe_path": "/usr/libexec/upowerd"}}


def test_achado_alto_com_t1068(raiz):
    achados = M.detectar(Contexto(processos=_nos(), raiz=raiz))
    assert [a.target for a in achados] == ["pid 60"]
    a = achados[0]
    assert a.severity == "High" and a.technique == "T1068"
    assert a.evidence["sockets"] == ["33456122"] and a.evidence["ns_user"] == "user:[101]"


def test_root_do_host_sem_troca_vista_e_medio(raiz):
    nos = _nos()
    nos["60"].update(uid=0, ns_changes=0)
    a = M.detectar(Contexto(processos=nos, raiz=raiz))[0]
    assert a.severity == "Medium" and a.technique == ""


def test_processo_encerrado_ou_sem_proc_fica_de_fora(raiz):
    nos = _nos()
    nos["60"]["exited"] = True
    nos["99"] = {"pid": 99, "uid": 1001}
    assert M.detectar(Contexto(processos=nos, raiz=raiz)) == []


def test_sem_pid_1_nao_conclui(tmp_path):
    assert M.detectar(Contexto(processos=_nos(), raiz=str(tmp_path))) == []
