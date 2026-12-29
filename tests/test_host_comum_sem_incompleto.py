# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_host_comum_sem_incompleto.py
# DESCRIPTION: [F-571] On a clean and common host every collector ends as complete. The host has
#              more of everything than the largest values measured on 2026-12-29 on nine
#              machines (54 programs, 36 accounts, udev rules of 258 KB, 4 networks).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import sys

import pytest

from src import detections
from src.collectors import conexoes_abertas, estado_do_host, hidden, host_posture
from src.collectors import persistence as P
from src.core.findings import desfecho_da_leitura
from tests.test_deteccoes_sem_corte_calado import PACKET, TCP, _No, _Yara, _proc
from tests.test_persistencia_arquivo_inteiro import host  # noqa: F401 (fixture)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="links and folders of /proc")

PROCESSOS = 400


@pytest.fixture
def comum(host, tmp_path, monkeypatch):  # noqa: F811
    host("/etc/passwd", "root:x:0:0::/root:/bin/sh\n" + "".join(
        "u%d:x:%d:100::/home/u%d:/bin/sh\n" % (n, 1000 + n, n) for n in range(100)))
    host("/etc/shadow", "root:!:1::::::\n")
    host("/etc/profile", "# x\n" * 6000)
    host("/etc/cron.daily/grande", "# x\n" * 10000)
    host("/etc/udev/rules.d/grande.rules", "# x\n" * 150000)
    host("/etc/sudoers", "# x\n" * 10000)
    for n in range(100):
        host("/home/u%d/.ssh/authorized_keys" % n, "ssh-ed25519 AAAA%d dono\n" % n)
        host("/home/u%d/.bashrc" % n, "# x\n" * 5000)
        host("/usr/bin/p%03d" % n, "p%03d" % n * 2000)
        host("/opt/s/p%03d" % n, "s%03d" % n * 2000)
    host("/opt/regras/x.yar", "")
    nos, arvore = {}, {}
    for pid in range(1, PROCESSOS + 1):
        rede = pid % 10
        _proc(tmp_path, pid, usuario="user:[%d]" % (1 if pid < 380 else 2), rede="net:[%d]" % rede,
              sockets=("888",), sobra=20, tabelas={"tcp": TCP, "packet": PACKET.splitlines(True)[0]})
        nos[str(pid)] = {"pid": pid, "uid": 0 if pid < 200 else 1000, "exe_path": "/opt/s/p%03d" % (pid % 100),
                         "cmd": "/opt/s/p%03d" % (pid % 100), "rss": 60 << 20, "anomaly_score": 1, "ppid": 1}
        arvore[pid] = _No(uid=nos[str(pid)]["uid"])
    (tmp_path / "estado").mkdir()
    monkeypatch.setitem(sys.modules, "yara", _Yara)
    return tmp_path, nos, arvore


def test_todos_os_coletores_terminam_concluido(comum):
    raiz, nos, arvore = comum
    desfecho = []
    P.collect_persistence(desfecho)
    for _captura in range(2):
        detections.executar(detections.Contexto(
            processos=nos, raiz=str(raiz), estado_dir=str(raiz / "estado"),
            config={"forensics": {"yara": {"enabled": True, "rules_dir": str(raiz / "opt/regras")}}},
            janela={"discos": [{}], "inspecao": {}}), desfecho)
    limites, cortados = [], []
    estado_do_host.coletar_estado(str(raiz), limites, cortados)
    desfecho.append(dict({"coletor": "host state"}, **desfecho_da_leitura([], limites, cortados)))
    limites = []
    conexoes_abertas.preencher(arvore, str(raiz / "proc"), limites)
    desfecho.append(dict({"coletor": "open connections"}, **desfecho_da_leitura([], limites)))
    nao_lidas, limites = [], []
    host_posture.collect_accounts(nao_lidas, limites, str(raiz))
    desfecho.append(dict({"coletor": "accounts"}, **desfecho_da_leitura(nao_lidas, limites)))
    ruins = [(d["coletor"], d["situacao"], d.get("motivo")) for d in desfecho if d["situacao"] != "concluido"]
    # The two modules that need the measures of the disks have none here.
    assert [r for r in ruins if r[1] != "nao executado"] == []
    assert not [r for r in ruins if "yara" in r[0] or "setid" in r[0] or "contas" in r[0]]


def test_processos_ocultos_do_proprio_host_sem_falha():
    falhas = []
    hidden.collect_hidden(falhas)
    assert falhas == []
