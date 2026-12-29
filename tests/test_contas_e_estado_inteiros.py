# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_contas_e_estado_inteiros.py
# DESCRIPTION: [F-571] Accounts, SSH keys and the host state are read whole, and the tasks of
#              at take part in the comparison with the reference. What a ceiling, or an
#              older agent, did not read is not a difference.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import copy
import os

import pytest

from src.collectors import estado_do_host as E
from src.core.findings import desfecho_da_leitura
from src.core.referencia import comparar
from src.detections import Contexto, contas_e_chaves as C, executar


@pytest.fixture
def raiz(tmp_path):
    (tmp_path / "estado").mkdir()
    (tmp_path / "etc").mkdir()
    return tmp_path


def _passwd(raiz, quantas, extra=""):
    (raiz / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n" + "".join(
        "u%d:x:%d:100::/home/u%d:/bin/sh\n" % (n, 1000 + n, n) for n in range(quantas)) + extra)


def _chaves(raiz, conta, quantas):
    pasta = raiz / "home" / conta / ".ssh"
    pasta.mkdir(parents=True, exist_ok=True)
    (pasta / "authorized_keys").write_text("".join("ssh-ed25519 AAAA%06d %s\n" % (n, "x" * 80)
                                                   for n in range(quantas)))


def _detecta(raiz):
    contexto = Contexto(processos={"1": {}}, estado_dir=str(raiz / "estado"), raiz=str(raiz))
    desfecho = []
    achados, _i = executar(contexto, desfecho, modulos=[("contas_e_chaves", C, [])])
    return [a.title for a in achados], desfecho[0]


def test_conta_depois_das_2000_primeiras(raiz):
    _passwd(raiz, 2500)
    assert _detecta(raiz)[1]["situacao"] == "concluido"
    _passwd(raiz, 2500, "zoe:x:0:0::/home/zoe:/bin/sh\n")
    titulos, desfecho = _detecta(raiz)
    assert titulos == ["Account created since the previous capture: zoe"] and desfecho["situacao"] == "concluido"


def test_chave_depois_de_1_mb_do_arquivo(raiz):
    _passwd(raiz, 1)
    _chaves(raiz, "u0", 12000)
    _detecta(raiz)
    _chaves(raiz, "u0", 12001)
    titulos, desfecho = _detecta(raiz)
    assert titulos == ["SSH key added to /home/u0/.ssh/authorized_keys"] and desfecho["situacao"] == "concluido"


def test_estado_do_agente_anterior_com_2000_contas_nao_gera_conta_nova(raiz):
    """The first capture after the update does not report as created what the old one did not read."""
    _passwd(raiz, 2500)
    for conta in ("u10", "u2400"):
        _chaves(raiz, conta, 1)
    _detecta(raiz)
    antigo = C.ler_estado(Contexto(estado_dir=str(raiz / "estado"), raiz=str(raiz)), "contas_e_chaves", {})
    antigo = {"contas": dict(list(sorted(antigo["contas"].items(), key=lambda c: c[1]["uid"]))[:2000]),
              "chaves": {"u10": antigo["chaves"]["u10"]}}
    C.gravar_estado(Contexto(estado_dir=str(raiz / "estado"), raiz=str(raiz)), "contas_e_chaves", antigo)
    _chaves(raiz, "u10", 2)
    titulos, desfecho = _detecta(raiz)
    assert titulos == ["SSH key added to /home/u10/.ssh/authorized_keys"]
    assert desfecho["situacao"] == "incompleto" and "captura anterior" in desfecho["motivo"]
    titulos, desfecho = _detecta(raiz)
    assert titulos == [] and desfecho["situacao"] == "concluido"


def test_arquivo_de_chaves_acima_do_teto_so_deixa_ele_mesmo_sem_conferir(raiz, monkeypatch):
    monkeypatch.setattr(C, "MAX_CHAVES", 2000)
    _passwd(raiz, 2)
    _chaves(raiz, "u0", 100)
    _chaves(raiz, "u1", 1)
    _detecta(raiz)
    _chaves(raiz, "u0", 2)
    _chaves(raiz, "u1", 2)
    assert _detecta(raiz)[0] == ["SSH key added to /home/u1/.ssh/authorized_keys"]
    _chaves(raiz, "u0", 100)
    assert _detecta(raiz)[1]["nao_lidas"] == ["/home/u0/.ssh/authorized_keys"]


# ------------------------------------------------------------------------------
# HOST STATE
# ------------------------------------------------------------------------------
def _estado(raiz):
    limites, cortados = [], []
    bloco = E.coletar_estado(str(raiz), limites=limites, cortados=cortados)
    return bloco, desfecho_da_leitura([], limites, cortados)


def _tarefa(raiz, caminho, texto):
    arquivo = raiz / caminho
    arquivo.parent.mkdir(parents=True, exist_ok=True)
    arquivo.write_text(texto)


def test_conta_2500_e_tarefa_grande_no_estado(raiz):
    _passwd(raiz, 2500)
    _tarefa(raiz, "etc/cron.d/grande", "#" * (2 * 1024 * 1024))
    bloco, desfecho = _estado(raiz)
    assert len(bloco["contas"]) == 2501 and bloco["tarefas"][0]["sha256"] and desfecho == {"situacao": "concluido"}


def test_corte_guarda_o_root_e_nao_inventa_diferenca(raiz, monkeypatch):
    monkeypatch.setattr(E, "MAX_ITENS", 20)
    _passwd(raiz, 30, "toor:x:0:0::/root:/bin/sh\n")
    bloco, desfecho = _estado(raiz)
    assert [c["nome"] for c in bloco["contas"][:2]] == ["root", "toor"] and len(bloco["contas"]) == 20
    assert desfecho["situacao"] == "incompleto" and "contas" in desfecho["motivo"] and "nao_lidas" not in desfecho
    monkeypatch.setattr(E, "MAX_ITENS", 100)
    inteiro, _d = _estado(raiz)
    r = comparar({"estado_do_host": bloco}, {"estado_do_host": inteiro})
    assert r["contas"] == {"situacao": "nao_coletado", "contagem": 0, "falta_na": "referencia"}
    outra = copy.deepcopy(bloco)
    outra["contas"][0]["shell"] = "/bin/mau"
    r = comparar({"estado_do_host": bloco}, {"estado_do_host": outra})
    assert [a["item"] for a in r["contas"]["alterados"]] == ["root"]


@pytest.mark.skipif(os.name == "nt", reason="uid of files")
def test_tarefas_do_root_antes_das_dos_usuarios(raiz, monkeypatch):
    dono = os.stat
    monkeypatch.setattr(E.os, "stat", lambda c, **k: os.stat_result(
        (dono(c)[0], 0, 0, 1, 1000 if "/at/" in str(c) else 0) + tuple(dono(c)[5:10])))
    for n in range(5):
        _tarefa(raiz, "var/spool/at/a%d" % n, "x")
    _tarefa(raiz, "var/spool/cron/atjobs/a9", "y")
    assert E.tarefas(str(raiz))[0]["arquivo"] == "/var/spool/cron/atjobs/a9"


@pytest.mark.parametrize("pasta", ["var/spool/atjobs", "var/spool/cron/atjobs"])
def test_tarefa_do_at_entra_na_comparacao(raiz, pasta):
    _passwd(raiz, 1)
    antes, _d = _estado(raiz)
    _tarefa(raiz, pasta + "/a0000101", "#!/bin/sh\n/tmp/x\n")
    depois, _d = _estado(raiz)
    r = comparar({"estado_do_host": antes}, {"estado_do_host": depois})
    assert r["tarefas"]["acrescentados"] == ["/%s/a0000101" % pasta]


def test_referencia_antiga_sem_as_pastas_do_at_nao_gera_tarefa_nova(raiz):
    _passwd(raiz, 1)
    _tarefa(raiz, "etc/crontab", "x")
    antiga, _d = _estado(raiz)
    del antiga["fontes_de_tarefa"]
    _tarefa(raiz, "var/spool/atjobs/a0000101", "x")
    _tarefa(raiz, "var/spool/cron/atjobs/a0000101", "x")
    nova, _d = _estado(raiz)
    assert comparar({"estado_do_host": antiga}, {"estado_do_host": nova})["tarefas"]["situacao"] == "igual"
    assert comparar({"estado_do_host": nova}, {"estado_do_host": antiga})["tarefas"]["situacao"] == "igual"
    _tarefa(raiz, "etc/cron.d/nova", "x")
    nova, _d = _estado(raiz)
    r = comparar({"estado_do_host": antiga}, {"estado_do_host": nova})
    assert r["tarefas"]["acrescentados"] == ["/etc/cron.d/nova"]


def test_referencia_antiga_cortada_e_tarefa_sem_resumo_nao_sao_diferenca():
    contas = [{"nome": "u%d" % n, "uid": n, "shell": "/bin/sh"} for n in range(2500)]
    antiga = {"contas": contas[:2000], "servicos_habilitados": [], "tarefas": [{"arquivo": "/etc/crontab",
                                                                                "sha256": None}]}
    nova = {"contas": contas, "servicos_habilitados": [], "fontes_de_tarefa": [],
            "tarefas": [{"arquivo": "/etc/crontab", "sha256": "aa"}]}
    r = comparar({"estado_do_host": antiga}, {"estado_do_host": nova})
    assert r["contas"]["situacao"] == "nao_coletado" and r["tarefas"]["situacao"] == "igual"


def test_tarefa_acima_do_teto_so_deixa_ela_mesma_sem_conferir(raiz, monkeypatch):
    monkeypatch.setattr(E, "MAX_ARQUIVO", 1000)
    _tarefa(raiz, "var/spool/cron/tabs/ana", "#" * 5000)
    _tarefa(raiz, "etc/crontab", "x")
    bloco, desfecho = _estado(raiz)
    assert desfecho["nao_lidas"] == ["/var/spool/cron/tabs/ana"]
    assert dict((t["arquivo"], bool(t["sha256"])) for t in bloco["tarefas"]) == {
        "/etc/crontab": True, "/var/spool/cron/tabs/ana": False}
