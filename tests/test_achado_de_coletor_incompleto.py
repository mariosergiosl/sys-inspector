# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_achado_de_coletor_incompleto.py
# DESCRIPTION: [F-569] A finding whose collector did not finish in one of two captures is
#              neither gone nor new: the timeline and the comparison say it was not checked,
#              with the reason, in both languages.
#
#              Until 2026-12-29 a cron finding was reported as gone when the newer capture
#              could not list the cron folder, and the next complete one showed it as new.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import re

import pytest

from src.collectors import persistence as P
from src.core import i18n
from src.core.events import SerieDeCapturas
from src.core.findings import SEV_HIGH, SRC_PERSISTENCE, Finding, desfecho_da_leitura, do_coletor
from src.core.snapshot_diff import _COLETOR_DA_TECNICA, achados_pendentes, diff_snapshots
from tests.test_tela_de_comparacao_clicavel import _proc, _secao, _tela

CRON = "persistence: cron"
LIDO = {"coletor": CRON, "situacao": "concluido"}
INCOMPLETO = dict({"coletor": CRON}, **desfecho_da_leitura(["/etc/cron.d"]))
FALHOU = {"coletor": CRON, "situacao": "falhou", "motivo": "disk error"}
OUTRO = {"coletor": "persistence: systemd", "situacao": "concluido"}


def _achado(coletor=CRON, technique="T1053.003", titulo="Tarefa em /tmp", source=SRC_PERSISTENCE):
    achado = Finding(titulo, SEV_HIGH, source, target="/etc/cron.d/x", technique=technique)
    return (do_coletor([achado], coletor)[0] if coletor else achado).to_dict()


def _captura(quando, achados, *desfecho):
    return {"timestamp": quando, "processes": {"60": _proc(60, "x")}, "findings": achados,
            "collector_outcome": list(desfecho)}


@pytest.mark.parametrize("declarado", [CRON, None])
@pytest.mark.parametrize("estado", [INCOMPLETO, FALHOU])
def test_achado_nao_e_dado_como_sumido_nem_como_novo(estado, declarado):
    achado = _achado(declarado)
    com, sem = _captura(1, [achado], LIDO, OUTRO), _captura(2, [], estado, OUTRO)
    ida, volta = diff_snapshots(com, sem), diff_snapshots(sem, com)
    for r, em in ((ida, "depois"), (volta, "antes")):
        assert r["findings"]["gone"] == r["findings"]["new"] == []
        assert r["summary"]["findings_unchecked"] == 1
        assert r["findings"]["unchecked"][0]["nao_conferido"] == dict(estado, em=em)


def test_coletor_que_terminou_continua_dizendo_que_sumiu_e_que_e_novo():
    """The open collector says nothing about the finding of another one."""
    unidade = _achado("persistence: systemd", "T1543.002", "Unidade em /tmp")
    com, sem = _captura(1, [unidade], LIDO, OUTRO), _captura(2, [], INCOMPLETO, OUTRO)
    assert len(diff_snapshots(com, sem)["findings"]["gone"]) == 1
    assert len(diff_snapshots(sem, com)["findings"]["new"]) == 1
    sem_desfecho = {"processes": {}, "findings": []}
    assert len(diff_snapshots(com, sem_desfecho)["findings"]["gone"]) == 1


@pytest.mark.parametrize("coletor,source,desfecho", [
    ("deteccao setid v1.0", "integrity", {"coletor": "deteccao setid v1.1", "situacao": "falhou"}),
    ("deteccao setid v1.0", "integrity", {"coletor": "detection modules", "situacao": "falhou"}),
    ("deteccao credenciais v1.0", "ebpf", {"coletor": "eBPF probes", "situacao": "falhou"}),
    ("OpenSCAP", "scap", {"coletor": "rootkit", "situacao": "concluido"}),
    (None, "heuristic", {"coletor": "rootkit", "situacao": "falhou"}),
    (None, "persistence", {"coletor": "persistence", "situacao": "falhou"})])
def test_os_outros_coletores(coletor, source, desfecho):
    achado = _achado(coletor, "", source=source)
    r = diff_snapshots(_captura(1, [achado]), _captura(2, [], desfecho))
    assert r["findings"]["gone"] == [] and len(r["findings"]["unchecked"]) == 1


@pytest.mark.parametrize("continua", [True, False])
def test_serie_retoma_o_achado_na_captura_completa(continua):
    """Said once as not checked; then nothing if it is still there, or gone if it is not."""
    serie, achado = SerieDeCapturas(), _achado()
    ditos = []
    for n, (achados, estado) in enumerate([([achado], LIDO), ([], INCOMPLETO), ([], FALHOU),
                                           ([achado] if continua else [], LIDO), ([], LIDO)], 1):
        ditos.append([e["detail"]["o_que"] for e in serie.eventos("u", n, _captura(n, achados, estado))])
    sumiu = ["achado deixou de aparecer"]
    assert ditos == [[], ["achado nao conferido"], [], [] if continua else sumiu, sumiu if continua else []]


def test_captura_completa_nao_da_o_achado_pendente_como_novo():
    achado = _achado()
    falha = _captura(2, [], INCOMPLETO)
    falha["achados_pendentes"] = achados_pendentes(_captura(1, [achado], LIDO), falha)
    r = diff_snapshots(falha, _captura(3, [achado], LIDO))["findings"]
    assert r == {"new": [], "gone": [], "unchecked": []}


def test_telas_nos_dois_idiomas():
    from src.controllers import server_controller as srv
    com, sem = _captura(1, [_achado()], LIDO), _captura(2, [], INCOMPLETO)
    serie = SerieDeCapturas()
    serie.eventos("u", 1, com)
    detalhe = serie.eventos("u", 2, sem)[0]["detail"]
    for idioma, titulo, motivo, linha in (
            ("pt-BR", u"Achados que n\xe3o puderam ser conferidos", u"incompleto (pasta(s) n\xe3o lida(s): /etc/cron.d)",
             u"achado n\xe3o conferido"),
            ("en", "Findings that could not be checked", "incomplete (folder(s) not read: /etc/cron.d)",
             "finding not checked")):
        i18n.definir(idioma)
        try:
            ida, volta = _tela(com, sem), _tela(sem, com)
            evento = srv._linha_de_inferencia(detalhe)
        finally:
            i18n.definir("pt-BR")
        assert linha in evento and motivo in evento
        for tela, tem, falta in ((ida, 10, 20), (volta, 20, 10)):
            parte = _secao(tela, "achados-nao-conferidos")
            assert titulo in tela and motivo in parte and "#%d: persistence: cron" % falta in parte
            assert "/agent/96eb45ff-2020-42de-9149-86294956e818?capture=%d" % tem in parte
    assert "achados-nao-conferidos" not in _tela(com, com)


def test_cada_coletor_poe_o_nome_no_achado_e_tem_a_sua_tecnica(monkeypatch):
    """The names used for captures of older agents are the ones of the collectors, and none is missing."""
    nomes = re.findall(r'^        \("([^"]+)", _collect_', open(P.__file__, encoding="utf-8").read(), re.M)
    assert sorted(_COLETOR_DA_TECNICA.values()) == sorted(nomes)
    monkeypatch.setattr(P, "_collect_cron", lambda: [Finding("t", SEV_HIGH, SRC_PERSISTENCE)])
    desfecho = []
    achados = [a.to_dict() for a in P.collect_persistence(desfecho) if a.title == "t"]
    assert [a["coletor"] for a in achados] == [CRON] and CRON in [d["coletor"] for d in desfecho]
