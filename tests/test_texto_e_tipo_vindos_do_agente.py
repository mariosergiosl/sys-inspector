# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_texto_e_tipo_vindos_do_agente.py
# DESCRIPTION: Text and types of the capture (F-708, F-745 to F-749, F-764, F-773, F-790, F-791). A compromised host delivers a capture in which every text
#              carries quotes and markup, or in which any field has another type or is
#              missing: each screen opens, and none of the text becomes part of the page.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import copy
import json
import logging
import random
import threading
import time
from html.parser import HTMLParser
from http.server import HTTPServer

import pytest

from src.core import forma_da_captura as FC
from tests.test_i18n_en_sem_vazamento import UUID, _get_en
from tests.test_telas_em_ingles_com_dados import _CtlComDados

AGORA = time.time()
HOSTIL = "x'\"></script></title></textarea><b data-prova=1>&lt;i data-prova=1&gt;"
OUTROS = (None, 7, -1, 10 ** 400, 1e308, True, "x", "", [], {}, [None], [[]], {"a": 1}, [7], ["x"], {"x": {"y": []}})


class _Marcas(HTMLParser):
    """Tags of the page that came from the text of the agent."""

    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.achadas = []

    def handle_starttag(self, tag, attrs):
        if any("data-prova" in nome for nome, _v in attrs):
            self.achadas.append((self.getpos(), self.get_starttag_text()[:200]))


def marcas(pagina):
    leitor = _Marcas()
    leitor.feed(pagina)
    return leitor.achadas


def molde(forma, texto=HOSTIL, nivel=0):
    """One value for each field of the shape."""
    if forma is FC.LINHA:
        return [texto] * 9
    if isinstance(forma, dict):
        return dict((texto + "k" if chave == "*" else chave, molde(item, texto, nivel + 1))
                    for chave, item in forma.items() if nivel < 9 or chave != "children")
    if isinstance(forma, list):
        return [molde(forma[0], texto, nivel + 1)] * 2
    if forma is FC.D:
        return AGORA - 60
    return 7 if forma is FC.N else texto


def captura(texto=HOSTIL):
    dados = copy.deepcopy(molde(FC.CAPTURA, texto))
    processo = dados["processes"].popitem()[1]
    for pid, ppid in ((1, 0), (100, 1), (101, 100)):
        dados["processes"][str(pid)] = dict(copy.deepcopy(processo), pid=pid, ppid=ppid, uid=1000)
    achado = dados["findings"][0]
    dados["findings"] = [dict(copy.deepcopy(achado), severity=s, title=texto + s, related_pids=[100],
                              technique=t) for s, t in (("Critical", texto), ("High", "T1055"), (texto, "T9999"))]
    dados["packages"].update(fields=["name", "epoch", "version", "release", "arch", "vendor", "license",
                                     "installtime", "sigkey"], enabled=True)
    dados["findings_summary"] = {"Critical": 1, "High": 1}
    dados["scap"]["situacao"] = "concluido"
    dados["capture_type"] = "full"
    return dados


class _Ctl(_CtlComDados):
    def decrypt(self, bundle):
        dados = _CtlComDados.decrypt(self, bundle)
        sanear = getattr(FC, "sanear_captura", None)
        return sanear(dados) if sanear else dados


def _guardar(ctl, dados, atras=60):
    """The capture in the database, with the steps the server runs after storing it."""
    from src.core.events import events_from_capture
    n = ctl.db.insert_snapshot(json.dumps(dados), agent_uuid=UUID, findings_summary={"High": 1},
                               custody={"digest": "ab" * 32, "captured_at": AGORA - atras})
    aberta = ctl.decrypt(json.dumps(dados))
    ctl.events.add(events_from_capture(aberta, UUID, n, 0.0), exigir=True)
    if isinstance(aberta.get("scap"), dict):
        ctl.scap.add(UUID, n, aberta["scap"])
    return n


@pytest.fixture
def servidor(tmp_path):
    from src.controllers import server_controller as srv
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    ctl = httpd.controller = _Ctl(str(tmp_path))
    ctl.db.update_agent_status(UUID, "online", hostname=HOSTIL, ip=HOSTIL, os_info=HOSTIL, fqdn=HOSTIL)
    th = threading.Thread(target=httpd.serve_forever)
    th.daemon = True
    th.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


DA_CAPTURA = ["/agent/{u}", "/executivo/{u}", "/normas/{u}", "/pacotes/{u}", "/detalhe/{u}/100?capture={b}", "/download/{u}",
              "/sbom/{u}?formato=cyclonedx", "/sbom/{u}?formato=spdx", "/stix/{u}", "/diff/{u}?a={a}&b={b}",
              "/timeline?min=1440", "/conformidade/{u}"]
GERAIS = ["/", "/timeline?agent={u}&min=1440", "/calendario", "/calendario?agent={u}&dia={d}", "/calendario?modo=achados",
          "/queue", "/log", "/cenarios", "/fontes", "/conformidade", "/custodia", "/custodia/{u}", "/history/{u}",
          "/cobertura", "/capabilities", "/relatorios", "/ocioso/{u}", "/referencia/{u}", "/etiquetas/{u}",
          "/retencao", "/saude"]


def _abrir(httpd, rota, a, b):
    dia = time.strftime("%Y-%m-%d", time.localtime(AGORA - 60))
    return _get_en(httpd, rota.format(u=UUID, a=a, b=b, d=dia))


def test_texto_do_agente_nao_vira_pagina(servidor):
    """[F-708] FAILS on 6a05f87 on the timeline: the technique closed the address of its badge."""
    ctl = servidor.controller
    a, b = _guardar(ctl, captura("x"), 120), _guardar(ctl, captura())
    ctl.commands.enqueue(UUID, "collect", {"duration": 15}, requested_by=HOSTIL)
    ctl.commands.report(ctl.commands.take_for(UUID)[0]["id"], True, HOSTIL, agent_uuid=UUID)
    ruins = {}
    for rota in DA_CAPTURA + GERAIS:
        status, corpo = _abrir(servidor, rota, a, b)
        if status != 200 or ("/sbom" not in rota and "/stix" not in rota and marcas(corpo)):
            ruins[rota] = (status, marcas(corpo)[:3] or corpo[:300])
    assert ruins == {}


@pytest.mark.parametrize("semente", range(12))
def test_captura_com_tipos_trocados_abre_em_toda_tela(servidor, semente, caplog):
    """FAILS on 6a05f87: one field of another type stopped the report, the exports or the SBOM."""
    sorteio = random.Random(semente)

    def troca(valor):
        if sorteio.random() < 0.04:
            return copy.deepcopy(sorteio.choice(OUTROS))
        if isinstance(valor, dict):
            return dict((c, troca(v)) for c, v in valor.items() if sorteio.random() > 0.03)
        if isinstance(valor, list):
            return [troca(v) for v in valor]
        return valor
    dados = captura()
    dados = dict((c, troca(v)) for c, v in dados.items())
    ctl = servidor.controller
    a, b = _guardar(ctl, captura("x"), 120), _guardar(ctl, dados)
    ruins = {}
    with caplog.at_level(logging.ERROR):
        for rota in DA_CAPTURA:
            status, corpo = _abrir(servidor, rota, a, b)
            if status not in (200, 404) or ("/sbom" not in rota and "/stix" not in rota and marcas(corpo)):
                ruins[rota] = (status, corpo[:200])
    assert ruins == {}, caplog.text[-3000:]


def test_sbom_de_um_sistema_sem_nome():
    """FAILS on 6a05f87: the connection was closed without an answer."""
    from src.core.sbom import cyclonedx
    bloco = {"manager": "rpm", "os": {"id": None}, "fields": ["name", "version"], "items": [["bash", "5"]]}
    assert cyclonedx(bloco)["components"][0]["purl"] == "pkg:rpm/unknown/bash@5"


def test_cruzamento_sem_a_regra_nao_para_o_relatorio():
    """FAILS on 6a05f87: KeyError, and the report did not open; without a path the summary was lost."""
    from src.core.scap import resumo_para_guardar
    from src.exporters.html_report import render_conformidade
    bloco = {"situacao": "concluido", "perfil": {"id": "p"}, "regras": [{"id": "r1", "resultado": "fail"}],
             "datastream": {"caminho": None}, "cruzamentos": [{"observado": "x"}, {"regra": "r1"}]}
    assert "r1" in render_conformidade(bloco)
    guardado = resumo_para_guardar(bloco)
    assert guardado["datastream"] == "" and guardado["vistas"] == ["r1"]


# ------------------------------------------------------------------------------
# The shape
# ------------------------------------------------------------------------------
def _confere(valor, forma):
    if isinstance(forma, dict):
        assert isinstance(valor, dict)
        for chave, item in valor.items():
            if "*" in forma or chave in forma:
                do_item = forma.get("*") or forma[chave]
                if not (item is None and not isinstance(do_item, (dict, list))):
                    if not (item is None and chave in FC.NAO_LIDOS):
                        _confere(item, do_item)
    elif isinstance(forma, list):
        assert isinstance(valor, list)
        for item in valor:
            if forma[0] is not FC.LINHA:
                _confere(item, forma[0])
    else:
        assert forma(valor)


def test_o_que_sai_tem_sempre_o_tipo_da_forma():
    for semente in range(150):
        sorteio = random.Random(semente)

        def troca(valor):
            if sorteio.random() < 0.05:
                return copy.deepcopy(sorteio.choice(OUTROS))
            if isinstance(valor, dict):
                return dict((c, troca(v)) for c, v in valor.items())
            return [troca(v) for v in valor] if isinstance(valor, list) else valor
        dados = troca(captura("x"))
        saida = FC.sanear_captura(dados)
        if not isinstance(dados, dict):
            assert saida is None
            continue
        for processo in (saida.get("processes") or {}).values():
            processo.pop("invalid_fields", None)
        saida.pop(FC.CHAVE, None)
        _confere(saida, FC.CAPTURA)


def test_captura_certa_nao_muda_e_a_recusa_e_dita():
    certa = captura("x")
    for achado in certa["findings"]:
        achado["technique"] = "T1055.001"
    copia = copy.deepcopy(certa)
    assert FC.sanear_captura(certa) == copia and FC.CHAVE not in certa
    certa["processes"]["100"]["rss"] = "muito"
    certa["findings"][0]["evidence"]["pids"] = 5
    certa["novo_na_proxima_versao"] = {"a": [1]}
    certa[FC.CHAVE] = "posto pelo agente"
    FC.sanear_captura(certa)
    assert certa[FC.CHAVE] == {"fields": ["findings[].evidence.pids", "processes.*.rss"], "total": 2}
    assert certa["processes"]["100"]["invalid_fields"] == ["rss"] and "rss" not in certa["processes"]["100"]
    assert certa["novo_na_proxima_versao"] == {"a": [1]}
    assert certa["processes"]["100"]["seguranca"] is not None
    assert FC.sanear_captura(["x"]) is None


def test_coluna_do_pacote_nao_sai_do_lugar():
    dados = {"packages": {"fields": ["name", "epoch", "version"], "items": [["a", None, "1"], ["b", 0, 5], ["c"], 7]}}
    FC.sanear_captura(dados)
    assert dados["packages"]["items"] == [["a", None, "1"], ["b", 0, None], ["c", None, None]]
    assert dados[FC.CHAVE]["fields"] == ["packages.items[]", "packages.items[].version"]


def test_texto_enorme_e_captura_funda_tem_limite():
    funda = dados = {}
    for _ in range(200):
        funda["x"] = funda = {}
    dados["mode"] = "a" * (FC.MAX_TEXTO + 10)
    FC.sanear_captura(dados)
    assert dados["mode"].endswith("... (%d)" % (FC.MAX_TEXTO + 10))
    n = 0
    while "x" in dados:
        dados, n = dados["x"], n + 1
    assert n <= FC.MAX_PROFUNDIDADE


def test_rodada_de_conformidade_guardada_com_tipo_errado(servidor):
    """[F-709] FAILS on 6a05f87: the compliance screens of every host stopped with int('x')."""
    import sqlite3
    ctl = servidor.controller
    n = _guardar(ctl, captura("x"))
    with sqlite3.connect(ctl.config["storage"]["sqlite_path"]) as con:
        con.execute("UPDATE scap_runs SET resumo = ?", (json.dumps(
            {"perfil": "p", "contagem": {"fail": "muitas", "pass": [1], "error": 2}, "regras": [], "vistas": 5}),))
    con.close()
    assert ctl.scap.rodadas(UUID)[0]["resumo"] == {"perfil": "p", "contagem": {"error": 2}}
    for rota in ("/conformidade", "/conformidade/{u}", "/relatorios/panorama_executivo"):
        status, corpo = _abrir(servidor, rota, n, n)
        assert status in (200, 404), (rota, status, corpo[:300])


def test_custodia_confere_o_conteudo_como_veio(monkeypatch):
    """The refused field leaves only the copy of the screens: the digest is of what was delivered."""
    from src.controllers import server_controller as sc
    from src.core import custody
    entregue = {"findings": [], "os": {"hostname": 5}}
    ctl = sc.ServerController.__new__(sc.ServerController)
    ctl.priv_key = "k"
    monkeypatch.setattr(sc, "decrypt_data", lambda pacote, chave: copy.deepcopy(pacote))
    assert ctl.decrypt(entregue) == {"findings": [], "os": {}, FC.CHAVE: {"fields": ["os.hostname"], "total": 1}}
    assert custody.compute_digest(ctl.decrypt_original(entregue)) == custody.compute_digest(entregue)


def test_relatorio_diz_o_que_foi_recusado(servidor):
    dados = captura("x")
    dados["mode"] = [HOSTIL]
    n = _guardar(servidor.controller, dados)
    status, corpo = _abrir(servidor, "/agent/{u}", n, n)
    assert status == 200 and "value(s) of this capture came with an invalid type or size" in corpo
    assert "<code>findings[].technique, mode</code>" in corpo or "<code>mode</code>" in corpo


@pytest.mark.parametrize("valor", ["T1' onmouseover='x' data-prova='1", "T1'><b data-prova=1>", "javascript:alert(1)",
                                   "//x.test/T1055", 5, ["T1055"], {"a": "<b data-prova=1>"}, True])
def test_technique_do_evento_recebido_ate_o_html(servidor, valor):
    """[F-708] The event store and both screens, with no address made from an invalid identifier."""
    dados = captura("x")
    dados["findings"] = [dict(dados["findings"][0], technique=valor, severity="High", title="achado-%d" % n)
                         for n in range(2)]
    n = _guardar(servidor.controller, dados)
    for rota in ("/timeline?min=1440", "/agent/{u}"):
        status, corpo = _abrir(servidor, rota, n, n)
        assert status == 200 and "achado-1" in corpo and marcas(corpo) == []
        assert "attack.mitre.org/techniques/" not in corpo and "href='javascript" not in corpo
