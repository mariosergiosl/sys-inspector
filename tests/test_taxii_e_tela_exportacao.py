# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_taxii_e_tela_exportacao.py
# DESCRIPTION: [C-100, F-497] Read-only TAXII 2.1 collection, through HTTP and with the token,
#              and the Exports screen: every format has a link that opens.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import base64
import io
import json
import os
import re
import threading
import time
import types

import pytest

from src.controllers import painel_acesso
from src.controllers import server_controller as sc
from src.controllers import tela_exportacao as tela
from src.core import metricas, sqldb, taxii
from src.core.fila_de_saida import FilaDeSaida
from src.core.i18n import definir as definir_idioma
from src.exporters import web_assets
from tests.test_api_publica import _Banco, _token
from tests.test_login_perfis_e_certificados import _pedido, _login
from tests.test_login_perfis_e_certificados import painel  # noqa: F401  (fixture)

A = "11111111-2222-3333-4444-555555555555"
OBJ = taxii.RAIZ + "collections/" + taxii.COLECAO + "/objects/"


def _achado(marca, severidade="High", titulo="Vulnerable CVE-2026-1234", tecnica="T1068"):
    return {"fingerprint": marca, "severity": severidade, "title": titulo, "technique": tecnica,
            "description": "path /srv/segredo", "target": "/srv/segredo"}


@pytest.fixture
def fila(tmp_path):
    f = FilaDeSaida(str(tmp_path / "x.db"), {"exports": {"destinations": [{"name": "t", "type": "taxii"}]}}, "2.1.0",
                    url_da_captura=lambda a, c: "https://p.test/%s" % c)
    f.acrescentar(A, "h1", 1, [_achado("a"), _achado("b", titulo="Other", tecnica="")], 1800000000.0)
    assert f.rodada(f.destinos[0], 1800000001.0) is False
    return f


def _le(col, rota, **consulta):
    return taxii.responder(col, rota, dict((k.replace("match_", "match[") + ("]" if k.startswith("match_") else ""),
                                            [str(v)]) for k, v in consulta.items()))


def test_objetos_e_referencias_que_existem(fila):
    col = fila.colecao_taxii
    _s, corpo, cab = _le(col, OBJ)
    por_tipo = {}
    for o in corpo["objects"]:
        por_tipo.setdefault(o["type"], []).append(o)
        assert o["spec_version"] == "2.1" and re.match(r"^[a-z-]+--[0-9a-f-]{36}$", o["id"])
    assert dict((k, len(v)) for k, v in por_tipo.items()) == {"identity": 2, "attack-pattern": 1, "vulnerability": 1,
                                                              "note": 2}
    ids = set(o["id"] for o in corpo["objects"])
    assert all(set(n["object_refs"]) <= ids for n in por_tipo["note"])
    assert "segredo" not in json.dumps(corpo)
    assert cab["X-TAXII-Date-Added-First"] < cab["X-TAXII-Date-Added-Last"] and "more" not in corpo


def test_paginas_levam_tudo_uma_vez(fila):
    col = fila.colecao_taxii
    todos = [o["id"] for o in _le(col, OBJ)[1]["objects"]]
    vistos, consulta = [], {"limit": 2}
    while True:
        _s, corpo, _c = _le(col, OBJ, **consulta)
        assert len(corpo["objects"]) <= 2
        vistos += [o["id"] for o in corpo["objects"]]
        if not corpo.get("more"):
            break
        consulta["next"] = corpo["next"]
    assert vistos == todos and len(todos) == 6


def test_so_o_que_chegou_depois_e_nova_versao_do_mesmo_objeto(fila):
    col = fila.colecao_taxii
    fim = _le(col, OBJ)[2]["X-TAXII-Date-Added-Last"]
    assert _le(col, OBJ, added_after=fim)[1] == {}
    fila.acrescentar(A, "h1", 9, [_achado("a")], 1800090000.0)
    fila.rodada(fila.destinos[0], 1800090000.0)
    novos = _le(col, OBJ, added_after=fim)[1]["objects"]
    assert sorted(o["type"] for o in novos) == ["identity", "note"]
    assert novos[-1]["content"].endswith("/9")
    assert len(_le(col, OBJ)[1]["objects"]) == 6, "a new version replaces the previous one"


def test_relogio_que_volta_nao_prende_a_colecao(fila, monkeypatch):
    """[AUD-274] FAILS on c02f382: two microseconds at a time over one hour, 1.8 billion turns."""
    col = fila.colecao_taxii
    fim = _le(col, OBJ)[2]["X-TAXII-Date-Added-Last"]
    atras = time.time() - 3600
    monkeypatch.setattr(taxii, "time", types.SimpleNamespace(time=lambda: atras, strftime=time.strftime,
                                                             gmtime=time.gmtime, strptime=time.strptime))
    fila.acrescentar(A, "h1", 9, [_achado("a"), _achado("c")], 1800090000.0)
    th = threading.Thread(target=fila.rodada, args=(fila.destinos[0], 1800090000.0), daemon=True)
    th.start()
    th.join(10)
    assert not th.is_alive()
    linhas = col.ler({}, 100, fim)[0]
    chegadas = [x["added"] for x in linhas]
    assert len(linhas) == 3 and chegadas == sorted(set(chegadas)) and chegadas[0] > fim


@pytest.mark.parametrize("texto, igual", [
    ("2026-12-23T10:00:00+00:00", "2026-12-23T10:00:00.000000Z"), ("2026-12-23T07:00:00.5-03:00", "2026-12-23T10:00:00.500000Z"),
    ("2026-12-23T10:00:00.123456789Z", "2026-12-23T10:00:00.123456Z"), ("2026-12-23t10:00:00z", "2026-12-23T10:00:00.000000Z"),
    ("2026-12-23T10:00:00 00:00", "2026-12-23T10:00:00.000000Z")])
def test_carimbo_com_deslocamento(texto, igual):
    """[AUD-280] RFC 3339 allows the numeric offset; the + may arrive as a space."""
    assert taxii._parametros({"added_after": [texto]})[2] == igual


@pytest.mark.parametrize("texto", ["2026-13-01T00:00:00Z", "2026-12-23T10:00:00", "2026-12-23T10:00:00+99:00"])
def test_carimbo_invalido(texto):
    with pytest.raises(taxii._Erro):
        taxii._parametros({"added_after": [texto]})


def test_filtros_manifesto_e_versoes(fila):
    col = fila.colecao_taxii
    nota = _le(col, OBJ, match_type="note")[1]["objects"]
    assert len(nota) == 2
    assert len(_le(col, OBJ, match_type="note,vulnerability")[1]["objects"]) == 3
    um = nota[0]["id"]
    assert [o["id"] for o in _le(col, OBJ + um + "/")[1]["objects"]] == [um]
    assert _le(col, OBJ + um + "/versions/")[1] == {"versions": [nota[0]["modified"]]}
    assert _le(col, OBJ, match_version=nota[0]["modified"], match_id=um)[1]["objects"] == [nota[0]]
    assert _le(col, OBJ, match_spec_version="2.0")[1] == {}
    man = _le(col, OBJ.replace("objects/", "manifest/"), match_id=um)[1]["objects"]
    assert set(man[0]) == {"id", "date_added", "version", "media_type"}


@pytest.mark.parametrize("rota, consulta, status", [
    (OBJ, {"limit": "0"}, 400), (OBJ, {"limit": "x"}, 400), (OBJ, {"added_after": "ontem"}, 400),
    (OBJ, {"next": "1 OR 1=1"}, 400), (OBJ + "note--x/", {}, 404), (taxii.RAIZ + "collections/outra/objects/", {}, 404),
    (taxii.ROTA + "x/", {}, 404), (OBJ + "a/b/c/", {}, 404)])
def test_pedido_errado(fila, rota, consulta, status):
    with pytest.raises(taxii._Erro) as exc:
        _le(fila.colecao_taxii, rota, **consulta)
    assert exc.value.status == status


@pytest.mark.parametrize("aceita, certo", [
    (None, True), ("*/*", True), (taxii.MIDIA, True), ("application/taxii+json", True), ("text/html", False),
    ("application/taxii+json;version=2.0", False), ("application/taxii+json; version=2.1, x/y", True),
    # [AUD-279] Upper case and spaces; the first three FAIL on c02f382.
    ("application/taxii+json; VERSION=2.0", False), ("application/taxii+json; version = 2.0", False),
    ('application/taxii+json; Version = "2.0"', False), ('application/taxii+json; Version = "2.1"', True)])
def test_accept(aceita, certo):
    assert taxii.aceita(aceita) is certo


def test_por_http_com_o_token(painel, fila):  # noqa: F811
    painel.controller.saidas = fila
    token = _token(painel)[0]
    basic = "Basic " + base64.b64encode(("qualquer:" + token).encode()).decode()

    def pede(rota, **cab):
        return _pedido(painel, "GET", rota, cab=dict((k.replace("_", "-"), v) for k, v in cab.items()))
    for auth in ("Bearer " + token, basic):
        r, corpo = pede("/taxii2/", Authorization=auth)
        assert r.status == 200 and json.loads(corpo)["api_roots"] == [taxii.RAIZ]
        assert r.getheader("Content-Type") == taxii.MIDIA
    r = pede("/taxii2/")[0]
    assert r.status == 401 and "Basic" in r.getheader("WWW-Authenticate")
    # [AUD-280] The refusal also speaks TAXII; the other token routes keep their JSON.
    r, corpo = pede("/taxii2/")
    assert r.getheader("Content-Type") == taxii.MIDIA and json.loads(corpo)["http_status"] == "401"
    r, corpo = pede("/api/pub/v1/hosts")
    assert r.getheader("Content-Type").startswith("application/json") and "erro" in json.loads(corpo)
    assert pede("/api/pub/v1/hosts", Authorization=basic)[0].status == 401, "Basic is only for TAXII"
    assert pede("/taxii2/", Authorization=basic, Accept="text/html")[0].status == 406
    r, corpo = pede(OBJ + "?match[type]=note", Authorization=basic)
    assert r.status == 200 and len(json.loads(corpo)["objects"]) == 2
    painel.controller.saidas = None
    assert pede("/taxii2/", Authorization=basic)[0].status == 404


# ------------------------------------------------------------------------------
# Screen
# ------------------------------------------------------------------------------
def test_tela_mostra_estado_e_esconde_o_endereco_de_quem_nao_e_admin(painel, tmp_path):  # noqa: F811
    f = FilaDeSaida(str(tmp_path / "y.db"), {"exports": {"destinations": [
        {"name": "graylog", "type": "gelf", "url": "http://127.0.0.1:1"}, {"name": "ruim", "type": "x"}]}})
    f.acrescentar(A, "h1", 1, [_achado("a")], 1800000000.0)
    f.rodada(f.destinos[0], 1800000000.0)
    painel.controller.saidas = f
    painel.controller.db = _Banco()
    definir_idioma("pt-BR")
    pagina = tela.corpo(painel.controller, {}, True, 1800000001.0)
    assert "http://127.0.0.1:1/gelf" in pagina and "nova tentativa em 4 s" in pagina and "ruim" in pagina
    # [AUD-273] FAILS on c02f382: the cause (address, paths of the server) was shown to everybody.
    causa = "secret_file ilegivel: /etc/sys-inspector/x em siem.interno"
    e = f.estado("graylog")
    f._gravar("graylog", dict(e, last_error=causa))
    f.recusados.append(("torto", "ca_file ilegivel: /etc/y"))
    comum, chefe = [tela.corpo(painel.controller, {}, adm, 1800000001.0) for adm in (False, True)]
    for trecho in ("siem.interno", "/etc/sys-inspector/x", "/etc/y"):
        assert trecho in chefe and trecho not in comum
    assert "127.0.0.1" not in comum and "nova tentativa em 4 s" in comum and "torto" in comum
    r, corpo = _pedido(painel, "GET", "/exportacao", cab={"Cookie": _login(painel, "chefe")})
    assert r.status == 200 and "Exporta" in corpo and "graylog" in corpo


@pytest.mark.parametrize("rota, e", [("/taxii2", True), ("/taxii2/", True), ("/taxii2/x?a=1", True), ("/taxii2?a", True),
                                     ("/taxii2foo", False), ("/taxii", False), ("", False)])
def test_rota_do_taxii(rota, e):
    """[AUD-278]"""
    assert painel_acesso.e_rota_taxii(rota) is e and painel_acesso.e_rota_de_token(rota) is e


def test_nome_das_metricas_igual_ao_documentado():
    """[AUD-276] FAILS on c02f382: configuration and manuals said sys_inspector_export_*."""
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for nome in ("conf/config.yaml", "docs/pt-BR/api-e-integracoes.md", "docs/en/api-and-integrations.md"):
        with io.open(os.path.join(raiz, nome), encoding="utf-8") as fh:
            texto = fh.read()
        assert metricas.PREFIXO + "export_*" in texto and "sys_inspector_export_" not in texto, nome


def test_link_de_achado_cortado_no_meio():
    """[AUD-284] Every decodeURIComponent of the address stays inside a try."""
    with io.open(web_assets.__file__, encoding="utf-8") as fh:
        fonte = fh.read()
    linhas = [x for x in fonte.split("\n") if "decodeURIComponent(f[1])" in x]
    assert linhas and all("try {" in x and "catch" in x for x in linhas)


def test_todo_formato_da_tela_tem_rota_que_o_servidor_conhece():
    with open(sc.__file__.replace(".pyc", ".py"), encoding="utf-8") as fh:
        fonte = fh.read()
    from src.reports import catalogo
    chaves = dict((i.chave, i) for i in catalogo.CATALOGO)
    vistos = set()
    for host, captura in (("", ""), (A, ""), (A, "7")):
        for _nome, _para, links in tela.formatos(host, captura):
            for _rotulo, url in links:
                caminho = url.split("?")[0]
                partes = caminho.strip("/").split("/")
                vistos.add(partes[0])
                if partes[0] == "relatorios" and len(partes) == 2:
                    formato = re.search(r"formato=(\w+)", url).group(1)
                    assert formato in ("csv", "json", chaves[partes[1]].anexo), url
                elif len(partes) == 2:
                    assert "rota.startswith('/%s/')" % partes[0] in fonte and partes[1] == A
                    assert url.count("?") <= 1 and ("capture=7" in url) == bool(captura)
    assert vistos == {"stix", "sbom", "executivo", "relatorios"}
    assert set(i.anexo for i in chaves.values() if i.anexo) == {"stix", "ocsf", "case_uco"}, "a new format goes here too"


@pytest.mark.parametrize("caminho, esperado", [
    ("/pacotes/%s?capture=7" % A, "/exportacao?capture=7&amp;host=%s" % A), ("/timeline", "/exportacao'"),
    ("/diff/%s?a=1&b=2" % A, "capture=2"), ("/fontes", ""), ("/pacotes/%s?capture='><x" % A, "/exportacao?host=")])
def test_botao_exportar(caminho, esperado):
    botao = sc.botao_exportar(caminho)
    assert (esperado in botao) if esperado else botao == ""
    assert "<x" not in botao


# ------------------------------------------------------------------------------
# The same path on both database engines
# ------------------------------------------------------------------------------
MOTORES = ["sqlite"] + (["postgresql"] if os.environ.get("SI_PG_DSN") and sqldb.psycopg2 else [])


@pytest.mark.parametrize("motor", MOTORES)
def test_fila_e_colecao_nos_dois_bancos(tmp_path, motor):
    banco = str(tmp_path / "z.db") if motor == "sqlite" else os.environ["SI_PG_DSN"]
    tabelas = ("export_events", "export_seen", "export_cursor", "taxii_objects")

    def apagar():
        conn = sqldb.conectar(banco)
        for tabela in tabelas:
            conn.execute("DROP TABLE IF EXISTS " + tabela)
        conn.commit()
        conn.close()
    if motor == "postgresql":
        apagar()
    try:
        f = FilaDeSaida(banco, {"exports": {"destinations": [{"name": "t", "type": "taxii"}]}}, "2.1.0")
        for i in range(3):
            assert f.acrescentar(A, "h1", i, [_achado("m%d" % i), _achado("fixo")], 1800000000.0) == (2 if i == 0 else 1)
        f.rodada(f.destinos[0], 1800000001.0)
        assert f.situacao()[0]["sent"] == 4 and f.situacao()[0]["waiting"] == 0
        linhas, mais = f.colecao_taxii.ler({"type": ["note"]}, 3)
        assert len(linhas) == 3 and mais
        assert [x["added"] for x in linhas] == sorted(x["added"] for x in linhas)
        f.limpar(1800000002.0)
        assert f.acrescentar(A, "h1", 9, [_achado("fixo")], 1800000003.0) == 0
    finally:
        if motor == "postgresql":
            apagar()
