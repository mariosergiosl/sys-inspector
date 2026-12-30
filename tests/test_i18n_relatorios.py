# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_i18n_relatorios.py
# DESCRIPTION: Round I (F-062): Reports screen and report HTML page through
#              the catalog (pt-BR with accents, English), while CSV and JSON
#              keep the stable base text. Data cells are never translated.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
from src.core import i18n
from src.controllers import tela_relatorios as tela
from src.reports import catalogo, saidas
from src.reports.modelo import Relatorio


def _relatorio():
    rel = Relatorio("saude", "Saude e cobertura dos agentes", gerado_em=0)
    rel.acrescentar_resumo("Agentes", 2)
    rel.avisar("Banco do servidor indisponivel.")
    rel.secao("Por host", ["Host", "Ultimo contato", "Situacao"],
              [["nao-traduz.lab", "x", "Kernel tainted"]], nota="Sem periodo informado: ultimos 30 dias.")
    return rel


def _no_idioma(idioma, funcao):
    i18n.definir(idioma)
    try:
        return funcao()
    finally:
        i18n.definir("pt-BR")


def test_html_em_portugues_sai_acentuado():
    html = _no_idioma("pt-BR", lambda: saidas.para_html(_relatorio(), versao="x").decode("utf-8"))
    for texto in ("Sa\u00fade e cobertura dos agentes", "<th>\u00daltimo contato</th>",
                  "<th>Situa\u00e7\u00e3o</th>", "Banco do servidor indispon\u00edvel.",
                  "Sem per\u00edodo informado: \u00faltimos 30 dias.", "Vers\u00e3o do servidor"):
        assert texto in html, texto
    # A data cell stays as it came from collection.
    assert "Kernel tainted" in html and "nao-traduz.lab" in html


def test_html_em_ingles():
    html = _no_idioma("en", lambda: saidas.para_html(_relatorio(), versao="x").decode("utf-8"))
    for texto in ("Agent health and coverage", "<th>Last contact</th>", "Server database unavailable.",
                  "No period given: last 30 days.", "Server version", "Print or save as PDF"):
        assert texto in html, texto
    assert "Kernel tainted" in html


def test_csv_e_json_mantem_o_texto_base():
    def gerar():
        return (saidas.para_csv(_relatorio()).decode("utf-8-sig"),
                saidas.para_json(_relatorio()).decode("utf-8"))
    for idioma in ("pt-BR", "en"):
        csv_txt, json_txt = _no_idioma(idioma, gerar)
        assert "Ultimo contato" in csv_txt and "Saude e cobertura dos agentes" in csv_txt
        assert "Ultimo contato" in json_txt
        assert all(ord(c) < 128 for c in csv_txt)


def test_tela_relatorios_em_portugues_e_ingles():
    principal = {"perfil": "admin", "usuario": "a"}
    pt = _no_idioma("pt-BR", lambda: tela.corpo_do_catalogo(principal, True))
    assert "Diretoria e gest\u00e3o" in pt and "Relat\u00f3rio pericial de uma captura" in pt
    assert "data-recolher='Recolher todos'" in pt
    # The team filter value stays in the base text; only the label changes.
    assert "<option value='Pericia'>Per\u00edcia</option>" in html.unescape(pt)
    en = _no_idioma("en", lambda: tela.corpo_do_catalogo(principal, True))
    assert "Board and management" in en and "Forensic report of a capture" in en
    assert "data-expandir='Expand all'" in en and "<option value='Pericia'>Forensics</option>" in html.unescape(en)


def test_todo_texto_do_catalogo_de_relatorios_tem_ingles():
    textos = set()
    for _g, titulo in catalogo.GRUPOS:
        textos.add(titulo)
    for it in catalogo.CATALOGO:
        textos.update(x for x in (it.titulo, it.descricao, getattr(it, "para_que", None)) if x)
    textos.update(catalogo.TIMES)
    assert sorted(x for x in textos if x not in i18n.INGLES) == []
