# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_telas_ux_030_031.py
# DESCRIPTION: Ajustes de tela da rodada 20 da auditoria: densidade e divisor
#              de linha nas telas auxiliares, host numa linha so, fila em barra
#              compacta, faixas de cenario agrupadas e caminho das bases em
#              /fontes (UX-030); textos de abertura, /conta e /login (UX-031).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.controllers import server_controller as srv

CODIGO = open(srv.__file__, encoding="utf-8").read()


def test_ux_030_densidade_e_divisor():
    assert "border-spacing:0 3px" in CODIGO and "td{padding:5px 8px}" in CODIGO
    bloco = CODIGO[CODIGO.index("def _serve_cenarios"):CODIGO.index("def _serve_cenarios") + 4000]
    assert "<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" in bloco


def test_ux_030_host_numa_linha_com_uuid_curto():
    html = srv._identifica_agente({"uuid": "0123456789abcdef", "hostname": "lab",
                                   "fqdn": "lab.test", "ip_address": "10.0.0.1"},
                                  compacto=True)
    assert "<div" not in html and ">01234567<" in html and "0123456789abcdef" in html
    assert "&middot; 10.0.0.1" in html
    completo = srv._identifica_agente({"uuid": "0123456789abcdef", "hostname": "lab"})
    assert "<div" in completo


def test_ux_030_faixas_agrupadas():
    assert srv.faixas_agrupadas(["a", "b"]) == "ab"
    agrupado = srv.faixas_agrupadas(["a", "b", "c"])
    assert agrupado.startswith("<details") and "3 cenarios" in agrupado


def test_ux_030_fontes_com_caminho():
    linha = srv._linha_da_fonte("oval-rhel-9", {"caminho": "/var/lib/x/vuln/oval-rhel-9.raw",
                                                "atribuicao": "Red Hat"}, 0)
    assert "no servidor: <code>/var/lib/x/vuln/oval-rhel-9.raw</code>" in linha
