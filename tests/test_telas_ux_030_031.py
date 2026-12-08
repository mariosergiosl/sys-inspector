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

import re

from src.controllers import server_controller as srv
from tests.test_login_perfis_e_certificados import painel  # noqa: F401  (fixture)

CODIGO = open(srv.__file__, encoding="utf-8").read()
# Codigo com as strings literais vizinhas unidas, para conferir frases
# quebradas em varias linhas.
PLANO = re.sub(r'"\s*\n\s*"', "", CODIGO)


def test_ux_030_densidade_e_divisor():
    assert "border-spacing:0 3px" in CODIGO and "td{padding:5px 8px}" in CODIGO
    bloco = CODIGO[CODIGO.index("def _serve_cenarios"):CODIGO.index("def _serve_cenarios") + 4000]
    # [UX-042] Host, IP e ID e as duas datas vem de helpers; Estado e Rodada ficam.
    assert "<tr class='item'>%s%s<td>%s</td><td>%s</td></tr>" in bloco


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
    assert "<details class='faixas-agrupadas'>" in agrupado and "3 cenarios" in agrupado


def test_ux_030_fontes_com_caminho():
    linha = srv._linha_da_fonte("oval-rhel-9", {"caminho": "/var/lib/x/vuln/oval-rhel-9.raw",
                                                "atribuicao": "Red Hat"}, 0, True)
    assert "no servidor: <code>/var/lib/x/vuln/oval-rhel-9.raw</code>" in linha


def test_ux_031_aviso_de_agente_mudo_antes_de_enfileirar():
    for rota in ("collect", "chaos", "restart"):
        assert "<a href='/cmd/%s/{uuid}'{mudo_attr} " % rota in CODIGO
    # Desde 2026-12-04 (UX-032) o aviso de mudo vai na mesma confirmacao da acao.
    assert "var msg=[],mudo=a.getAttribute('data-mudo');if(mudo)msg.push(mudo);" in CODIGO
    assert "so roda quando ele voltar a falar com o servidor" in PLANO


def test_ux_031_log_com_filtro_por_estado_e_textos_de_abertura():
    assert "corpo = (recorte_html + chips_html" in CODIGO
    for v in ("pendentes", "concluidos", "falhas"):
        assert '"%s":' % v in CODIGO
    assert "Ordem em que o servidor grava" in CODIGO
    assert "gerador de cenarios de teste" in CODIGO
    assert "Cenario de teste limitado so diz" in CODIGO
    assert "Para atualizar, no servidor:" in CODIGO
    assert ">Hoje</a>" in PLANO and ">Mes atual</a>" in PLANO


def test_ux_031_calendario_e_retencao_sem_texto_repetido():
    from src.core import calendario
    from src.exporters import tela_ocioso
    cal = open(calendario.__file__, encoding="utf-8").read()
    assert 'return _grade(ano, mes, dias, link_mes, celula, "", dia_sel)' in cal
    ret = open(tela_ocioso.__file__, encoding="utf-8").read()
    assert "Capturas completas e de cenario saem sempre por lapide" not in ret


def test_ux_031_conta_com_administracao_separada_e_cartoes_fechados(painel):  # noqa: F811
    from tests.test_login_perfis_e_certificados import _login, _pedido
    for nome, admin in (("chefe", True), ("leitor", False)):
        cookie = _login(painel, nome)
        r, corpo = _pedido(painel, "GET", "/conta", cab={"Cookie": cookie})
        assert r.status == 200
        assert "<b style='color:#ddd'>Administra\u00e7\u00e3o</b>" in corpo
        assert ("/admin/usuarios" in corpo) is admin
        assert "O perfil " in corpo and " permite: " in corpo
        assert corpo.count("<div") == corpo.count("</div>"), nome
        assert corpo.index("Trocar a senha") < corpo.index("Segundo fator") < corpo.index("Sess\u00e3o")


def test_ux_031_login_centralizado_com_segundo_fator_opcional(painel):  # noqa: F811
    from tests.test_login_perfis_e_certificados import _pedido
    r, corpo = _pedido(painel, "GET", "/login")
    assert r.status == 200 and "justify-content:center" in corpo
    assert "(opcional: s\u00f3 se estiver ligado na conta)" in corpo
    assert corpo.count("<div") == corpo.count("</div>")


def test_duracao_do_pedido_em_dias_e_horas():
    # Em 2026-12-03 um pedido de 31 horas aparecia como "1902m27s".
    from src.core import cenario
    assert cenario._dur(1902 * 60 + 27) == "1d 7h"
    assert cenario._dur(2 * 3600 + 5 * 60) == "2h 05m"
    assert cenario._dur(125) == "2m05s" and cenario._dur(9) == "9s"
    assert "Math.floor(s/86400)+'d '" in cenario.JS_CONTAGEM
