# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_traduzir_html.py
# DESCRIPTION: Rodada I (F-062): traduzir_html translates, on the finished
#              page, each text node and each title/placeholder/aria-label that
#              is a whole catalog key, and never touches data: td, code, pre,
#              script, style, textarea, kbd and samp stay as they came.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.i18n import traduzir_html


def test_no_de_texto_e_atributos_viram_o_idioma():
    pagina = "<h3>Sessao</h3><label> Senha <input placeholder='Buscar pacote'></label><a title=\"Ajuda\">x</a>"
    assert traduzir_html(pagina, "pt-BR") == (
        "<h3>Sess\u00e3o</h3><label> Senha <input placeholder='Buscar pacote'></label><a title=\"Ajuda\">x</a>")
    en = traduzir_html(pagina, "en")
    assert "<h3>Session</h3>" in en and "> Password <" in en
    assert "placeholder='Search package'" in en and "title=\"Help\"" in en


def test_dado_da_coleta_nunca_se_traduz():
    pagina = ("<table><tr><td>Sessao</td><td><b>Senha</b></td></tr></table>"
              "<code>Saude</code><pre>Senha</pre><script>var a='<b>Senha</b>';</script>"
              "<style>/* Senha */</style><textarea>Senha</textarea>")
    assert traduzir_html(pagina, "en") == pagina


def test_texto_parcial_ou_fora_do_catalogo_fica_igual():
    pagina = "<p>Senha errada</p><p>Kernel tainted</p><p>Senha: x</p>"
    assert traduzir_html(pagina, "en") == pagina


def test_entidade_e_idempotencia():
    pagina = "<h2>Cobertura ATT&amp;CK</h2><p>Relatorio executivo</p>"
    uma = traduzir_html(pagina, "pt-BR")
    assert "<p>Relat\u00f3rio executivo</p>" in uma and "ATT&amp;CK" in uma
    assert traduzir_html(uma, "pt-BR") == uma
    assert traduzir_html(traduzir_html(pagina, "en"), "en") == traduzir_html(pagina, "en")


def test_fechamento_de_td_volta_a_traduzir():
    pagina = "<td>Senha</td><span>Senha</span>"
    assert traduzir_html(pagina, "en") == "<td>Senha</td><span>Password</span>"


def test_molde_traduz_e_preserva_o_valor():
    pagina = "<p>Nenhuma captura em Senha.</p><b>&#9760; Cenario (h1) cancelado</b><td>3 capturas iguais</td>"
    en = traduzir_html(pagina, "en")
    assert "<p>No capture on Senha.</p>" in en
    assert "Scenario (h1) cancelled" in en and "<td>3 capturas iguais</td>" in en
    pt = traduzir_html("<span>3 fora do padrao</span>", "pt-BR")
    assert pt == "<span>3 fora do padr\u00e3o</span>"


def test_molde_so_casa_o_no_inteiro():
    pagina = "<p>Capturas de x</p><p>Kernel de x</p>"
    assert traduzir_html(pagina, "en") == pagina.replace("Capturas de x", "Captures of x")


def test_pagina_vazia():
    assert traduzir_html("", "en") == "" and traduzir_html(None, "en") == ""
