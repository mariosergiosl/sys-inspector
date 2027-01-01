# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_traduzir_html.py
# DESCRIPTION: Round I (F-062): traduzir_html translates, on the finished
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
    pagina = ("<table><tr><td>kernel-default</td><td><b>/tmp/x</b></td></tr></table>"
              "<code>Saude</code><pre>Senha</pre><script>var a='<b>Senha</b>';</script>"
              "<style>/* Senha */</style><textarea>Senha</textarea>")
    assert traduzir_html(pagina, "en") == pagina


def test_aud215_celula_traduz_so_o_rotulo_inteiro():
    """AUD-215: label, state and button inside td came out in Portuguese in EN."""
    pagina = "<table><tr><td>Sessao</td><td><b>Senha</b></td><td>Senha errada</td></tr></table>"
    assert traduzir_html(pagina, "en") == (
        "<table><tr><td>Session</td><td><b>Password</b></td><td>Senha errada</td></tr></table>")


def test_texto_parcial_ou_fora_do_catalogo_fica_igual():
    pagina = "<p>Senha errada</p><p>Kernel tainted</p><p>Senha: x</p>"
    assert traduzir_html(pagina, "en") == pagina


def test_entidade_e_idempotencia():
    pagina = "<h2>Cobertura ATT&amp;CK</h2><p>Relatorio executivo</p>"
    uma = traduzir_html(pagina, "pt-BR")
    assert "<p>Relat\u00f3rio executivo</p>" in uma and "ATT&amp;CK" in uma
    assert traduzir_html(uma, "pt-BR") == uma
    assert traduzir_html(traduzir_html(pagina, "en"), "en") == traduzir_html(pagina, "en")


def test_fechamento_de_code_volta_a_traduzir():
    pagina = "<code>Senha</code><span>Senha</span>"
    assert traduzir_html(pagina, "en") == "<code>Senha</code><span>Password</span>"


def test_molde_traduz_e_preserva_o_valor():
    pagina = "<p>Nenhuma captura em Senha.</p><b>&#9760; Cenario (h1) cancelado</b><td>3 capturas iguais</td>"
    en = traduzir_html(pagina, "en")
    assert "<p>No capture on Senha.</p>" in en
    assert "Scenario (h1) cancelled" in en and "<td>3 identical captures</td>" in en
    pt = traduzir_html("<span>3 fora do padrao</span>", "pt-BR")
    assert pt == "<span>3 fora do padr\u00e3o</span>"


def test_molde_so_casa_o_no_inteiro():
    pagina = "<p>Capturas de x</p><p>Kernel de x</p>"
    assert traduzir_html(pagina, "en") == pagina.replace("Capturas de x", "Captures of x")


def test_pagina_vazia():
    assert traduzir_html("", "en") == "" and traduzir_html(None, "en") == ""


def test_aud195_texto_longo_sem_casamento_nao_trava():
    """AUD-195: ~2 KB in a text node took more than 12 s through the templates."""
    import time
    from src.core import i18n
    # 5-value template ("%sUltimo cenario%s: %s a %s (%s), encerrado"): in the old code, 1.9 KB like this took 8 s in a
    # single
    # node.
    lixo = "Ultimo cenario: " + "x a (y: " * 240 + "z"
    com_trechos = "(" + " em uso por algum processo, com CVE de acao ou a conferir, com endereco em escuta. " * 3
    inicio = time.time()
    for texto in (lixo, lixo[:760], com_trechos, com_trechos[:290]):
        traduzir_html("<p>%s</p>" % texto, "en")
        traduzir_html("<a title='%s'>x</a>" % texto[:290], "en")
    assert time.time() - inicio < 1.0
    assert i18n._pelo_molde("x" * 301, "en") is None


def test_aud195_molde_d_so_casa_numero():
    assert traduzir_html("<span>abc fora do padrao</span>", "en") == "<span>abc fora do padrao</span>"
    assert traduzir_html("<span>-3 fora do padrao</span>", "en") == "<span>-3 out of pattern</span>"


def test_aud196_script_com_menor_que_nao_desliga_o_resto():
    pagina = ("<script>if (a<b && c<d) { x(); }</script><h3>Sessao</h3>"
              "<style>p<q{}</style><p>Senha</p>")
    en = traduzir_html(pagina, "en")
    assert "<h3>Session</h3>" in en and "<p>Password</p>" in en
    assert "if (a<b && c<d) { x(); }" in en


def test_aud196_atributo_em_area_de_dado_fica_como_veio():
    pagina = ("<code title='Ajuda'><span title='Ajuda'>x</span></code>"
              "<pre><a aria-label='Ajuda'>y</a></pre><a title='Ajuda'>z</a>")
    en = traduzir_html(pagina, "en")
    assert en.count("'Ajuda'") == 3 and "title='Help'>z" in en


def test_aud197_moldes_imutaveis_e_montados_uma_vez():
    import threading
    from src.core import i18n
    i18n._MOLDES = None
    vistos = []
    fios = [threading.Thread(target=lambda: vistos.append(i18n._moldes())) for _ in range(8)]
    for f in fios:
        f.start()
    for f in fios:
        f.join()
    assert isinstance(vistos[0], tuple) and all(v is vistos[0] for v in vistos)


def test_lista_de_palavras_do_host_nao_e_traduzida():
    """AUD-255: in a "; " list, a single catalogue word is still host data."""
    from src.core.i18n import _valor_no_idioma
    assert _valor_no_idioma("Senha; Usuario", "en", 0) == "Senha; Usuario"
