# ==============================================================================
# FILE: tests/test_acentos_e_literais_de_script.py
# DESCRIPTION: [AUD-236] The automatic accents of the report prose leave names
#              alone (file names, paths, hyphenated words), script literals that
#              are status codes or English labels are not translated, and the
#              notices built from parts get the accents except in host data.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Accents of the prose and literals of the scripts."""

import types

from src.core import i18n
from src.reports import saidas

PT, EN = "pt-BR", "en"


def test_acentua_a_prosa():
    assert i18n.acentuar("acao do usuario ate o fim.", PT) == (
        "a\u00e7\u00e3o do usu\u00e1rio at\u00e9 o fim.")
    assert i18n.acentuar("ACAO", PT) == "A\u00c7\u00c3O"
    assert i18n.acentuar("acao do usuario", EN) == "acao do usuario"


def test_nao_acentua_nome_de_arquivo_caminho_nem_palavra_com_hifen():
    """Before: 'cenario.yaml' became 'cen\u00e1rio.yaml', '/var/lib/acao' and 'usuario-x' changed too."""
    for nome in ("cenario.yaml", "/var/lib/acao", "usuario-x", "x-usuario", "relatorio/acao/1"):
        assert i18n.acentuar("arquivo %s aqui" % nome, PT) == "arquivo %s aqui" % nome, nome


def test_ponto_final_continua_acentuando():
    assert i18n.acentuar("Fim da avaliacao.", PT) == "Fim da avalia\u00e7\u00e3o."


def test_literal_de_script_com_codigo_de_estado_fica_como_veio():
    """A JS comparison with 'DONE' broke on the Portuguese screen if the literal became 'CONCLU\u00cdDO'."""
    pagina = "<script>if (s === 'DONE' || s === 'PENDING') { x('Findings'); }</script>"
    assert i18n.traduzir_html(pagina, PT) == pagina


def test_aviso_por_partes_acentua_o_texto_e_preserva_o_dado():
    rel = types.SimpleNamespace(partes_dos_avisos={
        "aviso": ("Sem avaliacao no host %s: %s", ("usuario-acao", "falta de acao"), (0,))})
    anterior = i18n.atual()
    i18n.definir(PT)
    try:
        saida = saidas._aviso_no_idioma(rel, "aviso")
    finally:
        i18n.definir(anterior)
    assert "usuario-acao" in saida
    assert "falta de a\u00e7\u00e3o" in saida
    assert "avalia\u00e7\u00e3o" in saida


def test_catalogo_em_portugues_sem_palavras_sem_acento_inequivocas():
    """
    [AUD-240] Entries of the Portuguese catalogue were partly accented ('so', 'proximo',
    'modulo', 'laboratorio', 'trafego', 'invalida'). Only words with one reading are
    checked; 'e' and 'esta' can be the word itself.
    """
    import re
    palavras = re.compile(r"(?<![\w./-])(so|proxim[oa]s?|tambem|modulos?|ja|apos|binarios?|laboratorio|"
                          r"trafego|entao|invalida|demonstracao)(?![\w/-]|\.\w)", re.I)
    restantes = [v[:60] for k, v in i18n.PORTUGUES.items() if v != k and palavras.search(v)]
    assert not restantes, restantes
