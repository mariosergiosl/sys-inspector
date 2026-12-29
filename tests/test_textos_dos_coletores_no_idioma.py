# ==============================================================================
# FILE: tests/test_textos_dos_coletores_no_idioma.py
# DESCRIPTION: [REV-043, REV-045, REV-055] Recommendations of the collectors, detections
#              and correlations, and the descriptions of the collector and detection
#              findings, appear in the screen language. A description ending in a
#              variable sentence ("... %s") has one catalogue entry per variant. The texts stored in Portuguese have English in the
#              catalogue; those stored in English show in Portuguese on the Portuguese
#              screen, without changing the stored text.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Collector finding texts in the screen language."""

import ast
import glob
import io
import os
import sys

import pytest

from src.core import i18n
from src.core.textos_do_agente import ACHADOS_COM_MOLDE

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PT, EN = "pt-BR", "en"


def _cadeia(no):
    """Text of a string literal node, or None (Python 3.6 parses it as ast.Str)."""
    if sys.version_info < (3, 8):
        return no.s if isinstance(no, ast.Str) else None
    return no.value if isinstance(no, ast.Constant) and isinstance(no.value, str) else None


def _textos(no):
    """Constant strings (template side of %) of the expression."""
    if _cadeia(no) is not None:
        return [_cadeia(no)]
    if isinstance(no, ast.BinOp) and isinstance(no.op, ast.Mod):
        return _textos(no.left)
    if isinstance(no, ast.IfExp):
        return _textos(no.body) + _textos(no.orelse)
    return []


def _ultimo_argumento(no):
    """Right side of "template % values": the last value."""
    direita = no.right
    return direita.elts[-1] if isinstance(direita, ast.Tuple) else direita


def _variantes(arvore, no):
    """
    Sentences that can fill the final %s of a description: the constants of the last
    value, or of every assignment of the variable that holds it.
    """
    ultimo = _ultimo_argumento(no)
    if isinstance(ultimo, ast.Name):
        return [t for n in ast.walk(arvore) if isinstance(n, ast.Assign) and len(n.targets) == 1
                and getattr(n.targets[0], "id", "") == ultimo.id for t in _textos(n.value)]
    return _textos(ultimo)


def _expande(arvore, alvo):
    """Texts of the expression; a description ending in a variable sentence gives one per variant."""
    saida = []
    for no in [alvo.body, alvo.orelse] if isinstance(alvo, ast.IfExp) else [alvo]:
        for texto in _textos(no):
            if (texto.endswith("%s") and isinstance(no, ast.BinOp) and texto not in i18n.INGLES
                    and texto not in i18n.FRASES_EM_INGLES):
                saida.extend(texto[:-2] + v for v in _variantes(arvore, no))
            else:
                saida.append(texto)
    return saida


# [F-480] English of the credential file template: translated by the template of the agent.
COM_MOLDE_DO_AGENTE = frozenset(i18n.INGLES[m] for par in ACHADOS_COM_MOLDE for m in par)


def _textos_dos_coletores():
    """(file, text) of every recommendation and of every collector and detection description."""
    arquivos = (glob.glob(os.path.join(RAIZ, "src", "collectors", "*.py"))
                + glob.glob(os.path.join(RAIZ, "src", "detections", "*.py"))
                + [os.path.join(RAIZ, "src", "core", "correlation.py"),
                   os.path.join(RAIZ, "src", "core", "scap.py")])
    saida = []
    for arq in sorted(arquivos):
        descricoes = os.sep + "collectors" + os.sep in arq or os.sep + "detections" + os.sep in arq
        arvore = ast.parse(io.open(arq, encoding="utf-8").read())
        for no in ast.walk(arvore):
            alvo = None
            if isinstance(no, ast.keyword) and (no.arg == "recommendation"
                                                or (descricoes and no.arg == "description")):
                alvo = no.value
            elif isinstance(no, ast.Assign) and len(no.targets) == 1:
                nome = getattr(no.targets[0], "id", "")
                if nome == "recomendacao" or (descricoes and nome == "description"):
                    alvo = no.value
            if alvo is not None:
                saida.extend((os.path.basename(arq), t) for t in _expande(arvore, alvo)
                             if t not in COM_MOLDE_DO_AGENTE)
    return saida


TEXTOS = _textos_dos_coletores()


def _amostra(molde):
    """Template filled with sample values."""
    return molde.replace("%s", "valor1").replace("%d", "7")


def test_os_textos_foram_encontrados():
    """The search itself works: without texts, the other tests would pass empty."""
    assert len(TEXTOS) >= 85
    assert any(t.endswith("causa provavel, um kernel compilado neste host.") for _a, t in TEXTOS)
    assert any(t.startswith("Local accounts read") for _a, t in TEXTOS)
    assert any(t.startswith("Flagged by:") for _a, t in TEXTOS)
    assert any(t.startswith("Capturar a memoria do processo") for _a, t in TEXTOS)


@pytest.mark.parametrize("arquivo,texto", TEXTOS, ids=["%s:%s" % (a, t[:40]) for a, t in TEXTOS])
def test_todo_texto_do_coletor_tem_os_dois_idiomas(arquivo, texto):
    """
    Each text is a catalogue key (stored in Portuguese, with English) or a text stored in
    English with Portuguese. Before the fix, 9 recommendations stored in English and 28
    persistence descriptions showed in English on the Portuguese screen, and 13
    recommendations stored in Portuguese showed in Portuguese on the English one.
    """
    amostra = _amostra(texto)
    if texto in i18n.INGLES:
        ingles = i18n.traduzir_frase(amostra, EN)
        assert ingles != amostra and all(ord(c) < 128 for c in ingles), texto
    else:
        assert texto in i18n.FRASES_EM_INGLES, texto
        assert i18n.traduzir_frase(amostra, PT) != amostra, texto
        assert i18n.traduzir_frase(amostra, EN) == amostra, texto


def test_frases_em_ingles_mantem_os_valores():
    for ingles, pt in i18n.FRASES_EM_INGLES.items():
        assert ingles.count("%s") == pt.count("%s") and ingles.count("%d") == pt.count("%d"), ingles
        assert all(ord(c) < 128 for c in ingles), ingles


def test_motivos_da_persistencia_no_idioma():
    """The reasons are fixed labels of the agent (_escalate) and change language too."""
    texto = "Flagged by: world-writable, hidden name, modified in the last 24h."
    assert i18n.traduzir_frase(texto, PT) == (
        "Sinalizado por: grav\u00e1vel por qualquer usu\u00e1rio, nome oculto, "
        "modificado nas \u00faltimas 24h.")
    assert i18n.traduzir_frase(texto, EN) == texto
    fonte = io.open(os.path.join(RAIZ, "src", "collectors", "persistence.py"), encoding="utf-8").read()
    for motivo in i18n.MOTIVOS_EM_INGLES:
        assert 'reasons.append("%s")' % motivo in fonte, motivo


def test_dado_do_host_nao_e_traduzido():
    """User name and counts go in as they came; an unknown reason stays as it came."""
    texto = ("Authorized SSH keys for user 'testmec3' flagged by: modified in the last 24h. "
             "Adding a key is the most common way to keep persistent remote access.")
    pt = i18n.traduzir_frase(texto, PT)
    assert "'testmec3'" in pt and "modificado nas \u00faltimas 24h" in pt
    assert i18n.traduzir_frase("Flagged by: something else.", PT) == "Sinalizado por: something else."
    pt = i18n.traduzir_frase("User 'hidden name' accepts 3 SSH key(s) for remote login. "
                             "Confirm every key belongs to an authorized operator.", PT)
    assert "'nome oculto'" not in pt and "3 chave(s)" in pt


def test_card_do_achado_no_idioma_da_tela():
    """The description and the recommendation of the card change with the screen language."""
    html = ("<div class=\"fnd-desc\">Cron/at entry flagged by: modified in the last 24h.</div>"
            "<div class='fnd-rec'><b>Acao recomendada:</b> Verify the scheduled command and who installed it.</div>")
    pt = i18n.traduzir_html(html, PT)
    assert "Entrada de cron/at sinalizada por: modificado nas \u00faltimas 24h." in pt
    assert "Conferir o comando agendado e quem o instalou." in pt
    en = i18n.traduzir_html(
        "<td>Capturar a memoria do processo ANTES de qualquer acao: encerra-lo apaga exatamente o conteudo que "
        "provaria a injecao. Comparar as regioes com as de um processo equivalente sabidamente integro.</td>", EN)
    assert "Capture the process memory BEFORE any action" in en
