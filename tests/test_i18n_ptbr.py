# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_i18n_ptbr.py
# DESCRIPTION: pt-BR catalog of the interface (round I, F-062). The base text
#              stays US-ASCII and is the key; PORTUGUES gives the accented
#              form shown on the screen in pt-BR. Every text marked with t()
#              in src/ that carries a word known to need an accent must have
#              its pt-BR entry, so a screen never shows "nao" or "relatorio".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import io
import os
import re
import unicodedata

from src.core import i18n

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Words of the base text that, on the pt-BR screen, always carry an accent.
SEM_ACENTO = {
    "acao", "acoes", "nao", "relatorio", "relatorios", "cenario", "cenarios", "retencao",
    "saude", "usuario", "usuarios", "pagina", "codigo", "descricao", "configuracao",
    "custodia", "calendario", "tecnico", "tecnica", "ultima", "ultimo", "proximo",
    "sugestoes", "metricas", "situacao", "execucao", "gravacao", "conteudo", "historico",
    "invalido", "possivel", "memoria", "critico", "critica", "conferencia", "periodo",
    "vulnerabilidades", "exportacao", "exportacoes", "evidencia", "evidencias",
}


def _sem_acento(texto):
    return "".join(c for c in unicodedata.normalize("NFKD", texto)
                   if not unicodedata.combining(c))


def textos_t_de_src():
    """Todo literal passado a t(...) em src/."""
    achados = set()
    for raiz, _dirs, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if not nome.endswith(".py"):
                continue
            fonte = io.open(os.path.join(raiz, nome), encoding="utf-8").read()
            for no in ast.walk(ast.parse(fonte)):
                if not (isinstance(no, ast.Call) and getattr(no.func, "id", "") == "t" and no.args):
                    continue
                valor = getattr(no.args[0], "value", getattr(no.args[0], "s", None))
                if isinstance(valor, str):
                    achados.add(valor)
    return achados


def test_t_em_portugues_devolve_o_texto_acentuado():
    assert i18n.t("Saude", "pt-BR") == "Sa\u00fade"
    assert i18n.t("Relatorio executivo", "pt-BR") == "Relat\u00f3rio executivo"
    assert i18n.t("Saude", "en") == "Health"
    assert i18n.t("frase fora do catalogo", "pt-BR") == "frase fora do catalogo"


def test_valor_acentuado_volta_exatamente_a_chave():
    """The accent is the only adjustment: without it, the text is the same as the key."""
    for chave, valor in i18n.PORTUGUES.items():
        assert valor != chave, chave
        assert _sem_acento(valor) == chave, chave
        assert all(ord(c) < 128 for c in chave), chave


def test_toda_entrada_pt_br_tem_ingles():
    assert sorted(k for k in i18n.PORTUGUES if k not in i18n.INGLES) == []


def test_fonte_do_catalogo_em_ascii():
    fonte = io.open(os.path.join(RAIZ, "src", "core", "i18n.py"), encoding="utf-8").read()
    assert all(ord(c) < 128 for c in fonte)


def test_todo_texto_marcado_em_src_tem_ingles():
    """The old test scanned three files; 54 texts of other screens came out in Portuguese in EN."""
    assert sorted(x for x in textos_t_de_src() if x not in i18n.INGLES) == []


def test_texto_marcado_com_palavra_acentuavel_tem_entrada_pt_br():
    faltando = sorted(
        x for x in textos_t_de_src()
        if SEM_ACENTO & set(w.lower() for w in re.findall(r"[A-Za-z]+", x))
        and x not in i18n.PORTUGUES)
    assert faltando == []


# ------------------------------------------------------------------------------
# [F-514] Every sentence of the catalogue, not only the ones passed to t()
# ------------------------------------------------------------------------------
# Words with two spellings, where the sentence tells which one it is. Each pattern is a wrong reading.
ERRADAS = re.compile(
    r"\b(?:isso|isto|n\u00e3o|tamb\u00e9m|sozinho|o que|e|cada (?!ciclo)\w+) e (?:o|a|um|uma|ind\u00edcio|raro|neutro|t\u00e9cnica)\b"
    r"|\banalise d|\bchave publica\b|\bassinatura valida\b|\bem media\b|\bunica\b|\bfrente as\b"
    r"|\b(?:processo|pacote|host|motivo|pedido|forense|valor|que) esta (?:em|n\w|execut\w+|inst\w+|lig\w+|obs\w+)\b", re.I)


def _em_portugues():
    chaves = set(i18n.INGLES) | set(i18n.PORTUGUES)
    return [i18n.t(k, i18n.PT) for k in chaves] + [i18n.traduzir_frase(k, i18n.PT) for k in i18n.FRASES_EM_INGLES]


def test_catalogo_inteiro_sai_acentuado():
    """242 texts of a report came without accents: the check only knew 43 words, in the texts of t()."""
    faltam = []
    for texto in _em_portugues():
        palavras = set(re.findall(r"(?<![\w./-])[a-z]+(?![\w/-]|\.\w)", texto.lower()))
        ruins = palavras & set(i18n._ACENTOS_DO_CATALOGO)
        if ruins:
            faltam.append((sorted(ruins), texto[:90]))
    assert not faltam, faltam[:10]


def test_palavras_de_duas_grafias_na_frase_certa():
    assert [t for t in _em_portugues() if ERRADAS.search(t)] == []
    assert i18n.t("O que e a matriz ATT&CK", i18n.PT) == "O que \u00e9 a matriz ATT&CK"


def test_acento_do_catalogo_nao_alcanca_o_dado_do_host():
    """A value inside a template, and a text that is no key, stay as they came."""
    chave = next(k for k in i18n.INGLES if k.count("%s") == 1 and "nao" in k and len(k) > 40)
    saida = i18n.traduzir_frase(chave % "execucao-memoria nao", i18n.PT)
    assert "execucao-memoria nao" in saida and "n\u00e3o" in saida
    assert i18n.traduzir_frase("servico memoria", i18n.PT) == "servico memoria"
    assert i18n.t("memoria do servico", i18n.EN) == "memoria do servico"


def test_resultado_do_pedido_na_lista_de_comandos():
    """The list of commands showed the answer of the agent as stored, in Portuguese on both languages."""
    from src.controllers import server_controller as sc
    falhou = {"command": "scap", "result": "avaliacao nao executada: oscap ausente no host"}
    antes = i18n.atual()
    try:
        i18n.definir(i18n.EN)
        assert sc._resultado_do_comando(falhou).startswith("evaluation not run: ")
        i18n.definir(i18n.PT)
        assert sc._resultado_do_comando(falhou).startswith("avalia\u00e7\u00e3o n\u00e3o executada: ")
        assert sc._resultado_do_comando({"command": "capture", "result": None}) == ""
    finally:
        i18n.definir(antes)


def test_textos_que_ficavam_fora_do_catalogo():
    for texto in ("a base nao cita esta tecnica", "CPU media", "remover o adversario da rede ou do sistema",
                  "20 subcategoria(s) do CSF 2.0, 79 item(ns) da ISO/IEC 27001:2022, 71 requisito(s) do PCI DSS",
                  "Cr\u00edtica: 3 achado(s) na ultima captura"):
        pagina = "<p>%s</p>" % texto
        assert i18n.traduzir_html(pagina, i18n.EN) != pagina
        assert not re.search(r"\b(nao|tecnica|media|adversario|ultima)\b", i18n.traduzir_html(pagina, i18n.PT))


def test_dado_do_host_mantem_o_acento_que_tem():
    """A sentence already accented matched the template without accents, and the host data lost them."""
    chave = "Referencia: %s, captura #%s, escolhida por %s em %s; %s."
    selo = i18n.t("resumo e custodia da captura de referencia conferidos", i18n.PT)
    pronto = i18n.t(chave, i18n.PT) % ("esta\u00e7\u00e3o-jo\u00e3o", 7, "jos\u00e9", "2026-12-23", selo)
    assert i18n.traduzir_html("<p>%s</p>" % pronto, i18n.PT) == "<p>%s</p>" % pronto
    ingles = i18n.traduzir_html("<p>%s</p>" % pronto, i18n.EN)
    assert "esta\u00e7\u00e3o-jo\u00e3o" in ingles and "jos\u00e9" in ingles and "chosen by" in ingles


def test_descricao_com_a_frase_do_pacote_sai_em_portugues():
    """The collector joins the sentence about the package to the description; the pair stayed in English."""
    import ast
    import os
    from src.collectors import persistence
    from src.core.findings import SEV_HIGH, SRC_PERSISTENCE, Finding
    casos = [{"package": None}, {"package": "cron", "packaged": True, "verified": None},
             {"package": "cron", "packaged": True, "verified": True},
             {"package": "cron", "packaged": True, "verified": False, "issues": ["size", "digest"]}]
    base = "Baseline count of systemd units outside package directories."
    antigo = persistence.describe_provenance
    try:
        for caso in casos:
            persistence.describe_provenance = lambda _p, c=caso: c
            achado = persistence._apply_provenance(
                Finding("x", SEV_HIGH, SRC_PERSISTENCE, description=base), "/etc/x")
            tela = i18n.traduzir_html("<p>%s</p>" % achado.description, i18n.PT)
            assert "This " not in tela and "Contagem" in tela and "pacote" in tela, tela
            assert caso["package"] is None or "cron" in tela
            assert i18n.traduzir_html("<p>%s</p>" % achado.description, i18n.EN) == "<p>%s</p>" % achado.description
    finally:
        persistence.describe_provenance = antigo
    # Every fixed description of this collector has its Portuguese text, or the pair would not change.
    fonte = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "src", "collectors", "persistence.py")
    with io.open(fonte, encoding="utf-8") as f:
        arvore = ast.parse(f.read())
    for no in ast.walk(arvore):
        if isinstance(no, ast.keyword) and no.arg == "description":
            texto = getattr(no.value, "value", getattr(no.value, "s", None))
            if isinstance(texto, str) and texto:
                assert i18n.traduzir_frase(texto, i18n.PT) != texto, texto


def test_como_resolver_traduz_para_que_serve_o_pacote():
    frase = "oscap (avaliacao de conformidade (OpenSCAP)): instalar no host com 'zypper install openscap-utils'."
    assert "avalia\u00e7\u00e3o de conformidade" in i18n.traduzir_frase(frase, i18n.PT)
    assert "compliance evaluation" in i18n.traduzir_frase(frase, i18n.EN)
