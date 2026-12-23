# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_vocabulario_da_tela.py
# DESCRIPTION: Locks the interface vocabulary decided for the screens (F-252).
#
# WHY: On 2026-10-09 it was decided: "Frota" becomes "Hosts", "Laudo" becomes "Relatorio" (a "laudo" is the document the
# forensic expert signs, not what the tool generates), and "captura" and "coleta" are different things: CAPTURING is the
# agent obtaining data from the host; COLLECTING is the server receiving what the agent captured. Texts that described
# the
# agent side said "coleta" ("falha de coleta", "Momento da coleta", "coletado em", "nao coletado").
#
# This test reads the code strings through the syntax tree and ignores docstrings, log messages and CSS/HTML/JS
# comments,
# which do not appear on screen. Since 2026-12-22 (F-385) "laudo" is also gone from comments, docstrings and names
# of the code: test_nenhum_laudo_no_codigo below reads every versioned code file.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import io
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Files that produce what the operator sees.
ARQUIVOS_DE_TELA = [
    "src/controllers/server_controller.py",
    "src/exporters/html_report.py",
    "src/exporters/web_assets.py",
    "src/core/correlation.py",
    "src/core/badges.py",
    "src/core/risk.py",
]

PROIBIDOS = [
    (re.compile(r"\blaudos?\b", re.I), "laudo -> relatorio"),
    (re.compile(r"\bfrota\b", re.I), "frota -> hosts"),
    (re.compile(r"falha de coleta", re.I), "captura e do agente"),
    (re.compile(r"momento da coleta", re.I), "captura e do agente"),
    # "coletado em" left the list on 2026-10-10: after the bar started reading the AGENT date from custody, "coletado
    # em" is
    # the RIGHT text when only the server date is available. The test at the end of the file locks where it may appear.
    (re.compile(r"\bnao coletado\b", re.I), "captura e do agente"),
]

_COMENTARIO_CSS = re.compile(r"/\*.*?\*/", re.S)
_COMENTARIO_HTML = re.compile(r"<!--.*?-->", re.S)
# A whole JS comment line. Only the whole line: "//" in the middle of the line may be a URL (https://) inside visible
# text.
_COMENTARIO_JS = re.compile(r"^[ 	]*//.*$", re.M)
_METODOS_DE_LOG = {"debug", "info", "warning", "error", "critical",
                   "exception"}


def _texto(no):
    """Value of a string literal, in Python 3.6 (Str) and 3.8+ (Constant)."""
    if isinstance(no, ast.Constant) and isinstance(no.value, str):
        return no.value
    if hasattr(ast, "Str") and isinstance(no, getattr(ast, "Str")):
        return no.s
    return None


def _strings_de_tela(caminho):
    """Strings of the file that may reach the screen, with the line of each one."""
    with io.open(os.path.join(RAIZ, caminho), encoding="utf-8") as fh:
        arvore = ast.parse(fh.read())
    ignorar = set()
    for no in ast.walk(arvore):
        corpo = getattr(no, "body", None)
        if isinstance(corpo, list) and corpo and isinstance(corpo[0], ast.Expr):
            ignorar.add(id(corpo[0].value))          # docstring
        if isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute) \
                and no.func.attr in _METODOS_DE_LOG:
            for sub in ast.walk(no):
                ignorar.add(id(sub))  # log message
    for no in ast.walk(arvore):
        valor = _texto(no)
        if valor is None or id(no) in ignorar:
            continue
        valor = _COMENTARIO_JS.sub(" ", _COMENTARIO_CSS.sub(" ", valor))
        valor = _COMENTARIO_HTML.sub(" ", valor)
        yield getattr(no, "lineno", 0), valor


def test_a_tela_usa_o_vocabulario_decidido():
    """REPROVA A VERSAO ANTERIOR: a tela dizia Frota, laudo e coleta."""
    achados = []
    for caminho in ARQUIVOS_DE_TELA:
        for linha, valor in _strings_de_tela(caminho):
            for padrao, motivo in PROIBIDOS:
                m = padrao.search(valor)
                if m:
                    achados.append("%s:%d '%s' (%s)"
                                   % (caminho, linha, m.group(0), motivo))
    assert not achados, "vocabulario antigo na tela:\n" + "\n".join(achados)


def test_o_botao_de_navegacao_diz_manager():
    """
    The main button said "Hosts" since 2026-10-09 (it replaced the old word for
    the set of machines). In 2026-12-22 the navigation design of 2.1.0 (D-070) renamed it
    "Manager", the name of the screen it opens; the old word must not come back.
    """
    with io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"),
                 encoding="utf-8") as fh:
        fonte = fh.read()
    assert '("&#127968;", "/", "Manager")' in fonte
    assert '("&#127968;", "/", "Frota")' not in fonte


def test_o_log_do_servidor_tambem_deixou_frota():
    """
    Changing this log message was also allowed (2026-10-09); it appears at each start of a server without
    authentication.
    """
    with io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"),
                 encoding="utf-8") as fh:
        fonte = fh.read()
    assert "coleta inteira da frota" not in fonte
    # On 2026-12-02 (F-449) the message left together with the open panel; no log message uses "frota" again.
    assert "frota" not in "".join(l for l in fonte.splitlines() if "logger." in l)


def test_coletado_em_so_quando_falta_a_data_do_agente():
    """
    Collision found on 2026-10-10: the lock forbade "coletado em" and the bar started using it correctly. It may only
    appear
    in the branch where the capture does not carry the agent instant.
    """
    with io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"),
                 encoding="utf-8") as fh:
        fonte = fh.read()
    assert fonte.count('rotulo = "coletado em"') == 1
    trecho = fonte.split('rotulo = "coletado em"')[0].rsplit("if capturado:", 1)[1]
    assert "else:" in trecho, "'coletado em' outside the branch without an agent date"


# Dash: requested on 2026-10-10 ("avoid using a dash in any text"), seen in "nada preservado -- nada do artefato foi
# retido". In the first version of this lock the dash ALONE, as the value of an empty field (the "looked and there was
# nothing" state of D-020), passed as a symbol. It was corrected the same day: an empty field is never left without
# information, and the dash that means "nothing found" now says that in full. The lock now fails on ANY dash in screen
# text.
_TRAVESSAO = re.compile("&mdash;|&#8212;|\u2014")


def _strings_de_todo_src():
    """Screen strings of all src modules, with the file of each one."""
    for raiz_dir, _d, nomes in os.walk(os.path.join(RAIZ, "src")):
        for nome in sorted(nomes):
            if not nome.endswith(".py"):
                continue
            caminho = os.path.relpath(os.path.join(raiz_dir, nome), RAIZ)
            for linha, valor in _strings_de_tela(caminho):
                yield caminho, linha, valor


def test_nenhum_travessao_na_tela():
    """
    FAILS ON THE TWO PREVIOUS VERSIONS: five texts used the dash as a separator, and fifteen empty fields showed only
                                        the dash.
    """
    achados = []
    for caminho, linha, valor in _strings_de_todo_src():
        m = _TRAVESSAO.search(valor)
        if m:
            achados.append("%s:%d %r" % (caminho, linha, m.group(0)))
    assert not achados, "travessao na tela:\n" + "\n".join(achados)


def test_encaminhamento_para_analise_e_nao_bancada():
    """
    FAILS ON 1.4.0: the block of each finding said "Encaminhamento a bancada". "Encaminhamento para analise" was
    requested
    (2026-10-10), and "bancada" also left the other screen texts.
    """
    achados = []
    for caminho, linha, valor in _strings_de_todo_src():
        if re.search(r"\bbancada\b", valor, re.I):
            achados.append("%s:%d" % (caminho, linha))
    assert not achados, "'bancada' na tela:\n" + "\n".join(achados)
    with io.open(os.path.join(RAIZ, "src/exporters/html_report.py"),
                 encoding="utf-8") as fh:
        assert "Encaminhamento para analise" in fh.read()


# Files where "laudo" is data, not vocabulary: the rule itself, the assert that checks report texts and the
# backlog table generator, which classifies Portuguese backlog lines that still say it.
LAUDO_PERMITIDO = {"tests/test_vocabulario_da_tela.py", "tests/test_relatorios.py", "tools/gerar_tabela_backlog.py"}


def test_nenhum_laudo_no_codigo():
    """
    F-385: on 2026-12-22 "laudo" was still in 20 code files (comments, docstrings, function, variable and file
    names). Every versioned Python, shell, C and JavaScript file under src, tests, tools and main.py is read.
    """
    import subprocess
    try:
        arquivos = subprocess.check_output(["git", "ls-files", "src", "tests", "tools", "main.py"],
                                           cwd=RAIZ, universal_newlines=True).split()
    except (OSError, subprocess.CalledProcessError):
        arquivos = []
        for base in ("src", "tests", "tools"):
            for raiz, _d, nomes in os.walk(os.path.join(RAIZ, base)):
                arquivos.extend(os.path.relpath(os.path.join(raiz, n), RAIZ).replace(os.sep, "/") for n in nomes)
        arquivos.append("main.py")
    achados = []
    for rel in arquivos:
        if rel in LAUDO_PERMITIDO or not rel.endswith((".py", ".sh", ".bash", ".c", ".h", ".js")):
            continue
        caminho = os.path.join(RAIZ, rel)
        if not os.path.isfile(caminho):
            continue
        with io.open(caminho, encoding="utf-8", errors="replace") as fh:
            for n, linha in enumerate(fh, 1):
                if re.search(r"laudo", linha, re.I):
                    achados.append("%s:%d" % (rel, n))
    assert achados == [], achados
