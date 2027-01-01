# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_ui_ajustes_2026_08_20.py
# DESCRIPTION: Locks the 16 interface adjustments requested in screenshots of 2026-08-20 (items F-219 to F-239).
#
# WHY: A screen adjustment has no obvious behavior test, and so it is what regresses most silently: someone touches the
#      CSS
# months later, the border comes back, and nobody notices until the screen is opened again on review. These tests look
# at
# the GENERATED HTML/CSS and fail when the request is undone.
#
# Each test cites the item and what was requested, so whoever sees it fail knows whether they are breaking a request or
# fixing a mistake.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(caminho):
    with io.open(os.path.join(RAIZ, caminho), encoding="utf-8",
                 errors="replace") as fh:
        return fh.read()


# ------------------------------------------------------------------------------
# MANAGER SCREEN
# ------------------------------------------------------------------------------

def test_f221_botoes_de_navegacao_sem_borda():
    """F-221: the five top buttons drew rectangles competing with the table. The highlight now comes from the color."""
    src = _fonte("src/controllers/server_controller.py")
    assert ".navlink{" in src
    trecho = src[src.index(".navlink{"):src.index(".navlink{") + 260]
    assert "border:1px solid transparent" in trecho, (
        "a borda solida do .navlink voltou (F-221)")


def test_f222_hover_da_linha_nao_move_nada():
    """F-222: `transform:scale` shifted the row under the cursor at the moment of the click. Only the color changes."""
    src = _fonte("src/controllers/server_controller.py")
    assert "tr:hover {{ background: #2a2d2e !important; }}" in src, (
        'the Manager row hover changed shape')
    assert "transform: scale(1.01)" not in src, (
        'the scale animation on hover came back (F-222)')


def test_f224_severidades_num_bloco_unico():
    """F-224: four wide columns for four one-digit numbers became a single cell."""
    src = _fonte("src/controllers/server_controller.py")
    assert "class='sev-bloco'" in src
    assert ".sev-cel {{" in src
    for antigo in ('title="Achados criticos na ultima captura">Crit<',
                   '>High<', '>Med<', '>Low<'):
        assert antigo not in src, (
            "as colunas separadas de severidade voltaram (F-224): %s" % antigo)


def test_f226_status_nomeia_o_agente_e_diz_desde_quando():
    """F-226: a green dot did not say WHOSE state it was nor since when."""
    src = _fonte("src/controllers/server_controller.py")
    assert "Status do agente" in src, 'the header does not say the status belongs to the agent'
    assert "agente ativo" in src and "agente mudo" in src
    assert "falou ha %s" in src, 'the last contact does not appear in the cell'


def test_f227_todos_os_nomes_e_enderecos_atravessam_ate_a_tela():
    """
    F-227: the collector already gathered all the names, but none of it reached the hosts screen. The test follows the
    whole
    slice, because breaking at any point of the path gives the same symptom on screen: a single name.
    """
    outbox = _fonte("src/core/outbox.py")
    assert '"hostnames": nomes' in outbox and '"ip_addresses": enderecos' in outbox, (
        'the agent stopped sending the extended identity')

    db = _fonte("src/core/database.py")
    assert '("hostnames", "TEXT")' in db and '("ip_addresses", "TEXT")' in db, (
        'the columns vanished from the stored ALTER')
    assert "a.hostnames, a.ip_addresses" in db, (
        'the hosts query stopped bringing the fields')

    server = _fonte("src/controllers/server_controller.py")
    assert 'hostnames=host.get("hostnames")' in server, (
        'the server receives and does not persist')
    assert "outros_nomes" in server and "outros_ips" in server, (
        'the screen went back to showing only the main name')


def test_f227_lista_vazia_nao_apaga_identidade_ja_guardada():
    """
    An old agent, which does not send these fields yet, must not wipe what is already in the database at each
    check-in. That
    is why the test is truthy, and not 'is not None' as in the numeric fields that accept zero.
    """
    db = _fonte("src/core/database.py")
    trecho = db[db.index("if hostnames:"):db.index("if hostnames:") + 400]
    assert "if hostnames:" in trecho and "if ip_addresses:" in trecho


def test_f228_bloco_do_agente_tem_identificacao_propria():
    """F-228: Last Seen, Next, Uptime and Status answer the same question and read as independent columns."""
    src = _fonte("src/controllers/server_controller.py")
    assert 'class="grp-agente"' in src
    # [UX-028] Revised on 2026-12-02: objective label.
    assert "Estado do agente" in src
    assert src.count('class="col-agente"') >= 4, (
        "as colunas do bloco perderam a marcacao comum")


def test_f230_tabela_ocupa_a_largura_da_tela():
    """F-230: 90% width plus 30px of margin left empty strips on both sides."""
    src = _fonte("src/controllers/server_controller.py")
    assert "width: 100%; margin: 12px 0 30px 0" in src, (
        "a tabela da Manager voltou a desperdicar as laterais (F-230)")


# ------------------------------------------------------------------------------
# RELATORIO
# ------------------------------------------------------------------------------

def test_f231_e_f232_barra_do_relatorio():
    """F-231: lower bar. F-232: icons without a box and the button with the name of the DESTINATION."""
    src = _fonte("src/controllers/server_controller.py")
    assert "&larr; Manager</a>" in src, (
        'the button is called Fleet again (F-232)')
    assert "&larr; Fleet</a>" not in src
    assert 'padding:4px 16px; display:flex' in src, "a barra voltou a ser alta"
    assert 'border:1px solid #4ec9b0; ' not in src, (
        'the back button border reappeared (F-232)')


def test_f235_relatorio_identifica_o_host_como_a_manager():
    """
    F-235: the report is the document that leaves here; it must not identify the host less precisely than the panel.
    """
    src = _fonte("src/exporters/html_report.py")
    # Since 2026-11-23 the value goes through _esc (SEC-002); the FQDN is still the first choice.
    assert "HOSTNAME=_esc((inventory.get('os') or {}).get('fqdn')" in src, (
        'the report went back to showing only the short name (F-235)')


def test_f220_inventario_tem_controle_de_recolher():
    """
    F-220: the block of the three boxes takes half of the usable height and almost never changes during an analysis.
    """
    css = _fonte("src/exporters/web_assets.py")
    assert 'id="bloco-inventario"' in css
    assert 'onclick="alternarInventario()"' in css
    assert "function alternarInventario()" in css
    assert ".inv.oculto { display:none; }" in css
    assert "si_inv_oculto" in css, (
        'the state is no longer remembered between reports')


def test_f238_arvore_rola_nos_dois_eixos_com_cabecalho_junto():
    """
    F-238: without scrolling the table was cut and the data became unreachable. The header must live INSIDE the box
    that
    scrolls, otherwise horizontal scrolling misaligns title and column.
    """
    css = _fonte("src/exporters/web_assets.py")
    assert ".tabela-rolagem {" in css
    assert "overflow: auto" in css
    # [2026-08-20, second round] The header stopped being a flex div on top of the table and became a <thead> INSIDE it.
    # While
    # they were two elements, each attempt to align them opened a new mismatch: the colgroup against the divs, then
    # `min-width:100%` stretching only the body, then `table-layout:fixed` shrinking only the table. With a single
    # source of
    # geometry, header and body cannot disagree.
    assert "tbl-hdr" not in css, (
        'the div header came back; it misaligns with the body by construction')
    # The file has other <thead> elements (badge legend, score tooltip), so the search starts AFTER the scroll box, and
    # not at
    # the start of the file.
    i_caixa = css.index('class="tabela-rolagem"')
    i_thead = css.index("<thead>", i_caixa)
    i_tbody = css.index("{TABLE_ROWS}", i_caixa)
    assert i_caixa < i_thead < i_tbody, (
        'the <thead> left the scroll box, or the body (F-238)')
    assert css.count('data-col="--w-') == 12, (
        'the header columns lost the link to the variables')


def test_f219_larguras_do_relatorio_tem_fonte_unica():
    """
    F-219: the width of each column lived in TWO places (the header divs and the colgroup). Now both ends read the
    same
    variable, so dragging moves both by construction.
    """
    css = _fonte("src/exporters/web_assets.py")
    assert "--w-cmd:" in css, 'the width variables vanished'
    assert '<col width=' not in css, (
        'the colgroup has its own width again, outside the variable (F-219)')
    # After the header became a <thead>, the width is declared in ONE place (the colgroup) and the header only NAMES the
    # variable the handle moves, through data-col. Before there were two places writing the same number, and that is
    # what
    # misaligned.
    assert css.count("var(--w-") == 12, (
        'the colgroup is no longer the single source of the widths')
    assert css.count('data-col="--w-') == 12, (
        'the header lost the link to the width variables')


def test_f219_f223_um_mecanismo_de_arraste_para_as_duas_telas():
    """
    The same request made on different dates for different screens. Two implementations of the same behavior are the
    silent
    divergence this project has already paid dearly for.
    """
    css = _fonte("src/exporters/web_assets.py")
    assert "_JS_COLUNAS_CORE" in css
    assert 'JS_COLUNAS_AJUSTAVEIS = "<script>" + _JS_COLUNAS_CORE' in css
    server = _fonte("src/controllers/server_controller.py")
    assert "JS_COLUNAS_AJUSTAVEIS" in server, "a Manager perdeu o arraste"
    relatorio = _fonte("src/exporters/html_report.py")
    assert "_JS_COLUNAS_CORE" in relatorio, 'the report lost the dragging'
    assert 'data-col="--w-cmd"' in css, (
        'the report header lost the link to the variable')


def test_f223_manager_tem_alcas_e_largura_fixa():
    """F-223: without `table-layout:fixed` the browser recalculates everything and the drag does not stick."""
    src = _fonte("src/controllers/server_controller.py")
    assert "table-layout: fixed" in src
    assert src.count('class="col-grip"') >= 8, (
        'the resize handles vanished from the header (F-223)')
    # With `table-layout:fixed` what rules is the colgroup or the FIRST row. This table has a grouping row with colspan,
    # so
    # WITHOUT a colgroup the browser derived the widths from it and ignored the columns: the drag did not take and the
    # Action
    # column was squeezed.
    assert "--m-w-act:" in src, 'the Manager width variables vanished'
    assert 'style="width:var(--m-w-host)"' in src, (
        'the Manager colgroup vanished, and without it the widths do not apply')
    assert 'data-col="--m-w-' in src, (
        'the handles stopped moving the width variable')


def test_f237_e_f239_sem_espaco_desperdicado_no_relatorio():
    """
    F-237: the strip between the filter and the header was worth almost a process row. F-239: the side frame was width
    taken
    from the tree.
    """
    css = _fonte("src/exporters/web_assets.py")
    assert "margin-bottom:4px" in css, "a faixa acima da arvore voltou a crescer"
    assert ".table-container { padding: 0 0 12px 0; }" in css, (
        "a moldura lateral da tabela voltou (F-239)")
    assert re.search(r"^body \{[^}]*padding:0 8px", css, re.M), (
        'the report body has a 20px frame again (F-239)')


# ------------------------------------------------------------------------------
# BADGE REGISTRY: one signal, one drawing
# ------------------------------------------------------------------------------

def test_nenhum_icone_de_badge_se_repete():
    """
    [2026-08-20] The KEXEC_LOAD filter was reported as broken. It was not: `UNSAFE` and `KEXEC_LOAD` used THE SAME
    radioactive icon, and the symbol showed on a row that had no kexec at all. Clicking the filter returned empty, and
    from
    the screen there was no way to tell "no result" from "broken".

    Two signals with the same drawing are a single signal to the reader's eye, and a forensic report must not have two
    different facts with the same appearance. This test makes the next repeated icon break CI, instead of becoming an
    hour
    lost in investigation.
    """
    from src.core import badges as reg

    por_icone = {}
    for tag, dados in reg.TAG_MAP.items():
        por_icone.setdefault(dados[0], []).append(tag)
    repetidos = {i: t for i, t in por_icone.items() if len(t) > 1}
    assert not repetidos, (
        "icone(s) usados por mais de um sinal: %s"
        % "; ".join("%s -> %s" % (i, ", ".join(t))
                    for i, t in repetidos.items()))


def test_todo_badge_do_registro_tem_icone():
    """A signal without a drawing does not appear in the tree, and vanishes without warning."""
    from src.core import badges as reg

    sem = [t for t, d in reg.TAG_MAP.items() if not d[0].strip()]
    assert not sem, "sinais sem icone: %s" % ", ".join(sem)


def test_d020_blocos_de_detalhe_nunca_somem():
    """
    The four blocks of the detail panel ALWAYS appear, saying why they are empty when there is no data. Four
    violations were
    found looking at the screen on review, one at a time, which shows the rule only holds if something checks it.
    """
    fonte = _fonte("src/exporters/html_report.py")
    assert "def _bloco_vazio(" in fonte, 'the empty block helper vanished'
    # Nenhum dos quatro pode voltar a devolver string vazia.
    for bloco in ("Process Ancestry", "Executable Provenance",
                  "Security Forensics", "Probe Signals"):
        # The call may be on a single line or broken across several, so the search ignores the space between the
        # parenthesis and
        # the block name.
        padrao = r'_bloco_vazio\(\s*"%s"' % re.escape(bloco)
        assert re.search(padrao, fonte), (
            "o bloco %r voltou a sumir quando nao ha dado (D-020)" % bloco)
