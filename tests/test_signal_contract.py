# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_signal_contract.py
# DESCRIPTION: No detected signal may disappear on the way to the screen.
#
# WHY: The test scenario (chaos_maker) is the thermometer of the tool: it is with it that detection is checked. If a
#      signal
# is lost between the collector and the report, the thermometer starts lying, and every measurement made with it loses
# value.
#
# That is what happened with the DELETED label. The collector detected the binary deleted from disk, the data crossed
# encryption, the network and the database intact, and rendering discarded it because there was no matching entry in the
# badge map. The loop did "if tag in tag_map", so the loss was COMPLETELY silent: no error, no warning, only absence.
# For
# whoever read the report, "no badge" is indistinguishable from "nothing detected", which is the worst possible failure
# in
# a forensic tool.
#
# The tests below compare the two ends directly from the source code, and not from a hand-kept list, because a manual
# list
# ages silently for the same reason as the original defect.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

import pytest

FONTE_COLETOR = os.path.join("src", "collectors", "process_tree.py")
# [F-201] The badge map left html_report.py (where it lived nested in _render_badges) for src/core/badges.py: a single
# registry also shared by the top filter bar (web_assets.py), so the two rendering stops never diverge from each other
# again.
FONTE_BADGES = os.path.join("src", "core", "badges.py")

# Labels with their own handling elsewhere in the report: the network failure count and the severity badge have
# dedicated
# rendering, and ZOMBIE_PARENT is an internal aggregation marker that never reaches the screen.
TRATADOS_A_PARTE = {"NET ERR", "WARN", "ZOMBIE_PARENT"}

# Emoji attached together with EDR-WAIT. It carries no information of its own: it is the same icon EDR-WAIT already
# draws.
REDUNDANTES = {"\U0001f9ca"}


def _ler(caminho):
    return io.open(caminho, encoding="utf-8").read()


@pytest.fixture(scope="module")
def tags_produzidas():
    """Every label the collector is able to assign to a process."""
    fonte = _ler(FONTE_COLETOR)
    achados = re.findall(
        r'(?:context_tags\.append|context_tags\.add|tags_accumulated\.add)'
        r'\(\s*"([^"]+)"', fonte)
    return set(achados)


@pytest.fixture(scope="module")
def tags_renderizaveis():
    """Every label the report knows how to draw (badge AND filter, same source)."""
    fonte = _ler(FONTE_BADGES)
    bloco = fonte.split("TAG_MAP = {")[1].split("\n}")[0]
    return set(re.findall(r'^\s{4}"([^"]+)"\s*:', bloco, re.MULTILINE))


# ------------------------------------------------------------------------------
# THE CONTRACT
# ------------------------------------------------------------------------------
def test_every_detected_signal_can_be_drawn(tags_produzidas, tags_renderizaveis):
    """
    The central test of this file.

    A label the collector produces and the screen does not draw is information lost between detection and the analyst.
    That
    is how DELETED, which signals a binary deleted from disk with the process still running, was never seen.
    """
    perdidos = tags_produzidas - tags_renderizaveis - TRATADOS_A_PARTE - REDUNDANTES
    assert not perdidos, (
        "O coletor produz rotulos que o relatorio nao desenha: %s. "
        "Ou acrescente a entrada em tag_map, ou declare o tratamento "
        "alternativo de forma explicita." % sorted(perdidos))


def test_deleted_binary_is_drawable(tags_renderizaveis):
    """
    Specific guard for the defect found.

    Deleting the executable after running is a common technique to leave no sample for analysis. If this signal does
    not
    reach the screen, the tool fails to answer precisely the question that motivates the forensic examination.
    """
    assert "DELETED" in tags_renderizaveis


def test_the_collector_still_detects_a_deleted_binary(tags_produzidas):
    """The other half of the contract: detection must not be removed without notice."""
    assert "DELETED" in tags_produzidas


# ------------------------------------------------------------------------------
# A PERDA NUNCA MAIS PODE SER SILENCIOSA
# ------------------------------------------------------------------------------
def test_an_unknown_label_is_shown_instead_of_dropped():
    """
    Even with the contract above, a new label may appear by another path. Showing it with a warning is better than
    making it
    vanish: in a forensic tool, "no badge" is indistinguishable from "nothing detected", and the analyst concludes
    there was
    nothing.
    """
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _render_badges

    node = ProcessNode(42, 1, "/tmp/x", 0)
    node.context_tags = ["ROTULO_QUE_NAO_EXISTE"]

    html = _render_badges(node)
    assert "ROTULO_QUE_NAO_EXISTE" in html


def test_labels_handled_elsewhere_do_not_produce_a_duplicate():
    """
    The network failure count has its own badge. Also drawing it as an unknown label would create two badges for the
    same
    fact.
    """
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _render_badges

    node = ProcessNode(42, 1, "/bin/x", 0)
    node.context_tags = ["NET ERR"]

    assert "NET ERR" not in _render_badges(node)


def test_a_known_label_is_drawn_with_its_icon():
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _render_badges

    node = ProcessNode(42, 1, "/tmp/miner", 0)
    node.context_tags = ["MINER"]

    html = _render_badges(node)
    assert 't-miner' in html
    assert 'data-filter="MINER"' in html


def test_the_deleted_label_reaches_the_report():
    """Verificacao ponta a ponta do defeito corrigido."""
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _render_badges

    node = ProcessNode(42, 1, "/tmp/apagado", 0)
    node.context_tags = ["DELETED"]

    html = _render_badges(node)
    assert 'data-filter="DELETED"' in html


# ------------------------------------------------------------------------------
# THE REVERSE DIRECTION
# ------------------------------------------------------------------------------
def test_drawable_labels_that_nothing_produces_are_known(tags_produzidas,
                                                         tags_renderizaveis):
    """
    An icon nothing triggers is a detection drawn and never wired. It is not a display defect, but it is debt: someone
    decided
    the signal mattered and the collection was left behind.

    IMMUTABLE is in this condition. The test scenario does create files with the immutable attribute, but no collector
    checks
    that today. It is declared here so the debt is visible instead of forgotten.
    """
    orfaos = tags_renderizaveis - tags_produzidas - {"INSPECTOR"}
    assert orfaos == {"IMMUTABLE"}, (
        "Mudou o conjunto de rotulos sem coletor correspondente: %s" % sorted(orfaos))


# ------------------------------------------------------------------------------
# THE FILTER BAR IS BORN FROM THE SAME REGISTRY AS THE BADGE (found on review, 2026-08-18): a signal with a badge and
# without a matching filter is only formally present in a tree of hundreds of processes (D-028).
# ------------------------------------------------------------------------------
def test_toda_tag_do_registro_tem_botao_de_filtro():
    """
    Each key of badges.TAG_MAP becomes a <span class="filter-btn"> on the top bar. It tests against the generated
    HTML, not
    against a second hand-written list, for the same reason as the rest of this file.
    """
    from src.core import badges as badges_reg
    from src.exporters.web_assets import FILTER_BAR_HTML

    for tag in badges_reg.TAG_MAP:
        assert ("setFilter('%s', this)" % tag) in FILTER_BAR_HTML, tag


def test_toda_tag_do_registro_tem_linha_na_legenda_de_badges():
    """The badge legend (popup '?' next to Filters) lists every tag."""
    from src.core import badges as badges_reg
    from src.exporters.web_assets import BADGE_LEGEND_HTML

    for tag in badges_reg.TAG_MAP:
        assert ("<td>%s</td>" % tag) in BADGE_LEGEND_HTML, tag


def test_legenda_de_score_nao_trunca_o_texto():
    """
    Regression: the global rule 'td { white-space:nowrap; text-overflow:ellipsis }' of the process tree leaked into
    the score
    legend popup and cut label/severity in the middle of the word ("carregou kernel via ke...", "Hig...").
    '.score-tooltip
    td' (class + element selector) has higher specificity than 'td' alone and so always wins, but only if its OWN rule
    exists; without it the popup inherits the tree truncation.
    """
    from src.exporters.web_assets import CSS_BASE

    assert ".score-tooltip td {" in CSS_BASE
    inicio = CSS_BASE.index(".score-tooltip td {")
    bloco = CSS_BASE[inicio:inicio + 300]
    assert "white-space: normal" in bloco
    assert "overflow: visible" in bloco


# ------------------------------------------------------------------------------
# FORENSIC MEANING VISIBLE, NOT ONLY ON HOVER (found on review, 2026-08-18: the numbering and values of the score popup
# were hard to understand, and the Probe Signals block of the process detail showed only the number 3).
# ------------------------------------------------------------------------------
def test_popup_de_score_mostra_a_explicacao_sem_precisar_de_hover():
    """
    The explanation of each signal appears as text, not only in title="". It compares against the ESCAPED version (the
    same
    function the renderer uses): several explanations cite "ATT&CK", and the "&" becomes "&amp;" in the HTML.
    """
    from src.core import risk
    from src.exporters.web_assets import LEGEND_HTML, _esc_legenda

    for _bit, _chave, _rotulo, _sev, explicacao in risk.SINAIS:
        assert _esc_legenda(explicacao) in LEGEND_HTML, explicacao[:40]


def test_popup_de_badges_traz_significado_forense_alem_do_rotulo_tecnico():
    """Each row of the badge legend has a second text (the 'leg-sig')."""
    from src.core import badges as badges_reg
    from src.exporters.web_assets import BADGE_LEGEND_HTML, _esc_legenda

    for _tag, (_icone, _cls, _tooltip, significado) in badges_reg.TAG_MAP.items():
        assert _esc_legenda(significado) in BADGE_LEGEND_HTML, significado[:40]


def test_bloco_probe_signals_explica_cada_numero_que_mostra():
    """
    The process detail block (Probe Signals) must not go back to showing only the raw number ("BPF Calls: 3") without
    saying
    what it means.
    """
    from src.core import risk
    from src.exporters.html_report import (
        _PROBE_SIGNAL_ROWS, _EXPLICACAO_RISCO_POR_CHAVE)

    chaves_de_risco = {chave for _b, chave, _r, _s, _e in risk.SINAIS}
    for _campo, rotulo, _modo, chave_risco in _PROBE_SIGNAL_ROWS:
        # The rows that only explain another one do not count for the score.
        assert chave_risco in chaves_de_risco | {"module_param", "refused_call", "refused_exec"}, rotulo
        assert len(_EXPLICACAO_RISCO_POR_CHAVE[chave_risco]) > 40, rotulo


def test_titulo_do_bloco_probe_signals_nao_parece_um_carimbo_de_evento():
    """
    Regression: the title was "Probe Signals (2026-08-17)". The date is when the PROBES were coded, not the instant of
    the
    event; it was read as a timestamp, with the question of where the hour/minute/second were. Without
    hour/minute/second, a
    lone date in the title is always ambiguous: this locks that the title does not contain a lone date again (ISO date
    regex,
    "YYYY-MM-DD").
    """
    import re
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _render_probe_signals

    node = ProcessNode(42, 1, "proc", 0)
    node.bpf_calls = 3
    html = _render_probe_signals(node)
    assert "Probe Signals" in html
    assert not re.search(r"\d{4}-\d{2}-\d{2}", html), (
        'The Probe Signals block title contains a lone date again.')


# ------------------------------------------------------------------------------
# LOT 2 (2026-08-19): the new signals are born in the single registry, and the badge icon follows the data EVERYWHERE in
# the process detail, not only in the Probe Signals table (requested on review).
#
# These tests do not repeat "is there a filter button?" and "is there a legend row?": those tests already scan the whole
# TAG_MAP, and so they came to cover the new signals by themselves, without one more line. That was exactly the goal of
# the
# single registry, and the fact that it took no work is the proof that it worked.
# ------------------------------------------------------------------------------
SINAIS_DO_LOTE_2 = ("TLS_SNI", "MOUNT_OP", "PIVOT_ROOT")


def test_os_sinais_do_lote_2_estao_no_registro_unico(tags_renderizaveis):
    for tag in SINAIS_DO_LOTE_2:
        assert tag in tags_renderizaveis, tag


def test_os_sinais_do_lote_2_sao_de_fato_produzidos_pelo_coletor(tags_produzidas):
    """The other half: a badge without a collector is an icon that never lights up."""
    for tag in SINAIS_DO_LOTE_2:
        assert tag in tags_produzidas, tag


def test_cada_sinal_do_lote_2_tem_bit_severidade_e_explicacao():
    from src.core import risk
    from src.core import badges as badges_reg

    chaves = {chave: (sev, exp)
              for _b, chave, _r, sev, exp in risk.SINAIS}
    for tag in SINAIS_DO_LOTE_2:
        chave = tag.lower()
        assert chave in chaves, chave
        severidade, explicacao = chaves[chave]
        assert severidade, chave
        # The explanation is the text the analyst reads to decide. A short technical label ("mount") teaches nothing to
        # whoever
        # does not know what to ask.
        assert len(explicacao) > 80, chave
        # And the SAME explanation on the badge: single source (D-021/D-028).
        assert badges_reg.TAG_MAP[tag][3] == explicacao


def test_o_bloco_probe_signals_mostra_os_campos_do_lote_2_com_o_icone():
    """
    The request: the badge icon must appear everywhere in the expanded process that shows data tied to it, and not
    only in
    the tree. Without it the reader must memorize which emoji matches which field.
    """
    from src.collectors.process_tree import ProcessNode
    from src.core import badges as badges_reg
    from src.exporters.html_report import _render_probe_signals

    node = ProcessNode(4242, 1, "cliente-tls", 0)
    node.tls_sni = ["chaos-sni-probe.sys-inspector.test"]
    node.mount_ops = ["/mnt/alvo (flags 0x1000)"]
    node.pivot_roots = ["/nova-raiz"]

    html = _render_probe_signals(node)
    for tag, valor in (("TLS_SNI", "chaos-sni-probe.sys-inspector.test"),
                       ("MOUNT_OP", "/mnt/alvo"),
                       ("PIVOT_ROOT", "/nova-raiz")):
        assert valor in html, valor
        assert badges_reg.TAG_MAP[tag][0] in html, tag


def test_campo_vazio_do_lote_2_aparece_como_vazio_e_nao_some():
    """
    D-020 in practice: silence in the block means "the probe looked and there was nothing", and not "it was not
    collected". A
    "TLS SNI: 0" row would say the same as "there is no SNI probe", which are different facts.
    """
    from src.collectors.process_tree import ProcessNode
    from src.exporters.html_report import _render_probe_signals

    node = ProcessNode(4242, 1, "processo-quieto", 0)
    html = _render_probe_signals(node)

    # [2026-08-20] The original reasoning still HOLDS for the ROWS: "TLS SNI: 0" is not drawn for each field that did
    # not fire,
    # because that confuses "the probe looked and there was nothing" with "there is no SNI probe". What changed was the
    # BLOCK:
    # it vanished entirely, and it was pointed out that this way there is no telling whether the process fired no probe
    # or the
    # probes did not run for it. The block stays, saying that; the rows do not come back.
    assert "Probe Signals" in html, 'the block vanished again (D-020)'
    # [2026-08-20, correction on review] The opposite had been written here, repeating the old reasoning that the empty
    # row
    # confuses. It was corrected by the rule of never hiding a field without a value. D-020 holds for the FIELD, and not
    # only
    # for the block, and it already resolves the confusion with THREE states: value, "looked and there was nothing" (a
    # dash up
    # to 1.4.0, "nada encontrado" since 1.4.1), and "not collected" (old capture). Skipping the row was not the middle
    # state, it
    # was the absence of both.
    assert "nada encontrado" in html, (
        'a field without a value went back to being OMITTED instead of shown empty')
    for rotulo in ("TLS SNI", "Mount", "Pivot Root"):
        assert rotulo in html, (
            "o campo %r sumiu da tela quando nao tinha valor (D-020)" % rotulo)


def test_os_sinais_do_lote_2_sobem_na_arvore_como_os_demais():
    """
    F-201 regression: the badges rise to the ancestor from a list DERIVED from TAG_MAP. If someone goes back to
    writing that
    list by hand, the new signals stop appearing on PID 1 and the subtree score is left without the icon that explains
    it,
    which was exactly the defect fixed in the previous lot.
    """
    from src.collectors.process_tree import TAGS_QUE_SOBEM_NA_ARVORE

    for tag in SINAIS_DO_LOTE_2:
        assert tag in TAGS_QUE_SOBEM_NA_ARVORE, tag
