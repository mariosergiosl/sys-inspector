# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_net_badge_arithmetic.py
# DESCRIPTION: The network badge sum must ADD UP on screen (F-243).
#
# WHY: A parent process showed 7 and a child 6, with no own drop visible on the parent, and this was reported as a sum
#      that
# did not add up. Investigated on 2026-09-18: it was not a counting error.
#
# The badge always added up the SUBTREE, the process plus all descendants. The detail panel always showed the process's
# OWN
# counter. Both numbers were right, each in its scope, and read as a contradiction because the scope was written
# nowhere.
#
# It is the silent copy seen in reverse: not two sources diverging, but two correct readings of the same fact without a
# label that tells them apart. It costs the same: the reader concludes a defect where there was information.
#
# WHAT IT PROVES: that the sum stays the same (it was not the defect) and that the scope of each number is written, on
#                 the
# badge and in the detail.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(caminho):
    """Reads a project file as text, tolerating stray bytes."""
    with io.open(os.path.join(RAIZ, caminho), encoding="utf-8",
                 errors="replace") as fh:
        return fh.read()


def _relatorio():
    """
    The report module, or skips the case.

    It imports process_tree, which requires `pwd`, so on Windows these cases skip and count on CI, which runs Linux.
    """
    return pytest.importorskip(
        "src.exporters.html_report",
        reason="o relatorio importa process_tree, que exige pwd (Linux)")


class _No(object):
    """
    Minimal process to draw a badge.

    Reproduces the reported case: the PARENT has no own drop (`tcp_drops` zero) and its subtree accumulates the
    children's.
    """

    def __init__(self, proprios_d=0, proprios_r=0, arvore_d=0, arvore_r=0):
        self.pid = 100
        self.ppid = 1
        self.cmd = "processo"
        self.uid = 0
        self.state = "S"
        self.is_new = False
        self.tags_accumulated = set()
        self.context_tags = set()
        self.detection_reasons = []
        self.anomaly_score = 0
        self.tree_max_score = 0
        self.tcp_drops = proprios_d
        self.tcp_retrans = proprios_r
        self.tree_tcp_drops = arvore_d
        self.tree_tcp_retrans = arvore_r


# ==============================================================================
# THE SUM DOES NOT CHANGE: IT WAS NOT THE DEFECT
# ==============================================================================

def test_o_badge_continua_somando_a_subarvore():
    """
    REGRESSION GUARD, not proof of the defect. The investigation concluded the sum was right, so it must not change
    because
    of this fix: the parent badge covers the process and all descendants.
    """
    rel = _relatorio()
    html = rel._render_badges(_No(proprios_d=0, arvore_d=7))
    assert "❌ 7" in html, 'the badge stopped adding up the subtree (F-243)'


def test_o_badge_soma_descartes_e_retransmissoes():
    """
    The number has always been the sum of the two network failures. Changing it would break the reading of any report
    already issued.
    """
    rel = _relatorio()
    html = rel._render_badges(_No(arvore_d=4, arvore_r=3))
    assert "❌ 7" in html


def test_sem_falha_de_rede_nao_ha_badge():
    """Zero does not become a badge: the tree would be covered in noise."""
    rel = _relatorio()
    html = rel._render_badges(_No())
    assert "NET ERR" not in html


# ==============================================================================
# O ESCOPO PASSA A ESTAR ESCRITO
# ==============================================================================

def test_o_tooltip_declara_que_o_numero_cobre_os_descendentes():
    """
    FAILS ON THE DEFECTIVE VERSION: the tooltip only said "Network Issues: N Drops, M Retransmits", without a word
                                    about
    scope. That is where the reading that the sum did not add up came from.
    """
    rel = _relatorio()
    html = rel._render_badges(_No(proprios_d=0, arvore_d=7))
    assert "descendentes" in html, (
        'the badge went back to omitting that the number covers the subtree (F-243)')


def test_o_tooltip_separa_o_proprio_do_que_vem_dos_filhos():
    """
    The exact reported case: parent without its own drop, seven coming from the children. The tooltip must say both
    halves,
    otherwise the reader goes back to deducing.
    """
    rel = _relatorio()
    html = rel._render_badges(_No(proprios_d=0, proprios_r=0, arvore_d=7))
    assert "Deste processo: 0 drops" in html
    assert "Dos descendentes: 7 drops" in html


def test_a_parte_dos_descendentes_nunca_e_negativa():
    """
    ADVERSE SCENARIO: a kernel thread has its own counter and a subtree zeroed on purpose, because it owns no socket.
                      The raw
    subtraction would give an impossible number in the most sensitive place of the screen.
    """
    rel = _relatorio()
    html = rel._render_badges(_No(proprios_d=9, proprios_r=9,
                                  arvore_d=2, arvore_r=1))
    assert "-" not in html.split("Dos descendentes:")[1][:40], (
        "a conta dos descendentes ficou negativa (F-243)")
    assert "Dos descendentes: 0 drops, 0 retransmits" in html


def test_o_tooltip_e_escapado():
    """
    The tooltip is now built with several lines and goes into a title="..." attribute. Without escaping, any quote
    would close
    the attribute, which is the same defect already fixed in the parent process tooltip.
    """
    src = _fonte("src/exporters/html_report.py")
    inicio = src.index("[F-243] The network badge count")
    bloco = src[inicio:inicio + 2200]
    assert 'title="{_esc(tooltip)}"' in bloco, (
        'the network badge tooltip went back to entering unescaped (F-243)')


# ==============================================================================
# THE DETAIL PANEL SHOWS BOTH READINGS
# ==============================================================================

def test_o_detalhe_mostra_o_proprio_e_a_subarvore():
    """
    FAILS ON THE DEFECTIVE VERSION: the panel showed only the own counter. A parent with badge 7 and detail 0 looked
                                    like a
    counting defect, and it was only the parent having no own drop.
    """
    src = _fonte("src/exporters/html_report.py")
    inicio = src.index("Network Resilience")
    bloco = src[inicio:inicio + 2500]
    assert "Deste processo" in bloco, (
        'the panel no longer labels the own counter (F-243)')
    assert "Com os descendentes" in bloco, (
        'the panel went back to hiding the subtree reading (F-243)')
    assert "tree_tcp_drops" in bloco and "tree_tcp_retrans" in bloco


def test_o_detalhe_mostra_o_total_que_o_badge_exibe():
    """What closes the sum for the reader: the panel says, in so many words, which number appears on the badge."""
    src = _fonte("src/exporters/html_report.py")
    inicio = src.index("Network Resilience")
    bloco = src[inicio:inicio + 2500]
    assert "badge: {tree_r + tree_d}" in bloco, (
        'the panel stopped declaring the total shown on the badge (F-243)')


def test_o_detalhe_nao_esconde_o_zero():
    """
    D-020 applied here: the field appears even when worth zero, because zero is exactly the answer that explained the
    doubt
    about the parent without its own drop.
    """
    src = _fonte("src/exporters/html_report.py")
    inicio = src.index("Network Resilience")
    bloco = src[inicio:inicio + 2500]
    assert "if node.tcp_drops" not in bloco.split("Deste processo")[1][:300], (
        'the panel started hiding the counter when it is zero (F-243)')


# ==============================================================================
# THE POPUP LEGEND SAID LESS THAN IT NEEDED
# ==============================================================================

def test_a_legenda_declara_o_escopo_do_badge():
    """
    The legend said "process network failures", omitting exactly the part that caused the doubt. A help popup that
    omits the
    hard point is worse than none, because whoever read it thinks they already understood.
    """
    src = _fonte("src/exporters/web_assets.py")
    inicio = src.index('("NET ERR"')
    bloco = src[inicio:inicio + 1400]
    assert "DESCENDENTES" in bloco, (
        "a legenda do badge NET ERR voltou a omitir o escopo (F-243)")
    assert "MAIOR que a soma dos filhos visiveis" in bloco
