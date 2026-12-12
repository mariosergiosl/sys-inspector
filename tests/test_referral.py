# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_referral.py
# DESCRIPTION: Guards the routing to deeper analysis (C-044, D-028/D-032).
#
# WHY: This field is the counterpart of a scope decision. D-032 fixed that the tool collects enough to IDENTIFY and
#      DIRECT,
# and not the mass that PROVES. That is defensible, but it is only honest with the other half: saying who finishes the
# job.
#
# Without this field, "the tool does not conclude this" becomes an omission. With it, it becomes direction. The
# difference
# shows for whoever reads the report and must decide the next step.
#
# The tests check three things, and all three have already failed in similar products: that the routing is complete
# (analysis + reason + object, all three or none), that it appears ON SCREEN and not only in a tooltip, and that its
# absence still means "no deeper analysis needed" instead of "someone forgot to fill it in".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.core.findings import (Finding, make_referral, has_referral,
                               REFERRAL_CAMPOS, SEV_HIGH, SRC_HEURISTIC)
from src.exporters.html_report import render_findings_panel


def _achado(**kwargs):
    base = dict(title="achado de teste", severity=SEV_HIGH, source=SRC_HEURISTIC,
                target="pid:1234", description="descricao")
    base.update(kwargs)
    return Finding(**base)


# ------------------------------------------------------------------------------
# THE MODEL: THE THREE FIELDS, OR NONE
# ------------------------------------------------------------------------------
def test_encaminhamento_completo_e_aceito():
    r = make_referral("desmontagem da regiao", "W+X sem JIT que explique",
                      "pid:1234 regiao 7f00-7f01")
    assert has_referral(r)
    assert set(r) == set(REFERRAL_CAMPOS)


def test_encaminhamento_pela_metade_e_recusado():
    """
    Saying the analysis without saying the object routes nothing: it becomes a generic recommendation, which is what
    the
    `recommendation` field already did. The value of the routing is in handing an OBJECT to the next tool.
    """
    assert make_referral("desmontagem", "porque sim", "") == {}
    assert make_referral("", "porque sim", "pid:1") == {}
    assert make_referral("desmontagem", "", "pid:1") == {}
    assert not has_referral({"analysis": "x"})
    assert not has_referral(None)


def test_achado_sem_encaminhamento_tem_campo_vazio_e_nao_none():
    """
    A field always present in the serialization, even empty (D-020). A field that appears only sometimes makes the
    screen
    guess whether it does not exist or was not filled.
    """
    d = _achado().to_dict()
    assert "referral" in d
    assert d["referral"] == {}


def test_encaminhamento_viaja_na_serializacao():
    r = make_referral("analise A", "motivo B", "objeto C")
    d = _achado(referral=r).to_dict()
    assert d["referral"]["analysis"] == "analise A"
    assert d["referral"]["object"] == "objeto C"


# ------------------------------------------------------------------------------
# THE SCREEN: STATED, NOT HIDDEN
# ------------------------------------------------------------------------------
def test_o_encaminhamento_aparece_como_texto_e_nao_so_em_tooltip():
    """
    D-028 asks for every routing to be STATED. Text that only appears with the mouse over it is not stated: in a list
    of
    dozens of findings nobody hovers over each one to find out whether there was a direction there.

    The test checks the content is OUTSIDE any title attribute.
    """
    r = make_referral("dump e desmontagem da regiao",
                      "a ferramenta ve a permissao, nao o conteudo",
                      "pid:1234 regiao 7f2a-7f2b")
    html = render_findings_panel([_achado(referral=r).to_dict()])

    # Removes ALL content of title="..." attributes and checks the text in what is left. It is the only way to tell "it
    # is on
    # screen" from "it is hidden in the hover".
    sem_tooltips = re.sub(r'title="[^"]*"', "", html)
    for valor in r.values():
        assert valor in html, valor
        assert valor in sem_tooltips, (
            "'%s' so aparece dentro de um title=: isso e tooltip, nao e dito"
            % valor)


def test_as_tres_perguntas_aparecem_rotuladas_na_tela():
    """
    Dumping the three texts is not enough: the reader must know which is the analysis, which is the reason and which
    is the
    object. Without a label, the three become one paragraph.
    """
    r = make_referral("analise X", "motivo Y", "objeto Z")
    html = render_findings_panel([_achado(referral=r).to_dict()])
    assert "Encaminhamento para analise" in html
    assert "Analise necessaria" in html
    assert "Por que este achado a motiva" in html
    assert "Objeto" in html


def test_achado_que_se_conclui_sozinho_nao_desenha_o_bloco():
    """
    Absence is an answer: when the tool concludes, there is no deeper analysis to trigger, and an empty block would
    only add
    noise. What must not happen is the block vanishing by defect when the routing EXISTS, hence the previous test.
    """
    html = render_findings_panel([_achado().to_dict()])
    # The title was "Encaminhamento a bancada" until 1.4.0. Checking the block class, and not only the title, prevents
    # the next
    # rename from making this test empty without anyone noticing.
    assert "fnd-referral" not in html
    assert "Encaminhamento para analise" not in html


def test_o_objeto_do_encaminhamento_e_escapado():
    """
    The object carries a file path coming from the inspected host, which is untrusted data by definition in a forensic
    tool.
    """
    r = make_referral("a", "b", '<script>alert(1)</script>')
    html = render_findings_panel([_achado(referral=r).to_dict()])
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
