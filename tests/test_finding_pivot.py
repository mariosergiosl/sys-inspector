# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_finding_pivot.py
# DESCRIPTION: The shortcut from the finding to the process in the tree (related_pids).
#
# WHY: Found while testing the screen on 2026-08-20: the memory findings name the PID in the title, the target and the
# evidence, and they were exactly the only ones that NEVER got the "View process" button.
#
# The cause was narrow and old: the correlation only knew how to match a PATH (`evidence["reference"]` against
# `exe_path`/`cmd`), which is the right question for a persistence finding ("is the planted unit running now?") and the
# wrong question for a runtime finding, which already has the PID at hand.
#
# The practical result was the worst possible for the reader: the finding with the MOST precise identification was the
# one
# that helped navigation the least. Two paths now coexist, because they answer different questions, and the absence of
# the
# shortcut still means something in each of them.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================


from src.collectors.manager import correlate_findings_with_processes


def _proc(pid, cmd="/usr/bin/python3 script.py", exe="/usr/bin/python3"):
    return {str(pid): {"cmd": cmd, "exe_path": exe}}


def _achado(**kw):
    base = {"title": "achado", "target": "", "evidence": {}}
    base.update(kw)
    return base


# ------------------------------------------------------------------------------
# PATH 1: THE PID THE FINDING ALREADY NAMES
# ------------------------------------------------------------------------------
def test_achado_de_processo_ganha_o_atalho_pelo_alvo():
    """The reported case: target "pid:NNNN" and the process exists in the capture."""
    achados = [_achado(target="pid:2271",
                       evidence={"pid": 2271, "cmd": "python3"})]
    correlate_findings_with_processes(achados, _proc(2271))
    assert achados[0]["related_pids"] == [2271]


def test_o_pid_tambem_e_lido_da_evidencia():
    """Not every collector uses the target in the pid:NNNN format; the evidence serves."""
    achados = [_achado(target="memoria", evidence={"pid": 2271})]
    correlate_findings_with_processes(achados, _proc(2271))
    assert achados[0]["related_pids"] == [2271]


def test_chave_de_processo_como_texto_ou_inteiro_da_no_mesmo():
    """
    The capture arrives with the keys as TEXT when it comes from JSON and as INTEGER when it comes from the live
    object. A
    shortcut that vanishes because of the key type is the kind of defect nobody looks for when "the button does not
    show".
    """
    achados = [_achado(target="pid:99", evidence={})]
    correlate_findings_with_processes(achados, {99: {"cmd": "x", "exe_path": "y"}})
    assert achados[0]["related_pids"] == [99]


def test_processo_que_ja_terminou_nao_ganha_atalho():
    """
    Absence still means something: the process died between detection and building the report. Pointing to a PID that
    is not
    in the tree would give a button that leads nowhere.
    """
    achados = [_achado(target="pid:4242", evidence={"pid": 4242})]
    correlate_findings_with_processes(achados, _proc(2271))
    assert "related_pids" not in achados[0]


def test_achado_que_nao_e_sobre_processo_continua_sem_atalho():
    """
    A kernel or file finding has no PID, and that is not missing data: it is the nature of the finding. Inventing a
    shortcut
    there would be worse than not having one.
    """
    achados = [_achado(target="kernel", evidence={"taint_bits": []}),
               _achado(target="/etc/cron.d/evil", evidence={"content": "x"})]
    correlate_findings_with_processes(achados, _proc(2271))
    assert all("related_pids" not in a for a in achados)


def test_alvo_malformado_nao_quebra_a_captura():
    """Data from the inspected host is untrusted by definition."""
    for alvo in ("pid:", "pid:abc", "pid:-1", "pid:99999999999999999999"):
        achados = [_achado(target=alvo)]
        correlate_findings_with_processes(achados, _proc(2271))
        assert "related_pids" not in achados[0], alvo


# ------------------------------------------------------------------------------
# PATH 2: THE FLAGGED PATH, WHICH STILL HOLDS
# ------------------------------------------------------------------------------
def test_persistencia_em_execucao_continua_ganhando_o_atalho():
    """
    The old path was not replaced. It answers another question: is the planted unit being run NOW? And that is what
    turns
    theoretical persistence into ongoing activity.
    """
    achados = [_achado(target="/etc/systemd/system/evil.service",
                       evidence={"reference": "/tmp/evil-payload"})]
    processos = {"777": {"cmd": "/bin/bash /tmp/evil-payload", "exe_path": "/bin/bash"}}
    correlate_findings_with_processes(achados, processos)
    assert achados[0]["related_pids"] == [777]


def test_persistencia_plantada_e_nao_executada_nao_ganha_atalho():
    """
    The case seen on screen: the cron was planted and not running, so the button did not show, and that is correct.
    Without
    this distinction, the shortcut would stop telling whether the artifact has already run.
    """
    achados = [_achado(target="/etc/cron.d/evil-cron",
                       evidence={"reference": "/tmp/nunca-executado"})]
    correlate_findings_with_processes(achados, _proc(2271))
    assert "related_pids" not in achados[0]


def test_as_duas_vias_somam_sem_duplicar():
    """A finding that matches by both paths lists each PID only once."""
    achados = [_achado(target="pid:555",
                       evidence={"pid": 555, "reference": "/tmp/payload"})]
    processos = {"555": {"cmd": "/tmp/payload", "exe_path": "/tmp/payload"},
                 "666": {"cmd": "/bin/sh /tmp/payload", "exe_path": "/bin/sh"}}
    correlate_findings_with_processes(achados, processos)
    assert achados[0]["related_pids"] == [555, 666]


# ------------------------------------------------------------------------------
# FROM THE CORRELATION TO THE SCREEN
# ------------------------------------------------------------------------------
def test_o_atalho_chega_ao_relatorio():
    """
    End to end: correlating without drawing the button solves nothing, and that stretch of the path is exactly what
    the
    report pointed to.
    """
    from src.exporters.html_report import render_findings_panel

    achados = [_achado(title="Memoria gravavel e executavel em python3 (PID 2271)",
                       severity="Low", source="heuristic", rank=1,
                       target="pid:2271", description="d",
                       evidence={"pid": 2271})]
    correlate_findings_with_processes(achados, _proc(2271))
    html = render_findings_panel(achados)
    assert "fnd-pivot" in html
    assert "data-pids='2271'" in html and "pivotToProcess(this.dataset.pids)" in html
    assert "Ver processo" in html


def test_varios_processos_dizem_quantos_sao():
    from src.exporters.html_report import render_findings_panel

    achados = [_achado(title="t", severity="Low", source="heuristic", rank=1,
                       target="/etc/x", description="d",
                       evidence={"reference": "/tmp/payload"})]
    processos = {"1": {"cmd": "/tmp/payload", "exe_path": "/tmp/payload"},
                 "2": {"cmd": "sh /tmp/payload", "exe_path": "/bin/sh"}}
    correlate_findings_with_processes(achados, processos)
    html = render_findings_panel(achados)
    assert "Ver 2 processos" in html
