# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_lote3_relatorio_como_peca.py
# DESCRIPTION: Locks the Lot 3 items, which treat the report as a DOCUMENT and not only as a screen: a filter that
#              answers,
# a pivot that exists on every finding with a process, navigation between captures and the report as an attachable file.
#
# WHY: Each test here was born from a defect observed on screen, and each was checked against the defective version
#      BEFORE
# being written. A test that only passes proves nothing: what proves is the test that fails the old code.
#
# The record of which defect made each case exist stays in the test itself, so whoever sees it fail knows whether they
# are
# breaking a request or fixing a mistake.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.exporters.html_report import render_findings_panel


def _pid_nomeado_pelo_achado(finding):
    """
    Imports the helper ON DEMAND, inside the test case.

    At the top of the module, a missing helper becomes ImportError and brings down the collection of the whole file:
    the
    F-244 cases, which do not depend on it, would die together and the report would say "1 error" instead of saying
    which
    behaviors are missing. When checking these tests against the defective version that is exactly what happened, and
    that
    is why the import moved down here.
    """
    from src.exporters.html_report import _pid_nomeado_pelo_achado as impl
    return impl(finding)


RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(caminho):
    """Reads a project file as text, tolerating stray bytes."""
    with io.open(os.path.join(RAIZ, caminho), encoding="utf-8",
                 errors="replace") as fh:
        return fh.read()


def _achado(**extra):
    """Minimal Finding in the format that travels in the capture payload."""
    base = {"title": "Achado de teste", "severity": "High", "source": "ebpf",
            "target": "/tmp/x", "description": "d", "rank": 1}
    base.update(extra)
    return base


# ==============================================================================
# F-244: a filter without results must SAY there are no results
# ==============================================================================
# Defect: when clicking a filter that matches no process, the tree simply went empty. From the screen, "no result" and
# "broken" are indistinguishable, and that ambiguity is what led the KEXEC_LOAD filter to be reported as a defect when
# it
# was correct.
# ==============================================================================

def test_f244_existe_a_caixa_de_filtro_vazio_na_marcacao():
    """
    FAILS ON THE DEFECTIVE VERSION: before F-244 there was no element at all where to write the answer, and so the
                                    screen
    had no way to answer.
    """
    src = _fonte("src/exporters/web_assets.py")
    assert 'id="filtro-vazio"' in src, (
        'the empty filter answer box vanished from the markup (F-244)')
    assert ".filtro-vazio {" in src, (
        'the empty filter box style vanished (F-244)')


def test_f244_a_caixa_fica_no_fluxo_e_nao_flutua():
    """
    The notice describes the CURRENT STATE of the screen, not an event. As position fixed it would become a passing
    message
    over the content, which is the same defect already fixed in the back bar of the manager panel.
    """
    src = _fonte("src/exporters/web_assets.py")
    inicio = src.index(".filtro-vazio {")
    bloco = src[inicio:inicio + 400]
    assert "position: fixed" not in bloco, (
        "a caixa do filtro vazio voltou a flutuar sobre o conteudo (F-244)")
    assert "display: none" in bloco, (
        "a caixa precisa nascer escondida, senao aparece sem filtro algum")


def test_f244_o_filtro_conta_o_que_casou():
    """
    FAILS ON THE DEFECTIVE VERSION: filterTable hid the rows that did not match and never counted how many were left,
                                    so it
    had no way to know the result was zero.
    """
    src = _fonte("src/exporters/web_assets.py")
    inicio = src.index("function filterTable()")
    corpo = src[inicio:src.index("function setFilter(")]
    assert "casaram" in corpo, (
        'filterTable stopped counting the matching rows (F-244)')
    assert "avisaFiltroVazio(" in corpo, (
        'filterTable no longer calls the empty filter notice (F-244)')


def test_f244_o_aviso_declara_quantos_processos_foram_examinados():
    """
    "Not found" without saying where it searched is not an answer. The number of processes examined is what separates
    "the
    signal is not in this capture" from "the tree is empty".
    """
    src = _fonte("src/exporters/web_assets.py")
    inicio = src.index("function avisaFiltroVazio(")
    corpo = src[inicio:inicio + 1600]
    assert "querySelectorAll('.proc-row').length" in corpo, (
        'the notice stopped counting the examined universe (F-244)')


def test_f244_o_termo_filtrado_nao_e_concatenado_em_html():
    """
    The term comes from the search box, that is, from the operator. Concatenated into innerHTML it injects markup into
    the
    report itself.
    """
    src = _fonte("src/exporters/web_assets.py")
    inicio = src.index("function avisaFiltroVazio(")
    corpo = src[inicio:inicio + 1600]
    assert ".textContent = termo" in corpo, (
        'the filter term went back to entering as HTML instead of text (F-244)')
    assert "+ termo +" not in corpo, (
        'the filter term is being concatenated into HTML (F-244)')


def test_f244_o_aviso_some_quando_ha_resultado():
    """A filter that matches something must not leave the empty notice on screen."""
    src = _fonte("src/exporters/web_assets.py")
    inicio = src.index("function avisaFiltroVazio(")
    corpo = src[inicio:inicio + 1600]
    assert "casaram > 0" in corpo, (
        'the notice no longer goes away when the filter has results (F-244)')


# ==============================================================================
# F-242: the pivot to the process appeared on 5 of 33 findings
# ==============================================================================
# Defect: the pivot was only born from related_pids, filled by the correlation when the flagged PATH is being run.
# Findings
# that name a PID directly (writable-and-executable memory, hidden process, thread divergence) do not go through there
# and
# had no button, exactly the most precise ones.
# ==============================================================================

def test_f242_le_o_pid_do_alvo():
    """The pid:NNNN format is how the runtime collectors name the object."""
    assert _pid_nomeado_pelo_achado({"target": "pid:4242"}) == 4242


def test_f242_le_o_pid_da_evidencia():
    """Second source, in the same order used by the correlation."""
    assert _pid_nomeado_pelo_achado({"evidence": {"pid": 77}}) == 77


def test_f242_achado_que_nao_e_sobre_processo_nao_inventa_pid():
    """
    A kernel, file or cross-host finding does NOT have a PID, and that is not missing data: it is the right answer for
    that
    finding. Inventing one here would create a shortcut to a process the finding never cited.
    """
    assert _pid_nomeado_pelo_achado({"target": "/etc/cron.d/backdoor"}) is None
    assert _pid_nomeado_pelo_achado({"target": "kmod:evil"}) is None
    assert _pid_nomeado_pelo_achado({}) is None


def test_f242_pid_invalido_nao_quebra_o_relatorio():
    """Evidence comes from the analyzed host and may carry anything."""
    assert _pid_nomeado_pelo_achado({"evidence": {"pid": "abc"}}) is None
    assert _pid_nomeado_pelo_achado({"evidence": {"pid": None}}) is None


def test_f242_achado_que_nomeia_pid_ganha_pivo_sem_correlacao():
    """
    FAILS ON THE DEFECTIVE VERSION: this is the exact case that measured 5 of 33. The finding names the PID in its own
                                    target
    and has NO related_pids, because the correlation did not run or the process already left the tree. Before F-242
    the card
    came out without any shortcut.
    """
    html = render_findings_panel([
        _achado(title="Memoria gravavel-e-executavel", target="pid:4242",
                evidence={"pid": 4242})])
    assert "fnd-pivot" in html, (
        'a finding that names the PID went back to coming out without a pivot (F-242)')
    assert "data-pids='4242'" in html


def test_f242_a_correlacao_continua_tendo_precedencia():
    """
    When related_pids exists, it rules: it may cite SEVERAL processes running the same path, and that answer is richer
    than
    the single PID.
    """
    html = render_findings_panel([
        _achado(target="pid:1", related_pids=[10, 20])])
    assert "data-pids='10,20'" in html
    assert "Ver 2 processos" in html


def test_f242_achado_sem_processo_continua_sem_pivo():
    """
    LOSS OF FUNCTIONALITY F-242 must not cause: the absence of the shortcut still means something. A persistence
    finding
    whose artifact is not running gets no button, and that is what informs the examiner.
    """
    html = render_findings_panel([
        _achado(target="/etc/systemd/system/x.service")])
    assert "fnd-pivot" not in html, (
        'a finding without a process got a pivot to nowhere (F-242)')


def test_f242_o_pivo_nao_promete_o_que_nao_pode_cumprir():
    """
    The old text claimed the path was being run now, which stopped being true for the pivot coming from the named PID:
    the
    process may have ended. The report must not claim what it did not check.
    """
    html = render_findings_panel([_achado(target="pid:4242")])
    assert "sendo executado agora" not in html, (
        'the pivot went back to claiming execution it did not check (F-242)')


def test_f242_pivo_para_pid_ausente_avisa_em_vez_de_falhar_calado():
    """
    COLLISION with the pivot coming from the timeline: both enter through the same function. If the PID is not in the
    capture, the screen must say so, otherwise F-242 turns a useful card into a button that looks broken.
    """
    src = _fonte("src/exporters/web_assets.py")
    inicio = src.index("function pivotToProcess(")
    corpo = src[inicio:inicio + 1400]
    assert "avisaPivo(" in corpo, (
        'pivotToProcess went back to exiting silently when the PID does not exist')
    assert "nao esta nesta captura" in corpo


# ==============================================================================
# F-234: navigation between captures in the report bar
# ==============================================================================
# Decided on 2026-08-14 and never implemented. Without it, reading yesterday's capture required leaving the report,
# entering the history, choosing from the list, and comparing two required redoing the whole path at each switch.
# ==============================================================================

def _nav(escolhido_id, ids):
    """
    Calls _navegacao_de_capturas without starting the HTTP stack.

    The method only uses `self` to reach itself, so any object serves as a holder. Starting an actual
    BaseHTTPRequestHandler
    would require a socket, and what is under test is the position arithmetic, not the transport.
    """
    mod = pytest.importorskip(
        "src.controllers.server_controller",
        reason="o controlador importa process_tree, que exige pwd (Linux)")

    class _Portador(object):
        _navegacao_de_capturas = mod.ServerHTTPHandler._navegacao_de_capturas

    historico = [{"id": i} for i in ids]
    escolhido = {"id": escolhido_id}
    return _Portador()._navegacao_de_capturas("uuid-x", escolhido, historico)


def test_f234_a_rota_de_navegacao_existe():
    """
    FAILS ON THE DEFECTIVE VERSION: before F-234 there was no navigation function at all, and the report bar only
                                    offered
    going back to the Manager.
    """
    src = _fonte("src/controllers/server_controller.py")
    assert "_navegacao_de_capturas" in src, (
        'the navigation between captures vanished from the report bar (F-234)')


def test_f234_a_barra_do_relatorio_chama_a_navegacao():
    """The function existing is not enough: the bar must use it."""
    src = _fonte("src/controllers/server_controller.py")
    inicio = src.index("back = (")
    bloco = src[inicio:inicio + 2500]
    assert "self._navegacao_de_capturas(" in bloco, (
        'the report bar stopped building the navigation between captures (F-234)')


def test_f234_conta_capturas_do_mais_antigo_para_o_mais_recente():
    """
    The database returns the most recent first; the timeline reads the other way. The newest capture of five is 5 of
    5, not 1
    of 5.
    """
    html = _nav(10, [10, 9, 8, 7, 6])
    assert "captura 5 de 5" in html
    html = _nav(6, [10, 9, 8, 7, 6])
    assert "captura 1 de 5" in html


def test_f234_anterior_aponta_para_a_mais_antiga():
    """The back arrow is chronological, not positional in the list."""
    html = _nav(9, [10, 9, 8])
    assert "capture=8" in html


def test_f234_proxima_aponta_para_a_mais_nova():
    """The forward arrow leads to the capture right after the current one."""
    html = _nav(9, [10, 9, 8])
    assert "capture=10" in html


def test_f234_seta_sem_destino_fica_visivel_e_apagada():
    """
    An arrow that VANISHES changes the bar width and leaves the reader not knowing whether they reached the end of the
    collection or the screen broke. The collection limit is information, and information is shown.
    """
    html = _nav(10, [10, 9, 8])  # already the most recent: there is no next
    assert "#9654;" in html, 'the next arrow vanished instead of being greyed out'
    assert "color:#444" in html, (
        'the arrow without a destination is not marked as inactive')


def test_f234_captura_unica_ainda_declara_a_contagem():
    """D-020 applied to navigation: no arrows, but with an answer. "1 of 1" explains why there is nowhere to go."""
    html = _nav(1, [1])
    assert "captura 1 de 1" in html
    assert "capture=" not in html, (
        'an agent with one capture has nowhere to navigate')


def test_f234_captura_fora_do_historico_nao_quebra_o_relatorio():
    """
    ADVERSE SCENARIO: the requested capture may have been deleted by retention between building the link and the
                      click. The
    report opens the most recent, and the bar must not blow up because of it.
    """
    html = _nav(999, [10, 9, 8])
    assert "captura 3 de 3" in html


# ==============================================================================
# C-149: the report as a FILE
# ==============================================================================
# Before the removal of the modes, the capture wrote report/sys-inspector_<host>_<ts>.html. After it there was no
# download
# route nor Content-Disposition, and getting the document depended on the browser save-as, which produces an artifact
# without an origin stamp.
# ==============================================================================

def test_c149_existe_a_rota_de_download():
    """FAILS ON THE DEFECTIVE VERSION: the /download/ string did not exist anywhere in the code."""
    src = _fonte("src/controllers/server_controller.py")
    assert "elif self.path.startswith('/download/'):" in src, (
        'the report download route vanished (C-149)')


def test_c149_o_download_declara_anexo_e_nome_de_arquivo():
    """
    Without Content-Disposition the browser OPENS the report instead of saving it, and the document keeps depending on
    save-as.
    """
    src = _fonte("src/controllers/server_controller.py")
    inicio = src.index("elif self.path.startswith('/download/'):")
    bloco = src[inicio:inicio + 3200]
    assert "Content-Disposition" in bloco
    assert "attachment; filename=" in bloco
    assert "sys-inspector_%s_%s.html" in bloco, (
        'the file name stopped carrying host and collection instant (C-149)')


def test_c149_o_nome_do_arquivo_filtra_o_que_vem_do_host():
    """
    The hostname comes from the analyzed host. Without a filter it injects path traversal and breaks the
    Content-Disposition
    header with quotes.
    """
    src = _fonte("src/controllers/server_controller.py")
    inicio = src.index("elif self.path.startswith('/download/'):")
    bloco = src[inicio:inicio + 3200]
    assert '[^A-Za-z0-9._-]' in bloco, (
        'the hostname went back to entering raw in the file name (C-149)')


def test_c149_o_download_valida_o_identificador_como_as_demais_rotas():
    """COLLISION with the panel allowlist: a new route must not be born without the guard all the others have."""
    src = _fonte("src/controllers/server_controller.py")
    inicio = src.index("elif self.path.startswith('/download/'):")
    bloco = src[inicio:inicio + 3200]
    assert "id_valido(agent_uuid)" in bloco
    assert "self._recusa_id(agent_uuid)" in bloco


def test_c149_tela_e_arquivo_saem_da_mesma_montagem():
    """
    The document attached to the case must be the document the examiner read on screen. Two builders would be the
    silent
    copy defect class: two representations of the same fact that drift apart without anything reporting it.
    """
    src = _fonte("src/controllers/server_controller.py")
    assert src.count("self._relatorio_de(") == 2, (
        "a tela e o download deixaram de compartilhar a montagem do relatorio "
        "(C-149)")
    assert src.count("generate_report(") == 1, (
        'there is again more than one point that builds the report (C-149)')


def test_c149_o_historico_oferece_download_por_captura():
    """
    The report screen downloads the open capture; the history list must download ANY of them without having to open it
    first.
    """
    src = _fonte("src/controllers/server_controller.py")
    inicio = src.index("def _serve_history(")
    bloco = src[inicio:src.index("def _serve_diff(")]
    assert "/download/%s?capture=%s" in bloco, (
        'the per-capture download column vanished from the history (C-149)')
    assert "<th>Baixar</th>" in bloco, (
        'the download column lost its header (C-149)')


def test_c149_o_arquivo_nao_leva_a_barra_de_navegacao():
    """
    LOSS OF FUNCTIONALITY the other way around: the file must NOT inherit the bar. It points to a server the reader of
    the
    case cannot reach, and a forensic document with dead buttons is worse than one with no buttons at all.

    The bar is injected after _relatorio_de, and only in the screen route: the download writes the body without going
    through
    the anchor.
    """
    src = _fonte("src/controllers/server_controller.py")
    inicio = src.index("elif self.path.startswith('/download/'):")
    bloco = src[inicio:src.index("elif self.path.startswith('/agent/'):")]
    assert "sticky-wrapper" not in bloco, (
        'the download went back to injecting the navigation bar into the file (C-149)')
    assert "back = (" not in bloco
