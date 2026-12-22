# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_datetime_and_pivot.py
# DESCRIPTION: Single date/time format, raw risk number back in the tree, and the timeline pivot pointing to the source
# capture.
#
# WHY: Three direct requests, and each one locks a way the screen could mislead the reader: a time without a date does
#      not
# cross with another system's log; the severity label without the number hides the evidence (the bit field); and the
# pivot
# that always opens the most recent capture falls into "not in this capture" for every short-lived process.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

import pytest

FONTE = os.path.join("src", "controllers", "server_controller.py")
CHAOS = os.path.join("tools", "agent_chaos.sh")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


# ------------------------------------------------------------------------------
# SINGLE DATE AND TIME FORMAT
# ------------------------------------------------------------------------------
def test_data_e_hora_traz_data_local_e_utc():
    from src.controllers.server_controller import _fmt_datahora

    html = _fmt_datahora(1_754_000_000)
    assert "UTC" in html
    # Two full dates YYYY-MM-DD HH:MM:SS (local and UTC).
    assert len(re.findall(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", html)) == 2


def test_data_e_hora_invalida_nao_quebra():
    from src.controllers.server_controller import _fmt_datahora

    for v in (None, "", "abc"):
        assert _fmt_datahora(v)  # returns a dash, never an exception


def test_fmt_ts_delega_ao_formato_unico():
    from src.controllers.server_controller import _fmt_ts

    html = _fmt_ts(1_754_000_000)
    assert "UTC" in html
    assert re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", html)


def test_a_frota_usa_o_formato_completo(codigo):
    """LAST SEEN no longer shows only the short time."""
    bloco = codigo.split("def _serve_dashboard")[1]
    assert "_fmt_datahora(" in bloco


def test_a_linha_do_tempo_usa_o_formato_completo(codigo):
    bloco = codigo.split("def _serve_timeline")[1].split("def _serve_capabilities")[0]
    assert "_fmt_datahora(" in bloco


# ------------------------------------------------------------------------------
# THE RAW RISK NUMBER BACK IN THE TREE
# ------------------------------------------------------------------------------
def test_badge_da_arvore_mostra_o_numero_e_o_rotulo():
    """
    The badge showed only "High"; the number (bit field) had vanished. It is the collected data, and the label is its
    reading: showing only the label hides the evidence behind the interpretation.
    """
    from src.exporters.html_report import _render_badges

    class _No(object):
        pid = 10
        ppid = 1
        is_new = False
        context_tags = []
        anomaly_score = 8 + 2   # binario apagado + /dev/shm -> Critical
        tree_max_score = 8 + 2
        detection_reasons = ["x"]

    html = _render_badges(_No())
    assert "Critical" in html
    assert "10" in html or ">10<" in html  # the raw score shows
    # The tooltip decodes the bits into named signals.
    assert "apagado" in html


def test_badge_tooltip_lista_os_sinais():
    from src.exporters.html_report import _render_badges

    class _No(object):
        pid = 5
        ppid = 1
        is_new = False
        context_tags = []
        anomaly_score = 128  # defunct process -> Info, not Critical
        tree_max_score = 128
        detection_reasons = []

    html = _render_badges(_No())
    assert "Info" in html
    assert "defunto" in html


# ------------------------------------------------------------------------------
# THE PIVOT POINTS TO THE SOURCE CAPTURE
# ------------------------------------------------------------------------------
def test_o_pivo_leva_a_captura_de_origem(codigo):
    """
    The event comes from a specific capture (capture_id). Always opening the most recent made the pivot fall into "not
    in
    this capture" for every short-lived process. The link must carry the source capture.
    """
    bloco = codigo.split("def _serve_timeline")[1].split("def _serve_capabilities")[0]
    assert "capture_id" in bloco
    assert "?capture=" in bloco
    assert "#pid=" in bloco


def test_o_relatorio_aceita_captura_especifica(codigo):
    """
    /agent must know how to render the requested capture, not only the last one.

    UPDATED on 2026-09-18 (C-149): reading the database left the route and went to `_relatorio_de()`, the single source
    shared
    with the download route, so the document attached to the case is the same one read on screen. The behavior under
    test did
    not change; what changed is WHERE it lives, so the test now asserts both halves: the route READS the parameter and
    HANDS
    it to the fetcher, and the fetcher uses the parameter to choose the capture.
    """
    bloco = codigo.split("elif self.path.startswith('/agent/')")[1][:2500]
    assert "captura_pedida" in bloco, 'the route stopped reading the ?capture= parameter'
    assert "self._relatorio_de(" in bloco, 'the route no longer builds the report'

    # Revised on 2026-11-24 (F-061): reading the capture moved from _relatorio_de to _dados_da_captura, the single source of
    # the
    # technical and executive reports.
    relatorio = codigo.split("def _relatorio_de(")[1].split("def _navegacao_de_capturas(")[0]
    assert "self._dados_da_captura(" in relatorio and "captura_pedida" in relatorio
    montagem = codigo.split("def _dados_da_captura(")[1].split("def _relatorio_de(")[0]
    assert "get_snapshot_details" in montagem
    assert "captura_pedida" in montagem, (
        "a montagem ignora a captura pedida e sempre abriria a mais recente")


# ------------------------------------------------------------------------------
# CHAOS DOES NOT CONTAMINATE THE WHOLE HOST
# ------------------------------------------------------------------------------
def test_o_preload_global_nao_aponta_para_tmp():
    """
    The defect seen on a deployed agent: /etc/ld.so.preload pointed to a lib in /tmp, and since the preload is global,
    EVERY
    process of the host was marked as a library from an untrusted location. The preload lib now lives in a system
    path.
    """
    texto = io.open(CHAOS, encoding="utf-8").read()
    # The line that writes the preload uses the system lib, not the one in /tmp or /dev/shm.
    m = re.search(r'echo\s+"\$\{SYS_LIB\}"\s*>\s*"\$\{PRELOAD_FILE\}"', texto)
    assert m, 'the preload must point to the lib in a system path'
    assert 'SYS_LIB_DIR="/usr/local/lib"' in texto


def test_run_chaos_procura_o_maker_em_varios_caminhos():
    """
    chaos_maker is not in the same place on every host: a source deploy puts it in /opt/sys-inspector/tools, the RPM
    exposes
    /usr/bin/chaos_maker.sh, and the lab may leave it in /tmp. Fixing a single path made the scenario SKIP the runtime
    chaos
    silently on hosts that use another (that is what happened on 168 and 200).
    """
    texto = io.open(CHAOS, encoding="utf-8").read()
    assert "find_chaos_maker" in texto
    for caminho in ("/usr/bin/chaos_maker.sh", "/tmp/chaos_maker.sh"):
        assert caminho in texto
    # Leaves a mark in the log to tell "ran and finished" from "never ran".
    assert "CHAOS_MAKER_START" in texto
    assert "CHAOS_MAKER_NOT_FOUND" in texto


def test_gateway_guard_e_opt_in_e_local_only():
    """
    By default it runs --all on every host (network chaos is transient: tc and iptables are undone at the end and
    reset by a
    reboot). The gateway lock exists as opt-in (SAFE_ON_GATEWAY=1) and, when on, the host that owns the lab gateway IP
    runs
    only local modules, without --net or --firewall.

    ip_forward is NOT used: it comes on by default in every VirtualBox VM.
    """
    texto = io.open(CHAOS, encoding="utf-8").read()
    assert 'modulos="--all"' in texto
    assert "SAFE_ON_GATEWAY" in texto
    assert "LAB_GATEWAY_IP" in texto
    m = re.search(r'modulos="(--disk[^"]*)"', texto)
    assert m and "--net" not in m.group(1) and "--firewall" not in m.group(1)


def test_apenas_um_processo_carrega_lib_de_local_estranho():
    """
    Only the planted process loads the lib from /dev/shm, through its own environment. Nothing else on the host is
    touched by
    the runtime signal.
    """
    texto = io.open(CHAOS, encoding="utf-8").read()
    assert "LD_PRELOAD=" in texto
    assert 'SHM_LIB="/dev/shm/' in texto
    # The /dev/shm lib does NOT go into the global /etc/ld.so.preload.
    assert re.search(r'"\$\{SHM_LIB\}"\s*>\s*"\$\{PRELOAD_FILE\}"', texto) is None
