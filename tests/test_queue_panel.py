# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_queue_panel.py
# DESCRIPTION: Service order of the ingestion queue.
#
# The queue exists so the server is not brought down by all the hosts reporting at the same time. In an investigation,
# however, one host matters more than the others, and the analyst must be able to put it first without stopping the
# collection of the others.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.core.ingest import IngestQueue, PRIORITY_DEFAULT

FONTE = os.path.join("src", "controllers", "server_controller.py")


@pytest.fixture
def fila(tmp_path):
    return IngestQueue(str(tmp_path / "q.db"))


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


# ------------------------------------------------------------------------------
# PRIORIDADE
# ------------------------------------------------------------------------------
def test_unknown_agent_uses_the_default(fila):
    """An agent without an explicit setting must not be left without a position in the queue."""
    assert fila.get_priority("nunca-visto") == PRIORITY_DEFAULT


def test_priority_survives_a_reread(fila):
    fila.set_priority("agente-a", 10)
    assert fila.get_priority("agente-a") == 10


def test_priority_change_reorders_what_is_already_waiting(fila):
    """
    If it only applied to what arrives later, promoting a host under investigation would achieve nothing: what was
    already in
    the queue would stay ahead.
    """
    fila.enqueue("agente-a", {"x": 1})
    fila.enqueue("agente-b", {"x": 2})
    fila.set_priority("agente-b", 5)

    lote = fila.next_batch(limit=2)
    assert lote[0]["agent_uuid"] == "agente-b"


def test_stats_report_what_is_waiting_per_agent(fila):
    """The panel must show who is piling up, not only the total."""
    fila.enqueue("agente-a", {"x": 1})
    fila.enqueue("agente-a", {"x": 2})
    fila.enqueue("agente-b", {"x": 3})

    stats = fila.stats()
    assert stats["pending"] == 3
    assert stats["by_agent"]["agente-a"]["pending"] == 2


# ------------------------------------------------------------------------------
# A TELA
# ------------------------------------------------------------------------------
def test_server_exposes_the_queue_panel(codigo):
    assert "'/queue'" in codigo
    assert "_serve_queue" in codigo


def test_priority_can_be_changed_from_the_panel(codigo):
    assert "'/priority/'" in codigo
    assert "set_priority" in codigo


def test_panel_explains_the_direction_of_the_scale(codigo):
    """
    "Priority 10" does not say by itself whether it is more or less urgent. Without the legend, the analyst may delay
    exactly
    the host they wanted to move forward.
    """
    bloco = codigo.split("def _serve_queue")[1].split("def _serve_command_log")[0]
    assert "menor" in bloco


def test_panel_escapes_agent_names(codigo):
    """
    The hostname comes from the inspected host, which may be compromised. Without escaping, it would inject HTML into
    the
    investigator's screen.

    Agent identification (name, FQDN, IP and UUID) is now done by `_identifica_agente`, so that is where the escape
    must be;
    the screen only calls it. The test checks both sides so the escape is not lost in the change.
    """
    bloco = codigo.split("def _serve_queue")[1].split("def _serve_command_log")[0]
    # [UX-042] Host, IP and ID in three columns, through _celulas_do_agente, which calls
    # estilo_comum.celulas_do_host, and it is that one that escapes.
    assert "_celulas_do_agente(" in bloco
    helper = codigo.split("def _celulas_do_agente")[1].split("def _celulas_da_data")[0]
    assert "estilo_comum.celulas_do_host(" in helper
    from src.exporters.estilo_comum import celulas_do_host
    html = celulas_do_host("<img src=x>", "<i>", "<u>")
    assert "<img" not in html and "<i>" not in html and "<u>" not in html


def test_queue_is_reachable_from_the_fleet(codigo):
    """The route comes from the single navigation bar, not from a link per screen."""
    assert '"/queue"' in codigo
    assert "_barra_navegacao" in codigo
