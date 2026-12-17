# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_config_reload.py
# DESCRIPTION: The agent rereads its own configuration without restarting.
#
# Observed on a deployed agent: changing the agent transport required restarting the process, and whoever forgot was
# left
# with an agent trying the old address in backoff, without a visible error, while the file already said something else.
# Restarting also discards the capture window in progress, which in an investigation may be precisely the one that
# matters.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import time

import pytest
import yaml

from src.controllers.daemon_controller import DaemonController


class BancoFalso(object):
    agent_id = "agente-teste"

    def get_pending_snapshots(self, limit=10):
        return []


def _tocar(caminho):
    """
    Advances the file timestamp explicitly.

    Rewriting the file does not guarantee a different mtime: the two writes may fall within the same clock resolution
    of the
    file system, and the test would depend on how fast the machine is.
    """
    futuro = time.time() + 10
    os.utime(caminho, (futuro, futuro))


def _escrever(caminho, destino="10.0.0.1", intervalo=15, captura=15):
    dados = {"general": {"mode": "daemon"},
             "security": {"public_key_path": "chave.pub",
                          "private_key_path": "chave.pem"},
             "daemon": {"interval": intervalo, "capture_duration": captura,
                        "server_ip": destino, "auth_token": "t",
                        "server_port": 8080, "use_tls": False}}
    with io.open(caminho, "w", encoding="utf-8") as fh:
        yaml.safe_dump(dados, fh)


@pytest.fixture
def controller(tmp_path, monkeypatch):
    caminho = str(tmp_path / "config.yaml")
    _escrever(caminho)

    # The public key takes no part in this behavior; loading it for real would only bring one more file for the test to
    # keep.
    monkeypatch.setattr("src.controllers.daemon_controller.load_public_key",
                        lambda p: "chave")

    from src.utils.config_loader import load_config
    ctrl = DaemonController(load_config(caminho), BancoFalso(), None)
    return ctrl, caminho


# ------------------------------------------------------------------------------
# RELEITURA
# ------------------------------------------------------------------------------
def test_untouched_file_is_not_reread(controller):
    """
    Rereading every cycle without need would spend I/O on the inspected host, which is exactly where the tool must
    weigh as
    little as possible.
    """
    ctrl, _ = controller
    assert ctrl.reload_config_if_changed() is False


def test_new_interval_takes_effect_without_restart(controller):
    ctrl, caminho = controller
    _escrever(caminho, intervalo=90, captura=45)
    _tocar(caminho)

    assert ctrl.reload_config_if_changed() is True
    assert ctrl.interval == 90
    assert ctrl.capture_duration == 45


def test_new_destination_takes_effect_without_restart(controller):
    """
    It was the most expensive silent failure: the agent kept talking to the old server while the operator thought it
    had
    already migrated.
    """
    ctrl, caminho = controller
    assert "10.0.0.1" in ctrl.outbox._base_url()

    _escrever(caminho, destino="10.0.0.9")
    _tocar(caminho)
    ctrl.reload_config_if_changed()

    assert "10.0.0.9" in ctrl.outbox._base_url()


def test_reload_clears_backoff_from_the_old_destination(controller):
    """
    The backoff belongs to the destination that failed. Inheriting it would make the agent wait minutes before the
    first try
    against the new address, which may be perfectly healthy.
    """
    ctrl, caminho = controller
    ctrl.outbox._failures = 5
    ctrl.outbox._next_attempt = time.time() + 300

    _escrever(caminho, destino="10.0.0.9")
    _tocar(caminho)
    ctrl.reload_config_if_changed()

    assert ctrl.outbox._failures == 0
    assert ctrl.outbox._should_wait() is False


# ------------------------------------------------------------------------------
# ROBUSTEZ
# ------------------------------------------------------------------------------
def test_broken_file_does_not_stop_collection(controller):
    """A typo in the file must not bring collection down: the agent goes on with what was already in force and warns."""
    ctrl, caminho = controller
    intervalo_anterior = ctrl.interval

    with io.open(caminho, "w", encoding="utf-8") as fh:
        fh.write("isto: nao: e: yaml: valido:\n  - [")
    _tocar(caminho)

    ctrl.reload_config_if_changed()
    assert ctrl.interval == intervalo_anterior


def test_broken_file_is_not_retried_every_cycle(controller):
    """Reprocessing the same broken file every cycle would only fill the log."""
    ctrl, caminho = controller
    with io.open(caminho, "w", encoding="utf-8") as fh:
        fh.write("[[[")
    _tocar(caminho)

    ctrl.reload_config_if_changed()
    assert ctrl.reload_config_if_changed() is False


def test_config_records_its_own_origin(tmp_path):
    """Without knowing which file it came from, a long-running process would have no way to reread anything."""
    from src.utils.config_loader import load_config
    caminho = str(tmp_path / "config.yaml")
    _escrever(caminho)
    assert load_config(caminho).get("_source_path", "").endswith("config.yaml")


def test_a_typo_in_the_file_never_kills_a_running_agent(controller):
    """
    load_config exits the process when the YAML does not parse. At startup that is correct; on a running agent it
    would be
    an operator typo bringing down the collection of a host under investigation.
    """
    ctrl, caminho = controller
    with io.open(caminho, "w", encoding="utf-8") as fh:
        fh.write("chave: [sem fechar\n")
    _tocar(caminho)

    ctrl.reload_config_if_changed()  # must not raise SystemExit
