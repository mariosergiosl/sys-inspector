# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_run_once.py
# DESCRIPTION: Guards the agent --once flag (C-134).
#
# WHY: Removing the snapshot, live and local-live modes also took away the first use in ONE LINE:
#
# sudo sys-inspector --mode snapshot --interval 20
#
# Without it, trying the tool would require keys, token, server_ip and two processes. --once gives back the single line
# without bringing back a second collection path: it is the SAME agent, stopping after one cycle. That distinction is
# the
# whole point of the decision, and it is what these tests protect: if someone turns --once into its own path, the
# divergence C-134 dissolved comes back through the back door.
#
# The defect the first test catches raises no exception: a loop that does not break simply DOES NOT RETURN. Without a
# deadline, a hung test is indistinguishable from a slow test.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import importlib.util
import io
import os
import threading

import pytest

# daemon_controller imports the engine, which imports BCC. The three tests that run the loop for real depend on it; the
# ones
# that read the SOURCE hold on any platform, and so the guard is per test and not on the whole module: skipping the
# whole
# file on Windows would hide the locks that need no kernel.
SEM_BCC = importlib.util.find_spec("bcc") is None
precisa_bcc = pytest.mark.skipif(SEM_BCC, reason="requer BCC (Linux com eBPF)")


def _com_prazo(segundos, funcao, *args, **kwargs):
    """Runs `funcao` in a thread and requires it to FINISH within the deadline."""
    resultado = {}

    def alvo():
        try:
            resultado["valor"] = funcao(*args, **kwargs)
        except Exception as exc:            # pragma: no cover - so em falha
            resultado["erro"] = exc

    t = threading.Thread(target=alvo)
    t.daemon = True
    t.start()
    t.join(segundos)
    assert not t.is_alive(), (
        "run() nao retornou em %ss: o --once nao quebrou o laco, que e "
        "exatamente o defeito que este teste guarda" % segundos)
    if "erro" in resultado:
        raise resultado["erro"]
    return resultado["valor"]


class _EngineFalso(object):
    """An engine that does not touch the kernel: here the LOOP is tested, not the collection."""


def _controlador(run_once, ciclos_registrados):
    """
    Builds an ACTUAL DaemonController with the expensive parts neutralized.

    It is not an imitation of the whole controller: it is the actual class, with the collection and the engine
    creation
    swapped. What is measured is the only thing --once changes, which is WHEN the loop ends.
    """
    from src.controllers.daemon_controller import DaemonController

    ctrl = DaemonController.__new__(DaemonController)
    ctrl.run_once = run_once
    ctrl.agent_uuid = "teste-agente"
    ctrl.shutdown_event = threading.Event()
    ctrl.interval = 0.05
    ctrl.capture_duration = 0
    ctrl.logger = __import__("logging").getLogger("TesteDaemon")
    ctrl.config = {}
    ctrl.db = None                  # without a database there is no file of records to write

    # [C-105] Idle mode state, built by hand like the rest.
    #
    # This controller is born through __new__, without going through __init__, so every field the loop uses must be
    # declared
    # HERE. It comes off on purpose: what this file measures is when the loop ENDS, and the idle mode changes when it
    # CAPTURES.
    # Mixing the two would make one test fail because of the other subject.
    ctrl.idle_mode = False
    ctrl.capture_every = 0
    ctrl._ultima_captura = None

    def coleta(engine, ciclo):
        ciclos_registrados.append(ciclo)
        # Without --once, the loop only stops from outside: the test itself signals the stop after a few cycles, so it
        # does not run
        # forever.
        if not run_once and len(ciclos_registrados) >= 3:
            ctrl.shutdown_event.set()

    ctrl.collect_and_store = coleta
    ctrl.reload_config_if_changed = lambda: None

    class _OutboxFalso(object):
        enabled = False

        def deliver_once(self):
            pass

        def check_in(self):
            return []

    ctrl.outbox = _OutboxFalso()
    ctrl._handle_commands = lambda engine, cmds: None
    return ctrl


def _roda(ctrl, monkeypatch):
    """Runs ctrl.run() with the eBPF engine replaced by an inert object."""
    import src.controllers.daemon_controller as mod
    monkeypatch.setattr(mod, "SysInspectorEngine", lambda cfg: _EngineFalso())
    return _com_prazo(10, ctrl.run)


# ------------------------------------------------------------------------------
# WHAT --once CHANGES: WHEN THE LOOP ENDS
# ------------------------------------------------------------------------------
@precisa_bcc
def test_com_once_o_agente_roda_um_ciclo_e_sai(monkeypatch):
    ciclos = []
    _roda(_controlador(True, ciclos), monkeypatch)
    assert ciclos == [1], "um ciclo, e so um: %s" % ciclos


@precisa_bcc
def test_sem_once_o_agente_continua_no_laco(monkeypatch):
    """
    The counterpart. If the loop always stopped, the agent would stop being an agent, and the defect would be much
    worse than
    the opposite: a host that captured once and went silent looks like a healthy host.
    """
    ciclos = []
    _roda(_controlador(False, ciclos), monkeypatch)
    assert len(ciclos) >= 3, "o laco tinha que continuar: %s" % ciclos


@precisa_bcc
def test_o_once_sai_depois_da_entrega_e_nao_antes(monkeypatch):
    """
    The order matters in a one-off run WITH a configured server: exiting right after the capture would leave the
    evidence
    stuck in the local database, and the operator would conclude the agent did not deliver.
    """
    import src.controllers.daemon_controller as mod

    ordem = []
    ciclos = []
    ctrl = _controlador(True, ciclos)

    coleta_original = ctrl.collect_and_store

    def coleta(engine, ciclo):
        ordem.append("captura")
        coleta_original(engine, ciclo)

    class _OutboxQueRegistra(object):
        enabled = True

        def deliver_once(self):
            ordem.append("entrega")

        def check_in(self):
            return []

    ctrl.collect_and_store = coleta
    ctrl.outbox = _OutboxQueRegistra()

    monkeypatch.setattr(mod, "SysInspectorEngine", lambda cfg: _EngineFalso())
    _com_prazo(10, ctrl.run)

    assert ordem == ["captura", "entrega"], ordem


# ------------------------------------------------------------------------------
# --once MUST NOT BECOME A COLLECTION PATH OF ITS OWN
# ------------------------------------------------------------------------------
def test_o_once_usa_o_mesmo_collect_and_store_do_agente():
    """
    The lock against the return of the divergence. C-134 removed three parallel collections; if --once gets its own
    routine,
    the problem comes back under another name. The loop code may only have ONE collection call.
    """
    fonte = io.open(os.path.join("src", "controllers", "daemon_controller.py"),
                    encoding="utf-8").read()
    inicio = fonte.index("def run(self")
    # Cuts UP TO THE NEXT METHOD. Going to the end of the file would catch the very definition of collect_and_store and
    # the
    # calls of other methods, and the test would start measuring something else.
    fim = fonte.index("\n    def ", inicio + 1)
    corpo = fonte[inicio:fim]
    assert corpo.count("self.collect_and_store(") == 1, (
        'the agent loop now has more than one collection path')


def test_a_flag_existe_na_linha_de_comando():
    """
    Checks the argument in the parser, and not only the controller parameter: a flag that exists in the code and not
    on the
    command line does not give back the one-line first use, which is the reason it exists.
    """
    fonte = io.open("main.py", encoding="utf-8").read()
    assert '"--once"' in fonte
    assert "run_once=args.once" in fonte


def test_os_modos_removidos_nao_voltam_pelo_parser():
    """
    Guard of C-134 itself: snapshot, live and local-live must not reappear as an accepted option, not even through a
    merge
    mistake.
    """
    fonte = io.open("main.py", encoding="utf-8").read()
    inicio = fonte.index('parser.add_argument("--mode"')
    trecho = fonte[inicio:inicio + 300]
    for modo in ("'snapshot'", "'live'", "'local-live'"):
        assert modo not in trecho, modo
    assert "'daemon'" in trecho and "'server'" in trecho
