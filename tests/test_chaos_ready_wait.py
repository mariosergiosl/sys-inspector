# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_chaos_ready_wait.py
# DESCRIPTION: The chaos command WAITS for the scenario to be ready before capturing.
#
# WHY: Noticed on a deployed agent: running chaos_maker by hand and requesting the capture right after "SYSTEM READY FOR
# COLLECTION" caught ALL the events, while the automatic capture right after the command seemed not to detect. The
# cause:
# chaos_maker runs in the background and takes seconds to set up the artifacts (compiles C, plants files, starts
# processes); capturing the instant it is LAUNCHED catches the empty scene. The capture must wait for the ready marker.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import threading

from src.controllers.daemon_controller import DaemonController


class _Stub(object):
    """Minimal object with what _esperar_chaos_pronto uses."""
    CHAOS_READY_MARK = DaemonController.CHAOS_READY_MARK
    _esperar_chaos_pronto = DaemonController._esperar_chaos_pronto
    _log_tem_marcador = DaemonController._log_tem_marcador

    def __init__(self):
        self.shutdown_event = threading.Event()


class _ProcessoFalso(object):
    """Minimal Popen: `codigo` is None while alive, an integer after dying."""

    def __init__(self, codigo=None):
        self.returncode = codigo

    def poll(self):
        return self.returncode


def test_espera_ate_o_marcador_de_pronto(tmp_path):
    log = tmp_path / "chaos.log"
    log.write_text("linha 1\n>>> SYSTEM READY FOR COLLECTION (start now) <<<\n")
    stub = _Stub()
    assert stub._esperar_chaos_pronto(str(log), timeout=2) is True


def test_timeout_quando_o_marcador_nao_aparece(tmp_path):
    log = tmp_path / "chaos.log"
    log.write_text("preparando ambiente...\ninjetando rede...\n")
    stub = _Stub()
    # Without the marker, False at the time cap. The caller TURNS that into a command failure: capturing a scene that
    # did not
    # start produces a normal-looking capture that denies detection that works.
    assert stub._esperar_chaos_pronto(str(log), timeout=1) is False


def test_desiste_cedo_quando_o_processo_do_chaos_morre(tmp_path):
    """
    A script that dies will not print any marker, and waiting the whole cap only delays the bad news. This is the case
    of
    2026-08-20: chaos_maker had CRLF and died at the first `{`, without running a line.
    """
    import time

    log = tmp_path / "chaos.log"
    log.write_text("chaos_maker.sh: line 81: syntax error near `{'\n")
    stub = _Stub()
    inicio = time.time()
    pronto = stub._esperar_chaos_pronto(str(log), timeout=30,
                                        processo=_ProcessoFalso(codigo=2))
    assert pronto is False
    assert time.time() - inicio < 5, (
        'waited the whole cap for a process that had already died')


def test_processo_morto_com_marcador_presente_conta_como_pronto(tmp_path):
    """
    A scenario may set everything up, print the marker and ONLY THEN end. Treating "process died" as a failure without
    rereading the log would fail a good, short run.
    """
    log = tmp_path / "chaos.log"
    log.write_text("montado\n>>> SYSTEM READY FOR COLLECTION (start now) <<<\n")
    stub = _Stub()
    assert stub._esperar_chaos_pronto(str(log), timeout=5,
                                      processo=_ProcessoFalso(codigo=0)) is True


def test_processo_vivo_sem_marcador_continua_esperando(tmp_path):
    """Process up and scene still being set up: does not give up, waits for the cap."""
    log = tmp_path / "chaos.log"
    log.write_text("compilando artefatos...\n")
    stub = _Stub()
    assert stub._esperar_chaos_pronto(str(log), timeout=1,
                                      processo=_ProcessoFalso(codigo=None)) is False


def test_sem_processo_o_comportamento_antigo_e_preservado(tmp_path):
    """A call without the Popen (old code and tests) still works."""
    log = tmp_path / "chaos.log"
    log.write_text(">>> SYSTEM READY FOR COLLECTION (start now) <<<\n")
    stub = _Stub()
    assert stub._esperar_chaos_pronto(str(log), timeout=2) is True


def test_log_ausente_nao_quebra(tmp_path):
    stub = _Stub()
    assert stub._esperar_chaos_pronto(str(tmp_path / "nao_existe.log"),
                                      timeout=1) is False


def test_shutdown_interrompe_a_espera(tmp_path):
    log = tmp_path / "chaos.log"
    log.write_text("ainda montando\n")
    stub = _Stub()
    stub.shutdown_event.set()
    # With shutdown requested, it does not stay stuck until the timeout.
    assert stub._esperar_chaos_pronto(str(log), timeout=30) is False


def test_o_comando_de_chaos_captura_apos_esperar():
    """
    The command handler calls _run_chaos (which waits for ready) and ONLY THEN collect_and_store. The order is what
    makes
    sure the capture catches the scenario up, and not the empty scene.
    """
    import inspect
    fonte = inspect.getsource(DaemonController._handle_commands)
    idx_chaos = fonte.find("_run_chaos")
    idx_collect = fonte.find("collect_and_store", idx_chaos)
    assert idx_chaos != -1 and idx_collect != -1
    assert idx_chaos < idx_collect
