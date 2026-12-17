# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_chaos_failure_reporting.py
# DESCRIPTION: A scenario that does not start FAILS the command, instead of becoming a capture.
#
# WHY: 2026-08-20, found on a deployed agent. chaos_maker.sh reached the VM with CRLF and died at the first `{`, without
# running a line. The daemon never checked whether the process was still alive: it waited for the time cap, answered
# "setup not confirmed (capturing anyway)" and captured. The result was a normal-looking capture, with nothing detected,
# and the obvious reading of that is "the tool does not detect", when the truth is that the scene never existed.
#
# Capturing nothing is WORSE than not capturing: it denies detection that works, and contradicts the yardstick (D-025).
# That is why the correct outcome is to fail loudly, saying why.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import glob
import os
import subprocess
import tempfile
import threading
import time

import pytest

from src.controllers.daemon_controller import DaemonController


class _ProcessoMorto(object):
    """Popen of a script that already ended."""

    def __init__(self, codigo=2):
        self.returncode = codigo

    def poll(self):
        return self.returncode


class _ProcessoVivo(object):
    """Popen of a script that keeps running and never confirms anything."""

    returncode = None

    def poll(self):
        return None


class _Daemon(object):
    """Minimal DaemonController to exercise _run_chaos."""

    CHAOS_READY_MARK = DaemonController.CHAOS_READY_MARK
    CHAOS_SETUP_TIMEOUT = 2
    CHAOS_LOGS_MANTIDOS = DaemonController.CHAOS_LOGS_MANTIDOS
    # [F-254] Own directory: the test does not write to the host's /tmp.
    CHAOS_LOG_DIR = tempfile.mkdtemp(prefix="si_teste_chaos_")
    _run_chaos = DaemonController._run_chaos
    _esperar_chaos_pronto = DaemonController._esperar_chaos_pronto
    _log_tem_marcador = DaemonController._log_tem_marcador
    # staticmethod: without rewrapping, copying the function into the stub class turns it into an instance method, and
    # `self`
    # would come in as the log path.
    _final_do_log = staticmethod(DaemonController._final_do_log)

    def __init__(self):
        self.shutdown_event = threading.Event()
        # REV-005: the scenario runs only on an agent that turned it on.
        self.config = {"daemon": {"allow_scenarios": True}}

    def _limpar_logs_de_chaos_antigos(self):
        pass


def _popen_falso(saida, processo):
    """
    Replaces Popen: writes `saida` to the log the daemon opened and returns `processo`. Does not run the actual
    chaos_maker:
    this test is about the OUTCOME of the command, and planting artifacts on the host running the tests would be
    exactly
    what the tool promises never to do.
    """
    def _fabrica(args, stdout=None, stderr=None, start_new_session=None,
                 env=None):
        if stdout is not None:
            stdout.write(saida)
            stdout.flush()
        return processo
    return _fabrica


def test_script_que_morre_faz_o_comando_falhar(monkeypatch):
    """The deployed case: syntax error, dead process, no marker."""
    daemon = _Daemon()
    erro = ("chaos_maker.sh: line 81: syntax error near unexpected token "
            "`$'{\\r''\n")
    monkeypatch.setattr(subprocess, "Popen",
                        _popen_falso(erro, _ProcessoMorto(codigo=2)))

    with pytest.raises(RuntimeError) as exc:
        daemon._run_chaos({"duration": 30})

    msg = str(exc.value)
    assert "codigo 2" in msg, 'the message does not say which code the script died with'
    assert "nao vale" in msg, (
        "a mensagem precisa dizer que a CAPTURA nao vale: sem isso o operador "
        "le a captura vazia como ausencia de ameaca")


def test_a_falha_carrega_o_final_do_log(monkeypatch):
    """
    The error must SAY the reason. Without the log in the message, the operator gets "the scenario did not start" and
    has to
    log into the host to find out why.
    """
    daemon = _Daemon()
    monkeypatch.setattr(
        subprocess, "Popen",
        _popen_falso("bash: linha 81: syntax error near `{'\n",
                     _ProcessoMorto(codigo=2)))

    with pytest.raises(RuntimeError) as exc:
        daemon._run_chaos({"duration": 30})

    assert "syntax error" in str(exc.value), (
        'the script error did not reach the command message')


def test_processo_vivo_sem_confirmar_tambem_falha(monkeypatch):
    """
    A half scenario is as bad as no scenario: the report would measure an incomplete scene and the number would come
    out
    wrong on the low side, without anyone knowing.
    """
    daemon = _Daemon()
    monkeypatch.setattr(subprocess, "Popen",
                        _popen_falso("compilando...\n", _ProcessoVivo()))

    with pytest.raises(RuntimeError) as exc:
        daemon._run_chaos({"duration": 30})

    assert "segue rodando" in str(exc.value)


def test_cenario_que_sobe_devolve_sucesso(monkeypatch):
    """The counterproof: with the marker in the log, the command finishes normally."""
    daemon = _Daemon()
    saida = "montando\n%s\n" % DaemonController.CHAOS_READY_MARK
    monkeypatch.setattr(subprocess, "Popen",
                        _popen_falso(saida, _ProcessoVivo()))

    resultado = daemon._run_chaos({"duration": 30})
    assert "pronto para captura" in resultado
    assert "log %s" % os.path.join(_Daemon.CHAOS_LOG_DIR, "si_chaos_") in resultado


def test_marcador_impresso_e_processo_encerrado_ainda_e_sucesso(monkeypatch):
    """
    A short run is valid: it sets everything up, prints the marker, ends. Treating "process died" as a failure without
    rereading the log would fail a good run.
    """
    daemon = _Daemon()
    saida = "%s\n" % DaemonController.CHAOS_READY_MARK
    monkeypatch.setattr(subprocess, "Popen",
                        _popen_falso(saida, _ProcessoMorto(codigo=0)))

    assert "pronto para captura" in daemon._run_chaos({"duration": 30})


def test_final_do_log_sem_arquivo():
    assert "ilegivel" in DaemonController._final_do_log("/nao/existe/x.log")


def test_final_do_log_vazio(tmp_path):
    log = tmp_path / "vazio.log"
    log.write_text("")
    assert "vazio" in DaemonController._final_do_log(str(log))


def test_final_do_log_traz_o_fim_e_nao_o_comeco(tmp_path):
    """
    The error is at the END of the log. Truncating from the start would deliver the script header and hide exactly the
    line
    that matters.
    """
    log = tmp_path / "grande.log"
    log.write_text("inicio\n" + ("ruido\n" * 500) + "ERRO FINAL AQUI\n")
    rabo = DaemonController._final_do_log(str(log), limite=100)
    assert "ERRO FINAL AQUI" in rabo
    assert "inicio" not in rabo


def test_run_chaos_falha_explicito_se_o_script_nao_existe(monkeypatch):
    """A missing script already failed loudly; make sure it keeps failing."""
    daemon = _Daemon()
    monkeypatch.setattr(os.path, "exists", lambda p: False)

    with pytest.raises(RuntimeError) as exc:
        daemon._run_chaos({"duration": 30})
    assert "not installed" in str(exc.value)


def test_o_teste_nao_deixa_log_de_cenario_no_tmp_do_host(monkeypatch):
    """
    [F-254] Running the scenario command through the test stub must not create anything in the host's /tmp. FAILS ON
    THE
    PREVIOUS VERSION, which wrote to /tmp/si_chaos_<ts>-<pid>.log with a fixed path: found on 2026-10-09 as a fake
    scenario
    log on .161.
    """
    # By modification date, not by name: the name uses the second and the PID, and another test in the same second and
    # process already creates the SAME name. Comparing names, the first version of this test passed against the
    # defective
    # code while /tmp of .161 went from 16 to 18 files.
    inicio = time.time() - 1
    daemon = _Daemon()
    saida = "montando\n%s\n" % DaemonController.CHAOS_READY_MARK
    monkeypatch.setattr(subprocess, "Popen",
                        _popen_falso(saida, _ProcessoVivo()))
    daemon._run_chaos({"duration": 30})
    tocados = [p for p in glob.glob("/tmp/si_chaos_*.log")
               if os.path.getmtime(p) >= inicio]
    assert not tocados, (
        "o teste escreveu log de cenario no /tmp do host: %s" % tocados)


def test_o_diretorio_real_dos_logs_continua_sendo_o_tmp():
    """In use nothing changes: the operator still finds the logs in /tmp."""
    assert DaemonController.CHAOS_LOG_DIR == "/tmp"
