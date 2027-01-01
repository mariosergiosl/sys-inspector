# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/conftest.py
# DESCRIPTION: Shared pytest configuration. Makes 'import src...' work from the repository root, wherever pytest is
# invoked from.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import atexit
import os
import shutil
import signal
import stat
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# [F-273] Suite temporaries in a single folder, removed when the suite passes.
# Measured on 2026-10-10 on the test VM: each run left about 430 tmpXXXX directories in /tmp (a t.db database and an
# .agent_id in each), because the tests use tempfile.mkdtemp without cleaning up; there were already 16833 since August.
# This file is imported before collection, so the redirect also catches mkdtemp called in a class body. On failure the
# folder stays, for investigation.
# pytest's own tmp_path stays OUTSIDE the redirect: it cleans its folder at shutdown, after this file, and with that
# folder inside the session folder it complained of FileNotFoundError at the end of every run. pytest already keeps only
# its last three runs.
os.environ.setdefault("PYTEST_DEBUG_TEMPROOT", tempfile.gettempdir())
TMP_DA_SESSAO = tempfile.mkdtemp(prefix="si-pytest-")
tempfile.tempdir = TMP_DA_SESSAO


def _tirar_setuid(pasta):
    """
    A setuid copy of root left in /tmp gives root to any user: on 2026-12-31 the test hosts had 6 to 9
    of them, interpreters of Python among them. A folder kept for investigation loses the bit.
    """
    for raiz, _pastas, arquivos in os.walk(pasta):
        for nome in arquivos:
            caminho = os.path.join(raiz, nome)
            try:
                modo = os.lstat(caminho).st_mode
                if stat.S_ISREG(modo) and modo & (stat.S_ISUID | stat.S_ISGID):
                    os.chmod(caminho, stat.S_IMODE(modo) & 0o777)
            except OSError:
                pass


_DONO, _CONFIG = os.getpid(), []


def _ao_sair():
    """Also when the run is interrupted; a runner without pytest never comes to pytest_sessionfinish."""
    if os.getpid() != _DONO:        # a child made by fork has the same handlers, and the folder is not its own
        return
    _tirar_das_pastas()
    if "_pytest" not in sys.modules:
        tempfile.tempdir = None
        shutil.rmtree(TMP_DA_SESSAO, ignore_errors=True)


def _tirar_das_pastas():
    _tirar_setuid(TMP_DA_SESSAO)
    for config in _CONFIG:
        fabrica = getattr(config, "_tmp_path_factory", None) or getattr(config, "_tmpdirhandler", None)
        base = getattr(fabrica, "_basetemp", None)
        if base is not None:        # pytest keeps its last three runs
            _tirar_setuid(str(base))


def _ao_terminar(sinal, _quadro):
    """Cleans and lets the signal end the process: an exception here is only a failed test for pytest, which goes on."""
    _ao_sair()
    signal.signal(sinal, signal.SIG_DFL)
    os.kill(os.getpid(), sinal)


def pytest_configure(config):
    _CONFIG.append(config)


atexit.register(_ao_sair)
try:
    # Without this, a run ended by timeout(1) does not come to atexit.
    if signal.getsignal(signal.SIGTERM) == signal.SIG_DFL:
        signal.signal(signal.SIGTERM, _ao_terminar)
except ValueError:
    pass        # not the main thread


# Only one eBPF engine at a time across the parallel groups of the suite (si-roda-suite.sh runs 5 pytest processes).
# Attaching or detaching an fexit swaps the kernel trampoline of the function, and the calls already asleep inside it
# lose their return probe. Measured on 2026-12-23 on kernel 6.4 (.161): with another process attaching and detaching
# an fexit on vfs_read in a loop, test_vetor_e_muitas_leituras_ao_mesmo_tempo lost the 100 blocked reads in 10 of 10
# runs; without it, 0 of 59. The lock is held from carregar() to descarregar() of each engine of the process.
TRAVA_DO_MOTOR = "/tmp/si-pytest-motor-ebpf.lock"
_trava = {"fd": None, "motores": 0}


def _prender_motor():
    """Takes the suite engine lock (first engine of this process)."""
    import fcntl
    if _trava["motores"] == 0:
        fd = os.open(TRAVA_DO_MOTOR, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)        # [AUD-314] a failed flock does not leave the descriptor open
            raise
        _trava["fd"] = fd
    _trava["motores"] += 1


def _soltar_motor():
    """Releases the lock when the last engine of this process is unloaded."""
    import fcntl
    if _trava["motores"] == 0:
        return
    _trava["motores"] -= 1
    if _trava["motores"] == 0:
        fcntl.flock(_trava["fd"], fcntl.LOCK_UN)
        os.close(_trava["fd"])
        _trava["fd"] = None


def _serializar(classe):
    """Wraps carregar/descarregar of an engine class with the suite lock (once per class)."""
    if getattr(classe.carregar, "__name__", "") == "carregar_com_trava":
        return
    carregar, descarregar = classe.carregar, classe.descarregar

    def carregar_com_trava(self, *args, **kwargs):
        if getattr(self, "_si_trava", False):
            return carregar(self, *args, **kwargs)
        _prender_motor()
        self._si_trava = True
        # [AUD-307] carregar() calls descarregar(silencioso=True) before its fallback attempt: the lock stays.
        self._si_carregando = True
        try:
            return carregar(self, *args, **kwargs)
        except BaseException:
            self._si_trava = False
            _soltar_motor()
            raise
        finally:
            self._si_carregando = False

    def descarregar_com_trava(self, *args, **kwargs):
        try:
            return descarregar(self, *args, **kwargs)
        finally:
            if getattr(self, "_si_trava", False) and not getattr(self, "_si_carregando", False):
                self._si_trava = False
                _soltar_motor()

    classe.carregar, classe.descarregar = carregar_com_trava, descarregar_com_trava


def _serializar_motores():
    """Applies the lock to both engines; nothing to do where flock does not exist."""
    try:
        import fcntl  # noqa: F401
        from src.probes import backend, backend_core
    except ImportError:
        return
    for classe in (backend_core.BackendCore, backend.BackendBcc):
        _serializar(classe)


_serializar_motores()


def pytest_sessionfinish(session, exitstatus):
    """Removes the session temporaries if the suite passed; otherwise says where they are."""
    tempfile.tempdir = None
    _tirar_das_pastas()         # at the end of the process pytest has already forgotten its folder
    if exitstatus == 0:
        shutil.rmtree(TMP_DA_SESSAO, ignore_errors=True)
    else:
        sys.stderr.write("\n[conftest] temporarios mantidos em %s\n"
                         % TMP_DA_SESSAO)
