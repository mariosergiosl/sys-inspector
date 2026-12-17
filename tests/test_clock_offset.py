# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_clock_offset.py
# DESCRIPTION: Measurement of the host clock offset (for the cross-host timeline).
#
# WHY: The event already carried clock_offset and corrected_ts already used it, but the agent stored a FIXED 0.0, and an
# assumed 0.0 is a guess, not a fact (D-019). Now the agent MEASURES through chronyc and tells measured from not
# measured.
# Twelve seconds of skew invert the order between hosts, and a wrong sequence in a report is worse than none.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================


from src.core import clock


class _FakeProc(object):
    def __init__(self, saida):
        self._saida = saida

    def communicate(self, timeout=None):
        return (self._saida, "")

    def kill(self):
        pass


def _com_chronyc(monkeypatch, saida):
    monkeypatch.setattr(clock.shutil, "which", lambda _n: "/usr/bin/chronyc")
    monkeypatch.setattr(clock.subprocess, "Popen",
                        lambda *_a, **_k: _FakeProc(saida))


# ------------------------------------------------------------------------------
# SIGN AND MEASUREMENT
# ------------------------------------------------------------------------------
def test_relogio_adiantado_da_offset_positivo(monkeypatch):
    """'fast of NTP time' is a positive offset: the timestamp is high."""
    _com_chronyc(monkeypatch, "Reference ID : 0A\n"
                 "System time     : 0.012500000 seconds fast of NTP time\n"
                 "Last offset     : +0.000001 seconds\n")
    r = clock.measure_offset()
    assert r["measured"] is True
    assert r["source"] == "chrony"
    assert abs(r["offset"] - 0.0125) < 1e-9


def test_relogio_atrasado_da_offset_negativo(monkeypatch):
    _com_chronyc(monkeypatch,
                 "System time     : 3.500000000 seconds slow of NTP time\n")
    r = clock.measure_offset()
    assert r["measured"] is True
    assert abs(r["offset"] + 3.5) < 1e-9


def test_zero_medido_afirma_sincronia(monkeypatch):
    """A MEASURED 0.0 is not the same as an assumed 0.0: measured=True."""
    _com_chronyc(monkeypatch,
                 "System time     : 0.000000000 seconds fast of NTP time\n")
    r = clock.measure_offset()
    assert r["offset"] == 0.0
    assert r["measured"] is True


# ------------------------------------------------------------------------------
# NO SOURCE = NOT MEASURED (claims nothing)
# ------------------------------------------------------------------------------
def test_sem_chronyc_e_nao_medido(monkeypatch):
    monkeypatch.setattr(clock.shutil, "which", lambda _n: None)
    r = clock.measure_offset()
    assert r["measured"] is False
    assert r["offset"] == 0.0
    assert r["source"] == "unavailable"


def test_saida_sem_a_linha_e_nao_medido(monkeypatch):
    _com_chronyc(monkeypatch, "Reference ID : 0A\nStratum : 3\n")
    r = clock.measure_offset()
    assert r["measured"] is False


def test_timeout_do_chronyc_e_nao_medido(monkeypatch):
    monkeypatch.setattr(clock.shutil, "which", lambda _n: "/usr/bin/chronyc")

    class _Trava(object):
        def communicate(self, timeout=None):
            raise clock.subprocess.TimeoutExpired("chronyc", timeout)

        def kill(self):
            pass
    monkeypatch.setattr(clock.subprocess, "Popen", lambda *_a, **_k: _Trava())
    assert clock.measure_offset()["measured"] is False


# ------------------------------------------------------------------------------
# THE OFFSET FIXES THE ORDER BETWEEN HOSTS
# ------------------------------------------------------------------------------
def test_o_offset_medido_corrige_a_ordem_entre_hosts():
    """
    The practical end: two events, one host 12s ahead. By the raw timestamp the order inverts; with the measured
    offset,
    corrected_ts puts them in the right order.
    """
    from src.core.events import make_event, corrected_ts, EV_PROCESS_START

    adiantado = make_event(1012, EV_PROCESS_START, "a", clock_offset=12.0)
    normal = make_event(1005, EV_PROCESS_START, "b", clock_offset=0.0)

    assert adiantado["ts"] > normal["ts"]                  # bruto: inverte
    assert corrected_ts(adiantado) < corrected_ts(normal)  # corrigido: certo


# ------------------------------------------------------------------------------
# THE AGENT HOST BLOCK CARRIES THE OFFSET
# ------------------------------------------------------------------------------
def test_o_host_identity_inclui_o_offset_medido():
    import inspect
    from src.core.outbox import Outbox
    fonte = inspect.getsource(Outbox._host_identity)
    assert "clock_offset" in fonte
    assert "clock_measured" in fonte
    # [C-106] The measurement comes from the outbox cache, renewed from time to time.
    assert "self._relogio()" in fonte
    assert "measure_offset" in inspect.getsource(Outbox._relogio)
