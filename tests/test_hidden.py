# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_hidden.py
# DESCRIPTION: Detection of a process hidden from the system itself.
#
# A user-space rootkit does not erase the process: it erases the answer the tools give about it. Detection here does not
# trust a single answer, it asks the same thing through independent paths and treats the divergence as the finding.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import errno


from src.collectors import hidden
from src.core.findings import SEV_HIGH, SEV_MEDIUM


def _preparar(monkeypatch, listados, vivos):
    monkeypatch.setattr(hidden, "_tarefas_conhecidas", lambda: set(listados))
    monkeypatch.setattr(hidden, "_pid_existe", lambda pid: pid in vivos)


# ------------------------------------------------------------------------------
# DIVERGENCE BETWEEN THE TWO PATHS
# ------------------------------------------------------------------------------
def test_process_alive_but_absent_from_the_listing_is_flagged(monkeypatch):
    """The kernel schedules the process and /proc does not show it. No legitimate configuration produces that state."""
    _preparar(monkeypatch, listados=[1, 2], vivos={1, 2, 1337})
    assert hidden.find_hidden_pids(pid_max=2000) == [1337]


def test_consistent_system_produces_nothing(monkeypatch):
    """An intact host must not raise an alarm: the false positive costs trust."""
    _preparar(monkeypatch, listados=[1, 2, 3], vivos={1, 2, 3})
    assert hidden.find_hidden_pids(pid_max=2000) == []


def test_process_that_died_between_reads_is_not_reported(monkeypatch):
    """
    A short-lived process diverges once legitimately. Reporting it would fill the report with noise on any busy host.
    """
    estados = [{1, 999}, {1}]

    monkeypatch.setattr(hidden, "_tarefas_conhecidas", lambda: {1})
    monkeypatch.setattr(hidden, "_pid_existe",
                        lambda pid: pid in (estados.pop(0) if estados else {1}))

    assert hidden.find_hidden_pids(pid_max=2000, confirmacoes=2) == []


def test_persistent_divergence_survives_confirmation(monkeypatch):
    """What hides stays hidden; that persistence is what confirms."""
    _preparar(monkeypatch, listados=[1], vivos={1, 4242})
    assert hidden.find_hidden_pids(pid_max=5000, confirmacoes=3) == [4242]


def test_confirmation_rechecks_only_the_suspects(monkeypatch):
    """
    Rescanning the whole range on each run would multiply the cost on the inspected host, which is where the tool must
    weigh
    as little as possible.
    """
    consultados = []

    monkeypatch.setattr(hidden, "_tarefas_conhecidas", lambda: {1})

    def _existe(pid):
        consultados.append(pid)
        return pid in (1, 777)
    monkeypatch.setattr(hidden, "_pid_existe", _existe)

    hidden.find_hidden_pids(pid_max=1000, confirmacoes=2)
    # The first run tests the 999 PIDs the listing does not cover (PID 1 is listed and is not even queried); the second
    # retests only the suspect.
    assert len(consultados) == 1000


# ------------------------------------------------------------------------------
# EXISTENCIA VIA SINAL
# ------------------------------------------------------------------------------
def test_threads_are_not_mistaken_for_hidden_processes(monkeypatch, tmp_path):
    """
    The kernel answers a signal for a thread, but /proc only lists the group leader at the top. Without counting the
    threads
    as known, every multithreaded process became a false accusation, and an intact host showed dozens of "hidden
    processes".
    """
    raiz = tmp_path / "proc"
    (raiz / "10" / "task" / "10").mkdir(parents=True)
    (raiz / "10" / "task" / "11").mkdir()

    monkeypatch.setattr(hidden, "PROC", str(raiz))
    monkeypatch.setattr(hidden, "_pids_listados", lambda: {10})

    assert hidden._tarefas_conhecidas() == {10, 11}


def test_permission_denied_still_means_the_process_exists(monkeypatch):
    """
    A process of another user exists even without being signalable. Treating EPERM as nonexistence would let exactly
    the
    privileged process through.
    """
    def _kill(pid, sig):
        raise OSError(errno.EPERM, "Operation not permitted")
    monkeypatch.setattr(hidden.os, "kill", _kill)

    assert hidden._pid_existe(4242) is True


def test_no_such_process_means_absent(monkeypatch):
    def _kill(pid, sig):
        raise OSError(errno.ESRCH, "No such process")
    monkeypatch.setattr(hidden.os, "kill", _kill)

    assert hidden._pid_existe(4242) is False


# ------------------------------------------------------------------------------
# THREADS
# ------------------------------------------------------------------------------
def test_thread_count_mismatch_is_reported(monkeypatch, tmp_path):
    """Hiding a thread costs less than hiding the process and escapes any tool that only counts processes."""
    raiz = tmp_path / "proc"
    (raiz / "10" / "task" / "10").mkdir(parents=True)
    (raiz / "10" / "status").write_text("Name:\tx\nThreads:\t4\n")

    monkeypatch.setattr(hidden, "PROC", str(raiz))
    monkeypatch.setattr(hidden, "_pids_listados", lambda: {10})

    resultado = hidden.find_hidden_threads()
    assert resultado == [{"pid": 10, "declared": 4, "listed": 1}]


def test_matching_thread_count_is_silent(monkeypatch, tmp_path):
    raiz = tmp_path / "proc"
    (raiz / "10" / "task" / "10").mkdir(parents=True)
    (raiz / "10" / "status").write_text("Threads:\t1\n")

    monkeypatch.setattr(hidden, "PROC", str(raiz))
    monkeypatch.setattr(hidden, "_pids_listados", lambda: {10})

    assert hidden.find_hidden_threads() == []


def test_process_that_vanished_mid_read_does_not_break(monkeypatch, tmp_path):
    """Reading a process that just died must not bring the capture down."""
    monkeypatch.setattr(hidden, "PROC", str(tmp_path / "proc"))
    monkeypatch.setattr(hidden, "_pids_listados", lambda: {999})

    assert hidden.find_hidden_threads() == []


# ------------------------------------------------------------------------------
# ACHADOS
# ------------------------------------------------------------------------------
def test_hidden_pid_becomes_a_high_severity_finding(monkeypatch):
    monkeypatch.setattr(hidden, "find_hidden_pids", lambda: [1337])
    monkeypatch.setattr(hidden, "find_hidden_threads", lambda: [])
    monkeypatch.setattr(hidden, "_detalhe", lambda pid: {"pid": pid})

    achado = hidden.collect_hidden()[0]
    assert achado.severity == SEV_HIGH
    assert achado.technique == "T1014"
    assert "1337" in achado.target


def test_thread_mismatch_is_not_treated_as_certainty(monkeypatch):
    """
    A read race still explains the thread divergence. Giving it the same severity as a hidden PID would waste the
    analyst's
    attention.
    """
    monkeypatch.setattr(hidden, "find_hidden_pids", lambda: [])
    monkeypatch.setattr(hidden, "find_hidden_threads",
                        lambda: [{"pid": 5, "declared": 3, "listed": 2}])

    assert hidden.collect_hidden()[0].severity == SEV_MEDIUM


def test_finding_tells_the_analyst_to_preserve_memory_first(monkeypatch):
    """
    Killing the process destroys the evidence. The recommendation exists to prevent the first reaction from erasing
    what was
    to be proved.
    """
    monkeypatch.setattr(hidden, "find_hidden_pids", lambda: [1337])
    monkeypatch.setattr(hidden, "find_hidden_threads", lambda: [])
    monkeypatch.setattr(hidden, "_detalhe", lambda pid: {"pid": pid})

    assert "memoria" in hidden.collect_hidden()[0].recommendation.lower()


def test_a_broken_scan_never_costs_the_capture(monkeypatch):
    """
    The whole capture is worth more than this collector. A failure here must not bring down what was already
    collected.
    """
    def _explode():
        raise RuntimeError("proc indisponivel")
    monkeypatch.setattr(hidden, "find_hidden_pids", _explode)
    monkeypatch.setattr(hidden, "find_hidden_threads", lambda: [])

    assert hidden.collect_hidden() == []


def test_collector_is_wired_into_the_capture():
    """A collector nobody calls protects nobody."""
    import io
    import os
    fonte = io.open(os.path.join("src", "collectors", "manager.py"),
                    encoding="utf-8").read()
    assert "collect_hidden" in fonte
