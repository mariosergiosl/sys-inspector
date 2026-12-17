# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_snapshot_diff.py
# DESCRIPTION: Comparison between two captures of the same host.
#
# A capture answers "how the host is"; the investigation asks "what changed". On a host with hundreds of processes that
# difference is invisible to the naked eye, and it is there that the process planted between one collection and the next
# appears.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.snapshot_diff import diff_snapshots, has_changes


def _proc(pid, name="bash", cmdline=None, start=100, **extra):
    # The names follow ProcessNode: the command line is `cmd` and the risk is `anomaly_score`. Using invented names here
    # would
    # let the test pass while the actual screen stayed empty, which is what happened on deployed hosts.
    base = {"pid": pid, "ppid": 1, "cmd": cmdline or name,
            "start_time": start, "uid": 0, "exe_path": "/bin/" + name,
            "username": "root", "anomaly_score": 0}
    base.update(extra)
    return base


def _captura(procs, findings=None):
    return {"processes": dict((p["pid"], p) for p in procs),
            "findings": findings or []}


# ------------------------------------------------------------------------------
# PROCESSOS
# ------------------------------------------------------------------------------
def test_new_process_is_reported():
    """The process that did not exist before is what the investigation looks for."""
    antes = _captura([_proc(1, "systemd")])
    depois = _captura([_proc(1, "systemd"), _proc(42, "miner")])

    r = diff_snapshots(antes, depois)
    assert [p["cmd"] for p in r["processes"]["appeared"]] == ["miner"]
    assert r["summary"]["appeared"] == 1


def test_process_that_vanished_is_reported():
    """
    A process that vanished matters as much as one that appeared: it may be the artifact that deleted itself after
    acting.
    """
    antes = _captura([_proc(1, "systemd"), _proc(42, "miner")])
    depois = _captura([_proc(1, "systemd")])

    r = diff_snapshots(antes, depois)
    assert [p["cmd"] for p in r["processes"]["disappeared"]] == ["miner"]


def test_unchanged_process_is_not_noise():
    """Repeating what did not change would drown what changed."""
    antes = _captura([_proc(1, "systemd")])
    depois = _captura([_proc(1, "systemd")])

    r = diff_snapshots(antes, depois)
    assert r["summary"]["appeared"] == 0
    assert r["summary"]["disappeared"] == 0
    assert r["summary"]["changed"] == 0
    assert not has_changes(r)


def test_pid_reuse_is_not_read_as_continuity():
    """
    The kernel reuses PIDs. Treating the same number as the same process would hide exactly the swap: one program left
    and
    another came in its place.
    """
    antes = _captura([_proc(500, "nginx", start=100)])
    depois = _captura([_proc(500, "nc", start=999)])

    r = diff_snapshots(antes, depois)
    assert [p["cmd"] for p in r["processes"]["appeared"]] == ["nc"]
    assert [p["cmd"] for p in r["processes"]["disappeared"]] == ["nginx"]
    assert r["summary"]["changed"] == 0


def test_changed_binary_of_a_living_process_is_flagged():
    """
    Same process, different executable: it is a strong signal and would go unnoticed if only who came in and who left
    were
    compared.
    """
    antes = _captura([_proc(7, "sshd", exe_path="/usr/sbin/sshd")])
    depois = _captura([_proc(7, "sshd", exe_path="/tmp/sshd")])

    r = diff_snapshots(antes, depois)
    mudanca = r["processes"]["changed"][0]["changes"]["exe_path"]
    assert mudanca["antes"] == "/usr/sbin/sshd"
    assert mudanca["depois"] == "/tmp/sshd"


def test_volatile_metrics_do_not_count_as_change():
    """
    CPU and memory oscillate every cycle. If they counted as a change, every live process would appear in the list and
    the
    panel would lose its use.
    """
    antes = _captura([_proc(7, "sshd", cpu_usage_pct=1.0, rss=100)])
    depois = _captura([_proc(7, "sshd", cpu_usage_pct=90.0, rss=900)])

    assert diff_snapshots(antes, depois)["summary"]["changed"] == 0


def test_riskiest_new_process_comes_first():
    """Whoever opens the screen must first see what deserves attention."""
    antes = _captura([])
    depois = _captura([_proc(10, "calc", anomaly_score=1),
                       _proc(11, "backdoor", anomaly_score=90)])

    r = diff_snapshots(antes, depois)
    assert r["processes"]["appeared"][0]["cmd"] == "backdoor"


# ------------------------------------------------------------------------------
# ACHADOS
# ------------------------------------------------------------------------------
def test_new_finding_is_reported():
    antes = _captura([], findings=[{"fingerprint": "a", "title": "velho"}])
    depois = _captura([], findings=[{"fingerprint": "a", "title": "velho"},
                                    {"fingerprint": "b", "title": "novo"}])

    r = diff_snapshots(antes, depois)
    assert [f["title"] for f in r["findings"]["new"]] == ["novo"]


def test_finding_that_disappeared_is_reported_as_gone():
    """
    A finding that vanished is not the same as a solved problem: the artifact may have been deleted to cover tracks.
    The
    panel reports the fact, without concluding.
    """
    antes = _captura([], findings=[{"fingerprint": "a", "title": "persistencia"}])
    depois = _captura([], findings=[])

    r = diff_snapshots(antes, depois)
    assert [f["title"] for f in r["findings"]["gone"]] == ["persistencia"]


def test_finding_identity_survives_a_reworded_description():
    """The fingerprint is the stable field. Comparing by text would make any wording adjustment become a new finding."""
    antes = _captura([], findings=[{"fingerprint": "a", "title": "texto antigo"}])
    depois = _captura([], findings=[{"fingerprint": "a", "title": "texto novo"}])

    r = diff_snapshots(antes, depois)
    assert r["summary"]["findings_new"] == 0
    assert r["summary"]["findings_gone"] == 0


# ------------------------------------------------------------------------------
# ROBUSTEZ
# ------------------------------------------------------------------------------
def test_empty_snapshots_do_not_break():
    """An empty or corrupted capture must not bring the comparison screen down."""
    r = diff_snapshots({}, {})
    assert r["summary"]["appeared"] == 0
    assert not has_changes(r)


def test_missing_keys_do_not_break():
    r = diff_snapshots(None, {"processes": {"1": {"pid": 1}}})
    assert r["summary"]["appeared"] == 1


# ------------------------------------------------------------------------------
# AS TELAS
# ------------------------------------------------------------------------------
import io
import os

import pytest

FONTE = os.path.join("src", "controllers", "server_controller.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def test_server_exposes_history_and_diff(codigo):
    assert "'/history/'" in codigo
    assert "'/diff/'" in codigo


def test_comparison_runs_on_the_server(codigo):
    """
    The complete report exceeds 10MB. Sending two captures to the browser to compare would make the screen unusable
    exactly
    on the busiest hosts, which are the ones that matter most.
    """
    assert "diff_snapshots" in codigo


def test_diff_output_is_escaped(codigo):
    """
    The command line comes from the inspected host, which may be compromised. Without escaping, a process with a
    malicious
    name would inject HTML into the screen of whoever is investigating exactly that host.
    """
    bloco = codigo.split("def _serve_diff")[1].split("def _serve_command_log")[0]
    assert "_esc(p.get(\"cmd\")" in bloco
    assert "_esc(p.get(\"user\")" in bloco


def test_diff_reads_the_real_field_names():
    """
    Reading a field that does not exist silently returns empty. That is what brought down the first version of the
    screen:
    the comparison worked, but each row showed only the PID number, without saying which process it was.
    """
    from src.collectors.process_tree import ProcessNode
    from src.core.snapshot_diff import _resumo

    node = ProcessNode(42, 1, "/usr/bin/nc -l 4444", 0)
    node.anomaly_score = 90
    resumo = _resumo(vars(node))

    assert resumo["cmd"] == "/usr/bin/nc -l 4444"
    assert resumo["alert_score"] == 90


def test_every_section_is_shown_even_when_empty(codigo):
    """
    Omitting the empty section left the analyst not knowing whether nothing disappeared or the screen does not even
    handle
    disappearance. In a forensic tool, "checked and there is none" is a different answer from silence.
    """
    bloco = codigo.split("def _serve_diff")[1].split("def _serve_command_log")[0]
    assert "Nenhum." in bloco
    assert "Processos que sumiram" in bloco


def test_diff_shows_when_each_capture_was_taken(codigo):
    """
    "#467 to #469" says nothing about the interval, and the interval is what gives meaning to the observed difference.
    """
    bloco = codigo.split("def _serve_diff")[1].split("def _serve_command_log")[0]
    assert "_fmt_ts(ts_a)" in bloco


def test_history_is_reachable_from_the_fleet(codigo):
    assert "/history/{uuid}" in codigo


def test_diff_requires_both_captures(codigo):
    """Without both sides there is no comparison; answering 400 avoids a broken screen."""
    bloco = codigo.split("def _serve_diff")[1].split("def _serve_command_log")[0]
    # Revised on 2026-11-24 (F-063): the 400 comes out as an error page.
    assert "self._responde_erro(400" in bloco
