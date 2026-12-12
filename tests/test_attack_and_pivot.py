# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_attack_and_pivot.py
# DESCRIPTION: Tests the MITRE ATT&CK legend and the pivot from the finding to the running process.
#
# Persistence findings point to FILES, not to PIDs. The pivot only makes sense when the reported path is in fact being
# executed; in that case the persistence stops being theoretical.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.attack import describe, technique_url, used_techniques, TECHNIQUES
from src.collectors.manager import correlate_findings_with_processes
from src.exporters.html_report import render_attack_panel, render_findings_panel
from src.core.findings import Finding, SEV_CRITICAL, SRC_PERSISTENCE


def _finding(related_pids=None, **kw):
    """
    Creates a serialized finding. 'related_pids' is not a Finding field: it is added to the dict by the correlation
    with
    the processes, after serialization, and so it is handled the same way here.
    """
    base = dict(title="t", severity=SEV_CRITICAL, source=SRC_PERSISTENCE)
    base.update(kw)
    data = Finding(**base).to_dict()
    if related_pids:
        data["related_pids"] = related_pids
    return data


# ------------------------------------------------------------------------------
# Catalogo ATT&CK
# ------------------------------------------------------------------------------
def test_catalogue_covers_every_technique_the_tool_emits():
    """Every technique cited by the collectors needs a legend, otherwise the report shows a meaningless code."""
    import re
    import io
    src = io.open("src/collectors/persistence.py", encoding="utf-8").read()
    emitted = set(re.findall(r'technique="([^"]+)"', src))
    faltando = emitted - set(TECHNIQUES)
    assert not faltando, "sem legenda: %s" % faltando


def test_describe_returns_name_tactic_and_description():
    """A legenda traz nome, tatica e explicacao."""
    name, tactic, desc = describe("T1053.003")
    assert "Cron" in name
    assert "Persistence" in tactic
    assert len(desc) > 20


def test_describe_is_safe_for_unknown_ids():
    """An unknown identifier does not raise."""
    assert describe("T9999") is None
    assert describe("") is None
    assert describe(None) is None


def test_subtechnique_url_uses_slash():
    """A sub-technique becomes T1053/003 in the MITRE URL."""
    assert technique_url("T1053.003").endswith("/techniques/T1053/003/")
    assert technique_url("T1547").endswith("/techniques/T1547/")


def test_used_techniques_are_unique_and_sorted():
    """The legend lists each technique once."""
    items = [_finding(technique="T1547"), _finding(technique="T1037"),
             _finding(technique="T1547")]
    assert used_techniques(items) == ["T1037", "T1547"]


# ------------------------------------------------------------------------------
# ATT&CK panel
# ------------------------------------------------------------------------------
def test_attack_panel_explains_the_technique():
    """The panel shows the code, the name and the description."""
    html = render_attack_panel([_finding(technique="T1574.006")])
    assert "T1574.006" in html
    assert "Dynamic Linker Hijacking" in html
    assert "attack.mitre.org" in html


def test_attack_panel_without_techniques():
    """A capture without techniques does not break the panel (text in PT)."""
    assert "Nenhuma tecnica ATT&amp;CK" in render_attack_panel([])


# ------------------------------------------------------------------------------
# Finding -> process correlation
# ------------------------------------------------------------------------------
def test_correlates_finding_to_running_process():
    """The cron points to /dev/shm/miner.sh and there is a process running that path: the persistence is active now."""
    findings = [_finding(evidence={"reference": "/dev/shm/miner.sh"})]
    processes = {"4242": {"exe_path": "/dev/shm/miner.sh", "cmd": "/dev/shm/miner.sh"}}
    correlate_findings_with_processes(findings, processes)
    assert findings[0]["related_pids"] == [4242]


def test_no_correlation_leaves_finding_without_pids():
    """Without a matching process, no pivot is created (no dead link)."""
    findings = [_finding(evidence={"reference": "/dev/shm/miner.sh"})]
    processes = {"1": {"exe_path": "/usr/lib/systemd/systemd", "cmd": "systemd"}}
    correlate_findings_with_processes(findings, processes)
    assert "related_pids" not in findings[0]


def test_correlation_handles_missing_data():
    """Entrada vazia nao quebra a correlacao."""
    assert correlate_findings_with_processes([], {}) == []
    assert correlate_findings_with_processes(None, None) is None


def test_correlation_finds_multiple_processes():
    """Several processes of the same path are all reported."""
    findings = [_finding(evidence={"reference": "/tmp/implant.sh"})]
    processes = {"10": {"exe_path": "/tmp/implant.sh", "cmd": "x"},
                 "11": {"exe_path": "/tmp/implant.sh", "cmd": "x"}}
    correlate_findings_with_processes(findings, processes)
    assert findings[0]["related_pids"] == [10, 11]


# ------------------------------------------------------------------------------
# Pivot button in the interface
# ------------------------------------------------------------------------------
def test_pivot_button_appears_only_when_correlated():
    """The button only exists when there is a matching process."""
    com = render_findings_panel([_finding(related_pids=[4242])])
    sem = render_findings_panel([_finding()])
    assert "pivotToProcess" in com
    assert "4242" in com
    assert "pivotToProcess" not in sem


def test_technique_badge_carries_the_legend_in_the_tooltip():
    """The technique badge explains what it means on mouse hover."""
    html = render_findings_panel([_finding(technique="T1543.002")])
    assert "Systemd Service" in html
