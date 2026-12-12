# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_immutable_finding.py
# DESCRIPTION: Immutable file detected as a persistence Finding.
#
# WHY: The chaos certification revealed that the immutable file detection came out INTERMITTENT: it lived as a bit added
#      to
# the anomaly_score of PID 1 inside the eBPF engine, and there it was fragile. Reliable detection lives in the
# persistence
# collector, which runs deterministically on every capture and produces Findings decrypted on the server through the
# same
# path as the others (cron, systemd, ld.so.preload), which NEVER failed.
#
# NOTES: Does not depend on root nor on chattr: injects the scanner output.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================


from src.collectors import persistence as pers
from src.core.findings import SEV_HIGH, SRC_PERSISTENCE
from src.core.attack import TECHNIQUES


def test_immutable_file_vira_finding(monkeypatch):
    monkeypatch.setattr(
        "src.collectors.process_tree._immutable_files_in",
        lambda *_a, **_k: ["/tmp/chaos_artifacts/immutable.dat (----i-----------)"])
    monkeypatch.setattr(pers, "_stat_info", lambda _p: {"mtime": 1})

    findings = pers._collect_immutable_files()
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == SEV_HIGH
    assert f.source == SRC_PERSISTENCE
    assert f.technique == "T1222.002"
    assert f.target == "/tmp/chaos_artifacts/immutable.dat"
    assert f.evidence["attributes"] == "----i-----------"


def test_sem_imutavel_nenhum_finding(monkeypatch):
    monkeypatch.setattr(
        "src.collectors.process_tree._immutable_files_in",
        lambda *_a, **_k: [])
    assert pers._collect_immutable_files() == []


def test_o_coletor_entra_na_composicao_de_persistencia():
    """The immutable search must be among the collectors run."""
    import inspect
    fonte = inspect.getsource(pers.collect_persistence)
    assert "_collect_immutable_files" in fonte


def test_a_tecnica_tem_verbete():
    assert "T1222.002" in TECHNIQUES


def test_uma_falha_no_coletor_nao_derruba_os_demais(monkeypatch):
    """
    collect_persistence isolates each collector: if the immutable search fails, the other findings (cron, systemd) go
    on.
    Without that, an error in the scanner would lose the whole capture.
    """
    def _explode(*_a, **_k):
        raise RuntimeError("scanner quebrou")
    monkeypatch.setattr(
        "src.collectors.process_tree._immutable_files_in", _explode)
    # Must not raise: collect_persistence swallows the failure per collector.
    findings = pers.collect_persistence()
    assert isinstance(findings, list)
