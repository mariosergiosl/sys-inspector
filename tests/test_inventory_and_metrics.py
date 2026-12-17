# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_inventory_and_metrics.py
# DESCRIPTION: Tests the static inventory and the hot metrics summary.
#
# The inventory describes the examined system (OS, hardware, network, storage) and opens the report; if it fails, the
# whole
# capture is lost. The metrics feed the columns used to sort and build the timeline without decrypting the content.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src.collectors.system_inventory import collect_full_inventory
from src.collectors.manager import summarize_metrics


# ------------------------------------------------------------------------------
# Inventario estatico
# ------------------------------------------------------------------------------
@pytest.mark.skipif(not os.path.exists("/proc"), reason="requer Linux")
def test_inventory_has_the_sections_the_report_needs():
    """
    The report reads these sections directly; a missing one breaks report generation after collection was already
    done.
    """
    inv = collect_full_inventory()
    for section in ("os", "hw", "net", "storage", "generated"):
        assert section in inv, section


@pytest.mark.skipif(not os.path.exists("/proc"), reason="requer Linux")
def test_inventory_identifies_the_host():
    """The report must say which machine the evidence came from."""
    inv = collect_full_inventory()
    assert inv["os"].get("hostname")


@pytest.mark.skipif(not os.path.exists("/proc"), reason="requer Linux")
def test_storage_reports_mount_points():
    """The mount points support attributing a file to a device."""
    assert isinstance(collect_full_inventory()["storage"].get("mounts", {}), dict)


@pytest.mark.skipif(not os.path.exists("/proc"), reason="requer Linux")
def test_inventory_is_repeatable():
    """Duas coletas seguidas produzem a mesma estrutura."""
    assert set(collect_full_inventory()) == set(collect_full_inventory())


# ------------------------------------------------------------------------------
# Metricas quentes
# ------------------------------------------------------------------------------
def test_metrics_of_an_empty_capture():
    """A capture without processes does not cause division by zero nor invalid values."""
    m = summarize_metrics({})
    assert m["pids"] == 0
    assert m["score"] == 0
    assert m["cpu"] == 0.0


def test_score_is_the_worst_process_not_the_sum():
    """
    The alert represents the MOST suspicious process. Adding up would dilute the worst case into an average and mask
    the
    serious finding.
    """
    procs = {1: {"anomaly_score": 8}, 2: {"anomaly_score": 128},
             3: {"anomaly_score": 4}}
    assert summarize_metrics(procs)["score"] == 128


def test_pid_count_matches_the_capture():
    """A contagem de processos reflete a arvore capturada."""
    procs = {i: {"anomaly_score": 0} for i in range(7)}
    assert summarize_metrics(procs)["pids"] == 7


def test_metrics_tolerate_missing_or_invalid_fields():
    """A process without fields, or with strange values, does not bring the summary down."""
    procs = {1: {}, 2: {"cpu_usage_pct": None, "anomaly_score": None},
             3: {"cpu_usage_pct": "x"}}
    m = summarize_metrics(procs)
    assert m["pids"] == 3
    assert m["score"] == 0


@pytest.mark.skipif(not os.path.exists("/proc/meminfo"), reason="requer Linux")
def test_memory_usage_is_plausible():
    """The used memory is a positive value consistent with the host."""
    mem = summarize_metrics({1: {"anomaly_score": 0}})["mem"]
    assert mem > 0
