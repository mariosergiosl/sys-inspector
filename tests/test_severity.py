# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_severity.py
# DESCRIPTION: Tests the anomaly_score -> severity label mapping used in the report alert badge.
#
# NOTE: This file locked the OLD ranges (>=128 Critical, >=32 High, >=8 Medium), which read as a magnitude a value that
#       is a
# bit field. The ranges passed the tests and lied on screen: a defunct process (128) came out as Critical and a deleted
# binary running from /dev/shm (8+2=10) came out as Medium. The criterion is now the SIGNAL present, defined in
# src/core/risk.py.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.exporters.html_report import _severity_label


def test_score_sem_sinal_nao_produz_rotulo():
    assert _severity_label(0) is None


def test_cada_sinal_isolado_vale_o_que_declara():
    assert _severity_label(2) == "High"  # runs from a writable directory
    assert _severity_label(8) == "High"  # deleted binary running
    assert _severity_label(1) == "Medium"  # untrusted library
    assert _severity_label(32) == "Medium"  # mining signature
    assert _severity_label(256) == "Medium"  # atributo imutavel
    assert _severity_label(4) == "Low"  # network tool
    assert _severity_label(64) == "Low"  # network failure
    assert _severity_label(16) == "Info"  # the EDR/AV itself
    assert _severity_label(128) == "Info"    # processo defunto


def test_a_inversao_que_a_faixa_numerica_produzia():
    """The concrete case: the defunct was worth more than the deleted binary. Not anymore."""
    assert _severity_label(128) == "Info"
    assert _severity_label(8 + 2) == "Critical"


def test_dois_sinais_de_peso_juntos_sobem_um_degrau():
    assert _severity_label(32 + 256) == "High"


def test_severity_invalid_and_negative():
    """Invalid or non-positive inputs return None (no badge)."""
    assert _severity_label(None) is None
    assert _severity_label("x") is None
    assert _severity_label(-5) is None
