# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_confidence_custody.py
# DESCRIPTION: Tests the CONFIDENCE and CUSTODY fields of the Finding (finding answer contract, D-022) and the
#              assignment
# by structured signals in the persistence collector.
#
# Confidence separates fact from indication from hypothesis, so the report does not present a heuristic as truth.
# Custody
# declares what was in fact preserved of the artifact (today only metadata). Both exist so the report tells the truth
# about
# what it has in hand.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import (
    Finding, SEV_INFO, SEV_HIGH, SEV_CRITICAL, SRC_PERSISTENCE,
    CONF_CONFIRMED, CONF_PROBABLE, CONF_HEURISTIC,
    CUSTODY_NONE, CUSTODY_METADATA, CUSTODY_HASH, CUSTODY_FULL,
    confidence_label, custody_level, custody_label)
from src.collectors.persistence import _assign_confidence_custody


# ------------------------------------------------------------------------------
# Model: new fields, defaults and serialization
# ------------------------------------------------------------------------------
def test_finding_accepts_confidence_and_custody():
    """A finding carries confidence and custody when declared."""
    f = Finding(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE,
                confidence=CONF_PROBABLE, custody={"level": CUSTODY_METADATA})
    assert f.confidence == CONF_PROBABLE
    assert f.custody["level"] == CUSTODY_METADATA


def test_confidence_defaults_to_none_when_not_declared():
    """Without a declaration, confidence is None: the interface treats it as 'not stated'."""
    f = Finding(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE)
    assert f.confidence is None
    assert f.custody == {}


def test_invalid_confidence_becomes_none():
    """A value outside the vocabulary does not become false confidence."""
    f = Finding(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE,
                confidence="muito_certo")
    assert f.confidence is None


def test_invalid_custody_becomes_empty_dict():
    """Custody only accepts a dict; anything else becomes empty."""
    f = Finding(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE,
                custody="metadata")
    assert f.custody == {}


def test_to_dict_carries_confidence_and_custody():
    """The fields travel in the capture payload."""
    d = Finding(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE,
                confidence=CONF_CONFIRMED,
                custody={"level": CUSTODY_HASH, "sha256": "abc"}).to_dict()
    assert d["confidence"] == CONF_CONFIRMED
    assert d["custody"]["level"] == CUSTODY_HASH
    assert d["custody"]["sha256"] == "abc"


# ------------------------------------------------------------------------------
# Label/level helpers
# ------------------------------------------------------------------------------
def test_confidence_label_is_portuguese_and_safe():
    """PT label for the interface; unknown becomes empty, not an error."""
    assert confidence_label(CONF_CONFIRMED) == "confirmado"
    assert confidence_label(CONF_PROBABLE) == "provavel"
    assert confidence_label(CONF_HEURISTIC) == "heuristico"
    assert confidence_label(None) == ""
    assert confidence_label("xpto") == ""


def test_custody_level_never_returns_none():
    """Missing custody is an answer (CUSTODY_NONE), never None."""
    assert custody_level({"level": CUSTODY_FULL}) == CUSTODY_FULL
    assert custody_level({}) == CUSTODY_NONE
    assert custody_level(None) == CUSTODY_NONE
    assert custody_level({"level": "invalido"}) == CUSTODY_NONE


def test_custody_label_is_portuguese():
    """PT label of the custody level."""
    assert custody_label({"level": CUSTODY_METADATA}) == "so metadado"
    assert custody_label({}) == "nada preservado"


# ------------------------------------------------------------------------------
# Assignment by structured signals in the persistence collector
# ------------------------------------------------------------------------------
def _f(severity, evidence, confidence=None, custody=None):
    return Finding(title="x", severity=severity, source=SRC_PERSISTENCE,
                   evidence=evidence, confidence=confidence, custody=custody)


def test_inventory_finding_is_confirmed_without_custody():
    """An inventory (Info, count) is a confirmed fact, with no preserved artifact."""
    f = _assign_confidence_custody(_f(SEV_INFO, {"count": 12}))
    assert f.confidence == CONF_CONFIRMED
    assert custody_level(f.custody) == CUSTODY_NONE


def test_reference_finding_is_probable_with_metadata():
    """A finding that extracted a concrete reference is probable, with metadata."""
    f = _assign_confidence_custody(
        _f(SEV_CRITICAL, {"reference": "/dev/shm/x", "meta": {"uid": 0}}))
    assert f.confidence == CONF_PROBABLE
    assert custody_level(f.custody) == CUSTODY_METADATA


def test_escalated_finding_without_reference_is_heuristic():
    """A finding escalated only by attribute/mtime (no reference) is heuristic."""
    f = _assign_confidence_custody(_f(SEV_HIGH, {"meta": {"uid": 0}}))
    assert f.confidence == CONF_HEURISTIC
    assert custody_level(f.custody) == CUSTODY_METADATA


def test_explicit_confidence_is_not_overwritten():
    """What the collector explicitly declared prevails over the heuristic."""
    f = _assign_confidence_custody(
        _f(SEV_HIGH, {"meta": {}}, confidence=CONF_PROBABLE))
    assert f.confidence == CONF_PROBABLE


def test_explicit_custody_is_not_overwritten():
    """Custody declared by the collector prevails."""
    f = _assign_confidence_custody(
        _f(SEV_HIGH, {"meta": {}}, custody={"level": CUSTODY_HASH}))
    assert custody_level(f.custody) == CUSTODY_HASH


# ------------------------------------------------------------------------------
# Import check: the runtime collectors import and do not break
# ------------------------------------------------------------------------------
def test_runtime_collectors_import():
    """hidden and memory_forensics import with the new constants."""
    import src.collectors.hidden as h
    import src.collectors.memory_forensics as m
    assert hasattr(h, "collect_hidden") or hasattr(h, "find_hidden_pids")
    assert hasattr(m, "find_wx_regions")
