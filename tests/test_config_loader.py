# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_config_loader.py
# DESCRIPTION: Tests configuration loading. A missing, incomplete or malformed file must not bring the agent down nor,
# worse, make collection run with security options silently off.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

import pytest

pytest.importorskip("yaml", reason="requer PyYAML")

from src.utils.config_loader import load_config, DEFAULT_CONFIG, _merge_defaults


def _write(content):
    fd, path = tempfile.mkstemp(suffix=".yaml")
    with os.fdopen(fd, "w") as handle:
        handle.write(content)
    return path


def test_missing_file_falls_back_to_defaults():
    """A missing file does not break: the agent uses the defaults."""
    cfg = load_config("/nonexistent/config.yaml")
    assert cfg is not None
    assert "general" in cfg


def test_partial_config_gets_the_missing_defaults():
    """
    A partial configuration is completed with the defaults, so a missing section does not become KeyError in the
    middle of a
    collection.
    """
    path = _write("general:\n  mode: snapshot\n")
    try:
        cfg = load_config(path)
        assert cfg["general"]["mode"] == "snapshot"
        for section in DEFAULT_CONFIG:
            assert section in cfg, section
    finally:
        os.unlink(path)


def test_user_values_win_over_defaults():
    """What the operator set prevails over the default."""
    path = _write("storage:\n  sqlite_path: /tmp/custom.db\n")
    try:
        assert load_config(path)["storage"]["sqlite_path"] == "/tmp/custom.db"
    finally:
        os.unlink(path)


def test_empty_file_is_handled():
    """An empty file is the same as using the defaults."""
    path = _write("")
    try:
        cfg = load_config(path)
        assert cfg is not None and "general" in cfg
    finally:
        os.unlink(path)


def test_merge_fills_only_what_is_missing():
    """The merge fills gaps without overwriting what already exists."""
    merged = _merge_defaults({"a": {"x": 1}}, {"a": {"x": 9, "y": 2}, "b": 3})
    assert merged["a"]["x"] == 1
    assert merged["a"]["y"] == 2
    assert merged["b"] == 3


def test_o_transporte_nao_e_uma_opcao_dos_padroes():
    """
    [2026-08-20, D-033] This test claimed that "authentication and TLS come off by default", as a deliberate choice so
    as not
    to break existing installs.

    The TLS half fell: there is no longer a configuration key for the transport, because there is no longer a
    clear-text
    transport in the code. A missing key here is not an oversight, it is the guarantee that nobody can turn it off by
    mistake.

    The authentication half still holds and is still checked below.
    """
    net = DEFAULT_CONFIG.get("network", {})
    assert "tls_enabled" not in net, (
        'a key to turn off the encrypted transport exists again')
    assert (net.get("auth", {}) or {}).get("enabled", False) is False
