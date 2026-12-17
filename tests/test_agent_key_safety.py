# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_agent_key_safety.py
# DESCRIPTION: Protects the analyst public key against being overwritten by the agent, and makes sure every host can be
# identified.
#
# Regression found in the first distributed test: the agent that had ONLY the analyst public key (the correct
# deployment)
# had its keys "auto provisioned", generating its own pair and replacing the analyst key. The following captures became
# unreadable on the server, without any warning. In a forensic examination that is a silent loss of evidence.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

from src.core.crypto import (ensure_crypto_environment, load_public_key,
                             encrypt_data, decrypt_data, load_private_key)


def _analyst_keys():
    """Analyst pair, as it would be generated on the analysis station."""
    d = tempfile.mkdtemp()
    pub = os.path.join(d, "public_key.pem")
    priv = os.path.join(d, "private_key.pem")
    ensure_crypto_environment(pub, priv)
    return pub, priv


def _agent_dir_with_public_only(analyst_pub):
    """Deployed agent: receives the public key and does NOT have the private one."""
    d = tempfile.mkdtemp()
    agent_pub = os.path.join(d, "public_key.pem")
    with open(analyst_pub, "rb") as origem, open(agent_pub, "wb") as destino:
        destino.write(origem.read())
    return d, agent_pub, os.path.join(d, "private_key.pem")


def test_agent_public_key_is_not_replaced():
    """
    With only the public key present, nothing is regenerated: that is the correct deployment of an agent, not an
    incomplete environment.
    """
    analyst_pub, _ = _analyst_keys()
    _, agent_pub, agent_priv = _agent_dir_with_public_only(analyst_pub)

    antes = open(agent_pub, "rb").read()
    ensure_crypto_environment(agent_pub, agent_priv)

    assert open(agent_pub, "rb").read() == antes, 'the analyst key was replaced'
    assert not os.path.exists(agent_priv), 'the agent must not gain a private key'


def test_capture_stays_readable_by_the_analyst():
    """
    The test that truly matters: after the agent starts, what it encrypts stays readable with the analyst private key.
    """
    analyst_pub, analyst_priv = _analyst_keys()
    _, agent_pub, agent_priv = _agent_dir_with_public_only(analyst_pub)

    ensure_crypto_environment(agent_pub, agent_priv)

    payload = {"processes": {"1": {"cmd": "systemd"}}}
    bundle = encrypt_data(payload, load_public_key(agent_pub))
    assert decrypt_data(bundle, load_private_key(analyst_priv)) == payload


def test_keys_are_provisioned_when_nothing_exists():
    """On a fresh machine the pair is still created, as before."""
    d = tempfile.mkdtemp()
    pub = os.path.join(d, "public_key.pem")
    priv = os.path.join(d, "private_key.pem")
    ensure_crypto_environment(pub, priv)
    assert os.path.exists(pub) and os.path.exists(priv)


def test_existing_pair_is_left_alone():
    """An existing pair is never regenerated."""
    pub, priv = _analyst_keys()
    antes = open(pub, "rb").read()
    ensure_crypto_environment(pub, priv)
    assert open(pub, "rb").read() == antes
