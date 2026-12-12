# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_crypto.py
# DESCRIPTION: Tests the hybrid encryption round trip (RSA + AES-GCM): provisions a key pair, encrypts a payload and
#              checks
# that decryption recovers the original data.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

from src.core.crypto import (ensure_crypto_environment, load_public_key,
                             load_private_key, encrypt_data, decrypt_data)


def test_encrypt_decrypt_roundtrip():
    """encrypt_data followed by decrypt_data recovers the original payload."""
    d = tempfile.mkdtemp()
    pub_path = os.path.join(d, "public_key.pem")
    priv_path = os.path.join(d, "private_key.pem")
    ensure_crypto_environment(pub_path, priv_path)

    payload = {
        "processes": {"1": {"cmd": "systemd", "anomaly_score": 64}},
        "count": 42,
        "list": [1, 2, 3],
        "nested": {"a": {"b": "c"}},
    }

    bundle = encrypt_data(payload, load_public_key(pub_path))
    # The encrypted bundle must not equal the clear-text payload.
    assert bundle != payload

    recovered = decrypt_data(bundle, load_private_key(priv_path))
    assert recovered == payload


def test_wrong_key_does_not_recover_payload():
    """A different private key does not recover the payload (integrity)."""
    d1 = tempfile.mkdtemp()
    d2 = tempfile.mkdtemp()
    ensure_crypto_environment(os.path.join(d1, "public_key.pem"),
                              os.path.join(d1, "private_key.pem"))
    ensure_crypto_environment(os.path.join(d2, "public_key.pem"),
                              os.path.join(d2, "private_key.pem"))

    bundle = encrypt_data({"secret": "x"},
                          load_public_key(os.path.join(d1, "public_key.pem")))
    wrong = load_private_key(os.path.join(d2, "private_key.pem"))
    # A wrong key must not reproduce the original data (returns None or differs).
    assert decrypt_data(bundle, wrong) != {"secret": "x"}
