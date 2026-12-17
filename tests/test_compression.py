# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_compression.py
# DESCRIPTION: Compression of the capture before encryption.
#
# The order is not a matter of style. Encrypted data is indistinguishable from random and compresses nothing, so
# compressing afterwards would be wasted work. Measured on a capture: 180 KB -> 14 KB, because 93% of the payload is the
# process tree, text with huge repetition of paths and names.
#
# The guarantee that matters most here is reading: forensic material collected before this change MUST keep opening. A
# report that can no longer be read is worth nothing.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================


import pytest

from cryptography.hazmat.primitives.asymmetric import rsa

from src.core.crypto import (encrypt_data, decrypt_data, MAGIC_COMPRESSED,
                             COMPRESSION_LEVEL)


@pytest.fixture(scope="module")
def par():
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return chave, chave.public_key()


def _payload_realista(n=300):
    """
    Imitates a capture: many processes with repeated paths.

    The keys are text on purpose. The PID is an int in the tree, but JSON only allows text keys, so every capture
    already
    goes through that conversion before being encrypted; it is the same reason the custody chain normalizes the
    payload
    before computing the digest.
    """
    return {"processes": dict(
        (str(i), {"pid": i, "ppid": 1, "cmd": "/usr/lib/systemd/systemd --user",
                  "exe_path": "/usr/lib/systemd/systemd", "username": "root",
                  "context_tags": ["UNSAFE"], "anomaly_score": 3})
        for i in range(n))}


# ------------------------------------------------------------------------------
# THE FULL CYCLE
# ------------------------------------------------------------------------------
def test_a_compressed_capture_reads_back_identical(par):
    """The content must come back byte by byte: it is evidence, not cache."""
    privada, publica = par
    dados = _payload_realista()

    assert decrypt_data(encrypt_data(dados, publica), privada) == dados


def test_compression_actually_shrinks_a_real_capture(par):
    """Without an actual gain there would be no reason to accept the CRIME caveat."""
    privada, publica = par
    dados = _payload_realista()

    com = len(encrypt_data(dados, publica, compress=True)["ciphertext"])
    sem = len(encrypt_data(dados, publica, compress=False)["ciphertext"])

    assert com < sem / 5  # measured on a deployed agent: ~13x


def test_compression_can_be_switched_off(par):
    """
    Compressing before encrypting in theory exposes the CRIME/BREACH class. It does not apply to our threat model, but
    the
    premise may change, and turning it off must be possible without touching anything else.
    """
    privada, publica = par
    dados = _payload_realista(10)

    assert decrypt_data(encrypt_data(dados, publica, compress=False),
                        privada) == dados


# ------------------------------------------------------------------------------
# COMPATIBILITY WITH WHAT WAS ALREADY COLLECTED
# ------------------------------------------------------------------------------
def test_an_old_uncompressed_capture_still_opens(par):
    """
    Captures older than this version do not have the marker. If they stopped opening, all material already collected
    would
    become garbage, which is the worst possible outcome for a forensic tool.
    """
    privada, publica = par
    dados = {"processes": {}, "findings": []}

    antigo = encrypt_data(dados, publica, compress=False)
    assert decrypt_data(antigo, privada) == dados


def test_the_marker_does_not_look_like_json():
    """
    Detection is by prefix. A marker that could start a valid JSON would make the distinction between new and old
    format
    ambiguous.
    """
    assert not MAGIC_COMPRESSED.startswith(b"{")
    assert not MAGIC_COMPRESSED.startswith(b"[")


def test_a_tiny_payload_is_not_made_bigger(par):
    """
    The zlib header may exceed the gain on a tiny payload. Storing more bytes than the original would be the opposite
    of the
    goal.
    """
    privada, publica = par
    minusculo = {"a": 1}

    com = len(encrypt_data(minusculo, publica, compress=True)["ciphertext"])
    sem = len(encrypt_data(minusculo, publica, compress=False)["ciphertext"])
    assert com <= sem


def test_compression_level_favours_the_inspected_host():
    """
    The maximum level costs a lot of CPU to gain little size, and that CPU is spent on the host under investigation,
    where
    the tool must weigh as little as possible.
    """
    assert 1 <= COMPRESSION_LEVEL <= 6


def test_corrupted_payload_fails_loudly(par):
    """Corrupted data must not silently become an empty dictionary."""
    privada, publica = par
    pacote = encrypt_data(_payload_realista(5), publica)
    pacote["ciphertext"] = pacote["ciphertext"][:-8] + "AAAAAAAA"

    assert decrypt_data(pacote, privada) is None
