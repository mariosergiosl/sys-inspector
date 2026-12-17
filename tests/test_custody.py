# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_custody.py
# DESCRIPTION: Tests the custody chain: canonical digest, signature by the agent and chaining between captures.
#
# Encryption protects secrecy, but does not prove the evidence was not altered, nor where it came from, nor that no
# capture was removed from the series. That is what these tests cover.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

from src.core.custody import (canonical_bytes, compute_digest, build_record,
                              verify_payload, verify_signature, verify_chain,
                              GENESIS)
from src.core.crypto import (ensure_agent_identity, load_private_key,
                             load_public_key, sign_bytes, verify_bytes)


def _payload(n=1):
    return {"processes": {"1": {"cmd": "systemd"}}, "n": n}


def _agent_keys():
    d = tempfile.mkdtemp()
    priv = os.path.join(d, "agent_private_key.pem")
    pub = os.path.join(d, "agent_public_key.pem")
    ensure_agent_identity(priv, pub)
    return priv, pub


# ------------------------------------------------------------------------------
# Digest canonico
# ------------------------------------------------------------------------------
def test_digest_is_reproducible():
    """The same content always produces the same digest."""
    assert compute_digest(_payload()) == compute_digest(_payload())


def test_key_order_does_not_change_the_digest():
    """
    Canonical serialization: the order in which the keys were inserted must not change the digest, otherwise the
    evidence
    would look tampered with without having changed.
    """
    a = {"x": 1, "y": 2}
    b = {"y": 2, "x": 1}
    assert compute_digest(a) == compute_digest(b)


def test_any_change_changes_the_digest():
    """Any change in the content changes the digest."""
    assert compute_digest(_payload(1)) != compute_digest(_payload(2))


def test_canonical_bytes_are_deterministic():
    """The canonical bytes do not vary between runs."""
    assert canonical_bytes({"b": 1, "a": 2}) == canonical_bytes({"a": 2, "b": 1})


def test_digest_survives_the_json_roundtrip():
    """
    Regression found in use: the digest is computed over the content in memory, but the analyst can only recompute it
    after
    decrypting, that is, after the content goes through JSON. In memory the process keys are integers and, sorted,
    give 1,
    2, 10; after JSON they become text and give "1", "10", "2". Without normalizing, intact evidence would look
    tampered
    with.
    """
    import json as _json
    payload = {"processes": {1: {"cmd": "a"}, 2: {"cmd": "b"}, 10: {"cmd": "c"}}}
    recuperado = _json.loads(_json.dumps(payload))
    assert compute_digest(payload) == compute_digest(recuperado)


def test_verify_payload_after_roundtrip():
    """The recovered content matches the record made at collection."""
    import json as _json
    payload = {"processes": {1: {"cmd": "x"}, 20: {"cmd": "y"}}}
    rec = build_record(payload, "a", "v")
    assert verify_payload(_json.loads(_json.dumps(payload)), rec) is True


# ------------------------------------------------------------------------------
# Record and verification
# ------------------------------------------------------------------------------
def test_record_carries_custody_metadata():
    """The record identifies agent, version, moment and host of the collection."""
    rec = build_record(_payload(), "agent-1", "0.91.0")
    for field in ("digest", "previous_digest", "agent_uuid",
                  "collector_version", "captured_at_utc", "boot_id",
                  "machine_id", "hostname", "case_id", "operator"):
        assert field in rec


def test_first_record_links_to_genesis():
    """Without a predecessor, the previous link is the genesis mark."""
    assert build_record(_payload(), "a", "v")["previous_digest"] == GENESIS


def test_case_and_operator_are_recorded():
    """Case number and collection officer go into the custody."""
    rec = build_record(_payload(), "a", "v", case_id="2026/001",
                       operator="Mario Luz")
    assert rec["case_id"] == "2026/001"
    assert rec["operator"] == "Mario Luz"


def test_untouched_payload_verifies():
    """Intact content matches the recorded digest."""
    payload = _payload()
    assert verify_payload(payload, build_record(payload, "a", "v")) is True


def test_tampered_payload_is_detected():
    """Changing the content after collection is detected."""
    payload = _payload()
    rec = build_record(payload, "a", "v")
    payload["processes"]["1"]["cmd"] = "evil"
    assert verify_payload(payload, rec) is False


# ------------------------------------------------------------------------------
# Assinatura
# ------------------------------------------------------------------------------
def test_agent_identity_is_created_once():
    """The agent key pair is created on the first run and reused."""
    priv, pub = _agent_keys()
    assert os.path.exists(priv) and os.path.exists(pub)
    before = open(priv, "rb").read()
    ensure_agent_identity(priv, pub)
    assert open(priv, "rb").read() == before


def test_signature_roundtrip():
    """A signature made by the agent verifies with its public key."""
    priv, pub = _agent_keys()
    key = load_private_key(priv)
    data = b"evidence"
    assert verify_bytes(data, sign_bytes(data, key), load_public_key(pub)) is True


def test_signature_fails_for_modified_data():
    """The signature does not verify if the data changed."""
    priv, pub = _agent_keys()
    sig = sign_bytes(b"original", load_private_key(priv))
    assert verify_bytes(b"modified", sig, load_public_key(pub)) is False


def test_signed_record_verifies():
    """The signed record passes verification with the agent key."""
    priv, pub = _agent_keys()
    key = load_private_key(priv)
    rec = build_record(_payload(), "a", "v", signer=lambda d: sign_bytes(d, key))
    assert rec["signature"]
    pubkey = load_public_key(pub)
    assert verify_signature(rec, lambda d, s: verify_bytes(d, s, pubkey)) is True


def test_tampered_metadata_breaks_the_signature():
    """
    The signature covers the METADATA too: changing the operator or the case after collection invalidates the record.
    """
    priv, pub = _agent_keys()
    key = load_private_key(priv)
    rec = build_record(_payload(), "a", "v", operator="Mario",
                       signer=lambda d: sign_bytes(d, key))
    rec["operator"] = "Outro"
    pubkey = load_public_key(pub)
    assert verify_signature(rec, lambda d, s: verify_bytes(d, s, pubkey)) is False


def test_unsigned_record_reports_none():
    """Without a signature, verification reports absence instead of failure."""
    rec = build_record(_payload(), "a", "v")
    assert verify_signature(rec, lambda d, s: True) is None


# ------------------------------------------------------------------------------
# Encadeamento
# ------------------------------------------------------------------------------
def _chain(size=3):
    records = []
    prev = None
    for i in range(size):
        rec = build_record(_payload(i), "a", "v", previous_digest=prev)
        records.append(rec)
        prev = rec["digest"]
    return records


def test_intact_chain_verifies():
    """A complete series in order passes verification."""
    ok, problems = verify_chain(_chain())
    assert ok is True
    assert problems == []


def test_removed_capture_breaks_the_chain():
    """Removing a capture from the middle breaks the link and the point is reported."""
    chain = _chain(4)
    del chain[1]
    ok, problems = verify_chain(chain)
    assert ok is False
    assert problems


def test_reordered_captures_break_the_chain():
    """Reordering captures is detected."""
    chain = _chain(3)
    chain[1], chain[2] = chain[2], chain[1]
    assert verify_chain(chain)[0] is False


def test_empty_chain_is_valid():
    """No capture yet: nothing to dispute."""
    assert verify_chain([]) == (True, [])
