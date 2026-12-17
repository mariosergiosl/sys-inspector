# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_dns_parse.py
# DESCRIPTION: Guards the extraction of the name queried in DNS.
#
# WHY: The tool sees the IP of every connection and does not see the domain, and threat intelligence matches by NAME:
# without the domain, "connected to 185.x.x.x" crosses with nothing.
#
# The parse lives HERE, in user space, and not in the eBPF program (D-030). A truncated or malformed datagram must
# result in
# None, never in a stuck loop nor in an exception rising to the agent event loop.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import struct

from src.core.eventfmt import nome_dns


def _consulta(nome, qr=0, qdcount=1):
    """Builds a DNS query datagram, as the resolver sends it."""
    flags = 0x8000 if qr else 0x0100
    cab = struct.pack(">HHHHHH", 0x1234, flags, qdcount, 0, 0, 0)
    corpo = b""
    for rotulo in nome.split("."):
        corpo += bytes(bytearray([len(rotulo)])) + rotulo.encode("ascii")
    corpo += b"\x00" + struct.pack(">HH", 1, 1)   # QTYPE=A, QCLASS=IN
    return cab + corpo


def test_simple_query_yields_the_name():
    assert nome_dns(_consulta("exemplo.com")) == "exemplo.com"


def test_subdomain_is_preserved_whole():
    """The subdomain matters: it is where the C2 channel usually is."""
    assert nome_dns(_consulta("a.b.evil.example")) == "a.b.evil.example"


def test_answer_is_ignored():
    """Only the QUESTION matters; the answer is not collected."""
    assert nome_dns(_consulta("exemplo.com", qr=1)) is None


def test_query_without_question_section_is_ignored():
    assert nome_dns(_consulta("exemplo.com", qdcount=0)) is None


def test_truncated_datagram_returns_none():
    """
    The probe copies a FIXED-SIZE chunk: a long name arrives cut. That returns None, and not half a name that would
    look
    legitimate in the report.
    """
    inteiro = _consulta("um.nome.bastante.comprido.para.exemplo.interno")
    assert nome_dns(inteiro[:20]) is None


def test_compression_pointer_is_refused():
    """A compression pointer does not occur in a question; if it comes, it is refused."""
    cab = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    assert nome_dns(cab + b"\xc0\x0c") is None


def test_garbage_never_raises():
    """Arbitrary input must not bring down the agent event loop."""
    for lixo in (b"", b"\x00", b"\xff" * 64, None, bytearray(64)):
        assert nome_dns(lixo) is None or isinstance(nome_dns(lixo), str)


def test_label_ceiling_stops_a_hostile_datagram():
    """
    A name with too many labels stops at the cap, instead of walking the whole packet. The loop never depends on the
    received
    content.
    """
    cab = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    corpo = (b"\x01a" * 200) + b"\x00"
    assert nome_dns(cab + corpo) is None


def test_size_limit_is_honoured():
    """When the actual size is given, the rest of the buffer is ignored."""
    pacote = _consulta("exemplo.com")
    preenchido = pacote + b"\xff" * 40
    assert nome_dns(preenchido, tamanho=len(pacote)) == "exemplo.com"
