# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sni_parse.py
# DESCRIPTION: Guards the extraction of the SNI from the TLS ClientHello (C-022).
#
# WHY: DNS delivers the name when the process RESOLVES. That leaves two holes: whoever resolves by cache, by fixed
#      address
# or by DoH never generates a query, and on a host with several services there is no way to tie the resolution that
# happened before to the flow that happened after. The SNI travels inside the ClientHello itself, on the connection
# socket,
# and so it is the name stated BY the connection.
#
# As with DNS, the parse lives here and not in eBPF (D-030): the ClientHello is a chain of variable-length fields, and
# walking it inside the kernel verifier is expensive.
#
# The case these tests protect most is the TRUNCATED one. The probe copies a limited piece of the send; a name that
# starts
# inside the piece and ends outside it would produce a domain that LOOKS valid and enters the report as a fact. A cut
# name
# must become None.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import struct

from src.core.eventfmt import nome_sni


def _client_hello(nome, com_sni=True, extensoes_antes=0, tipo_registro=0x16,
                  tipo_handshake=0x01, id_sessao=32):
    """
    Builds a TLS ClientHello as a client actually sends it.

    PARAMETER nome: domain that goes in the server_name extension.
    PARAMETER extensoes_antes: how many irrelevant extensions come BEFORE the SNI.
              It proves the parser WALKS the extensions instead of assuming server_name is always the first.
    """
    exts = b""
    for i in range(extensoes_antes):
        # Any extension, with a 4-byte payload, only to take up space.
        exts += struct.pack(">HH", 0x1000 + i, 4) + b"\x00\x00\x00\x00"

    if com_sni:
        alvo = nome.encode("ascii")
        lista = b"\x00" + struct.pack(">H", len(alvo)) + alvo   # tipo host_name
        corpo_sni = struct.pack(">H", len(lista)) + lista
        exts += struct.pack(">HH", 0x0000, len(corpo_sni)) + corpo_sni

    corpo = b"\x03\x03"                       # versao legada (TLS 1.2)
    corpo += b"\xAA" * 32                     # random
    corpo += bytes(bytearray([id_sessao])) + b"\xBB" * id_sessao
    corpo += struct.pack(">H", 4) + b"\x13\x01\x13\x02"   # 2 cifras
    corpo += b"\x01\x00"  # 1 compression method (null)
    corpo += struct.pack(">H", len(exts)) + exts

    handshake = (bytes(bytearray([tipo_handshake]))
                 + struct.pack(">I", len(corpo))[1:] + corpo)  # 3-byte length
    registro = (bytes(bytearray([tipo_registro])) + b"\x03\x01"
                + struct.pack(">H", len(handshake)) + handshake)
    return registro


# ------------------------------------------------------------------------------
# THE NORMAL PATH
# ------------------------------------------------------------------------------
def test_client_hello_simples_entrega_o_nome():
    assert nome_sni(_client_hello("exemplo.com")) == "exemplo.com"


def test_subdominio_e_preservado_inteiro():
    """Same reason as DNS: the C2 channel is usually in the subdomain."""
    assert nome_sni(_client_hello("a.b.evil.example")) == "a.b.evil.example"


def test_sni_e_encontrado_mesmo_quando_nao_e_a_primeira_extensao():
    """
    No client guarantees the order of the extensions. A parser that assumed server_name first would work with openssl
    and
    fail with a browser, which is exactly the most interesting traffic to name.
    """
    hello = _client_hello("tardia.example", extensoes_antes=5)
    assert nome_sni(hello) == "tardia.example"


def test_session_id_vazio_tambem_e_lido():
    """TLS 1.3 sends 32 bytes of legacy session_id, but zero is valid."""
    assert nome_sni(_client_hello("curto.example", id_sessao=0)) == "curto.example"


# ------------------------------------------------------------------------------
# WHAT IS NOT A CLIENTHELLO
# ------------------------------------------------------------------------------
def test_registro_que_nao_e_handshake_e_ignorado():
    """Already encrypted data (type 0x17) is most of the traffic of a connection."""
    assert nome_sni(_client_hello("x.example", tipo_registro=0x17)) is None


def test_handshake_que_nao_e_client_hello_e_ignorado():
    """ServerHello and the other handshake steps do not carry SNI."""
    assert nome_sni(_client_hello("x.example", tipo_handshake=0x02)) is None


def test_client_hello_sem_extensao_server_name():
    """A connection by IP sends no SNI. Absence is an answer, not a failure."""
    assert nome_sni(_client_hello("x.example", com_sni=False)) is None


def test_bytes_vazios_ou_curtos_demais():
    assert nome_sni(b"") is None
    assert nome_sni(None) is None
    assert nome_sni(b"\x16\x03\x01\x00\x10") is None


# ------------------------------------------------------------------------------
# TRUNCATION: THE CASE THAT MATTERS MOST
# ------------------------------------------------------------------------------
def test_nome_cortado_ao_meio_devolve_none_em_vez_de_dominio_falso():
    """
    The defect this test prevents is the worst kind: silent and plausible.

    The probe copies a limited piece of the send. If the name starts inside the piece and ends outside, returning the
    prefix
    would produce "evil.exa", which looks like a domain and would enter the report as an observed fact. Better to say
    nothing.
    """
    hello = _client_hello("dominio-bem-longo.exemplo.com")
    cortado = hello[:len(hello) - 8]
    assert nome_sni(cortado) is None


def test_tamanho_declarado_menor_que_o_buffer_e_respeitado():
    """
    The probe delivers a fixed-size buffer and the ACTUAL length separately. Reading beyond the declared length would
    read
    garbage from the unfilled area.
    """
    hello = _client_hello("exemplo.com")
    buffer_cheio = hello + b"\x00" * 200
    assert nome_sni(buffer_cheio, len(hello)) == "exemplo.com"


def test_nome_com_byte_invalido_nao_vira_dominio_plausivel():
    """
    Found while writing this file, and the reason the parser refuses instead of decoding tolerantly: corrupting the
    LAST byte
    of the name, the original version returned "exemplo.co" followed by a replacement character. That passes for a
    domain on
    a quick read, enters the report as a fact, and does not exist. A name the tool cannot read must vanish, not become
    an
    almost-name.
    """
    hello = bytearray(_client_hello("exemplo.com"))
    hello[-1] = 0xFF
    assert nome_sni(bytes(hello)) is None


def test_extensao_mentindo_o_proprio_tamanho_nao_trava_nem_estoura():
    """A malformed packet must not become an exception rising to the event loop."""
    hello = bytearray(_client_hello("exemplo.com"))
    # Corrupts the DECLARED length of the extensions block to a huge value: the two bytes that precede the block, right
    # after
    # the compression methods.
    i = 43 + 1 + 32 + 2 + 4 + 2
    hello[i] = 0xFF
    # The parser BOUNDS the block by the actual length of the bytes it received, so an absurd declared length does not
    # take it
    # outside the buffer: it either finds the true extension, or gives up. What must not happen is raising an exception
    # inside
    # the agent event loop, or returning a name that was not there.
    assert nome_sni(bytes(hello)) in (None, "exemplo.com")


def test_lista_de_cifras_gigante_nao_leva_o_parser_para_fora_do_buffer():
    hello = bytearray(_client_hello("exemplo.com"))
    hello[43 + 1 + 32] = 0xFF  # first byte of the cipher list length
    assert nome_sni(bytes(hello)) is None
