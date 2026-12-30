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
import time

from src.core.eventfmt import nome_sni
from src.core import nome_tls as NT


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


# ------------------------------------------------------------------------------
# F-701: ClientHello in pieces
# ------------------------------------------------------------------------------
def test_clienthello_em_varios_registros():
    """FAILS on 6a05f87: the header of the second record was read as part of the message."""
    hello = _client_hello("exemplo.com")
    corpo = hello[5:]
    partido = b"".join(b"\x16\x03\x01" + struct.pack(">H", len(p)) + p for p in (corpo[:20], corpo[20:60], corpo[60:]))
    assert nome_sni(partido) == "exemplo.com"


def test_pedacos_juntados_pela_posicao():
    hello = _client_hello("exemplo.com")
    n = NT.NomesTls()
    # Out of order, as two CPUs can deliver them; the rest of the connection is not kept.
    assert n.receber(7, 1000, 60, hello[60:]) is None
    assert n.receber(7, 1000, 5, hello[5:60]) is None
    assert n.receber(7, 1000, 0, hello[:5]) == "exemplo.com"
    assert n.receber(7, 1000, len(hello), b"dados") is None and not n._pendentes
    # The address of the socket is used again.
    assert n.receber(7, 1000, 0, hello) == "exemplo.com"
    assert n.receber(8, 1000, 0, b"GET / HTTP/1.1") is None and not n._pendentes


def test_partes_de_um_byte_custam_o_mesmo_do_inicio_ao_fim(monkeypatch):
    """FAILS on 5551e69: everything was joined and read again at each piece, 0.24 ms at the end."""
    buscas = []
    monkeypatch.setattr(NT, "nome_sni", lambda dados: buscas.append(len(dados)) or nome_sni(dados))
    longo = _client_hello("exemplo.com", extensoes_antes=300)
    assert len(longo) > NT.TRECHO_TLS

    def partes(quantas):
        n, gasto = NT.NomesTls(), []
        for i in range(NT.TRECHO_TLS):
            antes = time.perf_counter()
            assert n.receber(7, 1000, i, longo[i:i + 1]) is None
            gasto.append(time.perf_counter() - antes)
        assert not n._pendentes
        return sorted(gasto[100:600])[250], sorted(gasto[-600:-100])[250]
    inicio, fim = min((partes(i) for i in range(5)), key=lambda x: x[1])
    assert buscas == [NT.TRECHO_TLS] * 5
    assert fim < 3 * inicio, (inicio, fim)


def test_partes_em_qualquer_corte_e_ordem():
    """The end of the message comes from its own size, also with a header of the record in two pieces."""
    hello = _client_hello("exemplo.com")
    corpo = hello[5:]
    varios = b"".join(b"\x16\x03\x01" + struct.pack(">H", len(p)) + p for p in (corpo[:2], b"", corpo[2:60], corpo[60:]))
    for texto in (hello, varios):
        for tamanho in (1, 2, 3, 7, 50, 511):
            for ordem in (1, -1):
                n = NT.NomesTls()
                pedacos = [(i, texto[i:i + tamanho]) for i in range(0, len(texto), tamanho)][::ordem]
                vistos = [n.receber(7, 1000, i, p) for i, p in pedacos]
                assert vistos == [None] * (len(pedacos) - 1) + ["exemplo.com"], (tamanho, ordem)
    # Complete and without a name: nothing more is waited for.
    n = NT.NomesTls()
    assert n.receber(7, 1000, 0, _client_hello("x", com_sni=False)) is None and not n._pendentes


def _sem_a_ultima_parte(nome_no_inicio):
    """ClientHello of four pieces, with the name in the first one or in the last."""
    nome = _client_hello("exemplo.com")[5 + 4 + 2 + 32 + 33 + 6 + 2 + 2:]
    enchimento = struct.pack(">HH", 51, 1500) + b"\0" * 1500
    exts = nome + enchimento if nome_no_inicio else enchimento + nome
    corpo = b"\3\3" + b"\0" * 33 + struct.pack(">H", 2) + b"\x13\1\1\0" + struct.pack(">H", len(exts)) + exts
    hello = b"\x16\3\1" + struct.pack(">H", len(corpo) + 4) + b"\1\0" + struct.pack(">H", len(corpo)) + corpo
    assert nome_sni(hello) == "exemplo.com" and 511 * 3 < len(hello) < NT.TRECHO_TLS
    return [(i, hello[i:i + 511]) for i in range(0, len(hello), 511)][:-1]


def test_ultima_parte_perdida_nao_perde_o_nome_que_chegou():
    """FAILS on ff28199: the connection was forgotten without a look, and nothing was counted."""
    agora = [100.0]
    for quando in ("tempo", "limite", "fim da janela", "fim", "endereco de novo"):
        for no_inicio in (True, False):
            n = NT.NomesTls(relogio=lambda: agora[0])
            quem = NT.Quem(7, 1, 1000, b"curl")
            for posicao, parte in _sem_a_ultima_parte(no_inicio):
                assert n.receber(1, 1000, posicao, parte, quem) is None
            assert n.colher() == []
            if quando == "tempo":
                agora[0] += NT.ESPERA_S + 1
            elif quando == "limite":
                for i in range(NT.POR_USUARIO):
                    n.receber(("outra", i), 1000, 0, b"\x16")
            elif quando == "endereco de novo":
                n.receber(1, 1000, 0, b"\x16")
            achados = n.colher(fim=quando.startswith("fim"), continua=quando != "fim")
            assert achados == ([(quem, "exemplo.com")] if no_inicio else []), (quando, no_inicio)
            # At the end of a window that goes on, the piece that is missing can still arrive.
            espera = quando == "fim da janela" and not no_inicio
            assert n.deixados == ({} if no_inicio or espera else {1000: 1}), (quando, no_inicio)
            assert (1 in n._pendentes) == (espera or quando == "endereco de novo") and n.colher() == []


def test_partes_sem_o_comeco_nao_sao_ditas_como_nome_perdido():
    """A program that does not speak TLS on port 443 has its first bytes left out by the probe."""
    agora = [100.0]
    n = NT.NomesTls(relogio=lambda: agora[0])
    n.receber(1, 1000, 80, b"GET /")
    agora[0] += NT.ESPERA_S + 1
    assert n.colher() == [] and not n.deixados and not n._pendentes and not n._por_usuario


def test_conexoes_de_um_usuario_nao_tiram_a_de_outro():
    agora = [100.0]
    n = NT.NomesTls(relogio=lambda: agora[0])
    hello = _client_hello("exemplo.com")
    n.receber("root", 0, 0, hello[:30])
    n.receber("outro", 2000, 0, hello[:30])
    for i in range(500):
        n.receber(i, 1000, 0, hello[:30])
    assert n.deixados == {1000: 500 - NT.POR_USUARIO}
    for uid in range(3000, 3040):
        for i in range(NT.POR_USUARIO):
            n.receber((uid, i), uid, 0, hello[:30])
    assert len(n._pendentes) <= NT.DE_COMUNS + 1
    assert n.receber("root", 0, 30, hello[30:]) == n.receber("outro", 2000, 30, hello[30:]) == "exemplo.com"
    agora[0] += NT.ESPERA_S + 1
    n.receber("novo", 1000, 0, hello[:30])
    assert list(n._pendentes) == ["novo"] and n._por_usuario == {1000: 1}
