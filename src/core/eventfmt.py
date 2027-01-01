# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/eventfmt.py
# DESCRIPTION: Formatting of the network events coming from the eBPF probes.
#
# WHY:         These functions lived inside the engine event loop, which
#              imports BCC at the top of the module. That made it impossible to test them
#              outside a host with eBPF: to check whether an IPv6 address is
#              formatted right you needed a kernel, a running agent and a
#              scenario. In practice, they were not tested.
#
#              The design decision is simple: whatever TRANSLATES data does not need
#              to know where the data came from. Here bytes come in and text comes out, with no
#              kernel, no open socket, no BCC.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import socket
import struct


def _ipv4(bruto):
    """32-bit IPv4 address, in the order the kernel delivers it."""
    return socket.inet_ntop(socket.AF_INET, struct.pack("I", bruto))


def _ipv6(bruto):
    """Endereco IPv6 de 16 bytes."""
    return socket.inet_ntop(socket.AF_INET6, bytes(bytearray(bruto)))


def formata_conexao(ip_ver, daddr, daddr6, dport_rede):
    """
    Describes an OUTGOING connection.

    The v6 address goes inside brackets because it contains colons: without them there is no
    way to separate the address from the port when reading.

    Family zero means an event older than the IPv6 probe, and is read
    as IPv4, which was the only possible case at the time.
    """
    porta = socket.ntohs(dport_rede)
    if int(ip_ver or 4) == 6:
        return "IPv6 -> [%s]:%d" % (_ipv6(daddr6), porta)
    return "IPv4 -> %s:%d" % (_ipv4(daddr), porta)


def formata_escuta(ip_ver, daddr, daddr6, dport_rede):
    """
    Describes a socket that started LISTENING.

    An unknown family is not an error: a bind on a unix domain socket is
    legitimate and has no network address. Saying so is better than inventing an
    address or omitting the event.
    """
    porta = socket.ntohs(dport_rede)
    familia = int(ip_ver or 0)
    if familia == 6:
        return "IPv6 [%s]:%d" % (_ipv6(daddr6), porta)
    if familia == 4:
        return "IPv4 %s:%d" % (_ipv4(daddr), porta)
    return "local (nao IP)"


def formata_aceita(ip_ver, daddr, daddr6, porta_local):
    """
    Describes an ACCEPTED connection: where it came from and which local port it came in on.

    The local port comes from skc_num, already in host order. Until 2026-11-23 the probe
    sent every connection as IPv4 and the v6 address arrived as 0.0.0.0 (C-176).
    """
    if int(ip_ver or 4) == 6:
        return "aceita de [%s] na porta %d" % (_ipv6(daddr6), int(porta_local))
    return "aceita de %s na porta %d" % (_ipv4(daddr), int(porta_local))


def decodifica_saida(exit_code_bruto):
    """
    Process exit code.

    The kernel keeps the value shifted by eight bits, together with the signal that
    ended the process. Publishing the raw number would make a clean exit show
    as a huge meaningless code in the report.
    """
    # The kernel value is (status << 8) | signal. Until 2026-11-20 only the status
    # was read, and a process killed by SIGKILL (9) or SIGSEGV (11) showed
    # with exit 0, as if it had ended well. Death by signal comes out as the
    # negative signal number (-9), the same convention as Python subprocess.
    bruto = int(exit_code_bruto or 0)
    sinal = bruto & 0x7f
    if sinal:
        return -sinal
    return (bruto >> 8) & 0xff


# ------------------------------------------------------------------------------
# DNS
# ------------------------------------------------------------------------------
# DNS header: 12 bytes before the first question.
_DNS_CABECALHO = 12
# Ceiling of labels per name. It exists so the loop never depends on the packet
# content: a truncated or malformed datagram cannot trap the agent.
_MAX_ROTULOS = 40


# [F-639] What the probes copy of each send. A name that goes past the end of the copy is kept
# with this mark at the end: a long name is just what a tunnel over DNS uses, and it used to
# vanish. The mark keeps the piece from passing for a whole name.
TRECHO_DNS = 127
TRECHO_TLS = 511 * 4        # SI_TLS_MAX: the pieces of a connection, joined (F-701)
MARCA_DE_CORTE = "..."


def nomes_dns(payload, tamanho, segmento=0, total=0):
    """
    [F-832] (names, queries not read) of one call.

    With UDP_SEGMENT one call sends several datagrams of `segmento` bytes, the last one maybe
    shorter, and each one is a query. Only the beginning of the call is copied: the queries
    after it, or cut by its end, are counted. 0xffff: the kernel had more control messages
    than the probe reads, so the call may have other queries.
    """
    primeiro = nome_dns(payload, tamanho)
    if segmento == 0xffff:
        return ([primeiro] if primeiro else []), 1
    if not segmento or total <= segmento:
        return ([primeiro] if primeiro else []), 0
    dados = bytes(bytearray(payload))[:int(tamanho)]
    nomes = [nome_dns(dados[i:i + segmento]) for i in range(0, len(dados), segmento)]
    nomes = [n for n in nomes if n]
    # The kernel refuses more than 128 datagrams in one call (UDP_MAX_SEGMENTS).
    return nomes, max(min((total + segmento - 1) // segmento, 128) - len(nomes), 0)


def nome_dns(payload, tamanho=None):
    """
    Extracts the queried name from a DNS datagram.

    Receives the RAW piece copied by the probe and returns the name, or None when the
    packet is not a readable query. Parsing happens here, and not in eBPF:
    in user space there is no verifier limiting loops, and a truncated name
    does not hang the kernel (D-030). A name longer than the copy of the probe
    ends in MARCA_DE_CORTE; a malformed datagram results in None.

    Only reads the QUESTION section, where the name appears uncompressed. Label
    compression only happens in responses, which are not collected.
    """
    if not payload:
        return None
    dados = bytes(bytearray(payload))
    # Size zero is "nothing sent", not "no limit": until 2026-11-23 the zero
    # fell into the false branch and the whole buffer was read (AUD-024B).
    if tamanho is not None:
        dados = dados[:int(tamanho)]
    if len(dados) <= _DNS_CABECALHO:
        return None

    # QR=0 means a query; a response does not matter here.
    flags = (dados[2] << 8) | dados[3]
    if flags & 0x8000:
        return None
    # QDCOUNT: without a question there is no name to extract.
    if ((dados[4] << 8) | dados[5]) < 1:
        return None

    copia_cheia = len(dados) >= TRECHO_DNS
    partes = []
    i = _DNS_CABECALHO
    for _ in range(_MAX_ROTULOS):
        if i >= len(dados):        # datagram cut before the end of the name
            return ".".join(partes) + "." + MARCA_DE_CORTE if copia_cheia and partes else None
        tam = dados[i]
        if tam == 0:
            break                  # fim do nome
        if tam & 0xC0:
            return None            # compression pointer: does not occur in a question
        i += 1
        cortado = i + tam > len(dados)
        if cortado and not copia_cheia:
            return None
        # [C-136] Strict, like SNI: a byte outside printable ASCII refuses the
        # whole name. Until 2026-11-24 the label fell into a tolerant decode and
        # "exemplo.co\xff" became "exemplo.co?", a string that looks like a
        # domain, enters the report as a fact and does not exist.
        rotulo = dados[i:i + tam]
        if any(b < 0x21 or b > 0x7e for b in bytearray(rotulo)):
            return None
        try:
            partes.append(rotulo.decode("ascii" if cortado else "idna"))
        except Exception:
            return None
        i += tam
        if cortado:
            return ".".join(partes) + MARCA_DE_CORTE
    else:
        return None                # exceeded the label ceiling

    return ".".join(partes) if partes else None


# ------------------------------------------------------------------------------
# TLS / SNI
# ------------------------------------------------------------------------------
# ClientHello is a sequence of variable-size fields, each one preceded
# by its own size. There is no fixed offset for SNI: one has to walk.
# That is why parsing lives HERE and not in eBPF (D-030): walking variable-size
# fields inside the kernel verifier is expensive and limited, and here a
# cut ClientHello simply returns None.
_TLS_HANDSHAKE = 0x16      # record type: handshake
_TLS_CLIENT_HELLO = 0x01   # handshake message type
_EXT_SERVER_NAME = 0x0000  # server_name extension (RFC 6066)
_SNI_HOST_NAME = 0x00      # only name type defined in the extension
# Ceiling of extensions walked. Same reason as the DNS label ceiling: the loop
# can never depend on the packet content.
_MAX_EXTENSOES = 64


# Bytes a server name may contain. Deliberately narrow: letters,
# digits, dot, hyphen and underscore (which shows in internal service names).
# A legitimate SNI, even an internationalized one, arrives here already in punycode
# ("xn--..."), which fits entirely in this set.
_HOSTNAME_OK = frozenset(
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")


def _hostname_valido(bruto):
    """
    Whether these bytes can be a server name.

    It exists because of a case found in testing: with tolerant decoding
    ("replace"), a name cut in the middle of an invalid byte became
    "exemplo.co\ufffd": a string that LOOKS like a domain, enters the report as an
    observed fact, and never matches any threat list because it does not exist.
    Refusing is better: a missing name is an honest answer, an invented name is not.
    """
    if not bruto:
        return False
    return all(b in _HOSTNAME_OK for b in bytearray(bruto))


def _u16(dados, i):
    """16-bit integer in network order, or None if it does not fit."""
    if i + 2 > len(dados):
        return None
    return (dados[i] << 8) | dados[i + 1]


def _junta_registros(dados):
    """[F-701] A handshake message can come in several TLS records: only the header of the first stays."""
    junto, i = dados[:5], 0
    while i + 5 <= len(dados) and dados[i] == _TLS_HANDSHAKE:
        tamanho = _u16(dados, i + 3)
        junto += dados[i + 5:i + 5 + tamanho]
        i += 5 + tamanho
    return junto


def nome_sni(payload, tamanho=None):
    """
    Extracts the SNI (server name) from a TLS ClientHello.

    Receives the RAW piece copied by the probe and returns the name, or None when the
    bytes are not a readable ClientHello or when the name fell outside the copied
    excerpt. None is not an error: it is the answer "these bytes carry no name".

    SNI travels IN CLEAR, before any encryption: it exists precisely for
    the server to know which certificate to present. That is why it is METADATA ("with
    whom"), not content, and stays in scope after D-029.

    There is no attempt here to decrypt anything, nor would it be possible:
    what comes after the ClientHello is already encrypted and the tool does not collect it.
    """
    if not payload:
        return None
    dados = bytes(bytearray(payload))
    # Size zero is "nothing sent", not "no limit": until 2026-11-23 the zero
    # fell into the false branch and the whole buffer was read (AUD-024B).
    if tamanho is not None:
        dados = dados[:int(tamanho)]

    dados = _junta_registros(dados)
    # Record header (5) + handshake header (4) + version (2) +
    # random (32) + session_id size (1) = 44 bytes minimum.
    if len(dados) < 44:
        return None
    if dados[0] != _TLS_HANDSHAKE or dados[1] != 0x03:
        return None            # not a TLS 1.x handshake record
    if dados[5] != _TLS_CLIENT_HELLO:
        return None            # a handshake, but not the client Hello

    # 5 registro + 4 handshake + 2 versao + 32 random.
    i = 43
    id_sessao = dados[i]
    i += 1 + id_sessao

    n = _u16(dados, i)         # lista de cifras
    if n is None:
        return None
    i += 2 + n

    if i >= len(dados):
        return None
    i += 1 + dados[i]          # metodos de compressao

    total_ext = _u16(dados, i)  # total size of the extensions block
    if total_ext is None:
        return None
    i += 2
    fim = min(len(dados), i + total_ext)

    for _ in range(_MAX_EXTENSOES):
        if i + 4 > fim:
            return None        # extensions ran out without server_name
        tipo = _u16(dados, i)
        tam = _u16(dados, i + 2)
        if tipo is None or tam is None:
            return None
        i += 4
        if tipo != _EXT_SERVER_NAME:
            i += tam
            continue

        # Inside the extension: list size (2), name type (1),
        # name size (2), the name.
        j = i + 2
        if j + 3 > len(dados):
            return None
        if dados[j] != _SNI_HOST_NAME:
            return None
        tam_nome = _u16(dados, j + 1)
        if tam_nome is None:
            return None
        j += 3
        cortado = j + tam_nome > len(dados)
        if tam_nome <= 0 or (cortado and len(dados) < TRECHO_TLS):
            return None
        bruto = dados[j:j + tam_nome]
        if not _hostname_valido(bruto):
            return None
        # The name started inside the copied excerpt and ended outside it: without the mark
        # the piece would look like a valid domain and enter the report as a fact.
        return bruto.decode("ascii") + (MARCA_DE_CORTE if cortado else "")
    return None


# ------------------------------------------------------------------------------
# [C-168, F-202, C-170] Fields of the new events
# ------------------------------------------------------------------------------
TAMANHO_DO_NOME = 128      # SI_NOME of common.h
PASTAS_DA_REMOCAO = 4      # SI_PAIS
TAMANHO_DO_ARGUMENTO = 48  # SI_ARG do base_trace.c


def _texto_c(bruto):
    """Bytes of a C char[] field up to the first zero, decoded."""
    if bruto is None:
        return ""
    dados = bytes(bytearray(bruto))
    return dados.split(b"\0", 1)[0].decode("utf-8", "replace")


def _com_corte(bruto, espaco):
    """
    [F-658] The text, with the mark when it filled the space the probe has for it. A text of
    exactly that size gets the mark too: the probe does not tell the two apart.
    """
    texto = _texto_c(bruto)
    cheio = bruto is not None and len(bytes(bytearray(bruto)).split(b"\0", 1)[0]) >= espaco - 1
    return texto + MARCA_DE_CORTE if cheio else texto


ARGUMENTO_NAO_LIDO = "[?]"      # in the place of an argument the probe could not read (F-889)
FALHA_CAMINHO, FALHA_VETOR = 0x100, 0x200       # SI_FALHA_*, after one bit for each argument
VIA_EXECVEAT, VIA_EXECUTADO, VIA_SCRIPT, VIA_TALVEZ_SCRIPT = 1, 2, 3, 4     # SI_VIA_*


class Argumentos(str):
    """[F-892] The line of arguments, with each of them apart in `lista`: one may have spaces, or be empty."""
    lista = ()


def junta_argumentos(args, mais=0, falhas=0):
    """
    Arguments of a program in one line; ellipsis when there were more, or when one was cut.

    PARAMETER falhas: bit i when args[i] was not read, FALHA_VETOR when it is not known how many there are.
    """
    partes = [ARGUMENTO_NAO_LIDO if falhas >> i & 1 else _com_corte(a, TAMANHO_DO_ARGUMENTO)
              for i, a in enumerate(args or [])]
    while partes and not partes[-1]:
        partes.pop()
    lista = list(partes)
    partes = [p for p in partes if p]
    if falhas & FALHA_VETOR:
        partes.append(ARGUMENTO_NAO_LIDO)
        lista.append(ARGUMENTO_NAO_LIDO)
        mais = 1
    texto = " ".join(partes)
    if texto and mais:
        texto += " ..."
        lista.append(MARCA_DE_CORTE)
    texto = Argumentos(texto)
    texto.lista = lista
    return texto


def argumentos_executados(args, mais, falhas, via, caminho):
    """
    (line of arguments, whether all of them were read) of a program the kernel executed (F-889).

    Of a script, the kernel puts the options of its first line and its path before the arguments
    it was given: they are taken out up to the path. Without the path among them, all are shown:
    nothing is left out by guess.
    """
    args = [bytes(bytearray(a)) for a in args]
    if via == VIA_SCRIPT:
        procurado = caminho.encode("utf-8", "replace")[:TAMANHO_DO_ARGUMENTO - 1]
        achado = [i for i, a in enumerate(args) if a.split(b"\0", 1)[0] == procurado]
        if achado:
            args = args[achado[0] + 1:]
            falhas = (falhas & 0xff) >> (achado[0] + 1) | falhas & FALHA_VETOR
    return junta_argumentos(args, mais, falhas), not falhas


def caminho_da_remocao(filename_bruto, marcas, no_host):
    """
    [F-700] Path of the file removed or renamed: its name and the folders above it.

    PARAMETER no_host: function that gives the path in the host from the path in the file system.
    The path that ended at the root of the host is already the one of the host. With more folders
    than the probe reads, the path begins with "...", and so does the one whose
    mount point is not known.
    """
    dados = bytes(bytearray(filename_bruto or b""))
    nome = _com_corte(dados[:TAMANHO_DO_NOME], TAMANHO_DO_NOME)
    if not nome:
        return ""
    partes = [nome]
    for i in range(PASTAS_DA_REMOCAO):
        inicio = TAMANHO_DO_NOME + i * TAMANHO_DO_SEGMENTO
        pasta = _com_corte(dados[inicio:inicio + TAMANHO_DO_SEGMENTO], TAMANHO_DO_SEGMENTO)
        if not pasta:
            break
        partes.append(pasta)
    caminho = "/" + "/".join(reversed(partes))
    marcas = int(marcas or 0)
    if marcas & MARCA_CAMINHO_DO_HOST:
        return caminho
    return "..." + caminho if marcas & MARCA_CAMINHO_CORTADO else no_host(caminho)


_TIPOS_MKNOD = ((0o140000, "socket"), (0o060000, "dispositivo de bloco"),
                (0o020000, "dispositivo de caractere"), (0o010000, "fifo"),
                (0o100000, "arquivo comum"))


def descreve_mknod(caminho, modo):
    """Path and type of the special file created, from the mode."""
    try:
        formato = int(modo) & 0o170000
    except (TypeError, ValueError):
        formato = -1
    tipo = next((nome for bits, nome in _TIPOS_MKNOD if bits == formato), "tipo %o" % max(formato, 0))
    return "%s (%s)" % (caminho or "?", tipo)


SEGMENTOS_DO_DESCRITOR = 8      # SI_FD_SEGS of common.h
TAMANHO_DO_SEGMENTO = 32        # SI_FD_SEG_LEN
MARCA_CAMINHO_DO_FD = 2         # SI_FD_PATH, in proto
MARCA_CAMINHO_CORTADO = 4       # SI_FD_PATH_CUT
MARCA_CAMINHO_DO_HOST = 8       # SI_FD_PATH_HOST


def caminho_do_descritor(filename_bruto, marcas):
    """
    [F-402] Path read by the probe from a descriptor: segments of 32 bytes, the
    name first and each parent after it; an empty segment is a mount point
    crossed. When the walk did not reach the root, the path starts with "...".
    Empty when the probe sent no segment.
    """
    dados = bytes(bytearray(filename_bruto or b""))
    partes = []
    for i in range(SEGMENTOS_DO_DESCRITOR):
        nome = _com_corte(dados[i * TAMANHO_DO_SEGMENTO:(i + 1) * TAMANHO_DO_SEGMENTO], TAMANHO_DO_SEGMENTO)
        if nome and nome != "/":
            partes.append(nome)
    if not partes:
        return ""
    caminho = "/".join(reversed(partes))
    return (".../" if int(marcas or 0) & MARCA_CAMINHO_CORTADO else "/") + caminho


def descreve_truncate(caminho, tamanho, fd=None):
    """File emptied or cut: path, or descriptor, and the final size."""
    alvo = caminho or ("descritor %s" % fd if fd is not None else "?")
    try:
        tam = int(tamanho)
        tam -= 2 ** 64 if tam >= 2 ** 63 else 0         # a negative size, that the kernel refuses
    except (TypeError, ValueError):
        tam = -1
    return "%s (%s)" % (alvo, "zerado" if tam == 0 else "cortado para %d bytes" % tam)
