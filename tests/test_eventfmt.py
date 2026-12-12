# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_eventfmt.py
# DESCRIPTION: Guards the translation of events from the new probes (IPv6, listening, exit code) against regression.
#
# WHY: These conversions lived inside the engine event loop, which imports BCC at the top, so they were not testable
# outside a host with eBPF and, in practice, were never tested. They are exactly the point where a correctly collected
# signal may reach the screen wrong, which is the failure class this project has already paid for twice (the
# anomaly_score read as a magnitude and DELETED discarded at rendering).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import socket
import struct

from src.core.eventfmt import (formata_conexao, formata_escuta,
                               decodifica_saida)

VAZIO6 = bytearray(16)


def _v4(texto):
    return struct.unpack("I", socket.inet_pton(socket.AF_INET, texto))[0]


def _v6(texto):
    return bytearray(socket.inet_pton(socket.AF_INET6, texto))


def _porta(n):
    return socket.htons(n)


# ------------------------------------------------------------------------------
# Outbound connection
# ------------------------------------------------------------------------------
def test_ipv4_connection_keeps_the_previous_format():
    """The IPv4 format must not change: old screens and diffs depend on it."""
    assert formata_conexao(4, _v4("10.0.0.5"), VAZIO6,
                           _porta(443)) == "IPv4 -> 10.0.0.5:443"


def test_ipv6_connection_is_rendered_in_full():
    """
    The v6 address shows WHOLE. If it were read by its first 4 bytes, as would happen reusing the v4 field, an
    invented IPv4
    would come out.
    """
    assert formata_conexao(6, 0, _v6("2001:db8::1"),
                           _porta(443)) == "IPv6 -> [2001:db8::1]:443"


def test_ipv6_address_is_bracketed():
    """
    Brackets are not decoration: without them the colon of the address is confused with the port separator and the
    line
    becomes ambiguous for the reader.
    """
    saida = formata_conexao(6, 0, _v6("fe80::1"), _porta(22))
    assert saida.endswith("]:22") and "[fe80::1]" in saida


def test_event_without_family_is_read_as_ipv4():
    """
    Family zero is an event older than the v6 probe. Treated as IPv4, which was the only possible case at the time,
    instead
    of discarded.
    """
    assert formata_conexao(0, _v4("192.168.0.1"), VAZIO6,
                           _porta(80)) == "IPv4 -> 192.168.0.1:80"


# ------------------------------------------------------------------------------
# Socket passando a escutar
# ------------------------------------------------------------------------------
def test_listening_socket_ipv4():
    assert formata_escuta(4, _v4("0.0.0.0"), VAZIO6,
                          _porta(8080)) == "IPv4 0.0.0.0:8080"


def test_listening_socket_ipv6():
    assert formata_escuta(6, 0, _v6("::"), _porta(8080)) == "IPv6 [::]:8080"


def test_unix_socket_bind_is_reported_not_invented():
    """
    A bind on a unix domain socket is legitimate and has no network address. Saying so is better than inventing an
    address or
    omitting the event: omitting would make the listener disappear, and inventing would put a false IP in the report.
    """
    assert formata_escuta(0, 0, VAZIO6, 0) == "local (nao IP)"


# ------------------------------------------------------------------------------
# Exit code
# ------------------------------------------------------------------------------
def test_clean_exit_is_zero():
    """A clean exit is zero, not a large number coming from the kernel format."""
    assert decodifica_saida(0) == 0


def test_exit_status_is_shifted_out_of_the_kernel_format():
    """
    The kernel keeps the status shifted by 8 bits. Publishing the raw value would make 'exit 1' show as 256 in the
    report.
    """
    assert decodifica_saida(256) == 1
    assert decodifica_saida(512) == 2


def test_missing_exit_code_does_not_raise():
    """An event without the field must not break the capture."""
    assert decodifica_saida(None) == 0
