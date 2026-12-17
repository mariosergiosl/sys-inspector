# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_server_tls.py
# DESCRIPTION: TLS in server mode.
#
# The captures already travel encrypted with the analyst key, but TLS protects what is around them: the ingestion token,
# the metadata that travels in clear (hostname, address, findings count) and the panel, which exposes the situation of
# all
# the hosts.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import ssl
import tempfile

import pytest

from src.core.tls import ensure_self_signed_cert

FONTE = os.path.join("src", "controllers", "server_controller.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def test_nao_existe_caminho_de_texto_claro(codigo):
    """
    [2026-08-20, D-033] DELIBERATE INVERSION. This test said the opposite: "TLS stays off by default, because existing
    installations already point agents to HTTP and must not stop reporting because of an update".

    The argument was valid and its cost was higher: the panel served forensic evidence in clear text, and the agent
    delivered
    the capture together with the Authorization header carrying the ingestion token of all hosts. Compatibility does
    not pay
    that price in a forensic tool.

    The option was not inverted, it was REMOVED: without a clear-text branch in the code, there is no wrong
    configuration
    possible nor silent downgrade later.
    """
    assert "tls_enabled" not in codigo, (
        'the option to turn TLS off came back to the server')
    assert 'scheme = "http"' not in codigo
    assert "https" in codigo


def test_tls_indisponivel_derruba_o_servidor_em_vez_de_servir_em_claro(codigo):
    """
    The worst possible outcome is not failing, it is failing WHILE LOOKING like it worked.

    If TLS cannot be enabled and the server falls back to clear text, everyone comes to believe the evidence travels
    protected when it does not. A server that does not start is a problem visible in thirty seconds; one that serves
    in clear
    believing itself encrypted may last for months.
    """
    assert "raise RuntimeError" in codigo
    assert "nao sobe em claro" in codigo


def test_socket_is_wrapped_server_side(codigo):
    """The server port is wrapped in TLS, not only announced."""
    assert "wrap_socket" in codigo
    assert "server_side=True" in codigo


def test_certificate_is_created_when_absent(codigo):
    """A self-signed one is generated, so as not to require a PKI before the first use."""
    assert "ensure_self_signed_cert" in codigo


def test_tls_failure_does_not_silence_the_server(codigo):
    """
    If TLS fails, the server goes back to HTTP and warns. Staying silent would leave all the hosts without a
    destination
    without anyone noticing.
    """
    inicio = codigo.index("def _wrap_tls")
    trecho = codigo[inicio:inicio + 1500]
    assert "except Exception" in trecho
    assert "serving plain HTTP" in trecho


def test_self_signed_certificate_is_usable():
    """The generated certificate loads in an actual TLS context."""
    d = tempfile.mkdtemp()
    cert = os.path.join(d, "cert.pem")
    key = os.path.join(d, "key.pem")
    ensure_self_signed_cert(cert, key)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert, keyfile=key)
    assert os.path.exists(cert) and os.path.exists(key)


def test_generated_key_is_not_world_readable():
    """The server private key must not be readable by other users."""
    d = tempfile.mkdtemp()
    cert = os.path.join(d, "c.pem")
    key = os.path.join(d, "k.pem")
    ensure_self_signed_cert(cert, key)
    if os.name != "nt":
        assert (os.stat(key).st_mode & 0o077) == 0
