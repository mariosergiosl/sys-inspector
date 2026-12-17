# -*- coding: utf-8 -*-
"""
The agent accepts the server pinned certificate as an anchor (CA:FALSE).

On 2026-12-09 the agent of .174 (Leap 15.3, OpenSSL 1.1.1d, Python 3.6) refused the server self-signed certificate
with
CERTIFICATE_VERIFY_FAILED and never delivered captures; the same file passed on the hosts with Python 3.13, which
turns
on VERIFY_X509_PARTIAL_CHAIN by itself.
"""

import ssl

from src.core import tls
from src.core.tls import PARTIAL_CHAIN, ensure_self_signed_cert


def _par(tmp_path):
    """Self-signed certificate as the server generates it."""
    cert = tmp_path / "c.pem"
    chave = tmp_path / "k.pem"
    ensure_self_signed_cert(str(cert), str(chave), common_name="srv.lab")
    return str(cert)


def test_constante_e_a_do_openssl():
    """0x80000 is X509_V_FLAG_PARTIAL_CHAIN; the name only exists in ssl from 3.10 on."""
    assert PARTIAL_CHAIN == 0x80000


def test_outbox_liga_partial_chain_com_ca_fixado(tmp_path):
    """Delivery trusts the pinned certificate even without CA:TRUE."""
    from src.core.outbox import Outbox
    ob = Outbox.__new__(Outbox)
    ob.verify_tls = True
    ob.ca_cert = _par(tmp_path)
    ob.client_cert = ""
    ctx = ob._ssl_context()
    assert ctx.verify_flags & PARTIAL_CHAIN
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_provisionamento_liga_partial_chain(tmp_path):
    """Provisioning uses the same pinned certificate."""
    from src.core.provisionamento import contexto_tls
    ctx = contexto_tls(_par(tmp_path))
    assert ctx.verify_flags & PARTIAL_CHAIN


def test_sem_ca_fixado_nao_relaxa_a_cadeia():
    """Without ca_cert, the complete system chain applies."""
    ctx = tls.confia_no_fixado(ssl.create_default_context())
    assert ctx.verify_flags & PARTIAL_CHAIN
    from src.core.outbox import Outbox
    ob = Outbox.__new__(Outbox)
    ob.verify_tls = True
    ob.ca_cert = None
    ob.client_cert = ""
    ctx = ob._ssl_context()
    padrao = ssl.create_default_context()
    assert (ctx.verify_flags & PARTIAL_CHAIN) == (padrao.verify_flags & PARTIAL_CHAIN)
