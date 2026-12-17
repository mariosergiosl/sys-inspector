# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/tls.py
# DESCRIPTION: TLS helper for the Sys-Inspector dashboard.
#              Generates a self-signed certificate/key pair on demand so the
#              Web UI can serve HTTPS without any manual PKI setup.
#
# NOTES: This is a self-signed certificate for transport encryption on trusted
#        networks. Browsers will warn about the unknown issuer; that is expected
#        for a self-signed cert. For a managed PKI, provide your own cert/key
#        in the configured paths and they will be used instead of generating one.
#
# DEPENDENCIES: cryptography (already required by the project).
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import datetime
import ipaddress
import socket
import ssl
import time

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


def tls_minimo_12(context):
    """
    Refuses TLS 1.0 and 1.1 on the given context (server and agent).

    minimum_version only exists from Python 3.7 on; on the lab 3.6 the
    same effect comes from the OP_NO_TLSv1 and OP_NO_TLSv1_1 options.
    """
    if hasattr(ssl, "TLSVersion") and hasattr(context, "minimum_version"):
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    return context


# OpenSSL value (X509_V_FLAG_PARTIAL_CHAIN); ssl only exposes the name from 3.10 on.
PARTIAL_CHAIN = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0x80000)


def confia_no_fixado(context):
    """
    Accepts as anchor the certificate pinned in cafile, even without CA:TRUE.

    The self-signed server certificate is a leaf (CA:FALSE). Python 3.13
    turns this option on by itself; OpenSSL 1.1.1d of Leap 15.3 with Python 3.6
    refused the chain ("unable to get local issuer certificate"), measured on
    2026-12-09, and the agent never delivered.
    """
    context.verify_flags |= PARTIAL_CHAIN
    return context


# [AUD-102] Validity of the self-signed certificate: 398 days, the ceiling browsers
# accept for a server certificate since 2020.
VALIDADE_DIAS = 398


def ips_locais(fib_trie="/proc/net/fib_trie", if_inet6="/proc/net/if_inet6"):
    """
    IPv4 and IPv6 addresses of the machine, without loopback and link-local, read from the
    kernel itself (fib_trie carries the LOCAL IPv4; if_inet6, the IPv6). Outside
    Linux, or without the files, the machine name resolution applies.
    """
    ips = []

    def guarda(texto):
        try:
            ip = ipaddress.ip_address(texto)
        except ValueError:
            return
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            return
        if str(ip) not in ips:
            ips.append(str(ip))

    try:
        with open(fib_trie, "r", encoding="ascii", errors="replace") as arq:
            anterior = ""
            for linha in arq:
                if "/32 host LOCAL" in linha and "|--" in anterior:
                    guarda(anterior.split("|--", 1)[1].strip())
                anterior = linha
    except OSError:
        pass
    try:
        with open(if_inet6, "r", encoding="ascii", errors="replace") as arq:
            for linha in arq:
                campos = linha.split()
                if campos and len(campos[0]) == 32:
                    guarda(":".join(campos[0][i:i + 4] for i in range(0, 32, 4)))
    except OSError:
        pass
    if not ips:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                guarda(info[4][0])
        except (OSError, UnicodeError):
            pass
    return ips


def nome_da_maquina():
    """FQDN, or the short name when the FQDN does not resolve to something better."""
    curto = socket.gethostname() or "localhost"
    try:
        fqdn = socket.getfqdn() or curto
    except OSError:
        fqdn = curto
    return fqdn if "." in fqdn else curto


def nomes_alternativos(common_name, extras=(), ips=None):
    """
    Names of the self-signed certificate (AUD-102): the common name, the short name and
    the machine FQDN, localhost, the extra names of the configuration
    (server.tls_san), 127.0.0.1, ::1 and the machine addresses. Without the address
    the client connects through, the browser refuses the pair even when trusting it
    (ERR_CERT_COMMON_NAME_INVALID). A name that is an address goes in as IPAddress.
    """
    vistos = set()
    nomes = []

    def soma(valor):
        valor = str(valor or "").strip()
        if not valor or valor.lower() in vistos:
            return
        vistos.add(valor.lower())
        try:
            nomes.append(x509.IPAddress(ipaddress.ip_address(valor)))
        except ValueError:
            nomes.append(x509.DNSName(valor))

    soma(common_name)
    curto = socket.gethostname()
    soma(curto)
    soma(nome_da_maquina())
    soma("localhost")
    for extra in extras or ():
        soma(extra)
    soma("127.0.0.1")
    soma("::1")
    for ip in (ips_locais() if ips is None else ips):
        soma(ip)
    return nomes


def ensure_self_signed_cert(cert_path, key_path, common_name=None, days=VALIDADE_DIAS,
                            extras=(), ips=None):
    """Ensure a TLS certificate/key pair exists at the given paths.

    If both files already exist, nothing is done (an operator-provided cert is
    honored). If either is missing, a fresh self-signed pair is generated.

    Args:
        cert_path (str): Destination path for the PEM certificate.
        key_path (str): Destination path for the PEM private key.
        common_name (str): CN of the certificate; the host FQDN when None.
        days (int): Validity period in days (398 by default, AUD-102).
        extras (list): Additional names or addresses for the SAN.
        ips (list): Host addresses for the SAN; detected when None.

    Returns:
        bool: True if a new pair was generated, False if existing files were kept.
    """
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return False

    # Ensure the destination directory exists with restrictive permissions.
    for path in (cert_path, key_path):
        parent = os.path.dirname(path)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, mode=0o750, exist_ok=True)

    common_name = common_name or nome_da_maquina()
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    subject = issuer = x509.Name([
        # The CN accepts at most 64 characters (RFC 5280); the whole name goes in the SAN.
        x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Sys-Inspector"),
    ])

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    # [AUD-104] The end counts from the start moved back 1 minute: the total
    # life is exactly `days` days, without going past the 398 ceiling.
    inicio = now - datetime.timedelta(minutes=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(inicio)
        .not_valid_after(inicio + datetime.timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName(nomes_alternativos(common_name, extras, ips)),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        # [AUD-102] Key usage and server extended usage, as a current server
        # certificate requires.
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=True, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False,
                          encipher_only=False, decipher_only=False),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(private_key, hashes.SHA256(), default_backend())
    )

    # Write the private key first (restricted), then the certificate.
    # Key created already with 0600 (SEC-004B), with no window readable through the umask.
    from src.core.crypto import grava_privado
    grava_privado(key_path, private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    os.chmod(cert_path, 0o644)

    return True


def regerar_certificado(cert_path, key_path, extras=(), ips=None):
    """
    Generates a new pair (--regen-tls-cert). The previous pair is not deleted: both
    files get the suffix .ate-<AAAAMMDD-HHMMSS>, to go back if needed.
    Returns (list of kept files, SAN names, SHA-256 fingerprint).
    """
    marca = time.strftime("%Y%m%d-%H%M%S")
    guardados = []
    movidos = []                       # (original, kept) to undo
    try:
        for caminho in (cert_path, key_path):
            if os.path.exists(caminho):
                # [AUD-104] Two regenerations in the same second do not overwrite the
                # previous copy: the suffix gets a sequence number.
                destino = "%s.ate-%s" % (caminho, marca)
                n = 1
                while os.path.exists(destino):
                    destino = "%s.ate-%s-%d" % (caminho, marca, n)
                    n += 1
                os.rename(caminho, destino)
                movidos.append((caminho, destino))
                guardados.append(destino)
        ensure_self_signed_cert(cert_path, key_path, extras=extras, ips=ips)
    except Exception:
        # [AUD-104] Generation failed: removes what was left half done and puts
        # the previous pair back in place, so the server is not left without TLS.
        for original, guardado in movidos:
            if os.path.exists(original):
                os.remove(original)
            os.rename(guardado, original)
        raise
    with open(cert_path, "rb") as arq:
        cert = x509.load_pem_x509_certificate(arq.read(), default_backend())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    nomes = [str(v) for v in san.get_values_for_type(x509.DNSName)] + \
            [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    impressao = cert.fingerprint(hashes.SHA256()).hex()
    return guardados, nomes, impressao
