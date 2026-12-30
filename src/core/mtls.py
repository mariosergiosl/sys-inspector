# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/mtls.py
# DESCRIPTION: Per-agent identity with a client certificate (F-035) and
#              certificate renewal before it expires (F-036).
#
#              The server keeps an agent CA (its own pair, key 0600).
#              The agent generates its own key (it never leaves the host), sends a
#              certificate signing request (CSR) with the registration token and receives the
#              certificate: CN and SAN URI urn:sys-inspector:agent:<uuid>, client
#              use only, 90 days by default. The agents API sits on its own
#              port (server.agent_port), separate from the panel: requiring a
#              client certificate on the panel port would break the browser
#              (review of 2026-11-30, change 2).
#
#              Adapted from the audit study (estudo-seguranca-auth), with the
#              fixes of the review:
#              - point 6: after renewal, the previous certificate is only valid for the
#                configured transition window, not until it expires;
#              - point 7: the use of the registration token is counted in a single
#                conditional database statement: simultaneous requests do not go past
#                the limit.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import hashlib
import os
import re
import secrets
import ssl
import time
from contextlib import closing

from src.core import sqldb
from src.core.tls import tls_minimo_12

PREFIXO_URI = "urn:sys-inspector:agent:"
UUID_SEGURO = re.compile(r"^[A-Za-z0-9\-]{1,64}\Z")
MODOS = ("token", "hibrido", "mtls")
ATIVO, TROCADO, REVOGADO = "ativo", "trocado", "revogado"


class ErroMtls(RuntimeError):
    """CA, signing request, certificate or registration refused."""


def _gravar_privado(caminho, dados):
    pasta = os.path.dirname(os.path.abspath(caminho))
    os.makedirs(pasta, exist_ok=True)
    tmp = "%s.tmp-%s" % (caminho, secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as arq:
        arq.write(dados)
        arq.flush()
        os.fsync(arq.fileno())
    os.rename(tmp, caminho)


def _gravar_publico(caminho, dados):
    _gravar_privado(caminho, dados)
    os.chmod(caminho, 0o644)


def _agora_utc():
    return datetime.datetime.utcnow()


def garantir_ca(cert, chave, nome="Sys-Inspector Agent CA", dias=1825):
    """
    Creates the agent CA when neither file exists. Returns True when it created it.

    With only one of them it raises: another CA over the one that is left would make
    every certificate already issued worthless.
    """
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    tem_cert, tem_chave = os.path.exists(cert), os.path.exists(chave)
    if tem_cert and tem_chave:
        return False
    if tem_cert or tem_chave:
        raise ErroMtls("CA dos agentes incompleta: falta %s, e existe %s. Restaure o arquivo que falta "
                       "da copia de seguranca. So se nenhum agente foi registrado com esta CA, mova o "
                       "que existe para outra pasta: o servidor cria uma CA nova."
                       % ((chave, cert) if tem_cert else (cert, chave)))
    privada = rsa.generate_private_key(65537, 2048, default_backend())
    sujeito = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(nome)[:64]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Sys-Inspector")])
    inicio = _agora_utc() - datetime.timedelta(minutes=1)
    certificado = (
        x509.CertificateBuilder().subject_name(sujeito).issuer_name(sujeito)
        .public_key(privada.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(inicio).not_valid_after(inicio + datetime.timedelta(days=int(dias)))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(privada.public_key()),
                       critical=False)
        .sign(privada, hashes.SHA256(), default_backend()))
    _gravar_privado(chave, privada.private_bytes(serialization.Encoding.PEM,
                                                 serialization.PrivateFormat.TraditionalOpenSSL,
                                                 serialization.NoEncryption()))
    _gravar_publico(cert, certificado.public_bytes(serialization.Encoding.PEM))
    return True


def terminar_troca_do_par(cert, chave):
    """
    Finishes a replacement of the client pair that a stop left in the middle.

    cert.novo is written last, so while it exists the new pair is whole: what is
    still to be renamed is renamed. Returns whether there was one.
    """
    if not os.path.exists(cert + ".novo"):
        return False
    if os.path.exists(chave + ".novo"):
        os.rename(chave + ".novo", chave)
    os.rename(cert + ".novo", cert)
    return True


def trocar_par(cert, chave, cert_pem, chave_pem):
    """Replaces the client key and certificate together; a certificate of another key is refused."""
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    publica = [k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
               for k in (x509.load_pem_x509_certificate(cert_pem, default_backend()).public_key(),
                         serialization.load_pem_private_key(chave_pem, None, default_backend()).public_key())]
    if publica[0] != publica[1]:
        raise ErroMtls("o certificado recebido nao e da chave deste pedido")
    _gravar_privado(chave + ".novo", chave_pem)
    _gravar_publico(cert + ".novo", cert_pem)
    terminar_troca_do_par(cert, chave)


def gerar_pedido(agent_uuid):
    """New (csr_pem, key_pem) for the agent; the key stays on the host."""
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    uid = str(agent_uuid or "").strip()
    if not UUID_SEGURO.match(uid):
        raise ErroMtls("uuid de agente invalido")
    privada = rsa.generate_private_key(65537, 2048, default_backend())
    pedido = (x509.CertificateSigningRequestBuilder()
              .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, uid)]))
              .add_extension(x509.SubjectAlternativeName(
                  [x509.UniformResourceIdentifier(PREFIXO_URI + uid)]), critical=False)
              .sign(privada, hashes.SHA256(), default_backend()))
    return (pedido.public_bytes(serialization.Encoding.PEM),
            privada.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))


def assinar_pedido(csr_pem, ca_cert_pem, ca_chave_pem, agent_uuid, dias=90):
    """
    Signs the agent CSR (client use only). Refuses a CSR with an invalid
    signature or with a CN different from the expected uuid. Returns (cert_pem, meta).
    """
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    uid = str(agent_uuid or "").strip()
    if not UUID_SEGURO.match(uid):
        raise ErroMtls("uuid de agente invalido")
    try:
        pedido = x509.load_pem_x509_csr(csr_pem if isinstance(csr_pem, bytes)
                                        else str(csr_pem).encode("ascii"), default_backend())
    except Exception:
        raise ErroMtls("CSR ilegivel")
    if not pedido.is_signature_valid:
        raise ErroMtls("assinatura do CSR invalida")
    # [AUD-149] Weak key refused: RSA below 2048 bits, a curve smaller
    # than P-256, or another type.
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    chave_pub = pedido.public_key()
    if isinstance(chave_pub, rsa.RSAPublicKey):
        if chave_pub.key_size < 2048:
            raise ErroMtls("chave RSA do CSR menor que 2048 bits")
    elif isinstance(chave_pub, ec.EllipticCurvePublicKey):
        if chave_pub.curve.key_size < 256:
            raise ErroMtls("curva da chave do CSR menor que P-256")
    else:
        raise ErroMtls("tipo de chave do CSR nao aceito")
    cns = pedido.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cns or str(cns[0].value) != uid:
        raise ErroMtls("CN do CSR diferente do uuid do agente")
    ca = x509.load_pem_x509_certificate(ca_cert_pem, default_backend())
    chave_ca = serialization.load_pem_private_key(ca_chave_pem, None, default_backend())
    inicio = _agora_utc() - datetime.timedelta(minutes=1)
    fim = inicio + datetime.timedelta(days=int(dias))
    serial = x509.random_serial_number()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, uid)]))
        .issuer_name(ca.subject).public_key(pedido.public_key()).serial_number(serial)
        .not_valid_before(inicio).not_valid_after(fim)
        .add_extension(x509.SubjectAlternativeName(
            [x509.UniformResourceIdentifier(PREFIXO_URI + uid)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=True, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(chave_ca, hashes.SHA256(), default_backend()))
    epoca = datetime.datetime(1970, 1, 1)
    meta = {"agent_uuid": uid, "serial": format(serial, "x"),
            "impressao": cert.fingerprint(hashes.SHA256()).hex(),
            "de": (inicio - epoca).total_seconds(), "ate": (fim - epoca).total_seconds()}
    return cert.public_bytes(serialization.Encoding.PEM), meta


def identidade(der):
    """uuid, serial and fingerprint of the DER certificate presented by the agent."""
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    cert = x509.load_der_x509_certificate(der, default_backend())
    uid = ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
            if str(uri).startswith(PREFIXO_URI):
                uid = str(uri)[len(PREFIXO_URI):]
                break
    except x509.ExtensionNotFound:
        pass
    if not UUID_SEGURO.match(uid):
        raise ErroMtls("certificado sem uuid de agente")
    return {"agent_uuid": uid, "serial": format(cert.serial_number, "x"),
            "impressao": cert.fingerprint(hashes.SHA256()).hex()}


def dias_restantes(cert_pem, agora=None):
    """Days until the certificate expires (negative: expired)."""
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    cert = x509.load_pem_x509_certificate(cert_pem, default_backend())
    agora = _agora_utc() if agora is None else agora
    return (cert.not_valid_after - agora).total_seconds() / 86400.0


def contexto_da_porta_dos_agentes(cert, chave, ca_dos_agentes):
    """
    TLS 1.2+ of the agents port. Optional client certificate in the
    handshake (registration arrives without a certificate); the requirement is per route.
    """
    ctx = tls_minimo_12(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    ctx.load_cert_chain(certfile=cert, keyfile=chave)
    ctx.load_verify_locations(cafile=ca_dos_agentes)
    ctx.verify_mode = ssl.CERT_OPTIONAL
    return ctx


class Certificados(object):
    """Issued certificates and registration tokens, in the server database."""

    def __init__(self, destino, transicao_horas=24):
        self.destino = destino
        self.transicao = max(0, int(transicao_horas)) * 3600
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS agent_certificates (
                    id {ID_AUTO},
                    agent_uuid TEXT NOT NULL,
                    serial TEXT NOT NULL UNIQUE,
                    impressao TEXT NOT NULL UNIQUE,
                    de REAL NOT NULL,
                    ate REAL NOT NULL,
                    situacao TEXT NOT NULL,
                    emitido REAL NOT NULL,
                    trocado_em REAL,
                    revogado_em REAL,
                    revogado_por TEXT NOT NULL DEFAULT '',
                    motivo TEXT NOT NULL DEFAULT ''
                )
            """))
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
                    id {ID_AUTO},
                    hash TEXT NOT NULL UNIQUE,
                    rotulo TEXT NOT NULL DEFAULT '',
                    so_uuid TEXT NOT NULL DEFAULT '',
                    usos_max INTEGER NOT NULL DEFAULT 1,
                    usos INTEGER NOT NULL DEFAULT 0,
                    criado_por TEXT NOT NULL,
                    criado REAL NOT NULL,
                    vence REAL NOT NULL,
                    revogado INTEGER NOT NULL DEFAULT 0
                )
            """))
            conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_certificates_uuid "
                         "ON agent_certificates (agent_uuid)")
            conn.commit()

    def _conn(self):
        return sqldb.conectar(self.destino)

    def criar_token(self, criado_por, rotulo="", so_uuid="", usos_max=1, validade_min=60):
        """Registration token (returned once; the database keeps the hash)."""
        if so_uuid and not UUID_SEGURO.match(so_uuid):
            raise ErroMtls("uuid invalido")
        bruto = "si_enroll_" + secrets.token_hex(24)
        agora = time.time()
        with closing(self._conn()) as conn:
            sqldb.inserir(conn, "INSERT INTO agent_enrollment_tokens (hash, rotulo, so_uuid, "
                          "usos_max, criado_por, criado, vence) VALUES (?, ?, ?, ?, ?, ?, ?)",
                          (hashlib.sha256(bruto.encode("ascii")).hexdigest(),
                           str(rotulo)[:80], so_uuid, max(1, int(usos_max)),
                           str(criado_por)[:64], agora, agora + 60 * max(1, int(validade_min))))
            conn.commit()
        return bruto

    def consumir_token(self, bruto, agent_uuid, agora=None, exigir_vinculo=False):
        """
        [F-450, point 7] Counts a use in a single statement: the condition (not expired,
        not revoked, below the limit, allowed uuid) and the increment go together.

        [REV-003] exigir_vinculo: only a token bound to this uuid is accepted (the
        agent already has an active certificate). An unbound token is not spent.
        """
        if not bruto or not str(bruto).startswith("si_enroll_"):
            return False
        agora = time.time() if agora is None else agora
        condicao_uuid = "so_uuid = ?" if exigir_vinculo else "(so_uuid = '' OR so_uuid = ?)"
        with closing(self._conn()) as conn:
            cur = conn.execute(
                "UPDATE agent_enrollment_tokens SET usos = usos + 1 WHERE hash = ? AND "
                "revogado = 0 AND vence > ? AND usos < usos_max AND " + condicao_uuid,
                (hashlib.sha256(str(bruto).encode("utf-8")).hexdigest(), agora, str(agent_uuid)))
            conn.commit()
            return (cur.rowcount or 0) == 1

    def revogar_token(self, ident):
        """[AUD-149] Revokes a registration token by id. Returns whether there was anything to revoke."""
        with closing(self._conn()) as conn:
            cur = conn.execute("UPDATE agent_enrollment_tokens SET revogado = 1 WHERE id = ? AND "
                               "revogado = 0", (int(ident),))
            conn.commit()
            return (cur.rowcount or 0) > 0

    def situacao(self, serial):
        """Certificate state by serial (active, renewed, revoked) or None."""
        with closing(self._conn()) as conn:
            linha = conn.execute("SELECT situacao FROM agent_certificates WHERE serial = ?",
                                 (str(serial),)).fetchone()
        return linha[0] if linha else None

    def tokens(self):
        """Registration tokens, without the value."""
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT id, rotulo, so_uuid, usos_max, usos, criado_por, "
                                  "criado, vence, revogado FROM agent_enrollment_tokens "
                                  "ORDER BY id DESC").fetchall()
        nomes = ("id", "rotulo", "so_uuid", "usos_max", "usos", "criado_por", "criado", "vence",
                 "revogado")
        return [dict(zip(nomes, l)) for l in linhas]

    def registrar(self, meta):
        """
        Stores the issued certificate. The previous ones of the agent stay active until
        this one is used (see autorizar): the answer that carries it may be lost, and
        until 2026-12-29 the agent was then left with a certificate already replaced.
        """
        agora = time.time()
        with closing(self._conn()) as conn:
            sqldb.inserir(conn, "INSERT INTO agent_certificates (agent_uuid, serial, impressao, "
                          "de, ate, situacao, emitido) VALUES (?, ?, ?, ?, ?, ?, ?)",
                          (meta["agent_uuid"], meta["serial"], meta["impressao"],
                           float(meta["de"]), float(meta["ate"]), ATIVO, agora))
            conn.commit()

    def emitidos_desde(self, agent_uuid, desde):
        """How many certificates of the agent were issued since that instant."""
        with closing(self._conn()) as conn:
            return conn.execute("SELECT COUNT(*) FROM agent_certificates WHERE agent_uuid = ? AND emitido >= ?",
                                (str(agent_uuid), float(desde))).fetchone()[0]

    def encerrar_pendentes(self, serial, emitidos_antes):
        """
        [F-683] The agent asked again with the certificate `serial`: the newer ones it never used,
        issued before that instant, were lost on the way. They go to replaced, and stop being
        accepted after the transition window. Returns how many.
        """
        agora = time.time()
        with closing(self._conn()) as conn:
            cur = conn.execute("UPDATE agent_certificates SET situacao = ?, trocado_em = ? WHERE situacao = ? AND "
                               "emitido < ? AND agent_uuid = (SELECT c.agent_uuid FROM agent_certificates c WHERE "
                               "c.serial = ?) AND id > (SELECT c.id FROM agent_certificates c WHERE c.serial = ?)",
                               (TROCADO, agora, ATIVO, float(emitidos_antes), str(serial), str(serial)))
            conn.commit()
            return max(0, cur.rowcount or 0)

    def revogar(self, serial, quem, motivo="comprometido"):
        """
        Revokes at once the certificate and every other one of the same agent that is
        still inside its validity: the one replaced in the last hours is accepted too,
        and whoever took the host has both. Returns how many were revoked.
        """
        agora = time.time()
        with closing(self._conn()) as conn:
            cur = conn.execute("UPDATE agent_certificates SET situacao = ?, revogado_em = ?, "
                               "revogado_por = ?, motivo = ? WHERE situacao <> ? AND (serial = ? OR "
                               "(ate > ? AND agent_uuid = (SELECT c.agent_uuid FROM agent_certificates c "
                               "WHERE c.serial = ?)))",
                               (REVOGADO, agora, str(quem)[:64], str(motivo)[:120], REVOGADO,
                                str(serial), agora, str(serial)))
            conn.commit()
            return max(0, cur.rowcount or 0)

    def tem_ativo(self, agent_uuid):
        """[REV-003] Whether the agent already has an active certificate."""
        with closing(self._conn()) as conn:
            linha = conn.execute("SELECT 1 FROM agent_certificates WHERE agent_uuid = ? AND "
                                 "situacao = ? LIMIT 1", (str(agent_uuid), ATIVO)).fetchone()
        return linha is not None

    def tem_valido(self, agent_uuid, agora=None):
        """
        Whether the server would accept a certificate of this agent now: not revoked, within
        validity and, when replaced, within the transition window.
        """
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            linha = conn.execute("SELECT 1 FROM agent_certificates WHERE agent_uuid = ? AND ate > ? AND "
                                 "(situacao = ? OR (situacao = ? AND trocado_em >= ?)) LIMIT 1",
                                 (str(agent_uuid), agora, ATIVO, TROCADO, agora - self.transicao)).fetchone()
        return linha is not None

    def do_agente(self, agent_uuid=None):
        """Certificates (all or of one agent), newest first."""
        nomes = ("id", "agent_uuid", "serial", "impressao", "de", "ate", "situacao", "emitido",
                 "trocado_em", "revogado_em", "revogado_por", "motivo")
        sql = "SELECT %s FROM agent_certificates" % ", ".join(nomes)
        params = ()
        if agent_uuid:
            sql += " WHERE agent_uuid = ?"
            params = (str(agent_uuid),)
        with closing(self._conn()) as conn:
            linhas = conn.execute(sql + " ORDER BY id DESC", params).fetchall()
        return [dict(zip(nomes, l)) for l in linhas]

    def autorizar(self, ident, uuid_do_corpo=None, agora=None):
        """
        (True, "ok") when the presented certificate is known, of the same
        agent as the body, not revoked, within validity and, if renewed, within
        the transition window (point 6). Otherwise (False, reason).

        The first use of a certificate marks the older ones of the agent as replaced:
        only then is it known that the agent has the new one.
        """
        if uuid_do_corpo is not None and ident.get("agent_uuid") != str(uuid_do_corpo):
            return False, "uuid do certificado diferente do corpo"
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            linha = conn.execute("SELECT agent_uuid, situacao, ate, trocado_em, id, (SELECT COUNT(*) "
                                 "FROM agent_certificates v WHERE v.agent_uuid = c.agent_uuid AND "
                                 "v.situacao = ? AND v.id < c.id) FROM agent_certificates c "
                                 "WHERE serial = ? AND impressao = ?",
                                 (ATIVO, ident.get("serial"), ident.get("impressao"))).fetchone()
        if not linha:
            return False, "certificado desconhecido"
        if linha[0] != ident.get("agent_uuid"):
            return False, "certificado de outro agente"
        if linha[1] == REVOGADO:
            return False, "certificado revogado"
        if agora >= float(linha[2]):
            return False, "certificado vencido"
        if linha[1] == TROCADO and agora > float(linha[3] or 0) + self.transicao:
            return False, "certificado trocado fora da janela de transicao"
        if linha[1] == ATIVO and linha[5]:
            with closing(self._conn()) as conn:
                conn.execute("UPDATE agent_certificates SET situacao = ?, trocado_em = ? WHERE "
                             "agent_uuid = ? AND situacao = ? AND id < ?",
                             (TROCADO, agora, linha[0], ATIVO, linha[4]))
                conn.commit()
        return True, "ok"
