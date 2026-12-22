# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/chaves_agentes.py
# DESCRIPTION: Public signing key of each agent, kept on the server
#              to check the rsa-pss-sha256 signature of the custody
#              record of each capture.
#
#              Enrollment: explicit (main.py --register-agent-key), by
#              init-agent, before the first capture ("provisionamento"), or, on
#              the first capture of an agent with no enrolled key, the key it
#              sends (trust on first use, recorded as "tofu").
#              A key different from the enrolled one NEVER replaces the previous one: it stays
#              pending, the capture comes out as "key_mismatch", and only the
#              administrator approves the change (--approve-agent-key).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import time
from contextlib import closing

from src.core import sqldb

ORIGEM_TOFU = "tofu"
ORIGEM_CADASTRO = "cadastro"
ORIGEM_PROVISIONAMENTO = "provisionamento"
ORIGEM_APROVADA = "troca aprovada"
TETO_PEM = 16 * 1024
TAMANHO_MINIMO = 2048


class ErroDeChave(Exception):
    """Public key refused (unreadable, divergent without approval)."""


def impressao_do_pem(pem):
    """
    'sha256:<hex>' of the SubjectPublicKeyInfo, the same computation as
    crypto.agent_key_fingerprint, to compare with what the agent writes in the
    record. Raises ErroDeChave if the PEM is not an RSA public key.
    """
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    if isinstance(pem, str):
        pem = pem.encode("ascii", "replace")
    if not pem or len(pem) > TETO_PEM:
        raise ErroDeChave("chave publica ausente ou grande demais")
    try:
        chave = serialization.load_pem_public_key(pem, backend=default_backend())
    except Exception as exc:
        raise ErroDeChave("chave publica ilegivel: %s" % exc)
    if not isinstance(chave, rsa.RSAPublicKey):
        raise ErroDeChave("a assinatura do agente usa RSA; a chave enviada e de outro tipo")
    # [AUD-203] RSA below 2048 bits does not support the signature.
    if chave.key_size < TAMANHO_MINIMO:
        raise ErroDeChave("chave RSA de %d bits; o minimo e %d" % (chave.key_size, TAMANHO_MINIMO))
    der = chave.public_bytes(encoding=serialization.Encoding.DER,
                             format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256:" + hashlib.sha256(der).hexdigest()


def pedido_de_cadastro(agent_uuid, impressao):
    """Bytes the agent signs when enrolling its key: proof that it has the private one."""
    return ("sys-inspector agent key\n%s\n%s" % (agent_uuid, impressao)).encode("utf-8")


class ChavesDosAgentes(object):
    """agent_signing_keys table: one row per agent, with the pending change."""

    def __init__(self, destino):
        self.destino = destino
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS agent_signing_keys (
                    agent_uuid TEXT PRIMARY KEY,
                    public_key_pem TEXT NOT NULL,
                    impressao TEXT NOT NULL,
                    origem TEXT NOT NULL,
                    registrada_em REAL NOT NULL,
                    registrada_por TEXT NOT NULL DEFAULT '',
                    pendente_pem TEXT NOT NULL DEFAULT '',
                    pendente_impressao TEXT NOT NULL DEFAULT '',
                    pendente_desde REAL
                )
            """))
            conn.commit()

    def _conn(self):
        return sqldb.conectar(self.destino)

    def chave(self, agent_uuid):
        """{pem, impressao, origem, registrada_em, pendente_impressao} ou None."""
        with closing(self._conn()) as conn:
            r = conn.execute("SELECT public_key_pem, impressao, origem, registrada_em, "
                             "registrada_por, pendente_impressao, pendente_desde "
                             "FROM agent_signing_keys WHERE agent_uuid = ?",
                             (str(agent_uuid),)).fetchone()
        if not r:
            return None
        return {"pem": r[0], "impressao": r[1], "origem": r[2], "registrada_em": r[3],
                "registrada_por": r[4], "pendente_impressao": r[5], "pendente_desde": r[6]}

    def listar(self):
        """All keys, in agent order."""
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT agent_uuid, impressao, origem, registrada_em, "
                                  "pendente_impressao FROM agent_signing_keys").fetchall()
        return sorted(({"agent_uuid": r[0], "impressao": r[1], "origem": r[2],
                        "registrada_em": r[3], "pendente_impressao": r[4]} for r in linhas),
                      key=lambda d: d["agent_uuid"])

    def cadastrar(self, agent_uuid, pem, por, substituir=False):
        """
        Explicit enrollment by the administrator. With a different key already
        enrolled, refuses, unless substituir=True (rotation decided by the administrator).
        """
        impressao = impressao_do_pem(pem)
        atual = self.chave(agent_uuid)
        if atual and atual["impressao"] != impressao and not substituir:
            raise ErroDeChave("o agente ja tem outra chave cadastrada (%s); use a troca "
                              "aprovada para substituir" % atual["impressao"])
        self._gravar(agent_uuid, pem, impressao, ORIGEM_CADASTRO if not atual
                     else ORIGEM_APROVADA, por, existe=bool(atual))
        return impressao

    def primeiro_uso(self, agent_uuid, pem, registro):
        """
        Key sent by the agent with the capture. With no enrolled key,
        records it (tofu). With the same key, nothing changes. With a different key, the
        enrolled one stays and the new one goes to pending. Returns "registrada",
        "igual", "pendente" or "recusada".

        PARAMETER registro: the custody record of the capture. [AUD-202] The
            key is only accepted (enrolled or set as pending) when the
            fingerprint in the record is its own and the record signature checks
            with it (proof of possession of the private key).
        """
        if not pem:
            return "recusada"
        try:
            impressao = impressao_do_pem(pem)
        except ErroDeChave:
            return "recusada"
        registro = registro or {}
        if not registro.get("agent_key_fingerprint") or \
                impressao != registro.get("agent_key_fingerprint"):
            return "recusada"
        from src.core.custody import conferir_assinatura, SIG_VERIFICADA
        texto = pem if isinstance(pem, str) else pem.decode("ascii", "replace")
        posse = conferir_assinatura(registro, {"pem": texto, "impressao": impressao})
        if posse.get("signature_status") != SIG_VERIFICADA:
            return "recusada"
        return self._receber(agent_uuid, pem, impressao, ORIGEM_TOFU)

    def do_provisionamento(self, agent_uuid, pem, assinatura):
        """
        [F-488] Key sent by init-agent, before any capture. Same rules as the
        first use: never replaces an enrolled key, and only with proof of
        possession of the private one. Same return values.
        """
        import base64
        from src.core.crypto import verify_bytes
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import serialization
        try:
            impressao = impressao_do_pem(pem)
            publica = serialization.load_pem_public_key(pem.encode("ascii"),
                                                        backend=default_backend())
            provada = verify_bytes(pedido_de_cadastro(agent_uuid, impressao),
                                   base64.b64decode(assinatura or ""), publica)
        except (ErroDeChave, ValueError, TypeError, AttributeError):
            return "recusada"
        if not provada:
            return "recusada"
        return self._receber(agent_uuid, pem, impressao, ORIGEM_PROVISIONAMENTO)

    def _receber(self, agent_uuid, pem, impressao, origem):
        """Enrolls, keeps or sets as pending a key whose possession is proven."""
        atual = self.chave(agent_uuid)
        if not atual:
            try:
                self._gravar(agent_uuid, pem, impressao, origem, "", existe=False)
                return "registrada"
            except sqldb.ErroDeIntegridade:
                atual = self.chave(agent_uuid)
                if not atual:
                    return "recusada"
        if atual["impressao"] == impressao:
            return "igual"
        if atual["pendente_impressao"] != impressao:
            with closing(self._conn()) as conn:
                conn.execute("UPDATE agent_signing_keys SET pendente_pem = ?, "
                             "pendente_impressao = ?, pendente_desde = ? WHERE agent_uuid = ?",
                             (pem if isinstance(pem, str) else pem.decode("ascii"),
                              impressao, time.time(), str(agent_uuid)))
                conn.commit()
        return "pendente"

    def aprovar_pendente(self, agent_uuid, por):
        """The administrator accepts the pending key as the new agent key."""
        with closing(self._conn()) as conn:
            r = conn.execute("SELECT pendente_pem FROM agent_signing_keys WHERE agent_uuid = ?",
                             (str(agent_uuid),)).fetchone()
        if not r or not r[0]:
            raise ErroDeChave("o agente nao tem troca de chave pendente")
        return self.cadastrar(agent_uuid, r[0], por, substituir=True)

    def _gravar(self, agent_uuid, pem, impressao, origem, por, existe):
        texto = pem if isinstance(pem, str) else pem.decode("ascii")
        with closing(self._conn()) as conn:
            if existe:
                conn.execute("UPDATE agent_signing_keys SET public_key_pem = ?, impressao = ?, "
                             "origem = ?, registrada_em = ?, registrada_por = ?, "
                             "pendente_pem = '', pendente_impressao = '', pendente_desde = NULL "
                             "WHERE agent_uuid = ?",
                             (texto, impressao, origem, time.time(), str(por)[:64],
                              str(agent_uuid)))
            else:
                conn.execute("INSERT INTO agent_signing_keys (agent_uuid, public_key_pem, "
                             "impressao, origem, registrada_em, registrada_por) "
                             "VALUES (?, ?, ?, ?, ?, ?)",
                             (str(agent_uuid), texto, impressao, origem, time.time(),
                              str(por)[:64]))
            conn.commit()
