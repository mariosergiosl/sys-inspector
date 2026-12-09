# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/chaves_agentes.py
# DESCRIPTION: Chave publica de assinatura de cada agente, guardada no servidor
#              para conferir a assinatura rsa-pss-sha256 do registro de
#              custodia de cada captura.
#
#              Cadastro: explicito (main.py --register-agent-key) ou, na
#              primeira captura de um agente sem chave cadastrada, a chave que
#              ele envia (confianca no primeiro uso, registrada como "tofu").
#              Chave diferente da cadastrada NUNCA substitui a anterior: fica
#              como pendente, a captura sai como "key_mismatch", e so o
#              administrador aprova a troca (--approve-agent-key).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import time
from contextlib import closing

from src.core import sqldb

ORIGEM_TOFU = "tofu"
ORIGEM_CADASTRO = "cadastro"
ORIGEM_APROVADA = "troca aprovada"
TETO_PEM = 16 * 1024
TAMANHO_MINIMO = 2048


class ErroDeChave(Exception):
    """Chave publica recusada (ilegivel, divergente sem aprovacao)."""


def impressao_do_pem(pem):
    """
    'sha256:<hex>' do SubjectPublicKeyInfo, o mesmo calculo de
    crypto.agent_key_fingerprint, para comparar com o que o agente grava no
    registro. Levanta ErroDeChave se o PEM nao for chave publica RSA.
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
    # [AUD-203] RSA abaixo de 2048 bits nao sustenta a assinatura.
    if chave.key_size < TAMANHO_MINIMO:
        raise ErroDeChave("chave RSA de %d bits; o minimo e %d" % (chave.key_size, TAMANHO_MINIMO))
    der = chave.public_bytes(encoding=serialization.Encoding.DER,
                             format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256:" + hashlib.sha256(der).hexdigest()


class ChavesDosAgentes(object):
    """Tabela agent_signing_keys: uma linha por agente, com a troca pendente."""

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
        """Todas as chaves, em ordem de agente."""
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT agent_uuid, impressao, origem, registrada_em, "
                                  "pendente_impressao FROM agent_signing_keys").fetchall()
        return sorted(({"agent_uuid": r[0], "impressao": r[1], "origem": r[2],
                        "registrada_em": r[3], "pendente_impressao": r[4]} for r in linhas),
                      key=lambda d: d["agent_uuid"])

    def cadastrar(self, agent_uuid, pem, por, substituir=False):
        """
        Cadastro explicito pelo administrador. Com chave diferente ja
        cadastrada, recusa, salvo substituir=True (rotacao decidida por ele).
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
        Chave enviada pelo agente junto da captura. Sem chave cadastrada,
        registra (tofu). Com chave igual, nada muda. Com chave diferente, a
        cadastrada fica e a nova vai para pendente. Devolve "registrada",
        "igual", "pendente" ou "recusada".

        PARAMETER registro: o registro de custodia da captura. [AUD-202] A
            chave so e aceita (cadastrada ou posta como pendente) quando a
            impressao do registro e a dela e a assinatura do registro confere
            com ela (prova de posse da chave privada).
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
        atual = self.chave(agent_uuid)
        if not atual:
            try:
                self._gravar(agent_uuid, pem, impressao, ORIGEM_TOFU, "", existe=False)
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
        """O administrador aceita a chave pendente como a nova chave do agente."""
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
