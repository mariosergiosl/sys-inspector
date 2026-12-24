# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/chaves_agentes.py
# DESCRIPTION: Public signing key of each agent, kept on the server
#              to check the signature of the custody record of each capture:
#              rsa-pss-sha256 (key in a file) or ecdsa-p256-sha256 (key in the
#              TPM 2.0 of the host).
#
#              Enrollment: explicit (main.py --register-agent-key), by
#              init-agent, before the first capture ("provisionamento"), or, on
#              the first capture of an agent with no enrolled key, the key it
#              sends (trust on first use, recorded as "tofu").
#              A key different from the enrolled one NEVER replaces the previous one: it stays
#              pending, the capture comes out as "key_mismatch", and only the
#              administrator approves the change (custody screen or --approve-agent-key).
#              Exception: a change signed by the enrolled key is accepted, as long
#              as that key was kept in a file. From a key in the TPM it stays
#              pending even when signed: whoever is root on the host can ask
#              the TPM to sign a change to a key that can be copied.
#              The replaced key is kept, so the captures made before the change
#              continue to be checked. It never becomes the enrolled one again.
#              [F-506] The administrator may also refuse the pending key: it is kept
#              as refused, with who and when, never waits again, and the captures
#              signed by it stay marked as signed with a key other than the enrolled one.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import time
from contextlib import closing

from src.core import sqldb

ORIGEM_TOFU = "tofu"
ORIGEM_CADASTRO = "cadastro"
ORIGEM_PROVISIONAMENTO = "provisionamento"
ORIGEM_APROVADA = "troca aprovada"
ORIGEM_ASSINADA = "troca assinada pela chave anterior"
# [C-190] Text of where the private key is kept. "" is an agent that does not say.
TEXTO_DA_GUARDA = {"file": "arquivo no host", "tpm": "TPM 2.0 do host", "": "nao informado"}
# [F-532] How the key was registered, in words: "tofu" is the stored value.
TEXTO_DA_ORIGEM = {"tofu": "confianca no primeiro contato"}
TETO_PEM = 16 * 1024
TAMANHO_MINIMO = 2048


def _guarda_valida(guarda):
    return guarda if guarda in ("file", "tpm") else ""


def _troca_direta(atual):
    """
    Whether a change signed by the enrolled key is accepted without the administrator:
    only from a key in a file. [AUD-285] The agent keeps in a file only RSA keys, so any
    other one waits, also when nobody said where it is (--register-agent-key).
    """
    from src.core.crypto import ALG_RSA, algoritmo_da_chave, carregar_publica
    if atual["guarda"] == "tpm":
        return False
    return algoritmo_da_chave(carregar_publica(atual["pem"])) == ALG_RSA


class ErroDeChave(Exception):
    """Public key refused (unreadable, divergent without approval)."""


def impressao_do_pem(pem):
    """
    'sha256:<hex>' of the SubjectPublicKeyInfo, the same computation as
    crypto.agent_key_fingerprint, to compare with what the agent writes in the
    record. Raises ErroDeChave if the PEM is not an RSA or P-256 public key.
    """
    from src.core.crypto import (ALG_RSA, algoritmo_da_chave, carregar_publica,
                                 impressao_da_publica)
    if isinstance(pem, str):
        pem = pem.encode("ascii", "replace")
    if not pem or len(pem) > TETO_PEM:
        raise ErroDeChave("chave publica ausente ou grande demais")
    try:
        chave = carregar_publica(pem)
    except Exception as exc:
        raise ErroDeChave("chave publica ilegivel: %s" % exc)
    algoritmo = algoritmo_da_chave(chave)
    if not algoritmo:
        raise ErroDeChave("a assinatura do agente usa RSA ou P-256; a chave enviada e de outro "
                          "tipo")
    # [AUD-203] RSA below 2048 bits does not support the signature.
    if algoritmo == ALG_RSA and chave.key_size < TAMANHO_MINIMO:
        raise ErroDeChave("chave RSA de %d bits; o minimo e %d" % (chave.key_size, TAMANHO_MINIMO))
    return impressao_da_publica(chave)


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
            # [C-190] Where the agent says the key is kept ("file", "tpm" or "").
            sqldb.adicionar_coluna(conn, "agent_signing_keys", "guarda",
                                   "TEXT NOT NULL DEFAULT ''")
            sqldb.adicionar_coluna(conn, "agent_signing_keys", "pendente_assinada",
                                   "INTEGER NOT NULL DEFAULT 0")
            sqldb.adicionar_coluna(conn, "agent_signing_keys", "pendente_guarda",
                                   "TEXT NOT NULL DEFAULT ''")
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS agent_signing_keys_replaced (
                    id {ID_AUTO},
                    agent_uuid TEXT NOT NULL,
                    impressao TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL,
                    origem TEXT NOT NULL,
                    guarda TEXT NOT NULL DEFAULT '',
                    registrada_em REAL NOT NULL,
                    substituida_em REAL NOT NULL,
                    substituida_por TEXT NOT NULL,
                    motivo TEXT NOT NULL,
                    troca TEXT NOT NULL DEFAULT ''
                )
            """))
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS agent_signing_keys_refused (
                    id {ID_AUTO},
                    agent_uuid TEXT NOT NULL,
                    impressao TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL,
                    guarda TEXT NOT NULL DEFAULT '',
                    recebida_em REAL,
                    recusada_em REAL NOT NULL,
                    recusada_por TEXT NOT NULL
                )
            """))
            conn.commit()

    def _conn(self):
        return sqldb.conectar(self.destino)

    def chave(self, agent_uuid):
        """
        {pem, impressao, origem, guarda, registrada_em, pendente_impressao,
        anteriores, recusadas} or None. "anteriores": the replaced keys, by fingerprint;
        "recusadas" [F-506]: the refused ones, by fingerprint.
        """
        return self._ler(" WHERE agent_uuid = ?", (str(agent_uuid),)).get(str(agent_uuid))

    def todas(self):
        """[AUD-290] chave() of every agent, by UUID, in one connection."""
        return self._ler("", ())

    def _ler(self, onde, valores):
        """The keys of the agents that match the condition, by UUID (format of chave())."""
        with closing(self._conn()) as conn:
            atuais = conn.execute("SELECT public_key_pem, impressao, origem, registrada_em, "
                                  "registrada_por, pendente_impressao, pendente_desde, guarda, "
                                  "pendente_assinada, pendente_guarda, pendente_pem, agent_uuid "
                                  "FROM agent_signing_keys" + onde, valores).fetchall()
            antigas = conn.execute(
                "SELECT impressao, public_key_pem, origem, guarda, registrada_em, "
                "substituida_em, substituida_por, motivo, agent_uuid FROM agent_signing_keys_replaced"
                + onde + " ORDER BY id", valores).fetchall() if atuais else []
            recusas = conn.execute(
                "SELECT impressao, guarda, recebida_em, recusada_em, recusada_por, agent_uuid "
                "FROM agent_signing_keys_refused" + onde + " ORDER BY id",
                valores).fetchall() if atuais else []
        saida = {}
        for r in atuais:
            saida[r[11]] = {"pem": r[0], "impressao": r[1], "origem": r[2], "registrada_em": r[3],
                            "registrada_por": r[4], "pendente_impressao": r[5], "pendente_desde": r[6],
                            "guarda": r[7], "pendente_assinada": bool(r[8]), "pendente_guarda": r[9],
                            "pendente_pem": r[10], "anteriores": {}, "recusadas": {}}
        for a in antigas:
            if a[8] in saida:
                saida[a[8]]["anteriores"][a[0]] = {
                    "impressao": a[0], "pem": a[1], "origem": a[2], "guarda": a[3], "registrada_em": a[4],
                    "substituida_em": a[5], "substituida_por": a[6], "motivo": a[7]}
        for a in recusas:
            if a[5] in saida:
                saida[a[5]]["recusadas"][a[0]] = {"impressao": a[0], "guarda": a[1], "recebida_em": a[2],
                                                  "recusada_em": a[3], "recusada_por": a[4]}
        return saida

    def listar(self):
        """All keys, in agent order."""
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT agent_uuid, impressao, origem, registrada_em, "
                                  "pendente_impressao FROM agent_signing_keys").fetchall()
        return sorted(({"agent_uuid": r[0], "impressao": r[1], "origem": r[2],
                        "registrada_em": r[3], "pendente_impressao": r[4]} for r in linhas),
                      key=lambda d: d["agent_uuid"])

    def pendentes(self):
        """[F-511] UUID of the agents with a change of key waiting for a decision."""
        with closing(self._conn()) as conn:
            return [r[0] for r in conn.execute("SELECT agent_uuid FROM agent_signing_keys "
                                               "WHERE pendente_impressao <> '' ORDER BY agent_uuid")]

    def cadastrar(self, agent_uuid, pem, por, substituir=False, guarda=""):
        """
        Explicit enrollment by the administrator. With a different key already
        enrolled, refuses, unless substituir=True (rotation decided by the administrator).
        """
        impressao = impressao_do_pem(pem)
        atual = self.chave(agent_uuid)
        if atual and impressao in atual["anteriores"]:
            raise ErroDeChave("a chave %s ja foi substituida neste agente e nao volta a valer"
                              % impressao)
        # [F-510] A refused key only comes in when the administrator insists.
        if atual and impressao in atual["recusadas"] and atual["impressao"] != impressao and not substituir:
            raise ErroDeChave("a chave %s foi recusada neste agente por %s; para cadastrar mesmo assim, "
                              "use --force" % (impressao, atual["recusadas"][impressao]["recusada_por"]))
        if atual and atual["impressao"] != impressao and not substituir:
            raise ErroDeChave("o agente ja tem outra chave cadastrada (%s); use a troca "
                              "aprovada para substituir" % atual["impressao"])
        if not self._gravar(agent_uuid, pem, impressao, ORIGEM_CADASTRO if not atual
                            else ORIGEM_APROVADA, por, atual, guarda):
            raise ErroDeChave("a chave do agente mudou durante o cadastro; confira e repita")
        return impressao

    def primeiro_uso(self, agent_uuid, pem, registro, troca=None):
        """
        Key sent by the agent with the capture. With no enrolled key,
        records it (tofu). With the same key, nothing changes. With a different key, the
        enrolled one stays and the new one goes to pending, unless the change is
        signed by the enrolled one and that one was not in a TPM. Returns "registrada",
        "igual", "trocada", "pendente" or "recusada".

        PARAMETER registro: the custody record of the capture. [AUD-202] The
            key is only accepted (enrolled or set as pending) when the
            fingerprint in the record is its own and the record signature checks
            with it (proof of possession of the private key).
        PARAMETER troca: statement of the change sent with the capture
            (identidade_agente.assinar_troca).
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
        return self._receber(agent_uuid, pem, impressao, ORIGEM_TOFU,
                             _guarda_valida(registro.get("agent_key_store")), troca)

    def do_provisionamento(self, agent_uuid, pem, assinatura, guarda=None):
        """
        [F-488] Key sent by init-agent, before any capture. Same rules as the
        first use: never replaces an enrolled key, and only with proof of
        possession of the private one. Same return values.
        """
        import base64
        from src.core.crypto import carregar_publica, verify_bytes
        try:
            impressao = impressao_do_pem(pem)
            publica = carregar_publica(pem)
            provada = verify_bytes(pedido_de_cadastro(agent_uuid, impressao),
                                   base64.b64decode(assinatura or ""), publica)
        except (ErroDeChave, ValueError, TypeError, AttributeError):
            return "recusada"
        if not provada:
            return "recusada"
        return self._receber(agent_uuid, pem, impressao, ORIGEM_PROVISIONAMENTO,
                             _guarda_valida(guarda))

    def _receber(self, agent_uuid, pem, impressao, origem, guarda="", troca=None):
        """Enrolls, keeps, replaces or sets as pending a key whose possession is proven."""
        from src.core.identidade_agente import troca_confere
        atual = self.chave(agent_uuid)
        if not atual:
            try:
                self._gravar(agent_uuid, pem, impressao, origem, "", None, guarda)
                return "registrada"
            except sqldb.ErroDeIntegridade:
                atual = self.chave(agent_uuid)
                if not atual:
                    return "recusada"
        if atual["impressao"] == impressao:
            # "tpm" is never taken back for the same key: it is what makes a change
            # depend on the administrator, and the root of the host could undo it.
            if guarda and guarda != atual["guarda"] and atual["guarda"] != "tpm":
                with closing(self._conn()) as conn:
                    conn.execute("UPDATE agent_signing_keys SET guarda = ? WHERE agent_uuid = ? "
                                 "AND impressao = ?", (guarda, str(agent_uuid), impressao))
                    conn.commit()
            return "igual"
        if impressao in atual["anteriores"] or impressao in atual["recusadas"]:
            return "recusada"
        assinada = troca_confere(troca, agent_uuid, atual["impressao"], impressao)
        if assinada and _troca_direta(atual):
            if self._gravar(agent_uuid, pem, impressao, ORIGEM_ASSINADA, "", atual, guarda, troca):
                return "trocada"
            # Someone changed the key in between: the next delivery decides.
            return "igual" if self.chave(agent_uuid)["impressao"] == impressao else "recusada"
        desde = time.time()
        mesma = atual["pendente_impressao"] == impressao
        if mesma:
            # What is known about the waiting key is completed, never taken back.
            assinada = assinada or atual["pendente_assinada"]
            if atual["pendente_guarda"] == "tpm" or not guarda:
                guarda = atual["pendente_guarda"]
            desde = atual["pendente_desde"]
        if (not mesma or assinada != atual["pendente_assinada"]
                or guarda != atual["pendente_guarda"]):
            with closing(self._conn()) as conn:
                # [AUD-288] Only over what was read above: a refusal in between stands.
                feito = conn.execute(
                    "UPDATE agent_signing_keys SET pendente_pem = ?, "
                    "pendente_impressao = ?, pendente_desde = ?, pendente_assinada = ?, "
                    "pendente_guarda = ? WHERE agent_uuid = ? AND impressao = ? "
                    "AND pendente_impressao = ? AND NOT EXISTS (SELECT 1 FROM "
                    "agent_signing_keys_refused r WHERE r.agent_uuid = ? AND r.impressao = ?)",
                    (pem if isinstance(pem, str) else pem.decode("ascii"),
                     impressao, desde, int(assinada), guarda, str(agent_uuid),
                     atual["impressao"], atual["pendente_impressao"], str(agent_uuid), impressao)).rowcount
                conn.commit()
            if feito != 1:
                # Someone decided or sent another key in between: the next delivery decides.
                agora = self.chave(agent_uuid) or {}
                if agora.get("impressao") == impressao:
                    return "igual"
                return "pendente" if agora.get("pendente_impressao") == impressao else "recusada"
        return "pendente"

    def aprovar_pendente(self, agent_uuid, por, impressao=None):
        """
        The administrator accepts the pending key as the new agent key.
        PARAMETER impressao: fingerprint the administrator saw; another key pending by now
            is refused.
        """
        atual = self.chave(agent_uuid)
        if not atual or not atual["pendente_impressao"]:
            raise ErroDeChave("o agente nao tem troca de chave pendente")
        pendente = atual["pendente_impressao"]
        if impressao and pendente != impressao:
            raise ErroDeChave("a chave pendente nao e mais a que foi conferida")
        if pendente in atual["anteriores"]:
            raise ErroDeChave("a chave %s ja foi substituida neste agente e nao volta a valer"
                              % pendente)
        if pendente in atual["recusadas"]:
            raise ErroDeChave("a chave %s foi recusada neste agente por %s"
                              % (pendente, atual["recusadas"][pendente]["recusada_por"]))
        # Where the key is goes along: between the approval and the next capture, a key of
        # the TPM would pass for a file one and authorize a change by itself.
        if not self._gravar(agent_uuid, atual["pendente_pem"], pendente, ORIGEM_APROVADA, por,
                            atual, atual["pendente_guarda"], pendente=pendente):
            raise ErroDeChave("a chave pendente nao e mais a que foi conferida")
        return pendente

    def recusar_pendente(self, agent_uuid, por, impressao=None):
        """
        [F-506] The administrator refuses the pending key. The enrolled key stays, the
        refused one is kept with who and when, in the same transaction, and it never waits
        again. With impressao, only that exact key is refused. Returns its fingerprint.
        """
        atual = self.chave(agent_uuid)
        if not atual or not atual["pendente_impressao"]:
            raise ErroDeChave("o agente nao tem troca de chave pendente")
        pendente = atual["pendente_impressao"]
        if impressao and pendente != impressao:
            raise ErroDeChave("a chave pendente nao e mais a que foi conferida")
        with closing(self._conn()) as conn:
            feito = conn.execute(
                "UPDATE agent_signing_keys SET pendente_pem = '', pendente_impressao = '', "
                "pendente_desde = NULL, pendente_assinada = 0, pendente_guarda = '' "
                "WHERE agent_uuid = ? AND impressao = ? AND pendente_impressao = ?",
                (str(agent_uuid), atual["impressao"], pendente)).rowcount
            if feito != 1:
                conn.rollback()
                raise ErroDeChave("a chave pendente nao e mais a que foi conferida")
            conn.execute(
                "INSERT INTO agent_signing_keys_refused (agent_uuid, impressao, public_key_pem, "
                "guarda, recebida_em, recusada_em, recusada_por) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (str(agent_uuid), pendente, atual["pendente_pem"], atual["pendente_guarda"] or "",
                 atual["pendente_desde"], time.time(), str(por)[:64]))
            conn.commit()
        return pendente

    def _gravar(self, agent_uuid, pem, impressao, origem, por, atual, guarda="", troca=None,
                pendente=None):
        """
        Writes the enrolled key and, when it takes the place of another, keeps the one that
        left, in one transaction. False, with nothing written, when the enrolled key is no
        longer "atual" or the waiting one is no longer "pendente" [AUD-287].
        """
        texto = pem if isinstance(pem, str) else pem.decode("ascii")
        with closing(self._conn()) as conn:
            if atual:
                mudou = atual["impressao"] != impressao
                condicao, valores = "agent_uuid = ? AND impressao = ?", [str(agent_uuid), atual["impressao"]]
                if pendente is not None:
                    condicao += " AND pendente_impressao = ?"
                    valores.append(pendente)
                feito = conn.execute(
                    "UPDATE agent_signing_keys SET public_key_pem = ?, impressao = ?, "
                    "origem = ?, registrada_em = ?, registrada_por = ?, "
                    "pendente_pem = '', pendente_impressao = '', pendente_desde = NULL, "
                    "pendente_assinada = 0, pendente_guarda = '', guarda = ? WHERE " + condicao,
                    [texto, impressao, origem, time.time(), str(por)[:64],
                     guarda if mudou else guarda or atual["guarda"]] + valores).rowcount
                if feito != 1:
                    conn.rollback()
                    return False
                if mudou:
                    conn.execute(
                        "INSERT INTO agent_signing_keys_replaced (agent_uuid, impressao, "
                        "public_key_pem, origem, guarda, registrada_em, substituida_em, "
                        "substituida_por, motivo, troca) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (str(agent_uuid), atual["impressao"], atual["pem"], atual["origem"],
                         atual["guarda"], atual["registrada_em"], time.time(), impressao, origem,
                         json.dumps(troca, sort_keys=True) if troca else ""))
            else:
                conn.execute("INSERT INTO agent_signing_keys (agent_uuid, public_key_pem, "
                             "impressao, origem, registrada_em, registrada_por, guarda) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?)",
                             (str(agent_uuid), texto, impressao, origem, time.time(),
                              str(por)[:64], guarda))
            conn.commit()
        return True
