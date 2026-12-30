# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/acessos.py
# DESCRIPTION: Record of who accessed the evidence (C-184). Every time the
#              server decrypts a capture to show or deliver it (report
#              on screen or in a file, executive, three layers, packages, SBOM,
#              process detail, comparison), it stores instant, user,
#              origin, route and action. Required by RFC 3227, section 4.2 ("access to
#              evidence ... clearly documented") and by the CPP, art. 158-E, par. 3
#              (identify who had access to the stored trace).
#
#              The rows are chained: each one keeps the SHA-256 of the previous one
#              and its own, computed over the fields. Changing or deleting a
#              row breaks the check (conferir_cadeia), which the Collection and
#              Custody tab shows.
#
#              [F-450, point 11] Single record: the same chain keeps the
#              login and user administration events (type,
#              result, browser, detail, profile). New rows are
#              version 2, with those fields in the hash; the old ones are still
#              checked by the version 1 fields.
#              [F-450, point 12] Database triggers refuse UPDATE and DELETE on the
#              table; writing takes the database write lock (more than one
#              server process); the everyday check starts from the
#              last checked point, and the full one redoes everything.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import json
import logging
import threading
import time
from contextlib import closing

from src.core import sqldb

LOG = logging.getLogger("Acessos")

# Hash of the "previous row" of the first row of the chain.
INICIO_DA_CADEIA = "0" * 64

_CAMPOS = ("instante", "usuario", "origem", "rota", "acao", "agent_uuid", "capture_id")
_CAMPOS_V2 = _CAMPOS + ("tipo", "resultado", "navegador", "detalhe", "perfil")
_SELECAO = ("id",) + _CAMPOS_V2 + ("versao", "hash_anterior", "hash")

TIPO_EVIDENCIA = "evidencia"
TIPO_AUTENTICACAO = "autenticacao"
TIPO_ADMINISTRACAO = "administracao"


def hash_da_linha(anterior, linha):
    """SHA-256 of the row: the previous hash plus the fields, in canonical JSON."""
    campos = _CAMPOS_V2 if int(linha.get("versao") or 1) >= 2 else _CAMPOS
    lista = [anterior] + [linha.get(c) for c in campos]
    if campos is _CAMPOS_V2:
        lista.append(2)
    texto = json.dumps(lista, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(texto.encode("ascii")).hexdigest()


JANELA_DE_REPETICAO = 600

_GATILHOS_SQLITE = (
    "CREATE TRIGGER IF NOT EXISTS trg_evidence_access_sem_update BEFORE UPDATE ON "
    "evidence_access BEGIN SELECT RAISE(ABORT, 'evidence_access e so de acrescimo'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_evidence_access_sem_delete BEFORE DELETE ON "
    "evidence_access BEGIN SELECT RAISE(ABORT, 'evidence_access e so de acrescimo'); END",
)
_GATILHOS_PG = (
    "CREATE OR REPLACE FUNCTION si_evidence_access_so_acrescimo() RETURNS trigger AS $$ "
    "BEGIN RAISE EXCEPTION 'evidence_access e so de acrescimo'; END; $$ LANGUAGE plpgsql",
    "DROP TRIGGER IF EXISTS trg_evidence_access_so_acrescimo ON evidence_access",
    "CREATE TRIGGER trg_evidence_access_so_acrescimo BEFORE UPDATE OR DELETE ON "
    "evidence_access FOR EACH ROW EXECUTE PROCEDURE si_evidence_access_so_acrescimo()",
)


class RegistroDeAcessos(object):
    """Chained record of accesses to captures, in the server database."""

    def __init__(self, destino):
        self.destino = destino
        # The server serves each request in a thread: reading the last hash and
        # writing the new row must be a single step.
        self._trava = threading.Lock()
        # [AUD-114] The same access repeated right after (same user, origin,
        # action and capture, within JANELA_DE_REPETICAO) does not create a new row:
        # the timeline decrypts up to 12 captures per visit, and each
        # screen refresh repeated all of them.
        self._recentes = {}
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.destino)

    def _init_schema(self):
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS evidence_access (
                    id {ID_AUTO},
                    instante REAL NOT NULL,
                    usuario TEXT NOT NULL,
                    origem TEXT,
                    rota TEXT,
                    acao TEXT NOT NULL,
                    agent_uuid TEXT,
                    capture_id INTEGER,
                    hash_anterior TEXT NOT NULL,
                    hash TEXT NOT NULL
                )
            """))
            for coluna, tipo in (("tipo", "TEXT"), ("resultado", "TEXT"), ("navegador", "TEXT"),
                                 ("detalhe", "TEXT"), ("perfil", "TEXT"),
                                 ("versao", "INTEGER NOT NULL DEFAULT 1")):
                sqldb.adicionar_coluna(conn, "evidence_access", coluna, tipo)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_access_capture "
                         "ON evidence_access (capture_id)")
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS evidence_access_conferencia (
                    id {ID_AUTO},
                    ate_id INTEGER NOT NULL,
                    ate_hash TEXT NOT NULL,
                    total INTEGER NOT NULL,
                    instante REAL NOT NULL
                )
            """))
            gatilhos = (_GATILHOS_PG if sqldb.motor_da_conexao(conn) == sqldb.MOTOR_POSTGRESQL
                        else _GATILHOS_SQLITE)
            for comando in gatilhos:
                conn.execute(comando)
            conn.commit()

    def registrar(self, usuario, origem, rota, acao, agent_uuid, capture_id, instante=None,
                  tipo=TIPO_EVIDENCIA, resultado="ok", navegador="", detalhe="", perfil=""):
        """
        Records an access and returns the hash of the row. A write failure is logged
        and returns None: the access goes on, but the log says it was not recorded.
        """
        linha = {"instante": float(time.time() if instante is None else instante),
                 "usuario": str(usuario or "nao identificado")[:200],
                 "origem": str(origem or "")[:100], "rota": str(rota or "")[:300],
                 "acao": str(acao)[:60], "agent_uuid": str(agent_uuid or "")[:64],
                 "capture_id": int(capture_id) if capture_id is not None else None,
                 "tipo": str(tipo or TIPO_EVIDENCIA)[:20], "resultado": str(resultado or "")[:20],
                 "navegador": str(navegador or "")[:200], "detalhe": str(detalhe or "")[:300],
                 "perfil": str(perfil or "")[:20], "versao": 2}
        chave = (linha["usuario"], linha["origem"], linha["acao"], linha["agent_uuid"],
                 linha["capture_id"], linha["tipo"], linha["resultado"])
        try:
            # [AUD-128] The query and the update of _recentes stay under the
            # same lock as the write: two threads with the same access do not
            # write two rows. Only evidence access is grouped; login and
            # administration are always written.
            with self._trava:
                visto = self._recentes.get(chave)
                if (linha["tipo"] == TIPO_EVIDENCIA and visto
                        and 0 <= linha["instante"] - visto[0] < JANELA_DE_REPETICAO):
                    return visto[1]
                with closing(self._conn()) as conn:
                    # [F-450, point 12] Database write lock: another
                    # server process does not read the same "last hash".
                    sqldb.travar_para_escrita(conn, "evidence_access")
                    ultima = conn.execute("SELECT hash FROM evidence_access "
                                          "ORDER BY id DESC LIMIT 1").fetchone()
                    anterior = ultima[0] if ultima else INICIO_DA_CADEIA
                    atual = hash_da_linha(anterior, linha)
                    conn.execute(
                        "INSERT INTO evidence_access (instante, usuario, origem, rota, acao, "
                        "agent_uuid, capture_id, tipo, resultado, navegador, detalhe, perfil, "
                        "versao, hash_anterior, hash) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        tuple(linha[c] for c in _CAMPOS_V2) + (2, anterior, atual))
                    conn.commit()
                if len(self._recentes) > 5000:
                    self._recentes.clear()
                self._recentes[chave] = (linha["instante"], atual)
            return atual
        except Exception as exc:
            LOG.error("[C-184] Acesso NAO registrado (%s %s captura %s): %s",
                      linha["usuario"], linha["acao"], capture_id, exc)
            return None

    def da_captura(self, capture_id):
        """Accesses to a capture, oldest to newest (dicts)."""
        with closing(self._conn()) as conn:
            linhas = conn.execute(
                "SELECT id, instante, usuario, origem, rota, acao FROM evidence_access "
                "WHERE capture_id = ? ORDER BY id", (int(capture_id),)).fetchall()
        return [dict(zip(("id", "instante", "usuario", "origem", "rota", "acao"), l))
                for l in linhas]

    def usuarios(self, limite=500):
        """Distinct users of the record, in alphabetical order (screen filter)."""
        with closing(self._conn()) as conn:
            return [str(l[0]) for l in conn.execute(
                "SELECT DISTINCT usuario FROM evidence_access WHERE usuario IS NOT NULL "
                "ORDER BY usuario LIMIT %d" % max(1, min(int(limite), 5000)))]

    def recentes(self, limite=200, tipo=None, usuario=None, antes_de=None, resultado=None,
                 desde=None, ate=None, busca=None):
        """
        Newest rows first, for the access screen (optional filters).

        PARAMETER resultado: "ok" (success only) or "erro" (any other result).
        PARAMETER desde, ate: epoch of the instant (UX-042).
        PARAMETER busca: text searched in action, detail, origin and user, case-insensitive.
        """
        filtros, params = [], []
        if resultado == "ok":
            filtros.append("resultado = ?")
            params.append("ok")
        elif resultado == "erro":
            filtros.append("resultado IS NOT NULL AND resultado <> ? AND resultado <> ''")
            params.append("ok")
        if desde is not None:
            filtros.append("instante >= ?")
            params.append(float(desde))
        if ate is not None:
            # [AUD-194] ate is exclusive (end of day = start of the next one).
            filtros.append("instante < ?")
            params.append(float(ate))
        if busca:
            # '!' escapes % and _ of the typed text: literal search, never a wildcard.
            padrao = "%%%s%%" % str(busca)[:200].lower().replace("!", "!!").replace(
                "%", "!%").replace("_", "!_")
            filtros.append("(LOWER(COALESCE(acao, '')) LIKE ? ESCAPE '!' OR "
                           "LOWER(COALESCE(detalhe, '')) LIKE ? ESCAPE '!' OR "
                           "LOWER(COALESCE(origem, '')) LIKE ? ESCAPE '!' OR "
                           "LOWER(COALESCE(usuario, '')) LIKE ? ESCAPE '!')")
            params.extend([padrao] * 4)
        if tipo:
            filtros.append("tipo = ?")
            params.append(str(tipo))
        if usuario:
            filtros.append("usuario = ?")
            params.append(str(usuario))
        if antes_de:
            filtros.append("id < ?")
            params.append(int(antes_de))
        onde = (" WHERE " + " AND ".join(filtros)) if filtros else ""
        with closing(self._conn()) as conn:
            linhas = conn.execute(
                "SELECT %s FROM evidence_access%s ORDER BY id DESC LIMIT %d"
                % (", ".join(_SELECAO), onde, max(1, min(int(limite), 1000))),
                tuple(params)).fetchall()
        return [dict(zip(_SELECAO, [l[i] for i in range(len(_SELECAO))])) for l in linhas]

    def _ponto(self, conn):
        linha = conn.execute("SELECT ate_id, ate_hash, total FROM evidence_access_conferencia "
                             "ORDER BY id DESC LIMIT 1").fetchone()
        return (int(linha[0]), str(linha[1]), int(linha[2])) if linha else None

    def ultimo_ponto(self):
        """
        Last checked point of the chain, read-only: {"ate_id", "total",
        "instante"} or None. For reports generated by GET, which neither redo
        the check nor write a new point (F-464).
        """
        with closing(self._conn()) as conn:
            linha = conn.execute("SELECT ate_id, total, instante FROM evidence_access_conferencia "
                                 "ORDER BY id DESC LIMIT 1").fetchone()
            ultimo = conn.execute("SELECT MAX(id) FROM evidence_access").fetchone()
        if not linha:
            return {"ate_id": None, "total": 0, "instante": None,
                    "ultimo_id": ultimo[0] if ultimo else None}
        return {"ate_id": int(linha[0]), "total": int(linha[1]), "instante": linha[2],
                "ultimo_id": ultimo[0] if ultimo else None}

    def conferir_cadeia(self, completa=True):
        """
        (True, n) when all n rows check out; (False, id) with the first
        row whose hash does not match or whose link to the previous one is broken.

        completa=False starts from the last checked point (the hash of the
        point row must still be the same); the full check redoes from the
        first row. Both write the new point when the chain checks out.
        """
        anterior = INICIO_DA_CADEIA
        n = 0
        ultimo_id = 0
        with closing(self._conn()) as conn:
            ponto = None if completa else self._ponto(conn)
            if ponto:
                linha = conn.execute("SELECT hash FROM evidence_access WHERE id = ?",
                                     (ponto[0],)).fetchone()
                if not linha or linha[0] != ponto[1]:
                    return False, ponto[0]
                anterior, n, ultimo_id = ponto[1], ponto[2], ponto[0]
            # In batches on both engines: on PostgreSQL iterating the plain cursor
            # brought the whole table into memory (AUD-114).
            for lote in sqldb.ler_em_lotes(
                    conn, "SELECT %s FROM evidence_access WHERE id > ? ORDER BY id"
                    % ", ".join(_SELECAO), (ultimo_id,)):
                for l in lote:
                    linha = dict(zip(_SELECAO, [l[i] for i in range(len(_SELECAO))]))
                    if (linha["hash_anterior"] != anterior
                            or hash_da_linha(anterior, linha) != linha["hash"]):
                        return False, linha["id"]
                    anterior = linha["hash"]
                    ultimo_id = linha["id"]
                    n += 1
            if ultimo_id and (not ponto or ultimo_id != ponto[0]):
                try:
                    conn.execute("INSERT INTO evidence_access_conferencia (ate_id, ate_hash, "
                                 "total, instante) VALUES (?, ?, ?, ?)",
                                 (ultimo_id, anterior, n, time.time()))
                    conn.commit()
                except Exception as exc:
                    LOG.warning("[C-184] Ponto de conferencia nao gravado: %s", exc)
        return True, n
