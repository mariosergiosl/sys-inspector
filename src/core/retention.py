# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/retention.py
# DESCRIPTION: How long evidence stays, and what may be deleted from it.
#
# WHY:         Without a policy, the database grows until the disk runs out. Measured in use:
#              1.2 GB in one day with two agents. But deleting evidence is not a
#              storage decision, it is a FORENSIC decision, and that is why this
#              module handles both things together.
#
# THE PROBLEM: Captures are chained by digest, each one referencing the
#              previous. Deleting capture N breaks the chain between N-1 and N+1, and the
#              integrity check of the set starts to fail. That is,
#              a naive retention policy silently destroys precisely the
#              property that gives the material its forensic value.
#
# THE ANSWER:  Two declared modes, chosen by the operator and RECORDED in the
#              capture itself, plus the tombstone.
#
#              - `forensic`: nothing is deleted. A criminal investigation or forensic examination
#                admits no gap, and the disk cost is the least of the problems.
#              - `security`: normal retention, but the deleted payload leaves a
#                TOMBSTONE with digest, signature and stamp. The chain stays
#                verifiable end to end even without the content.
#
#              The mode is visible in the report. Without that, someone would present in
#              court material collected in the relaxed mode believing it was the other,
#              which is a costly and irreversible mistake.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import heapq
import time
import logging
import threading
from contextlib import closing

from src.core import events_summary, screen_data, sqldb

from src.core.database import TOMBSTONE, HAS_PAYLOAD, apagar_detalhe_do_indice

LOG = logging.getLogger("Retention")

# Operating modes. The name shows in the report.
MODE_FORENSIC = "forensic"
MODE_SECURITY = "security"

# Defaults. They follow current security log management practice: keep the
# detail for weeks and the trail for much longer. Conservative numbers on
# purpose, since customization exists and the harm of keeping too much is smaller
# than that of deleting early.
DEFAULT_MAX_AGE_DAYS = 90        # maximum payload age
DEFAULT_MAX_TOTAL_MB = 10240     # disk ceiling for the captures (10 GB)
DEFAULT_MAX_PER_AGENT = 500      # ceiling per agent, so a chatty host does not push the others out
DEFAULT_VACUUM_EVERY = 500       # every N removals, looks at the space that can go back to the system
FREE_TO_COMPACT = 64 * 1024 * 1024   # and below this much free, or below half of the file, it stays in the file
DEFAULT_EVENTS_MAX_AGE_DAYS = 365   # events of the timeline; 0 keeps them all
# [F-538] The first cleanup of an old database has millions of events to remove. Each
# command holds the write lock for a moment, and each round stops after this time: the
# next rounds go on from there, and the captures that arrive do not wait.
EVENTOS_POR_LOTE = 2000
SEGUNDOS_POR_RODADA = 5.0

# [C-116] Policy per capture type. "full" and "chaos" are costly, probative
# evidence: automatic cleanup OFF by default, because deleting evidence
# on its own is not a software decision. "idle" is the idle agent heartbeat,
# cheap and plentiful: automatic, 7 days. The heartbeat is not part of the custody
# chain (it is not a signed capture), so it leaves row by row; captures always leave
# through a tombstone (C-117).
TIPOS_DE_CAPTURA = ("full", "escalation", "chaos", "idle")
PADRAO_POR_TIPO = {
    "full": {"auto": False, "max_age_days": DEFAULT_MAX_AGE_DAYS,
             "max_total_mb": DEFAULT_MAX_TOTAL_MB, "max_per_agent": DEFAULT_MAX_PER_AGENT},
    "escalation": {"auto": False, "max_age_days": 365, "max_total_mb": 4096,
                   "max_per_agent": 200},
    "chaos": {"auto": False, "max_age_days": 30, "max_total_mb": 2048,
              "max_per_agent": 100},
    "idle": {"auto": True, "max_age_days": 7},
}
# Captures of each type. An old capture without a type (NULL) is full.
FILTRO_DO_TIPO = {
    "full": "(capture_type IS NULL OR capture_type NOT IN ('chaos', 'idle', 'escalation'))",
    "escalation": "capture_type = 'escalation'",
    "chaos": "capture_type = 'chaos'",
}


def saem_por_tamanho(linhas, sobra):
    """
    [F-688] Ids that leave to free `sobra` bytes: always the oldest one of the agent that takes
    the most at that point, so the large captures of one agent do not push out those of another.

    PARAMETER linhas: (id, agent, bytes), oldest first.
    """
    por_agente = {}
    for ident, agente, peso in linhas:
        dele = por_agente.setdefault(agente, [0, collections.deque()])
        dele[0] += peso or 0
        dele[1].append((ident, peso or 0))
    fila = [(-dele[0], str(agente), agente) for agente, dele in por_agente.items()]
    heapq.heapify(fila)
    saem = []
    while fila and sobra > 0:
        negativo, texto, agente = heapq.heappop(fila)
        ident, peso = por_agente[agente][1].popleft()
        saem.append(ident)
        sobra -= peso
        if por_agente[agente][1]:
            heapq.heappush(fila, (negativo + peso, texto, agente))
    return saem


class RetentionPolicy(object):
    """
    Retention policy applied to the final storage.

    The three limits coexist because they answer different questions: age
    protects the disk from an endless history, size protects from a peak, and the
    per-agent limit keeps a short-cycle host from consuming everyone's quota.
    Using only a count, as before, made a fast agent delete its
    own history in hours while it took the same disk as a slow one.
    """

    def __init__(self, db_path, config=None):
        self.db_path = db_path
        self._since_vacuum = 0
        # A cleanup works with one set of limits from start to end, and a change of them
        # waits for it: after the change, nothing is removed by the previous ones.
        self._trava = threading.RLock()
        self.configurar(config)

    def configurar(self, config):
        """[F-513] Reads the retention section; used again when the Settings screen changes it."""
        with self._trava:
            self._configurar(config)

    def _configurar(self, config):
        cfg = (config or {}).get("retention", {}) or {}
        self.mode = cfg.get("mode", MODE_SECURITY)
        self.max_age_days = int(cfg.get("max_age_days", DEFAULT_MAX_AGE_DAYS))
        self.max_total_mb = int(cfg.get("max_total_mb", DEFAULT_MAX_TOTAL_MB))
        self.max_per_agent = int(cfg.get("max_per_agent", DEFAULT_MAX_PER_AGENT))
        self.vacuum_every = int(cfg.get("vacuum_every", DEFAULT_VACUUM_EVERY))
        try:
            self.events_max_age_days = max(0, int(cfg.get("events_max_age_days", DEFAULT_EVENTS_MAX_AGE_DAYS)))
        except (TypeError, ValueError):
            LOG.error("[RETENTION] events_max_age_days is not a number: %r. No event is removed.",
                      cfg.get("events_max_age_days"))
            self.events_max_age_days = 0
        # [C-116] Policy of each type. Without a by_type block, limits written at the
        # top level (previous format) apply to full and chaos and stay
        # automatic, as they were: whoever wrote them asked for them to be applied.
        legado = any(k in cfg for k in ("max_age_days", "max_total_mb", "max_per_agent"))
        por_tipo = cfg.get("by_type") or {}
        self.por_tipo = {}
        for tipo in TIPOS_DE_CAPTURA:
            base = dict(PADRAO_POR_TIPO[tipo])
            if legado and not por_tipo and tipo != "idle":
                base.update({"auto": True, "max_age_days": self.max_age_days,
                             "max_total_mb": self.max_total_mb,
                             "max_per_agent": self.max_per_agent})
            for chave, valor in (por_tipo.get(tipo) or {}).items():
                if chave == "auto":
                    base["auto"] = bool(valor)
                elif chave in base:
                    try:
                        base[chave] = int(valor)
                    except (TypeError, ValueError):
                        pass
            self.por_tipo[tipo] = base

    # --------------------------------------------------------------------------
    def _conn(self):
        return sqldb.conectar(self.db_path)

    @property
    def preserves_everything(self):
        """In forensic mode nothing is deleted, and the disk is the operator's problem."""
        return self.mode == MODE_FORENSIC

    # --------------------------------------------------------------------------
    def _tombstone(self, conn, ids):
        """
        Replaces the content with a tombstone, preserving the chain.

        Digest, previous digest, signature and stamp are kept: that is enough
        to verify that the sequence of captures was not tampered with, even without
        the content. Deleting the whole row would break the chaining and make every
        later verification fail, without anyone knowing why.
        """
        # A marker and not NULL: json_blob is NOT NULL since the original schema, and
        # the NULL that was here failed with IntegrityError on every run,
        # so retention never removed any content (measured on 2026-11-20).
        # In batches of 500: a long parameter list goes past the limit of old
        # SQLite (999) and weighs on PostgreSQL (AUD-118).
        ids = list(ids)
        agora = time.time()
        for i in range(0, len(ids), 500):
            lote = ids[i:i + 500]
            conn.execute("UPDATE snapshots SET json_blob = ?, purged_at = ? "
                         "WHERE id IN (%s)" % ",".join("?" * len(lote)),
                         [TOMBSTONE, agora] + lote)
        apagar_detalhe_do_indice(conn, ids)

    def _ensure_schema(self, conn):
        sqldb.adicionar_coluna(conn, "snapshots", "purged_at", "REAL")
        conn.execute(sqldb.ddl("""
            CREATE TABLE IF NOT EXISTS retention_settings (
                tipo TEXT PRIMARY KEY,
                auto INTEGER NOT NULL,
                updated_at REAL,
                updated_by TEXT
            )"""))

    # --------------------------------------------------------------------------
    # [C-116, C-118] INTERRUPTOR DO AUTOMATICO, POR TIPO
    # --------------------------------------------------------------------------
    def automatico(self, conn, tipo):
        """(enabled, origin): the choice made on the screen beats config.yaml."""
        linha = conn.execute("SELECT auto FROM retention_settings WHERE tipo = ?",
                             (tipo,)).fetchone()
        if linha is not None:
            return bool(linha[0]), "tela"
        return bool(self.por_tipo[tipo]["auto"]), "config.yaml"

    def definir_automatico(self, tipo, ligado, quem="dashboard"):
        """Stores the screen choice. Returns True when it stored it."""
        if tipo not in TIPOS_DE_CAPTURA:
            return False
        with closing(self._conn()) as conn:
            self._ensure_schema(conn)
            conn.execute("DELETE FROM retention_settings WHERE tipo = ?", (tipo,))
            conn.execute("INSERT INTO retention_settings (tipo, auto, updated_at, "
                         "updated_by) VALUES (?, ?, ?, ?)",
                         (tipo, 1 if ligado else 0, time.time(), str(quem)[:64]))
            conn.commit()
        LOG.warning("[RETENTION] Limpeza automatica de '%s' %s por %s", tipo,
                    "ligada" if ligado else "desligada", quem)
        return True

    # --------------------------------------------------------------------------
    def apply(self):
        """
        Applies the policy and returns what was done.

        Nothing is removed before the capture is actually stored; this
        method runs after ingestion, never during it.
        """
        with self._trava:
            feito = self._aplicar()
            feito["events"] = self._limpar_eventos()
        # Removed heartbeat rows also free pages (AUD-118). Outside the lock: a VACUUM takes long.
        self._since_vacuum += feito["purged"] + feito.get("heartbeats", 0)
        if self._since_vacuum >= self.vacuum_every and "error" not in feito:
            if self._worth_compacting():
                self.reclaim_space()
            self._since_vacuum = 0
        return feito

    def _aplicar(self):
        if self.preserves_everything:
            return {"mode": self.mode, "purged": 0, "reason": "forensic mode"}

        removidos = 0
        heartbeats = 0
        try:
            with closing(self._conn()) as conn:
                self._ensure_schema(conn)
                for tipo in ("full", "escalation", "chaos"):
                    if self.automatico(conn, tipo)[0]:
                        removidos += self._aplicar_tipo(conn, tipo)
                if self.automatico(conn, "idle")[0]:
                    heartbeats = self._limpar_heartbeats(conn)
                conn.commit()
        except Exception as exc:
            LOG.error("Applying retention failed: %s", exc)
            return {"mode": self.mode, "purged": 0, "error": str(exc)}

        return {"mode": self.mode, "purged": removidos, "heartbeats": heartbeats}

    def _aplicar_tipo(self, conn, tipo):
        """Limits of the type (age, per agent, disk ceiling), through tombstones."""
        cfg = self.por_tipo[tipo]
        filtro = FILTRO_DO_TIPO[tipo]
        return (self._por_idade(conn, cfg["max_age_days"], filtro)
                + self._por_agente(conn, cfg["max_per_agent"], filtro)
                + self._por_tamanho(conn, cfg["max_total_mb"], filtro))

    def _limpar_heartbeats(self, conn, dias=None):
        """Heartbeats older than the idle type age leave row by row."""
        dias = self.por_tipo["idle"]["max_age_days"] if dias is None else dias
        if dias <= 0:
            return 0
        try:
            cur = conn.execute("DELETE FROM heartbeats WHERE received_at < ?",
                               (time.time() - dias * 86400,))
            return cur.rowcount or 0
        except Exception:
            return 0          # server without the table (never received a heartbeat)

    def _corte_dos_eventos(self):
        """Instant before which the events leave, at an edge of the summary; None keeps them all."""
        if self.preserves_everything or self.events_max_age_days <= 0:
            return None
        passo = events_summary.INTERVALO_S
        return (time.time() - self.events_max_age_days * 86400) // passo * passo

    def _limpar_eventos(self, segundos=SEGUNDOS_POR_RODADA):
        """
        [F-538] Events past the age leave, oldest first, with their part of the summary.

        The newest event stored never leaves: the summary recognizes itself by the id of
        it, and without that row it would be made again at each start of the server. The
        space goes back to the database, which uses it for the next events; the file is
        compacted by the removals of captures and heartbeats, never by this one.
        """
        corte, total = self._corte_dos_eventos(), 0
        if corte is None:
            return 0
        fim = time.monotonic() + segundos
        try:
            with closing(self._conn()) as conn:
                if "events" not in sqldb.tabelas(conn):
                    return 0
                com_resumo = "events_summary" in sqldb.tabelas(conn)
                partes = self._vencidos(conn)
                while partes:
                    onde, coluna = partes[0]
                    sqldb.travar_para_escrita(conn, "events")
                    lote = [tuple(r) for r in conn.execute(
                        "SELECT id, corrected_ts, agent_uuid, type, subject, severity FROM events WHERE "
                        + onde + " ORDER BY " + coluna + " LIMIT ?", (corte, EVENTOS_POR_LOTE))]
                    n = len(lote)
                    for i in range(0, n, 500):
                        ids = [r[0] for r in lote[i:i + 500]]
                        conn.execute("DELETE FROM events WHERE id IN (%s)" % ", ".join("?" * len(ids)), ids)
                    if com_resumo:
                        events_summary.subtrair(conn, lote)
                    conn.commit()
                    total += n
                    if n < EVENTOS_POR_LOTE:
                        partes.pop(0)
                    if time.monotonic() >= fim:
                        break
        except Exception as exc:
            LOG.error("[RETENTION] Removing old events failed: %s", exc)
        if total:
            LOG.info("[RETENTION] %d event(s) received more than %d days ago removed", total, self.events_max_age_days)
        return total

    @staticmethod
    def _vencidos(conn):
        """
        [F-679] [(condition, column of its order)] of the events past the age, each with the cut
        once. The age counts from the reception, by the clock of the server: the date of the event is
        written by the host, and one in 1868 was removed in the next cleanup. Rows of earlier
        versions only have that date.

        [F-838] One query for each column, so that each one uses its index: together, with the order
        by id, they read the whole table, with the writes of the server waiting. The + sign keeps
        SQLite from choosing the index of that column (https://www.sqlite.org/optoverview.html).
        """
        fora_o_ultimo = " AND +id < (SELECT MAX(id) FROM events)"
        if "received_at" not in sqldb.colunas(conn, "events"):
            return [("corrected_ts < ?" + fora_o_ultimo, "corrected_ts")]
        return [("received_at < ?" + fora_o_ultimo, "received_at"),
                ("corrected_ts < ? AND +received_at IS NULL" + fora_o_ultimo, "corrected_ts")]

    def _eventos_previstos(self, conn):
        corte = self._corte_dos_eventos()
        if corte is None or "events" not in sqldb.tabelas(conn):
            return 0
        return sum(conn.execute("SELECT COUNT(*) FROM events WHERE " + onde, (corte,)).fetchone()[0]
                   for onde, _coluna in self._vencidos(conn))

    def previsao(self):
        """
        [F-513] {type: captures that the next automatic cleanup would take}, without removing
        anything. A type with the automatic cleanup off takes none. "events": the events
        of the timeline past their age.
        """
        saida = dict.fromkeys(TIPOS_DE_CAPTURA + ("events",), 0)
        if self.preserves_everything:
            return saida
        with closing(self._conn()) as conn:
            self._ensure_schema(conn)
            saida["events"] = self._eventos_previstos(conn)
            for tipo in ("full", "escalation", "chaos"):
                if self.automatico(conn, tipo)[0]:
                    saida[tipo] = self._previstas(conn, tipo)
            dias = self.por_tipo["idle"]["max_age_days"]
            if dias > 0 and self.automatico(conn, "idle")[0]:
                try:
                    saida["idle"] = conn.execute("SELECT COUNT(*) FROM heartbeats WHERE received_at < ?",
                                                 (time.time() - dias * 86400,)).fetchone()[0]
                except Exception:
                    saida["idle"] = 0        # server that never received a heartbeat
        return saida

    def _previstas(self, conn, tipo):
        """The three limits of _aplicar_tipo, in the same order, over the list of captures."""
        cfg, filtro = self.por_tipo[tipo], FILTRO_DO_TIPO[tipo]
        linhas = conn.execute("SELECT id, agent_uuid, timestamp, LENGTH(json_blob) FROM snapshots WHERE "
                              + HAS_PAYLOAD + " AND " + filtro + " ORDER BY id").fetchall()
        lapides = conn.execute("SELECT COALESCE(SUM(LENGTH(json_blob)), 0) FROM snapshots WHERE NOT ("
                               + HAS_PAYLOAD + ") AND " + filtro).fetchone()[0]
        ficam = [r for r in linhas if cfg["max_age_days"] <= 0
                 or (r[2] or 0) >= time.time() - cfg["max_age_days"] * 86400]
        if cfg["max_per_agent"] > 0:
            quantas, novas = {}, []
            for r in reversed(ficam):
                quantas[r[1]] = quantas.get(r[1], 0) + 1
                if quantas[r[1]] <= cfg["max_per_agent"]:
                    novas.append(r)
            ficam = novas[::-1]
        if cfg["max_total_mb"] > 0:
            sobra = lapides + sum(r[3] or 0 for r in ficam) - cfg["max_total_mb"] * 1048576
            saem = set(saem_por_tamanho([(r[0], r[1], r[3]) for r in ficam], sobra))
            ficam = [r for r in ficam if r[0] not in saem]
        return len(linhas) - len(ficam)

    def limpar_agora(self, tipo, dias=None, quem="dashboard"):
        """
        [C-118] Manual cleanup requested on the screen, even with automatic
        off. With `dias`, only what is older than that age; without it, the limits of the
        type. In forensic mode nothing is deleted.
        """
        with self._trava:
            return self._limpar_agora(tipo, dias, quem)

    def _limpar_agora(self, tipo, dias, quem):
        if tipo not in TIPOS_DE_CAPTURA:
            return {"purged": 0, "error": "tipo desconhecido"}
        if self.preserves_everything:
            return {"purged": 0, "reason": "forensic mode"}
        with closing(self._conn()) as conn:
            self._ensure_schema(conn)
            if tipo == "idle":
                n = self._limpar_heartbeats(conn, dias)
            elif dias is not None:
                n = self._por_idade(conn, int(dias), FILTRO_DO_TIPO[tipo])
            else:
                n = self._aplicar_tipo(conn, tipo)
            conn.commit()
        LOG.warning("[RETENTION] Limpeza manual de '%s' (%s) por %s: %d",
                    tipo, "%s dias" % dias if dias is not None else "limites do tipo",
                    quem, n)
        return {"purged": n}

    def _alvos(self, conn, sql, params):
        linhas = conn.execute(sql, params).fetchall()
        return [r["id"] for r in linhas]

    def _por_idade(self, conn, dias, filtro):
        """Old detail loses operational usefulness; the trail remains."""
        if dias <= 0:
            return 0
        limite = time.time() - (dias * 86400)
        ids = self._alvos(conn,
                          "SELECT id FROM snapshots WHERE timestamp < ? "
                          "AND " + HAS_PAYLOAD + " AND " + filtro, (limite,))
        if ids:
            self._tombstone(conn, ids)
        return len(ids)

    def _por_agente(self, conn, maximo, filtro):
        """Keeps a chatty host from consuming the quota of all hosts."""
        if maximo <= 0:
            return 0
        total = 0
        for (uuid,) in conn.execute(
                "SELECT DISTINCT agent_uuid FROM snapshots").fetchall():
            ids = self._alvos(
                conn,
                "SELECT id FROM snapshots WHERE agent_uuid = ? "
                "AND " + HAS_PAYLOAD + " AND " + filtro
                + " ORDER BY id DESC LIMIT " + sqldb.SEM_LIMITE + " OFFSET ?",
                (uuid, maximo))
            if ids:
                self._tombstone(conn, ids)
                total += len(ids)
        return total

    def _por_tamanho(self, conn, teto_mb, filtro):
        """
        Disk ceiling: the oldest capture of the agent that takes the most, one at a time.

        It is the limit that actually protects the server: age and count can be
        satisfied and still a peak of large captures fills the volume.
        """
        if teto_mb <= 0:
            return 0
        teto = teto_mb * 1048576
        total = conn.execute("SELECT COALESCE(SUM(LENGTH(json_blob)), 0) "
                             "FROM snapshots WHERE " + filtro).fetchone()[0]
        if total <= teto:
            return 0

        removidos = saem_por_tamanho(conn.execute(
            "SELECT id, agent_uuid, LENGTH(json_blob) FROM snapshots WHERE " + HAS_PAYLOAD + " AND " + filtro
            + " ORDER BY id ASC"), total - teto)
        if removidos:
            self._tombstone(conn, removidos)
        return len(removidos)

    # --------------------------------------------------------------------------
    def _worth_compacting(self):
        """
        [F-837] True when at least half of the SQLite file is free pages.

        VACUUM writes the whole database again, and nothing is stored meanwhile: with 14 GB,
        seven minutes without a heartbeat, to give back what the next captures would use. On
        PostgreSQL it does not stop the writes, and always runs.
        """
        try:
            with closing(self._conn()) as conn:
                if sqldb.motor_da_conexao(conn) == sqldb.MOTOR_POSTGRESQL:
                    return True
                total, free = sqldb.tamanho(conn)
            return free >= FREE_TO_COMPACT and free * 2 >= total
        except Exception as exc:
            LOG.error("Reading the free space of the database failed: %s", exc)
            return False

    # --------------------------------------------------------------------------
    def reclaim_space(self):
        """
        Gives the space of the removed rows back to the system.

        SQLite marks the page as free and reuses it, but NEVER shrinks the
        file on its own. Without this, deleting captures frees no disk byte and
        the retention policy seems not to work.

        Without room on the disk for the copy that this makes, nothing is done: the free pages
        stay in the file and the next captures use them.
        """
        try:
            with closing(self._conn()) as conn:
                falta = sqldb.falta_para_compactar(conn)
                if falta:
                    LOG.warning("[RETENTION] Database not compacted: %d MB more of free disk space needed",
                                falta // 1048576 + 1)
                    return False
                sqldb.compactar(conn)
            LOG.info("[RETENTION] Space reclaimed from the database")
            return True
        except Exception as exc:
            LOG.error("VACUUM failed: %s", exc)
            return False

    # --------------------------------------------------------------------------
    def usage(self):
        """Current state, for the panel and to decide whether the policy is enough."""
        try:
            with closing(self._conn()) as conn:
                por_tipo = self._somas_por_tipo(conn)
                ocupado, recuperavel = sqldb.tamanho(conn)
                return {"mode": self.mode,
                        "snapshots": sum(d["n"] for d in por_tipo.values()),
                        "tombstones": sum(d["lapides"] for d in por_tipo.values()),
                        "payload_mb": round(sum(d["peso"] for d in por_tipo.values()) / 1048576.0, 1),
                        "file_mb": round(ocupado / 1048576.0, 1),
                        "reclaimable_mb": round(recuperavel / 1048576.0, 1),
                        "por_tipo": self._uso_por_tipo(conn, por_tipo),
                        "eventos": self._uso_dos_eventos(conn)}
        except Exception as exc:
            LOG.error("Reading usage failed: %s", exc)
            return {}

    def _uso_dos_eventos(self, conn):
        """[F-538] Age limit, count (from the summary, when complete) and oldest event."""
        quantos = mais_antigo = None
        existentes = sqldb.tabelas(conn)
        if "events" in existentes:
            mais_antigo = conn.execute("SELECT MIN(corrected_ts) FROM events").fetchone()[0]
            if "events_summary_state" in existentes:
                contagem = events_summary.por_tipo(conn)
                quantos = None if contagem is None else sum(contagem.values())
        return {"dias": self.events_max_age_days, "quantos": quantos, "mais_antigo": mais_antigo}

    @staticmethod
    def _somas_por_tipo(conn):
        """
        [F-530] Count, size, tombstones and oldest capture of each type, in one
        reading. There were four readings of the whole content. The tombstone is
        known by its size, which the index has; an encrypted content is far longer.
        """
        tamanho = screen_data.tamanho_do_texto(conn, "json_blob")
        somas = {}
        for r in conn.execute(
                "SELECT capture_type AS tipo, COUNT(*) AS n, COALESCE(SUM(%s), 0) AS peso, "
                "SUM(CASE WHEN COALESCE(%s, %d) = %d THEN 1 ELSE 0 END) AS lapides, "
                "MIN(timestamp) AS mais_antiga FROM snapshots GROUP BY capture_type"
                % (tamanho, tamanho, len(TOMBSTONE), len(TOMBSTONE))):
            # A capture without a type is a full one (FILTRO_DO_TIPO).
            tipo = r["tipo"] if r["tipo"] in ("chaos", "idle", "escalation") else "full"
            d = somas.setdefault(tipo, {"n": 0, "peso": 0, "lapides": 0, "mais_antiga": r["mais_antiga"]})
            d["n"] += r["n"]
            d["peso"] += r["peso"]
            d["lapides"] += r["lapides"] or 0
            d["mais_antiga"] = min(d["mais_antiga"], r["mais_antiga"])
        return somas

    def _uso_por_tipo(self, conn, somas):
        """[C-118] Count, weight, tombstones and automatic setting of each type."""
        self._ensure_schema(conn)
        saida = {}
        for tipo in ("full", "escalation", "chaos"):
            d = somas.get(tipo) or {"n": 0, "peso": 0, "lapides": 0, "mais_antiga": None}
            auto, origem = self.automatico(conn, tipo)
            saida[tipo] = {"capturas": d["n"], "lapides": d["lapides"] or 0,
                           "payload_mb": round((d["peso"] or 0) / 1048576.0, 1),
                           "mais_antiga": d["mais_antiga"],
                           "auto": auto, "origem": origem,
                           "politica": dict(self.por_tipo[tipo])}
        try:
            d = conn.execute("SELECT COUNT(*) AS n, MIN(received_at) AS mais_antiga, "
                             "COALESCE(SUM(%s), 0) AS peso FROM heartbeats"
                             % screen_data.tamanho_do_texto(conn, "data")).fetchone()
            n, antigo, peso = d["n"], d["mais_antiga"], d["peso"]
        except Exception:
            n, antigo, peso = 0, None, 0
        auto, origem = self.automatico(conn, "idle")
        saida["idle"] = {"capturas": n, "lapides": 0,
                         "payload_mb": round((peso or 0) / 1048576.0, 1),
                         "mais_antiga": antigo, "auto": auto, "origem": origem,
                         "politica": dict(self.por_tipo["idle"])}
        return saida
