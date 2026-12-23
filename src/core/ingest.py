# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/ingest.py
# DESCRIPTION: Server side of the transport: the ingestion queue that every
#              capture passes through before reaching its final place.
#
# ONE MECHANISM:
#              A capture that arrives over the network from a remote agent and
#              one produced by the collector running on this very host follow
#              the same path: land in the queue, then get drained by the
#              processor. Server mode and local-live mode therefore share one
#              queueing rule, one priority rule and one place where duplicates
#              are settled, instead of two code paths that drift apart.
#
# WHY A QUEUE:
#              Accepting fast and processing afterwards keeps a burst of
#              many hosts flushing their backlog from blocking the receiver, and gives
#              the server, not the agent, control over how much flows in.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import time
import zlib
import logging
from contextlib import closing

from src.core import sqldb

# A shared constant instead of a literal: the capture type is read in four
# places (agent, transport, ingestion, cleanup) and a loose literal in any
# of them reintroduces the divergence the column exists to avoid.
from src.core.database import (CAPTURE_FULL, CAPTURE_TYPES, PERDA_POR_CONTAGEM,
                               PERDA_POR_DISCO, PERDA_POR_TAMANHO)
from src.core.entrada_do_agente import numero_finito

LOG = logging.getLogger("Ingest")

# States of a queue entry.
ST_PENDING = "PENDING"
ST_DONE = "DONE"
ST_FAILED = "FAILED"

# Priority: a lower number is served first. The default stays in the middle of the range
# to allow promoting and demoting an agent without renumbering the others.
PRIORITY_DEFAULT = 50

# Replaces the content of an already processed entry. The capture was saved and
# signed in the final storage; keeping the copy in the queue would only duplicate
# each piece of evidence and, since the queue never had retention, it grew without limit.
PAYLOAD_DESCARTADO = '{"_purged": true}'

# Slots granted per round to an agent. Limits how much a single host
# dumps at once when it comes back from a long unavailability.
DEFAULT_SLOTS = 10


# [F-484] Reasons an agent may give for a capture lost before delivery.
MOTIVOS_DE_PERDA = (PERDA_POR_TAMANHO, PERDA_POR_DISCO, PERDA_POR_CONTAGEM)


def sanear_perda(bruto):
    """
    Declared loss reduced to the known reason and a finite instant; None when the
    delivery is not a declared loss.
    """
    if not isinstance(bruto, dict) or bruto.get("reason") not in MOTIVOS_DE_PERDA:
        return None
    return {"reason": bruto["reason"], "lost_at": numero_finito(bruto.get("lost_at"))}


class IngestQueue(object):
    """
    Server ingestion queue.

    Keeps the received capture as it came, marks where it came from and in which order it must
    be handled, and only then delivers it to the final storage.
    """

    def __init__(self, db_path, max_slots=DEFAULT_SLOTS):
        self.db_path = db_path
        self.max_slots = max_slots
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.db_path)

    def _init_schema(self):
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS ingest_queue (
                    id {ID_AUTO},
                    agent_uuid TEXT NOT NULL,
                    digest TEXT,
                    received_at REAL NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 50,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    origin TEXT NOT NULL DEFAULT 'remote',
                    payload TEXT NOT NULL,
                    error TEXT
                )
            """))
            conn.execute("""
                CREATE TABLE IF NOT EXISTS agent_priority (
                    agent_uuid TEXT PRIMARY KEY,
                    priority INTEGER NOT NULL DEFAULT 50
                )
            """)
            # The digest identifies the capture: two deliveries of the same capture cannot
            # become two pieces of evidence.
            # [REV-006] Unique per agent. The digest comes from the agent, so with a
            # global index one agent could send a capture carrying the digest of
            # another agent's capture still on its way, and the real one was then
            # taken as a duplicate and lost. The global index goes away on upgrade.
            conn.execute("DROP INDEX IF EXISTS idx_queue_digest")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_agent_digest "
                         "ON ingest_queue(agent_uuid, digest) WHERE digest IS NOT NULL")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_queue_status "
                         "ON ingest_queue(status, priority, received_at)")
            conn.commit()

    # --------------------------------------------------------------------------
    # PRIORIDADE
    # --------------------------------------------------------------------------
    def get_priority(self, agent_uuid):
        """Configured priority of the agent; the default when there is no record."""
        try:
            with closing(self._conn()) as conn:
                row = conn.execute(
                    "SELECT priority FROM agent_priority WHERE agent_uuid = ?",
                    (agent_uuid,)).fetchone()
                return int(row["priority"]) if row else PRIORITY_DEFAULT
        except Exception:
            return PRIORITY_DEFAULT

    def set_priority(self, agent_uuid, priority):
        """
        Changes the position of an agent in the queue.

        Serves the practical case of an investigation: the host under suspicion goes
        ahead of the others, without stopping the collection of the hosts.
        """
        with closing(self._conn()) as conn:
            conn.execute(
                "INSERT INTO agent_priority (agent_uuid, priority) VALUES (?, ?) "
                "ON CONFLICT(agent_uuid) DO UPDATE SET priority = excluded.priority",
                (agent_uuid, int(priority)))
            # Reorders what is already waiting, otherwise the change would only apply to
            # what arrived later.
            conn.execute("UPDATE ingest_queue SET priority = ? "
                         "WHERE agent_uuid = ? AND status = ?",
                         (int(priority), agent_uuid, ST_PENDING))
            conn.commit()

    # --------------------------------------------------------------------------
    # CONCESSAO DE VAGA
    # --------------------------------------------------------------------------
    def grant_slots(self, agent_uuid, pending):
        """
        Answers how many captures the server accepts from this agent now.

        The decision belongs to the server because only it sees every host: an agent
        with a big backlog cannot monopolize ingestion while the others
        wait.
        """
        try:
            with closing(self._conn()) as conn:
                backlog = conn.execute(
                    "SELECT COUNT(*) AS n FROM ingest_queue WHERE status = ?",
                    (ST_PENDING,)).fetchone()["n"]
                waiting = conn.execute(
                    "SELECT COUNT(DISTINCT agent_uuid) AS n FROM ingest_queue "
                    "WHERE status = ?", (ST_PENDING,)).fetchone()["n"]
        except Exception:
            backlog, waiting = 0, 0

        # Queue too full: asks for a wait instead of accepting and piling up endlessly.
        if backlog >= self.max_slots * 20:
            # [F-073] 15 to 30 seconds, fixed per agent. Measured on 2026-12-22, a full queue
            # drains in about 15 seconds; with 60 for everybody the server stood idle and
            # then received all of them at the same time.
            return {"granted": False, "slots": 0,
                    "retry_after": 15 + zlib.crc32(str(agent_uuid).encode("utf-8")) % 16,
                    "reason": "server backlog", "accepts_declared_loss": True}

        # [F-073] Splits the room left in the queue among the waiting agents and the one
        # asking, guaranteeing at least one so nobody stays stuck. Until 2026-12-22 the
        # split was of 10 fixed slots even with the queue empty: with many hosts each one
        # delivered 1 or 2 captures per cycle, and a backlog of theirs took as long to
        # drain as it took to build, or never drained.
        share = max(1, (self.max_slots * 20 - backlog) // (waiting + 1))
        return {"granted": True, "slots": min(share, int(pending or 1)),
                "retry_after": 0, "priority": self.get_priority(agent_uuid),
                "accepts_declared_loss": True}

    # --------------------------------------------------------------------------
    # ENTRADA
    # --------------------------------------------------------------------------
    def enqueue(self, agent_uuid, payload, origin="remote"):
        """
        Puts a capture in the queue.

        Returns 'received' when it got in, or 'duplicate' when that capture
        had already been received: resending after a lost acknowledgement cannot
        produce two identical pieces of evidence.
        """
        digest = ((payload or {}).get("custody") or {}).get("digest")
        try:
            with closing(self._conn()) as conn:
                conn.execute(
                    "INSERT INTO ingest_queue (agent_uuid, digest, received_at, "
                    "priority, status, origin, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (agent_uuid, digest, time.time(),
                     self.get_priority(agent_uuid), ST_PENDING, origin,
                     json.dumps(payload)))
                conn.commit()
                return "received"
        except sqldb.ErroDeIntegridade:
            return "duplicate"
        except Exception as exc:
            LOG.error("Enqueue failed: %s", exc)
            return "error"

    # --------------------------------------------------------------------------
    # SAIDA
    # --------------------------------------------------------------------------
    def next_batch(self, limit=None):
        """
        Next captures to process, in queue order: priority first,
        arrival as tiebreaker.
        """
        limit = limit or self.max_slots
        try:
            with closing(self._conn()) as conn:
                rows = conn.execute(
                    "SELECT id, agent_uuid, digest, payload, origin FROM ingest_queue "
                    "WHERE status = ? ORDER BY priority ASC, received_at ASC LIMIT ?",
                    (ST_PENDING, limit)).fetchall()
                batch = []
                for row in rows:
                    item = dict(row)
                    try:
                        item["payload"] = json.loads(item["payload"])
                    except Exception:
                        item["payload"] = {}
                    batch.append(item)
                return batch
        except Exception as exc:
            LOG.error("Reading the queue failed: %s", exc)
            return []

    def mark_done(self, entry_id):
        """
        Marks the entry as processed and DISCARDS the payload.

        The queue is a transport buffer, not a second archive. Keeping the
        payload after the capture is saved means keeping every piece of evidence
        twice, and since the queue never had retention, that copy grew
        without limit: measured in use, 785 entries took 1.03 GB, 86% of the whole
        database, against 65 MB of the captures actually stored.

        The entry record stays: who delivered, when, with which digest and
        what the outcome was. That is the trail that matters; the content is already in its
        final, signed place.
        """
        # An explicit marker instead of NULL: the column is NOT NULL since the
        # original schema, and changing that would require migrating databases already in use. The
        # marker is also more honest than an empty value, because it tells what
        # happened to whoever reads the row.
        try:
            with closing(self._conn()) as conn:
                conn.execute("UPDATE ingest_queue SET status = ?, "
                             "attempts = attempts + 1, payload = ? "
                             "WHERE id = ?",
                             (ST_DONE, PAYLOAD_DESCARTADO, entry_id))
                conn.commit()
        except Exception as exc:
            LOG.error("Completing queue entry %s failed: %s", entry_id, exc)

    def mark_failed(self, entry_id, error=""):
        """Marks the entry as failed, keeping the reason for analysis."""
        self._set_status(entry_id, ST_FAILED, error)

    def _set_status(self, entry_id, status, error=""):
        try:
            with closing(self._conn()) as conn:
                conn.execute("UPDATE ingest_queue SET status = ?, "
                             "attempts = attempts + 1, error = ? WHERE id = ?",
                             (status, error or None, entry_id))
                conn.commit()
        except Exception as exc:
            LOG.error("Updating queue entry %s failed: %s", entry_id, exc)

    # --------------------------------------------------------------------------
    # OBSERVACAO
    # --------------------------------------------------------------------------
    def stats(self):
        """Queue state, for the panel and for diagnosis."""
        summary = {"pending": 0, "done": 0, "failed": 0, "by_agent": {}}
        try:
            with closing(self._conn()) as conn:
                for row in conn.execute(
                        "SELECT status, COUNT(*) AS n FROM ingest_queue GROUP BY status"):
                    key = str(row["status"]).lower()
                    if key in summary:
                        summary[key] = row["n"]
                for row in conn.execute(
                        "SELECT agent_uuid, COUNT(*) AS n, MIN(priority) AS p "
                        "FROM ingest_queue WHERE status = ? GROUP BY agent_uuid",
                        (ST_PENDING,)):
                    summary["by_agent"][row["agent_uuid"]] = {
                        "pending": row["n"], "priority": row["p"]}
        except Exception as exc:
            LOG.error("Queue stats failed: %s", exc)
        return summary


def _mesmo_registro(a, b):
    """Whether two custody records are the same, apart from the stamp the server adds."""
    fora = ("timestamp_authority",)
    return (dict((k, v) for k, v in (a or {}).items() if k not in fora)
            == dict((k, v) for k, v in (b or {}).items() if k not in fora))


def _retomar(db, guardada, payload, perda):
    """
    [F-500] Payload for the work that is still pending on a row already stored,
    or None when nothing is pending.

    [AUD-251] What was stored is what gets checked: package and custody come from
    the database, never from the entry that arrived again.
    [AUD-252] A capture declared lost that arrives later fills the same row. With
    another custody record under the same digest it is refused, and the entry
    stays in the queue as failed, with its content.
    """
    igual = _mesmo_registro(payload.get("custody"), guardada["custody"])
    if guardada["perda"] and not perda:
        if not payload.get("bundle"):
            raise RuntimeError("capture %s was declared lost and arrived again without "
                               "content" % guardada["id"])
        if not igual:
            raise RuntimeError("capture %s was declared lost with another custody record; "
                               "payload kept in the queue" % guardada["id"])
        if not db.completar_perda(guardada["id"], payload.get("bundle")):
            raise RuntimeError("late content of capture %s was not stored; payload kept "
                               "in the queue" % guardada["id"])
        LOG.warning("Capture %s, declared lost, arrived later and was stored", guardada["id"])
        return dict(payload, custody=guardada["custody"], perda_anterior=guardada["perda"])
    if guardada["conferida"] or (perda and not guardada["perda"]):
        return None
    if not igual:
        LOG.warning("Capture %s arrived again with another custody record: the stored one "
                    "is the one checked", guardada["id"])
    return dict(payload, bundle=db.pacote_guardado(guardada["id"]), custody=guardada["custody"],
                loss=guardada["perda"], perda_anterior=guardada["perda_anterior"])


def process_batch(queue, db, limit=None, on_stored=None):
    """
    Drains the queue into the final storage.

    It is the only point where a capture becomes stored evidence, whether it comes from the network
    or from local collection, which keeps a single behavior for both modes.
    Returns how many were processed.
    """
    processed = 0
    for item in queue.next_batch(limit):
        payload = item.get("payload") or {}
        payload.pop("perda_anterior", None)      # written here, never by the agent
        try:
            agent_uuid = item.get("agent_uuid") or "unknown"
            perda = sanear_perda(payload.get("loss"))
            digest = (payload.get("custody") or {}).get("digest")
            if perda and not digest:
                # A loss without a digest cannot be tied to the chain.
                queue.mark_done(item["id"])
                continue
            # [F-500] The server stopped between the write and mark_done: the entry
            # comes back, and a second row of the same capture broke the chain.
            guardada = db.captura_guardada(agent_uuid, digest)
            if guardada:
                payload = _retomar(db, guardada, payload, perda)
                if payload is None:
                    queue.mark_done(item["id"])
                    continue
            snap_id = guardada["id"] if guardada else db.insert_snapshot(
                payload.get("bundle"),
                agent_uuid=agent_uuid,
                metrics=payload.get("metrics") or {},
                custody=payload.get("custody") or {},
                findings_summary=payload.get("findings_summary") or {},
                # The type comes from the agent. An old agent does not send the field, and
                # in that case the insert default applies: a full capture, which is the
                # conservative assumption (keeps more, never deletes less).
                # A value outside the known list also falls into the conservative one.
                capture_type=(payload.get("capture_type")
                              if payload.get("capture_type") in CAPTURE_TYPES
                              else CAPTURE_FULL),
                loss=perda,
            )
            # insert_snapshot does NOT raise: it logs the error and returns
            # None. Until 2026-11-20 that None went straight through, the entry was considered
            # done and the content replaced by the discard marker, that
            # is, the capture vanished at both ends. A write failure is a failure:
            # the entry stays FAILED, with the payload, for reprocessing.
            if snap_id is None:
                raise RuntimeError("capture was not stored (insert_snapshot "
                                   "returned None); payload kept in the queue")
            # Records who the host is, so the hosts list does not list everything as
            # "unknown": those fields travel in clear precisely for that.
            host = payload.get("host") or {}
            if host:
                db.update_agent_status(agent_uuid, "ONLINE",
                                       hostname=host.get("hostname"),
                                       ip=host.get("ip_address"),
                                       os_info=host.get("os_info"),
                                       os_id=host.get("os_id"),
                                       os_version_id=host.get("os_version_id"),
                                       fqdn=host.get("fqdn"),
                                       cycle_seconds=host.get("cycle_seconds"))
            # Hook for whoever wants to derive something from the freshly stored capture,
            # today the timeline. It sits AFTER the write and BEFORE marking the
            # entry as done: if it fails, the entry is not considered
            # processed and the data is not silently lost.
            if on_stored:
                try:
                    on_stored(snap_id, agent_uuid, payload)
                except Exception as exc:
                    LOG.error("Post-store hook failed for %s: %s",
                              item["id"], exc)

            queue.mark_done(item["id"])
            processed += 1
        except Exception as exc:
            LOG.error("Processing queue entry %s failed: %s", item["id"], exc)
            queue.mark_failed(item["id"], str(exc))
    return processed


# [F-073] Most captures stored in one round of the drain before it lets the
# retention and the other work of the loop run.
TETO_POR_RODADA = 500


def drenar(queue, db, on_stored=None, teto=TETO_POR_RODADA, parar=None):
    """
    [F-073] Processes batches in a row while the queue has captures, up to `teto`.

    Until 2026-12-22 the server stored one batch and waited 3 seconds, whatever the
    queue held: measured on the lab, it stored at most 151 to 175 captures a minute,
    and above that the queue only grew. Returns how many were stored; the caller
    waits only when this round emptied the queue (fewer than one full batch).
    """
    total = 0
    while total < teto and not (parar and parar()):
        n = process_batch(queue, db, on_stored=on_stored)
        total += n
        if n < queue.max_slots:
            break
    return total
