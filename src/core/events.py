# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/events.py
# DESCRIPTION: The event as a first-class entity.
#
# WHY:         Up to here the tool keeps STATE: how the host was at the
#              capture instant. State answers "what exists". Forensics
#              needs another answer, which no state reaches: "what
#              happened, and in what order".
#
#              The sentence only an event produces is of the kind "the cron was planted
#              four seconds AFTER the reverse shell opened". No isolated
#              capture contains that, however complete, because order is not
#              a property of a snapshot. The conclusion of a report comes from that
#              sentence, and that is why this module exists.
#
# ADDITIVE:    It neither replaces nor migrates the capture model. A table beside it,
#              fed by what is already collected. Captures are still the
#              signed evidence; events are its temporal reading. Swapping one
#              for the other would require rewriting the whole chain of custody to
#              gain what is gained by adding.
#
# CLOCK:       Every event carries the known clock offset of the host that
#              produced it. Ordering events from different machines without it produces a
#              plausible and WRONG sequence, which is worse than having no sequence:
#              it looks like an answer. The offset travels along so the ordering is
#              verifiable and not trusted.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import time
import hashlib
import logging
import math
from contextlib import closing

from src.core import events_summary, sqldb

from src.core.risk import level as risk_level, base_summary as risk_summary

LOG = logging.getLogger("Events")

# ------------------------------------------------------------------------------
# EVENT TYPES
#
# A closed vocabulary, for the same reason as the single severity scale: events
# from different sources only compare if they speak the same language. A new type
# enters here and applies to correlation, ordering and display at once.
# ------------------------------------------------------------------------------
EV_PROCESS_START = "process.start"
EV_PROCESS_END = "process.end"
EV_CONNECTION = "network.connect"
EV_FILE_WRITE = "file.write"
EV_FILE_DELETE = "file.delete"
EV_PERSISTENCE = "persistence.created"
EV_FINDING = "finding.raised"
EV_AUTH = "auth.session"
EV_CAPTURE = "capture.taken"
EV_COMMAND = "command.executed"
# [C-155] Kernel event seen by the probes OUTSIDE the capture window, with its
# own instant (not that of the capture).
EV_KERNEL = "kernel.observed"
# [F-452] Idle agent signal: file alarm, vitals trigger, reboot
# without a clean shutdown. It comes from the heartbeat, not from a capture.
EV_HOST = "host.signal"
# journald and auditd records of the host, with their instant.
EV_LOG_JOURNALD = "log.journald"
EV_LOG_AUDITD = "log.auditd"
# [C-156] What only the comparison with the previous capture of the same agent
# shows (a process that ended, a process that changed, a finding that stopped
# showing), declared as inference: it happened between the two captures, and the
# detail carries that interval instead of an instant that was not measured.
EV_INFERRED = "inferred.series"
TIPOS = (EV_PROCESS_START, EV_PROCESS_END, EV_CONNECTION, EV_FILE_WRITE,
         EV_FILE_DELETE, EV_PERSISTENCE, EV_FINDING, EV_AUTH, EV_CAPTURE,
         EV_COMMAND, EV_KERNEL, EV_HOST, EV_LOG_JOURNALD, EV_LOG_AUDITD, EV_INFERRED)
# auditd anomaly types, and the authentication ones that count when they fail.
_AUDIT_ANOMALIA = "ANOM_"
_AUDIT_AUTENTICACAO = ("USER_AUTH", "USER_LOGIN", "USER_ACCT", "USER_ERR")


def events_from_heartbeat(hb, agent_uuid, clock_offset=0.0, agora=None):
    """
    [F-452] Timeline events from an already sanitized heartbeat
    (src/core/heartbeat.sanear_heartbeat): file alarm changes,
    vitals triggers and reboot without a clean shutdown. The preload showing up or
    changing is High; the rest, Medium.
    """
    if not isinstance(hb, dict):
        return []
    agora = time.time() if agora is None else agora
    observado = hb.get("momento") or agora
    eventos = []
    for m in hb.get("alarmes") or []:
        grave = m["caminho"] == "/etc/ld.so.preload" and m["mudanca"] != "sumiu"
        eventos.append(make_event(
            m.get("quando") or agora, EV_HOST, agent_uuid,
            subject="arquivo vigiado %s: %s" % (m["mudanca"], m["caminho"]),
            detail=dict({"origem": "alarme de arquivo", "caminho": m["caminho"], "mudanca": m["mudanca"]},
                        **({"vezes": m["vezes"]} if m.get("vezes") else {})),
            severity="High" if grave else "Medium", clock_offset=clock_offset,
            observed_at=observado))
    for g in hb.get("gatilhos") or []:
        eventos.append(make_event(
            g.get("quando") or agora, EV_HOST, agent_uuid,
            subject="gatilho dos vitais: %s" % g.get("descricao"),
            detail=dict({"origem": "vitais do host", "regra": g.get("regra")},
                        **({"vezes": g["vezes"]} if g.get("vezes") else {})),
            severity="Medium", clock_offset=clock_offset, observed_at=observado))
    if hb.get("boot") == "reboot_inesperado":
        boot = ((hb.get("vitais") or {}).get("boot")) or agora
        eventos.append(make_event(
            boot, EV_HOST, agent_uuid,
            subject="host reiniciou sem parada limpa do agente",
            detail={"origem": "vitais do host", "regra": "reboot_inesperado"},
            severity="Medium", clock_offset=clock_offset, observed_at=observado))
    return eventos


def make_event(ts, tipo, agent_uuid, subject="", detail=None,
               severity=None, clock_offset=0.0, capture_id=None, observed_at=None):
    """
    Builds a normalized event.

    PARAMETER ts: when it happened, by the clock of the HOST that observed it.
    PARAMETER clock_offset: known offset of that clock, in seconds. It is what
                            allows comparing with events from another machine.
    """
    return {"ts": float(ts or 0),
            "type": tipo,
            "agent_uuid": agent_uuid or "",
            "subject": str(subject or "")[:400],
            "detail": detail or {},
            "severity": severity or "",
            "clock_offset": float(clock_offset or 0.0),
            "capture_id": capture_id,
            # [C-157] Two times per fact: ts is when it happened (clock of the host
            # that saw it); observed_at, when the tool observed it (the capture,
            # or the heartbeat). Equal when the fact only exists in the capture.
            "observed_at": float(observed_at) if observed_at is not None else float(ts or 0)}


def event_fingerprint(evento):
    """
    Stable identity of the event, so it is not duplicated on resend.

    Includes the instant because two runs of the same command at different
    moments are DIFFERENT events; it is precisely this repetition in time that
    correlation uses to tell a one-off action from active persistence.
    """
    detalhe = evento.get("detail")
    # [F-578] The start of a process repeats in every capture while it lives. Its identity is the
    # one of the kernel: an adjusted clock or a restarted agent moves the instant, not the process.
    quando = (detalhe.get("start_id") if isinstance(detalhe, dict) else None) or str(evento.get("ts"))
    partes = [quando, evento.get("type", ""), evento.get("agent_uuid", ""), evento.get("subject", "")]
    if isinstance(detalhe, dict) and not detalhe.get("start_id"):
        # [F-678] Two processes with the same connection, or one title in two targets, at the same
        # instant, are two facts. Until 2.0.3 only the first one was kept.
        partes += [str(detalhe[c]) for c in ("pid", "target") if detalhe.get(c) is not None]
    base = "|".join(partes)
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:32]


def corrected_ts(evento):
    """
    Instant corrected by the host clock offset.

    It is the only value that can be used to order events from different
    machines. The raw instant serves the report of that host; ordering across
    hosts requires the correction, otherwise 12 seconds of skew invert the relation
    between cause and effect.
    """
    # The instant already decided when the event was stored, which may be of the reception.
    if evento.get("corrected_ts") is not None:
        return float(evento["corrected_ts"])
    # "or 0": ts ou clock_offset None levantava TypeError (AUD-024B).
    return (float(evento.get("ts") or 0)
            - float(evento.get("clock_offset") or 0.0))


# Seconds after the reception still accepted as the time of a fact: the precision of a clock
# that was measured, and never the future.
FOLGA_DO_RELOGIO = 300
# Offset taken at the word of the host. A larger one needs a proof: with it, the observation
# falls near the reception (a machine whose clock went back to 1970 and says so).
MAIOR_DESVIO = 86400


def _instante_na_ordem(evento, agora):
    """
    [F-679] (instant that orders the event, offset in use, detail).

    A fact cannot be later than its reception, nor before 1970, and an offset of years does not
    take it out of the period in which it was received. What is refused is said in the detail,
    and the event takes the instant the host wrote, when it is possible, or the one of the
    reception. An old capture delivered late, with a plausible offset, keeps its date.
    """
    ts, desvio = float(evento.get("ts") or 0), float(evento.get("clock_offset") or 0.0)
    observado, detalhe = float(evento.get("observed_at") or ts), evento.get("detail") or {}
    if abs(desvio) <= MAIOR_DESVIO or abs(observado - desvio - agora) <= MAIOR_DESVIO:
        if 0 <= ts - desvio <= agora + FOLGA_DO_RELOGIO:
            return ts - desvio, desvio, detalhe
    recusado = ts - desvio
    detalhe = dict(detalhe, clock_refused=recusado if math.isfinite(recusado) else str(recusado))
    return (ts if 0 < ts <= agora + FOLGA_DO_RELOGIO else agora), 0.0, detalhe


# [F-073] Rows per INSERT. One command per event was three trips to PostgreSQL each, and
# most of the time of storing a capture (measured on 2026-12-22). SQLite accepts 999
# values per command in the versions of the supported systems: 50 rows of 12 columns fit.
EVENTOS_POR_COMANDO = 50


def _finito(valor, agora):
    """A number of the host that the database can keep; infinity and NaN give the reception."""
    return valor if math.isfinite(float(valor or 0)) else agora


class EventStore(object):
    """Event storage, beside the captures."""

    def __init__(self, db_path):
        self.db_path = db_path
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.db_path)

    def _init_schema(self):
        try:
            with closing(self._conn()) as conn:
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS events (
                        id {ID_AUTO},
                        fingerprint TEXT UNIQUE,
                        ts REAL NOT NULL,
                        corrected_ts REAL NOT NULL,
                        type TEXT NOT NULL,
                        agent_uuid TEXT NOT NULL,
                        subject TEXT,
                        detail TEXT,
                        severity TEXT,
                        clock_offset REAL DEFAULT 0,
                        capture_id INTEGER
                    )
                """))
                # The dominant query is "what happened in this window, in
                # order", across one or several hosts. The index follows that shape.
                # [C-157] Instant the fact was observed.
                sqldb.adicionar_coluna(conn, "events", "observed_at", "REAL")
                # [F-679] Clock of the server when the event arrived: the retention counts from it.
                sqldb.adicionar_coluna(conn, "events", "received_at", "REAL")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ev_recebido ON events(received_at)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ev_tempo "
                             "ON events(corrected_ts)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ev_agente "
                             "ON events(agent_uuid, corrected_ts)")
                conn.commit()
                # [F-529] Count by host and 15 minutes, read by the calendar.
                events_summary.preparar(conn)
                conn.commit()
        except Exception as exc:
            LOG.error("Event schema failed: %s", exc)

    # --------------------------------------------------------------------------
    def add(self, eventos, exigir=False):
        """
        Stores events, ignoring those that already exist.

        PARAMETER exigir: raises when the database refused the write, for whoever can
            try again (the ingestion). Without it the failure only goes to the log.

        Deduplication by fingerprint allows resending without special
        care: the same capture processed twice does not duplicate the
        timeline, which would be worse than losing an event, because it would invent
        repetition where there was none.
        """
        if not eventos:
            return 0
        linhas, agora = [], time.time()
        for ev in eventos:
            try:
                quando, desvio, detalhe = _instante_na_ordem(ev, agora)
                linhas.append((event_fingerprint(ev), _finito(ev.get("ts"), agora), quando, ev.get("type"),
                               ev.get("agent_uuid"), ev.get("subject"), json.dumps(detalhe),
                               ev.get("severity") or "", desvio,
                               ev.get("capture_id"), _finito(ev.get("observed_at", ev.get("ts")), agora), agora))
            except Exception:
                continue
        gravados = 0
        novos = []
        try:
            with closing(self._conn()) as conn:
                # [F-529] The write lock comes before the check of what is already
                # stored: only the new events enter the summary.
                sqldb.travar_para_escrita(conn, "events")
                if len(linhas) > EVENTOS_POR_COMANDO and sqldb.motor_da_conexao(conn) == sqldb.MOTOR_SQLITE:
                    # The fingerprints fall all over their index, and the default 2 MB of
                    # cache reads the same pages again: with 690 thousand events stored, 38 ms
                    # per capture against 25 ms with 32 MB (2026-12-22). Released on close.
                    conn.execute("PRAGMA cache_size=-32000")
                for n in range(0, len(linhas), EVENTOS_POR_COMANDO):
                    lote = self._ainda_nao_gravados(conn, linhas[n:n + EVENTOS_POR_COMANDO])
                    if not lote:
                        continue
                    try:
                        gravados += self._inserir(conn, lote)
                        novos.extend(lote)
                    except Exception:
                        # One bad event does not take the others with it: one at a time.
                        for linha in lote:
                            try:
                                gravados += self._inserir(conn, [linha])
                                novos.append(linha)
                            except Exception:
                                continue
                self._resumir(conn, novos)
                conn.commit()
        except Exception as exc:
            LOG.error("Storing events failed: %s", exc)
            if exigir:
                raise
        return gravados

    @staticmethod
    def _ainda_nao_gravados(conn, linhas):
        """The rows whose fingerprint is not in the table, each one once."""
        por_impressao = {}
        for linha in linhas:
            por_impressao.setdefault(linha[0], linha)
        existentes = set(r[0] for r in conn.execute(
            "SELECT fingerprint FROM events WHERE fingerprint IN (%s)"
            % ", ".join("?" * len(por_impressao)), list(por_impressao)))
        return [linha for fp, linha in por_impressao.items() if fp not in existentes]

    @staticmethod
    def _resumir(conn, linhas):
        """[F-529] A failure of the summary does not lose the events: it is marked to be made again."""
        if not linhas:
            return
        try:
            events_summary.somar(conn, [(ln[2], ln[4], ln[3], ln[5], ln[7]) for ln in linhas])
        except Exception as exc:
            LOG.error("Summary of the events failed, to be made again at the next start: %s", exc)
            events_summary.pedir_de_novo(conn)

    @staticmethod
    def _inserir(conn, linhas):
        """One INSERT with all the rows; returns how many were new."""
        cur = conn.execute(
            "INSERT INTO events (fingerprint, ts, corrected_ts, type, agent_uuid, subject, detail, "
            "severity, clock_offset, capture_id, observed_at, received_at) VALUES %s "
            # A form shared by SQLite and PostgreSQL; it was INSERT OR IGNORE, which only
            # SQLite knows.
            "ON CONFLICT DO NOTHING" % ", ".join(["(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"] * len(linhas)),
            [valor for linha in linhas for valor in linha])
        # cursor.rowcount, not conn.total_changes: the latter is CUMULATIVE for the
        # connection and also counted the events ignored as duplicates. The log had been
        # reporting an inflated number from the start.
        return max(cur.rowcount, 0)

    def timeline(self, inicio=None, fim=None, agent_uuid=None, limit=500,
                 capture_id=None, agentes=None, tipos=None):
        """
        The timeline: everything that happened, in order, for one host or all.

        Sorted by the CORRECTED instant, because it is the only one comparable across
        machines. Without an agent filter, it crosses the hosts list, which is where the
        chaining a single machine does not show appears.

        [REV-033] agentes (several hosts) and tipos (event types) filter in the
        query, before the limit: filtered after it, a report with the ceiling
        reached could hold far fewer events than the ceiling.
        """
        sql = "SELECT * FROM events WHERE 1=1"
        params = []
        if inicio is not None:
            sql += " AND corrected_ts >= ?"
            params.append(float(inicio))
        if fim is not None:
            sql += " AND corrected_ts <= ?"
            params.append(float(fim))
        if agent_uuid:
            sql += " AND agent_uuid = ?"
            params.append(agent_uuid)
        # [F-258] The events of ONE capture: it is the "drill down" of the capture
        # calendar into the list, from the chosen capture.
        if capture_id is not None:
            sql += " AND capture_id = ?"
            params.append(int(capture_id))
        for coluna, valores in (("agent_uuid", agentes), ("type", tipos)):
            if valores is not None:
                valores = sorted(set(str(v) for v in valores))
                if not valores:
                    return []
                sql += " AND %s IN (%s)" % (coluna, ", ".join("?" * len(valores)))
                params.extend(valores)
        # The most RECENT ones, presented in ascending order.
        #
        # The naive form (ORDER BY ASC LIMIT n) returns the OLDEST, and that was
        # what happened: the screen said "the N most recent" and showed the
        # boot processes, from hours before. The effect for the viewer was to
        # conclude the capture had caught nothing of what had just happened,
        # when the events had been stored all along. Worse still, the
        # correlation analyzed that same wrong window and so never
        # found anything.
        #
        # It selects descending to take the end of the line, and reorders
        # ascending to display, because a sequence is only read from past to
        # present.
        sql += " ORDER BY corrected_ts DESC LIMIT ?"
        params.append(int(limit))

        try:
            with closing(self._conn()) as conn:
                saida = []
                for r in conn.execute(sql, params):
                    item = dict(r)
                    try:
                        item["detail"] = json.loads(item.get("detail") or "{}")
                    except Exception:
                        item["detail"] = {}
                    saida.append(item)
                # Back to chronological order for display.
                saida.reverse()
                return saida
        except Exception as exc:
            LOG.error("Reading timeline failed: %s", exc)
            return []

    def daily_rows(self, inicio, fim, agent_uuid=None):
        """
        [F-258] Events of the period, with only what the findings calendar uses.

        No quantity limit: the calendar aggregates the whole month, and cutting
        by count would make whole days vanish precisely on those with the most
        activity. That is why only the light columns, without the detail.

        [REV-041] A generator over the cursor, not a list: the calendar reads the
        rows once, and the list of the month (2.4 million events in the lab)
        took the server to 1.8 GB on each opening of the Timeline and, twice in
        a row, to the OOM killer. Memory now follows the aggregate, not the rows.
        """
        sql = ("SELECT agent_uuid, type, severity, subject, corrected_ts, "
               "capture_id FROM events WHERE corrected_ts >= ? "
               "AND corrected_ts <= ?")
        params = [float(inicio), float(fim)]
        if agent_uuid:
            sql += " AND agent_uuid = ?"
            params.append(agent_uuid)
        sql += " ORDER BY corrected_ts ASC"
        try:
            with closing(self._conn()) as conn:
                cursor = conn.execute(sql, params)
                while True:
                    lote = cursor.fetchmany(5000)
                    if not lote:
                        break
                    for r in lote:
                        yield dict(r)
        except Exception as exc:
            LOG.error("Reading daily rows failed: %s", exc)

    def rows_for_calendar(self, inicio, fim, agent_uuid=None):
        """
        [F-529] What the calendar of findings counts, from the summary.

        Same columns as daily_rows, plus "quantos", the number of events of the
        row. While old events are still being summarized, or for a period that is
        not made of whole intervals, it returns the events themselves.
        """
        try:
            with closing(self._conn()) as conn:
                cursor = events_summary.linhas(conn, inicio, fim, agent_uuid)
                while cursor is not None:
                    lote = cursor.fetchmany(5000)
                    if not lote:
                        return
                    for r in lote:
                        yield dict(r)
        except Exception as exc:
            LOG.error("Reading the summary of the events failed: %s", exc)
            return
        for r in self.daily_rows(inicio, fim, agent_uuid=agent_uuid):
            yield r

    def fill_summary(self, parar=None, lote=20000, pausa=0.05):
        """
        [F-529] Summarizes, in steps, the events stored before the summary existed.

        PARAMETER parar: function that says whether to stop; what is missing
                         continues at the next start.
        PARAMETER pausa: seconds between steps, for the ingestion to write.
        """
        inicio = time.time()
        passos = 0
        try:
            while not (parar and parar()):
                with closing(self._conn()) as conn:
                    situacao = events_summary.preencher(conn, lote)
                if situacao is None:
                    break
                if passos == 0:
                    LOG.info("[EVENTS] Summarizing the events already stored, up to id %d", situacao[1])
                passos += 1
                time.sleep(pausa)
            else:
                return False
        except Exception as exc:
            LOG.error("Summarizing the stored events failed: %s", exc)
            return False
        if passos:
            LOG.info("[EVENTS] Stored events summarized in %.0f s", time.time() - inicio)
        return True

    def stats(self):
        """How many events, of which type, for the panel."""
        try:
            with closing(self._conn()) as conn:
                # [F-531] From the summary: counting 9 million events took 21 s, on every
                # opening of the list of one day.
                por_tipo = events_summary.por_tipo(conn)
                if por_tipo is not None:
                    return {"total": sum(por_tipo.values()), "by_type": por_tipo}
                total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                por_tipo = dict(
                    (r[0], r[1]) for r in conn.execute(
                        "SELECT type, COUNT(*) FROM events GROUP BY type"))
                return {"total": total, "by_type": por_tipo}
        except Exception as exc:
            # None, and not 0: the screen said "0 eventos no total" with 21 in the
            # window when the query failed (unreadable database on 2026-11-20).
            LOG.error("Counting events failed: %s", exc)
            return {"total": None, "by_type": {}}


# ------------------------------------------------------------------------------
# EXTRACTION FROM WHAT IS ALREADY COLLECTED
# ------------------------------------------------------------------------------
# ------------------------------------------------------------------------------
# WHAT DESERVES TO BE IN THE TIMELINE
#
# The capture keeps EVERYTHING, and is still the evidence. The timeline is a
# READING of it, and a reading that includes everything reads nothing.
#
# Measured in use: deriving one event for each process of each capture produced
# ~260 events per minute on a set of four agents, dominated by ephemeral
# system processes (`head`, `sleep`, `sh`, thousands of distinct and
# legitimate runs). The test scenario artifacts were 0.2% of the volume, and any
# time window buried them. The timeline existed, worked, and was useless.
#
# The criterion below does NOT discard information: the process stays in the capture,
# signed and complete. It decides what enters the temporal reading.
# ------------------------------------------------------------------------------
CAMINHOS_NOTAVEIS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/")


def _merece_linha_do_tempo(proc):
    """
    Whether this process says something about the sequence of events.

    What gets in is whatever has an assigned risk, carries a context label,
    talks to the network, or runs from a writable folder. Left out is the
    mundane system process, which is the overwhelming majority and tells nothing
    about ORDER: knowing that `sleep` ran for the thousandth time does not help
    reconstruct an incident.
    """
    if (proc.get("anomaly_score") or 0) > 0:
        return True
    if proc.get("context_tags"):
        return True
    if proc.get("connections"):
        return True

    cmd = (proc.get("cmd") or "")
    executavel = cmd.split()[0] if cmd.split() else ""
    return any(executavel.startswith(d) for d in CAMINHOS_NOTAVEIS)


# Ceiling of the server for the records and for the log lines of one capture: what an agent
# with the default configuration can send (MAX_REGISTROS). The agent may lie, so the server
# has its own, and says how many were left out.
MAX_POR_CAPTURA = 5000


def _lista(valor):
    """The dicts of a list that came from the agent."""
    return [item for item in valor if isinstance(item, dict)] if isinstance(valor, list) else []


def _ate_o_teto(itens, prioridade):
    """(items within the ceiling, in the original order, how many were left out); lower priority goes first."""
    if len(itens) <= MAX_POR_CAPTURA:
        return itens, 0
    ficam = sorted(range(len(itens)), key=lambda i: (prioridade(itens[i]), i))[:MAX_POR_CAPTURA]
    return [itens[i] for i in sorted(ficam)], len(itens) - MAX_POR_CAPTURA


def _registros_ate_o_teto(regs):
    """[F-584] The same, for the records of the probes: the guarantees per user of the agent apply here too."""
    if len(regs) <= MAX_POR_CAPTURA:
        return regs, 0
    from src.core.vigilancia import OUTROS_USUARIOS, RegistrosComReserva
    guarda = RegistrosComReserva(MAX_POR_CAPTURA, lambda uid: uid if isinstance(uid, int) else OUTROS_USUARIOS)
    for reg in regs:
        guarda.guardar(reg, bool(reg.get("gatilho")), str(reg.get("gatilho") or reg.get("tipo")))
    return guarda.em_ordem(), guarda.descartados


def _processos_ate_o_teto(processos):
    """
    [F-686] The processes for the timeline within the ceiling of a capture, with the guarantees
    per user of the records: a user that starts thousands does not push out those of the others.
    """
    if len(processos) <= MAX_POR_CAPTURA:
        return processos, 0
    from src.core.vigilancia import OUTROS_USUARIOS, RegistrosComReserva
    guarda = RegistrosComReserva(MAX_POR_CAPTURA, lambda uid: uid if isinstance(uid, int) else OUTROS_USUARIOS)
    for proc in processos:
        guarda.guardar({"uid": proc.get("uid"), "proc": proc}, risk_level(proc.get("anomaly_score")) == "High", "p")
    return [item["proc"] for item in guarda.em_ordem()], guarda.descartados


# Connections of one process that become events.
MAX_CONEXOES_POR_PROCESSO = 10


def _urgencia_do_log(entrada):
    """auditd first, then journald by its priority (0 emergency, 7 debug)."""
    if entrada.get("fonte") == "auditd":
        return -1
    prioridade = entrada.get("prioridade")
    return prioridade if isinstance(prioridade, int) else 6


def _evento_de_log(entrada, agent_uuid, clock_offset, capture_id):
    """An entry of the logs_do_host block as a timeline event."""
    # Masks again on the server: an old agent sends the message unmasked.
    from src.collectors.logs_do_host import mascarar
    if entrada.get("fonte") == "auditd":
        campos = dict((k, mascarar(v)) for k, v in (entrada.get("campos") or {}).items())
        tipos = [str(t) for t in entrada.get("tipos") or []]
        falhou = (campos.get("res") in ("failed", "0", "no")
                  or campos.get("success") == "no")
        grave = (any(t.startswith(_AUDIT_ANOMALIA) for t in tipos)
                 or (falhou and any(t in _AUDIT_AUTENTICACAO for t in tipos)))
        quem = " ".join("%s=%s" % (k, campos[k]) for k in ("comm", "exe", "acct", "key")
                        if campos.get(k))
        return make_event(
            entrada["ts"], EV_LOG_AUDITD, agent_uuid,
            subject=("%s %s" % ("/".join(tipos), quem)).strip()[:300],
            detail={"fonte": "auditd", "serie": entrada.get("serie"), "campos": campos,
                    "mensagem": mascarar(entrada.get("mensagem") or "")},
            severity="Medium" if grave else "", clock_offset=clock_offset,
            capture_id=capture_id)
    prioridade = int(entrada.get("prioridade") if entrada.get("prioridade") is not None else 6)
    origem = entrada.get("unidade") or entrada.get("ident") or "journald"
    if str(entrada.get("uid") or 0) != "0":
        # [F-661] "logger -t sshd" gives any name: who wrote it goes along.
        quem = ("uid %s, %s" % (entrada["uid"], entrada["programa"]) if entrada.get("programa")
                else "uid %s" % entrada["uid"])
        origem = "%s (%s)" % (origem, quem)
    return make_event(
        entrada["ts"], EV_LOG_JOURNALD, agent_uuid,
        subject=("%s%s: %s" % (origem, "[%s]" % entrada["pid"] if entrada.get("pid") else "",
                               mascarar(entrada.get("mensagem") or "")))[:300],
        detail={"fonte": "journald", "prioridade": prioridade,
                "unidade": entrada.get("unidade"), "ident": entrada.get("ident"),
                "pid": entrada.get("pid"), "uid": entrada.get("uid"), "programa": entrada.get("programa")},
        severity="Medium" if prioridade <= 3 else "", clock_offset=clock_offset,
        capture_id=capture_id)


def _inicio_do_processo(proc, boot, ts_captura):
    """
    (instant of the event, identity of the process) for the timeline.

    Without the start of the kernel the instant is the one at which the process was seen. A
    capture before 2.1.0 still has the start written as text, to the minute, from the same
    source: it does not date the event, but keeps one event per process instead of one per
    capture.
    """
    ticks, texto = proc.get("start_ticks"), proc.get("start_ts_abs")
    marca = "ticks:%s" % ticks if ticks is not None else "text:%s" % texto if texto else ""
    identidade = "%s|%s|%s" % (boot, proc.get("pid"), marca) if marca else ""
    return float(proc.get("start_epoch") or proc.get("first_seen") or ts_captura), identidade


def events_from_capture(payload, agent_uuid, capture_id=None, clock_offset=0.0):
    """
    Derives events from an already existing capture.

    Nothing new is collected: what happens is READING as a sequence what was already
    stored as state. That is why the model can be introduced without touching the
    agent, and why old captures also feed the timeline.

    A process start has its own instant (start_epoch, from the kernel) and therefore
    becomes an event with a measured time. Without it (a capture before 2.1.0, or a
    process that ended before it was read) the event stays at the instant the process
    was seen and says that the start is not known (F-578). A finding has no instant of its own, so it inherits the
    capture one: it is the moment it started being observed, and not when the artifact
    appeared, a distinction the panel must preserve so as not to assert too much.
    """
    eventos = []
    if not payload:
        return eventos

    ts_captura = float(payload.get("timestamp") or time.time())
    from src.core.snapshot_diff import boot_da_captura
    boot = boot_da_captura(payload)

    def _fora(quantos, texto, detalhe=None):
        """One event that says how much of the capture is not on the timeline."""
        if quantos:
            eventos.append(make_event(
                ts_captura, EV_CAPTURE, agent_uuid, subject=texto % quantos,
                detail=dict(detalhe or {}, omitted=quantos), severity="Medium", clock_offset=clock_offset,
                capture_id=capture_id))

    processos, fora = _processos_ate_o_teto([p for p in (payload.get("processes") or {}).values()
                                             if isinstance(p, dict) and _merece_linha_do_tempo(p)])
    _fora(fora, "%d processo(s) fora da linha do tempo, acima do teto do servidor")
    conexoes_fora = 0
    for proc in processos:
        inicio, identidade = _inicio_do_processo(proc, boot, ts_captura)
        detalhe = {"pid": proc.get("pid"), "ppid": proc.get("ppid"),
                   "user": proc.get("username"),
                   "score": proc.get("anomaly_score") or 0,
                   # The signals in full travel with the event: the timeline
                   # shows the reason without reopening the capture.
                   "signals": risk_summary(proc.get("anomaly_score"))}
        if identidade:
            detalhe["start_id"] = identidade
        if not proc.get("start_epoch"):
            detalhe["start_unknown"] = True
        eventos.append(make_event(
            inicio, EV_PROCESS_START, agent_uuid,
            subject=(proc.get("cmd") or "")[:300], detail=detalhe,
            # Severity comes from the LEVEL of the present signals. The previous cut
            # (score >= 70) read a bit field as a magnitude and marked as
            # High every defunct process (128), while a deleted binary
            # running from /dev/shm (8+2=10) went in with no severity at all.
            severity=(risk_level(proc.get("anomaly_score")) or ""),
            clock_offset=clock_offset, capture_id=capture_id))

        # Instant of the CAPTURE, when the connection was seen. Until 2026-11-23 the
        # connection went in with the process start: that of a service started
        # days before showed days earlier in the timeline (AUD-024B). The exact
        # instant of the connection is not collected; the detail says so.
        conexoes_fora += max(0, len(proc.get("connections") or []) - MAX_CONEXOES_POR_PROCESSO)
        for conexao in (proc.get("connections") or [])[:MAX_CONEXOES_POR_PROCESSO]:
            eventos.append(make_event(
                ts_captura, EV_CONNECTION, agent_uuid, subject=str(conexao),
                detail={"pid": proc.get("pid"), "cmd": (proc.get("cmd") or "")[:200],
                        "observed_at_capture": True},
                clock_offset=clock_offset, capture_id=capture_id))

        # [F-515] Connections already open when the capture began: only for a program in a
        # writable folder, where they decide the correlation; for the others the same
        # connection would repeat in the timeline at every capture.
        if any(p.startswith(tuple(CAMINHOS_NOTAVEIS)) for p in (proc.get("cmd") or "").split()):
            conexoes_fora += max(0, len(proc.get("established") or []) - MAX_CONEXOES_POR_PROCESSO)
            for conexao in (proc.get("established") or [])[:MAX_CONEXOES_POR_PROCESSO]:
                eventos.append(make_event(
                    ts_captura, EV_CONNECTION, agent_uuid, subject=str(conexao),
                    detail={"pid": proc.get("pid"), "cmd": (proc.get("cmd") or "")[:200],
                            "observed_at_capture": True, "already_open": True},
                    clock_offset=clock_offset, capture_id=capture_id))

    _fora(conexoes_fora, "%d conexao(oes) fora da linha do tempo, alem das 10 primeiras de cada processo")

    # [C-155] Records from outside the window: each one with the instant the
    # kernel saw it. What triggered escalation comes out as Medium.
    bloco = payload.get("eventos_entre_capturas") or {}
    regs, fora = _registros_ate_o_teto([r for r in _lista(bloco.get("registros")) if r.get("ts")])
    _fora(fora, "%d registro(s) entre capturas fora da linha do tempo, acima do teto do servidor",
          {"with_trigger": sum(1 for r in _lista(bloco.get("registros")) if r.get("gatilho"))})
    for reg in regs:
        eventos.append(make_event(
            reg.get("ts"), EV_KERNEL, agent_uuid,
            subject=("%s: %s %s %s" % (reg.get("descricao") or reg.get("tipo"),
                                       reg.get("comm") or "", reg.get("arquivo") or "",
                                       reg.get("args") or "")).strip()[:300],
            detail={"pid": reg.get("pid"), "ppid": reg.get("ppid"), "uid": reg.get("uid"),
                    "tipo": reg.get("tipo"), "comm": reg.get("comm"), "gatilho": reg.get("gatilho"),
                    "fora_da_janela": True},
            severity="Medium" if reg.get("gatilho") else "",
            clock_offset=clock_offset, capture_id=capture_id))

    # journald and auditd records of the capture interval, each one with its
    # own instant.
    entradas, fora = _ate_o_teto([e for e in _lista((payload.get("logs_do_host") or {}).get("entradas"))
                                  if e.get("ts")], _urgencia_do_log)
    _fora(fora, "%d linha(s) de log do host fora da linha do tempo, acima do teto do servidor")
    for entrada in entradas:
        try:
            eventos.append(_evento_de_log(entrada, agent_uuid, clock_offset, capture_id))
        except (TypeError, ValueError):
            continue

    for f in (payload.get("findings") or []):
        if not isinstance(f, dict):
            continue
        eventos.append(make_event(
            ts_captura, EV_FINDING, agent_uuid,
            subject=(f.get("title") or "")[:300],
            detail={"source": f.get("source"), "technique": f.get("technique"),
                    "target": f.get("target"),
                    "observed_only": True},
            severity=f.get("severity") or "",
            clock_offset=clock_offset, capture_id=capture_id))

        # A PERSISTENCE finding is also a persistence event, and not only
        # a generic finding. Without this line, persistence detection
        # (systemd, cron, ld.so.preload) only existed as finding.raised, and the
        # temporal correlation rule that depends on EV_PERSISTENCE
        # ("the cron showed up right after the shell opened") never had material to
        # run in use: the event type it reads was not produced.
        #
        # The instant of the artifact, when known (mtime in the evidence), is more
        # precise than that of the capture: it is when the artifact was created, not when
        # it started being observed. The ordering rule benefits from that.
        if f.get("source") == "persistence":
            meta = (f.get("evidence") or {}).get("meta") or {}
            datas = {}
            for nome in ("mtime", "ctime"):
                try:
                    datas[nome] = float(meta.get(nome) or 0)
                except (TypeError, ValueError):
                    datas[nome] = 0.0    # an unreadable date does not bring the capture down
            # [F-642] The most recent of the two: the owner of the file sets the date of
            # modification, and not the one of the inode. A date after the capture is not true.
            quando = max([d for d in datas.values() if d <= ts_captura + 60] or [0]) or ts_captura
            eventos.append(make_event(
                quando, EV_PERSISTENCE, agent_uuid,
                subject=(f.get("target") or f.get("title") or "")[:300],
                detail={"technique": f.get("technique"),
                        "title": f.get("title"),
                        "from_mtime": bool(datas["mtime"]), "mtime": datas["mtime"] or None,
                        "ctime": datas["ctime"] or None},
                severity=f.get("severity") or "",
                clock_offset=clock_offset, capture_id=capture_id))

    eventos.append(make_event(
        ts_captura, EV_CAPTURE, agent_uuid,
        subject="captura #%s" % (capture_id or "?"),
        detail={"processes": len(payload.get("processes") or {}),
                "findings": len(payload.get("findings") or [])},
        clock_offset=clock_offset, capture_id=capture_id))

    # [C-157] Everything that came from this capture was OBSERVED at its instant,
    # even what happened before (the kernel records from outside the window).
    for ev in eventos:
        ev["observed_at"] = ts_captura
    return eventos


# ------------------------------------------------------------------------------
# [C-156] TIMELINE INFERRED FROM THE SERIES OF CAPTURES
# ------------------------------------------------------------------------------
# Enough of a process to compare it with the next capture (src/core/snapshot_diff.py).
_CAMPOS_DA_SERIE = ("pid", "ppid", "cmd", "start_ticks", "exe_path", "uid", "username", "anomaly_score",
                    "detection_reasons", "start_ts_abs", "duration_str")
# Ceiling of each kind per capture: a reboot ends every process at once.
MAX_INFERIDOS = 200
# Findings waiting for a capture in which their collector finishes, per agent, in memory.
MAX_PENDENTES = 1000


def compactar_para_serie(payload):
    """Payload with only what diff_snapshots reads; kept in memory between two captures."""
    if not isinstance(payload, dict):
        return None
    processos = {}
    for chave, proc in (payload.get("processes") or {}).items():
        if isinstance(proc, dict):
            processos[chave] = dict((c, proc.get(c)) for c in _CAMPOS_DA_SERIE if proc.get(c) is not None)
    campos = ("fingerprint", "source", "title", "severity", "target", "technique", "coletor")
    achados = [dict((c, f.get(c)) for c in campos) for f in (payload.get("findings") or []) if isinstance(f, dict)]
    desfecho = [d for d in (payload.get("collector_outcome") or []) if isinstance(d, dict)]
    from src.core.snapshot_diff import boot_da_captura
    return {"timestamp": payload.get("timestamp"), "boot_id": boot_da_captura(payload),
            "processes": processos, "findings": achados,
            "collector_outcome": desfecho}


def events_inferred_from_series(anterior, atual, agent_uuid, capture_id=None, clock_offset=0.0,
                                capture_id_anterior=None):
    """
    Events between two consecutive captures of the same agent that only the
    comparison shows. A process that appeared already has its own event (start
    instant); here go the process that ended, the one whose command line or
    executable changed, and the finding that stopped showing (it may have been
    removed to cover tracks: it is reported as gone, not as fixed). Each event is
    dated at the later capture and carries the interval in the detail.
    """
    from src.core.snapshot_diff import diff_snapshots, texto_do_criterio
    if not anterior or not atual or not anterior.get("processes") or not atual.get("processes"):
        return []
    try:
        ts_antes = float(anterior.get("timestamp") or 0)
        ts_depois = float(atual.get("timestamp") or 0)
    except (TypeError, ValueError):
        return []
    if not ts_antes or not ts_depois or ts_antes >= ts_depois:
        return []
    diff = diff_snapshots(anterior, atual)
    base = {"inferencia": "serie", "entre": [ts_antes, ts_depois], "captura_anterior": capture_id_anterior}
    if diff["identity"]["boot"] or diff["identity"]["pelo_programa"]:
        base["criterio"] = texto_do_criterio(diff["identity"])
    eventos = []

    def _ev(o_que, subject, extra, severidade=""):
        detail = dict(base)
        detail["o_que"] = o_que
        detail.update(extra)
        eventos.append(make_event(ts_depois, EV_INFERRED, agent_uuid, subject=subject, detail=detail,
                                  severity=severidade, clock_offset=clock_offset, capture_id=capture_id,
                                  observed_at=ts_depois))

    for proc in diff["processes"]["disappeared"][:MAX_INFERIDOS]:
        if not proc.get("cmd"):
            continue
        _ev("processo encerrado", proc["cmd"][:300],
            {"pid": proc.get("pid"), "ppid": proc.get("ppid"), "user": proc.get("user"),
             "score": proc.get("alert_score") or 0})
    for proc in diff["processes"]["changed"][:MAX_INFERIDOS]:
        mudou = proc.get("changes") or {}
        _ev("processo alterado", (proc.get("cmd") or "")[:300],
            {"pid": proc.get("pid"), "user": proc.get("user"), "mudancas": sorted(mudou),
             "antes": dict((k, str(v.get("antes"))[:200]) for k, v in mudou.items()),
             "score": proc.get("alert_score") or 0},
            severidade="Medium" if ("cmd" in mudou or "exe_path" in mudou) else "")
    for f in diff["findings"]["gone"][:MAX_INFERIDOS]:
        _ev("achado deixou de aparecer", (f.get("title") or "")[:300],
            {"source": f.get("source"), "target": f.get("target"), "technique": f.get("technique"),
             "severidade_anterior": f.get("severity")})
    # [F-569] Only what the older capture had: what it could not check was already said.
    sem_conferir = [f for f in diff["findings"]["unchecked"] if f["nao_conferido"]["em"] == "depois"]
    # [F-687] What went past the ceiling of each kind, and the findings that no longer fit in memory.
    fora = (sum(max(0, len(itens) - MAX_INFERIDOS) for itens in (
        diff["processes"]["disappeared"], diff["processes"]["changed"], diff["findings"]["gone"], sem_conferir))
        + int(atual.get("pendentes_fora") or 0))
    if fora:
        _ev("diferencas fora da linha do tempo", "%d diferenca(s) entre as duas capturas fora da linha do tempo, "
            "acima do teto do servidor; a comparacao das duas mostra todas" % fora, {"omitted": fora}, "Medium")
    for f in sem_conferir[:MAX_INFERIDOS]:
        _ev("achado nao conferido", (f.get("title") or "")[:300],
            {"source": f.get("source"), "target": f.get("target"), "technique": f.get("technique"),
             "severidade_anterior": f.get("severity"), "nao_conferido": f["nao_conferido"]})
    return eventos


class SerieDeCapturas(object):
    """
    Last capture of each agent, compacted, for the inferred events of the next one.

    carregar_anterior(agent_uuid, snap_id) returns (id, payload) of the capture
    before snap_id, or None; it is used only when the memory does not have it
    (server restart, first capture of the agent since the start).
    """

    def __init__(self, carregar_anterior=None, max_agentes=5000):
        import threading
        self._carregar = carregar_anterior
        self._ultima = {}
        self._max = max_agentes
        self._trava = threading.Lock()

    def eventos(self, agent_uuid, snap_id, payload, clock_offset=0.0):
        atual = compactar_para_serie(payload)
        if atual is None or not atual.get("processes"):
            return []
        with self._trava:
            guardada = self._ultima.get(agent_uuid)
        if guardada is None or guardada[0] >= snap_id:
            guardada = None
            if self._carregar is not None:
                try:
                    lida = self._carregar(agent_uuid, snap_id)
                except Exception:
                    lida = None
                if lida and lida[1]:
                    guardada = (lida[0], compactar_para_serie(lida[1]))
        if guardada:
            from src.core.snapshot_diff import achados_pendentes
            pendentes = achados_pendentes(guardada[1], atual)
            atual["achados_pendentes"] = pendentes[:MAX_PENDENTES]
            atual["pendentes_fora"] = len(pendentes) - len(atual["achados_pendentes"])
        with self._trava:
            if len(self._ultima) >= self._max and agent_uuid not in self._ultima:
                self._ultima.pop(next(iter(self._ultima)))
            # A capture handled again never takes the place of a newer one.
            if (self._ultima.get(agent_uuid) or (0,))[0] <= snap_id:
                self._ultima[agent_uuid] = (snap_id, atual)
        if not guardada:
            return []
        return events_inferred_from_series(guardada[1], atual, agent_uuid, snap_id, clock_offset,
                                           capture_id_anterior=guardada[0])
