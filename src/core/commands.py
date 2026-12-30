# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/commands.py
# DESCRIPTION: Command queue the analyst fills and the agent drains.
#
# DIRECTION OF TRAFFIC (deliberate):
#              The server never opens a connection to an agent. The agent asks
#              whether there is anything for it and writes the result back.
#              Everything flows agent to server.
#
#              That is not a limitation, it is the safer design: the inspected
#              host needs no inbound port and no listening service, so the tool
#              does not add attack surface to the very machine under
#              investigation, and it keeps working for agents behind NAT or a
#              restrictive firewall, which is the normal case.
#
# WHY QUEUED:  A command is a request, not an order executed at a distance. It
#              waits until the agent comes asking, is delivered once, and its
#              outcome is recorded, so there is always an auditable trail of who
#              asked for what and what happened.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import time
import logging
from contextlib import closing

from src.core import sqldb

LOG = logging.getLogger("Commands")

# Accepted commands. A closed list on purpose: the server does not tell the agent to
# run arbitrary text, only planned and auditable actions.
CMD_COLLECT = "collect"          # on-demand capture
CMD_CHAOS_COLLECT = "chaos"      # test scenario and capture (lab only)
CMD_RESTART = "restart"          # restarts the agent itself
# [F-217] Change of capture cadence (capture_every, idle_mode). The agent
# validates again, writes to its own config.yaml and rereads the configuration.
CMD_CADENCE = "cadence"
# [C-060] Compliance assessment by OpenSCAP, with the requested profile; the
# agent checks the profile against the content installed on the host.
CMD_SCAP = "scap"

# [C-115] A burst of captures of a collection plan. Only the plan task requests it.
CMD_PLAN = "plan"

ALLOWED = (CMD_COLLECT, CMD_CHAOS_COLLECT, CMD_RESTART, CMD_CADENCE, CMD_SCAP, CMD_PLAN)

ST_PENDING = "PENDING"
ST_SENT = "SENT"
ST_DONE = "DONE"
ST_FAILED = "FAILED"
# Cancelled by the operator before going out to the agent. It is an outcome of its own, and
# not a deletion: the row stays, with who cancelled and when. Removing the row
# would hide that the request ever existed, and the value of this queue is precisely the
# trail of who asked for what.
ST_CANCELLED = "CANCELLED"

# Text written by expire_stuck; report() accepts replacing it with the outcome
# that arrives late.
RESULTADO_SEM_RETORNO = ("sem retorno do agente (provavel reinicio durante a "
                         "execucao)")

# A command forgotten in the queue cannot run days later, when the
# context that motivated it no longer exists.
DEFAULT_TTL = 3600

# Maximum time a command can stay delivered without an outcome. An on-demand
# capture takes a few minutes; past this limit the realistic hypothesis is not
# "still running", but that the agent died, was restarted or runs a
# version that does not even understand the request. Better to tell the analyst than to show
# indefinitely a running state that does not exist.
STUCK_LIMIT = 600

# How long to wait for the outcome before redelivering the request. It must be larger
# than the longest planned run (the test scenario runs for 300s), otherwise
# the server would redeliver a command that is simply in progress, and the
# agent would answer "already done" when it had not even finished.
RETRY_AFTER = 420

# Ceiling of waiting requests per agent. Guards against burst queuing:
# in use, about 30 commands ended up in the queue of an agent during
# troubleshooting and all ran in sequence when it came back, with the
# operator having no way to stop them through the interface.
MAX_PENDING_PER_AGENT = 10


class CommandRefused(Exception):
    """
    Request refused at the queue ENTRY.

    Refusing is better than deduplicating silently: the operator clicked expecting
    an action, and needs to know it was not queued and why. Deduplicating
    silently would be one more source of divergence between what the screen shows and what
    the system will do.
    """

    def __init__(self, mensagem, existing_id=None):
        Exception.__init__(self, mensagem)
        self.existing_id = existing_id


class DuplicateCommand(CommandRefused):
    """There is already a request of the same type waiting or running on this agent."""


class QueueLimitReached(CommandRefused):
    """The agent has already accumulated too many waiting requests."""


class CommandQueue(object):
    """Command queue per agent, filled by the analyst."""

    def __init__(self, db_path, ttl=DEFAULT_TTL,
                 max_pending=MAX_PENDING_PER_AGENT):
        self.db_path = db_path
        self.ttl = ttl
        self.max_pending = max_pending
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.db_path)

    def _init_schema(self):
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS agent_commands (
                    id {ID_AUTO},
                    agent_uuid TEXT NOT NULL,
                    command TEXT NOT NULL,
                    params TEXT,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    created_at REAL NOT NULL,
                    delivered_at REAL,
                    finished_at REAL,
                    result TEXT,
                    requested_by TEXT
                )
            """))
            conn.execute("CREATE INDEX IF NOT EXISTS idx_cmd_agent "
                         "ON agent_commands(agent_uuid, status)")
            conn.commit()

    # --------------------------------------------------------------------------
    # LADO DO ANALISTA
    # --------------------------------------------------------------------------
    def enqueue(self, agent_uuid, command, params=None, requested_by=""):
        """
        Records a request for an agent.

        Refuses commands outside the planned list: the server must not be able
        to tell the agent to run anything, even if the interface is
        compromised.

        Also refuses duplicates and bursts, raising CommandRefused. Repeating a
        request that is already in flight is not harmless: a test scenario
        replants itself on top of itself and loses the scene, and a restart takes the
        agent down in the middle of a capture.
        """
        if command not in ALLOWED:
            raise ValueError("command not allowed: %s" % command)

        with closing(self._conn()) as conn:
            sqldb.travar_para_escrita(conn, "agent_commands")      # [AUD-030]
            # The same type already in flight for the same agent is almost always a mistake:
            # a repeated click, or a new attempt during slowness. The
            # SENT state enters the check because delivered is not finished; when the
            # agent dies with the request in hand, what frees the turn is
            # expire_stuck, not a second stacked request.
            ativo = conn.execute(
                "SELECT id FROM agent_commands WHERE agent_uuid = ? "
                "AND command = ? AND status IN (?, ?) "
                "ORDER BY id DESC LIMIT 1",
                # [C-115] The next burst of a plan waits while the current one runs.
                (agent_uuid, command, ST_PENDING, ST_PENDING if command == CMD_PLAN else ST_SENT)).fetchone()
            if ativo:
                raise DuplicateCommand(
                    "ja existe um '%s' aguardando ou em execucao neste agente"
                    % command, existing_id=ativo["id"])

            # Ceiling per agent: blocks the burst even when the requests are of
            # different types, a case dedup alone would let through.
            aguardando = conn.execute(
                "SELECT COUNT(*) FROM agent_commands "
                "WHERE agent_uuid = ? AND status = ?",
                (agent_uuid, ST_PENDING)).fetchone()[0]
            if aguardando >= self.max_pending:
                raise QueueLimitReached(
                    "o agente ja tem %d pedido(s) aguardando, teto de %d; "
                    "limpe a fila antes de enfileirar outro"
                    % (aguardando, self.max_pending))

            novo_id = sqldb.inserir(
                conn,
                "INSERT INTO agent_commands (agent_uuid, command, params, "
                "status, created_at, requested_by) VALUES (?, ?, ?, ?, ?, ?)",
                (agent_uuid, command, json.dumps(params or {}), ST_PENDING,
                 time.time(), requested_by or ""))
            conn.commit()
            return novo_id

    def cancel(self, command_id, requested_by=""):
        """
        Cancels a request that is still WAITING. Returns True if it cancelled.

        Never touches a request already delivered: when the agent has the order in
        hand, the server has no way to undo it, and pretending it cancelled would leave the
        screen lying about what will happen on the host. A lost SENT is
        closed by expire_stuck, which is what can tell slowness from death.

        Idempotent: cancelling again returns False with no effect, so a repeated
        click or a page reload causes no harm.
        """
        quem = requested_by or "operador"
        try:
            with closing(self._conn()) as conn:
                cur = conn.execute(
                    "UPDATE agent_commands SET status = ?, finished_at = ?, "
                    "result = ? WHERE id = ? AND status = ?",
                    (ST_CANCELLED, time.time(),
                     "cancelado por %s antes da entrega" % quem,
                     command_id, ST_PENDING))
                conn.commit()
                return cur.rowcount > 0
        except Exception as exc:
            LOG.error("Cancelling command %s failed: %s", command_id, exc)
            return False

    def clear_pending(self, agent_uuid, requested_by=""):
        """
        Cancels everything WAITING on this agent and returns how many.

        It is the recovery button: when the queue clogs, the operator needs
        to be able to empty it from the screen itself, without touching the database from outside, which
        was the only way out during the incident.
        """
        quem = requested_by or "operador"
        try:
            with closing(self._conn()) as conn:
                cur = conn.execute(
                    "UPDATE agent_commands SET status = ?, finished_at = ?, "
                    "result = ? WHERE agent_uuid = ? AND status = ?",
                    (ST_CANCELLED, time.time(),
                     "fila limpa por %s" % quem, agent_uuid, ST_PENDING))
                conn.commit()
                return cur.rowcount
        except Exception as exc:
            LOG.error("Clearing queue of %s failed: %s", agent_uuid, exc)
            return 0

    def clear_all_pending(self, requested_by=""):
        """
        [UX-032] Cancels everything WAITING on all agents and returns how
        many. It does not touch what was already delivered (SENT).
        """
        quem = requested_by or "operador"
        try:
            with closing(self._conn()) as conn:
                cur = conn.execute(
                    "UPDATE agent_commands SET status = ?, finished_at = ?, "
                    "result = ? WHERE status = ?",
                    (ST_CANCELLED, time.time(), "fila limpa por %s" % quem, ST_PENDING))
                conn.commit()
                return cur.rowcount
        except Exception as exc:
            LOG.error("Clearing every queue failed: %s", exc)
            return 0

    def list_for(self, agent_uuid=None, limit=50, status_in=None, command=None):
        """
        Command history, for the panel to show what was requested.

        command: only this kind of request, chosen in SQL as well (F-715).
        status_in: accepted states. [AUD-153] The filter goes in SQL, before
        LIMIT: filtered afterwards, an old pending request vanished behind 200
        finished ones.
        """
        sql = "SELECT * FROM agent_commands"
        params, condicoes = [], []
        if agent_uuid:
            condicoes.append("agent_uuid = ?")
            params.append(agent_uuid)
        if command:
            condicoes.append("command = ?")
            params.append(command)
        if status_in:
            condicoes.append("status IN (%s)" % ", ".join("?" for _ in status_in))
            params.extend(status_in)
        if condicoes:
            sql += " WHERE " + " AND ".join(condicoes)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        try:
            with closing(self._conn()) as conn:
                return [dict(r) for r in conn.execute(sql, params)]
        except Exception as exc:
            LOG.error("Listing commands failed: %s", exc)
            return []

    def ultimos(self, command=None):
        """[F-712] {agent: its most recent request (of one kind)}, in a single query for every host."""
        filtro = "WHERE command = ? " if command else ""
        try:
            with closing(self._conn()) as conn:
                return dict((r["agent_uuid"], dict(r)) for r in conn.execute(
                    "SELECT * FROM agent_commands WHERE id IN (SELECT MAX(id) FROM agent_commands "
                    + filtro + "GROUP BY agent_uuid)", (command,) if command else ()))
        except Exception as exc:
            LOG.error("Listing the last commands failed: %s", exc)
            return {}

    def pendentes_por_agente(self):
        """[F-712, F-779] {agent: requests waiting for it to ask}, in a single query."""
        try:
            with closing(self._conn()) as conn:
                return dict((r[0], r[1]) for r in conn.execute(
                    "SELECT agent_uuid, COUNT(*) FROM agent_commands WHERE status = ? GROUP BY agent_uuid",
                    (ST_PENDING,)))
        except Exception as exc:
            LOG.error("Counting the pending commands failed: %s", exc)
            return {}

    # --------------------------------------------------------------------------
    # AGENT SIDE (it asks; the server never calls)
    # --------------------------------------------------------------------------
    def take_for(self, agent_uuid):
        """
        Delivers the pending commands of an agent and marks them as sent.

        Called when the AGENT asks. Expired commands are discarded instead of
        delivered, so as not to run late a request whose reason has already
        passed.
        """
        agora = time.time()
        entregues = []
        try:
            with closing(self._conn()) as conn:
                # [AUD-030] Two simultaneous check-ins of the same agent read the
                # same pending rows and delivered the command twice.
                sqldb.travar_para_escrita(conn, "agent_commands")
                # Delivers what never went out AND what went out but had no outcome for
                # more than RETRY_AFTER. Without redelivery, an agent that died
                # right after receiving would take the request with it, silently. The
                # duplication this could cause is blocked on the other side:
                # the agent records what it already ran and reconfirms without repeating.
                linhas = conn.execute(
                    "SELECT id, command, params, created_at FROM agent_commands "
                    "WHERE agent_uuid = ? AND (status = ? OR "
                    "(status = ? AND delivered_at < ?)) ORDER BY id ASC",
                    (agent_uuid, ST_PENDING, ST_SENT,
                     agora - RETRY_AFTER)).fetchall()

                for linha in linhas:
                    if agora - linha["created_at"] > self.ttl:
                        conn.execute(
                            "UPDATE agent_commands SET status = ?, finished_at = ?, "
                            "result = ? WHERE id = ?",
                            (ST_FAILED, agora, "expired before the agent asked",
                             linha["id"]))
                        continue
                    try:
                        params = json.loads(linha["params"] or "{}")
                    except Exception:
                        params = {}
                    entregues.append({"id": linha["id"],
                                      "command": linha["command"],
                                      "params": params})
                    conn.execute(
                        "UPDATE agent_commands SET status = ?, delivered_at = ? "
                        "WHERE id = ?", (ST_SENT, agora, linha["id"]))
                conn.commit()
        except Exception as exc:
            LOG.error("Delivering commands failed: %s", exc)
        return entregues

    def report(self, command_id, ok, result="", agent_uuid=None):
        """
        Records the outcome reported by the agent.

        With agent_uuid, it only closes the command of that agent. Until 2026-11-20 the
        update was by id only, and a compromised agent could close or
        rewrite the result of another host's command.

        The result closes the trail: who asked, when it was delivered and what
        happened, which is the minimum for an action to be auditable.

        Only closes a DELIVERED (SENT) command or one expire_stuck closed for lack
        of a reply: the outcome that arrives late replaces "no reply".
        Until 2026-11-20 any state was overwritten (a DONE became FAILED,
        a CANCELLED became DONE, a never-delivered PENDING got a result).

        Returns True when the outcome was stored.
        """
        try:
            with closing(self._conn()) as conn:
                sql = ("UPDATE agent_commands SET status = ?, finished_at = ?, "
                       "result = ? WHERE id = ? AND (status = ? OR "
                       "(status = ? AND result = ?))")
                params = [ST_DONE if ok else ST_FAILED, time.time(),
                          str(result)[:2000], command_id, ST_SENT, ST_FAILED,
                          RESULTADO_SEM_RETORNO]
                if agent_uuid:
                    sql += " AND agent_uuid = ?"
                    params.append(agent_uuid)
                cur = conn.execute(sql, params)
                conn.commit()
                if cur.rowcount == 0:
                    LOG.warning("Outcome for command %s refused: not delivered, "
                                "already closed or not of agent %s",
                                command_id, agent_uuid)
                    return False
                return True
        except Exception as exc:
            LOG.error("Recording command %s outcome failed: %s", command_id, exc)
            return False

    def expire_stuck(self, limite=STUCK_LIMIT):
        """
        Closes delivered commands that never reported an outcome.

        It happens when the agent is restarted or dies in the middle of the run: the
        request stays "running" forever and the analyst never knows whether it ran.
        Marking it failed with the reason is more honest than leaving a state
        that matches nothing.
        """
        limiar = time.time() - limite
        try:
            with closing(self._conn()) as conn:
                cur = conn.execute(
                    "UPDATE agent_commands SET status = ?, finished_at = ?, "
                    "result = ? WHERE status = ? AND delivered_at < ?",
                    (ST_FAILED, time.time(), RESULTADO_SEM_RETORNO,
                     ST_SENT, limiar))
                conn.commit()
                return cur.rowcount
        except Exception as exc:
            LOG.error("Expiring stuck commands failed: %s", exc)
            return 0

    def pending_count(self, agent_uuid):
        """How many requests are still waiting for the agent to ask."""
        try:
            with closing(self._conn()) as conn:
                return conn.execute(
                    "SELECT COUNT(*) FROM agent_commands WHERE agent_uuid = ? "
                    "AND status = ?", (agent_uuid, ST_PENDING)).fetchone()[0]
        except Exception:
            return 0
