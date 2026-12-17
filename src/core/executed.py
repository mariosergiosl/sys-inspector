# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/executed.py
# DESCRIPTION: Local record of the commands this agent has already run.
#
# WHY:         Reliable command delivery has only two possible forms, and
#              both alone are bad:
#
#              - AT MOST once: the server marks it as delivered at the moment
#                it answers. If the agent dies right after, nobody runs it and the
#                request is lost.
#              - AT LEAST once: the server only closes the request when it receives
#                a confirmation, and redelivers while it does not. Nothing is lost,
#                but a confirmation lost on the network makes the same command run
#                twice.
#
#              For an action that CHANGES the inspected host, running twice is not
#              acceptable: it would plant the test scenario on top of itself,
#              or restart the agent in the middle of a capture.
#
#              The way out is not to choose: deliver at least once AND make the
#              execution idempotent. The agent notes what it already ran; if the same
#              request comes back, it recognizes it, confirms again and does NOT run it.
#              That way nothing is lost and nothing runs twice.
#
# WHERE:       The record lives on the agent, next to the local database, because it is the agent
#              that knows what it actually ran. Keeping it on the server would be
#              trusting again the network already admitted to be unreliable.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time
import logging
from contextlib import closing

from src.core import sqldb

LOG = logging.getLogger("Executed")

# How long the memory is kept. It must comfortably cover any
# redelivery window; past that, the server gave up on the request long ago and
# keeping the record would only make the table grow without serving anyone.
RETENCAO = 86400


class ExecutionLedger(object):
    """Remembers which commands were already run by THIS agent."""

    def __init__(self, db_path, retencao=RETENCAO):
        self.db_path = db_path
        self.retencao = retencao
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.db_path)

    def _init_schema(self):
        try:
            with closing(self._conn()) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS executed_commands (
                        command_id INTEGER PRIMARY KEY,
                        command TEXT,
                        finished_at REAL NOT NULL,
                        result TEXT
                    )
                """)
                conn.commit()
        except Exception as exc:
            LOG.error("Ledger schema failed: %s", exc)

    def already_done(self, command_id):
        """
        Says whether this request was already run, returning the previous result.

        Returning the result matters: it lets the agent reconfirm to the server
        exactly what happened the first time, instead of answering something
        generic about a run it did not repeat.
        """
        if command_id is None:
            return None
        try:
            with closing(self._conn()) as conn:
                # An expired record does not count, as in the cleanup of remember(); and
                # an existing record always returns text, even with a null
                # result, so "already run" never becomes "run" (AUD-024B).
                linha = conn.execute(
                    "SELECT result FROM executed_commands "
                    "WHERE command_id = ? AND finished_at >= ?",
                    (command_id, time.time() - self.retencao)).fetchone()
                return (linha["result"] or "") if linha else None
        except Exception as exc:
            LOG.error("Ledger lookup failed: %s", exc)
            # When in doubt, let it run. Losing a request is worse than the
            # remote possibility of repeating it when the record itself
            # is unreachable.
            return None

    def remember(self, command_id, command, result=""):
        """Notes that this request was run, with what it resulted in."""
        if command_id is None:
            return
        try:
            with closing(self._conn()) as conn:
                conn.execute(
                    "INSERT INTO executed_commands "
                    "(command_id, command, finished_at, result) "
                    "VALUES (?, ?, ?, ?) "
                    # A form shared by SQLite and PostgreSQL; it was
                    # INSERT OR REPLACE, which only SQLite knows.
                    "ON CONFLICT(command_id) DO UPDATE SET "
                    "command = excluded.command, "
                    "finished_at = excluded.finished_at, "
                    "result = excluded.result",
                    (command_id, command, time.time(), str(result)[:2000]))
                conn.execute("DELETE FROM executed_commands WHERE finished_at < ?",
                             (time.time() - self.retencao,))
                conn.commit()
        except Exception as exc:
            LOG.error("Ledger write failed: %s", exc)
