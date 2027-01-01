# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/database.py
# DESCRIPTION: Core Database Manager for Sys-Inspector v0.80
#              Handles SQLite persistence, Queue logic, and Retention Policy.
#
# FEATURES:
#   - Automatic Schema Creation (Agents + Snapshots).
#   - Count-based Retention (Circular Buffer logic).
#   - Storage of Encrypted Blobs (Zero-Knowledge at rest).
#   - Queue Management for Agent Mode (PENDING/SENT status).
#   - Compatibility with Legacy Controllers (status column).
#   - [FIX v0.90.02] Moved PRAGMA WAL to init only to reduce locks.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time
import os
import shutil
import json
import logging
from contextlib import closing

from src.core import risk
from src.core import screen_data, sqldb
from src.core.entrada_do_agente import (sanear_metricas, sanear_resumo_achados,
                                        inteiro_tolerante, numero_finito, real_tolerante)

# DEFAULT_DB_PATH = "data/sys_inspector.db"
DEFAULT_DB_PATH = "/var/lib/sys-inspector/sys_inspector.db"
DEFAULT_RETENTION_COUNT = 100

# Capture types. Storing the type is what lets cleanup tell the cheap
# from the probative: an idle agent heartbeat can be discarded early, a
# full capture is evidence and must not vanish by automatic policy. Without the
# stored type, any retention treats both the same, and the operator chooses between
# keeping too many heartbeats or deleting evidence along with them.
CAPTURE_IDLE = "idle"      # idle state heartbeat, fixed cost and size
CAPTURE_FULL = "full"      # full capture: eBPF, inventory, findings
CAPTURE_CHAOS = "chaos"    # capture right after planting the test scenario
# [AUD-117] Full capture triggered by a trigger: kept apart, so the
# cleanup of periodic captures does not take it along.
CAPTURE_ESCALATION = "escalation"
CAPTURE_TYPES = (CAPTURE_IDLE, CAPTURE_FULL, CAPTURE_CHAOS, CAPTURE_ESCALATION)

# Tombstone: the content of a capture deleted by retention or already confirmed by the
# server. The ROW stays, with digest, previous digest and custody, so the chain
# stays verifiable; only the payload leaves. A marker and not NULL because the
# json_blob column is NOT NULL since the original schema, and rebuilding the table on databases
# already in use would be a risky migration. Until 2026-11-20 there were two different
# tombstones (NULL in retention, which failed with IntegrityError, and this marker on the
# agent) and a raw DELETE in insert_snapshot that broke the chain: a single source now.
TOMBSTONE = '{"_purged": true}'

# SQL condition of "the capture still has content". Every query that needs
# to tell content from tombstone uses this one, and not "json_blob IS NOT NULL", which
# let the agent tombstone pass as content.
HAS_PAYLOAD = "(json_blob IS NOT NULL AND json_blob != '%s')" % TOMBSTONE


# Seconds the server spends confirming stored captures in one contact: well below the 15
# an agent waits for the whole answer.
PRAZO_DA_CONFIRMACAO = 5.0

# [F-484] Why a capture was lost on the agent before delivery.
PERDA_POR_TAMANHO = "queue_size"     # the queue passed storage.max_pending_mb
PERDA_POR_DISCO = "low_disk"         # less than storage.min_free_mb free on the disk
PERDA_POR_LIMITE_DO_SERVIDOR = "capture_size"  # above MAX_CORPO_BYTES: no server would take it
PERDA_POR_CONTAGEM = "count_ceiling"  # erased by the count ceiling of 2.0.3 or older

# Ceiling of a request body, on the server and on the agent, which does not send above it.
MAX_CORPO_BYTES = 256 * 1024 * 1024

# [F-591] Free space inside the file from which the agent compacts it, and seconds between two times.
SOBRA_PARA_ENCOLHER = 64 * 1024 * 1024
INTERVALO_PARA_ENCOLHER = 3600

# Defaults of the undelivered queue, when config.yaml does not carry the keys.
DEFAULT_MAX_PENDING_MB = 1024
DEFAULT_MIN_FREE_MB = 512


def apagar_detalhe_do_indice(conn, ids):
    """
    Removes the encrypted detail from the vulnerability index of the captures that
    became tombstones (purged or archived); the counts stay (AUD-190).
    Without the table (database older than the index), does nothing.
    """
    ids = [int(i) for i in ids or []]
    if not ids or "vuln_index" not in sqldb.tabelas(conn):
        return 0
    feitas = 0
    for i in range(0, len(ids), 500):
        lote = ids[i:i + 500]
        feitas += conn.execute("UPDATE vuln_index SET detalhe = NULL WHERE capture_id IN (%s)"
                               % ",".join("?" * len(lote)), lote).rowcount or 0
    return feitas


def eh_alerta(score, findings_summary):
    """
    [F-261] Whether a capture is an alert: a finding OR a signal of Medium level or higher.

    Until 2026-10-09 any signal bit was enough (`score > 0`), including those of
    Info and Low level that every active host raises all the time: DNS resolution,
    sshd credential change, renamed file, ephemeral listening port.
    Measured on the three lab VMs: 45 of 45 captures marked as alert,
    and a mark that always lights up separates nothing. Decision the same
    day: a common finding does not raise an alert, and the separation is by NATURE (Info is
    inventory, Low is routine activity), never by frequency, because a planted
    persistence that is in every capture cannot become "common".

    Uses the findings summary that already travels with the capture, so it applies equally on the
    agent, on the server and for captures of agents older than this rule.

    PARAMETER score: anomaly_score used as alert_score (bits of risk.SINAIS).
    PARAMETER findings_summary: {"Info": n, "Low": n, "Medium": n, ...} or None.
    """
    resumo = findings_summary or {}
    for nivel in (risk.SEV_MEDIUM, risk.SEV_HIGH, risk.SEV_CRITICAL):
        try:
            if int(resumo.get(nivel) or 0) > 0:
                return True
        except (TypeError, ValueError):
            continue
    return risk.rank(score) >= risk.SEVERITY_ORDER[risk.SEV_MEDIUM]


# Columns the calendar reads from each capture (get_calendar_rows and
# get_calendar_rows_before use the same assembly).
CALENDARIO_SELECT = ("SELECT id, agent_uuid, timestamp, capture_type, findings_summary, "
                     "captured_at, snapshot_id FROM snapshots "
                     "LEFT JOIN capture_instants ON snapshot_id = id")


def _numeros_tolerantes(linha, reais, inteiros):
    """
    [REV-022] Numeric columns of a row made safe for the screens.

    None stays None (no capture yet, or a column added later): the screens show
    "not recorded" for it. Any other value that is not a finite number becomes 0.
    """
    for coluna in reais:
        if linha.get(coluna) is not None:
            linha[coluna] = real_tolerante(linha.get(coluna))
    for coluna in inteiros:
        if linha.get(coluna) is not None:
            linha[coluna] = inteiro_tolerante(linha.get(coluna))


def _json_ou(bruto, padrao):
    """JSON stored in a text column; unreadable or empty returns the default."""
    if not bruto:
        return padrao
    try:
        valor = json.loads(bruto)
    except Exception:
        return padrao
    return valor if isinstance(valor, type(padrao)) or padrao is None else padrao


def causa_de_pasta_sem_escrita(pasta):
    """
    [REV-046] Why a folder does not accept writes, or None when it does.

    A real write (create and remove a file) and not os.access: an I/O error
    only shows when the disk is touched.
    """
    import errno
    import tempfile
    try:
        fd, nome = tempfile.mkstemp(prefix=".si-escrita-", dir=pasta or ".")
        os.close(fd)
        os.unlink(nome)
        return None
    except OSError as exc:
        motivos = {errno.EROFS: "read-only file system",
                   errno.EIO: "I/O error on the disk",
                   errno.ENOSPC: "no space left on the disk",
                   errno.EACCES: "permission denied",
                   errno.EPERM: "permission denied"}
        return motivos.get(exc.errno, str(exc))


def agent_id_da_pasta(pasta):
    """
    Agent UUID kept in .agent_id, created on the first call. Raises when it
    cannot be written: init-agent does not enroll an identity that would not last.
    """
    import uuid
    id_file = os.path.join(pasta, ".agent_id")
    if os.path.exists(id_file):
        with open(id_file, "r") as f:
            existing = f.read().strip()
            if existing:
                return existing
    new_id = str(uuid.uuid4())
    with open(id_file, "w") as f:
        f.write(new_id)
    return new_id


class DatabaseManager:
    def __init__(self, db_path=None, max_snapshots=DEFAULT_RETENTION_COUNT,
                 estado_dir=None):
        self.db_path = db_path if db_path else DEFAULT_DB_PATH
        self.max_snapshots = max_snapshots
        # [F-484] Limits of the undelivered queue, set by proteger_fila when
        # there is a server to deliver to. 0: no server, only the count ceiling.
        self.max_pending_mb = 0
        self.min_free_mb = 0
        self._encolher_desde = None         # None: the database is not the one of an agent
        # Last capture asked to the server in get_confirmed_candidates.
        self._ultimo_a_confirmar = 0
        self.logger = logging.getLogger("DBManager")
        # Folder of the local state (.agent_id, generated keys). On SQLite it is that of the
        # database file, as it always was; with PostgreSQL the destination is an
        # address, and the folder comes from whoever creates the DatabaseManager.
        self.motor = sqldb.motor_do_destino(self.db_path)
        if self.motor == sqldb.MOTOR_SQLITE:
            self.estado_dir = os.path.dirname(self.db_path) or "."
        else:
            self.estado_dir = estado_dir or os.path.dirname(DEFAULT_DB_PATH)

        # Engine of the destination checked before creating a folder or file.
        sqldb.conferir_destino(self.db_path)

        # Ensure data directory exists
        db_dir = self.estado_dir
        if db_dir and not os.path.exists(db_dir):
            try:
                os.makedirs(db_dir, exist_ok=True)
            except PermissionError:
                self.logger.critical(f"Permission denied creating directory: {db_dir}")
                raise

        # Stable identity of the local agent, shared by every mode
        # (snapshot/daemon/live/server) that receives this DatabaseManager.
        self.agent_id = self._load_or_create_agent_id()

        self._init_db()

    def _load_or_create_agent_id(self):
        """
        Reads (or creates and persists) a stable agent UUID, written next to the
        database file. Keeps the identity across restarts and unifies the
        agent_uuid used by every mode.
        """
        import uuid
        try:
            return agent_id_da_pasta(self.estado_dir)
        except Exception as e:
            # Fallback: an ephemeral id if it cannot be persisted.
            self.logger.warning(f"Could not persist .agent_id: {e}")
            return str(uuid.uuid4())

    def _get_conn(self):
        """Creates a database connection with Row factory enabled."""
        # [FIX v0.90.02] Removed PRAGMA from here to avoid re-locking WAL mode
        # Timeout helps with concurrency
        return sqldb.conectar(self.db_path)

    def _init_db(self):
        """Creates the schema if it does not exist."""
        try:
            with closing(self._get_conn()) as conn:
                # [FIX v0.90.02] Set WAL mode ONCE during initialization
                sqldb.preparar(conn)

                # 1. Agents Table
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS agents (
                        uuid TEXT PRIMARY KEY,
                        hostname TEXT,
                        ip_address TEXT,
                        os_info TEXT,
                        status TEXT DEFAULT 'OFFLINE',
                        last_seen {DATA_HORA} DEFAULT CURRENT_TIMESTAMP
                    )
                """))

                # 2. Snapshots Table
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS snapshots (
                        id {ID_AUTO},
                        agent_uuid TEXT NOT NULL,
                        timestamp REAL NOT NULL,

                        -- Hot Columns
                        cpu_avg REAL DEFAULT 0,
                        mem_used_mb INTEGER DEFAULT 0,
                        pids_count INTEGER DEFAULT 0,
                        alert_score INTEGER DEFAULT 0,
                        is_alert {LOGICO} DEFAULT 0,

                        -- Payload
                        json_blob TEXT NOT NULL,
                        synced {LOGICO} DEFAULT 0,

                        FOREIGN KEY(agent_uuid) REFERENCES agents(uuid)
                    )
                """))

                # 2.1 Chain of custody: digest of the capture and of its predecessor,
                # in clear on purpose, to verify the integrity and the
                # continuity of the series without decrypting anything.
                # ALTER guarded by try: databases created before this version
                # get the columns without losing the data already collected.
                for column, ctype in (("digest", "TEXT"),
                                      ("previous_digest", "TEXT"),
                                      ("custody", "TEXT"),
                                      # Count of findings by severity, in
                                      # clear: lets you triage all hosts
                                      # ("which host is worst?") without
                                      # decrypting capture by capture.
                                      # It keeps numbers, never the content.
                                      ("findings_summary", "TEXT"),
                                      # Which TYPE of capture this is. Without it the
                                      # database does not tell a cheap heartbeat
                                      # from a full eBPF capture, and any
                                      # cleanup treats both the same: it either keeps
                                      # too many heartbeats, or deletes evidence
                                      # along with them. It is what makes granular retention
                                      # possible, and what lets the timeline
                                      # say what each point cost.
                                      ("capture_type", "TEXT"),
                                      # When the content became a tombstone. Before,
                                      # only retention created the column, and the
                                      # agent tombstone had no date.
                                      ("purged_at", "REAL"),
                                      # Result of the custody check
                                      # done by the server at storage time.
                                      ("custody_check", "TEXT"),
                                      # Cold archiving: file that keeps the
                                      # content and its SHA-256.
                                      ("archive_file", "TEXT"),
                                      ("archive_sha256", "TEXT"),
                                      # [F-484] Capture lost on the agent before
                                      # delivery: JSON with the reason and the
                                      # instant. NULL in every other row.
                                      ("loss", "TEXT"),
                                      # Size of the content, to bound the
                                      # undelivered queue without reading it.
                                      ("payload_bytes", "INTEGER")):
                    # Checks before altering (sqldb.adicionar_coluna): the
                    # ALTER only runs when the column is missing, and a real
                    # error is no longer swallowed as "already exists".
                    try:
                        sqldb.adicionar_coluna(conn, "snapshots", column, ctype)
                    except Exception as exc:
                        self.logger.warning("Column snapshots.%s: %s"
                                            % (column, exc))

                # 3. Indexes
                # Agent FQDN, in clear like the other inventory
                # metadata. ALTER guarded: old databases get the column.
                for coluna, tipo in (("fqdn", "TEXT"), ("cycle_seconds", "INTEGER"),
                                     ("host_uptime", "INTEGER"),
                                     ("agent_uptime", "INTEGER"),
                                     ("clock_offset", "REAL"),
                                     ("clock_measured", "INTEGER"),
                                     # [F-227] All the names and all the
                                     # addresses of the host, in JSON. A host
                                     # shows with different names in different
                                     # systems, and in a forensic piece that is
                                     # what ties it to the report.
                                     ("hostnames", "TEXT"),
                                     ("ip_addresses", "TEXT"),
                                     # Agent capabilities. The column used to be
                                     # created by ALTER inside each read
                                     # and write (AUD-030): DDL in a read
                                     # path, with a write lock on every
                                     # opening of the hosts screen.
                                     ("capabilities", "TEXT"),
                                     # [F-217] Cadence in force on the agent.
                                     ("capture_every", "INTEGER"),
                                     # ID and VERSION_ID of os-release, for
                                     # the OVAL product of each host.
                                     ("os_id", "TEXT"),
                                     ("os_version_id", "TEXT"),
                                     ("idle_mode", "INTEGER"),
                                     # [C-107 to C-113] Last heartbeat,
                                     # accumulated state of the file alarms
                                     # and capture suggestions (suggest mode).
                                     ("heartbeat", "TEXT"),
                                     ("alarmes", "TEXT"),
                                     ("sugestoes", "TEXT")):
                    try:
                        sqldb.adicionar_coluna(conn, "agents", coluna, tipo)
                    except Exception as exc:
                        self.logger.warning("Column agents.%s: %s"
                                            % (coluna, exc))

                # [C-110, C-116] Heartbeat series (vitals, health, network) and
                # escalation adjustments per agent (C-112).
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS heartbeats (
                        id {ID_AUTO},
                        agent_uuid TEXT NOT NULL,
                        received_at REAL NOT NULL,
                        data TEXT NOT NULL
                    )
                """))
                conn.execute("CREATE INDEX IF NOT EXISTS idx_hb_agent_ts "
                             "ON heartbeats(agent_uuid, received_at)")
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS agent_settings (
                        agent_uuid TEXT PRIMARY KEY,
                        ajustes TEXT NOT NULL,
                        updated_at REAL,
                        updated_by TEXT
                    )
                """))

                # Agent labels (environment, criticality, owner) to group
                # and filter the hosts. A table of its own: 'agents' is rewritten on
                # every check-in.
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS agent_labels (
                        agent_uuid TEXT PRIMARY KEY,
                        etiquetas TEXT NOT NULL,
                        updated_at REAL,
                        updated_by TEXT
                    )
                """))

                # [C-049] Reference machine of each agent: the capture it is compared
                # with, who chose it, when, and the digest of that capture.
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS reference_machines (
                        agent_uuid TEXT PRIMARY KEY,
                        ref_agent_uuid TEXT NOT NULL,
                        ref_capture_id INTEGER NOT NULL,
                        ref_digest TEXT,
                        updated_at REAL,
                        updated_by TEXT
                    )
                """))

                # [F-530] Instant of each capture, outside the custody record.
                conn.execute(sqldb.ddl(screen_data.TABELA_DO_INSTANTE))
                conn.execute("CREATE INDEX IF NOT EXISTS idx_snap_synced ON snapshots(synced)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_snap_agent_ts ON snapshots(agent_uuid, timestamp)")

                conn.commit()
        except Exception as e:
            # [REV-046] SQLite says "locking protocol" or "disk I/O error" when the
            # folder is read-only or the disk fails; the cause goes in the log.
            causa = (causa_de_pasta_sem_escrita(self.estado_dir)
                     if self.motor == sqldb.MOTOR_SQLITE else None)
            if causa:
                self.logger.critical("Schema Initialization Failed: %s (the folder %s does not accept "
                                     "writes: %s)", e, self.estado_dir, causa)
            else:
                self.logger.critical(f"Schema Initialization Failed: {e}")
            raise

    # --------------------------------------------------------------------------
    # WRITE OPERATIONS
    # --------------------------------------------------------------------------
    def get_last_digest(self, agent_uuid="local"):
        """
        Digest of the last capture of this agent, which will be the previous link of the
        next one. None when there is no predecessor yet.
        """
        try:
            with closing(self._get_conn()) as conn:
                cursor = conn.execute(
                    "SELECT digest FROM snapshots WHERE agent_uuid = ? "
                    "AND digest IS NOT NULL ORDER BY id DESC LIMIT 1",
                    (agent_uuid,))
                row = cursor.fetchone()
                return row[0] if row else None
        except Exception as e:
            self.logger.error(f"Get Last Digest Failed: {e}")
            return None

    def get_custody_chain(self, agent_uuid="local"):
        """
        Series of custody records of the agent, in chronological order, to
        verify whether any capture was removed or reordered.
        """
        try:
            with closing(self._get_conn()) as conn:
                cursor = conn.execute(
                    "SELECT custody FROM snapshots WHERE agent_uuid = ? "
                    "AND custody IS NOT NULL ORDER BY id ASC", (agent_uuid,))
                return [json.loads(r[0]) for r in cursor if r[0]]
        except Exception as e:
            self.logger.error(f"Get Custody Chain Failed: {e}")
            return []

    @staticmethod
    def _anteriores(conn, agent_uuid, before_id):
        """
        Ids of the captures of the agent before this one, from the newest back. They come
        from the index alone: a condition on the row makes SQLite read every capture of
        the host, 30 seconds with 14 thousand of them (2026-12-31).
        """
        while True:
            ids = [r[0] for r in conn.execute(
                "SELECT id FROM snapshots WHERE agent_uuid = ? AND id < ? "
                "ORDER BY id DESC LIMIT 50", (agent_uuid, before_id)).fetchall()]
            if not ids:
                return
            for ident in ids:
                yield ident
            before_id = ids[-1]

    def get_previous_custody(self, agent_uuid, before_id):
        """
        Custody of the capture before `before_id` of the same agent, or None.
        It is the link the new capture is checked against.

        [F-484] A loss declared late (a capture erased by an older version) is
        stored after newer captures and is not the end of the chain: from the
        last delivered capture on, only a loss that continues the chain counts.
        The same goes for a capture stored late by the server (gravada_depois).

        Asked at every capture stored: only the rows from the newest back to that last
        delivered capture are read.
        """
        try:
            with closing(self._get_conn()) as conn:
                textos = []
                for ident in self._anteriores(conn, agent_uuid, before_id):
                    texto, perda, check = conn.execute(
                        "SELECT custody, loss, custody_check FROM snapshots WHERE id = ?",
                        (ident,)).fetchone() or (None, None, None)
                    if texto is None:
                        continue
                    textos.append(texto)
                    if perda is None and '"gravada_depois": true' not in (check or ""):
                        break
                fim = None
                for texto in reversed(textos):
                    registro = json.loads(texto)
                    if fim is None or registro.get("previous_digest") == fim.get("digest"):
                        fim = registro
                return fim
        except Exception as e:
            self.logger.error(f"Get Previous Custody Failed: {e}")
            return None

    def chega_fora_de_ordem(self, agent_uuid, registro):
        """
        Whether the captures of this agent already stored end in another link than the
        one this custody record points to. Asked only for an entry whose write failed
        before: until then the order of arrival is the order of the chain. Raises on
        failure, so the entry waits instead of being stored in the wrong place.
        """
        with closing(self._get_conn()) as conn:
            proximo = (conn.execute("SELECT MAX(id) FROM snapshots").fetchone()[0] or 0) + 1
        fim = self.get_previous_custody(agent_uuid, proximo)
        return bool(fim and fim.get("digest") != (registro or {}).get("previous_digest"))

    def refazer_elo_seguinte(self, agent_uuid, digest, refazer):
        """
        Stores again the check of the captures that point to this digest.

        PARAMETER refazer: function that receives the stored check and returns the new
            one, or None to leave it. Returns how many changed.
        """
        with closing(self._get_conn()) as conn:
            mudaram = 0
            for ident, bruto in conn.execute(
                    "SELECT id, custody_check FROM snapshots WHERE agent_uuid = ? "
                    "AND previous_digest = ? AND custody_check IS NOT NULL",
                    (agent_uuid, digest)).fetchall():
                novo = refazer(json.loads(bruto))
                if novo is not None:
                    conn.execute("UPDATE snapshots SET custody_check = ? WHERE id = ?",
                                 (json.dumps(novo), ident))
                    mudaram += 1
            conn.commit()
            return mudaram

    def get_custody_by_digest(self, agent_uuid, digest):
        """Custody of the capture of this agent with that digest, or None."""
        if not digest:
            return None
        try:
            with closing(self._get_conn()) as conn:
                row = conn.execute(
                    "SELECT custody FROM snapshots WHERE agent_uuid = ? AND digest = ? "
                    "ORDER BY id LIMIT 1", (agent_uuid, digest)).fetchone()
                return json.loads(row[0]) if row and row[0] else None
        except Exception as e:
            self.logger.error(f"Get Custody By Digest Failed: {e}")
            return None

    def get_custody_problems(self, desde=0):
        """
        [F-511] Captures of every host, with id after "desde", stored with a custody problem
        or without the check: {"ultimo": highest id read, "linhas": [...]}. None on failure.
        """
        try:
            with closing(self._get_conn()) as conn:
                ultimo = conn.execute("SELECT MAX(id) FROM snapshots").fetchone()[0] or 0
                linhas = conn.execute(
                    "SELECT id, agent_uuid, timestamp, custody, custody_check FROM snapshots "
                    "WHERE id > ? AND id <= ? AND (custody_check IS NULL OR custody_check LIKE ?) "
                    "ORDER BY id", (int(desde), ultimo, '%"problemas": ["%')).fetchall()
            return {"ultimo": ultimo, "linhas": [
                {"id": r[0], "agent_uuid": r[1], "collected_at": r[2],
                 "custody": json.loads(r[3]) if r[3] and r[4] else None,
                 "check": json.loads(r[4]) if r[4] else None} for r in linhas]}
        except Exception as e:
            self.logger.error(f"Get Custody Problems Failed: {e}")
            return None

    def contar_capturas_por_host(self):
        """[F-511] {agent_uuid: captures stored, tombstones included}."""
        try:
            with closing(self._get_conn()) as conn:
                return dict((r[0], r[1]) for r in conn.execute(
                    "SELECT agent_uuid, COUNT(*) FROM snapshots GROUP BY agent_uuid").fetchall())
        except Exception as e:
            self.logger.error(f"Count Captures Failed: {e}")
            return {}

    def set_custody_check(self, snap_id, resultado):
        """Stores the custody check result of a capture."""
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("UPDATE snapshots SET custody_check = ? WHERE id = ?",
                             (json.dumps(resultado), snap_id))
                conn.commit()
                return True
        except Exception as e:
            self.logger.error(f"Set Custody Check Failed: {e}")
            return False

    def set_custody_timestamp(self, snap_id, carimbo, conferencia):
        """
        Stores the RFC 3161 stamp in custody.timestamp_authority and its check
        result in custody_check.carimbo, in a single transaction. The
        record signed by the agent had this field as None; the signature check
        puts it back to None before verifying.
        """
        try:
            with closing(self._get_conn()) as conn:
                r = conn.execute("SELECT custody, custody_check FROM snapshots WHERE id = ?",
                                 (snap_id,)).fetchone()
                if not r or not r[0]:
                    return False
                registro = json.loads(r[0])
                registro["timestamp_authority"] = carimbo
                check = json.loads(r[1]) if r[1] else {}
                check["carimbo"] = conferencia
                conn.execute("UPDATE snapshots SET custody = ?, custody_check = ? WHERE id = ?",
                             (json.dumps(registro), json.dumps(check), snap_id))
                conn.commit()
                return True
        except Exception as e:
            self.logger.error(f"Set Custody Timestamp Failed: {e}")
            return False

    def capturas_sem_carimbo(self, desde, limite):
        """[F-781] Ids, after this one, of the captures whose time stamp was asked for and never came."""
        with closing(self._get_conn()) as conn:
            return [int(r[0]) for r in conn.execute(
                "SELECT id FROM snapshots WHERE id > ? AND custody_check LIKE ? ORDER BY id LIMIT ?",
                (int(desde), '%"carimbo": {"estado": "pendente"%', int(limite))).fetchall()]

    def get_custody_of(self, snap_id):
        """(custody, check at storage time) of a capture; Nones if there is none."""
        try:
            with closing(self._get_conn()) as conn:
                r = conn.execute("SELECT custody, custody_check FROM snapshots "
                                 "WHERE id = ?", (snap_id,)).fetchone()
            if not r:
                return None, None

            def _j(bruto):
                try:
                    return json.loads(bruto) if bruto else None
                except Exception:
                    return None
            return _j(r[0]), _j(r[1])
        except Exception as e:
            self.logger.error(f"Get Custody Of Failed: {e}")
            return None, None

    def get_custody_rows(self, agent_uuid, desde=None, ate=None, limite=None):
        """
        Captures of an agent for the check screen: id, when the server
        stored it, whether the content still exists, the custody and the check done at
        storage time. In chronological order. Optional period and limit go to
        SQL (AUD-191).
        """
        condicoes, params = ["agent_uuid = ?"], [agent_uuid]
        if desde is not None:
            condicoes.append("timestamp >= ?")
            params.append(float(desde))
        if ate is not None:
            condicoes.append("timestamp <= ?")
            params.append(float(ate))
        teto = ""
        if limite is not None:
            teto = " LIMIT ?"
            params.append(int(limite))
        try:
            with closing(self._get_conn()) as conn:
                saida = []
                for r in conn.execute(
                        "SELECT id, timestamp, custody, custody_check, "
                        "CASE WHEN " + HAS_PAYLOAD + " THEN 1 ELSE 0 END, archive_file, loss "
                        "FROM snapshots WHERE " + " AND ".join(condicoes) + " ORDER BY id ASC" + teto,
                        tuple(params)):
                    def _j(bruto):
                        try:
                            return json.loads(bruto) if bruto else None
                        except Exception:
                            return None
                    saida.append({"id": r[0], "collected_at": r[1],
                                  "custody": _j(r[2]), "check": _j(r[3]),
                                  "has_payload": bool(r[4]),
                                  "archive_file": r[5], "loss": _j(r[6])})
                return saida
        except Exception as e:
            self.logger.error(f"Get Custody Rows Failed: {e}")
            return []

    def insert_snapshot(self, encrypted_bundle, agent_uuid="local", metrics=None,
                        custody=None, findings_summary=None,
                        capture_type=CAPTURE_FULL, loss=None, gravada_depois=False):
        """
        Stores a capture. Returns its id, or None when the write failed.

        PARAMETER gravada_depois: the write failed before and later captures of the
            agent are already stored. The row is dated by the capture and marked, so
            it goes back to its place in the chain of custody.

        PARAMETER loss: [F-484] {"reason", "lost_at"} of a capture the agent
            lost before delivery. The row keeps custody and summary, with the
            tombstone in place of the content and the capture instant of the
            agent, so it does not pass for the latest capture of the host.
        """
        # [REV-022] Metrics and the findings summary travel outside the encrypted
        # envelope and come from the agent: only known keys and finite numbers are
        # stored. A text value used to blank the panel for every host.
        metrics = sanear_metricas(metrics)
        findings_summary = sanear_resumo_achados(findings_summary)

        # Prepare JSON before lock
        blob_json = TOMBSTONE if loss else json.dumps(encrypted_bundle)
        agora = time.time()
        instante = agora
        if loss or gravada_depois:
            capturada = numero_finito((custody or {}).get("captured_at"))
            instante = min(capturada, agora) if capturada else agora
        self._devolver_espaco()

        try:
            with closing(self._get_conn()) as conn:
                # 1. Upsert Agent
                conn.execute("""
                    INSERT INTO agents (uuid, hostname, last_seen, status)
                    VALUES (?, ?, CURRENT_TIMESTAMP, 'ONLINE')
                    ON CONFLICT(uuid) DO UPDATE SET
                        last_seen=CURRENT_TIMESTAMP,
                        status='ONLINE'
                """, (agent_uuid, "unknown"))

                # 2. Insert Snapshot
                snap_id = sqldb.inserir(conn, """
                    INSERT INTO snapshots (
                        agent_uuid, timestamp,
                        cpu_avg, mem_used_mb, pids_count, alert_score, is_alert,
                        json_blob, synced, digest, previous_digest, custody,
                        findings_summary, capture_type,
                        loss, purged_at, payload_bytes, custody_check
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    agent_uuid,
                    instante,
                    metrics.get('cpu', 0),
                    metrics.get('mem', 0),
                    metrics.get('pids', 0),
                    metrics.get('score', 0),
                    1 if eh_alerta(metrics.get('score', 0), findings_summary) else 0,
                    blob_json,
                    (custody or {}).get('digest'),
                    (custody or {}).get('previous_digest'),
                    json.dumps(custody) if custody else None,
                    json.dumps(findings_summary) if findings_summary else None,
                    capture_type or CAPTURE_FULL,
                    json.dumps(loss) if loss else None,
                    agora if loss else None,
                    0 if loss else len(blob_json),
                    json.dumps({"gravada_depois": True}) if gravada_depois else None
                ))
                screen_data.guardar_instante(conn, snap_id, json.dumps(custody) if custody else None)
                # Keeps the id of the freshly inserted row to return to the caller
                # (before it returned True, which made the log show "ID: True").
                # The id comes from sqldb.inserir, which on SQLite is lastrowid.

                # 3. Count ceiling, by TOMBSTONE. Until 2026-11-20 it was a
                # DELETE of the whole row: measured in the lab, each agent
                # kept exactly max_snapshots rows and the old ids
                # vanished, breaking the chain of custody linked by digest.
                # Now only the content leaves; the row, the digest and the link stay.
                # max_snapshots <= 0 turns the ceiling off (the server uses
                # RetentionPolicy, which has age, size and a per-agent quota).
                # [F-484] With a server to deliver to, the ceiling only frees what
                # was delivered. Until 2026-12-22 it also erased captures still
                # waiting, with no log line: 150 captures with the server down
                # lost 50, and the server showed a broken chain.
                # Delivered is not stored either: until 2026-12-29 the ceiling erased
                # what was delivered and not confirmed, and a capture the server could
                # not write was lost at both ends. With a server, it only covers a
                # capture without digest, which can never be confirmed.
                if self.max_snapshots and self.max_snapshots > 0:
                    conn.execute(
                        "UPDATE snapshots SET json_blob = ?, purged_at = ?, payload_bytes = 0 "
                        "WHERE id IN (SELECT id FROM snapshots "
                        "WHERE agent_uuid = ? AND " + HAS_PAYLOAD + " "
                        "ORDER BY id DESC LIMIT " + sqldb.SEM_LIMITE + " OFFSET ?)"
                        + (" AND synced = 1 AND digest IS NULL" if self.max_pending_mb else ""),
                        (TOMBSTONE, time.time(), agent_uuid,
                         self.max_snapshots))
                perdidas = (self._limitar_fila(conn, agent_uuid)
                            if self.max_pending_mb and not loss else [])

                conn.commit()
                if perdidas:
                    self.logger.warning(
                        "[QUEUE] %d undelivered capture(s) lost: the local queue reached its "
                        "limit (%s). The custody records stay and go to the server as a "
                        "declared loss. Delivered and waiting for the confirmation of the "
                        "server: %d. Oldest id: %s",
                        len(perdidas), perdidas[0][1], sum(1 for p in perdidas if p[2]),
                        min(p[0] for p in perdidas))
                return snap_id
        except Exception as e:
            self.logger.error(f"Insert Failed: {e}")
            return None

    # --------------------------------------------------------------------------
    # UNDELIVERED QUEUE (F-484)
    # --------------------------------------------------------------------------
    def proteger_fila(self, max_pending_mb, min_free_mb=0):
        """
        Turns on the protection of the captures not delivered yet.

        Called by the agent when there is a server configured. With
        max_pending_mb = 0 the count ceiling goes back to covering every capture,
        which is right for an agent with no server: nothing there will ever be
        delivered.

        Captures that 2.0.3 or older erased before delivery are found here and
        marked as lost, so the server receives their custody record too.
        """
        self.max_pending_mb = max(0, float(max_pending_mb or 0))
        self.min_free_mb = max(0, float(min_free_mb or 0))
        if self.motor == sqldb.MOTOR_SQLITE and self._encolher_desde is None:
            self._encolher_desde = 0.0
        if not self.max_pending_mb or self.motor != sqldb.MOTOR_SQLITE:
            self.max_pending_mb = 0
            return
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("CREATE INDEX IF NOT EXISTS idx_snap_fila ON snapshots"
                             "(agent_uuid, synced, id, payload_bytes)")
                # Delivered captures count for the limit until the server confirms
                # them; earlier versions did not keep their size up to date.
                conn.execute("UPDATE snapshots SET payload_bytes = CASE WHEN " + HAS_PAYLOAD
                             + " THEN LENGTH(json_blob) ELSE 0 END WHERE agent_uuid = ? "
                             "AND synced = 1 AND (payload_bytes IS NULL OR (payload_bytes > 0 "
                             "AND purged_at IS NOT NULL))", (self.agent_id,))
                antigas = [r[0] for r in conn.execute(
                    "SELECT id FROM snapshots WHERE agent_uuid = ? AND synced = 0 "
                    "AND payload_bytes IS NULL ORDER BY id", (self.agent_id,))]
                perdidas = 0
                for ident in antigas:
                    blob, removida = conn.execute(
                        "SELECT json_blob, purged_at FROM snapshots WHERE id = ?",
                        (ident,)).fetchone()
                    if blob == TOMBSTONE:
                        perdidas += 1
                        conn.execute("UPDATE snapshots SET payload_bytes = 0, loss = ? WHERE id = ?",
                                     (json.dumps({"reason": PERDA_POR_CONTAGEM,
                                                  "lost_at": removida}), ident))
                    else:
                        conn.execute("UPDATE snapshots SET payload_bytes = ? WHERE id = ?",
                                     (len(blob or ""), ident))
                conn.commit()
            if perdidas:
                self.logger.warning("[QUEUE] %d capture(s) erased before delivery by an earlier "
                                    "version; they will be declared to the server", perdidas)
        except Exception as e:
            self.logger.error("Protecting the undelivered queue failed: %s", e)

    def _livre_no_disco_mb(self):
        """Free space, in MB, on the disk that holds the database; None if unknown."""
        try:
            return shutil.disk_usage(self.estado_dir).free / 1048576.0
        except Exception:
            return None

    def _devolver_espaco(self):
        """
        [F-591] Gives back to the disk the space that the removed captures left in the file.

        Only on the agent, when most of the file is empty and the disk has room for the copy
        that VACUUM makes, at most once in INTERVALO_PARA_ENCOLHER.
        """
        agora = time.monotonic()
        if self._encolher_desde is None or (
                self._encolher_desde and agora - self._encolher_desde < INTERVALO_PARA_ENCOLHER):
            return False
        try:
            with closing(self._get_conn()) as conn:
                total, sobra = sqldb.tamanho(conn)
                if sobra < SOBRA_PARA_ENCOLHER or sobra * 2 < total:
                    return False
                self._encolher_desde = agora
                livre = self._livre_no_disco_mb()
                if livre is None or livre * 1048576 < (total - sobra) * 2.2:
                    return False
                sqldb.compactar(conn)
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.logger.info("[QUEUE] Local database compacted: %d MB back to the disk", sobra // 1048576)
            return True
        except Exception as e:
            self.logger.warning("[QUEUE] Could not compact the local database: %s", e)
            return False

    def _limitar_fila(self, conn, agent_uuid):
        """
        Keeps the undelivered queue inside its limits, dropping the oldest.

        Two limits: max_pending_mb for the whole queue and, when the disk has less
        than min_free_mb free, no more than max_snapshots captures, which is what
        older versions always kept. The newest capture is never dropped.

        A capture delivered and not confirmed counts too, and leaves first: the
        server has it, although it did not say yet that it is stored. Its loss is
        declared like the others; the server keeps the content if it has it.
        Returns [(id, reason, delivered)] of what was lost.
        """
        teto = self.max_pending_mb * 1048576.0
        livre = self._livre_no_disco_mb() if self.min_free_mb else None
        if livre is not None:
            # [F-591] The free pages of the file are room for the next captures too. Without them,
            # a file that had grown kept the disk short, and captures were dropped in every round.
            livre += sqldb.tamanho(conn)[1] / 1048576.0
        aperto = livre is not None and livre < self.min_free_mb
        somado, perdidas = 0, []
        for n, (ident, tamanho, entregue) in enumerate(conn.execute(
                "SELECT id, payload_bytes, synced FROM snapshots WHERE agent_uuid = ? "
                "AND synced IN (0, 1) AND payload_bytes > 0 AND (synced = 0 OR digest IS NOT NULL) "
                "ORDER BY synced, id DESC", (agent_uuid,)).fetchall()):
            somado += tamanho
            if n == 0:
                continue
            if somado > teto:
                perdidas.append((ident, PERDA_POR_TAMANHO, entregue))
            elif aperto and self.max_snapshots and n >= self.max_snapshots:
                perdidas.append((ident, PERDA_POR_DISCO, entregue))
        agora = time.time()
        for ident, motivo, _ in perdidas:
            conn.execute("UPDATE snapshots SET json_blob = ?, purged_at = ?, payload_bytes = 0, "
                         "synced = 0, loss = ? WHERE id = ?",
                         (TOMBSTONE, agora,
                          json.dumps({"reason": motivo, "lost_at": agora}), ident))
        return perdidas

    def declarar_perda(self, snapshot_id, motivo):
        """
        Drops the content of one undelivered capture, whose custody record goes on to the
        server as a declared loss. Returns whether the capture was there.
        """
        agora = time.time()
        with closing(self._get_conn()) as conn:
            feitas = conn.execute(
                "UPDATE snapshots SET json_blob = ?, purged_at = ?, payload_bytes = 0, synced = 0, loss = ? "
                "WHERE id = ? AND agent_uuid = ? AND synced = 0 AND loss IS NULL",
                (TOMBSTONE, agora, json.dumps({"reason": motivo, "lost_at": agora}),
                 snapshot_id, self.agent_id)).rowcount
            conn.commit()
        return bool(feitas)

    def resumo_da_fila(self, agora=None):
        """
        Undelivered queue in numbers: {"pendentes", "perdidas", "atraso_s"}.

        atraso_s is the age of the oldest capture still waiting. None in the
        three when the query fails, so "not measured" never shows as zero.
        """
        agora = time.time() if agora is None else agora
        try:
            with closing(self._get_conn()) as conn:
                n, antiga = conn.execute(
                    "SELECT COUNT(*), MIN(id) FROM snapshots WHERE agent_uuid = ? AND synced = 0 "
                    "AND (payload_bytes > 0 OR (payload_bytes IS NULL AND " + HAS_PAYLOAD + "))",
                    (self.agent_id,)).fetchone()
                perdidas = conn.execute(
                    "SELECT COUNT(*) FROM snapshots WHERE agent_uuid = ? AND loss IS NOT NULL",
                    (self.agent_id,)).fetchone()[0]
                quando = (conn.execute("SELECT timestamp FROM snapshots WHERE id = ?",
                                       (antiga,)).fetchone()[0] if n else None)
            return {"pendentes": n, "perdidas": perdidas,
                    "atraso_s": int(max(0, agora - quando)) if quando else 0}
        except Exception as e:
            self.logger.error("Queue summary failed: %s", e)
            return {"pendentes": None, "perdidas": None, "atraso_s": None}

    def mark_as_synced(self, snapshot_ids):
        if not snapshot_ids: return
        try:
            with closing(self._get_conn()) as conn:
                placeholders = ','.join('?' * len(snapshot_ids))
                sql = f"UPDATE snapshots SET synced=1 WHERE agent_uuid = ? AND id IN ({placeholders})"
                conn.execute(sql, [self.agent_id] + list(snapshot_ids))
                conn.commit()
        except Exception as e:
            self.logger.error(f"Mark Synced Failed: {e}")

    def update_agent_status(self, uuid, status, hostname=None, ip=None,
                            os_info=None, fqdn=None, cycle_seconds=None,
                            host_uptime=None, agent_uptime=None,
                            clock_offset=None, clock_measured=None,
                            hostnames=None, ip_addresses=None,
                            capture_every=None, idle_mode=None,
                            os_id=None, os_version_id=None):
        try:
            with closing(self._get_conn()) as conn:
                sql = "UPDATE agents SET status=?, last_seen=CURRENT_TIMESTAMP"
                params = [status]

                if hostname:
                    sql += ", hostname=?"
                    params.append(hostname)
                if ip:
                    sql += ", ip_address=?"
                    params.append(ip)
                if os_info:
                    sql += ", os_info=?"
                    params.append(os_info)
                if fqdn:
                    sql += ", fqdn=?"
                    params.append(fqdn)
                if os_id:
                    sql += ", os_id=?"
                    params.append(str(os_id)[:64])
                if os_version_id:
                    sql += ", os_version_id=?"
                    params.append(str(os_version_id)[:64])
                if cycle_seconds:
                    sql += ", cycle_seconds=?"
                    params.append(int(cycle_seconds))
                # Uptime and clock offset: they accept ZERO as a legitimate value
                # (freshly booted host; measured and synchronized clock), which is why the
                # test is 'is not None', not truthy.
                if host_uptime is not None:
                    sql += ", host_uptime=?"
                    params.append(int(host_uptime))
                if agent_uptime is not None:
                    sql += ", agent_uptime=?"
                    params.append(int(agent_uptime))
                if clock_offset is not None:
                    sql += ", clock_offset=?"
                    params.append(float(clock_offset))
                if clock_measured is not None:
                    sql += ", clock_measured=?"
                    params.append(1 if clock_measured else 0)
                # [F-227] Lists stored as JSON. An EMPTY list does not overwrite
                # what already exists: an old agent, which does not send these
                # fields yet, would erase the extended identity on every check-in.
                if hostnames:
                    sql += ", hostnames=?"
                    params.append(json.dumps(list(hostnames)))
                if ip_addresses:
                    sql += ", ip_addresses=?"
                    params.append(json.dumps(list(ip_addresses)))
                # [F-217] Zero e valor legitimo (cadencia desligada).
                if capture_every is not None:
                    try:
                        sql += ", capture_every=?"
                        params.append(int(capture_every))
                    except (TypeError, ValueError):
                        sql = sql[:-len(", capture_every=?")]
                if idle_mode is not None:
                    sql += ", idle_mode=?"
                    params.append(1 if idle_mode else 0)

                sql += " WHERE uuid=?"
                params.append(uuid)

                conn.execute(sql, params)
                conn.commit()
        except Exception as e:
            self.logger.error(f"Agent Update Failed: {e}")

    # --------------------------------------------------------------------------
    # READ OPERATIONS
    # --------------------------------------------------------------------------
    def get_confirmed_candidates(self, limit=200):
        """
        Captures already delivered whose digest has not been confirmed by the server yet.

        They are the candidates to free space on the agent. Delivered does not mean
        stored: delivery ends in the server ingestion queue, and between the
        queue and the disk there is still a step that can fail. Deleting here based
        on the delivery acknowledgement would lose the capture at BOTH ends.

        Each call continues after the last capture asked, and starts again at the
        end: captures the server never confirms do not hold the others.
        """
        try:
            with closing(self._get_conn()) as conn:
                # HAS_PAYLOAD and not "IS NOT NULL": the tombstone is a marker, and
                # with IS NOT NULL the first `limit` rows already purged
                # came back every time and cleanup stopped advancing.
                consulta = ("SELECT id, digest FROM snapshots "
                            "WHERE synced = 1 AND digest IS NOT NULL AND agent_uuid = ? AND "
                            + HAS_PAYLOAD + " AND id > ? ORDER BY id ASC LIMIT ?")
                linhas = conn.execute(consulta, (self.agent_id, self._ultimo_a_confirmar, limit)).fetchall()
                if not linhas and self._ultimo_a_confirmar:
                    linhas = conn.execute(consulta, (self.agent_id, 0, limit)).fetchall()
                self._ultimo_a_confirmar = linhas[-1][0] if len(linhas) >= limit else 0
                return [{"id": r[0], "digest": r[1]} for r in linhas]
        except Exception as e:
            self.logger.error(f"Listing confirmed candidates failed: {e}")
            return []

    def purge_confirmed(self, snapshot_ids):
        """
        Frees the local content of the captures the server confirmed it stores.

        The ROW stays, with digest and chaining: it is the same care as
        retention on the server, because deleting the link would break the chain of custody
        of the agent itself and the local verification would start failing.
        """
        if not snapshot_ids:
            return 0
        try:
            with closing(self._get_conn()) as conn:
                marcas = ",".join("?" * len(snapshot_ids))
                # A marker, not NULL: the column is NOT NULL since the original
                # schema. The same mistake had already been made in the ingestion
                # queue and was repeated here, with an aggravation: it failed
                # silently on every cycle, so the agent local database was NEVER
                # freed and grew without limit, exactly the problem
                # this function exists to solve.
                cur = conn.execute(
                    "UPDATE snapshots SET json_blob = ?, purged_at = ?, payload_bytes = 0 "
                    "WHERE agent_uuid = ? AND id IN (%s)" % marcas,
                    [TOMBSTONE, time.time(), self.agent_id] + list(snapshot_ids))
                conn.commit()
                return cur.rowcount
        except Exception as e:
            self.logger.error(f"Purging confirmed snapshots failed: {e}")
            return 0

    def set_capabilities(self, agent_uuid, capabilities):
        """
        Stores the capabilities picture sent by the agent.

        In a column of its own and in clear: it is operational metadata, not investigation
        content, and hosts triage needs it without decrypting
        anything.
        """
        if not capabilities:
            return
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("UPDATE agents SET capabilities = ? WHERE uuid = ?",
                             (json.dumps(capabilities), agent_uuid))
                conn.commit()
        except Exception as e:
            self.logger.error(f"Storing capabilities failed: {e}")

    def get_capabilities(self, agent_uuid=None):
        """Capabilities of one agent, or of all, for the hosts screen."""
        try:
            with closing(self._get_conn()) as conn:
                if agent_uuid:
                    row = conn.execute(
                        "SELECT capabilities FROM agents WHERE uuid = ?",
                        (agent_uuid,)).fetchone()
                    return json.loads(row[0]) if row and row[0] else {}
                saida = {}
                for r in conn.execute("SELECT uuid, capabilities FROM agents"):
                    saida[r[0]] = json.loads(r[1]) if r[1] else {}
                return saida
        except Exception as e:
            self.logger.error(f"Reading capabilities failed: {e}")
            return {} if agent_uuid else {}

    # --------------------------------------------------------------------------
    # [C-107 to C-113] HEARTBEAT, FILE ALARMS AND PER-AGENT ADJUSTMENTS
    # --------------------------------------------------------------------------
    def record_heartbeat(self, agent_uuid, heartbeat, agora=None):
        """
        Stores the heartbeat (series and last), accumulates the state of the file
        alarms and the capture suggestions. Never raises: the check-in goes on.
        """
        # [AUD-111 to AUD-113] Only the known structure, with checked types:
        # the stored JSON is never cut and the screen never receives a wrong type.
        from src.core.heartbeat import sanear_heartbeat, sanear_sugestoes, MAX_TRIPWIRES
        from src.core.vigilancia import juntar_por_regra
        heartbeat = sanear_heartbeat(heartbeat)
        if heartbeat is None:
            return False
        agora = time.time() if agora is None else agora
        try:
            with closing(self._get_conn()) as conn:
                linha = conn.execute("SELECT alarmes, sugestoes FROM agents WHERE uuid = ?",
                                     (agent_uuid,)).fetchone()
                alarmes = _json_ou(linha[0] if linha else None, {})
                sugestoes = _json_ou(linha[1] if linha else None, [])
                for item in heartbeat.get("alarmes_base") or []:
                    caminho = str(item.get("caminho") or "")[:256]
                    if caminho:
                        atual = alarmes.get(caminho) or {}
                        atual["existe"] = bool(item.get("existe"))
                        atual.setdefault("base", agora)
                        alarmes[caminho] = atual
                for item in heartbeat.get("alarmes") or []:
                    caminho = item["caminho"]
                    mudanca = item["mudanca"]
                    atual = alarmes.get(caminho) or {}
                    atual["mudanca"] = mudanca
                    atual["quando"] = float(item.get("quando") or agora)
                    atual["existe"] = mudanca != "sumiu"
                    atual["vezes"] = int(atual.get("vezes") or 0) + int(item.get("vezes") or 1)
                    alarmes[caminho] = atual
                # Key ceiling: what changed last stays (AUD-111).
                if len(alarmes) > MAX_TRIPWIRES:
                    ordem = sorted(alarmes, key=lambda c: (alarmes[c] or {}).get(
                        "quando") or (alarmes[c] or {}).get("base") or 0, reverse=True)
                    alarmes = dict((c, alarmes[c]) for c in ordem[:MAX_TRIPWIRES])
                sugestoes = juntar_por_regra(sanear_sugestoes(sugestoes), [
                    dict(sug, quando=float(sug.get("quando") or agora)) for sug in heartbeat.get("sugestoes") or []])
                # What goes to the clear column is what the agent sent,
                # without the deltas (which already went to the accumulated state).
                ultimo = dict(heartbeat)
                ultimo.pop("alarmes_base", None)
                ultimo.pop("sugestoes", None)
                ultimo["recebido_em"] = agora
                texto = json.dumps(ultimo)
                conn.execute("UPDATE agents SET heartbeat = ?, alarmes = ?, sugestoes = ? "
                             "WHERE uuid = ?", (texto, json.dumps(alarmes),
                                                json.dumps(sugestoes), agent_uuid))
                serie = {"vitais": heartbeat.get("vitais"), "rede": heartbeat.get("rede"),
                         "saude": heartbeat.get("saude")}
                conn.execute("INSERT INTO heartbeats (agent_uuid, received_at, data) "
                             "VALUES (?, ?, ?)", (agent_uuid, agora, json.dumps(serie)))
                conn.commit()
            return True
        except Exception as e:
            self.logger.error(f"Storing heartbeat failed: {e}")
            return False

    def get_idle_state(self, agent_uuid):
        """Last heartbeat, accumulated alarms and suggestions of an agent."""
        try:
            with closing(self._get_conn()) as conn:
                linha = conn.execute("SELECT heartbeat, alarmes, sugestoes FROM agents "
                                     "WHERE uuid = ?", (agent_uuid,)).fetchone()
        except Exception as e:
            self.logger.error(f"Reading idle state failed: {e}")
            linha = None
        if not linha:
            return {"heartbeat": None, "alarmes": {}, "sugestoes": []}
        # Sanitized on read too: a row stored before sanitizing, or
        # changed in the database, does not bring the screen down (AUD-113).
        from src.core.heartbeat import sanear_heartbeat, sanear_sugestoes
        bruto = _json_ou(linha[0], None)
        hb = sanear_heartbeat(bruto) if isinstance(bruto, dict) else None
        from src.core.heartbeat import _num
        if hb is not None:
            # [AUD-139] bool, NaN and infinity are not an instant.
            hb["recebido_em"] = _num(bruto.get("recebido_em"))
        alarmes = {}
        for c, v in _json_ou(linha[1], {}).items():
            if isinstance(c, str) and isinstance(v, dict):
                # [AUD-128] An old or changed row: only a finite number in quando.
                v = dict(v)
                for campo in ("quando", "base"):
                    if campo in v:
                        v[campo] = _num(v[campo])
                alarmes[c] = v
        return {"heartbeat": hb, "alarmes": alarmes,
                "sugestoes": sanear_sugestoes(_json_ou(linha[2], []))}

    def clear_suggestions(self, agent_uuid):
        """The operator decided on the suggestions: the list starts over."""
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("UPDATE agents SET sugestoes = NULL WHERE uuid = ?",
                             (agent_uuid,))
                conn.commit()
            return True
        except Exception as e:
            self.logger.error(f"Clearing suggestions failed: {e}")
            return False

    def get_heartbeats(self, agent_uuid, desde, limite=500):
        """Heartbeat series of an agent since an instant (oldest first)."""
        try:
            with closing(self._get_conn()) as conn:
                linhas = conn.execute(
                    "SELECT received_at, data FROM heartbeats WHERE agent_uuid = ? "
                    "AND received_at >= ? ORDER BY received_at DESC LIMIT ?",
                    (agent_uuid, float(desde), int(limite))).fetchall()
        except Exception as e:
            self.logger.error(f"Reading heartbeats failed: {e}")
            return []
        return [(r[0], _json_ou(r[1], {})) for r in reversed(linhas)]

    def get_agent_settings(self, agent_uuid):
        """Escalation adjustments stored for the agent (dict, empty if none)."""
        try:
            with closing(self._get_conn()) as conn:
                linha = conn.execute("SELECT ajustes, updated_at, updated_by FROM "
                                     "agent_settings WHERE agent_uuid = ?",
                                     (agent_uuid,)).fetchone()
        except Exception as e:
            self.logger.error(f"Reading agent settings failed: {e}")
            return {}
        return _json_ou(linha[0], {}) if linha else {}

    def count_snapshots(self):
        """Quantas capturas o banco guarda (lapides incluidas)."""
        with closing(self._get_conn()) as conn:
            return conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]

    def get_agent_labels(self):
        """Labels of all agents: {uuid: {field: value}}."""
        try:
            with closing(self._get_conn()) as conn:
                linhas = conn.execute("SELECT agent_uuid, etiquetas FROM agent_labels").fetchall()
        except Exception as e:
            self.logger.error(f"Reading agent labels failed: {e}")
            return {}
        return dict((r[0], _json_ou(r[1], {})) for r in linhas)

    def set_agent_labels(self, agent_uuid, etiquetas, quem="dashboard"):
        """Stores (replaces) the agent labels. An empty dict deletes the row."""
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("DELETE FROM agent_labels WHERE agent_uuid = ?", (agent_uuid,))
                if etiquetas:
                    conn.execute("INSERT INTO agent_labels (agent_uuid, etiquetas, updated_at, "
                                 "updated_by) VALUES (?, ?, ?, ?)",
                                 (agent_uuid, json.dumps(etiquetas, sort_keys=True),
                                  time.time(), str(quem)[:64]))
                conn.commit()
            return True
        except Exception as e:
            self.logger.error(f"Storing agent labels failed: {e}")
            return False

    def get_reference(self, agent_uuid):
        """[C-049] Reference of the agent, or None."""
        try:
            with closing(self._get_conn()) as conn:
                r = conn.execute("SELECT ref_agent_uuid, ref_capture_id, ref_digest, updated_at, updated_by "
                                 "FROM reference_machines WHERE agent_uuid = ?", (agent_uuid,)).fetchone()
        except Exception as e:
            self.logger.error(f"Reading reference failed: {e}")
            return None
        if not r:
            return None
        return {"ref_agent_uuid": r[0], "ref_capture_id": r[1], "ref_digest": r[2], "updated_at": r[3],
                "updated_by": r[4]}

    def set_reference(self, agent_uuid, ref_agent_uuid=None, ref_capture_id=None, ref_digest=None,
                      quem="dashboard"):
        """[C-049] Stores (replaces) the reference of the agent; without ref_capture_id, removes it."""
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("DELETE FROM reference_machines WHERE agent_uuid = ?", (agent_uuid,))
                if ref_capture_id:
                    conn.execute("INSERT INTO reference_machines (agent_uuid, ref_agent_uuid, ref_capture_id, "
                                 "ref_digest, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?)",
                                 (agent_uuid, ref_agent_uuid, int(ref_capture_id), ref_digest, time.time(),
                                  str(quem)[:64]))
                conn.commit()
            return True
        except Exception as e:
            self.logger.error(f"Storing reference failed: {e}")
            return False

    def set_agent_settings(self, agent_uuid, ajustes, quem="dashboard"):
        """Stores (replaces) the agent adjustments. An empty dict deletes the row."""
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("DELETE FROM agent_settings WHERE agent_uuid = ?",
                             (agent_uuid,))
                if ajustes:
                    conn.execute("INSERT INTO agent_settings (agent_uuid, ajustes, "
                                 "updated_at, updated_by) VALUES (?, ?, ?, ?)",
                                 (agent_uuid, json.dumps(ajustes), time.time(),
                                  str(quem)[:64]))
                conn.commit()
            return True
        except Exception as e:
            self.logger.error(f"Storing agent settings failed: {e}")
            return False

    def captura_guardada(self, agent_uuid, digest):
        """
        Row of this agent with this digest, or None: id, custody (as stored),
        perda (the declared loss, or None), conferida (whether the custody check
        after the write was done), conferida_em, perda_anterior (the loss that a
        late delivery replaced) and gravada_depois (see insert_snapshot).
        """
        if not digest:
            return None
        with closing(self._get_conn()) as conn:
            row = conn.execute(
                "SELECT id, custody_check, custody, loss FROM snapshots WHERE agent_uuid = ? "
                "AND digest = ? ORDER BY CASE WHEN loss IS NULL THEN 0 ELSE 1 END, id LIMIT 1",
                (agent_uuid, digest)).fetchone()
        if not row:
            return None
        check = json.loads(row[1]) if row[1] else {}
        return {"id": row[0], "custody": json.loads(row[2]) if row[2] else {},
                "perda": json.loads(row[3]) if row[3] else None,
                "conferida": "conteudo" in check,
                "conferida_em": check.get("conferido_em"),
                "gravada_depois": bool(check.get("gravada_depois")),
                "perda_anterior": check.get("perda_anterior")}

    def pacote_guardado(self, snap_id):
        """Encrypted package as stored, or None when only the tombstone is left."""
        with closing(self._get_conn()) as conn:
            row = conn.execute("SELECT json_blob FROM snapshots WHERE id = ?",
                               (snap_id,)).fetchone()
        return json.loads(row[0]) if row and row[0] and row[0] != TOMBSTONE else None

    def completar_perda(self, snap_id, encrypted_bundle):
        """
        [AUD-252] Content of a capture that had been declared lost and arrived
        later: it goes into the same row, which keeps its custody and its instant.
        The former loss stays in custody_check. Returns whether a row changed.
        """
        blob = json.dumps(encrypted_bundle)
        with closing(self._get_conn()) as conn:
            row = conn.execute("SELECT loss FROM snapshots WHERE id = ?", (snap_id,)).fetchone()
            if not row or not row[0]:
                return False
            r = conn.execute(
                "UPDATE snapshots SET json_blob = ?, payload_bytes = ?, loss = NULL, "
                "purged_at = NULL, custody_check = ? WHERE id = ? AND loss IS NOT NULL",
                (blob, len(blob), json.dumps({"perda_anterior": json.loads(row[0])}), snap_id))
            conn.commit()
            return r.rowcount == 1

    def digests_present(self, digests, agent_uuid):
        """
        Which of these digests are actually stored here for this agent.

        Called on the SERVER to answer the agent. Checking the digest, and not the
        id, is what makes the answer reliable: the id is local to each side, the
        digest identifies the content.

        [REV-006] Only captures of the agent that asks: until 2026-12-12 any
        agent learned which captures of the other agents were stored.

        The answer cannot delay the contact: an agent that gives up waiting does not
        deliver. Past PRAZO_DA_CONFIRMACAO none is confirmed, and the agent keeps the
        captures and asks again.
        """
        if not digests or not agent_uuid:
            return []
        try:
            with closing(self._get_conn()) as conn:
                marcas = ",".join("?" * len(digests))
                # A tombstone counts as received: the capture arrived and the content was
                # removed by the server retention policy, which keeps the
                # link. With the HAS_PAYLOAD filter (until 2026-11-20), a capture
                # the server cleaned before the agent asked was never
                # confirmed, and the agent kept it forever.
                # ORDER BY: without it the order is whatever the engine delivers, and it changes
                # from SQLite to PostgreSQL.
                with sqldb.com_prazo(conn, PRAZO_DA_CONFIRMACAO):
                    return [r[0] for r in conn.execute(
                        "SELECT digest FROM snapshots WHERE agent_uuid = ? AND digest IN (%s) "
                        "ORDER BY id" % marcas, [agent_uuid] + list(digests)).fetchall()]
        except Exception as e:
            self.logger.error(f"Checking digests failed: {e}")
            return []

    def get_pending_snapshots(self, limit=50, com_perdas=False):
        """
        Captures waiting for delivery, oldest first.

        PARAMETER com_perdas: [F-484] also returns the declared losses, in their
            place in the series, with data None and the "loss" key. Only for a
            server that said it accepts them.
        """
        try:
            with closing(self._get_conn()) as conn:
                # It carries metrics, custody and findings summary along: the server
                # needs them to build the hosts triage without
                # decrypting, and the custody carries the digest that identifies
                # the capture idempotently on resend.
                # A tombstone never goes up: the count ceiling may have removed the
                # content of a capture not yet delivered, and sending the
                # marker would make the server store a "capture" without content.
                cursor = conn.execute(
                    "SELECT id, json_blob, cpu_avg, mem_used_mb, pids_count, "
                    "alert_score, custody, findings_summary, capture_type, loss "
                    "FROM snapshots WHERE synced=0 AND agent_uuid = ? AND (" + HAS_PAYLOAD
                    + (" OR loss IS NOT NULL" if com_perdas else "") + ") "
                    "ORDER BY id ASC LIMIT ?", (self.agent_id, limit))
                pending = []
                for r in cursor:
                    def _load(raw):
                        try:
                            return json.loads(raw) if raw else {}
                        except Exception:
                            return {}
                    pending.append({
                        'id': r['id'],
                        'data': None if r['loss'] else json.loads(r['json_blob']),
                        'loss': _load(r['loss']),
                        'metrics': {'cpu': r['cpu_avg'], 'mem': r['mem_used_mb'],
                                    'pids': r['pids_count'],
                                    'score': r['alert_score']},
                        'custody': _load(r['custody']),
                        'findings_summary': _load(r['findings_summary']),
                        # It travels with the capture: what decides what cleanup may
                        # discard is the SERVER, which keeps all hosts. If
                        # the type does not go up, the server assumes the default and a
                        # cheap heartbeat enters the collection as if it were a full
                        # capture, which is the same class of defect this
                        # project already pays dearly for: two ends with the same fact,
                        # diverging without warning.
                        'capture_type': r['capture_type'] or CAPTURE_FULL,
                    })
                return pending
        except Exception as e:
            self.logger.error(f"Get Pending Failed: {e}")
            return []

    def ultimas_capturas_com_conteudo(self, agent_uuid, limite=10):
        """
        [(id, timestamp, capture_type)] of the captures that are not idle
        (full, scenario, escalation), newest to
        oldest. Used by the reports: the idle heartbeat does not carry the
        inventory and cannot hide the last full capture (AUD-181).
        """
        try:
            with closing(self._get_conn()) as conn:
                return [tuple(r) for r in conn.execute(
                    "SELECT id, timestamp, capture_type FROM snapshots WHERE agent_uuid = ? "
                    "AND (capture_type IS NULL OR capture_type <> ?) AND " + HAS_PAYLOAD + " "
                    "ORDER BY timestamp DESC, id DESC LIMIT ?",
                    (agent_uuid, CAPTURE_IDLE, int(limite))).fetchall()]
        except Exception as e:
            self.logger.error(f"Ultimas capturas com conteudo: {e}")
            return []

    def capturas_com_conteudo_apos(self, ultimo_id, lote=500):
        """
        [(id, agent_uuid, timestamp, capture_type)] of the captures with content
        (without idle and without tombstone) with id greater than ultimo_id, in id order,
        at most 'lote' rows: the index walks the history in pages,
        without loading everything into memory (AUD-191).
        """
        try:
            with closing(self._get_conn()) as conn:
                return [tuple(r) for r in conn.execute(
                    "SELECT id, agent_uuid, timestamp, capture_type FROM snapshots WHERE id > ? "
                    "AND (capture_type IS NULL OR capture_type <> ?) AND " + HAS_PAYLOAD + " "
                    "ORDER BY id LIMIT ?", (int(ultimo_id), CAPTURE_IDLE, int(lote))).fetchall()]
        except Exception as e:
            self.logger.error(f"Capturas com conteudo: {e}")
            return []

    def versao_do_coletor(self, capture_id):
        """
        [UX-043] Version of the agent that took the capture (collector_version of the
        custody record), or None when the capture does not record it.
        """
        try:
            with closing(self._get_conn()) as conn:
                linha = conn.execute("SELECT custody FROM snapshots WHERE id = ?",
                                     (int(capture_id),)).fetchone()
            registro = json.loads(linha[0]) if linha and linha[0] else {}
            return (registro or {}).get("collector_version")
        except Exception:
            return None

    def get_history(self, start_ts, end_ts, agent_filter=None, limit=None):
        """
        Returns the light list of snapshots (hot columns only) within the
        time window, sorted newest to oldest.

        Mirrors the contract of storage/db_handler.DatabaseHandler.get_history:
        each item is a dict with id, timestamp, agent_uuid and the hot metrics.
        The live/server controllers depend on key access (e.g. item['id']).

        PARAMETER start_ts: lower bound of the timestamp (epoch, inclusive).
        PARAMETER end_ts: upper bound of the timestamp (epoch, inclusive).
        PARAMETER agent_filter: if given, restricts to one agent_uuid.
        """
        # [F-255] capture_type enters the light list: the navigation bar needs
        # to say whether the capture is full, scenario or idle, and without this the
        # incident collection looks like the dozens around it. NULL stays NULL
        # (capture stored before the column existed): whoever displays it says "not
        # recorded", instead of assuming "full".
        cols = ['id', 'timestamp', 'agent_uuid', 'cpu_avg',
                'mem_used_mb', 'alert_score', 'is_alert', 'capture_type']
        sql = """
            SELECT id, timestamp, agent_uuid, cpu_avg,
                   mem_used_mb, alert_score, is_alert, capture_type
            FROM snapshots
            WHERE timestamp BETWEEN ? AND ?
        """
        params = [start_ts, end_ts]

        if agent_filter:
            sql += " AND agent_uuid = ?"
            params.append(agent_filter)

        sql += " ORDER BY timestamp DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))

        try:
            with closing(self._get_conn()) as conn:
                cursor = conn.execute(sql, params)
                linhas = [dict(zip(cols, row)) for row in cursor.fetchall()]
        except Exception as e:
            self.logger.error(f"Get History Failed: {e}")
            return []
        # [REV-022] Numeric columns stored before the check on entry may hold text.
        for linha in linhas:
            _numeros_tolerantes(linha, ("cpu_avg", "mem_used_mb"), ("alert_score", "is_alert"))
        return linhas

    def get_captures_of_type(self, capture_type, start_ts):
        """
        [F-530] Captures of one type since an instant, by agent: {uuid: [{id,
        timestamp, capture_type}]}. The Scenarios screen read the whole history of
        each host to find the scenario captures.
        """
        por_agente = {}
        try:
            with closing(self._get_conn()) as conn:
                for sid, uuid, ts in conn.execute(
                        "SELECT id, agent_uuid, timestamp FROM snapshots "
                        "WHERE capture_type = ? AND timestamp >= ? ORDER BY timestamp DESC, id DESC",
                        (capture_type, float(start_ts))):
                    por_agente.setdefault(uuid, []).append(
                        {"id": sid, "timestamp": ts, "capture_type": capture_type})
        except Exception as e:
            self.logger.error(f"Get Captures Of Type Failed: {e}")
        return por_agente

    def prepare_screens(self, parar=None):
        """[F-530] Indexes and instants the screens use (src/core/screen_data.py)."""
        try:
            return screen_data.preparar(self._get_conn, parar)
        except Exception as e:
            self.logger.error(f"Prepare Screens Failed: {e}")
            return False

    def capture_at(self, agent_uuid, instant):
        """
        [F-253] [F-495] Id of the capture of the agent at or before the instant (the state
        the host was in then); before the first capture, the first one; None without captures.

        The screens show the instant to the second, so the whole second counts: 06:58:36.4
        is "06:58:36" for whoever typed it. [AUD-267] One row by the (agent, timestamp)
        index, instead of reading the whole history of the host.
        """
        consultas = (("timestamp < ? ORDER BY timestamp DESC", (int(instant) + 1,)),
                     ("1 = 1 ORDER BY timestamp ASC", ()))
        try:
            with closing(self._get_conn()) as conn:
                for resto, valores in consultas:
                    linha = conn.execute("SELECT id FROM snapshots WHERE agent_uuid = ? AND %s LIMIT 1" % resto,
                                         (agent_uuid,) + valores).fetchone()
                    if linha:
                        return linha[0]
        except Exception as e:
            self.logger.error("Capture At Failed: %s", e)
        return None

    def capture_times(self, agent_uuid, ids):
        """{id: timestamp} of the given captures that belong to the agent [AUD-267]."""
        try:
            with closing(self._get_conn()) as conn:
                saida = {}
                for ident in set(ids):
                    linha = conn.execute("SELECT id, timestamp FROM snapshots WHERE id = ? AND agent_uuid = ?",
                                         (int(ident), agent_uuid)).fetchone()
                    if linha:
                        saida[linha[0]] = linha[1]
                return saida
        except Exception as e:
            self.logger.error("Capture Times Failed: %s", e)
            return {}

    def get_calendar_rows(self, start_ts, end_ts, agent_filter=None):
        """
        [F-259] Captures of the window, with only what the calendar uses, in clear.

        Returns dicts with id, agent_uuid, collected_at (instant the
        SERVER stored it: the collection), captured_at (instant the AGENT
        captured, read from custody; None if the capture does not carry it),
        capture_type and findings_summary. Decrypts nothing.

        Includes captures already cleaned by retention: the tombstone keeps the summary, and the
        capture happened. Filtering by purged_at, besides being wrong on the merits,
        would fail on a new database, where the column does not exist yet, and the calendar
        would come empty with no error.

        The window filters by collection, which is the indexable column; the calendar
        groups by capture. A capture delivered late lands on the day it
        was captured.

        PARAMETER start_ts: window start (epoch, inclusive).
        PARAMETER end_ts: window end (epoch, inclusive).
        PARAMETER agent_filter: if given, restricts to one agent_uuid.
        """
        sql = " WHERE timestamp BETWEEN ? AND ?"
        params = [start_ts, end_ts]
        if agent_filter:
            sql += " AND agent_uuid = ?"
            params.append(agent_filter)
        # Explicit order: without it each engine delivers its own.
        sql += " ORDER BY timestamp, id"
        try:
            return self._linhas_de_calendario(sql, params)
        except Exception as e:
            self.logger.error(f"Get Calendar Rows Failed: {e}")
            return []

    def _linhas_de_calendario(self, filtro, params):
        """
        Runs the calendar query and builds the dicts (raises).

        [F-530] The custody record is read only for the captures whose instant is
        not in capture_instants yet; the rest comes from the index.
        """
        linhas, sem_instante = [], {}
        with closing(self._get_conn()) as conn:
            for sid, uuid, ts, tipo, resumo, capturado, guardado in conn.execute(
                    CALENDARIO_SELECT + filtro, params):
                linhas.append({"id": sid, "agent_uuid": uuid,
                               "collected_at": ts,
                               "captured_at": capturado,
                               "capture_type": tipo,
                               "findings_summary": _json_ou(resumo, {}) if resumo else {}})
                if guardado is None:
                    sem_instante[sid] = linhas[-1]
            ids = sorted(sem_instante)
            for i in range(0, len(ids), 500):
                fatia = ids[i:i + 500]
                for sid, custodia in conn.execute(
                        "SELECT id, custody FROM snapshots WHERE id IN (%s)"
                        % ",".join("?" * len(fatia)), fatia):
                    sem_instante[sid]["captured_at"] = screen_data.instante_da_custodia(custodia)
        return linhas

    def get_calendar_rows_before(self, start_ts, n=6, agent_filter=None):
        """
        [F-280] The last `n` captures of each agent BEFORE `start_ts`.

        The captures screen loads the month (with a one-day margin) and computes the
        gap from the previous capture of each host. The first capture of the month
        had no previous one, and a host stopped for 30 days showed without the gap
        mark (measured in the lab on 2026-11-20). These rows serve only as context
        for the computation; the caller removes them from what it displays.

        PARAMETER start_ts: start of the displayed window (epoch).
        PARAMETER n: how many previous captures per agent (the typical value uses 5
                     intervals, that is, 6 captures).
        PARAMETER agent_filter: if given, only that agent.
        """
        try:
            with closing(self._get_conn()) as conn:
                if agent_filter:
                    agentes = [agent_filter]
                else:
                    agentes = [r[0] for r in conn.execute(
                        "SELECT DISTINCT agent_uuid FROM snapshots "
                        "WHERE timestamp < ?", (start_ts,))]
                ids = []
                for ag in agentes:
                    ids += [r[0] for r in conn.execute(
                        "SELECT id FROM snapshots WHERE agent_uuid = ? "
                        "AND timestamp < ? ORDER BY timestamp DESC LIMIT ?",
                        (ag, start_ts, int(n)))]
            if not ids:
                return []
            # Only the requested rows, by id, in slices. Until 2026-11-20 the whole
            # database before the month was read (and each row went through two
            # json.loads) to filter half a dozen ids in Python.
            linhas = []
            for i in range(0, len(ids), 500):
                fatia = ids[i:i + 500]
                linhas += self._linhas_de_calendario(
                    " WHERE id IN (%s)"
                    % ",".join("?" * len(fatia)), fatia)
            linhas.sort(key=lambda l: l["collected_at"] or 0)
            return linhas
        except Exception as e:
            self.logger.error(f"Get Calendar Rows Before Failed: {e}")
            return []

    def get_captured_at(self, snap_id):
        """
        [F-259] Instant the AGENT took the capture, read from custody.

        Returns None when the capture does not carry the date, so the caller says
        "collected at" instead of presenting the collection as the capture.
        """
        try:
            with closing(self._get_conn()) as conn:
                row = conn.execute("SELECT custody FROM snapshots WHERE id = ?",
                                   (snap_id,)).fetchone()
            valor = json.loads(row[0]).get("captured_at") if row and row[0] else None
            return float(valor) if valor else None
        except Exception:
            return None

    def get_agent_names(self):
        """{agent_uuid: hostname} of every known agent."""
        try:
            with closing(self._get_conn()) as conn:
                return {u: (h or u) for u, h in conn.execute(
                    "SELECT uuid, hostname FROM agents")}
        except Exception as e:
            self.logger.error(f"Get Agent Names Failed: {e}")
            return {}

    def get_capture_meta(self, snap_id):
        """Clear columns of a capture (without the content), or None."""
        cols = ['id', 'timestamp', 'agent_uuid', 'capture_type', 'alert_score', 'is_alert',
                'digest', 'previous_digest', 'findings_summary', 'purged_at', 'loss']
        try:
            with closing(self._get_conn()) as conn:
                row = conn.execute("SELECT %s FROM snapshots WHERE id = ?" % ", ".join(cols),
                                   (int(snap_id),)).fetchone()
        except Exception as e:
            self.logger.error(f"Get Capture Meta Failed: {e}")
            return None
        if not row:
            return None
        item = dict(zip(cols, row))
        item["findings_summary"] = sanear_resumo_achados(
            _json_ou(item.get("findings_summary"), {}))
        return item

    def get_previous_snapshot_id(self, agent_uuid, before_id):
        """
        [C-156] Id of the last capture of the agent before before_id that still has
        content (not a tombstone), or None.
        """
        try:
            with closing(self._get_conn()) as conn:
                for ident in self._anteriores(conn, agent_uuid, before_id):
                    if conn.execute("SELECT id FROM snapshots WHERE id = ? AND " + HAS_PAYLOAD,
                                    (ident,)).fetchone():
                        return ident
                return None
        except Exception as e:
            self.logger.error(f"Get Previous Snapshot Failed: {e}")
            return None

    def get_snapshot_details(self, snap_id):
        try:
            with closing(self._get_conn()) as conn:
                cursor = conn.execute("SELECT json_blob FROM snapshots WHERE id = ?", (snap_id,))
                row = cursor.fetchone()
                # A tombstone is not content: returning the marker made the server
                # try to decrypt it and record a false security failure.
                if not row or row[0] is None or row[0] == TOMBSTONE:
                    return None
                return json.loads(row[0])
        except Exception:
            return None

    def get_fleet_status(self):
        """
        Risk situation of each agent, for hosts triage.

        Joins the agent metadata with its LAST capture, using only
        clear columns. That way the analyst can sort dozens or hundreds
        of hosts by severity ("which is worst?") without decrypting anything, which
        would be expensive and expose content needlessly.

        The order is STABLE, by host name. Before it was by last_seen, which changes on
        every check-in: rows swapped places on their own between screen
        refreshes and the operator lost the visual reference of the host they were looking at,
        exactly when the screen refreshes fastest, which is during an
        incident. A live panel cannot mean a panel that rearranges itself; the
        uuid enters as a tiebreaker so the order never depends on chance.
        """
        try:
            with closing(self._get_conn()) as conn:
                cursor = conn.execute("""
                    SELECT a.uuid, a.hostname, a.ip_address, a.os_info,
                           a.fqdn, a.cycle_seconds, a.status, a.last_seen,
                           a.host_uptime, a.agent_uptime,
                           a.clock_offset, a.clock_measured,
                           a.hostnames, a.ip_addresses,
                           a.capture_every, a.idle_mode,
                           a.os_id, a.os_version_id,
                           a.alarmes, a.sugestoes, a.heartbeat,
                           s.timestamp AS last_capture,
                           s.alert_score, s.is_alert, s.cpu_avg,
                           s.mem_used_mb, s.pids_count, s.findings_summary
                    FROM agents a
                    LEFT JOIN snapshots s ON s.id = (
                        SELECT id FROM snapshots
                        WHERE agent_uuid = a.uuid
                        ORDER BY id DESC LIMIT 1
                    )
                    ORDER BY COALESCE(LOWER(a.hostname), ''), a.uuid
                """)
                fleet = []
                for row in cursor:
                    item = dict(row)
                    raw = item.pop("findings_summary", None)
                    # [REV-022] Rows stored before the check on entry may still
                    # carry text: the screens get only counts.
                    item["findings"] = sanear_resumo_achados(_json_ou(raw, {}))
                    _numeros_tolerantes(item, ("cpu_avg", "mem_used_mb"),
                                        ("pids_count", "alert_score", "is_alert"))
                    # [F-227] Identity lists. Stored as JSON; an unreadable
                    # value becomes an empty list, and the screen falls back to the main name,
                    # instead of the whole hosts screen breaking over one bad record.
                    for campo in ("hostnames", "ip_addresses"):
                        bruto = item.get(campo)
                        try:
                            item[campo] = json.loads(bruto) if bruto else []
                        except Exception:
                            item[campo] = []
                    # [F-452] Idle agent summary for the host row: only
                    # the heartbeat instant comes out of the whole block.
                    item["alarmes"] = _json_ou(item.get("alarmes"), {})
                    item["sugestoes"] = _json_ou(item.get("sugestoes"), [])
                    ultimo = _json_ou(item.pop("heartbeat", None), {})
                    from src.core.heartbeat import _num
                    recebido = ultimo.get("recebido_em") if isinstance(ultimo, dict) else None
                    item["heartbeat_em"] = _num(recebido)
                    fleet.append(item)
                return fleet
        except Exception as e:
            self.logger.error(f"Get Fleet Status Failed: {e}")
            return []

    def get_agents(self):
        try:
            with closing(self._get_conn()) as conn:
                cursor = conn.execute("SELECT * FROM agents ORDER BY last_seen DESC")
                return [dict(row) for row in cursor]
        except Exception as e:
            # Log error strictly to help debug permissions issues
            self.logger.error(f"Get Agents Failed: {e}")
            return []
