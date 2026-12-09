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
import json
import logging
from contextlib import closing

from src.core import risk
from src.core import sqldb

# DEFAULT_DB_PATH = "data/sys_inspector.db"
DEFAULT_DB_PATH = "/var/lib/sys-inspector/sys_inspector.db"
DEFAULT_RETENTION_COUNT = 100

# Tipos de captura. Guardar o tipo e o que permite a limpeza distinguir o barato
# do probatorio: um heartbeat de agente ocioso pode ser descartado cedo, uma
# captura completa e evidencia e nao deve sumir por politica automatica. Sem o
# tipo gravado, qualquer retencao trata os dois igual, e o operador escolhe entre
# guardar heartbeat demais ou apagar evidencia junto.
CAPTURE_IDLE = "idle"      # heartbeat do estado ocioso, custo e tamanho fixos
CAPTURE_FULL = "full"      # captura completa: eBPF, inventario, achados
CAPTURE_CHAOS = "chaos"    # captura logo apos plantar o cenario de teste
# [AUD-117] Captura completa disparada por gatilho: guardada a parte, para a
# limpeza das capturas periodicas nao leva-la junto.
CAPTURE_ESCALATION = "escalation"
CAPTURE_TYPES = (CAPTURE_IDLE, CAPTURE_FULL, CAPTURE_CHAOS, CAPTURE_ESCALATION)

# Lapide: o conteudo de uma captura apagada pela retencao ou ja confirmado pelo
# servidor. A LINHA fica, com digest, digest anterior e custodia, para a cadeia
# continuar verificavel; so o payload sai. Marcador e nao NULL porque a coluna
# json_blob e NOT NULL desde o esquema original, e reconstruir a tabela em bancos
# ja em uso seria uma migracao arriscada. Ate 2026-11-20 havia duas lapides
# diferentes (NULL na retencao, que falhava com IntegrityError, e este marcador no
# agente) e um DELETE cru no insert_snapshot que rompia a cadeia: uma fonte so.
TOMBSTONE = '{"_purged": true}'

# Condicao SQL de "a captura ainda tem conteudo". Toda consulta que precisa
# distinguir conteudo de lapide usa esta, e nao "json_blob IS NOT NULL", que
# deixava a lapide do agente passar por conteudo.
HAS_PAYLOAD = "(json_blob IS NOT NULL AND json_blob != '%s')" % TOMBSTONE


def apagar_detalhe_do_indice(conn, ids):
    """
    Tira o detalhe cifrado do indice de vulnerabilidades das capturas que
    viraram lapide (purgadas ou arquivadas); as contagens ficam (AUD-190).
    Sem a tabela (banco anterior ao indice), nao faz nada.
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
    [F-261] Se uma captura e alerta: achado OU sinal de nivel Medio ou acima.

    Ate 2026-10-09 bastava qualquer bit de sinal (`score > 0`), inclusive os de
    nivel Info e Low que todo host ativo levanta o tempo todo: resolucao de DNS,
    troca de credencial do sshd, arquivo renomeado, porta de escuta efemera.
    Medido nas tres VMs do laboratorio: 45 de 45 capturas marcadas como alerta,
    e uma marca que sempre acende nao separa nada. Decisao no mesmo
    dia: achado comum nao gera alerta, e a separacao e pela NATUREZA (Info e
    inventario, Low e atividade rotineira), nunca pela frequencia, porque uma
    persistencia plantada que esta em toda captura nao pode virar "comum".

    Usa o resumo de achados que ja viaja com a captura, entao vale igual no
    agente, no servidor e para capturas de agentes anteriores a esta regra.

    PARAMETER score: anomaly_score usado como alert_score (bits de risk.SINAIS).
    PARAMETER findings_summary: {"Info": n, "Low": n, "Medium": n, ...} ou None.
    """
    resumo = findings_summary or {}
    for nivel in (risk.SEV_MEDIUM, risk.SEV_HIGH, risk.SEV_CRITICAL):
        try:
            if int(resumo.get(nivel) or 0) > 0:
                return True
        except (TypeError, ValueError):
            continue
    return risk.rank(score) >= risk.SEVERITY_ORDER[risk.SEV_MEDIUM]


# Colunas que o calendario le de cada captura (get_calendar_rows e
# get_calendar_rows_before usam a mesma montagem).
CALENDARIO_SELECT = ("SELECT id, agent_uuid, timestamp, capture_type, "
                     "findings_summary, custody FROM snapshots")


def _json_ou(bruto, padrao):
    """JSON guardado em coluna de texto; ilegivel ou vazio devolve o padrao."""
    if not bruto:
        return padrao
    try:
        valor = json.loads(bruto)
    except Exception:
        return padrao
    return valor if isinstance(valor, type(padrao)) or padrao is None else padrao


class DatabaseManager:
    def __init__(self, db_path=None, max_snapshots=DEFAULT_RETENTION_COUNT,
                 estado_dir=None):
        self.db_path = db_path if db_path else DEFAULT_DB_PATH
        self.max_snapshots = max_snapshots
        self.logger = logging.getLogger("DBManager")
        # Pasta do estado local (.agent_id, chaves geradas). No SQLite e a do
        # arquivo do banco, como sempre foi; com o PostgreSQL o destino e um
        # endereco, e a pasta vem de quem cria o DatabaseManager.
        self.motor = sqldb.motor_do_destino(self.db_path)
        if self.motor == sqldb.MOTOR_SQLITE:
            self.estado_dir = os.path.dirname(self.db_path) or "."
        else:
            self.estado_dir = estado_dir or os.path.dirname(DEFAULT_DB_PATH)

        # Motor do destino conferido antes de criar pasta ou arquivo.
        sqldb.conferir_destino(self.db_path)

        # Ensure data directory exists
        db_dir = self.estado_dir
        if db_dir and not os.path.exists(db_dir):
            try:
                os.makedirs(db_dir, exist_ok=True)
            except PermissionError:
                self.logger.critical(f"Permission denied creating directory: {db_dir}")
                raise

        # Identidade estavel do agente local, compartilhada por todos os modos
        # (snapshot/daemon/live/server) que recebem este DatabaseManager.
        self.agent_id = self._load_or_create_agent_id()

        self._init_db()

    def _load_or_create_agent_id(self):
        """
        Le (ou cria e persiste) um UUID estavel do agente, gravado ao lado do
        arquivo de banco. Mantem a identidade entre reinicios e unifica o
        agent_uuid usado por todos os modos.
        """
        import uuid
        id_dir = self.estado_dir
        id_file = os.path.join(id_dir, ".agent_id")
        try:
            if os.path.exists(id_file):
                with open(id_file, "r") as f:
                    existing = f.read().strip()
                    if existing:
                        return existing
            new_id = str(uuid.uuid4())
            with open(id_file, "w") as f:
                f.write(new_id)
            return new_id
        except Exception as e:
            # Fallback: id efemero se nao for possivel persistir.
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

                # 2.1 Cadeia de custodia: digest da captura e do antecessor,
                # em claro de proposito, para verificar a integridade e a
                # continuidade da serie sem precisar descriptografar nada.
                # ALTER guardado por try: bancos criados antes desta versao
                # ganham as colunas sem perder os dados ja coletados.
                for column, ctype in (("digest", "TEXT"),
                                      ("previous_digest", "TEXT"),
                                      ("custody", "TEXT"),
                                      # Contagem de achados por severidade, em
                                      # claro: permite triar todos os hosts
                                      # ("qual host esta pior?") sem
                                      # descriptografar captura por captura.
                                      # Guarda numeros, nunca o conteudo.
                                      ("findings_summary", "TEXT"),
                                      # Que TIPO de captura e esta. Sem isso o
                                      # banco nao distingue um heartbeat barato
                                      # de uma captura eBPF completa, e qualquer
                                      # limpeza trata os dois igual: ou guarda
                                      # heartbeat demais, ou apaga evidencia
                                      # junto. E o que torna a retencao granular
                                      # possivel, e o que deixa a linha do tempo
                                      # dizer o que cada ponto custou.
                                      ("capture_type", "TEXT"),
                                      # Quando o conteudo virou lapide. Antes
                                      # so a retencao criava a coluna, e a
                                      # lapide do agente ficava sem data.
                                      ("purged_at", "REAL"),
                                      # Resultado da conferencia da custodia
                                      # feita pelo servidor na gravacao.
                                      ("custody_check", "TEXT"),
                                      # Arquivamento frio: arquivo que guarda o
                                      # conteudo e o SHA-256 dele.
                                      ("archive_file", "TEXT"),
                                      ("archive_sha256", "TEXT")):
                    # Confere antes de alterar (sqldb.adicionar_coluna): o
                    # ALTER so roda quando falta a coluna, e um erro de
                    # verdade deixa de ser engolido como "ja existe".
                    try:
                        sqldb.adicionar_coluna(conn, "snapshots", column, ctype)
                    except Exception as exc:
                        self.logger.warning("Column snapshots.%s: %s"
                                            % (column, exc))

                # 3. Indexes
                # FQDN do agente, em claro como os demais metadados de
                # inventario. ALTER guardado: bancos antigos ganham a coluna.
                for coluna, tipo in (("fqdn", "TEXT"), ("cycle_seconds", "INTEGER"),
                                     ("host_uptime", "INTEGER"),
                                     ("agent_uptime", "INTEGER"),
                                     ("clock_offset", "REAL"),
                                     ("clock_measured", "INTEGER"),
                                     # [F-227] Todos os nomes e todos os
                                     # enderecos do host, em JSON. Um host
                                     # aparece com nomes diferentes em sistemas
                                     # diferentes, e numa peca forense e isso
                                     # que o amarra ao laudo.
                                     ("hostnames", "TEXT"),
                                     ("ip_addresses", "TEXT"),
                                     # Capacidades do agente. A coluna era
                                     # criada por ALTER dentro de cada leitura
                                     # e gravacao (AUD-030): DDL num caminho de
                                     # leitura, com trava de escrita a cada
                                     # abertura da tela dos hosts.
                                     ("capabilities", "TEXT"),
                                     # [F-217] Cadencia em vigor no agente.
                                     ("capture_every", "INTEGER"),
                                     # ID e VERSION_ID do os-release, para
                                     # o produto OVAL de cada host.
                                     ("os_id", "TEXT"),
                                     ("os_version_id", "TEXT"),
                                     ("idle_mode", "INTEGER"),
                                     # [C-107 a C-113] Ultimo heartbeat,
                                     # estado acumulado dos alarmes de arquivo
                                     # e sugestoes de captura (modo suggest).
                                     ("heartbeat", "TEXT"),
                                     ("alarmes", "TEXT"),
                                     ("sugestoes", "TEXT")):
                    try:
                        sqldb.adicionar_coluna(conn, "agents", coluna, tipo)
                    except Exception as exc:
                        self.logger.warning("Column agents.%s: %s"
                                            % (coluna, exc))

                # [C-110, C-116] Serie dos heartbeats (vitais, saude, rede) e
                # ajustes da escalada por agente (C-112).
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

                # Etiquetas do agente (ambiente, criticidade, dono) para agrupar
                # e filtrar os hosts. Tabela propria: a 'agents' e reescrita a
                # cada check-in.
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS agent_labels (
                        agent_uuid TEXT PRIMARY KEY,
                        etiquetas TEXT NOT NULL,
                        updated_at REAL,
                        updated_by TEXT
                    )
                """))

                conn.execute("CREATE INDEX IF NOT EXISTS idx_snap_synced ON snapshots(synced)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_snap_agent_ts ON snapshots(agent_uuid, timestamp)")

                conn.commit()
        except Exception as e:
            self.logger.critical(f"Schema Initialization Failed: {e}")
            raise

    # --------------------------------------------------------------------------
    # WRITE OPERATIONS
    # --------------------------------------------------------------------------
    def get_last_digest(self, agent_uuid="local"):
        """
        Digest da ultima captura deste agente, que sera o elo anterior da
        proxima. None quando ainda nao ha antecessor.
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
        Serie de registros de custodia do agente, em ordem cronologica, para
        verificar se alguma captura foi removida ou reordenada.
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

    def get_previous_custody(self, agent_uuid, before_id):
        """
        Custodia da captura anterior a `before_id` do mesmo agente, ou None.
        E o elo contra o qual a captura nova e conferida.
        """
        try:
            with closing(self._get_conn()) as conn:
                row = conn.execute(
                    "SELECT custody FROM snapshots WHERE agent_uuid = ? "
                    "AND id < ? AND custody IS NOT NULL "
                    "ORDER BY id DESC LIMIT 1", (agent_uuid, before_id)).fetchone()
                return json.loads(row[0]) if row and row[0] else None
        except Exception as e:
            self.logger.error(f"Get Previous Custody Failed: {e}")
            return None

    def set_custody_check(self, snap_id, resultado):
        """Grava o resultado da conferencia de custodia de uma captura."""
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
        Grava o carimbo RFC 3161 em custody.timestamp_authority e o resultado
        da conferencia dele em custody_check.carimbo, numa transacao so. O
        registro assinado pelo agente tinha esse campo em None; a conferencia
        da assinatura o devolve a None antes de verificar.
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

    def get_custody_of(self, snap_id):
        """(custodia, conferencia na gravacao) de uma captura; Nones se nao ha."""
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
        Capturas de um agente para a tela de conferencia: id, quando o servidor
        gravou, se o conteudo ainda existe, a custodia e a conferencia feita na
        gravacao. Em ordem cronologica. Periodo e limite opcionais vao para o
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
                        "CASE WHEN " + HAS_PAYLOAD + " THEN 1 ELSE 0 END, archive_file "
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
                                  "archive_file": r[5]})
                return saida
        except Exception as e:
            self.logger.error(f"Get Custody Rows Failed: {e}")
            return []

    def insert_snapshot(self, encrypted_bundle, agent_uuid="local", metrics=None,
                        custody=None, findings_summary=None,
                        capture_type=CAPTURE_FULL):
        if metrics is None: metrics = {}

        # Prepare JSON before lock
        blob_json = json.dumps(encrypted_bundle)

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
                        findings_summary, capture_type
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
                """, (
                    agent_uuid,
                    time.time(),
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
                    capture_type or CAPTURE_FULL
                ))
                # Guarda o id da linha recem-inserida para retorno ao chamador
                # (antes retornava True, o que fazia o log exibir "ID: True").
                # O id vem de sqldb.inserir, que no SQLite e o lastrowid.

                # 3. Teto por contagem, por LAPIDE. Ate 2026-11-20 era um
                # DELETE da linha inteira: medido no laboratorio, cada agente
                # ficava com exatamente max_snapshots linhas e os ids antigos
                # sumiam, rompendo a cadeia de custodia encadeada por digest.
                # Agora so o conteudo sai; a linha, o digest e o elo ficam.
                # max_snapshots <= 0 desliga o teto (o servidor usa a
                # RetentionPolicy, que tem idade, tamanho e cota por agente).
                if self.max_snapshots and self.max_snapshots > 0:
                    conn.execute(
                        "UPDATE snapshots SET json_blob = ?, purged_at = ? "
                        "WHERE id IN (SELECT id FROM snapshots "
                        "WHERE agent_uuid = ? AND " + HAS_PAYLOAD + " "
                        "ORDER BY id DESC LIMIT " + sqldb.SEM_LIMITE + " OFFSET ?)",
                        (TOMBSTONE, time.time(), agent_uuid,
                         self.max_snapshots))

                conn.commit()
                return snap_id
        except Exception as e:
            self.logger.error(f"Insert Failed: {e}")
            return None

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
                # Uptime e desvio de relogio: aceitam ZERO como valor legitimo
                # (host recem-ligado; relogio medido e em sincronia), por isso o
                # teste e 'is not None', nao truthy.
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
                # [F-227] Listas guardadas como JSON. Lista VAZIA nao sobrescreve
                # o que ja existe: um agente antigo, que ainda nao envia estes
                # campos, apagaria a identidade estendida a cada check-in.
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
        Capturas ja entregues cujo digest ainda nao foi confirmado pelo servidor.

        Sao as candidatas a liberar espaco no agente. Entregue nao significa
        guardado: a entrega termina na fila de ingestao do servidor, e entre a
        fila e o disco ainda ha um passo que pode falhar. Apagar aqui com base
        no aceite da entrega perderia a captura nas DUAS pontas.
        """
        try:
            with closing(self._get_conn()) as conn:
                # HAS_PAYLOAD e nao "IS NOT NULL": a lapide e um marcador, e
                # com IS NOT NULL as primeiras `limit` linhas ja purgadas
                # voltavam toda vez e a limpeza parava de avancar.
                cursor = conn.execute(
                    "SELECT id, digest FROM snapshots "
                    "WHERE synced = 1 AND digest IS NOT NULL AND agent_uuid = ? AND "
                    + HAS_PAYLOAD + " ORDER BY id ASC LIMIT ?", (self.agent_id, limit))
                return [{"id": r[0], "digest": r[1]} for r in cursor]
        except Exception as e:
            self.logger.error(f"Listing confirmed candidates failed: {e}")
            return []

    def purge_confirmed(self, snapshot_ids):
        """
        Libera o conteudo local das capturas que o servidor confirmou guardar.

        A LINHA permanece, com digest e encadeamento: e o mesmo cuidado da
        retencao no servidor, porque apagar o elo romperia a cadeia de custodia
        do proprio agente e a verificacao local passaria a falhar.
        """
        if not snapshot_ids:
            return 0
        try:
            with closing(self._get_conn()) as conn:
                marcas = ",".join("?" * len(snapshot_ids))
                # Marcador, nao NULL: a coluna e NOT NULL desde o esquema
                # original. Eu ja tinha cometido este mesmo erro na fila de
                # ingestao e o repeti aqui, com um agravante: falhava em
                # silencio a cada ciclo, entao o banco local do agente NUNCA
                # era liberado e crescia sem limite, exatamente o problema que
                # esta funcao existe para resolver.
                cur = conn.execute(
                    "UPDATE snapshots SET json_blob = ?, purged_at = ? "
                    "WHERE agent_uuid = ? AND id IN (%s)" % marcas,
                    [TOMBSTONE, time.time(), self.agent_id] + list(snapshot_ids))
                conn.commit()
                return cur.rowcount
        except Exception as e:
            self.logger.error(f"Purging confirmed snapshots failed: {e}")
            return 0

    def set_capabilities(self, agent_uuid, capabilities):
        """
        Guarda o retrato de capacidades enviado pelo agente.

        Em coluna propria e em claro: e metadado operacional, nao conteudo de
        investigacao, e a triagem dos hosts precisa dele sem descriptografar
        nada.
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
        """Capacidades de um agente, ou de todos, para a tela dos hosts."""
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
    # [C-107 a C-113] HEARTBEAT, ALARMES DE ARQUIVO E AJUSTES POR AGENTE
    # --------------------------------------------------------------------------
    def record_heartbeat(self, agent_uuid, heartbeat, agora=None):
        """
        Guarda o heartbeat (serie e ultimo), acumula o estado dos alarmes de
        arquivo e as sugestoes de captura. Nunca levanta: o check-in segue.
        """
        # [AUD-111 a AUD-113] So a estrutura conhecida, com tipos conferidos:
        # o JSON gravado nunca e cortado e a tela nunca recebe tipo errado.
        from src.core.heartbeat import sanear_heartbeat, MAX_TRIPWIRES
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
                    atual["vezes"] = int(atual.get("vezes") or 0) + 1
                    alarmes[caminho] = atual
                # Teto de chaves: fica o que mudou por ultimo (AUD-111).
                if len(alarmes) > MAX_TRIPWIRES:
                    ordem = sorted(alarmes, key=lambda c: (alarmes[c] or {}).get(
                        "quando") or (alarmes[c] or {}).get("base") or 0, reverse=True)
                    alarmes = dict((c, alarmes[c]) for c in ordem[:MAX_TRIPWIRES])
                for sug in heartbeat.get("sugestoes") or []:
                    sugestoes.append({"quando": float(sug.get("quando") or agora),
                                      "regra": sug["regra"], "descricao": sug["descricao"]})
                sugestoes = sugestoes[-20:]
                # O que vai para a coluna em claro e o que o agente mandou,
                # sem os deltas (que ja foram para o estado acumulado).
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
        """Ultimo heartbeat, alarmes acumulados e sugestoes de um agente."""
        try:
            with closing(self._get_conn()) as conn:
                linha = conn.execute("SELECT heartbeat, alarmes, sugestoes FROM agents "
                                     "WHERE uuid = ?", (agent_uuid,)).fetchone()
        except Exception as e:
            self.logger.error(f"Reading idle state failed: {e}")
            linha = None
        if not linha:
            return {"heartbeat": None, "alarmes": {}, "sugestoes": []}
        # Saneado tambem na leitura: linha gravada antes do saneamento, ou
        # alterada no banco, nao derruba a tela (AUD-113).
        from src.core.heartbeat import sanear_heartbeat, sanear_sugestoes
        bruto = _json_ou(linha[0], None)
        hb = sanear_heartbeat(bruto) if isinstance(bruto, dict) else None
        from src.core.heartbeat import _num
        if hb is not None:
            # [AUD-139] bool, NaN e infinito nao sao instante.
            hb["recebido_em"] = _num(bruto.get("recebido_em"))
        alarmes = {}
        for c, v in _json_ou(linha[1], {}).items():
            if isinstance(c, str) and isinstance(v, dict):
                # [AUD-128] Linha antiga ou alterada: so numero finito em quando.
                v = dict(v)
                for campo in ("quando", "base"):
                    if campo in v:
                        v[campo] = _num(v[campo])
                alarmes[c] = v
        return {"heartbeat": hb, "alarmes": alarmes,
                "sugestoes": sanear_sugestoes(_json_ou(linha[2], []))}

    def clear_suggestions(self, agent_uuid):
        """O operador decidiu sobre as sugestoes: a lista recomeca."""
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
        """Serie de heartbeats de um agente desde um instante (mais antigo antes)."""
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
        """Ajustes da escalada gravados para o agente (dict, vazio se nenhum)."""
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
        """Etiquetas de todos os agentes: {uuid: {campo: valor}}."""
        try:
            with closing(self._get_conn()) as conn:
                linhas = conn.execute("SELECT agent_uuid, etiquetas FROM agent_labels").fetchall()
        except Exception as e:
            self.logger.error(f"Reading agent labels failed: {e}")
            return {}
        return dict((r[0], _json_ou(r[1], {})) for r in linhas)

    def set_agent_labels(self, agent_uuid, etiquetas, quem="dashboard"):
        """Grava (substitui) as etiquetas do agente. Dict vazio apaga a linha."""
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

    def set_agent_settings(self, agent_uuid, ajustes, quem="dashboard"):
        """Grava (substitui) os ajustes do agente. Dict vazio apaga a linha."""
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

    def digests_present(self, digests):
        """
        Quais destes digests estao de fato guardados aqui.

        Chamada no SERVIDOR para responder ao agente. Conferir o digest, e nao o
        id, e o que torna a resposta confiavel: o id e local de cada lado, o
        digest identifica o conteudo.
        """
        if not digests:
            return []
        try:
            with closing(self._get_conn()) as conn:
                marcas = ",".join("?" * len(digests))
                # Lapide conta como recebida: a captura chegou e o conteudo foi
                # removido pela politica de retencao do servidor, que guarda o
                # elo. Com o filtro HAS_PAYLOAD (ate 2026-11-20), uma captura
                # que o servidor limpou antes de o agente perguntar nunca era
                # confirmada, e o agente a guardava para sempre.
                # ORDER BY: sem ele a ordem e a que o motor entregar, e muda
                # do SQLite para o PostgreSQL.
                cursor = conn.execute(
                    "SELECT digest FROM snapshots WHERE digest IN (%s) "
                    "ORDER BY id" % marcas, list(digests))
                return [r[0] for r in cursor]
        except Exception as e:
            self.logger.error(f"Checking digests failed: {e}")
            return []

    def get_pending_snapshots(self, limit=50):
        try:
            with closing(self._get_conn()) as conn:
                # Leva junto metricas, custodia e resumo de achados: o servidor
                # precisa deles para montar a triagem dos hosts sem
                # descriptografar, e a custodia carrega o digest que identifica
                # a captura de forma idempotente no reenvio.
                # Lapide nunca sobe: o teto por contagem pode ter tirado o
                # conteudo de uma captura ainda nao entregue, e mandar o
                # marcador faria o servidor gravar uma "captura" sem conteudo.
                cursor = conn.execute(
                    "SELECT id, json_blob, cpu_avg, mem_used_mb, pids_count, "
                    "alert_score, custody, findings_summary, capture_type "
                    "FROM snapshots WHERE synced=0 AND agent_uuid = ? AND " + HAS_PAYLOAD + " "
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
                        'data': json.loads(r['json_blob']),
                        'metrics': {'cpu': r['cpu_avg'], 'mem': r['mem_used_mb'],
                                    'pids': r['pids_count'],
                                    'score': r['alert_score']},
                        'custody': _load(r['custody']),
                        'findings_summary': _load(r['findings_summary']),
                        # Viaja com a captura: quem decide o que a limpeza pode
                        # descartar e o SERVIDOR, que guarda todos os hosts. Se
                        # o tipo nao subir, o servidor assume o padrao e um
                        # heartbeat barato entra no acervo como se fosse captura
                        # completa, que e a mesma classe de defeito que este
                        # projeto ja paga caro: duas pontas com o mesmo fato,
                        # divergindo sem avisar.
                        'capture_type': r['capture_type'] or CAPTURE_FULL,
                    })
                return pending
        except Exception as e:
            self.logger.error(f"Get Pending Failed: {e}")
            return []

    def ultimas_capturas_com_conteudo(self, agent_uuid, limite=10):
        """
        [(id, timestamp, capture_type)] das capturas que nao sao ociosas
        (completa, de cenario, de escalada), da mais recente para a mais
        antiga. Usada pelos relatorios: o heartbeat ocioso nao traz o
        inventario e nao pode esconder a ultima captura completa (AUD-181).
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
        [(id, agent_uuid, timestamp, capture_type)] das capturas com conteudo
        (sem o ocioso e sem lapide) de id maior que ultimo_id, em ordem de id,
        no maximo 'lote' linhas: o indice percorre o historico em paginas,
        sem carregar tudo na memoria (AUD-191).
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
        [UX-043] Versao do agente que fez a captura (collector_version do
        registro de custodia), ou None quando a captura nao a registra.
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
        Retorna a lista leve de snapshots (apenas colunas quentes) dentro da
        janela de tempo, ordenada do mais recente para o mais antigo.

        Espelha o contrato de storage/db_handler.DatabaseHandler.get_history:
        cada item e um dict com id, timestamp, agent_uuid e as metricas quentes.
        Os controllers live/server dependem do acesso por chave (ex.: item['id']).

        PARAMETER start_ts: limite inferior do timestamp (epoch, inclusivo).
        PARAMETER end_ts: limite superior do timestamp (epoch, inclusivo).
        PARAMETER agent_filter: se informado, restringe a um agent_uuid.
        """
        # [F-255] capture_type entra na lista leve: a barra de navegacao precisa
        # dizer se a captura e completa, de cenario ou ociosa, e sem isto a
        # coleta do incidente fica igual as dezenas em volta. NULL fica NULL
        # (captura gravada antes da coluna existir): quem exibe diz "nao
        # registrado", em vez de presumir "completa".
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
                return [dict(zip(cols, row)) for row in cursor.fetchall()]
        except Exception as e:
            self.logger.error(f"Get History Failed: {e}")
            return []

    def get_calendar_rows(self, start_ts, end_ts, agent_filter=None):
        """
        [F-259] Capturas da janela, so com o que o calendario usa, em claro.

        Devolve dicts com id, agent_uuid, collected_at (instante em que o
        SERVIDOR gravou: a coleta), captured_at (instante em que o AGENTE
        capturou, lido da custodia; None se a captura nao o traz),
        capture_type e findings_summary. Nao decifra nada.

        Inclui capturas ja limpas pela retencao: a lapide guarda o resumo, e a
        captura aconteceu. Filtrar por purged_at, alem de errado no merito,
        falharia em banco novo, onde a coluna ainda nao existe, e o calendario
        viria vazio sem erro.

        A janela filtra pela coleta, que e a coluna indexavel; o calendario
        agrupa pela captura. Uma captura entregue com atraso cai no dia em que
        foi capturada.

        PARAMETER start_ts: inicio da janela (epoch, inclusivo).
        PARAMETER end_ts: fim da janela (epoch, inclusivo).
        PARAMETER agent_filter: se informado, restringe a um agent_uuid.
        """
        sql = CALENDARIO_SELECT + " WHERE timestamp BETWEEN ? AND ?"
        params = [start_ts, end_ts]
        if agent_filter:
            sql += " AND agent_uuid = ?"
            params.append(agent_filter)
        # Ordem explicita: sem ela cada motor entrega na sua.
        sql += " ORDER BY timestamp, id"
        try:
            return self._linhas_de_calendario(sql, params)
        except Exception as e:
            self.logger.error(f"Get Calendar Rows Failed: {e}")
            return []

    def _linhas_de_calendario(self, sql, params):
        """Executa a consulta do calendario e monta os dicts (levanta)."""
        linhas = []
        with closing(self._get_conn()) as conn:
            for sid, uuid, ts, tipo, resumo, custodia in conn.execute(
                    sql, params):
                def _json(bruto):
                    try:
                        return json.loads(bruto) if bruto else {}
                    except Exception:
                        return {}
                capturado = _json(custodia).get("captured_at")
                try:
                    capturado = float(capturado) if capturado else None
                except (TypeError, ValueError):
                    capturado = None
                linhas.append({"id": sid, "agent_uuid": uuid,
                               "collected_at": ts,
                               "captured_at": capturado,
                               "capture_type": tipo,
                               "findings_summary": _json(resumo)})
        return linhas

    def get_calendar_rows_before(self, start_ts, n=6, agent_filter=None):
        """
        [F-280] As `n` ultimas capturas de cada agente ANTES de `start_ts`.

        A tela de capturas carrega o mes (com um dia de margem) e calcula a
        lacuna pela captura anterior de cada host. A primeira captura do mes
        ficava sem anterior, e um host parado 30 dias aparecia sem a marca de
        lacuna (medido no lab em 2026-11-20). Estas linhas servem so de contexto
        para o calculo; o chamador as tira do que exibe.

        PARAMETER start_ts: inicio da janela exibida (epoch).
        PARAMETER n: quantas capturas anteriores por agente (o tipico usa 5
                     intervalos, ou seja, 6 capturas).
        PARAMETER agent_filter: se informado, so esse agente.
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
            # So as linhas pedidas, por id, em fatias. Ate 2026-11-20 o banco
            # inteiro anterior ao mes era lido (e cada linha passava por dois
            # json.loads) para filtrar meia duzia de ids em Python.
            linhas = []
            for i in range(0, len(ids), 500):
                fatia = ids[i:i + 500]
                linhas += self._linhas_de_calendario(
                    CALENDARIO_SELECT + " WHERE id IN (%s)"
                    % ",".join("?" * len(fatia)), fatia)
            linhas.sort(key=lambda l: l["collected_at"] or 0)
            return linhas
        except Exception as e:
            self.logger.error(f"Get Calendar Rows Before Failed: {e}")
            return []

    def get_captured_at(self, snap_id):
        """
        [F-259] Instante em que o AGENTE fez a captura, lido da custodia.

        Devolve None quando a captura nao traz a data, para o chamador dizer
        "coletado em" em vez de apresentar a coleta como captura.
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
        """{agent_uuid: hostname} de todos os agentes conhecidos."""
        try:
            with closing(self._get_conn()) as conn:
                return {u: (h or u) for u, h in conn.execute(
                    "SELECT uuid, hostname FROM agents")}
        except Exception as e:
            self.logger.error(f"Get Agent Names Failed: {e}")
            return {}

    def get_capture_meta(self, snap_id):
        """Colunas em claro de uma captura (sem o conteudo), ou None."""
        cols = ['id', 'timestamp', 'agent_uuid', 'capture_type', 'alert_score', 'is_alert',
                'digest', 'previous_digest', 'findings_summary', 'purged_at']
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
        item["findings_summary"] = _json_ou(item.get("findings_summary"), {})
        return item

    def get_snapshot_details(self, snap_id):
        try:
            with closing(self._get_conn()) as conn:
                cursor = conn.execute("SELECT json_blob FROM snapshots WHERE id = ?", (snap_id,))
                row = cursor.fetchone()
                # Lapide nao e conteudo: devolver o marcador fazia o servidor
                # tentar decifra-lo e registrar uma falha de seguranca falsa.
                if not row or row[0] is None or row[0] == TOMBSTONE:
                    return None
                return json.loads(row[0])
        except Exception:
            return None

    def get_fleet_status(self):
        """
        Situacao de risco de cada agente, para a triagem dos hosts.

        Junta os metadados do agente com a ULTIMA captura dele, usando apenas
        colunas em claro. Assim o analista consegue ordenar dezenas ou centenas
        de hosts por gravidade ("qual esta pior?") sem descriptografar nada, que
        seria caro e exporia conteudo desnecessariamente.

        A ordem e ESTAVEL, por nome do host. Antes era por last_seen, que muda a
        cada check-in: as linhas trocavam de lugar sozinhas entre atualizacoes da
        tela e o operador perdia a referencia visual do host que estava olhando,
        exatamente quando a tela se atualiza mais rapido, que e durante um
        incidente. Painel vivo nao pode significar painel que se reorganiza; o
        uuid entra como desempate para a ordem nunca depender do acaso.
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
                    try:
                        item["findings"] = json.loads(raw) if raw else {}
                    except Exception:
                        item["findings"] = {}
                    # [F-227] Listas de identidade. Guardadas em JSON; um valor
                    # ilegivel vira lista vazia, e a tela cai no nome principal,
                    # em vez de todos os hosts quebrar por um registro torto.
                    for campo in ("hostnames", "ip_addresses"):
                        bruto = item.get(campo)
                        try:
                            item[campo] = json.loads(bruto) if bruto else []
                        except Exception:
                            item[campo] = []
                    # [F-452] Resumo do agente ocioso para a linha do host: so
                    # o instante do heartbeat sai do bloco inteiro.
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
