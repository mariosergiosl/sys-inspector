# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tools/copiar_sqlite_para_postgres.py
# DESCRIPTION: Copy the server database from SQLite to PostgreSQL.
#
#              One-shot copy, repeatable: it is the way to have the same test
#              data on both engines, and the migration path of a server that
#              starts on SQLite and moves to PostgreSQL. It is not a
#              continuous synchronization: writing to two databases at the
#              same time leaves them different, without warning, at the first
#              partial failure.
#
#              Steps:
#              1. Takes a consistent copy of the SQLite file with the SQLite
#                 backup API (the server may keep running) and reads only it.
#              2. Refuses a destination with data in any sys-inspector table,
#                 before changing anything in it, unless --substituir, which
#                 lists what will be removed before removing it.
#              3. Creates the schema on PostgreSQL with the server's own
#                 modules, the same way the server creates it.
#              4. Copies every table keeping the original ids (the custody
#                 chain, the capture_id of the events and the commands point
#                 to them), one transaction per table, and moves each id
#                 sequence past the largest id copied. Rows go in batches of
#                 500: memory holds one batch, never a whole table.
#              5. Compares both sides table by table: row count and SHA-256
#                 of all rows in primary key order, also read in batches.
#                 Exit 0 only when every table matches.
#
# USAGE:       python3 tools/copiar_sqlite_para_postgres.py \
#                  --origem /var/lib/sys-inspector/sys_inspector.db \
#                  --destino 'postgresql://user@127.0.0.1/db?passfile=/etc/x/pgpass'
#
# EXIT CODES:  0 copied and identical; 1 copied with a difference or failed;
#              2 refused before writing (usage, destination with data).
#
# AUTHOR:      Mario Luz
# ==============================================================================

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from src.core import sqldb  # noqa: E402
from src.version import __version__  # noqa: E402

# Copy order and primary key of each known table.
TABELAS = (
    ("agents", "uuid"),
    ("agent_priority", "agent_uuid"),
    ("snapshots", "id"),
    ("ingest_queue", "id"),
    ("agent_commands", "id"),
    ("events", "id"),
    ("executed_commands", "command_id"),
    ("heartbeats", "id"),
    ("agent_settings", "agent_uuid"),
    ("retention_settings", "tipo"),
    ("evidence_access", "id"),
    # [AUD-134] Compliance (OpenSCAP), access log verification, panel users
    # and agent certificates. Sessions and login attempts are not copied:
    # whoever logs in again on the new server opens a new one.
    ("scap_runs", "id"),
    ("evidence_access_conferencia", "id"),
    ("painel_usuarios", "id"),
    ("agent_certificates", "id"),
    ("agent_enrollment_tokens", "id"),
    # [AUD-157] Public API tokens, agent labels and cold archives. Without the
    # copied tokens, --substituir left old tokens in the destination that could
    # land on a new usuario_id; without archive_files, the check and the
    # restore of the cold archive failed on PostgreSQL.
    ("painel_tokens_api", "id"),
    ("agent_labels", "agent_uuid"),
    ("archive_files", "nome"),
    # [AUD-188] Vulnerability index of the reports (src/reports/indice.py).
    ("vuln_index", "id"),
    # Public signing key of each agent (custody verification).
    ("agent_signing_keys", "agent_uuid"),
    ("agent_signing_keys_replaced", "id"),
    # [F-506] Refused agent keys.
    ("agent_signing_keys_refused", "id"),
    # [C-049] Reference machine of each agent.
    ("reference_machines", "agent_uuid"),
    # [F-513] Changes made on the Settings screen.
    ("panel_settings", "id"),
    # [F-534] Collection plans, queue of the export destinations and TAXII collection.
    ("collection_plans", "id"),
    ("collection_bursts", "plan_id, agent_uuid, slot"),
    ("export_events", "id"),
    ("export_seen", "agent_uuid, fingerprint"),
    ("export_cursor", "destination"),
    ("taxii_objects", "id"),
)
COM_SEQUENCIA = ("snapshots", "ingest_queue", "agent_commands", "events",
                 "heartbeats", "evidence_access", "scap_runs",
                 "evidence_access_conferencia", "painel_usuarios",
                 "agent_certificates", "agent_enrollment_tokens", "painel_tokens_api",
                 "vuln_index", "agent_signing_keys_replaced", "agent_signing_keys_refused",
                 "panel_settings", "collection_plans", "export_events", "taxii_objects")
# Text key: the ORDER BY order differs between engines (database collation on
# PostgreSQL, binary on SQLite), so these tables are sorted in Python. They
# are the small ones (one row per agent, plan burst or finding); the large ones have
# an integer key and are read in batches already sorted by the database.
CHAVE_DE_TEXTO = ("agents", "agent_priority", "agent_settings", "retention_settings",
                  "agent_labels", "archive_files", "agent_signing_keys", "reference_machines",
                  "collection_bursts", "export_seen", "export_cursor")
LOTE = 500
# [AUD-146] Sessions and login attempts are not copied, but in the
# destination they are deleted too with --substituir: an old session must not
# be valid for the user with the same id that the copy writes.
SEM_COPIA = ("painel_sessoes", "painel_tentativas")
# [F-529] [F-530] Made from the events and the captures. Not copied and no reason to
# refuse a destination: they are emptied, and the server fills them when it starts.
DERIVADAS = ("events_summary", "events_summary_state", "capture_instants")

SAIDA_OK = 0
SAIDA_DIFERENCA = 1
SAIDA_RECUSA = 2


def criar_esquema(destino, pasta_estado):
    """Create the tables in the destination with the server's own modules."""
    from src.core.database import DatabaseManager
    from src.core.ingest import IngestQueue
    from src.core.commands import CommandQueue
    from src.core.events import EventStore
    from src.core.executed import ExecutionLedger
    DatabaseManager(db_path=destino, max_snapshots=0, estado_dir=pasta_estado)
    IngestQueue(destino)
    CommandQueue(destino)
    EventStore(destino)
    ExecutionLedger(destino)
    from src.core.acessos import RegistroDeAcessos
    from src.core.retention import RetentionPolicy
    RegistroDeAcessos(destino)
    from src.core.scap import ScapStore
    from src.core.autenticacao import Autenticacao, Cofre
    from src.core.mtls import Certificados
    ScapStore(destino)
    # Vault unused here: only the schema of the login tables.
    Autenticacao(destino, Cofre(os.path.join(pasta_estado, "auth-secret.key")))
    Certificados(destino)
    pol = RetentionPolicy(destino)
    from contextlib import closing
    with closing(pol._conn()) as conn:
        pol._ensure_schema(conn)
        conn.commit()
    from src.core import arquivo_frio
    with closing(sqldb.conectar(destino)) as conn:
        arquivo_frio.preparar(conn)
        conn.commit()
    from src.reports.indice import IndiceDeVulnerabilidades
    IndiceDeVulnerabilidades(destino)
    from src.core.chaves_agentes import ChavesDosAgentes
    ChavesDosAgentes(destino)
    # [F-534] No destination and no command queue: only the schema. The export queue
    # creates its tables by itself only when there is a destination.
    from src.core.config_painel import ConfigDoPainel
    ConfigDoPainel(destino, {})
    from src.core.fila_de_saida import FilaDeSaida
    from src.core.plano_coleta import PlanosDeColeta
    from src.core.taxii import Colecao
    FilaDeSaida(destino, {})._criar_tabelas()
    PlanosDeColeta(destino, None)
    Colecao({"name": "taxii", "type": "taxii"}).abrir_banco(destino)


def copia_consistente(origem, pasta):
    """
    Copy the SQLite file consistently and return the path of the copy.

    Connection.backup only exists from Python 3.7 on; the Python 3.6 of SLES 15
    and Leap 15 lacks it. VACUUM INTO (SQLite 3.27 on) makes the same
    consistent copy in a read transaction, including what is in the WAL file,
    and runs on both Python versions.
    """
    destino = os.path.join(pasta, "origem.db")
    fonte = sqlite3.connect("file:%s?mode=ro" % origem, uri=True)
    try:
        if hasattr(fonte, "backup"):
            alvo = sqlite3.connect(destino)
            try:
                fonte.backup(alvo)
            finally:
                alvo.close()
        else:
            fonte.execute("VACUUM INTO ?", (destino,))
    finally:
        fonte.close()
    return destino


def contar(conn, tabela):
    """Rows of a table."""
    return conn.execute("SELECT COUNT(*) FROM %s" % tabela).fetchone()[0]


def maiores_ids(conn):
    """
    [F-534] Largest id ever used in each table of the SQLite source, by table.

    The rows with the largest ids may be gone: the export queue is emptied after the
    delivery, and its cursors keep the last id sent. A lower id would never be sent.
    """
    if "sqlite_sequence" not in {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}:
        return {}
    return {r[0]: r[1] or 0 for r in conn.execute("SELECT name, seq FROM sqlite_sequence")}


def resumo(conn, tabela, colunas, chave):
    """
    SHA-256 of all rows, in key order, and the count.

    Integer key table: read in batches already sorted by the database, one
    batch at a time in memory (AUD-083; before, the whole table was loaded and
    sorted in Python). Text key table: sorted in Python, because the text order
    differs between engines; these are the one-row-per-agent tables.
    """
    lista = ", ".join(colunas)
    h = hashlib.sha256()
    total = 0

    def soma(linha):
        h.update(json.dumps(list(linha), sort_keys=True,
                            default=repr).encode("utf-8"))
        h.update(b"\n")

    if tabela in CHAVE_DE_TEXTO:
        posicoes = [colunas.index(c) for c in chave.split(", ")]
        linhas = [list(l) for lote in sqldb.ler_em_lotes(
            conn, "SELECT %s FROM %s" % (lista, tabela), (), LOTE) for l in lote]
        linhas.sort(key=lambda l: [(l[p] is None, l[p]) for p in posicoes])
        for linha in linhas:
            soma(linha)
        return len(linhas), h.hexdigest()
    for lote in sqldb.ler_em_lotes(
            conn, "SELECT %s FROM %s ORDER BY %s" % (lista, tabela, chave), (),
            LOTE):
        for linha in lote:
            soma(linha)
        total += len(lote)
    return total, h.hexdigest()


def copiar(origem, destino, substituir=False, saida=print):
    """Run the copy. Returns the exit code."""
    if sqldb.motor_do_destino(destino) != sqldb.MOTOR_POSTGRESQL:
        saida("[RECUSA] --destino deve ser um endereco postgresql://")
        return SAIDA_RECUSA
    if not os.path.isfile(origem):
        saida("[RECUSA] origem inexistente: %s" % origem)
        return SAIDA_RECUSA
    sqldb.conferir_destino(destino)

    pasta = tempfile.mkdtemp(prefix="si-copia-")
    try:
        copia = copia_consistente(origem, pasta)
        saida("--- Origem: %s (copia consistente em %s)" % (origem, copia))
        saida("--- Destino: %s" % sqldb.destino_sem_senha(destino))

        orig = sqldb.conectar(copia)
        dest = sqldb.conectar(destino)
        try:
            presentes_o = sqldb.tabelas(orig)
            presentes_d = sqldb.tabelas(dest)
            conhecidas = {t for t, _ in TABELAS} | set(SEM_COPIA) | set(DERIVADAS)
            for sobra in sorted(presentes_o - conhecidas):
                saida("[AVISO] tabela %s da origem nao e do sys-inspector; "
                      "nao copiada" % sobra)
            plano = [(t, k) for t, k in TABELAS if t in presentes_o]

            # Checked BEFORE creating the schema, and in every sys-inspector
            # table the destination has, not only the ones the source has: a
            # refused destination leaves with no change at all (AUD-087).
            com_dados = []
            for t in [t for t, _ in TABELAS] + list(SEM_COPIA):
                if t in presentes_d:
                    n = contar(dest, t)
                    if n:
                        com_dados.append((t, n))
            if com_dados and not substituir:
                for t, n in com_dados:
                    saida("[RECUSA] destino ja tem %d linha(s) em %s" % (n, t))
                saida("[RECUSA] use --substituir para apagar e copiar de novo")
                return SAIDA_RECUSA
            if com_dados:
                for t, n in com_dados:
                    saida("--- Removendo do destino: %d linha(s) de %s" % (n, t))
                for t, _ in com_dados:
                    if (t == "evidence_access"
                            and sqldb.motor_da_conexao(dest) == sqldb.MOTOR_POSTGRESQL):
                        # The access log is append-only (trigger);
                        # --substituir is the explicit order to delete.
                        saida("--- Gatilho de so-acrescimo de evidence_access "
                              "suspenso para a substituicao")
                        dest.execute("ALTER TABLE evidence_access DISABLE TRIGGER "
                                     "trg_evidence_access_so_acrescimo")
                        dest.execute("DELETE FROM %s" % t)
                        dest.execute("ALTER TABLE evidence_access ENABLE TRIGGER "
                                     "trg_evidence_access_so_acrescimo")
                    else:
                        dest.execute("DELETE FROM %s" % t)
                dest.commit()

            criar_esquema(destino, pasta)
            for t in DERIVADAS:
                dest.execute("DELETE FROM %s" % t)
            dest.commit()
            usados = maiores_ids(orig)
            for tabela, chave in plano:
                cols_o = sqldb.colunas(orig, tabela)
                cols_d = sqldb.colunas(dest, tabela)
                faltam = sorted(cols_o - cols_d)
                if faltam:
                    saida("[AVISO] %s: colunas so na origem, nao copiadas: %s"
                          % (tabela, ", ".join(faltam)))
                colunas = sorted(cols_o & cols_d)
                lista = ", ".join(colunas)
                sql = "INSERT INTO %s (%s) VALUES (%s)" % (
                    tabela, lista, ", ".join("?" * len(colunas)))
                # One batch at a time from source to destination, in the same
                # transaction as the table: memory holds LOTE rows, not the
                # table (AUD-083).
                copiadas = 0
                for lote in sqldb.ler_em_lotes(
                        orig, "SELECT %s FROM %s" % (lista, tabela), (), LOTE):
                    dest.inserir_lote(sql, lote)
                    copiadas += len(lote)
                dest.commit()
                if tabela in COM_SEQUENCIA:
                    sqldb.acertar_sequencia(dest, tabela, minimo=usados.get(tabela, 0))
                saida("--- %s: %d linha(s) copiada(s)" % (tabela, copiadas))

            saida("--- Conferencia")
            iguais = True
            for tabela, chave in plano:
                colunas = sorted(sqldb.colunas(orig, tabela)
                                 & sqldb.colunas(dest, tabela))
                n_o, h_o = resumo(orig, tabela, colunas, chave)
                n_d, h_d = resumo(dest, tabela, colunas, chave)
                ok = (n_o, h_o) == (n_d, h_d)
                iguais = iguais and ok
                saida("%s %-18s origem %7d  destino %7d  sha256 %s%s" % (
                    "[OK]  " if ok else "[DIF] ", tabela, n_o, n_d, h_o[:16],
                    "" if ok else " x " + h_d[:16]))
            return SAIDA_OK if iguais else SAIDA_DIFERENCA
        finally:
            orig.close()
            dest.close()
    except Exception as exc:
        saida("[FALHA] %s" % sqldb.ocultar_senha(exc, destino))
        return SAIDA_DIFERENCA
    finally:
        shutil.rmtree(pasta, ignore_errors=True)


def main(argv=None):
    """Parse the command line and run the copy."""
    p = argparse.ArgumentParser(
        description="Copia o banco do servidor do SQLite para o PostgreSQL, "
                    "com conferencia linha a linha.")
    p.add_argument("--origem", required=True, help="arquivo SQLite do servidor")
    p.add_argument("--destino", required=True,
                   help="endereco postgresql://usuario@host/banco; a senha "
                        "vem de passfile=, PGPASSWORD ou ~/.pgpass")
    p.add_argument("--substituir", action="store_true",
                   help="apaga o que o destino ja tem nas tabelas do "
                        "sys-inspector antes de copiar")
    p.add_argument("--version", action="version",
                   version="%(prog)s " + __version__)
    args = p.parse_args(argv)
    codigo = copiar(args.origem, args.destino, args.substituir)
    print("========================================")
    print(" --- copia concluida. --- " if codigo == SAIDA_OK
          else " --- copia NAO conferida, ver acima. --- ")
    print("========================================")
    return codigo


if __name__ == "__main__":
    sys.exit(main())
