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

# Ordem de copia e chave primaria de cada tabela conhecida.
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
    # [AUD-134] Conformidade (OpenSCAP), conferencia do registro de acessos,
    # usuarios do painel e certificados dos agentes. Sessoes e tentativas de
    # login nao sao copiadas: quem entra de novo no servidor novo abre outra.
    ("scap_runs", "id"),
    ("evidence_access_conferencia", "id"),
    ("painel_usuarios", "id"),
    ("agent_certificates", "id"),
    ("agent_enrollment_tokens", "id"),
    # [AUD-157] Tokens da API publica, etiquetas dos agentes e arquivos frios.
    # Sem os tokens copiados, o --substituir deixava no destino tokens antigos
    # que podiam cair num usuario_id novo; sem archive_files, a conferencia e
    # a volta do arquivo frio falhavam no PostgreSQL.
    ("painel_tokens_api", "id"),
    ("agent_labels", "agent_uuid"),
    ("archive_files", "nome"),
    # [AUD-188] Indice de vulnerabilidades dos relatorios (src/reports/indice.py).
    ("vuln_index", "id"),
    # Chave publica de assinatura de cada agente (conferencia da custodia).
    ("agent_signing_keys", "agent_uuid"),
)
COM_SEQUENCIA = ("snapshots", "ingest_queue", "agent_commands", "events",
                 "heartbeats", "evidence_access", "scap_runs",
                 "evidence_access_conferencia", "painel_usuarios",
                 "agent_certificates", "agent_enrollment_tokens", "painel_tokens_api",
                 "vuln_index")
# Chave de texto: a ordem do ORDER BY muda entre os motores (idioma do banco no
# PostgreSQL, binaria no SQLite), entao essas tabelas sao ordenadas em Python.
# Sao as pequenas (um registro por agente); as grandes tem chave inteira e sao
# lidas em lotes ja ordenadas pelo banco.
CHAVE_DE_TEXTO = ("agents", "agent_priority", "agent_settings", "retention_settings",
                  "agent_labels", "archive_files", "agent_signing_keys")
LOTE = 500
# [AUD-146] Sessoes e tentativas de login nao sao copiadas, mas no destino sao
# apagadas junto no --substituir: sessao antiga nao pode valer para o usuario
# de mesmo id que a copia gravar.
SEM_COPIA = ("painel_sessoes", "painel_tentativas")

SAIDA_OK = 0
SAIDA_DIFERENCA = 1
SAIDA_RECUSA = 2


def criar_esquema(destino, pasta_estado):
    """Cria as tabelas no destino com os proprios modulos do servidor."""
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
    # Cofre sem uso aqui: so o esquema das tabelas do login.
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


def copia_consistente(origem, pasta):
    """
    Copia o arquivo SQLite de forma consistente e devolve o caminho da copia.

    Connection.backup so existe do Python 3.7 em diante; o Python 3.6 do SLES
    15 e do Leap 15 nao o tem. VACUUM INTO (SQLite 3.27 em diante) faz a mesma
    copia consistente numa transacao de leitura, inclusive do que esta no
    arquivo WAL, e roda nas duas versoes do Python.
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
    """Linhas de uma tabela."""
    return conn.execute("SELECT COUNT(*) FROM %s" % tabela).fetchone()[0]


def resumo(conn, tabela, colunas, chave):
    """
    SHA-256 de todas as linhas, em ordem de chave, e a contagem.

    Tabela de chave inteira: lida em lotes ja ordenada pelo banco, um lote por
    vez na memoria (AUD-083; antes a tabela inteira era carregada e ordenada em
    Python). Tabela de chave de texto: ordenada em Python, porque a ordem de
    texto difere entre os motores; sao as tabelas de um registro por agente.
    """
    lista = ", ".join(colunas)
    h = hashlib.sha256()
    total = 0

    def soma(linha):
        h.update(json.dumps(list(linha), sort_keys=True,
                            default=repr).encode("utf-8"))
        h.update(b"\n")

    if tabela in CHAVE_DE_TEXTO:
        pos = colunas.index(chave)
        linhas = [list(l) for lote in sqldb.ler_em_lotes(
            conn, "SELECT %s FROM %s" % (lista, tabela), (), LOTE) for l in lote]
        linhas.sort(key=lambda l: (l[pos] is None, l[pos]))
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
    """Executa a copia. Devolve o codigo de saida."""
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
            conhecidas = {t for t, _ in TABELAS} | set(SEM_COPIA)
            for sobra in sorted(presentes_o - conhecidas):
                saida("[AVISO] tabela %s da origem nao e do sys-inspector; "
                      "nao copiada" % sobra)
            plano = [(t, k) for t, k in TABELAS if t in presentes_o]

            # Conferido ANTES de criar o esquema, e em todas as tabelas do
            # sys-inspector que o destino tenha, nao so nas que a origem tem:
            # um destino recusado sai sem nenhuma alteracao (AUD-087).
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
                        # O registro de acessos e so de acrescimo (gatilho);
                        # --substituir e a ordem explicita de apagar.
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
                # Um lote por vez da origem para o destino, na mesma transacao
                # da tabela: a memoria guarda LOTE linhas, nao a tabela (AUD-083).
                copiadas = 0
                for lote in sqldb.ler_em_lotes(
                        orig, "SELECT %s FROM %s" % (lista, tabela), (), LOTE):
                    dest.inserir_lote(sql, lote)
                    copiadas += len(lote)
                dest.commit()
                if tabela in COM_SEQUENCIA:
                    sqldb.acertar_sequencia(dest, tabela)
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
    """Interpreta a linha de comando e executa a copia."""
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
