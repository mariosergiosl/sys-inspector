# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/sqldb.py
# DESCRIPTION: Single point of contact with the database engine.
#
#              Every module that keeps state in the database (captures, ingestion
#              queue, commands, events, execution record, retention)
#              opens the connection and asks for anything specific of the
#              engine through this file. Outside it no module imports sqlite3
#              or psycopg2.
#
#              Two engines: SQLite (agent and server, default) and PostgreSQL
#              (server only, C-092). The modules keep the '?' placeholders and
#              the SQL they already have; the PostgreSQL connection returned
#              here behaves like a sqlite3 connection of Python 3.6:
#
#              - '?' becomes '%s', and a literal '%' is doubled;
#              - a transaction opens implicitly before INSERT, UPDATE, DELETE
#                and REPLACE, and only there; DDL, SELECT and VACUUM run
#                outside a transaction, as in sqlite3;
#              - inside a transaction each statement runs under a savepoint,
#                so a failed statement does not invalidate the rest of the
#                transaction (SQLite undoes only the statement);
#              - close() without commit() discards the open transaction;
#              - rows are read by column name and by position;
#              - NUMERIC results come back as int or float, never Decimal.
#
#              DDL is translated when it reaches PostgreSQL: REAL becomes
#              DOUBLE PRECISION (REAL is single precision there and would cut
#              the seconds of an epoch), INTEGER becomes BIGINT, the
#              AUTOINCREMENT key becomes an identity column that also accepts
#              an explicit id (needed by the copy tool), DATETIME becomes TEXT
#              and CURRENT_TIMESTAMP becomes the same UTC text SQLite writes,
#              and FOREIGN KEY clauses are dropped, because SQLite never
#              enforced them and enforcing them only on PostgreSQL would make
#              the two engines accept different data.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import contextlib
import functools
import os
import re
import shutil
import sqlite3
import threading
import time
from urllib.parse import unquote, urlsplit, urlunsplit

try:
    import psycopg2
    import psycopg2.extensions
    import psycopg2.extras
except ImportError:  # PostgreSQL is optional and server only
    psycopg2 = None

MOTOR_SQLITE = "sqlite"
MOTOR_POSTGRESQL = "postgresql"

# Destination prefixes that indicate PostgreSQL.
PREFIXOS_POSTGRESQL = ("postgresql://", "postgres://")

# Lock wait time, in seconds. It was 30 in each of the six modules.
ESPERA_TRAVA = 30.0

# Engine exceptions, so modules do not depend on the driver when handling
# duplicates and schema failures. With PostgreSQL installed they become tuples,
# which except and pytest.raises accept the same way.
if psycopg2 is not None:
    ErroDeIntegridade = (sqlite3.IntegrityError, psycopg2.IntegrityError)
    ErroOperacional = (sqlite3.OperationalError, psycopg2.OperationalError,
                       psycopg2.ProgrammingError, psycopg2.InternalError)
    ErroDoBanco = (sqlite3.Error, psycopg2.Error)
else:
    ErroDeIntegridade = sqlite3.IntegrityError
    ErroOperacional = sqlite3.OperationalError
    ErroDoBanco = sqlite3.Error

# DDL types and constructs the modules write through a placeholder. The values
# are SQLite's, which the schema always used; on PostgreSQL the DDL translation
# (traduzir_ddl) converts these same types.
DDL = {
    MOTOR_SQLITE: {
        "ID_AUTO": "INTEGER PRIMARY KEY AUTOINCREMENT",
        "DATA_HORA": "DATETIME",
        "LOGICO": "BOOLEAN",
    },
}

# "No limit" in a LIMIT ... OFFSET. SQLite accepts LIMIT -1 and PostgreSQL
# does not; the largest 64-bit integer works on both.
SEM_LIMITE = "9223372036854775807"

# Text SQLite CURRENT_TIMESTAMP writes: UTC, no fraction, with a space.
AGORA_UTC_PG = "(to_char(timezone('UTC', now()), 'YYYY-MM-DD HH24:MI:SS'))"

_DML = ("INSERT", "UPDATE", "DELETE", "REPLACE")
_DDL = ("CREATE TABLE", "ALTER TABLE")


class MotorIndisponivel(RuntimeError):
    """The destination asks for an engine this installation does not have."""


# ------------------------------------------------------------------------------
# Destino
# ------------------------------------------------------------------------------
def motor_do_destino(destino):
    """
    Says which engine serves this destination.

    A file path (or ':memory:') is SQLite. A
    postgresql:// address is PostgreSQL.
    """
    texto = str(destino or "")
    if texto.lower().startswith(PREFIXOS_POSTGRESQL):
        return MOTOR_POSTGRESQL
    return MOTOR_SQLITE


def conferir_destino(destino):
    """
    Refuses a destination whose engine this installation does not have. Returns the engine.

    Called before any effect on disk: without it, a
    postgresql://user@host/db address became a folder and a SQLite file with that
    name, created by DatabaseManager while preparing the database directory.
    """
    motor = motor_do_destino(destino)
    if motor == MOTOR_POSTGRESQL and psycopg2 is None:
        raise MotorIndisponivel(
            "destino %s pede o motor PostgreSQL, e o driver psycopg2 nao esta "
            "instalado (pacote python3-psycopg2); instale-o ou use um caminho "
            "de arquivo SQLite em storage.sqlite_path"
            % destino_sem_senha(destino))
    return motor


def copiar_sqlite(origem, destino):
    """
    Consistent copy of a SQLite database, valid with another connection writing.
    Connection.backup when it exists (Python 3.7 onwards); on 3.6, VACUUM INTO
    (SQLite 3.27 onwards), which also reads a single transaction.
    """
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


def conferir_sqlite(caminho):
    """(integrity_check, captures or None) of a SQLite database, read only."""
    con = sqlite3.connect("file:%s?mode=ro" % caminho, uri=True)
    try:
        integro = con.execute("PRAGMA integrity_check").fetchone()[0]
        tabelas = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        capturas = (con.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
                    if "snapshots" in tabelas else None)
    finally:
        con.close()
    return integro, capturas


# What SQLite keeps beside the database. The -wal holds writes that are not in the
# database file yet, and stays on disk when the process ends without closing it.
AUXILIARES_DO_SQLITE = ("-wal", "-shm", "-journal")
SUFIXO_EM_USO = ".in-use"


def marcar_em_uso(caminho):
    """
    Lock file of the server beside its SQLite database, held while it runs. The
    kernel frees it when the process ends, whatever the way. Returns the open file
    (the caller keeps it), or None when another process holds it.
    """
    import fcntl
    arquivo = open(caminho + SUFIXO_EM_USO, "a")
    try:
        fcntl.flock(arquivo.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (IOError, OSError):
        arquivo.close()
        return None
    return arquivo


def em_uso(caminho):
    """
    Who uses this SQLite database now, in words, or "" when nobody does: the lock of
    the server, and any process with one of its files open.
    """
    if os.path.exists(caminho + SUFIXO_EM_USO):
        trava = marcar_em_uso(caminho)
        if trava is None:
            return "o servidor esta no ar"
        trava.close()
    alvos = set(os.path.realpath(caminho) + s for s in ("",) + AUXILIARES_DO_SQLITE)
    for pid in (os.listdir("/proc") if os.path.isdir("/proc") else []):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            for fd in os.listdir("/proc/%s/fd" % pid):
                if os.readlink("/proc/%s/fd/%s" % (pid, fd)) in alvos:
                    return "o processo %s esta com o banco aberto" % pid
        except OSError:
            continue            # it ended, or belongs to another user
    return ""


def gravar_no_disco(caminho):
    """fsync of a file or of a folder (after a rename inside it)."""
    fd = os.open(caminho, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def destino_da_config(storage):
    """
    Database destination from the storage block of the configuration.

    storage.type: postgresql uses storage.postgresql_dsn; any other value
    (including missing) uses storage.sqlite_path, as it always did.
    """
    storage = storage or {}
    if str(storage.get("type", "sqlite")).lower() in ("postgresql", "postgres"):
        dsn = storage.get("postgresql_dsn")
        if not dsn:
            raise MotorIndisponivel(
                "storage.type e postgresql, mas storage.postgresql_dsn esta vazio")
        if motor_do_destino(dsn) != MOTOR_POSTGRESQL:
            raise MotorIndisponivel(
                "storage.postgresql_dsn deve comecar por postgresql://")
        return dsn
    return storage.get("sqlite_path")


def _senhas_do_destino(destino):
    """
    Passwords present in the address, as written and decoded: the one of
    user:password@ and the one of the password= query parameter.
    """
    texto = str(destino or "")
    achadas = set()
    if "://" not in texto:
        return achadas
    try:
        partes = urlsplit(texto)
    except ValueError:
        return achadas
    if "@" in partes.netloc:
        credencial = partes.netloc.rsplit("@", 1)[0]
        if ":" in credencial:
            achadas.add(credencial.split(":", 1)[1])
    for par in partes.query.split("&"):
        nome, _, valor = par.partition("=")
        if nome.strip().lower() == "password" and valor:
            achadas.add(valor)
    return {s for s in achadas | {unquote(s) for s in achadas} if s}


def destino_sem_senha(destino):
    """
    Destination for message and log, without the password.

    Strips the password of user:password@ and the password= query parameter, which
    libpq also accepts (AUD-084). Split by urlsplit, and not by a cut at the
    last '@': an '@' in the query shifted the cut and left the password.
    """
    texto = str(destino or "")
    if "://" not in texto:
        return texto
    try:
        partes = urlsplit(texto)
    except ValueError:
        return "<endereco ilegivel>"
    local = partes.netloc
    if "@" in local:
        credencial, maquina = local.rsplit("@", 1)
        local = "%s@%s" % (credencial.split(":", 1)[0], maquina)
    consulta = "&".join(
        par for par in partes.query.split("&")
        if par and par.partition("=")[0].strip().lower() != "password")
    limpo = urlunsplit((partes.scheme, local, partes.path, consulta,
                        partes.fragment))
    # Safety net: a password left in another part of the text (malformed
    # address) does not come out.
    for senha in _senhas_do_destino(texto):
        limpo = limpo.replace(senha, "***")
    return limpo


def ocultar_senha(texto, destino):
    """
    Message (a libpq error, for instance) without the destination password: replaces the
    whole address with the password-free form and each remaining password with ***.
    """
    saida = str(texto).replace(str(destino), destino_sem_senha(destino))
    for senha in _senhas_do_destino(destino):
        saida = saida.replace(senha, "***")
    return saida


# Old name, kept for whoever already called it.
_destino_sem_senha = destino_sem_senha


def motor_da_conexao(conn):
    """Engine of a connection opened by conectar()."""
    return getattr(conn, "motor", MOTOR_SQLITE)


# ------------------------------------------------------------------------------
# SQL translation for PostgreSQL
# ------------------------------------------------------------------------------
# Pieces the translation does not touch: a single-quoted literal (with '' inside),
# a double-quoted identifier, line and block comments.
_PROTEGIDO = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|--[^\n]*|/\*.*?\*/",
                        re.S)


def _partes(sql):
    """Splits the command into (protected, text): literals and comments apart."""
    pos = 0
    for achado in _PROTEGIDO.finditer(sql):
        if achado.start() > pos:
            yield False, sql[pos:achado.start()]
        yield True, achado.group(0)
        pos = achado.end()
    if pos < len(sql):
        yield False, sql[pos:]


def _marcadores_do_trecho(texto, protegido):
    """'%' doubled everywhere; '?' becomes '%s' only outside literals and comments."""
    texto = texto.replace("%", "%%")
    return texto if protegido else texto.replace("?", "%s")


def traduzir_marcadores(sql):
    """
    Replaces '?' with '%s' outside literals and comments, and doubles '%'.

    psycopg2 reads '%' as the start of a placeholder anywhere in the
    text, including in literals and comments; a LIKE '%x' of a module would become
    a formatting error without doubling. A '?' inside a comment or literal is not
    a placeholder (AUD-088).
    """
    return "".join(_marcadores_do_trecho(t, p) for p, t in _partes(sql))


def _inicio(sql):
    """First words of the command, in uppercase, without comments."""
    linhas = [l for l in sql.strip().splitlines()
              if l.strip() and not l.strip().startswith("--")]
    return " ".join(" ".join(linhas).split()).upper()


def traduzir_ddl(sql):
    """Types and clauses of the SQLite schema in their PostgreSQL equivalent."""
    s = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT",
               "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", sql,
               flags=re.I)
    s = re.sub(r",\s*FOREIGN\s+KEY\s*\([^)]*\)\s*REFERENCES\s+\w+\s*\([^)]*\)",
               "", s, flags=re.I)
    s = re.sub(r"\bINTEGER\b", "BIGINT", s, flags=re.I)
    s = re.sub(r"\bREAL\b", "DOUBLE PRECISION", s, flags=re.I)
    s = re.sub(r"\bDATETIME\b", "TEXT", s, flags=re.I)
    s = re.sub(r"\bBOOLEAN\b", "SMALLINT", s, flags=re.I)
    return s


@functools.lru_cache(maxsize=512)     # the modules repeat a few hundred commands
def traduzir(sql):
    """
    Command written for SQLite, ready for PostgreSQL.

    DDL types and CURRENT_TIMESTAMP are replaced only outside literals and
    comments: the text 'REAL' or 'CURRENT_TIMESTAMP' stored as a value
    stays the same (AUD-088).
    """
    eh_ddl = _inicio(sql).startswith(_DDL)
    saida = []
    for protegido, texto in _partes(sql):
        if not protegido:
            if eh_ddl:
                texto = traduzir_ddl(texto)
            texto = re.sub(r"\bCURRENT_TIMESTAMP\b", AGORA_UTC_PG, texto,
                           flags=re.I)
        saida.append(_marcadores_do_trecho(texto, protegido))
    return "".join(saida)


# ------------------------------------------------------------------------------
# PostgreSQL connection with the behavior of the sqlite3 connection
# ------------------------------------------------------------------------------
def _numerico(valor, cursor):
    """PostgreSQL NUMERIC as int or float, as SQLite returns it."""
    if valor is None:
        return None
    if "." in valor or "e" in valor.lower():
        return float(valor)
    return int(valor)


class _CursorPg(object):
    """Result of a command, with the interface used from the sqlite3 cursor."""

    def __init__(self, cursor, lastrowid=None):
        self._cur = cursor
        self.lastrowid = lastrowid
        self.rowcount = cursor.rowcount if cursor is not None else -1
        self._descricao = cursor.description if cursor is not None else None
        # Command without a result (INSERT, UPDATE, DDL): the cursor closes at once. Before,
        # none was closed, and a write loop (EventStore.add) piled up
        # open cursors until the connection closed (AUD-086).
        if cursor is not None and self._descricao is None:
            cursor.close()
            self._cur = None

    def _tem_resultado(self):
        return self._cur is not None and not self._cur.closed

    def fetchone(self):
        return self._cur.fetchone() if self._tem_resultado() else None

    def fetchmany(self, quantos=500):
        return self._cur.fetchmany(quantos) if self._tem_resultado() else []

    def fetchall(self):
        if not self._tem_resultado():
            return []
        linhas = self._cur.fetchall()
        self.close()
        return linhas

    def __iter__(self):
        return iter(self.fetchall())

    def close(self):
        if self._cur is not None and not self._cur.closed:
            self._cur.close()

    @property
    def description(self):
        return self._descricao


# [F-073] Idle PostgreSQL connections kept to be used again. The modules open a connection
# per operation, which costs nothing on SQLite and a new server process on PostgreSQL:
# measured on 2026-12-22, 3.4 ms to connect against 0.12 ms for a query on an open
# connection, and 37,118 connections to store 2,016 captures.
MAX_OCIOSAS = 8
OCIOSA_POR = 60.0                     # seconds; older than this it is closed instead of reused
_ociosas = {}                         # destination -> [(connection, instant it was returned)]
_trava_ociosas = threading.Lock()


def _reaproveitar(destino):
    """An idle connection to the destination that still answers, or None."""
    while True:
        with _trava_ociosas:
            guardadas = _ociosas.get((os.getpid(), destino))
            if not guardadas:
                return None
            bruta, desde = guardadas.pop()
        if time.time() - desde <= OCIOSA_POR and _responde(bruta):
            return bruta
        _encerrar(bruta)


def _responde(bruta):
    """The server may have restarted while the connection was idle."""
    try:
        cur = bruta.cursor()
        cur.execute("SELECT 1")
        cur.fetchone()
        cur.close()
        return True
    except Exception:
        return False


def _encerrar(bruta):
    try:
        bruta.close()
    except Exception:
        pass


def _devolver(destino, bruta):
    """Keeps the connection for the next operation; False when it has to be closed."""
    try:
        parada = (not bruta.closed and bruta.autocommit
                  and bruta.get_transaction_status() == psycopg2.extensions.TRANSACTION_STATUS_IDLE)
    except Exception:
        return False
    if not parada:
        return False
    with _trava_ociosas:
        guardadas = _ociosas.setdefault((os.getpid(), destino), [])
        if len(guardadas) >= MAX_OCIOSAS:
            return False
        guardadas.append((bruta, time.time()))
    return True


def fechar_ociosas():
    """Closes every idle connection kept by this process."""
    with _trava_ociosas:
        todas = [bruta for (pid, _d), lista in _ociosas.items() if pid == os.getpid() for bruta, _t in lista]
        _ociosas.clear()
    for bruta in todas:
        _encerrar(bruta)


class _Devolvida(object):
    """Stands in for the connection after close(): using it is an error, as with a closed one."""

    closed = 1

    def __getattr__(self, nome):
        raise psycopg2.InterfaceError("connection already closed")


class ConexaoPg(object):
    """PostgreSQL connection that behaves like the sqlite3 one the modules use."""

    motor = MOTOR_POSTGRESQL

    def __init__(self, bruta, destino=None):
        self._c = bruta
        self._destino = destino
        self._lotes = 0               # batch reads still open: that connection is not reused
        self._c.autocommit = True
        self._em_transacao = False
        tipo = psycopg2.extensions.new_type(
            psycopg2.extensions.DECIMAL.values, "SI_NUMERICO", _numerico)
        psycopg2.extensions.register_type(tipo, self._c)

    def _cru(self, sql):
        cur = self._c.cursor()
        cur.execute(sql)
        cur.close()

    def execute(self, sql, parametros=()):
        if _inicio(sql).startswith(_DML) and not self._em_transacao:
            self._cru("BEGIN")
            self._em_transacao = True
        texto = traduzir(sql)
        args = tuple(parametros) if parametros is not None else ()
        cur = self._c.cursor(cursor_factory=psycopg2.extras.DictCursor)
        if not self._em_transacao:
            cur.execute(texto, args)
            return _CursorPg(cur)
        self._cru("SAVEPOINT si_comando")
        try:
            cur.execute(texto, args)
        except Exception as erro:
            cur.close()
            # With the connection down, ROLLBACK TO also fails; the error that counts
            # is the command one, not the cleanup one (AUD-086).
            try:
                self._cru("ROLLBACK TO SAVEPOINT si_comando")
                self._cru("RELEASE SAVEPOINT si_comando")
            except Exception:
                self._em_transacao = False
            raise erro
        self._cru("RELEASE SAVEPOINT si_comando")
        return _CursorPg(cur)

    def ler_em_lotes(self, sql, parametros=(), pagina=500):
        """
        Rows of a query in batches of `pagina`, through a server-side cursor:
        process memory keeps one batch at a time, never the whole table
        (the plain psycopg2 cursor brings the whole result on execution).
        """
        texto = traduzir(sql)
        args = tuple(parametros) if parametros is not None else ()
        propria = not self._em_transacao
        if propria:
            # A named cursor needs a transaction; outside ours, psycopg2's
            # own, turning autocommit off only during the read.
            self._c.autocommit = False
        self._lotes += 1
        cur = None
        try:
            # Inside the try: if creating the cursor fails, the finally still
            # restores autocommit (before, the connection stayed outside it).
            cur = self._c.cursor(name="si_lote_%d" % id(self),
                                 cursor_factory=psycopg2.extras.DictCursor,
                                 withhold=not propria)
            cur.itersize = pagina
            cur.execute(texto, args)
            while True:
                lote = cur.fetchmany(pagina)
                if not lote:
                    break
                yield lote
        finally:
            # A cleanup that fails (connection down) does not replace the read
            # error, and autocommit comes back in any case.
            try:
                if cur is not None:
                    cur.close()
            except Exception:
                pass
            if propria:
                try:
                    self._c.rollback()
                except Exception:
                    pass
                try:
                    self._c.autocommit = True
                except Exception:
                    pass
            self._lotes -= 1

    def executemany(self, sql, linhas):
        total = 0
        for linha in linhas:
            total += max(self.execute(sql, linha).rowcount, 0)
        return total

    def inserir_lote(self, sql, linhas, pagina=500):
        """
        Writes many rows in a single transaction, without a savepoint per
        row: any failure undoes the whole batch. Used by the copy
        tool, where the load is all or nothing.
        """
        if not self._em_transacao:
            self._cru("BEGIN")
            self._em_transacao = True
        cur = None
        try:
            # [AUD-098] The cursor is born inside the try: with the connection down, its
            # failure also undoes the transaction opened above.
            cur = self._c.cursor()
            # A generator, not a list: rows pass one page at a time, without
            # a second copy of the whole batch in memory (AUD-083).
            psycopg2.extras.execute_batch(cur, traduzir(sql),
                                          (tuple(l) for l in linhas),
                                          page_size=pagina)
        except Exception as erro:
            # With the connection down ROLLBACK also fails; the error that counts is the
            # write one.
            try:
                self.rollback()
            except Exception:
                self._em_transacao = False
            raise erro
        finally:
            try:
                if cur is not None:
                    cur.close()
            except Exception:
                pass

    def commit(self):
        if self._em_transacao:
            self._cru("COMMIT")
            self._em_transacao = False

    def rollback(self):
        if self._em_transacao:
            self._cru("ROLLBACK")
            self._em_transacao = False

    def close(self):
        try:
            self.rollback()
        except Exception:
            # Connection already down: ROLLBACK fails, but closing is what matters, and
            # an exception here, inside closing(), would hide the original.
            self._em_transacao = False
        finally:
            if not isinstance(self._c, _Devolvida):
                bruta, self._c = self._c, _Devolvida()
                if self._destino is None or self._lotes or not _devolver(self._destino, bruta):
                    _encerrar(bruta)


# ------------------------------------------------------------------------------
# API used by the modules
# ------------------------------------------------------------------------------
def conectar(destino):
    """
    Opens a connection to the destination database.

    The returned row allows access by column name and by position, like the
    sqlite3.Row all modules already used.
    """
    motor = conferir_destino(destino)
    if motor == MOTOR_POSTGRESQL:
        pronta = _reaproveitar(destino)
        if pronta is not None:
            return ConexaoPg(pronta, destino)
        try:
            bruta = psycopg2.connect(destino, connect_timeout=int(ESPERA_TRAVA))
        except psycopg2.Error as exc:
            # The libpq message may repeat the address, or part of it.
            raise MotorIndisponivel("conexao com %s falhou: %s" % (
                destino_sem_senha(destino), ocultar_senha(exc, destino)))
        return ConexaoPg(bruta, destino)
    conn = sqlite3.connect(destino, timeout=ESPERA_TRAVA)
    conn.row_factory = sqlite3.Row
    return conn


@contextlib.contextmanager
def com_prazo(conn, segundos):
    """Queries of the block are interrupted, with an error, after this time."""
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        conn.execute("SET statement_timeout = %d" % int(segundos * 1000))
        try:
            yield
        finally:
            conn.execute("RESET statement_timeout")
        return
    fim = time.monotonic() + segundos
    conn.set_progress_handler(lambda: 1 if time.monotonic() > fim else 0, 100)
    try:
        yield
    finally:
        conn.set_progress_handler(None, 0)


def preparar(conn):
    """
    Engine settings made once, when the schema is created.

    On SQLite: WAL journal (readers do not block the writer) and NORMAL
    synchronization. Done only at initialization, never on every connection, because changing the
    journal mode asks for an exclusive lock. PostgreSQL needs no
    equivalent setting.
    """
    if motor_da_conexao(conn) != MOTOR_SQLITE:
        return
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")


def travar_para_escrita(conn, tabela):
    """
    Opens the transaction already holding the write lock, before the reads that decide
    the write (checking duplicate and ceiling, choosing what to deliver). Without it
    the transaction only began at the first INSERT or UPDATE, and two simultaneous
    requests both passed the check (AUD-030).

    SQLite: BEGIN IMMEDIATE, which locks the database for other writers and lets
    readers go on. PostgreSQL: a table lock in SHARE ROW
    EXCLUSIVE mode, which conflicts with itself and does not block SELECT; released on
    COMMIT or ROLLBACK.
    """
    _nome_valido(tabela, "tabela")
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        if not conn._em_transacao:
            conn._cru("BEGIN")
            conn._em_transacao = True
        conn._cru("LOCK TABLE %s IN SHARE ROW EXCLUSIVE MODE" % tabela)
        return
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


def ddl(texto, motor=MOTOR_SQLITE):
    """
    Replaces the {ID_AUTO}, {DATA_HORA} and {LOGICO} placeholders with the engine type.

    An unknown placeholder raises KeyError: a schema with a wrong placeholder cannot
    be written silently. On PostgreSQL the text comes out with the SQLite
    types and the connection translates it (traduzir_ddl).
    """
    return texto.format(**DDL[MOTOR_SQLITE])


def inserir(conn, sql, parametros=(), coluna_id="id"):
    """
    Runs an INSERT and returns the id of the created row.

    On SQLite it is the cursor lastrowid; PostgreSQL has no lastrowid and
    answers with RETURNING.
    """
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        if not coluna_id.replace("_", "").isalnum():
            raise ValueError("nome de coluna invalido: %r" % coluna_id)
        linha = conn.execute(sql.rstrip().rstrip(";") + " RETURNING " + coluna_id,
                             parametros).fetchone()
        return linha[0] if linha else None
    cur = conn.execute(sql, parametros)
    return cur.lastrowid


def _nome_valido(nome, oque):
    if not nome.replace("_", "").isalnum():
        raise ValueError("nome de %s invalido: %r" % (oque, nome))


def colunas(conn, tabela):
    """Column names of a table, in lowercase."""
    _nome_valido(tabela, "tabela")
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        return {linha[0].lower() for linha in conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = ?",
            (tabela.lower(),))}
    return {linha[1].lower()
            for linha in conn.execute("PRAGMA table_info(%s)" % tabela)}


def tabelas(conn):
    """Table names of the database, in lowercase."""
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        return {l[0].lower() for l in conn.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = current_schema()")}
    return {l[0].lower() for l in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND name NOT LIKE 'sqlite_%'")}


def adicionar_coluna(conn, tabela, coluna, tipo):
    """
    Adds the column if it does not exist yet. Returns whether it added it.

    Before, each module tried the ALTER and swallowed the duplicate column error. With
    the check first, the ALTER only runs when the column is missing: no expected
    error on the normal path, and an error of another nature (full disk, read-only
    database) is no longer mistaken for "already exists". On PostgreSQL
    that matters even more, because an error inside the transaction invalidates the
    rest of it.
    """
    _nome_valido(coluna, "coluna")
    if coluna.lower() in colunas(conn, tabela):
        return False
    conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (tabela, coluna, tipo))
    return True


def tamanho(conn):
    """
    Database size in bytes: (used, recoverable).

    On SQLite the recoverable part is that of the free pages, which only go back to disk with
    compactar(). On PostgreSQL the used part is pg_database_size, and the recoverable
    part has no direct equivalent measure: it stays 0.
    """
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        ocupado = conn.execute(
            "SELECT pg_database_size(current_database())").fetchone()[0]
        return int(ocupado), 0
    paginas = conn.execute("PRAGMA page_count").fetchone()[0]
    livres = conn.execute("PRAGMA freelist_count").fetchone()[0]
    pagina = conn.execute("PRAGMA page_size").fetchone()[0]
    return paginas * pagina, livres * pagina


def _pasta_temporaria():
    """Folder where SQLite puts the copy of VACUUM (https://www.sqlite.org/tempfiles.html, section 5)."""
    for pasta in (os.environ.get("SQLITE_TMPDIR"), os.environ.get("TMPDIR"), "/var/tmp", "/usr/tmp", "/tmp"):
        if pasta and os.path.isdir(pasta) and os.access(pasta, os.W_OK | os.X_OK):
            return pasta
    return "."


def falta_para_compactar(conn):
    """
    Bytes missing on the disk for compactar(); 0 when it fits, or when the database is not a file.

    VACUUM copies what is in use to a temporary file and then writes it back through the
    journal: up to twice the database (https://www.sqlite.org/lang_vacuum.html). Without the
    room it fills the disk of the host before it fails, and the other services stop writing.
    """
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        return 0
    arquivo = conn.execute("PRAGMA database_list").fetchone()[2]
    if not arquivo:
        return 0
    total, sobra = tamanho(conn)
    em_uso, pasta, temporaria = int((total - sobra) * 1.1), os.path.dirname(arquivo), _pasta_temporaria()
    if os.stat(pasta).st_dev == os.stat(temporaria).st_dev:
        return max(0, em_uso * 2 - shutil.disk_usage(pasta).free)
    return max(0, em_uso - shutil.disk_usage(pasta).free, em_uso - shutil.disk_usage(temporaria).free)


def compactar(conn):
    """Gives the space of the removed rows back to the system (VACUUM)."""
    conn.execute("VACUUM")


def ler_em_lotes(conn, sql, parametros=(), pagina=500):
    """
    Rows of a query in batches of `pagina`, without bringing the whole table
    into process memory (AUD-083). On SQLite, the cursor fetchmany; on
    PostgreSQL, a server-side cursor.
    """
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        for lote in conn.ler_em_lotes(sql, parametros, pagina):
            yield lote
        return
    cur = conn.execute(sql, parametros)
    while True:
        lote = cur.fetchmany(pagina)
        if not lote:
            break
        yield lote


def acertar_sequencia(conn, tabela, coluna="id", minimo=0):
    """
    After writing explicit ids, makes the next automatic id come after
    the largest existing one. Only PostgreSQL needs it: SQLite starts from the largest id.

    PARAMETER minimo: largest id ever used, when the rows that had it may be gone.
    """
    if motor_da_conexao(conn) != MOTOR_POSTGRESQL:
        return
    _nome_valido(tabela, "tabela")
    _nome_valido(coluna, "coluna")
    conn.execute(
        "SELECT setval(pg_get_serial_sequence('%s', '%s'), "
        "GREATEST(COALESCE((SELECT MAX(%s) FROM %s), 0), %d) + 1, false)"
        % (tabela, coluna, coluna, tabela, int(minimo)))
