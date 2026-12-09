# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/sqldb.py
# DESCRIPTION: Single point of contact with the database engine.
#
#              Every module that keeps state in the database (capturas, fila de
#              ingestao, pedidos, eventos, registro de execucao, retencao)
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

import re
import sqlite3
from urllib.parse import unquote, urlsplit, urlunsplit

try:
    import psycopg2
    import psycopg2.extensions
    import psycopg2.extras
except ImportError:  # o PostgreSQL e opcional e so do servidor
    psycopg2 = None

MOTOR_SQLITE = "sqlite"
MOTOR_POSTGRESQL = "postgresql"

# Prefixos de destino que indicam PostgreSQL.
PREFIXOS_POSTGRESQL = ("postgresql://", "postgres://")

# Tempo de espera por trava, em segundos. Era 30 em cada um dos seis modulos.
ESPERA_TRAVA = 30.0

# Excecoes do motor, para os modulos nao dependerem do driver ao tratar
# duplicidade e falha de esquema. Com o PostgreSQL instalado viram tuplas,
# que o except e o pytest.raises aceitam do mesmo jeito.
if psycopg2 is not None:
    ErroDeIntegridade = (sqlite3.IntegrityError, psycopg2.IntegrityError)
    ErroOperacional = (sqlite3.OperationalError, psycopg2.OperationalError,
                       psycopg2.ProgrammingError, psycopg2.InternalError)
    ErroDoBanco = (sqlite3.Error, psycopg2.Error)
else:
    ErroDeIntegridade = sqlite3.IntegrityError
    ErroOperacional = sqlite3.OperationalError
    ErroDoBanco = sqlite3.Error

# Tipos e construcoes de DDL que os modulos escrevem por marcador. Os valores
# sao os do SQLite, que o esquema sempre usou; no PostgreSQL a traducao da DDL
# (traduzir_ddl) converte estes mesmos tipos.
DDL = {
    MOTOR_SQLITE: {
        "ID_AUTO": "INTEGER PRIMARY KEY AUTOINCREMENT",
        "DATA_HORA": "DATETIME",
        "LOGICO": "BOOLEAN",
    },
}

# "Sem limite" num LIMIT ... OFFSET. O SQLite aceita LIMIT -1 e o PostgreSQL
# nao; o maior inteiro de 64 bits vale nos dois.
SEM_LIMITE = "9223372036854775807"

# Texto que o CURRENT_TIMESTAMP do SQLite grava: UTC, sem fracao, com espaco.
AGORA_UTC_PG = "(to_char(timezone('UTC', now()), 'YYYY-MM-DD HH24:MI:SS'))"

_DML = ("INSERT", "UPDATE", "DELETE", "REPLACE")
_DDL = ("CREATE TABLE", "ALTER TABLE")


class MotorIndisponivel(RuntimeError):
    """O destino pede um motor que esta instalacao nao tem."""


# ------------------------------------------------------------------------------
# Destino
# ------------------------------------------------------------------------------
def motor_do_destino(destino):
    """
    Diz qual motor atende este destino.

    Um caminho de arquivo (ou ':memory:') e SQLite. Um endereco
    postgresql:// e PostgreSQL.
    """
    texto = str(destino or "")
    if texto.lower().startswith(PREFIXOS_POSTGRESQL):
        return MOTOR_POSTGRESQL
    return MOTOR_SQLITE


def conferir_destino(destino):
    """
    Recusa o destino cujo motor esta instalacao nao tem. Devolve o motor.

    Chamado antes de qualquer efeito no disco: sem isto, um endereco
    postgresql://usuario@host/banco virava pasta e arquivo SQLite com esse
    nome, criados pelo DatabaseManager ao preparar o diretorio do banco.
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
    Copia consistente de um banco SQLite, valida com outra conexao gravando.
    Connection.backup quando existe (Python 3.7 em diante); no 3.6, VACUUM INTO
    (SQLite 3.27 em diante), que tambem le uma transacao so.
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
    """(integrity_check, capturas ou None) de um banco SQLite, so leitura."""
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


def destino_da_config(storage):
    """
    Destino do banco a partir do bloco storage da configuracao.

    storage.type: postgresql usa storage.postgresql_dsn; qualquer outro valor
    (inclusive ausente) usa storage.sqlite_path, como sempre foi.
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
    Senhas presentes no endereco, como escritas e decodificadas: a do
    usuario:senha@ e a do parametro password= da consulta.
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
    Destino para mensagem e log, sem senha.

    Tira a senha do usuario:senha@ e o parametro password= da consulta, que o
    libpq tambem aceita (AUD-084). Desmontado por urlsplit, e nao por corte no
    ultimo '@': um '@' na consulta deslocava o corte e deixava a senha.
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
    # Rede de seguranca: senha que sobrou em outra parte do texto (endereco
    # mal formado) nao sai.
    for senha in _senhas_do_destino(texto):
        limpo = limpo.replace(senha, "***")
    return limpo


def ocultar_senha(texto, destino):
    """
    Mensagem (de erro do libpq, por exemplo) sem a senha do destino: troca o
    endereco inteiro pela forma sem senha e cada senha restante por ***.
    """
    saida = str(texto).replace(str(destino), destino_sem_senha(destino))
    for senha in _senhas_do_destino(destino):
        saida = saida.replace(senha, "***")
    return saida


# Nome antigo, mantido para quem ja o chamava.
_destino_sem_senha = destino_sem_senha


def motor_da_conexao(conn):
    """Motor de uma conexao aberta por conectar()."""
    return getattr(conn, "motor", MOTOR_SQLITE)


# ------------------------------------------------------------------------------
# Traducao de SQL para o PostgreSQL
# ------------------------------------------------------------------------------
# Trechos que a traducao nao toca: literal entre aspas simples (com '' dentro),
# identificador entre aspas duplas, comentario de linha e de bloco.
_PROTEGIDO = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|--[^\n]*|/\*.*?\*/",
                        re.S)


def _partes(sql):
    """Divide o comando em (protegido, texto): literais e comentarios a parte."""
    pos = 0
    for achado in _PROTEGIDO.finditer(sql):
        if achado.start() > pos:
            yield False, sql[pos:achado.start()]
        yield True, achado.group(0)
        pos = achado.end()
    if pos < len(sql):
        yield False, sql[pos:]


def _marcadores_do_trecho(texto, protegido):
    """'%' dobrado em todo lugar; '?' vira '%s' so fora de literal e comentario."""
    texto = texto.replace("%", "%%")
    return texto if protegido else texto.replace("?", "%s")


def traduzir_marcadores(sql):
    """
    Troca '?' por '%s' fora de literal e de comentario, e dobra o '%'.

    O psycopg2 interpreta '%' como inicio de marcador em qualquer parte do
    texto, inclusive em literal e comentario; um LIKE '%x' do modulo viraria
    erro de formatacao sem o dobro. Um '?' dentro de comentario ou literal nao
    e marcador (AUD-088).
    """
    return "".join(_marcadores_do_trecho(t, p) for p, t in _partes(sql))


def _inicio(sql):
    """Primeiras palavras do comando, em maiusculas, sem comentario."""
    linhas = [l for l in sql.strip().splitlines()
              if l.strip() and not l.strip().startswith("--")]
    return " ".join(" ".join(linhas).split()).upper()


def traduzir_ddl(sql):
    """Tipos e clausulas do esquema SQLite no equivalente do PostgreSQL."""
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


def traduzir(sql):
    """
    Comando escrito para o SQLite, pronto para o PostgreSQL.

    Tipos de DDL e CURRENT_TIMESTAMP sao trocados so fora de literal e de
    comentario: o texto 'REAL' ou 'CURRENT_TIMESTAMP' gravado como valor
    continua igual (AUD-088).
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
# Conexao PostgreSQL com o comportamento da conexao sqlite3
# ------------------------------------------------------------------------------
def _numerico(valor, cursor):
    """NUMERIC do PostgreSQL como int ou float, como o SQLite devolve."""
    if valor is None:
        return None
    if "." in valor or "e" in valor.lower():
        return float(valor)
    return int(valor)


class _CursorPg(object):
    """Resultado de um comando, com a interface usada do cursor sqlite3."""

    def __init__(self, cursor, lastrowid=None):
        self._cur = cursor
        self.lastrowid = lastrowid
        self.rowcount = cursor.rowcount if cursor is not None else -1
        self._descricao = cursor.description if cursor is not None else None
        # Comando sem resultado (INSERT, UPDATE, DDL): o cursor fecha ja. Antes
        # nenhum era fechado, e um laco de gravacao (EventStore.add) acumulava
        # cursores abertos ate a conexao fechar (AUD-086).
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


class ConexaoPg(object):
    """Conexao PostgreSQL que se comporta como a sqlite3 que os modulos usam."""

    motor = MOTOR_POSTGRESQL

    def __init__(self, bruta):
        self._c = bruta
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
            # Com a conexao caida, o ROLLBACK TO tambem falha; o erro que vale
            # e o do comando, nao o da limpeza (AUD-086).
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
        Linhas de uma consulta em lotes de `pagina`, por cursor no servidor:
        a memoria do processo guarda um lote por vez, nunca a tabela inteira
        (o cursor comum do psycopg2 traz o resultado todo na execucao).
        """
        texto = traduzir(sql)
        args = tuple(parametros) if parametros is not None else ()
        propria = not self._em_transacao
        if propria:
            # O cursor nomeado precisa de transacao; fora da nossa, a do
            # proprio psycopg2, desligando o autocommit so durante a leitura.
            self._c.autocommit = False
        cur = None
        try:
            # Dentro do try: se a criacao do cursor falhar, o finally ainda
            # devolve o autocommit (antes a conexao ficava fora dele).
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
            # Limpeza que falha (conexao caida) nao substitui o erro da
            # leitura, e o autocommit volta em qualquer caso.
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

    def executemany(self, sql, linhas):
        total = 0
        for linha in linhas:
            total += max(self.execute(sql, linha).rowcount, 0)
        return total

    def inserir_lote(self, sql, linhas, pagina=500):
        """
        Grava muitas linhas numa transacao so, sem ponto de salvamento por
        linha: qualquer falha desfaz o lote inteiro. Uso da ferramenta de
        copia, onde a carga e tudo ou nada.
        """
        if not self._em_transacao:
            self._cru("BEGIN")
            self._em_transacao = True
        cur = None
        try:
            # [AUD-098] O cursor nasce dentro do try: com a conexao caida, a
            # falha dele tambem desfaz a transacao aberta acima.
            cur = self._c.cursor()
            # Gerador, e nao lista: as linhas passam uma pagina por vez, sem
            # uma segunda copia do lote inteiro na memoria (AUD-083).
            psycopg2.extras.execute_batch(cur, traduzir(sql),
                                          (tuple(l) for l in linhas),
                                          page_size=pagina)
        except Exception as erro:
            # Com a conexao caida o ROLLBACK tambem falha; o erro que vale e o
            # da gravacao.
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
            # Conexao ja caida: o ROLLBACK falha, mas fechar e o que importa, e
            # uma excecao aqui, dentro do closing(), esconderia a original.
            self._em_transacao = False
        finally:
            self._c.close()


# ------------------------------------------------------------------------------
# API usada pelos modulos
# ------------------------------------------------------------------------------
def conectar(destino):
    """
    Abre uma conexao com o banco do destino.

    A linha devolvida aceita acesso por nome de coluna e por posicao, como o
    sqlite3.Row que todos os modulos ja usavam.
    """
    motor = conferir_destino(destino)
    if motor == MOTOR_POSTGRESQL:
        try:
            bruta = psycopg2.connect(destino, connect_timeout=int(ESPERA_TRAVA))
        except psycopg2.Error as exc:
            # A mensagem do libpq pode repetir o endereco, ou parte dele.
            raise MotorIndisponivel("conexao com %s falhou: %s" % (
                destino_sem_senha(destino), ocultar_senha(exc, destino)))
        return ConexaoPg(bruta)
    conn = sqlite3.connect(destino, timeout=ESPERA_TRAVA)
    conn.row_factory = sqlite3.Row
    return conn


def preparar(conn):
    """
    Ajustes do motor feitos uma vez, na criacao do esquema.

    No SQLite: diario WAL (leitores nao bloqueiam o gravador) e sincronizacao
    NORMAL. Feito so na inicializacao, nunca a cada conexao, porque trocar o
    modo do diario pede trava exclusiva (v0.90.02). O PostgreSQL nao precisa
    de ajuste equivalente.
    """
    if motor_da_conexao(conn) != MOTOR_SQLITE:
        return
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")


def travar_para_escrita(conn, tabela):
    """
    Abre a transacao ja com a trava de escrita, antes das leituras que decidem
    a gravacao (conferir duplicata e teto, escolher o que entregar). Sem isto
    a transacao so comecava no primeiro INSERT ou UPDATE, e dois pedidos
    simultaneos passavam ambos pela conferencia (AUD-030).

    SQLite: BEGIN IMMEDIATE, que trava o banco para outros gravadores e deixa
    os leitores seguirem. PostgreSQL: trava da tabela no modo SHARE ROW
    EXCLUSIVE, que conflita consigo mesmo e nao bloqueia SELECT; solta no
    COMMIT ou ROLLBACK.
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
    Troca os marcadores {ID_AUTO}, {DATA_HORA} e {LOGICO} pelo tipo do motor.

    Marcador desconhecido levanta KeyError: um esquema com marcador errado nao
    pode ser gravado em silencio. No PostgreSQL o texto sai com os tipos do
    SQLite e a conexao o traduz (traduzir_ddl).
    """
    return texto.format(**DDL[MOTOR_SQLITE])


def inserir(conn, sql, parametros=(), coluna_id="id"):
    """
    Executa um INSERT e devolve o id da linha criada.

    No SQLite e o lastrowid do cursor; o PostgreSQL nao tem lastrowid e
    responde com RETURNING.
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
    """Nomes das colunas de uma tabela, em minusculas."""
    _nome_valido(tabela, "tabela")
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        return {linha[0].lower() for linha in conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = ?",
            (tabela.lower(),))}
    return {linha[1].lower()
            for linha in conn.execute("PRAGMA table_info(%s)" % tabela)}


def tabelas(conn):
    """Nomes das tabelas do banco, em minusculas."""
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        return {l[0].lower() for l in conn.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = current_schema()")}
    return {l[0].lower() for l in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND name NOT LIKE 'sqlite_%'")}


def adicionar_coluna(conn, tabela, coluna, tipo):
    """
    Acrescenta a coluna se ela ainda nao existe. Devolve se acrescentou.

    Antes cada modulo tentava o ALTER e engolia o erro de coluna repetida. Com
    a conferencia antes, o ALTER so roda quando falta a coluna: nenhum erro
    esperado no caminho normal, e um erro de outra natureza (disco cheio, banco
    somente leitura) deixa de ser confundido com "ja existe". No PostgreSQL
    isso importa ainda mais, porque um erro dentro da transacao invalida o
    resto dela.
    """
    _nome_valido(coluna, "coluna")
    if coluna.lower() in colunas(conn, tabela):
        return False
    conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (tabela, coluna, tipo))
    return True


def tamanho(conn):
    """
    Tamanho do banco em bytes: (ocupado, recuperavel).

    No SQLite o recuperavel e o das paginas livres, que so voltam ao disco com
    compactar(). No PostgreSQL o ocupado e o pg_database_size, e o recuperavel
    nao tem medida direta equivalente: fica 0.
    """
    if motor_da_conexao(conn) == MOTOR_POSTGRESQL:
        ocupado = conn.execute(
            "SELECT pg_database_size(current_database())").fetchone()[0]
        return int(ocupado), 0
    paginas = conn.execute("PRAGMA page_count").fetchone()[0]
    livres = conn.execute("PRAGMA freelist_count").fetchone()[0]
    pagina = conn.execute("PRAGMA page_size").fetchone()[0]
    return paginas * pagina, livres * pagina


def compactar(conn):
    """Devolve ao sistema o espaco das linhas removidas (VACUUM)."""
    conn.execute("VACUUM")


def ler_em_lotes(conn, sql, parametros=(), pagina=500):
    """
    Linhas de uma consulta em lotes de `pagina`, sem trazer a tabela inteira
    para a memoria do processo (AUD-083). No SQLite, fetchmany do cursor; no
    PostgreSQL, cursor no servidor.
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


def acertar_sequencia(conn, tabela, coluna="id"):
    """
    Depois de gravar ids explicitos, faz o proximo id automatico vir depois
    do maior existente. So o PostgreSQL precisa: o SQLite parte do maior id.
    """
    if motor_da_conexao(conn) != MOTOR_POSTGRESQL:
        return
    _nome_valido(tabela, "tabela")
    _nome_valido(coluna, "coluna")
    conn.execute(
        "SELECT setval(pg_get_serial_sequence('%s', '%s'), "
        "COALESCE((SELECT MAX(%s) FROM %s), 0) + 1, false)"
        % (tabela, coluna, coluna, tabela))
