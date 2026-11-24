# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/core/sqldb.py
# DESCRIPTION: Single point of contact with the database engine.
#
#              Every module that keeps state in the database (capturas, fila de
#              ingestao, pedidos, eventos, registro de execucao, retencao)
#              opens the connection and asks for anything specific of the
#              engine through this file. Outside it no module imports sqlite3.
#
#              Today the only engine is SQLite. The PostgreSQL engine (C-092)
#              enters here, in its own round: the modules keep the '?'
#              placeholders and the SQL they already have, and what differs
#              between the two engines (DDL types, id of the inserted row,
#              column check, size of the database, preparation of the
#              connection, exception classes) is answered by this layer.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import sqlite3

MOTOR_SQLITE = "sqlite"
MOTOR_POSTGRESQL = "postgresql"

# Prefixos de destino que indicam PostgreSQL. O destino de hoje e sempre um
# caminho de arquivo; um destino neste formato e recusado com mensagem clara
# ate o motor existir, em vez de virar um arquivo SQLite com esse nome.
PREFIXOS_POSTGRESQL = ("postgresql://", "postgres://")

# Tempo de espera por trava, em segundos. Era 30 em cada um dos seis modulos.
ESPERA_TRAVA = 30.0

# Excecoes do motor, para os modulos nao dependerem do sqlite3 ao tratar
# duplicidade e falha de esquema.
ErroDeIntegridade = sqlite3.IntegrityError
ErroOperacional = sqlite3.OperationalError
ErroDoBanco = sqlite3.Error

# Tipos e construcoes de DDL que mudam de um motor para o outro. Os valores do
# SQLite sao os que o esquema sempre usou, para que um banco novo saia igual a
# um banco antigo.
DDL = {
    MOTOR_SQLITE: {
        "ID_AUTO": "INTEGER PRIMARY KEY AUTOINCREMENT",
        "DATA_HORA": "DATETIME",
        "LOGICO": "BOOLEAN",
    },
}


class MotorIndisponivel(RuntimeError):
    """O destino pede um motor que esta versao ainda nao tem."""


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
    Recusa o destino cujo motor esta versao nao tem. Devolve o motor.

    Chamado antes de qualquer efeito no disco: sem isto, um endereco
    postgresql://usuario@host/banco virava pasta e arquivo SQLite com esse
    nome, criados pelo DatabaseManager ao preparar o diretorio do banco.
    """
    motor = motor_do_destino(destino)
    if motor != MOTOR_SQLITE:
        raise MotorIndisponivel(
            "destino %s pede o motor PostgreSQL, que ainda nao existe nesta "
            "versao; use um caminho de arquivo SQLite em storage.sqlite_path"
            % _destino_sem_senha(destino))
    return motor


def conectar(destino):
    """
    Abre uma conexao com o banco do destino.

    A linha devolvida aceita acesso por nome de coluna e por posicao, como o
    sqlite3.Row que todos os modulos ja usavam.
    """
    conferir_destino(destino)
    conn = sqlite3.connect(destino, timeout=ESPERA_TRAVA)
    conn.row_factory = sqlite3.Row
    return conn


def preparar(conn):
    """
    Ajustes do motor feitos uma vez, na criacao do esquema.

    No SQLite: diario WAL (leitores nao bloqueiam o gravador) e sincronizacao
    NORMAL. Feito so na inicializacao, nunca a cada conexao, porque trocar o
    modo do diario pede trava exclusiva (v0.90.02).
    """
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")


def ddl(texto, motor=MOTOR_SQLITE):
    """
    Troca os marcadores {ID_AUTO}, {DATA_HORA} e {LOGICO} pelo tipo do motor.

    Marcador desconhecido levanta KeyError: um esquema com marcador errado nao
    pode ser gravado em silencio.
    """
    return texto.format(**DDL[motor])


def inserir(conn, sql, parametros=()):
    """
    Executa um INSERT e devolve o id da linha criada.

    No SQLite e o lastrowid do cursor; o PostgreSQL nao tem lastrowid e
    responde com RETURNING, por isso a pergunta fica aqui.
    """
    cur = conn.execute(sql, parametros)
    return cur.lastrowid


def colunas(conn, tabela):
    """Nomes das colunas de uma tabela, em minusculas."""
    if not tabela.replace("_", "").isalnum():
        raise ValueError("nome de tabela invalido: %r" % tabela)
    return {linha[1].lower()
            for linha in conn.execute("PRAGMA table_info(%s)" % tabela)}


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
    if not coluna.replace("_", "").isalnum():
        raise ValueError("nome de coluna invalido: %r" % coluna)
    if coluna.lower() in colunas(conn, tabela):
        return False
    conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (tabela, coluna, tipo))
    return True


def tamanho(conn):
    """
    Tamanho do banco em bytes: (ocupado pelo arquivo, recuperavel).

    No SQLite o recuperavel e o das paginas livres, que so voltam ao disco com
    compactar().
    """
    paginas = conn.execute("PRAGMA page_count").fetchone()[0]
    livres = conn.execute("PRAGMA freelist_count").fetchone()[0]
    pagina = conn.execute("PRAGMA page_size").fetchone()[0]
    return paginas * pagina, livres * pagina


def compactar(conn):
    """Devolve ao sistema o espaco das linhas removidas (VACUUM)."""
    conn.execute("VACUUM")


def _destino_sem_senha(destino):
    """Destino para mensagem de erro, sem a senha de um endereco com usuario."""
    texto = str(destino or "")
    if "://" in texto and "@" in texto:
        esquema, resto = texto.split("://", 1)
        credencial, local = resto.rsplit("@", 1)
        usuario = credencial.split(":", 1)[0]
        return "%s://%s@%s" % (esquema, usuario, local)
    return texto
