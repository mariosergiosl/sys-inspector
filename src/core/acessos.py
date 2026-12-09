# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/acessos.py
# DESCRIPTION: Registro de quem acessou a evidencia (C-184). Cada vez que o
#              servidor decifra uma captura para mostrar ou entregar (relatorio
#              na tela ou em arquivo, executivo, tres camadas, pacotes, SBOM,
#              detalhe de processo, comparacao), grava instante, usuario,
#              origem, rota e acao. Pedido da RFC 3227, secao 4.2 ("access to
#              evidence ... clearly documented") e do CPP, art. 158-E, par. 3
#              (identificar quem teve acesso ao vestigio armazenado).
#
#              As linhas sao encadeadas: cada uma guarda o SHA-256 da anterior
#              e o proprio, calculado sobre os campos. Alterar ou apagar uma
#              linha quebra a conferencia (conferir_cadeia), que a aba Coleta e
#              Custodia mostra.
#
#              [F-450, ponto 11] Registro unico: o mesmo encadeamento guarda os
#              eventos de login e de administracao de usuarios (tipo,
#              resultado, navegador, detalhe, perfil). As linhas novas sao da
#              versao 2, com esses campos no hash; as antigas continuam
#              conferidas pelos campos da versao 1.
#              [F-450, ponto 12] Gatilhos no banco recusam UPDATE e DELETE na
#              tabela; a gravacao pega a trava de escrita do banco (mais de um
#              processo de servidor); a conferencia do dia a dia parte do
#              ultimo ponto conferido, e a completa refaz tudo.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import json
import logging
import threading
import time
from contextlib import closing

from src.core import sqldb

LOG = logging.getLogger("Acessos")

# Hash da "linha anterior" da primeira linha da cadeia.
INICIO_DA_CADEIA = "0" * 64

_CAMPOS = ("instante", "usuario", "origem", "rota", "acao", "agent_uuid", "capture_id")
_CAMPOS_V2 = _CAMPOS + ("tipo", "resultado", "navegador", "detalhe", "perfil")
_SELECAO = ("id",) + _CAMPOS_V2 + ("versao", "hash_anterior", "hash")

TIPO_EVIDENCIA = "evidencia"
TIPO_AUTENTICACAO = "autenticacao"
TIPO_ADMINISTRACAO = "administracao"


def hash_da_linha(anterior, linha):
    """SHA-256 da linha: o hash anterior mais os campos, em JSON canonico."""
    campos = _CAMPOS_V2 if int(linha.get("versao") or 1) >= 2 else _CAMPOS
    lista = [anterior] + [linha.get(c) for c in campos]
    if campos is _CAMPOS_V2:
        lista.append(2)
    texto = json.dumps(lista, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(texto.encode("ascii")).hexdigest()


JANELA_DE_REPETICAO = 600

_GATILHOS_SQLITE = (
    "CREATE TRIGGER IF NOT EXISTS trg_evidence_access_sem_update BEFORE UPDATE ON "
    "evidence_access BEGIN SELECT RAISE(ABORT, 'evidence_access e so de acrescimo'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_evidence_access_sem_delete BEFORE DELETE ON "
    "evidence_access BEGIN SELECT RAISE(ABORT, 'evidence_access e so de acrescimo'); END",
)
_GATILHOS_PG = (
    "CREATE OR REPLACE FUNCTION si_evidence_access_so_acrescimo() RETURNS trigger AS $$ "
    "BEGIN RAISE EXCEPTION 'evidence_access e so de acrescimo'; END; $$ LANGUAGE plpgsql",
    "DROP TRIGGER IF EXISTS trg_evidence_access_so_acrescimo ON evidence_access",
    "CREATE TRIGGER trg_evidence_access_so_acrescimo BEFORE UPDATE OR DELETE ON "
    "evidence_access FOR EACH ROW EXECUTE PROCEDURE si_evidence_access_so_acrescimo()",
)


class RegistroDeAcessos(object):
    """Registro encadeado de acessos as capturas, no banco do servidor."""

    def __init__(self, destino):
        self.destino = destino
        # O servidor atende cada pedido numa thread: ler o ultimo hash e
        # gravar a linha nova tem de ser uma coisa so.
        self._trava = threading.Lock()
        # [AUD-114] O mesmo acesso repetido em seguida (mesmo usuario, origem,
        # acao e captura, dentro de JANELA_DE_REPETICAO) nao gera linha nova:
        # a linha do tempo decifra ate 12 capturas por visita, e cada
        # atualizacao da tela repetia todas.
        self._recentes = {}
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.destino)

    def _init_schema(self):
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS evidence_access (
                    id {ID_AUTO},
                    instante REAL NOT NULL,
                    usuario TEXT NOT NULL,
                    origem TEXT,
                    rota TEXT,
                    acao TEXT NOT NULL,
                    agent_uuid TEXT,
                    capture_id INTEGER,
                    hash_anterior TEXT NOT NULL,
                    hash TEXT NOT NULL
                )
            """))
            for coluna, tipo in (("tipo", "TEXT"), ("resultado", "TEXT"), ("navegador", "TEXT"),
                                 ("detalhe", "TEXT"), ("perfil", "TEXT"),
                                 ("versao", "INTEGER NOT NULL DEFAULT 1")):
                sqldb.adicionar_coluna(conn, "evidence_access", coluna, tipo)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_access_capture "
                         "ON evidence_access (capture_id)")
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS evidence_access_conferencia (
                    id {ID_AUTO},
                    ate_id INTEGER NOT NULL,
                    ate_hash TEXT NOT NULL,
                    total INTEGER NOT NULL,
                    instante REAL NOT NULL
                )
            """))
            gatilhos = (_GATILHOS_PG if sqldb.motor_da_conexao(conn) == sqldb.MOTOR_POSTGRESQL
                        else _GATILHOS_SQLITE)
            for comando in gatilhos:
                conn.execute(comando)
            conn.commit()

    def registrar(self, usuario, origem, rota, acao, agent_uuid, capture_id, instante=None,
                  tipo=TIPO_EVIDENCIA, resultado="ok", navegador="", detalhe="", perfil=""):
        """
        Grava um acesso e devolve o hash da linha. Falha de gravacao e logada
        e devolve None: o acesso continua, mas o log diz que nao foi registrado.
        """
        linha = {"instante": float(time.time() if instante is None else instante),
                 "usuario": str(usuario or "nao identificado")[:200],
                 "origem": str(origem or "")[:100], "rota": str(rota or "")[:300],
                 "acao": str(acao)[:60], "agent_uuid": str(agent_uuid or "")[:64],
                 "capture_id": int(capture_id) if capture_id is not None else None,
                 "tipo": str(tipo or TIPO_EVIDENCIA)[:20], "resultado": str(resultado or "")[:20],
                 "navegador": str(navegador or "")[:200], "detalhe": str(detalhe or "")[:300],
                 "perfil": str(perfil or "")[:20], "versao": 2}
        chave = (linha["usuario"], linha["origem"], linha["acao"], linha["agent_uuid"],
                 linha["capture_id"], linha["tipo"], linha["resultado"])
        try:
            # [AUD-128] A consulta e a atualizacao de _recentes ficam sob a
            # mesma trava da gravacao: duas threads com o mesmo acesso nao
            # gravam duas linhas. So o acesso a evidencia e agrupado; login e
            # administracao gravam sempre.
            with self._trava:
                visto = self._recentes.get(chave)
                if (linha["tipo"] == TIPO_EVIDENCIA and visto
                        and 0 <= linha["instante"] - visto[0] < JANELA_DE_REPETICAO):
                    return visto[1]
                with closing(self._conn()) as conn:
                    # [F-450, ponto 12] Trava de escrita do banco: outro
                    # processo de servidor nao le o mesmo "ultimo hash".
                    sqldb.travar_para_escrita(conn, "evidence_access")
                    ultima = conn.execute("SELECT hash FROM evidence_access "
                                          "ORDER BY id DESC LIMIT 1").fetchone()
                    anterior = ultima[0] if ultima else INICIO_DA_CADEIA
                    atual = hash_da_linha(anterior, linha)
                    conn.execute(
                        "INSERT INTO evidence_access (instante, usuario, origem, rota, acao, "
                        "agent_uuid, capture_id, tipo, resultado, navegador, detalhe, perfil, "
                        "versao, hash_anterior, hash) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        tuple(linha[c] for c in _CAMPOS_V2) + (2, anterior, atual))
                    conn.commit()
                if len(self._recentes) > 5000:
                    self._recentes.clear()
                self._recentes[chave] = (linha["instante"], atual)
            return atual
        except Exception as exc:
            LOG.error("[C-184] Acesso NAO registrado (%s %s captura %s): %s",
                      linha["usuario"], linha["acao"], capture_id, exc)
            return None

    def da_captura(self, capture_id):
        """Acessos a uma captura, do mais antigo ao mais recente (dicts)."""
        with closing(self._conn()) as conn:
            linhas = conn.execute(
                "SELECT id, instante, usuario, origem, rota, acao FROM evidence_access "
                "WHERE capture_id = ? ORDER BY id", (int(capture_id),)).fetchall()
        return [dict(zip(("id", "instante", "usuario", "origem", "rota", "acao"), l))
                for l in linhas]

    def usuarios(self, limite=500):
        """Usuarios distintos do registro, em ordem alfabetica (filtro da tela)."""
        with closing(self._conn()) as conn:
            return [str(l[0]) for l in conn.execute(
                "SELECT DISTINCT usuario FROM evidence_access WHERE usuario IS NOT NULL "
                "ORDER BY usuario LIMIT %d" % max(1, min(int(limite), 5000)))]

    def recentes(self, limite=200, tipo=None, usuario=None, antes_de=None, resultado=None,
                 desde=None, ate=None, busca=None):
        """
        Linhas mais recentes primeiro, para a tela de acessos (filtros opcionais).

        PARAMETER resultado: "ok" (so sucesso) ou "erro" (qualquer outro resultado).
        PARAMETER desde, ate: epoch do instante (UX-042).
        PARAMETER busca: texto procurado em acao, detalhe e origem, sem caixa.
        """
        filtros, params = [], []
        if resultado == "ok":
            filtros.append("resultado = ?")
            params.append("ok")
        elif resultado == "erro":
            filtros.append("resultado IS NOT NULL AND resultado <> ? AND resultado <> ''")
            params.append("ok")
        if desde is not None:
            filtros.append("instante >= ?")
            params.append(float(desde))
        if ate is not None:
            # [AUD-194] ate exclusivo (fim do dia = inicio do seguinte).
            filtros.append("instante < ?")
            params.append(float(ate))
        if busca:
            # '!' escapa % e _ do texto digitado: busca literal, nunca curinga.
            padrao = "%%%s%%" % str(busca)[:200].lower().replace("!", "!!").replace(
                "%", "!%").replace("_", "!_")
            filtros.append("(LOWER(COALESCE(acao, '')) LIKE ? ESCAPE '!' OR "
                           "LOWER(COALESCE(detalhe, '')) LIKE ? ESCAPE '!' OR "
                           "LOWER(COALESCE(origem, '')) LIKE ? ESCAPE '!')")
            params.extend([padrao, padrao, padrao])
        if tipo:
            filtros.append("tipo = ?")
            params.append(str(tipo))
        if usuario:
            filtros.append("usuario = ?")
            params.append(str(usuario))
        if antes_de:
            filtros.append("id < ?")
            params.append(int(antes_de))
        onde = (" WHERE " + " AND ".join(filtros)) if filtros else ""
        with closing(self._conn()) as conn:
            linhas = conn.execute(
                "SELECT %s FROM evidence_access%s ORDER BY id DESC LIMIT %d"
                % (", ".join(_SELECAO), onde, max(1, min(int(limite), 1000))),
                tuple(params)).fetchall()
        return [dict(zip(_SELECAO, [l[i] for i in range(len(_SELECAO))])) for l in linhas]

    def _ponto(self, conn):
        linha = conn.execute("SELECT ate_id, ate_hash, total FROM evidence_access_conferencia "
                             "ORDER BY id DESC LIMIT 1").fetchone()
        return (int(linha[0]), str(linha[1]), int(linha[2])) if linha else None

    def ultimo_ponto(self):
        """
        Ultimo ponto conferido da cadeia, so leitura: {"ate_id", "total",
        "instante"} ou None. Para relatorios gerados por GET, que nao refazem
        a conferencia nem gravam ponto novo (F-464).
        """
        with closing(self._conn()) as conn:
            linha = conn.execute("SELECT ate_id, total, instante FROM evidence_access_conferencia "
                                 "ORDER BY id DESC LIMIT 1").fetchone()
            ultimo = conn.execute("SELECT MAX(id) FROM evidence_access").fetchone()
        if not linha:
            return {"ate_id": None, "total": 0, "instante": None,
                    "ultimo_id": ultimo[0] if ultimo else None}
        return {"ate_id": int(linha[0]), "total": int(linha[1]), "instante": linha[2],
                "ultimo_id": ultimo[0] if ultimo else None}

    def conferir_cadeia(self, completa=True):
        """
        (True, n) quando todas as n linhas conferem; (False, id) com a primeira
        linha cujo hash nao bate ou cujo elo com a anterior se rompeu.

        completa=False parte do ultimo ponto conferido (o hash da linha do
        ponto tem de continuar o mesmo); a conferencia completa refaz desde a
        primeira linha. As duas gravam o ponto novo quando a cadeia confere.
        """
        anterior = INICIO_DA_CADEIA
        n = 0
        ultimo_id = 0
        with closing(self._conn()) as conn:
            ponto = None if completa else self._ponto(conn)
            if ponto:
                linha = conn.execute("SELECT hash FROM evidence_access WHERE id = ?",
                                     (ponto[0],)).fetchone()
                if not linha or linha[0] != ponto[1]:
                    return False, ponto[0]
                anterior, n, ultimo_id = ponto[1], ponto[2], ponto[0]
            # Em lotes nos dois motores: no PostgreSQL iterar o cursor comum
            # trazia a tabela inteira para a memoria (AUD-114).
            for lote in sqldb.ler_em_lotes(
                    conn, "SELECT %s FROM evidence_access WHERE id > ? ORDER BY id"
                    % ", ".join(_SELECAO), (ultimo_id,)):
                for l in lote:
                    linha = dict(zip(_SELECAO, [l[i] for i in range(len(_SELECAO))]))
                    if (linha["hash_anterior"] != anterior
                            or hash_da_linha(anterior, linha) != linha["hash"]):
                        return False, linha["id"]
                    anterior = linha["hash"]
                    ultimo_id = linha["id"]
                    n += 1
            if ultimo_id and (not ponto or ultimo_id != ponto[0]):
                try:
                    conn.execute("INSERT INTO evidence_access_conferencia (ate_id, ate_hash, "
                                 "total, instante) VALUES (?, ?, ?, ?)",
                                 (ultimo_id, anterior, n, time.time()))
                    conn.commit()
                except Exception as exc:
                    LOG.warning("[C-184] Ponto de conferencia nao gravado: %s", exc)
        return True, n
