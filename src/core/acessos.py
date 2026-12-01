# -*- coding: utf-8 -*-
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
#              Custodia mostra. O registro nao impede a alteracao por quem tem
#              acesso ao banco; ele a torna visivel.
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


def hash_da_linha(anterior, linha):
    """SHA-256 da linha: o hash anterior mais os campos, em JSON canonico."""
    texto = json.dumps([anterior] + [linha.get(c) for c in _CAMPOS],
                       sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(texto.encode("ascii")).hexdigest()


JANELA_DE_REPETICAO = 600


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
            conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_access_capture "
                         "ON evidence_access (capture_id)")
            conn.commit()

    def registrar(self, usuario, origem, rota, acao, agent_uuid, capture_id, instante=None):
        """
        Grava um acesso e devolve o hash da linha. Falha de gravacao e logada
        e devolve None: o acesso continua, mas o log diz que nao foi registrado.
        """
        linha = {"instante": float(time.time() if instante is None else instante),
                 "usuario": str(usuario or "nao identificado")[:200],
                 "origem": str(origem or "")[:100], "rota": str(rota or "")[:300],
                 "acao": str(acao)[:40], "agent_uuid": str(agent_uuid or "")[:64],
                 "capture_id": int(capture_id) if capture_id is not None else None}
        chave = (linha["usuario"], linha["origem"], linha["acao"], linha["agent_uuid"],
                 linha["capture_id"])
        try:
            # [AUD-128] A consulta e a atualizacao de _recentes ficam sob a
            # mesma trava da gravacao: duas threads com o mesmo acesso nao
            # gravam duas linhas.
            with self._trava:
                visto = self._recentes.get(chave)
                if visto and 0 <= linha["instante"] - visto[0] < JANELA_DE_REPETICAO:
                    return visto[1]
                with closing(self._conn()) as conn:
                    ultima = conn.execute("SELECT hash FROM evidence_access "
                                          "ORDER BY id DESC LIMIT 1").fetchone()
                    anterior = ultima[0] if ultima else INICIO_DA_CADEIA
                    atual = hash_da_linha(anterior, linha)
                    conn.execute(
                        "INSERT INTO evidence_access (instante, usuario, origem, rota, acao, "
                        "agent_uuid, capture_id, hash_anterior, hash) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        tuple(linha[c] for c in _CAMPOS) + (anterior, atual))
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

    def conferir_cadeia(self):
        """
        (True, n) quando todas as n linhas conferem; (False, id) com a primeira
        linha cujo hash nao bate ou cujo elo com a anterior se rompeu.
        """
        anterior = INICIO_DA_CADEIA
        n = 0
        with closing(self._conn()) as conn:
            # Em lotes nos dois motores: no PostgreSQL iterar o cursor comum
            # trazia a tabela inteira para a memoria (AUD-114).
            nomes = ("id",) + _CAMPOS + ("hash_anterior", "hash")
            for lote in sqldb.ler_em_lotes(
                    conn, "SELECT id, instante, usuario, origem, rota, acao, agent_uuid, "
                    "capture_id, hash_anterior, hash FROM evidence_access ORDER BY id"):
                for l in lote:
                    linha = dict(zip(nomes, [l[i] for i in range(len(nomes))]))
                    if (linha["hash_anterior"] != anterior
                            or hash_da_linha(anterior, linha) != linha["hash"]):
                        return False, linha["id"]
                    anterior = linha["hash"]
                    n += 1
        return True, n
