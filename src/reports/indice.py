# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/indice.py
# DESCRIPTION: Indice de vulnerabilidades por captura (F-465, D-054, D-057).
#
#              Para cada captura completa, as contagens por prioridade (em
#              claro, para o relatorio de evolucao sem decifrar nada) e o
#              detalhe por CVE cifrado com a chave publica do analista, o
#              mesmo par das capturas. O preenchimento "desde sempre" decifra
#              cada captura ainda fora do indice, uma vez, pela linha de
#              comando (--report-index), com o acesso registrado.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import json
import logging
import time

LOG = logging.getLogger("IndiceVuln")

# Fim da janela de leitura do historico: capturas com relogio adiantado
# tambem entram (o get_history pede um fim).
FIM_DO_HISTORICO = 4102444800.0
# Teto de linhas da serie de evolucao (AUD-191): o relatorio avisa quando bate.
TETO_DA_SERIE = 100000

# Tipos de captura que trazem o inventario de pacotes (AUD-181).
TIPOS_COM_CONTEUDO = (None, "full", "chaos", "escalation")

# Lapide (purgada ou arquivada) nao tem o que indexar (AUD-189).
_COM_CONTEUDO = "(s.json_blob IS NOT NULL AND s.json_blob != '{\"_purged\": true}')"

CONTAGENS = ("imediata", "alta", "planejar", "conferir", "kev", "em_uso", "total")


def contagens(resultado):
    """Contagens em claro de um vulndb.cruzar."""
    saida = dict((k, 0) for k in CONTAGENS)
    for l in (resultado or {}).get("linhas") or []:
        p = l.get("prioridade")
        if p in saida:
            saida[p] += 1
        saida["kev"] += 1 if l.get("kev") else 0
        saida["em_uso"] += 1 if l.get("em_uso") else 0
        saida["total"] += 1
    return saida


class IndiceDeVulnerabilidades(object):
    """Tabela vuln_index no banco do servidor (SQLite ou PostgreSQL)."""

    def __init__(self, db_path):
        from src.core import sqldb
        self._sqldb = sqldb
        self.db_path = db_path
        try:
            conn = sqldb.conectar(db_path)
            try:
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS vuln_index (
                        id {ID_AUTO},
                        agent_uuid TEXT NOT NULL,
                        capture_id INTEGER NOT NULL,
                        ts REAL NOT NULL,
                        situacao TEXT,
                        imediata INTEGER, alta INTEGER, planejar INTEGER,
                        conferir INTEGER, kev INTEGER, em_uso INTEGER, total INTEGER,
                        detalhe TEXT,
                        indexado_em REAL
                    )""", sqldb.motor_da_conexao(conn)))
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_index_captura "
                             "ON vuln_index (capture_id)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_vuln_index_ts ON vuln_index (ts)")
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            LOG.error("[INDICE] Esquema falhou: %s", exc)

    def gravar(self, agent_uuid, capture_id, ts, resultado, detalhe_cifrado=None):
        """Grava (ou substitui) a linha da captura."""
        c = contagens(resultado)
        conn = self._sqldb.conectar(self.db_path)
        try:
            conn.execute("DELETE FROM vuln_index WHERE capture_id = ?", (int(capture_id),))
            conn.execute("INSERT INTO vuln_index (agent_uuid, capture_id, ts, situacao, imediata, "
                         "alta, planejar, conferir, kev, em_uso, total, detalhe, indexado_em) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (agent_uuid, int(capture_id), float(ts or 0),
                          (resultado or {}).get("situacao"),
                          c["imediata"], c["alta"], c["planejar"], c["conferir"], c["kev"],
                          c["em_uso"], c["total"], detalhe_cifrado, time.time()))
            conn.commit()
        finally:
            conn.close()

    def serie(self, desde=None, ate=None, limite=TETO_DA_SERIE):
        """Linhas avaliadas do periodo, em ordem de instante (sem o detalhe), ate 'limite'."""
        condicoes, params = ["situacao = ?"], ["avaliado"]
        if desde is not None:
            condicoes.append("ts >= ?")
            params.append(float(desde))
        if ate is not None:
            condicoes.append("ts <= ?")
            params.append(float(ate))
        conn = self._sqldb.conectar(self.db_path)
        try:
            linhas = conn.execute(
                "SELECT agent_uuid, capture_id, ts, %s FROM vuln_index WHERE %s ORDER BY ts, id "
                "LIMIT ?" % (", ".join(CONTAGENS), " AND ".join(condicoes)),
                tuple(params) + (int(limite),)).fetchall()
        finally:
            conn.close()
        campos = ("agent_uuid", "capture_id", "ts") + CONTAGENS
        return [dict(zip(campos, [l[i] for i in range(len(campos))])) for l in linhas]

    def indexadas(self):
        """Ids das capturas ja no indice."""
        conn = self._sqldb.conectar(self.db_path)
        try:
            return set(int(l[0]) for l in conn.execute("SELECT capture_id FROM vuln_index"))
        finally:
            conn.close()

    def pendentes(self, db=None):
        """
        Quantas capturas com conteudo ainda estao fora do indice: uma contagem
        no banco (AUD-184), sem carregar a lista de capturas.
        """
        if db is None:
            return 0
        conn = self._sqldb.conectar(self.db_path)
        try:
            return int(conn.execute(
                "SELECT COUNT(*) FROM snapshots s WHERE (s.capture_type IS NULL OR "
                "s.capture_type <> 'idle') AND " + _COM_CONTEUDO + " AND NOT EXISTS "
                "(SELECT 1 FROM vuln_index v WHERE v.capture_id = s.id)").fetchone()[0])
        except Exception:
            feitas = self.indexadas()
            return sum(1 for h in db.get_history(0, FIM_DO_HISTORICO) or []
                       if h.get("capture_type") in TIPOS_COM_CONTEUDO
                       and int(h["id"]) not in feitas)
        finally:
            conn.close()


def _historico_em_paginas(db, lote=500):
    """Capturas com conteudo em ordem de id, pagina a pagina (AUD-191)."""
    if not hasattr(db, "capturas_com_conteudo_apos"):
        for h in sorted(db.get_history(0, FIM_DO_HISTORICO) or [], key=lambda h: h["id"]):
            yield h
        return
    ultimo = 0
    while True:
        pagina = db.capturas_com_conteudo_apos(ultimo, lote)
        if not pagina:
            return
        for cid, uuid, ts, tipo in pagina:
            yield {"id": cid, "agent_uuid": uuid, "timestamp": ts, "capture_type": tipo}
        ultimo = pagina[-1][0]


def preencher(db, indice, decifrar, cruzar, cifrar, registrar, limite=None, refazer=False):
    """
    Indexa as capturas completas ainda fora do indice, da mais antiga para a
    mais nova. Devolve (indexadas, ilegiveis).

    PARAMETER decifrar:  funcao(bundle) -> dict ou None.
    PARAMETER cruzar:    funcao(capture_id, dados) -> resultado do vulndb.cruzar.
    PARAMETER cifrar:    funcao(dict) -> texto cifrado do detalhe.
    PARAMETER registrar: funcao(agent_uuid, capture_id) do registro de acessos.
    """
    feitas = set() if refazer else indice.indexadas()
    ok = ruins = 0
    for h in _historico_em_paginas(db):
        if limite is not None and ok >= limite:
            break
        if h.get("capture_type") not in TIPOS_COM_CONTEUDO or int(h["id"]) in feitas:
            continue
        dados = decifrar(db.get_snapshot_details(h["id"]))
        if not dados:
            ruins += 1
            continue
        registrar(h.get("agent_uuid"), h["id"])
        resultado = cruzar(h["id"], dados) or {"situacao": "sem fontes", "linhas": []}
        detalhe = [{"cve": l.get("cve"), "prioridade": l.get("prioridade"),
                    "cvss": l.get("cvss4") or l.get("cvss3"), "epss": l.get("epss"),
                    "kev": bool(l.get("kev")), "em_uso": bool(l.get("em_uso")),
                    "pacotes": l.get("pacotes")} for l in resultado.get("linhas") or []]
        indice.gravar(h.get("agent_uuid"), h["id"], h.get("timestamp"), resultado,
                      cifrar({"linhas": detalhe}))
        ok += 1
    return ok, ruins


def cifrador(chave_publica):
    """funcao(dict) -> texto, cifrando com a chave publica do analista."""
    from src.core.crypto import encrypt_data

    def cifrar(dados):
        bundle = encrypt_data(dados, chave_publica)
        return bundle if isinstance(bundle, str) else json.dumps(bundle)
    return cifrar
