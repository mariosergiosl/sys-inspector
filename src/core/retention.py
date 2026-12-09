# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/retention.py
# DESCRIPTION: Quanto tempo a evidencia fica, e o que se pode apagar dela.
#
# WHY:         Sem politica, o banco cresce ate acabar o disco. Medido em uso:
#              1.2 GB em um dia com dois agentes. Mas apagar evidencia nao e uma
#              decisao de armazenamento, e uma decisao PERICIAL, e por isso este
#              modulo trata as duas coisas juntas.
#
# THE PROBLEM: As capturas sao encadeadas por digest, cada uma referenciando a
#              anterior. Apagar a captura N rompe a cadeia entre N-1 e N+1, e a
#              verificacao de integridade do conjunto passa a falhar. Ou seja,
#              uma politica de retencao ingenua destroi em silencio justamente a
#              propriedade que da valor pericial ao material.
#
# THE ANSWER:  Dois modos declarados, escolhidos pelo operador e REGISTRADOS na
#              propria captura, mais a lapide.
#
#              - `forensic`: nada e apagado. Investigacao criminal ou pericia
#                nao admite lacuna, e o custo em disco e o menor dos problemas.
#              - `security`: retencao normal, mas o payload apagado deixa uma
#                LAPIDE com digest, assinatura e carimbo. A cadeia continua
#                verificavel ponta a ponta mesmo sem o conteudo.
#
#              O modo fica visivel no laudo. Sem isso, alguem apresentaria em
#              juizo material coletado em modo relaxado acreditando ser o outro,
#              que e um erro caro e irreversivel.
#
# NOTES:       Compativel com Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time
import logging
from contextlib import closing

from src.core import sqldb

from src.core.database import TOMBSTONE, HAS_PAYLOAD, apagar_detalhe_do_indice

LOG = logging.getLogger("Retention")

# Modos de operacao. O nome aparece no laudo.
MODE_FORENSIC = "forensic"
MODE_SECURITY = "security"

# Padroes. Seguem a pratica corrente de gestao de log de seguranca: manter o
# detalhe por semanas e o rastro por muito mais tempo. Numeros conservadores de
# proposito, ja que a personalizacao existe e o dano de guardar demais e menor
# do que o de apagar cedo.
DEFAULT_MAX_AGE_DAYS = 90        # idade maxima do payload
DEFAULT_MAX_TOTAL_MB = 10240     # teto de disco para as capturas (10 GB)
DEFAULT_MAX_PER_AGENT = 500      # teto por agente, para um host falante nao empurrar os outros para fora
DEFAULT_VACUUM_EVERY = 500       # a cada N remocoes, devolve espaco ao sistema

# [C-116] Politica por tipo de captura. "full" e "chaos" sao evidencia cara e
# probatoria: limpeza automatica DESLIGADA por padrao, porque apagar evidencia
# sozinho nao e decisao de software. "idle" e o heartbeat do agente ocioso,
# barato e abundante: automatico, 7 dias. O heartbeat nao entra na cadeia de
# custodia (nao e captura assinada), entao sai por linha; as capturas saem
# sempre por lapide (C-117).
TIPOS_DE_CAPTURA = ("full", "escalation", "chaos", "idle")
PADRAO_POR_TIPO = {
    "full": {"auto": False, "max_age_days": DEFAULT_MAX_AGE_DAYS,
             "max_total_mb": DEFAULT_MAX_TOTAL_MB, "max_per_agent": DEFAULT_MAX_PER_AGENT},
    "escalation": {"auto": False, "max_age_days": 365, "max_total_mb": 4096,
                   "max_per_agent": 200},
    "chaos": {"auto": False, "max_age_days": 30, "max_total_mb": 2048,
              "max_per_agent": 100},
    "idle": {"auto": True, "max_age_days": 7},
}
# Capturas de cada tipo. Captura antiga sem tipo (NULL) e completa.
FILTRO_DO_TIPO = {
    "full": "(capture_type IS NULL OR capture_type NOT IN ('chaos', 'idle', 'escalation'))",
    "escalation": "capture_type = 'escalation'",
    "chaos": "capture_type = 'chaos'",
}


class RetentionPolicy(object):
    """
    Politica de retencao aplicada ao armazenamento definitivo.

    Os tres limites convivem porque respondem a perguntas diferentes: idade
    protege o disco de um historico eterno, tamanho protege de um pico, e o
    limite por agente impede que um host de ciclo curto consuma a cota de todos.
    Usar apenas contagem, como era antes, fazia um agente rapido apagar o
    proprio historico em horas enquanto ocupava o mesmo disco de um lento.
    """

    def __init__(self, db_path, config=None):
        cfg = (config or {}).get("retention", {}) or {}
        self.db_path = db_path
        self.mode = cfg.get("mode", MODE_SECURITY)
        self.max_age_days = int(cfg.get("max_age_days", DEFAULT_MAX_AGE_DAYS))
        self.max_total_mb = int(cfg.get("max_total_mb", DEFAULT_MAX_TOTAL_MB))
        self.max_per_agent = int(cfg.get("max_per_agent", DEFAULT_MAX_PER_AGENT))
        self.vacuum_every = int(cfg.get("vacuum_every", DEFAULT_VACUUM_EVERY))
        self._since_vacuum = 0
        # [C-116] Politica de cada tipo. Sem bloco by_type, limites escritos no
        # nivel de cima (formato anterior) valem para full e chaos e ficam
        # automaticos, como eram: quem os escreveu pediu que fossem aplicados.
        legado = any(k in cfg for k in ("max_age_days", "max_total_mb", "max_per_agent"))
        por_tipo = cfg.get("by_type") or {}
        self.por_tipo = {}
        for tipo in TIPOS_DE_CAPTURA:
            base = dict(PADRAO_POR_TIPO[tipo])
            if legado and not por_tipo and tipo != "idle":
                base.update({"auto": True, "max_age_days": self.max_age_days,
                             "max_total_mb": self.max_total_mb,
                             "max_per_agent": self.max_per_agent})
            for chave, valor in (por_tipo.get(tipo) or {}).items():
                if chave == "auto":
                    base["auto"] = bool(valor)
                elif chave in base:
                    try:
                        base[chave] = int(valor)
                    except (TypeError, ValueError):
                        pass
            self.por_tipo[tipo] = base

    # --------------------------------------------------------------------------
    def _conn(self):
        return sqldb.conectar(self.db_path)

    @property
    def preserves_everything(self):
        """No modo forense nada e apagado, e o disco e problema do operador."""
        return self.mode == MODE_FORENSIC

    # --------------------------------------------------------------------------
    def _tombstone(self, conn, ids):
        """
        Substitui o conteudo por uma lapide, preservando a cadeia.

        Guarda-se digest, digest anterior, assinatura e carimbo: e o suficiente
        para verificar que a sequencia de capturas nao foi adulterada, mesmo sem
        o conteudo. Apagar a linha inteira romperia o encadeamento e faria toda
        a verificacao posterior falhar, sem que ninguem soubesse por que.
        """
        # Marcador e nao NULL: json_blob e NOT NULL desde o esquema original, e
        # o NULL que estava aqui falhava com IntegrityError a cada aplicacao,
        # entao a retencao nunca tirou conteudo nenhum (medido em 2026-11-20).
        # Em lotes de 500: lista longa de parametros passa do limite do
        # SQLite antigo (999) e pesa no PostgreSQL (AUD-118).
        ids = list(ids)
        agora = time.time()
        for i in range(0, len(ids), 500):
            lote = ids[i:i + 500]
            conn.execute("UPDATE snapshots SET json_blob = ?, purged_at = ? "
                         "WHERE id IN (%s)" % ",".join("?" * len(lote)),
                         [TOMBSTONE, agora] + lote)
        apagar_detalhe_do_indice(conn, ids)

    def _ensure_schema(self, conn):
        sqldb.adicionar_coluna(conn, "snapshots", "purged_at", "REAL")
        conn.execute(sqldb.ddl("""
            CREATE TABLE IF NOT EXISTS retention_settings (
                tipo TEXT PRIMARY KEY,
                auto INTEGER NOT NULL,
                updated_at REAL,
                updated_by TEXT
            )"""))

    # --------------------------------------------------------------------------
    # [C-116, C-118] INTERRUPTOR DO AUTOMATICO, POR TIPO
    # --------------------------------------------------------------------------
    def automatico(self, conn, tipo):
        """(ligado, origem): a escolha feita na tela vale sobre o config.yaml."""
        linha = conn.execute("SELECT auto FROM retention_settings WHERE tipo = ?",
                             (tipo,)).fetchone()
        if linha is not None:
            return bool(linha[0]), "tela"
        return bool(self.por_tipo[tipo]["auto"]), "config.yaml"

    def definir_automatico(self, tipo, ligado, quem="dashboard"):
        """Grava a escolha da tela. Devolve True quando gravou."""
        if tipo not in TIPOS_DE_CAPTURA:
            return False
        with closing(self._conn()) as conn:
            self._ensure_schema(conn)
            conn.execute("DELETE FROM retention_settings WHERE tipo = ?", (tipo,))
            conn.execute("INSERT INTO retention_settings (tipo, auto, updated_at, "
                         "updated_by) VALUES (?, ?, ?, ?)",
                         (tipo, 1 if ligado else 0, time.time(), str(quem)[:64]))
            conn.commit()
        LOG.warning("[RETENTION] Limpeza automatica de '%s' %s por %s", tipo,
                    "ligada" if ligado else "desligada", quem)
        return True

    # --------------------------------------------------------------------------
    def apply(self):
        """
        Aplica a politica e devolve o que foi feito.

        Nada e removido antes de a captura estar efetivamente gravada; este
        metodo roda depois da ingestao, nunca durante.
        """
        if self.preserves_everything:
            return {"mode": self.mode, "purged": 0, "reason": "forensic mode"}

        removidos = 0
        heartbeats = 0
        try:
            with closing(self._conn()) as conn:
                self._ensure_schema(conn)
                for tipo in ("full", "escalation", "chaos"):
                    if self.automatico(conn, tipo)[0]:
                        removidos += self._aplicar_tipo(conn, tipo)
                if self.automatico(conn, "idle")[0]:
                    heartbeats = self._limpar_heartbeats(conn)
                conn.commit()
        except Exception as exc:
            LOG.error("Applying retention failed: %s", exc)
            return {"mode": self.mode, "purged": 0, "error": str(exc)}

        # Linhas de heartbeat removidas tambem liberam paginas (AUD-118).
        self._since_vacuum += removidos + heartbeats
        if self._since_vacuum >= self.vacuum_every:
            self.reclaim_space()
            self._since_vacuum = 0

        return {"mode": self.mode, "purged": removidos, "heartbeats": heartbeats}

    def _aplicar_tipo(self, conn, tipo):
        """Limites do tipo (idade, por agente, teto de disco), por lapide."""
        cfg = self.por_tipo[tipo]
        filtro = FILTRO_DO_TIPO[tipo]
        return (self._por_idade(conn, cfg["max_age_days"], filtro)
                + self._por_agente(conn, cfg["max_per_agent"], filtro)
                + self._por_tamanho(conn, cfg["max_total_mb"], filtro))

    def _limpar_heartbeats(self, conn, dias=None):
        """Heartbeats mais velhos que a idade do tipo idle saem por linha."""
        dias = self.por_tipo["idle"]["max_age_days"] if dias is None else dias
        if dias <= 0:
            return 0
        try:
            cur = conn.execute("DELETE FROM heartbeats WHERE received_at < ?",
                               (time.time() - dias * 86400,))
            return cur.rowcount or 0
        except Exception:
            return 0          # servidor sem a tabela (nunca recebeu heartbeat)

    def limpar_agora(self, tipo, dias=None, quem="dashboard"):
        """
        [C-118] Limpeza manual pedida na tela, mesmo com o automatico
        desligado. Com `dias`, so o anterior a essa idade; sem, os limites do
        tipo. No modo forense nada e apagado.
        """
        if tipo not in TIPOS_DE_CAPTURA:
            return {"purged": 0, "error": "tipo desconhecido"}
        if self.preserves_everything:
            return {"purged": 0, "reason": "forensic mode"}
        with closing(self._conn()) as conn:
            self._ensure_schema(conn)
            if tipo == "idle":
                n = self._limpar_heartbeats(conn, dias)
            elif dias is not None:
                n = self._por_idade(conn, int(dias), FILTRO_DO_TIPO[tipo])
            else:
                n = self._aplicar_tipo(conn, tipo)
            conn.commit()
        LOG.warning("[RETENTION] Limpeza manual de '%s' (%s) por %s: %d",
                    tipo, "%s dias" % dias if dias is not None else "limites do tipo",
                    quem, n)
        return {"purged": n}

    def _alvos(self, conn, sql, params):
        linhas = conn.execute(sql, params).fetchall()
        return [r["id"] for r in linhas]

    def _por_idade(self, conn, dias, filtro):
        """O detalhe antigo perde utilidade operacional; o rastro permanece."""
        if dias <= 0:
            return 0
        limite = time.time() - (dias * 86400)
        ids = self._alvos(conn,
                          "SELECT id FROM snapshots WHERE timestamp < ? "
                          "AND " + HAS_PAYLOAD + " AND " + filtro, (limite,))
        if ids:
            self._tombstone(conn, ids)
        return len(ids)

    def _por_agente(self, conn, maximo, filtro):
        """Impede que um host falante consuma a cota de todos os hosts."""
        if maximo <= 0:
            return 0
        total = 0
        for (uuid,) in conn.execute(
                "SELECT DISTINCT agent_uuid FROM snapshots").fetchall():
            ids = self._alvos(
                conn,
                "SELECT id FROM snapshots WHERE agent_uuid = ? "
                "AND " + HAS_PAYLOAD + " AND " + filtro
                + " ORDER BY id DESC LIMIT " + sqldb.SEM_LIMITE + " OFFSET ?",
                (uuid, maximo))
            if ids:
                self._tombstone(conn, ids)
                total += len(ids)
        return total

    def _por_tamanho(self, conn, teto_mb, filtro):
        """
        Teto de disco, aplicado do mais antigo para o mais novo.

        E o limite que de fato protege o servidor: idade e contagem podem ser
        satisfeitas e ainda assim um pico de capturas grandes encher o volume.
        """
        if teto_mb <= 0:
            return 0
        teto = teto_mb * 1048576
        total = conn.execute("SELECT COALESCE(SUM(LENGTH(json_blob)), 0) "
                             "FROM snapshots WHERE " + filtro).fetchone()[0]
        if total <= teto:
            return 0

        removidos = []
        for linha in conn.execute(
                "SELECT id, LENGTH(json_blob) AS peso FROM snapshots "
                "WHERE " + HAS_PAYLOAD + " AND " + filtro + " ORDER BY id ASC"):
            if total <= teto:
                break
            removidos.append(linha["id"])
            total -= linha["peso"] or 0
        if removidos:
            self._tombstone(conn, removidos)
        return len(removidos)

    # --------------------------------------------------------------------------
    def reclaim_space(self):
        """
        Devolve ao sistema o espaco das linhas removidas.

        O SQLite marca a pagina como livre e a reutiliza, mas NUNCA encolhe o
        arquivo sozinho. Sem isto, apagar capturas nao libera um byte de disco e
        a politica de retencao parece nao funcionar.
        """
        try:
            with closing(self._conn()) as conn:
                sqldb.compactar(conn)
            LOG.info("[RETENTION] Space reclaimed from the database")
            return True
        except Exception as exc:
            LOG.error("VACUUM failed: %s", exc)
            return False

    # --------------------------------------------------------------------------
    def usage(self):
        """Situacao atual, para o painel e para decidir se a politica basta."""
        try:
            with closing(self._conn()) as conn:
                dados = conn.execute(
                    "SELECT COUNT(*) AS n, "
                    "COALESCE(SUM(LENGTH(json_blob)), 0) AS peso, "
                    "SUM(CASE WHEN json_blob IS NULL OR json_blob = ? "
                    "THEN 1 ELSE 0 END) AS lapides "
                    "FROM snapshots", (TOMBSTONE,)).fetchone()
                ocupado, recuperavel = sqldb.tamanho(conn)
                return {"mode": self.mode,
                        "snapshots": dados["n"],
                        "tombstones": dados["lapides"] or 0,
                        "payload_mb": round((dados["peso"] or 0) / 1048576.0, 1),
                        "file_mb": round(ocupado / 1048576.0, 1),
                        "reclaimable_mb": round(recuperavel / 1048576.0, 1),
                        "por_tipo": self._uso_por_tipo(conn)}
        except Exception as exc:
            LOG.error("Reading usage failed: %s", exc)
            return {}

    def _uso_por_tipo(self, conn):
        """[C-118] Contagem, peso, lapides e automatico de cada tipo."""
        self._ensure_schema(conn)
        saida = {}
        for tipo in ("full", "escalation", "chaos"):
            d = conn.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(json_blob)), 0) AS peso, "
                "SUM(CASE WHEN json_blob = ? THEN 1 ELSE 0 END) AS lapides, "
                "MIN(timestamp) AS mais_antiga FROM snapshots WHERE "
                + FILTRO_DO_TIPO[tipo], (TOMBSTONE,)).fetchone()
            auto, origem = self.automatico(conn, tipo)
            saida[tipo] = {"capturas": d["n"], "lapides": d["lapides"] or 0,
                           "payload_mb": round((d["peso"] or 0) / 1048576.0, 1),
                           "mais_antiga": d["mais_antiga"],
                           "auto": auto, "origem": origem,
                           "politica": dict(self.por_tipo[tipo])}
        try:
            d = conn.execute("SELECT COUNT(*) AS n, MIN(received_at) AS mais_antiga, "
                             "COALESCE(SUM(LENGTH(data)), 0) AS peso FROM heartbeats"
                             ).fetchone()
            n, antigo, peso = d["n"], d["mais_antiga"], d["peso"]
        except Exception:
            n, antigo, peso = 0, None, 0
        auto, origem = self.automatico(conn, "idle")
        saida["idle"] = {"capturas": n, "lapides": 0,
                         "payload_mb": round((peso or 0) / 1048576.0, 1),
                         "mais_antiga": antigo, "auto": auto, "origem": origem,
                         "politica": dict(self.por_tipo["idle"])}
        return saida
