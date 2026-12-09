# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/fontes.py
# DESCRIPTION: Fontes de dados dos relatorios (F-464): o que o servidor ja
#              guarda (hosts, eventos, rodadas do OpenSCAP, acessos, comandos)
#              e a abertura de capturas cifradas para os relatorios que
#              precisam do conteudo.
#
#              Toda captura aberta por relatorio passa pelo registro de
#              acessos (C-184) com a acao "relatorio <chave>", pelo mesmo
#              caminho das telas. Os relatorios abrem so a ULTIMA captura
#              completa de cada host filtrado, com teto de hosts, e o teto
#              atingido sai no bloco de transparencia (D-020).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import logging

LOG = logging.getLogger("Relatorios")

# Quantos hosts um relatorio que decifra abre de uma vez.
TETO_DE_HOSTS_DECIFRADOS = 200
# Tipos de captura que trazem inventario e achados (o ocioso nao traz).
TIPOS_COM_CONTEUDO = (None, "full", "chaos", "escalation")


class FontesDoServidor(object):
    """
    Adaptador do controlador do servidor para os relatorios.

    PARAMETER controller: o ServerController (db, events, scap, acessos,
                          commands, decrypt).
    PARAMETER registrar:  funcao(agent_uuid, capture_id, acao) que grava o
                          acesso a evidencia; obrigatoria para decifrar.
    """

    def __init__(self, controller, registrar=None, versao=None):
        self.controller = controller
        self.registrar = registrar
        self.versao = versao
        for nome in ("db", "events", "scap", "acessos", "commands"):
            setattr(self, nome, getattr(controller, nome, None))
        self.config = getattr(controller, "config", None) or {}
        self.indice = getattr(controller, "indice_vuln", None)
        if self.indice is None and self.db is not None:
            try:
                from src.core import sqldb
                from src.reports.indice import IndiceDeVulnerabilidades
                self.indice = IndiceDeVulnerabilidades(
                    sqldb.destino_da_config(self.config.get("storage") or {}))
                controller.indice_vuln = self.indice
            except Exception as exc:
                LOG.warning("[RELATORIO] Indice de vulnerabilidades indisponivel: %s", exc)

    def pode_decifrar(self):
        """Se ha chave privada e registro de acesso para abrir capturas."""
        return bool(getattr(self.controller, "priv_key", None)) and self.registrar is not None

    def ultima_captura(self, agent_uuid, chave):
        """
        (capture_id, instante, dados) da ultima captura completa do agente,
        com o acesso registrado; None quando nao ha captura legivel.
        """
        if not self.pode_decifrar() or self.db is None:
            return None
        # Capturas com conteudo (completa, cenario, escalada), sem o heartbeat
        # ocioso e sem corte pelo relogio do servidor (AUD-181).
        if hasattr(self.db, "ultimas_capturas_com_conteudo"):
            candidatas = [{"id": r[0], "timestamp": r[1], "capture_type": r[2]}
                          for r in self.db.ultimas_capturas_com_conteudo(agent_uuid, 10)]
        else:
            from src.reports.indice import FIM_DO_HISTORICO
            candidatas = [h for h in self.db.get_history(0, FIM_DO_HISTORICO,
                                                         agent_filter=agent_uuid) or []
                          if h.get("capture_type") in TIPOS_COM_CONTEUDO][:10]
        for item in candidatas:
            dados = self.controller.decrypt(self.db.get_snapshot_details(item["id"]))
            if not dados:
                continue
            self.registrar(agent_uuid, item["id"], "relatorio %s" % chave)
            return item["id"], item.get("timestamp"), dados
        return None

    def vulnerabilidades(self, capture_id, dados):
        """vulndb.cruzar da captura (com o cache do servidor), ou None."""
        try:
            from src.controllers.server_controller import vulnerabilidades_da_captura
        except Exception as exc:
            LOG.warning("[RELATORIO] Cruzamento de vulnerabilidades indisponivel: %s", exc)
            return None
        return vulnerabilidades_da_captura(self.controller, capture_id,
                                           (dados or {}).get("packages") or {})

    def controles(self, tecnicas):
        """controls.cruzar das tecnicas, com as bases guardadas no servidor."""
        try:
            from src.controllers.server_controller import fontes_de_controles
            from src.core import controls
            return controls.cruzar(sorted(tecnicas), fontes_de_controles(self.controller))
        except Exception as exc:
            LOG.warning("[RELATORIO] Cruzamento de controles indisponivel: %s", exc)
            return None

    def metricas(self):
        """Metricas do servidor (as mesmas do /metrics), ou lista vazia."""
        try:
            from src.controllers.server_controller import epoch_do_last_seen
            from src.core.metricas import coletar
            return coletar(self.controller, self.versao or "", epoch_do_last_seen=epoch_do_last_seen)
        except Exception as exc:
            LOG.warning("[RELATORIO] Metricas indisponiveis: %s", exc)
            return []
