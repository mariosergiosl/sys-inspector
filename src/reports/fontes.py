# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/fontes.py
# DESCRIPTION: Data sources of the reports (F-464): what the server already
#              keeps (hosts, events, OpenSCAP runs, accesses, commands)
#              and the opening of encrypted captures for the reports that
#              need the content.
#
#              Every capture opened by a report goes through the access
#              record (C-184) with the action "relatorio <chave>", through the same
#              path as the screens. Reports open only the LAST full
#              capture of each filtered host, with a host ceiling, and the ceiling
#              reached comes out in the transparency block (D-020).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import logging

LOG = logging.getLogger("Relatorios")

# How many hosts a decrypting report opens at once.
TETO_DE_HOSTS_DECIFRADOS = 200
# Capture types that carry inventory and findings (the idle one does not).
TIPOS_COM_CONTEUDO = (None, "full", "chaos", "escalation")


class FontesDoServidor(object):
    """
    Adapter of the server controller for the reports.

    PARAMETER controller: the ServerController (db, events, scap, acessos,
                          commands, decrypt).
    PARAMETER registrar:  function(agent_uuid, capture_id, action) that records the
                          access to evidence; required to decrypt.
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
        """Whether there is a private key and an access record to open captures."""
        return bool(getattr(self.controller, "priv_key", None)) and self.registrar is not None

    def ultima_captura(self, agent_uuid, chave):
        """
        (capture_id, instant, data) of the last full capture of the agent,
        with the access recorded; None when there is no readable capture.
        """
        if not self.pode_decifrar() or self.db is None:
            return None
        # Captures with content (full, scenario, escalation), without the idle
        # heartbeat and without a cut by the server clock (AUD-181).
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
        """vulndb.cruzar of the capture (with the server cache), or None."""
        try:
            from src.controllers.server_controller import vulnerabilidades_da_captura
        except Exception as exc:
            LOG.warning("[RELATORIO] Cruzamento de vulnerabilidades indisponivel: %s", exc)
            return None
        return vulnerabilidades_da_captura(self.controller, capture_id,
                                           (dados or {}).get("packages") or {},
                                           kernel=((dados or {}).get("os") or {}).get("kernel"))

    def controles(self, tecnicas):
        """controls.cruzar of the techniques, with the bases kept on the server."""
        try:
            from src.controllers.server_controller import fontes_de_controles
            from src.core import controls
            return controls.cruzar(sorted(tecnicas), fontes_de_controles(self.controller))
        except Exception as exc:
            LOG.warning("[RELATORIO] Cruzamento de controles indisponivel: %s", exc)
            return None

    def metricas(self):
        """Server metrics (the same as /metrics), or an empty list."""
        try:
            from src.controllers.server_controller import epoch_do_last_seen
            from src.core.metricas import coletar
            return coletar(self.controller, self.versao or "", epoch_do_last_seen=epoch_do_last_seen)
        except Exception as exc:
            LOG.warning("[RELATORIO] Metricas indisponiveis: %s", exc)
            return []
