# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/metricas.py
# DESCRIPTION: Server health metrics, in a single list that feeds the
#              /metrics route (Prometheus text format, also read by the
#              prometheus receiver of the OpenTelemetry Collector) and the Health screen
#              of the panel. Each read fails alone: the metric goes missing and the
#              others come out.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import os
import shutil
import time

LOG = logging.getLogger("Metricas")
TIPO_CONTEUDO = "text/plain; version=0.0.4; charset=utf-8"
PREFIXO = "sysinspector_"
SEVERIDADES = ("Critical", "High", "Medium", "Low", "Info")


class Metrica(object):
    """One series: name, type (gauge or counter), help, labels and value."""

    def __init__(self, nome, tipo, ajuda, valor, rotulos=None):
        self.nome = PREFIXO + nome
        self.tipo = tipo
        self.ajuda = ajuda
        self.valor = valor
        self.rotulos = rotulos or {}


def _escapa(valor):
    """Label value in the text format: backslash, quotes and line break escaped."""
    return (str(valor).replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
            .replace("\r", "\\r"))


def _numero(valor):
    if isinstance(valor, bool):
        return "1" if valor else "0"
    if isinstance(valor, int):
        return str(valor)
    return repr(float(valor))


def texto_prometheus(metricas):
    """List of Metrica in the text exposition format (HELP and TYPE once)."""
    linhas, vistos = [], set()
    for m in metricas:
        if m.nome not in vistos:
            vistos.add(m.nome)
            linhas.append("# HELP %s %s" % (m.nome, m.ajuda.replace("\\", "\\\\")
                                             .replace("\n", " ").replace("\r", " ")))
            linhas.append("# TYPE %s %s" % (m.nome, m.tipo))
        rot = ",".join('%s="%s"' % (k, _escapa(v)) for k, v in sorted(m.rotulos.items()))
        linhas.append("%s%s %s" % (m.nome, "{%s}" % rot if rot else "", _numero(m.valor)))
    return "\n".join(linhas) + "\n"


def _agente_ativo(agente, agora, epoch_do_last_seen):
    """Same rule as the Hosts screen: two reported cycles, or 90 s without a cycle."""
    idade = agora - epoch_do_last_seen(agente.get("last_seen"))
    ciclo = int(agente.get("cycle_seconds") or 0)
    return idade, (idade < ciclo * 2) if ciclo else (idade < 90)


def coletar(controller, versao, agora=None, epoch_do_last_seen=None):
    """Server metrics now. A read that fails only removes its own metric."""
    agora = time.time() if agora is None else agora
    saida = [Metrica("build_info", "gauge", "Versao do servidor.", 1, {"version": versao})]
    inicio = getattr(controller, "inicio", None)
    if inicio:
        saida.append(Metrica("start_time_seconds", "gauge",
                             "Inicio do processo do servidor (epoch).", float(inicio)))
    db = controller.db

    def medir(rotulo, funcao):
        try:
            funcao()
        except Exception as exc:
            LOG.warning("[METRICS] %s indisponivel: %s", rotulo, exc)

    def agentes():
        frota = db.get_fleet_status() or []
        ativos = 0
        soma = dict((s, 0) for s in SEVERIDADES)
        for a in frota:
            idade, ativo = _agente_ativo(a, agora, epoch_do_last_seen)
            ativos += 1 if ativo else 0
            saida.append(Metrica("agent_last_seen_age_seconds", "gauge",
                                 "Segundos desde o ultimo contato do agente.",
                                 max(0.0, float(idade)),
                                 {"agent": a.get("uuid"), "hostname": a.get("hostname") or ""}))
            for s in SEVERIDADES:
                soma[s] += int((a.get("findings") or {}).get(s, 0) or 0)
        saida.append(Metrica("agents", "gauge", "Agentes por estado (regra da tela Hosts).",
                             ativos, {"state": "online"}))
        saida.append(Metrica("agents", "gauge", "Agentes por estado (regra da tela Hosts).",
                             len(frota) - ativos, {"state": "offline"}))
        for s in SEVERIDADES:
            saida.append(Metrica("findings", "gauge",
                                 "Achados da captura mais recente de cada host, somados.",
                                 soma[s], {"severity": s}))
    medir("agentes", agentes)

    def fila():
        stats = controller.queue.stats()
        for estado in ("pending", "done", "failed", "exhausted", "exhausted_stored"):
            saida.append(Metrica("ingest_queue", "gauge", "Fila de ingestao por estado.",
                                 int(stats.get(estado, 0)), {"state": estado}))
    if getattr(controller, "queue", None) is not None:
        medir("fila de ingestao", fila)

    def comandos():
        frota = db.get_agents() or []
        total = sum(controller.commands.pendentes_por_agente().get(a.get("uuid"), 0) for a in frota)
        saida.append(Metrica("commands_pending", "gauge",
                             "Pedidos na fila de comandos aguardando o agente.", total))
    if getattr(controller, "commands", None) is not None:
        medir("fila de comandos", comandos)

    medir("capturas", lambda: saida.append(Metrica(
        "captures", "gauge", "Capturas guardadas no banco.", int(db.count_snapshots()))))

    def disco():
        caminho = getattr(db, "db_path", "") or ""
        if getattr(db, "motor", "sqlite") != "sqlite" or not os.path.isfile(caminho):
            return
        tamanho = sum(os.path.getsize(caminho + s) for s in ("", "-wal")
                      if os.path.isfile(caminho + s))
        saida.append(Metrica("database_size_bytes", "gauge",
                             "Tamanho do banco SQLite com o diario WAL.", tamanho))
        saida.append(Metrica("disk_free_bytes", "gauge",
                             "Espaco livre na pasta do banco.",
                             shutil.disk_usage(os.path.dirname(caminho)).free,
                             {"path": os.path.dirname(caminho)}))
    medir("disco", disco)

    def saidas():
        fila = getattr(controller, "saidas", None)
        if fila is None or not fila.ligada:
            return
        for s in fila.situacao():
            rotulo = {"destination": s["name"], "type": s["type"]}
            for nome, campo, texto in (
                    ("export_findings_sent_total", "sent", "Achados entregues ao destino."),
                    ("export_errors_total", "errors", "Tentativas de entrega que falharam."),
                    ("export_findings_dropped_total", "dropped", "Achados que passaram do prazo sem entrega."),
                    ("export_findings_refused_total", "refused", "Achados que o destino recusou.")):
                saida.append(Metrica(nome, "counter", texto, int(s[campo] or 0), rotulo))
            saida.append(Metrica("export_queue", "gauge", "Capturas a espera de envio ao destino.",
                                 int(s["waiting"]), rotulo))
    medir("saidas", saidas)

    siem = getattr(controller, "siem", None)
    if siem is not None and getattr(siem, "enabled", False):
        saida.append(Metrica("siem_events_sent_total", "counter",
                             "Eventos CEF entregues ao SIEM desde o inicio.",
                             int(getattr(siem, "enviados_total", 0))))
        saida.append(Metrica("siem_send_errors_total", "counter",
                             "Falhas de envio ao SIEM desde o inicio.",
                             int(getattr(siem, "erros_total", 0))))
        saida.append(Metrica("siem_events_dropped_total", "counter",
                             "Eventos descartados com a fila do SIEM cheia desde o inicio.",
                             int(getattr(siem, "descartados_total", 0))))
    return saida
