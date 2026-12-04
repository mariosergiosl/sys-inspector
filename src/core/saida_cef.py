# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/core/saida_cef.py
# DESCRIPTION: Saida dos achados por syslog no formato CEF (ArcSight Common
#              Event Format), lido sem conector proprio por QRadar, ArcSight,
#              Wazuh, Graylog, Splunk e Elastic/Logstash. Cada achado novo de
#              uma captura vira um evento; o mesmo achado no mesmo host nao se
#              repete dentro da janela. Transporte por UDP, TCP ou TLS, com o
#              enquadramento por contagem de octetos (RFC 6587) nos dois
#              ultimos e o cabecalho do RFC 5424. Falha de envio e registrada e
#              nunca segura a ingestao.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import socket
import ssl
import time

from src.core.findings import SEVERITY_ORDER
from src.core.tls import tls_minimo_12

LOG = logging.getLogger("SaidaCEF")

FORNECEDOR = "Sys-Inspector"
PRODUTO = "Sys-Inspector"
# Severidade do achado para a escala de 0 a 10 do CEF.
SEVERIDADE_CEF = {"Info": 1, "Low": 3, "Medium": 5, "High": 8, "Critical": 10}
# Severidade do achado para a do syslog (RFC 5424, 0 = emergencia).
SEVERIDADE_SYSLOG = {"Info": 6, "Low": 5, "Medium": 4, "High": 3, "Critical": 2}
FACILIDADES = {"user": 1, "daemon": 3, "auth": 4, "authpriv": 10, "local0": 16,
               "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21,
               "local6": 22, "local7": 23}
PROTOCOLOS = ("udp", "tcp", "tls")
JANELA_REPETICAO = 3600
TEMPO_LIMITE = 3.0
# Datagrama UDP acima disto se fragmenta ou se perde: o texto longo e cortado.
MAXIMO_UDP = 8192
MAXIMO_MSG = 1023


def _cabecalho(texto):
    """Campo do cabecalho CEF: barra invertida e barra vertical escapadas."""
    return str(texto if texto is not None else "").replace("\\", "\\\\").replace("|", "\\|") \
        .replace("\r", " ").replace("\n", " ")


def _extensao(texto):
    """Valor da extensao CEF: barra invertida, igual e quebras escapados."""
    return (str(texto if texto is not None else "").replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r"))


def linha_cef(achado, host, agent_uuid, capture_id, versao, instante, url=""):
    """Um achado como linha CEF (sem o cabecalho do syslog)."""
    sev = achado.get("severity") or "Info"
    assinatura = "%s.%s" % (achado.get("source") or "sys-inspector",
                            achado.get("category") or "general")
    campos = [("rt", int(float(instante) * 1000)), ("dvchost", host),
              ("deviceExternalId", agent_uuid), ("externalId", achado.get("fingerprint")),
              ("cat", achado.get("category")), ("msg", (achado.get("description") or "")
                                                [:MAXIMO_MSG]),
              ("cs1Label", "technique"), ("cs1", achado.get("technique")),
              ("cs2Label", "target"), ("cs2", achado.get("target")),
              ("cs3Label", "captureId"), ("cs3", capture_id),
              ("cs4Label", "confidence"), ("cs4", achado.get("confidence"))]
    if url:
        campos.append(("request", url))
    extensao = " ".join("%s=%s" % (k, _extensao(v)) for k, v in campos
                        if v is not None and v != "")
    return "CEF:0|%s|%s|%s|%s|%s|%d|%s" % (
        _cabecalho(FORNECEDOR), _cabecalho(PRODUTO), _cabecalho(versao),
        _cabecalho(assinatura), _cabecalho(achado.get("title") or assinatura),
        SEVERIDADE_CEF.get(sev, 1), extensao)


def mensagem_syslog(linha, severidade, facilidade, host_servidor, instante):
    """Cabecalho do RFC 5424 em volta da linha CEF."""
    pri = FACILIDADES.get(facilidade, FACILIDADES["local4"]) * 8 + \
        SEVERIDADE_SYSLOG.get(severidade, 6)
    carimbo = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(float(instante)))
    carimbo += ".%03dZ" % int((float(instante) % 1) * 1000)
    return "<%d>1 %s %s sys-inspector - - - %s" % (pri, carimbo, host_servidor or "-", linha)


class SaidaCEF(object):
    """Envio dos achados ao SIEM. Desligada quando a secao 'siem' nao existe."""

    def __init__(self, config=None, versao=""):
        cfg = (config or {}).get("siem", {}) or {}
        self.enabled = bool(cfg.get("enabled", False))
        self.host = str(cfg.get("host") or "")
        self.port = int(cfg.get("port", 514))
        self.protocolo = str(cfg.get("protocol", "udp")).lower()
        self.min_severity = cfg.get("min_severity", "Medium")
        self.janela = int(cfg.get("repeat_window", JANELA_REPETICAO))
        self.facilidade = str(cfg.get("facility", "local4"))
        self.ca_file = cfg.get("ca_file") or None
        self.verify_tls = bool(cfg.get("verify_tls", True))
        self.versao = versao
        self.host_servidor = socket.gethostname()
        self._enviados = {}
        # Contadores da tela Saude e do /metrics.
        self.enviados_total = 0
        self.erros_total = 0
        if self.enabled:
            if not self.host:
                raise ValueError("siem.host e obrigatorio com siem.enabled")
            if self.protocolo not in PROTOCOLOS:
                raise ValueError("siem.protocol deve ser um de: %s" % ", ".join(PROTOCOLOS))
            if self.min_severity not in SEVERITY_ORDER:
                raise ValueError("siem.min_severity desconhecida: %s" % self.min_severity)
            if self.facilidade not in FACILIDADES:
                raise ValueError("siem.facility desconhecida: %s" % self.facilidade)

    def selecionar(self, agent_uuid, achados, agora):
        """Achados graves o bastante e ainda nao enviados na janela."""
        corte = SEVERITY_ORDER.get(self.min_severity, 0)
        escolhidos = []
        for f in achados:
            if SEVERITY_ORDER.get(f.get("severity"), 0) < corte:
                continue
            chave = (agent_uuid, f.get("fingerprint"))
            ultimo = self._enviados.get(chave)
            if ultimo is not None and agora - ultimo < self.janela:
                continue
            escolhidos.append(f)
        return escolhidos

    def _contexto(self):
        ctx = ssl.create_default_context(cafile=self.ca_file)
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        tls_minimo_12(ctx)
        return ctx

    def _enviar(self, mensagens):
        dados = [m.encode("utf-8") for m in mensagens]
        if self.protocolo == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(TEMPO_LIMITE)
                for d in dados:
                    s.sendto(d[:MAXIMO_UDP], (self.host, self.port))
            return
        bruto = socket.create_connection((self.host, self.port), timeout=TEMPO_LIMITE)
        try:
            conexao = (self._contexto().wrap_socket(bruto, server_hostname=self.host)
                       if self.protocolo == "tls" else bruto)
            # RFC 6587, contagem de octetos: "TAMANHO ESPACO MENSAGEM".
            conexao.sendall(b"".join(b"%d %s" % (len(d), d) for d in dados))
            # Fechamento ordenado: sem o close_notify do TLS (ou o FIN do TCP
            # antes do close), o receptor pode descartar o que ja chegou.
            if conexao is not bruto:
                try:
                    conexao = conexao.unwrap()
                except (OSError, ssl.SSLError):
                    pass
            try:
                conexao.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        finally:
            bruto.close()

    def enviar(self, host, agent_uuid, capture_id, achados, url="", agora=None):
        """
        Envia os achados novos da captura. Devolve {"sent": n} ou
        {"sent": 0, "error": texto}; nunca levanta.
        """
        if not self.enabled:
            return {"sent": 0, "skipped": "disabled"}
        agora = time.time() if agora is None else agora
        escolhidos = self.selecionar(agent_uuid, achados, agora)
        if not escolhidos:
            return {"sent": 0}
        mensagens = [mensagem_syslog(linha_cef(f, host, agent_uuid, capture_id, self.versao,
                                               agora, url),
                                     f.get("severity"), self.facilidade, self.host_servidor,
                                     agora) for f in escolhidos]
        try:
            self._enviar(mensagens)
        except (OSError, ssl.SSLError, ValueError) as exc:
            LOG.error("[SIEM] envio a %s:%s (%s) falhou: %s", self.host, self.port,
                      self.protocolo, exc)
            self.erros_total += 1
            return {"sent": 0, "error": str(exc)}
        self.enviados_total += len(mensagens)
        for f in escolhidos:
            self._enviados[(agent_uuid, f.get("fingerprint"))] = agora
        return {"sent": len(mensagens)}
