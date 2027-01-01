# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/saida_cef.py
# DESCRIPTION: Output of findings over syslog in CEF format (ArcSight Common
#              Event Format), read without a dedicated connector by QRadar, ArcSight,
#              Wazuh, Graylog, Splunk and Elastic/Logstash. Each new finding of
#              a capture becomes an event; the same finding on the same host is not
#              repeated within the window. Transport over UDP, TCP or TLS, with
#              octet-counting framing (RFC 6587) on the last
#              two and the RFC 5424 header. A send failure is logged and
#              never holds ingestion.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import queue
import socket
import ssl
import threading
import time

from src.core.findings import SEVERITY_ORDER
from src.core.tls import tls_minimo_12

LOG = logging.getLogger("SaidaCEF")

FORNECEDOR = "Sys-Inspector"
PRODUTO = "Sys-Inspector"
# Finding severity to the CEF 0 to 10 scale.
SEVERIDADE_CEF = {"Info": 1, "Low": 3, "Medium": 5, "High": 8, "Critical": 10}
# Finding severity to the syslog one (RFC 5424, 0 = emergency).
SEVERIDADE_SYSLOG = {"Info": 6, "Low": 5, "Medium": 4, "High": 3, "Critical": 2}
FACILIDADES = {"user": 1, "daemon": 3, "auth": 4, "authpriv": 10, "local0": 16,
               "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21,
               "local6": 22, "local7": 23}
PROTOCOLOS = ("udp", "tcp", "tls")
JANELA_REPETICAO = 3600
TEMPO_LIMITE = 3.0
# A UDP datagram above this fragments or gets lost: long text is cut.
MAXIMO_UDP = 8192
MAXIMO_MSG = 1023
# Background send queue: ingestion never waits for the receiver.
FILA_MAXIMA = 1000
# Pause after a failure, doubling on each following failure, up to the ceiling.
PAUSA_INICIAL = 5.0
PAUSA_MAXIMA = 300.0
# Ceiling of the memory of already sent findings (so as not to repeat within the window).
MAXIMO_LEMBRADOS = 50000


def cortar_utf8(dado, maximo):
    """Cuts UTF-8 bytes at the maximum without splitting a multibyte character."""
    if len(dado) <= maximo:
        return dado
    return dado[:maximo].decode("utf-8", "ignore").encode("utf-8")


def caber_no_udp(dado):
    """
    [F-691] The message as it goes in one datagram. When it does not fit, the last field says
    how many bytes were left out: the receiver could not tell a short text from a cut one.
    """
    if len(dado) <= MAXIMO_UDP:
        return dado
    marca = b" siCutBytes=%d"
    corpo = cortar_utf8(dado, MAXIMO_UDP - len(marca) - 12).rstrip(b"\\")
    return corpo + marca % (len(dado) - len(corpo))


def _cabecalho(texto):
    """CEF header field: backslash and vertical bar escaped."""
    return str(texto if texto is not None else "").replace("\\", "\\\\").replace("|", "\\|") \
        .replace("\r", " ").replace("\n", " ")


def _extensao(texto):
    """CEF extension value: backslash, equals and line breaks escaped."""
    return (str(texto if texto is not None else "").replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r"))


def linha_cef(achado, host, agent_uuid, capture_id, versao, instante, url=""):
    """A finding as a CEF line (without the syslog header)."""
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
    """RFC 5424 header around the CEF line."""
    pri = FACILIDADES.get(facilidade, FACILIDADES["local4"]) * 8 + \
        SEVERIDADE_SYSLOG.get(severidade, 6)
    carimbo = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(float(instante)))
    carimbo += ".%03dZ" % int((float(instante) % 1) * 1000)
    return "<%d>1 %s %s sys-inspector - - - %s" % (pri, carimbo, host_servidor or "-", linha)


class SaidaCEF(object):
    """Sending findings to the SIEM. Off when the 'siem' section does not exist."""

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
        # Counters of the Health screen and of /metrics.
        self.enviados_total = 0
        self.erros_total = 0
        self.descartados_total = 0
        # [F-729] State of the output for the Export screen.
        self.ultimo_ok = 0.0
        self.ultimo_erro = ""
        self._pausa = 0.0
        self._pausado_ate = 0.0
        self._fila = queue.Queue(FILA_MAXIMA)
        self._trabalhador = None
        self._trava = threading.Lock()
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
        """Findings severe enough and not yet sent within the window."""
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
            familia, _t, _p, _n, destino = socket.getaddrinfo(
                self.host, self.port, 0, socket.SOCK_DGRAM)[0]
            with socket.socket(familia, socket.SOCK_DGRAM) as s:
                s.settimeout(TEMPO_LIMITE)
                for d in dados:
                    s.sendto(caber_no_udp(d), destino)
            return
        bruto = socket.create_connection((self.host, self.port), timeout=TEMPO_LIMITE)
        try:
            conexao = (self._contexto().wrap_socket(bruto, server_hostname=self.host)
                       if self.protocolo == "tls" else bruto)
            # RFC 6587, contagem de octetos: "TAMANHO ESPACO MENSAGEM".
            conexao.sendall(b"".join(b"%d %s" % (len(d), d) for d in dados))
            # Orderly close: without the TLS close_notify (or the TCP FIN
            # before close), the receiver may discard what already arrived.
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
        Sends the new findings of the capture. Returns {"sent": n} or
        {"sent": 0, "error": text}; never raises.
        """
        if not self.enabled:
            return {"sent": 0, "skipped": "disabled"}
        agora = time.time() if agora is None else agora
        if agora < self._pausado_ate:
            # The receiver failed recently: does not try again until the pause ends.
            self.descartados_total += 1
            return {"sent": 0, "skipped": "backoff"}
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
            self.ultimo_erro = str(exc)[:300]
            self._pausa = min(PAUSA_MAXIMA, self._pausa * 2 if self._pausa else PAUSA_INICIAL)
            self._pausado_ate = agora + self._pausa
            return {"sent": 0, "error": str(exc)}
        self._pausa, self._pausado_ate = 0.0, 0.0
        self.enviados_total += len(mensagens)
        self.ultimo_ok, self.ultimo_erro = agora, ""
        for f in escolhidos:
            self._enviados[(agent_uuid, f.get("fingerprint"))] = agora
        self._podar(agora)
        return {"sent": len(mensagens)}

    def proxima_tentativa(self):
        """Epoch the output waits for after a failure, or 0."""
        return self._pausado_ate

    def a_espera(self):
        """Captures still in the queue."""
        return self._fila.qsize()

    def _podar(self, agora):
        """Forgets what left the window and respects the memory ceiling."""
        if len(self._enviados) <= MAXIMO_LEMBRADOS:
            return
        for chave in [k for k, v in self._enviados.items() if agora - v >= self.janela]:
            del self._enviados[chave]
        if len(self._enviados) > MAXIMO_LEMBRADOS:
            for chave, _v in sorted(self._enviados.items(), key=lambda kv: kv[1])[
                    :len(self._enviados) - MAXIMO_LEMBRADOS]:
                del self._enviados[chave]

    def enfileirar(self, host, agent_uuid, capture_id, achados, url=""):
        """
        Background sending: ingestion only enqueues. A full queue discards and
        counts (siem_events_dropped_total). Returns True if it got into the queue.
        """
        if not self.enabled:
            return False
        with self._trava:
            if self._trabalhador is None or not self._trabalhador.is_alive():
                self._trabalhador = threading.Thread(target=self._esvaziar,
                                                     name="saida-cef", daemon=True)
                self._trabalhador.start()
        try:
            self._fila.put_nowait((host, agent_uuid, capture_id, list(achados), url))
            return True
        except queue.Full:
            self.descartados_total += 1
            return False

    def _esvaziar(self):
        while True:
            host, agent_uuid, capture_id, achados, url = self._fila.get()
            try:
                r = self.enviar(host, agent_uuid, capture_id, achados, url=url)
                if r.get("sent"):
                    LOG.info("[SIEM] %d evento(s) da captura %s", r["sent"], capture_id)
            except Exception as exc:
                LOG.error("[SIEM] envio em segundo plano falhou: %s", exc)
            finally:
                self._fila.task_done()
