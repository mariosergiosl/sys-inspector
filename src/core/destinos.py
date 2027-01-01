# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/destinos.py
# DESCRIPTION: [C-098, C-101, C-207] Where the findings go: signed webhook, Splunk HEC,
#              Elasticsearch, OpenTelemetry (OTLP), e-mail, syslog (LEEF or CEF) and GELF.
#              Each class turns the events of the queue into the format of its destination
#              and says what happened; when to try again belongs to fila_de_saida.py.
#
# RULES:       - HTTPS always; plain http only to this same machine (a local collector).
#              - The certificate is always checked; an own CA goes in ca_file.
#              - Secrets come from a file, read on each send, so changing one needs no restart.
#              - The webhook and the e-mail may leave the organization: they carry no path,
#                command line or description, only what happened and where to look.
#              - The id of a finding is the same in every attempt, so the receiver can
#                discard a repeated one: delivery is "at least once".
#              - An error answer keeps at most 160 characters of the reason the destination
#                wrote, in one line and without this destination's secret.
#
# FORMATS:     Splunk: help.splunk.com, "Format events for HTTP Event Collector" 9.4.
#              Elasticsearch: elastic.co, "Bulk API" 8.17. OTLP: opentelemetry.io, OTLP 1.x.
#              LEEF 2.0: ibm.com/docs/en/dsm. GELF 1.1: go2docs.graylog.org.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import email.message
import email.utils
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from src.core import ocsf
from src.core.entrada_do_agente import inteiro_do_texto
from src.core.findings import SEVERITY_ORDER
from src.core.notify import _SemRedirecionamento, _ler_segredo, _titulo_em_ingles, webhook_aceito
from src.core.saida_cef import (FACILIDADES, PRODUTO, PROTOCOLOS, SEVERIDADE_CEF, SEVERIDADE_SYSLOG, SaidaCEF,
                                linha_cef, mensagem_syslog)
from src.core.tls import tls_minimo_12

TEMPO_LIMITE = 10
MAXIMO_RESPOSTA = 8 * 1024 * 1024
MAXIMO_TEXTO = 2000
# [F-507] Reason of an error answer kept for the screen and the log.
MAXIMO_MOTIVO = 160
# A refusal of the CONTENT: the same body will be refused again. Everything else (network,
# 401, 403, 404, 429, 5xx) may be solved by the operator or by time, and is tried again.
RECUSA_DEFINITIVA = (400, 413, 415, 422)
# OTLP severity numbers (9 to 12 INFO, 13 to 16 WARN, 17 to 20 ERROR, 21 to 24 FATAL).
SEVERIDADE_OTLP = {"Info": 9, "Low": 10, "Medium": 13, "High": 17, "Critical": 21}


class Adiado(Exception):
    """Not delivered now; try again. espera: seconds the destination asked for, or None."""

    def __init__(self, motivo, espera=None):
        Exception.__init__(self, motivo)
        self.espera = espera


class Recusado(Exception):
    """The destination refuses this content; repeating it changes nothing."""


def _uma_linha(texto, maximo=MAXIMO_TEXTO):
    """Host text in a single line, without control characters; "..." at the end when it was cut."""
    texto = "" if texto is None else str(texto)
    texto = "".join(c if c.isprintable() else " " for c in texto)
    return texto if len(texto) <= maximo else texto[:max(maximo - 3, 0)] + "..."


def desta_maquina(host):
    """True for localhost and the loopback addresses."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def id_do_achado(evento, achado):
    return "%s-%s" % (evento["capture_id"], achado.get("fingerprint"))


class Destino(object):
    """Common part: identity, severity floor and secret."""

    # Whether one call accepts several events; a destination that does not gets one by one.
    lote = 1
    segredo_obrigatorio = False

    def __init__(self, cfg, versao=""):
        self.nome = str(cfg.get("name") or "").strip()
        if not self.nome or not all(c.isalnum() or c in "-_." for c in self.nome) or len(self.nome) > 64:
            raise ValueError("name: use de 1 a 64 letras, numeros, ponto, hifen ou sublinhado")
        self.min_severity = cfg.get("min_severity", "High")
        if self.min_severity not in SEVERITY_ORDER:
            raise ValueError("min_severity desconhecida: %s" % self.min_severity)
        self.versao = versao
        self.arquivo_do_segredo = str(cfg.get("secret_file") or "")
        if self.segredo_obrigatorio and not self.arquivo_do_segredo:
            raise ValueError("secret_file e obrigatorio neste tipo")
        self.ca_file = cfg.get("ca_file") or None

    def quer(self, severidade):
        return SEVERITY_ORDER.get(severidade, 0) >= SEVERITY_ORDER[self.min_severity]

    def segredo(self):
        valor = _ler_segredo(self.arquivo_do_segredo, "") if self.arquivo_do_segredo else ""
        if self.segredo_obrigatorio and not valor:
            raise Adiado("arquivo do segredo vazio ou ilegivel: %s" % self.arquivo_do_segredo)
        return valor

    def contexto(self):
        try:
            return tls_minimo_12(ssl.create_default_context(cafile=self.ca_file))
        except (OSError, ssl.SSLError) as exc:
            raise Adiado("ca_file ilegivel: %s" % exc)

    def endereco(self):
        """Address for the screen, without credentials nor query."""
        return ""

    def enviar(self, eventos):
        """Delivers. Returns how many findings the destination refused; raises Adiado or Recusado."""
        raise NotImplementedError


class DestinoHttp(Destino):
    caminho_padrao = ""
    tipo_de_conteudo = "application/json"

    def __init__(self, cfg, versao=""):
        Destino.__init__(self, cfg, versao)
        self.url = str(cfg.get("url") or "").strip()
        partes = urllib.parse.urlsplit(self.url) if webhook_aceito(self.url) else None
        if partes is None or not partes.hostname:
            raise ValueError("url: informe um endereco https completo")
        if partes.username or partes.password:
            raise ValueError("url: a credencial vai em secret_file, nunca no endereco")
        if partes.scheme != "https" and not desta_maquina(partes.hostname):
            raise ValueError("url: http sem TLS so e aceito para esta propria maquina")
        if self.caminho_padrao and partes.path in ("", "/"):
            self.url = urllib.parse.urlunsplit((partes.scheme, partes.netloc, self.caminho_padrao, partes.query, ""))

    def endereco(self):
        partes = urllib.parse.urlsplit(self.url)
        return "%s://%s%s" % (partes.scheme, partes.netloc, partes.path)

    def cabecalhos(self, corpo):
        return {}

    def postar(self, corpo):
        """Sends the body and returns the answer in bytes."""
        cab = {"Content-Type": self.tipo_de_conteudo, "User-Agent": "Sys-Inspector"}
        cab.update(self.cabecalhos(corpo))
        abridor = urllib.request.build_opener(_SemRedirecionamento(),
                                              urllib.request.HTTPSHandler(context=self.contexto()))
        try:
            pedido = urllib.request.Request(self.url, data=corpo, headers=cab, method="POST")
            with abridor.open(pedido, timeout=TEMPO_LIMITE) as r:
                return r.read(MAXIMO_RESPOSTA)
        except urllib.error.HTTPError as exc:
            try:
                detalhe = exc.read(2000)
            except (OSError, http.client.HTTPException):
                detalhe = b""
            self.interpretar_erro(exc.code, detalhe, exc.headers.get("Retry-After") if exc.headers else None)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            # [AUD-275] An answer that is not HTTP is a failed attempt like any other. The message
            # of the exception may be empty or only a number: the name says what it was.
            motivo = getattr(exc, "reason", None) or exc
            if isinstance(exc, http.client.HTTPException):
                motivo = "resposta HTTP invalida (%s)" % type(exc).__name__
            raise Adiado(_uma_linha(motivo, 200))

    def motivo(self, detalhe):
        """
        [F-507] The reason the destination wrote in the body of an error ("Invalid token"), short
        and in one line. Only the body is read, never the headers; the secret of this destination,
        if the destination echoes it, comes out as "***".
        """
        texto = (detalhe or b"")[:MAXIMO_TEXTO].decode("utf-8", "replace")
        try:
            dado = json.loads(texto)
        except ValueError:
            dado = None
        if isinstance(dado, dict):
            erro = dado.get("error")
            if isinstance(erro, dict):
                erro = erro.get("reason") or erro.get("type")
            dado = dado.get("text") or dado.get("message") or erro
            texto = dado if isinstance(dado, str) else ""
        texto = re.sub(r"<[^>]*>", " ", texto)
        try:
            segredo = self.segredo() if self.arquivo_do_segredo else ""
        except Adiado:
            segredo = ""
        if len(segredo) >= 4:
            texto = texto.replace(segredo, "***")
        texto = " ".join(_uma_linha(texto).split())
        return texto if len(texto) <= MAXIMO_MOTIVO else texto[:MAXIMO_MOTIVO - 3] + "..."

    def interpretar_erro(self, codigo, detalhe, espera):
        motivo = self.motivo(detalhe)
        mensagem = "HTTP %d: %s" % (codigo, motivo) if motivo else "HTTP %d" % codigo
        if codigo in RECUSA_DEFINITIVA:
            raise Recusado(mensagem)
        espera = inteiro_do_texto(espera)
        raise Adiado(mensagem, espera)


class Webhook(DestinoHttp):
    """
    [C-207] One POST per capture, signed: X-SysInspector-Signature is "sha256=" and the
    HMAC-SHA256 of "<X-SysInspector-Timestamp>.<body>". The time is inside the signature, so
    an old request sent again can be refused.
    """
    segredo_obrigatorio = True

    def cabecalhos(self, corpo):
        instante = str(int(time.time()))
        assinatura = hmac.new(self.segredo().encode("utf-8"), instante.encode("ascii") + b"." + corpo,
                              hashlib.sha256).hexdigest()
        return {"X-SysInspector-Timestamp": instante, "X-SysInspector-Signature": "sha256=" + assinatura}

    @staticmethod
    def corpo(evento):
        achados = [{"id": id_do_achado(evento, a), "severity": a.get("severity"),
                    "title": _uma_linha(_titulo_em_ingles(a.get("title")), 200), "technique": a.get("technique"),
                    "category": a.get("category"), "source": a.get("source"), "confidence": a.get("confidence")}
                   for a in evento["achados"]]
        return {"schema": "sys-inspector.findings.v1", "host": evento["host"], "agent_id": evento["agent_uuid"],
                "capture_id": evento["capture_id"], "capture_url": evento["url"], "time": int(evento["ts"]),
                "text": "Sys-Inspector: %d finding(s) on %s" % (len(achados), _uma_linha(evento["host"], 100)),
                "count": len(achados), "findings": achados}

    def enviar(self, eventos):
        for e in eventos:
            self.postar(json.dumps(self.corpo(e)).encode("utf-8"))
        return 0


def _em_ocsf(evento, achado, versao):
    extras = {"sys_inspector_type": "finding.raised", "capture_id": evento["capture_id"],
              "capture_url": evento["url"], "description": achado.get("description"), "target": achado.get("target"),
              "confidence": achado.get("confidence")}
    return ocsf.evento(evento["ts"], achado.get("severity"), achado.get("title"), id_do_achado(evento, achado),
                       evento["agent_uuid"], evento["host"], versao, evento["ts"], extras, achado=True,
                       tecnica=achado.get("technique") or "")


class Splunk(DestinoHttp):
    """[C-101] HTTP Event Collector: OCSF events, one JSON object after the other."""
    lote = 50
    segredo_obrigatorio = True
    caminho_padrao = "/services/collector/event"
    # Codes of a 400 answer that speak of the configuration of the collector, not of the content:
    # wrong index, query string authorization, invalid and disabled token.
    CODIGOS_DE_CONFIGURACAO = (7, 16, 21, 22)

    def __init__(self, cfg, versao=""):
        DestinoHttp.__init__(self, cfg, versao)
        self.fixos = {"source": "sys-inspector", "sourcetype": str(cfg.get("sourcetype") or "sys_inspector:ocsf")}
        if cfg.get("index"):
            self.fixos["index"] = str(cfg["index"])

    def cabecalhos(self, corpo):
        return {"Authorization": "Splunk " + self.segredo()}

    def interpretar_erro(self, codigo, detalhe, espera):
        if codigo == 400:
            try:
                resposta = json.loads(detalhe.decode("utf-8", "replace"))
            except ValueError:
                resposta = {}
            if isinstance(resposta, dict) and resposta.get("code") in self.CODIGOS_DE_CONFIGURACAO:
                raise Adiado("HTTP 400, code %s: %s" % (resposta["code"], _uma_linha(resposta.get("text"), 100)))
        DestinoHttp.interpretar_erro(self, codigo, detalhe, espera)

    def enviar(self, eventos):
        linhas = [json.dumps(dict(self.fixos, time=round(e["ts"], 3), host=e["host"],
                                  event=_em_ocsf(e, a, self.versao))) for e in eventos for a in e["achados"]]
        self.postar("\n".join(linhas).encode("utf-8"))
        return 0


class Elastic(DestinoHttp):
    """[C-101] Bulk API with "create": the id repeats on a new attempt and nothing is written twice."""
    lote = 50
    caminho_padrao = "/_bulk"
    tipo_de_conteudo = "application/x-ndjson"

    def __init__(self, cfg, versao=""):
        DestinoHttp.__init__(self, cfg, versao)
        self.indice = str(cfg.get("index") or "logs-sys_inspector-default")

    def cabecalhos(self, corpo):
        chave = self.segredo()
        return {"Authorization": "ApiKey " + chave} if chave else {}

    def enviar(self, eventos):
        linhas = []
        for e in eventos:
            for a in e["achados"]:
                doc = _em_ocsf(e, a, self.versao)
                doc["@timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(e["ts"])) + ".%03dZ" % (
                    int(e["ts"] * 1000) % 1000)
                linhas += [json.dumps({"create": {"_index": self.indice, "_id": id_do_achado(e, a)}}), json.dumps(doc)]
        try:
            resposta = json.loads(self.postar(("\n".join(linhas) + "\n").encode("utf-8")).decode("utf-8", "replace"))
        except ValueError:
            resposta = None
        if not isinstance(resposta, dict) or not isinstance(resposta.get("items"), list):
            raise Adiado("a resposta nao e a da API _bulk")
        recusados = 0
        for item in resposta["items"]:
            feito = item.get("create") or {}
            codigo = feito.get("status") or 0
            tipo = (feito.get("error") or {}).get("type") if isinstance(feito.get("error"), dict) else ""
            if 200 <= codigo < 300 or codigo == 409 or tipo == "version_conflict_engine_exception":
                continue            # written now, or by an attempt whose answer was lost
            if codigo in RECUSA_DEFINITIVA:
                recusados += 1
                continue
            raise Adiado("item nao gravado: %s %s" % (codigo, _uma_linha(tipo, 80)))
        return recusados


class Otlp(DestinoHttp):
    """[C-101] Findings as OpenTelemetry log records, OTLP over HTTP in JSON."""
    lote = 50
    caminho_padrao = "/v1/logs"

    def __init__(self, cfg, versao=""):
        DestinoHttp.__init__(self, cfg, versao)
        self.cabecalho_do_segredo = str(cfg.get("secret_header") or "Authorization")
        if not all(c.isalnum() or c == "-" for c in self.cabecalho_do_segredo):
            raise ValueError("secret_header invalido")

    def cabecalhos(self, corpo):
        valor = self.segredo()
        return {self.cabecalho_do_segredo: valor} if valor else {}

    @staticmethod
    def _atributos(pares):
        return [{"key": k, "value": {"stringValue": str(v)}} for k, v in pares if v not in (None, "")]

    def enviar(self, eventos):
        recursos = []
        for e in eventos:
            instante = str(int(e["ts"] * 1000)) + "000000"
            registros = [{
                "timeUnixNano": instante, "observedTimeUnixNano": instante,
                "severityNumber": SEVERIDADE_OTLP.get(a.get("severity"), 9), "severityText": a.get("severity") or "",
                "body": {"stringValue": str(a.get("title") or "")},
                "attributes": self._atributos((
                    ("sys_inspector.finding.id", id_do_achado(e, a)), ("sys_inspector.capture.id", e["capture_id"]),
                    ("sys_inspector.capture.url", e["url"]), ("sys_inspector.technique", a.get("technique")),
                    ("sys_inspector.category", a.get("category")), ("sys_inspector.source", a.get("source")),
                    ("sys_inspector.confidence", a.get("confidence")), ("sys_inspector.target", a.get("target")),
                    ("sys_inspector.description", a.get("description"))))} for a in e["achados"]]
            recursos.append({"resource": {"attributes": self._atributos((
                ("service.name", "sys-inspector"), ("host.name", e["host"]), ("host.id", e["agent_uuid"])))},
                "scopeLogs": [{"scope": {"name": "sys-inspector", "version": self.versao}, "logRecords": registros}]})
        resposta = self.postar(json.dumps({"resourceLogs": recursos}).encode("utf-8"))
        try:
            parcial = json.loads(resposta.decode("utf-8", "replace") or "{}").get("partialSuccess") or {}
            return int(parcial.get("rejectedLogRecords") or 0)      # never tried again, by the specification
        except (ValueError, AttributeError, TypeError):
            return 0


class Gelf(DestinoHttp):
    """[C-207] Graylog over HTTP, one message per finding."""
    caminho_padrao = "/gelf"

    def enviar(self, eventos):
        for e in eventos:
            for a in e["achados"]:
                corpo = {"version": "1.1", "host": e["host"] or e["agent_uuid"],
                         "short_message": str(a.get("title") or "finding"), "full_message": a.get("description") or "",
                         "timestamp": round(e["ts"], 3), "level": SEVERIDADE_SYSLOG.get(a.get("severity"), 6),
                         "_finding_id": id_do_achado(e, a), "_capture_id": e["capture_id"], "_capture_url": e["url"],
                         "_agent_id": e["agent_uuid"], "_severity": a.get("severity"),
                         "_technique": a.get("technique"), "_category": a.get("category"), "_target": a.get("target")}
                self.postar(json.dumps(dict((k, v) for k, v in corpo.items() if v not in (None, ""))).encode("utf-8"))
        return 0


class Email(Destino):
    """[C-098] Summary by e-mail, always over TLS. The capture never goes attached."""

    def __init__(self, cfg, versao=""):
        Destino.__init__(self, cfg, versao)
        self.host = str(cfg.get("host") or "")
        self.modo = str(cfg.get("security") or "starttls").lower()
        if self.modo not in ("starttls", "tls"):
            raise ValueError("security deve ser starttls ou tls: e-mail sem TLS nao e aceito")
        self.porta = int(cfg.get("port") or (465 if self.modo == "tls" else 587))
        self.usuario = str(cfg.get("username") or "")
        self.de = str(cfg.get("from") or "")
        para = cfg.get("to") or []
        self.para = [str(p) for p in (para if isinstance(para, (list, tuple)) else [para])]
        if not self.host or "@" not in self.de or not self.para or any("@" not in p for p in self.para):
            raise ValueError("informe host, from e to")
        if self.usuario and not self.arquivo_do_segredo:
            raise ValueError("secret_file e obrigatorio com username")

    def endereco(self):
        return "%s:%d" % (self.host, self.porta)

    def mensagem(self, evento):
        corpo = Webhook.corpo(evento)
        pior = max((a.get("severity") for a in evento["achados"]), key=lambda s: SEVERITY_ORDER.get(s, 0))
        msg = email.message.EmailMessage()
        msg["Subject"] = "[Sys-Inspector] %s: %d finding(s) on %s" % (pior, corpo["count"],
                                                                      _uma_linha(evento["host"], 100))
        msg["From"] = self.de
        msg["To"] = ", ".join(self.para)
        msg["Date"] = email.utils.formatdate(evento["ts"])
        # [AUD-281] Only the address: from may carry a display name.
        dominio = email.utils.parseaddr(self.de)[1].split("@")[-1]
        msg["Message-ID"] = "<sys-inspector.%s.%s@%s>" % (evento["capture_id"], evento["id"], dominio)
        linhas = ["Host: %s" % _uma_linha(evento["host"], 200), "Findings: %d" % corpo["count"], ""]
        linhas += ["- [%s] %s%s" % (a["severity"], a["title"], " (%s)" % a["technique"] if a["technique"] else "")
                   for a in corpo["findings"][:50]]
        if corpo["count"] > 50:
            linhas.append("(+%d more in the capture)" % (corpo["count"] - 50))
        msg.set_content("\n".join(linhas + ["", "Details: %s" % evento["url"], ""]))
        return msg

    def enviar(self, eventos):
        senha = self.segredo()
        if self.usuario and not senha:
            raise Adiado("arquivo do segredo vazio ou ilegivel: %s" % self.arquivo_do_segredo)
        try:
            if self.modo == "tls":
                servidor = smtplib.SMTP_SSL(self.host, self.porta, timeout=TEMPO_LIMITE, context=self.contexto())
            else:
                servidor = smtplib.SMTP(self.host, self.porta, timeout=TEMPO_LIMITE)
            with servidor:
                if self.modo == "starttls":
                    servidor.starttls(context=self.contexto())      # raises when the server has no TLS
                if self.usuario:
                    servidor.login(self.usuario, senha)
                for e in eventos:
                    servidor.send_message(self.mensagem(e), from_addr=self.de, to_addrs=self.para)
        except smtplib.SMTPDataError as exc:
            if 500 <= exc.smtp_code < 600:
                raise Recusado("SMTP %d" % exc.smtp_code)
            raise Adiado("SMTP %d" % exc.smtp_code)
        except (OSError, smtplib.SMTPException) as exc:
            raise Adiado(_uma_linha("%s: %s" % (type(exc).__name__, exc), 200))
        return 0


def linha_leef(evento, achado, versao):
    """
    A finding in LEEF 2.0, with tab between the attributes. The format has no escape: what
    would break the header or an attribute becomes a space.
    """
    def cabecalho(texto):
        return _uma_linha(texto, 255).replace("|", " ")
    codigo = "%s.%s" % (achado.get("source") or "sys-inspector", achado.get("category") or "general")
    pares = (("cat", achado.get("category")), ("devTime", int(evento["ts"] * 1000)),
             ("sev", SEVERIDADE_CEF.get(achado.get("severity"), 1)), ("url", evento["url"]),
             ("hostName", evento["host"]), ("agentId", evento["agent_uuid"]), ("captureId", evento["capture_id"]),
             ("findingId", id_do_achado(evento, achado)), ("severityName", achado.get("severity")),
             ("title", achado.get("title")), ("technique", achado.get("technique")), ("target", achado.get("target")),
             ("msg", achado.get("description")))
    return "LEEF:2.0|%s|%s|%s|%s|x09|%s" % (
        cabecalho(PRODUTO), cabecalho(PRODUTO), cabecalho(versao), cabecalho(codigo),
        "\t".join("%s=%s" % (k, _uma_linha(v)) for k, v in pares if v not in (None, "")))


class Syslog(Destino):
    """[C-098] LEEF (QRadar) or CEF over syslog. UDP has no confirmation: prefer tcp or tls."""
    lote = 50

    def __init__(self, cfg, versao=""):
        Destino.__init__(self, cfg, versao)
        self.formato = str(cfg.get("format") or "leef").lower()
        if self.formato not in ("leef", "cef"):
            raise ValueError("format deve ser leef ou cef")
        if str(cfg.get("protocol", "tcp")).lower() not in PROTOCOLOS or not cfg.get("host"):
            raise ValueError("informe host e protocol (udp, tcp ou tls)")
        self.facilidade = str(cfg.get("facility") or "local4")
        if self.facilidade not in FACILIDADES:
            raise ValueError("facility desconhecida: %s" % self.facilidade)
        self.transporte = SaidaCEF({"siem": {"host": cfg["host"], "port": cfg.get("port", 514),
                                             "protocol": cfg.get("protocol", "tcp"), "ca_file": self.ca_file}}, versao)

    def endereco(self):
        return "%s:%d (%s)" % (self.transporte.host, self.transporte.port, self.transporte.protocolo)

    def enviar(self, eventos):
        mensagens = []
        for e in eventos:
            for a in e["achados"]:
                linha = (linha_leef(e, a, self.versao) if self.formato == "leef" else
                         linha_cef(a, e["host"], e["agent_uuid"], e["capture_id"], self.versao, e["ts"], e["url"]))
                mensagens.append(mensagem_syslog(linha, a.get("severity"), self.facilidade,
                                                 self.transporte.host_servidor, e["ts"]))
        try:
            self.transporte._enviar(mensagens)
        except (OSError, ValueError) as exc:
            raise Adiado(_uma_linha(exc, 200))
        return 0


TIPOS = {"webhook": Webhook, "splunk": Splunk, "elastic": Elastic, "otlp": Otlp, "email": Email, "syslog": Syslog,
         "gelf": Gelf}


def criar(cfg, versao=""):
    """The destination of one entry of exports.destinations. Raises ValueError with the reason."""
    if not isinstance(cfg, dict):
        raise ValueError("cada destino e um bloco com name e type")
    tipo = str(cfg.get("type") or "").lower()
    if tipo not in TIPOS:
        raise ValueError("type deve ser um de: %s" % ", ".join(sorted(TIPOS)))
    try:
        destino = TIPOS[tipo](cfg, versao)
    except (TypeError, AttributeError) as exc:
        raise ValueError("valor de tipo errado: %s" % exc)
    destino.tipo = tipo
    return destino
