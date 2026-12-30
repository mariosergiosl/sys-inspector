# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/notify.py
# DESCRIPTION: Tells whoever needs to know, while there is still time to act.
#
# WHY:         Nobody keeps watching a panel. A detection that only exists on a screen
#              nobody opened is, in practice, a detection that did not happen.
#              This module closes that gap: the severe finding leaves the tool
#              and reaches the person.
#
# THREE RULES: What separates a useful alert from noise that will be muted:
#
#              1. GROUPING. A single incident produces dozens of findings. Without
#                 grouping, the phone gets 40 messages about the same thing and the
#                 next time something matters nobody will be reading.
#              2. CONTROLLED REPETITION. The same finding shows up in every capture
#                 while it lasts. Warning again on every cycle turns a
#                 legitimate alert into spam from the system itself.
#              3. NOTHING SENSITIVE IN THE MESSAGE. The destination is a third-party service,
#                 outside the control of whoever investigates. The message says something
#                 happened and where to look; the command line, the path and the
#                 evidence stay in the tool.
#
# NOTES:       Standard library only, like the rest of the transport: a
#              new dependency here would be carried into the server because
#              of an accessory feature. Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import copy
import os
import ssl
import queue
import threading
import json
import time
import logging
import urllib.error
import urllib.parse
import urllib.request

from src.core.findings import SEVERITY_ORDER, SEV_HIGH

LOG = logging.getLogger("Notify")


class _SemRedirecionamento(urllib.request.HTTPRedirectHandler):
    """
    Refuses redirection: the notice goes to the configured address and only to
    it. Following a 302 took the body (host and findings) wherever the destination
    pointed, including internal addresses (SEC-006).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code,
                                     "redirect refused", headers, fp)


def webhook_aceito(url):
    """Only http or https with a host; file:, ftp: and the like are refused."""
    try:
        partes = urllib.parse.urlparse(url or "")
    except ValueError:
        return False
    return partes.scheme in ("http", "https") and bool(partes.netloc)


def sem_segredo(texto, segredo):
    """Strips the secret from a message before it goes to the log."""
    texto = str(texto)
    return texto.replace(segredo, "***") if segredo else texto


# Silence for the same finding, in seconds. One hour is the interval at which
# warning again stops being information and becomes insistence: the recipient already knows.
JANELA_REPETICAO = 3600

# Ceiling per round. A freshly compromised host can produce dozens of severe
# findings at once, and sending all of them guarantees none is read.
MAXIMO_POR_RODADA = 3

TIMEOUT = 10

# Notices waiting for delivery. Past it, the newest is discarded and counted: the
# captures are already stored, and a destination that stopped answering cannot
# make the server hold notices without limit.
FILA_MAXIMA = 200


def _ler_segredo(caminho, padrao):
    """Return the first line of a secret file, or the default when unset or unreadable."""
    caminho = (caminho or "").strip()
    if not caminho:
        return padrao
    try:
        modo = os.stat(caminho).st_mode
        if os.name == "posix" and modo & 0o077:
            LOG.warning("[NOTIFY] arquivo de segredo %s com permissao %o: deixe so o dono "
                        "ler (chmod 600)", caminho, modo & 0o777)
        with open(caminho, "r", encoding="utf-8") as arq:
            return arq.readline().strip() or padrao
    except OSError as exc:
        LOG.error("[NOTIFY] arquivo de segredo ilegivel (%s): %s", caminho, exc.strerror)
        return padrao
    except UnicodeDecodeError:
        LOG.error("[NOTIFY] arquivo de segredo %s nao e texto UTF-8", caminho)
        return padrao


def _titulo_em_ingles(titulo):
    """Finding title in English when the interface dictionary has the translation."""
    titulo = str(titulo or "")
    try:
        from src.core.i18n import INGLES
    except ImportError:
        return titulo
    return INGLES.get(titulo, titulo)


class Notifier(object):
    """
    Decides what deserves a notice and delivers it to the configured destination.

    The decision (what to notify) stays separate from delivery (through where), so
    adding a new destination does not require rethinking the rules.
    """

    def __init__(self, config=None):
        self._trava = threading.Lock()
        self.configurar(config)

        # Last notice per fingerprint, so as not to repeat.
        self._avisados = {}
        # [F-026] Delivery in a thread of its own, like the SIEM output.
        self.descartados_total = 0
        self._fila = queue.Queue(FILA_MAXIMA)
        self._trabalhador = None

    def configurar(self, config):
        """[F-513] Reads the notify section; the queue and what was already notified stay."""
        cfg = (config or {}).get("notify", {}) or {}
        with self._trava:
            self._configurar(cfg)

    def _configurar(self, cfg):
        self.enabled = bool(cfg.get("enabled", False))
        self.min_severity = cfg.get("min_severity", SEV_HIGH)
        self.janela = int(cfg.get("repeat_window", JANELA_REPETICAO))
        self.maximo = int(cfg.get("max_per_round", MAXIMO_POR_RODADA))
        self.quiet = bool(cfg.get("quiet", False))

        self.telegram_token = cfg.get("telegram_token", "")
        self.telegram_chat = cfg.get("telegram_chat", "")
        # Token and chat in a file of their own (0600), which beats the one in config.yaml,
        # in the same pattern as daemon.auth_token_file.
        self.telegram_token = _ler_segredo(cfg.get("telegram_token_file"), self.telegram_token)
        self.telegram_chat = _ler_segredo(cfg.get("telegram_chat_file"), self.telegram_chat)
        self.webhook_url = cfg.get("webhook_url", "")
        self.verify_tls = bool(cfg.get("verify_tls", True))

    # --------------------------------------------------------------------------
    # DECISAO
    # --------------------------------------------------------------------------
    def _grave_o_bastante(self, finding):
        atual = SEVERITY_ORDER.get(finding.get("severity"), 0)
        minimo = SEVERITY_ORDER.get(self.min_severity, 3)
        return atual >= minimo

    @staticmethod
    def _chave(host, f):
        """[F-676] A finding is of one host: the same one in another host is another alert."""
        return str(host or ""), str(f.get("fingerprint") or f.get("title"))

    def _ja_avisado(self, chave, agora):
        anterior = self._avisados.get(chave)
        return anterior is not None and (agora - anterior) < self.janela

    def select(self, findings, agora=None, host=""):
        """
        Chooses what will be notified, applying the three rules.

        Also returns how many were left out, because the message needs to say
        so: "3 critical findings" when there were 40 would lead to the wrong conclusion
        about the size of the incident.
        """
        agora = agora or time.time()
        candidatos = [f for f in (findings or []) if self._grave_o_bastante(f)]

        novos = []
        for f in candidatos:
            chave = self._chave(host, f)
            if self._ja_avisado(chave, agora):
                continue
            novos.append(f)

        # Most severe first: if something is going to be left out of the notice, let it be the
        # least urgent.
        novos.sort(key=lambda f: -SEVERITY_ORDER.get(f.get("severity"), 0))
        return {"send": novos[:self.maximo],
                "suppressed": max(0, len(novos) - self.maximo),
                "total_matching": len(candidatos)}

    def _registrar(self, enviados, agora, host=""):
        for f in enviados:
            self._avisados[self._chave(host, f)] = agora
        # [F-690] What is past the window no longer decides anything.
        for chave in [c for c, quando in list(self._avisados.items()) if agora - quando >= self.janela]:
            self._avisados.pop(chave, None)

    # --------------------------------------------------------------------------
    # MENSAGEM
    # --------------------------------------------------------------------------
    def compose(self, host, selecao, url="", origem=""):
        """
        Builds the notice text.

        Deliberately poor in detail: the destination is a third-party service. The
        message answers where and how severe, and points to the tool. Taking a
        command line or a path outside would leak the investigation itself
        through a channel we do not control.
        """
        enviar = selecao["send"]
        if not enviar:
            return ""

        # The whole message in English, like the severity and the finding titles.
        linhas = ["Sys-Inspector ALERT", "", "Host: %s" % host,
                  "Serious findings: %d" % selecao["total_matching"], ""]
        if origem:
            # [F-241] Escalation capture: says the rule, never the command nor the
            # path (the destination is a third-party service).
            linhas.insert(3, "Source: %s" % origem[:160])
        # Identical titles with the same severity become one "3x title" line.
        grupos, ordem = {}, []
        for f in enviar:
            chave = (f.get("severity", "?"), _titulo_em_ingles(f.get("title"))[:120])
            if chave not in grupos:
                grupos[chave] = 0
                ordem.append(chave)
            grupos[chave] += 1
        for sev, titulo in ordem:
            n = grupos[(sev, titulo)]
            linhas.append("- [%s] %s%s" % (sev, "%dx " % n if n > 1 else "", titulo))
        if selecao["suppressed"]:
            linhas.append("")
            linhas.append("(+%d more not listed in this message)"
                          % selecao["suppressed"])
        if url:
            linhas.append("")
            linhas.append("Details: %s" % url)
        return "\n".join(linhas)

    # --------------------------------------------------------------------------
    # ENTREGA
    # --------------------------------------------------------------------------
    def _contexto_tls(self):
        # TLS 1.2 at least in both cases (AUD-172), like server and agent.
        from src.core.tls import tls_minimo_12
        contexto = ssl.create_default_context()
        if not self.verify_tls:
            contexto.check_hostname = False
            contexto.verify_mode = ssl.CERT_NONE
        tls_minimo_12(contexto)
        return contexto

    def _telegram(self, texto):
        if not (self.telegram_token and self.telegram_chat):
            return False
        url = "https://api.telegram.org/bot%s/sendMessage" % self.telegram_token
        dados = urllib.parse.urlencode({
            "chat_id": self.telegram_chat,
            "text": texto,
            "disable_notification": "true" if self.quiet else "false",
        }).encode("utf-8")
        try:
            req = urllib.request.Request(url, data=dados, method="POST")
            # api.telegram.org has a public certificate: verification stays
            # always on, even with verify_tls off for the lab
            # webhook. The token travels in the URL.
            # [AUD-193] TLS 1.2 at least on Telegram too.
            from src.core.tls import tls_minimo_12
            with urllib.request.urlopen(req, timeout=TIMEOUT,
                                        context=tls_minimo_12(ssl.create_default_context())) as r:
                return r.status == 200
        except Exception as exc:
            # Failing to notify can never bring the collection down: the data is already
            # stored, and the notice is accessory to the record. The token is stripped from the
            # message, which may carry the URL.
            LOG.error("Telegram delivery failed: %s",
                      sem_segredo(exc, self.telegram_token))
            return False

    def _webhook(self, texto, host, selecao):
        if not self.webhook_url:
            return False
        if not webhook_aceito(self.webhook_url):
            LOG.error("Webhook refused: only http and https URLs are accepted")
            return False
        corpo = json.dumps({"host": host, "text": texto,
                            "count": selecao["total_matching"]}).encode("utf-8")
        try:
            req = urllib.request.Request(self.webhook_url, data=corpo,
                                         method="POST")
            req.add_header("Content-Type", "application/json")
            abridor = urllib.request.build_opener(
                _SemRedirecionamento(),
                urllib.request.HTTPSHandler(context=self._contexto_tls()))
            with abridor.open(req, timeout=TIMEOUT) as r:
                return 200 <= r.status < 300
        except Exception as exc:
            LOG.error("Webhook delivery failed: %s", exc)
            return False

    # --------------------------------------------------------------------------
    def enfileirar(self, host, findings, url="", origem="", agente=""):
        """
        [F-026] Background notice: ingestion only enqueues. Measured on 2026-12-22
        in the lab: a webhook that accepted the connection and never answered held
        every capture behind the one with the finding for the 10 seconds of the
        timeout, 20 with Telegram down too. Returns True if it got into the queue.
        """
        if not self.enabled or not findings:
            return False
        with self._trava:
            if self._trabalhador is None or not self._trabalhador.is_alive():
                self._trabalhador = threading.Thread(target=self._esvaziar,
                                                     name="aviso", daemon=True)
                self._trabalhador.start()
        try:
            self._fila.put_nowait((host, list(findings), url, origem, agente))
            return True
        except queue.Full:
            with self._trava:
                self.descartados_total += 1
            LOG.error("[NOTIFY] alert queue full (%d): alert for %s dropped",
                      FILA_MAXIMA, host)
            return False

    def _esvaziar(self):
        while True:
            host, findings, url, origem, agente = self._fila.get()
            try:
                r = self.notify(host, findings, url=url, origem=origem, agente=agente)
                if r.get("sent"):
                    LOG.info("[NOTIFY] %s", r)
            except Exception as exc:
                LOG.error("[NOTIFY] background alert failed: %s",
                          sem_segredo(exc, self.telegram_token))
            finally:
                self._fila.task_done()

    def notify(self, host, findings, url="", agora=None, origem="", agente=""):
        """
        Evaluates the findings and notifies, if there is anything to notify.

        Returns what was decided and delivered, for the server to log:
        an alert nobody knows was sent does not help the investigation later.
        """
        # One notice uses one set of settings, even if the Settings screen changes them meanwhile.
        # The copy shares the queue and what was already notified.
        with self._trava:
            fixo = copy.copy(self)
        return fixo._notificar(host, findings, url, agora, origem, agente or host)

    def _notificar(self, host, findings, url, agora, origem, agente):
        if not self.enabled:
            return {"sent": 0, "reason": "disabled"}

        agora = agora or time.time()
        selecao = self.select(findings, agora, agente)
        if not selecao["send"]:
            return {"sent": 0, "reason": "nothing new above threshold"}

        texto = self.compose(host, selecao, url, origem=origem)
        entregue = False
        entregue = self._telegram(texto) or entregue
        entregue = self._webhook(texto, host, selecao) or entregue

        if entregue:
            self._registrar(selecao["send"], agora, agente)
            LOG.info("[NOTIFY] %d finding(s) reported for %s",
                     len(selecao["send"]), host)
        return {"sent": len(selecao["send"]) if entregue else 0,
                "suppressed": selecao["suppressed"],
                "delivered": entregue}
