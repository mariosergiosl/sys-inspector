# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/notify.py
# DESCRIPTION: Avisa quem precisa saber, quando ainda da tempo de agir.
#
# WHY:         Ninguem fica olhando painel. Uma deteccao que so existe numa tela
#              que ninguem abriu equivale, na pratica, a deteccao que nao houve.
#              Este modulo fecha essa distancia: o achado grave sai da ferramenta
#              e chega a pessoa.
#
# THREE RULES: O que separa um alerta util de um ruido que sera silenciado:
#
#              1. AGRUPAMENTO. Um unico incidente produz dezenas de achados. Sem
#                 agrupar, o celular recebe 40 mensagens sobre a mesma coisa e a
#                 proxima vez que algo importar ja ninguem estara lendo.
#              2. REPETICAO CONTROLADA. O mesmo achado reaparece em toda captura
#                 enquanto durar. Avisar de novo a cada ciclo transforma um
#                 alerta legitimo em spam do proprio sistema.
#              3. NADA SENSIVEL NA MENSAGEM. O destino e um servico de terceiro,
#                 fora do controle de quem investiga. A mensagem diz que algo
#                 aconteceu e onde olhar; a linha de comando, o caminho e a
#                 evidencia ficam na ferramenta.
#
# NOTES:       Somente biblioteca padrao, como o resto do transporte: uma
#              dependencia nova aqui seria carregada para dentro do servidor por
#              causa de uma funcionalidade acessoria. Compativel com Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import ssl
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
    Recusa redirecionamento: o aviso vai para o endereco configurado e so para
    ele. Seguir um 302 levava o corpo (host e achados) para onde o destino
    mandasse, inclusive enderecos internos (SEC-006).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code,
                                     "redirect refused", headers, fp)


def webhook_aceito(url):
    """So http ou https com host; file:, ftp: e afins sao recusados."""
    try:
        partes = urllib.parse.urlparse(url or "")
    except ValueError:
        return False
    return partes.scheme in ("http", "https") and bool(partes.netloc)


def sem_segredo(texto, segredo):
    """Tira o segredo de uma mensagem antes de ela ir para o log."""
    texto = str(texto)
    return texto.replace(segredo, "***") if segredo else texto


# Silencio para o mesmo achado, em segundos. Uma hora e o intervalo em que
# reavisar deixa de ser informacao e vira insistencia: quem recebeu ja sabe.
JANELA_REPETICAO = 3600

# Teto por rodada. Um host recem-comprometido pode gerar dezenas de achados
# graves de uma vez, e mandar todos garante que nenhum seja lido.
MAXIMO_POR_RODADA = 3

TIMEOUT = 10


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
    """Titulo do achado em ingles quando o dicionario da interface tem a traducao."""
    titulo = str(titulo or "")
    try:
        from src.core.i18n import INGLES
    except ImportError:
        return titulo
    return INGLES.get(titulo, titulo)


class Notifier(object):
    """
    Decide o que merece aviso e entrega ao destino configurado.

    A decisao (o que avisar) fica separada da entrega (por onde), para que
    acrescentar um destino novo nao exija repensar as regras.
    """

    def __init__(self, config=None):
        cfg = (config or {}).get("notify", {}) or {}
        self.enabled = bool(cfg.get("enabled", False))
        self.min_severity = cfg.get("min_severity", SEV_HIGH)
        self.janela = int(cfg.get("repeat_window", JANELA_REPETICAO))
        self.maximo = int(cfg.get("max_per_round", MAXIMO_POR_RODADA))
        self.quiet = bool(cfg.get("quiet", False))

        self.telegram_token = cfg.get("telegram_token", "")
        self.telegram_chat = cfg.get("telegram_chat", "")
        # Token e chat num arquivo proprio (0600), que vence o do config.yaml,
        # no mesmo molde de daemon.auth_token_file.
        self.telegram_token = _ler_segredo(cfg.get("telegram_token_file"), self.telegram_token)
        self.telegram_chat = _ler_segredo(cfg.get("telegram_chat_file"), self.telegram_chat)
        self.webhook_url = cfg.get("webhook_url", "")
        self.verify_tls = bool(cfg.get("verify_tls", True))

        # Ultimo aviso por impressao digital, para nao repetir.
        self._avisados = {}

    # --------------------------------------------------------------------------
    # DECISAO
    # --------------------------------------------------------------------------
    def _grave_o_bastante(self, finding):
        atual = SEVERITY_ORDER.get(finding.get("severity"), 0)
        minimo = SEVERITY_ORDER.get(self.min_severity, 3)
        return atual >= minimo

    def _ja_avisado(self, chave, agora):
        anterior = self._avisados.get(chave)
        return anterior is not None and (agora - anterior) < self.janela

    def select(self, findings, agora=None):
        """
        Escolhe o que sera avisado, aplicando as tres regras.

        Devolve tambem quantos ficaram de fora, porque a mensagem precisa dizer
        isso: "3 achados criticos" quando havia 40 induziria a conclusao errada
        sobre o tamanho do incidente.
        """
        agora = agora or time.time()
        candidatos = [f for f in (findings or []) if self._grave_o_bastante(f)]

        novos = []
        for f in candidatos:
            chave = f.get("fingerprint") or f.get("title")
            if self._ja_avisado(chave, agora):
                continue
            novos.append(f)

        # Mais graves primeiro: se algo vai ficar de fora do aviso, que seja o
        # menos urgente.
        novos.sort(key=lambda f: -SEVERITY_ORDER.get(f.get("severity"), 0))
        return {"send": novos[:self.maximo],
                "suppressed": max(0, len(novos) - self.maximo),
                "total_matching": len(candidatos)}

    def _registrar(self, enviados, agora):
        for f in enviados:
            self._avisados[f.get("fingerprint") or f.get("title")] = agora

    # --------------------------------------------------------------------------
    # MENSAGEM
    # --------------------------------------------------------------------------
    def compose(self, host, selecao, url="", origem=""):
        """
        Monta o texto do aviso.

        Deliberadamente pobre em detalhe: o destino e um servico de terceiro. A
        mensagem responde onde e quao grave, e aponta para a ferramenta. Levar
        linha de comando ou caminho para fora seria vazar a propria investigacao
        por um canal que nao controlamos.
        """
        enviar = selecao["send"]
        if not enviar:
            return ""

        # Mensagem toda em ingles, como a severidade e os titulos dos achados.
        linhas = ["Sys-Inspector ALERT", "", "Host: %s" % host,
                  "Serious findings: %d" % selecao["total_matching"], ""]
        if origem:
            # [F-241] Captura de escalada: diz a regra, nunca o comando nem o
            # caminho (o destino e um servico de terceiro).
            linhas.insert(3, "Source: %s" % origem[:160])
        # Titulos iguais com a mesma severidade viram uma linha "3x titulo".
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
        # TLS 1.2 no minimo nos dois casos (AUD-172), como servidor e agente.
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
            # api.telegram.org tem certificado publico: a verificacao fica
            # sempre ligada, mesmo com verify_tls desligado para o webhook de
            # laboratorio. O token viaja na URL.
            # [AUD-193] TLS 1.2 no minimo tambem no Telegram.
            from src.core.tls import tls_minimo_12
            with urllib.request.urlopen(req, timeout=TIMEOUT,
                                        context=tls_minimo_12(ssl.create_default_context())) as r:
                return r.status == 200
        except Exception as exc:
            # Falhar em avisar nunca pode derrubar a coleta: o dado ja esta
            # guardado, e o aviso e acessorio ao registro. O token sai da
            # mensagem, que pode trazer a URL.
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
    def notify(self, host, findings, url="", agora=None, origem=""):
        """
        Avalia os achados e avisa, se houver o que avisar.

        Retorna o que foi decidido e entregue, para o servidor registrar em log:
        um alerta que ninguem sabe se saiu nao ajuda a investigar depois.
        """
        if not self.enabled:
            return {"sent": 0, "reason": "disabled"}

        agora = agora or time.time()
        selecao = self.select(findings, agora)
        if not selecao["send"]:
            return {"sent": 0, "reason": "nothing new above threshold"}

        texto = self.compose(host, selecao, url, origem=origem)
        entregue = False
        entregue = self._telegram(texto) or entregue
        entregue = self._webhook(texto, host, selecao) or entregue

        if entregue:
            self._registrar(selecao["send"], agora)
            LOG.info("[NOTIFY] %d finding(s) reported for %s",
                     len(selecao["send"]), host)
        return {"sent": len(selecao["send"]) if entregue else 0,
                "suppressed": selecao["suppressed"],
                "delivered": entregue}
