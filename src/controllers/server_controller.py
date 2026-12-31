# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/server_controller.py
# DESCRIPTION: Controller logic for 'Server' mode.
#              Acts as the Central Manager for multiple agents.
#              - GET /: Dashboard of Agents
#              - POST /upload: Ingestion API for Agent Data
#              - GET /agent/<uuid>: View specific Agent Snapshot
#
# OPTIONS:
#
# PARAMETERS:
#   db_handler: Instance of DatabaseHandler
#   config: Configuration dictionary
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import ssl
import json
import time
import base64
import calendar
import hmac
import hashlib
import tempfile
import threading
import logging
import datetime
from collections import OrderedDict
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import urllib.parse as urlparse

# Internal Modules
from src.exporters.html_report import generate_report, ANCORA_EXECUTIVO, MARCA_BARRAS_DA_CAPTURA
from src.exporters.web_assets import JS_COLUNAS_AJUSTAVEIS
from src.exporters import estilo_comum
from src.exporters.estilo_comum import aviso_de_corte, texto_cortado
from src.collectors.process_tree import ProcessTree, ProcessNode
from src.core.entrada_do_agente import (inteiro_tolerante, reconstruir_arvore, real_tolerante,
                                        sanear_host, sanear_resumo_achados)
from src.core.crypto import load_private_key, decrypt_data
from src.core.forma_da_captura import sanear_captura
from src.core.ingest import IngestQueue, TETO_POR_RODADA, drenar
from src.core.custody import (conferir_serie, conferencia_viva_guardada, ROTULO_DA_ASSINATURA, COR_DO_CARIMBO,
                              SIG_INVALIDA, SIG_CHAVE_DIVERGENTE, SIG_VERIFICADA)
from src.core.retention import RetentionPolicy
from src.core.notify import Notifier
from src.core.capabilities import missing_for_scenarios
from src.core.events import EventStore, SerieDeCapturas
from src.core import marca
from src.core import risk
from src.core import sqldb
from src.core import vulndb
from src.core.attack import describe, technique_url, tecnica_valida

# ------------------------------------------------------------------------------
# IDENTIFIER ALLOWLIST (C-140)
# ------------------------------------------------------------------------------
# Every identifier arriving through the URL goes through here before becoming a query.
#
# Recovered from the web_controller removed on 2026-08-19 (commit 16d9d9d), where
# it lived with the path traversal and injection tests. When that
# controller was removed, the tool was left with the panel that did NOT have the guard: the
# server routes took the uuid with `self.path.split('/')[-1]` and used it directly.
#
# It is an allowlist, and not a deny list, on purpose: a legitimate uuid fits
# entirely in letters, digits and hyphen, so anything outside that is refused
# without having to foresee the next way to escape.
# \Z and not $: in Python $ also matches before a final newline, and
# "abc" followed by a newline passed (the newline reached the Location header of
# /cmdcancel).
SAFE_ID_PATTERN = re.compile(r'^[A-Za-z0-9\-]{1,64}\Z')


def id_valido(valor):
    """Whether an identifier coming from the URL can be used as a query key."""
    return bool(valor) and bool(SAFE_ID_PATTERN.match(str(valor)))


# Ceiling of a request body. A batch of encrypted and compressed captures stays
# in the range of a few MB; the ceiling exists so a huge Content-Length does not
# make the server try to read (and allocate) gigabytes per request: MAX_CORPO_BYTES,
# in database.py, because the agent does not send a capture above it.
# [F-503] A request refused before its body was read: how much of the rest is thrown
# away, and for how long, before closing.
MAX_DESCARTE_BYTES = 64 * 1024 * 1024
TEMPO_DE_DESCARTE = 10.0


# [F-484] Text of the reason of a declared loss, in the custody table.
MOTIVO_DA_PERDA = {
    "queue_size": "perdida no agente: fila cheia",
    "low_disk": "perdida no agente: pouco disco livre",
    "capture_size": "perdida no agente: captura maior do que o servidor aceita",
    "count_ceiling": "perdida no agente: teto de capturas da versao 2.0.3 ou anterior"}

# Rows shown in the custody screen table; the series is checked whole.
LINHAS_CUSTODIA = 300


def estado_da_serie(ok, n_registros, sem_custodia, com_problema, perdas=0):
    """
    Color and text of the custody screen summary.

    Green only when there is something to check and everything checked out. Until 2026-11-20 the bar
    was green with zero records and with captures without custody, saying
    "intact" about what had not been measured (D-020).
    """
    if not ok:
        return "#ff4d4d", "com ruptura"
    if n_registros == 0:
        return "#ffd166", "nada a conferir (nenhum registro de custodia)"
    if com_problema:
        return "#ff4d4d", "elos integros, com problema na gravacao"
    if sem_custodia:
        return ("#ffd166", "integra nos registros existentes, com captura(s) "
                "sem registro de custodia")
    if perdas:
        return "#ffd166", "integra, com perda declarada pelo agente"
    return "#6bcB77", "integra"


def tamanho_do_corpo(headers):
    """
    Declared body size, validated.

    Returns the integer (0 without a body), or None when the header is not a number,
    is negative or exceeds MAX_CORPO_BYTES. Until 2026-11-20 the value went straight
    to rfile.read, without a ceiling.
    """
    try:
        tamanho = int(headers.get('Content-Length', 0) or 0)
    except (TypeError, ValueError):
        return None
    if tamanho < 0 or tamanho > MAX_CORPO_BYTES:
        return None
    return tamanho


def inteiro_da_consulta(consulta, nome, padrao, minimo=None, maximo=None):
    """
    Reads an integer parameter from the query string without bringing the route down.

    A missing or non-numeric value becomes the default; out of range, it is clamped.
    Until 2026-11-20 /timeline?min=abc answered error 500.
    """
    try:
        valor = int((consulta.get(nome) or [padrao])[0])
    except (TypeError, ValueError):
        valor = padrao
    if minimo is not None:
        valor = max(minimo, valor)
    if maximo is not None:
        valor = min(maximo, valor)
    return valor


from src.version import __version__
from src.core.correlation import (correlate, agrupar_conclusoes,
                                  agrupar_eventos)
from src.core.commands import CommandQueue, ALLOWED, CMD_PLAN, STUCK_LIMIT
from src.core.tls import ensure_self_signed_cert, tls_minimo_12
from src.core.outbox import PATH_SLOT, PATH_INGEST, PATH_COMMAND_RESULT
from src.core.database import MAX_CORPO_BYTES
from src.core.heartbeat import MAX_CORPO_DO_CHECKIN
from src.core.provisionamento import PATH_PUBKEY, PATH_AGENT_KEY
from src.core.snapshot_diff import diff_snapshots, build_timeline
from src.core.i18n import esc_ou as _esc_ou, esc_rotulo as _rot
from src.exporters.html_report import _esc
# [F-062] Interface language per request (see src/core/i18n.py).
from src.core.textos_do_agente import assunto_do_evento, motivo_do_coletor
from src.core.i18n import (t, definir as definir_idioma, idioma_do_pedido,
                           seletor_de_idioma, traduzir_html,
                           traduzir_texto, traduzir_frase, lang_html)
from src.core import calendario
from src.controllers import painel_acesso
from src.controllers import limites_de_conexao as limites
from src.controllers.depois_de_gravar import DepoisDeGravar
from src.controllers import agentes_mtls
from src.controllers import tela_comparacao
from src.controllers import tela_custodia
from src.controllers import tela_configuracoes, troca_de_chave
from src.core.autenticacao import GERIR_USUARIOS, pode
from src.core.cenario import (estado_da_rodada, captura_da_rodada,
                              render_faixa, legenda_das_cores,
                              ATIVO, MONTANDO, AGUARDANDO)


def pedido_da_propria_origem(headers):
    """
    Whether a request that CHANGES state came from the panel itself.

    The operator actions (/cmd, /cmdcancel, /cmdclear, /priority) are GET
    links, and with Basic authentication the browser sends the credential by itself on
    any request to the server, including one fired by another page
    (an image with src="https://servidor:8443/cmd/chaos/<uuid>"). Without this
    guard, opening a hostile page with the panel logged in queued a chaos
    scenario as root or an agent restart (found on 2026-11-20).

    Accepts: Sec-Fetch-Site same-origin or none (typed address,
    bookmark), or, without that header, Origin or Referer with the same host as the
    request. Without any of the three, it refuses: a script that wants to use the action sends
    an explicit Referer.

    PARAMETER headers: request headers (mapping).
    """
    site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if site:
        return site in ("same-origin", "none")
    host = (headers.get("Host") or "").strip().lower()
    if not host:
        return False
    for nome in ("Origin", "Referer"):
        valor = (headers.get(nome) or "").strip()
        if valor:
            return urlparse.urlparse(valor).netloc.lower() == host
    return False


def destino_do_log(caminho):
    """
    Where to go back after cancelling a request: /log or /log?agent=<uuid>.

    The uuid goes through id_valido. Until 2026-11-20 the rest of the URL after
    "agent=" went straight to the Location header, without validation.
    """
    consulta = urlparse.parse_qs(urlparse.urlparse(caminho).query)
    agente = (consulta.get("agent") or [""])[0]
    return "/log?agent=" + agente if id_valido(agente) else "/log"


def outros_gatilhos(esc):
    """[F-585] The other rules an escalation capture answered; the block came from the agent."""
    outros = esc.get("outros_gatilhos")
    return [g for g in outros if isinstance(g, dict)] if isinstance(outros, list) else []


def limpar_fora_do_pedido(controller):
    """
    [F-685] The cleanup asked for by the count of heartbeats, in a thread of its own and one
    at a time: it takes seconds, and an agent was waiting for it. Returns the thread, or None
    when another one is still running.
    """
    anterior = getattr(controller, "limpeza_em_curso", None)
    if anterior is not None and anterior.is_alive():
        return None
    politica = getattr(controller, "politica", None) or RetentionPolicy(controller.db.db_path, controller.config)

    def _limpar():
        try:
            politica.apply()
        except Exception as exc:
            controller.logger.error("[RETENTION] %s", exc)
    controller.limpeza_em_curso = threading.Thread(target=_limpar, name="limpeza", daemon=True)
    controller.limpeza_em_curso.start()
    return controller.limpeza_em_curso


def origem_da_escalada(dados):
    """[F-241] Short sentence of the origin when the capture came from escalation."""
    esc = (dados or {}).get("escalation") or {}
    if not esc:
        return ""
    regra = estilo_comum.primeiros(
        [g.get("regra") or "?" for g in [esc.get("gatilho") or {}] + outros_gatilhos(esc)], 11)
    return "captura de escalada (regra %s, %s de %s)" % (
        regra, esc.get("cadeia", "?"), esc.get("max_cadeia", "?"))


_PROCESSOS_LIDOS, _TRAVA_PROCESSOS, MAX_PROCESSOS_LIDOS = OrderedDict(), threading.Lock(), 60


def processos_para_comparar(controller, bundle):
    """
    [F-714] What build_timeline reads of a capture: command, PID and score of each process. The
    screen decrypted up to 12 whole captures each time it opened. The name of the kept result is
    the digest of the stored content.
    """
    if not bundle:
        return None
    nome = hashlib.sha256(json.dumps(bundle, sort_keys=True, default=str).encode("utf-8", "replace")).digest()
    with _TRAVA_PROCESSOS:
        if nome in _PROCESSOS_LIDOS:
            _PROCESSOS_LIDOS.move_to_end(nome)
            return _PROCESSOS_LIDOS[nome]
    dados = controller.decrypt(bundle)
    if not dados:
        return None
    lido, vistos = {}, {}
    for pid, p in (dados.get("processes") or {}).items():
        if isinstance(p, dict) and p.get("cmd"):
            # Only the command lines, once each, with the score of the riskiest occurrence.
            ja = vistos.get(p["cmd"])
            if ja is None or risk.rank(p.get("anomaly_score") or 0) > risk.rank(lido[ja]["anomaly_score"]):
                lido.pop(ja, None)
                vistos[p["cmd"]] = pid
                lido[pid] = {"cmd": p["cmd"], "pid": p.get("pid"), "anomaly_score": p.get("anomaly_score") or 0}
    lido = {"processes": lido}
    with _TRAVA_PROCESSOS:
        _PROCESSOS_LIDOS[nome] = lido
        while len(_PROCESSOS_LIDOS) > MAX_PROCESSOS_LIDOS:
            _PROCESSOS_LIDOS.popitem(last=False)
    return lido


def itens_para_alerta(dados):
    """
    Findings of a decrypted capture, in the format the Notifier reads.

    The Notifier picks by severity and fingerprint and writes the title; the
    decrypted capture carries the findings already serialized (Finding.to_dict), with
    those keys. The plaintext summary that comes with the capture only has a count per
    level and does not serve for that.

    PARAMETER dados: decrypted capture (dict) or None.
    Returns the list of findings (dicts), empty when there are none.
    """
    achados = (dados or {}).get("findings") or []
    return [f for f in achados if isinstance(f, dict)]


def _so_texto(html):
    """
    [AUD-129] Text without markup, for where HTML does not fit (select option):
    the date format of the screens is HTML (local and UTC on lines), and escaping it
    showed the literal tags.
    """
    import html as _html
    return " ".join(_html.unescape(re.sub(r"<[^>]+>", " ", html or "")).split())


def _fmt_ts(valor):
    """
    Capture moment, full date and time, local and UTC.

    Delegates to the single tool format (`_fmt_datahora`), so the screens do not
    diverge in the way of showing time, which in a forensic report is sensitive
    information: an omitted time zone can invert the order of events between machines.
    """
    return _fmt_datahora(valor, compacto=False)


def _linha_de_inferencia(detalhe):
    """
    [C-156] Line that says the event was inferred from two captures, with the
    interval in which it happened, instead of passing for a measured instant.
    """
    entre = detalhe.get("entre") if detalhe.get("inferencia") else None
    if not entre or len(entre) != 2:
        return ""
    try:
        antes, depois = _fmt_datahora(float(entre[0])), _fmt_datahora(float(entre[1]))
    except (TypeError, ValueError):
        return ""
    texto = "%s: %s" % (t(detalhe.get("o_que") or ""), t("entre a captura de %s e a de %s") % (
        _so_texto(antes), _so_texto(depois)))
    if detalhe.get("mudancas"):
        texto += " (%s)" % ", ".join(_rot(m) for m in detalhe["mudancas"])
    if isinstance(detalhe.get("nao_conferido"), dict):
        texto += ". " + t("O coletor nao terminou a leitura: %s") % motivo_do_coletor(detalhe["nao_conferido"])
    if detalhe.get("criterio") and "nao_conferido" not in detalhe and detalhe.get("pid") is not None:
        texto += ". " + traduzir_frase(str(detalhe["criterio"])).rstrip(".")
    return ("<div style='color:#ce9178;font-size:10px'>&#8644; %s. %s</div>"
            % (_rot(texto), _esc(t("Inferido pela comparacao das duas capturas, nao medido."))))


def _corte_da_lista(item, chave):
    """[F-787] Notice of a list with more items than the comparison keeps."""
    return aviso_de_corte(len(item[chave]), (item.get("total") or {}).get(chave) or 0)


def render_comparacao_referencia(comparacao, captura_id):
    """[C-049] One line per kind of data, with the count and the lists inside."""
    nomes = {"pacotes": "Pacotes", "portas": "Portas em escuta (programa e porta)",
             "servicos_habilitados": "Servicos habilitados", "contas": "Contas locais",
             "tarefas": "Tarefas agendadas"}
    linhas = []
    for tipo in ("pacotes", "portas", "servicos_habilitados", "contas", "tarefas"):
        item = comparacao.get(tipo) or {}
        situacao = item.get("situacao")
        if situacao == "nao_coletado":
            resumo = t("nao capturado na %s") % t(item.get("falta_na") or "")
            cor = "#949494"
        elif situacao == "igual":
            resumo, cor = t("igual"), "#6bcB77"
        else:
            resumo = t("%d diferenca(s)") % int(item.get("contagem") or 0)
            cor = "#ffd166"
        detalhe = ""
        if situacao == "diferente":
            blocos = []
            for chave, rotulo in (("acrescentados", "so nesta captura"), ("retirados", "so na referencia")):
                if item.get(chave):
                    blocos.append("<div><b>%s</b>: %s%s</div>" % (_esc(t(rotulo)), ", ".join(
                        "<code>%s</code>" % _esc(x) for x in item[chave]), _corte_da_lista(item, chave)))
                elif chave in (item.get("sem_conferir") or ()):
                    blocos.append("<div><b>%s</b>: %s</div>" % (_esc(t(rotulo)), _esc(t(
                        "nao da para dizer: a lista do outro lado foi cortada na captura"))))
            if item.get("alterados"):
                blocos.append("<div><b>%s</b>: %s%s</div>" % (_esc(t("diferente")), ", ".join(
                    "<code>%s</code> (%s &rarr; %s)" % (_esc(a["item"]), _esc(a["referencia"]), _esc(a["captura"]))
                    for a in item["alterados"]), _corte_da_lista(item, "alterados")))
            detalhe = "<details><summary>%s</summary>%s</details>" % (_esc(t("ver a lista")), "".join(blocos))
        linhas.append("<tr><td>%s</td><td style='color:%s'>%s</td><td>%s</td></tr>"
                      % (_esc(t(nomes[tipo])), cor, _rot(resumo), detalhe))
    return ("<h3>%s</h3><table class='tabela'><thead><tr><th>%s</th><th>%s</th><th></th></tr></thead>"
            "<tbody>%s</tbody></table>"
            % (_esc(t("Ultima captura deste host (#%s) contra a referencia") % captura_id),
               _esc(t("Dado")), _esc(t("Resultado")), "".join(linhas)))


def _selo_risco(score):
    """
    Risk of a process as a named LEVEL, with the raw number next to it.

    The panel showed `anomaly_score` alone, and "130" does not say what scored nor
    how much it weighs; worse, the number is a bit field and was being compared as
    magnitude, which inverted the severity (see src/core/risk.py). The label becomes
    the reading, and the number stays visible because it is the collected data: the
    interpretation does not replace the evidence.

    A score with no signal at all returns a dash, and not empty: a blank field does not
    tell "nothing was found" from "it was not evaluated" (D-020).
    """
    nivel = risk.level(score)
    if not nivel:
        return ("<span title='Avaliado: nenhum sinal de risco levantado neste "
                "processo' style='color:#949494;font-size:11px'>nada encontrado"
                "</span>")

    sinais = risk.summary(score)
    desconhecidos = risk.unknown_bits(score)
    if desconhecidos:
        sinais += (" + %d sinal(is) que esta versao ainda nao sabe nomear"
                   % bin(desconhecidos).count("1"))

    return ("<span title='%s (score %s): %s' style='background:%s;color:#000;"
            "border-radius:3px;padding:1px 7px;font-size:10px;font-weight:bold'>"
            "%s</span> <span style='color:#949494;font-size:10px'>%s</span>"
            % (_rot(nivel), _esc(score), _rot(sinais), risk.color(score),
               _rot(nivel), _esc(score)))


# ------------------------------------------------------------------------------
# VISUAL IDENTITY
# ------------------------------------------------------------------------------
# The server screens were born each with its own style block, and so
# the manager panel, the auxiliary screens and the report looked like three products.
# The palette and the header live here, defined ONCE.
#
# Deliberately pure inline CSS: no external font, no additional sheet, no
# framework. The hosts page reloads every 30 seconds and the report goes past
# 10MB; visual identity cannot cost a request nor load time.
#
# The variables below also fix a silent defect: the panel already used
# `var(--acc)` and `var(--red)` without ever declaring `:root`, so the button border
# on hover and the background of the commands counter simply did not paint.
_PALETA = (":root{--bg:#121212;--fg:#e0e0e0;--acc:#0078d4;--red:#ff6b6b;"
           "--grn:#51cf66;--yel:#fcc419;--gry:#949494;--acc-txt:#4da3ff;--drk:#252526;"
           "--border:#333;--cyn:#4ec9b0;}")

_CSS_IDENTIDADE = _PALETA + (
    "body{font-family:'Segoe UI','Roboto',sans-serif;background:var(--bg);"
    "color:var(--fg);font-size:13px;margin:0;padding:0}"
    ".hdr{display:flex;justify-content:space-between;align-items:center;"
    "background:#1a1a1a;border-bottom:2px solid var(--acc);padding:14px 30px}"
    ".title h1{margin:0;font-weight:300;font-size:26px;color:var(--acc-txt);"
    "letter-spacing:-0.5px}"
    ".title h1 span{font-size:0.6em;color:#949494;margin-left:10px}"
    ".subtitle{color:var(--gry);font-size:0.85em;text-transform:uppercase;"
    "letter-spacing:2px;margin-top:4px;font-weight:bold}"
    ".meta{text-align:right;color:#949494;font-size:0.9em}"
    # [F-221] No border. The navigation buttons follow the same language as the
    # table action icons: no box, the highlight comes from the color on hover. The
    # border drew five rectangles competing with the table for attention.
    ".navlink{color:var(--cyn);text-decoration:none;border:1px solid transparent;"
    "border-radius:4px;padding:4px 10px;margin-left:8px;font-size:11px;"
    "white-space:nowrap}"
    ".navlink:hover{background:#222;color:#fff}"
    ".conteudo{padding:24px 30px}"
    # Controls bar with the same design as the report Processes tab: the analyst
    # switches between screens all the time, and a control that changes shape on
    # each screen forces relearning where to click.
    ".controles{display:flex;align-items:center;flex-wrap:wrap;gap:6px;"
    "background:var(--drk);border:1px solid #444;border-radius:4px;"
    "padding:8px 12px;margin-bottom:10px}"
    ".controles .rotulo{color:#a0a0a0;font-size:10px;text-transform:uppercase;"
    "letter-spacing:1px;margin-right:4px}"
    ".sep{color:#444;margin:0 6px}"
    # Help bubble, like the "?" in the process tree.
    ".ajuda{position:relative;display:inline-block}"
    # [UX-011] Opens on click (and Enter/Space), like the report legends
    # since AUD-032; hover alone did not serve the keyboard nor
    # touch, and the balloon vanished when moving the mouse to it.
    ".ajuda>.icone{cursor:pointer;border:1px solid #555;border-radius:50%;"
    "width:18px;height:18px;display:inline-flex;align-items:center;"
    "justify-content:center;color:#aaa;font-size:11px;background:#222}"
    ".ajuda>.balao{display:none;position:absolute;right:0;top:24px;z-index:50;"
    "background:#1a1a1a;border:1px solid #555;border-radius:4px;padding:12px;"
    "width:520px;box-shadow:0 8px 24px rgba(0,0,0,.6);text-align:left}"
    ".ajuda.aberta>.balao{display:block}"
    ".ajuda>.icone:focus-visible{outline:2px solid #4ec9b0;outline-offset:2px}"
    ".ajuda .fechar-ajuda{float:right;cursor:pointer;color:#aaa;"
    "margin-left:8px;font-size:13px}"
    ".ajuda table{width:100%;border-spacing:0}"
    ".ajuda td{padding:2px 6px;font-size:11px}"
    # ATT&CK technique badge, with the same form on every screen.
    ".attck{font-family:monospace;font-size:10px;color:var(--yel);"
    "border:1px solid #555;padding:1px 6px;border-radius:3px;"
    "text-decoration:none;white-space:nowrap}"
    ".attck:hover{border-color:var(--yel);background:#222}")

# Navigation bar between the server screens, a single definition for all.
# [F-253] (D-070) "Manager" is the main button; the captures calendar and the
# timeline are two tabs of one item, "Calendario" (abas_capturas_e_eventos).
_NAVEGACAO = (("&#127968;", "/", "Manager"),
              ("&#128197;", "/calendario", "Calendario"),
              # [C-115] Scheduled captures.
              ("&#9201;", "/planos", "Plano de coleta"),
              ("&#128203;", "/queue", "Fila"),
              ("&#128220;", "/log", "Registro de comandos"),
              ("&#9760;", "/cenarios", "Cenarios"),
              # OpenSCAP evaluations of all hosts.
              ("&#9989;", "/conformidade", "Conformidade"),
              # [F-511] Custody chain of all hosts and the changes of key waiting.
              ("&#128279;", "/custodia", "Custodia"),
              ("&#129513;", "/capacidades", "Capacidades"),
              ("&#128230;", "/fontes", "Fontes"),
              ("&#128465;", "/retencao", "Retencao"),
              ("&#128154;", "/saude", "Saude"),
              ("&#128202;", "/relatorios", "Relatorios"),
              # [F-497] Every format to download and the automatic outputs.
              ("&#128228;", "/exportacao", "Exportacao"),
              # [F-037] User account (password, second factor, logout) and, by
              # profile, users, access log and certificates.
              ("&#128100;", "/conta", "Conta"))
# [F-513] Items only the administrator sees.
_NAVEGACAO_DO_ADMINISTRADOR = (("&#9881;", "/configuracoes", "Configuracoes"),)


# [F-255] Type of each capture, as the navigation bar says it. The
# identifiers come from src/core/database.py (CAPTURE_IDLE/FULL/CHAOS);
# a type that is not here shows by its own name, with a warning, and does not
# vanish (silent discard is forbidden in this project).
_TIPOS_DE_CAPTURA = {
    "full": ("completa", "#888",
             "Captura completa do ciclo do agente: eBPF, inventario e "
             "achados."),
    "chaos": ("cenario de teste", "#ffd166",
              "Captura feita logo depois de o chaos_maker montar o "
              "cenario de teste. Os achados desta captura foram "
              "PLANTADOS de proposito no laboratorio."),
    "escalation": ("escalada", "#ff9f43",
                   "Captura completa disparada por um gatilho (regra das sondas, "
                   "vital do host ou alarme de arquivo); fica separada das "
                   "periodicas na retencao."),
    "idle": ("ociosa", "#6a9fb5",
             "Heartbeat do modo ocioso: custo e tamanho fixos, sem a "
             "captura pesada."),
}


def _rotulo_tipo_captura(tipo):
    """
    (label, color, explanation) of the type of a capture.

    PARAMETER tipo: capture_type value, or None for a capture written
              before the column existed.
    """
    if tipo is None or tipo == "":
        # D-020: "nao registrado" is one of the three states, and "complete" is not
        # presumed for what was never recorded.
        return ("tipo nao registrado", "#666",
                "Captura gravada antes de o tipo passar a ser registrado.")
    if tipo in _TIPOS_DE_CAPTURA:
        return _TIPOS_DE_CAPTURA[tipo]
    nome = re.sub(r"[^A-Za-z0-9_-]", "", str(tipo))[:20] or "?"
    return (nome, "#ff6b6b",
            "Tipo de captura desconhecido por esta versao do servidor.")


def _selo_tipo_captura(tipo):
    """Badge with the type of the shown capture, next to the count."""
    rotulo, cor, explicacao = _rotulo_tipo_captura(tipo)
    return ("<span class=\"tipo-captura\" style=\"margin:0 6px; "
            "padding:1px 7px; border:1px solid %s; border-radius:9px; "
            "font-size:10px; font-family:sans-serif; color:%s\" "
            "title=\"%s\">%s</span>" % (cor, cor, explicacao, rotulo))


# Report bar button in the design of the Manager navigation buttons
# (color, border and corners), written inline because the report page does not
# load the CSS of the server screens.
_ESTILO_BOTAO_BARRA = ("color:#4ec9b0;text-decoration:none;font-size:11px;"
                       "font-family:sans-serif;border:1px solid #2f4f4a;"
                       "border-radius:4px;padding:2px 7px;white-space:nowrap")


# [UX-008] Operator actions: paths that change state. Only by POST, coming
# from the panel itself; the link stays in the HTML and JS_ACOES_POST turns it
# into a form submission, with confirmation on the risky ones.
ACOES_DO_PAINEL = ('/cmd/', '/cmdcancel/', '/cmdclear/', '/priority/',
                   '/cmdcadencia/', '/cmdescalada/', '/cmdsugestoes/',
                   '/cmdretencao', '/cmdetiquetas/', '/cmdreferencia/', '/cmdplano/')

# Codes of the return notice, and the text of each one. Only these reach the screen: the
# value comes from the URL and is never repeated raw.
AVISOS_DA_ACAO = {
    "enfileirado": ("Pedido enfileirado: o agente executa no proximo check-in.",
                    "#6bcB77"),
    "recusado": ("Pedido recusado: ja existe um igual em andamento para este "
                 "agente, ou o comando nao e permitido.", "#ffd166"),
    "cancelado": ("Pedido cancelado.", "#6bcB77"),
    "plano_criado": ("Plano de coleta criado.", "#6bcB77"),
    "plano_cancelado": ("Plano de coleta cancelado. A rajada em curso termina sozinha em ate 3 minutos.", "#6bcB77"),
    "plano_recusado": ("Plano de coleta recusado: confira de novo os tetos e a situacao dele.", "#ffd166"),
    "etiquetas": ("Etiquetas gravadas.", "#6bcB77"),
    "referencia": ("Maquina de referencia gravada.", "#6bcB77"),
    "referencia_invalida": ("Referencia recusada: a captura informada nao existe para o host escolhido. "
                            "Nada foi gravado.", "#ff4d4d"),
    "fila_limpa": ("Pedidos que aguardavam foram cancelados.", "#6bcB77"),
    "prioridade": ("Prioridade alterada.", "#6bcB77"),
    "cadencia": ("Nova cadencia enfileirada: o agente aplica no proximo "
                 "check-in e grava no config.yaml dele.", "#6bcB77"),
    "cadencia_invalida": ("Cadencia recusada: capture_every precisa ser 0 ou "
                          "de 60 a 604800 segundos.", "#ff4d4d"),
    "erro": ("A acao falhou no servidor: ver o log do servidor.", "#ff4d4d"),
    "escalada": ("Ajustes da escalada gravados: o agente aplica no proximo "
                 "check-in.", "#6bcB77"),
    "sugestoes": ("Sugestoes dispensadas.", "#6bcB77"),
    "retencao": ("Retencao: pedido aplicado; ver o resultado no log do "
                 "servidor e os numeros abaixo.", "#6bcB77"),
    # [REV-052] An action asked with an expired session comes back from the login.
    "repetir": ("A sessao tinha vencido e o pedido nao foi executado: repita a acao.",
                "#ffd166"),
    # [REV-044] A filled field failed validation: nothing was written.
    "etiquetas_invalidas": ("Etiquetas recusadas: um campo preenchido tem caracteres nao "
                            "aceitos. Nada foi gravado; os valores anteriores continuam.",
                            "#ff4d4d"),
    "escalada_invalida": ("Ajustes recusados: um campo preenchido esta fora da faixa "
                          "aceita. Nada foi gravado; os valores anteriores continuam.",
                          "#ff4d4d"),
}

# [REV-052] Screen each action is fired from, so the login can send the operator
# back there instead of repeating the action as a GET (refused with 405). "{id}"
# is the last part of the action path, used only when it is a valid identifier.
ORIGEM_DA_ACAO = (('/cmd/', '/agent/{id}'), ('/cmdcadencia/', '/agent/{id}'),
                  ('/cmdescalada/', '/ocioso/{id}'), ('/cmdsugestoes/', '/ocioso/{id}'),
                  ('/cmdcancel/', '/log'), ('/cmdclear/', '/log'), ('/priority/', '/queue'),
                  ('/cmdretencao', '/retencao'), ('/cmdetiquetas/', '/'), ('/cmdreferencia/', '/referencia/{id}'),
                  ('/cmdplano/', '/planos'))


def custodia_anterior(db, agent_uuid, snap_id, payload, perda=None):
    """
    Custody the link of a capture is checked against: the previous one of the
    agent, or, for a loss, for content that arrived after its loss and for a capture
    stored after a failed write, the one it points to, because later captures may
    already be stored.
    """
    if perda or payload.get("perda_anterior") or payload.get("gravada_depois"):
        return db.get_custody_by_digest(
            agent_uuid, (payload.get("custody") or {}).get("previous_digest"))
    return db.get_previous_custody(agent_uuid, snap_id)


def captura_ja_encadeada(db, agent_uuid, registro, chave):
    """
    [C-190] Whether a stored capture of the agent points to this record. Only then is
    a record signed by a replaced key accepted at arrival (a loss declared after
    the change of key). The series is read only when the key is a replaced one.
    """
    if (registro or {}).get("agent_key_fingerprint") not in ((chave or {}).get("anteriores")
                                                             or {}):
        return False
    digest = registro.get("digest")
    return bool(digest) and any(
        (linha.get("custody") or {}).get("previous_digest") == digest
        for linha in db.get_custody_rows(agent_uuid) or [])


def cenario_liberado(db, agent_uuid):
    """
    [REV-005] Whether the panel offers the test scenario for this agent. Only an
    agent that declares scenarios_allowed: false loses the button; an older agent,
    which does not declare it, keeps it (the agent itself has the last word).
    """
    try:
        caps = (db.get_capabilities() or {}).get(agent_uuid) or {}
    except Exception:
        return True
    return caps.get("scenarios_allowed") is not False


def volta_depois_do_login(caminho):
    """
    [REV-052] Destination after the login. A screen comes back as it was; an
    action path becomes the screen it is fired from, with the notice to repeat it.
    """
    rota = str(caminho or "/").split("?")[0]
    if not rota.startswith(ACOES_DO_PAINEL):
        return caminho
    for prefixo, origem in ORIGEM_DA_ACAO:
        if rota.startswith(prefixo):
            alvo = rota.rstrip("/").split("/")[-1]
            if "{id}" in origem:
                origem = origem.replace("{id}", alvo) if id_valido(alvo) else "/"
            return origem + "?aviso=repetir"
    return "/?aviso=repetir"


# Accepted range and default value of the test scenario duration, in seconds.
# 90 s by decision of 2026-11-23: the scenario takes ~20 s to set up, the
# capture comes right after, and the rest is slack for the rootkit to stay hidden
# during the capture. Configurable: server.chaos_duration (global) and
# server.chaos_duration_per_agent ({uuid: seconds}).
DURACAO_CENARIO_SERVIDOR = 90


def _selo_assinatura(status):
    """Signature of a capture on the custody screen (td is not translated: t() here)."""
    if not status:
        return "<span style='color:#a0a0a0'>-</span>"
    rotulo, cor = ROTULO_DA_ASSINATURA.get(status, (status, "#a0a0a0"))
    return "<span style='color:%s'>%s</span>" % (cor, _esc(t(rotulo)))


def _selo_carimbo(estado):
    """RFC 3161 timestamp of a capture on the custody screen."""
    if not estado:
        return "<span style='color:#a0a0a0'>-</span>"
    return "<span style='color:%s'>%s</span>" % (COR_DO_CARIMBO.get(estado, "#a0a0a0"),
                                                 _esc(t(estado)))


def _onde_fica(guarda):
    """[C-190] Where the agent says its signing key is kept."""
    from src.core.chaves_agentes import TEXTO_DA_GUARDA
    return t(TEXTO_DA_GUARDA.get(guarda or "", guarda))


def _resumo_valor_probatorio(chave, vivas, tsa):
    """Registered key, count of signatures and state of the external timestamp."""
    from src.core.chaves_agentes import TEXTO_DA_ORIGEM
    if chave:
        texto = (t("Chave de assinatura cadastrada: %s (%s, %s)")
                 % (_esc(chave["impressao"]), _esc(t(TEXTO_DA_ORIGEM.get(chave["origem"], chave["origem"]))),
                    _fmt_ts(chave["registrada_em"])))
        texto += "<br>" + t("Onde a chave fica, informado pelo agente: %s") % _rot(
            _onde_fica(chave.get("guarda")))
        for antiga in (chave.get("anteriores") or {}).values():
            texto += "<br>" + (
                t("Chave anterior: %s (%s), de %s a %s; motivo da saida: %s")
                % (_esc(antiga["impressao"]), _rot(_onde_fica(antiga["guarda"])),
                   _fmt_ts(antiga["registrada_em"]), _fmt_ts(antiga["substituida_em"]),
                   _esc(t(antiga["motivo"]))))
        for recusa in (chave.get("recusadas") or {}).values():
            texto += "<br>" + (t("Chave recusada: %s (%s), em %s, por %s")
                               % (_esc(recusa["impressao"]), _rot(_onde_fica(recusa["guarda"])),
                                  _fmt_ts(recusa["recusada_em"]), _esc(recusa["recusada_por"])))
            # [F-510] Enrolled after the refusal, with --force: both facts stay on the screen.
            depois = (chave if recusa["impressao"] == chave["impressao"]
                      else (chave.get("anteriores") or {}).get(recusa["impressao"]))
            if depois:
                texto += "; " + t("cadastrada depois pelo administrador, em %s") % _fmt_ts(
                    depois["registrada_em"])
        if chave.get("registrada_por"):
            texto += "<br>" + t("Aprovada ou cadastrada por: %s") % _esc(chave["registrada_por"])
        if chave.get("pendente_impressao"):
            texto += ("<br><span style='color:#ff4d4d'>%s</span>"
                      % (t("Troca de chave pendente de aprovacao: %s") % _esc(chave["pendente_impressao"])))
    else:
        texto = t("Nenhuma chave de assinatura cadastrada para este agente: as "
                  "assinaturas nao sao conferidas.")
    conferidas = sum(1 for v in vivas.values() if v["assinatura"] == SIG_VERIFICADA)
    texto += "<br>" + t("Assinaturas conferidas agora: %d de %d.") % (conferidas, len(vivas))
    if tsa.get("enabled"):
        validos = sum(1 for v in vivas.values() if v["carimbo"] == "valido")
        texto += "<br>" + (t("Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com "
                             "carimbo valido.") % (_esc(tsa.get("url")), validos))
    else:
        texto += "<br>" + t("Carimbo de tempo RFC 3161 desligado (custody.tsa).")
    return "<span style='color:#c8c8c8'>%s</span>" % texto


def aviso_de_versao_do_agente(versao_do_agente):
    """
    [UX-043] Notice next to the scenario button when the agent runs a version
    different from the server: chaos_maker goes with the agent, and an
    old script does not have the new modules, which come out as "nao gerado".
    """
    if not versao_do_agente or str(versao_do_agente) == __version__:
        return ""
    texto = t("Agente na versao %s e servidor na %s: atualize o agente antes do cenario") % (
        versao_do_agente, __version__)
    return ("<span class='aviso-versao-agente' title='%s' style='margin-left:8px;color:#ffd166;"
            "font-size:12px'>&#9888; %s</span>" % (_rot(texto), _rot(texto)))


def duracao_do_cenario_para(config, agent_uuid):
    """
    Scenario duration requested by the panel for an agent: the agent one, if
    configured, else the global one, else 90 s; always within 30 to 3600.
    """
    srv = (config or {}).get("server") or {}
    por_agente = srv.get("chaos_duration_per_agent") or {}
    valor = por_agente.get(agent_uuid) if isinstance(por_agente, dict) else None
    if valor in (None, ""):
        valor = srv.get("chaos_duration", DURACAO_CENARIO_SERVIDOR)
    try:
        valor = int(valor)
    except (TypeError, ValueError):
        valor = DURACAO_CENARIO_SERVIDOR
    return max(30, min(3600, valor))


def agente_permitido(config, agent_uuid):
    """
    [F-396] server.allowed_agents: list of UUIDs accepted on the agent API.

    An empty or missing list accepts all (the usual behavior). Until
    2026-11-24 the key existed in config.yaml and no code read it: whoever
    filled it believed they restricted the agents and nothing changed. Read on each
    request, so a configuration reload applies without a restart.
    """
    lista = ((config or {}).get("server") or {}).get("allowed_agents") or []
    # [AUD-078] Written as text ("uuid1, uuid2") by mistake, it counted as
    # "accept all" without warning: the text is now read as the list.
    if isinstance(lista, str):
        lista = [p for p in re.split(r"[\s,;]+", lista) if p]
    if not isinstance(lista, (list, tuple)) or not lista:
        return True
    aceitos = set(str(x).strip().lower() for x in lista)
    return str(agent_uuid or "").strip().lower() in aceitos


SEVERIDADES_DO_PAINEL = (('Critical', '#ff4d4d'), ('High', '#ff8c42'),
                         ('Medium', '#ffd166'), ('Low', '#6bcB77'))


def celula_de_severidade(findings):
    """
    [F-224] ONE cell with the four severities side by side. Zero stays
    VISIBLE, only dimmed (D-020): a counter that vanishes leaves the operator without
    knowing whether it is zero or stopped reporting.
    """
    findings = findings or {}
    sev_itens = ""
    for level, color in SEVERIDADES_DO_PAINEL:
        # A number, and only the shown text is escaped: the escaped "0" is a non-empty
        # string and the test below painted the zero (AUD-052).
        try:
            qty = int(findings.get(level, 0) or 0)
        except (TypeError, ValueError):
            qty = 0
        style = (f"background:{color}; color:#1e1e1e"
                 if qty else "background:#2a2a2a; color:#949494")
        sev_itens += (f"<span class='sev-cel' style='{style}' "
                      f"title='{_esc(t(NOME_DA_SEVERIDADE[level]))}: {qty} achado(s) na "
                      f"ultima captura'>{qty}</span>")
    return f"<td><div class='sev-bloco'>{sev_itens}</div></td>"


# [UX-034] The same names as the criticality filter (Critica, Alta, Media,
# Baixa; in English Critical, High, Medium, Low).
NOME_DA_SEVERIDADE = {"Critical": "Critica", "High": "Alta", "Medium": "Media", "Low": "Baixa"}


def rotulos_de_severidade():
    """Header of the Severity column: a label over each counter."""
    return ("<div class='sev-bloco sev-rotulos'>%s</div>"
            % "".join("<span class='sev-cel sev-rotulo'>%s</span>"
                      % _esc(t(NOME_DA_SEVERIDADE[nivel])) for nivel, _c in SEVERIDADES_DO_PAINEL))


def volta_da_acao(headers, padrao, aviso):
    """
    Where the browser goes back after an action: the page it was
    fired from (Referer of the SAME host, only path and query), with the
    notice code. Any other origin falls to the default. It never returns an absolute URL,
    so Location does not become an open redirect.
    """
    destino = padrao
    ref = (headers.get("Referer") or "").strip()
    host = (headers.get("Host") or "").strip().lower()
    if ref and host:
        partes = urlparse.urlparse(ref)
        if partes.netloc.lower() == host and partes.path.startswith("/") \
                and not partes.path.startswith("//") \
                and not partes.path.startswith(ACOES_DO_PAINEL):
            destino = partes.path
            consulta = [(k, v) for k, v in urlparse.parse_qsl(partes.query)
                        if k != "aviso"]
            if consulta:
                destino += "?" + urlparse.urlencode(consulta)
    if not re.match(r"^/[A-Za-z0-9_./?=&%-]*\Z", destino):
        destino = padrao
    if aviso in AVISOS_DA_ACAO:
        destino += ("&" if "?" in destino else "?") + "aviso=" + aviso
    return destino


def aviso_da_acao(caminho):
    """Return notice band (known code) or empty text."""
    consulta = urlparse.parse_qs(urlparse.urlparse(caminho).query)
    codigo = (consulta.get("aviso") or [""])[0]
    if codigo not in AVISOS_DA_ACAO:
        return ""
    texto, cor = AVISOS_DA_ACAO[codigo]
    texto = t(texto)
    return ("<div class='aviso-acao' role='status' style='margin:8px 0;"
            "padding:7px 12px;border:1px solid %s;border-left:4px solid %s;"
            "color:%s;background:#1a1a1a;border-radius:3px;font-size:12px'>"
            "%s</div>" % (cor, cor, cor, texto))


# [UX-008, F-027] Turns the action links into POST and asks for confirmation on
# the risky ones. The test scenario notice shows BEFORE the click takes effect, and
# not in a tooltip: the scenario plants artifacts and a kernel module on the host.
JS_ACOES_POST = (
    "<script>(function(){"
    "var PREF=['/cmd/','/cmdcancel/','/cmdclear/','/priority/'];"
    "function eAcao(a){try{var u=new URL(a.href,location.href);"
    "if(u.host!==location.host)return null;"
    "for(var i=0;i<PREF.length;i++){if(u.pathname.indexOf(PREF[i])===0)return u;}"
    "}catch(e){}return null;}"
    "var AVISO={"
    "'/cmd/chaos/':'CENARIO DE TESTE: so em host de laboratorio descartavel.\\n\\n"
    "O cenario planta artefatos de ataque no host (processos, arquivos, trafego) "
    "e carrega um modulo de kernel de demonstracao, que marca o kernel como "
    "tainted ate o proximo boot. Em host com EDR/antivirus ativo ele dispara "
    "os alertas desse produto.\\n\\nConfirmar o cenario neste host?',"
    "'/cmd/scap/':'Avaliar a conformidade com o OpenSCAP neste host?\\n\\n"
    "O agente roda o oscap no proximo check-in, com uso de CPU e disco por "
    "alguns minutos. O resultado sai na tela Conformidade.',"
    "'/cmd/restart/':'Reiniciar o agente? Uma captura em andamento e "
    "interrompida.',"
    "'/cmdclear/todos':'Cancelar todos os pedidos que aguardam, em todos os agentes? "
    "Um pedido ja entregue ao agente nao e afetado.',"
    "'/cmdclear/':'Cancelar todos os pedidos que aguardam este agente?'};"
    "document.addEventListener('click',function(ev){"
    "var a=ev.target.closest?ev.target.closest('a'):null;if(!a)return;"
    "var u=eAcao(a);if(!u)return;ev.preventDefault();"
    # [UX-032] A single question: the silent agent notice comes added to the
    # action notice, and only the first notice matching the path counts.
    "var msg=[],mudo=a.getAttribute('data-mudo');if(mudo)msg.push(mudo);"
    "for(var k in AVISO){if(u.pathname.indexOf(k)===0){msg.push(AVISO[k]);break;}}"
    "if(msg.length&&!confirm(msg.join('\\n\\n')))return;"
    "var f=document.createElement('form');f.method='POST';"
    "f.action=u.pathname+u.search;f.style.display='none';"
    # [AUD-222] Keeps the scroll before submitting: the response reloads the screen
    # and it went back to the top on every command fired on a host of the list.
    "try{sessionStorage.setItem('si-rolagem',JSON.stringify({p:location.pathname,"
    "y:window.scrollY}));}catch(e){}"
    "document.body.appendChild(f);f.submit();},true);"
    # On return, restores the scroll. The command return (confirmation notice)
    # and the bands of what is running sit at the top of the page: while they are
    # out of view, a copy of them stays in a fixed box below the menu,
    # redone on every screen update, with a button to collapse (state
    # kept in the tab). The originals stay in place.
    "function siRecolhido(){try{return sessionStorage.getItem('si-topo-recolhido')==='1';}"
    "catch(e){return false;}}"
    "function siTopoOrig(){return document.querySelector('#faixas-topo')"
    "||document.querySelector('.aviso-acao');}"
    "function siTopoVer(){var c=document.getElementById('si-topo-fixo'),o=siTopoOrig();if(!c||!o)return;"
    "var mostra=!c.dataset.vazio&&o.getBoundingClientRect().bottom<40;"
    "c.style.display=mostra?'':'none';var h=mostra?c.offsetHeight:0;"
    "document.querySelectorAll('table.tab-manager thead').forEach(function(t){"
    "t.style.top=h?'calc(var(--si-menu-altura, 34px) + '+h+'px)':'';});}"
    "function siPedidos(){var g='0';try{g=sessionStorage.getItem('si-pedidos-recolhidos')||'0';}"
    "catch(e){}document.querySelectorAll('#faixas-topo details.faixas-pedidos').forEach(function(d){"
    "d.open=g!=='1';if(!d.dataset.liga){d.dataset.liga='1';d.addEventListener('toggle',function(){"
    "try{sessionStorage.setItem('si-pedidos-recolhidos',d.open?'0':'1');}catch(e){}siTopo();});}});}"
    "function siTopo(){if(!siTopoOrig())return;siPedidos();var c=document.getElementById('si-topo-fixo');"
    "if(!c){c=document.createElement('div');c.id='si-topo-fixo';c.setAttribute('role','status');"
    "c.style.cssText='position:fixed;top:var(--si-menu-altura, 34px);left:0;right:0;z-index:30;"
    "padding:2px 12px;background:#111;border-bottom:1px solid #444;max-height:40vh;overflow:auto;"
    "display:none';"
    # Collapse arrow in the same pattern as the table Hostname column (&#9662; open,
    # &#9656; collapsed), with keyboard.
    "var b=document.createElement('span');b.id='si-topo-botao';b.setAttribute('role','button');"
    "b.tabIndex=0;b.style.cssText='float:left;margin:3px 8px 3px 0;cursor:pointer;color:#ffd166;"
    "font-size:13px;user-select:none;display:inline-block;width:12px';"
    "var alterna=function(ev){ev.preventDefault();try{sessionStorage.setItem('si-topo-recolhido',"
    "siRecolhido()?'0':'1');}catch(e){}siTopo();};b.addEventListener('click',alterna);"
    "b.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' ')alterna(ev);});"
    "var d=document.createElement('div');d.id='si-topo-conteudo';c.appendChild(b);c.appendChild(d);"
    "document.body.appendChild(c);window.addEventListener('scroll',siTopoVer,{passive:true});"
    "window.addEventListener('resize',siTopoVer);}"
    "var d=document.getElementById('si-topo-conteudo'),n=0;d.innerHTML='';"
    "['.aviso-acao','#faixas-topo'].forEach(function(sel){var o=document.querySelector(sel);"
    "if(o&&o.textContent.trim()){var k=o.cloneNode(true);k.removeAttribute('id');d.appendChild(k);n++;}});"
    "c.dataset.vazio=n?'':'1';var r=siRecolhido();d.style.display=r?'none':'';"
    "var b=document.getElementById('si-topo-botao');b.innerHTML=r?'&#9656;':'&#9662;';"
    "b.title=r?'Mostrar avisos':'Recolher avisos';b.setAttribute('aria-label',b.title);"
    "b.setAttribute('aria-expanded',r?'false':'true');"
    "siTopoVer();}"
    "window.siTopo=siTopo;"
    "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',siTopo);"
    "else siTopo();"
    "try{var rl=JSON.parse(sessionStorage.getItem('si-rolagem')||'null');"
    "sessionStorage.removeItem('si-rolagem');"
    "if(rl&&rl.p===location.pathname&&rl.y>0){var vai=function(){window.scrollTo(0,rl.y);siTopoVer();};"
    "if(document.readyState==='complete')vai();else window.addEventListener('load',vai);}"
    "}catch(e){}"
    # The return notice shows once: it takes the code off the URL, so the automatic
    # screen reload does not repeat it.
    "try{var q=new URLSearchParams(location.search);if(q.has('aviso')){"
    "q.delete('aviso');var r=q.toString();history.replaceState(null,'',"
    "location.pathname+(r?'?'+r:'')+location.hash);}}catch(e){}"
    "})();</script>")


def js_acoes_post():
    """JS_ACOES_POST with the confirmation notices in the request language (AUD-215)."""
    return traduzir_html(JS_ACOES_POST)


# [UX-011, F-214] A live Manager without reloading the page, and rows the
# operator pins and reorders. The order lives in the browser (localStorage): it is
# a preference of whoever looks, not hosts data. The update swaps only the table
# body and the bands every 30 s, keeping scroll, selection and order.
JS_MANAGER_VIVO = (
    "<script>(function(){"
    "var CH='si_ordem_manager';"
    "function ler(){try{return JSON.parse(localStorage.getItem(CH)||'{}')}catch(e){return {}}}"
    "function gravar(o){try{localStorage.setItem(CH,JSON.stringify(o))}catch(e){}}"
    "function aplicar(){var o=ler(),fix=o.fixos||[],ord=o.ordem||[];"
    "var tb=document.querySelector('table.tab-manager tbody');if(!tb)return;"
    "var ls=Array.from(tb.querySelectorAll('tr.linha-agente'));"
    "function pos(u){var i=ord.indexOf(u);return i<0?1e6:i;}"
    # [UX-037] Sorting by header: pinned ones stay on top; within
    # each group the chosen column applies, and lacking it, the manual order.
    "var so=o.sort||null;"
    "function chave(r,c){var v=r.getAttribute('data-k-'+c);if(v===null)return '';"
    "if(c==='host'||c==='ip'||c==='fqdn')return v;var x=parseFloat(v);return isNaN(x)?0:x;}"
    "ls.sort(function(a,b){var ua=a.dataset.uuid,ub=b.dataset.uuid;"
    "var fa=fix.indexOf(ua)>=0?0:1,fb=fix.indexOf(ub)>=0?0:1;"
    "if(fa!==fb)return fa-fb;"
    "if(so&&so.col){var x=chave(a,so.col),y=chave(b,so.col),c=x<y?-1:(x>y?1:0);"
    "if(c!==0)return so.dir==='desc'?-c:c;}"
    "var d=pos(ua)-pos(ub);"
    "return d!==0?d:(a.dataset.nome||'').localeCompare(b.dataset.nome||'');});"
    "marcarCab(so);"
    # [UX-037] Filtros operacionais da lista.
    "var fl=o.filtro||{},lim={crit:4,alta:3,media:2,com:1}[fl.sev],vis=0;"
    "function passa(r){if(fl.st==='on'&&r.dataset.inativo==='1')return false;"
    "if(fl.st==='off'&&r.dataset.inativo!=='1')return false;"
    "if(lim&&parseInt(r.getAttribute('data-k-sevmax')||'0',10)<lim)return false;"
    "if(fl.q&&(r.getAttribute('data-busca')||'').indexOf(fl.q.toLowerCase())<0)return false;"
    "return true;}"
    "var ocu=o.ocultos||[],n=0;"
    "ls.forEach(function(r){tb.appendChild(r);var f=r.querySelector('.fixar');"
    "if(f){var on=fix.indexOf(r.dataset.uuid)>=0;f.classList.toggle('fixado',on);"
    "f.title=on?'Linha fixada no topo: clique para soltar':'Fixar esta linha no topo';}"
    # [UX-032] Hidden inactive host: it leaves the list; a notice says how many and
    # lets them show again. An agent that talks again reappears by itself.
    "var esc=r.dataset.inativo==='1'&&ocu.indexOf(r.dataset.uuid)>=0;if(esc)n++;"
    "var ok=passa(r);if(ok&&!(esc&&!mostrarOcultos))vis++;"
    "r.style.display=(esc&&!mostrarOcultos)||!ok?'none':'';r.classList.toggle('oculto-visivel',esc&&mostrarOcultos);"
    "var h=r.querySelector('.ocultar');if(h)h.title=esc?'Voltar a mostrar este host':"
    "'Ocultar este host inativo da lista';});"
    "var av=document.getElementById('ocultos-aviso');if(av){av.innerHTML=n?n+' host(s) inativo(s) "
    "oculto(s): <a href=\\'#\\' id=\\'mostra-ocultos\\' style=\\'color:#ffd166\\'>'+"
    "(mostrarOcultos?'esconder':'mostrar')+'</a>':'';}"
    "var fc=document.getElementById('filtro-contagem');if(fc)fc.textContent="
    "(fl.st||fl.sev||fl.q)?vis+' / '+ls.length:'';}"
    "function marcarCab(so){document.querySelectorAll('table.tab-manager th[data-ordem]')"
    ".forEach(function(th){var on=!!(so&&so.col===th.dataset.ordem);"
    "th.classList.toggle('ord-asc',on&&so.dir!=='desc');th.classList.toggle('ord-desc',on&&so.dir==='desc');"
    "th.setAttribute('aria-sort',on?(so.dir==='desc'?'descending':'ascending'):'none');});}"
    "function ordenarPor(th){var o=ler(),c=th.dataset.ordem;"
    "o.sort=(o.sort&&o.sort.col===c&&o.sort.dir!=='desc')?{col:c,dir:'desc'}:{col:c,dir:'asc'};"
    "gravar(o);aplicar();}"
    "document.addEventListener('click',function(ev){var th=ev.target.closest&&"
    "ev.target.closest('table.tab-manager th[data-ordem]');"
    "if(!th||ev.target.closest('.col-grip,#alterna-densidade'))return;ordenarPor(th);});"
    "document.addEventListener('keydown',function(ev){if(ev.key!=='Enter')return;"
    "var th=ev.target.closest&&ev.target.closest('table.tab-manager th[data-ordem]');"
    "if(th&&ev.target===th){ev.preventDefault();ordenarPor(th);}});"
    "function salvaFiltro(){var o=ler();o.filtro={st:(document.getElementById('f-status')||{}).value||'',"
    "sev:(document.getElementById('f-sev')||{}).value||'',q:(document.getElementById('f-busca')||{}).value||''};"
    "gravar(o);aplicar();}"
    "document.addEventListener('change',function(ev){if(ev.target.closest&&ev.target.closest('.filtros-lista'))salvaFiltro();});"
    "document.addEventListener('input',function(ev){if(ev.target.id==='f-busca')salvaFiltro();});"
    "function lerFiltros(){var f=ler().filtro||{},s=document.getElementById('f-status'),"
    "v=document.getElementById('f-sev'),q=document.getElementById('f-busca');"
    "if(s)s.value=f.st||'';if(v)v.value=f.sev||'';if(q)q.value=f.q||'';}"
    "var mostrarOcultos=false;"
    "document.addEventListener('click',function(ev){var m=ev.target.closest&&ev.target.closest('#mostra-ocultos');"
    "if(!m)return;ev.preventDefault();mostrarOcultos=!mostrarOcultos;aplicar();});"
    "function atual(){return Array.from(document.querySelectorAll('table.tab-manager tr.linha-agente'))"
    ".map(function(r){return r.dataset.uuid;});}"
    "function botao(ev){var t=ev.target;if(!t.closest)return null;return t.closest('.fixar,.mover,.ocultar');}"
    # [AUD-079] Enter and Space on the pin and move controls; Space on an
    # <a href='#'> scrolled the page.
    "document.addEventListener('keydown',function(ev){if(ev.key!=='Enter'&&ev.key!==' ')return;"
    "var b=botao(ev);if(!b)return;ev.preventDefault();acao(b);});"
    "document.addEventListener('click',function(ev){var b=botao(ev);if(!b)return;"
    "ev.preventDefault();acao(b);});"
    "function acao(b){"
    "var u=b.closest('tr').dataset.uuid,o=ler();o.fixos=o.fixos||[];o.ordem=atual();"
    "if(b.classList.contains('fixar')){var i=o.fixos.indexOf(u);"
    "if(i>=0)o.fixos.splice(i,1);else o.fixos.push(u);}"
    "else if(b.classList.contains('ocultar')){o.ocultos=o.ocultos||[];var x=o.ocultos.indexOf(u);"
    "if(x>=0)o.ocultos.splice(x,1);else o.ocultos.push(u);}"
    "else{o.sort=null;var k=o.ordem.indexOf(u),d=b.dataset.dir==='up'?-1:1,j=k+d;"
    "if(k>=0&&j>=0&&j<o.ordem.length){o.ordem[k]=o.ordem[j];o.ordem[j]=u;}}"
    "gravar(o);aplicar();}"
    # [AUD-080] One request at a time, and 401 stops the update: with the
    # session expired, every 30 s was one more refused request.
    "var falhas=0,emCurso=false,relogio=null;"
    "function atualizar(){if(emCurso)return;emCurso=true;"
    "fetch(location.pathname+location.search,{credentials:'same-origin'})"
    ".then(function(r){if(r.status===401){clearInterval(relogio);"
    "var e=document.getElementById('estado-atualizacao');"
    "if(e){e.textContent='sessao expirada: recarregue a pagina para entrar de novo';"
    "e.style.color='#ff8c42';}throw new Error('401');}"
    "if(!r.ok)throw new Error(r.status);return r.text();})"
    ".then(function(t){var d=new DOMParser().parseFromString(t,'text/html');"
    "['table.tab-manager tbody','#faixas-topo','#contagem-agentes'].forEach(function(sel){"
    "var novo=d.querySelector(sel),velho=document.querySelector(sel);"
    "if(novo&&velho)velho.innerHTML=novo.innerHTML;});"
    "falhas=0;var e=document.getElementById('estado-atualizacao');"
    "if(e){e.textContent='atualizado as '+new Date().toLocaleTimeString();e.style.color='#6a9955';}"
    "aplicar();if(window.siTick)siTick();if(window.siTopo)window.siTopo();emCurso=false;})"
    ".catch(function(err){emCurso=false;if(String(err&&err.message)==='401')return;"
    "falhas++;var e=document.getElementById('estado-atualizacao');"
    "if(e){e.textContent='falha ao atualizar ('+falhas+'), tentando de novo';e.style.color='#ff8c42';}});}"
    "relogio=setInterval(atualizar,30000);"
    "function inicio(){lerFiltros();aplicar();}"
    "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',inicio);else inicio();"
    "})();</script>")


# [F-313] Style of the single menu links, carried along to the report
# page, which does not have the CSS of the server screens. [UX-033] It comes from the
# common CSS (src/exporters/estilo_comum.py), the same for all screens.
_CSS_MENU_UNICO = estilo_comum.estilo()


# [F-497] Screens whose content can be downloaded: they get the "Exportar" button.
_TELAS_COM_EXPORTACAO = ("/timeline", "/pacotes/", "/conformidade", "/calendario", "/capabilities", "/capacidades",
                         "/normas/", "/diff/", "/vulnerabilidades", "/log", "/executivo/")


def botao_exportar(caminho):
    """Button to the Exports screen, already on the host and capture on the screen."""
    partes = urlparse.urlparse(caminho or "")
    if not partes.path.startswith(_TELAS_COM_EXPORTACAO):
        return ""
    consulta = urlparse.parse_qs(partes.query)
    destino = {"host": uuid_do_caminho(caminho) or "",
               "capture": (consulta.get("capture") or consulta.get("b") or [""])[0]}
    destino = dict((k, v) for k, v in destino.items() if v and re.match(r"^[0-9A-Za-z-]+\Z", v))
    return " <a class='btn' href='/exportacao%s'>&#128228; %s</a>" % (
        _esc("?" + urlparse.urlencode(sorted(destino.items()))) if destino else "", _esc(t("Exportar")))


def menu_unico(atual="", trocas=0, admin=False):
    """
    [F-313] [UX-033] The top bar of all screens: full width, above
    the header, aligned left and with the same height on every route.
    PARAMETER trocas: hosts with a change of key waiting, shown beside "Custodia".
    PARAMETER admin: whether the items of the administrator show.
    """
    return _CSS_MENU_UNICO + estilo_comum.barra_superior(_barra_navegacao(atual, trocas, admin))


def seletor_de_comparacao(agent_uuid, capturas, id_a=None, id_b=None):
    """
    [UX-009] Comparison between ANY two captures: "from" and "to", and not only
    the immediately previous one. GET form for /diff/<uuid>?a=..&b=..
    """
    def _opcoes(escolhido):
        return "".join(
            "<option value='%s'%s>#%s %s</option>"
            % (c["id"], " selected" if c["id"] == escolhido else "",
               c["id"], _esc(_so_texto(_fmt_ts(c["timestamp"]))))
            for c in capturas)
    if not capturas:
        return ""
    if id_b is None:
        id_b = capturas[0]["id"]
    if id_a is None:
        id_a = capturas[1]["id"] if len(capturas) > 1 else capturas[0]["id"]
    return ("<form class='seletor-comparacao' method='get' action='/diff/%s' "
            "style='display:flex;gap:8px;align-items:center;flex-wrap:wrap;"
            "margin:8px 0 12px;font-size:12px;color:#aaa'>"
            "<b style='color:#ccc'>Comparar capturas:</b>"
            "<label>antes: <select name='a'>%s</select></label>"
            "<label>depois: <select name='b'>%s</select></label>"
            # [F-495] Or by date and time, for any capture kept.
            "<span style='color:#949494'>%s</span>"
            "<label>%s <input type='datetime-local' name='a_quando' step='1'></label>"
            "<label>%s <input type='datetime-local' name='b_quando' step='1'></label>"
            # [AUD-129] Same design as a.btn: the button inherited black text.
            "<button type='submit' class='btn' style='cursor:pointer;"
            "background:transparent;color:#4ec9b0;border:1px solid #4ec9b0;"
            "border-radius:4px;padding:5px 14px;font-size:12px'>&#8646; comparar"
            "</button></form>"
            % (_esc(agent_uuid), _opcoes(id_a), _opcoes(id_b), _esc(t("ou por data e hora:")),
               _esc(t("antes:")), _esc(t("depois:"))))


def controle_de_detalhe(agent_uuid, captura_id, todos):
    """[F-236] Box that toggles between the detail of only the processes with a signal and that of all."""
    destino = "/agent/%s?capture=%s%s" % (
        _esc(agent_uuid), _esc(captura_id), "" if todos else "&detalhe=todos")
    return ("<label title='Por padrao a tela traz so o detalhe dos processos "
            "com sinal, para o relatorio grande abrir rapido. O arquivo "
            "baixado e sempre completo.' style='margin-left:12px;font-size:11px;"
            "color:#aaa;font-family:sans-serif;cursor:pointer'>"
            "<input type='checkbox'%s onchange=\"location.href='%s'\"> "
            "%s</label>"
            % (" checked" if todos else "", destino,
               _esc(t("Detalhe de todos os processos"))))


def _barra_navegacao(atual="", trocas=0, admin=False):
    """Links between the server screens, with the current one marked."""
    saida = ""
    # [F-253] The timeline is a tab of the calendar: the menu marks Calendario.
    atual = "/calendario" if atual == "/timeline" else atual
    atual = "/custodia" if atual.startswith("/custodia/") else atual
    for icone, destino, rotulo in _NAVEGACAO + (_NAVEGACAO_DO_ADMINISTRADOR if admin else ()):
        # /capabilities is the route; the label is what gets translated.
        destino = "/capabilities" if destino == "/capacidades" else destino
        marca = " atual" if destino == atual else ""
        numero = ""
        if destino == "/custodia" and trocas:
            numero = (" <span class='si-trocas' title='%s' style='background:#ff8c42;color:#111;"
                      "border-radius:8px;padding:0 6px;font-weight:bold'>%d</span>"
                      % (_esc(t("Hosts com troca de chave esperando aprovacao")), trocas))
        saida += ("<a class='navlink%s' href='%s'>%s %s%s</a>"
                  % (marca, destino, icone, t(rotulo), numero))
    # [F-062] Language switch on every screen that has the menu.
    return saida + seletor_de_idioma()


def instante_do_formulario(texto):
    """[F-253] 'AAAA-MM-DDTHH:MM[:SS]' of a datetime-local field, in local time, or None."""
    texto = (texto or "").strip().replace(" ", "T")
    for formato in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            return time.mktime(datetime.datetime.strptime(texto, formato).timetuple())
        except ValueError:
            continue
    return None


def no_inicio_do_corpo(pagina, trecho):
    """Inserts the snippet right after the opening <body> tag (at the start when there is none)."""
    i = (pagina or "").find("<body")
    if i < 0:
        return trecho + (pagina or "")
    fim = pagina.find(">", i) + 1
    return pagina[:fim] + trecho + pagina[fim:]


def barras_do_relatorio(pagina, menu, contexto):
    """
    [F-512] The menu of the panel at the top of the report, then the title bar, as in the
    other screens, and the bars of the capture right below it.
    """
    topo = '<div class="sticky-wrapper">'
    pagina = pagina.replace(topo, menu + topo, 1)
    return pagina.replace(MARCA_BARRAS_DA_CAPTURA,
                          "<div class='si-contexto' style='margin:0 -20px 8px'>%s</div>" % contexto, 1)


def _nome_do_host(controller, agent_uuid):
    """Hostname of the agent for the breadcrumb, or the start of the uuid."""
    try:
        for a in controller.db.get_agents() or []:
            if a.get("uuid") == agent_uuid:
                return a.get("hostname") or agent_uuid[:8]
    except Exception:
        pass
    return agent_uuid[:8]


def captura_antes_do_cenario(historico, escolhido):
    """[F-495] For a scenario capture, the last capture before it that is not a scenario one."""
    if not escolhido or escolhido.get("capture_type") != "chaos":
        return None
    ts = real_tolerante(escolhido.get("timestamp"))
    antes = [c for c in historico or [] if real_tolerante(c.get("timestamp")) < ts
             and c.get("capture_type") != "chaos"]
    return max(antes, key=lambda c: real_tolerante(c.get("timestamp"))) if antes else None


def atalhos_de_comparacao(agent_uuid, escolhido, historico, estilo):
    """[F-495] (D-070) "Comparar com a anterior" and "Antes do cenario", with text."""
    ids = [c.get("id") for c in historico or []]
    try:
        pos = ids.index(escolhido.get("id"))
    except ValueError:
        pos = -1
    saida = ""
    if 0 <= pos < len(ids) - 1:
        dica = t("Comparar esta captura com a imediatamente anterior")
        saida += ("<a class='atalho-comparar' href='/diff/%s?a=%s&amp;b=%s' title='%s' style='%s;margin-left:12px'>"
                  "&#8646; %s</a>" % (_esc(agent_uuid), ids[pos + 1], escolhido.get("id"), _rot(dica), estilo,
                                      _esc(t("Comparar"))))
    antes = captura_antes_do_cenario(historico, escolhido)
    # The same pair as "Comparar" says nothing new (the previous one is already not a scenario one).
    if antes and not (0 <= pos < len(ids) - 1 and antes.get("id") == ids[pos + 1]):
        saida += ("<a class='atalho-antes-do-cenario' href='/diff/%s?a=%s&amp;b=%s' title='%s' "
                  "style='%s;margin-left:6px'>&#8646; %s</a>"
                  % (_esc(agent_uuid), antes.get("id"), escolhido.get("id"),
                     _esc(t("Comparar com a ultima captura antes do cenario de teste")), estilo,
                     _esc(t("Antes do cenario"))))
    saida += ("<a href='/history/%s' title='%s' style='%s;margin-left:6px'>%s</a>"
              % (_esc(agent_uuid), _esc(t("Todas as capturas deste agente e a comparacao entre quaisquer duas")),
                 estilo, _esc(t("capturas"))))
    return saida


def calendario_e_eventos_da_hora(agent_uuid, escolhido, estilo, instante=None):
    """
    [F-253] (D-070) The calendar of the host and the events of the hour of the capture.
    instante: the capture instant of the agent, when known (the collection otherwise).
    """
    momento = datetime.datetime.fromtimestamp(instante or real_tolerante(escolhido.get("timestamp")))
    return ("<a href='/calendario?agent=%s&amp;dia=%s' title='%s' style='%s;margin-left:12px'>&#128197; %s</a>"
            "<a href='/timeline?agent=%s&amp;dia=%s&amp;hora=%d' title='%s' style='%s;margin-left:6px'>"
            "&#128337; %s</a>"
            % (_esc(agent_uuid), momento.strftime("%Y-%m-%d"),
               _esc(t("Calendario deste host: capturas e eventos, nas duas abas")), estilo,
               _esc(t("Calendario deste host")),
               _esc(agent_uuid), momento.strftime("%Y-%m-%d"), momento.hour,
               _esc(t("Eventos da hora desta captura, na linha do tempo")), estilo,
               _esc(t("Eventos desta hora"))))


# The color goes in the link itself: the executive page has no link color of its own,
# and the breadcrumb came out dark blue on the dark background (seen on 2026-12-22).
_COR_LINK_TRILHA = "color:#4ec9b0;text-decoration:none"


def trilha_da_captura(agent_uuid, nome, escolhido, instante=None):
    """
    [F-253] (D-070) Breadcrumb host > day > hour > capture, each a link, and the
    "Ir para data e hora" field, which opens the capture at or before the instant.
    instante: the capture instant of the agent, the same the report bar shows; without
    it, the collection instant (seen on 2026-12-22: 06:18:34 here, 06:18:26 in the bar).
    """
    momento = datetime.datetime.fromtimestamp(instante or real_tolerante(escolhido.get("timestamp")))
    dia = momento.strftime("%Y-%m-%d")
    passos = [
        "<a href='/calendario?agent=%s' style='%s'>%s</a>" % (_esc(agent_uuid), _COR_LINK_TRILHA, _esc(nome)),
        "<a href='/calendario?agent=%s&amp;dia=%s' style='%s'>%s</a>" % (
            _esc(agent_uuid), dia, _COR_LINK_TRILHA, momento.strftime("%d/%m/%Y")),
        "<a href='/timeline?agent=%s&amp;dia=%s&amp;hora=%d' style='%s'>%02dh</a>" % (
            _esc(agent_uuid), dia, momento.hour, _COR_LINK_TRILHA, momento.hour),
        "<b>%s #%s %s</b>" % (_esc(t("captura")), _esc(escolhido.get("id")), momento.strftime("%H:%M:%S")),
    ]
    return ("<nav class='trilha' aria-label='%s' style='background:#161616;border-bottom:1px solid #2a2a2a;"
            "padding:4px 14px;font:11px sans-serif;color:#949494;display:flex;flex-wrap:wrap;gap:8px;"
            "align-items:center'>%s<form method='get' action='/agent/%s' style='margin-left:auto;display:flex;"
            "gap:6px;align-items:center'><label>%s <input type='datetime-local' name='quando' step='1' "
            "value='%s'></label><button type='submit' class='btn'>%s</button></form></nav>"
            % (_esc(t("Onde voce esta")), " &rsaquo; ".join(passos), _esc(agent_uuid), _esc(t("Ir para data e hora")),
               momento.strftime("%Y-%m-%dT%H:%M:%S"), _esc(t("abrir a captura mais proxima"))))


def abas_capturas_e_eventos(aba, agente=None):
    """
    [F-253] (D-070) The two tabs of the calendar: captures and events. Each keeps
    the host filter, so changing tab does not leave the host.
    """
    sufixo = ("?agent=%s" % _esc(agente)) if agente else ""
    abas = (("capturas", "/calendario", "Capturas"), ("eventos", "/timeline", "Eventos (linha do tempo)"))
    return ("<div class='abas-calendario' style='display:flex;gap:6px;margin:6px 0 10px'>%s</div>"
            % "".join("<a class='btn%s' href='%s%s'%s>%s</a>" % (
                " btn-ativo" if chave == aba else "", destino, sufixo,
                " aria-current='page'" if chave == aba else "", _esc(t(rotulo)))
                for chave, destino, rotulo in abas))


def _cabecalho_identidade(direita="", nome_tela=""):
    """
    Single header of the server screens.

    The same title, subtitle and version as the report. The version comes from the single source:
    whoever reads the screen needs to know which code produced it, and the panel cannot
    state a version different from the one the report states.
    """
    # Screen name next to the product, so the header says WHERE the analyst
    # is: "Sys-Inspector Manager" on the panel, "Linha do tempo" on the timeline. The
    # report stays plain "Sys-Inspector", because there the product name is the
    # mark of the document. The version always comes from the single source.
    nome = (" %s" % nome_tela) if nome_tela else ""
    # Brand symbol to the left of the two title lines, outside the menu.
    return ("<div class='hdr'><div class='title' style='display:flex;align-items:center'>%s<div>"
            "<h1>Sys-Inspector<b style='font-weight:600;color:#e0e0e0'>%s</b>"
            "<span>v%s</span></h1>"
            "<div class='subtitle'>OBSERVABILITY SUITE - Enterprise Forensic "
            "Report</div></div></div><div class='meta'>%s</div></div>"
            % (marca.simbolo(), nome, __version__, direita))


def _selo_attck(tecnica, texto=None):
    """
    ATT&CK technique as a clickable badge, with name and tactic in the tooltip.

    An identifier like "T1574.006" says nothing alone, and that is exactly
    how it showed outside the report ATT&CK tab. Here it carries the name of the
    technique, the tactic it belongs to and a sentence of what it means, besides the
    link to MITRE for whoever has connectivity. The catalogue is local, so
    reading works on an isolated network.
    """
    if not tecnica:
        return ""
    if not tecnica_valida(tecnica):
        # [F-708] Not an identifier of the catalogue: plain text, with no address built from it.
        return "<span class='attck' title='%s'>%s</span>" % (
            _esc(t("Identificador fora do formato do ATT&CK, mostrado como veio na captura.")),
            _esc(str(texto or tecnica)[:40]))
    dados = describe(tecnica)
    if dados:
        nome, tatica, resumo = dados
        titulo = "%s\n%s: %s\n\n%s" % (nome, t("Tatica"), tatica, t(resumo))
    else:
        # A technique without an entry: it shows anyway, and the tooltip says why.
        titulo = t("Tecnica sem verbete no catalogo local desta versao: o formato e o do ATT&CK, e a "
                   "existencia dela nao foi conferida.")
    return ("<a class='attck' target='_blank' rel='noopener' href='%s' "
            "title='%s'>%s</a>"
            % (_esc(technique_url(tecnica)), _rot(titulo), _esc(texto or tecnica)))


def _bolha_ajuda(titulo, conteudo):
    """Help bubble in the same design as the "?" of the process tree."""
    return ("<span class='ajuda'><span class='icone' role='button' "
            "tabindex='0' aria-expanded='false' title='Ajuda' "
            "onclick=\"alternarAjuda(this)\" "
            "onkeydown=\"teclaAjuda(event, this)\">?</span>"
            "<span class='balao' role='dialog'>"
            "<span class='fechar-ajuda' role='button' tabindex='0' title='Fechar' "
            "onclick=\"alternarAjuda(this.closest('.ajuda').firstChild, false)\" "
            "onkeydown=\"if(event.key==='Enter'||event.key===' '){event.preventDefault();"
            "alternarAjuda(this.closest('.ajuda').firstChild, false);}\""
            ">&#10005;</span>"
            "<b style='color:#4ec9b0;font-size:11px'>%s</b>%s</span></span>"
            % (_rot(titulo), conteudo))


# [UX-011] Help bubble functions, delivered together with JS_ACOES_POST on
# all screens. Esc closes the open one.
JS_AJUDA = (
    "<script>"
    "function alternarAjuda(icone, abrir){"
    "var caixa = icone.parentNode;"
    "var abre = (abrir === undefined) ? !caixa.classList.contains('aberta') : abrir;"
    "document.querySelectorAll('.ajuda.aberta').forEach(function(a){"
    "a.classList.remove('aberta');a.firstChild.setAttribute('aria-expanded','false');});"
    "if (abre) { caixa.classList.add('aberta'); icone.setAttribute('aria-expanded','true');"
    # [AUD-129] A balloon that would go out on the left (icon near the margin) opens
    # to the right; it never exceeds the window width.
    "var b = caixa.querySelector('.balao'); if (b) { b.style.left = ''; b.style.right = '';"
    "b.style.maxWidth = (window.innerWidth - 24) + 'px';"
    "var r = b.getBoundingClientRect(); if (r.left < 8) { b.style.right = 'auto'; b.style.left = '0'; } } }"
    "}"
    "function teclaAjuda(e, icone){"
    "if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); alternarAjuda(icone); }"
    "else if (e.key === 'Escape') { alternarAjuda(icone, false); }"
    "}"
    "document.addEventListener('keydown', function(e){"
    "if (e.key === 'Escape') { document.querySelectorAll('.ajuda.aberta')"
    ".forEach(function(a){ alternarAjuda(a.firstChild, false); }); }"
    "});"
    "</script>")


def celulas_recortaveis(linha):
    """
    [UX-028, revised on 2026-12-03] Wraps the content of each cell of the
    Hosts row in a 'cel' block, which collapsed mode cuts at the height of one
    line: each column shows its first line (name, IP, severity,
    last contact, state, buttons) and the rest comes back on expanding.
    """
    # [AUD-155] Only the cells of the row itself: a table nested inside
    # a cell stays intact (the <table> depth is counted).
    partes, nivel, pos = [], 0, 0
    for m in re.finditer(r"<(/?)(table|td)\b[^>]*>", linha, re.IGNORECASE):
        fecha, tag = m.group(1) == "/", m.group(2).lower()
        if tag == "table":
            nivel += -1 if fecha else 1
            continue
        if nivel:
            continue
        partes.append(linha[pos:m.start()])
        partes.append("</div></td>" if fecha else m.group(0) + "<div class='cel'>")
        pos = m.end()
    partes.append(linha[pos:])
    return "".join(partes)


# [UX-036] Timeline: rows per page, filter bar stuck to the
# top (below the top bar) and a click on a row or card opening the destination.
POR_PAGINA_TIMELINE = 50
# [F-494] Ceiling of events read for one slice (an hour or a band of 10 minutes).
# Measured on 2026-12-22: the busiest hour of the lab (fedora45.lab, 12/12, 06h) has
# 12,802 events.
LIMITE_DO_TRECHO = 20000


def contar_por_trecho(instantes, inicio):
    """[F-494] Events of an hour in six bands of 10 minutes: [n0, ..., n5]."""
    contagem = [0] * 6
    for ts in instantes:
        try:
            i = int((float(ts) - inicio) // 600)
        except (TypeError, ValueError):
            continue
        if 0 <= i < 6:
            contagem[i] += 1
    return contagem


def render_trechos(contagem, hora, escolhido, link):
    """[F-494] Band selector inside the chosen hour: the whole hour or 10 minutes."""
    botoes = ["<a class='btn%s' href='%s'>%s (%d)</a>" % (
        " btn-ativo" if escolhido is None else "", _esc(link(None)), _esc(t("hora inteira")), sum(contagem))]
    for i, n in enumerate(contagem):
        botoes.append("<a class='btn%s' href='%s' title='%s'>%02d:%02d (%d)</a>" % (
            " btn-ativo" if escolhido == i else "", _esc(link(i)),
            _esc(t("Eventos deste trecho de 10 minutos")), hora, i * 10, n))
    return ("<div class='faixa-trechos' style='margin:6px 0;font-size:11px'><span style='color:#949494'>%s</span> %s"
            "</div>" % (_esc(t("Trecho:")), " ".join(botoes)))


CSS_TIMELINE = (
    ".barra-filtros-timeline{position:sticky;top:var(--si-menu-altura,34px);z-index:20;"
    "display:flex;flex-wrap:wrap;gap:12px;align-items:center;background:#121212;"
    "padding:6px 0;margin-bottom:8px;border-bottom:1px solid #2a2a2a;font-size:12px;"
    "color:#aaa}"
    ".barra-filtros-timeline .btn{padding:3px 12px;cursor:pointer;background:transparent}"
    ".paginacao{margin:10px 0;font-size:12px;color:#aaa;display:flex;gap:10px;"
    "align-items:center}"
    "tr.linha-clicavel,.cartao-leitura[data-href]{cursor:pointer}"
    "tr.linha-clicavel:hover td{background:#2a2d2e}")
JS_LINHA_CLICAVEL = (
    "<script>document.addEventListener('click',function(ev){"
    "if(ev.target.closest('a,button,input,select,summary,details'))return;"
    "var el=ev.target.closest('[data-href]');if(!el)return;"
    "var d=el.getAttribute('data-href');if(d&&d.charAt(0)==='/'&&d.charAt(1)!=='/')"
    "location.href=d;});</script>")


def hosts_da_conclusao(conclusao):
    """UUIDs of the hosts cited in the evidence of a correlation conclusion."""
    evid = getattr(conclusao, "evidence", None) or {}
    hosts = []
    for chave in ("hosts", "host", "agente"):
        valor = evid.get(chave)
        for h in (valor if isinstance(valor, (list, tuple)) else [valor]):
            if h and isinstance(h, str) and h not in hosts and id_valido(h):
                hosts.append(h)
    return hosts


def _celula_segundos(valor):
    """60px <td>: an integer becomes 'Ns' with data-sort; text stays as it came."""
    if isinstance(valor, int):
        return "<td style='width:60px' data-sort='%d'>%ds</td>" % (valor, valor)
    return "<td style='width:60px' data-sort='-1'>%s</td>" % valor


def abas_do_calendario(mes_html, hosts_html):
    """
    [UX-042] Month calendar and Hosts in the month as tabs, side by side; without the
    hosts list (calendar of a single host), only the calendar.
    """
    if not hosts_html:
        return mes_html
    return ("<div class='si-abas' role='tablist' style='display:flex;gap:6px;margin:8px 0'>"
            "<button type='button' class='btn btn-ativo' role='tab' aria-selected='true' "
            "data-aba='cal-mes'>%s</button>"
            "<button type='button' class='btn' role='tab' aria-selected='false' "
            "data-aba='cal-hosts'>%s</button></div>"
            "<div id='cal-mes' class='si-aba'>%s</div>"
            "<div id='cal-hosts' class='si-aba' hidden>%s</div>"
            "<script>(function(){var bs=[].slice.call(document.querySelectorAll('.si-abas [data-aba]'));"
            "function abre(id){bs.forEach(function(b){var on=b.getAttribute('data-aba')===id;"
            "b.classList.toggle('btn-ativo',on);b.setAttribute('aria-selected',on?'true':'false');"
            "document.getElementById(b.getAttribute('data-aba')).hidden=!on;});"
            "try{sessionStorage.setItem('si-cal-aba',id)}catch(e){}}"
            "bs.forEach(function(b){b.addEventListener('click',function(){abre(b.getAttribute('data-aba'))})});"
            "var g=null;try{g=sessionStorage.getItem('si-cal-aba')}catch(e){}"
            "if(g&&document.getElementById(g))abre(g);})();</script>"
            % (_esc(t("Calendario do mes")), _esc(t("Hosts no mes")), mes_html, hosts_html))


def resumo_por_host(itens, minutos_do_mes=44640):
    """[UX-036] Calendar of all hosts: one collapsed block per host.

    The header carries the number of captures, the worst severity seen and the
    shortcut to the most recent capture; the body leads to the calendar and the
    timeline of that host.
    """
    grupos = {}
    for it in itens or []:
        u = it.get("agent_uuid")
        if u and id_valido(u):
            grupos.setdefault(u, []).append(it)
    if not grupos:
        return ""
    ordem = ("Critical", "High", "Medium", "Low")
    blocos = []
    for u, lista in sorted(grupos.items(),
                           key=lambda kv: str(kv[1][0].get("host") or kv[0]).lower()):
        pior = ""
        for s_ in ordem:
            if any((i.get("sev") or {}).get(s_) for i in lista):
                pior = s_
                break
        ultima = max(lista, key=lambda i: i.get("captured_at") or 0)
        cor = risk.CORES.get(pior, "#6bcB77") if pior else "#555"
        blocos.append(
            "<details class='cal-host'><summary><b>%s</b> &middot; %d %s &middot; "
            "%s <span style='color:%s'>%s</span> &middot; "
            "<a href='/agent/%s?capture=%s'>%s #%s</a></summary>"
            "<div style='padding:4px 0 8px 16px;font-size:12px;color:#aaa'>"
            "<a href='/calendario?agent=%s'>%s</a> &middot; "
            "<a href='/timeline?agent=%s&amp;min=%d'>%s</a></div></details>"
            % (_esc(lista[0].get("host") or u), len(lista), _esc(t("capturas")),
               _esc(t("pior severidade:")), cor,
               _esc(t(NOME_DA_SEVERIDADE.get(pior, pior))) if pior else _esc(t("sem achados")),
               _esc(u), _esc(ultima.get("id")), _esc(t("ultima captura")),
               _esc(ultima.get("id")),
               _esc(u), _esc(t("calendario deste host")),
               _esc(u), minutos_do_mes, _esc(t("linha do tempo deste host"))))
    # [UX-042] Links in the theme color, not the browser default blue.
    return ("<style>.cal-host a{color:#4ec9b0;text-decoration:none}"
            ".cal-host a:hover{text-decoration:underline}</style>"
            "<h3 style='font-size:14px;margin:14px 0 4px'>%s</h3>"
            "<p style='color:#a0a0a0;font-size:12px;margin:0 0 6px'>%s</p>%s"
            % (_esc(t("Hosts neste mes")),
               _esc(t("Clique no host para abrir o resumo; o atalho leva a captura mais "
                      "recente dele.")), "".join(blocos)))


# [UX-037] Health screen: summary cards, contact table and metrics.
CSS_SAUDE = (
    ".saude-cartoes{display:flex;flex-wrap:wrap;gap:10px;margin:4px 0 14px}"
    ".saude-cartao{background:#1e1e1e;border:1px solid #333;border-radius:6px;"
    "padding:8px 12px;min-width:170px;flex:1}"
    ".saude-cartao .rot{color:#949494;font-size:11px;text-transform:uppercase;letter-spacing:.4px}"
    ".saude-cartao .val{font-size:20px;color:#e0e0e0;margin-top:2px}"
    ".saude-cartao .det{color:#a0a0a0;font-size:11px;margin-top:2px}"
    ".saude-titulo{font-size:14px;font-weight:400;margin:10px 0 6px;color:#ccc}"
    ".saude-tabela{border-collapse:collapse;width:100%;font-size:12px}"
    ".saude-tabela th{text-align:left;color:#949494;font-weight:400;font-size:11px;"
    "border-bottom:1px solid #333;padding:4px 8px}"
    ".saude-tabela td{border-bottom:1px solid #2a2a2a;padding:4px 8px;color:#ccc}"
    ".saude-tabela a{color:#4ec9b0;text-decoration:none}"
    ".saude-estado.ok{color:#51cf66}.saude-estado.mudo{color:#ff6b6b}"
    ".saude-fraco{color:#949494;font-size:11px}"
    ".saude-mono{font-family:monospace}.saude-num{text-align:right;white-space:nowrap}"
    ".saude-tecnicas{margin-top:18px}.saude-tecnicas>summary{cursor:pointer;color:#aaa;"
    "font-size:12px}")


def cartoes_da_saude(metricas):
    """Summary cards of the Health screen, read from the metrics list."""
    from src.core.metricas import PREFIXO

    def valor(nome, **rotulos):
        for m in metricas:
            if m.nome == PREFIXO + nome and all(m.rotulos.get(k) == v for k, v in rotulos.items()):
                return m.valor
        return None

    def cartao(rotulo, val, det=""):
        return ("<div class='saude-cartao'><div class='rot'>%s</div><div class='val'>%s</div>"
                "<div class='det'>%s</div></div>" % (_rot(rotulo), val, det))
    inicio = valor("start_time_seconds")
    versao = next((m.rotulos.get("version") for m in metricas if m.nome == PREFIXO + "build_info"), "")
    saida = cartao(t("Servidor"), _esc(versao or t("nao informada")),
                   _esc("%s %s" % (t("no ar ha"), _dur_humana(time.time() - inicio)))
                   if inicio else "")
    on, off = valor("agents", state="online"), valor("agents", state="offline")
    saida += cartao(t("Agentes"), "%d / %d" % (on or 0, (on or 0) + (off or 0)),
                    _esc("%d %s, %d %s" % (on or 0, t("ativos"), off or 0, t("mudos"))))
    partes = []
    for s_ in ("Critical", "High", "Medium", "Low"):
        n = valor("findings", severity=s_)
        partes.append("<span style='color:%s'>%s %d</span>"
                      % (risk.CORES.get(s_, "#888"), _esc(t(NOME_DA_SEVERIDADE[s_])), n or 0))
    saida += cartao(t("Achados (ultima captura de cada host)"), " ".join(partes[:2]),
                    " ".join(partes[2:]))
    cap = valor("captures")
    pend, falha = valor("ingest_queue", state="pending"), valor("ingest_queue", state="failed")
    esgotadas = valor("ingest_queue", state="exhausted")
    fila = _esc("%s: %d %s, %d %s" % (t("fila de ingestao"), pend or 0, t("pendentes"),
                                      falha or 0, t("com falha")))
    if esgotadas:
        fila += "<br><span class='saude-estado mudo'>%s</span>" % _esc(
            t("%d sem gravar, com as tentativas esgotadas") % esgotadas)
    incompletas = valor("ingest_queue", state="exhausted_stored")
    if incompletas:
        fila += "<br><span class='saude-estado mudo'>%s</span>" % _esc(
            t("%d gravadas, com etapa pendente e as tentativas esgotadas") % incompletas)
    saida += cartao(t("Capturas guardadas"), "%d" % (cap or 0), fila)
    enviados = valor("siem_events_sent_total")
    if enviados is None:
        saida += cartao(t("SIEM"), _esc(t("desligado")))
    else:
        saida += cartao(t("SIEM"), "%d" % enviados,
                        _esc("%s, %d %s, %d %s" % (t("eventos enviados"),
                                                   valor("siem_send_errors_total") or 0,
                                                   t("erros"),
                                                   valor("siem_events_dropped_total") or 0,
                                                   t("descartados"))))
    tam, livre = valor("database_size_bytes"), valor("disk_free_bytes")
    saida += cartao(t("Banco"), _esc("%.1f MB" % (tam / 1048576.0)) if tam is not None else _esc(t("nao medido")),
                    _esc("%s: %.1f GB" % (t("livre no disco"), livre / 1073741824.0))
                    if livre is not None else "")
    return "<div class='saude-cartoes'>%s</div>" % saida


def faixas_agrupadas(faixas, limite=2):
    """
    [UX-030] Scenario bands at the top of Hosts: up to 'limite' show as
    they are; more than that become a collapsible bar with the count.
    """
    if len(faixas) <= limite:
        return "".join(faixas)
    # [UX-032] The label follows the state: expand when closed, collapse when open.
    return ("<style>details.faixas-agrupadas .qd-aberto{display:none}"
            "details.faixas-agrupadas[open] .qd-aberto{display:inline}"
            "details.faixas-agrupadas[open] .qd-fechado{display:none}</style>"
            "<details class='faixas-agrupadas'><summary style='cursor:pointer;color:#ffd166;"
            "font-size:12px'>%d cenarios pendentes ou em andamento: "
            "<span class='qd-fechado'>expandir</span><span class='qd-aberto'>recolher</span>"
            "</summary>%s</details>" % (len(faixas), "".join(faixas)))


def _celulas_do_agente(info, uuid=""):
    """[UX-042] Host, IP and ID of an agent of the hosts (info may be None)."""
    info = info or {}
    uuid = info.get("uuid") or uuid or ""
    return estilo_comum.celulas_do_host(info.get("hostname"), info.get("ip_address"), uuid,
                                        fqdn=info.get("fqdn"))


def _celulas_da_data(epoch):
    """[UX-042] Request (local) and Request (UTC) in two 12px cells, sortable."""
    try:
        valor = float(epoch)
    except (TypeError, ValueError):
        return ("<td class='si-data' data-sort='0' style='color:#949494'>sem data</td>"
                "<td class='si-data' data-sort='0'></td>")
    return ("<td class='si-data' data-sort='%.3f'>%s</td>"
            "<td class='si-data' data-sort='%.3f' style='color:#949494'>%s</td>"
            % (valor, datetime.datetime.fromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S"),
               valor, datetime.datetime.utcfromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S")))


def _identifica_agente(info, uuid="", compacto=False):
    """
    An agent identified by name, and not by eight digits of UUID.

    The UUID is the correct technical identity and stays on the screen, but it does not
    answer the question asked when reading a command log: on WHICH
    machine did this happen. A piece of UUID forces searching on another
    screen, and in a report forces the reader to do the matching alone.

    The three names show together on purpose: the same host shows with
    different names in different systems, and the address changes without the host changing.

    PARAMETER info: agent dict coming from the hosts (may be None if it has not
                    reported yet; in that case only the UUID is known, and the screen says
                    so instead of leaving the cell empty).
    """
    info = info or {}
    uuid = info.get("uuid") or uuid or ""
    host = info.get("hostname")
    fqdn = info.get("fqdn")
    ip = info.get("ip_address")

    if compacto:
        # [UX-030] One line: name, address and the short UUID (the full one, and the
        # FQDN, in the balloon), so the table does not stack three lines per host.
        titulo = " | ".join(x for x in (fqdn, ip, uuid) if x)
        return ("<span title='%s'><b style='color:#4ec9b0'>%s</b>%s "
                "<code style='color:#949494;font-size:10px'>%s</code></span>"
                % (_rot(titulo), _esc(host or t("agente ainda nao identificado")),
                   (" <span style='color:#949494;font-size:11px'>&middot; %s</span>" % _esc(ip))
                   if ip else "", _esc(uuid[:8])))
    if not host:
        return ("<span style='color:#949494'>%s</span>"
                "<div style='color:#949494;font-family:monospace;font-size:10px'>"
                "%s</div>" % (_esc(t("agente ainda nao identificado")), _esc(uuid)))

    detalhe = []
    if fqdn and fqdn != host:
        detalhe.append(_esc(fqdn))
    if ip:
        detalhe.append(_esc(ip))

    return ("<b style='color:#4ec9b0'>%s</b>"
            "<div style='color:#949494;font-size:10px'>%s</div>"
            "<div style='color:#949494;font-family:monospace;font-size:10px'>%s"
            "</div>"
            % (_esc(host), " &middot; ".join(detalhe) or "sem FQDN e sem IP", _esc(uuid)))


def _legenda_risco():
    """
    What the risk scale means, written from the table itself.

    Generated from `risk.SINAIS` on purpose: a legend kept by hand next to the
    table would be a second source of the same fact, and the two would diverge the
    first time a new signal came in. It is the same failure that already showed in the
    tag_map and in the scenario artifacts list.
    """
    itens = ""
    for _bit, _chave, rotulo, severidade, explicacao in risk.SINAIS:
        itens += ("<div style='margin:3px 0'>"
                  "<span style='display:inline-block;width:74px;color:%s;"
                  "font-size:10px;font-weight:bold'>%s</span>"
                  "<span style='color:#bbb;font-size:11px'>%s</span>"
                  "<span style='color:#949494;font-size:11px'>: %s</span>"
                  "</div>"
                  % (risk.CORES.get(severidade, "#888"), _rot(severidade),
                     _rot(rotulo), _rot(explicacao)))

    return ("<div style='background:#1a1a1a;border-left:3px solid #333;"
            "padding:12px 16px;margin-top:8px'>"
            "<p style='color:#a0a0a0;font-size:11px;margin:0 0 10px'>"
            "O numero ao lado do rotulo e um campo de bits: cada bit e um sinal "
            "observado, e o valor em si nao mede gravidade. O nivel exibido e o "
            "maior entre os sinais presentes, elevado um degrau quando dois ou "
            "mais sinais de peso coincidem no mesmo processo.</p>%s</div>"
            % itens)


def _ajuda_risco():
    """The risk legend in the "?" bubble, the same way the tree explains it."""
    return _bolha_ajuda("Sinais do anomaly score (campo de bits)",
                        _legenda_risco())


MAX_CRUZAMENTOS_GUARDADOS = 20
# [AUD-095] The server serves each request in a thread: building the sources and
# the crossing cache go through this lock.
_TRAVA_DAS_FONTES = threading.RLock()


def fontes_de_vulnerabilidade(controller):
    """The sources kept by the server, in <estado_dir>/vuln, or None."""
    estado = getattr(getattr(controller, "db", None), "estado_dir", None)
    if not estado:
        return None
    with _TRAVA_DAS_FONTES:
        fontes = getattr(controller, "_fontes_vuln", None)
        if fontes is None:
            fontes = vulndb.Fontes(os.path.join(estado, "vuln"))
            controller._fontes_vuln = fontes
    return fontes


def vulnerabilidades_da_captura(controller, snap_id, bloco_pacotes, kernel=None):
    """
    vulndb.cruzar of the capture, kept per capture and sources version: the
    evaluation of the whole OVAL costs seconds, and the same capture is opened
    several times (screen, file, executive). A failure becomes a written state,
    never an exception in the report.
    """
    fontes = fontes_de_vulnerabilidade(controller)
    if fontes is None:
        return None
    try:
        manifesto = fontes.manifesto()
        chave = (snap_id, tuple(sorted((k, v.get("sha256")) for k, v in manifesto.items())))
        with _TRAVA_DAS_FONTES:
            guardados = getattr(controller, "_cruzamentos", None)
            if guardados is None:
                guardados = controller._cruzamentos = {}
            pronto = guardados.get(chave)
        if pronto is not None:
            return pronto
        # The crossing runs outside the lock (it costs seconds); two requests for the
        # same capture at the same time compute twice and store the same thing.
        resultado = vulndb.cruzar(bloco_pacotes, fontes, getattr(controller, "config", None), kernel=kernel)
        with _TRAVA_DAS_FONTES:
            while len(guardados) >= MAX_CRUZAMENTOS_GUARDADOS:
                guardados.pop(next(iter(guardados)))
            guardados[chave] = resultado
        return resultado
    except Exception as exc:
        logging.getLogger("ServerCtrl").error("Cruzamento de vulnerabilidades falhou: %s", exc)
        return {"situacao": "falha ao avaliar: %s" % exc, "linhas": []}


def fontes_de_controles(controller):
    """[C-183] The server controls bases, in <estado_dir>/controles, or None."""
    estado = getattr(getattr(controller, "db", None), "estado_dir", None)
    if not estado:
        return None
    from src.core import controls
    with _TRAVA_DAS_FONTES:
        fontes = getattr(controller, "_fontes_controles", None)
        if fontes is None:
            fontes = controls.FontesDeControles(os.path.join(estado, "controles"))
            controller._fontes_controles = fontes
    return fontes


def controles_da_captura(controller, findings):
    """
    [C-183] controls.cruzar of the ATT&CK techniques of the capture. It is an index
    read, with no cost that calls for a per-capture cache; a failure becomes a written state.
    """
    from src.core import controls
    from src.core.attack import used_techniques
    try:
        return controls.cruzar(used_techniques(findings), fontes_de_controles(controller))
    except Exception as exc:
        logging.getLogger("ServerCtrl").error("Cruzamento de controles falhou: %s", exc)
        return {"situacao": "falha ao avaliar: %s" % exc, "tecnicas": []}


# ------------------------------------------------------------------------------
# [D-040] SBOM of the capture and [C-069, C-183] sources state screen
# ------------------------------------------------------------------------------
FORMATOS_SBOM = ("cyclonedx", "spdx")


_PERFIL_SCAP = re.compile(r"^[A-Za-z0-9_.-]{1,120}\Z")


def perfil_scap_pedido(caminho, config):
    """
    [C-061] OpenSCAP profile: the query one (?perfil=), else the server
    configuration one (scap.profile), else 'standard'. Out of format, the default.
    """
    padrao = str(((config or {}).get("scap") or {}).get("profile") or "standard")
    if not _PERFIL_SCAP.match(padrao):
        padrao = "standard"
    consulta = urlparse.parse_qs(urlparse.urlparse(caminho or "").query)
    pedido = (consulta.get("perfil") or [padrao])[0]
    return pedido if _PERFIL_SCAP.match(pedido or "") else padrao


def _lista_de_regras(nomes, teto=60):
    """Rules in <code>, with the excess declared."""
    if not nomes:
        return "nenhuma"
    texto = ", ".join("<code>%s</code>" % _esc(n) for n in nomes[:teto])
    if len(nomes) > teto:
        texto += " (e mais %d)" % (len(nomes) - teto)
    return texto


def _falhas_da_rodada(rodada):
    """Violated rules (fail and error) of the run count."""
    contagem = (rodada.get("resumo") or {}).get("contagem") or {}
    return sum(int(contagem.get(k) or 0) for k in ("fail", "error"))


_RESULTADO_SCAP = re.compile(r"^(avaliacao (?:falhou|nao executada|nao_executado|concluida)): (.*)$",
                             re.S)


def _resultado_scap_no_idioma(texto):
    """
    [F-480] Result of the 'scap' request the agent returns in Portuguese
    ("avaliacao falhou: <motivo>"): label and reason through the catalogue, each one.
    """
    m = _RESULTADO_SCAP.match(texto or "")
    if not m:
        return traduzir_frase(texto)
    rotulo = m.group(1).replace("nao_executado", "nao executada")
    return "%s: %s" % (traduzir_frase(rotulo), traduzir_frase(m.group(2)))


def _detalhe_scap_no_idioma(detalhe):
    """[AUD-221] Whole result (reason and, if any, how to fix) in the language."""
    motivo, sep, como = (detalhe or "").partition(". Como resolver: ")
    texto = _resultado_scap_no_idioma(motivo)
    if sep:
        texto += ". %s %s" % (t("Como resolver:"), traduzir_frase(como))
    return texto


def _resultado_do_comando(pedido):
    """[F-514] What the agent answered to a request, in the language of the screen."""
    texto = str(pedido.get("result") or "").strip()
    return _detalhe_scap_no_idioma(texto) if pedido.get("command") == "scap" else traduzir_frase(texto)


def estado_do_ultimo_pedido_scap(pedidos):
    """
    [AUD-136, UX-029] Line with the state of the last 'scap' request of the agent
    (waiting, delivered, failed), so the Evaluate now button gets feedback.
    """
    scap_pedidos = [p for p in (pedidos or []) if p.get("command") == "scap"]
    if not scap_pedidos:
        return ""
    p = max(scap_pedidos, key=lambda x: x.get("id") or 0)
    estado = str(p.get("status") or "")
    cor = {"PENDING": "#ffd166", "SENT": "#4ec9b0", "DONE": "#6bcb77",
           "FAILED": "#ff4d4d"}.get(estado, "#a0a0a0")
    detalhe = p.get("result") or ""
    # [AUD-221] Labels and the agent result (in Portuguese) in the request language.
    linha = ("<p style='color:%s'>%s <b>%s</b>%s</p>"
             % (cor, _esc(t("Ultimo pedido de avaliacao:")), _rot(estado or t("sem estado")),
                (": %s" % _esc(_detalhe_scap_no_idioma(detalhe))) if detalhe else ""))
    if estado == "FAILED":
        motivo, _sep, como = detalhe.partition(". Como resolver: ")
        motivo, como = _resultado_scap_no_idioma(motivo), traduzir_frase(como)
        linha += ("<div class='scap-falha' style='border:1px solid #ff4d4d;background:#3a1d1d;"
                  "padding:8px 12px;margin:6px 0;border-radius:4px'><b style='color:#ff4d4d'>"
                  "%s</b><br>%s%s</div>"
                  % (_esc(t("A avaliacao nao rodou.")),
                     _esc(t("Motivo exato: %s") % (motivo or t("o agente nao informou o motivo"))),
                     ("<br>%s <code>%s</code>" % (_esc(t("Como resolver:")), _rot(como))) if como else ""))
    return linha


def _selo_de_capacidade(ok, texto, titulo):
    """Green (present) or red (missing) badge of the Detection column."""
    cor = "#6bcB77" if ok else "#ff4d4d"
    return ("<span title='%s' style='border:1px solid %s;color:%s;"
            "border-radius:3px;padding:1px 6px;font-size:10px;"
            "margin-right:4px'>%s</span>" % (_rot(titulo), cor, cor, texto))


def corpo_da_conformidade_geral(agentes, rodadas, pedidos):
    """
    /conformidade screen: all hosts, how many OpenSCAP evaluations
    each one has, the last one (date, profile, failed rules), the last request and the
    reason when it failed. A finished run comes from scap_runs; a request that
    failed (no oscap, no content, nonexistent profile) only exists in the queue.
    """
    por_agente = {}
    for r in rodadas or []:
        por_agente.setdefault(r.get("agent_uuid"), []).append(r)
    ultimo_pedido = {}
    for p in pedidos or []:
        if p.get("command") != "scap":
            continue
        atual = ultimo_pedido.get(p.get("agent_uuid"))
        if atual is None or (p.get("id") or 0) > (atual.get("id") or 0):
            ultimo_pedido[p.get("agent_uuid")] = p
    linhas, com, sem, falhou = "", 0, 0, 0
    for a in agentes or []:
        uuid = a.get("uuid") or ""
        dele = sorted(por_agente.get(uuid) or [], key=lambda r: (r.get("ts") or 0, r.get("id") or 0),
                      reverse=True)
        pedido = ultimo_pedido.get(uuid) or {}
        estado = str(pedido.get("status") or "")
        if dele:
            com += 1
            ultima = dele[0]
            resumo = ultima.get("resumo") or {}
            contagem = resumo.get("contagem") or {}
            falhas = sum(int(contagem.get(k) or 0) for k in ("fail", "error"))
            datas = _celulas_da_data(ultima.get("ts"))
            perfil = "<code>%s</code>" % _esc(ultima.get("perfil") or resumo.get("perfil") or "?")
            if resumo.get("perfil_pedido"):
                perfil += ("<div style='color:#949494;font-size:10px'>%s</div>"
                           % _esc(t("no lugar de %s, ausente no conteudo do host") % resumo["perfil_pedido"]))
            # [REV-038] "0" alone looked the same for 3 rules and for hundreds:
            # the cell also says how many rules were evaluated.
            avaliadas = sum(int(v or 0) for k, v in contagem.items()
                            if k not in ("notselected", "notapplicable", "notchecked"))
            celula_falhas = t("%d de %d avaliadas") % (falhas, avaliadas)
        else:
            sem += 1
            datas = ("<td colspan='4' style='color:#949494;font-size:11px'>%s</td>"
                     % _esc(t("nenhuma avaliacao")))
            perfil = celula_falhas = None
        if estado == "FAILED":
            falhou += 1
            motivo = _detalhe_scap_no_idioma(pedido.get("result") or "")
            situacao = ("<span style='color:#ff4d4d'>%s</span><div style='color:#c8d6e5;font-size:10px'>"
                        "%s</div>" % (_esc(t("falhou")), texto_cortado(motivo, 600)))
        elif estado:
            situacao = "<span style='color:#a0a0a0'>%s</span>" % _rot(estado)
        else:
            situacao = "<span style='color:#949494'>%s</span>" % _esc(t("nenhum pedido"))
        # Without evaluation, the "nenhuma avaliacao" cell covers date, profile and failures (D-020).
        meio = datas if perfil is None else ("%s<td>%s</td><td style='text-align:right'>%s</td>"
                                             % (datas, perfil, _rot(celula_falhas)))
        linhas += ("<tr class='item'>%s<td style='text-align:right'>%d</td>%s"
                   "<td class='si-quebra'>%s</td>"
                   "<td><a class='btn' href='/conformidade/%s'>%s</a></td></tr>"
                   % (_celulas_do_agente(a, uuid), len(dele), meio, situacao,
                      _esc(uuid), _esc(t("Abrir"))))
    if not linhas:
        linhas = ("<tr><td colspan='10' style='color:#a0a0a0;padding:20px'>%s</td></tr>"
                  % _esc(t("Nenhum agente registrado.")))
    return ("<p style='color:#999;font-size:12px'>%s</p>"
            "<p style='font-size:12px'>%s</p>"
            "<table class='si-ordenavel'><thead><tr><th>Host</th><th>IP</th><th>ID</th>"
            "<th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th></th></tr></thead>"
            "<tbody>%s</tbody></table>"
            % (_esc(t("Avaliacoes do OpenSCAP de todos os hosts: quantas cada um tem, a ultima e o "
                      "ultimo pedido. Pedido que falhou (sem oscap, sem conteudo SCAP, perfil "
                      "inexistente) aparece com o motivo; a avaliacao se pede na pagina do host.")),
               _esc(t("%d host(s) com avaliacao, %d sem avaliacao, %d com o ultimo pedido falhado.")
                    % (com, sem, falhou)),
               _esc(t("Avaliacoes")), _esc(t("Ultima (Local)")), _esc(t("Ultima (UTC)")),
               _esc(t("Perfil")), _esc(t("Regras com falha")), _esc(t("Ultimo pedido")), linhas))


def corpo_das_capacidades(agentes, capacidades):
    """
    Body of the Capabilities screen: what each host can measure and exercise.
    [AUD-221] All text through the catalogue, in the request language; host data
    (system, kernel, package name) stays as it came.
    """
    from src.core import pacotes_requisitos
    linhas = ""
    for a in agentes:
        uuid = a.get("uuid") or ""
        caps = capacidades.get(uuid) or {}
        detectar = caps.get("detect") or {}
        faltando = missing_for_scenarios(caps)
        if not caps:
            deteccao = ("<span style='color:#a0a0a0;font-size:11px'>%s</span>"
                        % _esc(t("ainda nao reportou (agente anterior a esta versao)")))
        else:
            deteccao = (
                _selo_de_capacidade(detectar.get("ebpf"), "eBPF",
                                    t("Sem eBPF a captura se reduz ao que /proc mostra"))
                + _selo_de_capacidade(detectar.get("btf"), "BTF",
                                      t("BTF no kernel permite o motor CO-RE"))
                + _selo_de_capacidade(detectar.get("root"), "root",
                                      t("Sem privilegio o relatorio sai incompleto sem erro aparente"))
                + _selo_de_capacidade(detectar.get("cgroup_v2"), "cgroup2",
                                      t("Muda como conteiner e limite de recurso sao identificados")))
        if not caps:
            # D-020: a loose dash does not say whether it is empty or not measured (AUD-036B).
            cenario = ("<span style='color:#949494;font-size:11px'>%s</span>"
                       % _esc(t("capacidades nao informadas pelo agente")))
        elif faltando:
            cenario = ("<span style='color:#ffd166;font-size:11px'>%s</span><ul class='como-instalar' "
                       "style='font-size:10px;color:#c8d6e5;margin:2px 0 0 14px;padding:0'>%s</ul>"
                       % (_esc(t("limitado: falta %s") % ", ".join(faltando)), "".join(
                           "<li>%s</li>" % _rot(pacotes_requisitos.instrucao(f, a.get("os_info")))
                           for f in faltando)))
        else:
            cenario = "<span style='color:#6bcB77;font-size:11px'>%s</span>" % _esc(t("completo"))
        linhas += ("<tr class='item'>%s"
                   "<td style='color:#949494;font-size:11px'>%s"
                   "<div style='color:#949494;font-size:10px'>%s</div></td>"
                   "<td>%s</td><td>%s</td><td class='si-quebra'>%s</td></tr>"
                   % (_celulas_do_agente(a, uuid),
                      _esc(a.get("os_info") or t("nao informado")),
                      _esc(detectar.get("kernel") or t("kernel nao reportado")),
                      deteccao, cenario, coletas_com_instalacao(caps, a.get("os_info"))))
    ajuda = _bolha_ajuda(
        t("Duas perguntas diferentes"),
        "<div style='color:#bbb;font-size:11px;margin-top:8px;line-height:1.6'>"
        "<b style='color:#4ec9b0'>%s</b>: %s<br><br>"
        "<b style='color:#4ec9b0'>%s</b>: %s<br><br>%s</div>"
        % (_esc(t("Deteccao")),
           _esc(t("quanto vale um relatorio produzido neste host. Sem eBPF a captura se reduz ao que "
                  "/proc mostra; sem privilegio ela sai incompleta SEM erro aparente, que e o pior "
                  "caso, porque o relatorio parece integro.")),
           _esc(t("Cenario de teste")),
           _esc(t("o que a afericao pode cobrar deste host. Um agente com cenario limitado nao acusa "
                  "menos por falha da ferramenta: ele nao tem como gerar o que falta.")),
           _esc(t("As duas colunas existem porque as situacoes opostas (a deteccao falhou, ou nao "
                  "havia o que detectar) produzem o mesmo resultado visivel: a ausencia. Sem esta "
                  "tela, o analista deduz, e deduzir errado aqui leva a tratar host saudavel como "
                  "comprometido, ou o contrario."))))
    return ("<div class='controles'>"
            "<span class='rotulo'>%s</span>"
            "<span style='color:#a0a0a0;font-size:11px'>%s</span>"
            "<span style='margin-left:auto'>%s</span></div>"
            "<table class='si-ordenavel'><thead><tr>"
            "<th>Host</th><th>IP</th><th>ID</th><th>%s</th><th>%s</th><th>%s</th>"
            "<th title='%s'>%s</th></tr></thead><tbody>%s</tbody></table>"
            % (_esc(t("Capacidades dos hosts")),
               _esc(t("%d agente(s). O que cada host consegue medir (BTF verde: motor CO-RE, sem "
                      "compilador) e exercitar. Cenario de teste limitado so diz que faltam "
                      "ferramentas para as simulacoes; a captura normal nao muda. Verde = "
                      "disponivel; vermelho = ausente.") % len(agentes)),
               ajuda, _esc(t("Sistema")), _esc(t("Deteccao")), _esc(t("Cenario de teste")),
               _esc(t("Coletas pedidas sob demanda que dependem de pacote no host")),
               _esc(t("Coletas que dependem de instalacao")), linhas))


def coletas_com_instalacao(caps, distro):
    """
    Capabilities screen cell: each on-demand collection that depends on a package
    (OpenSCAP), whether the host has it, and, if missing, the package and the install command.
    """
    from src.core import pacotes_requisitos
    coletas = (caps or {}).get("coletas")
    if coletas is None:
        return ("<span style='color:#949494;font-size:11px'>%s</span>"
                % _esc(t("nao informado pelo agente (versao anterior)")))
    partes = []
    for nome in sorted(coletas):
        coleta = "YARA" if nome == "yara" else "OpenSCAP"
        # [AUD-221] "OpenSCAP: oscap instalado" and "YARA: falta yara" in the language.
        if coletas[nome]:
            partes.append("<div style='color:#6bcB77;font-size:11px'>%s</div>"
                          % _esc(t("%s: %s instalado") % (coleta, _nome_da_coleta(nome))))
        else:
            partes.append("<div class='coleta-falta' style='color:#ffd166;font-size:11px'>"
                          "%s<div style='color:#c8d6e5;font-size:10px'>%s"
                          "</div></div>" % (_esc(t("%s: falta %s") % (coleta, _nome_da_coleta(nome))), _rot(
                              _falta_conteudo_scap((caps or {}).get("scap_conteudo"), distro)
                              if nome == "conteudo-scap" else
                              pacotes_requisitos.instrucao(nome, distro))))
    return "".join(partes)


def _nome_da_coleta(nome):
    """
    Readable name of a collection requirement. [AUD-225] 'conteudo-scap' is the
    internal key and showed half in Portuguese on the English screen.
    """
    if nome == "conteudo-scap":
        return t("conteudo SCAP")
    return nome


def nome_do_script_scap(host, ts, agent_uuid, rodada, tipo):
    """
    Name of the remediation script file: openscap-correcao_<host>_<UTC date and time
    of the run>_<uuid>_rodada-<n>.<sh|yml>. Only safe characters in the name.
    """
    host = re.sub(r"[^A-Za-z0-9.-]", "-", host or "") or "host-desconhecido"
    quando = (time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(ts)) if ts else "sem-data")
    uuid = re.sub(r"[^A-Za-z0-9-]", "", agent_uuid or "")
    rodada = re.sub(r"[^0-9]", "", str(rodada or ""))[:12] or "0"
    return "openscap-correcao_%s_%s_%s_rodada-%s.%s" % (
        host[:64], quando, uuid, rodada, "sh" if tipo == "bash" else "yml")


def uuid_do_caminho(caminho):
    """Agent UUID when the screen is of a single host (/<tela>/<uuid>[/...])."""
    m = re.match(r"^/[A-Za-z0-9_-]+/([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})(?:[/?]|\Z)",
                 caminho or "")
    return m.group(1) if m else ""


def faixa_do_host(info, uuid):
    """Band with the host of the screen: name, IP, system and UUID."""
    sistema = (info or {}).get("os_info") or ""
    return ("<div class='faixa-host' style='border-left:3px solid #4ec9b0;background:#1e2a2a;"
            "padding:6px 12px;margin:16px 0 12px'>Host: %s%s <a href='/agent/%s' "
            "style='margin-left:10px;font-size:12px;color:#4ec9b0'>abrir o relatorio do host"
            "</a></div>"
            % (_identifica_agente(info, uuid, compacto=True),
               (" <span style='color:#a0a0a0;font-size:11px'>&middot; %s</span>" % _esc(sistema))
               if sistema else "", _esc(uuid)))


def _falta_conteudo_scap(caps_scap, distro):
    """Text of a missing 'conteudo-scap': reinstall, or the version is missing in the package."""
    from src.core import pacotes_requisitos, scap
    caps_scap = caps_scap or {}
    if caps_scap.get("presentes"):
        return scap.sem_conteudo_da_versao(caps_scap.get("esperados") or [],
                                           caps_scap["presentes"],
                                           caps_scap.get("pasta") or scap.DIR_SSG)
    return pacotes_requisitos.instrucao("conteudo-scap", distro)


def requisitos_scap_html(distro, coletas=None, caps_scap=None):
    """
    Fixed box of the Compliance screen: what the host needs installed for
    OpenSCAP to run and, from what the agent reported, whether it already has it; if missing, the
    install command for its distribution.
    """
    from src.core import pacotes_requisitos
    coletas = coletas or {}

    def _item(i):
        if coletas.get(i) is True:
            return ("<li style='color:#6bcB77'>%s: presente no host (reportado pelo agente)"
                    "</li>" % _esc(i))
        texto = _rot(pacotes_requisitos.instrucao(i, distro))
        if coletas.get(i) is False:
            if i == "conteudo-scap":
                texto = "conteudo-scap: %s" % _rot(_falta_conteudo_scap(caps_scap, distro))
            return "<li style='color:#ffd166'>Falta no host: %s</li>" % texto
        return "<li>%s</li>" % texto
    itens = "".join(_item(i) for i in ("oscap", "conteudo-scap"))
    return ("<div class='scap-requisitos' style='border:1px solid #555;padding:6px 12px;"
            "margin:6px 0;border-radius:4px;font-size:12px'><b>Requisitos neste host "
            "(%s)</b>: o agente so avalia se os dois estiverem instalados nele; sem "
            "eles o pedido volta com o motivo.<ul>%s</ul></div>"
            % (_esc(distro or t("distribuicao nao informada")), itens))


def scap_em_andamento(pedidos):
    """There is a 'scap' request waiting or delivered to the agent without an outcome."""
    return any(p.get("command") == "scap" and p.get("status") in ("PENDING", "SENT")
               for p in (pedidos or []))


def _botao_scap(agent_uuid, perfil, rotulo, em_andamento):
    """Evaluation request link; disabled while another request is in progress."""
    if em_andamento:
        return ("<span class='btn btn-desligado' aria-disabled='true' style='opacity:.45;"
                "cursor:not-allowed' title='Ja ha uma avaliacao aguardando ou em execucao "
                "neste agente; recarregue a tela para ver o desfecho'>%s</span>" % rotulo)
    return ("<a class='btn' href='/cmd/scap/%s?perfil=%s'>%s</a>"
            % (_esc(agent_uuid), _esc(perfil), rotulo))


# ID prefixes that group the OpenSCAP rules by domain, from the longest
# to the shortest; without a known prefix, the first word of the ID applies.
DOMINIOS_SCAP = ("audit_rules", "auditd", "sshd", "accounts", "grub2", "firewalld",
                 "aide", "rpm", "package", "service", "sysctl", "kernel_module",
                 "mount_option", "file", "selinux", "coredump", "dconf", "banner")

SEV_SCAP = {"high": ("Alta", "#ff8c42", 0), "medium": ("Media", "#ffd166", 1),
            "low": ("Baixa", "#6bcB77", 2), "info": ("Info", "#7fb3d5", 3),
            "unknown": ("Nao informada", "#a0a0a0", 4)}


def dominio_da_regra(regra):
    """Domain of a rule by the ID prefix (audit_rules, sshd, accounts...)."""
    for d in DOMINIOS_SCAP:
        if regra == d or regra.startswith(d + "_"):
            return d
    return regra.split("_")[0] if regra else "outros"


def resumo_visual_da_rodada(contagem):
    """
    Compliance rate (passed over passed plus violated), bar and
    cards. 'notselected' are rules outside the profile and stay only as a note.
    """
    c = dict((k, int(v or 0)) for k, v in (contagem or {}).items())
    aprov = c.get("pass", 0)
    viol = c.get("fail", 0) + c.get("error", 0)
    total = aprov + viol
    taxa = int(round(100.0 * aprov / total)) if total else 0
    cartoes = "".join(
        "<span class='scap-cartao' style='border:1px solid %s;color:%s;border-radius:4px;"
        "padding:3px 10px;margin-right:6px;font-size:12px'><b>%d</b> %s</span>"
        % (cor, cor, n, rot) for n, rot, cor in (
            (aprov, "aprovadas", "#6bcB77"), (viol, "violadas", "#ff4d4d"),
            (c.get("notapplicable", 0), "nao aplicaveis", "#a0a0a0")))
    return ("<div class='scap-resumo' style='margin:8px 0 12px'>"
            "<div style='font-size:13px;margin-bottom:4px'>Conformidade da ultima rodada: "
            "<b>%d%%</b> (%d de %d regras avaliadas aprovadas)</div>"
            "<div style='display:flex;height:10px;width:100%%;max-width:600px;border-radius:5px;"
            "overflow:hidden;background:#333;margin-bottom:6px'>"
            "<div style='width:%d%%;background:#6bcB77'></div>"
            "<div style='width:%d%%;background:#ff4d4d'></div></div>%s"
            "<span style='color:#949494;font-size:11px' title='Regras do conteudo SCAP que nao "
            "fazem parte do perfil avaliado'>%d fora do perfil</span></div>"
            % (taxa, aprov, total, taxa, 100 - taxa if total else 0, cartoes,
               c.get("notselected", 0)))


def _pilulas_da_contagem(contagem):
    c = dict((k, int(v or 0)) for k, v in (contagem or {}).items())
    aprov, viol = c.get("pass", 0), c.get("fail", 0) + c.get("error", 0)
    total = aprov + viol
    pil = ("<span style='border:1px solid %s;color:%s;border-radius:10px;padding:0 8px;"
           "margin-right:4px;font-size:11px' title='%s'>%s</span>")
    return (pil % ("#6bcB77", "#6bcB77", "aprovadas", "%d pass" % aprov)
            + pil % ("#ff4d4d", "#ff4d4d", "violadas", "%d fail" % viol)
            + pil % ("#c8d6e5", "#c8d6e5", "aprovadas sobre avaliadas",
                     "%d%%" % int(round(100.0 * aprov / total)) if total else "sem avaliadas"))


def tabela_de_regras_violadas(resumo, scap):
    """
    Violated rules of the run in a table: severity, domain, title with the ID
    and whether it was seen running, with search and filters by severity and domain.
    A run written before title and severity were stored shows only the ID.
    """
    regras = resumo.get("regras") or {}
    detalhes = resumo.get("detalhes") or {}
    vistas = set(resumo.get("vistas") or [])
    falhas = [r for r, v in regras.items() if v in scap.FALHAS]
    if not falhas:
        return "<h3>Regras violadas na ultima rodada (0)</h3><p>Nenhuma.</p>"

    def chave(r):
        sev = (detalhes.get(r) or {}).get("s") or "unknown"
        return (SEV_SCAP.get(sev, SEV_SCAP["unknown"])[2], dominio_da_regra(r), r)
    linhas = []
    dominios = set()
    for r in sorted(falhas, key=chave):
        d = detalhes.get(r) or {}
        sev = d.get("s") if d.get("s") in SEV_SCAP else "unknown"
        rot, cor, _o = SEV_SCAP[sev]
        dom = dominio_da_regra(r)
        dominios.add(dom)
        titulo = d.get("t") or ""
        linhas.append(
            "<tr class='item scap-regra' data-sev='%s' data-dom='%s' data-busca='%s'>"
            "<td><span style='border:1px solid %s;color:%s;border-radius:3px;padding:0 6px;"
            "font-size:11px'>%s</span></td><td>%s</td>"
            "<td>%s<div><code style='color:#949494'>%s</code></div></td><td>%s</td></tr>"
            % (sev, _esc(dom), _esc((r + " " + titulo).lower()), cor, cor, rot, _esc(dom),
               _esc(titulo) if titulo else "<span style='color:#949494'>titulo nao guardado "
               "nesta rodada</span>", _esc(r),
               "<span style='color:#ff4d4d'>sim</span>" if r in vistas else ""))
    opc_dom = "".join("<option value='%s'>%s</option>" % (_esc(x), _esc(x))
                      for x in sorted(dominios))
    opc_sev = "".join("<option value='%s'>%s</option>" % (k, v[0])
                      for k, v in sorted(SEV_SCAP.items(), key=lambda i: i[1][2]))
    filtro = ("<div class='scap-filtros' style='margin:4px 0 8px;font-size:12px'>"
              "<input id='scap-busca' class='si-campo' placeholder='Buscar regra ou titulo' "
              "oninput='scapFiltra()' style='width:240px'> "
              "<select id='scap-sev' class='si-campo' onchange='scapFiltra()'>"
              "<option value=''>Todas as severidades</option>%s</select> "
              "<select id='scap-dom' class='si-campo' onchange='scapFiltra()'>"
              "<option value=''>Todos os dominios</option>%s</select></div>"
              "<script>function scapFiltra(){var b=document.getElementById('scap-busca')"
              ".value.toLowerCase(),s=document.getElementById('scap-sev').value,"
              "d=document.getElementById('scap-dom').value;"
              "document.querySelectorAll('tr.scap-regra').forEach(function(t){"
              "var ok=(!b||t.getAttribute('data-busca').indexOf(b)>=0)&&"
              "(!s||t.getAttribute('data-sev')===s)&&(!d||t.getAttribute('data-dom')===d);"
              "t.style.display=ok?'':'none';});}</script>" % (opc_sev, opc_dom))
    return ("<h3>Regras violadas na ultima rodada (%d)</h3>%s<table><tr><th>Severidade</th>"
            "<th>Dominio</th><th>Regra</th><th>Vista em execucao</th></tr>%s</table>"
            % (len(falhas), filtro, "".join(linhas)))


def corpo_da_conformidade(agent_uuid, rodadas, perfil_padrao, scap, pedidos=None,
                          distro="", coletas=None, caps_scap=None, filtro_perfil=""):
    """HTML of the /conformidade/<uuid> screen."""
    em_andamento = scap_em_andamento(pedidos)
    perfis = sorted(set(r["perfil"] for r in rodadas if r["perfil"]))
    opcoes = sorted(set([perfil_padrao] + perfis))
    seletor = ("<label style='font-size:12px'>Perfil: <select id='scap-perfil' class='si-campo' "
               "onchange=\"var a=document.getElementById('scap-avaliar');if(a)a.href="
               "'/cmd/scap/%s?perfil='+encodeURIComponent(this.value)\">%s</select></label> "
               % (_esc(agent_uuid), "".join("<option value='%s'%s>%s</option>" % (
                   _esc(p), " selected" if p == perfil_padrao else "", _esc(p))
                   for p in opcoes)))
    botao = _botao_scap(agent_uuid, perfil_padrao, _esc(t("Avaliar agora")), em_andamento).replace(
        "<a class='btn'", "<a id='scap-avaliar' class='btn'", 1)
    topo = ("<p style='color:#bbb;font-size:12px'>Avaliacao pelo OpenSCAP com o "
            "conteudo SCAP instalado no host (scap-security-guide). O agente roda a "
            "avaliacao so quando pedida aqui; o resultado chega na captura seguinte, "
            "cruzado com o que ela observou em execucao. O script de correcao e o que "
            "o proprio OpenSCAP gera: a ferramenta nao o executa. Um perfil que o conteudo "
            "do host nao traz volta recusado, com a lista dos perfis disponiveis.</p>"
            "<p>%s%s</p>" % (seletor, botao))
    atendidos = (coletas or {}).get("oscap") and (coletas or {}).get("conteudo-scap")
    if atendidos or (rodadas and not coletas):
        topo += ("<details class='scap-requisitos-ok' style='margin:6px 0'><summary "
                 "style='color:#6bcB77;font-size:12px'>%s</summary>%s</details>"
                 % (_esc(t("Requisitos atendidos neste host: oscap e conteudo SCAP")),
                    requisitos_scap_html(distro, coletas, caps_scap)))
    else:
        topo += requisitos_scap_html(distro, coletas, caps_scap)
    topo += estado_do_ultimo_pedido_scap(pedidos)
    if not rodadas:
        return topo + ("<p>Nenhuma avaliacao recebida deste agente. Se o pedido ja foi "
                       "feito, o desfecho aparece na fila de comandos: sem o oscap ou "
                       "sem o conteudo SCAP no host, o agente responde o motivo.</p>")
    ultima = rodadas[0]
    vistas = [r for r in rodadas if not filtro_perfil or r["perfil"] == filtro_perfil]
    filtro_links = " ".join(
        "<a class='btn' style='%s' href='/conformidade/%s%s'>%s</a>"
        % ("background:#1e3a3a" if (p or "") == (filtro_perfil or "") else "",
           _esc(agent_uuid), ("?perfil=%s" % _esc(p)) if p else "", _esc_ou(p, "todos"))
        for p in [""] + perfis)
    linhas = "".join(
        "<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
        "</tr>"
        % (_fmt_ts(r["ts"]), _esc(r["perfil"]),
           _esc(r["resumo"].get("datastream", "")),
           _pilulas_da_contagem(r["resumo"].get("contagem")),
           int(r["resumo"].get("cruzamentos") or 0),
           (" ".join("<a class='btn' href='/scap-correcao/%s?rodada=%d&amp;tipo=%s'>%s</a>"
                     % (_esc(agent_uuid), int(r["id"]), t, t)
                     for t in scap.TIPOS_DE_CORRECAO)
            if _falhas_da_rodada(r) else
            "<span style='color:#6bcb77'>Nenhuma regra violada (sem correcao necessaria)"
            "</span>"))
        for r in vistas)
    tabela = ("<h3>Rodadas</h3><p style='font-size:12px'>Ver rodadas do perfil: %s</p>"
              "<table><tr><th>Quando</th><th>Perfil</th><th>Conteudo"
              "</th><th>Resultado</th><th>Violadas e vistas em execucao</th>"
              "<th>Script de correcao do OpenSCAP</th></tr>%s</table>" % (filtro_links, linhas))
    anterior = next((r for r in rodadas[1:] if r["perfil"] == ultima["perfil"]), None)
    if anterior:
        d = scap.deriva(anterior["resumo"], ultima["resumo"])
        if not any(d.values()):
            n_viol = _falhas_da_rodada(ultima)
            deriva_html = ("<p style='color:#999;font-size:12px'>Sem deriva desde a rodada de %s "
                           "(perfil %s): mesmos resultados, %d %s.</p>"
                           % (_fmt_ts(anterior["ts"]), _esc(ultima["perfil"]), n_viol,
                              "regra violada" if n_viol == 1 else "regras violadas"))
        else:
            deriva_html = ("<h3>Deriva desde a rodada de %s (perfil %s)</h3><ul>"
                           "<li style='color:#ff4d4d'>Passaram a falhar: %s</li>"
                           "<li style='color:#6bcb77'>Voltaram a passar: %s</li>"
                           "<li>Novas no conteudo: %s</li><li>Removidas do conteudo: %s</li>"
                           "</ul>" % (_fmt_ts(anterior["ts"]), _esc(ultima["perfil"]),
                                      _lista_de_regras(d["passou_a_falhar"]),
                                      _lista_de_regras(d["voltou_a_passar"]),
                                      _lista_de_regras(d["novas"]),
                                      _lista_de_regras(d["removidas"])))
    else:
        deriva_html = ("<p style='color:#999;font-size:12px'>Deriva: so ha uma rodada do perfil "
                       "%s; a comparacao comeca na segunda.</p>" % _esc(ultima["perfil"]))
    return (topo + resumo_visual_da_rodada(ultima["resumo"].get("contagem")) + deriva_html
            + tabela_de_regras_violadas(ultima["resumo"], scap) + tabela)


def sbom_da_captura(data, formato, host, agent_uuid, snap_id):
    """[D-040] SBOM of the capture, built by src/core/sbom.py (or None)."""
    from src.core import sbom
    return sbom.documento_da_captura(data, formato, {
        "hostname": host, "agent_uuid": agent_uuid, "snap_id": snap_id})


def _momento_utc_do_arquivo(epoch):
    """
    [AUD-106] Collection instant in the name of the downloaded files (report and
    SBOM), in UTC with the Z suffix, as in custody: the name does not depend on the time zone
    of the server that delivered the file.
    """
    return datetime.datetime.fromtimestamp(float(epoch or 0), datetime.timezone.utc
                                           ).strftime("%Y%m%d-%H%M%SZ")


def _linha_da_fonte(chave, e, agora, mostrar_caminho=False):
    """
    One row of the sources screen, from the manifest entry.

    mostrar_caminho: [AUD-155] the absolute path on the server shows only to
    the administrator; analyst and auditor do not need the folder tree.
    """
    obtido = e.get("obtido_em") or 0
    # [AUD-106] A server clock behind after the download does not become a
    # negative age.
    dias = max(0, int((agora - obtido) // 86400)) if obtido else None
    itens = e.get("itens")
    # Date, items and fingerprint without breaking; the origin (long URL) breaks.
    return ("<tr class='item'><td><b>%s</b></td><td style='white-space:nowrap'>%s</td>"
            "<td style='white-space:nowrap;font-size:12px'>%s</td>"
            "<td style='white-space:nowrap'>%s%s</td>"
            "<td style='white-space:nowrap'><code style='word-break:normal'>%s</code></td>"
            "<td style='font-size:11px;word-break:break-all'>%s%s</td>"
            "<td style='font-size:11px'>%s</td></tr>"
            % (_esc(chave), _rot("nao informado" if itens is None else itens),
               _esc_ou(e.get("conteudo_de"), "nao informado"),
               _fmt_datahora(obtido) if obtido else "nao informada",
               (" <span style='color:#a0a0a0;font-size:11px'>%s</span>" % (t("(%d dia(s))") % dias))
               if dias is not None else "",
               _esc((e.get("sha256") or "")[:16]), _rot(e.get("origem") or "nao informada"),
               # [UX-030] Where the base is kept on the server.
               ("<div style='color:#a0a0a0'>no servidor: <code>%s</code></div>"
                % _esc(e["caminho"])) if mostrar_caminho and e.get("caminho") else "",
               _rot(e.get("atribuicao") or "")))


# Server command installed by the package: each role reads its own file.
COMANDO_DO_SERVIDOR = ("sudo sys-inspector --mode server "
                       "--config /etc/sys-inspector/config-server.yaml")


TEXTO_DO_AGENDAMENTO = (
    "O servidor ja tem atualizacao diaria agendada pelo sys-inspector-feeds.timer "
    "(instalado e ligado pelo pacote do servidor)."
)
# [REV-031] The package enables the timer only on a new installation; an
# upgrade keeps it as it was. The screen says what it measured.
TEXTO_DO_TIMER_DESLIGADO = (
    "O sys-inspector-feeds.timer nao esta ligado neste servidor (estado: %s): as bases nao "
    "se atualizam sozinhas. Para ligar: sudo systemctl enable --now sys-inspector-feeds.timer"
)
TEXTO_DO_TIMER_NAO_MEDIDO = (
    "Nao foi possivel consultar o sys-inspector-feeds.timer; confira com: "
    "systemctl is-enabled sys-inspector-feeds.timer"
)


def estado_do_timer_das_fontes():
    """
    [REV-031] Output of `systemctl is-enabled sys-inspector-feeds.timer`
    ("enabled", "disabled", "not-found", ...), or None when it could not be asked.
    """
    import subprocess
    try:
        saida = subprocess.run(["systemctl", "is-enabled", "sys-inspector-feeds.timer"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    estado = saida.decode("ascii", "replace").strip().splitlines()
    return estado[0][:40] if estado else None


def _texto_do_timer(estado):
    """Line of the Fontes screen for the measured timer state."""
    if estado is None:
        return t(TEXTO_DO_TIMER_NAO_MEDIDO)
    if estado in ("enabled", "enabled-runtime", "static", "alias", "indirect"):
        return t(TEXTO_DO_AGENDAMENTO)
    return t(TEXTO_DO_TIMER_DESLIGADO) % estado


TEXTO_DA_TELA_DAS_FONTES = (
    "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece so no servidor: "
    "os agentes nao precisam de instalacao nem de download para estas bases. Esta tela so "
    "mostra o que esta guardado; baixar e importar sao feitos no servidor, pelo comando, e a "
    "data do conteudo e a do arquivo publicado, nao a do download."
)


def produtos_oval_dos_hosts(hosts):
    """OVAL product of each registered host (see vulndb.produtos_dos_hosts)."""
    from src.core import vulndb
    return vulndb.produtos_dos_hosts(hosts)


def _produtos_da_tela(fontes_vuln, hosts):
    """Block of the /fontes screen with the OVAL product of each host and what is left to download."""
    from src.core import vulndb
    por_produto, sem_fonte, sem_dado = produtos_oval_dos_hosts(hosts)
    if not (por_produto or sem_fonte or sem_dado):
        return ""
    manifesto = fontes_vuln.manifesto() if fontes_vuln is not None else {}
    linhas, faltam = [], []
    for produto in sorted(por_produto):
        guardado = vulndb.Fontes.chave("oval", produto) in manifesto
        if not guardado:
            faltam.append(produto)
        situacao = (_esc(t("guardado")) if guardado else
                    "<span style='color:#ffd166'>%s</span>" % _esc(t("falta baixar")))
        linhas.append("<tr class='item'><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            _esc(produto), _esc(", ".join(sorted(por_produto[produto]))), situacao))
    partes = ["<h4 style='font-weight:400;color:#4ec9b0'>%s</h4>" % _esc(t(
        "Produtos OVAL dos hosts registrados"))]
    if linhas:
        partes.append("<table class='si-ordenavel'><thead><tr><th>%s</th><th>%s</th><th>%s</th>"
                      "</tr></thead><tbody>%s</tbody></table>" % (
                          _esc(t("Produto")), _esc(t("Hosts")), _esc(t("Situacao")),
                          "".join(linhas)))
    if faltam:
        partes.append("<div style='font-size:12px;color:#ffd166;margin:6px 0 14px'>%s "
                      "<code>%s --vuln-baixar %s</code></div>" % (
                          _esc(t("Para baixar os que faltam, no servidor:")),
                          _esc(COMANDO_DO_SERVIDOR), _esc(" ".join(faltam))))
    if sem_fonte:
        partes.append("<div style='font-size:12px;color:#a0a0a0;margin:6px 0'>%s %s.</div>" % (
            _esc(t("Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"nao avaliado\"):")),
            _esc(", ".join("%s (%s)" % par for par in sorted(sem_fonte)))))
    if sem_dado:
        partes.append("<div style='font-size:12px;color:#a0a0a0;margin:6px 0'>%s %s.</div>" % (
            _esc(t("Agente sem os_id no registro (versao anterior):")),
            _esc(", ".join(sorted(sem_dado)))))
    return "".join(partes)


def corpo_da_tela_das_fontes(fontes_vuln, fontes_ctl, agora=None, mostrar_caminho=False,
                             hosts=None, estado_timer=False):
    """
    HTML body of the /fontes screen: each base kept on the server (type, items,
    content date, when it was obtained and how many days ago, SHA-256, origin and
    attribution), each missing type, with the package command that brings it, and the
    OVAL product of each registered host. The screen only reads the manifest; downloading and
    importing stay in the command (D-041).
    """
    from src.core import controls, vulndb
    agora = time.time() if agora is None else agora
    if estado_timer is False:
        estado_timer = estado_do_timer_das_fontes()
    cab = ("<thead><tr><th>Base de dados</th><th>Itens</th><th>Conteudo de</th><th>Obtida em</th>"
           "<th>SHA-256</th><th>Origem</th><th>Atribuicao</th></tr></thead>")
    partes = ["<div style='color:#a0a0a0;font-size:12px;margin-bottom:12px'>%s</div>"
              % _esc(t(TEXTO_DA_TELA_DAS_FONTES)),
              # Daily update by the package timer, and the commands for right now.
              "<div style='color:#a0a0a0;font-size:12px;margin-bottom:12px'>%s<br>%s "
              "<code>%s --vuln-baixar hosts --controles-baixar</code><br>%s <code>%s "
              "--controles-baixar</code></div>"
              % (_rot(_texto_do_timer(estado_timer)),
                 _esc(t("Para atualizar ja, vulnerabilidades e controles:")),
                 _esc(COMANDO_DO_SERVIDOR), _esc(t("Somente controles:")),
                 _esc(COMANDO_DO_SERVIDOR))]
    grupos = (("Vulnerabilidades (OVAL, EPSS, KEV)", fontes_vuln, vulndb.TIPOS,
               "--vuln-baixar <produto>", "--vuln-importar <arquivo> --vuln-tipo <tipo>"),
              ("Controles e resposta (CTID, NIST OLIR, D3FEND)", fontes_ctl, controls.TIPOS,
               "--controles-baixar",
               "--controles-importar <arquivo> --controles-tipo <tipo>"))
    for titulo, fontes, tipos, baixar, importar in grupos:
        manifesto = fontes.manifesto() if fontes is not None else {}
        linhas = "".join(_linha_da_fonte(k, manifesto[k], agora, mostrar_caminho)
                         for k in sorted(manifesto))
        presentes = set((e or {}).get("tipo") for e in manifesto.values())
        faltam = [t_ for t_ in tipos if t_ not in presentes]
        partes.append("<h3 style='font-weight:400;color:#4ec9b0'>%s</h3>" % _rot(titulo))
        if linhas:
            partes.append("<table class='si-ordenavel'>%s<tbody>%s</tbody></table>" % (cab, linhas))
            # [UX-031] How to update what is already stored.
            partes.append("<div style='font-size:12px;color:#a0a0a0;margin:4px 0 14px'>"
                          "%s <code>%s %s</code>.</div>" % (
                              _esc(t("Para atualizar, no servidor:")),
                              _esc(COMANDO_DO_SERVIDOR), _esc(baixar)))
        else:
            partes.append("<div class='aviso'>%s</div>" % _esc(t(
                "Nenhuma base guardada: as abas do relatorio mostram \"nao avaliado\".")))
        if faltam:
            partes.append("<div style='font-size:12px;color:#ffd166;margin:6px 0 14px'>"
                          "%s %s. %s <code>%s %s</code> %s <code>%s %s</code>.</div>" % (
                              _esc(t("Nao guardada(s):")), _esc(", ".join(faltam)),
                              _esc(t("Para trazer, no servidor:")),
                              _esc(COMANDO_DO_SERVIDOR), _esc(baixar), _esc(t("ou")),
                              _esc(COMANDO_DO_SERVIDOR), _esc(importar)))
        if fontes is fontes_vuln:
            partes.append(_produtos_da_tela(fontes_vuln, hosts))
    return "".join(partes)


def epoch_do_last_seen(texto):
    """
    Epoch (UTC) of last_seen written by CURRENT_TIMESTAMP, "AAAA-MM-DD HH:MM:SS"
    in UTC in both engines. Exact count, without reading the clock (F-413).

    Raises ValueError when the text is not in that format.
    """
    momento = datetime.datetime.strptime(texto, "%Y-%m-%d %H:%M:%S")
    return float(calendar.timegm(momento.timetuple()))


def url_publica(rede, logger=None, nome_da_maquina=None):
    """
    Address of the links that leave the server (Telegram, SIEM). Without
    network.public_url, it uses bind_address; when that is a wildcard (0.0.0.0 or
    ::), which is not a destination address, it uses the machine name and warns in the log.
    """
    rede = rede or {}
    if rede.get('public_url'):
        return str(rede['public_url']).rstrip('/')
    endereco = str(rede.get('bind_address') or 'localhost')
    porta = rede.get('bind_port', 8080)
    if endereco in ('0.0.0.0', '::', '[::]', ''):
        import socket
        endereco = nome_da_maquina or socket.getfqdn() or 'localhost'
        if logger:
            logger.warning("[NOTIFY] network.public_url nao definido e bind_address e "
                           "curinga: os links dos alertas usam %s. Configure "
                           "network.public_url com o nome pelo qual o painel e acessado.",
                           endereco)
    if ':' in endereco and not endereco.startswith('['):
        endereco = '[%s]' % endereco
    return "https://%s:%s" % (endereco, porta)


def _instante_em_texto(epoch):
    """[F-532] Local time and, in parentheses, UTC: inside a sentence the two together read as one."""
    texto = _so_texto(_fmt_datahora(epoch, compacto=False))
    partes = texto.split(" ")
    return "%s (%s)" % (" ".join(partes[:2]), " ".join(partes[2:])) if texto.endswith(" UTC") else texto


def _fmt_datahora(epoch, compacto=True):
    """
    Full date and time in LOCAL time, with the UTC stamp next to it.

    A single format for the whole tool (hosts, timeline, commands,
    report): only the time ("14:01:17") does not say the day and does not cross with the log of another
    system, which is almost always in UTC. The absence of the time zone in a forensic report
    can invert the order of events between machines.

    PARAMETER compacto: on two lines and in small print, to fit in a
                        table column without stealing width from the others.
    """
    try:
        valor = float(epoch)
    except (TypeError, ValueError):
        return "<span style='color:#949494'>sem data</span>"
    local = datetime.datetime.fromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S")
    utc = datetime.datetime.utcfromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S")
    if compacto:
        return ("<div>%s</div><div style='color:#949494;font-family:monospace;"
                "font-size:10px'>%s UTC</div>" % (local, utc))
    return ("%s <span style='color:#949494;font-size:10px'>%s UTC</span>"
            % (local, utc))


def _dur_humana(seconds):
    """
    Readable and compact duration ("3d 4h", "2h 15m", "45m", "30s").

    Two units at most: the largest that makes sense plus the next one, which is
    enough to read "how long ago" without becoming a precision clock.
    """
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return "?"
    if s < 0:
        return "?"
    d, r = divmod(s, 86400)
    h, r = divmod(r, 3600)
    m, sec = divmod(r, 60)
    if d:
        return "%dd %dh" % (d, h)
    if h:
        return "%dh %dm" % (h, m)
    if m:
        return "%dm" % m
    return "%ds" % sec


def _idade_curta(seconds):
    """Age in its largest unit, without language ("12s", "3m", "2h", "1d")."""
    seconds = int(seconds)
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm" % (seconds // 60)
    if seconds < 86400:
        return "%dh" % (seconds // 3600)
    return "%dd" % (seconds // 86400)


def _human_age(seconds):
    """
    Readable age in the request language ("12s ago", "ha 12s"), so the analyst
    does not need to compute it. [AUD-228] It was always "12s ago", also on the
    Portuguese screen.
    """
    return t("ha %s") % _idade_curta(seconds)


def cenarios_de_todos(db, db_commands):
    """
    [F-712] (last scenario request of each host, scenario captures of each host), read once for the
    whole panel: it was three queries per host, every 30 seconds, in every open window.
    """
    ultimos = db_commands.ultimos("chaos") if db_commands else {}
    entregas = [float(c["delivered_at"]) for c in ultimos.values() if c.get("delivered_at")]
    return ultimos, (db.get_captures_of_type("chaos", min(entregas) - 5) if entregas else {})


def faixa_do_ultimo_cenario(db, db_commands, agent_uuid, host="",
                            compacta=False, lidos=None):
    """
    Band of the most recent scenario run of the agent (F-357, F-360), and its
    state; ("", None) when the agent never ran a scenario.

    The scenario capture is searched in the captures written from the delivery
    of the command on, so the link leads straight to its report.

    lidos: result of cenarios_de_todos, when several hosts are shown.
    """
    if not db_commands:
        return "", None
    ultimos, capturas = lidos or cenarios_de_todos(db, db_commands)
    ultima = ultimos.get(agent_uuid)
    if not ultima:
        return "", None
    est = estado_da_rodada(ultima)
    captura = captura_da_rodada(ultima, capturas.get(agent_uuid)) if ultima.get("delivered_at") else None
    return (render_faixa(est, agent_uuid, captura, host=host,
                         compacta=compacta), est)


def _rotulo_etiqueta(campo, valor):
    """
    Screen label of a host tag value. [AUD-225] The importance levels are a
    closed list (baixa, media, alta, critica) and show in the request language;
    the stored value and the filter key do not change. Free text tags
    (environment, owner) are data and stay as they came.
    """
    if campo == "criticidade" and valor:
        return t(valor)
    return valor


def _filtro_de_etiquetas(filtro, valores, ha_etiquetas=True):
    """
    Filter line of the Hosts screen by environment, criticality and owner. [UX-034]
    Fields in the dark theme; with no tagged host, a notice says where to
    register, instead of empty lists that look like they do not filter.
    """
    from src.core.etiquetas import CAMPOS, CRITICIDADES
    # [UX-037] "Criticidade" was confused with the Severity column of the findings:
    # the block says these are registered host tags, and the field is called
    # Importancia on the screen (the internal name stays 'criticidade').
    rotulos = {"ambiente": t("Ambiente"), "criticidade": t("Importancia"), "dono": t("Dono")}
    partes = []
    for campo in CAMPOS:
        opcoes = CRITICIDADES if campo == "criticidade" else valores.get(campo) or []
        partes.append("%s <select class='si-campo' name='%s' onchange='this.form.submit()'>"
                      "<option value=''>%s</option>%s</select>"
                      % (_rot(rotulos.get(campo, campo)), campo, _esc(t("todos")),
                         "".join("<option value='%s'%s>%s</option>"
                                 % (_esc(v), " selected" if filtro.get(campo) == v else "",
                                    _esc(_rotulo_etiqueta(campo, v))) for v in opcoes)))
    limpar = (" <a href='/' style='color:#4ec9b0'>%s</a>" % _esc(t("limpar filtro"))
              if filtro else "")
    aviso = ("" if ha_etiquetas else
             "<div class='aviso-etiquetas' style='margin-top:4px;color:#ffd166;font-size:11px'>"
             "%s</div>" % _esc(t("Nenhum host tem etiquetas ainda: cadastre pelo icone de "
                                 "etiqueta na linha do host (coluna Hostname / UUID).")))
    return ("<form method='get' action='/' class='filtro-etiquetas' "
            "style='margin-top:6px;font-size:12px'><b style='color:#c8a2ff'>%s</b> %s%s%s</form>"
            % (_esc(t("Etiquetas do host:")), " | ".join(partes), limpar, aviso))


def _filtros_da_lista():
    """
    [UX-037] Operational filters of the hosts list: agent state, worst
    severity of the findings and search by name, IP or FQDN. Applied in the
    browser (they survive the 30 s update), without a trip to the server.
    """
    return ("<div class='filtros-lista' style='margin-top:6px;font-size:12px'>"
            "<label>%s <select class='si-campo' id='f-status'><option value=''>%s</option>"
            "<option value='on'>%s</option><option value='off'>%s</option></select></label> "
            "<label>%s <select class='si-campo' id='f-sev'><option value=''>%s</option>"
            "<option value='crit'>%s</option><option value='alta'>%s</option>"
            "<option value='media'>%s</option><option value='com'>%s</option></select></label> "
            "<label>%s <input class='si-campo' type='search' id='f-busca' placeholder='%s'></label>"
            " <span id='filtro-contagem' style='color:#949494;font-size:11px'></span></div>"
            % (_esc(t("Status")), _esc(t("Todos")), _esc(t("Ativos")), _esc(t("Mudos")),
               _esc(t("Severidade dos achados")), _esc(t("Todas")), _esc(t("Critica")),
               _esc(t("Alta+")), _esc(t("Media+")), _esc(t("Com achados")),
               _esc(t("Busca")), _esc(t("hostname, IP ou FQDN"))))


RESULTADO_NA_LISTA = 70      # characters of the last result on the host row; the whole text is in the tooltip


def _selo_comando(ultimo, compacta=False):
    """
    Stepper of the LAST command requested from an agent, with the current step highlighted.

    Resolves the reported confusion: a fired command (chaos) was
    confused with the automatic capture cadence, and it was not clear that
    "we ran a command and are waiting". Here the command becomes a trail of
    steps with the current one highlighted, separate from the Next column (which is the cadence).

    The state lives in three stops (queued -> at the agent -> outcome); the
    chaos sub-steps (run scenario, wait until ready, capture) happen
    INSIDE the agent during the "at the agent" stop and only come back in the final result.
    They are not invented here: the server does not observe them live, so the "at the
    agent" stop only declares, per command, what is in progress. Nothing is stated that
    the server does not know (D-020).

    compacta: only the command name and the trail, on one line (top band).
    """
    if not ultimo:
        return ""
    status = ultimo.get("status", "")
    comando = ultimo.get("command", "")
    resultado = (ultimo.get("result") or "").strip()

    # What the "at the agent" stop means, per command.
    em_curso = {
        "chaos": "no agente: cenario + captura",
        "collect": "no agente: capturando",
        "restart": "no agente: reiniciando",
    }.get(comando, "no agente")

    # Which of the three stops is active. 0 queued, 1 at the agent, 2 outcome.
    # Each state says which stop is active and what the outcome is called.
    # Cancelled is an outcome of ITS OWN: it is not a failure (nothing went wrong) nor completion
    # (nothing ran). Treated as a green "done", it lied about what happened.
    if status == "PENDING":
        ativo, desfecho = 0, ("concluido", "#6bcB77")
    elif status == "SENT":
        ativo, desfecho = 1, ("concluido", "#6bcB77")
    elif status == "FAILED":
        ativo, desfecho = 2, ("falhou", "#ff4d4d")
    elif status == "CANCELLED":
        ativo, desfecho = 2, ("cancelado", "#9aa0a6")
    else:  # DONE (or unknown) treated as a completed outcome
        ativo, desfecho = 2, ("concluido", "#6bcB77")

    # [AUD-215] Trail labels in the request language.
    paradas = [(t("enfileirado"), "#7fb3d5"), (t(em_curso), "#ffd166"), (t(desfecho[0]), desfecho[1])]

    # Timestamp of the ACTIVE step and "how long ago" (live stopwatch). The
    # data-since lets the JS update every second between page refreshes.
    carimbos = {0: ultimo.get("created_at"), 1: ultimo.get("delivered_at"),
                2: ultimo.get("finished_at")}
    quando = carimbos.get(ativo)
    tempo_html = ""
    if quando:
        try:
            epoch = float(quando)
            if ativo == 2:
                hora = datetime.datetime.fromtimestamp(epoch).strftime("%H:%M:%S")
                tempo_html = " <span style='color:#949494'>%s</span>" % (t("as %s") % hora)
            else:
                tempo_html = (" <span style='color:#949494'>%s "
                              "<span class='cmd-live' data-since='%d'>%s</span>"
                              "</span>" % (t("ha"), int(epoch), _dur_humana(time.time() - epoch)))
        except Exception:
            tempo_html = ""

    # Trail: past stops in dimmed green with a check, the current one in full color
    # with a dot, the future ones in gray. It is the "color/icon per state" proposal.
    #
    # The time follows the ACTIVE step, inside the trail. Loose at the end, right
    # after the last stop, "ha 3m" read as "done 3m ago" while
    # the command was still running on the agent, and nobody knew whether the scenario had
    # finished or not. The time belongs to the step that is happening.
    pecas = []
    for i, (rotulo, cor) in enumerate(paradas):
        if i < ativo:
            pecas.append("<span style='color:#70b070'>&#10003; %s</span>" % rotulo)
        elif i == ativo:
            marca = "&#9679; " if i != 2 else ""
            pecas.append("<span style='color:%s; font-weight:bold'>%s%s</span>%s"
                         % (cor, marca, rotulo, tempo_html))
        else:
            pecas.append("<span style='color:#949494'>%s</span>" % rotulo)
    trilha = " <span style='color:#444'>&rarr;</span> ".join(pecas)

    # Full result in the tooltip ("ver detalhes"), summary visible on the line.
    # [AUD-215] The result comes from the agent in Portuguese; translated before the
    # cut, else the template ("... (log %s)") does not match the cut text.
    # The 'scap' result ("avaliacao concluida: ...") has its own translation.
    if resultado and comando == "scap":
        resultado = _detalhe_scap_no_idioma(resultado)
    elif resultado:
        resultado = traduzir_frase(resultado)
    titulo = (" title='%s'" % _rot(resultado)) if resultado else ""
    linha_result = ""
    if resultado:
        # [F-857] The cut is shown: the path of the scenario log looked complete without it.
        visivel = resultado if len(resultado) <= RESULTADO_NA_LISTA else resultado[:RESULTADO_NA_LISTA].rstrip() + "..."
        linha_result = "<div style='color:#949494; font-size:10px'>%s</div>" % _rot(visivel)

    if compacta:
        return ("<span class='cmd-step'%s><span style='color:#949494'>%s</span> %s</span>"
                % (titulo, _rot(comando), trilha))
    return ("<div class='cmd-step'%s>%s<span style='color:#949494'>%s</span> %s%s</div>"
            % (titulo, frase_do_comando(ultimo), _rot(comando), trilha,
               linha_result))


# Hosts top band per request (besides the scenario ones): it stays while the
# request is in the queue or at the agent and, after the outcome, this much longer,
# so the operator sees the color change (done, failed, cancelled).
JANELA_FAIXA_PEDIDO = 120

_COR_FAIXA_PEDIDO = {"PENDING": "#7fb3d5", "SENT": "#ffd166", "DONE": "#6bcB77",
                     "FAILED": "#ff4d4d", "CANCELLED": "#9aa0a6"}


def faixa_do_pedido(ultimo, host, agora=None):
    """
    Hosts top band for the last request of an agent: host name and the
    request trail (the same as the Action column), with the step color. The
    test scenario has its own band (faixa_do_ultimo_cenario). Empty when
    the request ended more than JANELA_FAIXA_PEDIDO seconds ago.
    """
    if not ultimo or ultimo.get("command") == "chaos":
        return ""
    status = ultimo.get("status") or ""
    if status not in ("PENDING", "SENT"):
        try:
            fim = float(ultimo.get("finished_at") or 0)
        except (TypeError, ValueError):
            fim = 0
        if not fim or (agora or time.time()) - fim > JANELA_FAIXA_PEDIDO:
            return ""
    cor = _COR_FAIXA_PEDIDO.get(status, "#6bcB77")
    # One line per request, in the compact format of the scenario bands.
    return ("<div class='faixa-pedido' data-status='%s' style='display:block;margin-top:3px;"
            "padding:2px 8px;border-radius:4px;font-size:11px;border:1px solid %s;"
            "border-left:4px solid %s;white-space:normal'><b style='color:%s'>%s</b> &middot; %s</div>"
            % (_esc(status), cor, cor, cor, _esc(host), _selo_comando(ultimo, compacta=True)))


def bloco_de_pedidos(faixas):
    """
    Hosts top request bands in a collapsible block. Open by default;
    the chosen state stays in the tab (sessionStorage) and the screen script
    reapplies it on every update.
    """
    if not faixas:
        return ""
    # Arrow in the table pattern (&#9662; open, &#9656; collapsed) instead of the
    # browser marker.
    return ("<style>details.faixas-pedidos>summary{list-style:none;cursor:pointer;color:#7fb3d5;"
            "font-size:12px}details.faixas-pedidos>summary::-webkit-details-marker{display:none}"
            "details.faixas-pedidos .seta-pedidos{color:#ffd166;font-size:13px;display:inline-block;"
            "width:12px}details.faixas-pedidos .seta-aberta{display:none}"
            "details.faixas-pedidos[open] .seta-aberta{display:inline-block}"
            "details.faixas-pedidos[open] .seta-fechada{display:none}</style>"
            "<details class='faixas-pedidos' open><summary>"
            "<span class='seta-pedidos seta-aberta'>&#9662;</span>"
            "<span class='seta-pedidos seta-fechada'>&#9656;</span> %s</summary>%s</details>"
            % (_esc(t("%d pedidos em andamento ou recentes") % len(faixas)), "".join(faixas)))


# [F-229] Name of each request in Portuguese, for the state sentence.
_NOME_DO_PEDIDO = {"collect": "captura sob demanda",
                   "chaos": "cenario de teste",
                   "restart": "reinicio do agente",
                   "cadence": "troca de cadencia",
                   "plan": "rajada do plano de coleta"}


# [AUD-228] Last Seen, Uptime and Action were English also on the Portuguese screen.
_CABECALHOS_DA_MANAGER = ("Severidade", "Proxima / cadencia", "Status do agente",
                          "Ultimo contato", "Tempo ligado")


def _traduz_cabecalhos_da_manager(html):
    """[F-062] Labels of the Manager columns in the request language."""
    for rotulo in _CABECALHOS_DA_MANAGER:
        traducao = t(rotulo)
        if traducao != rotulo:
            html = html.replace(">%s<span class=\"col-grip\"" % rotulo,
                                ">%s<span class=\"col-grip\"" % traducao)
    return html.replace(">Acao</th>", ">%s</th>" % t("Acao"))


def texto_da_cadencia(capture_every, idle_mode):
    """
    [F-217] What the cadence in effect means, in words. None when the
    agent has not reported yet (older version): not measured, not zero (D-020).
    """
    if capture_every is None or idle_mode is None:
        return t("cadencia nao informada pelo agente")
    if not idle_mode:
        return t("captura a cada ciclo (modo ocioso desligado)")
    try:
        segundos = int(capture_every)
    except (TypeError, ValueError):
        return t("cadencia nao informada pelo agente")
    if segundos <= 0:
        return t("so por pedido (cadencia desligada)")
    return "%s %s" % (t("captura a cada"), _dur_humana(segundos))


def frase_do_comando(ultimo, agora=None):
    """
    [F-229] The sentence that answers "what is this agent doing now, and
    what happened last". The trail of steps stays right below; without
    this sentence, a "reiniciando" next to a "concluido" of forty
    minutes ago did not say which request each part belonged to, nor that the
    outcome was old.
    """
    if not ultimo:
        return ""
    agora = time.time() if agora is None else agora
    # [AUD-067] The name goes to HTML: what is not in the map comes out escaped.
    # [AUD-215] Each part of the sentence goes through the catalogue: the template of the whole
    # sentence only covered one duration format ("ha 1h 2m", not "ha 0s").
    nome = t(_NOME_DO_PEDIDO.get(ultimo.get("command"),
                                 _rot(ultimo.get("command") or "pedido")))
    status = ultimo.get("status", "")

    def _hora_e_idade(campo):
        try:
            epoch = float(ultimo.get(campo))
        except (TypeError, ValueError):
            return None
        return t("%s (ha %s)") % (
            # [UX-026] With the date: "concluido as 14:02:11 (ha 7d)" did not say the day.
            datetime.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S"),
            _dur_humana(max(0.0, agora - epoch)))

    if status == "PENDING":
        quando = _hora_e_idade("created_at")
        texto = ("<b>%s</b> %s%s"
                 % (t("Agora:"), t("%s aguardando o agente buscar o pedido") % nome,
                    (", " + t("pedido as %s") % quando) if quando else ""))
        cor = "#7fb3d5"
    elif status == "SENT":
        quando = _hora_e_idade("delivered_at")
        texto = ("<b>%s</b> %s%s"
                 % (t("Agora:"), t("%s em execucao no agente") % nome,
                    (", " + t("desde %s") % quando) if quando else
                    ", " + t("hora de entrega nao registrada")))
        cor = "#ffd166"
    else:
        desfecho = {"FAILED": "%s falhou", "CANCELLED": "%s foi cancelado"}.get(
            status, "%s foi concluido")
        quando = _hora_e_idade("finished_at")
        texto = ("<b>%s</b> %s%s. %s"
                 % (t("Ultimo pedido:"), t(desfecho) % nome,
                    (" " + t("as %s") % quando) if quando else
                    ", " + t("hora do desfecho nao registrada"),
                    t("Nada em execucao agora.")))
        cor = {"FAILED": "#ff4d4d", "CANCELLED": "#9aa0a6"}.get(status, "#8a8a8a")
    return ("<div class='cmd-frase' style='color:%s;font-size:11px;"
            "margin-bottom:2px'>%s</div>" % (cor, texto))


def selo_da_distribuicao(os_info):
    """
    [F-443] Badge with the name and version of the agent distribution (PRETTY_NAME
    from /etc/os-release), text only: a distribution logo is not free to use.
    """
    texto = " ".join(str(os_info or "").split())
    if not texto or texto.lower() == "linux":
        return ("<div><span class='selo-distro' title='Distribuicao nao informada pelo "
                "agente' style='color:#949494;font-size:10px'>distribuicao nao informada"
                "</span></div>")
    return ("<div><span class='selo-distro' title='Distribuicao do host (/etc/os-release)' "
            "style='display:inline-block;margin-top:3px;padding:1px 6px;border:1px solid "
            "#3a5f7a;border-radius:8px;color:#9cdcfe;font-size:10px'>%s</span></div>"
            % texto_cortado(texto, 48))


def ler_segredo(arquivo, padrao=""):
    """
    [F-043] Secret read from a file (first line), when the path is given;
    else the direct value. A file readable by other users raises a warning.
    """
    if not arquivo:
        return str(padrao or "")
    modo = os.stat(arquivo).st_mode
    if modo & 0o077:
        logging.getLogger("ServerCtrl").warning(
            "[SECRETS] %s legivel por outros usuarios (modo %o); use 0600", arquivo,
            modo & 0o777)
    with open(arquivo, "r") as arq:
        return arq.readline().strip()


def instante_iso(valor):
    """ISO 8601 date (2026-12-31 or 2026-12-31T12:00:00) as UTC epoch; 0 if empty."""
    if not valor:
        return 0.0
    import calendar
    texto = str(valor).strip().rstrip("Z")
    for formato in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return float(calendar.timegm(time.strptime(texto, formato)))
        except ValueError:
            continue
    raise RuntimeError("data invalida: %s" % valor)


# [F-492] Seconds a connection has to finish the TLS handshake, and then to send
# the request line and the headers. The limits of the body, of the answer and of
# the number of connections are in limites_de_conexao.py.
LIMITE_DO_HANDSHAKE = 10
LIMITE_DO_CABECALHO = 60


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """
    Multi-threaded HTTPS server, with the TLS handshake inside the thread of each
    connection.

    [F-492] Until 2026-12-22 the listening socket itself was wrapped, so accept()
    did the handshake in the only thread that takes new connections, with no
    time limit: a single connection that sent nothing stopped the panel and the
    delivery of every agent, with no password and no token.
    """
    daemon_threads = True
    # Connections waiting for accept(). The standard library default is 5.
    request_queue_size = 128
    # Set before serve_forever; without it nothing is served (D-033).
    contexto_tls = None

    def __init__(self, *args, **kwargs):
        # run() replaces it with the limits of the configuration.
        self.vagas = limites.Vagas()
        HTTPServer.__init__(self, *args, **kwargs)

    def process_request(self, request, client_address):
        """Refuses at once, without a thread, the connection above the limits."""
        if not self.vagas.ocupar(client_address[0], client_address[1]):
            self.shutdown_request(request)
            return
        try:
            ThreadingMixIn.process_request(self, request, client_address)
        except Exception:
            # No thread was created, so nobody else frees the place.
            self.vagas.liberar(client_address[0])
            raise

    def process_request_thread(self, request, client_address):
        """The whole life of a connection; its place is free when it ends."""
        try:
            self._atender(request, client_address)
        finally:
            self.vagas.liberar(client_address[0])

    def _atender(self, request, client_address):
        """Handshake with a time limit, then the request, all in this thread."""
        if self.contexto_tls is None:
            self.shutdown_request(request)
            return
        try:
            # The limit covers the whole handshake, not each read.
            request.settimeout(LIMITE_DO_HANDSHAKE)
            request = self.contexto_tls.wrap_socket(request, server_side=True)
            request.settimeout(None)
        except Exception as exc:
            logging.getLogger("ServerCtrl").debug("[HTTPS] Handshake with %s failed: %s",
                                                  client_address[0], exc)
            self.shutdown_request(request)
            return
        ThreadingMixIn.process_request_thread(self, request, client_address)


# [F-491] Delay from which the delivery of an agent is shown as a warning.
ATRASO_DE_ENTREGA_AVISO = 900


def entrega_do_agente(heartbeat):
    """
    Delivery state for the Health screen: (text, sort value, CSS class).

    The numbers come from the last heartbeat. An agent of an earlier version, or
    without heartbeat, does not report them: "not reported", never "up to date".
    """
    saude = (heartbeat or {}).get("saude") or {}
    pendentes = saude.get("fila_pendente")
    atraso, perdidas = saude.get("atraso_da_entrega"), saude.get("capturas_perdidas")
    if pendentes is None or atraso is None:
        return t("nao informado"), -1, "saude-fraco"
    atrasada = atraso >= ATRASO_DE_ENTREGA_AVISO
    if atrasada:
        texto = t("na fila: %s; a mais antiga ha %s") % (int(pendentes), _human_age(atraso))
    else:
        texto = t("em dia")
    if perdidas:
        texto += "; " + t("perdidas antes da entrega: %s") % int(perdidas)
    return (texto, int(atraso), "saude-estado mudo" if atrasada or perdidas else "saude-estado ok")


def nomes_extras_tls(config):
    """[AUD-102] server.tls_san: extra names and addresses in the self-signed certificate."""
    valor = ((config or {}).get('server') or {}).get('tls_san') or []
    if isinstance(valor, str):
        valor = [valor]
    return [str(v).strip() for v in valor if str(v).strip()]


def caminhos_tls(config):
    """
    Server certificate and key: server.ssl_cert/ssl_key, and lacking them
    network.ssl_cert/ssl_key.

    The example config.yaml documents the pair in both sections, and until 2026-11-20
    only server was read: whoever changed the pair in network kept serving the
    self-signed one without warning.
    """
    srv = (config or {}).get('server') or {}
    rede = (config or {}).get('network') or {}
    cert = (srv.get('ssl_cert') or rede.get('ssl_cert')
            or '/etc/sys-inspector/server_cert.pem')
    key = (srv.get('ssl_key') or rede.get('ssl_key')
           or '/etc/sys-inspector/server_key.pem')
    return cert, key


# Security headers on every response. The report uses embedded script and style,
# so the CSP allows 'unsafe-inline', but forbids any load from
# another origin, framing by another page and form submission to the outside.
CABECALHOS_SEGURANCA = (
    ("Content-Security-Policy",
     "default-src 'self'; script-src 'self' 'unsafe-inline'; "
     "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
     "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "same-origin"),
    ("Cache-Control", "no-store, no-cache, must-revalidate"),
    ("Pragma", "no-cache"),
    ("Strict-Transport-Security", "max-age=31536000"),
    # [F-461] ZAP baseline warnings of 2026-12-04: no page uses camera,
    # microphone, location or payment; and everything comes from the same origin, so
    # cross-origin isolation breaks nothing.
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


class _CorpoContado(object):
    """[F-503] The request body, counting what the routes read of it."""

    def __init__(self, bruto):
        self._bruto = bruto
        self.lidos = 0

    def read(self, *args):
        dados = self._bruto.read(*args)
        self.lidos += len(dados)
        return dados

    def __getattr__(self, nome):
        return getattr(self._bruto, nome)


class ServerHTTPHandler(BaseHTTPRequestHandler):
    """
    Handles API and Dashboard requests for the Server Mode.
    """

    # For the request line and the headers together. The standard library applies it to
    # each read, which one byte at a time would extend without end; see setup().
    timeout = LIMITE_DO_CABECALHO

    def setup(self):
        BaseHTTPRequestHandler.setup(self)
        self.rfile.close()
        self._leitura = limites.LeituraComPrazo(self.connection, self.timeout)
        self.rfile = io.BufferedReader(self._leitura)

    def parse_request(self):
        """
        [F-492] After the headers, the body has its own deadline: short for a form,
        longer for a capture, and in both extended by what keeps arriving.
        """
        certo = BaseHTTPRequestHandler.parse_request(self)
        self.connection.settimeout(limites.LIMITE_SEM_PROGRESSO)
        captura = certo and self.path.split("?")[0] == PATH_INGEST
        self._leitura.fase(limites.FOLGA_DA_CAPTURA if captura else limites.FOLGA_DO_FORMULARIO,
                           limites.TAXA_MINIMA)
        if certo:               # [AUD-277] A malformed request has no headers, and no body to count
            self.rfile = _CorpoContado(self.rfile)
        return certo

    def finish(self):
        """
        [F-503] Throws away the body nobody read, before the connection closes.

        Closing a socket with bytes still to read makes the system reset the connection,
        and the client may lose the answer already sent: a refused credential (401)
        reached the agent as "connection reset".
        """
        try:
            self._descarta_o_resto()
        except (OSError, ValueError):
            pass                    # the client left, or the time ended: nothing to keep
        finally:
            BaseHTTPRequestHandler.finish(self)

    def _descarta_o_resto(self):
        if not isinstance(self.rfile, _CorpoContado) or self._leitura.esgotado:
            return                  # a body that ran out of time gets no more of it
        falta = min((tamanho_do_corpo(self.headers) or 0) - self.rfile.lidos, MAX_DESCARTE_BYTES)
        self._leitura.fase(TEMPO_DE_DESCARTE)
        while falta > 0:
            pedaco = self.rfile.read1(min(falta, 65536))
            if not pedaco:
                return
            falta -= len(pedaco)

    def version_string(self):
        """[F-461] Server header without the product or Python version."""
        return "Sys-Inspector"

    def end_headers(self):
        """Adds the security headers to every response (SEC-007)."""
        cache_publico = getattr(self, "_cache_publico", False)
        for nome, valor in CABECALHOS_SEGURANCA:
            # The favicon is public and the same for everyone: it can be cached.
            if cache_publico and nome in ("Cache-Control", "Pragma"):
                continue
            self.send_header(nome, valor)
        BaseHTTPRequestHandler.end_headers(self)

    def _serve_ativo_publico(self, nome):
        """GET /favicon.ico and /favicon-32.png: no login, cached for a day."""
        tipo, dados = marca.conteudo(nome)
        self._cache_publico = True
        try:
            self.send_response(200)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(dados)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
        finally:
            self._cache_publico = False
        if self.command != "HEAD":
            self.wfile.write(dados)

    def _set_headers(self, content_type="text/html; charset=utf-8", status=200):
        self.send_response(status)
        self.send_header("Content-type", content_type)
        self.end_headers()

    def _rehydrate_tree(self, json_data):
        """
        Converts JSON 'processes' dict back into a ProcessTree object.
        Needed to view Agent reports on the Server.
        """
        # [REV-001, REV-002] Each known field keeps the type of its initial value;
        # the PID comes only from the dictionary key. Until 2026-12-12 any field
        # with a matching attribute was copied as sent, so a text "pid" became
        # script in the report and a text "rss" stopped the whole report.
        tree = reconstruir_arvore(json_data, ProcessTree, ProcessNode)
        for node in tree.nodes.values():
            if not isinstance(getattr(node, "connections", None), set):
                try:
                    node.connections = set(node.connections or [])
                except TypeError:
                    node.connections = set()
            if getattr(node, "invalid_fields", None):
                logging.getLogger("SysInspector.Server").warning(
                    "[CAPTURE] PID %s carried fields of the wrong type: %s",
                    node.pid, ", ".join(node.invalid_fields))
        return tree

    # [C-184] Access name by the route that decrypted the capture.
    _ACAO_DA_ROTA = (("/download/", "baixou o relatorio"), ("/agent/", "abriu o relatorio"),
                     ("/executivo/", "abriu o executivo"),
                     ("/normas/", "abriu a visao em 3 camadas"),
                     ("/pacotes/", "abriu os pacotes"), ("/sbom/", "baixou o SBOM"),
                     ("/stix/", "baixou o STIX"),
                     ("/detalhe/", "abriu o detalhe de processo"),
                     ("/diff/", "comparou capturas"),
                     ("/timeline", "leu para a linha do tempo"))

    def _registrar_acesso(self, controller, agent_uuid, capture_id, acao=None):
        """
        [C-184] Records who decrypted the capture: the panel user (with
        login on, only who went through it gets here), the source address
        and the route. Without login on, the record says so in place of the user.
        """
        registro = getattr(controller, "acessos", None)
        if registro is None:
            return
        rota = self.path.split("?")[0]
        if acao is None:
            acao = next((a for prefixo, a in self._ACAO_DA_ROTA if rota.startswith(prefixo)),
                        "decifrou a captura")
        usuario = self._usuario_do_pedido(controller)
        origem = (self.client_address or ("",))[0] if hasattr(self, "client_address") else ""
        principal = getattr(self, "principal", None) or {}
        registro.registrar(usuario, origem, self.path[:300], acao, agent_uuid, capture_id,
                           navegador=(self.headers.get("User-Agent") or "")[:200]
                           if getattr(self, "headers", None) is not None else "",
                           perfil=principal.get("perfil", ""))

    def _usuario_do_pedido(self, controller):
        """
        Who did the action on the panel, for the record (C-184) and the
        command queue (requested_by): the session user (F-037).
        """
        principal = getattr(self, "principal", None)
        if principal and principal.get("nome"):
            return principal["nome"]
        return self._usuario_do_pedido_legado(controller)

    @staticmethod
    def _usuario_do_pedido_legado(controller):
        """Rule from before per-user login (controllers without the core)."""
        return (getattr(controller, "auth_user", None)
                if getattr(controller, "auth_enabled", False)
                else "painel sem autenticacao") or "dashboard"

    def _acessos_da_captura(self, controller, capture_id):
        """Accesses to the capture and the chain check, for the custody tab."""
        registro = getattr(controller, "acessos", None)
        if registro is None:
            return None
        try:
            return {"linhas": registro.da_captura(capture_id),
                    "cadeia": registro.conferir_cadeia(completa=False)}
        except Exception as exc:
            controller.logger.error("[C-184] Leitura do registro de acessos falhou: %s", exc)
            return {"erro": str(exc)}

    def _dados_da_captura(self, controller, agent_uuid, captura_pedida=None):
        """
        Decrypted data of a capture, ready for any report:
        (data, tree, capture, history). SINGLE SOURCE of the technical report
        (screen and file) and of the executive one (F-061), so the two readings never
        start from different preparations of the same data.

        Returns (None, None, None, []) without a capture and (None, None, None,
        history) when decryption fails.
        """
        # [REV-029] Why there is no data, for _responde_sem_captura. Until
        # 2026-12-12 every case showed "no capture received yet", even a capture
        # that exists and failed to decrypt or to render.
        self._falha_da_captura = None
        historico = controller.db.get_history(0, time.time(),
                                              agent_filter=agent_uuid)
        if not historico:
            return None, None, None, []

        escolhido = None
        if captura_pedida:
            escolhido = next((s for s in historico
                              if str(s.get("id")) == str(captura_pedida)), None)
            if escolhido is None:
                # A capture of another host, or one that does not exist: never
                # fall back to the latest one, which would show other content
                # under the number the analyst asked for.
                self._falha_da_captura = (404, "A captura pedida nao existe para este host.")
                return None, None, None, historico
        escolhido = escolhido or historico[0]

        # get_snapshot_details returns the encrypted bundle; decrypt it.
        data = controller.decrypt(
            controller.db.get_snapshot_details(escolhido["id"]))
        if not data:
            meta = controller.db.get_capture_meta(escolhido["id"]) or {}
            if meta.get("loss"):
                self._falha_da_captura = (
                    410, "A captura foi perdida no agente antes da entrega: o conteudo nunca "
                         "chegou. O registro assinado e o resumo dos achados estao na cadeia "
                         "de custodia.")
            elif meta.get("purged_at"):
                self._falha_da_captura = (
                    410, "A captura foi expurgada: o conteudo saiu do banco, e a linha e o "
                         "resumo continuam na cadeia de custodia.")
            else:
                self._falha_da_captura = (
                    500, "A captura existe, mas nao pode ser decifrada com a chave deste "
                         "servidor. O motivo esta no log do servidor.")
            return None, None, escolhido, historico
        # [C-184] Records the access before building the page, and carries the
        # check to the Collection and Custody tab (the current access is included).
        self._registrar_acesso(controller, agent_uuid, escolhido["id"])
        data = dict(data)
        # The check goes through the whole record: only on the pages that
        # show it (Collection and Custody tab) or measure it (/normas), not on the
        # executive one nor on the packages one (AUD-114).
        if not getattr(self, "path", "").startswith(("/executivo/", "/pacotes/", "/sbom/")):
            data["acessos_registrados"] = self._acessos_da_captura(controller,
                                                                   escolhido["id"])

        tree = self._rehydrate_tree(data)
        # Private temporary file (mkstemp: unpredictable name, mode 0600).
        # It was /tmp/sys_server_<thread>.html: a predictable name, readable by
        # other users of the server, with the decrypted report inside.
        # The report version is that of the code that produced it, read from the single source.
        # It was fixed at "0.61.00", so every report opened by the server
        # declared itself produced by a version that no longer exists: for whoever
        # reproduces the analysis later, it is wrong information in the most
        # sensitive place.
        # [F-259] The report corner showed the instant the agent
        # STARTED building the inventory, and the bar the custody one, written when
        # closing the capture: two times for the same capture (07:58:53 and
        # 07:58:55, pointed out on 2026-10-10). Both are now the
        # capture one, when custody carries it.
        # [F-281] Last clock offset measured for this agent, so the corner
        # of the report says when the host time is not reliable.
        agente_info = next((a for a in (controller.db.get_fleet_status() or [])
                            if a.get("uuid") == escolhido.get("agent_uuid")),
                           None)
        if agente_info is not None:
            data = dict(data)
            data["clock_offset"] = agente_info.get("clock_offset")
            data["clock_measured"] = bool(agente_info.get("clock_measured"))
        # [C-160] Custody of the whole capture and the check made at
        # write time, for the report to show (it lived only in the database).
        custodia, conferencia = controller.db.get_custody_of(escolhido["id"])
        data = dict(data)
        data["custody_capture"] = {"record": custodia, "check": conferencia,
                                   "capture_id": escolhido["id"]}
        capturado = controller.db.get_captured_at(escolhido["id"])
        if capturado:
            data = dict(data)
            data["generated"] = datetime.datetime.fromtimestamp(
                capturado).strftime("%Y-%m-%d %H:%M:%S")
        # [C-069] Vulnerabilities of the capture: the inventory the agent
        # sent, crossed with the sources kept on the server.
        data = dict(data)
        data["vulnerabilidades"] = vulnerabilidades_da_captura(
            controller, escolhido["id"], data.get("packages"), kernel=(data.get("os") or {}).get("kernel"))
        # [C-183] Controls and response of the ATT&CK techniques of the capture.
        data["controles"] = controles_da_captura(controller, data.get("findings"))
        return data, tree, escolhido, historico

    def _relatorio_de(self, controller, agent_uuid, captura_pedida=None,
                      detalhe_completo=True):
        """
        Builds the report of an agent and returns (html, capture, history).

        SINGLE SOURCE of the two routes that deliver a report: the screen (`/agent/`) and the
        file (`/download/`). Keeping two builds would be the same class of
        defect this project has already paid dearly for: two representations of the same
        fact, kept in separate places, that drift apart with nothing exposing it.
        Here the cost would be higher than usual, because the piece attached to the
        case would no longer be the piece the examiner read on the screen.

        PARAMETER controller: the ServerController, where the database and the key come from.
        PARAMETER agent_uuid: agent identifier, already validated by the caller.
        PARAMETER captura_pedida: id of a specific capture, or None for the
                  most recent.
        PARAMETER detalhe_completo: False only on the screen, on request (F-236); the
                  download route always uses the default, complete.

        Returns (None, None, []) when there is no capture or decryption fails.
        """
        data, tree, escolhido, historico = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            return None, escolhido, historico
        # The file is born here and the finally covers the generation: until 2026-11-20 it
        # was created before the database queries and the finally only started after
        # generate_report, so any exception in the middle left the decrypted
        # report in the temporary directory.
        fd, tmp_filename = tempfile.mkstemp(prefix="si-relatorio-",
                                            suffix=".html")
        os.close(fd)
        try:
            gerado = generate_report(data, tree, tmp_filename, __version__,
                                     detalhe_so_com_sinal=not detalhe_completo)
            with open(tmp_filename, "r", encoding="utf-8") as fh:
                html_content = fh.read()
        finally:
            try:
                os.remove(tmp_filename)
            except OSError:
                pass
        if gerado is False or not html_content:
            # [REV-029] The capture exists and was decrypted; the report failed.
            controller.logger.error("[REPORT] Capture %s of %s: report not generated",
                                    escolhido.get("id"), agent_uuid)
            self._falha_da_captura = (
                500, "A captura existe, mas o relatorio dela nao pode ser gerado. O motivo "
                     "esta no log do servidor.")
            return None, escolhido, historico

        return html_content, escolhido, historico

    def _serve_sair(self):
        """[REV-004] GET /logout: says the session is still open and offers the button."""
        corpo = ("<p style='color:#ccc;font-size:14px'>%s</p>"
                 "<form method='post' action='/logout'><button type='submit' "
                 "style='background:#ff8c42;color:#111;border:0;padding:6px 14px;"
                 "border-radius:3px;cursor:pointer'>%s</button></form>"
                 % (_esc(t("A sessao continua aberta: a saida e pelo botao abaixo, ou pelo "
                           "botao Sair da tela Conta.")), _esc(t("Sair"))))
        self._set_headers()
        self.wfile.write(self._pagina(t("Sair"), corpo).encode("utf-8"))

    def _responde_sem_captura(self):
        """
        [REV-029] Error page of the capture routes, with the reason recorded by
        _dados_da_captura or _relatorio_de; without one, the agent has no capture.
        """
        status, texto = (getattr(self, "_falha_da_captura", None)
                         or (404, "Agente nao encontrado, ou nenhuma captura recebida dele ainda."))
        self._responde_erro(status, texto)

    def _navegacao_de_capturas(self, agent_uuid, escolhido, historico):
        """
        [F-234] Navigation bar between the captures of the same agent.

        It answers four questions the screen did not answer: how many captures
        exist, which one is being seen, how to reach the previous one and how to go back to the
        most recent. Without it, reading yesterday's capture required leaving the report,
        entering the history and choosing from the list, and comparing two required
        redoing the whole path on each switch.

        The history comes from the database in descending order, that is, the most
        recent first. "Previous" is the OLDER one (larger index) and "next"
        is the NEWER one (smaller index), which is the chronological reading and not the
        list reading.

        PARAMETER agent_uuid: agent identifier.
        PARAMETER escolhido: the capture being shown.
        PARAMETER historico: all captures of the agent, most recent first.
        """
        total = len(historico)
        if total <= 1:
            # A single capture has no navigation, but the count is still
            # stated: "1 de 1" is an answer, and answers why there are no arrows (D-020).
            return ("<span style=\"margin-left:12px; font-size:11px; "
                    "font-family:sans-serif; color:#949494\" title=\"Este agente "
                    "tem uma unica captura armazenada, entao nao ha o que "
                    "navegar.\">captura 1 de 1</span>"
                    + (_selo_tipo_captura(historico[0].get("capture_type"))
                       if historico else ""))

        ids = [str(s.get("id")) for s in historico]
        try:
            pos = ids.index(str(escolhido.get("id")))
        except ValueError:
            pos = 0

        def _seta(indice, simbolo, titulo, ativo):
            if not ativo:
                # Disabled stays VISIBLE, and does not vanish: the limit of the
                # collection is information. An arrow that disappears makes the bar
                # change width and leaves the reader not knowing whether they reached the end
                # or the screen broke.
                return ("<span style=\"color:#444; padding:4px 6px; "
                        "font-size:15px; cursor:default\" title=\"%s\">%s</span>"
                        % (titulo, simbolo))
            return ("<a href=\"/agent/%s?capture=%s\" title=\"%s\" "
                    "style=\"color:#4ec9b0; padding:4px 6px; font-size:15px; "
                    "text-decoration:none\">%s</a>"
                    % (agent_uuid, ids[indice], titulo, simbolo))

        mais_velha = pos + 1
        mais_nova = pos - 1
        # The human position counts from the OLDEST to the most recent, which is how
        # a timeline is read. The list comes the other way around.
        humana = total - pos

        def _tipo_de(indice):
            """Type of the capture at the given position, or None outside the list."""
            if 0 <= indice < total:
                return historico[indice].get("capture_type")
            return None

        def _sufixo(indice):
            """Type of the neighbor, for the arrow title: decide before clicking."""
            if not 0 <= indice < total:
                return ""
            return " (%s)" % t(_rotulo_tipo_captura(_tipo_de(indice))[0])

        partes = [
            _seta(mais_velha, "&#9664;",
                  t("Captura anterior, mais antiga que esta") + _sufixo(mais_velha),
                  mais_velha < total),
            ("<span style=\"font-size:11px; font-family:sans-serif; "
             "color:#949494\" title=\"Posicao desta captura na linha do tempo "
             "deste agente, da mais antiga para a mais recente.\">"
             "captura %d de %d</span>" % (humana, total)),
            _selo_tipo_captura(_tipo_de(pos)),
            _seta(mais_nova, "&#9654;",
                  t("Proxima captura, mais recente que esta") + _sufixo(mais_nova),
                  mais_nova >= 0),
            _seta(0, "&#9193;",
                  "Ir para a captura mais recente deste agente",
                  pos != 0),
        ]
        return ("<span style=\"margin-left:12px; display:inline-flex; "
                "align-items:center; gap:2px\">" + "".join(partes) + "</span>")

    def do_GET(self):
        controller = self.server.controller
        # [REV-029] One handler serves every request of a kept-alive connection:
        # the reason of a previous request must not leak into this one.
        self._falha_da_captura = None
        definir_idioma(idioma_do_pedido(self.path, self.headers,
                                        getattr(controller, "config", None)))

        rota_pedida = self.path.split('?')[0]
        # [F-035] Agents-only port: no screen.
        if getattr(self.server, "papel", "ambos") == "agentes":
            self._responde_erro(404, "Pagina nao encontrada.")
            return
        # Favicon: a public static resource, without a session (the browser asks for it
        # on the login screen too).
        if rota_pedida in marca.ROTAS_PUBLICAS:
            self._serve_ativo_publico(marca.ROTAS_PUBLICAS[rota_pedida])
            return
        # [F-037] Panel entry: the only routes without a session.
        if rota_pedida == '/login' and self.command == "GET":
            painel_acesso.tela_login(self, controller)
            return
        if rota_pedida == '/auth/oidc/login':
            painel_acesso.oidc_iniciar(self, controller)
            return
        if rota_pedida == '/auth/oidc/callback':
            painel_acesso.oidc_retorno(self, controller)
            return

        # [C-139, F-449] The whole panel requires login, always (including on
        # 127.0.0.1). The guard sits HERE, before routing, and not on each
        # route: a new route is born protected by default. The gatekeeper also
        # checks the profile permission for the route (F-037).
        self.principal = painel_acesso.porteiro(self, controller)
        if self.principal is None:
            return

        # Actions that change state only coming from the panel itself (see
        # pedido_da_propria_origem).
        if (self.path.split('?')[0].startswith(ACOES_DO_PAINEL)
                and self.command != "POST"):
            # [UX-008] An action that changes state does not go by GET: a link opened in
            # another tab, browser preloading or an image on a third-party
            # page queue nothing.
            self._responde_erro(
                405, "Esta acao so e aceita pelos botoes do painel (POST). "
                "Abrir o endereco dela numa aba nao enfileira nada.",
                cabecalhos=[("Allow", "POST")])
            return

        if (self.path.split('?')[0].startswith(ACOES_DO_PAINEL)
                and not pedido_da_propria_origem(self.headers)):
            controller.logger.warning(
                "[SECURITY] Action refused, not from this panel: %s",
                self.path.split('?')[0])
            self._responde_erro(
                403, "Acao recusada: o pedido nao saiu deste painel.")
            return

        # [AUD-064] Route without the query: the return of the actions comes with
        # ?aviso=..., and comparing with the whole self.path gave 404.
        rota = self.path.split('?')[0]

        if rota.startswith(painel_acesso.ROTA_DA_API):
            # Public read API: the gatekeeper has already checked the token and the profile.
            from src.controllers import api_publica
            api_publica.atender(self, controller)
            return

        if painel_acesso.e_rota_taxii(rota):
            # [C-100] Read-only TAXII collection; token already checked. The reading is recorded.
            from src.core import taxii
            fila = getattr(controller, "saidas", None)
            feito = taxii.atender(self, fila.colecao_taxii if fila else None,
                                  urlparse.parse_qs(urlparse.urlparse(self.path).query))
            if feito == 200 and "/objects" in rota:
                self._registrar_acesso(controller, "", 0, acao="leu a colecao TAXII")
            return

        if rota == '/metrics':
            # Metrics in the Prometheus format; the gatekeeper has already checked the token.
            from src.core.metricas import TIPO_CONTEUDO, coletar, texto_prometheus
            corpo = texto_prometheus(coletar(controller, __version__,
                                             epoch_do_last_seen=epoch_do_last_seen)
                                     ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", TIPO_CONTEUDO)
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
            return

        if rota == '/saude':
            self._serve_saude(controller)
            return

        if rota == '/relatorios' or rota.startswith('/relatorios/'):
            # [F-464] Reports module: catalogue and generation.
            from src.controllers import tela_relatorios
            tela_relatorios.atender(self, controller, self.principal)
            return

        if rota == '/conta':
            painel_acesso.tela_conta(self, controller, self.principal)

        elif rota == '/admin/usuarios':
            painel_acesso.tela_usuarios(self, controller, self.principal)

        elif rota == '/admin/acessos':
            painel_acesso.tela_acessos(self, controller, self.principal)

        elif rota == '/admin/certificados':
            painel_acesso.tela_certificados(self, controller, self.principal)

        elif rota == '/':
            # --- DASHBOARD ---
            self._serve_dashboard(controller.db, controller.commands)

        elif rota == '/log':
            # [REV-004] Exact route; the query (?agent=<uuid> from the command queue
            # badge) is read by the screen. With startswith, GET /logout opened this
            # screen and the session stayed open.
            self._serve_command_log(controller)

        elif rota == '/logout':
            # [REV-004] Typing /logout in the address bar used to keep the session
            # open. Leaving changes state, so it is a POST from this page.
            self._serve_sair()

        elif self.path.startswith('/cmdcancel/'):
            # /cmdcancel/<id>[?agent=<uuid>]: cancels ONE waiting request.
            alvo = self.path.split('?')[0].strip('/').split('/')
            volta = destino_do_log(self.path)
            aviso = "erro"
            try:
                if len(alvo) == 2:
                    ok = controller.commands.cancel(int(alvo[1]),
                                                    requested_by=self._usuario_do_pedido(controller))
                    controller.logger.info("[CMD] cancel #%s -> %s", alvo[1], ok)
                    aviso = "cancelado" if ok else "recusado"
            except Exception as e:
                controller.logger.error("[CMD] Could not cancel: %s", e)
            volta += ("&" if "?" in volta else "?") + "aviso=" + aviso
            self.send_response(302)
            self.send_header("Location", volta)
            self.end_headers()
            return

        elif self.path.startswith('/cmdclear/'):
            # /cmdclear/<uuid>: cancels EVERYTHING waiting on that agent. It does not
            # touch what was already delivered; it is the queue recovery button.
            uuid_alvo = self.path.split('?')[0].strip('/').split('/')[-1]
            if uuid_alvo == "todos":
                # [UX-032] Batch cancellation, from /log?estado=pendentes.
                aviso = "erro"
                try:
                    n = controller.commands.clear_all_pending(
                        requested_by=self._usuario_do_pedido(controller))
                    controller.logger.info("[CMD] every queue cleared (%d)", n)
                    aviso = "fila_limpa"
                except Exception as e:
                    controller.logger.error("[CMD] Could not clear every queue: %s", e)
                self.send_response(302)
                self.send_header("Location", "/log?estado=pendentes&aviso=" + aviso)
                self.end_headers()
                return
            if not id_valido(uuid_alvo):
                self._recusa_id(uuid_alvo)
                return
            aviso = "erro"
            try:
                n = controller.commands.clear_pending(uuid_alvo,
                                                      requested_by=self._usuario_do_pedido(controller))
                controller.logger.info("[CMD] queue of %s cleared (%d)",
                                       uuid_alvo, n)
                aviso = "fila_limpa"
            except Exception as e:
                controller.logger.error("[CMD] Could not clear queue: %s", e)
            self.send_response(302)
            self.send_header("Location", "/log?agent=" + uuid_alvo
                             + "&aviso=" + aviso)
            self.end_headers()
            return

        elif rota == '/timeline':
            self._serve_timeline(controller)

        elif self.path.split('?')[0] == '/cenarios':
            self._serve_cenarios(controller)

        elif self.path.split('?')[0] == '/calendario':
            self._serve_calendario(controller)

        elif rota == '/capabilities':
            self._serve_capabilities(controller)

        elif rota in ('/planos', '/planos/confirmar') or rota.startswith('/cmdplano/'):
            from src.controllers import tela_plano
            tela_plano.atender(self, controller, rota)

        elif rota in (tela_configuracoes.ROTA, tela_configuracoes.ROTA_DA_COPIA):
            # [F-513] Settings of the server.
            tela_configuracoes.atender(self, controller)

        elif rota == '/exportacao':
            from src.controllers import tela_exportacao
            tela_exportacao.atender(self, controller)

        elif rota == '/fontes':
            # [C-069, C-183] State of the bases kept on the server.
            self._set_headers()
            self.wfile.write(self._pagina(
                t("Fontes"), corpo_da_tela_das_fontes(
                    fontes_de_vulnerabilidade(controller),
                    fontes_de_controles(controller),
                    mostrar_caminho=((getattr(self, "principal", None) or {}).get("perfil")
                                     == "admin"),
                    hosts=controller.db.get_fleet_status() or [])).encode("utf-8"))

        elif rota.startswith('/pacotes/'):
            # [UX-023] /pacotes/<uuid>?capture=<id>: inventario e SBOM.
            partes_pk = rota.strip('/').split('/')
            alvo_pk = partes_pk[1] if len(partes_pk) == 2 else ""
            if not id_valido(alvo_pk):
                self._recusa_id(alvo_pk)
                return
            self._serve_pacotes(controller, alvo_pk)

        elif rota == '/conformidade':
            self._serve_conformidade_geral(controller)

        elif rota.startswith('/conformidade/'):
            # [C-061, C-064, C-065] /conformidade/<uuid>
            alvo_cf = rota.strip('/').split('/')[-1]
            if not id_valido(alvo_cf):
                self._recusa_id(alvo_cf)
                return
            self._serve_conformidade(controller, alvo_cf)

        elif rota.startswith('/scap-correcao/'):
            # [C-064, D-050] /scap-correcao/<uuid>?rodada=<id>&tipo=bash|ansible
            partes_sc = rota.strip('/').split('/')
            alvo_sc = partes_sc[-1]
            # [AUD-140] Fixed arity: /scap-correcao/<uuid> and nothing else.
            if len(partes_sc) != 2 or not id_valido(alvo_sc):
                self._recusa_id(alvo_sc)
                return
            self._serve_correcao_scap(controller, alvo_sc)

        elif rota.startswith('/sbom/'):
            # [D-040] /sbom/<uuid>?capture=<id>&formato=cyclonedx|spdx
            partes_sb = rota.strip('/').split('/')
            alvo_sb = partes_sb[1] if len(partes_sb) == 2 else ""
            if not id_valido(alvo_sb):
                self._recusa_id(alvo_sb)
                return
            self._serve_sbom(controller, alvo_sb)

        elif rota.startswith('/stix/'):
            # /stix/<uuid>?capture=<id>: STIX 2.1 bundle of the findings.
            partes_st = rota.strip('/').split('/')
            alvo_st = partes_st[1] if len(partes_st) == 2 else ""
            if not id_valido(alvo_st):
                self._recusa_id(alvo_st)
                return
            self._serve_stix(controller, alvo_st)

        elif rota == '/queue':
            self._serve_queue(controller)

        elif self.path.startswith('/priority/'):
            # /priority/<uuid>/<valor>: repositions an agent in the queue.
            # Validation comes BEFORE the arity test, and not inside it.
            #
            # Measured on 2026-08-20: with the guard inside `len == 3`, a value
            # containing a slash (`/priority/<script>x</script>/5`) became FOUR
            # segments and escaped the whole validation. It was not exploitable,
            # because nothing is used when the arity does not match, but it left the
            # protection dependent on the URL format: the next branch someone
            # adds here would be born without any validation.
            partes = rota.strip('/').split('/')
            if len(partes) >= 2 and not id_valido(partes[1]):
                self._recusa_id(partes[1])
                return
            aviso = "erro"
            if len(partes) == 3:
                try:
                    controller.queue.set_priority(partes[1], int(partes[2]))
                    controller.logger.info("[QUEUE] Priority of %s set to %s",
                                           partes[1], partes[2])
                    aviso = "prioridade"
                except Exception as e:
                    controller.logger.error("[QUEUE] Could not set priority: %s", e)
            self.send_response(302)
            self.send_header("Location", "/queue?aviso=" + aviso)
            self.end_headers()
            return

        elif rota.startswith('/executivo/'):
            # [F-061] Executive report of a capture. [AUD-080] Exactly
            # /executivo/<uuid>: an extra segment is refused.
            partes_ex = rota.strip('/').split('/')
            alvo_ex = partes_ex[1] if len(partes_ex) == 2 else ""
            if not id_valido(alvo_ex):
                self._recusa_id(alvo_ex)
                return
            self._serve_executivo(controller, alvo_ex)

        elif rota.startswith('/normas/'):
            # [C-183] 3-layer view of a capture. Exactly
            # /normas/<uuid>, like /executivo/: an extra segment is refused.
            partes_tc = rota.strip('/').split('/')
            alvo_tc = partes_tc[1] if len(partes_tc) == 2 else ""
            if not id_valido(alvo_tc):
                self._recusa_id(alvo_tc)
                return
            self._serve_tres_camadas(controller, alvo_tc)

        elif rota.startswith('/detalhe/'):
            # [F-064] /detalhe/<uuid>/<pid>?capture=<id>: the detail of ONE
            # process of the capture, for the reduced screen.
            partes = rota.strip('/').split('/')
            if len(partes) != 3 or not id_valido(partes[1]):
                self._recusa_id(partes[1] if len(partes) > 1 else "")
                return
            self._serve_detalhe(controller, partes[1], partes[2])

        elif rota.startswith('/cadencia/'):
            partes_cad = rota.strip('/').split('/')
            alvo_cad = partes_cad[1] if len(partes_cad) == 2 else ""
            if not id_valido(alvo_cad):
                self._recusa_id(alvo_cad)
                return
            self._serve_cadencia(controller, alvo_cad)

        elif rota.startswith('/cmdcadencia/'):
            # [F-217] POST of the cadence screen form. It went through the
            # guards above (credential, POST, same origin).
            partes_cad = rota.strip('/').split('/')
            alvo_cad = partes_cad[1] if len(partes_cad) == 2 else ""
            if not id_valido(alvo_cad):
                self._recusa_id(alvo_cad)
                return
            self._enfileira_cadencia(controller, alvo_cad)
            return

        elif rota.startswith('/ocioso/'):
            # [C-107 to C-115] Idle agent panel.
            partes_oc = rota.strip('/').split('/')
            alvo_oc = partes_oc[1] if len(partes_oc) == 2 else ""
            if not id_valido(alvo_oc):
                self._recusa_id(alvo_oc)
                return
            self._serve_ocioso(controller, alvo_oc)

        elif rota.startswith('/referencia/') or rota.startswith('/cmdreferencia/'):
            # [C-049] Reference machine: comparison (GET) and choice (POST).
            partes_rf = rota.strip('/').split('/')
            alvo_rf = partes_rf[1] if len(partes_rf) == 2 else ""
            if not id_valido(alvo_rf):
                self._recusa_id(alvo_rf)
                return
            if rota.startswith('/cmdreferencia/'):
                self._grava_referencia(controller, alvo_rf)
                return
            self._serve_referencia(controller, alvo_rf)

        elif rota.startswith('/etiquetas/') or rota.startswith('/cmdetiquetas/'):
            # Agent tags: form (GET) and write (POST, COMANDAR profile).
            partes_et = rota.strip('/').split('/')
            alvo_et = partes_et[1] if len(partes_et) == 2 else ""
            if not id_valido(alvo_et):
                self._recusa_id(alvo_et)
                return
            if rota.startswith('/cmdetiquetas/'):
                self._grava_etiquetas(controller, alvo_et)
                return
            self._serve_etiquetas(controller, alvo_et)

        elif rota.startswith('/cmdescalada/') or rota.startswith('/cmdsugestoes/'):
            partes_oc = rota.strip('/').split('/')
            alvo_oc = partes_oc[1] if len(partes_oc) == 2 else ""
            if not id_valido(alvo_oc):
                self._recusa_id(alvo_oc)
                return
            self._grava_escalada(controller, alvo_oc,
                                 so_sugestoes=rota.startswith('/cmdsugestoes/'))
            return

        elif rota == '/cobertura':
            # [F-070] Matriz de cobertura ATT&CK: cenario x deteccao.
            from src.core import cobertura
            self._set_headers()
            self.wfile.write(self._pagina(
                t("Cobertura ATT&CK"),
                cobertura.corpo_da_tela(cobertura.matriz(), _esc, t)).encode("utf-8"))

        elif rota == '/retencao':
            # [C-116 to C-118] Retention per capture type.
            from src.exporters.tela_ocioso import corpo_da_retencao
            uso = RetentionPolicy(controller.db.db_path, controller.config).usage()
            self._set_headers()
            atalho = ("<p><a class='btn' href='/configuracoes#retention'>&#9881; %s</a></p>"
                      % _esc(t("Alterar os limites"))) if self._administrador() else ""
            self.wfile.write(self._pagina(t("Retencao"), atalho + corpo_da_retencao(uso)
                                          ).encode("utf-8"))

        elif rota == '/cmdretencao':
            self._aplica_retencao(controller)
            return

        elif rota == '/custodia':
            self._serve_custodia_geral(controller)

        elif self.path.startswith('/custodia/'):
            alvo_cust = self.path.split('?')[0].split('/')[-1]
            if not id_valido(alvo_cust):
                self._recusa_id(alvo_cust)
                return
            self._serve_custodia(controller, alvo_cust)

        elif self.path.startswith('/history/'):
            alvo_hist = self.path.split('?')[0].split('/')[-1]
            if not id_valido(alvo_hist):
                self._recusa_id(alvo_hist)
                return
            self._serve_history(controller, alvo_hist)

        elif self.path.startswith('/diff/'):
            self._serve_diff(controller)

        elif self.path.startswith('/cmd/'):
            # /cmd/<acao>/<uuid>: the analyst queues; nothing is run here.
            partes = rota.strip('/').split('/')
            if len(partes) == 3 and not id_valido(partes[2]):
                self._recusa_id(partes[2])
                return
            aviso = "recusado"
            # The burst of a plan is requested only by the plan task, never by address.
            if len(partes) == 3 and partes[1] in ALLOWED and partes[1] != CMD_PLAN:
                # [2026-11-23] The scenario duration comes from the server
                # configuration (global or per agent), default 90 s.
                params = None
                if partes[1] == "chaos":
                    params = {"duration": duracao_do_cenario_para(
                        controller.config, partes[2])}
                elif partes[1] == "scap":
                    # [C-061] Profile requested on the screen; the agent checks it against
                    # the content installed on the host.
                    perfil = perfil_scap_pedido(self.path, controller.config)
                    # Marks the request of the default profile: the agent may
                    # swap it for another one that exists in the host content.
                    params = {"profile": perfil,
                              "profile_default": perfil == perfil_scap_pedido("", controller.config)}
                try:
                    controller.commands.enqueue(partes[2], partes[1],
                                                params=params,
                                                requested_by=self._usuario_do_pedido(controller))
                    controller.logger.info("[CMD] '%s' queued for %s",
                                           partes[1], partes[2])
                    aviso = "enfileirado"
                except Exception as e:
                    controller.logger.error("[CMD] Could not queue: %s", e)
            # [UX-008] Goes back to the screen the action came from, with the notice.
            self.send_response(302)
            self.send_header("Location", volta_da_acao(self.headers, "/", aviso))
            self.end_headers()
            return

        elif self.path.startswith('/download/'):
            # --- [C-149] THE REPORT AS A FILE ---
            #
            # It stays on the SERVER, and not on the agent, for three reasons that are not
            # convenience:
            #   1. the agent writing on the inspected host contaminates the target, which
            #      is the same rule already set for the chaos scenario (D-025);
            #   2. the agent encrypts with the public key and CANNOT read what it
            #      collected, so it would have no way to build the report;
            #   3. the agent has no web server, only outbound calls, and giving
            #      it a download would mean opening a port in the most
            #      privileged process of the hosts.
            #
            # The file comes WITHOUT the navigation bar: it is a screen tool,
            # and a piece attached to a case cannot carry controls that
            # point to a server whoever reads the case cannot reach.
            caminho, _, consulta = self.path.partition("?")
            agent_uuid = caminho.split('/')[-1]
            if not id_valido(agent_uuid):
                self._recusa_id(agent_uuid)
                return
            args = urlparse.parse_qs(consulta or "")
            captura_pedida = (args.get("capture") or [None])[0]
            html_content, escolhido, _hist = self._relatorio_de(
                controller, agent_uuid, captura_pedida)

            if not html_content or not escolhido:
                self._responde_sem_captura()
                return

            # File name: host and instant of the COLLECTION, not of the download. Whoever
            # receives the piece needs to know which moment it refers to without opening it.
            # get_history only returns hot columns and does NOT carry the hostname;
            # it lives in the agents table. Without this lookup the file would come out
            # named by the UUID, which tells nobody which machine the piece is from.
            host = ""
            for agente in (controller.db.get_agents() or []):
                if str(agente.get("uuid")) == agent_uuid:
                    host = str(agente.get("hostname") or "")
                    break
            host = host or agent_uuid
            # The hostname comes from the analyzed host: only what is safe in a file
            # name survives, so there is no path traversal nor breaking
            # of the Content-Disposition header.
            host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:64] or "host"
            momento = _momento_utc_do_arquivo(escolhido.get("timestamp"))
            nome = "sys-inspector_%s_%s.html" % (host, momento)

            corpo = html_content.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % nome)
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
            return

        elif self.path.startswith('/agent/'):
            # --- VIEW AGENT SNAPSHOT ---
            caminho, _, consulta = self.path.partition("?")
            agent_uuid = caminho.split('/')[-1]
            if not id_valido(agent_uuid):
                self._recusa_id(agent_uuid)
                return
            args = urlparse.parse_qs(consulta or "")
            # SPECIFIC capture requested (?capture=<id>), or the most recent.
            #
            # The timeline pivot arrives here pointing at the capture the
            # event came FROM, and not the current one: an ephemeral process (a shell, a
            # sleep) no longer exists in the most recent capture, so always opening the
            # last one made the pivot fall into "not in this capture" almost always.
            # Opening the source capture, the process is there.
            captura_pedida = (args.get("capture") or [None])[0]
            # [F-253] "Ir para data e hora": the capture at or before the instant.
            quando = instante_do_formulario((args.get("quando") or [""])[0])
            if quando is not None and not captura_pedida:
                proxima = controller.db.capture_at(agent_uuid, quando)
                captura_pedida = str(proxima) if proxima else None
            # Single source with the download route (C-149): the piece attached
            # to the case has to be the same piece the examiner read on the screen.
            # [F-236] On the screen, by default, only the detail of the processes with a
            # signal; ?detalhe=todos brings that of all. The download does not go through
            # here: it is always complete.
            detalhe_todos = (args.get("detalhe") or [""])[0] == "todos"
            html_content, escolhido, historico = self._relatorio_de(
                controller, agent_uuid, captura_pedida,
                detalhe_completo=detalhe_todos)

            if html_content and escolhido:
                snaps = [escolhido]  # the timestamp and the age use this

                # Return to the hosts list: without it the analyst enters the
                # report of a host and is left with no way back.
                # Own bar above the report, in the document flow.
                # With position:fixed the button floated over the title and
                # covered the tool name; taking up space it
                # only pushes the content down.
                # Host actions bar: the same actions as the manager,
                # within reach of whoever is already reading the report of that agent.
                def _acao(caminho, icone, titulo, extra=""):
                    # [F-232] No border: the icons follow the same language
                    # as the filter bar of the Processes tab and the
                    # Manager table. The box around each emoji created six
                    # rectangles competing with the report for attention.
                    return ("<a href=\"/cmd/%s/%s\" title=\"%s\" "
                            "style=\"color:#4ec9b0; padding:2px 3px; "
                            "margin-left:3px; opacity:0.75; "
                            "text-decoration:none; font-size:17px;%s\">%s</a>"
                            % (caminho, agent_uuid, titulo, extra, icone))

                # CAPTURE AGE, highlighted.
                #
                # The report opened here is always the most recent that arrived, and
                # nothing on the screen said when it is from. A report from half an hour
                # ago is indistinguishable from a freshly collected one, and the reading
                # that produced in use was that the requested capture
                # had failed, when what was on the screen was simply the
                # previous one. Yellow from 15 minutes, red from
                # one hour: it is not an alarm, it is the information that what is being
                # read may not describe the current state of the host.
                # [F-259] Captured and collected are different instants:
                # snapshots.timestamp is when the SERVER wrote it (collection); the
                # capture made by the agent is in the custody. Until 2026-10-09 the
                # bar said "capturado em" showing the collection. Without the
                # agent date, the bar honestly says "coletado em".
                coletado = float(snaps[0].get('timestamp') or 0)
                capturado = controller.db.get_captured_at(snaps[0].get('id'))
                referencia = capturado if capturado else coletado
                idade_seg = time.time() - referencia
                cor_idade = ("#ff4d4d" if idade_seg > 3600
                             else "#ffd166" if idade_seg > 900 else "#6a9955")
                fmt = "%Y-%m-%d %H:%M:%S"
                if capturado:
                    rotulo = "capturado em"
                    dica = ("Momento em que o agente capturou estes dados. O "
                            "relatorio descreve o host NAQUELE instante, e nao "
                            "agora. Coletado pelo servidor em %s (atraso de "
                            "%s)." % (datetime.datetime.fromtimestamp(
                                coletado).strftime(fmt),
                                calendario.fmt_atraso(max(0.0, coletado - capturado))))
                else:
                    rotulo = "coletado em"
                    dica = ("Momento em que o servidor recebeu estes dados. "
                            "Esta captura nao traz o instante em que o agente "
                            "a fez.")
                carimbo = (
                    "<span title=\"%s\" style=\"margin-left:16px; "
                    "font-size:11px; font-family:sans-serif; color:#949494\">"
                    "%s %s <b style=\"color:%s\">(%s)</b></span>"
                    % (dica, t(rotulo),
                       datetime.datetime.fromtimestamp(referencia).strftime(fmt),
                       cor_idade, _human_age(idade_seg)))

                back = (
                    # [F-231] Lower bar: 8px above and below were
                    # height taken from the tree, which is where the work happens.
                    # [F-232] The old button label became "Manager": the button goes back to the
                    # Manager screen, and it is the name of the DESTINATION the operator
                    # looks for, not a synonym of the concept.
                    "<div style=\"background:#1a1a1a; border-bottom:1px solid #333; "
                    # [UX-011] Line break on a narrow screen, instead of
                    # pushing the buttons out of the window.
                    "padding:4px 16px; display:flex; align-items:center; "
                    "flex-wrap:wrap; row-gap:4px\">"
                    # Same design as the Timeline and Captures /
                    # Collections buttons (requested on 2026-10-10).
                    + ("<a href=\"/\" title=\"Voltar para a tela Manager\" "
                       "style=\"%s\">&larr; Manager</a>" % _ESTILO_BOTAO_BARRA)
                    + carimbo
                    # [F-234] Navigation between the captures of this agent. The
                    # report bar is its place: whoever is reading a capture wants to
                    # see the previous one without leaving for the history and coming back.
                    + self._navegacao_de_capturas(agent_uuid, escolhido,
                                                  historico)
                    # [C-149] The report as a FILE. Before the modes were removed,
                    # the capture wrote report/sys-inspector_<host>_<ts>.html;
                    # after that only the browser "save as" was left, which
                    # produces an artifact without an origin stamp. In a
                    # forensic tool the report is the piece attached to the case.
                    + ("<a href=\"/download/%s?capture=%s\" "
                       "title=\"Baixar este relatorio como arquivo, para anexar. "
                       "Vem sempre completo, com o detalhe de todos os processos, "
                       "inclusive os que esta tela mostra sem detalhe.\" "
                       "style=\"color:#4ec9b0; padding:4px 6px; "
                       "margin-left:12px; opacity:0.75; "
                       "text-decoration:none; font-size:17px\">&#128190;</a>"
                       % (agent_uuid, escolhido.get("id")))
                    # [F-495] (D-070) "Comparar" with text, instead of the clock
                    # icon equal to the Timeline one; the captures list keeps its link.
                    + atalhos_de_comparacao(agent_uuid, escolhido, historico, _ESTILO_BOTAO_BARRA)
                    # [F-258/F-259] The two calendars inside the host, already
                    # filtered by it: the same buttons as the general bar.
                    # The style goes in the link itself: the navlink class of the
                    # Manager does not exist on the report page, and the buttons
                    # showed as underlined links (seen on
                    # 2026-10-10).
                    # [F-253] (D-070) One calendar for the host, with the two tabs,
                    # and the events of the hour of this capture.
                    + calendario_e_eventos_da_hora(agent_uuid, escolhido, _ESTILO_BOTAO_BARRA, referencia)
                    + controle_de_detalhe(agent_uuid, escolhido.get("id"),
                                          detalhe_todos)
                    + ("<a href=\"/executivo/%s?capture=%d\" title=\"%s\" "
                       "style=\"%s;margin-left:12px\">&#128196; %s</a>"
                       % (agent_uuid, int(escolhido.get("id")),
                          _esc(t("Relatorio executivo desta captura")),
                          _ESTILO_BOTAO_BARRA, _esc(t("Relatorio executivo"))))
                    # [C-183] 3-layer view, in a new tab.
                    + ("<a href=\"/normas/%s?capture=%d\" target=\"_blank\" "
                       "rel=\"noopener\" title=\"Fato tecnico, resposta e "
                       "custodia desta captura, ligados entre si (nova aba)\" "
                       "style=\"%s;margin-left:6px\">&#9776; Visao em 3 camadas</a>"
                       % (agent_uuid, int(escolhido.get("id")), _ESTILO_BOTAO_BARRA))
                    # [UX-023] Packages inventory and the two SBOM
                    # downloads on a single page, in a new tab.
                    + ("<a href=\"/pacotes/%s?capture=%d\" target=\"_blank\" "
                       "rel=\"noopener\" title=\"Inventario de pacotes desta captura "
                       "e o SBOM (CycloneDX e SPDX) para baixar (nova aba)\" "
                       "style=\"%s;margin-left:6px\">&#128230; Pacotes / SBOM</a>"
                       % (agent_uuid, int(escolhido.get("id")), _ESTILO_BOTAO_BARRA))
                    # [F-497] Every format of this capture (STIX, SBOM, OCSF and the others).
                    + ("<a href=\"/exportacao?host=%s&amp;capture=%d\" target=\"_blank\" rel=\"noopener\" "
                       "title=\"Todos os formatos desta captura: STIX, SBOM, OCSF e outros (nova aba)\" "
                       "style=\"%s;margin-left:6px\">&#128228; Exportar</a>"
                       % (agent_uuid, int(escolhido.get("id")), _ESTILO_BOTAO_BARRA))
                    + _acao("collect", "&#128248;",
                            "Solicitar captura agora: entra na fila, o agente "
                            "executa no proximo check-in (ate ~1 ciclo)")
                    + (_acao("chaos", "&#9760;",
                             "APENAS LAB: cenario de teste por %ds, depois captura"
                             % duracao_do_cenario_para(controller.config,
                                                       agent_uuid))
                       if cenario_liberado(controller.db, agent_uuid) else
                       # [REV-005] The agent declared the scenario off: the
                       # button stays visible, dimmed, saying why.
                       "<span title=\"%s\" style=\"color:#999;padding:2px 3px;margin-left:3px;"
                       "font-size:17px;cursor:not-allowed\">&#9760;</span>"
                       % _esc(t("Cenario de teste desligado neste agente "
                                "(daemon.allow_scenarios: false no config.yaml do agente)")))
                    + aviso_de_versao_do_agente(
                        controller.db.versao_do_coletor(escolhido.get("id")))
                    + _acao("restart", "&#128260;", "Restart the agent (queued)")
                    # [C-060] Compliance through OpenSCAP: screen with the runs,
                    # the drift and the evaluation request per profile.
                    + ("<a href=\"/conformidade/%s\" title=\"Conformidade pelo "
                       "OpenSCAP: rodadas, deriva entre elas e pedido de avaliacao "
                       "por perfil\" style=\"%s;margin-left:6px\">&#9989; "
                       "Conformidade (OpenSCAP)</a>" % (agent_uuid, _ESTILO_BOTAO_BARRA))
                    + "</div>")
                # Anchors the link on the first element of the body, and not on the
                # string "<body>": that sequence also shows INSIDE the
                # report JavaScript (win.document.write('</head><body>')),
                # and injecting there broke the syntax of the whole script,
                # bringing down the tabs and all the tree controls.
                # [F-357, F-360] Scenario run of this agent: in progress
                # or the last one, with the link to its capture, right below the
                # bar; and the open scenario capture gets the mark.
                faixa_cen, _est = faixa_do_ultimo_cenario(
                    controller.db, controller.commands, agent_uuid)
                if faixa_cen:
                    back += ("<div style='padding:2px 16px;background:#1a1a1a'>"
                             "%s</div>" % faixa_cen)
                # [F-313] Single menu: the bar of the server screens at the top,
                # and the capture context bar right below. The downloaded
                # file (C-149) carries neither of the two.
                # [AUD-215] The report already came out translated; what is injected after it
                # (bar, scenario band) goes through the catalogue here.
                # [F-253] (D-070) Where one is: host, day, hour and capture, each a
                # link, and the field to go to another date and time.
                back += trilha_da_captura(agent_uuid, _nome_do_host(controller, agent_uuid), escolhido, referencia)
                back = aviso_da_acao(self.path) + traduzir_html(back) + js_acoes_post() + JS_AJUDA
                if not detalhe_todos:
                    # [F-064] Where the reduced screen fetches the detail that
                    # stopped coming along. uuid validated, integer id.
                    back += ("<script>window.SI_DETALHE_URL='/detalhe/%s/{pid}"
                             "?capture=%d';</script>"
                             % (agent_uuid, int(escolhido.get("id"))))
                html_content = barras_do_relatorio(
                    html_content, menu_unico("", len(self._trocas_de_chave()), self._administrador()), back)
                # [UX-023] In the Vulnerabilities tab, the link to the inventory.
                from src.exporters.html_report import MARCA_LINK_PACOTES
                html_content = html_content.replace(
                    MARCA_LINK_PACOTES,
                    "<a href='/pacotes/%s?capture=%d' target='_blank' rel='noopener'>"
                    "%s</a>"
                    % (agent_uuid, int(escolhido.get("id")),
                       _esc(t("Ver todos os pacotes e baixar o SBOM"))), 1)

                self._set_headers()
                self.wfile.write(html_content.encode('utf-8'))
                return

            self._responde_sem_captura()

        else:
            self._responde_erro(404, "Pagina nao encontrada.")

    def _read_json(self, limite=None):
        """Reads the request body as JSON; None if invalid or above the limit."""
        length = tamanho_do_corpo(self.headers)
        if length is None or (limite is not None and length > limite):
            return None
        try:
            return json.loads(self.rfile.read(length)) if length else {}
        except Exception:
            return None

    def _reply(self, payload, status=200):
        self._set_headers(status=status, content_type="application/json")
        self.wfile.write(json.dumps(payload).encode('utf-8'))

    def _painel_autorizado(self, controller):
        """
        Panel Basic Auth (C-139), recovered from the removed web_controller.

        Two differences from the original, and both are deliberate:

        - The original was a Flask hook (`request.authorization`). Here the
          server is BaseHTTPRequestHandler, so the header is decoded by
          hand. It was not a copy: it was a reimplementation of the same contract.
        - The USER NAME comparison uses hmac.compare_digest, and not "==".
          The short comparison leaks, through time, how many leading characters
          match. For the PASSWORD this was already handled by check_password_hash; the
          name was left out.

        Returns True when it may proceed. Auth off returns True (keeps the
        open behavior for whoever configured nothing), and auth on WITHOUT a
        hash returns False: fail closed, because the operator asked for protection.
        """
        if not controller.auth_enabled:
            return True
        if not controller.auth_hash:
            return False

        cabecalho = self.headers.get('Authorization', '') or ''
        if not cabecalho.startswith('Basic '):
            return False
        try:
            cru = base64.b64decode(cabecalho[6:].strip()).decode('utf-8', 'replace')
        except Exception:
            return False
        usuario, _, senha = cru.partition(':')

        if not hmac.compare_digest(str(usuario), str(controller.auth_user)):
            return False
        try:
            from werkzeug.security import check_password_hash
        except ImportError:
            # Without the library there is no way to check the password. Refusing is the only
            # honest answer: going on open would hand over all hosts.
            controller.logger.error(
                "[AUTH] werkzeug ausente: nao ha como conferir a senha, e o "
                "painel esta RECUSANDO acesso.")
            return False
        return bool(check_password_hash(controller.auth_hash, senha))

    def _pede_credencial(self):
        """401 response with the Basic challenge."""
        # Without the menu: whoever has not logged in yet has nowhere to go.
        corpo = ("<html lang='" + lang_html() + "'><head><meta charset='UTF-8'>" + marca.LINK_ICONE_PAINEL
                 + "<title>Sys-Inspector | "
                 "Login</title></head><body style='background:#1e1e1e;"
                 "color:#ccc;font-family:sans-serif;padding:40px'>"
                 "<h2 style='font-weight:300'>Sys-Inspector</h2>"
                 "<p>%s</p></body></html>" % _esc(t("Este painel exige usuario e senha."))
                 ).encode("utf-8")
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="Sys-Inspector"')
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _recusa_id(self, valor):
        """
        Refuses an identifier that did not pass the allowlist (C-140).

        Returns 400 and does NOT echo the received value: repeating in the response an
        input already known to be hostile is how a reflected XSS is born.
        """
        controller = self.server.controller
        controller.logger.warning(
            "[SEC] Identificador recusado em %s (%d caracteres)",
            self.path.split('/')[1] if '/' in self.path[1:] else self.path,
            len(str(valor or "")))
        # Fixed text: the refused value NEVER comes back in the response.
        self._responde_erro(400, "Identificador invalido.")

    def _responde_erro(self, status, texto, cabecalhos=None):
        """
        [F-063] Error page in the screens frame (menu, identity), instead
        of a plain text line that left the operator with no way back.
        The text is always a fixed server sentence, escaped anyway.
        """
        corpo = ("<p style='color:#ccc;font-size:14px'>%s</p>"
                 "<p style='color:#a0a0a0;font-size:12px'>%s %d.</p>"
                 % (_esc(t(texto)), _esc(t("Codigo HTTP")), status))
        try:
            pagina = self._pagina("%s %d" % (t("Erro"), status), corpo)
        except Exception:
            pagina = "<html><body><p>%s</p></body></html>" % _rot(texto)
        dados = pagina.encode("utf-8")
        self.send_response(status)
        for nome, valor in (cabecalhos or []):
            self.send_header(nome, valor)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _authorized(self, controller):
        """
        Checks the shared token sent by the agent.

        Without a token configured on the server, ingestion stays OPEN, which only makes
        sense in a lab; the log warns so it does not go unnoticed.
        """
        # [F-035] Client certificate (hybrid and mtls modes, agents
        # port): valid when known, not revoked and within validity.
        if agentes_mtls.autorizado_pelo_certificado(self, controller):
            return True
        modo = getattr(controller, "modo_dos_agentes", "token")
        if modo == "mtls" or getattr(self, "certificado_recusado", False):
            # [AUD-141] A refused certificate gets no second chance through the token.
            return False
        expected = controller.ingest_token
        if not expected:
            # [AUD-141] Outside token mode, without a configured token there is no
            # open ingestion.
            return modo == "token"
        header = self.headers.get('Authorization', '')
        # Constant time: with == the comparison stops at the first different
        # character, and the response time leaks the right prefix.
        if hmac.compare_digest(header.encode('utf-8'),
                               ('Bearer ' + expected).encode('utf-8')):
            return True
        # [F-036] Previous token, accepted until the end of the rotation window.
        anterior, ate = getattr(controller, "token_anterior", ("", 0))
        return bool(anterior and time.time() < ate and hmac.compare_digest(
            header.encode('utf-8'), ('Bearer ' + anterior).encode('utf-8')))

    def do_POST(self):
        # --- API INGESTION ---
        controller = self.server.controller
        definir_idioma(idioma_do_pedido(self.path, self.headers,
                                        getattr(controller, "config", None)))

        rota_post = self.path.split('?')[0]
        papel = getattr(self.server, "papel", "ambos")
        if papel != "agentes":
            # [F-037] Login and logout; the account and administration forms
            # go through the gatekeeper (session and profile) and the origin.
            if rota_post == '/login':
                painel_acesso.entrar(self, controller)
                return
            if rota_post == '/logout':
                painel_acesso.sair(self, controller)
                return
            formularios = {'/conta': painel_acesso.acao_da_conta,
                           '/admin/usuarios': painel_acesso.acao_de_usuarios,
                           '/admin/certificados': painel_acesso.acao_de_certificados,
                           troca_de_chave.ROTA: troca_de_chave.aprovar,
                           tela_configuracoes.ROTA: tela_configuracoes.receber}
            if rota_post in formularios:
                if not pedido_da_propria_origem(self.headers):
                    self._responde_erro(403, "Acao recusada: o pedido nao saiu deste painel.")
                    return
                self.principal = painel_acesso.porteiro(self, controller)
                if self.principal is None:
                    return
                formularios[rota_post](self, controller, self.principal)
                return

            # [UX-008] Panel buttons arrive here by POST and go through the SAME
            # guard and routing as do_GET (credential, origin, allowlist).
            if rota_post.startswith(ACOES_DO_PAINEL):
                self.do_GET()
                return

        # [F-035] With a dedicated agents port, the panel port does not receive the API.
        if papel == "painel" and rota_post.startswith("/api/"):
            self._reply({"status": "use_agent_port"}, status=404)
            return
        if rota_post == agentes_mtls.PATH_ENROLL:
            agentes_mtls.registrar_agente(self, controller)
            return
        if rota_post == agentes_mtls.PATH_RENEW:
            agentes_mtls.renovar_certificado(self, controller)
            return

        # Versioned transport routes (Phase 2). The server controls the queue:
        # the agent asks how much it may send before dumping the backlog.
        if self.path == PATH_PUBKEY:
            # [audit item 6.7] init-agent fetches the analyst public key
            # (not a secret) and proves address, certificate and token in a single trip.
            if not self._authorized(controller):
                self._reply({"status": "unauthorized"}, status=401)
                return
            caminho = ((controller.config.get("security") or {}).get("public_key_path") or "")
            try:
                with open(caminho, "r") as arq:
                    pem = arq.read()
            except Exception:
                self._reply({"status": "no_public_key"}, status=404)
                return
            self._reply({"public_key_pem": pem,
                         "sha256": hashlib.sha256(pem.encode("utf-8")).hexdigest()})
            return

        if self.path in (PATH_SLOT, PATH_INGEST, PATH_COMMAND_RESULT, PATH_AGENT_KEY):
            if not self._authorized(controller):
                self._reply({"status": "unauthorized"}, status=401)
                return

            # [AUD-111] The check-in carries identity and heartbeat: its own ceiling,
            # much smaller than that of the capture delivery.
            data = self._read_json(limite=MAX_CORPO_DO_CHECKIN
                                   if self.path != PATH_INGEST else None)
            if not isinstance(data, dict):
                self._reply({"status": "bad_request"}, status=400)
                return

            agent_uuid = data.get('agent_uuid') or self.headers.get('X-Agent-Id') or 'remote'
            # [SEC-002] The uuid becomes a database key and shows in links and texts
            # of all screens. Refused on entry when it falls outside the allowlist
            # (the same as the routes): until 2026-11-23 any body text was
            # written, and whoever had the token planted markup in the panel.
            if not id_valido(agent_uuid):
                self._reply({"status": "bad_agent_id"}, status=400)
                return
            do_cert = getattr(self, "agente_do_certificado", None)
            if do_cert and do_cert != agent_uuid:
                # [F-035] An agent does not speak on behalf of another.
                controller.logger.warning("[MTLS] Certificate of %s used for %s", do_cert,
                                          agent_uuid)
                self._reply({"status": "agent_mismatch"}, status=403)
                return
            if agentes_mtls.token_de_quem_tem_certificado(self, controller, agent_uuid):
                self._reply({"status": "certificate_required"}, status=403)
                return
            if not agente_permitido(controller.config, agent_uuid):
                controller.logger.warning(
                    "[SECURITY] Agent not in server.allowed_agents: %s",
                    agent_uuid)
                self._reply({"status": "agent_not_allowed"}, status=403)
                return

            if self.path == PATH_AGENT_KEY:
                # [F-488] Signing key enrolled by init-agent, before the first capture.
                estado = controller.chaves.do_provisionamento(
                    agent_uuid, data.get("public_key_pem"), data.get("signature"),
                    data.get("agent_key_store"))
                controller.logger.info("[CUSTODY] Signing key of %s sent by init-agent: %s",
                                       agent_uuid, estado)
                self._reply({"status": estado}, status=400 if estado == "recusada" else 200)
                return

            if self.path == PATH_SLOT:
                resposta = controller.queue.grant_slots(agent_uuid, inteiro_tolerante(data.get('pending')))
                # The same response carries what the analyst requested, avoiding a
                # second round trip just to ask for orders.
                resposta["commands"] = controller.commands.take_for(agent_uuid)
                # Confirms what IS STORED, not what was received. That is what
                # authorizes the agent to free space without risk of the capture being
                # lost on both sides.
                pedidos = data.get("confirm_digests")
                pedidos = [d for d in pedidos[:500] if isinstance(d, str)] if isinstance(pedidos, list) else []
                if pedidos:
                    resposta["stored_digests"] = controller.db.digests_present(pedidos, agent_uuid)
                # Host identity also arrives at check-in, so an idle
                # agent keeps showing correctly in the hosts list.
                host, _ = sanear_host(data.get('host'))
                if host:
                    controller.db.update_agent_status(
                        agent_uuid, "ONLINE", hostname=host.get("hostname"),
                        ip=host.get("ip_address"), os_info=host.get("os_info"),
                        fqdn=host.get("fqdn"),
                        os_id=host.get("os_id"), os_version_id=host.get("os_version_id"),
                        hostnames=host.get("hostnames"),
                        ip_addresses=host.get("ip_addresses"),
                        cycle_seconds=host.get("cycle_seconds"),
                        host_uptime=host.get("host_uptime"),
                        agent_uptime=host.get("agent_uptime"),
                        clock_offset=host.get("clock_offset"),
                        clock_measured=host.get("clock_measured"),
                        capture_every=host.get("capture_every"),
                        idle_mode=host.get("idle_mode"))
                    controller.db.set_capabilities(agent_uuid,
                                                   host.get("capabilities"))
                # [C-107 to C-113] Heartbeat of the idle agent and, on return, the
                # escalation settings of this agent (empty: the global one applies).
                if isinstance(data.get("heartbeat"), dict):
                    controller.db.record_heartbeat(agent_uuid, data["heartbeat"])
                    # [F-452] Alarms, triggers and reboot on the timeline.
                    eventos_hb = getattr(controller, "events", None)
                    if eventos_hb is not None:
                        from src.core.heartbeat import sanear_heartbeat
                        from src.core.events import events_from_heartbeat
                        eventos_hb.add(events_from_heartbeat(
                            sanear_heartbeat(data["heartbeat"]), agent_uuid,
                            clock_offset=float(host.get("clock_offset") or 0.0)
                            if isinstance(host.get("clock_offset"), (int, float)) else 0.0))
                    with controller.trava_da_limpeza:                     # [AUD-118]
                        controller.heartbeats_desde_limpeza += 1
                        limpar = controller.heartbeats_desde_limpeza >= 500
                        if limpar:
                            controller.heartbeats_desde_limpeza = 0
                    if limpar:
                        limpar_fora_do_pedido(controller)
                from src.core.heartbeat import validar_ajustes
                resposta["settings"] = validar_ajustes(
                    controller.db.get_agent_settings(agent_uuid))
                self._reply(resposta)
                return

            if self.path == PATH_COMMAND_RESULT:
                # Only the agent the command was delivered to closes the command.
                # A refusal answers 409: until 2026-11-20 it was 200 "recorded" even
                # when nothing was written.
                gravado = controller.commands.report(
                    data.get('id'), data.get('ok'), data.get('result', ''),
                    agent_uuid=agent_uuid)
                if gravado:
                    self._reply({"status": "recorded"})
                else:
                    self._reply({"status": "refused"}, status=409)
                return

            result = controller.queue.enqueue(agent_uuid, data, origin="remote")
            if result == "error":
                self._reply({"status": "error"}, status=500)
                return
            if result == "busy":
                controller.logger.warning("[INGEST] Queue full with the captures of %s: delivery put off", agent_uuid)
                self._reply({"status": "busy", "retry_after": 30}, status=429)
                return
            controller.logger.info("[INGEST] %s from %s", result, agent_uuid)

            # The notice (Telegram/webhook) does NOT leave from here. Until 2026-11-20 it did, reading
            # findings_summary["items"], but the agent only sends the count per
            # level (summarize_by_severity) and the key never existed: the alert
            # never fired. Now it leaves when the capture is written, with the
            # decrypted findings (see depois_de_gravar.py), seconds
            # after receipt.
            self._reply({"status": result}, status=201 if result == "received" else 200)
            return

        # [C-143] The legacy /upload route (v0.60) left on 2026-11-23: it was a
        # second ingestion path, parallel to /api/v1/ingest, with no
        # agent using it, and it wrote outside the queue and the custody.
        # Any POST outside the API routes falls into 404.
        self._set_headers(status=404)

    # --------------------------------------------------------------------------
    # HISTORICO E COMPARACAO
    # --------------------------------------------------------------------------
    def _administrador(self):
        """[F-513] Whether who asks may change the settings of the server."""
        return pode((getattr(self, "principal", None) or {}).get("perfil"), GERIR_USUARIOS)

    def _pagina(self, titulo, corpo, voltar="/", refresh=0):
        """
        Common frame of the auxiliary screens, in the identity of the report.

        Title, subtitle, version and palette are the same the report shows,
        because they are the same product: the analyst moves between screens all the
        time and should not need to recognize where they are by the background color.

        PARAMETER refresh: seconds to reload by itself; 0 turns it off. Only the
                           screens that follow something in progress use it.
        """
        atualiza = ("<meta http-equiv='refresh' content='%d'>" % refresh
                    ) if refresh else ""
        # [AUD-215] The title (tab, <title> and header) also goes through the catalogue.
        titulo = traduzir_texto(titulo)
        # Screen of a single host: the host is stated below the title and on the tab.
        faixa = ""
        uuid_da_tela = uuid_do_caminho(self.path)
        if uuid_da_tela:
            try:
                info = next((a for a in self.server.controller.db.get_fleet_status() or []
                             if a.get("uuid") == uuid_da_tela), None)
            except Exception:
                info = None
            faixa = faixa_do_host(info, uuid_da_tela)
            if info and info.get("hostname"):
                # Braces and the marker sign come out of the name: the title goes through the
                # replace() of {ATUALIZA}, {AVISO} and {VOLTAR} right below.
                titulo = "%s: %s" % (titulo, _esc(re.sub(r"[{}]", "", info["hostname"])))
        # Body labels through the catalogue (language and accents); collection
        # data (td, code, pre) stays as it came.
        corpo = traduzir_html(faixa + corpo)
        # [F-464] The identity header already says "Sys-Inspector <tela>": the
        # title is not repeated right below the Back button.
        cabeca = botao_exportar(self.path)
        return ("<html lang='" + lang_html() + "'><head><meta charset='UTF-8'>" + marca.LINK_ICONE_PAINEL
                + "<title>"
                "Sys-Inspector v%s | %s</title>{ATUALIZA}"
                "<style>%s"
                "table{width:100%%;border-collapse:separate;border-spacing:0 3px}"
                "th{text-align:left;color:#a0a0a0;text-transform:uppercase;"
                "font-size:10px;padding:0 8px 6px}td{padding:5px 8px}"
                "tr.item{background:var(--drk)}tr.item a:not(.btn){color:#4ec9b0}"
                "code{color:#ce9178;font-size:11px;word-break:break-all}"
                "h2{font-weight:300;margin:0 0 16px}</style></head><body>%s%s"
                "<div class='conteudo'>"
                "<div style='margin-bottom:12px'><a class='btn' href='%s'>&larr; {VOLTAR}</a>"
                "%s</div>{AVISO}%s</div>{ACOES}</body></html>"
                % (__version__, titulo, _CSS_IDENTIDADE,
                   menu_unico(self.path.split("?")[0], len(self._trocas_de_chave()), self._administrador()),
                   _cabecalho_identidade("", nome_tela=titulo),
                   # Screen of a host: the title is already in the header and the host
                   # band replaces it, without repeating.
                   voltar, cabeca, corpo)).replace("{ATUALIZA}", atualiza, 1
                                                   ).replace("{AVISO}", aviso_da_acao(self.path), 1
                                                             # The LAST occurrence: the body comes from host data and
                                                             # could contain the same text.
                                                             ).replace("{VOLTAR}", t("Voltar"), 1
                                                                       )[::-1].replace("{ACOES}"[::-1],
                                                                                       (js_acoes_post() + JS_AJUDA + estilo_comum.JS_ORDENAVEL)[::-1], 1)[::-1]

    # How many captures the timeline goes through. Each one requires decrypting a
    # whole report, so the window is short on purpose: it covers the recent
    # past, which is where the investigation looks, without turning the opening of the
    # page into heavy work on the server.
    JANELA_TIMELINE = 12

    def _render_timeline(self, controller, capturas):
        """
        Behavior over time, and not the picture of an instant.

        A capture answers "this was running". The question that decides the
        response to an incident is another: "did this run ONCE or does it run ALWAYS?".
        An artifact that reappears every few minutes has active persistence and
        will come back after being killed; one that showed a single time may have been
        a manual action. They are different incidents, with different responses, and the
        difference only shows looking at several captures together.
        """
        recentes = list(reversed(capturas[:self.JANELA_TIMELINE]))
        if len(recentes) < 2:
            return ""

        payloads = []
        for c in recentes:
            dados = processos_para_comparar(controller, controller.db.get_snapshot_details(c["id"]))
            if dados:
                payloads.append(dados)
                self._registrar_acesso(controller, c.get("agent_uuid"), c["id"],  # [C-184]
                                       acao="leu para a linha do tempo")

        linhas_tl = build_timeline(payloads)
        # Only what deserves attention: listing everything that repeats would turn the screen
        # into a system inventory, and the noise would hide the signal.
        linhas_tl = [r for r in linhas_tl if r["max_score"] > 0]
        aviso = aviso_de_corte(25, len(linhas_tl))
        linhas_tl = linhas_tl[:25]
        if not linhas_tl:
            return ""

        total = len(payloads)
        linhas = ""
        for r in linhas_tl:
            # Visual band: one mark per capture in which the command showed.
            faixa = ""
            presentes = set(r["captures"])
            for i in range(total):
                presente = i in presentes
                faixa += ("<span title='captura %d' style='display:inline-block;"
                          "width:11px;height:16px;margin-right:2px;background:%s;"
                          "border-radius:2px'></span>"
                          % (i + 1,
                             risk.color(r["max_score"]) if presente
                             else "#2a2a2a"))

            constante = r["count"] == total
            leitura = (t("presente em TODAS as %d capturas") % total if constante
                       else "visto em %d de %d capturas" % (r["count"], total))

            linhas += ("<tr class='item'><td style='width:230px'>%s"
                       "<div style='color:#a0a0a0;font-size:10px;margin-top:3px'>%s"
                       "</div></td>"
                       "<td style='width:170px'>%s</td>"
                       "<td><code>%s</code></td></tr>"
                       % (faixa, leitura, _selo_risco(r["max_score"]),
                          texto_cortado(r["cmd"], 150)))

        # Without a header, the three columns (presence, risk, command) were only
        # identified by deduction, and the middle one was a loose number.
        cabecalho = ("<thead><tr><th>Presenca nas capturas</th>"
                     "<th>Risco (maior observado)</th><th>Comando</th></tr>"
                     "</thead>")

        return ("<h3 style='font-weight:300;color:#4ec9b0;margin-bottom:2px'>"
                "Comportamento ao longo do tempo</h3>"
                "<p style='color:#a0a0a0;font-size:11px;margin:0 0 10px'>"
                "As %d capturas mais recentes, da mais antiga (esquerda) para a "
                "mais nova (direita). Cada marca e uma captura em que o comando "
                "estava presente. Estar em todas pode ser um processo que nunca parou "
                "ou um que volta depois de encerrado (persistencia ativa): compare o PID "
                "e o inicio dele entre duas capturas. Aparecer uma vez so sugere acao "
                "pontual.</p>%s"
                "<table>%s<tbody>%s</tbody></table>"
                "<hr style='border:none;border-top:1px solid #2a2a2a;margin:26px 0'>"
                % (total, aviso, cabecalho, linhas))

    _RE_MES = re.compile(r"^(\d{4})-(\d{2})\Z")
    _RE_DIA = re.compile(r"^(\d{4})-(\d{2})-(\d{2})\Z")

    def _params_calendario(self, args):
        """
        Parameters common to the two calendars, validated before use.

        Returns (agent, year, month, day, hour). Empty agent = all hosts;
        without a month, the current one; day and hour optional. An invalid agent returns
        None in place of the tuple, and the caller refuses.
        """
        agente = (args.get("agent") or [""])[0]
        if agente and not id_valido(agente):
            return None
        hoje = datetime.date.today()
        ano, mes = hoje.year, hoje.month
        m = self._RE_MES.match((args.get("mes") or [""])[0])
        if m and 1 <= int(m.group(2)) <= 12:
            ano, mes = int(m.group(1)), int(m.group(2))
        dia = None
        m = self._RE_DIA.match((args.get("dia") or [""])[0])
        if m:
            try:
                dia = datetime.date(int(m.group(1)), int(m.group(2)),
                                    int(m.group(3)))
                ano, mes = dia.year, dia.month
            except ValueError:
                dia = None
        hora = None
        bruto = (args.get("hora") or [""])[0]
        if bruto.isdigit() and int(bruto) < 24:
            hora = int(bruto)
        return agente, ano, mes, dia, hora

    @staticmethod
    def _janela_do_mes(ano, mes):
        """Start and end of the month, with a day of margin on each side (epoch)."""
        inicio = datetime.datetime(ano, mes, 1) - datetime.timedelta(days=1)
        fim = (datetime.datetime(ano + (mes == 12), mes % 12 + 1, 1)
               + datetime.timedelta(days=1))
        return inicio.timestamp(), fim.timestamp()

    @staticmethod
    def _seletor_hosts(rota, nomes, agente, ano, mes):
        """
        [UX-042] Host in a choice list (All hosts and each host), keeping
        the month: with dozens of hosts the list of links took over the screen.
        """
        mes_txt = "%04d-%02d" % (ano, mes)
        opcoes = ["<option value=''%s>%s</option>"
                  % ("" if agente else " selected", _esc(t("Todos os hosts")))]
        for uuid, nome in sorted(nomes.items(), key=lambda x: str(x[1]).lower()):
            opcoes.append("<option value='%s'%s>%s</option>"
                          % (_esc(uuid), " selected" if uuid == agente else "", _esc(nome)))
        return ("<form class='si-filtros' method='get' action='%s' style='margin:4px 0 8px'>"
                "<input type='hidden' name='mes' value='%s'>"
                "<label>%s<select name='agent' class='si-campo' onchange='this.form.submit()'>"
                "%s</select></label><noscript><button class='btn'>%s</button></noscript></form>"
                % (rota, mes_txt, _esc(t("Host")), "".join(opcoes), _esc(t("Abrir"))))

    def _serve_calendario(self, controller):
        """
        [F-259] Captures / Collections: general calendar or of one host.

        URL: agent (without it, all hosts), mes (AAAA-MM), dia (AAAA-MM-DD,
        lists the captures of the day) and hora (0 to 23, only that hour of the day).
        """
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        params = self._params_calendario(args)
        if params is None:
            self._recusa_id((args.get("agent") or [""])[0])
            return
        agente, ano, mes, dia_sel, hora = params
        inicio, fim = self._janela_do_mes(ano, mes)
        linhas = controller.db.get_calendar_rows(inicio, fim,
                                                 agent_filter=agente or None)
        nomes = controller.db.get_agent_names()
        # [F-280] Context before the month, only for the gap and the usual: without it the
        # first capture of the month had no previous one and a host stopped for
        # weeks did not get the mark. The context rows leave the display.
        na_janela = set(l["id"] for l in linhas)
        contexto = controller.db.get_calendar_rows_before(
            inicio, n=calendario.JANELA_INTERVALOS + 1,
            agent_filter=agente or None)
        itens = [i for i in calendario.preparar(contexto + linhas, nomes)
                 if i["id"] in na_janela]
        dias = calendario.resumir_dias(itens)

        def _url(**kw):
            base = {"agent": agente} if agente else {}
            base.update({k: v for k, v in kw.items() if v is not None})
            return "/calendario" + ("?" + urlparse.urlencode(base)
                                    if base else "")

        hoje = datetime.date.today()
        atalhos = ("<div style='margin:4px 0 8px;font-size:12px'>"
                   "<a class='btn' href='%s'>Hoje</a> <a class='btn' href='%s'>Mes atual</a>"
                   "</div>" % (_url(dia=hoje.isoformat(), mes="%04d-%02d" % (hoje.year,
                                                                             hoje.month)),
                               _url(mes="%04d-%02d" % (hoje.year, hoje.month))))
        corpo = ("<style>%s</style>" % calendario.CSS + abas_capturas_e_eventos("capturas", agente)
                 + self._seletor_hosts("/calendario", nomes, agente, ano, mes)
                 + atalhos + calendario.resumo_das_siglas())
        mes_html = calendario.render_mes(
            ano, mes, dias,
            link_dia=lambda d: _url(dia=d.isoformat()),
            link_mes=lambda a, m_: _url(mes="%04d-%02d" % (a, m_)),
            geral=not agente, dia_sel=dia_sel)
        hosts_html = resumo_por_host(itens, minutos_do_mes=60 * 24 * 31) if not agente else ""
        corpo += abas_do_calendario(mes_html, hosts_html)
        if dia_sel:
            corpo += calendario.render_lista_do_dia(
                dia_sel, itens, _selo_tipo_captura,
                lambda u, i: "/agent/%s?capture=%s" % (urlparse.quote(str(u), safe=""), i),
                hora=hora,
                link_hora=lambda h: _url(dia=dia_sel.isoformat(), hora=h),
                link_eventos=lambda u, i: "/timeline?%s" % urlparse.urlencode(
                    {"agent": u, "capture": i}),
                link_diff=lambda u, a, b: "/diff/%s?a=%s&b=%s" % (urlparse.quote(str(u), safe=""), a, b))
        # The host name goes after translating, so the catalogue sees the fixed text.
        titulo = (t("Calendario: %s") % nomes.get(agente, agente)
                  if agente else "Calendario: todos os hosts")
        html_pag = self._pagina(_rot(titulo), corpo)
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html_pag.encode("utf-8"))

    def _serve_calendario_achados(self, controller, args):
        """
        [F-258] The Timeline opens on the FINDINGS AND DISCOVERIES calendar.

        Requested on 2026-10-09: the list of events was long, not
        clickable and did not lead to the detail. The calendar shows, per day, the
        distinct findings by severity and what is new; clicking the day opens the
        list that already existed, restricted to that day.
        """
        params = self._params_calendario(args)
        if params is None:
            self._recusa_id((args.get("agent") or [""])[0])
            return
        agente, ano, mes, _dia, _hora = params
        inicio, fim = self._janela_do_mes(ano, mes)
        eventos = controller.events.rows_for_calendar(inicio, fim, agent_uuid=agente or None)
        nomes = controller.db.get_agent_names()
        dias = calendario.resumir_dias_achados(eventos)

        def _url(**kw):
            base = {"agent": agente} if agente else {}
            base.update({k: v for k, v in kw.items() if v is not None})
            return "/timeline" + ("?" + urlparse.urlencode(base)
                                  if base else "")

        corpo = ("<style>%s</style>" % calendario.CSS + abas_capturas_e_eventos("eventos", agente)
                 + self._seletor_hosts("/timeline", nomes, agente, ano, mes)
                 + "<p style='color:#a0a0a0;font-size:12px'>Clique num dia para a "
                   "lista de eventos daquele dia. A lista por janela recente "
                   "continua em <a href='%s' style='color:#4ec9b0'>ultima hora</a>.</p>"
                 % _url(min=60))
        corpo += calendario.render_mes_achados(
            ano, mes, dias,
            link_dia=lambda d: _url(dia=d.isoformat()),
            link_mes=lambda a, m_: _url(mes="%04d-%02d" % (a, m_)),
            geral=not agente)
        titulo = ("Linha do tempo: %s" % nomes.get(agente, agente)
                  if agente else "Linha do tempo: todos os hosts")
        self._set_headers()
        self.wfile.write(self._pagina(_rot(titulo), corpo).encode("utf-8"))

    def _serve_history(self, controller, agent_uuid):
        """
        Captures of an agent, to pick two and compare them.

        An isolated report answers how the host was at an instant. The question
        the investigation asks is another: what changed between two instants.
        """
        # [F-714] One more than the screen shows: it is the previous one of the last row (F-716).
        capturas = controller.db.get_history(0, time.time(), agent_filter=agent_uuid, limit=101)
        anterior_da_ultima = capturas[100]["id"] if len(capturas) > 100 else None
        capturas = capturas[:100]
        guardadas = (controller.db.contar_capturas_por_host() or {}).get(agent_uuid) or len(capturas)
        # [F-495] ?dia=AAAA-MM-DD lists every capture of that day, beyond the 100 most recent.
        _, _, consulta_h = self.path.partition("?")
        dia_h = (urlparse.parse_qs(consulta_h or "").get("dia") or [""])[0]
        m_dia = self._RE_DIA.match(dia_h)
        if m_dia:
            try:
                ini = time.mktime(datetime.date(int(m_dia.group(1)), int(m_dia.group(2)),
                                                int(m_dia.group(3))).timetuple())
                do_dia = controller.db.get_history(ini, ini + 86400 - 0.001, agent_filter=agent_uuid)
                # The capture right before the first of the day (from the day before) stays
                # as the "previous" of that row, so no row says there is none when there is.
                antes_do_dia = controller.db.get_history(0, ini - 0.001, agent_filter=agent_uuid, limit=1)
                anterior_da_ultima = antes_do_dia[0]["id"] if antes_do_dia else None
                capturas, guardadas = do_dia, len(do_dia)
            except ValueError:
                pass
        if not capturas:
            self._responde_erro(404, "Nenhuma captura deste agente nesse dia." if m_dia
                                else "Nenhuma captura deste agente ainda.")
            return

        linhas = ""
        # [UX-018] Consecutive equal captures (same risk and same type)
        # stay grouped under the first, in the Calendar pattern: the long
        # list of identical captures hid the one that changed.
        grupo = 0
        chave_anterior = None
        for i, c in enumerate(capturas):
            chave = (c.get("alert_score"), c.get("capture_type"))
            repetida = (chave == chave_anterior)
            if not repetida:
                grupo += 1
            chave_anterior = chave
            # Compares with the immediately previous capture, which is the comparison
            # requested in the vast majority of cases. The others are one
            # click away, choosing another starting row.
            anterior = capturas[i + 1]["id"] if i + 1 < len(capturas) else anterior_da_ultima
            # Until 2026-12-22 the button was the emoji alone, to save a column; the
            # navigation design of 2.1.0 (D-070) asked for the text on every row,
            # because the icon alone was not found.
            botao = ("<a class='btn' title='Comparar esta captura com a "
                     "imediatamente anterior (#%s)' "
                     "href='/diff/%s?a=%s&b=%s'>&#8646; comparar com a anterior</a>"
                     % (anterior, agent_uuid, anterior, c["id"])
                     ) if anterior else ("<span title='E a captura mais antiga "
                                         "guardada deste agente: nao ha anterior "
                                         "com que comparar' "
                                         "style='color:#949494'>nenhuma anterior</span>")

            idade = ("<span style='color:#949494;font-size:10px'>%s</span>"
                     % _human_age(time.time() - float(c["timestamp"] or 0)))

            # [C-149] The report as a file, per capture. This is where one chooses
            # WHICH capture becomes a piece: the report screen downloads the open one,
            # and this list downloads any one without having to open it first.
            baixar = ("<a class='btn' title='Baixar o relatorio desta captura como "
                      "arquivo, para anexar. Vem sempre completo.' "
                      "href='/download/%s?capture=%s'>&#128190;</a>"
                      % (agent_uuid, c["id"]))

            iguais = 0
            if not repetida:
                for prox in capturas[i + 1:]:
                    if (prox.get("alert_score"), prox.get("capture_type")) != chave:
                        break
                    iguais += 1
            abre = ("<br><a href='#' class='grp-abre' data-grupo='%d' "
                    "style='color:#7fb3d5;font-size:10px' "
                    "onclick=\"document.querySelectorAll('tr.grp-%d').forEach("
                    "function(t){t.classList.toggle('grp-oculta')});return false\">"
                    "+%d captura(s) seguinte(s) iguais</a>" % (grupo, grupo, iguais)
                    ) if iguais else ""
            classe = ("item grp-%d grp-oculta" % grupo) if repetida else "item"
            linhas += ("<tr class='" + classe + "'><td style='color:#a0a0a0;width:60px'>%s</td>"
                       "<td>%s<br>%s%s</td><td style='color:#949494;width:70px'>%s%%</td>"
                       "<td style='width:170px'>%s</td>"
                       "<td style='width:70px'>%s</td>"
                       "<td style='width:70px'>%s</td></tr>"
                       % (c["id"], _fmt_ts(c["timestamp"]), idade, abre,
                          round(real_tolerante(c.get("cpu_avg")), 1),
                          _selo_risco(c.get("alert_score")), botao, baixar))

        limite = ""
        if guardadas > len(capturas):
            limite = ("<p class='aviso-limite' style='color:#ffd166;font-size:12px;"
                      "border:1px solid #ffd166;padding:6px 10px;border-radius:3px'>%s</p>"
                      % _esc(t("Exibindo as %d capturas mais recentes de %d guardadas. Para as mais antigas, "
                               "escolha o dia no calendario ou compare por data e hora no quadro abaixo.")
                             % (len(capturas), guardadas)))
        tabela = (limite + seletor_de_comparacao(agent_uuid, capturas)
                  + "<p style='color:#a0a0a0;font-size:12px'>%d capturas. "
                  "A comparacao roda no servidor: o relatorio completo passa de "
                  "10MB e nao caberia no navegador.</p>"
                  "<style>.tab-historico thead th{position:sticky;top:0;"
                  "background:#121212;z-index:3}tr.grp-oculta{display:none}</style>"
                  "<table class='tab-historico'><thead><tr><th>Captura</th>"
                  "<th>Momento da captura</th><th>CPU media</th>"
                  "<th>Risco (pior processo)</th><th>Comparar</th>"
                  "<th>Baixar</th></tr></thead>"
                  "<tbody>%s</tbody></table>" % (len(capturas), linhas))

        barra = ("<div class='controles'>"
                 "<span class='rotulo'>Agente</span>%s"
                 "<span class='sep'>|</span>"
                 "<a class='btn' href='/timeline?min=360&agent=%s' "
                 "style='padding:3px 10px' title='Ver os eventos deste agente "
                 "em ordem, junto com os dos demais hosts'>&#128337; linha do "
                 "tempo deste agente</a>"
                 "<a class='btn' href='/agent/%s' style='padding:3px 10px;"
                 "margin-left:6px' title='Abrir o relatorio da captura mais "
                 "recente'>&#128269; relatorio atual</a>"
                 "<a class='btn' href='/custodia/%s' style='padding:3px 10px;"
                 "margin-left:6px' title='Conferir a cadeia de custodia das "
                 "capturas deste agente'>&#128279; conferir a cadeia</a>"
                 "<a class='btn' href='/referencia/%s' style='padding:3px 10px;"
                 "margin-left:6px' title='Comparar a ultima captura com a de uma "
                 "maquina de referencia'>&#8646; <span>maquina de referencia</span></a>"
                 "<span style='margin-left:auto'>%s</span></div>"
                 % (_identifica_agente(
                     next((a for a in (controller.db.get_fleet_status() or [])
                           if a.get("uuid") == agent_uuid), None), agent_uuid),
                    agent_uuid, agent_uuid, agent_uuid, agent_uuid, _ajuda_risco()))

        corpo = barra + self._render_timeline(controller, capturas) + tabela
        self._set_headers()
        self.wfile.write(self._pagina("Historico do agente", corpo).encode("utf-8"))

    def _trocas_de_chave(self):
        """[F-511] UUIDs with a change of key waiting; the menu never fails because of it."""
        try:
            return set(self.server.controller.chaves.pendentes())
        except Exception as exc:
            logging.getLogger("ServerCtrl").debug("[KEYS] Trocas pendentes indisponiveis: %s", exc)
            return set()

    def _serve_custodia_geral(self, controller):
        """[F-511] Custody of all hosts, the ones that need a decision first."""
        cache = controller.__dict__.setdefault("problemas_de_custodia", tela_custodia.ProblemasDeCustodia())
        consulta = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        corpo = tela_custodia.corpo(tela_custodia.resumo_dos_hosts(controller, cache),
                                    getattr(self, "principal", None), _celulas_do_agente, _fmt_ts,
                                    (consulta.get("troca") or [""])[0])
        self._set_headers()
        self.wfile.write(self._pagina("Custodia", corpo).encode("utf-8"))

    def _serve_custodia(self, controller, agent_uuid):
        """
        [C-171] On-demand check of the custody chain of an agent.

        It shows two things: the whole series checked now (links, digests and
        key continuity, tombstones included, because the tombstone keeps the link)
        and, per capture, what the server checked at write time (content against the
        digest, link, key). Since 2026-12-08 the signature of each record is
        checked here with the registered agent public key, and the RFC 3161
        timestamp, when present, against the record itself, without network.
        """
        linhas = controller.db.get_custody_rows(agent_uuid)
        from src.core.custody import inicio_da_serie, recebida_em, registros_na_ordem
        registros = registros_na_ordem(linhas)
        chave = controller.chaves.chave(agent_uuid)
        ok, problemas = conferir_serie(registros, chave)
        perdas = sum(1 for l in linhas if l.get("loss"))
        inicio = inicio_da_serie(registros)
        vivas = dict((l["id"], conferencia_viva_guardada(l["custody"], chave, l["check"], recebida_em(l)))
                     for l in linhas if l["custody"])
        assinaturas_ruins = [i for i, v in vivas.items()
                             if v["assinatura"] in (SIG_INVALIDA, SIG_CHAVE_DIVERGENTE)]
        carimbos_ruins = [i for i, v in vivas.items() if v["carimbo"] == "invalido"]
        for i in sorted(assinaturas_ruins):
            problemas.append(t("captura %s: assinatura do agente invalida ou com chave "
                               "divergente") % i)
        for i in sorted(carimbos_ruins):
            problemas.append(t("captura %s: o carimbo de tempo nao cobre o registro") % i)
        ok = ok and not assinaturas_ruins and not carimbos_ruins
        sem_custodia = sum(1 for l in linhas if not l["custody"])
        lapides = sum(1 for l in linhas if not l["has_payload"]) - perdas
        arquivos_frios = sorted(set(l["archive_file"] for l in linhas
                                    if l.get("archive_file") and not l["has_payload"]))
        arquivadas = sum(1 for l in linhas if l.get("archive_file") and not l["has_payload"])
        conferidas = [l for l in linhas if l["check"]]
        com_problema = [l for l in conferidas if l["check"].get("problemas")]

        cor, estado = estado_da_serie(ok, len(registros), sem_custodia,
                                      len(com_problema), perdas)
        resumo = (
            "<div style='border-left:4px solid %s;padding:8px 12px;"
            "background:#1b1b1b;margin:10px 0'>"
            "<b>Serie conferida agora:</b> %s<br>"
            "<b>Conferencia na gravacao:</b> %d captura(s) conferida(s), %d com "
            "problema. Capturas gravadas antes desta conferencia existir "
            "aparecem como nao conferidas.<br>"
            "%s</div>"
            % (cor,
               # [F-532] The state may have a comma, and the template of the page stopped at it.
               t("%s, %d registro(s) de custodia, %d captura(s) so com lapide (conteudo removido, "
                 "elo preservado; %d delas em arquivo frio: %s), %d sem registro de custodia.")
               % (("%s" if ok else "<b>%s</b>") % _esc(t(estado)), len(registros), lapides, arquivadas,
                  _esc(", ".join(arquivos_frios) or t("nenhum")), sem_custodia),
               len(conferidas), len(com_problema),
               _resumo_valor_probatorio(chave, vivas, controller.tsa)))
        if perdas:
            resumo += ("<p style='color:#ffd166'>%s</p>" % _esc(
                t("%d captura(s) perdida(s) no agente antes da entrega. O registro assinado "
                  "chegou e o elo confere; o conteudo nao existe mais.") % perdas))
        if inicio:
            resumo += "<p style='color:#bbb'>%s</p>" % _rot(inicio)
        if problemas:
            resumo += ("<div style='color:#ff4d4d'>Rupturas na serie:<ul>%s"
                       "</ul></div>" % "".join("<li>%s</li>" % _rot(p)
                                               for p in problemas[:50])
                       + aviso_de_corte(50, len(problemas)))

        consulta = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        resumo = troca_de_chave.quadro(agent_uuid, chave, getattr(self, "principal", None), _fmt_ts,
                                       (consulta.get("troca") or [""])[0]) + resumo
        if len(linhas) > LINHAS_CUSTODIA:
            resumo += ("<p style='color:#999'>Tabela com as %d capturas mais "
                       "recentes de %d; a serie acima foi conferida inteira.</p>"
                       % (LINHAS_CUSTODIA, len(linhas)))
        corpo_tab = ""
        for l in reversed(linhas[-LINHAS_CUSTODIA:]):
            c = l["check"] or {}
            probs = c.get("problemas") or []
            # Without a check at write time, the column says so; "nothing found"
            # only when there was a check and it found no problem (D-020).
            texto_probs = ("; ".join(probs) if probs
                           else "nada encontrado" if l["check"]
                           else "nao conferida")
            texto_probs, cor_probs = _rot(texto_probs), "#ff4d4d" if probs else "#777"
            extra = troca_de_chave.problema_da_linha(l["custody"], c, vivas.get(l["id"]), chave,
                                                     _fmt_ts)
            if extra:
                texto_probs += ". " + extra[0]
                if extra[1] and len(probs) == 1:
                    cor_probs = "#a0a0a0"
            numero = ("<a href='/agent/%s?capture=%s'>%s</a>" % (agent_uuid, l["id"], l["id"])
                      if l["has_payload"] else l["id"])
            corpo_tab += (
                "<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                "<td>%s</td><td>%s</td><td>%s</td><td style='color:%s'>%s</td></tr>"
                % (numero, _fmt_ts(l["collected_at"]),
                   ("conteudo" if l["has_payload"] else
                    _esc(t(MOTIVO_DA_PERDA.get(l["loss"].get("reason"), "perdida no agente")))
                    if l.get("loss") else "lapide"),
                   _rot(c.get("conteudo", "nao conferida")),
                   _rot(c.get("elo", "nao conferida")),
                   _rot(c.get("chave", "nao conferida")),
                   _selo_assinatura((vivas.get(l["id"]) or {}).get("assinatura")),
                   _selo_carimbo((vivas.get(l["id"]) or {}).get("carimbo")),
                   cor_probs, texto_probs))
        tabela = ("<table><thead><tr><th>Captura</th><th>Gravada em</th>"
                  "<th>Guarda</th><th>Conteudo x digest</th><th>Elo</th>"
                  "<th>Chave</th><th>Assinatura</th><th>Carimbo RFC 3161</th>"
                  "<th>Problemas</th></tr></thead><tbody>%s"
                  "</tbody></table>" % corpo_tab)
        corpo = ("<a class='btn' href='/history/%s'>&larr; historico</a>"
                 % agent_uuid) + resumo + tabela
        self._set_headers()
        self.wfile.write(self._pagina("Cadeia de custodia",
                                      corpo).encode("utf-8"))

    def _serve_conformidade_geral(self, controller):
        """OpenSCAP evaluations of all hosts, like the scenarios screen."""
        try:
            rodadas = controller.scap.rodadas_de_todos_os_hosts()
        except Exception as exc:
            logging.getLogger("ServerCtrl").warning("[SCAP] Rodadas indisponiveis: %s", exc)
            rodadas = []
        try:
            pedidos = list(controller.commands.ultimos("scap").values())
        except Exception:
            pedidos = []
        corpo = corpo_da_conformidade_geral(controller.db.get_fleet_status() or [], rodadas, pedidos)
        self._set_headers()
        self.wfile.write(self._pagina(t("Conformidade (OpenSCAP)"), corpo, refresh=30).encode("utf-8"))

    def _serve_conformidade(self, controller, agent_uuid):
        """[C-061, C-064, C-065] OpenSCAP runs, drift and request per profile."""
        from src.core import scap
        rodadas = controller.scap.rodadas(agent_uuid)
        try:
            pedidos = controller.commands.list_for(agent_uuid, limit=50, command="scap")
        except Exception:
            pedidos = []
        try:
            distro = next((a.get("os_info") or "" for a in controller.db.get_fleet_status() or []
                           if a.get("uuid") == agent_uuid), "")
        except Exception:
            distro = ""
        try:
            caps_host = (controller.db.get_capabilities() or {}).get(agent_uuid) or {}
        except Exception:
            caps_host = {}
        filtro = (urlparse.parse_qs(urlparse.urlparse(self.path).query).get("perfil")
                  or [""])[0]
        if filtro and not _PERFIL_SCAP.match(filtro):
            filtro = ""
        corpo = corpo_da_conformidade(agent_uuid, rodadas,
                                      perfil_scap_pedido("", controller.config), scap,
                                      pedidos, distro, caps_host.get("coletas"),
                                      caps_host.get("scap_conteudo"), filtro)
        self._set_headers()
        self.wfile.write(self._pagina("Conformidade (OpenSCAP)", corpo,
                                      voltar="/agent/%s" % agent_uuid).encode("utf-8"))

    def _serve_correcao_scap(self, controller, agent_uuid):
        """[C-064, D-050] Remediation script generated by OpenSCAP, for download."""
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        tipo = (args.get("tipo") or ["bash"])[0]
        rodada = (args.get("rodada") or [""])[0]
        # [AUD-140] Only ASCII digits: isdigit() accepts digits from other alphabets.
        if not re.match(r"^[0-9]{1,12}\Z", rodada):
            self._responde_erro(400, "Rodada invalida.")
            return
        item = controller.scap.correcao(agent_uuid, int(rodada), tipo)
        if not item or "texto" not in item:
            self._responde_erro(404, "Esta rodada nao traz o script de correcao pedido.")
            return
        corpo = item["texto"].encode("utf-8")
        try:
            host = next((a.get("hostname") or "" for a in controller.db.get_fleet_status() or []
                         if a.get("uuid") == agent_uuid), "")
            ts = next((r["ts"] for r in controller.scap.rodadas(agent_uuid)
                       if int(r["id"]) == int(rodada)), None)
        except Exception:
            host, ts = "", None
        nome = nome_do_script_scap(host, ts, agent_uuid, rodada, tipo)
        # [AUD-140] The script comes out of host evidence: the download goes to the record.
        self._registrar_acesso(controller, agent_uuid, None,
                               acao="baixou correcao do OpenSCAP")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % nome)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _com_menu(self, pagina):
        """[F-532] Finished page of a capture with the menu of the panel at the top."""
        return no_inicio_do_corpo(pagina, traduzir_html(
            menu_unico("", len(self._trocas_de_chave()), self._administrador())))

    def _serve_executivo(self, controller, agent_uuid):
        """[F-061] Executive page of the requested capture (or the most recent)."""
        from src.exporters.html_report import gerar_relatorio_executivo
        captura_pedida = (urlparse.parse_qs(urlparse.urlparse(self.path).query)
                          .get("capture") or [None])[0]
        data, tree, escolhido, _hist = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            self._responde_sem_captura()
            return
        link = "/agent/%s?capture=%d" % (agent_uuid, int(escolhido.get("id")))
        # [AUD-215] Recommendations and cautions come from the detections catalogue:
        # the whole page goes through the catalogue, like the others.
        pagina = gerar_relatorio_executivo(data, tree, __version__, link_tecnico=link)
        # [F-253] (D-070) The full menu and the breadcrumb also on the executive page,
        # so it is not a dead end: from it one reaches the host, the day and the hour.
        # [F-512] The title right below the menu, and the breadcrumb after it.
        pagina = pagina.replace(ANCORA_EXECUTIVO, trilha_da_captura(
            agent_uuid, _nome_do_host(controller, agent_uuid), escolhido,
            controller.db.get_captured_at(escolhido.get("id"))) + ANCORA_EXECUTIVO, 1)
        dados = self._com_menu(traduzir_html(pagina)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_pacotes(self, controller, agent_uuid):
        """[UX-023] Page of the packages inventory of the capture (or the most recent)."""
        from src.exporters.pagina_pacotes import gerar_pagina_pacotes
        captura_pedida = (urlparse.parse_qs(urlparse.urlparse(self.path).query)
                          .get("capture") or [None])[0]
        data, _tree, escolhido, _hist = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            self._responde_sem_captura()
            return
        ident = int(escolhido.get("id"))
        html = gerar_pagina_pacotes(data, __version__, agent_uuid, ident,
                                    link_tecnico="/agent/%s?capture=%d" % (agent_uuid, ident))
        if html is None:
            self._responde_erro(404, "Esta captura nao traz o inventario de pacotes "
                                "(agente anterior ao coletor, ou coletor desligado).")
            return
        dados = self._com_menu(html).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_sbom(self, controller, agent_uuid):
        """[D-040] SBOM (CycloneDX 1.5 or SPDX 2.3, JSON) of a capture."""
        import json as _json
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        formato = (args.get("formato") or ["cyclonedx"])[0]
        if formato not in FORMATOS_SBOM:
            self._responde_erro(400, "Formato de SBOM invalido: use cyclonedx ou spdx.")
            return
        historico = controller.db.get_history(0, time.time(), agent_filter=agent_uuid)
        if not historico:
            self._responde_sem_captura()
            return
        pedida = (args.get("capture") or [None])[0]
        escolhido = historico[0]
        if pedida is not None:
            escolhido = next((c for c in historico if str(c.get("id")) == str(pedida)), None)
            if escolhido is None:
                self._responde_erro(404, "Captura nao encontrada para este agente.")
                return
        data = controller.decrypt(controller.db.get_snapshot_details(escolhido["id"]))
        if not data:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi "
                                "possivel decifra-la.")
            return
        self._registrar_acesso(controller, agent_uuid, escolhido["id"])     # [C-184]
        host = ""
        for agente in (controller.db.get_agents() or []):
            if str(agente.get("uuid")) == agent_uuid:
                host = str(agente.get("hostname") or "")
                break
        documento = sbom_da_captura(data, formato, host or None, agent_uuid,
                                    escolhido.get("id"))
        if documento is None:
            self._responde_erro(404, "Esta captura nao traz o inventario de pacotes "
                                "(agente anterior ao coletor, ou coletor desligado).")
            return
        # Name like the report one: host and collection instant, only characters
        # safe for a file name and for the header.
        host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:64] or "host"
        momento = _momento_utc_do_arquivo(escolhido.get("timestamp"))
        nome = "sys-inspector_%s_%s_%s.json" % (host, momento, formato)
        corpo = _json.dumps(documento, indent=1, sort_keys=True).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % nome)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _serve_stix(self, controller, agent_uuid):
        """STIX 2.1 bundle of the findings of a capture (requested or the most recent)."""
        import json as _json
        from src.exporters.stix import bundle_da_captura
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        historico = controller.db.get_history(0, time.time(), agent_filter=agent_uuid)
        if not historico:
            self._responde_sem_captura()
            return
        pedida = (args.get("capture") or [None])[0]
        escolhido = historico[0]
        if pedida is not None:
            escolhido = next((c for c in historico if str(c.get("id")) == str(pedida)), None)
            if escolhido is None:
                self._responde_erro(404, "Captura nao encontrada para este agente.")
                return
        data = controller.decrypt(controller.db.get_snapshot_details(escolhido["id"]))
        if not data:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi "
                                "possivel decifra-la.")
            return
        self._registrar_acesso(controller, agent_uuid, escolhido["id"])     # [C-184]
        host = ""
        for agente in (controller.db.get_agents() or []):
            if str(agente.get("uuid")) == agent_uuid:
                host = str(agente.get("hostname") or "")
                break
        documento = bundle_da_captura(data, host or None, agent_uuid, escolhido.get("id"),
                                      escolhido.get("timestamp") or time.time(), __version__)
        if documento is None:
            self._responde_erro(404, "Esta captura nao traz a lista de achados.")
            return
        host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:64] or "host"
        momento = _momento_utc_do_arquivo(escolhido.get("timestamp"))
        nome = "sys-inspector_%s_%s_stix.json" % (host, momento)
        corpo = _json.dumps(documento, indent=1, sort_keys=True).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % nome)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _serve_tres_camadas(self, controller, agent_uuid):
        """[C-183] 3-layer view of the requested capture (or the most recent)."""
        from src.exporters.visao_tres_camadas import gerar_visao_tres_camadas
        captura_pedida = (urlparse.parse_qs(urlparse.urlparse(self.path).query)
                          .get("capture") or [None])[0]
        data, _tree, escolhido, _hist = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            self._responde_sem_captura()
            return
        link = "/agent/%s?capture=%d" % (agent_uuid, int(escolhido.get("id")))
        dados = self._com_menu(gerar_visao_tres_camadas(data, __version__, link_tecnico=link)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_detalhe(self, controller, agent_uuid, pid_texto):
        """Detail of a process of a capture of the agent (F-064)."""
        from src.exporters.html_report import detalhe_de_um_processo
        try:
            pid = int(pid_texto)
            captura = int((urlparse.parse_qs(urlparse.urlparse(self.path).query)
                           .get("capture") or [""])[0])
        except (TypeError, ValueError):
            self._responde_erro(400, "PID ou captura invalidos.")
            return
        # The capture has to be from this agent, as in the comparison.
        if captura not in controller.db.capture_times(agent_uuid, (captura,)):
            self._responde_erro(404, "Captura nao encontrada para este agente.")
            return
        data = controller.decrypt(controller.db.get_snapshot_details(captura))
        if data:
            self._registrar_acesso(controller, agent_uuid, captura)        # [C-184]
        if not data:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi "
                                "possivel decifra-la.")
            return
        html = detalhe_de_um_processo(data, self._rehydrate_tree(data), pid)
        if html is None:
            self._responde_erro(404, "Processo nao encontrado nesta captura.")
            return
        dados = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_cadencia(self, controller, agent_uuid):
        """
        [F-217, F-225] Cadence window of an agent: the value in effect, as
        the agent reported it, and the form that queues the change. The change applies
        to this agent or, with the box checked, to all.
        """
        agente = next((a for a in (controller.db.get_fleet_status() or [])
                       if a.get("uuid") == agent_uuid), None)
        if agente is None:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        atual = agente.get("capture_every")
        ocioso = agente.get("idle_mode")
        ocioso = None if ocioso is None else bool(ocioso)
        valor = "" if atual is None else str(int(atual))

        def _opcao(v, rotulo):
            marcado = ((v == "1" and ocioso is True)
                       or (v == "0" and ocioso is False))
            return "<option value='%s'%s>%s</option>" % (
                v, " selected" if marcado else "", rotulo)

        corpo = (
            "<p style='color:#ccc'>Host <b>%s</b>: %s.</p>"
            "<p style='color:#999;font-size:12px'>%s</p>"
            "<form method='post' action='/cmdcadencia/%s' style='display:grid;"
            "gap:10px;max-width:420px;font-size:13px;color:#ccc'>"
            "<label>%s<br>"
            "<input name='capture_every' type='number' min='0' max='604800' "
            "required value='%s' style='width:160px'></label>"
            "<label>%s<br><select name='idle_mode'>"
            "<option value=''>%s</option>%s%s</select></label>"
            "<label><input type='checkbox' name='todos' value='1'> %s</label>"
            "<button type='submit' class='btn' style='cursor:pointer;"
            "background:transparent;width:max-content'>%s</button>"
            "</form>"
            % (_esc(agente.get("hostname") or agent_uuid),
               _rot(texto_da_cadencia(atual, ocioso)),
               _esc(t("Com o modo ocioso ligado, o agente so conversa com o "
                      "servidor a cada ciclo e faz a captura pesada na cadencia "
                      "abaixo (0 desliga: so por pedido). Com ele desligado, "
                      "captura a cada ciclo e a cadencia nao se aplica. O agente "
                      "valida o pedido, grava daemon.capture_every e "
                      "daemon.idle_mode no proprio config.yaml e rele a "
                      "configuracao; o desfecho aparece no Registro de "
                      "comandos.")),
               agent_uuid, _esc(t("Captura a cada (segundos, 0 ou 60 a 604800)")),
               _esc(valor), _esc(t("Modo ocioso")), _esc(t("manter como esta")),
               _opcao("1", t("ligado")), _opcao("0", t("desligado")),
               _esc(t("aplicar a todos os agentes")), _esc(t("enfileirar"))))
        self._set_headers()
        self.wfile.write(self._pagina(t("Cadencia de captura"), corpo
                                      ).encode("utf-8"))

    def _enfileira_cadencia(self, controller, agent_uuid):
        """Reads the form, validates and queues the change (one agent or all)."""
        from src.utils.cadencia import validar_cadencia
        campos = self._ler_formulario()
        aviso = "erro"
        try:
            valores = validar_cadencia({"capture_every": campos.get("capture_every"),
                                        "idle_mode": campos.get("idle_mode")})
        except ValueError as exc:
            controller.logger.warning("[CMD] Cadence refused: %s", exc)
            valores = None
            aviso = "cadencia_invalida"
        if valores is not None:
            alvos = [agent_uuid]
            if campos.get("todos") == "1":
                alvos = [str(a.get("uuid")) for a in (controller.db.get_agents() or [])
                         if id_valido(str(a.get("uuid")))]
            postos = 0
            for alvo in alvos:
                try:
                    controller.commands.enqueue(alvo, "cadence", params=valores,
                                                requested_by=self._usuario_do_pedido(controller))
                    postos += 1
                except Exception as exc:
                    controller.logger.error("[CMD] Cadence not queued for %s: %s",
                                            alvo, exc)
            controller.logger.info("[CMD] cadence %s queued for %d of %d agent(s)",
                                   valores, postos, len(alvos))
            aviso = "cadencia" if postos else "recusado"
        self.send_response(302)
        self.send_header("Location", "/?aviso=" + aviso)
        self.end_headers()

    def _ler_formulario(self):
        """Panel form fields; a body above 64 KB is ignored (AUD-118)."""
        tamanho = tamanho_do_corpo(self.headers)
        if tamanho and tamanho > 65536:
            return {}
        corpo = self.rfile.read(tamanho).decode("utf-8", "replace") if tamanho else ""
        return dict((k, v[0]) for k, v in urlparse.parse_qs(corpo).items())

    def _serve_ocioso(self, controller, agent_uuid):
        """[C-107 to C-115] Vitals, alarms, network, suggestions and settings of an agent."""
        from src.exporters.tela_ocioso import corpo_do_agente_ocioso
        agente = next((a for a in (controller.db.get_fleet_status() or [])
                       if a.get("uuid") == agent_uuid), None)
        if agente is None:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        estado = controller.db.get_idle_state(agent_uuid)
        serie = controller.db.get_heartbeats(agent_uuid, time.time() - 86400)
        global_cfg = ((estado.get("heartbeat") or {}).get("escalada_global") or {})
        corpo = corpo_do_agente_ocioso(agente, estado, serie, global_cfg,
                                       controller.db.get_agent_settings(agent_uuid))
        self._set_headers()
        self.wfile.write(self._pagina(t("Agente ocioso"), corpo, refresh=60
                                      ).encode("utf-8"))

    def _serve_saude(self, controller):
        """
        Health screen [UX-037]: summary cards in words, last contact of
        each host and, collapsed in the footer, the same metrics as /metrics.
        """
        from src.core.metricas import coletar, _agente_ativo
        metricas = coletar(controller, __version__, epoch_do_last_seen=epoch_do_last_seen)
        corpo = ("<style>%s</style>" % CSS_SAUDE) + cartoes_da_saude(metricas)
        # (b) Last contact per host, with the same active rule as the Hosts screen.
        linhas = ""
        try:
            agora = time.time()
            frota = sorted(controller.db.get_fleet_status() or [],
                           key=lambda a: str(a.get("hostname") or "").lower())
            for a in frota:
                u = str(a.get("uuid") or "")
                if not id_valido(u):
                    continue
                idade, ativo = _agente_ativo(a, agora, epoch_do_last_seen)
                texto_da_entrega, ordem, classe = entrega_do_agente(
                    controller.db.get_idle_state(u).get("heartbeat"))
                linhas += ("<tr><td><a href='/agent/%s'>%s</a></td>"
                           "<td><span class='saude-estado %s'>%s</span></td>"
                           "<td>%s</td><td class='saude-mono saude-fraco'>%s UTC</td>"
                           "<td class='saude-fraco' data-sort='%d'>%s</td>"
                           "<td data-sort='%d'><span class='%s'>%s</span></td></tr>"
                           % (_esc(u), _esc(a.get("hostname") or u[:8]),
                              "ok" if ativo else "mudo",
                              _esc(t("agente ativo") if ativo else t("agente mudo")),
                              datetime.datetime.fromtimestamp(agora - idade)
                              .strftime("%Y-%m-%d %H:%M:%S"),
                              datetime.datetime.utcfromtimestamp(agora - idade)
                              .strftime("%Y-%m-%d %H:%M:%S"),
                              int(max(0.0, idade)), _esc(_human_age(max(0.0, idade))),
                              ordem, classe, _rot(texto_da_entrega)))
        except Exception as exc:
            controller.logger.warning("[SAUDE] lista de hosts indisponivel: %s", exc)
        corpo += ("<h3 class='saude-titulo'>%s</h3><table class='saude-tabela si-ordenavel'>"
                  "<thead><tr><th>%s</th><th>%s</th><th>%s</th><th>UTC</th><th>%s</th><th>%s</th></tr>"
                  "</thead><tbody>%s</tbody></table>"
                  % (_esc(t("Ultimo contato por host")), _esc(t("Host")), _esc(t("Estado")),
                     _esc(t("Ultimo contato (hora local)")), _esc(t("Ha quanto tempo")),
                     _esc(t("Entrega das capturas")),
                     linhas or "<tr><td colspan='6' class='saude-fraco'>%s</td></tr>"
                     % _esc(t("Nenhum agente registrado."))))
        # (c) Metricas tecnicas, recolhidas.
        tecnicas = ""
        for m in metricas:
            if m.nome.endswith("_start_time_seconds"):
                valor = "%s (%s)" % (_fmt_datahora(m.valor),
                                     _esc(_human_age(time.time() - m.valor)))
            elif m.nome.endswith("_bytes"):
                valor = _esc("%.1f MB" % (m.valor / 1048576.0))
            elif m.nome.endswith("_age_seconds"):
                valor = _esc(_human_age(m.valor))
            else:
                valor = _esc(str(m.valor))
            rot = ", ".join("%s=%s" % (k, v) for k, v in sorted(m.rotulos.items()))
            tecnicas += ("<tr><td class='saude-mono'>%s</td><td class='saude-fraco'>%s</td>"
                         "<td class='saude-num'>%s</td><td class='saude-fraco'>%s</td></tr>"
                         % (_esc(m.nome), _esc(rot), valor, _rot(m.ajuda)))
        corpo += ("<details class='saude-tecnicas'><summary>%s</summary>"
                  "<p class='saude-fraco'>%s</p><table class='saude-tabela si-ordenavel'><thead><tr>"
                  "<th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead>"
                  "<tbody>%s</tbody></table></details>"
                  % (_esc(t("Metricas tecnicas (/metrics)")),
                     _esc(t("As mesmas metricas saem em /metrics, no formato do Prometheus "
                            "(lido tambem pelo OpenTelemetry Collector), com um token da "
                            "tela Conta no cabecalho Authorization: Bearer.")),
                     _esc(t("Metrica")), _esc(t("Rotulos")), _esc(t("Valor")),
                     _esc(t("Descricao")), tecnicas))
        self._set_headers()
        self.wfile.write(self._pagina(t("Saude do servidor"), corpo, refresh=60).encode("utf-8"))

    def _serve_etiquetas(self, controller, agent_uuid):
        """Form of the tags of an agent (environment, criticality, owner)."""
        from src.core.etiquetas import CRITICIDADES, TAMANHO_MAXIMO
        agente = next((a for a in (controller.db.get_agents() or [])
                       if a.get("uuid") == agent_uuid), None)
        if agente is None:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        atuais = controller.db.get_agent_labels().get(agent_uuid) or {}
        opcoes = "".join("<option value='%s'%s>%s</option>"
                         % (c, " selected" if atuais.get("criticidade") == c else "",
                            _esc(_rotulo_etiqueta("criticidade", c)))
                         for c in ("",) + CRITICIDADES)
        campo = ("<label style='display:block;margin:8px 0'>%s<br><input name='%s' "
                 "value='%s' maxlength='%d' pattern='[A-Za-z0-9 ._@-]*' style='width:280px'>"
                 "</label>")
        corpo = ("<h2>%s: %s</h2>"
                 "<form method='post' action='/cmdetiquetas/%s'>%s"
                 "<label style='display:block;margin:8px 0'>%s<br>"
                 "<select name='criticidade'>%s</select></label>%s"
                 "<p style='color:#949494;font-size:12px'>%s</p>"
                 "<button type='submit'>%s</button> <a href='/' style='color:#4ec9b0'>%s</a>"
                 "</form>"
                 % (_esc(t("Etiquetas")), _esc(agente.get("hostname") or agent_uuid),
                    _esc(agent_uuid),
                    campo % (_esc(t("Ambiente")), "ambiente", _esc(atuais.get("ambiente") or ""),
                             TAMANHO_MAXIMO),
                    _esc(t("Criticidade")), opcoes,
                    campo % (_esc(t("Dono")), "dono", _esc(atuais.get("dono") or ""),
                             TAMANHO_MAXIMO),
                    _esc(t("Letras, numeros, espaco e . _ @ -, ate 40 caracteres. "
                           "Campo vazio remove a etiqueta.")),
                    _esc(t("Gravar")), _esc(t("Voltar para Hosts"))))
        self._set_headers()
        self.wfile.write(self._pagina(t("Etiquetas"), corpo).encode("utf-8"))

    def _ultima_captura(self, controller, agent_uuid):
        """Id and moment of the most recent capture of the agent, or (None, None)."""
        historico = controller.db.get_history(0, time.time(), agent_filter=agent_uuid, limit=1) or []
        if not historico:
            return None, None
        return historico[0]["id"], historico[0]["timestamp"]

    def _serve_referencia(self, controller, agent_uuid):
        """[C-049] Comparison of the last capture of the agent with its reference machine."""
        from src.core.referencia import comparar
        agentes = controller.db.get_agents() or []
        agente = next((a for a in agentes if a.get("uuid") == agent_uuid), None)
        if agente is None:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        nomes = dict((a.get("uuid"), a.get("hostname") or a.get("uuid")) for a in agentes)
        ref = controller.db.get_reference(agent_uuid)
        partes = ["<h2>%s: %s</h2>" % (_esc(t("Maquina de referencia")), _esc(nomes[agent_uuid]))]
        opcoes = "".join("<option value='%s'%s>%s</option>" % (
            _esc(u), " selected" if ref and ref["ref_agent_uuid"] == u else "", _esc(n))
            for u, n in sorted(nomes.items(), key=lambda i: str(i[1])))
        if ref:
            custodia, conferencia = controller.db.get_custody_of(ref["ref_capture_id"])
            digest = (custodia or {}).get("digest")
            if not digest or digest != ref.get("ref_digest"):
                selo = t("o resumo da captura de referencia mudou desde a escolha: confira a cadeia de custodia")
            elif (conferencia or {}).get("problemas"):
                selo = t("a captura de referencia tem problema na conferencia de custodia")
            else:
                selo = t("resumo e custodia da captura de referencia conferidos")
            partes.append("<p>%s</p>" % _esc(t("Referencia: %s, captura #%s, escolhida por %s em %s; %s.") % (
                nomes.get(ref["ref_agent_uuid"], ref["ref_agent_uuid"]), ref["ref_capture_id"],
                ref.get("updated_by") or "?", _so_texto(_fmt_datahora(ref.get("updated_at") or 0)), selo)))
        partes.append(
            "<form method='post' action='/cmdreferencia/%s' style='margin:10px 0'>"
            "<label>%s <select name='ref_agent'>%s</select></label> "
            "<label>%s <input name='ref_capture' size='8' pattern='[0-9]*'></label> "
            "<button type='submit'>%s</button> <button type='submit' name='remover' value='1'>%s</button>"
            "<div style='color:#949494;font-size:11px'>%s</div></form>"
            % (_esc(agent_uuid), _esc(t("Host de referencia")), opcoes, _esc(t("Captura")),
               _esc(t("Gravar")), _esc(t("Remover referencia")),
               _esc(t("Sem numero de captura, vale a mais recente do host escolhido no momento de gravar. Uma "
                      "referencia ja invadida ensina o errado: escolha uma captura conferida."))))
        atual_id, _ts = self._ultima_captura(controller, agent_uuid)
        if ref and atual_id:
            atual = controller.decrypt(controller.db.get_snapshot_details(atual_id))
            base = controller.decrypt(controller.db.get_snapshot_details(ref["ref_capture_id"]))
            for ident, dados, dono in ((atual_id, atual, agent_uuid),
                                       (ref["ref_capture_id"], base, ref["ref_agent_uuid"])):
                if dados:
                    self._registrar_acesso(controller, dono, ident)
            if atual and base:
                partes.append(render_comparacao_referencia(comparar(base, atual), atual_id))
            else:
                partes.append("<p>%s</p>" % _esc(t("Nao foi possivel decifrar uma das duas capturas.")))
        self._set_headers()
        self.wfile.write(self._pagina(t("Maquina de referencia"), "".join(partes),
                                      voltar="/agent/%s" % agent_uuid).encode("utf-8"))

    def _grava_referencia(self, controller, agent_uuid):
        """[C-049] Writes (or removes) the reference machine of the agent."""
        campos = self._ler_formulario()
        agentes = set(a.get("uuid") for a in (controller.db.get_agents() or []))
        if agent_uuid not in agentes:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        quem = self._usuario_do_pedido(controller)
        if campos.get("remover"):
            ok = controller.db.set_reference(agent_uuid, quem=quem)
            aviso = "referencia" if ok else "erro"
        else:
            ref_agent = campos.get("ref_agent") or ""
            texto = (campos.get("ref_capture") or "").strip()
            if ref_agent not in agentes or (texto and not texto.isdigit()):
                aviso = "referencia_invalida"
            else:
                captura = int(texto) if texto else controller.db.capture_at(ref_agent, time.time())
                if captura is None or captura not in controller.db.capture_times(ref_agent, (captura,)):
                    aviso = "referencia_invalida"
                else:
                    custodia, _c = controller.db.get_custody_of(captura)
                    ok = controller.db.set_reference(agent_uuid, ref_agent, captura,
                                                     (custodia or {}).get("digest"), quem=quem)
                    controller.logger.info("[REFERENCE] %s -> %s #%s by %s (%s)", agent_uuid, ref_agent,
                                           captura, quem, ok)
                    aviso = "referencia" if ok else "erro"
        self.send_response(302)
        self.send_header("Location", "/referencia/%s?aviso=%s" % (agent_uuid, aviso))
        self.end_headers()

    def _grava_etiquetas(self, controller, agent_uuid):
        """Writes the form tags and goes back to the Hosts screen."""
        from src.core.etiquetas import campos_recusados, validar
        campos = self._ler_formulario()
        etiquetas = validar(campos)
        if not any(a.get("uuid") == agent_uuid for a in (controller.db.get_agents() or [])):
            # [AUD-167] Does not write a tag of a nonexistent agent.
            self._responde_erro(404, "Agente nao encontrado.")
            return
        recusados = campos_recusados(campos)
        if recusados:
            # [REV-044] A filled field that fails validation refuses the form:
            # writing the rest erased the previous value and said it was saved.
            controller.logger.warning("[LABELS] %s: form refused, invalid fields %s",
                                      agent_uuid, ", ".join(recusados))
            self.send_response(302)
            self.send_header("Location", "/etiquetas/%s?aviso=etiquetas_invalidas" % agent_uuid)
            self.end_headers()
            return
        ok = controller.db.set_agent_labels(agent_uuid, etiquetas,
                                            quem=self._usuario_do_pedido(controller))
        controller.logger.info("[LABELS] %s -> %s (%s)", agent_uuid, etiquetas, ok)
        self.send_response(302)
        self.send_header("Location", "/?aviso=%s" % ("etiquetas" if ok else "erro"))
        self.end_headers()

    def _grava_escalada(self, controller, agent_uuid, so_sugestoes=False):
        """Writes the form settings (or dismisses the suggestions) and goes back."""
        from src.core.heartbeat import validar_ajustes
        campos = self._ler_formulario()
        aviso = "erro"
        if so_sugestoes:
            if controller.db.clear_suggestions(agent_uuid):
                aviso = "sugestoes"
        else:
            from src.core.heartbeat import ajustes_recusados
            recusados = ajustes_recusados(campos)
            if recusados:
                # [REV-044] Same rule as the labels: nothing is written, and the
                # previous values stay, when a filled field is out of range.
                controller.logger.warning("[ESCALATION] %s: form refused, invalid fields %s",
                                          agent_uuid, ", ".join(recusados))
                self.send_response(302)
                self.send_header("Location", "/ocioso/%s?aviso=escalada_invalida" % agent_uuid)
                self.end_headers()
                return
            ajustes = validar_ajustes(campos)
            if controller.db.set_agent_settings(agent_uuid, ajustes,
                                                quem=self._usuario_do_pedido(controller)):
                controller.logger.info("[ESCALATION] Ajustes de %s gravados: %s",
                                       agent_uuid, ajustes)
                aviso = "escalada"
        self.send_response(302)
        self.send_header("Location", "/ocioso/%s?aviso=%s" % (agent_uuid, aviso))
        self.end_headers()

    def _aplica_retencao(self, controller):
        """[C-116, C-118] Turns the automatic one on or off, or cleans now."""
        campos = self._ler_formulario()
        tipo, acao = campos.get("tipo"), campos.get("acao")
        quem = self._usuario_do_pedido(controller)
        politica = RetentionPolicy(controller.db.db_path, controller.config)
        aviso = "erro"
        try:
            if acao in ("ligar", "desligar"):
                if politica.definir_automatico(tipo, acao == "ligar", quem=quem):
                    aviso = "retencao"
            elif acao == "limpar":
                dias = campos.get("dias")
                dias = int(dias) if dias not in (None, "") else None
                if dias is None or 1 <= dias <= 36500:
                    resultado = politica.limpar_agora(tipo, dias, quem=quem)
                    controller.logger.warning("[RETENTION] Limpeza manual de %s: %s",
                                              tipo, resultado)
                    if "error" not in resultado:
                        aviso = "retencao"
        except (TypeError, ValueError) as exc:
            controller.logger.warning("[RETENTION] Pedido recusado: %s", exc)
        self.send_response(302)
        self.send_header("Location", "/retencao?aviso=" + aviso)
        self.end_headers()

    def _serve_cenarios(self, controller):
        """
        [F-363] All scenario runs, of all hosts: when, how long
        it took, what state it is in and the link to the report of its capture.
        """
        frota_cen = dict((a.get("uuid"), a) for a in (controller.db.get_fleet_status() or []))
        rodadas = controller.commands.list_for(None, limit=201, command="chaos") or []
        aviso_cen = ("<p class='aviso-limite' style='color:#ffd166;font-size:12px'>%s</p>"
                     % _esc(t("Exibindo as %d rodadas mais recentes; ha outras mais antigas.") % 200)
                     if len(rodadas) > 200 else "")
        rodadas = rodadas[:200]
        # The scenario captures of every host, read ONCE, from the oldest run on: it
        # was one query per row (AUD-060), then the whole history of each host (F-530).
        entregas = [float(c["delivered_at"]) for c in rodadas if c.get("delivered_at")]
        capturas_por_agente = (controller.db.get_captures_of_type("chaos", min(entregas) - 5)
                               if entregas else {})
        # Delivery of the NEXT run of the same agent, which bounds the capture of
        # each run (the list comes from the most recent to the oldest).
        seguinte = {}
        ultima_por_agente = {}
        for c in rodadas:
            ag = c.get("agent_uuid")
            seguinte[c.get("id")] = ultima_por_agente.get(ag)
            if c.get("delivered_at"):
                ultima_por_agente[ag] = c["delivered_at"]
        linhas = ""
        for c in rodadas:
            est = estado_da_rodada(c)
            captura = captura_da_rodada(
                c, capturas_por_agente.get(c.get("agent_uuid")),
                ate=seguinte.get(c.get("id")))
            linhas += (
                "<tr class='item'>%s%s<td>%s</td><td>%s</td></tr>"
                % (_celulas_do_agente(frota_cen.get(c.get("agent_uuid")), c.get("agent_uuid")),
                   _celulas_da_data(c.get("created_at")),
                   _rot(est["estado"]),
                   render_faixa(est, c.get("agent_uuid"), captura,
                                compacta=True)))
        if not linhas:
            linhas = ("<tr><td colspan='7' style='color:#a0a0a0;padding:20px'>"
                      "Nenhuma rodada de cenario registrada.</td></tr>")
        corpo = ("<p style='color:#999;font-size:12px'>Cada linha e uma rodada do "
                 "gerador de cenarios de teste, usada para provar que as deteccoes "
                 "funcionam: o cenario sobe no agente, a captura e feita com ele de pe, e o "
                 "relatorio dessa captura traz a afericao (o que foi gerado contra o que foi "
                 "detectado).</p>"
                 # [F-070] The matrix joins all runs: what the scenario
                 # exercises against what the tool detects.
                 "<p style='font-size:12px'><a class='btn' href='/cobertura'>"
                 "Cobertura ATT&amp;CK: cenario x deteccao</a></p>"
                 + aviso_cen + legenda_das_cores() +
                 "<table class='si-ordenavel'><thead><tr>"
                 "<th>Host</th><th>IP</th><th>ID</th>"
                 "<th>Pedido (Local)</th><th>Pedido (UTC)</th>"
                 "<th>Estado</th><th>Rodada</th></tr></thead><tbody>%s"
                 "</tbody></table>" % linhas)
        self._set_headers()
        # Reloads every 15 s: the run state (setting up, active,
        # ended) changes without the operator doing anything.
        self.wfile.write(self._pagina("Cenarios de teste", corpo,
                                      refresh=15).encode("utf-8"))

    def _serve_diff(self, controller):
        """Shows what changed between two captures of the same agent."""
        caminho, _, consulta = self.path.partition("?")
        agent_uuid = caminho.strip("/").split("/")[-1]
        if not id_valido(agent_uuid):
            self._recusa_id(agent_uuid)
            return
        args = urlparse.parse_qs(consulta or "")
        # [F-495] The two captures may come by date and time (the capture at or
        # before each instant), so any pair is reachable, not only the 100 most
        # recent of the list.
        quando_a = instante_do_formulario((args.get("a_quando") or [""])[0])
        quando_b = instante_do_formulario((args.get("b_quando") or [""])[0])
        if quando_a is not None or quando_b is not None:
            for chave, quando in (("a", quando_a), ("b", quando_b)):
                achada = controller.db.capture_at(agent_uuid, quando) if quando is not None else None
                if achada:
                    args[chave] = [str(achada)]

        try:
            id_a = int(args.get("a", [""])[0])
            id_b = int(args.get("b", [""])[0])
        except (ValueError, IndexError):
            self._responde_erro(400, "Informe as duas capturas a comparar.")
            return

        # Moment of each capture: comparing "#467 with #469" says nothing about
        # the interval, and the interval is what gives meaning to the difference.
        momentos = controller.db.capture_times(agent_uuid, (id_a, id_b))
        # Both captures have to be from the agent of the URL. Until 2026-11-20 the
        # comparison opened any pair of ids, including from another host, under the
        # name of the agent that was in the path.
        if id_a not in momentos or id_b not in momentos:
            self._responde_erro(404, "Captura nao encontrada para este agente.")
            return

        antes = controller.decrypt(controller.db.get_snapshot_details(id_a))
        depois = controller.decrypt(controller.db.get_snapshot_details(id_b))
        for ident, dados in ((id_a, antes), (id_b, depois)):               # [C-184]
            if dados:
                self._registrar_acesso(controller, agent_uuid, ident)
        if not antes or not depois:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi possivel decifra-la.")
            return
        ts_a = momentos.get(id_a)
        ts_b = momentos.get(id_b)

        resultado = diff_snapshots(antes, depois)

        # Parent command line, to answer "where it was born". A new
        # process matters less by itself than by who created it: a shell born from
        # a web server is not the same as a shell born from a login.
        def _mapa_pais(payload):
            return dict((pr.get("pid"), pr.get("cmd") or "")
                        for pr in ((payload or {}).get("processes") or {}).values()
                        if isinstance(pr, dict))

        # [F-505] The two chosen captures are always in the lists: with an older one
        # the form fell back to the first option and showed another number.
        lista_cap = controller.db.get_history(0, time.time(),
                                              agent_filter=agent_uuid)[:100]
        presentes = set(c["id"] for c in lista_cap)
        lista_cap += [{"id": i, "timestamp": momentos[i]} for i in sorted(momentos, reverse=True)
                      if i not in presentes]
        corpo = tela_comparacao.renderizar(
            agent_uuid,
            {"id": id_a, "ts": ts_a, "pais": _mapa_pais(antes)},
            {"id": id_b, "ts": ts_b, "pais": _mapa_pais(depois)},
            resultado, seletor_de_comparacao(agent_uuid, lista_cap, id_a, id_b),
            _fmt_ts, _selo_risco)

        self._set_headers()
        self.wfile.write(self._pagina("Comparacao de capturas", corpo,
                                      voltar="/history/%s" % agent_uuid
                                      ).encode("utf-8"))

    # Icon, color and NAME of each event type. A dense timeline is read
    # by shape before being read by text; without visual distinction it becomes a
    # paragraph. The name exists for the filter: a button with only an icon forces
    # guessing what it filters.
    ICONE_EVENTO = {
        "process.start": ("&#9679;", "#7fb3d5", "processo iniciou"),
        # circle, not "play": the triangle suggested a clickable button and there is no action
        "process.end": ("&#9675;", "#666", "processo terminou"),
        "network.connect": ("&#127760;", "#4ec9b0", "conexao de rede"),
        "file.write": ("&#128221;", "#ffd166", "arquivo gravado"),
        "file.delete": ("&#128465;", "#ff8c42", "arquivo apagado"),
        "persistence.created": ("&#128204;", "#ffd166", "persistencia"),
        "finding.raised": ("&#9888;", "#ff4d4d", "achado"),
        "capture.taken": ("&#128248;", "#555", "captura"),
        "auth.session": ("&#128273;", "#c586c0", "sessao/autenticacao"),
        "command.executed": ("&#9881;", "#c586c0", "comando executado"),
        "kernel.observed": ("&#128065;", "#9cdcfe", "visto pelas sondas fora da janela"),
        "host.signal": ("&#128147;", "#ff9f43", "sinal do agente ocioso"),
        "log.journald": ("&#128196;", "#b5cea8", "registro do journald"),
        "log.auditd": ("&#128737;", "#d7ba7d", "registro do auditd"),
        "inferred.series": ("&#8644;", "#ce9178", "inferido da serie de capturas"),
    }

    def _serve_timeline(self, controller):
        """
        Everything that happened, in order, across the hosts list.

        It is the central artifact of a distributed examination, and the only one that answers
        the question that decides a report: what came BEFORE. Each capture, however
        complete, is a picture; order is not a property of a picture.

        Sorting uses the instant corrected by the clock offset of each
        host. Without it the sequence between machines comes out plausible and wrong, which is
        worse than having no sequence, because it looks like an answer.
        """
        _, _, consulta = self.path.partition("?")
        args = urlparse.parse_qs(consulta or "")
        agente = (args.get("agent") or [None])[0]
        # The window is of TIME, not of count. A forensic timeline
        # answers "what happened in this interval", and limiting by quantity
        # makes the window shrink precisely when there is more activity: with four
        # agents, 300 events covered little more than a minute, so a
        # scenario run thirteen minutes earlier was left out and looked like it had not
        # been captured.
        minutos = inteiro_da_consulta(args, "min", 60, 1, 60 * 24 * 366)
        limite = inteiro_da_consulta(args, "limit", 1500, 1, LIMITE_DO_TRECHO)
        desde = time.time() - (minutos * 60)
        # Types chosen by the analyst. An empty list means "all", and not
        # "none": the screen opens showing everything.
        tipos = [t for t in (args.get("type") or []) if t]
        # [UX-036] Filters of the fixed bar (severity and search) and page.
        sev_filtro = (args.get("sev") or [""])[0]
        if sev_filtro not in ("Critical", "High", "Medium", "Low", "Info"):
            sev_filtro = ""
        busca = (args.get("q") or [""])[0].strip()[:120]
        pagina = inteiro_da_consulta(args, "pag", 1, 1, 100000)

        # [F-258] Without a chosen slice (window, type, day or capture), the screen
        # opens on the findings calendar. The window buttons still lead
        # to the list, because they send ?min=.
        dia_txt = (args.get("dia") or [""])[0]
        captura_txt = (args.get("capture") or [""])[0]
        if not (dia_txt or captura_txt or "min" in args or tipos):
            self._serve_calendario_achados(controller, args)
            return
        if agente and not id_valido(agente):
            self._recusa_id(agente)
            return
        fim_janela = None
        captura_id = None
        recorte = t("na janela de %d minuto(s)") % minutos
        voltar_cal = ""
        faixa_horas = ""
        hora_txt = (args.get("hora") or [""])[0]
        hora_ev = (int(hora_txt) if hora_txt.isdigit() and int(hora_txt) < 24
                   else None)
        m = self._RE_DIA.match(dia_txt)
        if m:
            try:
                dia_ev = datetime.date(int(m.group(1)), int(m.group(2)),
                                       int(m.group(3)))
                inicio_dia = datetime.datetime.combine(
                    dia_ev, datetime.time.min).timestamp()
                desde, fim_janela = inicio_dia, inicio_dia + 86400 - 0.001
                recorte = t("no dia %s") % dia_ev.strftime("%d/%m/%Y")
                # [F-258] 24-hour band, the same as the captures calendar,
                # requested on 2026-10-10. It uses the WHOLE day, even
                # with an hour chosen, so the band does not change on click.
                eventos_dia = controller.events.rows_for_calendar(
                    inicio_dia, inicio_dia + 86400 - 0.001,
                    agent_uuid=agente)

                def _link_hora(h):
                    p = [("dia", dia_txt)]
                    if h is not None:
                        p.append(("hora", h))
                    if agente:
                        p.append(("agent", agente))
                    for tipo in tipos:
                        p.append(("type", tipo))
                    return "/timeline?" + urlparse.urlencode(p)
                faixa_horas = calendario.render_horas_achados(
                    eventos_dia, _link_hora, hora_ev)
                if hora_ev is not None:
                    desde = inicio_dia + hora_ev * 3600
                    fim_janela = desde + 3600 - 0.001
                    recorte = t("no dia %s, das %02dh") % (
                        dia_ev.strftime("%d/%m/%Y"), hora_ev)
                    # [F-494] The chosen hour is covered whole (up to the ceiling of
                    # the slice), and a band of 10 minutes narrows it further. Until
                    # 2026-12-22 the list kept the 1,500 most recent events, and the
                    # start of a busy hour (the scenario at 06:17 in an hour of 12,802
                    # events) was never reached by the screen.
                    if "limit" not in args:
                        limite = LIMITE_DO_TRECHO
                    trecho_txt = (args.get("trecho") or [""])[0]
                    trecho = (int(trecho_txt) if trecho_txt.isdigit() and int(trecho_txt) < 6
                              else None)
                    contagem = contar_por_trecho(
                        (e["corrected_ts"] for e in controller.events.daily_rows(
                            desde, fim_janela, agent_uuid=agente)), desde)

                    def _link_trecho(tr):
                        p = [("dia", dia_txt), ("hora", hora_ev)]
                        if tr is not None:
                            p.append(("trecho", tr))
                        if agente:
                            p.append(("agent", agente))
                        for tipo in tipos:
                            p.append(("type", tipo))
                        return "/timeline?" + urlparse.urlencode(p)
                    faixa_horas += render_trechos(contagem, hora_ev, trecho, _link_trecho)
                    if trecho is not None:
                        desde = desde + trecho * 600
                        fim_janela = desde + 600 - 0.001
                        recorte = t("no dia %s, das %02d:%02d as %02d:%02d") % (
                            dia_ev.strftime("%d/%m/%Y"), hora_ev, trecho * 10,
                            hora_ev + (trecho == 5), (trecho * 10 + 10) % 60)
            except ValueError:
                pass
        if captura_txt.isdigit():
            captura_id = int(captura_txt)
            desde = None
            recorte = t("na captura #%d") % captura_id
        if dia_txt or captura_txt:
            base_cal = {"agent": agente} if agente else {}
            voltar_cal = ("<p><a class='btn' href='/timeline%s'>&larr; "
                          "calendario de achados</a></p>"
                          % (("?" + urlparse.urlencode(base_cal))
                             if base_cal else ""))

        eventos = controller.events.timeline(inicio=desde, fim=fim_janela,
                                             agent_uuid=agente, limit=limite,
                                             capture_id=captura_id)
        stats = controller.events.stats()
        eventos_todos = eventos

        # Count per type BEFORE filtering, so the button of each type shows
        # how many events it would bring back. Filtering is choosing what to look at; the
        # screen cannot hide that the rest exists.
        na_janela = {}
        for ev in eventos:
            na_janela[ev["type"]] = na_janela.get(ev["type"], 0) + 1
        total_janela = len(eventos)

        # The correlation runs over the WHOLE window, never over the visible slice.
        # It exists to join signals of different types; feeding it with the
        # screen filter would make the conclusions appear and vanish as the
        # analyst chooses what to look at, and a conclusion that depends on the filter is not
        # a conclusion.
        conclusoes = correlate(eventos)

        if tipos:
            eventos = [ev for ev in eventos if ev["type"] in tipos]
        if sev_filtro:
            eventos = [ev for ev in eventos if (ev.get("severity") or "") == sev_filtro]
        if busca:
            b = busca.lower()
            eventos = [ev for ev in eventos
                       if b in (ev.get("subject") or "").lower()
                       or b in json.dumps(ev.get("detail") or {}, default=str).lower()]
        # [UX-036] Last capture of each host in the window: destination of the cards
        # of the sequence reading.
        ultima_captura = {}
        for ev in eventos:
            if ev.get("capture_id") and ev.get("agent_uuid"):
                atual = ultima_captura.get(ev["agent_uuid"])
                if atual is None or ev["corrected_ts"] >= atual[0]:
                    ultima_captura[ev["agent_uuid"]] = (ev["corrected_ts"], ev["capture_id"])

        nomes = {}
        relogio_nao_medido = set()
        for a in (controller.db.get_fleet_status() or []):
            nomes[a.get("uuid")] = a.get("hostname") or (a.get("uuid") or "")[:8]
            if not a.get("clock_measured"):
                relogio_nao_medido.add(a.get("uuid"))

        topo = ""
        # [C-093] A host with an unmeasured clock in the window: the order between hosts
        # may be wrong, and the screen says in which ones.
        sem_relogio = sorted(set(nomes.get(ev.get("agent_uuid"), (ev.get("agent_uuid") or "")[:8])
                                 for ev in eventos if ev.get("agent_uuid") in relogio_nao_medido))
        if sem_relogio:
            topo += ("<p class='aviso-relogio' style='color:#ffd166;font-size:12px'>%s %s</p>"
                     % (_esc(t("Relogio nao medido (sem chrony) em:")),
                        _esc(", ".join(sem_relogio) + ". " + t(
                            "A ordem entre eventos de hosts diferentes pode estar "
                            "errada por esse desvio."))))
        if conclusoes:
            itens = ""
            # [F-260] The same conclusion, repeated on each capture, becomes one card
            # with the count: eight equal cards are one fact seen eight times.
            conclusoes = agrupar_conclusoes(conclusoes)
            for c, vezes in conclusoes[:10]:
                # The conclusion carries severity and technique; showing them here avoids
                # the analyst having to open the report just to know the weight and which
                # technique the reading corresponds to.
                selos = ""
                if vezes > 1:
                    # [F-508] Both texts through the catalogue: they were Portuguese on the English screen.
                    selos += ("<span style='color:#ffd166;font-size:11px;"
                              "margin-right:8px' title='%s'>%s</span>"
                              % (_esc(t("A mesma leitura apareceu %d vezes nesta janela") % vezes),
                                 _esc(t("visto %d vezes") % vezes)))
                selos += ("<span style='background:%s;color:#000;"
                          "border-radius:3px;padding:1px 7px;font-size:10px;"
                          "font-weight:bold;margin-right:6px'>%s</span>"
                          % (risk.CORES.get(c.severity, "#888"), _rot(c.severity)))
                selos += _selo_attck(c.technique)
                # [UX-036] Hosts of the conclusion, each one leading to its
                # timeline and its most recent capture in this window.
                hosts_c = hosts_da_conclusao(c)
                links_h = []
                for h_uuid in hosts_c:
                    nome_h = nomes.get(h_uuid, h_uuid[:8])
                    cap = (ultima_captura.get(h_uuid) or (0, None))[1]
                    links_h.append(
                        "<a href='/timeline?agent=%s&amp;min=%d' style='color:#4ec9b0'>%s</a>%s"
                        % (_esc(h_uuid), minutos, _esc(nome_h),
                           (" <a href='/agent/%s?capture=%s' title='%s' "
                            "style='color:#9cdcfe;font-size:11px'>&#128269; #%s</a>"
                            % (_esc(h_uuid), _esc(cap), _esc(t("Abrir a captura #%s deste host") % cap),
                               _esc(cap)))
                           if cap else ""))
                destino_c = ""
                if len(hosts_c) == 1:
                    cap = (ultima_captura.get(hosts_c[0]) or (0, None))[1]
                    destino_c = ("/agent/%s?capture=%s" % (hosts_c[0], cap) if cap
                                 else "/timeline?agent=%s&min=%d" % (hosts_c[0], minutos))
                itens += ("<div class='cartao-leitura'%s style='background:#2a1a1a;"
                          "border-left:3px solid #ff4d4d;padding:10px 14px;margin-bottom:8px'>"
                          "<div style='float:right'>%s</div>"
                          "<b style='color:#ff4d4d'>%s</b>"
                          "<div style='font-size:11px;margin-top:3px;color:#a0a0a0'>%s %s</div>"
                          "<div style='color:#bbb;font-size:12px;margin-top:4px'>%s</div>"
                          "<div style='color:#6a9955;font-size:11px;margin-top:6px'>"
                          "&#8627; %s</div></div>"
                          % ((" data-href='%s' title='%s'"
                              % (_esc(destino_c), _esc(t("Abrir a captura deste achado"))))
                             if destino_c else "",
                             selos, _rot(c.title), _esc(t("Host(s):")),
                             ", ".join(links_h) or _esc(t("nao identificado")),
                             _rot(c.description), _rot(c.recommendation)))
            topo += ("<h3 style='font-weight:300;color:#ff4d4d;margin-bottom:2px'>%s</h3>"
                     % _esc(t("Leitura da sequencia"))
                     + "<p class='trecho-analisado' style='color:#949494;font-size:11px;margin:0'>%s</p>"
                     % _esc(t("Trecho analisado: %s, %d evento(s).") % (recorte, total_janela)) +
                     "<p style='color:#a0a0a0;font-size:11px;margin:0 0 10px'>%s</p>%s"
                     "<hr style='border:none;border-top:1px solid #2a2a2a;margin:22px 0'>"
                     % (_esc(t("Sinais que isolados nao justificariam acao e que, juntos, descrevem uma so "
                               "coisa. Nenhuma destas afirmacoes conclui comprometimento: dizem o que foi "
                               "observado e o que verificar.")), itens + aviso_de_corte(10, len(conclusoes))))

        linhas = ""
        anterior = None
        # [F-266] The same event repeated on each capture becomes a single row,
        # at the first occurrence, with an expandable "seen N times".
        grupos_ev = agrupar_eventos(eventos)
        total_linhas = len(grupos_ev)
        paginas = max(1, (total_linhas + POR_PAGINA_TIMELINE - 1) // POR_PAGINA_TIMELINE)
        pagina = min(pagina, paginas)
        grupos_ev = grupos_ev[(pagina - 1) * POR_PAGINA_TIMELINE:pagina * POR_PAGINA_TIMELINE]
        for grupo in grupos_ev:
            ev = grupo[0]
            icone, cor, nome_tipo = self.ICONE_EVENTO.get(
                ev["type"], ("&#8226;", "#888", ev["type"]))
            # Full date and time, local and UTC, as in the rest of the tool:
            # only "14:01:17" does not say the day and does not cross with the log of another system,
            # which is almost always in UTC.
            momento = _fmt_datahora(ev["corrected_ts"])
            # [C-157] The second time of the fact: when the tool observed it,
            # stated only when it differs from the instant it occurred.
            try:
                observado = float(ev.get("observed_at") or 0)
            except (TypeError, ValueError):
                observado = 0
            if (observado and abs(observado - float(ev.get("ts") or 0)) > 60
                    and "clock_refused" not in (ev.get("detail") or {})):
                # [AUD-138] The same host clock offset applied to the fact.
                try:
                    observado -= float(ev.get("clock_offset") or 0)
                except (TypeError, ValueError):
                    pass
                momento += ("<div style='color:#949494;font-size:10px'>%s %s</div>"
                            % (_esc(t("observado em")), _so_texto(_fmt_datahora(observado))))

            # Interval since the previous event: it is what turns a list into a
            # readable sequence. "4s later" says more than two times.
            delta = ""
            if anterior is not None:
                d = int(ev["corrected_ts"] - anterior)
                if d:
                    delta = ("<span style='color:#949494;font-size:10px'>"
                             "+%ds</span>" % d)
            anterior = ev["corrected_ts"]

            # Clock mark ONLY when the offset is significant (>= 1s). Now
            # that the offset is MEASURED, almost every synchronized host has a few
            # microseconds, and showing the icon on every event would become noise. What
            # matters is the offset that changes the ORDER between hosts, and that is in the
            # order of seconds (12s measured in the lab when a host lost sync).
            desvio = ""
            off = float(ev.get("clock_offset") or 0.0)
            if "clock_refused" in (ev.get("detail") or {}):
                desvio = ("<span title='%s' style='color:#ffd166;font-size:10px'>&#9201; ?</span>"
                          % _esc(t("O horario ou o desvio de relogio informado pelo host nao era possivel e foi "
                                   "recusado: o evento mostra a hora escrita pelo host, sem o desvio, ou a hora do "
                                   "recebimento.")))
            elif abs(off) >= 1.0:
                desvio = ("<span title='Relogio deste host desviava %.1fs; o "
                          "horario exibido JA esta corrigido por esse desvio' "
                          "style='color:#c586c0;font-size:10px'>&#9201; %+.0fs"
                          "</span>" % (off, off))

            # RISK of the event, which was missing entirely.
            #
            # Without it the timeline said what happened and in which order, but
            # did not say what WEIGHS: the twenty rows of a trivial process and the one of the
            # deleted binary had exactly the same look, and the analyst
            # needed to open the capture to find out which was which.
            detalhe = ev.get("detail") or {}
            if ev["type"] == "finding.raised":
                sev = ev.get("severity") or ""
                risco = (("<span style='background:%s;color:#000;"
                          "border-radius:3px;padding:1px 7px;font-size:10px;"
                          "font-weight:bold'>%s</span>")
                         % (risk.CORES.get(sev, "#888"), _rot(sev))) if sev else ""
            else:
                risco = _selo_risco(detalhe.get("score"))

            # WHO ran it and FROM WHERE, under the command line. The
            # sequence only becomes a reconstruction when each step says whom it
            # came from; until here the column carried the command line alone, which
            # does not tell a root process from one of a regular user.
            contexto = ""
            if detalhe.get("user") or detalhe.get("pid"):
                partes = []
                # [F-508] "usuario" and "filho de" stayed Portuguese on the English screen.
                if detalhe.get("user"):
                    partes.append("%s <b>%s</b>" % (_esc(t("usuario")), _esc(detalhe["user"])))
                if detalhe.get("pid"):
                    partes.append("PID %s" % _esc(detalhe["pid"]))
                if detalhe.get("ppid"):
                    partes.append(_esc(t("filho de %s") % detalhe["ppid"]))
                contexto = ("<div style='color:#6a9955;font-size:10px'>%s</div>"
                            % " &middot; ".join(partes))
            if detalhe.get("signals"):
                contexto += ("<div style='color:#e070b0;font-size:10px'>&bull; %s"
                             "</div>" % _esc(" + ".join(traduzir_frase(x) for x in str(detalhe["signals"]).split(" + "))))
            if detalhe.get("target"):
                contexto += ("<div style='color:#949494;font-size:10px'>"
                             "&#8627; <code>%s</code></div>"
                             % texto_cortado(detalhe["target"], 160))
            if detalhe.get("start_unknown"):
                contexto += ("<div style='color:#ce9178;font-size:10px'>%s</div>"
                             % _esc(t("inicio nao conhecido: a data e a de quando o processo foi visto")))
            contexto += _linha_de_inferencia(detalhe)

            # PIVOT TO THE TREE. An event points to a process; the tree shows
            # where it came from. The link opens the capture this event came FROM
            # (capture_id), and not the most recent: an ephemeral process no longer
            # exists in the current capture, and pointing at the current one would make the pivot fall into
            # "not in this capture" almost always.
            pivo = ""
            if detalhe.get("pid") and ev.get("agent_uuid"):
                cap = ev.get("capture_id")
                # [SEC-002] uuid and pid come from the agent capture: escaped.
                destino = ("/agent/%s%s#pid=%s"
                           % (_esc(ev["agent_uuid"]),
                              ("?capture=%s" % _esc(cap)) if cap else "",
                              _esc(detalhe["pid"])))
                pivo = ("<a href='%s' title='Abrir este processo na arvore da "
                        "captura de onde este evento saiu. Se ainda assim ele "
                        "nao aparecer, a propria tela avisa.' "
                        "style='color:#4ec9b0;text-decoration:none;"
                        "font-size:13px'>&#8631;</a>" % destino)

            attck = _selo_attck(detalhe.get("technique"))
            contexto += calendario.render_repeticao(
                grupo, lambda e: ("/agent/%s?capture=%s"
                                  % (e["agent_uuid"], e["capture_id"])
                                  if e.get("capture_id") else None))

            destino_linha = ("/agent/%s?capture=%s" % (ev["agent_uuid"], ev["capture_id"])
                             if ev.get("capture_id") and ev.get("agent_uuid") else "")
            linhas += ("<tr class='item'%%s>"
                       "<td style='width:90px;color:#949494'>%s %s</td>"
                       "<td style='width:30px;color:%s' title='%s'>%s</td>"
                       "<td style='width:130px;color:#4ec9b0;font-size:11px'>%s</td>"
                       "<td><code>%s</code>%s</td>"
                       "<td style='width:110px'>%s</td>"
                       "<td style='width:150px'>%s</td>"
                       "<td style='width:60px;text-align:right'>%s %s</td></tr>"
                       % (momento, delta, cor, _rot(nome_tipo), icone,
                          _esc(nomes.get(ev["agent_uuid"], ev["agent_uuid"][:8])),
                          texto_cortado(assunto_do_evento(ev), 150), contexto,
                          attck, risco, pivo, desvio))
            if destino_linha:
                linhas = linhas.replace(
                    "<tr class='item'%s>", "<tr class='item linha-clicavel' data-href='%s' "
                    "title='Abrir a captura de onde este evento saiu'>"
                    % _esc(destino_linha), 1)
            else:
                linhas = linhas.replace("<tr class='item'%s>", "<tr class='item'>", 1)

        if not linhas:
            if tipos or agente:
                linhas = ("<tr><td colspan='7' style='color:#949494;padding:30px;"
                          "text-align:center'>Nenhum evento com os filtros "
                          "ativos. Ha %d evento(s) nesta janela sem filtro "
                          "algum.</td></tr>" % total_janela)
            else:
                linhas = ("<tr><td colspan='7' style='color:#949494;padding:30px;"
                          "text-align:center'>Nenhum evento nesta janela. A "
                          "linha do tempo e derivada das capturas conforme elas "
                          "chegam.</td></tr>")

        # ----------------------------------------------------------------------
        # FILTERS
        #
        # Every filter needs a way back. The previous buttons only added
        # criteria to the URL: choosing an agent or a window left the analyst
        # inside a slice with nothing on the screen to undo it, and the only way out
        # was editing the address by hand. A filter with no return is confused with
        # absence of data, which in a forensic tool is the most expensive reading of
        # all.
        # ----------------------------------------------------------------------
        def _url(min_=None, agent=None, types=None):
            # [F-258] Inside the slice of a day or a capture, the type filters
            # KEEP the slice. Until 2026-10-10 every link of this screen
            # built "?min=", and a click on a type inside the day of a host
            # left the day and fell into the last hour. Only the window buttons, which
            # pass min_ explicitly, swap the day for the recent window.
            if min_ is None and captura_txt.isdigit():
                params = [("capture", captura_txt)]
            elif min_ is None and dia_txt:
                params = [("dia", dia_txt)]
                if hora_ev is not None:
                    params.append(("hora", hora_ev))
            else:
                params = [("min", min_ if min_ is not None else minutos)]
            if agent:
                params.append(("agent", agent))
            for tipo in (types or []):
                params.append(("type", tipo))
            if sev_filtro:
                params.append(("sev", sev_filtro))
            if busca:
                params.append(("q", busca))
            return "/timeline?" + urlparse.urlencode(params)

        # [UX-036] Fixed bar: host, severity and search, keeping the slice.
        ocultos = ""
        if captura_txt.isdigit():
            ocultos += "<input type='hidden' name='capture' value='%s'>" % _esc(captura_txt)
        elif dia_txt:
            ocultos += "<input type='hidden' name='dia' value='%s'>" % _esc(dia_txt)
            if hora_ev is not None:
                ocultos += "<input type='hidden' name='hora' value='%d'>" % hora_ev
        else:
            ocultos += "<input type='hidden' name='min' value='%d'>" % minutos
        ocultos += "".join("<input type='hidden' name='type' value='%s'>" % _esc(tp)
                           for tp in tipos)
        opcoes_host = "<option value=''>%s</option>" % _esc(t("todos os hosts"))
        opcoes_host += "".join("<option value='%s'%s>%s</option>"
                               % (_esc(u), " selected" if u == agente else "", _esc(n))
                               for u, n in sorted(nomes.items(), key=lambda kv: kv[1].lower()))
        opcoes_sev = "<option value=''>%s</option>" % _esc(t("todas"))
        opcoes_sev += "".join("<option value='%s'%s>%s</option>"
                              % (s, " selected" if s == sev_filtro else "",
                                 _esc(t(NOME_DA_SEVERIDADE.get(s, s))))
                              for s in ("Critical", "High", "Medium", "Low", "Info"))
        barra_fixa = ("<form method='get' action='/timeline' class='barra-filtros-timeline'>%s"
                      "<label>%s <select class='si-campo' name='agent' "
                      "onchange='this.form.submit()'>%s</select></label>"
                      "<label>%s <select class='si-campo' name='sev' "
                      "onchange='this.form.submit()'>%s</select></label>"
                      "<label>%s <input class='si-campo' type='search' name='q' value='%s' "
                      "placeholder='%s'></label><button type='submit' class='btn'>%s</button>"
                      "</form>"
                      % (ocultos, _esc(t("Host")), opcoes_host, _esc(t("Severidade")),
                         opcoes_sev, _esc(t("Busca")), _esc(busca),
                         _esc(t("comando, caminho, usuario")), _esc(t("Filtrar"))))

        def _url_pagina(p):
            base = _url(agent=agente, types=tipos)
            return base + "&pag=%d" % p
        paginacao = ""
        if paginas > 1:
            paginacao = ("<div class='paginacao'>%s %s %d %s %d (%d %s) %s</div>"
                         % (("<a class='btn' href='%s'>&larr;</a>" % _url_pagina(pagina - 1))
                            if pagina > 1 else "",
                            _esc(t("Pagina")), pagina, _esc(t("de")), paginas, total_linhas,
                            _esc(t("linhas")),
                            ("<a class='btn' href='%s'>&rarr;</a>" % _url_pagina(pagina + 1))
                            if pagina < paginas else ""))

        atalhos = ""
        for m, rotulo in ((15, "15min"), (60, "1h"), (360, "6h"), (1440, "24h")):
            # A chosen day replaces the window: no button of the window is in use.
            ativo = ("background:#333;" if m == minutos and not dia_txt else "")
            atalhos += ("<a class='btn' href='%s' "
                        "style='margin-right:6px;padding:3px 10px;%s'>%s</a>"
                        % (_url(min_=m, agent=agente, types=tipos), ativo,
                           rotulo))

        # Type chips: click turns on, click again turns off. The count next to it
        # shows what each one brings back, so turning a filter off is not a
        # leap in the dark.
        chips = ""
        for tipo, (icone, cor, nome) in sorted(self.ICONE_EVENTO.items(),
                                               key=lambda kv: kv[1][2]):
            quantos = na_janela.get(tipo, 0)
            ligado = tipo in tipos
            if ligado:
                destino = _url(agent=agente,
                               types=[t for t in tipos if t != tipo])
            else:
                destino = _url(agent=agente, types=tipos + [tipo])
            chips += ("<a href='%s' title='%s: %s' style='display:inline-block;"
                      "margin:0 6px 6px 0;padding:3px 9px;border-radius:12px;"
                      "font-size:11px;text-decoration:none;border:1px solid %s;"
                      "color:%s;background:%s'>%s %s <span style='color:#a0a0a0'>"
                      "%d</span></a>"
                      % (destino, _esc(t(nome)),
                         t("clique para remover este filtro") if ligado
                         else t("clique para ver so este tipo"),
                         cor, "#000" if ligado else cor,
                         cor if ligado else "transparent",
                         icone, _rot(nome), quantos))

        limpar = ""
        if tipos or agente:
            ativos = []
            if agente:
                ativos.append(t("agente <b>%s</b>")
                              % _esc(nomes.get(agente, agente[:8])))
            if tipos:
                ativos.append(t("%d tipo(s) de evento") % len(tipos))
            # [F-258] "ver tudo" removed the host AND the slice at once, and whoever
            # was on the day of a host ended up in the general list of the last hour.
            # Each filter gets its own way out, and the slice (day or capture)
            # stays.
            saidas = ""
            if tipos:
                saidas += ("<a class='btn' href='%s' style='margin-left:10px;"
                           "padding:2px 10px'>todos os tipos</a>"
                           % _url(agent=agente))
            if agente:
                saidas += ("<a class='btn' href='%s' style='margin-left:10px;"
                           "padding:2px 10px'>todos os hosts</a>"
                           % _url(types=tipos))
            limpar = ("<div style='background:#2a2a1a;border-left:3px solid "
                      "#ffd166;padding:8px 14px;margin:10px 0;font-size:11px;"
                      "color:#ffd166'>%s</div>"
                      % (t("Filtrado por %s: exibindo %d de %d evento(s) %s. %s")
                         % (t(" e ").join(ativos), len(eventos), total_janela,
                            recorte, saidas)))

        cabecalho_tabela = (
            "<thead><tr>"
            "<th title='Instante corrigido pelo desvio de relogio do host, "
            "para ser comparavel entre maquinas'>Hora</th>"
            "<th title='Natureza do evento; o icone repete o do filtro acima'>"
            "Tipo</th>"
            "<th>Agente</th>"
            "<th>O que aconteceu</th>"
            "<th title='Tecnica MITRE ATT&amp;CK associada, quando ha. Passe o "
            "mouse para o nome e a tatica.'>ATT&amp;CK</th>"
            "<th title='Nivel de risco e, ao lado, o numero cru do anomaly "
            "score. O numero e um campo de bits: cada bit e um sinal observado, "
            "nao uma magnitude. Veja o ? acima.'>Risco</th>"
            "<th title='A seta em espiral abre este processo na arvore da "
            "captura de onde o evento saiu; o relogio indica que a hora ja foi "
            "corrigida pelo desvio do host'>Arvore / relogio</th>"
            "</tr></thead>")

        # The two bars in the same design as the report Processes tab, with the
        # help in the same corner and in the same form.
        barras = ("<div class='controles'>"
                  "<span class='rotulo'>Janela</span>%s"
                  "<span class='sep'>|</span>"
                  "<span class='rotulo'>Tipo de evento</span>%s"
                  "<span style='margin-left:auto'>%s</span></div>%s"
                  % (atalhos, chips, _ajuda_risco(), limpar))

        corpo = (abas_capturas_e_eventos("eventos", agente) + voltar_cal
                 + "<style>%s%s</style>" % (calendario.CSS, CSS_TIMELINE)
                 + barra_fixa + faixa_horas + barras + topo + paginacao
                 + "<p style='color:#a0a0a0;font-size:12px'>%s</p>"
                   "<table>%s<tbody>%s</tbody></table>"
                   % (t("%s; %d %s, em %d linha(s): o evento repetido aparece uma "
                        "vez, com a contagem. Ordem cronologica corrigida "
                        "pelo desvio de relogio de cada host. A correlacao acima "
                        "analisa exatamente esta janela. O simbolo &#8631; leva do "
                        "evento ao processo na arvore do relatorio.")
                      % ((t("%d eventos no total") % stats["total"])
                         if stats.get("total") is not None
                         else t("total de eventos nao pode ser lido (ver o log do "
                                "servidor)"), total_janela, recorte, total_linhas),
                      cabecalho_tabela, linhas)
                 + paginacao + JS_LINHA_CLICAVEL)

        # [F-258] When the slice has more events than the shown limit,
        # say so. Until 2026-10-10 the screen said "1500 no dia" on a day with more,
        # and the cut was silent.
        if total_janela >= limite:
            primeiro = _instante_em_texto(eventos_todos[0]["corrected_ts"]) if eventos_todos else ""
            corpo = ("<div class='aviso-corte' style='background:#2a1a1a;border-left:3px solid "
                     "#ff6b6b;padding:8px 14px;margin:10px 0;font-size:11px;"
                     "color:#ff9b9b'>%s</div>"
                     % (t("Exibindo so os %d eventos mais recentes "
                          "%s, a partir de %s; ha mais antes. Escolha uma hora e um trecho de 10 minutos "
                          "na faixa de horas, ou restrinja por tipo de evento.") % (limite, recorte, primeiro))) + corpo

        # The title says WHERE one is: host and slice. "Linha do tempo" alone
        # made the list of a host look like the general list.
        titulo = t("Linha do tempo")
        if agente:
            titulo += ": " + str(nomes.get(agente, agente[:8]))
        if dia_txt or captura_txt:
            titulo += ", " + recorte
        self._set_headers()
        self.wfile.write(self._pagina(_rot(titulo), corpo).encode("utf-8"))

    def _serve_capabilities(self, controller):
        """
        What each host can measure, and what it can exercise.

        It exists to undo an ambiguity that has already cost dearly: when an
        agent reports less than another, that can mean the detection
        failed OR that host never had a way to produce the scenario. The two
        situations are opposite and produce the same visible result, the absence.

        The screen answers before the question is asked, because the alternative is the
        analyst deducing, and deducing wrong here leads to treating a healthy host
        as compromised or the reverse.
        """
        corpo = corpo_das_capacidades(controller.db.get_fleet_status() or [],
                                      controller.db.get_capabilities() or {})
        self._set_headers()
        self.wfile.write(self._pagina(t("Capacidades dos hosts"), corpo).encode("utf-8"))

    def _serve_queue(self, controller):
        """
        State of the ingestion queue and the service order of the agents.

        The queue exists so the server is not brought down by all hosts
        reporting at the same time. In an investigation, however, one host matters
        more than the others: this screen lets it be put in front without stopping the
        collection of the rest.

        A SMALLER number is served first; the default is 50, leaving room both
        to advance and to delay an agent.
        """
        stats = controller.queue.stats()
        agentes = controller.db.get_fleet_status() or []
        # [2026-12-12] The common requests (capture now, cadence, priority) are
        # here too, but only for a profile that may make them; test scenario and
        # restart stay on the host screen, behind their confirmation.
        from src.core import autenticacao as aut_
        perfil = (getattr(self, "principal", None) or {}).get("perfil")
        pode_comandar = aut_.pode(perfil, aut_.COMANDAR)

        linhas = ""
        for a in agentes:
            uuid = a.get("uuid") or a.get("agent_uuid") or ""
            pendentes = (stats["by_agent"].get(uuid) or {}).get("pending", 0)
            prioridade = controller.queue.get_priority(uuid)

            botoes = ""
            if pode_comandar:
                botoes += ("<a href='/cmd/collect/%s' class='btn' title='%s' "
                           "style='padding:3px 8px'>%s</a>"
                           "<a href='/cadencia/%s' class='btn' title='%s' "
                           "style='margin-left:4px;padding:3px 8px'>%s</a>"
                           % (_esc(uuid), _esc(t("Pede uma captura agora; o agente executa no "
                                                 "proximo check-in")),
                              _esc(t("capturar agora")), _esc(uuid),
                              _esc(t("Ver e mudar a cadencia de captura deste agente")),
                              _esc(t("cadencia"))))
            for valor, rotulo, titulo in (
                    (10, "&#9650;", "Investigacao: atende este agente primeiro"),
                    (50, "&#9679;", "Padrao"),
                    (90, "&#9660;", "Baixa: atende depois dos demais")):
                if not pode_comandar:
                    break
                ativo = ("background:#333;" if prioridade == valor else "")
                botoes += ("<a href='/priority/%s/%s' title='%s' class='btn' "
                           "style='margin-left:4px;padding:3px 8px;%s'>%s</a>"
                           % (uuid, valor, titulo, ativo, rotulo))

            linhas += ("<tr class='item'>%s"
                       "<td style='color:%s;font-weight:bold'>%s</td>"
                       "<td>%s</td><td>%s</td></tr>"
                       % (_celulas_do_agente(a, uuid),
                          "#ffd166" if pendentes else "#666", pendentes,
                          prioridade, botoes))

        ajuda = _bolha_ajuda(
            "O que esta fila faz",
            "<div style='color:#bbb;font-size:11px;margin-top:8px;"
            "line-height:1.6'>"
            "Toda captura passa por aqui antes de virar evidencia guardada, "
            "venha da rede ou da coleta local. A fila existe para o servidor "
            "nao ser derrubado por todos os hosts reportando ao mesmo "
            "tempo.<br><br>"
            "Numa investigacao, porem, um host importa mais que os outros. A "
            "prioridade coloca esse host na frente sem parar a coleta dos "
            "demais: <b>numero MENOR e atendido primeiro</b>, e o padrao e 50, "
            "o que deixa espaco tanto para adiantar quanto para atrasar."
            "<br><br>Uma captura so e descartada da fila depois que o servidor "
            "CONFIRMA que ela esta guardada, e nao quando a recebe.</div>")

        # The three blocks answer right away whether the queue is up to date. "0 na
        # fila" spread over four lines does not answer that.
        def _bloco(rotulo, valor, cor, titulo):
            # [UX-030] Compact bar: number and label on the same line.
            return ("<div title='%s' style='background:var(--drk);"
                    "border-left:3px solid %s;padding:4px 12px;display:flex;"
                    "align-items:baseline;gap:8px'>"
                    "<span style='font-size:16px;color:%s'>%s</span>"
                    "<span style='color:#a0a0a0;font-size:10px;"
                    "text-transform:uppercase'>%s</span></div>"
                    % (_rot(titulo), cor, cor, valor, rotulo))

        esgotadas = stats["exhausted"] + stats.get("exhausted_stored", 0)
        painel = ("<div style='display:flex;gap:8px;flex-wrap:wrap;"
                  "margin:0 0 10px'>%s%s%s%s</div>"
                  % (_bloco("aguardando", stats["pending"],
                            "#ffd166" if stats["pending"] else "#666",
                            "Capturas recebidas e ainda nao gravadas"),
                     _bloco("processadas", stats["done"], "#6bcB77",
                            "Capturas ja gravadas como evidencia"),
                     _bloco("com falha", stats["failed"],
                            "#ffd166" if stats["failed"] else "#666",
                            "Capturas nao gravadas, ou gravadas com etapa pendente. O servidor "
                            "tenta de novo, com espera crescente, por cerca de um dia."),
                     _bloco("esgotadas", esgotadas,
                            "#ff4d4d" if esgotadas else "#666",
                            "Capturas que gastaram todas as tentativas. O conteudo "
                            "continua na fila: corrija a causa, que esta no log do "
                            "servidor, e reinicie o servico para tentar de novo.")))

        corpo = ("<div class='controles'>"
                 "<span class='rotulo'>Fila de ingestao</span>"
                 "<span style='color:#a0a0a0;font-size:11px'>Ordem em que o servidor grava "
                 "as capturas quando varios hosts enviam ao mesmo tempo: numero menor e "
                 "atendido primeiro (padrao 50). Os botoes so mudam algo quando ha "
                 "capturas aguardando.</span>"
                 "<span style='margin-left:auto'>%s</span></div>%s"
                 "<table class='si-ordenavel'><thead><tr>"
                 "<th>Host</th><th>IP</th><th>ID</th>"
                 "<th>Na fila</th><th>Prioridade</th><th class='si-sem-ordem'>Acoes</th></tr></thead>"
                 "<tbody>%s</tbody></table>"
                 % (ajuda, painel, linhas))

        self._set_headers()
        self.wfile.write(self._pagina("Fila de ingestao", corpo).encode("utf-8"))

    def _serve_command_log(self, controller):
        """
        Log of all requests made to the agents.

        An action requested remotely needs to leave an auditable trail: who requested,
        when it entered the queue, when the agent picked it up, when it finished and what
        the result was. Without it there is no way to answer "did that command get to
        run?", which was exactly the doubt that motivated this screen.
        """
        commands = controller.commands
        commands.expire_stuck()

        # Filter by agent, coming from the command queue badge on the Manager. It is the
        # recovery path: the operator clicks the number, sees what is stuck
        # on that host and acts right there, without having to touch the database from outside.
        # [AUD-155] Parameters read by parse_qs, not by splitting the URL.
        consulta = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        agente_filtro = (consulta.get("agent") or [""])[0].strip()
        # [UX-031] Quick filter by state (?estado=pendentes|concluidos|falhas),
        # applied in the database before the limit (AUD-153).
        filtro_estado = (consulta.get("estado") or [""])[0]
        estados_do_filtro = {"pendentes": ("PENDING", "SENT"), "concluidos": ("DONE",),
                             "falhas": ("FAILED", "CANCELLED")}
        registros = commands.list_for(agente_filtro or None, limit=201,
                                      status_in=estados_do_filtro.get(filtro_estado))
        aviso_log = ("<p class='aviso-limite' style='color:#ffd166;font-size:12px'>%s</p>"
                     % _esc(t("Exibindo os %d pedidos mais recentes. Escolha um estado, ou a fila de um host, "
                              "para ver os outros.") % 200)) if len(registros) > 200 else ""
        registros = registros[:200]
        base_filtro = "/log?" + (("agent=%s&amp;" % _esc(urlparse.quote(agente_filtro, safe="")))
                                 if agente_filtro else "")
        chips_html = (
            "<div style='color:#a0a0a0;font-size:12px;margin:0 0 8px'>Todos os pedidos "
            "enviados do servidor aos agentes (captura, cenario de teste, OpenSCAP, cadencia, "
            "reinicio), com quem pediu e o desfecho.</div>" + aviso_log + "<div style='margin:0 0 10px'>"
            + " ".join("<a class='btn' href='%sestado=%s' style='%s'>%s</a>"
                       % (base_filtro, v, "background:#333;" if filtro_estado == v else "",
                          r) for v, r in (("", "Todos"), ("pendentes", "Pendentes"),
                                          ("concluidos", "Concluidos"),
                                          ("falhas", "Falhas")))
            # [UX-032] Batch cancel of what is waiting, in the pending view.
            + ((" <a href='/cmdclear/todos' class='btn-warn' style='margin-left:14px;"
                "color:#ff8c42;text-decoration:none' title='Cancela os pedidos que ainda "
                "aguardam, em todos os agentes; nao afeta um pedido ja entregue'>"
                "&#128465; cancelar todos os que aguardam</a>")
               if filtro_estado == "pendentes" and not agente_filtro
               and any(r.get("status") == "PENDING" for r in registros) else "")
            + "</div>")

        # Readable identity of each agent, fetched once.
        frota = {}
        for a in (controller.db.get_fleet_status() or []):
            frota[a.get("uuid")] = a

        cores = {"PENDING": "#7fb3d5", "SENT": "#ffd166",
                 "DONE": "#6bcB77", "FAILED": "#ff4d4d",
                 "CANCELLED": "#9aa0a6"}

        # Header of the slice: says whose queue it is and offers to clear what
        # is waiting. It shows ALWAYS when there is a filter, even with zero pending (D-020),
        # so the operator is never in doubt whether the queue is empty or the screen
        # stopped reporting.
        recorte_html = ""
        if agente_filtro:
            aguardando = commands.pending_count(agente_filtro)
            nome = _identifica_agente(frota.get(agente_filtro), agente_filtro, compacto=True)
            botao = ""
            if aguardando:
                botao = ("<a href='/cmdclear/%s' class='btn-warn' "
                         "title='Cancela os %d pedido(s) que ainda aguardam. "
                         "Nao afeta um pedido ja entregue ao agente.' "
                         "style='margin-left:14px;color:#ff8c42;"
                         "text-decoration:none'>&#128465; limpar a fila</a>"
                         % (_esc(agente_filtro), aguardando))
            recorte_html = (
                "<div style='background:#1a1a1a;border:1px solid #333;"
                "border-radius:6px;padding:10px 14px;margin-bottom:12px;"
                "font-size:12px'>"
                "<b style='color:#4ec9b0'>Fila de comandos</b> de %s "
                "&nbsp;&middot;&nbsp; <b>%d</b> aguardando o agente perguntar%s"
                "<div style='color:#a0a0a0;font-size:11px;margin-top:5px'>"
                "Esta e a fila de COMANDOS (pedidos esperando o agente). Nao "
                "confundir com a fila de INGESTAO (capturas esperando gravacao "
                "no servidor), que fica na tela Fila."
                "<a href='/log' style='color:#4ec9b0;text-decoration:none;"
                "margin-left:10px'>ver todos os agentes</a></div></div>"
                % (nome, aguardando, botao))

        # What each action does, and the technique it exercises when applicable.
        # Without it "chaos" is a word with no meaning for whoever did not write
        # the tool, and the record of an action needs to say which action it was.
        ACOES = {
            "collect": ("&#128248;", "Captura sob demanda: o agente captura "
                        "agora, em vez de esperar o proximo ciclo.", ""),
            "chaos": ("&#9760;", "APENAS LAB: executa o cenario de teste, que "
                      "planta artefatos conhecidos para aferir a deteccao.",
                      "T1574.006"),
            "restart": ("&#128260;", "Reinicia o processo do agente no host "
                        "inspecionado.", ""),
            "plan": ("&#9201;", "Rajada do plano de coleta: varias capturas seguidas no "
                     "intervalo do plano.", ""),
            "cadence": ("&#8987;", "Muda de quanto em quanto tempo o agente captura.", ""),
            "scap": ("&#9989;", "Avaliacao do OpenSCAP no host, com o perfil pedido.", ""),
        }

        linhas = ""
        for r in registros:
            cor = cores.get(r["status"], "#888")
            # D-020: the loose dash became the actual state (AUD-036B).
            cinza = "<span style='color:#949494;font-size:11px'>%s</span>"
            if r.get("delivered_at") and r.get("finished_at"):
                duracao = int(r["finished_at"] - r["delivered_at"])
            elif r.get("delivered_at"):
                duracao = cinza % "sem desfecho ainda"
            else:
                duracao = cinza % "nao entregue"
            if r.get("delivered_at"):
                espera = int(r["delivered_at"] - r["created_at"])
            else:
                espera = cinza % "aguardando o agente"

            # [AUD-194] Seconds in data-sort: the column mixes number and text.
            espera = _celula_segundos(espera)
            duracao = _celula_segundos(duracao)
            icone, explicacao, tecnica = ACOES.get(
                r["command"], ("&#9881;", "Acao sem descricao nesta versao.", ""))
            acao = ("<span title='%s'>%s %s</span>%s"
                    % (_rot(explicacao), icone, _rot(r["command"]),
                       ("<div style='margin-top:3px'>%s</div>"
                        % _selo_attck(tecnica)) if tecnica else ""))

            # The RESULT stops being loose text and becomes a path: a command
            # that produced a capture leads to the report, and every command leads to the
            # history and to the timeline window in which it happened. Without
            # it, the record says something happened and forces the analyst to
            # look for the effect on another screen, by hand.
            # [F-514] Translated before the cut, like in the queue.
            resultado = texto_cortado(_resultado_do_comando(r), 120) or (
                "<span style='color:#949494'>sem resultado</span>")
            atalhos = ""
            if r.get("agent_uuid"):
                quando = r.get("finished_at") or r.get("created_at") or 0
                # Window centered on the command, with slack on both sides: the
                # effect of a capture arrives after the command ends.
                minutos = max(15, int((time.time() - quando) / 60) + 5)
                atalhos = ("<div style='margin-top:4px;display:flex;flex-wrap:wrap'>"
                           "<a href='/agent/%s' title='Relatorio mais recente deste "
                           "agente' style='color:#4ec9b0;text-decoration:none;"
                           "font-size:11px;margin-right:8px'>&#128269; relatorio</a>"
                           "<a href='/history/%s' title='Capturas deste agente, "
                           "para achar a que este comando produziu' "
                           "style='color:#4ec9b0;text-decoration:none;"
                           "font-size:11px;margin-right:8px'>&#128337; "
                           "capturas</a>"
                           "<a href='/timeline?min=%d&agent=%s' title='Eventos "
                           "deste agente na janela que cobre este comando' "
                           "style='color:#4ec9b0;text-decoration:none;"
                           "font-size:11px'>&#8631; eventos</a></div>"
                           % (r["agent_uuid"], r["agent_uuid"], minutos,
                              r["agent_uuid"]))

            # Cancel only shows on what IS STILL WAITING. A delivered request is
            # with the agent and the server has no way to undo it; offering the button
            # there would promise on the screen something that does not happen on the host.
            if r["status"] == "PENDING":
                atalhos = ("<div style='margin-top:4px'>"
                           "<a href='/cmdcancel/%d?agent=%s' "
                           "title='Cancela este pedido antes de ele sair para o "
                           "agente. O registro permanece, marcado como "
                           "cancelado.' style='color:#ff8c42;"
                           "text-decoration:none;font-size:11px'>"
                           "&#10006; cancelar</a></div>"
                           % (r["id"], _esc(r.get("agent_uuid") or ""))) + atalhos

            linhas += ("<tr class='item'>"
                       "<td style='color:#a0a0a0;width:40px'>%s</td>"
                       "<td style='color:#4ec9b0;width:110px'>%s</td>"
                       "%s"
                       "<td style='color:%s; font-weight:bold;width:80px'>%s</td>"
                       "%s"
                       "%s%s"
                       "<td style='color:#949494;width:90px'>%s</td>"
                       "<td style='color:#aaa; font-size:11px'>%s%s</td></tr>"
                       % (r["id"], acao,
                          _celulas_do_agente(frota.get(r["agent_uuid"]), r["agent_uuid"]),
                          cor, r["status"], _celulas_da_data(r["created_at"]),
                          espera, duracao,
                          _esc_ou(r.get("requested_by"), "nao registrado"),
                          resultado, atalhos))

        if not linhas:
            linhas = ("<tr><td colspan='12' style='color:#949494; padding:30px; "
                      "text-align:center'>Nenhum pedido registrado.</td></tr>")

        ajuda = _bolha_ajuda(
            "Como ler este registro",
            "<div style='color:#bbb;font-size:11px;margin-top:8px;"
            "line-height:1.6'>"
            "<b style='color:#7fb3d5'>PENDING</b> o pedido esta na fila; o "
            "servidor NUNCA inicia conexao com o host inspecionado, quem busca "
            "e o agente.<br>"
            "<b style='color:#ffd166'>SENT</b> foi entregue ao agente. Entregue "
            "nao e aceito: o desfecho so se conhece quando ele reporta.<br>"
            "<b style='color:#6bcB77'>DONE</b> o agente reportou conclusao.<br>"
            "<b style='color:#ff4d4d'>FAILED</b> falhou, ou passou de %ds sem "
            "desfecho e foi encerrado como sem retorno.<br><br>"
            "<b>Espera</b> = tempo ate o agente recolher o pedido, limitado "
            "pelo ciclo dele. <b>Duracao</b> = tempo de execucao no agente."
            "<br><br>Os atalhos de cada linha levam ao efeito do comando: o "
            "relatorio, a lista de capturas e a janela da linha do tempo que cobre "
            "aquele momento.</div>" % STUCK_LIMIT)

        corpo = (recorte_html + chips_html
                 + "<div class='controles'>"
                 "<span class='rotulo'>Registro de comandos</span>"
                 "<span style='color:#a0a0a0;font-size:11px'>%d pedido(s), do mais "
                 "recente para o mais antigo. Recarrega sozinho a cada 15s."
                 "</span><span style='margin-left:auto'>%s</span></div>"
                 "<table class='si-ordenavel'><thead><tr><th>#</th><th>Acao</th>"
                 "<th>Host</th><th>IP</th><th>ID</th>"
                 "<th>Estado</th><th>Pedido (Local)</th><th>Pedido (UTC)</th><th>Espera</th>"
                 "<th>Duracao</th><th>Solicitante</th>"
                 "<th>Resultado</th></tr></thead><tbody>"
                 % (len(registros), ajuda)
                 + linhas + "</tbody></table>")
        # This was the last screen with its own stylesheet, and so the only one
        # without a header, without a version and without the navigation bar.
        html = self._pagina("Registro de comandos", corpo, refresh=15)
        self._set_headers()
        self.wfile.write(html.encode("utf-8"))

    def _serve_dashboard(self, db, db_commands=None):
        """Renders the Server Manager Dashboard HTML."""
        # Sends the status line and the headers before the body. Without this the response
        # goes out without an HTTP header (the client sees a malformed connection / HTTP 000).
        self._set_headers()
        # Uses the 'agents' table (plaintext columns) through get_agents, instead of
        # extracting fields with json_extract from the blob, which is now encrypted.
        # RISK state of the hosts, not only the list of agents: with
        # critical findings happening, the manager needs to show that on the
        # first screen, else the analyst only finds out entering host by host.
        agents = db.get_fleet_status()

        def _risk(item):
            # [REV-022] Counts only: one host with text here used to blank the panel.
            f = sanear_resumo_achados(item.get('findings'))
            return (f.get('Critical', 0) * 1000 + f.get('High', 0) * 100
                    + f.get('Medium', 0) * 10 + f.get('Low', 0))

        # Most compromised first: the order answers "where do I start?".
        agents = sorted(agents, key=_risk, reverse=True)

        # Tags and filter by environment, criticality and owner (?ambiente=...).
        from src.core.etiquetas import CAMPOS as _CAMPOS_ET, casa, filtro_do_pedido
        trocas_de_chave = self._trocas_de_chave()
        try:
            etiquetas_todos = db.get_agent_labels() or {}
        except Exception:
            etiquetas_todos = {}
        filtro_et = filtro_do_pedido(urlparse.parse_qs(urlparse.urlparse(self.path).query))
        if filtro_et:
            agents = [a for a in agents if casa(etiquetas_todos.get(a.get('uuid')), filtro_et)]
        valores_et = dict((c, sorted(set(str(e.get(c)) for e in etiquetas_todos.values()
                                         if e.get(c)), key=str.lower)) for c in _CAMPOS_ET)

        rows = ""
        faixas_topo = []
        faixas_pedidos = []
        # [UX-032] Capabilities of all, read once: they say whether the agent runs
        # in a container, for the badge on the row.
        # A read failure only removes the badge; the screen goes on.
        try:
            capacidades_todos = db.get_capabilities() or {}
        except Exception:
            capacidades_todos = {}
        # [F-712] The requests of every host, read once.
        aguardando_de = db_commands.pendentes_por_agente() if db_commands else {}
        ultimo_de = db_commands.ultimos() if db_commands else {}
        cenarios = cenarios_de_todos(db, db_commands)
        for a in agents:
            uuid = a.get('uuid', '')
            host = a.get('hostname') or "Unknown Host"
            ip = a.get('ip_address') or "Unknown IP"
            seen = a.get('last_seen', '')
            # [UX-037] Sort keys of the row (the shown text does not sort).
            chave_seen = 0.0
            chave_next = 1e12

            # last_seen comes from SQLite CURRENT_TIMESTAMP, which is UTC. The rest
            # of the report uses the host local time, and mixing time zones in a
            # forensic tool can invert the order of events on a
            # timeline. The time is compared in UTC and shown with the time zone
            # explicit, so no ambiguity is left.
            try:
                # [F-413] The written text (UTC) becomes epoch directly, without reading the
                # clock. Before, the time zone came from now() - utcnow(), two reads
                # in sequence: the microsecond difference between them took
                # the result to the previous second depending on the instant, and the
                # UTC stamp shown was one second before the written one.
                local_epoch = epoch_do_last_seen(seen)
                idade = time.time() - local_epoch
                chave_seen = local_epoch
                is_online = idade < 90
                # The column shows the short LOCAL time, which is what the analyst
                # compares with their own clock. The full UTC stamp, which
                # cannot be missing in a report, goes in small print next to the host.
                # Full date and time, local and UTC, in the SAME format as the
                # other screens (timeline, commands, report). Before, this
                # column showed only the short local time ("22:01:23"), which does not say
                # the day; the readable age ("35s ago") stays next to it.
                seen = ("%s<div style='color:#a0a0a0;font-size:10px'>(%s)</div>"
                        % (_fmt_datahora(local_epoch), _human_age(idade)))
                seen_full = ""

                # Next expected contact, from the cycle the agent itself
                # reported. It replaces the fixed 90s timeout, which marked
                # a healthy long-cycle agent as offline and took long to
                # notice the absence of a short-cycle one.
                ciclo = int(a.get('cycle_seconds') or 0)
                if ciclo:
                    restante = ciclo - idade
                    chave_next = restante
                    # Delaying one whole cycle is still tolerated; two already indicates
                    # the agent stopped talking.
                    is_online = idade < (ciclo * 2)
                    if restante > 0:
                        proximo = t("em %s") % _idade_curta(restante)
                        cor = "#6bcB77"
                    else:
                        proximo = t("atrasado %s") % _idade_curta(-restante)
                        cor = "#ffd166" if idade < ciclo * 2 else "#ff4d4d"
                    # [AUD-225] Cadence texts through the catalogue (they were
                    # Portuguese on the English screen).
                    proximo_html = ("<div style='color:%s; font-size:11px'>%s</div>"
                                    "<div style='color:#a0a0a0; font-size:10px'>%s</div>"
                                    % (cor, _rot(proximo), _esc(t("ciclo %ss") % ciclo)))
                else:
                    proximo_html = "<span style='color:#949494'>-</span>"
                # [F-225] The cadence leads to the window where it is changed.
                ocioso = a.get('idle_mode')
                proximo_html += (
                    "<a class='link-cadencia' href='/cadencia/%s' title='%s' "
                    "style='color:#4ec9b0;font-size:10px;text-decoration:none'>"
                    "&#9881; %s</a>"
                    % (_esc(a.get('uuid')),
                       _esc(t("Ver e mudar a cadencia de captura deste agente")),
                       _rot(texto_da_cadencia(
                        a.get('capture_every'),
                        None if ocioso is None else bool(ocioso)))))
                # [C-107 to C-115, F-452] Idle agent panel, with the badge
                # of the worst recent alarm, the suggestions and the heartbeat age.
                from src.exporters.tela_ocioso import selo_do_ocioso
                proximo_html += selo_do_ocioso(a)
            except Exception:
                is_online = str(a.get('status', '')).upper() == 'ONLINE'
                seen_full = ""
                proximo_html = "<span style='color:#949494'>-</span>"

            # How many requests wait for this agent to ask. It makes clear the
            # action was queued and not yet run: the server does not reach
            # the agent, the agent is the one that fetches.
            # State of the last requested command. Without it the analyst clicks and does not
            # know whether the agent already picked it up, is running it or finished: the
            # action becomes a button that apparently does nothing.
            # ALWAYS renders, including with zero (D-020). Before, the badge only
            # existed when there was a request: at zero it vanished from the row, and a
            # control that disappears leaves the operator not knowing whether the queue is
            # empty or the screen stopped reporting. Zero is information.
            #
            # It is the COMMAND QUEUE (requests waiting for the agent to ask), which
            # is not the same thing as the ingestion queue of the /queue screen (captures
            # waiting to be written on the server). The two have been read as if they
            # were one and the numbers "diverged"; the label says which is which.
            aguardando = aguardando_de.get(uuid, 0)
            cmd_badge = (
                "<a class='cmd-badge%s' href='/log?agent=%s' "
                "title='Fila de comandos: %d pedido(s) aguardando este agente "
                "perguntar. Clique para ver, cancelar ou limpar. Nao confundir "
                "com a fila de ingestao (capturas), na tela Fila.'>%d</a>"
                % ("" if aguardando else " cmd-badge-zero",
                   _esc(uuid), aguardando, aguardando))

            # State of the last command as a STEPPER (current step highlighted),
            # separate from the automatic cadence of the Next column. See _selo_comando.
            ultimo_pedido = ultimo_de.get(uuid)
            cmd_state = _selo_comando(ultimo_pedido) if ultimo_pedido else ""
            faixa_pedido = faixa_do_pedido(ultimo_pedido, a.get('hostname') or uuid)
            if faixa_pedido:
                faixas_pedidos.append(faixa_pedido)
            # Scenario run: band on the row and, if in progress, at the top of the
            # panel (F-357). It leaves the row only when there was never a scenario.
            faixa, est_cen = faixa_do_ultimo_cenario(
                db, db_commands, uuid, compacta=True, lidos=cenarios)
            cmd_state += faixa
            if est_cen and est_cen["estado"] in (ATIVO, MONTANDO, AGUARDANDO):
                faixas_topo.append(faixa_do_ultimo_cenario(
                    db, db_commands, uuid, host=a.get('hostname') or uuid, lidos=cenarios)[0])

            fqdn = a.get('fqdn') or ""
            # FQDN in its OWN column (request): ALWAYS shows the value
            # when it exists, even if equal to the short name (in that case the host
            # simply has no configured domain, and seeing that is information).
            # It only becomes a dash when there really is no FQDN, and the dash tells
            # "host without a domain" from "not collected".
            # [F-227] ALL names, the main one highlighted. The others (alias from
            # /etc/hosts, reverse DNS, short name) go below, smaller: it is through
            # them that the same host shows with different identities in
            # different systems, and hiding them hides half of what ties the
            # machine to the report.
            outros_nomes = [n for n in (a.get('hostnames') or [])
                            if n and n != fqdn]
            if fqdn:
                fqdn_col = ("<span style='color:#ccc;font-family:monospace;"
                            "font-size:12px' title='Nome principal'>%s</span>"
                            % _esc(fqdn))
            else:
                fqdn_col = ("<span title='host sem FQDN resolvivel (sem dominio "
                            "configurado)' style='color:#949494'>sem FQDN</span>")
            if outros_nomes:
                fqdn_col += ("<div style='color:#a0a0a0;font-family:monospace;"
                             "font-size:10px' title='Outros nomes pelos quais "
                             "este host e conhecido (aliases e DNS reverso)'>"
                             "%s</div>"
                             % "<br>".join(_esc(n) for n in outros_nomes[:4]))
                if len(outros_nomes) > 4:
                    fqdn_col += ("<div style='color:#949494;font-size:10px'>+%d "
                                 "outro(s)</div>" % (len(outros_nomes) - 4))

            # [F-443] Agent distribution, as a text badge (no logo).
            # [UX-034] In the Hostname / UUID column, right above the UUID.
            selo_distro = selo_da_distribuicao(a.get('os_info'))

            # [F-227] Same treatment for the addresses: the one of the outbound route
            # highlighted (it is what the server sees), the others below.
            todos_ips = [x for x in (a.get('ip_addresses') or []) if x]
            outros_ips = [x for x in todos_ips if x != ip]
            ip_col = ("<span title='Endereco usado na rota ate o servidor'>%s"
                      "</span>" % _esc(ip))
            if outros_ips:
                ip_col += ("<div style='color:#a0a0a0;font-family:monospace;"
                           "font-size:10px' title='Outros enderecos deste host'>"
                           "%s</div>"
                           % "<br>".join(_esc(x) for x in outros_ips[:4]))
                if len(outros_ips) > 4:
                    ip_col += ("<div style='color:#949494;font-size:10px'>+%d "
                               "outro(s)</div>" % (len(outros_ips) - 4))
            fqdn_html = ""
            seen_html = ""

            # UPTIME: of the HOST (since boot) and of the AGENT (since it came up). The
            # two separate on purpose: an agent restarted on an old host,
            # or a freshly booted host with the usual agent, are different readings
            # in triage, and only both numbers together tell them apart.
            hu = a.get('host_uptime')
            au = a.get('agent_uptime')
            uptime_col = (
                "<div title='Ha quanto tempo o HOST esta ligado (desde o boot)'>"
                "&#128421; %s</div>"
                "<div title='Ha quanto tempo o AGENTE esta capturando (desde que "
                "subiu)' style='color:#949494;font-size:11px'>&#129302; %s</div>"
                % (_dur_humana(hu) if hu is not None else "?",
                   _dur_humana(au) if au is not None else "?"))

            # Count per severity, coming in plaintext with the capture.
            findings = a.get('findings') or {}
            sev_colors = dict(SEVERIDADES_DO_PAINEL)
            # Built in celula_de_severidade (testable without the database).
            sev_cells = celula_de_severidade(findings)

            # The row border follows the worst severity found.
            worst = next((c for lv, c in sev_colors.items() if findings.get(lv)), None)
            risk_border = f"border-left: 4px solid {worst};" if worst else ""

            # STATUS AS AN ICON (request): a green/red dot reads
            # faster than the word, and the label stays in the title for whoever
            # needs certainty. The row border color already carries the severity;
            # the dot carries the presence.
            # [F-226] The dot alone did not say WHOSE state it was, nor since
            # when. A host can be up with the agent silent, and that is
            # precisely the situation of interest. Now the label names the
            # subject (the agent) and the last conversation shows in the cell itself,
            # without depending on hovering the mouse.
            # _dur_humana returns only the duration ("25s"); _human_age adds
            # " ago" in English, and "falou ha 25s ago" mixes the two languages and
            # says the same thing twice.
            try:
                desde = _dur_humana(idade)
            except Exception:
                desde = "?"
            if is_online:
                status_cell = ("<div><span title='O AGENTE falou com o servidor "
                               "dentro do intervalo esperado' style='color:#51cf66;"
                               "font-size:18px'>&#9679;</span>"
                               "<span style='color:#51cf66;font-size:10px;"
                               "margin-left:5px'>agente ativo</span></div>"
                               "<div style='color:#a0a0a0;font-size:10px' "
                               "title='Ultima vez que este AGENTE falou com o "
                               "servidor'>%s</div>" % _esc(t("falou ha %s") % desde))
            else:
                status_cell = ("<div><span title='O AGENTE passou de dois ciclos "
                               "sem falar com o servidor. O host pode estar de pe: "
                               "isto e o estado do AGENTE' style='color:#ff6b6b;"
                               "font-size:18px'>&#9679;</span>"
                               "<span style='color:#ff6b6b;font-size:10px;"
                               "margin-left:5px'>agente mudo</span></div>"
                               "<div style='color:#a0a0a0;font-size:10px' "
                               "title='Ultima vez que este AGENTE falou com o "
                               "servidor'>desde ha %s</div>" % desde)
            border_style = risk_border or ("border-left: 4px solid #51cf66;" if is_online else "border-left: 4px solid #ff6b6b;")

            # [SEC-002] hostname and uuid come from the agent (the uuid, from the body of the
            # ingestion request) and went raw into the HTML and the href: whoever had
            # the token planted a script in the analyst panel. Escaped here,
            # after the last use as a query key.
            host = _esc(host)
            uuid = _esc(uuid)
            # [UX-032] Container badge and option to hide the inactive agent.
            # Hiding is a preference of whoever looks (localStorage, like the order) and
            # only applies while the agent is silent: coming back, it reappears.
            selo_conteiner = ""
            if ((capacidades_todos.get(uuid) or {}).get("execucao") or {}).get("conteiner"):
                selo_conteiner = (" <span class='selo-conteiner' title='Agente rodando em "
                                  "conteiner (podman ou docker) neste host'>conteiner</span>")
            et = etiquetas_todos.get(uuid) or {}
            selo_conteiner += "".join(
                " <a class='selo-etiqueta' href='/?%s=%s' title='%s: %s (filtrar)'>%s</a>"
                % (c, _esc(urlparse.quote(et[c])), c, _esc(_rotulo_etiqueta(c, et[c])),
                   _esc(_rotulo_etiqueta(c, et[c])))
                for c in _CAMPOS_ET if et.get(c))
            # [UX-037] Readable button; without a tag, it invites registering.
            selo_conteiner += (" <a href='/etiquetas/%s' class='selo-etiqueta-editar' "
                               "title='Editar as etiquetas deste agente'>%s</a>"
                               % (_esc(uuid),
                                  _esc(t("+ etiqueta")) if not any(et.get(c) for c in _CAMPOS_ET)
                                  else "&#9998; " + _esc(t("etiquetas"))))
            sev_n = [int(findings.get(s_) or 0) for s_ in ("Critical", "High", "Medium", "Low")]
            sev_max = next((4 - i for i, n_ in enumerate(sev_n) if n_), 0)
            nomes_busca = [a.get('hostname') or "", a.get('fqdn') or ""] + list(
                a.get('ip_addresses') or []) + [ip] + list(a.get('fqdns') or [])
            ord_attrs = (" data-k-host='%s' data-k-ip='%s' data-k-fqdn='%s' data-k-sev='%d'"
                         " data-k-sevmax='%d' data-k-seen='%.0f' data-k-next='%.0f'"
                         " data-k-uptime='%.0f' data-k-status='%d' data-busca='%s'"
                         % (_esc(str(a.get('hostname') or "").lower()), _esc(str(ip)),
                            _esc(str(a.get('fqdn') or "").lower()),
                            sev_n[0] * 10 ** 9 + sev_n[1] * 10 ** 6 + sev_n[2] * 10 ** 3 + sev_n[3],
                            sev_max, chave_seen, chave_next,
                            float(a.get('host_uptime') or -1), 1 if is_online else 0,
                            _esc(" ".join(str(x) for x in nomes_busca if x).lower())))
            if a.get("uuid") in trocas_de_chave:
                selo_conteiner += (" <a class='selo-troca' href='/custodia/%s#%s' style='color:#ff8c42;"
                                   "font-size:11px'>&#9888; %s</a>"
                                   % (_esc(urlparse.quote(str(uuid), safe="")), troca_de_chave.ANCORA,
                                      _esc(t("troca de chave esperando aprovacao"))))
            inativo_attr = "" if is_online else " data-inativo='1'"
            ocultar_html = ("" if is_online else
                            "<a href='#' class='ocultar' role='button' title='Ocultar este "
                            "host inativo da lista'>&#8856;</a>")
            # [UX-031] Silent agent: the request stays in the queue until it comes back; the
            # confirmation says so before queueing.
            mudo_attr = ""
            if not is_online:
                mudo_attr = (" data-mudo='%s'" % _rot(
                    "Este agente esta mudo (ultimo contato: %s). O pedido fica na fila e so "
                    "roda quando ele voltar a falar com o servidor. Enfileirar mesmo assim?"
                    % _so_texto(str(a.get('last_seen') or "nao registrado"))))
            rows += celulas_recortaveis(f"""
            <tr class='linha-agente' data-uuid='{uuid}' data-nome='{host}'{inativo_attr}{ord_attrs} style='background:#252526; border-bottom:1px solid #333; {border_style}'>
                <td>
                    <span class='ordem-ctl'><a href='#' class='fixar' role='button' title='Fixar esta linha no topo'>&#128204;</a><a href='#' class='mover' data-dir='up' role='button' title='Subir esta linha'>&#9650;</a><a href='#' class='mover' data-dir='down' role='button' title='Descer esta linha'>&#9660;</a>{ocultar_html}</span>
                    <a href='/agent/{uuid}' style='color:#4ec9b0; font-size:1.1em; font-weight:bold; text-decoration:none;'>{host}</a>{selo_conteiner}
                    {selo_distro}<small style='color:#949494; font-family:monospace'>{uuid}</small>
                    {fqdn_html}{seen_html}
                </td>
                <td style='color:#ccc;font-size:12px'>{ip_col}</td>
                <td>{fqdn_col}</td>
                {sev_cells}
                <td class='col-agente' style='color:#aaa;font-size:12px'>{seen}</td>
                <td class='col-agente'>{proximo_html}</td>
                <td class='col-agente' style='color:#aaa;font-size:12px'>{uptime_col}</td>
                <td class='col-agente'>{status_cell}</td>
                <td class='col-acao' style='white-space:normal;overflow-wrap:break-word'>
                    <span style='white-space:nowrap'>
                    <a href='/agent/{uuid}' class='btn-ico' title='Abrir o relatorio deste agente'>&#128269;</a>
                    <a href='/history/{uuid}' class='btn-ico' title='Capturas anteriores deste agente e comparacao entre duas: mostra o que mudou de uma para a outra'>&#128337;</a>
                    <a href='/cmd/collect/{uuid}'{mudo_attr} class='btn-ico' title='Solicitar captura agora. Entra na fila e o agente executa no proximo check-in (ate ~1 ciclo); a captura leva o tempo configurado (capture_duration)'>&#128248;</a>
                    <a href='/cmd/chaos/{uuid}'{mudo_attr} class='btn-ico btn-lab' title='APENAS LAB: gera cenario de teste, ESPERA ficar pronto e captura em seguida. Entra na fila; o agente executa no proximo check-in'>&#9760;</a>
                    <a href='/cmd/scap/{uuid}'{mudo_attr} class='btn-ico' title='Avaliar a conformidade com o OpenSCAP (perfil padrao do servidor). Entra na fila; o agente executa no proximo check-in. Exige oscap e o conteudo SCAP no host; o resultado sai na tela Conformidade'>&#9989;</a>
                    <a href='/conformidade/{uuid}' class='btn-ico' title='Conformidade (OpenSCAP): rodadas, deriva entre elas e pedido por perfil'>&#128203;</a>
                    <a href='/cmd/restart/{uuid}'{mudo_attr} class='btn-ico btn-warn' title='Reiniciar o agente (entra na fila)'>&#128260;</a>
                    {cmd_badge}
                    </span>
                    {cmd_state}
                </td>
            </tr>""")

        cabecalho = menu_unico("/", len(trocas_de_chave), self._administrador()) + _cabecalho_identidade(
            # Whole formatting before concatenating: with the "+" in the middle, the "%"
            # applied only to the last literal and the Manager broke (2026-11-24).
            ("<div style='margin-top:6px'><span id='contagem-agentes'>%d "
             "%s</span> <span id='estado-atualizacao' "
             "style='font-size:10px;color:#949494;margin-left:8px' title='A "
             "tabela se atualiza sozinha a cada 30 s, sem recarregar a "
             "pagina'>atualiza a cada 30 s</span></div>"
             % (len(agents), t("agente(s)")))
            + _filtros_da_lista()
            + _filtro_de_etiquetas(filtro_et, valores_et, bool(etiquetas_todos)),
            nome_tela="Manager")

        # Live stopwatch: updates the "ha Ns" of the steps in progress every second,
        # between the 30s page refreshes. A plain string (braces) so as
        # not to collide with the brace escaping of the html f-string.
        js_ticker = (
            "<script>"
            "function siDur(s){if(s<0)return '?';"
            "var d=Math.floor(s/86400);s-=d*86400;"
            "var h=Math.floor(s/3600);s-=h*3600;"
            "var m=Math.floor(s/60);var x=s-m*60;"
            "if(d)return d+'d '+h+'h';if(h)return h+'h '+m+'m';"
            "if(m)return m+'m';return x+'s';}"
            "function siTick(){var now=Date.now()/1000;"
            "var els=document.getElementsByClassName('cmd-live');"
            "for(var i=0;i<els.length;i++){"
            "var t=parseFloat(els[i].getAttribute('data-since'));"
            "if(!isNaN(t))els[i].textContent=siDur(Math.floor(now-t));}}"
            "setInterval(siTick,1000);siTick();"
            "</script>")

        faixas_pedidos_html = bloco_de_pedidos(faixas_pedidos)
        html = f"""
        <html lang="{lang_html()}"><head><meta charset="UTF-8">{marca.LINK_ICONE_PAINEL}
        <title>Sys-Inspector v{__version__} | Manager</title>
        <style>
            {_CSS_IDENTIDADE}
            .ordem-ctl {{ float:right; font-size:11px; }}
            /* [UX-037] Cabecalho da Manager mais baixo: so margens e espacamentos. */
            .hdr {{ padding:4px 30px; }}
            .hdr .subtitle {{ margin-top:1px; }}
            .hdr .meta > div:first-child {{ margin-top:0 !important; }}
            .filtros-lista, .filtro-etiquetas {{ margin-top:2px !important; }}
            .aviso-etiquetas {{ margin-top:1px !important; }}
            #faixas-topo {{ margin:2px 0 !important; }}
            table.tab-manager {{ margin-top:-6px; }}
            table.tab-manager thead th {{ padding-top:2px; padding-bottom:3px; }}
            table.tab-manager .grp-linha th {{ padding:0 15px 1px 15px; }}
            .selo-etiqueta {{ font-size:10px; color:#c8a2ff; border:1px solid #6b4fa0;
                              border-radius:3px; padding:0 4px; text-decoration:none; }}
            .selo-etiqueta-editar {{ font-size:10px; text-decoration:none; color:#c8d6e5;
                                     background:#1e1e1e; border:1px solid #444; border-radius:9px;
                                     padding:0 6px; white-space:nowrap; }}
            .selo-etiqueta-editar:hover {{ color:#4ec9b0; border-color:#4ec9b0; }}
            table.tab-manager th[data-ordem] {{ cursor:pointer; }}
            table.tab-manager th.ord-asc::after {{ content:" \\25B2"; color:#4ec9b0; font-size:9px; }}
            table.tab-manager th.ord-desc::after {{ content:" \\25BC"; color:#4ec9b0; font-size:9px; }}
            .ordem-ctl a {{ text-decoration:none; color:#949494; margin-left:3px; }}
            .ordem-ctl a:hover {{ color:#4ec9b0; }}
            .ordem-ctl a.fixado {{ color:#ffd166; }}
            /* [F-230] A tabela ocupava 90% e ainda tinha 30px de margem: sobravam
               faixas largas dos dois lados numa tela cuja informacao e horizontal.
               [F-223] table-layout:fixed e o que permite a largura de coluna ser
               respeitada; sem isso o navegador recalcula tudo e o arraste nao gruda. */
            /* [F-223] Largura de cada coluna numa fonte so, como no relatorio.
               Com `table-layout:fixed` quem manda e o colgroup (ou a PRIMEIRA
               linha). A linha de agrupamento que este cabecalho ganhou usa
               colspan, entao sem colgroup o navegador derivava tudo dela e as
               larguras individuais eram ignoradas: era por isso que o arraste
               nao pegava e a coluna Action ficava espremida. */
            :root {{
                --m-w-host: 230px;
                --m-w-ip: 150px;
                --m-w-fqdn: 190px;
                --m-w-sev: 150px;
                --m-w-seen: 190px;
                --m-w-next: 130px;
                --m-w-up: 120px;
                --m-w-stat: 150px;
                --m-w-act: 420px;
            }}
            /* [AUD-226] At 1280x800 the fixed widths summed 1730px and the page
               scrolled sideways. Up to 1400px the columns sum 1235px, which fits
               the viewport minus the scrollbar and the body margin. */
            @media (max-width: 1400px) {{
                :root {{
                    /* [AUD-235] Measured at 1280x800: the 7 action buttons and the
                       command queue counter take 261px; 230px pushed the counter to
                       a second line that the compact mode clips. */
                    --m-w-host: 180px; --m-w-ip: 110px; --m-w-fqdn: 120px;
                    --m-w-sev: 120px; --m-w-seen: 120px; --m-w-next: 100px;
                    --m-w-up: 95px; --m-w-stat: 120px; --m-w-act: 270px;
                }}
            }}
            table {{ width: 100%; margin: 12px 0 30px 0; border-collapse: separate;
                     border-spacing: 0 8px; table-layout: fixed; }}
            th {{ text-align: left; color: #a0a0a0; text-transform: uppercase; font-size: 10px; padding: 4px 10px 6px 10px; letter-spacing: 1px; position: relative; }}
            /* [UX-034] Cabecalho preso logo abaixo da barra superior ao rolar,
               com fundo opaco para as linhas nao aparecerem por tras. */
            table.tab-manager thead {{ position: sticky; top: var(--si-menu-altura, 34px); z-index: 5; }}
            table.tab-manager thead th {{ background: #121212; }}
            .sev-rotulos {{ margin-top: 3px; }}
            .sev-rotulo {{ background: transparent; color: #8a8a8a; font-size: 9px !important;
                           font-weight: normal !important; padding: 0 !important;
                           letter-spacing: 0; text-transform: none; }}
            /* Sem `overflow:hidden`: era ele que cortava o texto de estado
               da coluna Action pela metade. Com largura declarada, o
               conteudo quebra em linha em vez de sumir. */
            td {{ padding: 6px 10px; vertical-align: top; word-break: break-word; }}
            /* [F-222] Sem animacao de tamanho nem de posicao. `transform:scale`
               movia a linha inteira sob o cursor, deslocando o alvo do clique no
               instante em que se vai clicar. A mudanca de cor basta para dizer
               qual linha esta sob o mouse, e nao mexe em nada de lugar. */
            tr {{ transition: background 0.15s; }}
            tr:hover {{ background: #2a2d2e !important; }}
            /* [F-223] Alca de arraste na borda direita do cabecalho. */
            .col-grip {{ position:absolute; top:0; right:0; width:6px; bottom:0;
                            cursor:col-resize; user-select:none; }}
            .col-grip:hover {{ background:var(--cyn); opacity:0.5; }}
            /* [F-224] As quatro severidades num bloco so, em vez de quatro colunas
               largas para quatro numeros de um digito. */
            .sev-bloco {{ display:flex; gap:3px; align-items:center; }}
            .sev-cel {{ width:34px; box-sizing:border-box; text-align:center; padding:2px 0;
                        border-radius:3px; font-size:11px; font-weight:bold; }}
            /* [F-228] Last Seen, Next, Uptime e Status respondem a MESMA
               pergunta (o agente esta vivo e em que ritmo). Lidas como quatro
               colunas independentes elas parecem se contradizer; sob um rotulo
               comum, le-se um bloco so. */
            .grp-linha th {{ padding: 0 15px 4px 15px; }}
            .grp-vazio {{ border: none; }}
            .grp-agente {{ text-align:center !important; color:#8ab4f8 !important;
                           font-size:0.7em !important; letter-spacing:2px;
                           border-bottom:1px solid #2f4667; }}
            .col-agente {{ background:rgba(80,120,180,0.05); }}
            td.col-agente {{ background:rgba(80,120,180,0.05); }}
            .btn-view {{ background: #333; color: #fff; text-decoration: none; padding: 6px 12px; font-size: 10px; border-radius: 3px; border: 1px solid #555; transition:0.2s; }}
            /* Icones de acao no MESMO padrao da barra de filtros da aba
               Processes (.filter-btn): emoji "pelado", sem caixa, opacidade
               baixa que sobe e escala no hover. Antes tinham borda/caixa e
               destoavam da linguagem visual do relatorio. */
            /* [F-005] Mesma geometria dos filtros da aba Processes (.filter-btn,
               .btn-act): 16px, margem 0 4px, opacidade 0.7, escala 1.2. */
            .btn-ico {{ display:inline-block; text-decoration:none; font-size:16px; margin:0 4px; opacity:0.7; transition:0.2s; line-height:1; vertical-align:middle; }}
            .btn-ico:hover {{ opacity:1; transform:scale(1.2); }}
            .btn-ico:focus-visible {{ opacity:1; outline:2px solid #4ec9b0; outline-offset:2px; border-radius:3px; }}
            /* [F-358] A caveira do cenario era quase invisivel com a
               opacidade e o cinza dos demais icones. */
            /* [F-364] Sem fundo cheio: com o fundo laranja o simbolo
               sumia num quadrado. Contorno laranja e o simbolo claro, no
               tamanho dos outros icones. */
            /* [UX-037] Sem borda: so a caveira laranja. */
            .btn-lab {{ opacity:1; filter:none; background:transparent;
                        color:#ff8c42; border:0; padding:0; font-size:17px; }}
            .btn-lab:hover {{ text-shadow:0 0 8px #ff8c42; }}
            .btn-warn:hover {{ text-shadow:0 0 8px var(--red); }}
            .cmd-badge {{ background:var(--acc); color:#fff; font-size:10px; padding:1px 7px; border-radius:8px; margin-left:4px; text-decoration:none; }}
            .cmd-badge:hover {{ filter:brightness(1.25); }}
            /* Zero continua VISIVEL (D-020), apenas discreto: um controle que
               some deixa o operador sem saber se a fila esta vazia ou se a tela
               parou de reportar. */
            .cmd-badge-zero {{ background:transparent; color:#949494; border:1px solid #3a3a3a; }}
            .cmd-step {{ margin-top:5px; font-size:10px; line-height:1.5; max-width:340px; }}
            .btn-view:hover {{ background: #0078d4; border-color: #0078d4; }}
            /* [UX-028, revisto em 2026-12-03] Hosts recolhidos: cada host numa
               faixa de uma linha (o conteudo principal de cada celula). Uma
               setinha unica, ao lado do titulo Hostname / UUID, recolhe ou
               expande todos. */
            body.hosts-compacto table.tab-manager tr.linha-agente td {{ padding-top:0; padding-bottom:0;
                                                                       height:28px; vertical-align:middle; }}
            /* Altura de linha fixa em todas as colunas: o corte cai sempre no fim
               da primeira linha (sem meia linha a mostra) e os textos de tamanhos
               diferentes ficam centralizados na mesma faixa. So o eixo vertical e
               cortado: os selos de severidade passam da largura da coluna. */
            body.hosts-compacto table.tab-manager tr.linha-agente td > div.cel {{ line-height:28px; height:28px; max-height:28px;
                                                                                 overflow-x:visible; overflow-y:clip; }}
            body.hosts-compacto table.tab-manager tr.linha-agente .ordem-ctl {{ line-height:28px; }}
            body.hosts-compacto table.tab-manager tr.linha-agente td > div.cel * {{ line-height:28px; }}
            #alterna-densidade {{ cursor:pointer; color:#ffd166; font-size:13px; user-select:none;
                                 display:inline-block; width:12px; }}
            #alterna-densidade:focus-visible {{ outline:2px solid #ffd166; outline-offset:2px; }}
            .selo-conteiner {{ font-size:10px; color:#c586c0; border:1px solid #c586c0;
                              border-radius:8px; padding:0 6px; vertical-align:middle; }}
            tr.linha-agente.oculto-visivel {{ opacity:.5; }}
        </style>
        </head><body>
        {cabecalho}
        {aviso_da_acao(self.path)}
        <div id="faixas-topo" style="margin:6px 0">{faixas_agrupadas(faixas_topo)}{faixas_pedidos_html}</div>
        <div id="ocultos-aviso" style="font-size:12px;color:#a0a0a0;margin:2px 0"></div>
        <script>document.addEventListener('DOMContentLoaded',function(){{
          var chave='si_hosts_compacto';
          var el=document.getElementById('alterna-densidade');
          if(!el)return;
          function ler(){{try{{return localStorage.getItem(chave)==='1';}}catch(e){{return false;}}}}
          function gravar(v){{try{{localStorage.setItem(chave,v?'1':'0');}}catch(e){{}}}}
          function aplicar(v){{document.body.classList.toggle('hosts-compacto',v);
            el.innerHTML=v?'&#9656;':'&#9662;';
            el.title=v?'Expandir os detalhes de todos os hosts':'Recolher os detalhes de todos os hosts';
            el.setAttribute('aria-label',el.title);el.setAttribute('aria-expanded',v?'false':'true');}}
          function alternar(ev){{ev.stopPropagation();var v=!document.body.classList.contains('hosts-compacto');aplicar(v);gravar(v);}}
          aplicar(ler());
          el.addEventListener('click',alternar);
          el.addEventListener('keydown',function(ev){{if(ev.key==='Enter'||ev.key===' '){{ev.preventDefault();alternar(ev);}}}});
        }});</script>
        <table class="tab-manager">
            <colgroup>
                <col style="width:var(--m-w-host)">
                <col style="width:var(--m-w-ip)">
                <col style="width:var(--m-w-fqdn)">
                <col style="width:var(--m-w-sev)">
                <col style="width:var(--m-w-seen)">
                <col style="width:var(--m-w-next)">
                <col style="width:var(--m-w-up)">
                <col style="width:var(--m-w-stat)">
                <col style="width:var(--m-w-act)">
            </colgroup>
            <thead>
            <tr class="grp-linha">
                <th colspan="3" class="grp-vazio"></th>
                <th class="grp-vazio"></th>
                <th colspan="4" class="grp-agente">Estado do agente</th>
                <th class="grp-vazio"></th>
            </tr>
            <tr>
                <th data-ordem="host" tabindex="0" title="Nome curto e UUID estavel da origem da captura"><span id="alterna-densidade" role="button" tabindex="0" aria-expanded="true" aria-label="Recolher os detalhes de todos os hosts" title="Recolher os detalhes de todos os hosts">&#9662;</span> Hostname / UUID<span class="col-grip" data-col="--m-w-host"></span></th>
                <th data-ordem="ip" tabindex="0" title="Enderecos deste host. O primeiro e o usado na rota de saida ate o servidor">IP<span class="col-grip" data-col="--m-w-ip"></span></th>
                <th data-ordem="fqdn" tabindex="0" title="Nomes de dominio deste host. O principal em destaque; os demais sao aliases e reverso de DNS">FQDN<span class="col-grip" data-col="--m-w-fqdn"></span></th>
                <th data-ordem="sev" tabindex="0" title="Achados da ultima captura, por severidade">Severidade{rotulos_de_severidade()}<span class="col-grip" data-col="--m-w-sev"></span></th>
                <th class="col-agente" data-ordem="seen" tabindex="0" title="Ultima vez em que o agente falou com o servidor, com ou sem captura, hora local e UTC">Ultimo contato<span class="col-grip" data-col="--m-w-seen"></span></th>
                <th class="col-agente" data-ordem="next" tabindex="0" title="AGENDADOR: proxima captura esperada, a partir do ciclo do agente (capture_duration + interval). O agente captura sozinho nessa cadencia; o icone de captura na acao pede uma captura agora, fora do ciclo.">Proxima / cadencia<span class="col-grip" data-col="--m-w-next"></span></th>
                <th class="col-agente" data-ordem="uptime" tabindex="0" title="Uptime do host (desde o boot) e do agente (desde que subiu)">Tempo ligado<span class="col-grip" data-col="--m-w-up"></span></th>
                <th class="col-agente" data-ordem="status" tabindex="0" title="Estado do AGENTE, nao do host: verde = falou com o servidor dentro do intervalo esperado; vermelho = passou de dois ciclos sem falar">Status do agente<span class="col-grip" data-col="--m-w-stat"></span></th>
                <th title="Abrir relatorio, historico, pedir captura agora, cenario de teste (lab), reiniciar">Acao</th>
            </tr></thead>
            <tbody>{rows}</tbody>
        </table>
        {js_ticker}
        {JS_COLUNAS_AJUSTAVEIS}
        {js_acoes_post()}
        {JS_AJUDA}
        {JS_MANAGER_VIVO}
        </body></html>
        """
        # [AUD-215] The whole Manager through the catalogue (column titles, agent
        # state, hints and scenario band), not only the headers.
        self.wfile.write(traduzir_html(_traduz_cabecalhos_da_manager(html)).encode('utf-8'))


class ServerController:
    """
    Orchestrates the Server Mode.
    """
    def __init__(self, config, db_handler, shutdown_event):
        # [F-513] What the Settings screen changed goes over the file, before anything reads it.
        from src.core.config_painel import ConfigDoPainel
        self.config_painel = ConfigDoPainel(sqldb.destino_da_config(config['storage']), config)
        vigentes = self.config_painel.vigentes()
        config.update(self.config_painel.efetiva(vigentes=vigentes))
        self.config_painel.aplicada = self.config_painel.assinatura(vigentes)
        self.politica = None
        self.config = config
        self.db = db_handler
        self.shutdown_event = shutdown_event
        self.logger = logging.getLogger("ServerCtrl")

        # Ingestion queue: EVERY capture goes through it before becoming stored
        # evidence, whether it comes from the network or from local collection. A single mechanism for the
        # server and live modes.
        self.queue = IngestQueue(sqldb.destino_da_config(config['storage']))
        # Command queue: the analyst requests, the AGENT picks up when it talks to the
        # server. The server never starts a connection with the inspected host.
        self.commands = CommandQueue(sqldb.destino_da_config(config['storage']))

        # [C-115] Collection plans, which use that queue.
        from src.core.plano_coleta import PlanosDeColeta
        self.planos = PlanosDeColeta(sqldb.destino_da_config(config['storage']), self.commands, config)

        # Active notice. Off by default: an alert that goes out without someone having
        # asked is a leak, not a convenience.
        self.notifier = Notifier(config)
        # Output of the findings to the SIEM by syslog CEF (off without the siem section).
        from src.core.saida_cef import SaidaCEF
        self.siem = SaidaCEF(config, __version__)
        # [C-098, C-101, C-207] Outputs with a queue in the database (section exports).
        from src.core.fila_de_saida import FilaDeSaida
        self.saidas = FilaDeSaida(
            sqldb.destino_da_config(config['storage']), config, __version__,
            abrir=lambda captura: self.decrypt(self.db.get_snapshot_details(captura)),
            url_da_captura=lambda agente, captura: "%s/agent/%s?capture=%s" % (self.public_url, agente, captura))
        # Process start, for the Health screen and /metrics.
        self.inicio = time.time()
        # Timeline, next to the captures and in the same database.
        self.events = EventStore(sqldb.destino_da_config(config['storage']))
        # [C-156] Last capture of each agent, compacted, to infer what happened
        # between it and the next one.
        self.serie = SerieDeCapturas(self._captura_anterior)
        # [C-184] Who opened or downloaded each capture, in the same database.
        from src.core.acessos import RegistroDeAcessos
        self.acessos = RegistroDeAcessos(sqldb.destino_da_config(config['storage']))
        # [C-065] Compliance runs (OpenSCAP), written at ingestion.
        from src.core.scap import ScapStore
        self.scap = ScapStore(sqldb.destino_da_config(config['storage']))
        # Public signing key of each agent (checks the signature of the
        # custody record) and RFC 3161 timestamp, off by
        # default, in a queue of its own the ingestion never waits for.
        from src.core.chaves_agentes import ChavesDosAgentes
        from src.core.carimbo_tempo import config_tsa, FilaDeCarimbos
        self.chaves = ChavesDosAgentes(sqldb.destino_da_config(config['storage']))
        self.tsa = config_tsa(config)
        self.carimbos = FilaDeCarimbos(self.db, self.tsa) if self.tsa["enabled"] else None
        if self.carimbos:
            self.logger.info("[TSA] Carimbo de tempo RFC 3161 ligado: %s", self.tsa["url"])
        # [C-116] Heartbeats since the last cleanup of the idle type.
        self.heartbeats_desde_limpeza = 0
        self.trava_da_limpeza = threading.Lock()
        rede = config.get('network', {}) or {}
        self.public_url = url_publica(rede, self.logger)
        if self.notifier.enabled:
            self.logger.info("[NOTIFY] Alerts enabled from severity %s",
                             self.notifier.min_severity)
        if self.siem.enabled:
            self.logger.info("[SIEM] CEF por %s para %s:%s a partir de %s",
                             self.siem.protocolo, self.siem.host, self.siem.port,
                             self.siem.min_severity)
        # [C-139, F-037, F-449, F-450] PANEL login: several users, three
        # profiles, server-side session. Always on, including on 127.0.0.1:
        # there is no open panel anymore. The old network.auth (a single user,
        # with a hash) becomes the local emergency administrator on the first
        # start; without it, 'admin' is born with a random password in a 0600 file.
        # The ingestion routes keep the agent credential.
        auth_cfg = (rede.get('auth') or {})
        self.auth_enabled = True
        self.auth_user = auth_cfg.get('username', 'admin')
        self.auth_hash = auth_cfg.get('password_hash', '') or ''
        pasta_segredos = os.path.dirname(os.path.abspath(caminhos_tls(config)[0]))
        from src.core.autenticacao import Autenticacao, Cofre
        self.autenticacao = Autenticacao(
            sqldb.destino_da_config(config['storage']),
            Cofre(auth_cfg.get('secret_key_path')
                  or os.path.join(pasta_segredos, 'auth-secret.key')),
            self.acessos, auth_cfg)
        feito = self.autenticacao.garantir_admin_inicial(
            auth_cfg, auth_cfg.get('initial_password_file')
            or os.path.join(pasta_segredos, 'dashboard-password'))
        if feito != "mantido":
            self.logger.warning("[AUTH] Administrador do painel %s", feito)
        if auth_cfg.get('enabled') is False:
            self.logger.warning("[AUTH] network.auth.enabled=false ignorado: o painel "
                                "sempre exige login (F-449).")
        self.oidc = None
        oidc_cfg = auth_cfg.get('oidc') or {}
        if oidc_cfg.get('enabled'):
            try:
                from src.core.oidc import ClienteOidc
                self.oidc = ClienteOidc(oidc_cfg, ler_segredo(
                    oidc_cfg.get('client_secret_file'), ''))
                self.logger.info("[OIDC] Login pelo provedor %s ligado", oidc_cfg.get('issuer'))
            except Exception as e:
                self.logger.error("[OIDC] Configuracao recusada, login so local: %s", e)

        # [F-043] Agents token directly in the configuration file or in a
        # file of its own (server.auth_token_file, 0600), which wins over the first.
        srv_cfg = config.get('server', {}) or {}
        self.ingest_token = ler_segredo(srv_cfg.get('auth_token_file'),
                                        srv_cfg.get('auth_token', '') or '')
        # [F-036] Token rotation without bringing agents down: the previous one is valid until the date.
        self.token_anterior = (ler_segredo(srv_cfg.get('auth_token_previous_file'),
                                           srv_cfg.get('auth_token_previous', '') or ''),
                               instante_iso(srv_cfg.get('auth_token_previous_until')))
        if not self.ingest_token:
            self.logger.warning(
                "[INGEST] No auth_token configured: ingestion is OPEN. Set "
                "server.auth_token before using this outside a lab.")

        # [F-035] Per-agent identity: own port and agents CA.
        self.modo_dos_agentes = str(srv_cfg.get('agent_auth_mode') or 'token').lower()
        self.porta_dos_agentes = int(srv_cfg.get('agent_port') or 0)
        self.validade_do_certificado = int(srv_cfg.get('agent_cert_days') or 90)
        self.certificados = None
        self.ca_dos_agentes = (
            srv_cfg.get('agent_ca_cert') or os.path.join(pasta_segredos, 'agent_ca_cert.pem'),
            srv_cfg.get('agent_ca_key') or os.path.join(pasta_segredos, 'agent_ca_key.pem'))
        if self.modo_dos_agentes not in ('token', 'hibrido', 'mtls'):
            raise RuntimeError("server.agent_auth_mode invalido: %s (token, hibrido ou mtls)"
                               % self.modo_dos_agentes)
        if self.modo_dos_agentes != 'token':
            if not self.porta_dos_agentes:
                raise RuntimeError("server.agent_auth_mode=%s exige server.agent_port: o "
                                   "certificado de cliente nao vai na porta do painel"
                                   % self.modo_dos_agentes)
            from src.core.mtls import Certificados, garantir_ca
            if garantir_ca(*self.ca_dos_agentes):
                self.logger.warning("[MTLS] CA dos agentes criada em %s", self.ca_dos_agentes[0])
            self.certificados = Certificados(
                sqldb.destino_da_config(config['storage']),
                int(srv_cfg.get('agent_cert_transition_hours') or 24))

        # Single encrypted model: to render the snapshot of an agent, the
        # server decrypts with the local private key, if present. In a
        # zero-knowledge scenario the key may not exist here (the analyst
        # decrypts elsewhere); in that case the view warns.
        self.priv_key = None
        priv_path = config.get('security', {}).get('private_key_path', 'conf/private_key.pem')
        if os.path.exists(priv_path):
            try:
                self.priv_key = load_private_key(priv_path)
            except Exception as e:
                self.logger.error(f"[SECURITY] Failed to load Private Key: {e}")
        else:
            self.logger.warning("[SECURITY] Private Key not found; agent snapshots cannot be rendered here.")

    def _captura_anterior(self, agent_uuid, snap_id):
        """[C-156] (id, payload) of the capture before snap_id of the agent, or None."""
        anterior = self.db.get_previous_snapshot_id(agent_uuid, snap_id)
        if not anterior:
            return None
        dados = self.decrypt(self.db.get_snapshot_details(anterior))
        return (anterior, dados) if dados else None

    def decrypt(self, bundle):
        """The capture opened for a screen, a report or an export: each field in its type, or None."""
        return sanear_captura(self.decrypt_original(bundle))

    def decrypt_original(self, bundle):
        """Decrypts an encrypted bundle as the agent delivered it, for the check of the custody."""
        if not self.priv_key or not bundle:
            return None
        try:
            return decrypt_data(bundle, self.priv_key)
        except Exception as e:
            self.logger.error(f"[SECURITY] Decryption failed: {e}")
            return None

    def _wrap_tls(self, server):
        """
        Protects the server port with TLS, generating a
        self-signed certificate if there is none yet.

        The captures already travel encrypted with the analyst key, but TLS
        protects what is around them: the ingestion token, the plaintext metadata
        (hostname, address, findings count) and the panel itself, which
        exposes the state of the hosts. Without it, all of that travels readable on the network.

        Self-signed is the default so as not to require a PKI before first use;
        in an environment with its own CA, pointing cert and key in the configuration is enough.
        """
        cert, key = caminhos_tls(self.config)

        try:
            # [AUD-102] Extra names and addresses of the self-signed certificate.
            ensure_self_signed_cert(cert, key, extras=nomes_extras_tls(self.config))
            context = tls_minimo_12(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
            context.load_cert_chain(certfile=cert, keyfile=key)
            server.contexto_tls = context
            self.logger.info("[HTTPS] TLS enabled using %s", cert)
            return True
        except Exception as exc:
            # A failure here makes run() refuse to start (D-033). The message said
            # "serving plain HTTP", which does not happen since plaintext
            # left the code.
            self.logger.error("[HTTPS] Could not enable TLS with %s / %s: %s",
                              cert, key, exc)
            return False

    def run(self):
        """Starts the Server HTTP Daemon."""
        port = self.config['network']['bind_port']

        # Held until the process ends: the restore refuses a database in use.
        destino = sqldb.destino_da_config(self.config['storage'])
        self._banco_em_uso = None
        if sqldb.motor_do_destino(destino) != sqldb.MOTOR_POSTGRESQL:
            try:
                self._banco_em_uso = sqldb.marcar_em_uso(destino)
                if self._banco_em_uso is None:
                    self.logger.error("[SERVER] Another server is already using the database %s", destino)
            except OSError as exc:
                self.logger.warning("[SERVER] Database not marked as in use: %s", exc)

        # Listening address from the configuration (network.bind_address). It was fixed
        # at 0.0.0.0, and whoever configured 127.0.0.1 to put a proxy in
        # front exposed the panel on all interfaces without knowing.
        endereco = ((self.config.get('network') or {}).get('bind_address')
                    or '0.0.0.0')
        server = ThreadingHTTPServer((endereco, port), ServerHTTPHandler)
        server.controller = self
        server.vagas = limites.vagas_da_config(self.config.get('network'))

        # HTTPS is the ONLY transport of this server (D-033). There is no
        # plaintext branch: neither by configuration, nor as a fallback when
        # TLS fails.
        #
        # Silent fallback was the worse of the two possible outcomes. The
        # operator asks for encryption, the server cannot enable it, falls back to HTTP and
        # keeps serving: from then on everyone believes the evidence travels
        # protected, and it does not. A server that DOES NOT START is a problem
        # visible in thirty seconds; one that serves in plaintext believing itself
        # encrypted can last months.
        if not self._wrap_tls(server):
            self.logger.critical(
                "[HTTPS] Nao foi possivel ativar TLS na porta %s. O servidor "
                "NAO vai subir: esta ferramenta nao serve evidencia forense em "
                "texto claro. Confira server.ssl_cert e server.ssl_key (ou "
                "network.ssl_cert e network.ssl_key), ou "
                "deixe os dois ausentes para que um par autoassinado seja "
                "gerado automaticamente.", port)
            server.server_close()
            raise RuntimeError("TLS indisponivel: o servidor nao sobe em claro")
        self.scheme = "https"

        # [F-035] Panel port vs agents port.
        server.papel = "painel" if self.porta_dos_agentes else "ambos"
        t_server = threading.Thread(target=server.serve_forever)
        t_server.daemon = True
        t_server.start()
        servidor_agentes = None
        if self.porta_dos_agentes:
            servidor_agentes = ThreadingHTTPServer((endereco, self.porta_dos_agentes),
                                                   ServerHTTPHandler)
            servidor_agentes.controller = self
            servidor_agentes.vagas = limites.vagas_da_config(self.config.get('network'))
            servidor_agentes.papel = "agentes"
            try:
                cert, key = caminhos_tls(self.config)
                if self.certificados is not None:
                    from src.core.mtls import contexto_da_porta_dos_agentes
                    contexto = contexto_da_porta_dos_agentes(cert, key, self.ca_dos_agentes[0])
                else:
                    contexto = tls_minimo_12(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
                    contexto.load_cert_chain(certfile=cert, keyfile=key)
                servidor_agentes.contexto_tls = contexto
            except Exception as exc:
                servidor_agentes.server_close()
                server.shutdown()
                raise RuntimeError("TLS da porta dos agentes indisponivel: %s" % exc)
            t_agentes = threading.Thread(target=servidor_agentes.serve_forever)
            t_agentes.daemon = True
            t_agentes.start()
            self.logger.info("[HTTPS] Agent API on port %s (mode %s)", self.porta_dos_agentes,
                             self.modo_dos_agentes)

        # Queue processor: drains to final storage at its own
        # pace, so a burst of deliveries does not block whoever is receiving.
        # Retention runs in the SAME loop as ingestion, right after writing: it is the
        # only moment in which it is known the capture is already saved. Applying it in
        # parallel would risk removing something that was still on its way to disk.
        politica = self.politica = RetentionPolicy(self.db.db_path, self.config)
        if politica.preserves_everything:
            self.logger.warning(
                "[RETENTION] Modo forense: nada sera apagado. O disco cresce "
                "sem limite, e essa e a escolha correta para investigacao.")
        else:
            self.logger.info("[RETENTION] Modo seguranca: payload mantido por "
                             "%dd, teto de %dMB, %d por agente. A cadeia de "
                             "custodia e preservada por lapide.",
                             politica.max_age_days, politica.max_total_mb,
                             politica.max_per_agent)
            self.logger.info("[RETENTION] Timeline events: %s",
                             "removed after %d days" % politica.events_max_age_days
                             if politica.events_max_age_days else "all kept")

        def _preparar_telas():
            """[F-530] [F-529] Does nothing when the database is already prepared."""
            self.db.prepare_screens(self.shutdown_event.is_set)
            self.events.fill_summary(parar=self.shutdown_event.is_set)

        t_resumo = threading.Thread(target=_preparar_telas)
        t_resumo.daemon = True
        t_resumo.start()

        self.saidas.iniciar(self.shutdown_event)
        self.planos.iniciar(self.shutdown_event)

        # What was waiting before this start: whoever repaired the cause restarts the service.
        voltaram = self.queue.retomar_esgotadas()
        if voltaram:
            self.logger.warning("[INGEST] %d capture(s) that used all the attempts go back to the "
                                "queue", voltaram)
        depois = DepoisDeGravar(self)

        def _drain():
            ciclos = 0
            while not self.shutdown_event.is_set():
                # [F-073] Batches in a row while the queue has captures; the 3-second
                # wait below only happens when this round left the queue empty.
                done = 0
                try:
                    done = drenar(self.queue, self.db, on_stored=depois,
                                  parar=self.shutdown_event.is_set, ao_esgotar=depois.esgotou)
                    if done:
                        self.logger.info("[INGEST] %d capture(s) stored from the queue", done)
                except Exception as e:
                    self.logger.error(f"[INGEST] Queue processing error: {e}")

                # Not on every loop: scanning the database every 3s would cost more than the
                # space it saves.
                ciclos += 1
                if ciclos % 5 == 0:
                    # [F-513] A change whose time came, or made in another server of this database.
                    try:
                        self.config_painel.sincronizar(self)
                    except Exception as e:
                        self.logger.error("[SETTINGS] %s", e)
                if ciclos % 100 == 0:
                    try:
                        r = politica.apply()
                        if r.get("purged"):
                            self.logger.info(
                                "[RETENTION] %d capture(s) purged (chain kept "
                                "by tombstone)", r["purged"])
                    except Exception as e:
                        self.logger.error("[RETENTION] Failed: %s", e)

                if done < TETO_POR_RODADA:
                    self.shutdown_event.wait(3)

        t_queue = threading.Thread(target=_drain)
        t_queue.daemon = True
        t_queue.start()

        self.logger.info(f"[HTTPS] Server Manager listening on port {port}")
        self.logger.info(f"[INFO] Dashboard available at https://<server-ip>:{port}")

        try:
            while not self.shutdown_event.is_set():
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            self.logger.info("[MODE] Stopping Server...")
            server.shutdown()
            if servidor_agentes is not None:
                servidor_agentes.shutdown()
