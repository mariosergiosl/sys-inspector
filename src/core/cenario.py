# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/cenario.py
# DESCRIPTION: Test scenario flow on screen: which state the run is in
#              (waiting, setting up, active, finished), how long it has been running,
#              how long is left, which capture it produced, and the gauge
#              assessment (what the scenario produced against what the capture saw).
#
# WHY:         Review on 2026-11-23 (F-357 to F-363 of the backlog):
#              after clicking the scenario there was no way to know whether it was
#              running, when it would end, nor to find its report; and the
#              gauge result showed nowhere. The rule:
#              the scenario produces every scenario and the tool detects all of them.
#
# NOTES:       Compatible with Python 3.6. It does not touch the database: it receives the rows
#              already read and returns data or HTML.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import html
import json
import re
import time

from src.core.detection_check import (check_detection, OK, NAO_GERADO,
                                      NAO_VISTO, SEM_ROTULO)
from src.core.i18n import t

# Request WITHOUT a recorded duration: it is a run from before 2026-11-23, when the
# server did not send the duration and the agent used 300 s. A new request always
# carries the duration (server.chaos_duration, default 90 s).
DURACAO_PADRAO = 300

# Run states on screen.
AGUARDANDO = "aguardando"      # request in the queue, the agent has not fetched it yet
MONTANDO = "montando"          # delivered to the agent: scenario coming up and capture
ATIVO = "ativo"                # capture done, scenario still up
ENCERRADO = "encerrado"        # past the planned end
FALHOU = "falhou"
CANCELADO = "cancelado"

_COR = {AGUARDANDO: "#7fb3d5", MONTANDO: "#ffd166", ATIVO: "#ff8c42",
        ENCERRADO: "#6bcB77", FALHOU: "#ff4d4d", CANCELADO: "#9aa0a6"}

# [F-365] What each color of the bar means, in the order the run moves.
# The same table feeds the bar hint and the legend of the Scenarios screen.
SIGNIFICADO_DA_COR = (
    (AGUARDANDO, "azul", "pedido na fila: o agente ainda nao buscou"),
    (MONTANDO, "amarelo", "entregue ao agente: cenario subindo e captura em curso"),
    (ATIVO, "laranja", "captura feita: o cenario segue de pe ate o fim previsto"),
    (ENCERRADO, "verde", "o cenario terminou"),
    (FALHOU, "vermelho", "a rodada falhou: o motivo esta no registro de comandos"),
    (CANCELADO, "cinza", "pedido cancelado antes de rodar"),
)


def dica_das_cores():
    """Hint text (title) of the bar, one line per color."""
    # [F-486] Translated here: the title is one attribute with line breaks, which
    # no catalogue key matches whole.
    return t("Cores da faixa:") + "\n" + "\n".join(
        "%s: %s" % (t(nome), t(texto)) for _e, nome, texto in SIGNIFICADO_DA_COR)


def legenda_das_cores():
    """Visible legend of the bar colors, for the Scenarios screen."""
    itens = "".join(
        "<span style='display:inline-flex;align-items:center;gap:4px;"
        "margin-right:12px'><span style='width:10px;height:10px;border-radius:2px;"
        "background:%s;display:inline-block'></span>%s</span>"
        % (_COR[e], _esc(texto)) for e, _nome, texto in SIGNIFICADO_DA_COR)
    return ("<div class='legenda-cores' style='font-size:11px;color:#aaa;"
            "margin:4px 0 10px'><b style='color:#ccc'>Cores da faixa:</b> %s</div>"
            % itens)


# Module name in the chaos_maker log -> what it plants, to say in
# Portuguese what was left out.
MODULOS = {
    "NET": "rede (trafego TCP/UDP/DNS)",
    "FW": "firewall (conexoes bloqueadas)",
    "DISK": "disco (carga de E/S)",
    "PROC": "processos (zumbi, binario apagado, caminho gravavel)",
    "FANO": "fanotify (falso EDR)",
    "CONT": "conteiner",
    "GPU": "mineracao",
    "ROOTKIT": "rootkit de kernel (modulo escondido)",
}


def _esc(valor):
    """Escapes for HTML."""
    return html.escape("" if valor is None else str(valor), quote=True)


def duracao_do_pedido(params):
    """Duration requested for the scenario, in seconds (default 300)."""
    if isinstance(params, str):
        try:
            params = json.loads(params or "{}")
        except ValueError:
            params = {}
    try:
        return int((params or {}).get("duration") or DURACAO_PADRAO)
    except (TypeError, ValueError):
        return DURACAO_PADRAO


def estado_da_rodada(cmd, agora=None):
    """
    State of a scenario run from the command row.

    PARAMETER cmd: dict of the agent_commands table (status, created_at,
              delivered_at, finished_at, params, result).
    Returns a dict with estado, inicio, fim_previsto, duracao, decorrido, restante.
    The start is the delivery to the agent: the script comes up seconds after it.
    """
    agora = time.time() if agora is None else agora
    status = cmd.get("status")
    duracao = duracao_do_pedido(cmd.get("params"))
    inicio = cmd.get("delivered_at")
    fim = (float(inicio) + duracao) if inicio else None
    if status == "PENDING":
        estado = AGUARDANDO
    elif status == "CANCELLED":
        estado = CANCELADO
    elif status == "FAILED":
        estado = FALHOU
    elif status == "SENT":
        estado = MONTANDO
    elif fim and agora < fim:
        estado = ATIVO
    else:
        estado = ENCERRADO
    return {"estado": estado, "inicio": inicio, "fim_previsto": fim,
            "duracao": duracao,
            "decorrido": (agora - float(inicio)) if inicio else None,
            "restante": max(0.0, fim - agora) if fim else None,
            "pedido_em": cmd.get("created_at"), "id": cmd.get("id")}


def captura_da_rodada(cmd, capturas, ate=None):
    """
    Capture the run produced (dict with id and timestamp): the first "chaos"
    type capture of the same agent stored after the command delivery and before the
    next run. None when it has not arrived yet.

    A failed or cancelled run produces no capture: until 2026-11-23 it was tied
    to the capture of the next run (AUD-060).

    PARAMETER capturas: dicts with id, timestamp and capture_type of the agent.
    PARAMETER ate: delivery of the next run of the same agent, or None.
    """
    if cmd.get("status") in ("FAILED", "CANCELLED", "PENDING"):
        return None
    inicio = cmd.get("delivered_at")
    if not inicio:
        return None
    candidatas = [c for c in capturas or []
                  if c.get("capture_type") == "chaos"
                  and float(c.get("timestamp") or 0) >= float(inicio) - 5
                  and (ate is None
                       or float(c.get("timestamp") or 0) < float(ate) - 5)]
    if not candidatas:
        return None
    return min(candidatas, key=lambda c: float(c.get("timestamp") or 0))


def _hora(epoch):
    """
    Date and time of an instant (YYYY-MM-DD HH:MM:SS); "?" when the instant
    was not recorded. [UX-026] The time alone did not tell the day of an old
    scenario.
    """
    if epoch in (None, ""):
        return "?"
    return datetime.datetime.fromtimestamp(float(epoch)).strftime("%Y-%m-%d %H:%M:%S")


def _dur(segundos):
    """
    Readable duration. Up to one hour in minutes and seconds; then in hours and
    minutes, and from one day on in days and hours (on 2026-12-03 a request
    of 31 hours showed as "1902m27s").
    """
    s = int(max(0, segundos or 0))
    if s >= 86400:
        return "%dd %dh" % (s // 86400, (s % 86400) // 3600)
    if s >= 3600:
        return "%dh %02dm" % (s // 3600, (s % 3600) // 60)
    m, s = divmod(s, 60)
    return "%dm%02ds" % (m, s) if m else "%ds" % s


# Updates "how long ago" and "how long is left" every second, without reloading.
# Self-contained: the report page does not load the panel JS.
JS_CONTAGEM = (
    "<script>(function(){function d(s){s=Math.max(0,Math.floor(s));"
    "if(s>=86400)return Math.floor(s/86400)+'d '+Math.floor(s%86400/3600)+'h';"
    "if(s>=3600){var mm=Math.floor(s%3600/60);"
    "return Math.floor(s/3600)+'h '+(mm<10?'0':'')+mm+'m';}"
    "var m=Math.floor(s/60),x=s%60;return m?m+'m'+(x<10?'0':'')+x+'s':x+'s';}"
    "function t(){var n=Date.now()/1000;"
    "document.querySelectorAll('[data-cen-desde]').forEach(function(e){"
    "e.textContent=d(n-parseFloat(e.getAttribute('data-cen-desde')));});"
    "document.querySelectorAll('[data-cen-ate]').forEach(function(e){"
    "var r=parseFloat(e.getAttribute('data-cen-ate'))-n;"
    "e.textContent=r>0?d(r):'encerrando';});}"
    "if(!document.getElementById('cen-estilo')){var st=document.createElement"
    "('style');st.id='cen-estilo';st.textContent='@keyframes cenPulso{0%{box-"
    "shadow:0 0 0 0 rgba(255,140,66,.4)}70%{box-shadow:0 0 0 6px transparent}}'"
    ";document.head.appendChild(st);}"
    "if(!window.__cenTick){window.__cenTick=1;setInterval(t,1000);}t();})();"
    "</script>")


def render_faixa(est, agent_uuid, captura=None, host="", compacta=False):
    """
    Run state bar: what is happening, for how long, how long is left and
    the link to the report of the scenario capture.

    PARAMETER est: output of estado_da_rodada.
    PARAMETER compacta: one-line version, for the panel table.
    """
    e = est["estado"]
    cor = _COR.get(e, "#888")
    # [F-486] Each sentence goes through t() whole: the host and the times split it
    # into pieces that no catalogue key matches.
    quem = (t(" em <b>%s</b>") % _esc(host)) if host else ""
    # Accepts the capture as a dict (id, timestamp) or just the id.
    captura_id = captura.get("id") if isinstance(captura, dict) else captura
    captura_ts = captura.get("timestamp") if isinstance(captura, dict) else None
    # A run delivered with no recorded delivery time: say so instead of
    # breaking the page (AUD-053).
    if e in (MONTANDO, ATIVO, ENCERRADO) and not est.get("inicio"):
        texto = t("&#9760; Cenario%s: entregue ao agente, hora de entrega nao "
                  "registrada") % quem
        e = "sem_hora"
    if e == AGUARDANDO:
        texto = (t("&#9760; Cenario pedido%s: aguardando o agente buscar o "
                   "pedido (pedido ha <span data-cen-desde='%d'>%s</span>)")
                 % (quem, int(est["pedido_em"] or 0),
                    _dur(time.time() - float(est["pedido_em"] or 0))))
    elif e == "sem_hora":
        pass
    elif e == MONTANDO:
        texto = (t("&#9760; Cenario%s MONTANDO e capturando: ha "
                   "<span data-cen-desde='%d'>%s</span>")
                 % (quem, int(est["inicio"]), _dur(est["decorrido"])))
    elif e == ATIVO:
        texto = (t("&#9760; CENARIO ATIVO%s: rodando ha "
                   "<span data-cen-desde='%d'>%s</span> de %s, faltam "
                   "<b><span data-cen-ate='%d'>%s</span></b> (termina as %s)")
                 % (quem, int(est["inicio"]), _dur(est["decorrido"]),
                    _dur(est["duracao"]), int(est["fim_previsto"]),
                    _dur(est["restante"]), _hora(est["fim_previsto"])))
        # [F-366] The run has ONE capture, taken right after the scenario
        # comes up; the scenario stays up until the end, with no other capture. Without this
        # sentence, "faltam 1m48s" next to a finished report was confusing.
        if captura_ts:
            texto += (t(" &middot; captura ja feita as %s (unica da rodada)")
                      % _hora(captura_ts))
    elif e == ENCERRADO:
        texto = (t("&#9760; Ultimo cenario%s: %s a %s (%s), encerrado")
                 % (quem, _hora(est["inicio"]), _hora(est["fim_previsto"]),
                    _dur(est["duracao"])))
    elif e == FALHOU:
        texto = t("&#9760; Cenario%s FALHOU: ver o registro de comandos") % quem
    else:
        texto = t("&#9760; Cenario%s cancelado") % quem
    if captura_id and e != "sem_hora":
        texto += (" &middot; <a href='/agent/%s?capture=%s' style='color:%s;"
                  "font-weight:bold'>%s</a>"
                  % (_esc(agent_uuid), _esc(captura_id), cor, t("abrir o relatorio do cenario")))
    elif e in (MONTANDO, ATIVO):
        texto += t(" &middot; relatorio assim que a captura chegar")
    texto += (" &middot; <a href='/log?agent=%s' style='color:#888'>%s</a>"
              % (_esc(agent_uuid), t("registro de comandos")))
    cor = _COR.get(e, cor)
    destaque = e in (AGUARDANDO, MONTANDO, ATIVO)
    # [UX-026] Frame only with the scenario running; a finished one becomes a
    # discreet line with the links. The text wraps: the Hosts table does not get
    # horizontal scrolling because of it.
    estilo = ("display:block;margin-top:4px;padding:%s;border-radius:4px;"
              "font-size:%s;border:1px solid %s;color:%s;white-space:normal;"
              "overflow-wrap:break-word;%s"
              % ("3px 6px" if compacta else "8px 14px",
                 "11px" if compacta else "13px",
                 cor if destaque else "transparent",
                 cor if destaque else "#a0a0a0",
                 ("background:rgba(255,140,66,0.12);"
                  "animation:cenPulso 2s infinite;") if destaque else ""))
    # The animation comes from JS_CONTAGEM, once per page: one <style> per bar
    # repeated the same @keyframes (AUD-060).
    return ("<span class='faixa-cenario' style='%s' title='%s'>%s</span>%s"
            % (estilo, _esc(dica_das_cores()), texto, JS_CONTAGEM))


# ------------------------------------------------------------------------------
# GAUGE: what the scenario produced against what the capture saw
# ------------------------------------------------------------------------------
_RE_PULADO = re.compile(r"\[(?:TYPE)\]\s*\[(\w+)\]\s*SKIPPED\s*(.*)")
_RE_ERRO = re.compile(r"\[ERR\]\s*\[(\w+)\]\s*(.*)")
# [UX-043] Line the chaos_maker prints with the modules it has and turns on
# in this run; a script older than 2.0.0 does not print it.
_RE_MODULOS = re.compile(r"SI_MODULES:([A-Z0-9 ]*)(?:\(chaos_maker ([^)]*)\))?")


def modulos_do_log(texto):
    """
    Skipped and failed modules, read from the chaos_maker run log.

    Returns a dict: pulados (module -> reason), erros (module -> message),
    gateway (bool: gateway lock active), rootkit_carregado (bool),
    modulos (list of the run modules, or None when the script does not
    print it) and versao_script.
    """
    limpo = re.sub(r"\x1b\[[0-9;]*m", "", texto or "")
    pulados, erros = {}, {}
    modulos, versao = None, None
    for linha in limpo.splitlines():
        m = _RE_MODULOS.search(linha)
        if m:
            modulos = m.group(1).split()
            versao = (m.group(2) or "").strip() or None
            continue
        m = _RE_PULADO.search(linha)
        if m:
            pulados[m.group(1)] = m.group(2).strip(" ()") or "pulado"
            continue
        m = _RE_ERRO.search(linha)
        if m:
            erros[m.group(1)] = m.group(2).strip()
    return {"pulados": pulados, "erros": erros,
            "gateway": "SAFE_ON_GATEWAY" in limpo,
            "rootkit_carregado": "sysinspector_demo_hide carregado" in limpo,
            "modulos": modulos, "versao_script": versao}


def aferir(chaos_check, processos, findings):
    """
    Gauge assessment for the capture of a scenario.

    PARAMETER chaos_check: what the agent stored in the capture (host ps at the
              capture instant and the summary of the run log).
    Returns a dict with the rows per artifact, the skipped or failed modules and
    the summary; None when the capture carries no chaos_check (older capture).
    """
    if not isinstance(chaos_check, dict):
        return None
    conferencia = check_detection(chaos_check.get("ps") or "",
                                  processos or {}, achados=findings or [])
    log = chaos_check.get("log") or {}
    linhas = list(conferencia["results"])
    # Rootkit: the artifact is not a process, it is the hidden module that layer
    # S5 of the rootkit collector must flag.
    if log.get("rootkit_carregado"):
        visto = any("sysinspector_demo_hide" in json.dumps(f)
                    for f in findings or [])
        linhas.append({"artifact": "sysinspector_demo_hide",
                       "description": "modulo de kernel que se esconde da lista",
                       "expected_label": "rootkit", "state": OK if visto
                       else NAO_VISTO, "requires": "", "tool_missing": False,
                       "labels": []})
    falhas = [l for l in linhas if l["state"] in (NAO_VISTO, SEM_ROTULO)]
    return {"linhas": linhas, "falhas": falhas,
            "pulados": log.get("pulados") or {},
            "erros": log.get("erros") or {},
            "gateway": bool(log.get("gateway")),
            "modulos": log.get("modulos"), "versao_script": log.get("versao_script"),
            "log_lido": bool(log),
            "duracao": chaos_check.get("duracao")}


# [UX-043] Scenario module (the code the chaos_maker log uses in
# "[NET] SKIPPED") that creates each artifact, so the "not produced" reason comes out
# in the table row itself.
_MODULO_DO_ARTEFATO = (
    ("artifact_net.py", "NET"), ("artifact_fw.py", "FW"), ("artifact_io.py", "DISK"),
    ("artifact_unsafe.py", "PROC"), ("artifact_zombie.py", "PROC"), ("nice_test_low", "PROC"),
    ("deleted_sleep", "PROC"), ("artifact_fano.py", "EDR"), ("fake_edr", "EDR"),
    ("victim_loader", "EDR"), ("kryptominer", "GPU"), ("probe_f436_", "PROBES"),
    ("atomic_", "ATOMIC"), ("si_chaos_renomeado", "ATOMIC"), ("sysinspector_demo_hide", "ROOTKIT"),
)


def modulo_do_artefato(nome):
    """Code of the scenario module that creates the artifact, or '' if unknown."""
    for prefixo, modulo in _MODULO_DO_ARTEFATO:
        if (nome or "").startswith(prefixo):
            return modulo
    return ""


def motivo_nao_gerado(linha, afericao, idioma=None):
    """
    [UX-043] Why the artifact was not produced, for the row itself: missing
    tool, error or skipped module (from the run log), or out of the window.
    """
    from src.core.i18n import t, traduzir_frase
    if linha.get("tool_missing") and linha.get("requires"):
        return t("sem %s no host", idioma) % linha["requires"]
    modulo = modulo_do_artefato(linha.get("artifact"))
    erros = afericao.get("erros") or {}
    pulados = afericao.get("pulados") or {}
    if modulo and modulo in erros:
        return t("erro no modulo: %s", idioma) % traduzir_frase(erros[modulo], idioma)
    if modulo and modulo in pulados:
        motivo = pulados[modulo]
        if motivo and motivo != "pulado":
            return t("modulo pulado: %s", idioma) % motivo
        return t("modulo pulado nesta rodada", idioma)
    modulos = afericao.get("modulos")
    if modulo and modulos is not None and modulo not in modulos:
        return t("modulo %s ausente no chaos_maker deste agente (versao %s)", idioma) % (
            modulo, afericao.get("versao_script") or "?")
    if modulo and modulos is None and afericao.get("log_lido"):
        # A script older than the module list: the module may not even exist in it.
        return t("chaos_maker deste agente anterior a 2.0.0: o modulo %s pode nao existir nele",
                 idioma) % modulo
    return t("nao estava em execucao na janela da captura", idioma)


def render_aferimento(afericao):
    """Gauge block in the report of a scenario capture."""
    if afericao is None:
        return ""
    from src.core.i18n import t, traduzir_frase
    simbolo = {OK: ("detectado", "#6bcB77"),
               NAO_GERADO: ("nao gerado", "#ababab"),
               NAO_VISTO: ("NAO DETECTADO", "#ff4d4d"),
               SEM_ROTULO: ("visto sem o sinal esperado", "#ffd166")}
    linhas = ""
    for l in afericao["linhas"]:
        rot, cor = simbolo.get(l["state"], (_esc(l["state"]), "#949494"))
        if l["state"] == NAO_GERADO:
            rot = "%s (%s)" % (rot, _esc(motivo_nao_gerado(l, afericao)))
        obs = t(l["description"])
        if l["state"] == SEM_ROTULO:
            # [UX-043] Says what was missing; before, "(esperava )" when the
            # expectation was the technique and not the mark.
            from src.core.detection_check import o_que_faltou
            obs += " (%s %s)" % (t("esperava"), o_que_faltou(l))
        linhas += ("<tr><td><code>%s</code></td><td style='color:%s;"
                   "font-weight:bold'>%s</td><td>%s</td></tr>"
                   % (_esc(l["artifact"]), cor, rot, _esc(obs)))
    fora = ""
    for mod, motivo in sorted(afericao["pulados"].items()):
        fora += ("<li><b>%s</b>: pulado (%s)</li>"
                 % (_esc(MODULOS.get(mod, mod)), _esc(motivo)))
    for mod, msg in sorted(afericao["erros"].items()):
        fora += ("<li><b>%s</b>: <span style='color:#ff4d4d'>erro</span> "
                 "(%s)</li>" % (_esc(MODULOS.get(mod, mod)), _esc(traduzir_frase(msg))))
    n_ok = sum(1 for l in afericao["linhas"] if l["state"] == OK)
    n_ger = sum(1 for l in afericao["linhas"] if l["state"] != NAO_GERADO)
    if afericao["falhas"]:
        veredito = ("<b style='color:#ff4d4d'>%d artefato(s) gerado(s) e NAO "
                    "detectado(s)</b>" % len(afericao["falhas"]))
    elif fora:
        veredito = ("<b style='color:#ffd166'>tudo o que foi gerado foi "
                    "detectado (%d de %d), mas o cenario NAO rodou completo"
                    "</b>" % (n_ok, n_ger))
    else:
        veredito = ("<b style='color:#6bcB77'>cenario completo: %d de %d "
                    "detectados</b>" % (n_ok, n_ger))
    # [UX-021] Collapsed, with the verdict in the summary, so the tab opens on the
    # findings; it opens by itself only when there is an artifact produced and not detected, the
    # same rule as the "Fora da janela" block (D-044).
    return ("<details class='termometro'%s style='border:1px solid #ff8c42;"
            "border-radius:6px;padding:10px 14px;margin:8px 0;"
            "background:rgba(255,140,66,0.06)'>"
            "<summary style='font-size:14px;cursor:pointer'>&#9760; Afericao do "
            "cenario de teste: %s</summary><div style='margin-top:6px'>"
            "%s<table style='font-size:12px;width:100%%'><thead><tr>"
            "<th style='text-align:left'>Artefato</th><th style='text-align:"
            "left'>Resultado</th><th style='text-align:left'>O que e</th></tr>"
            "</thead><tbody>%s</tbody></table></div></details>"
            % (" open" if afericao["falhas"] else "", veredito,
               ("<div style='font-size:12px;margin-bottom:6px'>Modulos que NAO "
                "rodaram nesta rodada:<ul style='margin:4px 0'>%s</ul></div>"
                % fora) if fora else "", linhas))
