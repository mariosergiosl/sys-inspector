# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/calendario.py
# DESCRIPTION: Calendar of captures and collections (F-259): groups captures by
#              day, marks what changed, what departs from the host pattern and the
#              gaps, and draws the month, in the overview (all hosts) and in the
#              single-host view.
#
# WHY:         Requested on 2026-10-09. With one capture every ~40 s,
#              sequential navigation between captures does not lead to the incident: there are
#              ~90 per hour per host, all alike. The calendar answers
#              "on which day did something different happen" without opening any.
#
#              Decisions this module follows:
#              - capture belongs to the agent, collection to the server; both dates
#                show, and the difference is the delivery delay;
#              - Info is inventory and stays out of the severity bar;
#              - the count matters by DEVIATION: ten captures with 1 and one with 15
#                is what to look at;
#              - "what changed" is a MARKER, not the count;
#              - neither level alone nor quantity alone: the cell shows the composition
#                by severity (20 medium are neither 1 critical nor 20 critical).
#
#              Uses only clear-text columns (custody, type, findings summary):
#              it decrypts no capture at all, and so it opens fast even with
#              thousands of captures.
#
#              No Linux dependency (pwd, eBPF): the tests run on
#              any platform.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import calendar
import datetime
import html
import statistics
from collections import Counter, defaultdict, deque

from src.core.findings import (SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL)
from src.core.risk import CORES
from src.core import i18n
from src.core.i18n import t

# Display order of the bar, from most to least severe. Info is out on
# purpose: it is inventory, shows in every capture and separates nothing.
SEVERIDADES = (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW)
SIGLA = {SEV_CRITICAL: "C", SEV_HIGH: "A", SEV_MEDIUM: "M", SEV_LOW: "B"}
SIGLA_EN = {SEV_CRITICAL: "C", SEV_HIGH: "H", SEV_MEDIUM: "M", SEV_LOW: "L"}
NOME = {SEV_CRITICAL: "Critico", SEV_HIGH: "Alto", SEV_MEDIUM: "Medio",
        SEV_LOW: "Baixo"}

# Severities that count for "changed", "off pattern" and for splitting groups.
# Low is left out for the same reason as the alert rule (F-261): it is routine
# activity and varies all the time. Measured on 2026-10-10 on day 10/09 of .161:
# with Low going from 4 to 23 between consecutive captures, 99 of ~150 captures
# came out "off pattern" and 22 "changed", and the marker stopped separating.
# Low stays in the bar; it just does not trigger a marker.
RELEVANTES = (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM)

# Gap: interval between two captures of the same host larger than this multiple
# of the typical interval of that host, with a floor so normal variation
# of a few seconds is not flagged.
MULTIPLO_LACUNA = 3
PISO_LACUNA_S = 120
# [F-274] The typical interval is the median of the LAST intervals of the host, and
# not of the whole loaded period. Measured on 2026-10-10: with the month
# dominated by captures every ~35 s, the median stayed at 35 s and, after
# the agent moved to idle mode (one capture every 300 s), EVERY capture
# came out as a gap. With the recent window, the cadence change marks the
# first captures (the change happened) and stops when the new cadence becomes
# the majority. With fewer than LACUNA_MINIMO intervals there is no typical value, and the mark
# does not light up.
JANELA_INTERVALOS = 5
LACUNA_MINIMO = 3

# [F-265] Host pattern: the most common total of Medium or higher findings in the
# captures of the LAST 24 HOURS before each capture. Until 2026-10-10 it was the
# most common of the whole month, and the first CLEAN captures of .161, right
# after removing planted artifacts, came out "off pattern" because the month
# was still dominated by the earlier state. A recent pattern follows the
# host state change. With fewer than PADRAO_MINIMO captures in the window there is no
# pattern to compare, and the mark does not light up.
JANELA_PADRAO_S = 24 * 3600
PADRAO_MINIMO = 3
# [F-275] The 24 h window now also has a capture ceiling. Measured on
# 2026-10-10: the previous 24 h had hundreds of ~35 s captures of the
# old state against a few 300 s captures of the new state, and the pattern stayed
# stuck to the old state the whole day, only because of the cadence. Counting
# only the last PADRAO_MAXIMO captures, the new state becomes the pattern after
# a few captures, whatever the cadence. The test scenario capture
# (capture_type chaos) is abnormal on purpose and does not enter the
# reference; it is still compared with the pattern itself.
PADRAO_MAXIMO = 12
TIPO_CENARIO = "chaos"

NOMES_MES = ("janeiro", "fevereiro", "marco", "abril", "maio", "junho",
             "julho", "agosto", "setembro", "outubro", "novembro", "dezembro")
DIAS_SEMANA = ("seg", "ter", "qua", "qui", "sex", "sab", "dom")


def _local(ts):
    """[F-775] Local time of an instant; one the system cannot represent goes to the start of the epoch."""
    try:
        return datetime.datetime.fromtimestamp(ts)
    except (OverflowError, OSError, ValueError, TypeError):
        return datetime.datetime.fromtimestamp(0)


def _end(url):
    """[F-768] Address ready for an attribute, whatever the function that built it received."""
    return html.escape(str(url), quote=True)


def _num(valor):
    """Tolerant integer: a summary from another version does not bring the screen down."""
    try:
        return int(valor or 0)
    except (TypeError, ValueError):
        return 0


def preparar(linhas, nomes=None):
    """
    Enriches each capture with what the calendar needs.

    PARAMETER linhas: dicts with id, agent_uuid, collected_at, captured_at,
              capture_type and findings_summary (as returned by
              DatabaseManager.get_calendar_rows).
    PARAMETER nomes: {agent_uuid: hostname}, for display.
    Returns the list sorted by capture instant, each item with: sev
    (counts by severity, without Info), total, atraso, mudou, fora_do_padrao,
    lacuna_antes and captura_estimada (True when the capture date did not come from
    custody and the collection date was used).
    """
    nomes = nomes or {}
    itens = []
    for ln in linhas or []:
        resumo = ln.get("findings_summary") or {}
        sev = {s: _num(resumo.get(s)) for s in SEVERIDADES}
        coletado = ln.get("collected_at")
        capturado = ln.get("captured_at")
        estimada = capturado is None
        if estimada:
            capturado = coletado
        itens.append({
            "id": ln.get("id"),
            "agent_uuid": ln.get("agent_uuid"),
            "host": nomes.get(ln.get("agent_uuid")) or ln.get("agent_uuid"),
            "captured_at": float(capturado or 0),
            "collected_at": float(coletado or 0),
            "captura_estimada": estimada,
            "atraso": (float(coletado) - float(capturado)
                       if coletado is not None and not estimada else None),
            "capture_type": ln.get("capture_type"),
            "sev": sev,
            "total": sum(sev.values()),
            "relevante": tuple(sev[s] for s in RELEVANTES),
            "total_relevante": sum(sev[s] for s in RELEVANTES),
            "mudou": False,
            "fora_do_padrao": False,
            "lacuna_antes": False,
            "anterior_sev": None,
            "padrao": None,
            "padrao_n": 0,
            "lacuna_s": None,
        })
    itens.sort(key=lambda i: i["captured_at"])

    por_host = defaultdict(list)
    for item in itens:
        por_host[item["agent_uuid"]].append(item)
    for capturas in por_host.values():
        recentes = deque(maxlen=JANELA_INTERVALOS)
        anterior = None
        janela = deque()
        contagem = Counter()
        for c in capturas:
            # Sliding window of the 24 h before THIS capture, with the
            # counter kept incrementally (months of captures every ~40 s
            # cannot cost a scan per capture).
            while janela and (len(janela) > PADRAO_MAXIMO - 1
                              or c["captured_at"] - janela[0]["captured_at"]
                              > JANELA_PADRAO_S):
                velha = janela.popleft()
                contagem[velha["total_relevante"]] -= 1
                if not contagem[velha["total_relevante"]]:
                    del contagem[velha["total_relevante"]]
            if len(janela) >= PADRAO_MINIMO:
                # A tie goes to the lower one, which is the conservative reading ("the
                # normal is to have less").
                maior = max(contagem.values())
                c["padrao"] = min(t for t, n in contagem.items() if n == maior)
                c["padrao_n"] = len(janela)
                c["fora_do_padrao"] = c["total_relevante"] != c["padrao"]
            if c["capture_type"] != TIPO_CENARIO:
                janela.append(c)
                contagem[c["total_relevante"]] += 1
            if anterior is not None:
                c["anterior_sev"] = anterior["sev"]
                c["mudou"] = c["relevante"] != anterior["relevante"]
                intervalo = c["captured_at"] - anterior["captured_at"]
                if len(recentes) >= LACUNA_MINIMO:
                    tipico = statistics.median(recentes)
                    limite = max(PISO_LACUNA_S, MULTIPLO_LACUNA * tipico)
                    c["lacuna_antes"] = intervalo > limite
                c["lacuna_s"] = intervalo if c["lacuna_antes"] else None
                recentes.append(intervalo)
            anterior = c
    return itens


def _dia(ts):
    return _local(ts).date()


def resumir_dias(itens):
    """
    Aggregates captures by day (local date of the CAPTURE).

    Per day: captures, hosts, worst composition (the maximum of each severity
    among the captures of the day), types, how many changed, how many are off pattern,
    gaps, hosts with something to look at (changed or off pattern) and the largest delay.
    """
    dias = {}
    for it in itens:
        d = _dia(it["captured_at"])
        r = dias.setdefault(d, {
            "capturas": 0, "hosts": set(), "pior": {s: 0 for s in SEVERIDADES},
            "tipos": Counter(), "mudou": 0, "fora": 0, "lacunas": 0,
            "hosts_atencao": set(), "atraso_max": None})
        r["capturas"] += 1
        r["hosts"].add(it["agent_uuid"])
        for s in SEVERIDADES:
            r["pior"][s] = max(r["pior"][s], it["sev"][s])
        r["tipos"][it["capture_type"] or "?"] += 1
        r["mudou"] += 1 if it["mudou"] else 0
        r["fora"] += 1 if it["fora_do_padrao"] else 0
        r["lacunas"] += 1 if it["lacuna_antes"] else 0
        if it["mudou"] or it["fora_do_padrao"]:
            r["hosts_atencao"].add(it["agent_uuid"])
        if it["atraso"] is not None:
            r["atraso_max"] = max(r["atraso_max"] or 0, it["atraso"])
    return dias


def severidade_mais_alta(composicao):
    """First severity with a count, in order of severity; or None."""
    for s in SEVERIDADES:
        if composicao.get(s):
            return s
    return None


def _faixa(composicao, largura=100, contexto=""):
    """
    Stacked bar by severity, with the counts written.

    Each piece says in full what it counts on mouse hover ("Critico: 3
    achados"): the letter alone was a code only its author understood.

    PARAMETER contexto: complement of the hint, for example "in the worst capture of the
              day".
    """
    total = sum(composicao.values())
    if not total:
        return ("<div class='cal-faixa vazia' title='Nenhum achado Baixo ou "
                "acima'>nada encontrado</div>")
    partes = []
    for s in SEVERIDADES:
        n = composicao.get(s, 0)
        if n:
            partes.append("<span style='flex:%d;background:%s' title='%s: %d "
                          "achado(s)%s'>%s%d</span>"
                          % (n, CORES[s], NOME[s], n,
                             (" " + contexto) if contexto else "",
                             siglas()[s], n))
    return ("<div class='cal-faixa' style='width:%d%%'>%s</div>"
            % (largura, "".join(partes)))


def _fmt_hora(ts):
    return _local(ts).strftime("%H:%M:%S")


def fmt_atraso(seg):
    if seg is None:
        return "nao medido"
    if seg < 120:
        return "%ds" % round(seg)
    if seg < 7200:
        return "%dmin" % round(seg / 60)
    return "%.1fh" % (seg / 3600.0)


CSS = (
    ".cal-nav{display:flex;align-items:center;gap:14px;margin:4px 0 14px}"
    ".cal-nav a{color:var(--cyn);text-decoration:none}"
    ".cal-grade{display:grid;grid-template-columns:repeat(7,1fr);gap:6px}"
    ".cal-sem{color:#949494;font-size:10px;text-transform:uppercase;"
    "text-align:center}"
    ".cal-dia{background:var(--drk);border:1px solid #333;border-left-width:4px;"
    "border-radius:4px;padding:6px;min-height:78px;font-size:11px;color:#bbb;"
    "text-decoration:none;display:block}"
    ".cal-dia:hover{border-color:var(--cyn)}"
    ".cal-dia.fora{opacity:.25}"
    ".cal-dia.sel{outline:2px solid var(--cyn)}"
    ".cal-num{font-size:13px;color:#ddd}"
    ".cal-faixa{display:flex;height:14px;margin:4px 0;border-radius:2px;"
    "overflow:hidden;font-size:9px;color:#111;font-weight:bold}"
    ".cal-faixa span{display:flex;align-items:center;justify-content:center;"
    "min-width:24px;padding:0 2px}"
    ".cal-faixa.vazia{color:#949494;font-weight:normal}"
    ".cal-marca{display:inline-block;margin-right:6px}"
    ".cal-delta{color:#4ec9b0}.cal-desvio{color:#ffd166}"
    ".cal-lacuna{color:#ff6b6b}"
    ".cal-legenda{font-size:11px;color:#888;margin:4px 0 8px;line-height:1.7}"
    # [F-532] A busy hour needs some 90 px for the four severities: 24 in a single row went past
    # the window, and the whole page scrolled sideways. Two rows of 12 fit in 1280.
    ".cal-horas{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:3px;"
    "margin:10px 0}"
    "@media (min-width:2200px){.cal-horas{grid-template-columns:repeat(24,minmax(0,1fr))}}"
    "@media (max-width:760px){.cal-horas{grid-template-columns:repeat(4,minmax(0,1fr))}}"
    ".cal-hora{background:var(--drk);border:1px solid #333;border-top-width:4px;"
    "border-radius:3px;padding:3px;font-size:10px;color:#bbb;"
    "text-decoration:none;text-align:center;display:block}"
    # [F-276] In the hour cell the narrow piece shrank until it cut the
    # letter ("C1" became a dash). Each piece takes at least its own
    # text. [F-532] What does not fit goes to a second row: a number cut at the
    # edge of the cell (373 shown as 37) reads as another number.
    ".cal-hora .cal-faixa{flex-wrap:wrap;height:auto}.cal-hora .cal-faixa span{height:14px}"
    ".cal-hora .cal-faixa span{min-width:max-content;flex-shrink:0}"
    ".cal-hora.sel{outline:2px solid var(--cyn)}"
    # Buttons drawn like those of the Manager screen, and not underlined links.
    ".cal-btn{color:var(--cyn);text-decoration:none;border:1px solid #2f4f4a;"
    "border-radius:4px;padding:2px 9px;font-size:11px;white-space:nowrap;"
    "margin-right:4px;display:inline-block}"
    ".cal-btn:hover{background:#222;color:#fff;border-color:var(--cyn)}"
    ".cal-detalhe{color:#999;font-size:11px;margin-top:2px}"
    ".cal-titulo{display:flex;align-items:center;gap:8px}"
)


def bolha(titulo, conteudo):
    """
    The help "?", drawn like the other screens (class .ajuda, whose
    style comes in every server page). It lives here so the calendar does not
    depend on the controller.
    """
    # [AUD-129] Same behavior as the "?" of the other screens: opens on click,
    # Enter or Space, and closes with the X or Esc (functions of JS_AJUDA).
    return ("<span class='ajuda'><span class='icone' role='button' tabindex='0' "
            "aria-expanded='false' title='Ajuda' onclick=\"alternarAjuda(this)\" "
            "onkeydown=\"teclaAjuda(event, this)\">?</span>"
            "<span class='balao' role='dialog'>"
            "<span class='fechar-ajuda' role='button' tabindex='0' title='Fechar' "
            "onclick=\"alternarAjuda(this.closest('.ajuda').firstChild, false)\" "
            "onkeydown=\"if(event.key==='Enter'||event.key===' '){event.preventDefault();"
            "alternarAjuda(this.closest('.ajuda').firstChild, false);}\""
            ">&#10005;</span>"
            "<b style='color:#4ec9b0;font-size:11px'>%s"
            "</b><div style='font-size:11px;color:#bbb;line-height:1.6;"
            "margin-top:6px'>%s</div></span></span>"
            % (html.escape(titulo), conteudo))


def siglas():
    """[F-532] Letter of each severity in the language of the screen."""
    return SIGLA_EN if i18n.atual() == i18n.EN else SIGLA


def _cores_e_letras():
    """Color and letter of each severity, in the order of the legends."""
    letras = siglas()
    return tuple(v for s in (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW) for v in (CORES[s], letras[s]))


def ajuda_faixa():
    """Text of the "?" that explains the strip."""
    return (
        "Cada cor e uma severidade, com a letra e a quantidade: "
        "<b style='color:%s'>%s</b> critico, <b style='color:%s'>%s</b> alto, "
        "<b style='color:%s'>%s</b> medio, <b style='color:%s'>%s</b> baixo. Info "
        "fica de fora: e inventario e aparece em toda captura. A borda do dia (ou "
        "da hora) tem a cor da severidade mais alta presente."
        % _cores_e_letras())


AJUDA_MARCAS = (
    "<b class='cal-delta'>mudou</b>: a captura tem achados Medio ou acima "
    "diferentes da captura anterior do mesmo host. "
    "<b class='cal-desvio'>fora do padrao</b>: o total de achados Medio ou "
    "acima difere do valor mais comum nas ultimas capturas daquele host "
    "(ate doze, nas 24 horas anteriores, sem as do cenario de teste, e com "
    "pelo menos tres para comparar). "
    "<b class='cal-lacuna'>lacuna</b>: o intervalo desde a captura anterior foi "
    "bem maior que o tipico recente do host (agente parado, host desligado "
    "ou entrega interrompida); quando a cadencia muda, como ao passar ao "
    "modo ocioso, so as primeiras capturas da cadencia nova sao marcadas. "
    "Achados Baixos variam com a atividade normal e "
    "nao disparam nenhuma destas marcas.")


def resumo_das_siglas():
    """
    [UX-027] How to read the calendar, at the top of the screen: the abbreviations and marks that
    used to show only inside the "?".
    """
    return (
        "<div class='cal-resumo' style='background:#1a1a1a;border-left:3px solid "
        "#4ec9b0;padding:8px 14px;color:#bbb;font-size:12px;line-height:1.6;"
        "margin:8px 0 12px'><b style='color:#ddd'>Como ler:</b> cada dia mostra as "
        "capturas e os achados delas por severidade, com a letra e a quantidade "
        "(<b style='color:%s'>%s</b> critico, <b style='color:%s'>%s</b> alto, "
        "<b style='color:%s'>%s</b> medio, <b style='color:%s'>%s</b> baixo; A15 sao 15 "
        "achados altos). <b>cen</b> marca captura do cenario de teste. "
        "<span class='cal-delta'>mudou</span>: achados Medio ou acima diferentes da "
        "captura anterior do mesmo host. <span class='cal-desvio'>&ne; fora do "
        "padrao</span>: total de achados diferente do comum no host. "
        "<span class='cal-lacuna'>lacuna</span>: intervalo bem maior que o tipico. "
        "<b>Capturado</b> e o instante no agente; <b>Coletado</b>, quando o servidor "
        "recebeu.</div>"
        % _cores_e_letras())


def _marcas(r):
    """Day counters in words: changed, off pattern, gaps."""
    saida = ""
    if r["mudou"]:
        saida += ("<div class='cal-delta' title='Capturas com achados Medio ou "
                  "acima diferentes da anterior do mesmo host'>%d mudaram</div>"
                  % r["mudou"])
    if r["fora"]:
        saida += ("<div class='cal-desvio' title='Capturas cujo total de achados "
                  "Medio ou acima difere do mais comum do host'>%d fora do "
                  "padrao</div>" % r["fora"])
    if r["lacunas"]:
        saida += ("<div class='cal-lacuna' title='Intervalos sem captura bem "
                  "maiores que o tipico do host'>%d lacuna(s)</div>"
                  % r["lacunas"])
    return saida


def _grade(ano, mes, dias, link_mes, celula, legenda, dia_sel=None,
           vazio="sem captura"):
    """
    Month grid, shared by both calendars (captures and findings): the same
    colors and the same reading in both, as requested.

    PARAMETER celula: function(date, resumo_do_dia) -> (cor_da_borda, url,
              html_interno, dica). Called only for days with data.
    """
    anterior = (ano - 1, 12) if mes == 1 else (ano, mes - 1)
    proximo = (ano + 1, 1) if mes == 12 else (ano, mes + 1)
    saida = ("<div class='cal-nav'><a href='%s'>&#9664;</a>"
             "<b style='font-size:15px'>%s</b>"
             "<a href='%s'>&#9654;</a></div>"
             % (_end(link_mes(*anterior)), t("%s de %d") % (t(NOMES_MES[mes - 1]), ano),
                _end(link_mes(*proximo))))
    # [UX-037] Legend and help above the grid: in the footer the help balloon
    # was cut by the bottom edge of the window.
    ajuda = bolha("Como ler o calendario",
                  ajuda_faixa() + "<br><br>" + AJUDA_MARCAS)
    saida += ("<div class='cal-legenda cal-titulo'>%s<span>%s</span></div>" % (ajuda, legenda))
    saida += "<div class='cal-grade'>"
    saida += "".join("<div class='cal-sem'>%s</div>" % t(d) for d in DIAS_SEMANA)
    for semana in calendar.Calendar(firstweekday=0).monthdatescalendar(ano, mes):
        for d in semana:
            r = dias.get(d)
            classes = "cal-dia" + ("" if d.month == mes else " fora")
            classes += " sel" if d == dia_sel else ""
            if not r:
                saida += ("<div class='%s' style='border-left-color:#333'>"
                          "<div class='cal-num'>%d</div>"
                          "<div style='color:#949494'>%s</div></div>"
                          % (classes, d.day, vazio))
                continue
            cor, url, interno, dica = celula(d, r)
            saida += ("<a class='%s' href='%s' style='border-left-color:%s' "
                      "title='%s'><div class='cal-num'>%d</div>%s</a>"
                      % (classes, _end(url), cor, dica, d.day, interno))
    saida += "</div>"
    return saida


def _cor_borda(composicao):
    """Color of the highest severity present; gray when there is none."""
    alta = severidade_mais_alta(composicao)
    return CORES.get(alta, "#444") if alta else "#444"


LEGENDA_CORES = ("Borda: severidade mais alta do dia. Faixa: composicao por "
                 "severidade (C critico, A alto, M medio, B baixo; Info fica "
                 "fora). ")


def render_mes(ano, mes, dias, link_dia, link_mes, geral, dia_sel=None):
    """
    Calendar of CAPTURES AND COLLECTIONS.

    PARAMETER dias: result of resumir_dias.
    PARAMETER link_dia: function(date) -> URL of the day.
    PARAMETER link_mes: function(ano, mes) -> URL of the month.
    PARAMETER geral: True in the all-hosts view (the cell says how many
              hosts had something to look at).
    """
    def celula(d, r):
        # [AUD-228] Singular for one host ("1 hosts" before).
        hosts = ((" &middot; %d host" if len(r["hosts"]) == 1 else " &middot; %d hosts")
                 % len(r["hosts"])) if geral else ""
        atencao = ""
        if geral and r["hosts_atencao"]:
            atencao = ("<div style='color:#ffd166'>%d host(s) a olhar</div>"
                       % len(r["hosts_atencao"]))
        # [AUD-215] The count is translated here: together with the hosts, the text
        # node matches no catalogue key.
        interno = ("<div>%s%s</div>%s%s%s"
                   % (t("%d capturas") % r["capturas"], hosts,
                      _faixa(r["pior"], contexto="na pior captura do dia"),
                      _marcas(r), atencao))
        return (_cor_borda(r["pior"]), link_dia(d), interno,
                "Composicao da pior captura do dia; clique para listar as "
                "capturas")
    # [UX-031] The reading of the abbreviations is already at the top of the screen (resumo_das_siglas);
    # only the help "?" stays in the footer.
    return _grade(ano, mes, dias, link_mes, celula, "", dia_sel)


# Event type of findings and of the capture, as stored by EventStore.
EV_ACHADO = "finding.raised"
EV_CAPTURA = "capture.taken"


def _resumir_achados(eventos, chave_tempo):
    """
    Aggregates events by a time key (day or hour) for the findings
    calendar: distinct findings by severity, new ones, other events,
    captures and hosts. "New" is the first time, in the received sequence, that
    that host shows that finding. A row of the summary ([F-529]) stands for
    "quantos" events; an event stands for one.
    """
    ordem = {sv: i for i, sv in enumerate(reversed(SEVERIDADES))}
    ja_visto = set()
    saida = {}
    for ev in eventos or []:
        k = chave_tempo(float(ev.get("corrected_ts") or 0))
        r = saida.setdefault(k, {"achados": {}, "novos": 0, "descobertas": 0,
                                 "capturas": 0, "eventos": 0, "hosts": set(),
                                 "hosts_atencao": set()})
        quantos = ev.get("quantos", 1)
        r["eventos"] += quantos
        r["hosts"].add(ev.get("agent_uuid"))
        tipo = ev.get("type")
        if tipo == EV_CAPTURA:
            r["capturas"] += quantos
            continue
        if tipo != EV_ACHADO:
            r["descobertas"] += quantos
            continue
        sev = ev.get("severity")
        if sev not in SEVERIDADES:
            continue
        chave = (ev.get("agent_uuid"), ev.get("subject"))
        atual = r["achados"].get(chave)
        if atual is None or ordem[sev] > ordem[atual]:
            r["achados"][chave] = sev
        if chave not in ja_visto:
            ja_visto.add(chave)
            r["novos"] += 1
            r["hosts_atencao"].add(ev.get("agent_uuid"))
    for r in saida.values():
        r["composicao"] = {sv: 0 for sv in SEVERIDADES}
        for sev in r["achados"].values():
            r["composicao"][sev] += 1
    return saida


def render_horas_achados(eventos_do_dia, link_hora, hora_sel=None):
    """
    [F-258] 24-hour bar in the event list of a day, drawn like the
    bar of the capture calendar. Requested on 2026-10-10: "pode
    colocar nessa tela aquela mesma barra de filtro de hora?". It reduces the cut
    at 1500 events, but does not remove it: measured the same day, the 18h hour of
    .161 had 3140 events, 1367 of them the same finding re-emitted at every
    capture. Grouping the repeated event in the list is what solves it (F-266).

    PARAMETER eventos_do_dia: dicts of EventStore.rows_for_calendar of the day.
    PARAMETER link_hora: function(hour or None) -> URL; None goes back to the whole day.
    """
    horas = _resumir_achados(
        eventos_do_dia, lambda ts: _local(ts).hour)
    saida = ("<div class='cal-titulo' style='margin-top:6px'><b>Horas do "
             "dia</b> %s</div><div class='cal-horas'>"
             % bolha("Horas do dia", "Cada coluna e uma hora: quantos eventos "
                     "houve, a faixa dos achados distintos daquela hora (o "
                     "mesmo achado do mesmo host conta uma vez) e quantos "
                     "achados apareceram pela primeira vez no dia. Clique numa "
                     "hora para ver so ela.<br><br>"
                     + ajuda_faixa()))
    for h in range(24):
        r = horas.get(h)
        sel = " sel" if h == hora_sel else ""
        if not r:
            saida += ("<div class='cal-hora%s' style='border-top-color:#333'>"
                      "<b>%02dh</b><div style='color:#949494'>sem evento</div></div>"
                      % (sel, h))
            continue
        novos = ("<span class='cal-delta' title='%d achado(s) vistos pela "
                 "primeira vez no dia'>novos %d</span>"
                 % (r["novos"], r["novos"])) if r["novos"] else ""
        saida += ("<a class='cal-hora%s' href='%s' style='border-top-color:%s' "
                  "title='Clique para listar so esta hora'><b>%02dh</b>"
                  "<div title='%d evento(s) nesta hora'>%d</div>%s"
                  "<div style='font-size:9px'>%s</div></a>"
                  % (sel, _end(link_hora(h)), _cor_borda(r["composicao"]), h,
                     r["eventos"], r["eventos"],
                     _faixa(r["composicao"],
                            contexto="distintos nesta hora"), novos))
    saida += "</div>"
    if hora_sel is not None:
        saida += ("<p><a class='cal-btn' href='%s'>&larr; dia inteiro</a></p>"
                  % _end(link_hora(None)))
    return saida


def resumir_dias_achados(eventos):
    """
    [F-258] Aggregates events per day for the FINDINGS calendar.

    Per day: DISTINCT findings (the same finding of the same host counts once in the
    day, with the highest severity seen), composition by severity of those
    findings, how many are NEW (first time that host shows that
    finding in the loaded window), discoveries (the other events, except the
    record of the capture itself), captures and hosts.

    PARAMETER eventos: dicts of EventStore.rows_for_calendar, in time order.
    """
    return _resumir_achados(eventos, _dia)


def render_mes_achados(ano, mes, dias, link_dia, link_mes, geral,
                       dia_sel=None):
    """[F-258] Calendar of FINDINGS AND DISCOVERIES, same colors as the other one."""
    def celula(d, r):
        # [AUD-228] Singular for one host ("1 hosts" before).
        hosts = ((" &middot; %d host" if len(r["hosts"]) == 1 else " &middot; %d hosts")
                 % len(r["hosts"])) if geral else ""
        marcas = ""
        if r["novos"]:
            marcas += ("<span class='cal-marca cal-delta' title='Achados que nao "
                       "tinham aparecido antes no mes exibido'>novos %d"
                       "</span>" % r["novos"])
        if r["descobertas"]:
            marcas += ("<span class='cal-marca' style='color:#888' "
                       "title='Demais eventos: processos, conexoes, arquivos, "
                       "persistencia, sessoes, comandos'>%d eventos</span>"
                       % r["descobertas"])
        atencao = ""
        if geral and r["hosts_atencao"]:
            atencao = ("<div style='color:#ffd166'>%d host(s) com achado novo"
                       "</div>" % len(r["hosts_atencao"]))
        interno = ("<div>%s%s</div>%s<div>%s</div>%s"
                   % (t("%d achados") % len(r["achados"]), hosts, _faixa(r["composicao"]), marcas,
                      atencao))
        return (_cor_borda(r["composicao"]), link_dia(d), interno,
                "Achados distintos do dia; clique para abrir a lista de "
                "eventos do dia")
    legenda = (LEGENDA_CORES + "Aqui a faixa conta os achados distintos do "
               "dia (o mesmo achado do mesmo host conta uma vez). "
               "<span class='cal-delta'>novos</span> achados que nao "
               "tinham aparecido antes no mes exibido. Clique no dia para a lista completa de eventos.")
    # The Timeline counts EVENTS: a day without events may have had a capture
    # (idle, nothing new), and "no capture" there asserted what was not
    # measured (pointed out on 2026-11-20). Captures stay on the other screen.
    return _grade(ano, mes, dias, link_mes, celula, legenda, dia_sel,
                  vazio="sem evento")


def _hora(ts):
    return _local(ts).hour


def render_horas(do_dia, link_hora, hora_sel=None):
    """
    24-hour bar of a day, with the same colors as the month.

    With one capture every ~40 s, a day has hundreds of captures: measured on
    2026-10-09, .161 had 148 on that day alone, and the whole list did not let
    the viewer find anything. The bar is the same reasoning as the month, one level down:
    how many captures in each hour and the composition of the worst of them.

    PARAMETER link_hora: function(hour or None) -> URL; None goes back to the whole day.
    """
    por_hora = defaultdict(list)
    for it in do_dia:
        por_hora[_hora(it["captured_at"])].append(it)
    saida = ("<div class='cal-titulo' style='margin-top:10px'><b>Horas do "
             "dia</b> %s</div><div class='cal-horas'>"
             % bolha("Horas do dia", "Cada coluna e uma hora: quantas capturas "
                     "houve, a faixa da pior delas e as marcas (<b>&Delta;</b> mudaram, "
                     "<b>&ne;</b> fora do padrao, cen cenario de teste). Clique numa "
                     "hora para listar so ela.<br><br>" + ajuda_faixa()))
    for h in range(24):
        caps = por_hora.get(h)
        sel = " sel" if h == hora_sel else ""
        if not caps:
            saida += ("<div class='cal-hora%s' style='border-top-color:#333'>"
                      "<b>%02dh</b><div style='color:#949494'>sem captura</div></div>"
                      % (sel, h))
            continue
        pior = {s: max(c["sev"][s] for c in caps) for s in SEVERIDADES}
        mudou = sum(1 for c in caps if c["mudou"])
        fora = sum(1 for c in caps if c["fora_do_padrao"])
        cenario = sum(1 for c in caps if c["capture_type"] == "chaos")
        extra = ""
        if mudou:
            extra += ("<span class='cal-delta' title='%d captura(s) com achados "
                      "Medio ou acima diferentes da anterior'>&Delta;%d</span> "
                      % (mudou, mudou))
        if fora:
            extra += ("<span class='cal-desvio' title='%d captura(s) fora do "
                      "padrao do host'>&ne;%d</span> " % (fora, fora))
        if cenario:
            extra += ("<span style='color:#ffd166' title='%d captura(s) de "
                      "cenario de teste'>cen %d</span>" % (cenario, cenario))
        saida += ("<a class='cal-hora%s' href='%s' style='border-top-color:%s' "
                  "title='Clique para listar so esta hora'><b>%02dh</b>"
                  "<div>%d</div>%s<div style='font-size:9px'>%s</div></a>"
                  % (sel, _end(link_hora(h)), _cor_borda(pior), h, len(caps),
                     _faixa(pior, contexto="na pior captura desta hora"),
                     extra))
    saida += "</div>"
    if hora_sel is not None:
        saida += ("<p><a href='%s'>&larr; dia inteiro</a></p>"
                  % _end(link_hora(None)))
    return saida


def _peso(c):
    """Order of severity of a capture: critical first, then high, medium, low."""
    return tuple(c["sev"][sv] for sv in SEVERIDADES)


def destaques_do_dia(do_dia, selo, link_captura, link_diff=None):
    """
    [F-253] (D-070) The most severe capture of the day, at the top, and each test
    scenario of the day, with its report and the comparison with the capture
    before it. do_dia: the captures of the day, in capture order.
    """
    if not do_dia:
        return ""
    pior = max(do_dia, key=_peso)
    partes = []
    if any(_peso(pior)):
        partes.append("<div class='cal-mais-grave'><b>Captura mais grave do dia:</b> %s, %s %s %s "
                      "<a class='cal-btn' href='%s'>relatorio</a></div>"
                      % (html.escape(str(pior["host"])), _fmt_hora(pior["captured_at"]), _faixa(pior["sev"]),
                         selo(pior["capture_type"]), _end(link_captura(pior["agent_uuid"], pior["id"]))))
    for c in do_dia:
        if c["capture_type"] != "chaos":
            continue
        antes = [x for x in do_dia if x["agent_uuid"] == c["agent_uuid"] and x["capture_type"] != "chaos"
                 and x["captured_at"] < c["captured_at"]]
        comparar = ""
        if antes and link_diff:
            comparar = ("<a class='cal-btn' href='%s'>comparar com antes do cenario</a>"
                        % _end(link_diff(c["agent_uuid"], antes[-1]["id"], c["id"])))
        partes.append("<div class='cal-cenario-do-dia'><b>Cenario de teste neste dia:</b> %s, %s %s "
                      "<a class='cal-btn' href='%s'>relatorio do cenario</a>%s</div>"
                      % (html.escape(str(c["host"])), _fmt_hora(c["captured_at"]), _faixa(c["sev"]),
                         _end(link_captura(c["agent_uuid"], c["id"])), comparar))
    if not partes:
        return ""
    return ("<div class='cal-destaques' style='background:#1e1e1e;border-left:3px solid #ff9f43;"
            "padding:8px 14px;margin:8px 0;font-size:12px'>%s</div>" % "".join(partes))


# [F-532] Captures each group of the whole day opens in full. With 16,875 captures on one
# day the hidden rows were 14 of the 14.5 MB of the page; the chosen hour lists all.
CAPTURAS_POR_GRUPO = 20


def render_lista_do_dia(dia, itens, selo, link_captura, hora=None,
                        link_hora=None, link_eventos=None, link_diff=None):
    """
    Captures of a day, grouped by host, with the hour bar at the top.

    PARAMETER selo: function(capture_type) -> HTML of the type seal.
    PARAMETER link_captura: function(agent_uuid, id) -> report URL.
    PARAMETER hora: if given (0 to 23), lists only the captures of that hour.
    PARAMETER link_hora: function(hour or None) -> URL; without it, there is no bar.
    PARAMETER link_eventos: function(agent_uuid, id) -> URL of the event list
              of that capture in the Timeline.
    PARAMETER link_diff: function(agent_uuid, id_a, id_b) -> URL of the comparison;
              with it, each row gets "comparar com a anterior" (F-495).
    """
    do_dia = [i for i in itens if _dia(i["captured_at"]) == dia]
    if not do_dia:
        return "<p style='color:#888'>Nenhuma captura em %s.</p>" % dia
    do_dia.sort(key=lambda i: i["captured_at"])
    anterior_de = {}
    ultima_do_host = {}
    for it in do_dia:
        anterior_de[it["id"]] = ultima_do_host.get(it["agent_uuid"])
        ultima_do_host[it["agent_uuid"]] = it["id"]
    faixa_horas = render_horas(do_dia, link_hora, hora) if link_hora else ""
    faixa_horas += destaques_do_dia(do_dia, selo, link_captura, link_diff)
    if hora is not None:
        do_dia = [i for i in do_dia if _hora(i["captured_at"]) == hora]
    por_host = defaultdict(list)
    for it in do_dia:
        por_host[it["host"]].append(it)
    saida = faixa_horas + ("<h3 style='font-weight:300'>Capturas de %s%s</h3>"
                           % (dia.strftime("%d/%m/%Y"),
                              (", %02dh" % hora) if hora is not None else ""))
    for host in sorted(por_host, key=lambda h: str(h)):
        caps = por_host[host]
        grupos = agrupar_iguais(caps)
        saida += ("<h4 style='margin:14px 0 4px;color:#4ec9b0'>%s "
                  "<span style='color:#949494;font-weight:normal'>(%d capturas em "
                  "%d grupos)</span></h4>"
                  % (html.escape(str(host)), len(caps), len(grupos)))
        saida += ("<table><tr><th>Capturado</th><th>Coletado</th>"
                  "<th title='Coletado menos capturado: quanto a captura levou "
                  "para chegar ao servidor'>Atraso da coleta</th>"
                  "<th>Tipo</th><th>Achados</th><th><span class='cal-titulo'>"
                  "Marcas %s</span></th><th></th></tr>"
                  % bolha("Marcas", AJUDA_MARCAS))
        for grupo in grupos:
            if len(grupo) == 1:
                saida += _linha_captura(grupo[0], selo, link_captura,
                                        link_eventos, link_diff, anterior_de.get(grupo[0]["id"]))
                continue
            primeira, ultima = grupo[0], grupo[-1]
            atrasos = [c["atraso"] for c in grupo if c["atraso"] is not None]
            baixos = [c["sev"][SEV_LOW] for c in grupo]
            pior = {sv: max(c["sev"][sv] for c in grupo) for sv in SEVERIDADES}
            variacao = ("" if min(baixos) == max(baixos) else
                        "<div class='cal-detalhe'>Baixo de %d a %d</div>"
                        % (min(baixos), max(baixos)))
            saida += ("<tr class='item cal-grupo'><td>%s a %s</td><td>varios</td>"
                      "<td>%s</td><td>%s</td><td style='width:220px'>%s</td>"
                      "<td>%s<b>%d capturas iguais</b>%s</td>"
                      "<td style='white-space:nowrap'>"
                      "<a class='cal-btn' href='%s'>primeira</a>"
                      "<a class='cal-btn' href='%s'>ultima</a></td></tr>"
                      % (_fmt_hora(primeira["captured_at"]),
                         _fmt_hora(ultima["captured_at"]),
                         "&le; %s" % fmt_atraso(max(atrasos)) if atrasos else "nao medido",
                         selo(primeira["capture_type"]),
                         _faixa(pior, contexto="no maximo do grupo"),
                         _marcas_captura(primeira), len(grupo), variacao,
                         _end(link_captura(primeira["agent_uuid"], primeira["id"])),
                         _end(link_captura(ultima["agent_uuid"], ultima["id"]))))
            listadas = grupo if hora is not None or not link_hora else grupo[:CAPTURAS_POR_GRUPO]
            internas = "".join(_linha_captura(c, selo, link_captura,
                                              link_eventos, link_diff, anterior_de.get(c["id"]))
                               for c in listadas)
            if len(listadas) < len(grupo):
                internas += ("<tr><td colspan='7' style='color:#949494'>%s</td></tr>"
                             % html.escape(t("Mais %d captura(s) neste grupo: escolha uma hora na faixa de horas "
                                             "para listar todas.") % (len(grupo) - len(listadas))))
            saida += ("<tr><td colspan='7' style='padding:0 10px 6px'>"
                      "<details><summary style='cursor:pointer;color:#888;"
                      "font-size:11px'>ver as %d capturas</summary>"
                      "<table>%s</table></details></td></tr>"
                      % (len(grupo), internas))
        saida += "</table>"
    return saida


def agrupar_iguais(caps):
    """
    Consecutive captures of the same host with the same reading become a group.

    Requested on 2026-10-09 looking at the day list: 144 identical rows
    (C2 A2 B2) every ~36 s, and "esta confuso". Same reading =
    same Medium or higher findings, same type and same off-pattern
    mark. Low does not split a group (it varies with normal activity) and shows
    in the group as a range. A capture that CHANGED, or that comes after a GAP, always opens
    a new group: what changes is never hidden inside a sequence.

    PARAMETER caps: captures of ONE host, in capture order.
    """
    grupos = []
    for c in caps:
        if grupos:
            ref = grupos[-1][0]
            igual = (c["relevante"] == ref["relevante"]
                     and c["capture_type"] == ref["capture_type"]
                     and c["fora_do_padrao"] == ref["fora_do_padrao"]
                     and not c["mudou"] and not c["lacuna_antes"])
            if igual:
                grupos[-1].append(c)
                continue
        grupos.append([c])
    return grupos


def _diferenca(antes, depois):
    """'Alto 2->4, Critico 2->3' with the Medium+ severities that changed."""
    partes = []
    for sv in RELEVANTES:
        a, d = (antes or {}).get(sv, 0), depois.get(sv, 0)
        if a != d:
            partes.append("%s %d&rarr;%d" % (t(NOME[sv]), a, d))
    return ", ".join(partes)


def _marcas_captura(c):
    """
    Marks of a capture, with the DETAIL of each one: what changed, what the
    host pattern is and how long the gap lasted. Requested: the mark alone
    said something was different, but not what.
    """
    marcas = ""
    if c["mudou"]:
        marcas += ("<div><span class='cal-marca cal-delta'>&Delta; %s</span>"
                   "<span class='cal-detalhe'>%s</span></div>"
                   % (t("mudou"), _diferenca(c["anterior_sev"], c["sev"])))
    if c["fora_do_padrao"]:
        marcas += ("<div><span class='cal-marca cal-desvio'>&ne; fora do "
                   "padrao</span><span class='cal-detalhe'>%d achado(s) Medio ou "
                   "acima; o comum nas %d capturas anteriores deste host "
                   "e %d</span></div>"
                   % (c["total_relevante"], c["padrao_n"], c["padrao"]))
    if c["lacuna_antes"]:
        marcas += ("<div><span class='cal-marca cal-lacuna'>&#9888; lacuna"
                   "</span><span class='cal-detalhe'>%s sem captura antes desta"
                   "</span></div>" % fmt_atraso(c["lacuna_s"]))
    return marcas


def _linha_captura(c, selo, link_captura, link_eventos, link_diff=None, anterior=None):
    """One row of the list: one capture; with link_diff, the comparison with the previous one."""
    capt = _fmt_hora(c["captured_at"])
    if c["captura_estimada"]:
        capt = ("<span title='Captura sem data na custodia: usada a "
                "data de coleta'>%s*</span>" % capt)
    return ("<tr class='item'><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td style='width:220px'>%s</td><td>%s</td>"
            "<td style='white-space:nowrap'><a class='cal-btn' href='%s'>"
            "relatorio</a>%s%s</td></tr>"
            % (capt, _fmt_hora(c["collected_at"]),
               fmt_atraso(c["atraso"]), selo(c["capture_type"]),
               _faixa(c["sev"]), _marcas_captura(c) or "nenhuma",
               _end(link_captura(c["agent_uuid"], c["id"])),
               ("<a class='cal-btn' href='%s'>eventos</a>"
                % _end(link_eventos(c["agent_uuid"], c["id"])))
               if link_eventos else "",
               ("<a class='cal-btn atalho-comparar' href='%s'>comparar com a anterior</a>"
                % _end(link_diff(c["agent_uuid"], anterior, c["id"])))
               if link_diff and anterior else ""))


# [F-266] How many occurrences of a repeated event the row opens in full.
# An hour can have 81 repetitions; the whole list would only push the screen, and
# what matters is the range and access to the captures they came from.
REPETICOES_LISTADAS = 30


def render_repeticao(grupo, link_captura=None):
    """
    [F-266] "seen N times, from HH:MM:SS to HH:MM:SS", expandable, for an event
    repeated in the Timeline. A group of a single event gains nothing.

    PARAMETER grupo: identical events, in order (see correlation.agrupar_eventos).
    PARAMETER link_captura: function(event) -> URL of the capture it came from,
              or None.
    """
    if not grupo or len(grupo) < 2:
        return ""
    itens = []
    for ev in grupo[:REPETICOES_LISTADAS]:
        hora = _fmt_hora(ev["corrected_ts"])
        url = link_captura(ev) if link_captura else None
        itens.append("<a class='cal-btn' href='%s'>%s</a>" % (_end(url), hora)
                     if url else "<span style='margin-right:8px'>%s</span>"
                     % hora)
    resto = len(grupo) - REPETICOES_LISTADAS
    if resto > 0:
        itens.append("<span style='color:#949494'>%s</span>" % t("e mais %d") % resto)
    # [F-508] Title and summary through the catalogue: they were Portuguese on the English screen.
    return ("<details class='ev-repete' style='margin-top:3px'>"
            "<summary style='color:#ffd166;font-size:11px;cursor:pointer' title='%s'>%s"
            "</summary><div style='margin-top:4px;line-height:2'>%s</div>"
            "</details>"
            % (t("O mesmo evento (tipo, host, assunto, severidade e PID) apareceu %d vezes; a linha mostra a "
                 "primeira. Clique para ver quando, e a captura de cada vez.") % len(grupo),
               t("visto %d vezes, de %s a %s") % (len(grupo), _fmt_hora(grupo[0]["corrected_ts"]),
                                                  _fmt_hora(grupo[-1]["corrected_ts"])),
               "".join(itens)))
