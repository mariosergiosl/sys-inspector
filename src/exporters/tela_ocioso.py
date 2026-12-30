# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/tela_ocioso.py
# DESCRIPTION: Idle agent screens (section 13 of the backlog): the panel of an
#              agent (vitals, health, file alarms, network, capture
#              suggestions and escalation adjustments, C-107 to C-115) and the
#              retention screen per capture type (C-116 to C-118). Pure functions that
#              return HTML; the routes live in server_controller.py.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time

from src.core.i18n import t
from src.core.heartbeat import AJUSTES_DA_ESCALADA, efetivos

VERDE, AMBAR, VERMELHO, CINZA = "#6bcb77", "#ffd166", "#ff4d4d", "#949494"

# An alarm change stays colored for a day; then the band goes back to
# green and the row says when the last change was.
JANELA_DO_ALARME = 86400

ROTULO_DO_AJUSTE = {
    "enabled": "Escalada ligada",
    "mode": "Modo",
    "min_interval": "Intervalo minimo entre capturas de escalada (s)",
    "max_chain": "Capturas por regra em cada cadeia (o total da cadeia e o dobro)",
    "capture_duration": "Duracao de cada captura de escalada (s)",
    "recipe": "Receita",
    "load_per_cpu": "Limiar de carga (media de 5 min por CPU)",
    "disk_percent": "Limiar de ocupacao de /var (%)",
    "systemd_exemption": "Isencao do systemd na troca para root",
}

ROTULO_DA_ESCOLHA = {
    "auto": "auto: captura sozinho",
    "suggest": "suggest: so sugere, o operador decide",
    "agora": "agora: uma captura",
    "rajada": "rajada: 10 capturas de 20 s",
    "pid1": "pid1: so enquanto roda o programa do PID 1",
    "name": "name: pelo nome, mais frouxa",
    "none": "none: nenhuma isencao",
}

AVISO_SUGGEST = ("Modo suggest: o agente nao captura sozinho. Cada gatilho vira "
                 "sugestao nesta tela, e a captura so acontece se alguem pedir. "
                 "Use apenas com operador acompanhando o console o tempo todo: "
                 "sem isso, o incidente das tres da manha nao gera coleta.")


def _esc(texto):
    return (str(texto).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;"))


def _quando(ts):
    if not ts:
        return "-"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(ts)))
    except (TypeError, ValueError):
        return "-"


def _ou_traco(valor, sufixo=""):
    return "-" if valor is None else "%s%s" % (valor, sufixo)


# ------------------------------------------------------------------------------
# AGENT PANEL
# ------------------------------------------------------------------------------
def _numero(valor):
    """[AUD-128] Finite number, or None (bool, text, NaN and infinity are left out)."""
    import math
    if isinstance(valor, bool) or not isinstance(valor, (int, float)):
        return None
    return valor if math.isfinite(valor) else None


def cor_do_alarme(item, agora=None):
    """(color, text) of an alarm accumulated by the server."""
    agora = time.time() if agora is None else agora
    mudanca = item.get("mudanca")
    quando = _numero(item.get("quando")) or 0
    if mudanca and agora - quando <= JANELA_DO_ALARME:
        if mudanca in ("apareceu", "sumiu"):
            return VERMELHO, t(mudanca)
        return AMBAR, t("alterado")
    if not item.get("existe", True):
        return CINZA, t("ausente")
    return VERDE, t("inalterado")


def selo_do_ocioso(agente, agora=None):
    """
    [F-452] Badge in the host row (Hosts screen): color of the worst file alarm
    of the last 24 h, pending suggestions and age of the last heartbeat. Leads to
    /ocioso/<agente>.
    """
    agora = time.time() if agora is None else agora
    cores = [cor_do_alarme(v, agora)[0] for v in (agente.get("alarmes") or {}).values()
             if isinstance(v, dict)]
    cor = (VERMELHO if VERMELHO in cores else AMBAR if AMBAR in cores
           else VERDE if cores else CINZA)
    partes = []
    if cor == VERMELHO:
        partes.append(t("arquivo vigiado apareceu ou sumiu"))
    elif cor == AMBAR:
        partes.append(t("arquivo vigiado mudou"))
    n = len(agente.get("sugestoes") or [])
    if n:
        partes.append("%d %s" % (n, t("sugestao(oes) de captura")))
    em = _numero(agente.get("heartbeat_em"))
    # [AUD-130] Whole sentence in the catalogue: in English the age comes before "ago".
    idade = (t("heartbeat ha %s") % _idade(agora - em)) if em else t("sem heartbeat")
    texto = "; ".join(partes + [idade])
    return ("<br><a class='link-ocioso' href='/ocioso/%s' title='%s' "
            "style='color:%s;font-size:10px;text-decoration:none'>&#128147; %s%s</a>"
            % (_esc(agente.get("uuid")),
               _esc(t("Vitais, alarmes de arquivo, rede e escalada deste agente")),
               cor, _esc(texto), ""))


def _idade(segundos):
    s = max(0, int(segundos))
    if s < 120:
        return "%ds" % s
    if s < 7200:
        return "%dmin" % (s // 60)
    if s < 172800:
        return "%dh" % (s // 3600)
    return "%dd" % (s // 86400)


def bloco_alarmes(alarmes, agora=None):
    """File alarms band (C-109)."""
    if not alarmes:
        return ("<p style='color:#999'>%s</p>"
                % _esc(t("Nenhum alarme de arquivo informado ainda (agente antigo, "
                         "ou heartbeat desligado).")))
    linhas = ""
    for caminho in sorted(alarmes):
        item = alarmes[caminho] or {}
        cor, texto = cor_do_alarme(item, agora)
        ultima = (" %s %s" % (_esc(t("ultima mudanca:")), _quando(item.get("quando")))
                  if item.get("quando") else "")
        linhas += ("<tr class='item'><td><span style='display:inline-block;width:10px;"
                   "height:10px;border-radius:2px;background:%s'></span></td>"
                   "<td><code>%s</code></td><td style='color:%s'>%s</td>"
                   "<td style='color:#999;font-size:11px'>%s</td></tr>"
                   % (cor, _esc(caminho), cor, _esc(texto), ultima))
    legenda = _esc(t("Verde: inalterado desde a base. Ambar: o arquivo mudou nas "
                     "ultimas 24 h. Vermelho: apareceu ou sumiu nas ultimas 24 h. "
                     "Cinza: nao existe neste host. So o que muda vai ao servidor."))
    return ("<p style='color:#999;font-size:11px'>%s</p><table>%s</table>"
            % (legenda, linhas))


def bloco_vitais(hb):
    """Vitals and health of the agent (C-107, C-108)."""
    if not hb:
        return "<p style='color:#999'>%s</p>" % _esc(t("Sem heartbeat recebido."))
    v = hb.get("vitais") or {}
    s = hb.get("saude") or {}
    carga = v.get("carga") or [None, None, None]
    mem = v.get("memoria") or {}
    linhas = [
        (t("Recebido em"), _quando(hb.get("recebido_em"))),
        (t("Carga (1, 5, 15 min)"), "%s / %s / %s (%s CPUs)"
         % (carga[0], carga[1], carga[2], _ou_traco(v.get("cpus")))),
        (t("Memoria disponivel"), "%s de %s MB" % (
            _ou_traco(None if mem.get("disponivel_kb") is None else mem["disponivel_kb"] // 1024),
            _ou_traco(None if mem.get("total_kb") is None else mem["total_kb"] // 1024))),
        (t("Boot do host"), _quando(v.get("boot"))),
        (t("Sessoes abertas"), _ou_traco(v.get("sessoes"))),
    ]
    for ponto, d in sorted((v.get("discos") or {}).items()):
        linhas.append((t("Disco") + " " + ponto, "%s%% ocupado, %s MB livres"
                       % (_ou_traco(d.get("uso_pct")), _ou_traco(d.get("livre_mb")))))
    if hb.get("boot"):
        linhas.append((t("Ultimo boot"), t("reiniciou sem parada limpa do agente")
                       if hb["boot"] == "reboot_inesperado" else t("reinicio com parada limpa")))
    linhas += [
        (t("Fila local nao entregue"), _ou_traco(s.get("fila_pendente"))),
        (t("Captura mais antiga a entregar, ha"), _ou_traco(s.get("atraso_da_entrega"), " s")),
        (t("Capturas perdidas antes da entrega"), _ou_traco(s.get("capturas_perdidas"))),
        (t("Banco local"), _ou_traco(s.get("banco_mb"), " MB")),
        (t("Ultima captura pesada ha"), _ou_traco(s.get("idade_ultima_captura"), " s")),
        (t("Memoria do agente (RSS)"), _ou_traco(None if s.get("rss_kb") is None
                                                 else s["rss_kb"] // 1024, " MB")),
        (t("Descritores abertos do agente"), _ou_traco(s.get("descritores"))),
        (t("Falhas de entrega seguidas"), _ou_traco(s.get("falhas_de_entrega"))),
    ]
    return "<table>%s</table>" % "".join(
        "<tr class='item'><td style='color:#a0a0a0;width:40%%'>%s</td><td>%s</td></tr>"
        % (_esc(a), _esc(b)) for a, b in linhas)


def bloco_rede(serie):
    """sockstat series (C-110): TCP sockets in use, one point per heartbeat."""
    pontos = []
    for item in serie or []:
        # Defensive (AUD-113): a series row with a wrong type is ignored.
        try:
            ts, d = item
            tcp = d["rede"]["TCP"]
            inuse = tcp["inuse"]
        except (TypeError, KeyError, ValueError):
            continue
        if _numero(inuse) is not None:
            pontos.append((ts, inuse, tcp.get("tw"), tcp.get("orphan")))
    if not pontos:
        return "<p style='color:#999'>%s</p>" % _esc(t("Sem contadores de rede ainda."))
    maior = max(p[1] for p in pontos) or 1
    largura, altura = 600, 60
    passo = largura / float(max(1, len(pontos) - 1))
    traco = " ".join("%.1f,%.1f" % (i * passo, altura - (p[1] * altura / float(maior)))
                     for i, p in enumerate(pontos))
    ultimo = pontos[-1]
    return ("<svg viewBox='0 0 %d %d' style='width:100%%;max-width:600px;height:60px'"
            " role='img' aria-label='%s'><polyline fill='none' stroke='#4ec9b0' "
            "stroke-width='1.5' points='%s'/></svg>"
            "<p style='color:#999;font-size:11px'>%s</p>"
            % (largura, altura, _esc(t("Sockets TCP em uso por heartbeat")), traco,
               _esc(t("Sockets TCP em uso: ultimo %s, maior %s no periodo; TIME_WAIT %s; "
                      "orfaos %s; %d heartbeats.")
                    % (ultimo[1], maior, _ou_traco(ultimo[2]), _ou_traco(ultimo[3]),
                       len(pontos)))))


def _vezes(sugestao):
    """[F-598] How many times the rule asked for it, and the last one."""
    if not _numero(sugestao.get("quantos")):
        return ""
    return " <span style='color:#999'>(%s %s)</span>" % (
        _esc(t("%d vezes, a ultima em") % int(sugestao["quantos"])), _quando(sugestao.get("ultima")))


def bloco_sugestoes(uuid, sugestoes):
    """Capture suggestions of the suggest mode (C-113), with the capture request."""
    if not sugestoes:
        return "<p style='color:#999'>%s</p>" % _esc(t("Nenhuma sugestao pendente."))
    linhas = "".join(
        "<tr class='item'><td>%s</td><td><code>%s</code></td><td>%s</td></tr>"
        % (_quando(s.get("quando")), _esc(s.get("regra")), _esc(s.get("descricao")) + _vezes(s))
        for s in reversed(sugestoes))
    return ("<table>%s</table><div style='display:flex;gap:10px;margin-top:8px'>"
            "<form method='post' action='/cmd/collect/%s'><button class='btn' "
            "type='submit'>%s</button></form>"
            "<form method='post' action='/cmdsugestoes/%s'><button class='btn' "
            "type='submit'>%s</button></form></div>"
            % (linhas, _esc(uuid), _esc(t("Pedir captura agora")), _esc(uuid),
               _esc(t("Dispensar sugestoes"))))


def _campo(chave, info):
    tipo, a, _b = AJUSTES_DA_ESCALADA[chave]
    valor = info["valor"]
    origem = info["origem"]
    marca = (t("definido para este agente") if origem == "agente"
             else t("vem do config.yaml do agente"))
    if tipo in ("bool", "escolha"):
        opcoes = ("1", "0") if tipo == "bool" else a
        rotulos = {"1": t("ligada"), "0": t("desligada")}
        html = "<option value=''>%s</option>" % _esc(t("usar o global"))
        for op in opcoes:
            atual = (("1" if valor else "0") if tipo == "bool" else str(valor))
            escolhido = " selected" if origem == "agente" and atual == op else ""
            html += "<option value='%s'%s>%s</option>" % (
                _esc(op), escolhido, _esc(rotulos.get(op) or t(ROTULO_DA_ESCOLHA.get(op, op))))
        entrada = "<select name='%s'>%s</select>" % (chave, html)
    else:
        entrada = ("<input name='%s' type='number' step='any' placeholder='%s' value='%s' "
                   "style='width:120px'>" % (chave, _esc(t("usar o global")),
                                             _esc(valor) if origem == "agente" else ""))
    mostrado = valor
    if tipo == "bool":
        mostrado = t("ligada") if valor else t("desligada")
    elif tipo == "escolha":
        mostrado = t(ROTULO_DA_ESCOLHA.get(str(valor), str(valor)))
    return ("<tr class='item'><td style='width:40%%'>%s</td><td>%s</td>"
            "<td><b>%s</b> <span style='color:#999;font-size:11px'>(%s)</span></td></tr>"
            % (_esc(t(ROTULO_DO_AJUSTE[chave])), entrada, _esc(mostrado), _esc(marca)))


def bloco_ajustes(uuid, global_cfg, por_agente):
    """Form of the escalation adjustments (C-112 to C-115), with the origin of each value."""
    ef = efetivos(global_cfg, por_agente)
    aviso = ""
    if ef["mode"]["valor"] == "suggest":
        aviso = ("<p style='color:%s;border:1px solid %s;padding:8px;border-radius:4px'>%s</p>"
                 % (AMBAR, AMBAR, _esc(t(AVISO_SUGGEST))))
    nota = _esc(t("O valor em vigor aparece em negrito, com a origem. O global e o "
                  "config.yaml do agente (daemon.escalation), informado no heartbeat. "
                  "Campo vazio volta ao global. O agente recebe os ajustes no "
                  "proximo check-in. O intervalo minimo e obrigatorio no modo auto: "
                  "sem ele, um host em carga sustentada pediria captura a cada "
                  "heartbeat."))
    linhas = "".join(_campo(c, ef[c]) for c in AJUSTES_DA_ESCALADA)
    return ("%s<p style='color:#999;font-size:11px'>%s</p>"
            "<form method='post' action='/cmdescalada/%s'><table>%s</table>"
            "<p style='color:#999;font-size:11px'>%s</p>"
            "<button class='btn' type='submit'>%s</button></form>"
            % (aviso, nota, _esc(uuid), linhas, _esc(t(AVISO_SUGGEST)),
               _esc(t("Gravar ajustes deste agente"))))


def corpo_do_agente_ocioso(agente, estado, serie, global_cfg, por_agente, agora=None):
    """/ocioso/<uuid> screen."""
    uuid = agente.get("uuid")
    hb = estado.get("heartbeat") or {}
    secoes = (
        (t("Vitais do host e saude do agente"), bloco_vitais(hb)),
        (t("Alarmes de arquivo"), bloco_alarmes(estado.get("alarmes"), agora)),
        (t("Rede (contadores do kernel)"), bloco_rede(serie)),
        (t("Sugestoes de captura"), bloco_sugestoes(uuid, estado.get("sugestoes"))),
        (t("Escalada deste agente"), bloco_ajustes(uuid, global_cfg, por_agente)),
    )
    topo = ("<p style='color:#ccc'>Host <b>%s</b> (<code>%s</code>)</p>"
            % (_esc(agente.get("hostname") or uuid), _esc(uuid)))
    return topo + "".join("<h3 style='font-weight:400;margin:22px 0 8px'>%s</h3>%s"
                          % (_esc(titulo), corpo) for titulo, corpo in secoes)


# ------------------------------------------------------------------------------
# RETENCAO POR TIPO (C-116 a C-118)
# ------------------------------------------------------------------------------
ROTULO_DO_TIPO = {
    "full": "Capturas completas",
    "escalation": "Capturas de escalada",
    "chaos": "Capturas de cenario de teste",
    "idle": "Heartbeats do agente ocioso",
}


def limites_legiveis(pol):
    """[UX-027] Type limits in words: "90 dias, 10 GB no total ou 500 por agente"."""
    partes = []
    if pol.get("max_age_days"):
        partes.append("%d %s" % (pol["max_age_days"], t("dias")))
    if pol.get("max_total_mb"):
        mb = int(pol["max_total_mb"])
        partes.append("%s %s" % (("%g GB" % (mb / 1024.0)) if mb >= 1024 else "%d MB" % mb,
                                 t("no total")))
    if pol.get("max_per_agent"):
        partes.append("%d %s" % (pol["max_per_agent"], t("por agente")))
    if not partes:
        return t("sem limite")
    return (", ".join(partes[:-1]) + " " + t("ou") + " " + partes[-1]) if len(partes) > 1 else partes[0]


ESTILO_DA_RETENCAO = (
    "<style>.ret input,.ret button{background:#222;color:#ddd;border:1px solid #555;"
    "border-radius:4px;padding:3px 8px;font-size:12px}.ret button{cursor:pointer;"
    "color:#4ec9b0;border-color:#2f4f4a}.ret button:hover{border-color:#4ec9b0}"
    ".ret-intro{background:#1a1a1a;border-left:3px solid #4ec9b0;padding:8px 14px;"
    "color:#bbb;font-size:12px;line-height:1.6;margin-bottom:12px}</style>")


def _linha_dos_eventos(ev, modo):
    """[F-538] Row of the timeline events: the age is changed in Settings, and there is no manual cleanup."""
    dias = ev.get("dias") or 0
    sai = bool(dias) and modo != "forensic"
    quantos = ev.get("quantos")
    return ("<tr class='item'><td><b>%s</b><br><code>events</code></td><td>%s<br>"
            "<span style='color:#999;font-size:11px'>%s %s</span></td>"
            "<td><span style='color:%s'>%s</span></td><td><span style='color:#999;font-size:11px'>%s</span></td></tr>"
            % (_esc(t("Eventos da Linha do tempo")),
               _esc("%s %s" % (quantos, t("registros")) if quantos is not None else t("contagem em andamento")),
               _esc(t("mais antigo:")), _esc(_quando(ev.get("mais_antigo"))),
               VERDE if sai else AMBAR, _esc(t("automatico ligado") if sai else t("automatico desligado")),
               _esc(t("Saem os que passam de %d dias. O prazo muda em Configuracoes.") % dias if sai
                    else t("Nenhum evento sai. O prazo muda em Configuracoes."))))


def corpo_da_retencao(uso):
    """/retencao screen: use per type, automatic switch and manual cleanup."""
    modo = (uso or {}).get("mode")
    por_tipo = (uso or {}).get("por_tipo") or {}
    intro = ("<div class='ret-intro'>%s<ul style='margin:6px 0 0 18px;padding:0'>"
             "<li>%s</li><li>%s</li><li>%s</li></ul></div>"
             % (_esc(t("Para que serve: controlar quanto do banco do servidor cada tipo de "
                       "captura ocupa, e quando o conteudo antigo sai.")),
                _esc(t("Quando usar: o banco cresce mais que o disco aguenta, ou uma "
                       "investigacao terminou e o conteudo dela nao precisa mais ficar.")),
                _esc(t("Lapide: o conteudo pesado da captura sai; o digest, a assinatura e "
                       "o carimbo ficam, e a cadeia de custodia continua conferivel.")),
                _esc(t("Limpeza manual: com N dias, sai o que tem mais de N dias; com o "
                       "campo vazio, valem os limites do tipo (idade, total e por agente)."))))
    topo = ESTILO_DA_RETENCAO + intro + ("<p style='color:#ccc'>%s <b>%s</b>. %s</p>"
                                         % (_esc(t("Modo da retencao:")), _esc(modo or t("nao informado")),
                                            _esc(t("No modo forensic nada e apagado, nem pela limpeza manual."))))
    # [UX-031] The tombstone is already in the opening panel; here only what it does not say.
    nota = _esc(t("Heartbeats nao entram na cadeia e saem por linha. A limpeza automatica "
                  "das capturas vem desligada: apagar evidencia sozinho nao e decisao de "
                  "software."))
    linhas = ""
    for tipo in ("full", "escalation", "chaos", "idle"):
        d = por_tipo.get(tipo) or {}
        pol = d.get("politica") or {}
        limites = limites_legiveis(pol)
        auto = d.get("auto")
        linhas += (
            "<tr class='item'><td><b>%s</b><br><code>%s</code></td>"
            "<td>%s<br><span style='color:#999;font-size:11px'>%s %s MB, %s %s</span></td>"
            "<td><span style='color:%s'>%s</span><br><span style='color:#999;"
            "font-size:11px'>%s %s</span><form method='post' action='/cmdretencao'>"
            "<input type='hidden' name='tipo' value='%s'><input type='hidden' "
            "name='acao' value='%s'><button class='btn' type='submit'>%s</button>"
            "</form></td>"
            "<td><span style='color:#999;font-size:11px'>%s</span>"
            "<form method='post' action='/cmdretencao' style='margin-top:6px'>"
            "<input type='hidden' name='tipo' value='%s'><input type='hidden' "
            "name='acao' value='limpar'>%s <input name='dias' type='number' min='1' "
            "max='36500' style='width:70px'> %s <button class='btn' type='submit' "
            "onclick=\"return confirm(this.dataset.aviso)\" data-aviso='%s'>%s"
            "</button></form></td></tr>"
            % (_esc(t(ROTULO_DO_TIPO[tipo])), _esc(tipo),
               _esc("%s %s, %s %s" % (d.get("capturas", 0), t("registros"),
                                      d.get("lapides", 0), t("lapides"))),
               _esc(t("conteudo:")), _esc(d.get("payload_mb", 0)),
               _esc(t("mais antigo:")), _esc(_quando(d.get("mais_antiga"))),
               VERDE if auto else AMBAR,
               _esc(t("automatico ligado") if auto else t("automatico desligado")),
               _esc(t("origem:")), _esc(d.get("origem") or t("nao informado")), _esc(tipo),
               "desligar" if auto else "ligar",
               _esc(t("desligar o automatico") if auto else t("ligar o automatico")),
               _esc(t("Limites do tipo:") + " " + limites), _esc(tipo),
               _esc(t("Limpar agora o anterior a")), _esc(t("dias (vazio: limites do tipo)")),
               _esc(t("Limpar agora? Capturas viram lapide (o conteudo sai, digest e "
                      "assinatura ficam); heartbeats saem de vez.")),
               _esc(t("limpar"))))
    linhas += _linha_dos_eventos((uso or {}).get("eventos") or {}, modo)
    return ("%s<p style='color:#999;font-size:11px'>%s</p><table class='ret si-ordenavel'><tr><th>%s</th>"
            "<th>%s</th><th>%s</th><th>%s</th></tr>%s</table>"
            % (topo, nota, _esc(t("Tipo")), _esc(t("Uso")), _esc(t("Automatico")),
               _esc(t("Limpeza manual")), linhas))
