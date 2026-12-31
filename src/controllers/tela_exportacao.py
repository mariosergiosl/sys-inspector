# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/tela_exportacao.py
# DESCRIPTION: [F-497] Exports screen: every format that can be downloaded, for one host or for
#              all, and the state of the automatic outputs.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time
import urllib.parse as urlparse

from src.core.entrada_do_agente import inteiro_do_texto
from src.core.i18n import esc as _esc, esc_rotulo as _rot, t

ROTA = "/exportacao"
# Name of each type as its own product writes it.
NOMES = {"webhook": "Webhook", "splunk": "Splunk HEC", "elastic": "Elasticsearch", "otlp": "OpenTelemetry",
         "email": "E-mail", "syslog": "Syslog", "gelf": "Graylog GELF", "taxii": "TAXII 2.1"}
CSS = """
.ex-t{width:100%;border-collapse:separate;border-spacing:0 3px}.ex-t td{background:var(--drk);vertical-align:top}
.ex-f{color:#a0a0a0;font-size:12px}.ex-ok{color:#4caf50}.ex-pausa{color:#ffd166}.ex-erro{color:#ff6b6b}
.ex-h{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:10px 0}
.ex-h select{background:#1a1a1a;color:#ddd;border:1px solid #444;border-radius:4px;padding:5px}
.ex-f a{color:#4ec9b0}
h3.ex-s{font-weight:400;margin:26px 0 6px}
"""


def _idade(instante, agora):
    if not instante:
        return t("nunca")
    s = max(0, int(agora - instante))
    return "%d s" % s if s < 60 else "%d min" % (s // 60) if s < 3600 else "%.1f h" % (s / 3600.0)


def formatos(host="", captura=""):
    """[(name, what it is for, [(label, url)])] of what can be downloaded."""
    filtro = {"agente": host} if host else {}

    def rel(chave, formato):
        return "/relatorios/%s?%s" % (chave, urlparse.urlencode(sorted(dict(filtro, formato=formato).items())))
    sufixo = "%s?capture=%s" % (host, captura) if captura else host
    lista = []
    if host:
        junta = "&" if captura else "?"
        lista += [
            ("STIX 2.1", t("Achados de uma captura, para o MISP e o OpenCTI."), [("STIX", "/stix/" + sufixo)]),
            ("SBOM", t("Pacotes instalados no host."),
             [("CycloneDX", "/sbom/%s%sformato=cyclonedx" % (sufixo, junta)),
              ("SPDX", "/sbom/%s%sformato=spdx" % (sufixo, junta))]),
            (t("Relatorio executivo"), t("Uma pagina para imprimir ou guardar em PDF."),
             [(t("Abrir"), "/executivo/" + sufixo)])]
    lista += [
        ("OCSF 1.1", t("Eventos em JSON Lines, para SIEM e data lake."), [("OCSF", rel("ocsf", "ocsf"))]),
        (t("Linha do tempo"), t("Eventos com o relogio de cada host corrigido."),
         [("CSV", rel("linha_do_tempo", "csv")), ("JSON", rel("linha_do_tempo", "json"))]),
        ("CASE/UCO", t("Proveniencia das capturas, para ferramentas de pericia."),
         [("CASE/UCO", rel("case_uco", "case_uco"))])]
    if not host:
        lista.append(("STIX 2.1", t("Achados de todos os hosts, para o MISP e o OpenCTI."),
                      [("STIX", rel("stix", "stix"))]))
    lista.append((t("Relatorios"), t("Todos os relatorios saem em HTML, CSV e JSON."),
                  [(t("Abrir"), "/relatorios")]))
    return lista


def _linha_de_saida(nome, tipo, endereco, severidade, e, agora):
    """One output. endereco None: who is not an administrator sees the state, without address nor cause."""
    # [AUD-273] The cause carries paths of the server and addresses of the internal network.
    causa = "<br><code>%s</code>" % _esc(e["last_error"]) if endereco is not None else ""
    if e["last_error"] and (e["next_try"] or 0) > agora:
        estado = "<span class='ex-pausa'>%s</span>%s" % (
            _esc("%s %d s" % (t("sem entrega, nova tentativa em"), e["next_try"] - agora)), causa)
    elif e["last_error"]:
        estado = "<span class='ex-erro'>%s</span>%s" % (_esc(t("com problema")), causa)
    elif not e["last_ok"]:
        estado = "<span class='ex-f'>%s</span>" % _esc(t("nada enviado ainda"))
    else:
        estado = "<span class='ex-ok'>%s</span>" % _esc(t("em dia") if not e["waiting"] else t("enviando"))
    return ("<tr class='item'><td><b>%s</b><br><span class='ex-f'>%s</span></td><td><code>%s</code></td><td>%s</td>"
            "<td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td></tr>"
            % (_esc(nome), _rot(tipo), _esc(endereco or "-"), _rot(severidade), estado, e["waiting"], e["sent"],
               e["errors"], e["refused"], e["dropped"], _esc(_idade(e["last_ok"], agora))))


def _em_memoria(objeto, **valores):
    """State of the two outputs that keep their queue in memory (CEF and the messages)."""
    e = dict.fromkeys(("last_error", "next_try", "last_ok", "waiting", "sent", "errors", "refused", "dropped"), 0)
    e.update(sent=int(getattr(objeto, "enviados_total", 0)), errors=int(getattr(objeto, "erros_total", 0)),
             dropped=int(getattr(objeto, "descartados_total", 0)))
    return dict(e, **valores)


def saidas_automaticas(controller, admin, agora):
    """Table of the outputs that are on; the address only shows to the administrator."""
    linhas = ""
    siem = getattr(controller, "siem", None)
    if getattr(siem, "enabled", False):
        e = _em_memoria(siem, last_ok=siem.ultimo_ok, last_error=siem.ultimo_erro,
                        next_try=siem.proxima_tentativa(), waiting=siem.a_espera())
        linhas += _linha_de_saida("siem", "Syslog CEF", "%s:%s (%s)" % (siem.host, siem.port, siem.protocolo)
                                  if admin else None, siem.min_severity, e, agora)
    fila = getattr(controller, "saidas", None)
    for s in fila.situacao() if fila is not None and fila.ligada else []:
        linhas += _linha_de_saida(s["name"], NOMES.get(s["type"], s["type"]), (s["address"] or "-") if admin else None,
                                  s["min_severity"], s, agora)
    aviso = ""
    if getattr(getattr(controller, "notifier", None), "enabled", False):
        aviso += "<p class='ex-f'>%s</p>" % _esc(t("Os alertas por Telegram e webhook simples estao ligados."))
    for nome, motivo in getattr(fila, "recusados", None) or []:
        aviso += "<p class='ex-erro'>%s <b>%s</b>%s</p>" % (
            _esc(t("Destino recusado na configuracao:")), _esc(nome),
            ": <code>%s</code>" % _rot(motivo) if admin else "")
    if not linhas:
        return aviso + "<p class='ex-f'>%s</p>" % _esc(t(
            "Nenhuma saida automatica ligada. Elas ficam nas secoes exports e siem do arquivo de configuracao."))
    cabeca = "".join("<th>%s</th>" % _rot(c) for c in (
        t("Destino"), t("Endereco"), t("A partir de"), t("Estado"), t("Capturas a espera"), t("Entregues"),
        t("Tentativas com erro"), t("Recusados"), t("Vencidos"), t("Ultima entrega")))
    return aviso + "<table class='ex-t'><tr>%s</tr>%s</table>" % (cabeca, linhas)


def corpo(controller, consulta, admin, agora=None):
    from src.controllers.server_controller import id_valido
    agora = time.time() if agora is None else agora
    host = (consulta.get("host") or [""])[0]
    host = host if host and id_valido(host) else ""
    captura = (consulta.get("capture") or [""])[0]
    captura = str(inteiro_do_texto(captura)) if host and inteiro_do_texto(captura) is not None else ""
    hosts = sorted((str(a.get("hostname") or a.get("uuid")), str(a.get("uuid")))
                   for a in controller.db.get_fleet_status() or [] if a.get("uuid"))
    opcoes = "".join("<option value='%s'%s>%s</option>" % (_esc(u), " selected" if u == host else "", _esc(n))
                     for n, u in hosts)
    escolha = ("<form class='ex-h' method='get' action='%s'><label>%s <select name='host' "
               "onchange='this.form.submit()'><option value=''>%s</option>%s</select></label>%s"
               "<noscript><button class='btn'>OK</button></noscript></form>"
               % (ROTA, _esc(t("Host")), _esc(t("Todos os hosts")), opcoes,
                  "<span class='ex-f'>%s %s</span>" % (_esc(t("Captura")), _esc(captura)) if captura else
                  "<span class='ex-f'>%s</span>" % _esc(t("Escolha um host para baixar STIX e SBOM da ultima captura."))
                  if not host else ""))
    linhas = "".join(
        "<tr class='item'><td><b>%s</b></td><td>%s</td><td>%s</td></tr>"
        % (_rot(nome), _rot(para), " ".join("<a class='btn' href='%s'>%s</a>" % (_esc(u), _rot(r)) for r, u in links))
        for nome, para, links in formatos(host, captura))
    enderecos = "".join(
        "<tr class='item'><td><b>%s</b></td><td>%s</td><td><code>%s</code></td></tr>" % (_rot(n), _rot(p), _esc(u))
        for n, p, u in (
            (t("API REST"), t("Hosts, capturas e achados em JSON."), "/api/pub/v1"),
            ("Prometheus", t("Metricas do servidor."), "/metrics"),
            ("TAXII 2.1", t("Colecao STIX que o outro programa vem buscar.")
             if getattr(getattr(controller, "saidas", None), "colecao_taxii", None) else
             t("Desligada: ligue com um destino do tipo taxii."), "/taxii2/")))
    return ("<style>%s</style><h3 class='ex-s'>%s</h3>%s<table class='ex-t'>%s</table>"
            "<h3 class='ex-s'>%s</h3>%s%s<h3 class='ex-s'>%s</h3><p class='ex-f'>%s <a href='/conta'>%s</a></p>"
            "<table class='ex-t'>%s</table>"
            % (CSS, _esc(t("Baixar agora")), escolha, linhas, _esc(t("Saidas automaticas")),
               saidas_automaticas(controller, admin, agora),
               # [F-513] The settings of these outputs.
               "<p><a class='btn' href='/configuracoes#exports'>&#9881; %s</a></p>" % _esc(t("Configurar destinos"))
               if admin else "", _esc(t("Enderecos para outros programas")),
               _esc(t("Estes enderecos pedem um token, criado em")), _esc(t("Conta")), enderecos))


def atender(h, controller):
    consulta = urlparse.parse_qs(urlparse.urlparse(h.path).query)
    admin = (getattr(h, "principal", None) or {}).get("perfil") == "admin"
    h._set_headers()
    h.wfile.write(h._pagina(t("Exportacao"), corpo(controller, consulta, admin)).encode("utf-8"))
