# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/tela_plano.py
# DESCRIPTION: [C-115] Collection plan screen: the form, the page with the estimate before
#              confirming, and the progress of each plan, host by host.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import re
import time
import urllib.parse as urlparse

from src.core import plano_coleta as pc
from src.core.autenticacao import COMANDAR, pode
from src.core.entrada_do_agente import inteiro_do_texto
from src.core.i18n import esc as _esc, esc_rotulo as _rot, t

CSS = """
.pl-t{width:100%;border-collapse:separate;border-spacing:0 3px}.pl-t td{background:var(--drk);vertical-align:top}
.pl-f{color:#a0a0a0;font-size:12px}.pl-erro{color:#ff6b6b}.pl-aviso{color:#ffd166}.pl-ok{color:#4caf50}
.pl-t a{color:#4ec9b0;text-decoration:none}
h3.pl-s{font-weight:400;margin:26px 0 6px}
.pl-form fieldset{border:1px solid #444;border-radius:4px;margin:0 0 12px;padding:8px 12px}
.pl-form legend{color:#a0a0a0;font-size:12px}.pl-form label{margin-right:16px;white-space:nowrap}
.pl-form input[type=text],.pl-form input[type=number],.pl-form input[type=time],.pl-form select{
background:#1a1a1a;color:#ddd;border:1px solid #444;border-radius:4px;padding:5px}
.pl-hosts{display:flex;flex-wrap:wrap;gap:4px 18px;max-height:220px;overflow:auto}
"""
ESTADOS = {pc.ATIVO: ("em curso", "pl-ok"), pc.CONCLUIDO: ("terminado", "pl-f"),
           pc.CANCELADO: ("cancelado", "pl-f"), pc.INTERROMPIDO: ("interrompido", "pl-aviso")}
RE_PULADAS = re.compile(r"^(\d+) de (\d+) capturas; (\d+) puladas pela carga do host$")
RE_LENTAS = re.compile(r"^(\d+) de (\d+) capturas; cada captura levou (\d+) s$")


def _hora(instante):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(instante))


def _tempo(segundos):
    s = int(segundos)
    if s % 3600 == 0:
        return "%d h" % (s // 3600)
    return "%d min" % (s // 60) if s % 60 == 0 else "%d s" % s


def _nota(texto):
    """Note of a burst in the language of the request."""
    m = RE_PULADAS.match(texto or "")
    if m:
        return t("capturas puladas pela carga do host: %d") % int(m.group(3))
    m = RE_LENTAS.match(texto or "")
    if m:
        return t("cada captura leva %d s neste host: use um intervalo maior") % int(m.group(3))
    return t(texto) if texto else ""


def _motivo(texto):
    try:
        partes = json.loads(texto or "[]")
        return t(partes[0]) % tuple(partes[1:]) if len(partes) > 1 else t(partes[0]) if partes else ""
    except (ValueError, TypeError, IndexError):
        return str(texto or "")


def _recusa(exc):
    valores = tuple(t(v) if isinstance(v, str) else v for v in exc.valores)
    return t(exc.molde) % valores if valores else t(exc.molde)


def _quando(p):
    if p["kind"] == pc.DIARIO:
        return "%s %s, %s" % (t("uma vez por dia as"), time.strftime("%H:%M", time.localtime(p["start_at"])),
                              t("por %d dia(s)") % p["days"])
    return "%s %s, %s %s" % (t("a cada"), _tempo(p["every_s"]), t("por"), _tempo(p["duration_s"]))


def _fim(p):
    if p["kind"] == pc.DIARIO:
        return pc.da_rajada(p, int(p["days"]) - 1)[0]
    return p["start_at"] + p["duration_s"]


def _hosts(controller):
    """{uuid: row} of the known agents."""
    from src.controllers.server_controller import id_valido
    return dict((str(a["uuid"]), a) for a in controller.db.get_fleet_status() or [] if id_valido(str(a.get("uuid"))))


def pedido_do_formulario(campos, conhecidos, etiquetas):
    """
    What the form asks, for PlanosDeColeta.montar. PARAMETER campos: {name: [values]}.
    Hosts are the ones marked plus the ones with the chosen label; unknown ones are left out.
    """
    def um(nome):
        return (campos.get(nome) or [""])[0].strip()

    def minutos(nome):
        numero = inteiro_do_texto(um(nome))
        return um(nome) if numero is None else numero * 60
    hosts = set(h for v in campos.get("host") or [] for h in v.split(","))
    campo, _, valor = um("label").partition("=")
    if valor:
        hosts |= set(u for u, e in etiquetas.items() if str((e or {}).get(campo)) == valor)
    return {"name": um("name"), "kind": um("kind"), "hosts": sorted(hosts & set(conhecidos)), "every_s": um("every_s"),
            "duration_s": minutos("minutes"), "hour": um("hour"), "days": um("days")}


def _formulario(conhecidos, etiquetas):
    marcados = "".join(
        "<label><input type='checkbox' name='host' value='%s'> %s</label>" % (_esc(u), _esc(a.get("hostname") or u))
        for u, a in sorted(conhecidos.items(), key=lambda x: str(x[1].get("hostname") or x[0]).lower()))
    pares = sorted(set("%s=%s" % (k, v) for u, e in etiquetas.items() if u in conhecidos
                       for k, v in (e or {}).items() if v))
    por_etiqueta = ("<p><label>%s <select name='label'><option value=''>-</option>%s</select></label></p>" % (
        _esc(t("e tambem os hosts com a etiqueta")),
        "".join("<option value='%s'>%s</option>" % (_esc(x), _esc(x)) for x in pares))) if pares else ""
    return (
        "<form class='pl-form' method='get' action='/planos/confirmar'>"
        "<p><label>%s <input type='text' name='name' maxlength='80' size='40'></label></p>"
        "<fieldset><legend>%s</legend><div class='pl-hosts'>%s</div>%s</fieldset>"
        "<fieldset><legend>%s</legend>"
        "<p><label><input type='radio' name='kind' value='janela' checked> %s</label>"
        "<label>%s <input type='number' name='every_s' value='20' min='%d' max='%d'></label>"
        "<label>%s <input type='number' name='minutes' value='120' min='1' max='%d'></label></p>"
        "<p><label><input type='radio' name='kind' value='diario'> %s</label>"
        "<label>%s <input type='time' name='hour' value='02:00'></label>"
        "<label>%s <input type='number' name='days' value='7' min='1' max='%d'></label></p></fieldset>"
        "<button class='btn' type='submit'>%s</button> <span class='pl-f'>%s</span></form>"
        % (_esc(t("Nome do plano")), _esc(t("Hosts")), marcados, por_etiqueta, _esc(t("Quando")),
           _esc(t("Agora, por um tempo")), _esc(t("intervalo em segundos")), pc.INTERVALO_MINIMO, pc.INTERVALO_MAXIMO,
           _esc(t("duracao em minutos")), pc.DURACAO_MAXIMA // 60, _esc(t("Uma vez por dia")),
           _esc(t("hora do servidor")), _esc(t("dias")), pc.DIAS_MAXIMO, _esc(t("Calcular")),
           _esc(t("Mostra o espaco e a carga antes de criar."))))


def _um_plano(controller, p, conhecidos, comanda, agora):
    hosts, gasto = controller.planos.andamento(p, agora)
    linhas = ""
    for u, h in sorted(hosts.items(), key=lambda x: str((conhecidos.get(x[0]) or {}).get("hostname") or x[0])):
        linhas += ("<tr class='item'><td><a href='/calendario?host=%s'>%s</a></td><td>%d / %d</td><td%s>%d</td>"
                   "<td>%s</td></tr>" % (_esc(u), _esc((conhecidos.get(u) or {}).get("hostname") or u), h["done"],
                                         h["expected"], " class='pl-aviso'" if h["lost"] else "", h["lost"],
                                         _rot(_nota(h["note"]))))
    estado, classe = ESTADOS.get(p["status"], (p["status"], "pl-f"))
    cancelar = ("<form method='post' action='/cmdplano/cancelar/%d' style='display:inline'>"
                "<button class='btn' type='submit'>%s</button></form>" % (p["id"], _esc(t("Cancelar plano")))
                if comanda and p["status"] == pc.ATIVO else "")
    termino = ("%s %s, %s" % (t("Terminou em"), _hora(p["finished_at"]), _motivo(p["reason"])) if p["finished_at"]
               else "%s %s" % (t("Termina em"), _hora(_fim(p))))
    return ("<details%s style='margin:10px 0'><summary><b>%s</b> <span class='%s'>%s</span> "
            "<span class='pl-f'>%s, %s</span></summary>"
            "<p class='pl-f'>%s %s, %s. %s. %s: %.1f MB (%s %.1f MB). %s</p>"
            "<table class='pl-t'><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>%s</table></details>"
            % (" open" if p["status"] == pc.ATIVO else "", _esc(p["name"]), classe, _esc(t(estado)), _rot(_quando(p)),
               _esc(t("%d host(s)") % len(p["hosts"])), _esc(t("Pedido por")), _esc(p["created_by"] or "-"),
               _esc(_hora(p["created_at"])), _rot(termino), _esc(t("Espaco usado")), gasto / 1048576.0,
               _esc(t("estimado")), p["est_mb"] or 0, cancelar, _esc(t("Host")), _esc(t("Capturas feitas")),
               _esc(t("Capturas perdidas")), _esc(t("Observacao")), linhas))


def corpo(controller, comanda, agora=None, erro=""):
    agora = time.time() if agora is None else agora
    conhecidos = _hosts(controller)
    planos = controller.planos.listar(limite=51)
    corte = ("<p class='pl-f'>%s</p>" % _esc(t("Exibindo os 50 planos mais recentes."))) if len(planos) > 50 else ""
    return "<style>%s</style>%s%s<h3 class='pl-s'>%s</h3>%s<p class='pl-f'>%s</p>" % (
        CSS, "<p class='pl-erro'>%s</p>" % _rot(erro) if erro else "",
        "<h3 class='pl-s'>%s</h3>%s" % (_esc(t("Novo plano")), _formulario(conhecidos, controller.db.get_agent_labels()))
        if comanda else "",
        _esc(t("Planos")), "".join(_um_plano(controller, p, conhecidos, comanda, agora) for p in planos[:50])
        + corte or "<p class='pl-f'>%s</p>" % _esc(t("Nenhum plano criado.")),
        _esc(t("A captura que nao saiu na hora fica como perdida e nao e refeita depois.")))


def confirmacao(controller, pedido, conhecidos):
    """Page with the estimate. Nothing is written until the button is used."""
    p = controller.planos.montar(pedido)
    livre = controller.planos.livre_mb()
    linhas = [
        (t("Hosts"), ", ".join(str(conhecidos[u].get("hostname") or u) for u in p["hosts"])),
        (t("Quando"), _quando(p)),
        (t("Inicio e fim"), "%s, %s" % (_hora(p["start_at"]), _hora(_fim(p)))),
        (t("Capturas"), t("%d por host, %d no total") % (p["captures"], p["captures"] * len(p["hosts"]))),
        (t("Espaco estimado"), "%.1f MB" % p["est_mb"] + (
            ", %s %.0f MB" % (t("com espaco livre de"), livre) if livre is not None else ""))]
    if p["per_minute"]:
        linhas.append((t("Carga no servidor"), t("%.0f capturas por minuto") % p["per_minute"]))
    avisos = []
    if p["kind"] == pc.JANELA and p["every_s"] < 60:
        avisos.append(t("Com este intervalo o host fica capturando quase o tempo todo."))
    lentos = [str(conhecidos[u].get("hostname") or u) for u in p["hosts"]
              if p["kind"] == pc.JANELA and float(conhecidos[u].get("cycle_seconds") or 0) > pc.RAJADA]
    if lentos:
        avisos.append("%s %s" % (t("Buscam pedidos mais devagar e podem perder o comeco:"), ", ".join(lentos)))
    ocultos = dict((k, pedido[k]) for k in ("name", "kind", "every_s", "hour", "days"))
    ocultos.update(host=",".join(p["hosts"]), minutes=int(p["duration_s"]) // 60)
    return ("<style>%s</style><h3 class='pl-s'>%s</h3><table class='pl-t'>%s</table>%s"
            "<form method='post' action='/cmdplano/criar'>%s<button class='btn' type='submit'>%s</button> "
            "<a class='btn' href='/planos'>%s</a></form>"
            % (CSS, _esc(p["name"]),
               "".join("<tr class='item'><td><b>%s</b></td><td>%s</td></tr>" % (_rot(a), _esc(b)) for a, b in linhas),
               "".join("<p class='pl-aviso'>%s</p>" % _rot(a) for a in avisos),
               "".join("<input type='hidden' name='%s' value='%s'>" % (_esc(k), _esc(v))
                       for k, v in sorted(ocultos.items())), _esc(t("Criar o plano")), _esc(t("Voltar"))))


def _volta(h, aviso):
    h.send_response(302)
    h.send_header("Location", "/planos?aviso=" + aviso)
    h.end_headers()


def atender(h, controller, rota):
    """Serves the screen, the estimate and the two actions (which arrive by POST only)."""
    principal = getattr(h, "principal", None) or {}
    if rota.startswith("/cmdplano/"):
        campos = dict((k, [v]) for k, v in h._ler_formulario().items())
        quem = h._usuario_do_pedido(controller)
        partes = rota.strip("/").split("/")
        if partes[1:] == ["criar"]:
            try:
                controller.planos.criar(pedido_do_formulario(campos, _hosts(controller), {}), quem)
                _volta(h, "plano_criado")
            except pc.PlanoRecusado as exc:
                controller.logger.warning("[PLAN] refused: %s", exc)
                _volta(h, "plano_recusado")
        elif len(partes) == 3 and partes[1] == "cancelar" and inteiro_do_texto(partes[2]) is not None:
            feito = controller.planos.cancelar(inteiro_do_texto(partes[2]), quem)
            _volta(h, "plano_cancelado" if feito else "plano_recusado")
        else:
            h._responde_erro(404, "Pagina nao encontrada.")
        return
    comanda = pode(principal.get("perfil"), COMANDAR)
    erro = ""
    if rota == "/planos/confirmar":
        conhecidos = _hosts(controller)
        consulta = urlparse.parse_qs(urlparse.urlparse(h.path).query)
        try:
            texto = confirmacao(controller, pedido_do_formulario(consulta, conhecidos,
                                                                 controller.db.get_agent_labels()), conhecidos)
            h._set_headers()
            h.wfile.write(h._pagina(t("Confirmar o plano de coleta"), texto, voltar="/planos").encode("utf-8"))
            return
        except pc.PlanoRecusado as exc:
            erro = _recusa(exc)
    h._set_headers()
    h.wfile.write(h._pagina(t("Plano de coleta"), corpo(controller, comanda, erro=erro)).encode("utf-8"))
