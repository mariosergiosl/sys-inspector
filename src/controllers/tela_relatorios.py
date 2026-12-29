# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/tela_relatorios.py
# DESCRIPTION: Server Reports screen (F-464).
#
#              /relatorios: common filters (hosts, labels and profiles taken
#              from the server itself, period) and the catalogue in cards,
#              grouped by audience.
#              /relatorios/<chave>?formato=html|csv|json|<anexo>: generates.
#              /relatorios/abrir?r=<chave>&host=<uuid>: leads to the report of
#              an existing capture on the host page; the comparison opens
#              already with the last two full captures (AUD-178).
#
#              The gatekeeper already checked the session (VER permission); the access
#              audit report also requires VER_ACESSOS, the same permission
#              as the Access record screen. Those that decrypt record each
#              opened capture in the access record (C-184).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import html
import re
import time

from src.core import autenticacao as aut
from src.core.i18n import t
from src.reports import catalogo, saidas
from src.reports.fontes import FontesDoServidor
from src.reports.modelo import ler_filtros

ROTA = "/relatorios"
PERMISSAO_EXTRA = {"acessos": aut.VER_ACESSOS}
_UUID = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
_ROTULO_FILTRO = {"agente": "host", "ambiente": "ambiente", "criticidade": "criticidade",
                  "dono": "dono", "desde": "desde", "ate": "ate", "perfil": "perfil OpenSCAP"}


def permitido(chave, principal, analista_com_risco=False):
    """Whether the session user can generate the report of the key."""
    extra = PERMISSAO_EXTRA.get(chave)
    if extra is None:
        return True
    perfil = (principal or {}).get("perfil")
    return aut.pode(perfil, extra, analista_com_risco)


def _opcoes(valores, rotulo_vazio="todos"):
    esc = html.escape
    return "<option value=''>%s</option>%s" % (esc(t(rotulo_vazio)), "".join(
        "<option value='%s'>%s</option>" % (esc(v), esc(r)) for v, r in valores))


def opcoes_dos_filtros(controller):
    """(hosts, environments, criticalities, owners, profiles) present on the server."""
    hosts, etiquetas, perfis = [], {}, set()
    db = getattr(controller, "db", None)
    if db is not None:
        try:
            hosts = sorted(((a.get("uuid"), a.get("hostname") or a.get("uuid"))
                            for a in db.get_fleet_status() or []), key=lambda x: str(x[1]).lower())
            etiquetas = db.get_agent_labels() or {}
        except Exception:
            hosts, etiquetas = [], {}
    scap = getattr(controller, "scap", None)
    if scap is not None and hasattr(scap, "rodadas_de_todos_os_hosts"):
        try:
            perfis = set(r.get("perfil") for r in scap.rodadas_de_todos_os_hosts(limite=2000) if r.get("perfil"))
        except Exception:
            perfis = set()

    def valores(campo):
        return sorted(set(str(e.get(campo)) for e in etiquetas.values() if e.get(campo)))
    return hosts, valores("ambiente"), valores("criticidade"), valores("dono"), sorted(perfis)


def corpo_do_catalogo(principal, analista_com_risco=False, opcoes=None):
    """Catalogue HTML: filter bar and the cards per audience."""
    esc = html.escape
    hosts, ambientes, criticidades, donos, perfis = opcoes or ([], [], [], [], [])
    # Labels through the catalogue; the values of the filters and teams stay
    # in the base text (the filter and data-times compare by them).
    filtros = (
        "<form id='si-rel' method='get' target='_blank'><div class='si-filtros'>"
        "<label>%s<select name='agente'>%s</select></label>"
        "<label>%s<select name='ambiente'>%s</select></label>"
        "<label>%s<select name='criticidade'>%s</select></label>"
        "<label>%s<select name='dono'>%s</select></label>"
        "<label>%s<select name='perfil'>%s</select></label>"
        "<label>%s<input type='date' name='desde'></label>"
        "<label>%s<input type='date' name='ate'></label>"
        "<label>%s<select id='si-time'>%s</select></label>"
        "</div></form><div class='si-barra-ajuda'><p class='si-fraco'>%s</p>"
        "<button type='button' class='btn' id='si-alterna' data-recolher='%s' data-expandir='%s'>%s</button>"
        "</div>"
        % (esc(t("Host")), _opcoes(hosts), esc(t("Ambiente")), _opcoes([(v, v) for v in ambientes]),
           esc(t("Criticidade")), _opcoes([(v, v) for v in criticidades]),
           esc(t("Dono")), _opcoes([(v, v) for v in donos]),
           esc(t("Perfil OpenSCAP")), _opcoes([(v, v) for v in perfis]),
           esc(t("Desde (UTC)")), esc(t("Ate (UTC)")),
           esc(t("Time")), _opcoes([(v, t(v)) for v in catalogo.TIMES]),
           esc(t("Os filtros acima valem para o relatorio do botao clicado; o relatorio diz "
                 "quais filtros usou e quais nao se aplicam. O PDF sai do botao Imprimir da "
                 "pagina HTML. Datas e horarios em UTC.")),
           esc(t("Recolher todos")), esc(t("Expandir todos")), esc(t("Recolher todos"))))
    grupos = []
    for grupo, titulo_grupo in catalogo.GRUPOS:
        cartoes = ""
        quantos = 0
        for it in catalogo.CATALOGO:
            if it.grupo != grupo or not permitido(it.chave, principal, analista_com_risco):
                continue
            usa = ", ".join(t(_ROTULO_FILTRO[f]) for f in it.filtros) or t("nenhum")
            selo = ("<span class='si-pill alerta'>%s</span> " % esc(t("decifra capturas")) if it.decifra
                    else "<span class='si-pill ok'>%s</span> " % esc(t("dados em claro")))
            if it.rota_do_host:
                # [AUD-222] With no host chosen the button stays disabled (before: HTTP 400).
                acoes = ("<form method='get' action='%s/abrir' target='_blank' class='acoes'>"
                         "<input type='hidden' name='r' value='%s'><select name='host' required "
                         "onchange='this.form.querySelector(&quot;button&quot;).disabled=!this.value'>"
                         "%s</select>"
                         "<button class='btn btn-primario' disabled>%s</button></form>"
                         % (ROTA, esc(it.chave), _opcoes(hosts, "escolha o host"), esc(t("Abrir"))))
                usa = t("o host escolhido (a captura se escolhe na pagina do host)")
            else:
                botoes = ["<button class='btn btn-primario' form='si-rel' formaction='%s/%s'>"
                          "HTML</button>" % (ROTA, esc(it.chave))]
                for fmt in ("csv", "json") + ((it.anexo,) if it.anexo else ()):
                    botoes.append("<button class='btn' form='si-rel' name='formato' value='%s' "
                                  "formaction='%s/%s'>%s</button>"
                                  % (fmt, ROTA, esc(it.chave),
                                     {"case_uco": "CASE/UCO"}.get(fmt, fmt.upper())))
                acoes = "<div class='acoes'>%s</div>" % " ".join(botoes)
            normas = "".join("<span class='si-pill info'>%s</span>" % esc(n)
                             for n in getattr(it, "normas", ()) or ())
            times = getattr(it, "times", ()) or ()
            selos_time = "".join("<span class='si-pill time'>%s</span>" % esc(t(x)) for x in times)
            cartoes += ("<div class='si-card' data-times='%s'><div><h3>%s</h3>"
                        "<div class='para'>%s</div><div class='det'>%s</div>"
                        "<div class='times'>%s</div><div class='normas'>%s</div>"
                        "<div class='det'>%s%s %s</div></div>%s</div>"
                        % (esc("|".join(times)), esc(t(it.titulo)),
                           esc(t(getattr(it, "para_que", "") or "")), esc(t(it.descricao)),
                           selos_time, normas, selo, esc(t("Filtros:")), esc(usa), acoes))
            quantos += 1
        if cartoes:
            grupos.append("<details open class='si-grupo' data-grupo='%s'><summary>%s"
                          "<span class='n'>(%d)</span></summary><div class='si-catalogo'>%s</div>"
                          "</details>" % (esc(grupo), esc(t(titulo_grupo)), quantos, cartoes))
    return filtros + "".join(grupos) + _SCRIPT_DO_CATALOGO


# Filter by team (only on the screen, without going to the query) and the state of the sections
# kept in the browser (localStorage).
_SCRIPT_DO_CATALOGO = (
    "<script>(function(){"
    "var CH='si-relatorios-grupos';"
    "var ds=[].slice.call(document.querySelectorAll('details.si-grupo'));"
    "var bt=document.getElementById('si-alterna');"
    "function ler(){try{var e=JSON.parse(localStorage.getItem(CH)||'{}');"
    "return (e&&typeof e==='object')?e:{}}catch(x){return {}}}"
    "function gravar(){var o={};ds.forEach(function(d){o[d.dataset.grupo]=d.open});"
    "try{localStorage.setItem(CH,JSON.stringify(o))}catch(e){}}"
    "function rotulo(){if(bt){bt.textContent=ds.some(function(d){return d.open})?"
    "bt.dataset.recolher:bt.dataset.expandir}}"
    "var e=ler();ds.forEach(function(d){if(d.dataset.grupo in e){d.open=!!e[d.dataset.grupo]}"
    "d.addEventListener('toggle',function(){gravar();rotulo()})});rotulo();"
    "if(bt){bt.addEventListener('click',function(){var abrir=!ds.some(function(d){return d.open});"
    "ds.forEach(function(d){d.open=abrir});gravar();rotulo()})}"
    "var sel=document.getElementById('si-time');"
    "if(sel){sel.addEventListener('change',function(){var t=sel.value;"
    "ds.forEach(function(d){var vis=0;"
    "[].slice.call(d.querySelectorAll('.si-card')).forEach(function(c){"
    "var ok=!t||(c.dataset.times||'').split('|').indexOf(t)>=0;"
    "c.style.display=ok?'':'none';if(ok){vis++}});"
    "var n=d.querySelector('summary .n');if(n){n.textContent='('+vis+')'}"
    "if(t&&vis){d.open=true}"
    "d.style.display=vis?'':'none'});rotulo()})}"
    "})();</script>")


def duas_ultimas_completas(controller, host):
    """(previous, last) of the host captures with content, or None."""
    db = getattr(controller, "db", None)
    if db is None or not hasattr(db, "ultimas_capturas_com_conteudo"):
        return None
    ids = [r[0] for r in db.ultimas_capturas_com_conteudo(host, 2)]
    return (ids[1], ids[0]) if len(ids) == 2 else None


def ligacoes(chave, consulta, anexo=None):
    """[(label, url)] of the same data in CSV, JSON and in the attachment format."""
    from urllib import parse as urlparse
    base = dict((k, v[0]) for k, v in consulta.items() if k != "formato" and v)
    saida = []
    for fmt in ((anexo,) if anexo else ()) + ("csv", "json"):
        q = dict(base, formato=fmt)
        saida.append(({"case_uco": "CASE/UCO"}.get(fmt, fmt.upper()),
                      "%s/%s?%s" % (ROTA, chave, urlparse.urlencode(sorted(q.items())))))
    return saida


def _fontes(handler, controller, chave):
    from src.version import __version__

    def registrar(agent_uuid, capture_id, acao):
        handler._registrar_acesso(controller, agent_uuid, capture_id, acao=acao)
    return FontesDoServidor(controller, registrar=registrar, versao=__version__)


def atender(handler, controller, principal, css=""):
    """Answers /relatorios, /relatorios/abrir and /relatorios/<chave>."""
    from urllib import parse as urlparse
    partes = urlparse.urlparse(handler.path)
    rota = partes.path.rstrip("/")
    consulta = urlparse.parse_qs(partes.query)
    risco = bool(getattr(getattr(controller, "autenticacao", None),
                         "analista_com_risco", False))
    if rota == ROTA:
        corpo = (("<style>%s</style>" % css if css else "")
                 + corpo_do_catalogo(principal, risco, opcoes_dos_filtros(controller)))
        dados = handler._pagina(t("Relatorios"), corpo).encode("utf-8")
        handler._set_headers("text/html; charset=utf-8")
        handler.wfile.write(dados)
        return
    if rota == ROTA + "/abrir":
        it = catalogo.item((consulta.get("r") or [""])[0])
        host = (consulta.get("host") or [""])[0]
        if it is None or not it.rota_do_host or not _UUID.match(host or ""):
            handler._responde_erro(400, t("Escolha o relatorio e o host."))
            return
        destino = it.rota_do_host % host
        if it.chave == "comparacao":
            par = duas_ultimas_completas(controller, host)
            if par:
                destino = "/diff/%s?a=%s&b=%s" % (host, par[0], par[1])
        handler.send_response(302)
        handler.send_header("Location", destino)
        handler.end_headers()
        return
    chave = rota[len(ROTA) + 1:]
    it = catalogo.item(chave)
    if it is None or it.funcao is None:
        handler._responde_erro(404, t("Relatorio desconhecido."))
        return
    if not permitido(chave, principal, risco):
        handler._responde_erro(403, t("Sem permissao para este relatorio."))
        return
    formato = (consulta.get("formato") or ["html"])[0]
    if formato not in saidas.FORMATOS and formato != it.anexo:
        handler._responde_erro(400, t("Formato desconhecido."))
        return
    fontes = _fontes(handler, controller, chave) if not hasattr(handler, "fontes_de_teste") \
        else handler.fontes_de_teste
    rel = catalogo.gerar_relatorio(chave, fontes, ler_filtros(consulta))
    dados, tipo = saidas.gerar(rel, formato, versao=getattr(fontes, "versao", None),
                               links=ligacoes(chave, consulta, it.anexo))
    handler.send_response(200)
    handler.send_header("Content-Type", tipo)
    handler.send_header("Content-Length", str(len(dados)))
    if formato != "html":
        extensao = saidas.ANEXOS.get(formato, (None, formato))[1]
        handler.send_header("Content-Disposition", "attachment; filename=\"%s-%s.%s\"" % (
            chave, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), extensao))
    handler.end_headers()
    handler.wfile.write(dados)
