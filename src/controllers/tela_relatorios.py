# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/controllers/tela_relatorios.py
# DESCRIPTION: Tela Relatorios do servidor (F-464).
#
#              /relatorios: filtros comuns (hosts, etiquetas e perfis tirados
#              do proprio servidor, periodo) e o catalogo em cartoes,
#              agrupados por publico.
#              /relatorios/<chave>?formato=html|csv|json|<anexo>: gera.
#              /relatorios/abrir?r=<chave>&host=<uuid>: leva ao relatorio de
#              uma captura que ja existe na pagina do host; a comparacao abre
#              ja com as duas ultimas capturas completas (AUD-178).
#
#              O porteiro ja conferiu a sessao (permissao VER); o relatorio de
#              auditoria de acessos exige tambem VER_ACESSOS, a mesma permissao
#              da tela Registro de acessos. Os que decifram registram cada
#              captura aberta no registro de acessos (C-184).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import html
import re
import time

from src.core import autenticacao as aut
from src.reports import catalogo, saidas
from src.reports.fontes import FontesDoServidor
from src.reports.modelo import ler_filtros

ROTA = "/relatorios"
PERMISSAO_EXTRA = {"acessos": aut.VER_ACESSOS}
_UUID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_ROTULO_FILTRO = {"agente": "host", "ambiente": "ambiente", "criticidade": "criticidade",
                  "dono": "dono", "desde": "desde", "ate": "ate", "perfil": "perfil OpenSCAP"}


def permitido(chave, principal, analista_com_risco=False):
    """Se o usuario da sessao pode gerar o relatorio da chave."""
    extra = PERMISSAO_EXTRA.get(chave)
    if extra is None:
        return True
    perfil = (principal or {}).get("perfil")
    return aut.pode(perfil, extra, analista_com_risco)


def _opcoes(valores, rotulo_vazio="todos"):
    esc = html.escape
    return "<option value=''>%s</option>%s" % (esc(rotulo_vazio), "".join(
        "<option value='%s'>%s</option>" % (esc(v), esc(r)) for v, r in valores))


def opcoes_dos_filtros(controller):
    """(hosts, ambientes, criticidades, donos, perfis) existentes no servidor."""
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
    """HTML do catalogo: barra de filtros e os cartoes por publico."""
    esc = html.escape
    hosts, ambientes, criticidades, donos, perfis = opcoes or ([], [], [], [], [])
    filtros = (
        "<form id='si-rel' method='get' target='_blank'><div class='si-filtros'>"
        "<label>Host<select name='agente'>%s</select></label>"
        "<label>Ambiente<select name='ambiente'>%s</select></label>"
        "<label>Criticidade<select name='criticidade'>%s</select></label>"
        "<label>Dono<select name='dono'>%s</select></label>"
        "<label>Perfil OpenSCAP<select name='perfil'>%s</select></label>"
        "<label>Desde (UTC)<input type='date' name='desde'></label>"
        "<label>Ate (UTC)<input type='date' name='ate'></label>"
        "<label>Time<select id='si-time'>%s</select></label>"
        "</div></form><div class='si-barra-ajuda'><p class='si-fraco'>%s</p>"
        "<button type='button' class='btn' id='si-alterna'>Recolher todos</button></div>"
        % (_opcoes(hosts), _opcoes([(v, v) for v in ambientes]),
           _opcoes([(v, v) for v in criticidades]), _opcoes([(v, v) for v in donos]),
           _opcoes([(v, v) for v in perfis]),
           _opcoes([(v, v) for v in catalogo.TIMES]),
           esc("Os filtros acima valem para o relatorio do botao clicado; o relatorio diz "
               "quais filtros usou e quais nao se aplicam. O PDF sai do botao Imprimir da "
               "pagina HTML. Datas e horarios em UTC.")))
    grupos = []
    for grupo, titulo_grupo in catalogo.GRUPOS:
        cartoes = ""
        quantos = 0
        for it in catalogo.CATALOGO:
            if it.grupo != grupo or not permitido(it.chave, principal, analista_com_risco):
                continue
            usa = ", ".join(_ROTULO_FILTRO[f] for f in it.filtros) or "nenhum"
            selo = ("<span class='si-pill alerta'>decifra capturas</span> " if it.decifra
                    else "<span class='si-pill ok'>dados em claro</span> ")
            if it.rota_do_host:
                acoes = ("<form method='get' action='%s/abrir' target='_blank' class='acoes'>"
                         "<input type='hidden' name='r' value='%s'><select name='host'>%s</select>"
                         "<button class='btn btn-primario'>Abrir</button></form>"
                         % (ROTA, esc(it.chave), _opcoes(hosts, "escolha o host")))
                usa = "o host escolhido (a captura se escolhe na pagina do host)"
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
            selos_time = "".join("<span class='si-pill time'>%s</span>" % esc(t) for t in times)
            cartoes += ("<div class='si-card' data-times='%s'><div><h3>%s</h3>"
                        "<div class='para'>%s</div><div class='det'>%s</div>"
                        "<div class='times'>%s</div><div class='normas'>%s</div>"
                        "<div class='det'>%sFiltros: %s</div></div>%s</div>"
                        % (esc("|".join(times)), esc(it.titulo),
                           esc(getattr(it, "para_que", "") or ""), esc(it.descricao),
                           selos_time, normas, selo, esc(usa), acoes))
            quantos += 1
        if cartoes:
            grupos.append("<details open class='si-grupo' data-grupo='%s'><summary>%s"
                          "<span class='n'>(%d)</span></summary><div class='si-catalogo'>%s</div>"
                          "</details>" % (esc(grupo), esc(titulo_grupo), quantos, cartoes))
    return filtros + "".join(grupos) + _SCRIPT_DO_CATALOGO


# Filtro por time (so na tela, sem ir para a consulta) e estado das divisoes
# guardado no navegador (localStorage).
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
    "'Recolher todos':'Expandir todos'}}"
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
    """(anterior, ultima) das capturas com conteudo do host, ou None."""
    db = getattr(controller, "db", None)
    if db is None or not hasattr(db, "ultimas_capturas_com_conteudo"):
        return None
    ids = [r[0] for r in db.ultimas_capturas_com_conteudo(host, 2)]
    return (ids[1], ids[0]) if len(ids) == 2 else None


def ligacoes(chave, consulta, anexo=None):
    """[(rotulo, url)] dos mesmos dados em CSV, JSON e no formato do anexo."""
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
    """Responde /relatorios, /relatorios/abrir e /relatorios/<chave>."""
    from urllib import parse as urlparse
    partes = urlparse.urlparse(handler.path)
    rota = partes.path.rstrip("/")
    consulta = urlparse.parse_qs(partes.query)
    risco = bool(getattr(getattr(controller, "autenticacao", None),
                         "analista_com_risco", False))
    if rota == ROTA:
        corpo = (("<style>%s</style>" % css if css else "")
                 + corpo_do_catalogo(principal, risco, opcoes_dos_filtros(controller)))
        dados = handler._pagina("Relatorios", corpo).encode("utf-8")
        handler._set_headers("text/html; charset=utf-8")
        handler.wfile.write(dados)
        return
    if rota == ROTA + "/abrir":
        it = catalogo.item((consulta.get("r") or [""])[0])
        host = (consulta.get("host") or [""])[0]
        if it is None or not it.rota_do_host or not _UUID.match(host or ""):
            handler._responde_erro(400, "Escolha o relatorio e o host.")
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
        handler._responde_erro(404, "Relatorio desconhecido.")
        return
    if not permitido(chave, principal, risco):
        handler._responde_erro(403, "Sem permissao para este relatorio.")
        return
    formato = (consulta.get("formato") or ["html"])[0]
    if formato not in saidas.FORMATOS and formato != it.anexo:
        handler._responde_erro(400, "Formato desconhecido.")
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
