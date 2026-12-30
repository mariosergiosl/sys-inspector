# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/estilo_comum.py
# DESCRIPTION: CSS common to all server screens and to the host report
#              (UX-033, 2026-12-04): theme variables, spacing and
#              typography in a single source, and the top navigation bar
#              (nav.si-menu) with the same geometry on every route: full width,
#              above the header, left aligned, fixed height and stuck to the
#              top when scrolling. The scrollbar reservation stays stable so the
#              bar does not jump horizontally between screens with and without scrolling.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html

ALTURA_DO_MENU = 34


# [F-718 to F-724, F-751 to F-755] What a screen leaves out is always said, in one way only.
def texto_cortado(texto, limite, dica=True):
    """Escaped text; when it does not fit, it ends in "..." and the whole of it goes in the tooltip."""
    texto = str(texto if texto is not None else "")
    if len(texto) <= limite:
        return html.escape(texto, quote=True)
    curto = html.escape(texto[:limite], quote=True) + "..."
    return "<span title='%s'>%s</span>" % (html.escape(texto[:4000], quote=True), curto) if dica else curto


def primeiros(itens, limite, separador=", "):
    """The first items of a list, with how many were left out: "a, b (+3)". Not escaped."""
    itens = [str(i) for i in itens or []]
    fora = len(itens) - limite
    return separador.join(itens[:limite]) + (" (+%d)" % fora if fora > 0 else "")


def aviso_de_corte(mostrados, total):
    """Line that says how many items of the list the screen shows, or "" when it shows them all."""
    if total <= mostrados:
        return ""
    from src.core.i18n import t
    return ("<p class='aviso-limite' style='color:#ffd166;font-size:12px'>%s</p>"
            % html.escape(t("Exibindo %d de %d.") % (mostrados, total)))


CSS_VARIAVEIS = (
    ":root{--bg:#121212;--fg:#e0e0e0;--acc:#0078d4;--red:#ff6b6b;--grn:#51cf66;"
    "--yel:#fcc419;--pur:#b180ff;--gry:#949494;--acc-txt:#4da3ff;--drk:#252526;--border:#333;--cyn:#4ec9b0;"
    "--si-fonte:'Segoe UI','Roboto',sans-serif;--si-fonte-mono:Consolas,monospace;"
    "--si-texto:13px;--si-texto-pequeno:12px;--si-texto-mini:10px;"
    "--si-esp-1:4px;--si-esp-2:8px;--si-esp-3:12px;--si-esp-4:16px;"
    "--si-raio:4px;--si-menu-altura:%dpx}" % ALTURA_DO_MENU)

CSS_MENU = (
    "html{scrollbar-gutter:stable}"
    ".si-menu{position:sticky;top:0;z-index:60;box-sizing:border-box;"
    "width:100%%;height:%dpx;margin:0;display:flex;flex-wrap:nowrap;"
    "justify-content:flex-start;align-items:center;gap:4px;overflow-x:auto;"
    "overflow-y:hidden;scrollbar-width:thin;scrollbar-color:#444 #141414;padding:0 16px;background:#141414;"
    "border-bottom:1px solid #2a2a2a;font-family:'Segoe UI','Roboto',sans-serif;"
    "font-size:12px;text-align:left}"
    ".si-menu .navlink{flex:0 0 auto;color:#4ec9b0;text-decoration:none;"
    "font-size:12px;line-height:18px;border:1px solid transparent;"
    "border-radius:4px;padding:3px 9px;margin:0;white-space:nowrap}"
    ".si-menu .navlink:hover{background:#222;color:#fff}"
    ".si-menu .navlink.atual{background:#222;border-color:#4ec9b0}"
    ".si-menu select{background:#1e1e1e;color:#ddd;border:1px solid #444;"
    "border-radius:4px;font-size:11px;padding:1px 4px}"
    # [AUD-226] [F-513] Up to 1700px the links are tighter, so the bar of the administrator (one
    # more item) fits 1440px, and up to 1400px a little more, so it fits 1280px without cutting PT|EN.
    "@media print{.si-menu{display:none}}"
    "@media (max-width:1700px){.si-menu{gap:2px;padding:0 8px}"
    ".si-menu .navlink{font-size:11px;padding:3px 5px}}"
    "@media (max-width:1400px){.si-menu{gap:0;padding:0 4px}.si-menu .navlink{padding:3px 2px}}" % ALTURA_DO_MENU)

# Form controls in the dark theme (used in the screen filters).
CSS_FORMULARIOS = (
    "select.si-campo,input.si-campo{background:#1e1e1e;color:#e0e0e0;"
    "border:1px solid #444;border-radius:4px;padding:3px 6px;font-size:12px;"
    "color-scheme:dark}"
    "select.si-campo:focus,input.si-campo:focus{outline:1px solid #4ec9b0;"
    "border-color:#4ec9b0}")

# [F-464] Visual base of every screen: dark form controls by
# default (no new screen shows the white browser control again),
# unified buttons and the reusable components of the new screens.
CSS_BASE = (
    "input,select,textarea,button{background:#1e1e1e;color:#e0e0e0;"
    "border:1px solid #444;border-radius:4px;padding:4px 8px;font-size:12px;"
    "font-family:inherit;color-scheme:dark}"
    "input:focus,select:focus,textarea:focus,button:focus-visible{outline:1px solid #4ec9b0;"
    "border-color:#4ec9b0}"
    "input[type=checkbox],input[type=radio]{padding:0}"
    "a.btn,button.btn{display:inline-block;color:#4ec9b0;background:transparent;"
    "text-decoration:none;border:1px solid #4ec9b0;border-radius:4px;padding:4px 12px;"
    "font-size:12px;line-height:18px;cursor:pointer;white-space:nowrap}"
    "a.btn:hover,button.btn:hover{background:#1f2f2c;color:#fff}"
    "a.btn-primario,button.btn-primario{background:#0e5a73;border-color:#4ec9b0;color:#fff}"
    "a.btn-primario:hover,button.btn-primario:hover{background:#127a99}"
    "a.btn-ativo,button.btn-ativo{background:#4ec9b0;color:#111;border-color:#4ec9b0}"
    ".si-filtros{display:flex;flex-wrap:wrap;gap:10px 16px;align-items:flex-end;"
    "background:#1b1b1c;border:1px solid #333;border-radius:6px;padding:10px 14px;margin:8px 0 14px}"
    ".si-filtros label{display:flex;flex-direction:column;gap:3px;font-size:11px;color:#949494;"
    "text-transform:uppercase;letter-spacing:.3px}"
    ".si-cards{display:flex;flex-wrap:wrap;gap:12px;margin:6px 0 14px}"
    ".si-card{background:#1b1b1c;border:1px solid #333;border-radius:6px;padding:10px 14px;"
    "min-width:160px;flex:1 1 260px}"
    ".si-card:hover{border-color:#4ec9b0}"
    ".si-card h3{margin:0 0 4px;font-size:14px;font-weight:400;color:#e0e0e0}"
    ".si-card .rot{color:#949494;font-size:11px;text-transform:uppercase;letter-spacing:.4px}"
    ".si-card .val{font-size:20px;color:#e0e0e0;margin-top:2px}"
    ".si-card .det{color:#a0a0a0;font-size:12px;margin:4px 0 8px}"
    ".si-card .acoes{display:flex;gap:6px;flex-wrap:wrap}"
    # [UX-040] Catalogue in a grid of equal width in all sections, with the
    # buttons always at the bottom of the card.
    ".si-catalogo{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));"
    "gap:12px;margin:6px 0 14px}"
    ".si-catalogo .si-card{display:flex;flex-direction:column;justify-content:space-between;"
    "min-width:0}"
    ".si-catalogo .si-card .acoes{margin-top:auto;padding-top:6px}"
    ".si-card .para{color:#ccc;font-size:12px;margin:2px 0 6px}"
    ".si-card .normas .si-pill{margin:0 4px 4px 0;font-size:10px}"
    ".si-grupo{font-size:13px;color:#ccc;font-weight:400;margin:16px 0 4px;"
    "border-bottom:1px solid #2a2a2a;padding-bottom:4px}"
    # Collapsible sections of the Reports screen: its own arrow in place of the marker.
    "details.si-grupo{border-bottom:0;padding:0}"
    "details.si-grupo>summary{cursor:pointer;list-style:none;font-size:13px;color:#ccc;"
    "border-bottom:1px solid #2a2a2a;padding:4px 0}"
    "details.si-grupo>summary::-webkit-details-marker{display:none}"
    "details.si-grupo>summary::before{content:'\\25B8';display:inline-block;width:16px;color:#4ec9b0}"
    "details.si-grupo[open]>summary::before{content:'\\25BE'}"
    "details.si-grupo>summary .n{color:#949494;font-size:12px;margin-left:6px}"
    ".si-card .times .si-pill{margin:0 4px 4px 0;font-size:10px}"
    ".si-barra-ajuda{display:flex;gap:12px;align-items:center;flex-wrap:wrap}"
    ".si-tabela{border-collapse:collapse;width:100%;font-size:12px;background:#181818}"
    ".si-tabela thead th{position:sticky;top:34px;background:#202020;text-align:left;"
    "color:#949494;font-weight:400;font-size:11px;text-transform:uppercase;padding:6px 8px;"
    "border-bottom:1px solid #333}"
    ".si-tabela td{padding:5px 8px;border-bottom:1px solid #262626;color:#ccc;vertical-align:top}"
    ".si-tabela tbody tr:nth-child(even){background:#1c1c1c}"
    ".si-tabela tbody tr:hover{background:#252b2a}"
    ".si-tabela .num{text-align:right;white-space:nowrap}"
    ".si-tabela a{color:#4ec9b0;text-decoration:none}"
    ".si-pill{display:inline-block;border-radius:10px;padding:1px 8px;font-size:11px;"
    "border:1px solid #555;color:#ccc;white-space:nowrap}"
    ".si-pill.ok{color:#51cf66;border-color:#2f6b3a}"
    ".si-pill.alerta{color:#fcc419;border-color:#7a6215}"
    ".si-pill.erro{color:#ff6b6b;border-color:#7a2e2e}"
    ".si-pill.info{color:#4ec9b0;border-color:#24564c}"
    ".si-pill.time{color:#c0a8ff;border-color:#4b3d7a}"
    ".si-fraco{color:#949494;font-size:11px}")

# [UX-042] Sortable tables and machine identification in three columns
# (Host, IP, ID), with the same typography on all auxiliary screens.
CSS_TABELAS = (
    "table.si-ordenavel td{font-size:13px}"
    "table.si-ordenavel th{cursor:pointer;user-select:none;white-space:nowrap}"
    "table.si-ordenavel th:hover{color:#e0e0e0}"
    "table.si-ordenavel th.si-sem-ordem{cursor:default}"
    "table.si-ordenavel .si-seta{color:#4ec9b0;margin-left:4px;font-size:9px}"
    "td.si-host{font-size:13px;color:#4ec9b0;white-space:nowrap}"
    "td.si-ip{font-size:12px;font-family:Consolas,monospace;color:#bbb;white-space:nowrap}"
    "td.si-id{font-size:11px;font-family:Consolas,monospace;color:#949494;white-space:nowrap}"
    "td.si-data{font-size:12px;white-space:nowrap}"
    "td.si-quebra{white-space:normal;overflow-wrap:break-word;word-break:normal;min-width:220px}")

CSS_COMUM = CSS_VARIAVEIS + CSS_MENU + CSS_FORMULARIOS + CSS_BASE + CSS_TABELAS

# [UX-042] Column sorting on every table.si-ordenavel: clicking the
# header toggles ascending and descending; the cell data-sort (instant,
# number) beats the text; an IPv4 address sorts by octet. Rows with
# colspan (empty table message) stay where they are.
JS_ORDENAVEL = (
    "<script>(function(){"
    "function chave(td){if(!td)return [2,''];var v=td.getAttribute('data-sort');"
    "if(v===null)v=(td.textContent||'').trim();"
    "var ip=/^([0-9]+)[.]([0-9]+)[.]([0-9]+)[.]([0-9]+)$/.exec(v);"
    "if(ip)return [0,((+ip[1])*16777216)+((+ip[2])*65536)+((+ip[3])*256)+(+ip[4])];"
    "if(/^-?[0-9][0-9.,]*( ?[a-zA-Z%]{0,3})?$/.test(v)){var n=parseFloat(v.replace(',','.'));"
    "if(!isNaN(n))return [0,n];}"
    "return [1,v.toLowerCase()];}"
    "function ligar(tb){var cab=tb.tHead?tb.tHead.rows[0]:tb.rows[0];if(!cab)return;"
    "[].forEach.call(cab.cells,function(th,i){if(th.classList.contains('si-sem-ordem'))return;"
    "th.addEventListener('click',function(){"
    "var fonte=tb.tBodies.length?tb.tBodies[0].rows:tb.rows;"
    "var linhas=[].slice.call(fonte).filter(function(r){return r!==cab&&"
    "!r.querySelector('td[colspan]')&&r.cells.length>i;});if(!linhas.length)return;"
    "var asc=th.getAttribute('data-ordem')!=='asc';"
    "[].forEach.call(cab.cells,function(c){c.removeAttribute('data-ordem');"
    "var s=c.querySelector('.si-seta');if(s)c.removeChild(s);});"
    "th.setAttribute('data-ordem',asc?'asc':'desc');var s=document.createElement('span');"
    "s.className='si-seta';s.innerHTML=asc?'&#9650;':'&#9660;';th.appendChild(s);"
    "linhas.sort(function(a,b){var x=chave(a.cells[i]),y=chave(b.cells[i]);"
    "if(x[0]!==y[0])return x[0]-y[0];var r=x[1]<y[1]?-1:(x[1]>y[1]?1:0);return asc?r:-r;});"
    "var pai=linhas[0].parentNode;linhas.forEach(function(r){pai.appendChild(r);});});});}"
    "[].forEach.call(document.querySelectorAll('table.si-ordenavel'),ligar);"
    "})();</script>")


def celulas_do_host(hostname, ip, uuid, fqdn=None, link=None, esc=None):
    """
    [UX-042] Three machine cells: Host (13px), IP (12px mono) and ID (the
    first 8 characters of the UUID, 11px mono; the full one in the tooltip).
    PARAMETER link: address of the host name, when there is one.
    PARAMETER esc: escape function (html.escape by default).
    """
    if esc is None:
        import html
        esc = html.escape
    uuid = str(uuid or "")
    nome = esc(hostname or "agente ainda nao identificado")
    if link:
        nome = "<a href='%s' style='color:#4ec9b0;text-decoration:none'>%s</a>" % (esc(link), nome)
    return ("<td class='si-host' title='%s'>%s</td><td class='si-ip' data-sort='%s'>%s</td>"
            "<td class='si-id' title='%s'>%s</td>"
            % (esc(fqdn or hostname or ""), nome, esc(ip or ""), esc(ip or "") or "&ndash;",
               esc(uuid), esc(uuid[:8])))


CABECALHO_DO_HOST = "<th>Host</th><th>IP</th><th>ID</th>"


def pill(texto, classe="info"):
    """State pill; text already escaped by the caller."""
    return "<span class='si-pill %s'>%s</span>" % (classe, texto)


def estilo():
    """<style> block with the common CSS."""
    return "<style>%s</style>" % CSS_COMUM


def barra_superior(links_html, rotulo=None):
    """The common navigation bar, with the links already built."""
    # [AUD-215] The screen reader label goes in the request language.
    from src.core.i18n import t
    return "<nav class='si-menu' aria-label='%s'>%s</nav>" % (rotulo or t("Telas do servidor"), links_html)
