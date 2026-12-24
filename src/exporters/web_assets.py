# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/web_assets.py
# DESCRIPTION: Contains the static HTML/CSS/JS assets for the report.
#              Serves as the Frontend Resource bundle.
#
#              UPDATED v0.70.02:
#              - FEAT: Added 'Duration' column to Table Structure (Header & Colgroup).
#              - FEAT: Added CSS class .phys-alert for Hardware Drop Alerts (CRC/Frame).
#              - FIX: Adjusted table widths to accommodate the new timing column.
#              - MAINTAINED: All features, logic, and documentation from v0.61.00.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
from src.core import risk
from src.core import badges as badges_reg

# ------------------------------------------------------------------------------
# 1. LEGEND COMPONENT
# ------------------------------------------------------------------------------
# Generated from src/core/risk.py, and not written by hand.
#
# The table that existed here was a copy kept in parallel and had already
# drifted from the source: it announced "+512 EDR Latency (Process Frozen)", a bit that
# no collector assigns, and omitted the level of each signal. A report that describes
# a rule the tool does not apply is worse than a report without a legend.


def _linhas_legenda():
    """
    Two rows per signal: the compact one (bit/label/severity) and, right
    below, the explanation in full, always VISIBLE.

    [2026-08-18] Before, the explanation only went in the title (hover): in testing, the
    remark was "ainda estou tentando entender a numeracao e valores": a
    popup whose only way to understand each row is to hover over it,
    one at a time, teaches nothing at a glance. The explanation of risk.SINAIS
    is already written in that tone (what the signal means for security/forensics,
    not only the technical name); it only needed to stop being hidden.
    """
    linhas = ""
    for bit, _chave, rotulo, severidade, explicacao in risk.SINAIS:
        linhas += ("<tr><td>+%d</td><td>%s</td>"
                   "<td style='color:%s'>%s</td></tr>"
                   "<tr class='leg-exp-row'><td></td>"
                   "<td colspan='2'><span class='leg-sig'>%s</span></td></tr>"
                   % (bit, _esc_legenda(rotulo),
                      risk.CORES.get(severidade, "#888"), severidade,
                      _esc_legenda(explicacao)))
    return linhas


def _esc_legenda(valor):
    """Minimal escape for text coming from risk.SINAIS inside an attribute/cell."""
    return (str(valor).replace("&", "&amp;").replace('"', "&quot;")
            .replace("<", "&lt;").replace(">", "&gt;"))


def _botoes_filtro():
    """
    One filter button per key of src.core.badges.TAG_MAP, in the same order.

    There was a hand-written list of 11 buttons here, which had already fallen
    behind (IMMUTABLE and DELETED had a badge and no filter) even before
    F-201 added 13 new badges. A present signal nobody
    can isolate in a tree of hundreds of processes is there only
    formally (D-028); generating from here, from the SAME registry that draws the badge,
    is what prevents the next divergence.
    """
    linhas = ""
    for tag, (icone, _cls, tooltip, _sig) in badges_reg.TAG_MAP.items():
        linhas += ('<span class="filter-btn" data-badge="%s" '
                   'onclick="setFilter(\'%s\', this)" '
                   'title="%s">%s</span>\n                    '
                   % (html.escape(tag, quote=True), tag,
                      html.escape(tooltip, quote=True), icone))
    return linhas


FILTER_BAR_HTML = _botoes_filtro()

# Badges the filter bar draws through its own path (outside the
# TAG_MAP): NEW (node.is_new) and NET ERR (aggregated counters). They need a
# legend too, otherwise the popup lies by omission about two buttons that
# are right there next to it.
_BADGES_FORA_DO_MAPA = (
    ("NEW", "✨", "Processo novo nesta captura, ausente na anterior.",
     "Sozinho e neutro (todo host cria processos o tempo todo). O valor "
     "forense esta em CRUZAR com o resto da arvore: processo novo com "
     "caminho gravavel, ou novo direto sob PID 1 sem passar por um "
     "gerenciador de servico conhecido, pesa mais que o badge isolado."),
    ("NET ERR", "❌",
     "Falhas de rede: retransmissoes TCP mais pacotes descartados, somadas, deste processo E DE TODOS OS DESCENDENTES dele.",
     "Pode ser so problema de infraestrutura (link instavel, MTU errado). "
     "Tambem e a assinatura de C2 mal configurado ou de exfiltracao para "
     "um destino que bloqueia/reseta a conexao repetidamente. O badge do "
     "pai pode ser MAIOR que a soma dos filhos visiveis: ele conta a "
     "subarvore inteira, inclusive os ramos ainda nao expandidos. O painel "
     "de detalhe mostra as duas leituras, deste processo e com os "
     "descendentes."),
)


def _linhas_legenda_badges():
    linhas = ""
    for tag, icone, explicacao, significado in _BADGES_FORA_DO_MAPA:
        linhas += ("<tr><td>%s</td><td>%s</td><td>%s<br><span class='leg-sig'>%s</span></td></tr>"
                   % (icone, _esc_legenda(tag), _esc_legenda(explicacao),
                      _esc_legenda(significado)))
    for tag, (icone, _cls, explicacao, significado) in badges_reg.TAG_MAP.items():
        linhas += ("<tr><td>%s</td><td>%s</td><td>%s<br><span class='leg-sig'>%s</span></td></tr>"
                   % (icone, _esc_legenda(tag), _esc_legenda(explicacao),
                      _esc_legenda(significado)))
    return linhas


BADGE_LEGEND_HTML = ("""
<div class="score-legend-wrapper">
    <span class="legend-icon" title="Legenda dos badges" onclick="toggleLegend(this)">?</span>
    <div class="legend-backdrop" onclick="this.closest('.score-legend-wrapper').classList.remove('open')"></div>
    <div class="score-tooltip">
        <span class="legend-close" onclick="this.closest('.score-legend-wrapper').classList.remove('open')" title="Fechar">&times;</span>
        <h4>Badges da arvore de processos</h4>
        <div style="font-size:10px; color:#999; margin-bottom:6px;">
            Rotulo tecnico (o que a sonda observou) e, logo abaixo em cinza,
            o que isso costuma significar para seguranca e pericia.
        </div>
        <table class="badge-legend">%s</table>
        <div style="font-size:9px; color:#a0a0a0; margin-top:5px;
                    border-top:1px solid #333; padding-top:2px;">
            * Clique num icone da barra de Filters para isolar so os
            processos com aquele sinal. Esta lista e a mesma fonte que
            desenha os icones (src/core/badges.py): nunca fica desatualizada
            em relacao aos botoes ao lado.
        </div>
    </div>
</div>
""" % _linhas_legenda_badges())

LEGEND_HTML = ("""
<div class="score-legend-wrapper">
    <span class="legend-icon" title="Anomaly Score Rules" onclick="toggleLegend(this)">?</span>
    <div class="legend-backdrop" onclick="this.closest('.score-legend-wrapper').classList.remove('open')"></div>
    <div class="score-tooltip">
        <span class="legend-close" onclick="this.closest('.score-legend-wrapper').classList.remove('open')" title="Fechar">&times;</span>
        <h4>Sinais do anomaly score (campo de bits)</h4>
        <table>%s</table>
        <div style="font-size:9px; color:#a0a0a0; margin-top:5px;
                    border-top:1px solid #333; padding-top:2px;">
            * Cada bit e um sinal observado. O VALOR somado nao mede gravidade:
            o nivel exibido vem dos sinais presentes, e sobe um degrau quando
            dois ou mais de peso coincidem.
        </div>
    </div>
</div>
""" % _linhas_legenda())

# ------------------------------------------------------------------------------
# 2. CSS STYLES (Supports New Badges & Dark Theme)
# ------------------------------------------------------------------------------
CSS_BASE = r"""
:root { --bg:#121212; --fg:#e0e0e0; --acc:#0078d4; --red:#ff6b6b; --grn:#51cf66; --yel:#fcc419; --pur:#b180ff; --gry:#949494;--acc-txt:#4da3ff; --drk:#252526; --border:#333; --cyn:#4ec9b0; }
/* [F-239] It used to be 20px around the whole body. On a screen whose information is horizontal
   (the command tree truncates with "..."), that frame was width taken from what is read. Top and
   bottom stay at zero because the sticky bar already brings its own spacing. */
/* The page fills the window and does NOT scroll: what scrolls is the tree. See .tabela-rolagem. */
/* `overflow:hidden` on html AS WELL, and not only on body: without it the window stays scrollable
   by script even without a scrollbar, and a `window.scrollTo` moved the viewport to 1844px of empty
   area. The screen went BLANK and the page looked broken. */
html { height: 100%; overflow: hidden; }
/* [UX-033] The common top bar takes the whole width, without the side spacing of the body of this
   page. */
body > .si-menu { margin: 0 -8px; width: calc(100% + 16px); flex: 0 0 auto; }
body {
    font-family:'Segoe UI', 'Roboto', monospace; background:var(--bg);
    color:var(--fg); padding:0 8px; font-size:13px; margin:0;
    height: 100%; box-sizing: border-box;
    display: flex; flex-direction: column; overflow: hidden;
}
/* The tabs that are NOT the tree (Findings, ATT&CK) also scroll inside, for the same reason: two
   scrollbars on the same screen are always one too many. */
.findings-container { overflow: auto; flex: 1 1 auto; min-height: 0; scrollbar-color: #555 #1a1a1a; }
.table-container { display: flex; flex-direction: column; min-height: 0; flex: 1 1 auto; }
.table-container.panel-hidden, .findings-container.panel-hidden { display: none; }

/* [F-220] Control to collapse the inventory. */
.inv-toggle {
    display:inline-flex; align-items:center; gap:6px; cursor:pointer;
    color:var(--gry); font-size:11px; text-transform:uppercase;
    letter-spacing:1px; padding:2px 6px; margin-bottom:6px; user-select:none;
}
.inv-toggle:hover { color:var(--cyn); }
.inv.oculto { display:none; }
/* [F-233] Capture taken with the test scenario running. */
.aviso-cenario { margin:0 0 6px; padding:6px 12px; border:1px solid #ff8c42;
    border-left:5px solid #ff8c42; background:rgba(255,140,66,0.10); color:#ffcfa8;
    font-size:12px; border-radius:3px; }
/* [UX-017] Summary of the collapsed inventory, next to the control. */
.inv-resumo { color:#9a9a9a; text-transform:none; letter-spacing:0; margin-right:10px; }
/* [UX-016] Process detail: what is default stays collapsed with a count. */
.det-recolhido, .probe-calados { margin:4px 0 2px; font-size:11px; color:#aaa; }
.vuln-cab { margin:6px 0; font-size:13px; }
.vuln-filtros { margin:6px 0; font-size:12px; color:#aaa; }
.vuln-filtros label { margin-right:12px; cursor:pointer; }
.det-recolhido summary, .probe-calados summary { cursor:pointer; color:#8a8a8a; }
.det-recolhido summary:hover, .probe-calados summary:hover { color:var(--cyn); }
.btn-fechar-det { float:right; position:sticky; top:0; cursor:pointer; font-size:11px;
    color:#ccc; border:1px solid #555; border-radius:3px; padding:2px 8px;
    background:#2a2a2a; margin:2px 4px 4px 8px; z-index:2; }
.btn-fechar-det:hover { color:#fff; border-color:var(--cyn); }

/* [F-238] The tree scrolls inside its own box, on BOTH axes. Without this the table was cut and
   there was no way to reach what went beyond the width: the data existed and was unreachable, which
   is worse than not having the data. */
/* ONE scrollbar, and it belongs to the tree.
   The first version let the page scroll AS WELL, and the result was two competing scrollbars, the
   page one huge without proportional content. The page now takes exactly the window height, the
   sticky bar and the tabs have their own height, and the tree gets what is left. Only the tree
   scrolls. */
.tabela-rolagem {
    overflow: auto; flex: 1 1 auto; min-height: 120px; scrollbar-color: #555 #1a1a1a;
    border: 1px solid var(--border); border-radius: 4px;
}
/* Fixed header while scrolling: losing the column name after twenty rows turns a number into a
   riddle.
   The column header lives INSIDE this box, and not in the sticky top bar. Outside it, horizontal
   scrolling would move only the body and the columns would stop matching their titles, which is
   worse than not scrolling. */
/* A SINGLE source of geometry: the header lives INSIDE the table, so it cannot disagree with the
   body. While they were two elements (a flex div on top of a table), each attempt to align them
   opened a new mismatch: colgroup against the divs, then `min-width:100%` stretching only the body,
   then `table-layout:fixed` shrinking only the table. The <thead> solves it by construction, and
   not by adjustment. */
.tabela-rolagem thead th {
    position: sticky; top: 0; background: var(--drk); z-index: 5;
    text-align: center; text-transform: uppercase; font-size: 11px;
    color: #aaa; font-weight: bold; padding: 3px 5px; line-height: 14px;
    border-bottom: 2px solid #444;
}
/* The table never shrinks below the sum of the columns: that is what ensures body and header scroll
   together, instead of the body being compressed. */
/* The table width is the sum of the columns; the box scrolls when it does not fit. `max-content`
   inflated the PAGE instead of the box. */
/* Header and body must have EXACTLY the same width, otherwise the columns do not match.
   `min-width:100%` stretched the TABLE to the container while the header stayed at the sum of the
   columns: each body column gained a bit and the title fell behind. Both are now exactly the sum of
   the variables. */
/* Fills the container and grows beyond it when the columns ask for more; the box is what scrolls.
   With the header inside the table, stretching or shrinking moves both together, so this can no
   longer misalign. */
.tabela-rolagem table { width: 100%; min-width: max-content; }

/* [F-219] Drag handle on the right edge of the header, same mechanism as the Manager screen
   (JS_COLUNAS_AJUSTAVEIS). */
.col-grip { position:absolute; top:0; right:0; width:6px; bottom:0;
               cursor:col-resize; user-select:none; }
/* The handle must SHOW. With nothing on screen, only whoever happens to hover the right pixel finds
   out the column is resizable. The small mark shows the border between columns and the drag cursor
   confirms what it does. */
.col-grip::after {
    content: ''; position: absolute; right: 2px; top: 22%; bottom: 22%;
    width: 1px; background: #4a4a4a;
}
.col-grip:hover::after { background: var(--cyn); width: 2px; }
.col-grip:hover { background:var(--cyn); opacity:0.5; }


/* [F-219] Width of the Processes tab columns in a SINGLE SOURCE.
   The same number used to live in two places (the header divs and the table colgroup): changing one
   without the other misaligned the screen, the usual silent divergence. Now dragging changes the
   variable and both ends follow together by construction. */
:root {
    --w-cmd: 540px;   /* px, not %: the table uses width:max-content */
    --w-pid: 60px;
    --w-dur: 90px;
    --w-user: 90px;
    --w-nice: 50px;
    --w-cpu: 60px;
    --w-rss: 80px;
    --w-dhot: 100px;
    --w-dhist: 100px;
    --w-ntx: 90px;
    --w-nrx: 90px;
    --w-alerts: 320px;
}
/* --- HEADER & LAYOUT --- */
/* It no longer needs to be "sticky": the whole page does not scroll anymore, so the top stays where
   it is by construction. Sticky here, with a page that does not scroll, only created a needless
   stacking context. */
.sticky-wrapper {
    flex: 0 0 auto; z-index: 1000;
    background-color: var(--bg);
    padding: 10px 20px 0 20px;
    border-bottom: 1px solid var(--acc);
    box-shadow: 0 5px 15px rgba(0,0,0,0.5);
}
.hdr { display:flex; justify-content:space-between; align-items:center; margin-bottom:15px; }
.title h1 { margin:0; font-weight:300; font-size:26px; color:var(--acc-txt); letter-spacing:-0.5px; }
.title span { font-size:0.6em; color:#949494; margin-left:10px; }
.subtitle { color:var(--gry); font-size:0.85em; text-transform:uppercase; letter-spacing:2px; margin-top:4px; font-weight:bold; }
.meta { text-align:right; color:#888; font-size:0.9em; }

/* --- CARDS --- */
.inv { display:grid; grid-template-columns:repeat(auto-fit,minmax(380px,1fr)); gap:15px; margin-bottom:15px; }
.card { background:var(--drk); border:1px solid #444; padding:12px; border-radius:4px; display:flex; flex-direction:column; }
.card h3 { margin:0 0 10px 0; border-bottom:1px solid #444; color:var(--acc-txt); font-size:11px; text-transform:uppercase; display:flex; justify-content:space-between; align-items:center; }
.kv { display:grid; grid-template-columns: 140px 1fr; gap:10px; border-bottom:1px solid #2a2a2a; padding-bottom:2px; align-items:baseline; }
.kv:last-child { border-bottom: none; }
.kv-k { color:var(--gry); font-weight:normal; } .kv-v { font-weight:600; color:#ddd; word-break:break-all; }

/* --- PHYSICAL DROP ALERT (v0.70) --- */
.phys-alert {
    border: 1px solid var(--red);
    background: rgba(255, 107, 107, 0.1);
    color: var(--red);
    padding: 8px;
    margin-bottom: 15px;
    border-radius: 4px;
    font-weight: bold;
    text-align: center;
    animation: pulse 2s infinite;
    font-family: 'Consolas', monospace;
    font-size: 12px;
}
@keyframes pulse { 0% { opacity: 0.8; } 50% { opacity: 1; } 100% { opacity: 0.8; } }

/* --- SCROLLABLE LIST BOX (Files/Libs) --- */
.list-box {
    max-height: 250px;
    overflow-y: auto;
    overflow-x: hidden;
    border: 1px solid #333;
    background: #1a1a1a;
    padding: 5px;
    border-radius: 3px;
}
.list-box::-webkit-scrollbar { width: 8px; }
.list-box::-webkit-scrollbar-track { background: #222; }
.list-box::-webkit-scrollbar-thumb { background: #444; border-radius: 4px; }
.list-box::-webkit-scrollbar-thumb:hover { background: var(--acc); }

/* --- DISK TOPOLOGY SPECIFIC SCROLL (FIXED HEIGHT WRAPPER) --- */
.disk-topology-wrapper {
    display: block;
    position: relative;
    height: 180px;  /* FIXED HEIGHT for container */
    /* overflow: hidden; */ /* Contain overflow */
    border: 1px solid #333;
    border-radius: 3px;
    background: #1a1a1a;
}

.disk-topology-box {
    height: 100%;
    width: 100%;
    overflow-y: scroll; /* Force Scrollbar */
    padding: 5px;
    box-sizing: border-box;
}

/* High Contrast Scrollbar */
.disk-topology-box::-webkit-scrollbar { width: 12px; }
.disk-topology-box::-webkit-scrollbar-track { background: #000; border-left: 1px solid #333; }
.disk-topology-box::-webkit-scrollbar-thumb { background: #888; border-radius: 6px; border: 2px solid #000; }
.disk-topology-box::-webkit-scrollbar-thumb:hover { background: var(--acc); }

/* --- TOPOLOGY STYLES --- */
.disk-root { margin-bottom: 5px; border-bottom: 1px solid #333; padding-bottom: 5px; }
.disk-header { display: flex; align-items: center; gap: 10px; font-weight: bold; }
.disk-icon { color: var(--acc-txt); cursor: pointer; font-family: monospace; font-size: 14px; border: 1px solid #444; width: 16px; height: 16px; display: flex; align-items: center; justify-content: center; border-radius: 3px; background: #333; }
.disk-details { display: none; margin-left: 20px; margin-top: 5px; border-left: 1px solid #444; padding-left: 10px; font-size: 0.9em; color: #bbb; }
.disk-details.show { display: block; }
.disk-part { margin-top: 3px; }
.disk-meta { font-size: 0.85em; color: #a0a0a0; margin-left: 5px; }
.hctl-tag { background: #333; color: var(--cyn); padding: 1px 4px; border-radius: 2px; font-size: 0.85em; border: 1px solid #444; }
.btn-print-disk { cursor: pointer; font-size: 10px; padding: 1px 5px; border: 1px solid #555; border-radius: 3px; background: #222; color: #aaa; }
.btn-print-disk:hover { background: var(--acc); color: white; border-color: var(--acc); }

.net-grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 5px; font-size: 0.95em; margin-bottom: 5px; }
.net-iface { font-weight: bold; color: var(--acc-txt); }
/* [F-504] The whole network, inside a box of the height of the disks one. */
.net-box { max-height: 180px; overflow-y: auto; padding-right: 6px; }
.net-box::-webkit-scrollbar { width: 12px; }
.net-box::-webkit-scrollbar-track { background: #000; border-left: 1px solid #333; }
.net-box::-webkit-scrollbar-thumb { background: #888; border-radius: 6px; border: 2px solid #000; }
.net-linhas { color: #bbb; font-family: monospace; font-size: 11px; padding: 1px 0 1px 10px; }
.net-linhas div { overflow-wrap: anywhere; }
.net-gw-dns { margin-top: 8px; border-top: 1px dashed #444; padding-top: 4px; font-size: 0.9em; color: #888; }

/* --- BADGES & ICONS --- */
/* [F-237] The strip between the filter field and the tree header added 15px of margin plus 20px of
   container padding: almost one wasted process row, on the screen where height is the scarce
   resource. */
.controls { display:flex; flex-direction: column; gap:8px; margin-bottom:4px; width: 100%; }
.legend { display:flex; gap:15px; background:#222; padding:8px 12px; border:1px solid #444; border-radius:3px; align-items:center; flex-wrap:wrap; width: 100%; box-sizing: border-box; }
.leg-grp { display:flex; align-items:center; gap:10px; padding-right:15px; border-right:1px solid #444; }
.leg-grp:last-child { border:none; }
/* [UX-020] The filter group wraps instead of going past the screen width and hiding CLEAR. */
.legend .leg-grp { flex-wrap:wrap; min-width:0; max-width:100%; row-gap:4px; }
.leg-lbl { font-weight:bold; color:#aaa; font-size:11px; text-transform:uppercase; }

/* LEGEND BARS (Restored) */
.bar { width:60px; height:8px; border-radius:2px; display:inline-block; }
.grad-prio { background: linear-gradient(to right, var(--red), var(--grn)); }
.grad-cpu { background: linear-gradient(to right, var(--grn), var(--red)); }

/* Base Tag Style */
.tag {
    display:inline-flex; align-items:center; justify-content:center;
    padding:1px 4px; border-radius:3px;
    font-weight:bold; margin-right:1px; cursor:help;
    font-size:16px; /* Optimized for Emojis */
    border:1px solid transparent;
    vertical-align: middle;
}

/* The ALERTS column may use TWO lines: the row height is already set by the DISK column, which
   takes three. Before, the badges were forced onto a single line (global rule `td {
   white-space:nowrap }`) and the excess was cut, with the height left unused beside it. A slightly
   smaller font for the same reason: more signals fit in the same space. */
/* COMMAND TREE also wraps, up to three lines. The whole row already has that height because of the
   DISK column, and the command truncated with "..." hid exactly the argument that matters in an
   analysis (the path the binary was launched from is usually at the end). Beyond three lines it
   cuts again, so a huge command line does not push the whole table. */
td:first-child:not(.det-cell) {
    /* NO `display:-webkit-box`: it takes the cell out of the table flow, and that produced the huge
       gap between the command and the PID column (the cell took the declared width, the text
       squeezed into ~150px). Normal line wrapping is enough; the column width is what limits it. */
    white-space: normal; overflow-wrap: anywhere; line-height: 1.4;
}
td.alert-cell, td:last-child {
    white-space: normal; overflow: visible; text-overflow: clip;
    line-height: 1.5;
}
td:last-child .tag { margin-right: 1px; margin-bottom: 2px; }
.tag:hover { transform: scale(1.2); transition: 0.1s; background: rgba(255,255,255,0.1); }

/* Custody detail: the LIMITS of the acquisition, right below the level. Smaller font but a readable
   color on purpose: it is a caveat, not a decorative footer. */
.fnd-cust-det {
    margin-top: 3px; font-size: 10.5px; color: #a0a0a0; line-height: 1.5;
    white-space: normal; word-break: break-word;
}
.fnd-cust-det code { color: var(--cyn); font-size: 10px; word-break: break-all; }

/* --- ROUTING FOR ANALYSIS (C-044) --- */
/* A block visually distinct from the rest of the finding detail on purpose: it does not speak to
   the host operator, it speaks to whoever will continue the work outside the hosts, and that change
   of audience must be seen before it is read. */
.fnd-referral {
    margin: 8px 0; padding: 8px 10px;
    border-left: 3px solid var(--cyn);
    background: rgba(78,201,176,0.06);
    border-radius: 0 3px 3px 0;
}
.fnd-ref-hdr {
    color: var(--cyn); font-weight: bold; font-size: 11px;
    text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 5px;
}
.fnd-ref-why {
    display: block; text-transform: none; letter-spacing: 0;
    font-weight: normal; color: #8a8a8a; font-size: 10px; margin-top: 1px;
}
.fnd-ref-tbl { width: 100%; border-collapse: collapse; font-size: 11.5px; }
.fnd-ref-tbl td {
    padding: 2px 6px 2px 0; vertical-align: top;
    white-space: normal; overflow: visible; text-overflow: clip;
}
.fnd-ref-k { color: #999; width: 190px; font-weight: bold; }
.fnd-ref-tbl code { color: var(--yel); word-break: break-all; }

/* Visually Hidden (But searchable/filterable) */
.visually-hidden {
    position: absolute;
    width: 1px; height: 1px; margin: -1px;
    padding: 0; overflow: hidden;
    clip: rect(0, 0, 0, 0); border: 0;
}

/* Badge Filters in Toolbar (Clickable) */
.filter-btn { cursor: pointer; opacity: 0.7; transition: 0.2s; font-size: 16px; margin: 0 4px; }
.filter-btn:hover { opacity: 1.0; transform: scale(1.2); }
/* [UI] Active indicator: outline (not border) so it never shifts neighbor icons */
.filter-btn.active { opacity: 1.0; outline: 2px solid var(--red); outline-offset: 2px; border-radius: 3px; }

/* Special Badges (Backgrounds can be minimal now, relying on Icon) */
.t-warn { border-color:var(--red); background:rgba(255, 107, 107, 0.1); }
/* [2026-08-20] These two carry a number, so they are the widest and the ones that pushed the row
   height the most: the inner padding added to the outer margin made two lines where one fit. */
.t-err  { background:var(--red); color:#000; padding:0 3px; margin-right:1px; }
.t-warn { padding:0 3px; margin-right:1px; }
.t-err span, .t-warn span { font-size:0.9em; }
/* [F-311] Signal names instead of the raw number: smaller than the icons, so the severity badge is
   not bigger than the others. */
.t-warn { font-size:12px; }
.t-warn .t-sinais { font-size:10px; font-weight:normal; opacity:.85;
                    margin-left:3px; white-space:normal; text-align:left; }

.btn-clear { cursor:pointer; padding:2px 6px; border-radius:3px; border:1px solid #555; font-size:10px; font-weight:bold; color:#aaa; background:#333; }
/* [UI] Sort buttons styled as bare icons, symmetric with .filter-btn (no gray box) */
.btn-act { cursor:pointer; opacity:0.7; transition:0.2s; font-size:16px; margin:0 4px; display:inline-block; }
.btn-act:hover { opacity:1.0; transform: scale(1.2); }
/* [UI] Active sort indicator, identical to the active filter outline (no layout shift) */
.btn-act.sort-active { opacity:1.0; outline: 2px solid var(--red); outline-offset: 2px; border-radius: 3px; }
#search { width:100%; padding:8px; background:#252526; border:1px solid #555; color:white; border-radius:3px; font-family:monospace; box-sizing:border-box; }

/* --- TABLE STYLES --- */
/* [F-239] No side frame: all the width goes to the tree. */
.table-container { padding: 0 0 12px 0; }
table { width:100%; border-collapse:collapse; font-size:12px; table-layout:fixed; }
th { text-align:left; background:#2d2d30; padding:10px 5px; border-bottom:2px solid #444; color:#aaa; text-transform:uppercase; font-size:11px; }
td { padding:6px 5px; border-bottom:1px solid #2a2a2a; vertical-align:middle; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.row:hover { background:#2a2d2e; cursor:pointer; }
.row.warn { background:rgba(244,135,113,0.08); border-left:3px solid var(--red); }
.exp { color:var(--acc-txt); font-weight:bold; display:inline-block; width:16px; height:16px; line-height:14px; text-align:center; background:#333; border:1px solid #555; border-radius:3px; cursor:pointer; }
.hidden { display:none; }
tr.det-row { display:none; } tr.det-row.show { display:table-row; }
/* The detail cell uses colspan and spans the whole table: it must not inherit the FIRST COLUMN
   rules, otherwise its width becomes that of the Command Tree column and the panel shrinks. */
.det-cell { width:auto; background:#151515; border-left:3px solid var(--acc); padding:20px; white-space:normal; }
.det-blk { margin-bottom:15px; border-bottom:1px solid #333; padding-bottom:10px; }
.det-title { color:var(--acc-txt); font-weight:bold; margin-bottom:8px; display:block; font-size:1.1em; border-bottom:1px solid #444; padding-bottom:2px; }
.ctx-tbl { width:100%; border-spacing:0; }
.ctx-lbl { color:#949494; width:150px; vertical-align:top; }
.ctx-val { color:#ccc; font-family:'Consolas',monospace; white-space: pre-wrap; word-break: break-all; }
.hctl { color:var(--cyn); font-weight:bold; background:rgba(78, 201, 176, 0.1); padding:0 3px; border-radius:2px; }
.disk-str { color:#888; font-size:0.9em; margin-left:10px; font-style:normal; }
/* Without JavaScript the mount point stays visible. */
.disk-str[data-dk]:empty::after { content:"(" attr(data-dk) ")"; }
.d-na { opacity:0.4; font-style:italic; }
.io-r { color:var(--grn); } .io-w { color:var(--red); }
.io-agg { color:#a0a0a0; font-size:10px; display:block; margin-top:2px; }
.net-agg { color:#a0a0a0; font-size:9px; display:block; margin-top:2px; }
.cpu-hi { color:var(--red); font-weight:bold; }
.lib-list { max-height:150px; overflow-y:auto; background:#1a1a1a; padding:5px; border:1px solid #333; color:#bbb; }

/* Legend Tooltip */
/* [FIX] It was :hover with the popup anchored (position:absolute) near the "?" icon. On a small
   monitor, with the icon down in the filter bar, the popup was born overflowing the window bottom;
   scrolling TO it took the mouse out of the hover area and it closed by itself before the analyst
   read the lower half. Now it is a click (see toggleLegend in the JS) and the popup is FIXED and
   CENTERED on the screen: it always fits whole in the viewport, at any resolution, and the inner
   scroll (when the list does not fit) is always reachable because the popup no longer depends on
   where the button is on the page nor on the mouse staying over it. */
.score-legend-wrapper { position: relative; display: inline-flex; align-items: center; justify-content: center; margin-left: 8px; vertical-align: middle; }
.legend-icon { background: var(--drk); border: 1px solid var(--acc); color: var(--acc-txt); width: 20px; height: 20px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-weight: bold; font-size: 12px; cursor: pointer; }
.legend-backdrop {
    display: none; position: fixed; inset: 0; z-index: 9998;
    background: rgba(0,0,0,0.6);
}
.score-legend-wrapper.open .legend-backdrop { display: block; }
.score-tooltip {
    display: none; position: fixed; top: 50%; left: 50%;
    transform: translate(-50%, -50%); z-index: 9999;
    background: #1e1e1e; border: 1px solid var(--acc); padding: 14px;
    width: 460px; max-width: 90vw; max-height: 80vh; overflow-y: auto;
    box-shadow: 0 10px 40px rgba(0,0,0,0.9); border-radius: 6px;
    text-align: left;
}
.score-legend-wrapper.open .score-tooltip { display: block; }
.legend-close {
    position: absolute; top: 8px; right: 10px; cursor: pointer;
    color: #888; font-size: 16px; font-weight: bold; line-height: 1;
}
.legend-close:hover { color: var(--red); }
.score-tooltip h4 { margin: 0 0 8px 0; color: var(--acc-txt); border-bottom: 1px solid #333; padding-bottom: 4px; font-size: 12px; text-transform: uppercase; padding-right: 20px; }
.score-tooltip table { width: 100%; border-collapse: collapse; table-layout: fixed; }
/* [FIX] The global 'td { white-space:nowrap; text-overflow:ellipsis }' (process tree rule) leaked
   into this table and cut label and severity in the middle of the word ("carregou kernel via
   ke...", "Hig..."). Here the text MUST wrap: it is the only explanation of each signal the report
   offers before the analyst clicks on an actual process. */
.score-tooltip td {
    padding: 4px 4px; border-bottom: 1px solid #333; color: #ccc; font-size: 11px;
    white-space: normal; overflow: visible; text-overflow: clip; vertical-align: top;
}
.score-tooltip td:first-child { color: var(--red); font-weight: bold; text-align: right; padding-right: 8px; width: 52px; }
.score-tooltip td:nth-child(2) { width: auto; }
.score-tooltip td:last-child { width: 60px; font-weight: bold; text-align: right; white-space: nowrap; }
/* Badge legend: 1st column is the icon (not a number), 2nd is the highlighted short name, 3rd the
   explanation; a layout different from the score legend. */
.score-tooltip table.badge-legend td:first-child { color: inherit; font-weight: normal; text-align: center; padding-right: 4px; width: 26px; font-size: 15px; }
.score-tooltip table.badge-legend td:nth-child(2) { color: #fff; font-weight: bold; width: 96px; white-space: normal; }
.score-tooltip table.badge-legend td:last-child { width: auto; font-weight: normal; text-align: left; white-space: normal; color: #ccc; }
/* Forensic/security meaning: more discreet than the technical label above it, but readable: it is
   the answer to "what does this actually mean". */
.leg-sig { color: #888; font-size: 10px; font-style: italic; display: inline-block; margin-top: 2px; }
/* Explanation line of the score popup: visual continuation of the compact line above it, without
   its own repeated border. */
.leg-exp-row td { border-bottom: 1px solid #333 !important; padding-top: 0 !important; padding-bottom: 6px !important; }
/* Forensic meaning in the "Probe Signals" block of the process detail (same text as risk.SINAIS,
   see _render_probe_signals). */
.probe-sig { color: #888; font-size: 10px; font-style: italic; white-space: normal; margin-top: 2px; }
.probe-sig-calado { border-left: 2px solid #444; padding-left: 4px; }

/* --- TABS (Findings / Processes) --- */
/* The tab switch uses this class, never the inline style: the table header declares display:flex
   inline, and clearing the inline style would turn it back to block, stacking the columns
   vertically. */
.panel-hidden { display: none !important; }
.tabbar { display: flex; gap: 4px; padding: 0 10px; border-bottom: 2px solid #444; }
.tab {
    padding: 8px 18px; cursor: pointer; font-size: 12px; font-weight: bold;
    text-transform: uppercase; letter-spacing: 0.5px; color: #888;
    border: 1px solid transparent; border-bottom: none; border-radius: 4px 4px 0 0;
    user-select: none;
}
.tab:hover { color: #ddd; background: #2a2d2e; }
.tab-active { color: var(--acc-txt); background: #252526; border-color: #444; margin-bottom: -2px; }
.tab-count {
    display: inline-block; min-width: 16px; padding: 1px 5px; margin-left: 5px;
    background: var(--red); color: #fff; border-radius: 8px; font-size: 10px;
}
/* [UX-015] Active filter and filter without findings in the Findings tab. */
.fnd-filtro-ativo { display:none; cursor:pointer; margin:0 0 8px; font-size:11px;
    font-weight:bold; color:#000; background:var(--yel); border-radius:10px; padding:2px 10px; }
.fnd-vazio { display:none; margin:0 0 10px; padding:8px 10px; border:1px dashed #666;
    color:#ccc; font-size:12px; border-radius:3px; }
/* [C-046] The host asks for memory acquisition. */
.aquisicao-aviso { margin:0 0 12px; padding:8px 12px; border:1px solid var(--red);
    border-left:4px solid var(--red); background:rgba(255,107,107,0.08); color:#f0c0c0;
    font-size:12px; border-radius:3px; }
.aquisicao-aviso ul { margin:4px 0 0 18px; padding:0; max-height:40vh; overflow:auto; }
.aquisicao-aviso > summary { cursor:pointer; }
/* [F-200] What the action destroys. */
.fnd-impacto { margin:6px 0; padding:6px 9px; border-left:3px solid var(--yel);
    background:rgba(252,196,25,0.07); color:#e8d9a8; font-size:12px; }
/* [UX-014] Structured evidence in a mini table. */
/* [AUD-069] table-layout:auto: the general table rule is fixed, and here the columns split the
   width evenly and broke long paths. */
.fnd-ev-tab { border-collapse:collapse; font-size:11px; margin:2px 0 6px;
    table-layout:auto; width:auto; max-width:100%; }
.fnd-ev-tab th { text-align:left; color:#9a9a9a; border-bottom:1px solid #444;
    padding:2px 8px 2px 0; font-weight:bold; }
.fnd-ev-tab td { padding:2px 8px 2px 0; color:#ddd; font-family:monospace;
    white-space:normal; word-break:normal; overflow-wrap:break-word; vertical-align:top; }
/* [UX-020] Date, time and PID never break in the middle. */
.fnd-ev-tab td.col-quando, .fnd-ev-tab td.col-pid { white-space:nowrap; }
.fnd-ev-resto { color:#888; font-size:10px; }
/* [F-429, UX-019] Tables of the vulnerabilities, collection and controls tabs at full width; light
   links on the dark background; the state does not wrap. */
.vuln-tab, .coleta-tab, .controles-tab { width:100%; }
[data-panel="vulns"] a, [data-panel="coleta"] a, [data-panel="controles"] a { color:#6cb6ff; }
[data-panel="vulns"] a:visited, [data-panel="coleta"] a:visited,
[data-panel="controles"] a:visited { color:#b99cff; }
.fnd-ev-tab td.col-estado { white-space:nowrap; word-break:normal; }
/* [F-430] Controls and Response tab: columns by the colgroup width, without breaking words; tactic
   as the group title and one item per line. */
.ctl-card { background:#252526; border:1px solid #3a3a3a; border-left:4px solid #4ec9b0;
    border-radius:4px; margin:8px 0; padding:8px 12px; font-size:12px; }
.ctl-cab { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:6px; }
.ctl-cab .fnd-nav { margin:0 0 0 auto; }
/* [UX-021] Collapsible card: the summary is the technique line, with an arrow. */
summary.ctl-cab { cursor:pointer; list-style:none; margin-bottom:0; }
summary.ctl-cab::-webkit-details-marker { display:none; }
summary.ctl-cab::before { content:'\25B8'; color:#4ec9b0; }
details.ctl-card[open] > summary.ctl-cab::before { content:'\25BE'; }
details.ctl-card[open] > summary.ctl-cab { margin-bottom:6px; }
.ctl-conta { color:#9a9a9a; font-size:11px; }
.ctl-nome { color:#bbb; }
.ctl-grade { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:6px 24px;
    overflow-wrap:break-word; }
.ctl-tit { color:#9a9a9a; font-weight:bold; text-transform:uppercase; font-size:10px;
    letter-spacing:1px; margin:6px 0 2px; }
.ctl-grade > div > .ctl-tit:first-child { margin-top:0; }
@media (max-width: 900px) { .ctl-grade { grid-template-columns:minmax(0,1fr); } }
.controles-tab .ctl-tatica { margin-top:6px; color:#ddd; }
.controles-tab .ctl-tatica:first-child { margin-top:0; }
.controles-tab .ctl-item { padding-left:10px; line-height:1.5; }
/* [F-428] Buttons to go to each tab from the finding, and the highlight on arrival. */
.fnd-nav { margin:2px 0 4px 0; font-size:10px; display:flex; flex-wrap:wrap; gap:6px; }
.fnd-nav .fnd-ir-off { color:#9a9a9a; border:1px dashed #555; border-radius:3px;
    padding:1px 6px; cursor:help; }
tr.vuln-destaque td { background:#23344a !important;
    box-shadow: inset 0 2px 0 #4ec9b0, inset 0 -2px 0 #4ec9b0; }
/* [C-146] Pivot from the technique to the processes. */
.atk-semproc { color:#a0a0a0; font-size:10px; margin-left:8px; font-style:italic; }
.tab-count-txt { margin-left: 4px; font-size: 11px; color: #9a9a9a; text-transform: none; }

/* --- FINDINGS PANEL --- */
.findings-container { padding: 12px 16px 40px 16px; }
.fnd-empty { color: #a0a0a0; font-style: italic; padding: 20px; }
.fnd-summary { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.fnd-chip {
    padding: 5px 12px; border: 1px solid #555; border-radius: 14px;
    font-size: 11px; color: #ccc; cursor: pointer; user-select: none;
}
.fnd-chip:hover { background: #2a2d2e; }
.fnd-chip b { margin-right: 4px; font-size: 13px; }
.fnd-chip-zero { opacity: 0.4; }
.fnd-chip-all { border-style: dashed; }
.fnd-list { display: flex; flex-direction: column; gap: 8px; }
.fnd-item { background: #252526; border-left: 4px solid #444; border-radius: 3px; padding: 8px 12px; }
.fnd-item:hover { background: #2a2d2e; }
.fnd-head { display: flex; align-items: center; gap: 10px; cursor: pointer; }
.fnd-sev {
    color: #1e1e1e; font-weight: bold; font-size: 10px; text-transform: uppercase;
    padding: 2px 8px; border-radius: 3px; min-width: 60px; text-align: center;
}
.fnd-title { font-weight: bold; color: #eee; flex: 1; }
.fnd-tech {
    font-family: monospace; font-size: 10px; color: var(--yel);
    border: 1px solid #555; padding: 1px 6px; border-radius: 3px;
    cursor: pointer; transition: 0.15s;
}
.fnd-tech:hover { background: var(--yel); color: #1e1e1e; }
.fnd-src {
    font-size: 10px; color: #888; text-transform: uppercase;
    border: 1px dashed #555; padding: 1px 6px; border-radius: 3px;
}
/* [UX-035] Target on the title line, as a badge, cut with an ellipsis. */
.fnd-target { font-family: monospace; font-size: 11px; color: #bbb; flex: 0 1 auto;
    max-width: 38%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    border: 1px solid #444; border-radius: 3px; padding: 0 6px; background: #1b1b1b; }
.fnd-det { display: none; margin: 8px 0 4px 70px; padding-top: 8px; border-top: 1px dashed #444; }
.fnd-desc { color: #bbb; font-size: 12px; margin-bottom: 6px; }
.fnd-rec { color: var(--grn); font-size: 12px; margin-bottom: 6px; }
.fnd-refs { color: #999; font-size: 11px; margin-bottom: 6px; }
.fnd-conf {
    font-size: 10px; text-transform: uppercase; letter-spacing: 0.5px;
    border: 1px solid #555; padding: 1px 6px; border-radius: 3px; cursor: help;
}
.fnd-custody { color: #999; font-size: 11px; margin-bottom: 6px; cursor: help; }
/* Guided "how to read" strip (1 Findings -> 2 Processes -> 3 ATT&CK). */
.read-guide {
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    margin: 10px 0 0; padding: 6px 12px; font-size: 11px; color: #aaa;
    background: #1f1f1f; border-radius: 4px;
}
.read-guide .rg-lbl { color: #a0a0a0; text-transform: uppercase; letter-spacing: 1px; font-size: 10px; }
.read-guide .rg-step { cursor: pointer; padding: 2px 6px; border-radius: 3px; transition: 0.15s; }
.read-guide .rg-step:hover { background: #2d2d2d; color: #eee; }
.read-guide .rg-step b { color: var(--acc-txt); margin-right: 4px; }
.read-guide .rg-step em { color: #a0a0a0; font-style: normal; margin-left: 4px; }
.read-guide .rg-arrow { color: #949494; }
/* Technique cited by a finding, clicked to pivot back to the findings. */
/* [UX-020] A single style for every jump button between tabs: the same as "Ver processo" in the
   findings. */
.atk-back, .fnd-nav .fnd-ir {
    font-size: 10px; color: var(--grn); border: 1px solid var(--grn);
    padding: 2px 8px; border-radius: 3px; cursor: pointer; white-space: nowrap;
    margin-left: 8px;
}
.fnd-nav .fnd-ir { margin-left: 0; }
.atk-back:hover, .fnd-nav .fnd-ir:hover { background: var(--grn); color: #1e1e1e; }
/* [F-431] Compact matrix of the ATT&CK tab and the controls count on the card. */
.atk-legenda { color:#9a9a9a; font-size:11px; margin:6px 0 2px; }
.atk-link-inline { font-size:11px; margin:0 4px; white-space:nowrap; }
.atk-matriz { display:flex; gap:8px; overflow-x:auto; margin:8px 0 12px; padding-bottom:4px; }
.atk-col { min-width:130px; background:#252526; border:1px solid #3a3a3a; border-radius:4px;
    padding:6px; }
.atk-col-tit { font-size:10px; color:#9a9a9a; text-transform:uppercase; letter-spacing:1px;
    margin-bottom:4px; }
.atk-cel { display:block; font-family:monospace; font-size:11px; color:#ddd; cursor:pointer;
    border-left:3px solid #444; padding:2px 6px; margin:2px 0; background:#1e1e1e; }
.atk-cel:hover { background:#2d2d2d; }
.atk-ctl { font-size:11px; color:#bbb; margin:4px 0; }
.conf-na { font-size:10px; color:#a0a0a0; border:1px dashed #555; border-radius:3px;
    padding:1px 6px; white-space:nowrap; }
.pilula { display:inline-block; padding:1px 8px; border-radius:10px; color:#000;
    font-weight:bold; font-size:10px; white-space:nowrap; font-family:inherit; }
/* Temporary highlight of the target technique, when pivoting from the finding to the ATT&CK tab. */
.atk-flash { box-shadow: 0 0 0 2px var(--yel); transition: box-shadow 0.3s; }
.fnd-ev-title { color: var(--acc-txt); font-size: 10px; text-transform: uppercase; font-weight: bold; margin: 8px 0 4px 0; }
.fnd-ev-row { display: flex; gap: 8px; margin-bottom: 3px; align-items: flex-start; }
.fnd-ev-k { color: #888; font-size: 11px; min-width: 90px; font-family: monospace; }
.fnd-ev-v {
    margin: 0; color: #ccc; font-size: 11px; font-family: monospace;
    white-space: pre-wrap; word-break: break-all; flex: 1;
    background: #1e1e1e; padding: 4px 6px; border-radius: 3px; max-height: 220px; overflow: auto;
}
/* Pivot to the running process (only appears when there is a match). */
.fnd-pivot {
    font-size: 10px; color: var(--grn); border: 1px solid var(--grn);
    padding: 2px 8px; border-radius: 3px; cursor: pointer; white-space: nowrap;
}
.fnd-pivot:hover { background: var(--grn); color: #1e1e1e; }

/* Temporary highlight of the target row after the pivot. */
@keyframes pivotPulse {
    0%   { background: rgba(78,201,176,0.55); }
    100% { background: transparent; }
}
.pivot-target { animation: pivotPulse 2.5s ease-out; }
/* [UX-020] The jump target stays marked after the pulse, with an outline that is also readable over
   the red critical severity row. */
tr.pivot-target td { box-shadow: inset 0 2px 0 #4ec9b0, inset 0 -2px 0 #4ec9b0; }
.atk-item.pivot-target, .ctl-card.pivot-target { outline: 2px solid #4ec9b0; outline-offset: 2px; }
/* [UX-020] The jump stops at a row that sits below the fixed header. */
tr[data-pid], tr.vuln-linha, .atk-item, .ctl-card, .fnd-item { scroll-margin-top: 140px; }
.aviso-pivo {
    display: none; position: fixed; bottom: 16px; left: 50%; transform: translateX(-50%);
    z-index: 3000; background: #2a2a1a; border: 1px solid var(--yel);
    color: var(--yel); padding: 10px 18px; border-radius: 4px; font-size: 12px;
    max-width: 70%; box-shadow: 0 8px 24px rgba(0,0,0,0.6);
}

/* [F-244] Filter that matches nothing.
   The tree was simply EMPTY, and on screen "no result" and "broken" are indistinguishable. That
   ambiguity made a correct filter (KEXEC_LOAD) be reported as a defect. Same family as D-020:
   absence is an answer, and an answer is written.
   It stays in the document FLOW, not floating: it is not a passing notice, it is the current state
   of the screen, and it goes away only when the filter changes. */
.filtro-vazio {
    display: none; margin: 10px 0; padding: 12px 16px; border-radius: 4px;
    background: #2a2a1a; border: 1px solid var(--yel); border-left-width: 4px;
    color: var(--yel); font-size: 13px; line-height: 1.6;
}
.filtro-vazio .fv-titulo { font-weight: bold; display: block; margin-bottom: 4px; }
.filtro-vazio .fv-termo { font-family: monospace; color: #fff; }
.filtro-vazio .fv-dica { color: #bbb; font-size: 12px; }

/* --- ATT&CK REFERENCE --- */
.atk-intro { color: #bbb; font-size: 13px; margin-bottom: 14px; max-width: 1000px; line-height: 1.6; }
.atk-tac-badge { display:inline-block; background:#2a2a1a; border:1px solid var(--yel); color:var(--yel); font-size:10px; padding:1px 7px; border-radius:10px; margin-right:5px; }
.atk-list { display: flex; flex-direction: column; gap: 8px; }
.atk-item { background: #252526; border-left: 4px solid var(--yel); border-radius: 3px; padding: 10px 12px; }
.atk-head { display: flex; align-items: center; gap: 10px; }
.atk-id { font-family: monospace; font-weight: bold; color: var(--yel); font-size: 12px; }
.atk-name { color: #eee; font-weight: bold; flex: 1; }
.atk-qty {
    background: #333; color: #ccc; font-size: 10px; padding: 1px 8px;
    border-radius: 8px; border: 1px solid #555;
}
.atk-tactic { color: #999; font-size: 12px; margin-top: 6px; }
.atk-desc { color: #ccc; font-size: 13.5px; margin-top: 8px; line-height: 1.65; }
.atk-link { color: var(--acc-txt); font-size: 10px; text-decoration: none; display: inline-block; margin-top: 6px; }
.atk-link:hover { text-decoration: underline; }

/* Printing (Save PDF button). The screen fills the window and only the tree scrolls; on paper that
   cut the report at the window height, because html, body and the scroll boxes have fixed height
   and overflow:hidden (AUD-035, UX-004). When printing everything goes back to the normal flow and
   grows as much as needed. */
@media print {
    html, body { height: auto !important; overflow: visible !important;
                 display: block !important; }
    .tabela-rolagem, .findings-container, .table-container, .list-box {
        overflow: visible !important; max-height: none !important;
        height: auto !important; flex: none !important; }
    thead th { position: static !important; }
    .legend-backdrop, .score-tooltip, .legend-icon { display: none !important; }
    /* [AUD-035] Disk topology, library lists and finding evidence had a fixed height or their own
       scrolling: the PDF cut the rest. */
    .disk-topology-wrapper, .disk-topology-box, .net-box, .lib-list, .fnd-ev-v {
        height: auto !important; max-height: none !important;
        overflow: visible !important; }
    .fnd-ev-v { white-space: pre-wrap !important; word-break: break-word; }
    .inv.oculto { display: grid !important; }
    .busca-linha, .inv-toggle, .read-guide, .col-grip, .pilula-filtro,
    .btn-print-disk, .btn-fechar-det { display: none !important; }
}

/* [AUD-035] Classes used by the report and without a style until 2026-11-23.
   [AUD-069] Only the detail label: the ALERTS column badge uses the same class (badges.py) and has
   data-filter; without the :not the icon shrank. */
.t-unsafe:not([data-filter]) { border-color: var(--red); background: rgba(255,107,107,0.12);
            color: var(--red); font-size: 11px; padding: 0 4px; }
.exp.disabled { opacity: .35; cursor: not-allowed; }

/* [UX-006] Search line: count of what is on screen and pill of the active badge filter. */
.busca-linha { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.busca-linha #search { flex: 1 1 320px; }
.contagem-processos { color: #9a9a9a; font-size: 11px; white-space: nowrap; }
.pilula-filtro { display: none; cursor: pointer; font-size: 11px; font-weight: bold;
                 color: #000; background: var(--yel); border-radius: 10px;
                 padding: 2px 9px; white-space: nowrap; }
.filter-btn .fb-n { font-size: 9px; color: #bbb; margin-left: 1px; }
.filter-btn.fb-zero { opacity: .25; }
.filter-btn.fb-zero:hover { opacity: .6; }
/* [UX-012] Visible focus for whoever navigates by keyboard. */
[role="button"]:focus-visible { outline: 2px solid var(--cyn); outline-offset: 2px; }
"""

# ------------------------------------------------------------------------------
# 3. JAVASCRIPT (State Preservation, AJAX, & Logic)
# ------------------------------------------------------------------------------
JS_BLOCK = r"""

// [F-220] Collapses the inventory (System, Storage, Network) and gives the height back to the
// process tree. The state stays in the browser: whoever works with the tree does not want to
// collapse the block for each report they open.
function alternarInventario(){
    var bloco = document.getElementById('bloco-inventario');
    var seta = document.getElementById('inv-seta');
    var rotulo = document.getElementById('inv-rotulo');
    if (!bloco) return;
    var oculto = bloco.classList.toggle('oculto');
    if (seta) seta.innerHTML = oculto ? '&#9654;' : '&#9660;';
    if (rotulo) rotulo.textContent = oculto ? 'Mostrar inventario'
                                            : 'Ocultar inventario';
    try { localStorage.setItem('si_inv_oculto', oculto ? '1' : '0'); } catch (e) {}
}
(function(){
    // [UX-017] Collapsed by default: the inventory hardly changes during the analysis and took ~30%
    // of the height. It only opens by itself for whoever asked before.
    function restaurar(){
        var guardado = null;
        try { guardado = localStorage.getItem('si_inv_oculto'); } catch (e) {}
        if (guardado !== '0') { alternarInventario(); }
    }
    if (document.readyState === 'loading'){
        document.addEventListener('DOMContentLoaded', restaurar);
    } else { restaurar(); }
})();
    // --- STATE MANAGEMENT ---
    var state = {
        expandedPids: new Set(),
        detailsOpenPids: new Set(),
        currentFilter: "",
        // Exact filter by badge (data-filter) and active sorting, separate from the free text
        // search (AUD-034).
        badgeFilter: "",
        sortMetric: null,
        // Original order of the tree, kept before the first reordering so the reset button gives
        // back the parent-child hierarchy without reloading.
        originalOrder: null
    };

    // --- TREE INTERACTION ---
    function toggleBranch(pid) {
        var btn = document.getElementById('b-'+pid);
        if(btn && btn.classList.contains('disabled')) return;

        var closed = btn && btn.innerText === '+';
        if(btn) btn.innerText = closed ? '-' : '+';

        // Track state
        if(closed) state.expandedPids.add(parseInt(pid));
        else state.expandedPids.delete(parseInt(pid));

        document.querySelectorAll('.c-'+pid).forEach(r => {
            if(closed) r.classList.remove('hidden');
            else {
                r.classList.add('hidden');
                var childPid = r.dataset.pid;
                // Recursive close logic
                var sub = document.getElementById('b-'+childPid);
                if(sub && sub.innerText==='-') toggleBranch(childPid);

                var det = document.getElementById('d-'+childPid);
                if(det) det.classList.remove('show');
            }
        });
        // [AUD-068] Expanding or collapsing changes what is on screen.
        atualizarContagem();
    }

    function toggleDet(pid) {
        var el = document.getElementById('d-'+pid);
        if(el) {
            el.classList.toggle('show');
            if(el.classList.contains('show')) state.detailsOpenPids.add(parseInt(pid));
            else state.detailsOpenPids.delete(parseInt(pid));
            if (el.classList.contains('show')) { preencheDetalhe(el); carregarDetalhe(el, pid); }
        }
    }

    // [F-064] Detail on demand on the reduced screen: the server sends the detail HTML when the row
    // opens, and the screen report no longer loads megabytes of routine process detail. A failure
    // becomes text on screen, never an empty panel.
    function carregarDetalhe(el, pid) {
        var caixa = el.querySelector('.det-sob-demanda');
        if (!caixa || !window.SI_DETALHE_URL || caixa.dataset.estado) { return; }
        caixa.dataset.estado = 'carregando';
        caixa.textContent = 'Carregando o detalhe do PID ' + pid + '...';
        fetch(window.SI_DETALHE_URL.replace('{pid}', String(parseInt(pid))),
              {credentials: 'same-origin'})
            .then(function (r) {
                if (!r.ok) { throw new Error('HTTP ' + r.status); }
                return r.text();
            })
            .then(function (html) {
                caixa.outerHTML = html;
                preencheDetalhe(el);
                if (typeof prepararTeclado === 'function') { prepararTeclado(el); }
            })
            .catch(function (e) {
                caixa.dataset.estado = '';
                caixa.textContent = 'Nao foi possivel carregar o detalhe' + ' (' + e.message
                    + '). Feche e abra a linha para tentar de novo, ou use '
                    + '"Detalhe de todos os processos".';
            });
    }

    function restoreTreeState() {
        // Re-open branches. Copy before iterating: toggleBranch changes the Set.
        Array.from(state.expandedPids).forEach(pid => {
            var btn = document.getElementById('b-'+pid);
            if(btn && btn.innerText === '+') toggleBranch(pid);
        });
    }

    // --- FILTERING ---
    // [AUD-034 / UX-002] A single view, computed from the whole state: free text search
    // (state.currentFilter), exact filter by badge (state.badgeFilter, through data-filter) and
    // active sorting (state.sortMetric). Before, each function changed the rows on its own:
    // filtering after sorting returned the hidden tree in the wrong order, and sorting with a
    // filter on showed everything again.
    function filterTable() {
        var caixaBusca = document.getElementById("search");
        state.currentFilter = caixaBusca ? caixaBusca.value.toUpperCase() : "";
        // [F-244] aplicarVista counts what matched (casaram) and calls avisaFiltroVazio( ) when the
        // result is zero.
        var casaram = aplicarVista();
        return casaram;
    }

    // [UX-010] Search with a short delay: on the 10 MB report each key redid the scan of thousands
    // of rows.
    function filtrarComAtraso() {
        clearTimeout(window.__siBuscaTimer);
        window.__siBuscaTimer = setTimeout(filterTable, 180);
    }

    // Searchable text of the row, computed once (UX-010). It includes the hidden text of the badges
    // and the data-filter of each one.
    function textoDaLinha(r) {
        if (r._siTxt === undefined) {
            var txt = (r.textContent || '').toUpperCase();
            r.querySelectorAll('.tag').forEach(function (b) {
                if (b.dataset.filter) { txt += ' ' + b.dataset.filter.toUpperCase(); }
            });
            r._siTxt = txt;
        }
        return r._siTxt;
    }

    function linhaTemBadge(r, badge) {
        return !!r.querySelector('.tag[data-filter="' + badge + '"]');
    }

    function aplicarVista() {
        var termo = state.currentFilter || "";
        var badge = state.badgeFilter || "";
        var filtrando = (termo !== "" || badge !== "");
        var casaram = 0;
        var linhas = document.querySelectorAll(".proc-row");
        linhas.forEach(function (r) {
            var btn = document.getElementById('b-' + r.dataset.pid);
            if (filtrando) {
                var ok = true;
                if (badge && !linhaTemBadge(r, badge)) { ok = false; }
                if (ok && termo && textoDaLinha(r).indexOf(termo) === -1) { ok = false; }
                if (btn) { btn.classList.add('disabled'); }
                if (ok) { r.style.display = ""; r.classList.remove('hidden'); casaram++; }
                else { r.style.display = "none"; }
            } else if (state.sortMetric) {
                // Sorted view: flat list, without hierarchy.
                r.style.display = ""; r.classList.remove('hidden');
                if (btn) { btn.innerText = '•'; btn.classList.add('disabled'); }
            } else {
                if (btn) { btn.classList.remove('disabled'); btn.innerText = '+'; }
                r.style.display = "";
                if (r.classList.contains('root')) { r.classList.remove('hidden'); }
                else { r.classList.add('hidden'); }
            }
        });
        if (filtrando || state.sortMetric) {
            document.querySelectorAll('.det-row').forEach(function (d) { d.classList.remove('show'); });
        } else {
            restoreTreeState();
        }
        var rotulo = badge ? ('badge ' + badge + (termo ? ' + "' + termo + '"' : '')) : termo;
        avisaFiltroVazio(rotulo, casaram, filtrando);
        atualizarPilula();
        atualizarContagem();
        return casaram;
    }

    // "Exibindo X de Y processos" next to the search (UX-006).
    function atualizarContagem() {
        var caixa = document.getElementById('contagem-processos');
        if (!caixa) { return; }
        var linhas = document.querySelectorAll('.proc-row');
        var visiveis = 0;
        linhas.forEach(function (r) {
            if (r.style.display !== 'none' && !r.classList.contains('hidden')) { visiveis++; }
        });
        var modo = '';
        if (!state.currentFilter && !state.badgeFilter) {
            modo = state.sortMetric ? ' (ordenados)' : ' (arvore: ramos recolhidos nao contam)';
        }
        caixa.textContent = 'Exibindo __V__ de __T__ processos'.replace('__V__', visiveis)
            .replace('__T__', linhas.length) + modo;
    }

    // Fixed pill of the active badge filter, with the X to clear it.
    function atualizarPilula() {
        var p = document.getElementById('pilula-filtro');
        if (!p) { return; }
        if (!state.badgeFilter) { p.style.display = 'none'; p.textContent = ''; return; }
        p.textContent = 'Filtro: ' + state.badgeFilter + ' ✕';
        p.title = 'Clique para remover o filtro ' + state.badgeFilter;
        p.style.display = 'inline-block';
    }

    // [F-244] A filter without results must SAY there is no result.
    //
    // Without this, the tree just empties, and from the screen it is impossible to tell "no process
    // has this signal in this capture" from "the filter broke". That exact ambiguity led the
    // KEXEC_LOAD filter to be reported as a defect when it was correct: there was no process with
    // the signal, and the screen did not say so.
    //
    // The notice is NOT passing. It describes the current state of the screen, so it stays until
    // the filter changes.
    function avisaFiltroVazio(termo, casaram, filtrando) {
        var caixa = document.getElementById('filtro-vazio');
        if (!caixa) { return; }
        if (!filtrando || casaram > 0) {
            caixa.style.display = 'none';
            caixa.innerHTML = '';
            return;
        }
        var total = document.querySelectorAll('.proc-row').length;
        caixa.innerHTML =
            '<span class="fv-titulo">Nenhum processo desta captura casa com o filtro.</span>' +
            'Filtro aplicado: <span class="fv-termo"></span>. ' +
            'Foram examinados ' + total + ' processos.' + '<br>' +
            '<span class="fv-dica">Isto e uma resposta, e nao uma falha: o sinal ' +
            'procurado nao esta presente nesta captura. Use LIMPAR para voltar a ' +
            'arvore inteira.</span>';
        // The term comes from the search box, that is, from the operator. It goes in as TEXT, never
        // concatenated into HTML.
        caixa.querySelector('.fv-termo').textContent = termo;
        caixa.style.display = 'block';
    }

    // EXACT filter by badge (data-filter), separate from the text search: clicking the SSH icon
    // must not match a process whose command contains "ssh". setFilter('') clears both (CLEAR
    // button and pivot). Clicking the active badge again turns its filter off.
    function setFilter(val, el) {
        if (!val) {
            state.badgeFilter = "";
            var busca = document.getElementById("search");
            if (busca) { busca.value = ""; }
            state.currentFilter = "";
        } else if (state.badgeFilter === val && el && el.classList.contains('active')) {
            state.badgeFilter = "";
            el = null;
        } else {
            state.badgeFilter = val;
        }
        // [UI] Highlight the active filter badge (single active filter at a time)
        document.querySelectorAll(".filter-btn").forEach(function(b){ b.classList.remove("active"); });
        if (el && state.badgeFilter) el.classList.add("active");
        aplicarVista();
    }

    // [AUD-068] The pill removes only the badge filter; the typed search stays.
    function limparBadge() {
        state.badgeFilter = "";
        document.querySelectorAll(".filter-btn").forEach(function(b){ b.classList.remove("active"); });
        aplicarVista();
    }

    // Counts, at load, how many processes have each badge and writes it on the button itself; a
    // badge without processes is dimmed (UX-006). Clicking a dimmed one still works: the screen
    // answers there is no process with the signal.
    // [AUD-068] One pass over the rows, and not one per button.
    function contarBadges() {
        var contagem = {};
        document.querySelectorAll('.proc-row').forEach(function (r) {
            var vistos = {};
            r.querySelectorAll('.tag[data-filter]').forEach(function (t) {
                var f = t.getAttribute('data-filter');
                if (!vistos[f]) { vistos[f] = true; contagem[f] = (contagem[f] || 0) + 1; }
            });
        });
        document.querySelectorAll('.filter-btn[data-badge]').forEach(function (b) {
            var tag = b.getAttribute('data-badge');
            var n = contagem[tag] || 0;
            var sup = b.querySelector('.fb-n');
            if (!sup) { sup = document.createElement('sup'); sup.className = 'fb-n'; b.appendChild(sup); }
            sup.textContent = n;
            if (n === 0) {
                b.classList.add('fb-zero');
                b.title = (b.title || tag) + ' (nenhum processo nesta captura)';
            }
        });
        atualizarContagem();
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', contarBadges);
    } else { contarBadges(); }

    // [AUD-069] The print CSS does not open <details>: the content of a collapsed block is not
    // drawn. It opens for printing and restores the state afterwards.
    var detalhesAbertosNaImpressao = [];
    window.addEventListener('beforeprint', function () {
        detalhesAbertosNaImpressao = [];
        document.querySelectorAll('details:not([open])').forEach(function (d) {
            d.open = true; detalhesAbertosNaImpressao.push(d);
        });
    });
    window.addEventListener('afterprint', function () {
        detalhesAbertosNaImpressao.forEach(function (d) { d.open = false; });
        detalhesAbertosNaImpressao = [];
    });

    // --- UTILS ---
    function toggleDisk(name) {
        // [UPDATED] Sanitize name for ID selector (match with Python logic)
        var safeName = name.replace(/[^a-zA-Z0-9_-]/g, '_');

        var el = document.getElementById('dd-'+safeName);
        var btn = document.getElementById('db-'+safeName);
        if(el && btn) {
            if(el.classList.contains('show')) { el.classList.remove('show'); btn.innerText = '+'; }
            else { el.classList.add('show'); btn.innerText = '-'; }
        }
    }

    function resetTree() {
        // Returns the tree to the initial state WITHOUT reloading the page.
        //
        // This used to be a location.reload(): besides reprocessing a report of more than 10MB, the
        // reload went back to the default tab, so whoever asked to "reset the tree" was thrown out
        // of it.
        var tbody = document.querySelector(".table-container tbody");
        if (tbody && state.originalOrder) {
            state.originalOrder.forEach(function (n) { tbody.appendChild(n); });
        }

        state.expandedPids.clear();
        state.detailsOpenPids.clear();
        state.currentFilter = "";
        state.badgeFilter = "";
        state.sortMetric = null;

        var busca = document.getElementById("search");
        if (busca) busca.value = "";

        document.querySelectorAll(".proc-row").forEach(function (r) {
            r.style.display = "";
            if (r.classList.contains("root")) r.classList.remove("hidden");
            else r.classList.add("hidden");
            var btn = document.getElementById("b-" + r.dataset.pid);
            if (btn) { btn.classList.remove("disabled"); btn.innerText = "+"; }
        });
        document.querySelectorAll(".det-row").forEach(function (d) {
            d.classList.remove("show");
        });

        document.querySelectorAll(".filter-btn").forEach(function (b) {
            b.classList.remove("active");
        });
        document.querySelectorAll(".btn-act").forEach(function (b) {
            b.classList.remove("sort-active");
        });
        // [AUD-034] The empty filter notice described a filter the reset had just removed.
        avisaFiltroVazio("", 0, false);
        atualizarPilula();
        atualizarContagem();
    }

    function sortView(metric, el) {
        var tbody = document.querySelector(".table-container tbody");
        if (!tbody) return;
        var rows = Array.from(tbody.querySelectorAll(".proc-row"));
        // The hierarchical order only exists in the initial DOM: if it is lost without a copy, the
        // only way to recover it would be reloading the page.
        if (state.originalOrder === null) {
            state.originalOrder = Array.from(tbody.children);
        }
        state.sortMetric = metric;
        rows.sort((a, b) => {
            var va = parseFloat(a.dataset[metric] || 0);
            var vb = parseFloat(b.dataset[metric] || 0);
            return vb - va;
        });
        rows.forEach(r => { tbody.appendChild(r); var det = document.getElementById('d-'+r.dataset.pid); if(det) tbody.appendChild(det); });
        // [UI] Highlight the active sort badge (independent from the filter highlight)
        document.querySelectorAll(".btn-act").forEach(function(b){ b.classList.remove("sort-active"); });
        if (el) el.classList.add("sort-active");
        // [AUD-034] Sorting with a filter on keeps the filter: the view is recomputed from the
        // whole state.
        aplicarVista();
    }

    // Function to Print Storage Card content (Handles 100+ disks by removing Scroll)
    function printStorage() {
        var content = document.getElementById('storage-card').innerHTML;
        var win = window.open('', '', 'height=600,width=800');
        // A popup blocker returns null: without this guard the click raised a script error and
        // nothing happened, without notice (UX-004).
        if (!win) {
            alert('O navegador bloqueou a janela de impressao. Permita janelas '
                  + 'para esta pagina e tente de novo.');
            return;
        }
        win.document.write('<html><head><title>Storage Topology</title>');
        win.document.write('<style>');
        win.document.write('body{font-family:sans-serif; background:#fff; color:#000;}');
        // KEY FIX: Override .list-box to allow full expansion
        win.document.write('.list-box, .disk-topology-box { max-height: none !important; overflow: visible !important; border: none; }');
        win.document.write('.disk-details { display: block !important; margin-left: 20px; border-left: 1px solid #ccc; padding-left: 10px; }');
        win.document.write('.disk-icon, .btn-print-disk { display: none; }');
        win.document.write('.disk-header { font-weight: bold; margin-top: 10px; }');
        win.document.write('</style>');
        win.document.write('</head><body>');
        win.document.write(content);
        win.document.write('</body></html>');
        win.document.close();
        win.print();
    }

    // --- TABS ---
    // Switches the panels by data-panel. The process tree and its controls are kept whole: only
    // their visibility changes.
    function showTab(name, el) {
        var panels = document.querySelectorAll('[data-panel]');
        for (var i = 0; i < panels.length; i++) {
            var p = panels[i];
            // Switches by class: touching style.display would erase the original inline display
            // (the table header is flex) and break the layout.
            if (p.getAttribute('data-panel') === name) {
                p.classList.remove('panel-hidden');
            } else {
                p.classList.add('panel-hidden');
            }
        }
        var tabs = document.querySelectorAll('.tab');
        for (var j = 0; j < tabs.length; j++) {
            tabs[j].classList.remove('tab-active');
        }
        if (el) { el.classList.add('tab-active'); }
    }

    // [C-151] Quick filters of the vulnerabilities tab: each checked box hides the rows without the
    // mark (KEV, in use, listening on the network).
    function filtraVulnerabilidades() {
        var marcados = [];
        document.querySelectorAll('[data-vuln-filtro]').forEach(function (c) {
            if (c.checked) { marcados.push(c.getAttribute('data-vuln-filtro')); }
        });
        document.querySelectorAll('tr.vuln-linha').forEach(function (tr) {
            var mostra = marcados.every(function (m) {
                return tr.getAttribute('data-' + m) === '1';
            });
            tr.style.display = mostra ? '' : 'none';
        });
    }

    // Expands/collapses the evidence of a finding.
    function toggleFinding(idx) {
        var d = document.getElementById('fnd-' + idx);
        if (!d) { return; }
        d.style.display = (d.style.display === 'block') ? 'none' : 'block';
    }

    // Short notice at the top of the screen, so the pivot never fails silently.
    function avisaPivo(texto) {
        var caixa = document.getElementById('aviso-pivo');
        if (!caixa) {
            caixa = document.createElement('div');
            caixa.id = 'aviso-pivo';
            caixa.className = 'aviso-pivo';
            document.body.appendChild(caixa);
        }
        caixa.innerText = texto;
        caixa.style.display = 'block';
        clearTimeout(window.__avisoPivoTimer);
        window.__avisoPivoTimer = setTimeout(function () {
            caixa.style.display = 'none';
        }, 9000);
    }

    // Entry coming from OUTSIDE the report: the server timeline points to a process with
    // /agent/<uuid>#pid=1234. Without this, crossing the event with the tree meant copying a PID by
    // hand and searching the list.
    window.addEventListener('load', function () {
        // [UX-023] #cve=CVE-AAAA-NNNN, coming from the packages page: opens the Vulnerabilities tab
        // and highlights the row.
        var c = /(?:^|[#&])cve=(CVE-\d{4}-\d+)/.exec(window.location.hash || '');
        if (c) {
            setTimeout(function () { pivotToCve(c[1]); }, 80);
            return;
        }
        // [F-505] #fnd=<fingerprint> opens the Findings tab on that finding; #aba=<name> opens a tab.
        var f = /(?:^|[#&])fnd=([^&]+)/.exec(window.location.hash || '');
        if (f) {
            var achado = '';
            // [AUD-284] A link cut in the middle of a %XX raises URIError.
            try { achado = decodeURIComponent(f[1]); } catch (e) { return; }
            setTimeout(function () { pivotToFinding(achado); }, 80);
            return;
        }
        var aba = /(?:^|[#&])aba=([a-z]+)/.exec(window.location.hash || '');
        if (aba) {
            var botao = document.querySelector('.tab[data-tab="' + aba[1] + '"]');
            if (botao) { showTab(aba[1], botao); }
            return;
        }
        var m = /(?:^|[#&])pid=(\d+)/.exec(window.location.hash || '');
        if (!m) { return; }
        // Waits for the tree to finish building before pivoting.
        setTimeout(function () { pivotToProcess(m[1]); }, 80);
    });

    // Pivot: goes from the Findings tab to the process that runs the path reported by the finding,
    // revealing the whole ancestor chain.
    // DISPLAYED parent of a row: the data-ppid, or, when the true parent is not in the capture
    // (orphan adopted and shown under PID 1), the c-<parent> class the tree uses for grouping.
    // Until 2026-11-23 the walk up stopped at the orphan and the PID 1 branch did not open: the
    // pivot scrolled to a hidden row.
    function paiExibido(linha) {
        var ppid = linha.getAttribute('data-ppid');
        if (ppid && ppid !== '0'
                && document.querySelector('tr[data-pid="' + ppid + '"]')) {
            return ppid;
        }
        var m = (linha.className || '').match(/(?:^|\s)c-(\d+)(?:\s|$)/);
        return m ? m[1] : null;
    }

    function expandeAncestrais(linha) {
        var chain = [];
        var current = linha;
        var guard = 0;
        while (current && guard < 64) {
            guard++;
            var pai = paiExibido(current);
            if (!pai) { break; }
            var parent = document.querySelector('tr[data-pid="' + pai + '"]');
            if (!parent || parent === current) { break; }
            chain.push(pai);
            current = parent;
        }
        chain.reverse();
        for (var i = 0; i < chain.length; i++) {
            var btn = document.getElementById('b-' + chain[i]);
            if (btn && btn.innerText === '+' && !btn.classList.contains('disabled')) {
                toggleBranch(chain[i]);
            }
        }
    }

    // [F-505] Opens one finding by its fingerprint, which is the same in every capture.
    function pivotToFinding(marca) {
        showTab('findings', document.querySelector('.tab[data-tab="findings"]'));
        filterFindings('');
        var alvo = null;
        document.querySelectorAll('.fnd-item').forEach(function (e) {
            if (e.getAttribute('data-fp') === marca) { alvo = e; }
        });
        if (!alvo) {
            avisaPivo('Este achado nao esta nesta captura.');
            return;
        }
        var det = alvo.querySelector('.fnd-det');
        if (det) { det.style.display = 'block'; }
        alvo.classList.add('pivot-target');
        var caixa = alvo.closest('.findings-container');
        if (caixa && caixa.scrollHeight > caixa.clientHeight) {
            caixa.scrollTop += alvo.getBoundingClientRect().top - caixa.getBoundingClientRect().top - 60;
        } else {
            alvo.scrollIntoView({block: 'center'});
        }
    }

    function pivotToProcess(pidList) {
        var pids = String(pidList).split(',');
        // [AUD-097] The target is the first PID of the list that is in this capture; before it was
        // always the first, and the pivot gave up if it had exited.
        var targetPid = pids[0];
        for (var a = 0; a < pids.length; a++) {
            if (document.querySelector('tr[data-pid="' + pids[a] + '"]')) {
                targetPid = pids[a];
                break;
            }
        }

        // 1. Goes to the Processes tab.
        showTab('processes', document.querySelector('.tab[data-tab="processes"]'));

        // 2. Clears any active filter BEFORE expanding. With a filter on, the tree disables the
        // branch buttons and hides what does not match, so the target could stay invisible and the
        // controls locked.
        setFilter('');

        var row = document.querySelector('tr[data-pid="' + targetPid + '"]');
        if (!row) {
            // The process is NOT in this capture. Exiting silently would make the screen look
            // broken, and worse: whoever came from the timeline would conclude the pivot does not
            // work, when the correct answer is that the process no longer existed when this capture
            // was taken, which is information, and not a failure.
            avisaPivo('Processo ' + targetPid + ' nao esta nesta captura. Ele '
                      + 'pode ter terminado antes dela: procure-o no historico '
                      + 'de capturas deste agente.');
            return;
        }

        // 3 and 4. Expands the ancestors of the target AND of the other related PIDs (until
        // 2026-11-23 only the first), from the root down, with the OWN function of the tree, so the
        // state (+/- and state.expandedPids) stays coherent after the pivot.
        for (var q = 0; q < pids.length; q++) {
            var alvoRow = document.querySelector('tr[data-pid="' + pids[q] + '"]');
            if (alvoRow) { expandeAncestrais(alvoRow); }
        }

        // 5. Scrolls discounting the fixed header; without it the row stops under it and it looks
        // like the pivot got nowhere.
        // What scrolls is the tree BOX, not the window: since the page started taking exactly the
        // viewport height, `window.scrollTo` moves nothing visible, and, worse, it moved the
        // viewport into an empty area, leaving the screen BLANK (measured: scrollY 1844).
        // `scrollIntoView` finds the scrollable ancestor by itself, and `block:'center'` already
        // handles the sticky header.
        // Scrolls the BOX directly, with the computation done by hand. `scrollIntoView` resolves
        // the target, but also scrolls the ancestors, including the window, which `overflow:hidden`
        // hides but does not prevent from moving by script. Measured: the window shifted 166px and
        // took the header out of view. Touching only the box scrollTop, nothing else moves.
        var caixa = row.closest('.tabela-rolagem');
        if (caixa) {
            caixa.scrollTop = Math.max(0, row.offsetTop
                                          - (caixa.clientHeight / 2));
        } else {
            row.scrollIntoView({block: 'center'});
        }

        // 6. Highlights the target and the other correlated processes.
        document.querySelectorAll('.pivot-target').forEach(function (e) {
            e.classList.remove('pivot-target');
        });
        void row.offsetWidth;  // reinicia a animacao
        row.classList.add('pivot-target');
        for (var k = 1; k < pids.length; k++) {
            var extra = document.querySelector('tr[data-pid="' + pids[k] + '"]');
            if (extra) { extra.classList.add('pivot-target'); }
        }
    }

    // [UX-015] Fixed pill of the active filter in the Findings tab and a notice when the filter
    // leaves no finding. The top notice (avisaPivo) goes away in seconds; the pill stays while the
    // filter applies.
    function marcaFiltroFindings(rotulo, visiveis) {
        var p = document.getElementById('fnd-filtro-ativo');
        var v = document.getElementById('fnd-vazio');
        if (p) {
            if (rotulo) { p.textContent = rotulo + ' \u2715'; p.style.display = 'inline-block'; }
            else { p.textContent = ''; p.style.display = 'none'; }
        }
        if (v) {
            if (rotulo && visiveis === 0) {
                v.textContent = 'Nenhum achado para ' + rotulo
                    .replace(/^Severidade: /, 'a severidade ')
                    .replace(/^Tecnica: /, 'a tecnica ')
                    .replace(/^PID /, 'o PID ')
                    + ' nesta captura. Isto e resposta, e nao falha.';
                v.style.display = 'block';
            } else { v.textContent = ''; v.style.display = 'none'; }
        }
    }

    // Filters the findings list by severity ('' shows all).
    function filterFindings(sev) {
        var items = document.querySelectorAll('.fnd-item');
        var visiveis = 0;
        for (var i = 0; i < items.length; i++) {
            var match = (!sev || items[i].getAttribute('data-sev') === sev);
            items[i].style.display = match ? '' : 'none';
            if (match) { visiveis++; }
        }
        var chips = document.querySelectorAll('.fnd-chip');
        for (var k = 0; k < chips.length; k++) {
            chips[k].style.background = (sev && chips[k].getAttribute('data-sev') === sev) ? '#333' : '';
        }
        marcaFiltroFindings(sev ? ('Severidade: ' + sev) : '', visiveis);
    }

    // Coupling between tabs (contract D-022): from the finding to the technique in the ATT&CK tab,
    // with the technique highlighted, and from the technique back to the findings that cite it.
    // Without this the "?" was not enough and the tabs were loose.
    function pivotToAttack(tid) {
        showTab('attack', document.querySelector('.tab[data-tab="attack"]'));
        var el = document.getElementById('atk-' + tid);
        if (!el) {
            avisaPivo('A tecnica ' + tid + ' nao esta listada nesta captura.');
            return;
        }
        el.scrollIntoView({behavior: 'smooth', block: 'center'});
        el.classList.add('atk-flash');
        setTimeout(function () { el.classList.remove('atk-flash'); }, 2000);
    }

    function filterFindingsByTechnique(tid) {
        showTab('findings', document.querySelector('.tab[data-tab="findings"]'));
        var items = document.querySelectorAll('.fnd-item');
        var achou = false;
        var visiveis = 0;
        for (var i = 0; i < items.length; i++) {
            var t = items[i].getAttribute('data-technique') || '';
            var match = (t === tid);
            items[i].style.display = match ? '' : 'none';
            if (match) { achou = true; visiveis++; }
        }
        // [AUD-068] The severity chip marked before stops applying.
        var chips = document.querySelectorAll('.fnd-chip');
        for (var k = 0; k < chips.length; k++) { chips[k].style.background = ''; }
        marcaFiltroFindings('Tecnica: ' + tid, visiveis);
        if (achou) {
            avisaPivo('Mostrando so os achados da tecnica ' + tid +
                      '. Use "Ver todos os niveis" para limpar o filtro.');
        }
    }

    // [F-428] From the finding to the linked item in each tab, and back. The link is by the key the
    // item carries: PID (processes and vulnerabilities) and technique (controls and ATT&CK).
    // Without a linked item, the screen says so.
    function _conjuntoDePids(lista) {
        var conj = {};
        String(lista || '').split(',').forEach(function (p) { if (p) { conj[p] = 1; } });
        return conj;
    }
    function _casaPids(lista, conj) {
        var ps = String(lista || '').split(',');
        for (var j = 0; j < ps.length; j++) { if (conj[ps[j]]) { return true; } }
        return false;
    }
    function pivotToVulns(pidList) {
        showTab('vulns', document.querySelector('.tab[data-tab="vulns"]'));
        var alvo = _conjuntoDePids(pidList);
        var linhas = document.querySelectorAll('tr.vuln-linha');
        var n = 0, primeira = null;
        for (var i = 0; i < linhas.length; i++) {
            var casa = _casaPids(linhas[i].getAttribute('data-pids'), alvo);
            if (casa) { linhas[i].classList.add('vuln-destaque', 'pivot-target'); }
            else { linhas[i].classList.remove('vuln-destaque', 'pivot-target'); }
            if (casa) { n++; if (!primeira) { primeira = linhas[i]; } }
        }
        if (!n) {
            avisaPivo('Nenhuma vulnerabilidade desta captura esta ligada aos processos '
                      + 'deste achado (PID ' + pidList + ').');
            return;
        }
        // [UX-025] A row inside a collapsed block ("A conferir"): opens the blocks above it, as
        // pivotToCve already does.
        for (var j = 0; j < linhas.length; j++) {
            if (!linhas[j].classList.contains('vuln-destaque')) { continue; }
            var bl = linhas[j].closest('details');
            while (bl) { bl.open = true;
                bl = bl.parentElement ? bl.parentElement.closest('details') : null; }
        }
        primeira.scrollIntoView({behavior: 'smooth', block: 'center'});
        avisaPivo(n + ' vulnerabilidade(s) ligada(s) aos processos deste achado, em destaque.');
    }
    function pivotToCve(cve) {
        showTab('vulns', document.querySelector('.tab[data-tab="vulns"]'));
        var achou = null;
        document.querySelectorAll('tr.vuln-linha').forEach(function (l) {
            var e = l.getAttribute('data-cve') === cve;
            l.classList.toggle('vuln-destaque', e);
            l.classList.toggle('pivot-target', e);
            if (e && !achou) { achou = l; }
        });
        if (!achou) {
            avisaPivo('A ' + cve + ' nao tem linha na aba Vulnerabilidades desta captura.');
            return;
        }
        // [AUD-107] The row of a "conferir" CVE sits in the collapsed "A conferir" block: opens the
        // surrounding blocks and says where it is.
        var bloco = achou.closest('details'), dentro = !!bloco;
        while (bloco) {
            bloco.open = true;
            bloco = bloco.parentElement ? bloco.parentElement.closest('details') : null;
        }
        achou.scrollIntoView({behavior: 'smooth', block: 'center'});
        if (dentro) {
            avisaPivo('A ' + cve + ' esta na lista "A conferir" (pacote vulneravel '
                      + 'assinado por outra chave), aberta e em destaque.');
        }
    }
    function pivotToControls(tid) {
        showTab('controles', document.querySelector('.tab[data-tab="controles"]'));
        var el = document.getElementById('ctl-' + tid);
        if (!el) {
            avisaPivo('A tecnica ' + tid + ' nao tem linha na aba Controles e Resposta '
                      + 'desta captura.');
            return;
        }
        document.querySelectorAll('.ctl-card.pivot-target').forEach(function (e) {
            e.classList.remove('pivot-target');
        });
        el.classList.add('pivot-target');
        el.open = true;                  // [UX-021] cartao recolhido abre no salto
        el.scrollIntoView({behavior: 'smooth', block: 'start'});
    }
    // [UX-021] Opens or collapses all the cards of the Controls and Response tab.
    function abreCartoesDeControle(abrir) {
        document.querySelectorAll('details.ctl-card').forEach(function (d) {
            d.open = !!abrir;
        });
    }
    function filterFindingsByPids(pidList) {
        showTab('findings', document.querySelector('.tab[data-tab="findings"]'));
        var alvo = _conjuntoDePids(pidList);
        var items = document.querySelectorAll('.fnd-item');
        var visiveis = 0;
        for (var i = 0; i < items.length; i++) {
            var casa = _casaPids(items[i].getAttribute('data-pids'), alvo);
            items[i].style.display = casa ? '' : 'none';
            if (casa) { visiveis++; }
        }
        var chips = document.querySelectorAll('.fnd-chip');
        for (var k = 0; k < chips.length; k++) { chips[k].style.background = ''; }
        marcaFiltroFindings('PID ' + pidList, visiveis);
        avisaPivo(visiveis ? ('Mostrando os ' + visiveis + ' achado(s) destes processos.')
                           : ('Nenhum achado desta captura cita estes processos (PID '
                              + pidList + ').'));
    }

    // [F-426] Explanation of the signals without a hit: the text comes once in window.SI_SINAIS and
    // goes into the row when the block opens or before printing (with the block closed, nothing
    // needs to be in the document).
    function preencheSinais(raiz) {
        var dic = window.SI_SINAIS || {};
        (raiz || document).querySelectorAll('[data-sig]').forEach(function (el) {
            var txt = dic[el.getAttribute('data-sig')];
            if (!txt) { return; }
            if (el.classList.contains('probe-sig-calado')) {
                if (!el.textContent) { el.textContent = txt; }
            } else if (!el.title) {
                el.title = txt;
            }
        });
    }
    document.addEventListener('toggle', function (ev) {
        var d = ev.target;
        if (d && d.open && d.classList && d.classList.contains('probe-calados')) {
            preencheSinais(d);
        }
    }, true);
    window.addEventListener('beforeprint', function () {
        preencheSinais(document);
        preencheDetalhe(document);
    });

    // [F-426] Disk data of each file and library: it comes once in window.SI_DISCOS, by mount
    // point, and goes next to the file when the process detail opens or before printing. The
    // long hints of the detail follow the same path, from the hidden block si-dicas.
    function preencheDetalhe(raiz) {
        var dicas = document.getElementById('si-dicas');
        raiz.querySelectorAll('[data-dica]:not([title])').forEach(function (el) {
            var dica = dicas && dicas.children[parseInt(el.getAttribute('data-dica'))];
            if (dica) { el.title = dica.title; }
        });
        var dic = window.SI_DISCOS || {};
        raiz.querySelectorAll('.disk-str[data-dk]:empty').forEach(function (el) {
            var ponto = el.getAttribute('data-dk');
            if (!Object.prototype.hasOwnProperty.call(dic, ponto)) { return; }
            el.textContent = '(' + dic[ponto][0];
            if (dic[ponto][1]) {
                var hctl = document.createElement('span');
                hctl.className = 'hctl-tag';
                hctl.textContent = 'HCTL:' + dic[ponto][1];
                el.appendChild(document.createTextNode(' '));
                el.appendChild(hctl);
            }
            el.appendChild(document.createTextNode(')'));
        });
    }

    // [UX-012, F-063] Keyboard: the report controls are <span> with onclick. They get focus
    // (tabindex), a button role and activation by Enter and Space, without changing the markup the
    // tests and the CSS use.
    var SELETOR_CONTROLES = '.tab, .filter-btn, .btn-act, .btn-clear, .fnd-chip, '
        + '.fnd-pivot, .fnd-ir, .fnd-tech, .atk-back, .legend-icon, .legend-close, .rg-step, '
        + '.exp, .btn-fechar-det, .inv-toggle, .pilula-filtro, .fnd-filtro-ativo, '
        + '.fnd-head, .btn-print-disk';
    function prepararTeclado() {
        document.querySelectorAll(SELETOR_CONTROLES).forEach(function (el) {
            if (!el.hasAttribute('tabindex')) { el.setAttribute('tabindex', '0'); }
            if (!el.hasAttribute('role')) { el.setAttribute('role', 'button'); }
        });
    }
    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter' && e.key !== ' ') { return; }
        var el = e.target;
        if (!el || !el.matches || !el.matches(SELETOR_CONTROLES)) { return; }
        e.preventDefault();
        el.click();
    });
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', prepararTeclado);
    } else { prepararTeclado(); }

    // --- HELP LEGENDS (score / badges) ---
    // [FIX] They were pure :hover: on a small monitor the popup is born near the "?" icon (which
    // sits down in the already scrolled filter bar) and overflows the screen bottom. Scrolling TO
    // the popup takes the mouse out of the hover area, and it closes before the rest can be read:
    // the analyst never saw the second half of the list. A click pins the popup OPEN (it does not
    // depend on the mouse staying over anything) and centered on the screen (it does not depend on
    // where the button is on the page), so the inner scroll is always reachable at any resolution.
    function toggleLegend(el) {
        var wrapper = el.closest('.score-legend-wrapper');
        if (!wrapper) return;
        var estavaAberto = wrapper.classList.contains('open');
        document.querySelectorAll('.score-legend-wrapper.open').forEach(function (w) {
            w.classList.remove('open');
        });
        if (!estavaAberto) wrapper.classList.add('open');
    }

    document.addEventListener('click', function (e) {
        if (e.target.closest && e.target.closest('.score-legend-wrapper')) return;
        document.querySelectorAll('.score-legend-wrapper.open').forEach(function (w) {
            w.classList.remove('open');
        });
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            document.querySelectorAll('.score-legend-wrapper.open').forEach(function (w) {
                w.classList.remove('open');
            });
        }
    });
"""

# ------------------------------------------------------------------------------
# 4. HTML SKELETON (Standardized)
# ------------------------------------------------------------------------------
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="{LANG}">
<head>
<meta charset="UTF-8">
{ICONE}
<title>Sys-Inspector v{VERSION}</title>
<style>
    {CSS_BLOCK}
</style>
<script>
    {JS_BLOCK}
</script>
</head>
<body>
    <div class="sticky-wrapper">
        <div class="hdr">
            <div class="logo-area" style="display:flex;align-items:center">
                {SIMBOLO}
                <div>
                    <div class="title"><h1>Sys-Inspector<span>v{VERSION}</span></h1></div>
                    <div class="subtitle">OBSERVABILITY SUITE - Enterprise Forensic Report</div>
                </div>
            </div>
            <div class="meta">{TIMESTAMP}<br>{HOSTNAME}</div>
        </div>
        <!-- barras-da-captura -->

        <!-- [F-220] O bloco das tres caixas (System, Storage, Network) ocupa
             metade da altura util e quase nunca muda durante uma analise. O
             controle abaixo o recolhe e devolve a tela para a arvore de
             processos, que e onde o analista trabalha. Reversivel, e o estado
             fica gravado no navegador para nao ter que recolher a cada relatorio. -->
        <div class="inv-toggle" onclick="alternarInventario()"
             title="Mostrar ou ocultar System, Storage e Network, para dar espaco a arvore">
            <span id="inv-seta">&#9660;</span>
            <span id="inv-rotulo">Ocultar inventario</span>
        </div>

        <div class="inv" id="bloco-inventario">
            <div class="card">
                <h3>System</h3>
                <div id="os-info">{OS_CONTENT}</div>
            </div>

            <div class="card" id="storage-card">
                <h3>Storage Topology <span class="btn-print-disk" onclick="printStorage()">Print</span></h3>
                <div class="disk-topology-wrapper"> <div class="disk-topology-box">
                        {DISK_CONTENT}
                    </div>
                </div>
            </div>

            <div class="card">
                <h3>Network Topology</h3>
                <div id="net-info">{NET_CONTENT}</div>
            </div>
        </div>

        <div class="read-guide" title="Ordem sugerida para ler este relatorio">
            <span class="rg-lbl">Como ler:</span>
            <span class="rg-step" onclick="showTab('findings', document.querySelector('.tab[data-tab=findings]'))"><b>1</b> Achados <em>o que esta errado</em></span>
            <span class="rg-arrow">&rarr;</span>
            <span class="rg-step" onclick="showTab('processes', document.querySelector('.tab[data-tab=processes]'))"><b>2</b> Processes <em>quem executa</em></span>
            <span class="rg-arrow">&rarr;</span>
            <span class="rg-step" onclick="showTab('vulns', document.querySelector('.tab[data-tab=vulns]'))"><b>3</b> Vulnerabilidades <em>o que esta exposto</em></span>
            <span class="rg-arrow">&rarr;</span>
            <span class="rg-step" onclick="showTab('coleta', document.querySelector('.tab[data-tab=coleta]'))"><b>4</b> Coleta e Custodia <em>como foi colhido</em></span>
            <span class="rg-arrow">&rarr;</span>
            <span class="rg-step" onclick="showTab('controles', document.querySelector('.tab[data-tab=controles]'))"><b>5</b> Controles <em>o que mitiga e responde</em></span>
            <span class="rg-arrow">&rarr;</span>
            <span class="rg-step" onclick="showTab('attack', document.querySelector('.tab[data-tab=attack]'))"><b>6</b> ATT&amp;CK <em>que tecnica e</em></span>
        </div>

        <div class="tabbar">
            <span class="tab tab-active" data-tab="findings" onclick="showTab('findings', this)">Findings {FINDINGS_BADGE}</span>
            <span class="tab" data-tab="processes" onclick="showTab('processes', this)">Processes</span>
            <span class="tab" data-tab="attack" onclick="showTab('attack', this)">ATT&amp;CK {ATTACK_BADGE}</span>
        </div>

        <div class="controls panel-hidden" data-panel="processes">
            <div class="legend">
                <div class="leg-grp">
                    <span class="leg-lbl">Priority</span> <div class="bar grad-prio"></div>
                </div>
                <div class="leg-grp">
                    <span class="leg-lbl">CPU %</span> <div class="bar grad-cpu"></div>
                </div>

                <div class="leg-grp">
                    <span class="leg-lbl">Process By</span>
                    <span class="btn-act" onclick="resetTree()" title="Reset Tree View">⟳</span>
                    <span class="btn-act" onclick="sortView('cpu', this)" title="Top CPU Usage">🔥</span>
                    <span class="btn-act" onclick="sortView('io', this)" title="Top Disk I/O">💾</span>
                    <span class="btn-act" onclick="sortView('mem', this)" title="Top Memory (RSS)">🐏</span>
                    <span class="btn-act" onclick="sortView('net', this)" title="Top Network Activity">📶</span>
                    <span class="btn-act" onclick="sortView('prio', this)" title="Top Priority (Nice)">⚖️</span>
                </div>

                <div class="leg-grp" style="border:none; margin-left:auto; display:flex; align-items:center;">
                    <span class="leg-lbl">Filters</span>
                    <span class="filter-btn" data-badge="NEW" onclick="setFilter('NEW', this)" title="New Processes">✨</span>
                    {FILTER_BAR_HTML}
                    <span class="filter-btn" data-badge="NET ERR" onclick="setFilter('NET ERR', this)" title="Network Errors">❌</span>
                    {BADGE_LEGEND_HTML}

                    <span class="btn-clear" onclick="setFilter('')">🧹 CLEAR</span>
                    <span class="btn-act" onclick="window.print()" title="Save PDF">🖨️</span>

                    {LEGEND_HTML}
                </div>
            </div>
            <div class="busca-linha">
            <input type="text" id="search" placeholder="Filter processes (PID, User, Disk, Alert)..." oninput="filtrarComAtraso()">
            <span id="pilula-filtro" class="pilula-filtro" onclick="limparBadge()"></span>
            <span id="contagem-processos" class="contagem-processos"></span>
            </div>
        </div>

    </div>

    <div class="findings-container" data-panel="findings">
        {FINDINGS_CONTENT}
    </div>

    <div class="findings-container panel-hidden" data-panel="attack">
        {ATTACK_CONTENT}
    </div>

    <div class="table-container panel-hidden" data-panel="processes">
        <div id="filtro-vazio" class="filtro-vazio"></div>
        <div class="tabela-rolagem">
        <table>
            <colgroup>
                <col style="width:var(--w-cmd)">
                <col style="width:var(--w-pid)">
                <col style="width:var(--w-dur)">
                <col style="width:var(--w-user)">
                <col style="width:var(--w-nice)">
                <col style="width:var(--w-cpu)">
                <col style="width:var(--w-rss)">
                <col style="width:var(--w-dhot)">
                <col style="width:var(--w-dhist)">
                <col style="width:var(--w-ntx)">
                <col style="width:var(--w-nrx)">
                <col style="width:var(--w-alerts)">
            </colgroup>
            <thead>
              <tr>
                <th data-col="--w-cmd">Command Tree<span class="col-grip"></span></th>
                <th data-col="--w-pid">PID<span class="col-grip"></span></th>
                <th data-col="--w-dur">Duration<span class="col-grip"></span></th>
                <th data-col="--w-user">User<span class="col-grip"></span></th>
                <th data-col="--w-nice">Nice<span class="col-grip"></span></th>
                <th data-col="--w-cpu">CPU%<span class="col-grip"></span></th>
                <th data-col="--w-rss">RSS<span class="col-grip"></span></th>
                <th title="Current Disk I/O (Bytes/sec) - Hot Activity" data-col="--w-dhot">Disk &Delta;<br>I/O Hot<span class="col-grip"></span></th>
                <th title="Total Disk I/O during Session (Accumulated in Tree)" data-col="--w-dhist">Disk &Sigma;<br>I/O Hist<span class="col-grip"></span></th>
                <th title="Network Transmit: Current Delta / Total Session" data-col="--w-ntx">Net TX<br>&Delta; / &Sigma;<span class="col-grip"></span></th>
                <th title="Network Receive: Current Delta / Total Session" data-col="--w-nrx">Net RX<br>&Delta; / &Sigma;<span class="col-grip"></span></th>
                <th data-col="--w-alerts">Alerts<span class="col-grip"></span></th>
              </tr>
            </thead>
            <tbody style="margin-top:10px">
                {TABLE_ROWS}
            </tbody>
        </table>
        </div>
    </div>
</body>
</html>
"""


# ------------------------------------------------------------------------------
# ADJUSTABLE COLUMNS (F-219 in the Processes tab, F-223 on the Manager screen)
# ------------------------------------------------------------------------------
# Written ONCE and used on both screens. They are the same request made on
# different dates ("as colunas devem ter tamanho ajustavel"), and two
# implementations of the same behavior is exactly the silent divergence
# this project has already paid dearly for: one would be fixed one day and the other not.
#
# Requirements on the HTML side, in both cases:
#   - the table needs `table-layout:fixed`, otherwise the browser recomputes the
#     widths and the drag does not stick;
#   - each resizable `th` carries a `<span class="col-grip"></span>`.
_JS_COLUNAS_CORE = r"""
(function(){
  function ligar(grip){
    var alvo = grip.parentElement;
    // Two screens, two ways of storing the width, a single mechanism:
    // - Manager: an actual table, the width goes on the <th> itself;
    // - report: header in divs and body in <table>, with the widths coming from CSS variables.
    // There dragging changes the VARIABLE, and both ends move together. Writing two different drags
    // would recreate the divergence the variables had just removed.
    // The variable name could come on the handle itself (Manager) or on the element containing it
    // (report), through the data-col attribute. Since 2026-10-09 the drag reads it from the
    // <colgroup> (see variavelDa): data-col stays in the HTML as a readable label of the link, but
    // it is no longer what decides.
    // Note: today both screens use <table> with colgroup and variables; the text above about
    // "header in divs" and "width on the <th> itself" describes the previous design.
    var iniX = 0, iniW = 0, arrastando = false;
    var ultima = null, ultimaIni = 0, folga = 0;
    // Width variable of each column, read from the <colgroup>, which is the single source of the
    // widths on both screens. Reading only the handle data-col is not enough: the last Manager
    // column (Action) has no handle, and it is exactly the one that absorbs the difference while
    // dragging.
    function variavelDa(cel){
      var tabela = cel.closest('table');
      var cols = tabela ? tabela.querySelectorAll('colgroup col') : [];
      var idx = Array.prototype.indexOf.call(cel.parentElement.children, cel);
      var m = cols[idx] ? /var\((--[\w-]+)\)/.exec(cols[idx].getAttribute('style') || '') : null;
      return m ? m[1] : null;
    }
    // Writes the width of ONE column: in the colgroup variable when it exists, otherwise on the
    // <th> itself.
    function gravar(cel, largura){
      var v = variavelDa(cel);
      if (v){
        document.documentElement.style.setProperty(v, largura + 'px');
      } else {
        cel.style.width = largura + 'px';
      }
    }
    grip.addEventListener('mousedown', function(e){
      arrastando = true; iniX = e.pageX; iniW = alvo.offsetWidth;
      // Pins the RENDERED width of all columns before the first drag, on BOTH screens. The table
      // takes the box width (F-230), and when the declared sum is smaller than the box the browser
      // spreads the leftover among the columns. Measured on 2026-10-09 in the report: variables
      // adding up to 1670px in a 1887px box, "Command Tree" declared at 540px and drawn at 610px.
      // The drag started from 610, wrote 611 in the variable, the table redistributed again and the
      // column jumped to 662px, with the handle 51px to the right of the cursor. Freezing what is
      // on screen makes the declared sum equal the box, and the first pixel no longer
      // redistributes.
      // Measures ALL before writing ANY. Writing one column redistributes the table right away, and
      // the next read already comes out changed: in the first version of this fix, measured in
      // Chrome, PID drawn at 102px was written as 83px and "Command Tree" jumped from 917px to
      // 1097px on the click itself.
      var linha = alvo.parentElement;
      var medidas = [];
      for (var i = 0; i < linha.children.length; i++){
        medidas.push(linha.children[i].offsetWidth);
      }
      // How much the table already goes past the box. While there is slack, shrinking opens no gap
      // and needs no compensation; only what goes past it does.
      var tabela = alvo.closest('table'), pai = tabela ? tabela.parentElement : null;
      if (pai){
        var est = getComputedStyle(pai);
        var caixa = pai.clientWidth - parseFloat(est.paddingLeft) - parseFloat(est.paddingRight);
        folga = Math.max(0, tabela.offsetWidth - caixa);
      }
      for (var j = 0; j < linha.children.length; j++){
        gravar(linha.children[j], medidas[j]);
      }
      ultima = linha.children[linha.children.length - 1];
      ultimaIni = medidas[medidas.length - 1];
      document.body.style.userSelect = 'none';
      // [UX-010] The document listeners exist only during the drag: there used to be two per
      // handle, fixed, 24 in the Processes tab, running at every mouse move on the whole page.
      document.addEventListener('mousemove', mover);
      document.addEventListener('mouseup', soltar);
      e.preventDefault();
    });
    function mover(e){
      if (!arrastando) return;
      var largura = iniW + (e.pageX - iniX);
      if (largura <= 40) return;
      if (alvo === ultima){
        // Shrinking the last one beyond the slack would open a gap the browser would redistribute
        // again among the others.
        if (largura < ultimaIni - folga) largura = ultimaIni - folga;
      } else {
        // When a column shrinks beyond the slack, the last one absorbs only what the table would
        // lack to fill the box, without redistributing: the dragged column follows the cursor pixel
        // by pixel. When growing, the table grows and the box scrolls.
        gravar(ultima, ultimaIni + Math.max(0, iniW - largura - folga));
      }
      gravar(alvo, largura);
    }
    function soltar(){
      document.removeEventListener('mousemove', mover);
      document.removeEventListener('mouseup', soltar);
      if (!arrastando) return;
      arrastando = false;
      document.body.style.userSelect = '';
    }
  }
  function iniciar(){
    var grips = document.getElementsByClassName('col-grip');
    for (var i = 0; i < grips.length; i++){ ligar(grips[i]); }
  }
  if (document.readyState === 'loading'){
    document.addEventListener('DOMContentLoaded', iniciar);
  } else { iniciar(); }
})();
"""

# The Manager injects the ready block, with the tags; the report injects the CORE
# inside the <script> that already exists there. One source, two wrappers.
JS_COLUNAS_AJUSTAVEIS = "<script>" + _JS_COLUNAS_CORE + "</script>"
