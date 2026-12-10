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
/* [F-239] Antes 20px em volta do corpo inteiro. Numa tela cuja informacao e
   horizontal (a arvore de comando trunca com "..."), essa moldura era largura
   tirada do que se le. O topo e a base ficam em zero porque a barra grudada ja
   traz o proprio respiro. */
/* A pagina ocupa a janela e NAO rola: quem rola e a arvore. Ver .tabela-rolagem. */
/* `overflow:hidden` no html TAMBEM, e nao so no body: sem isso a janela
   continua rolavel por script mesmo sem barra de rolagem, e um
   `window.scrollTo` levava a viewport para 1844px de area vazia. A tela
   ficava EM BRANCO e parecia que a pagina tinha quebrado. */
html { height: 100%; overflow: hidden; }
/* [UX-033] A barra superior comum ocupa a largura toda, sem o respiro
   lateral do corpo desta pagina. */
body > .si-menu { margin: 0 -8px; width: calc(100% + 16px); flex: 0 0 auto; }
body {
    font-family:'Segoe UI', 'Roboto', monospace; background:var(--bg);
    color:var(--fg); padding:0 8px; font-size:13px; margin:0;
    height: 100%; box-sizing: border-box;
    display: flex; flex-direction: column; overflow: hidden;
}
/* As abas que NAO sao a arvore (Findings, ATT&CK) rolam por dentro tambem, pelo
   mesmo motivo: duas barras na mesma tela e sempre uma a mais. */
.findings-container { overflow: auto; flex: 1 1 auto; min-height: 0; }
.table-container { display: flex; flex-direction: column; min-height: 0; flex: 1 1 auto; }
.table-container.panel-hidden, .findings-container.panel-hidden { display: none; }

/* [F-220] Controle de recolher o inventario. */
.inv-toggle {
    display:inline-flex; align-items:center; gap:6px; cursor:pointer;
    color:var(--gry); font-size:11px; text-transform:uppercase;
    letter-spacing:1px; padding:2px 6px; margin-bottom:6px; user-select:none;
}
.inv-toggle:hover { color:var(--cyn); }
.inv.oculto { display:none; }
/* [F-233] Captura feita com o cenario de teste rodando. */
.aviso-cenario { margin:0 0 6px; padding:6px 12px; border:1px solid #ff8c42;
    border-left:5px solid #ff8c42; background:rgba(255,140,66,0.10); color:#ffcfa8;
    font-size:12px; border-radius:3px; }
/* [UX-017] Resumo do inventario recolhido, ao lado do controle. */
.inv-resumo { color:#9a9a9a; text-transform:none; letter-spacing:0; margin-right:10px; }
/* [UX-016] Detalhe do processo: o que e padrao fica recolhido com contagem. */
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

/* [F-238] A arvore rola dentro da propria caixa, nos DOIS eixos. Sem isto a
   tabela era cortada e nao havia como alcancar o que passava da largura: o
   dado existia e ficava inacessivel, que e pior que nao ter o dado. */
/* UMA barra de rolagem, e ela e da arvore.
   A primeira versao deixava a pagina rolar TAMBEM, e o resultado eram duas
   barras concorrendo, sendo que a da pagina ficava enorme sem ter conteudo
   proporcional. A pagina passa a ocupar exatamente a altura da janela, a barra
   grudada e as abas tem altura propria, e a arvore recebe o que sobrar. Quem
   rola e so ela. */
.tabela-rolagem {
    overflow: auto; flex: 1 1 auto; min-height: 120px;
    border: 1px solid var(--border); border-radius: 4px;
}
/* Cabecalho fixo enquanto se rola: perder o nome da coluna depois de vinte
   linhas transforma numero em enigma.
   O cabecalho das colunas vive DENTRO desta caixa, e nao na barra grudada do
   topo. Fora dela, a rolagem horizontal moveria so o corpo e as colunas
   deixariam de bater com seus titulos, que e pior que nao rolar. */
/* UMA fonte de geometria: o cabecalho vive DENTRO da tabela, entao ele nao tem
   como discordar do corpo. Enquanto foram dois elementos (uma div flex por cima
   de uma table), cada tentativa de alinhar os dois abria um desencontro novo:
   colgroup contra as divs, depois `min-width:100%` esticando so o corpo, depois
   `table-layout:fixed` encolhendo so a tabela. O <thead> resolve por
   construcao, e nao por ajuste. */
.tabela-rolagem thead th {
    position: sticky; top: 0; background: var(--drk); z-index: 5;
    text-align: center; text-transform: uppercase; font-size: 11px;
    color: #aaa; font-weight: bold; padding: 3px 5px; line-height: 14px;
    border-bottom: 2px solid #444;
}
/* A tabela nunca encolhe abaixo da soma das colunas: e o que garante que o
   corpo e o cabecalho rolem juntos, em vez de o corpo se comprimir. */
/* A largura da tabela e a soma das colunas; a caixa rola quando nao cabe.
   `max-content` inflava a PAGINA em vez da caixa. */
/* Cabecalho e corpo tem que ter EXATAMENTE a mesma largura, senao as
   colunas desencontram. `min-width:100%` esticava a TABELA ate o
   container enquanto o cabecalho ficava na soma das colunas: cada
   coluna do corpo ganhava um pouco e o titulo ficava para tras.
   Os dois passam a ser exatamente a soma das variaveis. */
/* Preenche o container e cresce alem dele quando as colunas pedem mais; a
   caixa e quem rola. Com o cabecalho dentro da tabela, esticar ou
   encolher move os dois juntos, entao isto ja nao pode desalinhar. */
.tabela-rolagem table { width: 100%; min-width: max-content; }

/* [F-219] Alca de arraste na borda direita do cabecalho, mesmo mecanismo da
   tela Manager (JS_COLUNAS_AJUSTAVEIS). */
.col-grip { position:absolute; top:0; right:0; width:6px; bottom:0;
               cursor:col-resize; user-select:none; }
/* A alca precisa APARECER. Sem nada na tela, so descobre que a coluna e
   ajustavel quem passa o mouse por acaso no pixel certo. O tracinho marca a
   divisa entre colunas e o cursor de arraste confirma o que ele faz. */
.col-grip::after {
    content: ''; position: absolute; right: 2px; top: 22%; bottom: 22%;
    width: 1px; background: #4a4a4a;
}
.col-grip:hover::after { background: var(--cyn); width: 2px; }
.col-grip:hover { background:var(--cyn); opacity:0.5; }


/* [F-219] Largura das colunas da aba Processes numa FONTE SO.
   Antes o mesmo numero vivia em dois lugares (as divs do cabecalho e o
   colgroup da tabela): mexer num sem o outro desalinhava a tela, e era a
   divergencia silenciosa de sempre. Agora o arraste altera a variavel e as
   duas pontas seguem juntas por construcao. */
:root {
    --w-cmd: 540px;   /* px, e nao %: a tabela usa width:max-content */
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
/* Ja nao precisa ser "sticky": a pagina inteira nao rola mais, entao o topo
   fica onde esta por construcao. Sticky aqui, com a pagina sem rolagem,
   so criava um contexto de empilhamento a toa. */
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
.net-gw-dns { margin-top: 8px; border-top: 1px dashed #444; padding-top: 4px; font-size: 0.9em; color: #888; }

/* --- BADGES & ICONS --- */
/* [F-237] A faixa entre o campo de filtro e o cabecalho da arvore
   somava 15px de margem mais 20px de padding do container: quase
   uma linha de processo desperdicada, na tela em que altura e o
   recurso escasso. */
.controls { display:flex; flex-direction: column; gap:8px; margin-bottom:4px; width: 100%; }
.legend { display:flex; gap:15px; background:#222; padding:8px 12px; border:1px solid #444; border-radius:3px; align-items:center; flex-wrap:wrap; width: 100%; box-sizing: border-box; }
.leg-grp { display:flex; align-items:center; gap:10px; padding-right:15px; border-right:1px solid #444; }
.leg-grp:last-child { border:none; }
/* [UX-020] O grupo dos filtros quebra linha em vez de passar da largura da
   tela e esconder o CLEAR. */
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

/* A coluna ALERTS pode usar DUAS linhas: a altura da linha ja e ditada pela
   coluna DISK, que ocupa tres. Antes os badges eram forcados numa linha so
   (regra global `td { white-space:nowrap }`) e o excedente era cortado, com a
   altura sobrando ao lado, sem uso. Fonte um pouco menor pelo mesmo motivo:
   cabe mais sinal no mesmo espaco. */
/* COMMAND TREE tambem quebra, ate tres linhas. A linha inteira ja tem essa
   altura por causa da coluna DISK, e o comando truncado com "..." escondia
   justamente o argumento que interessa numa analise (o caminho de onde o
   binario foi lancado costuma estar no fim). Passando de tres linhas volta a
   cortar, para uma linha de comando gigante nao empurrar a tabela toda. */
td:first-child:not(.det-cell) {
    /* SEM `display:-webkit-box`: isso tira a celula do fluxo de tabela, e foi o
       que produziu o vao gigante entre o comando e a coluna PID (a celula
       ocupava a largura declarada, o texto se espremia em ~150px). Quebra
       normal de linha basta; a largura da coluna e quem limita. */
    white-space: normal; overflow-wrap: anywhere; line-height: 1.4;
}
td.alert-cell, td:last-child {
    white-space: normal; overflow: visible; text-overflow: clip;
    line-height: 1.5;
}
td:last-child .tag { margin-right: 1px; margin-bottom: 2px; }
.tag:hover { transform: scale(1.2); transition: 0.1s; background: rgba(255,255,255,0.1); }

/* Detalhe da custodia: os LIMITES da aquisicao, logo abaixo do nivel. Fonte
   menor mas cor legivel de proposito -- e ressalva, nao rodape decorativo. */
.fnd-cust-det {
    margin-top: 3px; font-size: 10.5px; color: #a0a0a0; line-height: 1.5;
    white-space: normal; word-break: break-word;
}
.fnd-cust-det code { color: var(--cyn); font-size: 10px; word-break: break-all; }

/* --- ENCAMINHAMENTO PARA ANALISE (C-044) --- */
/* Bloco visualmente distinto do resto do detalhe do achado de proposito: ele
   nao fala com o operador do host, fala com quem vai continuar o trabalho fora
   dos hosts, e essa mudanca de interlocutor precisa ser vista antes de ser lida. */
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
/* [2026-08-20] Estes dois carregam numero, entao sao os mais largos e os
   que mais empurravam a altura da linha: o padding interno somado a
   margem externa fazia duas linhas onde cabia uma. */
.t-err  { background:var(--red); color:#000; padding:0 3px; margin-right:1px; }
.t-warn { padding:0 3px; margin-right:1px; }
.t-err span, .t-warn span { font-size:0.9em; }
/* [F-311] Nomes dos sinais no lugar do numero cru: menores que os icones, para
   o badge de severidade nao ficar maior que os outros. */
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
/* [F-239] Sem moldura lateral: a largura vai toda para a arvore. */
.table-container { padding: 0 0 12px 0; }
table { width:100%; border-collapse:collapse; font-size:12px; table-layout:fixed; }
th { text-align:left; background:#2d2d30; padding:10px 5px; border-bottom:2px solid #444; color:#aaa; text-transform:uppercase; font-size:11px; }
td { padding:6px 5px; border-bottom:1px solid #2a2a2a; vertical-align:middle; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.row:hover { background:#2a2d2e; cursor:pointer; }
.row.warn { background:rgba(244,135,113,0.08); border-left:3px solid var(--red); }
.exp { color:var(--acc-txt); font-weight:bold; display:inline-block; width:16px; height:16px; line-height:14px; text-align:center; background:#333; border:1px solid #555; border-radius:3px; cursor:pointer; }
.hidden { display:none; }
tr.det-row { display:none; } tr.det-row.show { display:table-row; }
/* A celula de detalhe usa colspan e atravessa a tabela inteira: ela nao
   pode herdar as regras da PRIMEIRA COLUNA, senao a largura dela passa a
   ser a da coluna Command Tree e o painel encolhe. */
.det-cell { width:auto; background:#151515; border-left:3px solid var(--acc); padding:20px; white-space:normal; }
.det-blk { margin-bottom:15px; border-bottom:1px solid #333; padding-bottom:10px; }
.det-title { color:var(--acc-txt); font-weight:bold; margin-bottom:8px; display:block; font-size:1.1em; border-bottom:1px solid #444; padding-bottom:2px; }
.ctx-tbl { width:100%; border-spacing:0; }
.ctx-lbl { color:#949494; width:150px; vertical-align:top; }
.ctx-val { color:#ccc; font-family:'Consolas',monospace; white-space: pre-wrap; word-break: break-all; }
.hctl { color:var(--cyn); font-weight:bold; background:rgba(78, 201, 176, 0.1); padding:0 3px; border-radius:2px; }
.disk-str { color:#888; font-size:0.9em; margin-left:10px; }
.d-na { opacity:0.4; font-style:italic; }
.io-r { color:var(--grn); } .io-w { color:var(--red); }
.io-agg { color:#a0a0a0; font-size:10px; display:block; margin-top:2px; }
.net-agg { color:#a0a0a0; font-size:9px; display:block; margin-top:2px; }
.cpu-hi { color:var(--red); font-weight:bold; }
.lib-list { max-height:150px; overflow-y:auto; background:#1a1a1a; padding:5px; border:1px solid #333; color:#bbb; }

/* Legend Tooltip */
/* [FIX] Era :hover com o popup ancorado (position:absolute) perto do icone
   "?". Em monitor pequeno, com o icone la embaixo na barra de filtros, o
   popup nascia estourando o rodape da janela; rolar ATE ele tirava o mouse
   da area de hover e ele fechava sozinho antes do analista ler a metade de
   baixo. Agora e clique (ver toggleLegend no JS) e o popup e FIXED e
   CENTRALIZADO na tela: sempre cabe inteiro no viewport, em qualquer
   resolucao, e o scroll interno (quando a lista nao cabe) fica sempre
   alcancavel porque o popup nao depende mais de onde o botao esta na
   pagina nem do mouse continuar sobre ele. */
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
/* [FIX] O 'td { white-space:nowrap; text-overflow:ellipsis }' global (regra da
   arvore de processos) vazava para esta tabela e cortava rotulo e severidade
   no meio da palavra ("carregou kernel via ke...", "Hig..."). Aqui o texto
   PRECISA quebrar linha: e a unica explicacao de cada sinal que o laudo
   oferece antes do analista clicar num processo de verdade. */
.score-tooltip td {
    padding: 4px 4px; border-bottom: 1px solid #333; color: #ccc; font-size: 11px;
    white-space: normal; overflow: visible; text-overflow: clip; vertical-align: top;
}
.score-tooltip td:first-child { color: var(--red); font-weight: bold; text-align: right; padding-right: 8px; width: 52px; }
.score-tooltip td:nth-child(2) { width: auto; }
.score-tooltip td:last-child { width: 60px; font-weight: bold; text-align: right; white-space: nowrap; }
/* Legenda de badges: 1a coluna e o icone (nao um numero), 2a e o nome curto
   em destaque, 3a a explicacao -- layout diferente da legenda de score. */
.score-tooltip table.badge-legend td:first-child { color: inherit; font-weight: normal; text-align: center; padding-right: 4px; width: 26px; font-size: 15px; }
.score-tooltip table.badge-legend td:nth-child(2) { color: #fff; font-weight: bold; width: 96px; white-space: normal; }
.score-tooltip table.badge-legend td:last-child { width: auto; font-weight: normal; text-align: left; white-space: normal; color: #ccc; }
/* Significado forense/seguranca: mais discreto que o rotulo tecnico acima
   dele, mas legivel -- e a resposta a "o que isso quer dizer de verdade". */
.leg-sig { color: #888; font-size: 10px; font-style: italic; display: inline-block; margin-top: 2px; }
/* Linha de explicacao do popup de score: continuacao visual da linha
   compacta acima dela, sem borda propria repetida. */
.leg-exp-row td { border-bottom: 1px solid #333 !important; padding-top: 0 !important; padding-bottom: 6px !important; }
/* Significado forense no bloco "Probe Signals" do detalhe do processo
   (mesmo texto de risk.SINAIS, ver _render_probe_signals). */
.probe-sig { color: #888; font-size: 10px; font-style: italic; white-space: normal; margin-top: 2px; }
.probe-sig-calado { border-left: 2px solid #444; padding-left: 4px; }

/* --- TABS (Findings / Processes) --- */
/* A troca de aba usa esta classe, nunca o estilo inline: o cabecalho da tabela
   declara display:flex inline, e zerar o inline o faria voltar para block,
   empilhando as colunas na vertical. */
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
/* [UX-015] Filtro ativo e filtro sem achado na aba Findings. */
.fnd-filtro-ativo { display:none; cursor:pointer; margin:0 0 8px; font-size:11px;
    font-weight:bold; color:#000; background:var(--yel); border-radius:10px; padding:2px 10px; }
.fnd-vazio { display:none; margin:0 0 10px; padding:8px 10px; border:1px dashed #666;
    color:#ccc; font-size:12px; border-radius:3px; }
/* [C-046] O host pede aquisicao de memoria. */
.aquisicao-aviso { margin:0 0 12px; padding:8px 12px; border:1px solid var(--red);
    border-left:4px solid var(--red); background:rgba(255,107,107,0.08); color:#f0c0c0;
    font-size:12px; border-radius:3px; }
.aquisicao-aviso ul { margin:4px 0 0 18px; padding:0; max-height:40vh; overflow:auto; }
.aquisicao-aviso > summary { cursor:pointer; }
/* [F-200] O que a acao destroi. */
.fnd-impacto { margin:6px 0; padding:6px 9px; border-left:3px solid var(--yel);
    background:rgba(252,196,25,0.07); color:#e8d9a8; font-size:12px; }
/* [UX-014] Evidencia estruturada em mini-tabela. */
/* [AUD-069] table-layout:auto: a regra geral de table e fixed, e aqui as
   colunas dividiam a largura por igual e quebravam caminhos longos. */
.fnd-ev-tab { border-collapse:collapse; font-size:11px; margin:2px 0 6px;
    table-layout:auto; width:auto; max-width:100%; }
.fnd-ev-tab th { text-align:left; color:#9a9a9a; border-bottom:1px solid #444;
    padding:2px 8px 2px 0; font-weight:bold; }
.fnd-ev-tab td { padding:2px 8px 2px 0; color:#ddd; font-family:monospace;
    white-space:normal; word-break:normal; overflow-wrap:break-word; vertical-align:top; }
/* [UX-020] Data, hora e PID nunca partem no meio. */
.fnd-ev-tab td.col-quando, .fnd-ev-tab td.col-pid { white-space:nowrap; }
.fnd-ev-resto { color:#888; font-size:10px; }
/* [F-429, UX-019] Tabelas das abas de vulnerabilidades, coleta e controles na
   largura toda; links claros sobre o fundo escuro; o estado nao quebra. */
.vuln-tab, .coleta-tab, .controles-tab { width:100%; }
[data-panel="vulns"] a, [data-panel="coleta"] a, [data-panel="controles"] a { color:#6cb6ff; }
[data-panel="vulns"] a:visited, [data-panel="coleta"] a:visited,
[data-panel="controles"] a:visited { color:#b99cff; }
.fnd-ev-tab td.col-estado { white-space:nowrap; word-break:normal; }
/* [F-430] Aba Controles e Resposta: colunas pela largura do colgroup, sem
   partir palavra; tatica como titulo do grupo e um item por linha. */
.ctl-card { background:#252526; border:1px solid #3a3a3a; border-left:4px solid #4ec9b0;
    border-radius:4px; margin:8px 0; padding:8px 12px; font-size:12px; }
.ctl-cab { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:6px; }
.ctl-cab .fnd-nav { margin:0 0 0 auto; }
/* [UX-021] Cartao recolhivel: o resumo e a linha da tecnica, com seta. */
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
/* [F-428] Botoes de ida a cada aba no achado, e o destaque na chegada. */
.fnd-nav { margin:2px 0 4px 0; font-size:10px; display:flex; flex-wrap:wrap; gap:6px; }
.fnd-nav .fnd-ir-off { color:#9a9a9a; border:1px dashed #555; border-radius:3px;
    padding:1px 6px; cursor:help; }
tr.vuln-destaque td { background:#23344a !important;
    box-shadow: inset 0 2px 0 #4ec9b0, inset 0 -2px 0 #4ec9b0; }
/* [C-146] Pivo da tecnica para os processos. */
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
/* [UX-035] Alvo na linha do titulo, como selo, cortado com reticencias. */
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
/* Faixa guiada "como ler" (1 Achados -> 2 Processes -> 3 ATT&CK). */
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
/* Tecnica citada por um achado, clicada para pivotar de volta aos achados. */
/* [UX-020] Um estilo so para todo botao de salto entre abas: o mesmo do
   "Ver processo" dos achados. */
.atk-back, .fnd-nav .fnd-ir {
    font-size: 10px; color: var(--grn); border: 1px solid var(--grn);
    padding: 2px 8px; border-radius: 3px; cursor: pointer; white-space: nowrap;
    margin-left: 8px;
}
.fnd-nav .fnd-ir { margin-left: 0; }
.atk-back:hover, .fnd-nav .fnd-ir:hover { background: var(--grn); color: #1e1e1e; }
/* [F-431] Matriz compacta da aba ATT&CK e a contagem de controles no cartao. */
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
/* Destaque temporario da tecnica alvo, ao pivotar do achado para a aba ATT&CK. */
.atk-flash { box-shadow: 0 0 0 2px var(--yel); transition: box-shadow 0.3s; }
.fnd-ev-title { color: var(--acc-txt); font-size: 10px; text-transform: uppercase; font-weight: bold; margin: 8px 0 4px 0; }
.fnd-ev-row { display: flex; gap: 8px; margin-bottom: 3px; align-items: flex-start; }
.fnd-ev-k { color: #888; font-size: 11px; min-width: 90px; font-family: monospace; }
.fnd-ev-v {
    margin: 0; color: #ccc; font-size: 11px; font-family: monospace;
    white-space: pre-wrap; word-break: break-all; flex: 1;
    background: #1e1e1e; padding: 4px 6px; border-radius: 3px; max-height: 220px; overflow: auto;
}
/* Pivo para o processo em execucao (so aparece quando ha correspondencia). */
.fnd-pivot {
    font-size: 10px; color: var(--grn); border: 1px solid var(--grn);
    padding: 2px 8px; border-radius: 3px; cursor: pointer; white-space: nowrap;
}
.fnd-pivot:hover { background: var(--grn); color: #1e1e1e; }

/* Destaque temporario da linha alvo apos o pivo. */
@keyframes pivotPulse {
    0%   { background: rgba(78,201,176,0.55); }
    100% { background: transparent; }
}
.pivot-target { animation: pivotPulse 2.5s ease-out; }
/* [UX-020] O alvo do salto fica marcado depois do pulso, com contorno que se
   le tambem sobre a linha vermelha de severidade critica. */
tr.pivot-target td { box-shadow: inset 0 2px 0 #4ec9b0, inset 0 -2px 0 #4ec9b0; }
.atk-item.pivot-target, .ctl-card.pivot-target { outline: 2px solid #4ec9b0; outline-offset: 2px; }
/* [UX-020] O salto para em linha que fica abaixo do cabecalho fixo. */
tr[data-pid], tr.vuln-linha, .atk-item, .ctl-card, .fnd-item { scroll-margin-top: 140px; }
.aviso-pivo {
    display: none; position: fixed; bottom: 16px; left: 50%; transform: translateX(-50%);
    z-index: 3000; background: #2a2a1a; border: 1px solid var(--yel);
    color: var(--yel); padding: 10px 18px; border-radius: 4px; font-size: 12px;
    max-width: 70%; box-shadow: 0 8px 24px rgba(0,0,0,0.6);
}

/* [F-244] Filtro que nao casa com nada.
   A arvore ficava simplesmente VAZIA, e da tela "nenhum resultado" e
   "quebrado" sao indistinguiveis. Foi essa ambiguidade que fez um filtro
   correto (KEXEC_LOAD) ser reportado como defeito. Mesma familia da D-020:
   ausencia e resposta, e resposta se escreve.
   Fica no FLUXO do documento, e nao flutuando: nao e aviso passageiro, e o
   estado atual da tela, e some so quando o filtro muda. */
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

/* Impressao (botao Save PDF). A tela ocupa a janela e so a arvore rola; no
   papel isso cortava o relatorio na altura da janela, porque html, body e as
   caixas de rolagem tem altura fixa e overflow:hidden (AUD-035, UX-004). Na
   impressao tudo volta ao fluxo normal e cresce o quanto precisar. */
@media print {
    html, body { height: auto !important; overflow: visible !important;
                 display: block !important; }
    .tabela-rolagem, .findings-container, .table-container, .list-box {
        overflow: visible !important; max-height: none !important;
        height: auto !important; flex: none !important; }
    thead th { position: static !important; }
    .legend-backdrop, .score-tooltip, .legend-icon { display: none !important; }
    /* [AUD-035] Topologia de disco, listas de bibliotecas e evidencia dos
       achados tinham altura fixa ou rolagem propria: o PDF cortava o resto. */
    .disk-topology-wrapper, .disk-topology-box, .lib-list, .fnd-ev-v {
        height: auto !important; max-height: none !important;
        overflow: visible !important; }
    .fnd-ev-v { white-space: pre-wrap !important; word-break: break-word; }
    .inv.oculto { display: grid !important; }
    .busca-linha, .inv-toggle, .read-guide, .col-grip, .pilula-filtro,
    .btn-print-disk, .btn-fechar-det { display: none !important; }
}

/* [AUD-035] Classes usadas pelo laudo e sem estilo ate 2026-11-23.
   [AUD-069] So o rotulo do detalhe: o badge da coluna ALERTS usa a mesma
   classe (badges.py) e tem data-filter; sem o :not o icone encolhia. */
.t-unsafe:not([data-filter]) { border-color: var(--red); background: rgba(255,107,107,0.12);
            color: var(--red); font-size: 11px; padding: 0 4px; }
.exp.disabled { opacity: .35; cursor: not-allowed; }

/* [UX-006] Linha da busca: contagem do que esta na tela e pilula do filtro de
   badge ativo. */
.busca-linha { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.busca-linha #search { flex: 1 1 320px; }
.contagem-processos { color: #9a9a9a; font-size: 11px; white-space: nowrap; }
.pilula-filtro { display: none; cursor: pointer; font-size: 11px; font-weight: bold;
                 color: #000; background: var(--yel); border-radius: 10px;
                 padding: 2px 9px; white-space: nowrap; }
.filter-btn .fb-n { font-size: 9px; color: #bbb; margin-left: 1px; }
.filter-btn.fb-zero { opacity: .25; }
.filter-btn.fb-zero:hover { opacity: .6; }
/* [UX-012] Foco visivel para quem navega por teclado. */
[role="button"]:focus-visible { outline: 2px solid var(--cyn); outline-offset: 2px; }
"""

# ------------------------------------------------------------------------------
# 3. JAVASCRIPT (State Preservation, AJAX, & Logic)
# ------------------------------------------------------------------------------
JS_BLOCK = r"""

// [F-220] Recolhe o inventario (System, Storage, Network) e devolve a altura
// para a arvore de processos. O estado fica no navegador: quem trabalha com a
// arvore nao quer recolher o bloco a cada laudo que abre.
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
    // [UX-017] Recolhido por padrao: o inventario quase nao muda durante a
    // analise e tomava ~30% da altura. So abre sozinho quem pediu antes.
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
        // Filtro exato por badge (data-filter) e ordenacao ativa, separados da
        // busca textual livre (AUD-034).
        badgeFilter: "",
        sortMetric: null,
        // Ordem original da arvore, guardada antes da primeira reordenacao para
        // que o botao de reset devolva a hierarquia pai-filho sem recarregar.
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
        // [AUD-068] Expandir ou recolher muda o que esta na tela.
        atualizarContagem();
    }

    function toggleDet(pid) {
        var el = document.getElementById('d-'+pid);
        if(el) {
            el.classList.toggle('show');
            if(el.classList.contains('show')) state.detailsOpenPids.add(parseInt(pid));
            else state.detailsOpenPids.delete(parseInt(pid));
            if (el.classList.contains('show')) { carregarDetalhe(el, pid); }
        }
    }

    // [F-064] Detalhe sob demanda na tela reduzida: o servidor manda o HTML
    // do detalhe quando a linha abre, e o relatorio da tela deixa de carregar
    // megabytes de detalhe de processo de rotina. Falha vira texto na tela,
    // nunca um painel vazio.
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
        // Re-open branches. Copia antes de iterar: toggleBranch mexe no Set.
        Array.from(state.expandedPids).forEach(pid => {
            var btn = document.getElementById('b-'+pid);
            if(btn && btn.innerText === '+') toggleBranch(pid);
        });
    }

    // --- FILTERING ---
    // [AUD-034 / UX-002] Uma vista so, calculada a partir do estado inteiro:
    // busca textual livre (state.currentFilter), filtro exato por badge
    // (state.badgeFilter, pelo data-filter) e ordenacao ativa
    // (state.sortMetric). Antes cada funcao mexia nas linhas por conta propria:
    // filtrar depois de ordenar devolvia a arvore escondida na ordem errada, e
    // ordenar com filtro ligado mostrava tudo de novo.
    function filterTable() {
        var caixaBusca = document.getElementById("search");
        state.currentFilter = caixaBusca ? caixaBusca.value.toUpperCase() : "";
        // [F-244] aplicarVista conta o que casou (casaram) e chama
        // avisaFiltroVazio( ) quando o resultado e zero.
        var casaram = aplicarVista();
        return casaram;
    }

    // [UX-010] Busca com atraso curto: no laudo de 10 MB cada tecla refazia a
    // varredura de milhares de linhas.
    function filtrarComAtraso() {
        clearTimeout(window.__siBuscaTimer);
        window.__siBuscaTimer = setTimeout(filterTable, 180);
    }

    // Texto pesquisavel da linha, calculado uma vez (UX-010). Inclui o texto
    // oculto dos badges e o data-filter de cada um.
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
                // Vista ordenada: lista plana, sem hierarquia.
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

    // "Exibindo X de Y processos" junto da busca (UX-006).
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
        caixa.textContent = 'Exibindo ' + visiveis + ' de ' + linhas.length + ' processos' + modo;
    }

    // Pilula fixa do filtro de badge ativo, com o X para limpar.
    function atualizarPilula() {
        var p = document.getElementById('pilula-filtro');
        if (!p) { return; }
        if (!state.badgeFilter) { p.style.display = 'none'; p.textContent = ''; return; }
        p.textContent = 'Filtro: ' + state.badgeFilter + ' ✕';
        p.title = 'Clique para remover o filtro ' + state.badgeFilter;
        p.style.display = 'inline-block';
    }

    // [F-244] Filtro sem resultado precisa DIZER que nao ha resultado.
    //
    // Sem isto, a arvore apenas esvazia, e da tela e impossivel distinguir
    // "nenhum processo tem este sinal nesta captura" de "o filtro quebrou".
    // Foi exatamente essa ambiguidade que levou o filtro KEXEC_LOAD a ser
    // reportado como defeito quando ele estava correto: nao havia processo
    // com o sinal, e a tela nao disse.
    //
    // O aviso NAO e passageiro. Ele descreve o estado atual da tela, entao
    // fica ate o filtro mudar.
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
            'procurado nao esta presente nesta captura. Use CLEAR para voltar a ' +
            'arvore inteira.</span>';
        // O termo vem da caixa de busca, ou seja, de quem opera. Entra como
        // TEXTO, nunca concatenado em HTML.
        caixa.querySelector('.fv-termo').textContent = termo;
        caixa.style.display = 'block';
    }

    // Filtro EXATO por badge (data-filter), separado da busca textual: clicar
    // no icone de SSH nao deve casar um processo cujo comando contem "ssh".
    // setFilter('') limpa os dois (botao CLEAR e pivo). Clicar de novo no
    // badge ativo desliga o filtro dele.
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

    // [AUD-068] A pilula remove so o filtro de badge; a busca digitada fica.
    function limparBadge() {
        state.badgeFilter = "";
        document.querySelectorAll(".filter-btn").forEach(function(b){ b.classList.remove("active"); });
        aplicarVista();
    }

    // Conta, na carga, quantos processos tem cada badge e escreve no proprio
    // botao; badge sem processo fica atenuado (UX-006). Clicar num atenuado
    // continua valendo: a tela responde que nao ha processo com o sinal.
    // [AUD-068] Uma passada pelas linhas, e nao uma por botao.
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

    // [AUD-069] O CSS de impressao nao abre <details>: o conteudo de um bloco
    // recolhido nao e desenhado. Abre na impressao e devolve o estado depois.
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
        // Devolve a arvore ao estado inicial SEM recarregar a pagina.
        //
        // Antes isto era um location.reload(): alem de reprocessar um relatorio
        // que passa de 10MB, o recarregamento voltava para a aba padrao, de modo
        // que quem pedia "resetar a arvore" era jogado para fora dela.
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
        // [AUD-034] O aviso de filtro vazio descrevia um filtro que o reset
        // acabou de tirar.
        avisaFiltroVazio("", 0, false);
        atualizarPilula();
        atualizarContagem();
    }

    function sortView(metric, el) {
        var tbody = document.querySelector(".table-container tbody");
        if (!tbody) return;
        var rows = Array.from(tbody.querySelectorAll(".proc-row"));
        // A ordem hierarquica so existe no DOM inicial: se for perdida sem
        // copia, a unica forma de recupera-la seria recarregar a pagina.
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
        // [AUD-034] Ordenar com filtro ligado mantem o filtro: a vista e
        // recalculada a partir do estado inteiro.
        aplicarVista();
    }

    // Function to Print Storage Card content (Handles 100+ disks by removing Scroll)
    function printStorage() {
        var content = document.getElementById('storage-card').innerHTML;
        var win = window.open('', '', 'height=600,width=800');
        // Bloqueador de janela devolve null: sem esta guarda o clique dava erro
        // de script e nada acontecia, sem aviso (UX-004).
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
    // Alterna os paineis por data-panel. A arvore de processos e seus controles
    // sao preservados integralmente: apenas mudam de visibilidade.
    function showTab(name, el) {
        var panels = document.querySelectorAll('[data-panel]');
        for (var i = 0; i < panels.length; i++) {
            var p = panels[i];
            // Alterna pela classe: mexer em style.display apagaria o display
            // inline original (o cabecalho da tabela e flex) e quebraria o layout.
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

    // [C-151] Filtros rapidos da aba de vulnerabilidades: cada caixa marcada
    // esconde as linhas que nao tem a marca (KEV, em uso, escutando na rede).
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

    // Expande/recolhe a evidencia de um achado.
    function toggleFinding(idx) {
        var d = document.getElementById('fnd-' + idx);
        if (!d) { return; }
        d.style.display = (d.style.display === 'block') ? 'none' : 'block';
    }

    // Aviso curto no topo da tela, para o pivo nunca falhar em silencio.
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

    // Entrada vinda de FORA do laudo: a linha do tempo do servidor aponta um
    // processo com /agent/<uuid>#pid=1234. Sem isto, cruzar o evento com a
    // arvore era copiar um PID a mao e procurar na lista.
    window.addEventListener('load', function () {
        // [UX-023] #cve=CVE-AAAA-NNNN, vindo da pagina de pacotes: abre a aba
        // Vulnerabilidades e destaca a linha.
        var c = /(?:^|[#&])cve=(CVE-\d{4}-\d+)/.exec(window.location.hash || '');
        if (c) {
            setTimeout(function () { pivotToCve(c[1]); }, 80);
            return;
        }
        var m = /(?:^|[#&])pid=(\d+)/.exec(window.location.hash || '');
        if (!m) { return; }
        // Espera a arvore terminar de montar antes de pivotar.
        setTimeout(function () { pivotToProcess(m[1]); }, 80);
    });

    // Pivo: leva da aba Findings ate o processo que executa o caminho
    // denunciado pelo achado, revelando toda a cadeia de ancestrais.
    // Pai EXIBIDO de uma linha: o data-ppid, ou, quando o pai verdadeiro nao
    // esta na captura (orfao adotado e mostrado sob o PID 1), a classe c-<pai>
    // que a arvore usa para agrupar. Ate 2026-11-23 a subida parava no orfao e
    // o ramo do PID 1 nao abria: o pivo rolava ate uma linha escondida.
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

    function pivotToProcess(pidList) {
        var pids = String(pidList).split(',');
        // [AUD-097] O alvo e o primeiro PID da lista que esta nesta captura;
        // antes era sempre o primeiro, e o pivo desistia se ele tivesse saido.
        var targetPid = pids[0];
        for (var a = 0; a < pids.length; a++) {
            if (document.querySelector('tr[data-pid="' + pids[a] + '"]')) {
                targetPid = pids[a];
                break;
            }
        }

        // 1. Vai para a aba Processes.
        showTab('processes', document.querySelector('.tab[data-tab="processes"]'));

        // 2. Limpa qualquer filtro ativo ANTES de expandir. Com filtro ligado a
        //    arvore desabilita os botoes de ramo e esconde o que nao casa, entao
        //    o alvo poderia ficar invisivel e os controles travados.
        setFilter('');

        var row = document.querySelector('tr[data-pid="' + targetPid + '"]');
        if (!row) {
            // O processo NAO esta nesta captura. Sair em silencio faria a tela
            // parecer quebrada, e pior: quem veio da linha do tempo concluiria
            // que o pivo nao funciona, quando a resposta correta e que aquele
            // processo ja nao existia quando esta captura foi feita, o que e
            // informacao, e nao falha.
            avisaPivo('Processo ' + targetPid + ' nao esta nesta captura. Ele '
                      + 'pode ter terminado antes dela: procure-o no historico '
                      + 'de capturas deste agente.');
            return;
        }

        // 3 e 4. Expande os ancestrais do alvo E dos demais PIDs relacionados
        //    (ate 2026-11-23 so o primeiro), da raiz para baixo, com a funcao da
        //    PROPRIA arvore, para o estado (+/- e state.expandedPids) continuar
        //    coerente depois do pivo.
        for (var q = 0; q < pids.length; q++) {
            var alvoRow = document.querySelector('tr[data-pid="' + pids[q] + '"]');
            if (alvoRow) { expandeAncestrais(alvoRow); }
        }

        // 5. Rola descontando o cabecalho fixo; sem isso a linha para embaixo
        //    dele e parece que o pivo nao chegou a lugar nenhum.
        // Quem rola e a CAIXA da arvore, nao a janela: desde que a pagina passou
        // a ocupar exatamente a altura do viewport, `window.scrollTo` nao move
        // nada visivel -- e, pior, movia a viewport para dentro de area vazia,
        // deixando a tela EM BRANCO (medido: scrollY 1844). `scrollIntoView`
        // acha sozinho o ancestral rolavel, e `block:'center'` ja resolve o
        // cabecalho grudado.
        // Rola a CAIXA diretamente, com a conta feita a mao. `scrollIntoView`
        // resolve o alvo, mas rola tambem os ancestrais -- inclusive a janela,
        // que `overflow:hidden` esconde mas nao impede de mover por script.
        // Medido: a janela deslocava 166px e levava o cabecalho para fora da
        // vista. Mexendo so no scrollTop da caixa, nada mais se move.
        var caixa = row.closest('.tabela-rolagem');
        if (caixa) {
            caixa.scrollTop = Math.max(0, row.offsetTop
                                          - (caixa.clientHeight / 2));
        } else {
            row.scrollIntoView({block: 'center'});
        }

        // 6. Destaca o alvo e os demais processos correlacionados.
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

    // [UX-015] Pilula fixa do filtro ativo na aba Findings e aviso quando o
    // filtro nao deixa nenhum achado. O aviso superior (avisaPivo) some em
    // segundos; a pilula fica enquanto o filtro valer.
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

    // Filtra a lista de achados por severidade ('' mostra todos).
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

    // Acoplamento entre abas (contrato D-022): do achado para a tecnica na aba
    // ATT&CK, com a tecnica destacada, e da tecnica de volta para os achados que
    // a citam. Sem isto o "?" nao bastava e as abas ficavam soltas.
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
        // [AUD-068] O chip de severidade marcado antes deixa de valer.
        var chips = document.querySelectorAll('.fnd-chip');
        for (var k = 0; k < chips.length; k++) { chips[k].style.background = ''; }
        marcaFiltroFindings('Tecnica: ' + tid, visiveis);
        if (achou) {
            avisaPivo('Mostrando so os achados da tecnica ' + tid +
                      '. Use "Ver todos os niveis" para limpar o filtro.');
        }
    }

    // [F-428] Do achado ao item ligado em cada aba, e de volta. A ligacao e
    // pela chave que o item carrega: PID (processos e vulnerabilidades) e
    // tecnica (controles e ATT&CK). Sem item ligado, a tela diz isso.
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
        // [UX-025] Linha dentro de bloco recolhido ("A conferir"): abre os
        // blocos acima dela, como o pivotToCve ja faz.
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
        // [AUD-107] A linha de uma CVE "conferir" fica no bloco recolhido "A
        // conferir": abre os blocos em volta e diz onde ela esta.
        var bloco = achou.closest('details'), dentro = !!bloco;
        while (bloco) {
            bloco.open = true;
            bloco = bloco.parentElement ? bloco.parentElement.closest('details') : null;
        }
        achou.scrollIntoView({behavior: 'smooth', block: 'center'});
        if (dentro) {
            avisaPivo('A ' + cve + ' esta na lista "A conferir" (versao menor que a '
                      + 'corrigida, pacote assinado por outra chave), aberta e em destaque.');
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
    // [UX-021] Abre ou recolhe todos os cartoes da aba Controles e Resposta.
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

    // [F-426] Explicacao dos sinais sem disparo: o texto vem uma vez em
    // window.SI_SINAIS e entra na linha quando o bloco abre ou antes de
    // imprimir (com o bloco fechado, nada precisa estar no documento).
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
    window.addEventListener('beforeprint', function () { preencheSinais(document); });

    // [UX-012, F-063] Teclado: os controles do laudo sao <span> com onclick.
    // Ganham foco (tabindex), papel de botao e ativacao por Enter e Espaco,
    // sem trocar a marcacao que os testes e o CSS usam.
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

    // --- LEGENDAS DE AJUDA (score / badges) ---
    // [FIX] Eram :hover puro: em monitor pequeno o popup nasce perto do
    // icone "?" (que fica la embaixo, na barra de filtros ja rolada) e
    // estoura o rodape da tela. Rolar ATE o popup tira o mouse da area de
    // hover, e ele fecha antes de dar para ler o resto -- o analista nunca
    // via a segunda metade da lista. Clique fixa o popup ABERTO (nao
    // depende do mouse continuar sobre nada) e centralizado na tela (nao
    // depende de onde o botao esta na pagina), entao o scroll interno
    // sempre fica alcancavel em qualquer resolucao.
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

        <!-- [F-220] O bloco das tres caixas (System, Storage, Network) ocupa
             metade da altura util e quase nunca muda durante uma analise. O
             controle abaixo o recolhe e devolve a tela para a arvore de
             processos, que e onde o analista trabalha. Reversivel, e o estado
             fica gravado no navegador para nao ter que recolher a cada laudo. -->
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
    // Duas telas, dois jeitos de guardar a largura, um mecanismo so:
    //  - Manager: tabela de verdade, a largura vai no proprio <th>;
    //  - laudo: cabecalho em divs e corpo em <table>, com as larguras vindas de
    //    variaveis CSS. Ali o arraste altera a VARIAVEL, e as duas pontas se
    //    movem juntas. Escrever dois arrastes diferentes recriaria a
    //    divergencia que as variaveis acabaram de eliminar.
    // O nome da variavel podia vir na propria alca (Manager) ou no elemento que
    // a contem (laudo), pelo atributo data-col. Desde 2026-10-09 o arraste o
    // le do <colgroup> (ver variavelDa): o data-col continua no HTML como
    // rotulo legivel da ligacao, mas nao e mais ele que decide.
    // Nota: hoje as duas telas usam <table> com colgroup e variaveis; o texto
    // acima sobre "cabecalho em divs" e "largura no proprio <th>" descreve o
    // desenho anterior.
    var iniX = 0, iniW = 0, arrastando = false;
    var ultima = null, ultimaIni = 0, folga = 0;
    // Variavel de largura de cada coluna, lida do <colgroup>, que e a fonte
    // unica das larguras nas duas telas. Nao serve ler so o data-col da alca:
    // a ultima coluna da Manager (Action) nao tem alca, e e justamente ela que
    // absorve a diferenca no arraste.
    function variavelDa(cel){
      var tabela = cel.closest('table');
      var cols = tabela ? tabela.querySelectorAll('colgroup col') : [];
      var idx = Array.prototype.indexOf.call(cel.parentElement.children, cel);
      var m = cols[idx] ? /var\((--[\w-]+)\)/.exec(cols[idx].getAttribute('style') || '') : null;
      return m ? m[1] : null;
    }
    // Grava a largura de UMA coluna: na variavel do colgroup quando existe,
    // senao no proprio <th>.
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
      // Fixa a largura RENDERIZADA de todas as colunas antes do primeiro
      // arraste, nas DUAS telas. A tabela ocupa a largura da caixa (F-230), e
      // quando a soma declarada e menor que a caixa o navegador distribui a
      // sobra entre as colunas. Medido em 2026-10-09 no laudo: variaveis
      // somando 1670px numa caixa de 1887px, "Command Tree" declarada 540px e
      // desenhada 610px. O arraste partia dos 610, gravava 611 na variavel, a
      // tabela se redistribuia de novo e a coluna saltava para 662px, com a
      // alca 51px a direita do cursor. Congelar o que esta na tela faz a soma
      // declarada igualar a caixa, e o primeiro pixel deixa de redistribuir.
      // Mede TODAS antes de gravar QUALQUER uma. Gravar uma coluna redistribui
      // a tabela na hora, e a proxima leitura ja sai alterada: na primeira
      // versao desta correcao, medida no Chrome, PID desenhada com 102px foi
      // gravada como 83px e "Command Tree" saltou de 917px para 1097px no
      // proprio clique.
      var linha = alvo.parentElement;
      var medidas = [];
      for (var i = 0; i < linha.children.length; i++){
        medidas.push(linha.children[i].offsetWidth);
      }
      // Quanto a tabela ja passa da caixa. Enquanto houver folga, encolher nao
      // abre vao e nao precisa de compensacao; so o que passar dela sim.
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
      // [UX-010] Os ouvintes do documento existem so durante o arraste: eram
      // dois por alca, fixos, 24 na aba Processes, rodando a cada movimento
      // do mouse na pagina inteira.
      document.addEventListener('mousemove', mover);
      document.addEventListener('mouseup', soltar);
      e.preventDefault();
    });
    function mover(e){
      if (!arrastando) return;
      var largura = iniW + (e.pageX - iniX);
      if (largura <= 40) return;
      if (alvo === ultima){
        // Encolher a ultima alem da folga abriria um vao que o navegador
        // redistribuiria de novo entre as outras.
        if (largura < ultimaIni - folga) largura = ultimaIni - folga;
      } else {
        // Ao encolher uma coluna alem da folga, a ultima absorve so o que
        // faltaria para a tabela ocupar a caixa, sem redistribuir: a coluna
        // arrastada segue o cursor pixel a pixel. Ao crescer, a tabela cresce
        // e a caixa rola.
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
