# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/visao_tres_camadas.py
# DESCRIPTION: "Visao em 3 camadas" page of a capture (C-183, F-428):
#              layer 1, the technical fact (finding, process, package, with
#              ATT&CK, CWE and CVE); layer 2, the response (D3FEND, forensic action,
#              package fix); layer 3, custody and governance (collection
#              standards and touched controls). Clicking an item highlights what is
#              linked to it in the other layers, by technique, by process or
#              by CVE.
#
#              It only uses what the capture and the server already have (findings,
#              vulnerabilities and controls crossed on the server, measured collection
#              requirements). What the tool does not measure shows as
#              such (D-020): SCAP, SSVC and the link to NIST SP 800-61.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.attack import describe
from src.core.i18n import esc_rotulo as _rot
from src.core.i18n import t, frase_com_dado, traduzir_frase
from src.core.findings import SEVERITY_ORDER
from src.exporters.html_report import (SEVERITY_COLORS, _COR_ESTADO_COLETA,
                                       _esc, _pids_do_achado, _pilula,
                                       _pilula_prioridade)

# Vulnerabilities shown per layer; the rest stays in the report tab.
MAX_VULNERABILIDADES = 40
PRIORIDADES_DE_ACAO = ("imediata", "alta", "planejar")


def _lang():
    """Page lang attribute in the request language."""
    from src.core.i18n import lang_html
    return lang_html()


def _chaves(tid=None, pids=(), cve=None, achado=None):
    """Link keys of an item: t:technique, p:pid, c:cve, a:finding."""
    k = []
    if tid:
        k.append("t:" + str(tid))
        # A sub-technique also links the parent technique (T1053.003 and T1053).
        if "." in str(tid):
            k.append("t:" + str(tid).split(".")[0])
    k.extend("p:%s" % p for p in pids)
    if cve:
        k.append("c:" + str(cve))
    # One finding (int) or several, when the item groups identical findings (UX-022).
    for a in ([] if achado is None else achado if isinstance(achado, (list, tuple))
              else [achado]):
        k.append("a:%d" % a)
    return " ".join(k)


def _item(chaves, corpo):
    """
    A clickable item of the page; without a key, only text (links to nothing).
    [AUD-105] Toggle button role for screen readers (aria-pressed),
    activated by click, Enter or Space.
    """
    if not chaves:
        return "<div class='tc-item tc-solto'>%s</div>" % corpo
    return ("<div class='tc-item' tabindex='0' role='button' aria-pressed='false' "
            "data-k='%s'>%s</div>" % (_esc(chaves), corpo))


def _estado(texto):
    """State sentence (D-020): what was not evaluated or does not exist."""
    return "<div class='tc-estado'>%s</div>" % _rot(texto)


def _nome_tecnica(tid):
    info = describe(tid)
    return info[0] if info else ""


def _pids_vuln(linha):
    return sorted(set(p for u in (linha.get("em_uso") or []) for p in (u.get("pids") or [])))


def _vulns_de_acao(vulns):
    linhas = [l for l in ((vulns or {}).get("linhas") or [])
              if l.get("prioridade") in PRIORIDADES_DE_ACAO]
    return linhas[:MAX_VULNERABILIDADES], max(0, len(linhas) - MAX_VULNERABILIDADES)


# ------------------------------------------------------------------------------
# CAMADA 1: FATO TECNICO
# ------------------------------------------------------------------------------
def _camada_fato(findings, vulns):
    partes = ["<h3>Achados (%d)</h3>" % len(findings)]
    if not findings:
        partes.append(_estado("Nenhum achado nesta captura."))
    for i, f in enumerate(findings):
        tid = f.get("technique") or ""
        pids = _pids_do_achado(f)
        tec = ("<div class='tc-sub'>ATT&amp;CK %s %s</div>"
               % (_esc(tid), _rot(_nome_tecnica(tid))) if tid else
               "<div class='tc-sub'>sem tecnica ATT&amp;CK</div>")
        proc = ("<div class='tc-sub'>PID %s</div>" % _esc(", ".join(str(p) for p in pids))
                if pids else "")
        partes.append(_item(_chaves(tid, pids, achado=i),
                            "%s %s%s%s" % (_pilula(f.get("severity") or "?",
                                                   SEVERITY_COLORS.get(f.get("severity"), "#888")),
                                           _rot(f.get("title") or ""), tec, proc)))
    partes.append("<h3>Vulnerabilidades com acao</h3>")
    if not isinstance(vulns, dict):
        partes.append(_estado("Nao avaliadas: o servidor nao guarda as fontes de "
                              "vulnerabilidade (--vuln-baixar)."))
    else:
        linhas, resto = _vulns_de_acao(vulns)
        if not linhas:
            partes.append(_estado("Nenhuma vulnerabilidade com prioridade de acao (%s)."
                                  % traduzir_frase(vulns.get("situacao") or "")))
        for l in linhas:
            cwes = (l.get("kev") or {}).get("cwes") or []
            pids = _pids_vuln(l)
            pacotes = ", ".join(p.get("nome") or "?" for p in (l.get("pacotes") or []))
            partes.append(_item(_chaves(pids=pids, cve=l.get("cve")),
                                "%s %s<div class='tc-sub'>%s%s%s</div>"
                                % (_pilula_prioridade(l.get("prioridade")),
                                   _esc(l.get("cve") or ""), _esc(pacotes),
                                   (" | CWE " + _esc(", ".join(cwes))) if cwes else
                                   " | " + _esc(t("CWE nao informado")),
                                   (" | " + _esc(t("em uso, PID %s") % ", ".join(str(p) for p in pids)))
                                   if pids else "")))
        if resto:
            partes.append(_estado("e mais %d na aba Vulnerabilidades do relatorio." % resto))
        partes.append(_estado("CWE vem do catalogo KEV, quando a CVE esta nele; o OVAL da "
                              "SUSE nao traz CWE. SSVC aproximado no relatorio de "
                              "priorizacao de vulnerabilidades, na tela Relatorios."))
    partes.append("<h3>Conformidade SCAP</h3>")
    partes.append(_estado("Medida pelo OpenSCAP (oscap) no agente, quando o pacote esta "
                          "instalado e uma rodada foi pedida: resultado, regras violadas e "
                          "deriva na tela Conformidade do host (F-469)."))
    return "".join(partes)


# ------------------------------------------------------------------------------
# CAMADA 2: RESPOSTA
# ------------------------------------------------------------------------------
def _camada_resposta(findings, vulns, controles):
    partes = ["<h3>Resposta por tecnica (MITRE D3FEND)</h3>"]
    tecnicas = (controles or {}).get("tecnicas") if isinstance(controles, dict) else None
    if tecnicas is None:
        partes.append(_estado("Nao avaliada: o servidor nao cruzou esta captura com as "
                              "bases de controles (--controles-baixar)."))
    elif not tecnicas:
        partes.append(_estado("Nenhuma tecnica ATT&CK nesta captura."))
    for linha in tecnicas or []:
        tid = linha.get("tecnica") or ""
        por_tatica = {}
        for d in linha.get("d3fend") or []:
            nomes = por_tatica.setdefault(d[2] or "-", [])
            if d[1] not in nomes:
                nomes.append(d[1])
        if por_tatica:
            corpo = "".join("<div class='tc-sub'><b>%s</b>: %s</div>"
                            % (_rot(t), _esc(", ".join(n))) for t, n in sorted(por_tatica.items()))
        else:
            corpo = "<div class='tc-sub'>%s</div>" % _rot(linha.get("d3fend_estado") or
                                                          "nao avaliado")
        cabeca = "%s %s" % (_esc(tid), _rot(_nome_tecnica(tid)))
        partes.append(_item(_chaves(tid), cabeca + corpo))
    partes.append("<h3>Acao forense dos achados</h3>")
    com_acao = 0
    # [UX-022] Findings with the same technique, the same recommendation and the same
    # forwarded analysis become a single item, with the titles, PIDs and
    # objects together: in capture 937 the repeated list went past 2,000 px.
    grupos = []
    por_chave = {}
    for i, f in enumerate(findings):
        ref = f.get("referral") or {}
        rec = f.get("recommendation") or ""
        if not (rec or ref):
            continue
        com_acao += 1
        chave = (f.get("technique") or "", rec, ref.get("analysis") or "")
        g = por_chave.get(chave)
        if g is None:
            g = por_chave[chave] = {"tid": chave[0], "rec": rec, "ref": ref, "titulos": [],
                                    "pids": [], "achados": [], "objetos": []}
            grupos.append(g)
        g["achados"].append(i)
        if f.get("title") and f.get("title") not in g["titulos"]:
            g["titulos"].append(f.get("title"))
        g["pids"].extend(p for p in _pids_do_achado(f) if p not in g["pids"])
        if ref.get("object") and ref.get("object") not in g["objetos"]:
            g["objetos"].append(ref.get("object"))
    for g in grupos:
        ref = g["ref"]
        # [AUD-215] Analysis and reason come from the detection catalogue; the object is data.
        enc = ("<div class='tc-sub'>%s</div>"
               % _esc(t("Encaminhar: %s (%s), objeto %s")
                      % (traduzir_frase(ref.get("analysis")), traduzir_frase(ref.get("reason")),
                         ", ".join(frase_com_dado(x) for x in g["objetos"])))
               if ref.get("analysis") else "")
        varios = ("<div class='tc-sub'>%d achado(s)%s</div>"
                  % (len(g["achados"]), (", PID " + _esc(", ".join(str(p) for p in g["pids"])))
                     if g["pids"] else "")) if len(g["achados"]) > 1 else ""
        partes.append(_item(_chaves(g["tid"], g["pids"], achado=g["achados"]),
                            "%s%s%s%s" % (_esc("; ".join(traduzir_frase(x) for x in g["titulos"])), varios,
                                          ("<div class='tc-sub'>%s</div>" % _rot(g["rec"]))
                                          if g["rec"] else "", enc)))
    if not com_acao:
        partes.append(_estado("Nenhum achado traz recomendacao ou encaminhamento."))
    partes.append("<h3>Correcao das vulnerabilidades</h3>")
    if isinstance(vulns, dict):
        linhas, resto = _vulns_de_acao(vulns)
        for l in linhas:
            corr = "; ".join(
                "%s: de %s para %s" % (p.get("nome") or "?", p.get("instalado") or "?", p["corrigido_em"])
                if p.get("corrigido_em") else
                "%s %s: %s" % (p.get("nome") or "?", p.get("instalado") or "?", t("sem versao corrigida"))
                for p in (l.get("pacotes") or []))
            partes.append(_item(_chaves(pids=_pids_vuln(l), cve=l.get("cve")),
                                "%s<div class='tc-sub'>%s%s</div>"
                                % (_esc(l.get("cve") or ""),
                                   "Atualizar " if any(p.get("corrigido_em") for p in l.get("pacotes") or []) else "",
                                   _rot(corr))))
        if not linhas:
            partes.append(_estado("Nenhuma correcao com prioridade de acao."))
        if resto:
            partes.append(_estado("e mais %d na aba Vulnerabilidades do relatorio." % resto))
    else:
        partes.append(_estado("Nao avaliada (sem fontes de vulnerabilidade)."))
    partes.append("<h3>NIST SP 800-61</h3>")
    partes.append(_estado("Sem ligacao: nao ha mapeamento publicado das tecnicas ATT&CK para "
                          "as fases do NIST SP 800-61, e a ferramenta nao cria um."))
    return "".join(partes)


# ------------------------------------------------------------------------------
# CAMADA 3: CUSTODIA E GOVERNANCA
# ------------------------------------------------------------------------------
def _camada_governanca(inventory, controles):
    from src.core import controls, standards
    # [UX-022, F-444] Explanation at the top and collapsed (LGPD, tool
    # reference); then the touched controls, which link to the findings; at
    # the end collection and custody, which applies to the whole capture, collapsed with the
    # count per state in the title.
    lgpd = controls.referencia_lgpd()
    partes = ["<details class='tc-det'><summary>LGPD: referencia da ferramenta, %s</summary>"
              "<div class='tc-sub'>%s</div></details>"
              % (_esc(traduzir_frase(lgpd["aplica_se"])),
                 _esc("; ".join(i["local"] for i in lgpd["itens"])))]
    partes.append("<h3>Controles tocados (NIST SP 800-53, CIS, CSF 2.0)</h3>")
    tecnicas = (controles or {}).get("tecnicas") if isinstance(controles, dict) else None
    if tecnicas is None:
        partes.append(_estado("Nao avaliados (sem as bases de controles no servidor)."))
    for linha in tecnicas or []:
        tid = linha.get("tecnica") or ""
        nist = ", ".join(i[0] for i in (linha.get("nist") or [])) or (
            linha.get("nist_estado") or "nao avaliado")
        cis = ", ".join(i[0] for i in (linha.get("cis") or [])) or (
            linha.get("cis_estado") or "nao avaliado")
        csf = linha.get("csf")
        # Same sentences as the Controls and Response tab: without an 800-53 control there is no
        # path to CSF, which is not "not evaluated".
        if csf:
            csf_txt = ", ".join(csf)
        elif linha.get("nist_estado") in ("fora da base", "sem controle publicado"):
            csf_txt = "sem controle do SP 800-53, logo sem caminho ao CSF 2.0"
        elif csf is not None:
            csf_txt = "nenhuma subcategoria ligada aos controles"
        else:
            csf_txt = "nao avaliado"
        partes.append(_item(_chaves(tid),
                            "%s<div class='tc-sub'>800-53: %s</div><div class='tc-sub'>CIS: %s"
                            "</div><div class='tc-sub'>CSF 2.0: %s</div>"
                            % (_esc(tid), _rot(nist), _rot(cis), _rot(csf_txt))))
    coleta = standards.avaliar_coleta(inventory)
    contagem = {}
    for l in coleta:
        contagem[l["estado"]] = contagem.get(l["estado"], 0) + 1
    itens = "".join(_item("", "%s %s<div class='tc-sub'>%s</div>"
                          % (_pilula(l["estado"], _COR_ESTADO_COLETA.get(l["estado"], "#a0a0a0")),
                             _rot(l["fato"]),
                             _esc(", ".join(sorted(set(r["nome"] for r in l["refs"]))))))
                    for l in coleta)
    partes.append("<details class='tc-det'><summary>Coleta e custodia desta captura (%s)"
                  "</summary>%s%s</details>"
                  % (_esc(", ".join("%d %s" % (n, t(e)) for e, n in sorted(contagem.items()))),
                     _estado("Os requisitos valem para a captura inteira, nao para um achado."),
                     itens))
    return "".join(partes)


_CSS = (
    "body{background:#1e1e1e;color:#ddd;font-family:Segoe UI,Arial,sans-serif;margin:0;"
    "padding:20px}h1{font-weight:300;margin:0 0 4px}body>.si-menu{width:auto;margin:-20px -20px 14px}"
    "h2{font-weight:400;font-size:15px;color:#4ec9b0;margin:0 0 6px;text-transform:uppercase;"
    "letter-spacing:1px}h3{font-size:12px;color:#9a9a9a;margin:14px 0 6px;"
    "text-transform:uppercase;letter-spacing:1px}"
    ".tc-meta{color:#a0a0a0;font-size:12px;margin-bottom:10px}"
    ".tc-btn{color:#4ec9b0;border:1px solid #4ec9b0;border-radius:4px;padding:4px 12px;"
    "text-decoration:none;font-size:12px;margin-right:8px;cursor:pointer;background:transparent}"
    ".tc-grade{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}"
    "@media (max-width:1000px){.tc-grade{grid-template-columns:minmax(0,1fr)}}"
    ".tc-col{background:#252526;border:1px solid #3a3a3a;border-radius:4px;padding:10px 12px;"
    "min-width:0;overflow-wrap:break-word}"
    # [UX-024] A single page scroll: the three inner bars per column
    # (UX-022) got in the way; with "So ligados" turned on by itself on click, the
    # columns shrink to the linked items and stay aligned at the top.
    ".tc-barra{position:sticky;top:var(--si-menu-altura,0px);z-index:5;background:#1e1e1e;border-bottom:1px solid #3a3a3a;"
    "padding:6px 0;margin-bottom:8px;display:flex;flex-wrap:wrap;gap:12px;align-items:center;"
    "font-size:12px}#tc-sel{color:#ddd}#tc-contas{color:#a0a0a0}"
    ".tc-barra label{color:#ddd;cursor:pointer}"
    "body.tc-foco.tc-so .tc-col>.tc-item:not(.tc-on),body.tc-foco.tc-so .tc-col>.tc-estado"
    "{display:none}"
    ".tc-vazio{display:none;color:#9a9a9a;font-style:italic;font-size:11px;margin:4px 0}"
    "body.tc-foco.tc-so .tc-vazio.tc-mostra{display:block}"
    ".tc-barra input:disabled+span{color:#777}"
    ".tc-det{margin:8px 0;font-size:12px}.tc-det summary{cursor:pointer;color:#9a9a9a;"
    "text-transform:uppercase;letter-spacing:1px;font-size:11px}"
    ".tc-item{border-left:3px solid #3a3a3a;padding:4px 8px;margin:4px 0;font-size:12px;"
    "cursor:pointer}.tc-item.tc-solto{cursor:default}"
    ".tc-item:focus{outline:1px dotted #4ec9b0}"
    ".tc-sub{color:#a0a0a0;font-size:11px;margin-top:2px}"
    ".tc-estado{color:#9a9a9a;font-style:italic;font-size:11px;margin:4px 0}"
    ".tc-selo{border:1px solid #888;border-radius:3px;padding:0 4px;font-size:10px;color:#bbb}"
    ".pilula{color:#1e1e1e;border-radius:9px;padding:0 7px;font-size:10px;font-weight:bold;"
    "white-space:nowrap}"
    "body.tc-foco .tc-col>.tc-item:not(.tc-on){opacity:.3}"
    ".tc-item.tc-on{border-left-color:#4ec9b0;background:rgba(78,201,176,.10)}"
    # [UX-022] The clicked item stands apart from those linked to it.
    ".tc-item.tc-ativo{border-left-color:#ffd166;background:rgba(255,209,102,.14);"
    "outline:1px solid #ffd166}"
    ".tc-aviso{color:#a0a0a0;font-size:12px;margin:6px 0 12px}"
    # [AUD-105] On paper, secondary text and badge in contrast with the white
    # background; columns without scrolling; bar and buttons out of the print.
    "@media print{body{background:#fff;color:#000}.tc-col{background:#fff;max-height:none;"
    "overflow:visible}.tc-btn,.tc-barra{display:none}"
    ".tc-sub,.tc-estado,.tc-meta,.tc-aviso,h3,.tc-det summary{color:#333}"
    ".tc-selo{color:#000;border-color:#000}h2{color:#000}"
    # [AUD-128] With the same specificity as the screen rule and !important: the
    # print does not come out with the unselected items faded.
    "body.tc-foco .tc-item,body.tc-foco .tc-col>.tc-item:not(.tc-on){opacity:1!important}"
    "body.tc-so .tc-item,body.tc-so .tc-estado{display:block}"
    # [AUD-114] The screen rule (only the linked ones) is more specific; the print
    # comes out with everything even with an item selected.
    "body.tc-foco.tc-so .tc-col>.tc-item:not(.tc-on),"
    "body.tc-foco.tc-so .tc-col>.tc-estado{display:block!important}"
    ".tc-vazio{display:none!important}}"
)

# Clicking an item highlights those that share some key with it (technique, PID,
# CVE or the finding itself); clicking again, Esc or "Limpar" clears. The fixed bar
# says what is selected, by which key and how many items in each layer.
# [UX-024] "So ligados" turns on by itself on click (the analyst turns it off on the bar) and
# stays disabled without a selection. [AUD-107] A section without a linked item says so; the
# clicked column does not scroll; the bar text separates title and detail.
# [AUD-105] Enter and Space activate, aria-pressed follows.
_JS = (
    "(function(){var ativo=null;var NOMES={t:'ATT&CK',p:'PID',c:'CVE',a:'achado'};"
    "function $(i){return document.getElementById(i);}"
    "function texto(el){return ((el.innerText||el.textContent)||'')"
    ".replace(/\\s+/g,' ').trim();}"
    "function vazias(){document.querySelectorAll('.tc-col>h3').forEach(function(h){"
    "var tem=false,n=h.nextElementSibling;"
    "while(n&&n.tagName!=='H3'&&n.tagName!=='DETAILS'){"
    "if(n.classList.contains('tc-on')){tem=true;}n=n.nextElementSibling;}"
    "var v=h.nextElementSibling;if(!v||!v.classList.contains('tc-vazio')){"
    "v=document.createElement('div');v.className='tc-vazio';"
    "v.textContent='Nenhum item ligado a esta selecao.';h.parentNode.insertBefore(v,"
    "h.nextSibling);}v.classList.toggle('tc-mostra',!tem);});}"
    "function limpa(){ativo=null;document.body.classList.remove('tc-foco','tc-so');"
    "document.querySelectorAll('.tc-on,.tc-ativo').forEach(function(e){"
    "e.classList.remove('tc-on','tc-ativo');e.setAttribute('aria-pressed','false');});"
    "var so=$('tc-so');so.checked=false;so.disabled=true;"
    "$('tc-sel').textContent='Nenhum item selecionado.';$('tc-contas').textContent='';}"
    "function marca(el){if(ativo===el){limpa();return;}limpa();ativo=el;"
    "var ks=(el.getAttribute('data-k')||'').split(' ').filter(Boolean);"
    "var conta=[0,0,0];var cols=document.querySelectorAll('.tc-col');"
    "cols.forEach(function(col,ci){col.querySelectorAll('.tc-item[data-k]').forEach(function(o){"
    "var ok=(o.getAttribute('data-k')||'').split(' ').some(function(k){"
    "return ks.indexOf(k)>=0;});if(ok){o.classList.add('tc-on');conta[ci]++;}});});"
    "el.classList.add('tc-ativo');el.setAttribute('aria-pressed','true');"
    "var so=$('tc-so');so.disabled=false;so.checked=true;"
    "document.body.classList.add('tc-foco','tc-so');vazias();"
    "var tipos=[];ks.forEach(function(k){var n=NOMES[k.charAt(0)];"
    "if(n&&tipos.indexOf(n)<0){tipos.push(n);}});"
    "$('tc-sel').textContent='Selecionado: '+texto(el).slice(0,90)"
    "+' (ligado por '+tipos.join(', ')+')';"
    "$('tc-contas').textContent='Fato '+conta[0]+' \\u00b7 Resposta '+conta[1]"
    "+' \\u00b7 Governanca '+conta[2];"
    "if(el.scrollIntoView){el.scrollIntoView({block:'nearest'});}}"
    "document.addEventListener('click',function(e){var el=e.target.closest('.tc-item[data-k]');"
    "if(el){marca(el);}});"
    "$('tc-limpa').addEventListener('click',limpa);"
    "$('tc-so').addEventListener('change',function(){"
    "document.body.classList.toggle('tc-so',this.checked);});"
    "document.addEventListener('keydown',function(e){if(e.key==='Escape'){limpa();return;}"
    "var el=document.activeElement;if((e.key==='Enter'||e.key===' ')&&el&&el.matches&&"
    "el.matches('.tc-item[data-k]')){e.preventDefault();marca(el);}});limpa();})();"
)


def gerar_visao_tres_camadas(inventory, version, link_tecnico=""):
    """3-layer view, with labels through the language catalogue."""
    from src.core.i18n import traduzir_html
    pagina = _gerar_visao_tres_camadas(inventory, version, link_tecnico)
    return None if pagina is None else traduzir_html(pagina)


def _gerar_visao_tres_camadas(inventory, version, link_tecnico=""):
    """
    Full HTML of the 3-layer view of a capture.

    Args:
        inventory (dict): decrypted capture data, with "vulnerabilidades"
            and "controles" already crossed by the server (_dados_da_captura).
        version (str): version of the code that generates the page.
        link_tecnico (str): address of the technical report of this capture.

    Returns:
        str: HTML page.
    """
    inventory = inventory or {}
    findings = sorted(inventory.get("findings") or [],
                      key=lambda f: -SEVERITY_ORDER.get(f.get("severity"), 0))
    vulns = inventory.get("vulnerabilidades")
    controles = inventory.get("controles")
    os_data = inventory.get("os") or {}
    host = os_data.get("fqdn") or os_data.get("hostname") or "?"
    link = ("<a class='tc-btn' href='%s'>Relatorio tecnico</a>" % _esc(link_tecnico)
            if link_tecnico else "")
    return (
        "<!DOCTYPE html><html lang='" + _lang() + "'><head><meta charset='UTF-8'>"
        "<title>Sys-Inspector | Visao em 3 camadas | %s</title><style>%s</style></head><body>"
        "<div>%s<button class='tc-btn' onclick='window.print()'>Imprimir / PDF</button></div>"
        "<h1>Visao em 3 camadas</h1>"
        "<div class='tc-meta'>Host: <b>%s</b> | Captura: %s | Gerado por Sys-Inspector v%s</div>"
        "<div class='tc-aviso'>Clique num item para destacar o que se liga a ele nas outras "
        "camadas, pela tecnica ATT&amp;CK, pelo processo ou pela CVE; clique de novo, ou Esc, "
        "para limpar. A ligacao vem de mapeamentos publicados (CTID, MITRE D3FEND, NIST OLIR), "
        "salvo onde diz \"referencia da ferramenta\"; controle ligado nao quer dizer controle "
        "atendido.</div>"
        "<div class='tc-barra'><span id='tc-sel' role='status'></span>"
        "<span id='tc-contas'></span>"
        "<label title='Mostra so os itens ligados ao selecionado; liga sozinho ao "
        "clicar num item'><input type='checkbox' id='tc-so' disabled><span> So ligados"
        "</span></label>"
        "<button class='tc-btn' id='tc-limpa' type='button'>Limpar (Esc)</button></div>"
        "<div class='tc-grade'>"
        "<div class='tc-col'><h2>1. Fato tecnico</h2>%s</div>"
        "<div class='tc-col'><h2>2. Resposta</h2>%s</div>"
        "<div class='tc-col'><h2>3. Custodia e governanca</h2>%s</div>"
        "</div><script>%s</script></body></html>"
        % (_esc(host), _CSS, link, _esc(host), _esc(inventory.get("generated") or "?"),
           _esc(version), _camada_fato(findings, vulns),
           _camada_resposta(findings, vulns, controles),
           _camada_governanca(inventory, controles), _JS))
