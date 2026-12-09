# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/visao_tres_camadas.py
# DESCRIPTION: Pagina "Visao em 3 camadas" de uma captura (C-183, F-428):
#              camada 1, o fato tecnico (achado, processo, pacote, com
#              ATT&CK, CWE e CVE); camada 2, a resposta (D3FEND, acao forense,
#              correcao do pacote); camada 3, custodia e governanca (normas de
#              coleta e controles tocados). Clicar num item destaca o que se
#              liga a ele nas outras camadas, pela tecnica, pelo processo ou
#              pela CVE.
#
#              So usa o que a captura e o servidor ja tem (achados,
#              vulnerabilidades e controles cruzados no servidor, requisitos
#              de coleta medidos). O que a ferramenta nao mede aparece como
#              tal (D-020): SCAP, SSVC e a ligacao com o NIST SP 800-61.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.attack import describe
from src.core.i18n import t, traduzir_frase
from src.core.findings import SEVERITY_ORDER
from src.exporters.html_report import (SEVERITY_COLORS, _COR_ESTADO_COLETA,
                                       _COR_PRIORIDADE, _esc, _pids_do_achado,
                                       _pilula)

# Vulnerabilidades mostradas por camada; o resto fica na aba do relatorio.
MAX_VULNERABILIDADES = 40
PRIORIDADES_DE_ACAO = ("imediata", "alta", "planejar")


def _lang():
    """Atributo lang da pagina no idioma do pedido."""
    from src.core.i18n import lang_html
    return lang_html()


def _chaves(tid=None, pids=(), cve=None, achado=None):
    """Chaves de ligacao de um item: t:tecnica, p:pid, c:cve, a:achado."""
    k = []
    if tid:
        k.append("t:" + str(tid))
        # Subtecnica liga tambem a tecnica-mae (T1053.003 e T1053).
        if "." in str(tid):
            k.append("t:" + str(tid).split(".")[0])
    k.extend("p:%s" % p for p in pids)
    if cve:
        k.append("c:" + str(cve))
    # Um achado (int) ou varios, quando o item agrupa achados iguais (UX-022).
    for a in ([] if achado is None else achado if isinstance(achado, (list, tuple))
              else [achado]):
        k.append("a:%d" % a)
    return " ".join(k)


def _item(chaves, corpo):
    """
    Um item clicavel da pagina; sem chave, so texto (nao liga a nada).
    [AUD-105] Papel de botao alternavel para leitor de tela (aria-pressed),
    ativado por clique, Enter ou Espaco.
    """
    if not chaves:
        return "<div class='tc-item tc-solto'>%s</div>" % corpo
    return ("<div class='tc-item' tabindex='0' role='button' aria-pressed='false' "
            "data-k='%s'>%s</div>" % (_esc(chaves), corpo))


def _estado(texto):
    """Frase de estado (D-020): o que nao foi avaliado ou nao existe."""
    return "<div class='tc-estado'>%s</div>" % _esc(texto)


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
               % (_esc(tid), _esc(_nome_tecnica(tid))) if tid else
               "<div class='tc-sub'>sem tecnica ATT&amp;CK</div>")
        proc = ("<div class='tc-sub'>PID %s</div>" % _esc(", ".join(str(p) for p in pids))
                if pids else "")
        partes.append(_item(_chaves(tid, pids, achado=i),
                            "%s %s%s%s" % (_pilula(f.get("severity") or "?",
                                                   SEVERITY_COLORS.get(f.get("severity"), "#888")),
                                           _esc(f.get("title") or ""), tec, proc)))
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
                                % (_pilula(l.get("prioridade"),
                                           _COR_PRIORIDADE.get(l.get("prioridade"), "#a0a0a0")),
                                   _esc(l.get("cve") or ""), _esc(pacotes),
                                   (" | CWE " + _esc(", ".join(cwes))) if cwes else
                                   " | CWE nao informado",
                                   (" | em uso, PID " + _esc(", ".join(str(p) for p in pids)))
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
                            % (_esc(t), _esc(", ".join(n))) for t, n in sorted(por_tatica.items()))
        else:
            corpo = "<div class='tc-sub'>%s</div>" % _esc(linha.get("d3fend_estado") or
                                                          "nao avaliado")
        cabeca = "%s %s" % (_esc(tid), _esc(_nome_tecnica(tid)))
        partes.append(_item(_chaves(tid), cabeca + corpo))
    partes.append("<h3>Acao forense dos achados</h3>")
    com_acao = 0
    # [UX-022] Achados com a mesma tecnica, a mesma recomendacao e a mesma
    # analise encaminhada viram um item so, com os titulos, os PIDs e os
    # objetos juntos: na captura 937 a lista repetida passava de 2.000 px.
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
        # [AUD-215] Analise e motivo vem do catalogo de deteccoes; o objeto e dado.
        enc = ("<div class='tc-sub'>%s</div>"
               % _esc(t("Encaminhar: %s (%s), objeto %s")
                      % (traduzir_frase(ref.get("analysis")), traduzir_frase(ref.get("reason")),
                         ", ".join(g["objetos"])))
               if ref.get("analysis") else "")
        varios = ("<div class='tc-sub'>%d achado(s)%s</div>"
                  % (len(g["achados"]), (", PID " + _esc(", ".join(str(p) for p in g["pids"])))
                     if g["pids"] else "")) if len(g["achados"]) > 1 else ""
        partes.append(_item(_chaves(g["tid"], g["pids"], achado=g["achados"]),
                            "%s%s%s%s" % (_esc("; ".join(g["titulos"])), varios,
                                          ("<div class='tc-sub'>%s</div>" % _esc(g["rec"]))
                                          if g["rec"] else "", enc)))
    if not com_acao:
        partes.append(_estado("Nenhum achado traz recomendacao ou encaminhamento."))
    partes.append("<h3>Correcao das vulnerabilidades</h3>")
    if isinstance(vulns, dict):
        linhas, _resto = _vulns_de_acao(vulns)
        for l in linhas:
            corr = "; ".join("%s: de %s para %s"
                             % (p.get("nome") or "?", p.get("instalado") or "?",
                                p.get("corrigido_em") or "?")
                             for p in (l.get("pacotes") or []))
            partes.append(_item(_chaves(pids=_pids_vuln(l), cve=l.get("cve")),
                                "%s<div class='tc-sub'>Atualizar %s</div>"
                                % (_esc(l.get("cve") or ""), _esc(corr))))
        if not linhas:
            partes.append(_estado("Nenhuma correcao com prioridade de acao."))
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
    # [UX-022, F-444] Explicacao no topo e recolhida (LGPD, referencia da
    # ferramenta); depois os controles tocados, que se ligam aos achados; por
    # fim a coleta e custodia, que vale para a captura inteira, recolhida com a
    # contagem por estado no titulo.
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
        # Mesmas frases da aba Controles e Resposta: sem controle do 800-53 nao
        # ha caminho ao CSF, o que nao e "nao avaliado".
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
                            % (_esc(tid), _esc(nist), _esc(cis), _esc(csf_txt))))
    coleta = standards.avaliar_coleta(inventory)
    contagem = {}
    for l in coleta:
        contagem[l["estado"]] = contagem.get(l["estado"], 0) + 1
    itens = "".join(_item("", "%s %s<div class='tc-sub'>%s</div>"
                          % (_pilula(l["estado"], _COR_ESTADO_COLETA.get(l["estado"], "#a0a0a0")),
                             _esc(l["fato"]),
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
    "padding:20px}h1{font-weight:300;margin:0 0 4px}"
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
    # [UX-024] Rolagem unica da pagina: as tres barras internas por coluna
    # (UX-022) atrapalhavam; com "So ligados" ligado sozinho no clique, as
    # colunas encolhem para os itens ligados e ficam alinhadas no topo.
    ".tc-barra{position:sticky;top:0;z-index:5;background:#1e1e1e;border-bottom:1px solid #3a3a3a;"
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
    # [UX-022] O item clicado se distingue dos ligados a ele.
    ".tc-item.tc-ativo{border-left-color:#ffd166;background:rgba(255,209,102,.14);"
    "outline:1px solid #ffd166}"
    ".tc-aviso{color:#a0a0a0;font-size:12px;margin:6px 0 12px}"
    # [AUD-105] No papel, texto secundario e selo em contraste com o fundo
    # branco; colunas sem rolagem; barra e botoes fora da impressao.
    "@media print{body{background:#fff;color:#000}.tc-col{background:#fff;max-height:none;"
    "overflow:visible}.tc-btn,.tc-barra{display:none}"
    ".tc-sub,.tc-estado,.tc-meta,.tc-aviso,h3,.tc-det summary{color:#333}"
    ".tc-selo{color:#000;border-color:#000}h2{color:#000}"
    # [AUD-128] Com a mesma especificidade da regra de tela e !important: a
    # impressao nao sai com os itens nao selecionados esmaecidos.
    "body.tc-foco .tc-item,body.tc-foco .tc-col>.tc-item:not(.tc-on){opacity:1!important}"
    "body.tc-so .tc-item,body.tc-so .tc-estado{display:block}"
    # [AUD-114] A regra de tela (so os ligados) e mais especifica; a impressao
    # sai com tudo mesmo com um item selecionado.
    "body.tc-foco.tc-so .tc-col>.tc-item:not(.tc-on),"
    "body.tc-foco.tc-so .tc-col>.tc-estado{display:block!important}"
    ".tc-vazio{display:none!important}}"
)

# Clicar num item destaca os que dividem alguma chave com ele (tecnica, PID,
# CVE ou o proprio achado); clicar de novo, Esc ou "Limpar" limpa. A barra fixa
# diz o que esta selecionado, por qual chave e quantos itens em cada camada.
# [UX-024] "So ligados" liga sozinho no clique (o analista desliga na barra) e
# fica desabilitado sem selecao. [AUD-107] Secao sem item ligado diz isso; a
# coluna clicada nao rola; o texto da barra separa titulo e detalhe.
# [AUD-105] Enter e Espaco ativam, aria-pressed acompanha.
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
    """Visao em 3 camadas, com os rotulos pelo catalogo de idioma (Rodada I)."""
    from src.core.i18n import traduzir_html
    pagina = _gerar_visao_tres_camadas(inventory, version, link_tecnico)
    return None if pagina is None else traduzir_html(pagina)


def _gerar_visao_tres_camadas(inventory, version, link_tecnico=""):
    """
    HTML completo da Visao em 3 camadas de uma captura.

    Args:
        inventory (dict): dados decifrados da captura, com "vulnerabilidades"
            e "controles" ja cruzados pelo servidor (_dados_da_captura).
        version (str): versao do codigo que gera a pagina.
        link_tecnico (str): endereco do relatorio tecnico desta captura.

    Returns:
        str: pagina HTML.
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
