# -*- coding: utf-8 -*-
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
from src.core.findings import SEVERITY_ORDER
from src.exporters.html_report import (SEVERITY_COLORS, _COR_ESTADO_COLETA,
                                       _COR_PRIORIDADE, _esc, _pids_do_achado,
                                       _pilula)

# Vulnerabilidades mostradas por camada; o resto fica na aba do relatorio.
MAX_VULNERABILIDADES = 40
PRIORIDADES_DE_ACAO = ("imediata", "alta", "planejar")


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
    if achado is not None:
        k.append("a:%d" % achado)
    return " ".join(k)


def _item(chaves, corpo):
    """Um item clicavel da pagina; sem chave, so texto (nao liga a nada)."""
    if not chaves:
        return "<div class='tc-item tc-solto'>%s</div>" % corpo
    return ("<div class='tc-item' tabindex='0' data-k='%s'>%s</div>"
            % (_esc(chaves), corpo))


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
                                  % (vulns.get("situacao") or "")))
        for l in linhas:
            cwes = (l.get("kev") or {}).get("cwes") or []
            pids = _pids_vuln(l)
            pacotes = ", ".join(p.get("nome", "") for p in (l.get("pacotes") or []))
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
                              "SUSE nao traz CWE. SSVC nao e calculado nesta versao."))
    partes.append("<h3>Conformidade SCAP</h3>")
    partes.append(_estado("Nao medida: a avaliacao XCCDF/OVAL de conformidade (oscap) "
                          "ainda nao existe nesta versao."))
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
    for i, f in enumerate(findings):
        ref = f.get("referral") or {}
        rec = f.get("recommendation") or ""
        if not (rec or ref):
            continue
        com_acao += 1
        enc = ("<div class='tc-sub'>Encaminhar: %s (%s), objeto %s</div>"
               % (_esc(ref.get("analysis")), _esc(ref.get("reason")), _esc(ref.get("object")))
               if ref.get("analysis") else "")
        partes.append(_item(_chaves(f.get("technique"), _pids_do_achado(f), achado=i),
                            "%s%s%s" % (_esc(f.get("title") or ""),
                                        ("<div class='tc-sub'>%s</div>" % _esc(rec)) if rec else "",
                                        enc)))
    if not com_acao:
        partes.append(_estado("Nenhum achado traz recomendacao ou encaminhamento."))
    partes.append("<h3>Correcao das vulnerabilidades</h3>")
    if isinstance(vulns, dict):
        linhas, _resto = _vulns_de_acao(vulns)
        for l in linhas:
            corr = "; ".join("%s: de %s para %s"
                             % (p.get("nome"), p.get("instalado") or "?",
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
    partes = ["<h3>Coleta e custodia desta captura</h3>",
              _estado("Os requisitos valem para a captura inteira, nao para um achado.")]
    for l in standards.avaliar_coleta(inventory):
        normas = ", ".join(sorted(set(r["nome"] for r in l["refs"])))
        partes.append(_item("", "%s %s<div class='tc-sub'>%s</div>"
                            % (_pilula(l["estado"], _COR_ESTADO_COLETA.get(l["estado"], "#a0a0a0")),
                               _esc(l["fato"]), _esc(normas))))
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
    lgpd = controls.referencia_lgpd()
    partes.append("<h3>LGPD</h3>")
    partes.append(_item("", "<span class='tc-selo'>referencia da ferramenta</span> %s"
                        "<div class='tc-sub'>%s</div>"
                        % (_esc(lgpd["aplica_se"]),
                           _esc("; ".join(i["local"] for i in lgpd["itens"])))))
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
    ".tc-item{border-left:3px solid #3a3a3a;padding:4px 8px;margin:4px 0;font-size:12px;"
    "cursor:pointer}.tc-item.tc-solto{cursor:default}"
    ".tc-item:focus{outline:1px dotted #4ec9b0}"
    ".tc-sub{color:#a0a0a0;font-size:11px;margin-top:2px}"
    ".tc-estado{color:#9a9a9a;font-style:italic;font-size:11px;margin:4px 0}"
    ".tc-selo{border:1px solid #888;border-radius:3px;padding:0 4px;font-size:10px;color:#bbb}"
    ".pilula{color:#1e1e1e;border-radius:9px;padding:0 7px;font-size:10px;font-weight:bold;"
    "white-space:nowrap}"
    "body.tc-foco .tc-item:not(.tc-on){opacity:.3}"
    ".tc-item.tc-on{border-left-color:#4ec9b0;background:rgba(78,201,176,.10)}"
    ".tc-aviso{color:#a0a0a0;font-size:12px;margin:6px 0 12px}"
    "@media print{body{background:#fff;color:#000}.tc-col{background:#fff}.tc-btn{display:none}"
    "body.tc-foco .tc-item{opacity:1}}"
)

# Clicar num item destaca os que dividem alguma chave com ele (tecnica, PID,
# CVE ou o proprio achado); clicar de novo, ou Esc, limpa.
_JS = (
    "(function(){var ativo=null;"
    "function limpa(){ativo=null;document.body.classList.remove('tc-foco');"
    "document.querySelectorAll('.tc-on').forEach(function(e){e.classList.remove('tc-on');});"
    "document.getElementById('tc-ligados').textContent='';}"
    "function marca(el){if(ativo===el){limpa();return;}limpa();ativo=el;"
    "var ks=(el.getAttribute('data-k')||'').split(' ').filter(Boolean);var n=0;"
    "document.querySelectorAll('.tc-item[data-k]').forEach(function(o){"
    "var ok=(o.getAttribute('data-k')||'').split(' ').some(function(k){"
    "return ks.indexOf(k)>=0;});if(ok){o.classList.add('tc-on');n++;}});"
    "document.body.classList.add('tc-foco');"
    "document.getElementById('tc-ligados').textContent=(n-1)+' item(ns) ligado(s) a este, "
    "nas tres camadas.';}"
    "document.addEventListener('click',function(e){var el=e.target.closest('.tc-item[data-k]');"
    "if(el){marca(el);}});"
    "document.addEventListener('keydown',function(e){if(e.key==='Escape'){limpa();}"
    "var el=document.activeElement;if(e.key==='Enter'&&el&&el.matches&&"
    "el.matches('.tc-item[data-k]')){marca(el);}});})();"
)


def gerar_visao_tres_camadas(inventory, version, link_tecnico=""):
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
        "<!DOCTYPE html><html lang='pt-BR'><head><meta charset='UTF-8'>"
        "<title>Sys-Inspector | Visao em 3 camadas | %s</title><style>%s</style></head><body>"
        "<div>%s<button class='tc-btn' onclick='window.print()'>Imprimir / PDF</button></div>"
        "<h1>Visao em 3 camadas</h1>"
        "<div class='tc-meta'>Host: <b>%s</b> | Captura: %s | Gerado por Sys-Inspector v%s</div>"
        "<div class='tc-aviso'>Clique num item para destacar o que se liga a ele nas outras "
        "camadas, pela tecnica ATT&amp;CK, pelo processo ou pela CVE; clique de novo, ou Esc, "
        "para limpar. A ligacao vem de mapeamentos publicados (CTID, MITRE D3FEND, NIST OLIR), "
        "salvo onde diz \"referencia da ferramenta\"; controle ligado nao quer dizer controle "
        "atendido. <span id='tc-ligados' role='status'></span></div>"
        "<div class='tc-grade'>"
        "<div class='tc-col'><h2>1. Fato tecnico</h2>%s</div>"
        "<div class='tc-col'><h2>2. Resposta</h2>%s</div>"
        "<div class='tc-col'><h2>3. Custodia e governanca</h2>%s</div>"
        "</div><script>%s</script></body></html>"
        % (_esc(host), _CSS, link, _esc(host), _esc(inventory.get("generated") or "?"),
           _esc(version), _camada_fato(findings, vulns),
           _camada_resposta(findings, vulns, controles),
           _camada_governanca(inventory, controles), _JS))
