# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/pagina_pacotes.py
# DESCRIPTION: Pagina "Pacotes" de uma captura (UX-023, C-067): o inventario
#              completo que o agente mandou, com o que o servidor sabe de cada
#              pacote (processos que o usam, enderecos em escuta, CVEs cruzadas,
#              chave de assinatura, fornecedor, licenca), filtro, ordenacao e
#              os dois downloads do SBOM. Fica fora do relatorio para nao
#              aumentar o arquivo com ~2.000 linhas por host (F-426).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.i18n import t, traduzir_frase
from src.exporters.html_report import _COR_PRIORIDADE, _esc, _pilula

ORDEM_PRIORIDADE = ("imediata", "alta", "planejar", "conferir")
# [UX-024] CVEs mostradas por pacote antes de recolher o resto: o kernel da
# captura 937 tinha 175, numa linha de 5.611 px.
MAX_CVES_ABERTAS = 5


def _lang():
    """Atributo lang da pagina no idioma do pedido."""
    from src.core.i18n import lang_html
    return lang_html()


def _valor(item, campos, nome):
    try:
        v = item[campos.index(nome)]
    except (ValueError, IndexError, TypeError):
        return ""
    return "" if v in (None, "(none)") else str(v)


def _cvss(linha):
    """Maior nota CVSS da linha (v4 ou v3), ou None quando o OVAL nao traz."""
    notas = [n for n in (linha.get("cvss4"), linha.get("cvss3")) if n is not None]
    return max(notas) if notas else None


def _cves_por_pacote(vulns):
    """{nome do pacote: [(cve, prioridade, cvss)]}, da avaliacao do servidor."""
    saida = {}
    for l in ((vulns or {}).get("linhas") or []) if isinstance(vulns, dict) else []:
        for p in l.get("pacotes") or []:
            nome = p.get("nome")
            if nome and l.get("cve"):
                lista = saida.setdefault(nome, [])
                item = (l["cve"], l.get("prioridade"), _cvss(l))
                if item not in lista:
                    lista.append(item)
    return saida


def linhas_do_inventario(bloco, vulns):
    """
    Uma linha por pacote (dicts), na ordem do inventario, sem repeticao de
    nome e arquitetura. Tambem usada pelos testes.
    """
    campos = list((bloco or {}).get("fields") or [])
    uso = (bloco or {}).get("in_use") or {}
    cves = _cves_por_pacote(vulns)
    linhas, vistos = [], set()
    for item in (bloco or {}).get("items") or []:
        nome = _valor(item, campos, "name")
        arch = _valor(item, campos, "arch")
        if not nome or (nome, arch) in vistos:
            continue
        vistos.add((nome, arch))
        versao = _valor(item, campos, "version")
        release = _valor(item, campos, "release")
        u = uso.get(nome) or {}
        linhas.append({
            "nome": nome, "versao": ("%s-%s" % (versao, release)) if release else versao,
            "arch": arch, "fornecedor": _valor(item, campos, "vendor"),
            "chave": _valor(item, campos, "sigkey"),
            "licenca": _valor(item, campos, "license"),
            "pids": list(u.get("pids") or []), "n_proc": int(u.get("n") or 0),
            "escuta": list(u.get("escuta") or []),
            # Prioridade primeiro, depois a maior nota (UX-024).
            "cves": sorted(cves.get(nome, []), key=lambda c: (
                ORDEM_PRIORIDADE.index(c[1]) if c[1] in ORDEM_PRIORIDADE else 9,
                -(c[2] if c[2] is not None else -1), c[0]))})
    return linhas


def _resumo(linhas, gerenciador):
    chaves = {}
    for l in linhas:
        if l["chave"]:
            chaves[l["chave"]] = chaves.get(l["chave"], 0) + 1
    sem = sum(1 for l in linhas if not l["chave"])
    por_chave = ", ".join("%s (%d)" % (_esc(k), n)
                          for k, n in sorted(chaves.items(), key=lambda kv: -kv[1]))
    # [AUD-215] A nota entra dentro de outra frase: vai traduzida aqui.
    nota_chave = (t("pacotes .deb nao trazem chave por pacote: a confianca vem da assinatura "
                    "do repositorio") if gerenciador == "dpkg" else
                  t("%d sem assinatura; por chave: %s") % (sem, por_chave or t("nenhuma")))
    return ("<div class='pk-resumo'><b>%d pacote(s)</b> (%s): %d em uso por algum processo, "
            "%d com CVE de acao ou a conferir, %d com endereco em escuta. Assinatura: %s.</div>"
            % (len(linhas), _esc(gerenciador or "gerenciador nao informado"),
               sum(1 for l in linhas if l["n_proc"]), sum(1 for l in linhas if l["cves"]),
               sum(1 for l in linhas if l["escuta"]), nota_chave))


def _linha_html(l, link_tecnico):
    pids = "".join("<a href='%s#pid=%s' target='_blank' rel='noopener'>%s</a> "
                   % (_esc(link_tecnico), _esc(p), _esc(p)) for p in l["pids"])
    if l["n_proc"] > len(l["pids"]):
        pids += "<span class='pk-sub'>(%d no total)</span>" % l["n_proc"]

    def _uma(c, p, n):
        return ("<a href='%s#cve=%s' target='_blank' rel='noopener'>%s</a> %s %s<br>"
                % (_esc(link_tecnico), _esc(c), _esc(c),
                   _pilula(p or "?", _COR_PRIORIDADE.get(p, "#a0a0a0")),
                   ("<span class='pk-sub'>CVSS %.1f</span>" % n) if n is not None
                   else "<span class='pk-sub'>sem CVSS</span>"))
    cves = "".join(_uma(*c) for c in l["cves"][:MAX_CVES_ABERTAS])
    resto = l["cves"][MAX_CVES_ABERTAS:]
    if resto:
        notas = [c[2] for c in l["cves"] if c[2] is not None]
        cves += ("<details><summary>Ver todas as %d CVEs (maior CVSS: %s)</summary>%s"
                 "</details>" % (len(l["cves"]), ("%.1f" % max(notas)) if notas else "sem CVSS",
                                 "".join(_uma(*c) for c in resto)))
    return ("<tr data-uso='%d' data-cve='%d' data-sem='%d' data-chave='%s' data-busca='%s'>"
            "<td><b>%s</b></td><td>%s</td><td class='pk-nq'>%s</td><td class='pk-forn'>%s</td>"
            "<td class='pk-nq'><code>%s</code></td>"
            "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (1 if l["n_proc"] else 0, 1 if l["cves"] else 0, 0 if l["chave"] else 1,
               _esc(l["chave"]),
               _esc(("%s %s %s %s" % (l["nome"], l["versao"], l["fornecedor"],
                                      " ".join(c[0] for c in l["cves"]))).lower()),
               _esc(l["nome"]), _esc(l["versao"]), _esc(l["arch"]),
               _esc(l["fornecedor"] or "nao informado"),
               _esc(l["chave"] or "sem assinatura"), pids or "<span class='pk-sub'>nao</span>",
               _esc(", ".join(l["escuta"])) or "<span class='pk-sub'>nao</span>",
               cves or "<span class='pk-sub'>nenhuma</span>",
               _esc(l["licenca"] or "nao informada")))


_CSS = (
    "body{background:#1e1e1e;color:#ddd;font-family:Segoe UI,Arial,sans-serif;margin:0;"
    "padding:20px}h1{font-weight:300;margin:0 0 4px}a{color:#6cb6ff}"
    ".pk-meta{color:#a0a0a0;font-size:12px;margin-bottom:10px}"
    ".pk-btn{color:#4ec9b0;border:1px solid #4ec9b0;border-radius:4px;padding:4px 12px;"
    "text-decoration:none;font-size:12px;margin-right:8px;cursor:pointer;background:transparent}"
    ".pk-resumo{border-left:4px solid #4ec9b0;background:#252526;padding:8px 12px;"
    "font-size:13px;margin:10px 0}"
    ".pk-filtros{position:sticky;top:0;background:#1e1e1e;padding:8px 0;display:flex;"
    "flex-wrap:wrap;gap:12px;align-items:center;font-size:12px;z-index:2}"
    ".pk-filtros input[type=search]{background:#252526;color:#ddd;border:1px solid #555;"
    "border-radius:3px;padding:4px 8px;min-width:260px}"
    ".pk-filtros select{background:#252526;color:#ddd;border:1px solid #555}"
    "table{width:100%;border-collapse:collapse;font-size:12px}"
    "th{text-align:left;color:#a0a0a0;border-bottom:1px solid #444;padding:6px;cursor:pointer;"
    "white-space:nowrap;position:sticky;top:44px;background:#1e1e1e}"
    # Quebra so entre palavras (e palavra longa demais quebra nela); arquitetura
    # e chave numa linha so: "x86_64" partido no meio nao se le.
    "td{padding:5px 6px;border-bottom:1px solid #333;vertical-align:top;"
    "overflow-wrap:break-word;word-break:normal}"
    "td.pk-nq{white-space:nowrap}td.pk-forn{font-size:11px;color:#bbb;max-width:220px}"
    "td code{color:#ce9178;font-size:11px}.pk-sub{color:#9a9a9a;font-size:11px}"
    ".pilula{color:#1e1e1e;border-radius:9px;padding:0 7px;font-size:10px;font-weight:bold;"
    "white-space:nowrap}"
    "@media print{body{background:#fff;color:#000}.pk-btn,.pk-filtros{display:none}"
    "th,.pk-sub,.pk-meta{color:#333}th{position:static}.pk-resumo{background:#fff}}"
)

# Busca com espera de 180 ms (UX-023) e filtros rapidos; clicar no titulo da
# coluna ordena (de novo, inverte).
_JS = (
    "(function(){var t=null;var corpo=document.getElementById('pk-corpo');"
    "function aplica(){var q=(document.getElementById('pk-busca').value||'').toLowerCase();"
    "var f={uso:document.getElementById('pk-uso').checked,"
    "cve:document.getElementById('pk-cve').checked,"
    "sem:document.getElementById('pk-sem').checked};"
    "var ch=document.getElementById('pk-chave').value;var n=0;"
    "Array.prototype.forEach.call(corpo.rows,function(r){var ok="
    "(!q||r.getAttribute('data-busca').indexOf(q)>=0)"
    "&&(!f.uso||r.getAttribute('data-uso')==='1')&&(!f.cve||r.getAttribute('data-cve')==='1')"
    "&&(!f.sem||r.getAttribute('data-sem')==='1')&&(!ch||r.getAttribute('data-chave')===ch);"
    "r.style.display=ok?'':'none';if(ok){n++;}});"
    "document.getElementById('pk-conta').textContent=n+' de '+corpo.rows.length+' pacote(s)';}"
    "document.getElementById('pk-busca').addEventListener('input',function(){"
    "clearTimeout(t);t=setTimeout(aplica,180);});"
    "['pk-uso','pk-cve','pk-sem','pk-chave'].forEach(function(i){"
    "document.getElementById(i).addEventListener('change',aplica);});"
    "document.querySelectorAll('th[data-col]').forEach(function(th){th.addEventListener('click',"
    "function(){var c=+th.getAttribute('data-col');var inv=th.getAttribute('data-inv')==='1';"
    "th.setAttribute('data-inv',inv?'0':'1');var rows=Array.prototype.slice.call(corpo.rows);"
    "rows.sort(function(a,b){var x=a.cells[c].textContent.trim().toLowerCase(),"
    "y=b.cells[c].textContent.trim().toLowerCase();return (x<y?-1:x>y?1:0)*(inv?-1:1);});"
    "rows.forEach(function(r){corpo.appendChild(r);});});});aplica();})();"
)


def gerar_pagina_pacotes(inventory, version, agent_uuid, capture_id, link_tecnico=""):
    """Pagina Pacotes, com os rotulos pelo catalogo de idioma (Rodada I); None sem inventario."""
    from src.core.i18n import traduzir_html
    pagina = _gerar_pagina_pacotes(inventory, version, agent_uuid, capture_id, link_tecnico)
    return None if pagina is None else traduzir_html(pagina)


def _gerar_pagina_pacotes(inventory, version, agent_uuid, capture_id, link_tecnico=""):
    """
    HTML completo da pagina de pacotes de uma captura.

    Args:
        inventory (dict): dados decifrados da captura, com "vulnerabilidades"
            ja cruzadas pelo servidor.
        version (str): versao do codigo que gera a pagina.
        agent_uuid (str): agente, para os links do SBOM.
        capture_id (int): captura, para os links do SBOM e do relatorio.
        link_tecnico (str): endereco do relatorio tecnico desta captura.

    Returns:
        str: pagina HTML, ou None quando a captura nao traz o inventario.
    """
    inventory = inventory or {}
    bloco = inventory.get("packages")
    if not isinstance(bloco, dict) or not bloco.get("items"):
        return None
    vulns = inventory.get("vulnerabilidades")
    linhas = linhas_do_inventario(bloco, vulns)
    os_data = inventory.get("os") or {}
    host = os_data.get("fqdn") or os_data.get("hostname") or "?"
    por_chave = {}
    for l in linhas:
        if l["chave"]:
            por_chave[l["chave"]] = por_chave.get(l["chave"], 0) + 1
    chaves = sorted(por_chave.items(), key=lambda kv: -kv[1])
    nota_vuln = ("" if isinstance(vulns, dict) and vulns.get("situacao") == "avaliado" else
                 "<div class='pk-sub'>Vulnerabilidades nao avaliadas nesta captura (%s): a "
                 "coluna CVE fica vazia por isso, nao por ausencia de CVE.</div>"
                 % _esc(traduzir_frase((vulns or {}).get("situacao") if isinstance(vulns, dict)
                                       else "o servidor nao guarda as fontes de vulnerabilidade")))
    sbom = "".join("<a class='pk-btn' href='/sbom/%s?capture=%d&amp;formato=%s'>SBOM %s</a>"
                   % (_esc(agent_uuid), int(capture_id), f, r)
                   for f, r in (("cyclonedx", "CycloneDX"), ("spdx", "SPDX")))
    cab = ("<tr><th data-col='0'>Pacote</th><th data-col='1'>Versao</th>"
           "<th data-col='2'>Arq.</th><th data-col='3'>Fornecedor</th>"
           "<th data-col='4'>Chave de assinatura</th><th data-col='5'>Processos (PID)</th>"
           "<th data-col='6'>Em escuta</th><th data-col='7'>CVEs</th>"
           "<th data-col='8'>Licenca</th></tr>")
    return (
        "<!DOCTYPE html><html lang='" + _lang() + "'><head><meta charset='UTF-8'>"
        "<title>Sys-Inspector | Pacotes | %s</title><style>%s</style></head><body>"
        "<div>%s%s<button class='pk-btn' onclick='window.print()'>Imprimir / PDF</button></div>"
        "<h1>Pacotes</h1>"
        "<div class='pk-meta'>Host: <b>%s</b> | Captura: %s | Gerado por Sys-Inspector v%s</div>"
        "%s%s"
        "<div class='pk-filtros'><input type='search' id='pk-busca' "
        "placeholder='Buscar por nome, versao, fornecedor ou CVE' aria-label='Buscar pacote'>"
        "<label><input type='checkbox' id='pk-uso'> Em uso</label>"
        "<label><input type='checkbox' id='pk-cve'> Com CVE</label>"
        "<label><input type='checkbox' id='pk-sem'> Sem assinatura</label>"
        "<label title='Chave GPG que assinou o pacote, lida da assinatura do cabecalho RPM "
        "(Key ID); o numero entre parenteses e de pacotes'>Chave GPG: <select id='pk-chave'>"
        "<option value=''>todas</option>%s</select></label>"
        "<span id='pk-conta' role='status' class='pk-sub'></span></div>"
        "<table><thead>%s</thead><tbody id='pk-corpo'>%s</tbody></table>"
        "<script>%s</script></body></html>"
        % (_esc(host), _CSS,
           ("<a class='pk-btn' href='%s'>Relatorio tecnico</a>" % _esc(link_tecnico))
           if link_tecnico else "", sbom,
           _esc(host), _esc(inventory.get("generated") or "?"), _esc(version),
           _resumo(linhas, bloco.get("manager")), nota_vuln,
           "".join("<option value='%s'>%s (%d)</option>" % (_esc(k), _esc(k), n)
                   for k, n in chaves),
           cab, "".join(_linha_html(l, link_tecnico) for l in linhas), _JS))
