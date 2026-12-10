# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/saidas.py
# DESCRIPTION: Saidas do modulo de relatorios (F-464): HTML para impressao,
#              CSV e JSON, todas a partir do mesmo modelo.
#
#              CSV: UTF-8 com BOM (o Excel reconhece a codificacao) e celula
#              que comeca por = + - @ tabulacao ou retorno ganha um apostrofo
#              na frente, para a planilha nao executar o valor como formula
#              (injecao de formula em CSV, OWASP).
#
#              HTML: pagina autonoma, todo texto escapado, no tema escuro do
#              painel (estilo_comum) na tela e em fundo branco na impressao; o
#              PDF sai do "Imprimir" do navegador (D-053). Cabecalho com a
#              versao, instante em UTC, filtros, SHA-256 dos dados (JSON
#              canonico), resumo em cartoes, pilulas de estado e o bloco de
#              transparencia (D-020: o que o relatorio nao pode medir).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import csv
import hashlib
import html
import io
import json
import time

from src.core import marca

FORMATOS = ("html", "csv", "json")
# Teto de linhas por tabela na pagina HTML (AUD-182): o resto sai no CSV e no
# JSON, que trazem tudo. A pagina diz quantas linhas ficaram de fora.
TETO_LINHAS_HTML = 200
TIPO_DE_CONTEUDO = {"html": "text/html; charset=utf-8",
                    "csv": "text/csv; charset=utf-8",
                    "json": "application/json; charset=utf-8"}
_INICIO_DE_FORMULA = ("=", "+", "-", "@", "\t", "\r")
BOM = "\ufeff"


def texto_da_celula(valor):
    """Valor simples como texto: None vira vazio, float sem casas inuteis."""
    if valor is None:
        return ""
    if isinstance(valor, bool):
        return "sim" if valor else "nao"
    if isinstance(valor, float):
        return ("%.2f" % valor).rstrip("0").rstrip(".")
    return str(valor)


def celula_segura_csv(valor):
    """Texto da celula com a protecao contra formula (tambem apos espacos)."""
    texto = texto_da_celula(valor)
    # lstrip() sem argumento: tabulacao, quebra de linha e espacos Unicode
    # tambem escondem a formula (AUD-192).
    if texto.lstrip().startswith(_INICIO_DE_FORMULA) or texto.startswith(_INICIO_DE_FORMULA):
        return "'" + texto
    return texto


def data_legivel(instante):
    """Epoch como data e hora em UTC, com o sufixo; vazio so sem valor."""
    if instante is None or instante == "":
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(instante)))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def para_csv(relatorio):
    """Bytes do CSV: cada secao precedida da linha com o titulo dela."""
    saida = io.StringIO()
    escritor = csv.writer(saida, lineterminator="\r\n")
    escritor.writerow([celula_segura_csv(relatorio.titulo)])
    for rotulo, valor in relatorio.resumo:
        escritor.writerow([celula_segura_csv(rotulo), celula_segura_csv(valor)])
    for aviso in relatorio.transparencia:
        escritor.writerow([celula_segura_csv("Nao medido"), celula_segura_csv(aviso)])
    for secao in relatorio.secoes:
        escritor.writerow([])
        escritor.writerow([celula_segura_csv(secao.titulo)])
        escritor.writerow([celula_segura_csv(c) for c in secao.colunas])
        for linha in secao.linhas:
            escritor.writerow([celula_segura_csv(c) for c in linha])
    return (BOM + saida.getvalue()).encode("utf-8")


def para_json(relatorio):
    """Bytes do JSON do relatorio."""
    return json.dumps(relatorio.para_dict(), ensure_ascii=False, indent=2,
                      default=str).encode("utf-8")


def resumo_criptografico(relatorio):
    """SHA-256 dos dados do relatorio (JSON canonico, sem o instante)."""
    dados = relatorio.para_dict()
    dados.pop("gerado_em", None)
    canon = json.dumps(dados, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), default=str)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


# Valor de estado -> classe da pilula. Comparacao sem caixa; o que nao esta
# aqui sai como "info", nunca some.
_CLASSE_DA_PILULA = {
    "ok": "ok", "done": "ok", "online": "ok", "pass": "ok", "ativo": "ok",
    "confere": "ok", "sim": "ok", "aprovado": "ok",
    "failed": "erro", "fail": "erro", "error": "erro", "erro": "erro",
    "offline": "erro", "sem contato": "erro", "critical": "erro", "critico": "erro",
    "rompida": "erro", "negado": "erro", "recusado": "erro",
    "pending": "alerta", "sent": "alerta", "cancelled": "alerta", "high": "alerta",
    "alto": "alerta", "medium": "alerta", "medio": "alerta", "alerta": "alerta",
    # Prioridade de vulnerabilidade e decisao SSVC aproximada (AUD-183).
    "imediata": "erro", "act": "erro", "alta": "alerta", "attend": "alerta",
    "planejar": "info", "conferir": "info", "track": "info", "track*": "info",
}

_ESTILO_RELATORIO = (
    "body{font-family:var(--si-fonte);background:var(--bg);color:var(--fg);"
    "font-size:13px;margin:0}"
    ".hdr{display:flex;justify-content:space-between;align-items:center;background:#1a1a1a;"
    "border-bottom:2px solid var(--acc);padding:14px 30px}"
    ".hdr h1{margin:0;font-weight:300;font-size:24px;color:var(--acc-txt)}"
    ".hdr h1 b{font-weight:600;color:#e0e0e0}.hdr h1 span{font-size:.6em;color:#949494;margin-left:10px}"
    ".hdr .sub{color:var(--gry);font-size:.8em;text-transform:uppercase;letter-spacing:2px;"
    "margin-top:4px;font-weight:bold}"
    ".conteudo{padding:18px 30px}"
    ".si-meta{display:grid;grid-template-columns:max-content 1fr;gap:3px 14px;font-size:12px;"
    "color:#a0a0a0;background:#1b1b1c;border:1px solid #333;border-radius:6px;padding:10px 14px}"
    ".si-meta b{color:#ccc;font-weight:400}"
    ".si-meta code{font-family:var(--si-fonte-mono);color:#ce9178;word-break:break-all}"
    ".si-transp{border-left:3px solid var(--yel);background:#1f1c12;padding:8px 14px;"
    "margin:14px 0;font-size:12px;color:#ddd}"
    ".si-transp ul{margin:4px 0 0 18px;padding:0}"
    ".si-para{margin:12px 0 4px;color:#ddd;font-size:13px}"
    ".si-normas{margin:4px 0 0}.si-normas .si-pill{margin:0 4px 4px 0}"
    ".si-pill.time{color:#c0a8ff;border-color:#4b3d7a}"
    ".si-corte{font-size:12px;color:var(--yel);margin:4px 0 0}"
    ".si-baixar{margin:6px 0 0}.si-baixar .btn{margin-right:6px}"
    "h2{font-size:14px;font-weight:400;color:#ccc;margin:20px 0 6px;"
    "border-bottom:1px solid #2a2a2a;padding-bottom:4px}"
    ".nota{font-size:12px;color:#949494;margin:4px 0 0}"
    ".vazio{font-style:italic;color:#949494}"
    ".acoes{margin:0 0 12px}"
    "@page{size:A4 landscape;margin:12mm}"
    "@media print{:root{--bg:#fff;--fg:#111;--gry:#595959;--acc-txt:#005a9e}body{background:#fff;color:#111}"
    ".acoes,.si-menu,.si-baixar{display:none}.hdr{background:#fff;border-bottom:2px solid #0078d4}"
    ".hdr h1 b{color:#111}.si-meta,.si-card,.si-tabela{background:#fff;color:#111;border-color:#bbb}"
    ".si-card .val,.si-card .rot,.si-meta b,.si-tabela td{color:#111}"
    ".si-tabela thead th{position:static;background:#eee;color:#333}"
    ".si-tabela tbody tr:nth-child(even){background:#f6f6f6}"
    ".si-transp{background:#fff8e1;color:#111}h2{color:#111;border-color:#999}"
    ".si-pill{color:#111!important}thead{display:table-header-group}"
    "tr{page-break-inside:avoid}}")


def _celula_html(secao, coluna, valor):
    from src.core.i18n import traduzir_frase
    from src.reports.modelo import TextoDoServidor
    esc = html.escape
    texto = texto_da_celula(valor)
    # [AUD-217] Estado e texto escritos pelo servidor no idioma do pedido; a
    # classe da pilula sai do valor gravado. Dado do host fica como veio.
    if isinstance(valor, TextoDoServidor) and valor.molde:
        from src.core.i18n import t
        texto = t(valor.molde) % valor.partes
    elif (coluna in secao.pilulas or coluna in secao.traduzidas or isinstance(valor, bool)
            or isinstance(valor, TextoDoServidor)):
        texto = traduzir_frase(texto)
    texto = esc(texto)
    if coluna in secao.pilulas and texto:
        classe = _CLASSE_DA_PILULA.get(texto_da_celula(valor).strip().lower(), "info")
        return "<td><span class='si-pill %s'>%s</span></td>" % (classe, texto)
    if coluna in secao.numericas:
        return "<td class='num'>%s</td>" % texto
    return "<td>%s</td>" % texto


def _ligacoes(links, r):
    """Botoes de download dos outros formatos (links: [(rotulo, url)])."""
    esc = html.escape
    if not links:
        return ""
    return "<div class='si-baixar'>%s</div>" % "".join(
        "<a class='btn' href='%s'>%s %s</a>" % (esc(url, quote=True), esc(r["baixar"]), esc(rot))
        for rot, url in links)


def _aviso_no_idioma(relatorio, texto):
    """
    [AUD-217] Linha de transparencia no idioma do pedido. Aviso de molde e
    partes: o molde pelo catalogo e cada parte de texto pela frase; as partes
    marcadas como dado (nome de host) ficam como vieram.
    """
    from src.core.i18n import t, traduzir_frase
    partes = getattr(relatorio, "partes_dos_avisos", {}).get(texto)
    if not partes:
        return traduzir_frase(texto)
    molde, valores, dado = partes
    try:
        return t(molde) % tuple(v if i in dado or not isinstance(v, str) else traduzir_frase(v)
                                for i, v in enumerate(valores))
    except (TypeError, ValueError):
        return texto


def para_html(relatorio, rotulos=None, versao=None, links=None):
    """
    Bytes da pagina HTML. rotulos: textos da interface, para a pagina sair no
    idioma do usuario; versao: a do servidor que gerou; links: [(rotulo, url)]
    dos mesmos dados em CSV, JSON e no formato de intercambio, quando houver.
    """
    from src.exporters.estilo_comum import CSS_COMUM
    # [AUD-217] traduzir_frase, e nao t(): os avisos e notas tem partes
    # variaveis e so casam com a chave pelo molde.
    from src.core.i18n import traduzir_frase as t
    if versao is None:
        from src.version import __version__ as versao
    # [Rodada I] So a pagina HTML passa pelo catalogo (idioma e acentos); o
    # CSV e o JSON mantem o texto base, estavel para quem le por programa.
    padrao = {"gerado": "Gerado em", "filtros": "Filtros", "nenhum": "nenhum",
              "imprimir": "Imprimir ou salvar em PDF", "sem_linhas": "Sem linhas.",
              "resumo": "Resumo", "sha": "SHA-256 dos dados",
              "transp": "O que este relatorio nao mede ou mediu em parte",
              "versao": "Versao do servidor", "relatorio": "Relatorio",
              "baixar": "Baixar", "para_que": "Para que serve",
              "normas": "Normas e referencias",
              "corte": "Mostrando %d de %d linhas. A tabela completa esta no CSV e no JSON."}
    r = dict((k, t(v)) for k, v in padrao.items())
    r.update(rotulos or {})
    titulo = t(relatorio.titulo)
    esc = html.escape
    filtros = ", ".join("%s = %s" % (esc(str(k)), esc(texto_da_celula(
        data_legivel(v) if k in ("desde", "ate") else v)))
        for k, v in sorted(relatorio.filtros.items())) or esc(r["nenhum"])
    from src.core.i18n import lang_html
    partes = ["<!DOCTYPE html><html lang=\"%s\"><head><meta charset=\"utf-8\">" % lang_html(),
              "%s<title>Sys-Inspector v%s | %s</title><style>%s%s</style></head><body>"
              % (marca.link_icone_embutido(), esc(versao), esc(titulo), CSS_COMUM, _ESTILO_RELATORIO),
              # Simbolo embutido a esquerda do titulo: o relatorio abre sem rede.
              "<div class='hdr'><div style='display:flex;align-items:center'>%s<div>"
              "<h1>Sys-Inspector <b>%s</b><span>v%s</span></h1>"
              "<div class='sub'>Observability Suite - Enterprise Forensic Report</div></div></div></div>"
              % (marca.simbolo(), esc(titulo), esc(versao)),
              "<div class='conteudo'><div class='acoes'>"
              "<button class='btn btn-primario' onclick='window.print()'>%s</button>%s</div>"
              % (esc(r["imprimir"]), _ligacoes(links, r)),
              "<div class='si-meta'><b>%s</b><code>%s</code><b>%s</b><span>%s</span>"
              "<b>%s</b><span>%s</span><b>%s</b><span>%s</span><b>%s</b><code>%s</code></div>"
              % (esc(r["relatorio"]), esc(relatorio.chave), esc(r["gerado"]),
                 esc(data_legivel(relatorio.gerado_em)), esc(r["versao"]), esc(versao),
                 esc(r["filtros"]), filtros, esc(r["sha"]),
                 esc(resumo_criptografico(relatorio)))]
    para_que = getattr(relatorio, "para_que", None)
    if para_que:
        partes.append("<p class='si-para'><b>%s:</b> %s</p>" % (esc(r["para_que"]), esc(t(para_que))))
    normas = getattr(relatorio, "normas", None) or ()
    times = getattr(relatorio, "times", None) or ()
    if normas or times:
        partes.append("<div class='si-normas'>%s%s</div>" % (
            "".join("<span class='si-pill time'>%s</span>" % esc(t(x)) for x in times),
            "".join("<span class='si-pill info'>%s</span>" % esc(n) for n in normas)))
    if relatorio.transparencia:
        partes.append("<div class='si-transp'><b>%s</b><ul>%s</ul></div>" % (
            esc(r["transp"]), "".join("<li>%s</li>" % esc(_aviso_no_idioma(relatorio, x))
                                      for x in relatorio.transparencia)))
    if relatorio.resumo:
        partes.append("<h2>%s</h2><div class='si-cards'>" % esc(r["resumo"]))
        for rotulo, valor in relatorio.resumo:
            partes.append("<div class='si-card' style='flex:0 1 200px'><div class='rot'>%s</div>"
                          "<div class='val'>%s</div></div>"
                          % (esc(t(texto_da_celula(rotulo))), esc(texto_da_celula(valor))))
        partes.append("</div>")
    for secao in relatorio.secoes:
        partes.append("<h2>%s</h2>" % esc(t(secao.titulo)))
        if not secao.linhas:
            partes.append("<p class='vazio'>%s</p>" % esc(r["sem_linhas"]))
        else:
            partes.append("<table class='si-tabela'><thead><tr>%s</tr></thead><tbody>"
                          % "".join("<th%s>%s</th>" % (
                              " class='num'" if c in secao.numericas else "",
                              esc(t(texto_da_celula(c)))) for c in secao.colunas))
            for linha in secao.linhas[:TETO_LINHAS_HTML]:
                partes.append("<tr>%s</tr>" % "".join(
                    _celula_html(secao, c, v) for c, v in zip(secao.colunas, linha)))
            partes.append("</tbody></table>")
            if len(secao.linhas) > TETO_LINHAS_HTML:
                partes.append("<p class='si-corte'>%s</p>%s" % (
                    esc(r["corte"] % (TETO_LINHAS_HTML, len(secao.linhas))),
                    _ligacoes(links, r)))
        if secao.nota:
            partes.append("<p class='nota'>%s</p>" % esc(t(secao.nota)))
    partes.append("</div></body></html>")
    return "".join(partes).encode("utf-8")


ANEXOS = {"stix": ("application/stix+json; charset=utf-8", "json"),
          "ocsf": ("application/x-ndjson; charset=utf-8", "jsonl"),
          "case_uco": ("application/ld+json; charset=utf-8", "jsonld")}


def para_anexo(relatorio):
    """Bytes do formato proprio do relatorio (STIX, OCSF em JSON Lines, CASE/UCO)."""
    linhas = getattr(relatorio, "anexo_linhas", None)
    if linhas is not None:
        return "".join(json.dumps(l, ensure_ascii=False, sort_keys=True, default=str) + "\n"
                       for l in linhas).encode("utf-8")
    return json.dumps(getattr(relatorio, "anexo", None) or {}, ensure_ascii=False, indent=2,
                      default=str).encode("utf-8")


def gerar(relatorio, formato, rotulos=None, versao=None, links=None):
    """(bytes, tipo de conteudo) no formato pedido; ValueError se desconhecido."""
    if formato in ANEXOS:
        return para_anexo(relatorio), ANEXOS[formato][0]
    if formato == "csv":
        return para_csv(relatorio), TIPO_DE_CONTEUDO["csv"]
    if formato == "json":
        return para_json(relatorio), TIPO_DE_CONTEUDO["json"]
    if formato == "html":
        return para_html(relatorio, rotulos, versao, links), TIPO_DE_CONTEUDO["html"]
    raise ValueError("formato desconhecido: %r" % (formato,))
