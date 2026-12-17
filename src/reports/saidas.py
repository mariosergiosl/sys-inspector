# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/saidas.py
# DESCRIPTION: Outputs of the reports module (F-464): HTML for printing,
#              CSV and JSON, all from the same model.
#
#              CSV: UTF-8 with BOM (Excel recognizes the encoding) and a cell
#              that starts with = + - @ tab or carriage return gets an apostrophe
#              in front, so the spreadsheet does not run the value as a formula
#              (CSV formula injection, OWASP).
#
#              HTML: standalone page, all text escaped, in the dark theme of the
#              panel (estilo_comum) on screen and on a white background when printed; the
#              PDF comes from the browser "Print" (D-053). Header with the
#              version, instant in UTC, filters, SHA-256 of the data (canonical
#              JSON), summary in cards, state pills and the transparency
#              block (D-020: what the report cannot measure).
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
# Row ceiling per table in the HTML page (AUD-182): the rest goes in the CSV and the
# JSON, which carry everything. The page says how many rows were left out.
TETO_LINHAS_HTML = 200
TIPO_DE_CONTEUDO = {"html": "text/html; charset=utf-8",
                    "csv": "text/csv; charset=utf-8",
                    "json": "application/json; charset=utf-8"}
_INICIO_DE_FORMULA = ("=", "+", "-", "@", "\t", "\r")
BOM = "\ufeff"


def texto_da_celula(valor):
    """Simple value as text: None becomes empty, float without useless decimals."""
    if valor is None:
        return ""
    if isinstance(valor, bool):
        return "sim" if valor else "nao"
    if isinstance(valor, float):
        return ("%.2f" % valor).rstrip("0").rstrip(".")
    return str(valor)


def celula_segura_csv(valor):
    """Cell text with the formula protection (also after spaces)."""
    texto = texto_da_celula(valor)
    # lstrip() without an argument: tab, line break and Unicode spaces
    # also hide the formula (AUD-192).
    if texto.lstrip().startswith(_INICIO_DE_FORMULA) or texto.startswith(_INICIO_DE_FORMULA):
        return "'" + texto
    return texto


def data_legivel(instante):
    """Epoch as date and time in UTC, with the suffix; empty only without a value."""
    if instante is None or instante == "":
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(instante)))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def para_csv(relatorio):
    """CSV bytes: each section preceded by the row with its title."""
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
    """Bytes of the report JSON."""
    return json.dumps(relatorio.para_dict(), ensure_ascii=False, indent=2,
                      default=str).encode("utf-8")


def resumo_criptografico(relatorio):
    """SHA-256 of the report data (canonical JSON, without the instant)."""
    dados = relatorio.para_dict()
    dados.pop("gerado_em", None)
    canon = json.dumps(dados, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), default=str)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


# State value -> pill class. Case-insensitive comparison; what is not
# here comes out as "info", never vanishes.
_CLASSE_DA_PILULA = {
    "ok": "ok", "done": "ok", "online": "ok", "pass": "ok", "ativo": "ok",
    "confere": "ok", "sim": "ok", "aprovado": "ok",
    "failed": "erro", "fail": "erro", "error": "erro", "erro": "erro",
    "offline": "erro", "sem contato": "erro", "critical": "erro", "critico": "erro",
    "rompida": "erro", "negado": "erro", "recusado": "erro",
    "pending": "alerta", "sent": "alerta", "cancelled": "alerta", "high": "alerta",
    "alto": "alerta", "medium": "alerta", "medio": "alerta", "alerta": "alerta",
    # Vulnerability priority and approximate SSVC decision (AUD-183).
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
    # [AUD-217] State and text written by the server in the request language; the
    # pill class comes from the stored value. Host data stays as it came.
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
    """Download buttons of the other formats (links: [(label, url)])."""
    esc = html.escape
    if not links:
        return ""
    return "<div class='si-baixar'>%s</div>" % "".join(
        "<a class='btn' href='%s'>%s %s</a>" % (esc(url, quote=True), esc(r["baixar"]), esc(rot))
        for rot, url in links)


def _aviso_no_idioma(relatorio, texto):
    """
    [AUD-217] Transparency row in the request language. A template and
    parts warning: the template through the catalogue and each text part through the sentence; the parts
    marked as data (host name) stay as they came.
    """
    from src.core.i18n import t, traduzir_frase, acentuar
    partes = getattr(relatorio, "partes_dos_avisos", {}).get(texto)
    if not partes:
        return acentuar(traduzir_frase(texto))
    molde, valores, dado = partes
    try:
        # [AUD-236] The template and the text parts get the accents too; host data does not.
        return acentuar(t(molde)) % tuple(
            v if i in dado or not isinstance(v, str) else acentuar(traduzir_frase(v))
            for i, v in enumerate(valores))
    except (TypeError, ValueError):
        return texto


def para_html(relatorio, rotulos=None, versao=None, links=None):
    """
    Bytes of the HTML page. rotulos: interface texts, so the page comes out in the
    user language; versao: that of the server that generated it; links: [(label, url)]
    of the same data in CSV, JSON and in the exchange format, when there is one.
    """
    from src.exporters.estilo_comum import CSS_COMUM
    # [AUD-217] traduzir_frase, and not t(): warnings and notes have variable
    # parts and only match the key through the template.
    from src.core.i18n import traduzir_frase, acentuar

    def t(texto):
        """[AUD-228] Server prose through the catalogue and with its accents."""
        return acentuar(traduzir_frase(texto))
    if versao is None:
        from src.version import __version__ as versao
    # Only the HTML page goes through the catalogue (language and accents); the
    # CSV and the JSON keep the base text, stable for whoever reads them by program.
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
              # Embedded symbol to the left of the title: the report opens without network.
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
    """Bytes of the report own format (STIX, OCSF in JSON Lines, CASE/UCO)."""
    linhas = getattr(relatorio, "anexo_linhas", None)
    if linhas is not None:
        return "".join(json.dumps(l, ensure_ascii=False, sort_keys=True, default=str) + "\n"
                       for l in linhas).encode("utf-8")
    return json.dumps(getattr(relatorio, "anexo", None) or {}, ensure_ascii=False, indent=2,
                      default=str).encode("utf-8")


def gerar(relatorio, formato, rotulos=None, versao=None, links=None):
    """(bytes, content type) in the requested format; ValueError if unknown."""
    if formato in ANEXOS:
        return para_anexo(relatorio), ANEXOS[formato][0]
    if formato == "csv":
        return para_csv(relatorio), TIPO_DE_CONTEUDO["csv"]
    if formato == "json":
        return para_json(relatorio), TIPO_DE_CONTEUDO["json"]
    if formato == "html":
        return para_html(relatorio, rotulos, versao, links), TIPO_DE_CONTEUDO["html"]
    raise ValueError("formato desconhecido: %r" % (formato,))
