# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/tela_comparacao.py
# DESCRIPTION: [F-505] Comparison between two captures of a host (/diff/<uuid>).
#
#              Everything on the screen leads to where there is more detail: each capture
#              to its report, each summary card to its section, each process to its row in
#              the tree of the capture where it exists, and each finding to its card. A
#              process that vanished opens in the older capture, because it is not in the
#              other one.
#
#              The signals of a process are written out, and not only an icon with a
#              tooltip. A thread of the kernel is said to be one: "runs as root" is true for
#              all of them and says nothing.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
import json
import urllib.parse as urlparse

from src.core import risk
from src.exporters.estilo_comum import texto_cortado
from src.core.i18n import t, traduzir_frase
from src.core.textos_do_agente import motivo_do_coletor, no_idioma
from src.core.snapshot_diff import (ROTULO_CAMINHO, ROTULO_CRITICO, ROTULO_ORFAO, ROTULO_REDE, ROTULO_ROOT, thread_do_kernel,
                                    classify, summarize_risk, texto_do_criterio)

MAX_LINHAS = 300
_CINZA = "#8a8a8a"

# Visible text and color of each label of classify().
_SINAL = {
    ROTULO_CRITICO[0]: ("risco alto: examinar primeiro", "#ff8c42"),
    ROTULO_REDE[0]: ("rede: conexao ativa", "#4ec9b0"),
    ROTULO_CAMINHO[0]: ("caminho gravavel por qualquer usuario", "#ff8c42"),
    ROTULO_ROOT[0]: ("root: alcance total", "#ffd166"),
    ROTULO_ORFAO[0]: ("pai e o init: servico, ou processo que perdeu quem o criou", "#c586c0"),
}
_CAMPO = {"exe_path": "executavel", "uid": "dono (UID)", "ppid": "processo pai", "cmd": "linha de comando"}
_COR_SEVERIDADE = {"Critical": "#ff4d4d", "High": "#ff8c42", "Medium": "#ffd166", "Low": "#6bcb77"}

CSS = """<style>
.cmp-par{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:4px 0 10px;font-size:13px;color:#ccc}
.cmp-par a.cmp-cap{border:1px solid #444;border-radius:4px;padding:5px 10px;color:#ddd;text-decoration:none}
.cmp-par a.cmp-cap b{color:#4ec9b0}.cmp-par small{color:#a0a0a0;margin-left:6px}
.cmp-par a.cmp-cap:hover,.cmp-cartao:hover{border-color:#4ec9b0;background:#2d2d30}
.cmp-aviso{border-left:3px solid #ffd166;background:#2b2816;color:#ffd166;padding:6px 12px;font-size:12px}
.cmp-cartoes{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}
.cmp-cartao{background:#252526;border:1px solid #333;border-left:3px solid;padding:10px 16px;min-width:120px;
text-decoration:none}.cmp-cartao b{display:block;font-size:22px;font-weight:400}
.cmp-cartao span{color:#a0a0a0;font-size:10px;text-transform:uppercase}
.cmp-filtros{display:flex;gap:18px;flex-wrap:wrap;font-size:12px;color:#ccc;margin:0 0 18px}
.cmp-sec{scroll-margin-top:70px;margin-bottom:26px}.cmp-sec h3{font-weight:300;margin:0 0 2px}
.cmp-sec h3 small{color:#a0a0a0;font-size:inherit}
.cmp-sec p{color:#a0a0a0;font-size:11px;margin:0 0 8px}
.cmp-sec p.cmp-alto{color:#ff8c42;font-size:12px}
.cmp-sec tr.item[data-href]{cursor:pointer}.cmp-sec tr.item[data-href]:hover{background:#2d2d30}
.cmp-sec td{vertical-align:top;font-size:12px;color:#a0a0a0}
.cmp-sec td.cmp-pid,.cmp-sec td.cmp-pid a{font-size:11px;color:#a0a0a0;text-decoration:none;width:60px}
.cmp-sec a.cmp-cmd{text-decoration:none}.cmp-sec a.cmp-cmd code{font-size:13px;color:#e8c9b5}
.cmp-sec tr.item:hover a.cmp-cmd code,.cmp-sec a:hover{text-decoration:underline}
.cmp-det{font-size:11px;margin-top:2px}.cmp-det a{color:#6a9955}
.cmp-sinal{display:inline-block;border:1px solid;border-radius:9px;padding:0 8px;font-size:11px;line-height:17px;
margin:0 4px 3px 0}
@media (max-width:700px){.cmp-sec table{display:block;overflow-x:auto}}
</style>"""

# The row opens what its link opens; a click on another link, or the selection of a
# text to copy, stays as it is. The filters are remembered in the browser.
JS = """<script>
(function(){
document.addEventListener('click',function(e){
if(e.target.closest('a,button,input,select')||String(window.getSelection())){return;}
var l=e.target.closest('tr[data-href]');if(l){location.href=l.getAttribute('data-href');}});
var K='si_cmp_filtros',caixas=document.querySelectorAll('[data-cmp-filtro]'),g={};
try{g=JSON.parse(localStorage.getItem(K)||'{}')||{};}catch(e){}
function aplica(){var f={};caixas.forEach(function(c){f[c.getAttribute('data-cmp-filtro')]=c.checked;});
try{localStorage.setItem(K,JSON.stringify(f));}catch(e){}
document.querySelectorAll('.cmp-sec').forEach(function(s){var fora=0;
s.querySelectorAll('tr.item').forEach(function(l){
var some=(f.kernel&&l.getAttribute('data-kernel')==='1')||(f.risco&&l.getAttribute('data-risco')==='0');
l.style.display=some?'none':'';if(some){fora++;}});
var a=s.querySelector('.cmp-ocultas');if(a){a.style.display=fora?'':'none';
a.textContent=%s.replace('%%d',fora);}});}
caixas.forEach(function(c){c.checked=!!g[c.getAttribute('data-cmp-filtro')];c.addEventListener('change',aplica);});
aplica();})();
</script>"""


def _ancora(pid):
    """[F-735] The PID in the fragment of the address: it comes from the agent and is quoted."""
    return "#pid=" + urlparse.quote(str(pid), safe="")


def _esc(valor):
    return html.escape("" if valor is None else str(valor), quote=True)


def link_da_captura(agent_uuid, captura, ancora=""):
    return "/agent/%s?capture=%s%s" % (urlparse.quote(str(agent_uuid), safe=""), captura, ancora)


def link_do_achado(agent_uuid, captura, achado):
    """The finding in its capture; without the fingerprint, the Findings tab of the capture."""
    marca = achado.get("fingerprint")
    return link_da_captura(agent_uuid, captura,
                           "#fnd=" + urlparse.quote(str(marca), safe="") if marca else "#aba=findings")


def _sinais(proc):
    if thread_do_kernel(proc):
        rotulos = [("thread do kernel", _CINZA, "Criada pelo proprio kernel: roda como root por natureza")]
        rotulos += [_SINAL[nome] + (dica,) for nome, _icone, dica in classify(proc)
                    if nome not in (ROTULO_ROOT[0], ROTULO_ORFAO[0])]
    else:
        rotulos = [_SINAL.get(nome, (nome, _CINZA)) + (dica,) for nome, _icone, dica in classify(proc)]
    return "".join("<span class='cmp-sinal' style='color:%s;border-color:%s' title='%s'>%s</span>"
                   % (cor, cor, _esc(t(dica)), _esc(t(texto))) for texto, cor, dica in rotulos)


def _valor(valor):
    return "<code>%s</code>" % _esc(valor) if valor not in (None, "") else "<i>%s</i>" % _esc(t("nao registrado"))


def _linha_de_processo(proc, agent_uuid, captura, pais, selo, outra=None):
    """
    One process: what it is, where it came from, whether it deserves attention.

    PARAMETER outra: the older capture, for a process that changed and exists in both.
    """
    destino = link_da_captura(agent_uuid, captura, _ancora(proc.get("pid")))
    detalhe = ""
    pai = pais.get(proc.get("ppid"))
    if pai:
        detalhe += ("<div class='cmp-det' style='color:#6a9955'>&#8627; <span>%s</span> <a href='%s'>[%s] "
                    "<code>%s</code></a></div>"
                    % (_esc(t("criado por")), _esc(link_da_captura(agent_uuid, captura, _ancora(proc.get("ppid")))),
                       _esc(proc.get("ppid")), texto_cortado(pai, 110)))
    elif proc.get("ppid"):
        detalhe += ("<div class='cmp-det' style='color:#e070b0'>&#8627; %s</div>"
                    % _esc(t("pai [%s] nao esta nesta captura: a origem se perdeu") % proc.get("ppid")))
    for conexao in proc.get("connections") or []:
        detalhe += "<div class='cmp-det' style='color:#4ec9b0'>&#127760; <code>%s</code></div>" % _esc(conexao)
    for motivo in proc.get("reasons") or []:
        detalhe += ("<div class='cmp-det' style='color:#e070b0'>&bull; <span>%s</span></div>"
                    % _esc(traduzir_frase(motivo)))
    for campo, valor in sorted((proc.get("changes") or {}).items()):
        detalhe += ("<div class='cmp-det' style='color:#7fb3d5'><span>%s</span>: %s &rarr; %s</div>"
                    % (_esc(t(_CAMPO.get(campo, campo))), _valor(valor.get("antes")), _valor(valor.get("depois"))))
    if outra is not None:
        detalhe += ("<div class='cmp-det'><a href='%s'>%s</a></div>"
                    % (_esc(link_da_captura(agent_uuid, outra, _ancora(proc.get("pid")))),
                       _esc(t("ver como era na captura #%s") % outra)))
    return ("<tr class='item' data-href='%s' data-kernel='%d' data-risco='%d'>"
            "<td class='cmp-pid'><a href='%s'>%s</a></td>"
            "<td><a class='cmp-cmd' href='%s' title='%s'><code>%s</code></a>%s</td>"
            "<td style='width:90px'>%s</td><td style='width:80px'>%s</td><td style='width:230px'>%s</td>"
            "<td style='width:140px;text-align:right'>%s</td></tr>"
            % (_esc(destino), thread_do_kernel(proc), bool(risk.level(proc.get("alert_score"))),
               _esc(destino), _esc(proc.get("pid")), _esc(destino),
               _esc(t("Abrir este processo na arvore da captura #%s") % captura),
               _esc(proc.get("cmd") or t("(sem linha de comando)")), detalhe,
               _esc(proc.get("user") or t("nao registrado")), _esc(proc.get("duration") or t("nao registrado")),
               _sinais(proc), selo(proc.get("alert_score"))))


def _linha_de_achado(achado, agent_uuid, captura, nao_lida=None):
    """PARAMETER nao_lida: capture in which the collector of the finding did not finish (F-569)."""
    destino = _esc(link_do_achado(agent_uuid, captura, achado))
    severidade = achado.get("severity") or ""
    detalhe = ""
    if nao_lida is not None:
        detalhe = "<div class='cmp-det'>%s</div>" % _esc(t("Nao conferido na captura #%s: %s") % (
            nao_lida, motivo_do_coletor(achado["nao_conferido"])))
    return ("<tr class='item' data-href='%s' data-kernel='0' data-risco='1'>"
            "<td style='width:90px'><span style='background:%s;color:#000;border-radius:3px;padding:1px 7px;"
            "font-size:10px;font-weight:bold'>%s</span></td>"
            "<td><a class='cmp-cmd' href='%s' title='%s'><code>%s</code></a>%s</td><td style='width:110px'>%s</td></tr>"
            % (destino, _COR_SEVERIDADE.get(severidade, "#a0a0a0"), _esc(severidade), destino,
               _esc(t("Abrir este achado na captura #%s") % captura),
               _esc(no_idioma(achado, "title") or no_idioma(achado, "description")), detalhe, _esc(achado.get("source"))))


def _secao(ancora, titulo, explicacao, itens, cor, linha, de_processo):
    """
    A section ALWAYS shows, even empty: "checked and there is none" is a different
    answer from silence.
    """
    corpo = "<p>%s</p>" % _esc(t("Nenhum."))
    if itens:
        colunas = (("PID", "Comando e origem", "Usuario", "Duracao", "Sinais", "Risco") if de_processo
                   else ("Severidade", "Achado", "Fonte"))
        cab = "".join("<th%s>%s</th>" % (" style='text-align:right'" if c == "Risco" else "", _esc(t(c)))
                      for c in colunas)
        criticos = summarize_risk(itens) if de_processo else 0
        corpo = ("<p class='cmp-alto'>%s</p>" % _esc(t("%d com risco alto.") % criticos)) if criticos else ""
        corpo += "<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" % (
            cab, "".join(linha(i) for i in itens[:MAX_LINHAS]))
        if len(itens) > MAX_LINHAS:
            corpo += "<p>%s</p>" % _esc(t("Exibindo %d de %d.") % (MAX_LINHAS, len(itens)))
        corpo += "<p class='cmp-ocultas' style='display:none'></p>"
    return ("<section class='cmp-sec' id='%s'><h3 style='color:%s'>%s <small>(%d)</small></h3><p>%s</p>%s</section>"
            % (ancora, cor if itens else _CINZA, _esc(t(titulo)), len(itens), _esc(t(explicacao)), corpo))


def _intervalo(segundos):
    """Time between the two captures, in the two largest units."""
    resto, partes = int(abs(segundos)), []
    for tamanho, sigla in ((86400, "d"), (3600, "h"), (60, "min"), (1, "s")):
        if resto >= tamanho:
            partes.append("%d %s" % (resto // tamanho, sigla))
            resto %= tamanho
    return " ".join(partes[:2]) or "0 s"


def renderizar(agent_uuid, antes, depois, resultado, seletor, fmt, selo):
    """
    Body of the screen.

    PARAMETER antes, depois: {"id", "ts", "pais"} of each capture; pais is {pid: command}.
    PARAMETER seletor: form that picks the two captures.
    PARAMETER fmt: formats an instant as HTML. PARAMETER selo: HTML of the risk of a score.
    """
    resumo, processos, achados = resultado["summary"], resultado["processes"], resultado["findings"]
    a, b = antes["id"], depois["id"]

    def _cap(rotulo, captura, total):
        return ("<a class='cmp-cap' href='%s' title='%s'><span>%s</span> <b>#%s</b> %s<small>%s</small></a>"
                % (_esc(link_da_captura(agent_uuid, captura["id"])), _esc(t("Abrir o relatorio desta captura")),
                   _esc(t(rotulo)), _esc(captura["id"]), fmt(captura["ts"]), _esc(t("%d processo(s)") % total)))
    inverter = ("<a class='btn cmp-inverter' style='margin:0' href='/diff/%s?a=%s&amp;b=%s'>&#8645; %s</a>"
                % (urlparse.quote(str(agent_uuid), safe=""), b, a, _esc(t("inverter"))))
    par = "<div class='cmp-par'>%s<span>&rarr;</span>%s%s</div>" % (
        _cap("antes:", antes, resumo["total_before"]), _cap("depois:", depois, resumo["total_after"]), inverter)
    if antes["ts"] is not None and depois["ts"] is not None:
        espaco = depois["ts"] - antes["ts"]
        if espaco < 0:
            par += ("<p class='cmp-aviso'>%s</p>" % _esc(t(
                "A captura escolhida como depois e mais antiga que a de antes: o que aparece aqui como novo, "
                "na verdade, deixou de existir. Use inverter para ler na ordem do tempo.")))
        par += ("<p style='color:#a0a0a0;font-size:12px'>%s</p>"
                % _esc(t("Intervalo entre as duas: %s.") % _intervalo(espaco)))

    if resultado.get("identity"):
        par += "<p style='color:#a0a0a0;font-size:12px'>%s</p>" % _esc(traduzir_frase(texto_do_criterio(resultado["identity"])))

    def _processo(captura, outra=None):
        return lambda p: _linha_de_processo(p, agent_uuid, captura["id"], captura["pais"], selo, outra)

    def _achado(captura):
        return lambda f: _linha_de_achado(f, agent_uuid, captura["id"])

    secoes = (
        ("achados-novos", "achados novos", "Achados novos",
         "Apareceram na captura mais recente e nao existiam antes.",
         achados["new"], "#ff4d4d", _achado(depois), False),
        ("apareceram", "apareceram", "Processos que apareceram",
         "Nao existiam na captura anterior. Um processo novo com risco alto e o ponto de partida usual da investigacao.",
         processos["appeared"], "#ffd166", _processo(depois), True),
        ("alterados", "alterados", "Processos alterados",
         "Continuaram vivos, mas algo mudou neles: executavel, dono, processo pai ou linha de comando. Uso de CPU e "
         "memoria sao ignorados de proposito, porque oscilam a cada ciclo e esconderiam o que importa.",
         processos["changed"], "#7fb3d5", _processo(depois, a), True),
        ("sumiram", "sumiram", "Processos que sumiram",
         "Existiam antes e nao existem mais. Importa tanto quanto o que surgiu: pode ser o artefato que se apagou "
         "depois de agir. Cada um abre na captura de antes, onde ainda existia.",
         processos["disappeared"], "#c0c0c0", _processo(antes), True),
        ("achados-que-sumiram", "achados que sumiram", "Achados que deixaram de aparecer",
         "Sumir nao significa resolvido: o artefato pode ter sido removido para encobrir rastro. O fato e relatado; a "
         "conclusao cabe ao analista.",
         achados["gone"], "#c0c0c0", _achado(antes), False))
    if achados["unchecked"]:
        # Shown only when there is one: with every collector complete there is nothing to say.
        def _nao_conferido(f):
            tem, falta = (a, b) if f["nao_conferido"]["em"] == "depois" else (b, a)
            return _linha_de_achado(f, agent_uuid, tem, falta)
        secoes += (("achados-nao-conferidos", "achados nao conferidos", "Achados que nao puderam ser conferidos",
                    "O coletor destes achados nao terminou a leitura em uma das duas capturas: nao da para dizer se "
                    "deixaram de aparecer nem se sao novos.", achados["unchecked"], "#ffd166", _nao_conferido, False),)
    cartoes = "".join(
        "<a class='cmp-cartao' href='#%s' style='border-left-color:%s'><b style='color:%s'>%d</b><span>%s</span></a>"
        % (ancora, cor if itens else "#555", cor if itens else _CINZA, len(itens), _esc(t(rotulo)))
        for ancora, rotulo, _titulo, _texto, itens, cor, _linha, _proc in secoes)
    todos = processos["appeared"] + processos["changed"] + processos["disappeared"]
    filtros = "".join(
        "<label><input type='checkbox' data-cmp-filtro='%s'> <span>%s</span></label>" % (chave, _esc(texto))
        for chave, texto in (
            ("kernel", t("ocultar threads do kernel (%d)") % sum(1 for p in todos if thread_do_kernel(p))),
            ("risco", t("mostrar so o que tem risco ou achado"))))
    return (CSS + seletor + par + "<div class='cmp-cartoes'>%s</div><div class='cmp-filtros'>%s</div>"
            % (cartoes, filtros)
            + "".join(_secao(ancora, titulo, texto, itens, cor, linha, de_processo)
                      for ancora, _rotulo, titulo, texto, itens, cor, linha, de_processo in secoes)
            + JS % json.dumps(t("%d linha(s) oculta(s) pelos filtros.")))
