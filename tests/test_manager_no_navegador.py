# -*- coding: us-ascii -*-
"""
Behavior of the Hosts (Manager) screen script measured in a windowless browser, and the per-request strips at the top.

On 2026-12-09 restoring the scroll after a command passed the tests (which only checked the script text) and, on
screen,
took the top rows out of view. Here the actual script (js_acoes_post) runs in headless Chrome on a page with the same
structure (menu, #faixas-topo, table with a fixed header); the test itself runs the actions and writes what it
measured
into the page, read through --dump-dom. Without Chrome on the host, the browser tests are skipped.
"""

import html
import json
import os
import re
import shutil
import subprocess
import time

import pytest

from src.controllers import server_controller as sc

_CANDIDATOS = ("google-chrome", "chromium", "chromium-browser",
               r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def _chrome():
    """Path of Chrome or Chromium, or None."""
    for c in _CANDIDATOS:
        achado = shutil.which(c) or (c if os.path.isfile(c) else None)
        if achado:
            return achado
    return None


def _pedido(status, comando="scap", fim=None, agora=1000.0):
    """agent_commands row in the format the server reads."""
    return {"id": 1, "command": comando, "status": status, "created_at": agora - 30,
            "delivered_at": agora - 20 if status != "PENDING" else None,
            "finished_at": fim, "result": "avaliacao concluida: pass 3" if status == "DONE" else ""}


# ------------------------------------------------------------------------------
# Per-request strip at the top of Hosts
# ------------------------------------------------------------------------------
def test_faixa_do_pedido_na_fila_e_no_agente():
    for status, cor in (("PENDING", "#7fb3d5"), ("SENT", "#ffd166")):
        faixa = sc.faixa_do_pedido(_pedido(status), "alma103.lab", agora=1000.0)
        assert "class='faixa-pedido'" in faixa and "alma103.lab" in faixa
        assert "data-status='%s'" % status in html.unescape(faixa) and cor in faixa
        assert "scap" in faixa and "cmd-step" in faixa


def test_faixa_do_pedido_fica_um_tempo_depois_do_desfecho():
    agora = 1000.0
    dentro = _pedido("DONE", fim=agora - sc.JANELA_FAIXA_PEDIDO + 5)
    fora = _pedido("DONE", fim=agora - sc.JANELA_FAIXA_PEDIDO - 5)
    assert "#6bcB77" in sc.faixa_do_pedido(dentro, "h", agora=agora)
    assert "#ff4d4d" in sc.faixa_do_pedido(_pedido("FAILED", fim=agora - 10), "h", agora=agora)
    assert sc.faixa_do_pedido(fora, "h", agora=agora) == ""
    assert sc.faixa_do_pedido(_pedido("DONE", fim=None), "h", agora=agora) == ""


def test_faixa_do_pedido_nao_duplica_a_do_cenario():
    assert sc.faixa_do_pedido(_pedido("SENT", comando="chaos"), "h", agora=1000.0) == ""
    assert sc.faixa_do_pedido(None, "h") == ""


def test_manager_poe_as_faixas_de_pedido_no_topo():
    fonte = open(sc.__file__, encoding="utf-8").read()
    assert "{faixas_agrupadas(faixas_topo)}{faixas_pedidos_html}</div>" in fonte
    assert "faixas_pedidos.append(faixa_pedido)" in fonte


# ------------------------------------------------------------------------------
# Screen script in the browser
# ------------------------------------------------------------------------------
_TESTE_JS = """
<script>
(function(){
  var r={};
  function caixa(){return document.getElementById('si-topo-fixo');}
  // No Chrome headless com tempo virtual o evento scroll nao dispara
  // (medido em 2026-12-09: 0 eventos depois de scrollTo); o teste o dispara.
  function rola(y){window.scrollTo(0,y);window.dispatchEvent(new Event('scroll'));}
  function seta(){var b=document.getElementById('si-topo-botao');
    return [b.textContent,b.title,b.getAttribute('aria-expanded')];}
  function vis(){var c=caixa();return !!c&&c.style.display!=='none';}
  function passo(fs,i){if(i>=fs.length){document.getElementById('resultado').textContent=
    JSON.stringify(r);return;}
    try{fs[i]();}catch(e){r['erro_passo_'+i]=String(e);}setTimeout(function(){passo(fs,i+1);},150);}
  // Navegacao nova, como a volta do comando (redirecionamento depois do POST);
  // location.reload() repoe a rolagem anterior e invalidaria a medicao.
  // Navegacao nova, como a volta do comando (redirecionamento depois do
  // POST): location.reload() repoe a rolagem anterior depois do load.
  if(!sessionStorage.getItem('fase')){
    sessionStorage.setItem('fase','2');
    sessionStorage.setItem('si-rolagem',JSON.stringify({p:location.pathname,y:1200}));
    location.replace(location.pathname+'?volta=1');return;}
  window.addEventListener('load',function(){setTimeout(function(){passo([
    function(){r.y_restaurado=window.scrollY;r.caixa_apos_voltar=vis();
      r.linhas=caixa()?caixa().querySelectorAll('.faixa-pedido').length:0;
      r.thead=document.querySelector('table.tab-manager thead').style.top;},
    function(){rola(0);},
    function(){r.caixa_no_topo=vis();r.thead_no_topo=document.querySelector(
      'table.tab-manager thead').style.top;},
    function(){rola(1500);},
    function(){r.caixa_rolado=vis();document.getElementById('si-topo-botao').click();},
    function(){r.conteudo_recolhido=document.getElementById('si-topo-conteudo').style.display;
      r.botao_recolhido=seta();
      r.guardado=sessionStorage.getItem('si-topo-recolhido');
      document.getElementById('si-topo-botao').click();},
    function(){r.conteudo_reaberto=document.getElementById('si-topo-conteudo').style.display;
      r.botao_reaberto=seta();
      document.getElementById('faixas-topo').innerHTML=
        "<div class='faixa-pedido'>a</div><div class='faixa-pedido'>b</div>";
      window.siTopo();},
    function(){r.linhas_apos_atualizar=caixa().querySelectorAll('.faixa-pedido').length;
      r.caixa_apos_atualizar=vis();
      document.getElementById('faixas-topo').innerHTML='';window.siTopo();},
    function(){r.caixa_sem_pedidos=vis();
      document.getElementById('faixas-topo').innerHTML="<details class='faixas-pedidos' open>"+
        "<summary>2</summary><div class='faixa-pedido'>a</div></details>";window.siTopo();
      document.querySelector('#faixas-topo details').open=false;},
    function(){r.grupo_guardado=sessionStorage.getItem('si-pedidos-recolhidos');
      document.getElementById('faixas-topo').innerHTML="<details class='faixas-pedidos' open>"+
        "<summary>2</summary><div class='faixa-pedido'>a</div></details>";window.siTopo();
      r.grupo_apos_atualizar=document.querySelector('#faixas-topo details').open;}
  ],0);},200);});
})();
</script>
"""


def _pagina(faixas):
    """Page with the Hosts screen structure and the actual actions script."""
    linhas = "".join("<tr><td style='height:60px'>host %d</td></tr>" % i for i in range(80))
    return ("<!DOCTYPE html><html><head><meta charset='UTF-8'><style>"
            "body{margin:0;background:#000;color:#ddd}"
            ".menu{position:sticky;top:0;height:34px;z-index:40;background:#222}"
            "table.tab-manager thead{position:sticky;top:var(--si-menu-altura, 34px);z-index:5}"
            "</style></head><body><div class='menu'>menu</div>"
            "<div id='faixas-topo' style='margin:6px 0'>%s</div>"
            "<table class='tab-manager'><thead><tr><th>Hostname</th></tr></thead>"
            "<tbody>%s</tbody></table>%s<pre id='resultado'></pre>%s</body></html>"
            % (faixas, linhas, sc.js_acoes_post(), _TESTE_JS))


@pytest.fixture(scope="module")
def medido(tmp_path_factory):
    """Runs the page in headless Chrome once and returns what the script measured."""
    chrome = _chrome()
    if not chrome:
        pytest.skip("sem Chrome ou Chromium no host")
    pasta = tmp_path_factory.mktemp("navegador")
    agora = time.time()
    faixas = "".join(sc.faixa_do_pedido(_pedido(s, agora=agora), "host%d" % i, agora=agora)
                     for i, s in enumerate(("PENDING", "SENT", "SENT")))
    arquivo = pasta / "manager.html"
    arquivo.write_text(_pagina(faixas), encoding="utf-8")
    cmd = [chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--window-size=1400,800",
           "--user-data-dir=%s" % (pasta / "perfil"), "--virtual-time-budget=15000",
           "--dump-dom", arquivo.as_uri()]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        cmd.insert(1, "--no-sandbox")
    saida = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=120).stdout.decode("utf-8", "replace")
    m = re.search(r"<pre id=\"resultado\">(.*?)</pre>", saida, re.S)
    assert m and m.group(1).strip(), "a pagina nao gravou o resultado: %s" % saida[-500:]
    return json.loads(html.unescape(m.group(1)))


def test_volta_a_rolagem_e_mostra_as_linhas_do_topo(medido):
    """The screen goes back to where it was and the box shows the request rows."""
    assert medido["y_restaurado"] >= 1000
    assert medido["caixa_apos_voltar"] is True and medido["linhas"] == 3
    assert medido["thead"].startswith("calc(")


def test_caixa_some_com_o_topo_a_vista(medido):
    assert medido["caixa_no_topo"] is False and medido["thead_no_topo"] == ""


def test_botao_recolhe_e_reabre(medido):
    assert medido["caixa_rolado"] is True
    assert medido["conteudo_recolhido"] == "none" and medido["guardado"] == "1"
    # Arrow in the pattern of the hosts table (requested on 2026-12-09), not a button.
    assert medido["botao_recolhido"] == [chr(0x25B8), "Mostrar avisos", "false"]
    assert medido["conteudo_reaberto"] == ""
    assert medido["botao_reaberto"] == [chr(0x25BE), "Recolher avisos", "true"]


def test_caixa_acompanha_a_atualizacao_e_some_sem_pedidos(medido):
    assert medido["linhas_apos_atualizar"] == 2 and medido["caixa_apos_atualizar"] is True
    assert medido["caixa_sem_pedidos"] is False


def test_faixa_do_pedido_e_uma_linha_so():
    """On 2026-12-09 the strip came out as a three-line box; it is one, like the scenario one."""
    faixa = sc.faixa_do_pedido(_pedido("SENT"), "debian138", agora=1000.0)
    assert "<div class='cmd-step'" not in faixa and "<span class='cmd-step'" in faixa
    assert "font-size:11px" in faixa and faixa.count("<div") == 1


def test_bloco_de_pedidos_recolhivel():
    assert sc.bloco_de_pedidos([]) == ""
    bloco = sc.bloco_de_pedidos(["<div class='faixa-pedido'>a</div>"] * 3)
    assert "<details class='faixas-pedidos' open>" in bloco and "3 " in bloco
    assert "&#9662;" in bloco and "&#9656;" in bloco and "list-style:none" in bloco


def test_resultado_do_scap_no_idioma_da_tela():
    """With the screen in English, the scap result came out in Portuguese on the host row."""
    from src.core import i18n
    pedido = dict(_pedido("FAILED", fim=990.0), result=(
        "avaliacao nao executada: conteudo SCAP ausente: nenhum de ssg-debian13-ds.xml"))
    i18n.definir("en")
    try:
        selo = sc._selo_comando(pedido)
    finally:
        i18n.definir("pt")
    assert "avaliacao nao executada" not in selo


def test_grupo_de_pedidos_recolhido_fica_recolhido_na_atualizacao(medido):
    """The 30 s refresh redoes the open HTML; the script reapplies the choice."""
    assert medido["grupo_guardado"] == "1" and medido["grupo_apos_atualizar"] is False


# ------------------------------------------------------------------------------
# Result of the last request on the host row
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("texto,visivel", [
    ("a" * 70, "a" * 70),
    ("a" * 71, "a" * 70 + "..."),
    ("a" * 69 + " " + "b" * 9, "a" * 69 + "..."),
    ("<" * 71, "&lt;" * 70 + "...")])
def test_resultado_do_ultimo_pedido_diz_que_foi_cortado(texto, visivel):
    pedido = dict(_pedido("DONE", comando="chaos", fim=995.0), result=texto)
    bloco = sc._selo_comando(pedido)
    assert "font-size:10px'>%s</div>" % visivel in bloco
    assert "title='%s'" % html.escape(texto) in bloco          # the whole text stays in the tooltip


def test_caminho_do_log_do_cenario_nao_parece_inteiro_na_lista():
    """On 2026-12-30 the row showed '(log /tmp/si_chaos_1798677833' as if the path ended there."""
    log = "/tmp/si_chaos_1798677833-124744-1yyewegs.log"
    pedido = dict(_pedido("DONE", comando="chaos", fim=995.0),
                  result="chaos rodando por 60s; pronto para captura (log %s); captura de 20s entregue" % log)
    bloco = sc._selo_comando(pedido)
    linha = re.search(r"font-size:10px'>([^<]*)</div>", bloco).group(1)
    assert log not in linha and linha.endswith("...")
    assert log in re.search(r"title='([^']*)'", bloco).group(1)
