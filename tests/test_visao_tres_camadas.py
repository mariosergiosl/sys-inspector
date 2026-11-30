# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_visao_tres_camadas.py
# DESCRIPTION: Pagina "Visao em 3 camadas" de uma captura (C-183, F-428,
#              2026-11-30): fato tecnico, resposta e custodia e governanca,
#              ligados pela tecnica ATT&CK, pelo PID e pela CVE; estados
#              escritos para o que nao foi avaliado ou nao existe (D-020);
#              rota /normas/<uuid> e botao na barra do relatorio.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

import pytest

from src.core import controls
from src.exporters.visao_tres_camadas import gerar_visao_tres_camadas
from tests.test_idioma_e_relatorio_executivo import (  # noqa: F401 (fixture)
    UUID, _DbExec, _achados, _get, _inventario, servidor)
from src.controllers import server_controller as srv


def _achado(**k):
    base = {"title": "x", "severity": "High", "category": "c", "target": "t",
            "description": "d", "source": "heuristic"}
    base.update(k)
    return base


def _vulns():
    return {"situacao": "avaliado", "linhas": [
        {"cve": "CVE-2026-0001", "prioridade": "imediata",
         "pacotes": [{"nome": "openssl", "instalado": "1.0", "corrigido_em": "1.1"}],
         "em_uso": [{"pacote": "openssl", "pids": [42], "n": 1}],
         "kev": {"cwes": ["CWE-787"]}},
        {"cve": "CVE-2026-0002", "prioridade": "conferir", "pacotes": [], "em_uso": []}]}


def _inv(controles=None, vulns=None, findings=None):
    return {"os": {"hostname": "h1"}, "generated": "2026-11-30 10:00:00",
            "findings": findings if findings is not None else [
                _achado(title="Modulo oculto", technique="T1014", related_pids=[42],
                        recommendation="Isolar o host",
                        referral={"analysis": "memoria", "reason": "modulo oculto",
                                  "object": "kernel"}),
                _achado(title="Sem tecnica", severity="Low")],
            "vulnerabilidades": vulns, "controles": controles}


def _chaves(html):
    return re.findall(r"data-k='([^']*)'", html)


def test_tres_camadas_e_as_ligacoes_pela_tecnica_pid_e_cve():
    html = gerar_visao_tres_camadas(_inv(controls.cruzar(["T1014"], None), _vulns()), "9.9")
    for titulo in ("1. Fato tecnico", "2. Resposta", "3. Custodia e governanca"):
        assert titulo in html
    ks = _chaves(html)
    # O achado liga a tecnica e ao PID; a vulnerabilidade, ao mesmo PID e a CVE.
    assert "t:T1014 p:42 a:0" in ks
    assert "p:42 c:CVE-2026-0001" in ks
    assert sum(1 for k in ks if "t:T1014" in k.split()) >= 4   # fato, D3FEND, acao, controles
    # Prioridade "conferir" nao entra como vulnerabilidade com acao.
    assert "CVE-2026-0002" not in html
    assert "CWE-787" in html and "de 1.0 para 1.1" in html
    assert "Encaminhar: memoria (modulo oculto), objeto kernel" in html


def test_subtecnica_liga_a_tecnica_mae():
    html = gerar_visao_tres_camadas(_inv(findings=[_achado(technique="T1053.003")]), "9.9")
    assert "t:T1053.003 t:T1053 a:0" in _chaves(html)


def test_o_que_nao_foi_avaliado_aparece_como_tal():
    html = gerar_visao_tres_camadas(_inv(), "9.9")
    assert "Nao avaliadas: o servidor nao guarda as fontes de vulnerabilidade" in html
    assert "Nao avaliada: o servidor nao cruzou esta captura" in html
    assert "Nao medida: a avaliacao XCCDF/OVAL de conformidade" in html
    assert "Sem ligacao: nao ha mapeamento publicado das tecnicas ATT&amp;CK" in html
    assert "SSVC nao e calculado nesta versao" not in html     # so com vulnerabilidades
    assert "referencia da ferramenta" in html                  # selo da LGPD


def test_valores_da_captura_saem_escapados():
    html = gerar_visao_tres_camadas(_inv(findings=[
        _achado(title="<script>x()</script>", technique="T1'><b>",
                related_pids=["1' onclick='y"])]), "9.9")
    assert "<script>x()" not in html and "&lt;script&gt;" in html
    assert "onclick='y" not in html


def test_rota_e_botao_na_barra(servidor, monkeypatch):  # noqa: F811
    servidor.controller.db = _DbExec()
    servidor.controller.decrypt = lambda b: _inventario(_achados()) if b else None
    monkeypatch.setattr(srv.ServerHTTPHandler, "_rehydrate_tree",
                        lambda self, d: __import__(
                            "src.collectors.process_tree", fromlist=["x"]).ProcessTree())
    r, corpo = _get(servidor, "/normas/%s?capture=5" % UUID)
    assert r.status == 200 and "Visao em 3 camadas" in corpo
    assert "href='/agent/%s?capture=5'" % UUID in corpo
    r, _c = _get(servidor, "/normas/11111111-2222-3333-4444-555555555555")
    assert r.status == 404
    r, _c = _get(servidor, "/normas/x%3Cy")
    assert r.status == 400
    r, _c = _get(servidor, "/normas/lixo/%s" % UUID)
    assert r.status == 400
    import inspect
    fonte = inspect.getsource(srv)
    assert 'href=\\"/normas/%s?capture=%d\\" target=\\"_blank\\"' in fonte


def test_no_navegador_clicar_destaca_o_ligado_e_esc_limpa():
    from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
    if caminho_do_chrome() is None:
        pytest.skip("sem Chrome")
    html = gerar_visao_tres_camadas(_inv(controls.cruzar(["T1014"], None), _vulns()), "9.9")
    cenario = """
        var achado = document.querySelector(".tc-item[data-k='t:T1014 p:42 a:0']");
        achado.click();
        var ligados = Array.prototype.map.call(document.querySelectorAll('.tc-on'),
            function (e) { return e.getAttribute('data-k'); });
        var foco = document.body.classList.contains('tc-foco');
        var vuln = document.querySelector(".tc-item[data-k='p:42 c:CVE-2026-0001']")
            .classList.contains('tc-on');
        var outro = document.querySelector(".tc-item[data-k='a:1']")
            .classList.contains('tc-on');
        document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
        siResultado({n: ligados.length, foco: foco, vuln: vuln, outro: outro,
                     depois: document.querySelectorAll('.tc-on').length,
                     focoDepois: document.body.classList.contains('tc-foco')});
    """
    r = rodar_no_navegador(html, cenario)
    assert r["foco"] and r["vuln"] and not r["outro"] and r["n"] >= 5
    assert r["depois"] == 0 and not r["focoDepois"]


def test_sem_controle_do_800_53_nao_e_nao_avaliado():
    linha = {"tecnica": "T1014", "d3fend": None, "d3fend_estado": "fora da base",
             "nist": None, "nist_estado": "fora da base", "cis": None,
             "cis_estado": "fora da base", "csf": None}
    html = gerar_visao_tres_camadas(_inv({"tecnicas": [linha], "situacao": "avaliado"}), "9.9")
    assert "CSF 2.0: sem controle do SP 800-53, logo sem caminho ao CSF 2.0" in html
    assert "CSF 2.0: nao avaliado" not in html


# ------------------------------------------------------------------------------
# AUD-105 e UX-022 (2026-11-30): acessibilidade, impressao, nome nulo, acao
# forense agrupada, coluna 3 reordenada, barra fixa, "So ligados", rolagem por
# coluna e item clicado distinto dos ligados.
# ------------------------------------------------------------------------------
def test_item_e_botao_alternavel_e_impressao_legivel():
    html = gerar_visao_tres_camadas(_inv(controls.cruzar(["T1014"], None), _vulns()), "9.9")
    assert "role='button' aria-pressed='false' data-k=" in html
    impressao = html.split("@media print{", 1)[1].split("</style>", 1)[0]
    assert ".tc-sub,.tc-estado" in impressao and "color:#333" in impressao
    assert ".tc-selo{color:#000" in impressao and "max-height:none" in impressao
    assert "@media (min-width:1001px){.tc-col{max-height:calc(100vh - 190px);" in html


def test_nome_de_pacote_nulo_nao_vira_none():
    v = _vulns()
    v["linhas"][0]["pacotes"][0]["nome"] = None
    html = gerar_visao_tres_camadas(_inv(vulns=v), "9.9")
    assert "None: de" not in html and "?: de 1.0 para 1.1" in html


def test_acao_forense_agrupada_com_os_pids():
    iguais = [_achado(title="Cron suspeito %d" % i, technique="T1053.003",
                      related_pids=[100 + i], recommendation="Remover a entrada")
              for i in range(3)]
    html = gerar_visao_tres_camadas(_inv(findings=iguais), "9.9")
    resposta = html.split("2. Resposta", 1)[1].split("3. Custodia", 1)[0]
    assert resposta.count("Remover a entrada") == 1
    assert "3 achado(s), PID 100, 101, 102" in resposta
    assert "a:0 a:1 a:2" in resposta


def test_coluna_3_lgpd_no_topo_controles_e_coleta_recolhida():
    html = gerar_visao_tres_camadas(_inv(controls.cruzar(["T1014"], None)), "9.9")
    col3 = html.split("3. Custodia e governanca", 1)[1]
    i_lgpd = col3.index("<summary>LGPD: referencia da ferramenta")
    i_ctl = col3.index("Controles tocados")
    i_col = col3.index("<summary>Coleta e custodia desta captura (")
    assert i_lgpd < i_ctl < i_col


def test_no_navegador_barra_so_ligados_espaco_e_item_ativo():
    from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
    if caminho_do_chrome() is None:
        pytest.skip("sem Chrome")
    html = gerar_visao_tres_camadas(_inv(controls.cruzar(["T1014"], None), _vulns()), "9.9")
    cenario = """
        var achado = document.querySelector(".tc-item[data-k='t:T1014 p:42 a:0']");
        achado.focus();
        achado.dispatchEvent(new KeyboardEvent('keydown', {key: ' ', bubbles: true}));
        var ativo = achado.classList.contains('tc-ativo');
        var pressionado = achado.getAttribute('aria-pressed');
        var outroAtivo = document.querySelectorAll('.tc-ativo').length;
        var sel = document.getElementById('tc-sel').textContent;
        var contas = document.getElementById('tc-contas').textContent;
        var so = document.getElementById('tc-so');
        so.checked = true; so.dispatchEvent(new Event('change'));
        var solto = document.querySelector(".tc-item[data-k='a:1']");
        var escondido = getComputedStyle(solto).display === 'none';
        document.getElementById('tc-limpa').click();
        siResultado({ativo: ativo, pressionado: pressionado, n: outroAtivo, sel: sel,
                     contas: contas, escondido: escondido,
                     depois: document.querySelectorAll('.tc-on,.tc-ativo').length,
                     pressDepois: achado.getAttribute('aria-pressed')});
    """
    r = rodar_no_navegador(html, cenario)
    assert r["ativo"] and r["pressionado"] == "true" and r["n"] == 1
    assert "ligado por ATT&CK, PID, achado" in r["sel"]
    assert r["contas"].startswith("Fato ") and "Governanca" in r["contas"]
    assert r["escondido"] and r["depois"] == 0 and r["pressDepois"] == "false"
