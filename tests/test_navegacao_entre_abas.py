# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_navegacao_entre_abas.py
# DESCRIPTION: Ajustes visuais e navegacao entre as abas do relatorio, pedidos
#              em 2026-11-26 vendo os relatorios da .174 (F-427 a F-430, UX-019
#              da auditoria): um botao por aba de destino em cada achado, volta
#              de cada aba, faixa "Como ler" com as seis abas, tabelas na
#              largura toda, coluna de estado sem quebra, um item por linha na
#              aba de controles e "tainted" sem traducao.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.core import controls
from src.exporters import html_report as hr
from src.exporters.web_assets import CSS_BASE, HTML_TEMPLATE, JS_BLOCK


def _achado(**k):
    base = {"title": "x", "severity": "High", "category": "c", "target": "t",
            "description": "d", "source": "heuristic"}
    base.update(k)
    return base


def test_achado_com_processo_e_tecnica_tem_um_botao_por_aba():
    html = hr.render_findings_panel([_achado(technique="T1053.003",
                                             evidence={"pid": 42}, related_pids=[42])])
    nav = re.search(r"<div class='fnd-nav'>(.*?)</div>", html, re.S).group(1)
    for rotulo, funcao in (("Processes", "pivotToProcess"), ("Vulnerabilidades", "pivotToVulns"),
                           ("Coleta e Custodia", "showTab('coleta'"),
                           ("Controles e Resposta", "pivotToControls"), ("ATT&amp;CK", "pivotToAttack")):
        assert rotulo in nav and funcao in nav, rotulo
    assert "fnd-ir-off" not in nav
    assert 'data-pids="42"' in html            # a volta dos achados filtra por aqui


def test_destino_sem_ligacao_aparece_apagado_com_o_motivo():
    nav = re.search(r"<div class='fnd-nav'>(.*?)</div>",
                    hr.render_findings_panel([_achado()]), re.S).group(1)
    assert nav.count("fnd-ir-off") == 4
    assert "O achado nao aponta processo." in nav
    assert "O achado nao cita tecnica ATT&amp;CK." in nav


def test_valor_do_achado_nunca_entra_no_onclick():
    html = hr.render_findings_panel([_achado(technique="T1');x=1;//",
                                             related_pids=["1');y=1;//"])])
    for h in re.findall(r'onclick="([^"]*)"', html):
        assert "x=1" not in h and "y=1" not in h, h


def test_funcoes_de_navegacao_existem():
    for nome in ("function pivotToVulns", "function pivotToControls",
                 "function filterFindingsByPids", "function pivotToAttack",
                 "function pivotToProcess", "function filterFindingsByTechnique"):
        assert nome in JS_BLOCK, nome
    assert ".fnd-ir" in JS_BLOCK.split("SELETOR_CONTROLES", 1)[1][:300]


def test_volta_das_abas_de_vulnerabilidade_controles_e_attack():
    vuln = hr._linha_vuln({"cve": "CVE-1", "pacotes": [], "escuta": [], "prioridade": "alta",
                           "em_uso": [{"pacote": "a", "pids": [7], "n": 1}]}, set())
    assert "data-pids='7'" in vuln and "filterFindingsByPids" in vuln
    linha = {"tecnica": "T1014", "d3fend": None, "d3fend_estado": "fora da base",
             "nist": None, "nist_estado": "fora da base", "cis": None,
             "cis_estado": "fora da base", "csf": None}
    bloco = hr._bloco_da_tecnica(linha, {})
    assert "id='ctl-T1014'" in bloco and "filterFindingsByTechnique" in bloco
    assert "pivotToAttack" in bloco
    atk = hr.render_attack_panel([_achado(technique="T1014")])
    assert "pivotToControls" in atk


def test_faixa_como_ler_com_as_seis_abas():
    guia = HTML_TEMPLATE.split('class="read-guide"', 1)[1].split("</div>", 1)[0]
    passos = re.findall(r"showTab\('(\w+)'", guia)
    assert passos == ["findings", "processes", "vulns", "coleta", "controles", "attack"]


def test_tabelas_na_largura_toda_e_estado_sem_quebra():
    assert re.search(r"\.vuln-tab, \.coleta-tab, \.controles-tab \{ width:100%; \}", CSS_BASE)
    assert "td.col-estado { white-space:nowrap" in CSS_BASE
    html, _ = hr.render_coleta_e_custodia({})
    assert "coleta-tab" in html and "<td class='col-estado'>" in html


def test_controles_um_item_por_linha_e_taticas_na_ordem_da_matriz():
    linha = {"tecnica": "T1014", "d3fend_estado": "ligado", "d3fend": [
        ["D3-FEV", "File Eviction", "Evict", "Kernel Module", "File"],
        ["D3-FIM", "File Integrity Monitoring", "Detect", "Kernel Module", "File"],
        ["D3-FE", "File Encryption", "Harden", "Kernel Module", "File"]],
        "nist": [["CM-06", "Configuration Settings", "CM"], ["SI-04", "System Monitoring", "SI"]],
        "nist_estado": "ligado", "cis": None, "cis_estado": "fora da base", "csf": []}
    bloco = hr._bloco_da_tecnica(linha, {})
    ordem = [bloco.index("<b>%s</b>" % t) for t in ("Harden", "Detect", "Evict")]
    assert ordem == sorted(ordem)
    assert dict(controls.TATICAS_D3FEND)["Detect"] in bloco
    assert bloco.count("<div class='ctl-item'>") == 5          # 3 defesas + 2 controles
    assert "; CM-06" not in bloco and "CM-06 Configuration Settings; " not in bloco


def test_tainted_sem_traducao():
    import inspect
    from src.collectors import rootkit
    from src.controllers import server_controller
    assert "Kernel tainted por modulo de procedencia irregular" in inspect.getsource(rootkit)
    assert "tingido" not in inspect.getsource(server_controller)


def test_attack_sem_invasoes_reais():
    atk = hr.render_attack_panel([_achado(technique="T1014")])
    assert "reais" not in atk and "documentadas a partir de ataques observados" in atk


# ------------------------------------------------------------------------------
# UX-020, F-431 e F-426 (2026-11-30): unificacao visual, abas Findings e ATT&CK
# no padrao das novas, explicacao dos sinais uma vez por relatorio.
# ------------------------------------------------------------------------------
def test_pilulas_de_prioridade_gravidade_e_estado():
    vuln = hr._linha_vuln({"cve": "CVE-1", "pacotes": [], "escuta": [], "em_uso": [],
                           "prioridade": "alta", "gravidade": "Important"}, set())
    assert "<span class='pilula' style='background:#ff8c42'" in vuln
    assert vuln.count("class='pilula'") == 2
    html, _ = hr.render_coleta_e_custodia({})
    assert "<td class='col-estado'><span class='pilula'" in html
    assert ".pilula {" in CSS_BASE


def test_controles_em_cartao_por_tecnica():
    linha = {"tecnica": "T1014", "d3fend": None, "d3fend_estado": "fora da base",
             "nist": None, "nist_estado": "fora da base", "cis": None,
             "cis_estado": "fora da base", "csf": None}
    bloco = hr._bloco_da_tecnica(linha, {})
    assert bloco.startswith("<div class='ctl-card' id='ctl-T1014'>")
    assert "<div class='ctl-grade'>" in bloco and bloco.count("class='ctl-tit'") == 4
    assert ".ctl-grade { display:grid;" in CSS_BASE


def test_um_estilo_para_os_botoes_de_salto():
    assert ".atk-back, .fnd-nav .fnd-ir {" in CSS_BASE


def test_layout_medido_ao_vivo():
    assert ".legend .leg-grp { flex-wrap:wrap;" in CSS_BASE
    assert "scroll-margin-top: 140px" in CSS_BASE
    aviso = CSS_BASE.split(".aviso-pivo {", 1)[1][:200]
    assert "bottom: 16px" in aviso and "top: 12px" not in aviso
    assert "tr.pivot-target td { box-shadow:" in CSS_BASE
    assert "td.col-quando, .fnd-ev-tab td.col-pid { white-space:nowrap; }" in CSS_BASE
    assert "word-break:break-all" not in CSS_BASE.split(".fnd-ev-tab td {", 1)[1][:200]


def test_texto_do_filtro_vazio_e_destaque_das_vulnerabilidades():
    assert "'Nenhum achado para '" in JS_BLOCK and ".replace(/^PID /, 'o PID ')" in JS_BLOCK
    assert "marcaFiltroFindings('PID ' + pidList" in JS_BLOCK
    assert "classList.add('vuln-destaque', 'pivot-target')" in JS_BLOCK


def test_resumo_e_confianca_nao_informada_na_aba_findings():
    html = hr.render_findings_panel([_achado(technique="T1014", related_pids=[5]),
                                     _achado(source="persistence")])
    assert "<b>2 achado(s)</b>: 1 apontam processo, 1 citam tecnica" in html
    assert "fonte(s): heuristic, persistence" in html
    assert "confianca nao informada" in html


def test_attack_com_resumo_matriz_controles_e_fonte():
    from src.core import controls as ctl
    r = ctl.cruzar(["T1014"], None)
    atk = hr.render_attack_panel([_achado(technique="T1014", related_pids=[5])], r)
    assert "<b>1 tecnica(s)</b> em 1 tatica(s): 1 ligada(s) a processo" in atk
    assert "class='atk-matriz'" in atk and "class='atk-cel' data-tid='T1014'" in atk
    assert "Controles e resposta:" in atk and "Fonte do catalogo" in atk
    sem = hr.render_attack_panel([_achado(technique="T1014")])
    assert "controles nao avaliados nesta captura" in sem


def test_explicacao_dos_sinais_uma_vez_por_relatorio():
    pagina = hr._com_dicionario_de_sinais("<html><body><script>var s='</body>';</script>"
                                         "</body></html>")
    # Inserido antes do ULTIMO </body>: o primeiro fica dentro de uma string.
    assert pagina.count("window.SI_SINAIS") == 1
    assert pagina.index("window.SI_SINAIS") > pagina.index("var s='</body>'")
    assert "function preencheSinais" in JS_BLOCK and "'beforeprint'" in JS_BLOCK
