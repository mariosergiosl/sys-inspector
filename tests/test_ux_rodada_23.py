# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_ux_rodada_23.py
# DESCRIPTION: Interface package of round 23 (UX-033 to UX-036): shared CSS
#              and top bar, Hosts screen (label filter notice, severity
#              names, sticky header), host report (namespaces checked,
#              capabilities help, finding target inline, ATT&CK legend and
#              link) and the timeline/calendar helpers (hosts of a
#              conclusion, pagination size, one collapsed block per host).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from types import SimpleNamespace

from src.controllers import server_controller as srv
from src.core import i18n
from src.exporters import estilo_comum, html_report

UUID_A = "7daf4613-bb13-46b2-b208-69b651fc1079"
UUID_B = "1c2d3e4f-0000-4000-8000-000000000002"


# ------------------------------------------------------------------------------
# UX-033: one stylesheet and one top bar
# ------------------------------------------------------------------------------
def test_estilo_comum_tem_barra_presa_e_altura_unica():
    css = estilo_comum.estilo()
    assert "--si-menu-altura" in css
    assert "position: sticky" in css or "position:sticky" in css
    assert ".si-campo" in css


def test_menu_unico_usa_a_barra_comum_e_marca_a_rota_atual():
    html = srv.menu_unico("/timeline")
    assert "si-menu" in html
    assert "navlink atual" in html or "atual" in html
    # The same bar on different routes: only the marked link changes.
    assert srv.menu_unico("/").count("<a") == html.count("<a")


# ------------------------------------------------------------------------------
# UX-034: Hosts screen
# ------------------------------------------------------------------------------
def test_filtro_de_etiquetas_avisa_quando_nenhum_host_tem_etiqueta():
    html = srv._filtro_de_etiquetas({}, {}, ha_etiquetas=False)
    assert "Nenhum host tem etiquetas" in html
    com = srv._filtro_de_etiquetas({}, {"ambiente": ["lab"]}, ha_etiquetas=True)
    assert "Nenhum host tem etiquetas" not in com
    assert "si-campo" in com


def test_severidade_com_os_nomes_do_filtro():
    html = srv.rotulos_de_severidade()
    for nome in ("Cr\u00edtica", "Alta", "M\u00e9dia", "Baixa"):
        assert nome in html
    assert i18n.INGLES["Critica"] == "Critical"
    assert i18n.INGLES["Baixa"] == "Low"


# ------------------------------------------------------------------------------
# UX-035: host report
# ------------------------------------------------------------------------------
def _no(**extra):
    base = dict(pid=10, ns_diff=[], ns_lidos=["mnt", "net", "pid"], seguranca=None,
                env_risco=None)
    base.update(extra)
    return SimpleNamespace(**base)


def test_namespaces_mostram_os_tipos_verificados_e_ids_do_pid_1():
    html = html_report.render_privilegio_e_ambiente(
        _no(pid=1, ns_ids={"net": "net:[4026531840]"}))
    assert "verificados: mnt, net, pid" in html
    assert "net:[4026531840]" in html


def test_capabilities_tem_ajuda_e_o_html_formata_sem_erro():
    html = html_report.render_privilegio_e_ambiente(_no())
    assert "cursor:help" in html
    assert "border-radius:50%" in html


def test_alvo_do_achado_na_primeira_linha():
    html = html_report.render_findings_panel([{
        "severity": "High", "title": "Processo suspeito", "target": "PID 4242",
        "description": "x", "recommendation": "y"}])
    cabeca = html.split("fnd-title")[0]
    assert "fnd-target" in cabeca and "PID 4242" in cabeca


def test_attck_tem_legenda_e_link_na_primeira_linha():
    html = html_report.render_attack_panel([{
        "severity": "High", "title": "x", "technique": "T1059",
        "description": "", "recommendation": ""}])
    assert "atk-legenda" in html
    assert "atk-link-inline" in html


# ------------------------------------------------------------------------------
# UX-036: timeline and calendar
# ------------------------------------------------------------------------------
def test_hosts_da_conclusao_aceita_lista_e_texto_e_recusa_lixo():
    c = SimpleNamespace(evidence={"hosts": [UUID_A, "<script>x</script>", "../../etc"], "host": UUID_B,
                                  "agente": UUID_A})
    assert srv.hosts_da_conclusao(c) == [UUID_A, UUID_B]
    assert srv.hosts_da_conclusao(SimpleNamespace(evidence=None)) == []


def test_timeline_pagina_de_50_e_script_so_segue_caminho_local():
    assert srv.POR_PAGINA_TIMELINE == 50
    # The click only navigates to a local path ('/...', never '//host').
    assert "charAt(0)==='/'" in srv.JS_LINHA_CLICAVEL
    assert "charAt(1)!=='/'" in srv.JS_LINHA_CLICAVEL


def test_calendario_um_bloco_recolhido_por_host():
    itens = [
        {"agent_uuid": UUID_A, "host": "alfa", "id": 7, "captured_at": 100.0,
         "sev": {"Critical": 0, "High": 2, "Medium": 1, "Low": 3}},
        {"agent_uuid": UUID_A, "host": "alfa", "id": 9, "captured_at": 200.0,
         "sev": {"Critical": 0, "High": 0, "Medium": 0, "Low": 1}},
        {"agent_uuid": UUID_B, "host": "beta", "id": 3, "captured_at": 50.0,
         "sev": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0}},
    ]
    html = srv.resumo_por_host(itens)
    assert html.count("<details class='cal-host'>") == 2
    bloco_a = html.split("<details")[1]
    assert "alfa" in bloco_a and "2 capturas" in bloco_a
    assert "Alta" in bloco_a
    assert "/agent/%s?capture=9" % UUID_A in bloco_a
    assert "/calendario?agent=%s" % UUID_A in bloco_a
    bloco_b = html.split("<details")[2]
    assert "Cr\u00edtica" in bloco_b


def test_calendario_sem_itens_nao_gera_bloco():
    assert srv.resumo_por_host([]) == ""


def test_textos_novos_tem_traducao():
    for s in ("todos os hosts", "Pagina", "linhas", "capturas", "ultima captura",
              "Hosts neste mes", "Busca", "Filtrar"):
        assert s in i18n.INGLES
