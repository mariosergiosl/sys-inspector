# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_cross_screen_links.py
# DESCRIPTION: What links one screen to another: ATT&CK, pivot to the tree, help and human identification of the agent.
#
# WHY: Each of these links exists so the analyst does NOT have to match screens by hand. They are exactly the kind of
# thing lost in an interface refactoring without anyone noticing, because the screen keeps loading and looks fine: what
# vanishes is the path. The tests below lock the paths.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.core.attack import TECHNIQUES

FONTE = os.path.join("src", "controllers", "server_controller.py")
ASSETS = os.path.join("src", "exporters", "web_assets.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


@pytest.fixture(scope="module")
def assets():
    return io.open(ASSETS, encoding="utf-8").read()


# ------------------------------------------------------------------------------
# ATT&CK ON EVERY SCREEN THAT HAS A TECHNIQUE TO SHOW
# ------------------------------------------------------------------------------
def test_o_selo_attck_traz_nome_tatica_e_link():
    """
    "T1574.006" alone tells nothing. The badge must carry the technique name, the tactic and the MITRE link, and work
    on an
    isolated network (the catalogue is local).
    """
    from src.controllers.server_controller import _selo_attck

    html = _selo_attck("T1574.006")
    assert "T1574.006" in html
    assert "Dynamic Linker Hijacking" in html
    assert "Persistence" in html
    assert "attack.mitre.org/techniques/T1574/006/" in html


def test_tecnica_desconhecida_aparece_e_diz_que_falta_verbete():
    """
    An identifier without an entry must not vanish from the screen: the data vanishes and the reader concludes there
    was no
    associated technique.
    """
    from src.controllers.server_controller import _selo_attck

    html = _selo_attck("T9999")
    assert "T9999" in html
    assert "sem verbete" in html


def test_sem_tecnica_nao_desenha_selo_vazio():
    from src.controllers.server_controller import _selo_attck

    assert _selo_attck("") == ""
    assert _selo_attck(None) == ""


def test_o_cenario_de_teste_declara_a_tecnica_que_exercita(codigo):
    """
    chaos plants ld.so.preload, which is T1574.006. The command log must say so: an action logged without the
    technique
    becomes "chaos", a word that only means something to whoever wrote the tool.
    """
    bloco = codigo.split("ACOES = {")[1].split("}")[0]
    assert "T1574.006" in bloco
    assert "T1574.006" in TECHNIQUES


def test_a_linha_do_tempo_mostra_attck_e_risco(codigo):
    bloco = codigo.split("def _serve_timeline")[1].split("def _serve_capabilities")[0]
    assert "_selo_attck(" in bloco
    assert "_selo_risco(" in bloco
    assert "ATT&amp;CK" in bloco


def test_a_correlacao_mostra_severidade_e_tecnica(codigo):
    """The conclusion already carries both; hiding them forces opening the report."""
    bloco = codigo.split("if conclusoes:")[1].split("linhas = \"\"")[0]
    assert "c.severity" in bloco
    assert "c.technique" in bloco


# ------------------------------------------------------------------------------
# PIVOT BETWEEN THE TIMELINE AND THE TREE
# ------------------------------------------------------------------------------
def test_o_evento_leva_ao_processo_na_arvore(codigo):
    bloco = codigo.split("def _serve_timeline")[1].split("def _serve_capabilities")[0]
    assert "#pid=" in bloco


def test_o_relatorio_atende_o_pivo_vindo_de_fora(assets):
    """
    The link only helps if the report knows how to receive it: it must read the URL fragment on load and call the
    pivot that
    already exists.
    """
    assert "location.hash" in assets
    assert "pivotToProcess(m[1])" in assets


def test_o_pivo_nao_falha_em_silencio(assets):
    """
    A process missing from the capture is information, not a silent error. Exiting silently would make the screen look
    broken and the analyst conclude the pivot does not work.
    """
    bloco = assets.split("function pivotToProcess")[1]
    assert "avisaPivo(" in bloco
    assert "function avisaPivo" in assets
    assert ".aviso-pivo" in assets


# ------------------------------------------------------------------------------
# HELP IN THE SAME PLACE, ON EVERY SCREEN
# ------------------------------------------------------------------------------
def _metodo(codigo, nome):
    """Body of a method: from 'def <name>' to the next 'def ' at the same level."""
    corpo = codigo.split("def %s" % nome)[1]
    corte = corpo.find("\n    def ")
    return corpo if corte < 0 else corpo[:corte]


def test_toda_tela_auxiliar_tem_bolha_de_ajuda(codigo):
    for tela in ("_serve_timeline", "_serve_queue", "_serve_capabilities",
                 "_serve_command_log", "_serve_history"):
        bloco = _metodo(codigo, tela)
        # [AUD-221] The Capabilities body moved to corpo_das_capacidades.
        if "corpo_das_capacidades(" in bloco:
            bloco = codigo.split("def corpo_das_capacidades")[1].split("\ndef ")[0]
        assert ("_ajuda_risco()" in bloco or "_bolha_ajuda(" in bloco), tela


def test_a_ajuda_de_risco_e_gerada_da_tabela_de_sinais():
    """
    A legend written by hand next to the table is the same failure class as tag_map and the ARTEFATOS list: the two
    sources
    diverge at the first new signal.
    """
    from src.controllers.server_controller import _ajuda_risco
    from src.core import risk
    from src.core.i18n import t

    html = _ajuda_risco()
    for _bit, _chave, rotulo, _sev, _exp in risk.SINAIS:
        assert t(rotulo) in html


def test_as_barras_de_controle_usam_a_mesma_classe(codigo):
    """Same shape on every screen: the control must not move around on each one."""
    assert codigo.count("class='controles'") >= 5
    assert ".controles{" in codigo


# ------------------------------------------------------------------------------
# THE COMMAND LOG AS AN ACTUAL LOG
# ------------------------------------------------------------------------------
def test_o_pedido_tem_data_e_utc(codigo):
    """
    "13:24:07" does not work as a trail: it does not say the day, and does not cross with the log of another system,
    which is
    almost always in UTC.
    """
    bloco = codigo.split("def _serve_command_log")[1].split("def _serve_dashboard")[0]
    # [UX-042] Request (Local) and Request (UTC) in two sortable columns.
    assert "_celulas_da_data(r[\"created_at\"])" in bloco


def test_o_resultado_leva_ao_efeito_do_comando(codigo):
    """Every command points to the report, the captures and the event window."""
    bloco = codigo.split("def _serve_command_log")[1].split("def _serve_dashboard")[0]
    assert "/agent/%s" in bloco
    assert "/history/%s" in bloco
    assert "/timeline?min=%d&agent=%s" in bloco


def test_cada_acao_e_explicada(codigo):
    """"chaos" and "collect" do not explain themselves to whoever operates the tool without having written it."""
    bloco = codigo.split("ACOES = {")[1].split("\n        }")[0]
    for acao in ("collect", "chaos", "restart"):
        assert '"%s"' % acao in bloco


# ------------------------------------------------------------------------------
# AGENT IDENTIFIED BY NAME
# ------------------------------------------------------------------------------
def test_agente_aparece_com_nome_fqdn_e_ip():
    from src.controllers.server_controller import _identifica_agente

    html = _identifica_agente({"uuid": "abc-123", "hostname": "openSUSE",
                               "fqdn": "openSUSE.lab",
                               "ip_address": "192.168.56.161"})
    assert "openSUSE" in html
    assert "openSUSE.lab" in html
    assert "192.168.56.161" in html
    assert "abc-123" in html


def test_agente_sem_identidade_diz_isso_em_vez_de_ficar_vazio():
    """An empty cell does not tell "did not report" from "the screen does not show"."""
    from src.controllers.server_controller import _identifica_agente

    from src.core.i18n import sem_acento
    html = sem_acento(_identifica_agente(None, "abc-123"))
    assert "nao identificado" in html
    assert "abc-123" in html


def test_identidade_do_agente_e_escapada():
    """The hostname comes from the inspected host, which may be compromised."""
    from src.controllers.server_controller import _identifica_agente

    html = _identifica_agente({"uuid": "u", "hostname": "<script>x</script>",
                               "fqdn": "a\"b", "ip_address": "1.2.3.4"})
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
