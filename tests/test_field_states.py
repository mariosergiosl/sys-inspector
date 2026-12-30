# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_field_states.py
# DESCRIPTION: D-020: every field of the report always visible, and the three states are never confused.
#
# WHY: Absence is a conclusion. A report that omits the field forces the reader to deduce, and the two possible
#      deductions
# lead to opposite places: "the host did not have it" versus "the tool did not look". The second invalidates any
# conclusion drawn from the absence.
#
# The observed case: the FQDN vanished from the SYSTEM block when the host had none, and comparing two reports gave the
# reading that collection had regressed, when the behavior was correct.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.i18n import traduzir_frase
from src.exporters.html_report import render_os_block, render_net_block


COMPLETO = {"hostname": "openSUSE", "fqdn": "openSUSE.lab",
            "hostnames": ["openSUSE", "openSUSE.lab", "leap"],
            "kernel": "6.4.0", "uptime": "6h", "os_pretty_name": "Leap 15.6"}
HW = {"cpu": "i9", "mem_mb": 7943}


# ------------------------------------------------------------------------------
# THE THREE STATES
# ------------------------------------------------------------------------------
def test_valor_presente_aparece_normalmente():
    html = render_os_block(COMPLETO, HW, agent_uuid="abc-123")
    assert "openSUSE.lab" in html
    assert "abc-123" in html
    assert "7943 MB" in html


def test_campo_coletado_e_vazio_nao_some_da_tela():
    """The host has no FQDN: the line stays, saying there was none."""
    dados = dict(COMPLETO, fqdn="")
    html = render_os_block(dados, HW)

    assert "FQDN" in html
    assert "n\xe3o havia valor" in html


def test_campo_nao_coletado_diz_que_nao_foi_coletado():
    """
    Report from an old agent: the field does not even exist in the data. That is different from empty, and the screen
    must
    say which of the two it is.
    """
    dados = dict(COMPLETO)
    del dados["fqdn"]
    html = render_os_block(dados, HW)

    assert "FQDN" in html
    assert "nao capturado" in html


def test_os_dois_estados_de_ausencia_nao_se_confundem():
    """
    The same field, in the two absence states, must produce different texts. If they produced the same, the
    distinction
    would exist only in the code.
    """
    vazio = render_os_block(dict(COMPLETO, fqdn=""), HW, agent_uuid="u")
    sem_chave = dict(COMPLETO)
    del sem_chave["fqdn"]
    ausente = render_os_block(sem_chave, HW, agent_uuid="u")

    assert "nao capturado" not in vazio
    assert "n\xe3o havia valor" in vazio
    assert "nao capturado" in ausente


def test_todo_campo_do_bloco_system_aparece_sempre():
    """Not a single piece of data: the block keeps all its lines."""
    html = render_os_block({}, {})
    for rotulo in ("Hostname", "FQDN", "Other names", "Agent UUID", "Kernel",
                   "Uptime", "OS", "CPU", "Memory"):
        assert traduzir_frase(rotulo) in html, rotulo


def test_uuid_ausente_nao_apaga_a_linha():
    html = render_os_block(COMPLETO, HW, agent_uuid=None)
    assert traduzir_frase("Agent UUID") in html
    assert "nao capturado" in html


# ------------------------------------------------------------------------------
# NETWORK TOPOLOGY
# ------------------------------------------------------------------------------
def test_host_sem_interfaces_diz_que_procurou():
    """
    Zero interfaces is an observation, not a failure. Comparing two hosts, one had podman0 and the other did not, and
    the
    reading was of a lost topology.
    """
    html = render_net_block({"interfaces": [], "gateway": "10.0.0.1",
                             "dns": ["10.0.0.1"]})
    assert "nenhuma alem de loopback" in html


def test_interfaces_nao_coletadas_sao_declaradas():
    html = render_net_block({"gateway": "10.0.0.1"})
    assert "nao capturado" in html


def test_gateway_e_dns_vazios_nao_somem():
    html = render_net_block({"interfaces": [{"name": "eth0", "ip": "1.2.3.4"}]})
    assert "GW:" in html
    assert "DNS:" in html
    assert "n\xe3o havia valor" in html


def test_interface_sem_endereco_e_declarada():
    html = render_net_block({"interfaces": [{"name": "veth0", "ip": ""}]})
    assert "veth0" in html
    assert "sem endereco" in html


def test_bloco_de_rede_vazio_nao_quebra():
    assert render_net_block({})
    assert render_net_block(None)


# ------------------------------------------------------------------------------
# SEGURANCA
# ------------------------------------------------------------------------------
def test_os_valores_continuam_escapados():
    """The hostname comes from the inspected host, which may be compromised."""
    html = render_os_block({"hostname": "<script>x</script>"}, {})
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_nome_de_interface_e_escapado():
    html = render_net_block({"interfaces": [{"name": "<b>eth0", "ip": "1"}]})
    assert "<b>eth0" not in html
