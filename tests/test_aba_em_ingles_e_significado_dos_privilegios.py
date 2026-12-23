# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_aba_em_ingles_e_significado_dos_privilegios.py
# DESCRIPTION: What the live check of 2026-12-23 showed: Vulnerabilities tab with
#              Portuguese text in the English interface, and the Capabilities row of the
#              process without the meaning of each item.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.collectors.process_security import CAPS_ALTAS
from src.core import i18n
from src.exporters import html_report as hr
from tests.test_i18n_en_sem_vazamento import vazamentos


@pytest.fixture
def idioma():
    anterior = i18n.atual()
    yield i18n.definir
    i18n.definir(anterior)


# ------------------------------------------------------------------------------
# Vulnerabilities tab in English
# ------------------------------------------------------------------------------
def _resultado():
    uso = [{"nome": "bash", "pids": [10], "n": 1, "exe": True, "apagado": True},
           {"nome": "curl", "pids": [20], "n": 9, "exe": False, "apagado": False}]
    linha = {"cve": "CVE-2026-0001", "categoria": "vulneravel", "prioridade": "alta", "em_uso": uso,
             "escuta": ["tcp 0.0.0.0:22"], "cvss3": 7.8, "epss": 0.1, "epss_percentil": 0.5,
             "kev": {"dateAdded": "2026-12-01"},
             "pacotes": [{"nome": "bash", "instalado": "5.1", "corrigido_em": ""}]}
    parada = dict(linha, cve="CVE-2026-0002", em_uso=[], escuta=[], cvss3=None, epss=None, kev=None)
    return {"situacao": "avaliado", "produto": "ubuntu-24.04", "linhas": [linha, parada], "nao_avaliadas": 0,
            "fonte_oval": {"origem": "https://x/y", "conteudo_de": "2026-12-20", "obtido_em": 0, "sha256": "ab"},
            "copias_apagadas": [{"pacote": "bash", "n": 2, "pids": [10]}]}


def test_aba_de_vulnerabilidades_inteira_em_ingles(idioma):
    """FAILS on 3ee7bf4: filters, columns, use and sources stayed in Portuguese."""
    idioma(i18n.EN)
    pagina = i18n.traduzir_html(hr.render_vulnerabilidades(_resultado())[0])
    assert vazamentos(pagina) == []
    for trecho in ("Show only:", "Severity", "Use in this capture", "Sources and criterion", "at least 9 process(es)",
                   "listens on the network", "no use observed", "yes, since 2026-12-01", "percentile", "not obtained"):
        assert trecho in pagina, trecho
    for vazia in (None, {"situacao": "motivo nao informado"}):
        assert "not evaluated" in i18n.traduzir_html(hr.render_vulnerabilidades(vazia)[0])


# ------------------------------------------------------------------------------
# Capabilities row of the process: the meaning of each item inside the block
# ------------------------------------------------------------------------------
class _No(object):
    env_risco = {}

    def __init__(self, caps, cap_eff, nnp, seccomp):
        self.seguranca = {"caps_altas": caps, "cap_eff": cap_eff, "no_new_privs": nnp, "seccomp": seccomp}


@pytest.mark.parametrize("lingua", [i18n.PT, i18n.EN])
def test_cada_item_de_privilegio_traz_o_significado(idioma, lingua):
    idioma(lingua)
    todas = [n for _b, n in sorted(CAPS_ALTAS.items())]
    pagina = i18n.traduzir_html(hr.render_privilegio_e_ambiente(_No(todas, "000001ffffffffff", 0, 0)))
    bloco = pagina.split("class='cap-sig'")[1].split("</td>")[0]
    for nome in todas + ["CapEff", "NoNewPrivs 0", "Seccomp 0"]:
        assert "<b>%s</b>: <span>" % nome in bloco
    esperado = {i18n.PT: ("inclusive para root", "todas ativas"), i18n.EN: ("including root", "all active")}[lingua]
    assert all(e in bloco for e in esperado)
    if lingua == i18n.EN:
        assert vazamentos(bloco) == []


def test_significado_acompanha_o_valor_lido(idioma):
    idioma(i18n.EN)
    comum = hr.render_privilegio_e_ambiente(_No([], "0000000000000000", 1, 2))
    assert "none active" in comum and "no program run by this process gains" in comum
    assert "with a system call filter" in comum
    assert "some of them active" in hr.render_privilegio_e_ambiente(_No(["CAP_NET_RAW"], "2000", 0, 1))
    # Not read, or a value the kernel may add one day: no line, instead of a wrong meaning.
    nada = hr.render_privilegio_e_ambiente(_No([], None, None, 7)).split("class='cap-sig'")[1].split("</td>")[0]
    assert "<b>" not in nada
