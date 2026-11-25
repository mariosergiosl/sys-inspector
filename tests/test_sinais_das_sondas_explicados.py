# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sinais_das_sondas_explicados.py
# DESCRIPTION: F-423. Cada sinal das sondas mostra o que procura, inclusive os
#              que nao dispararam.
#
#              Em 2026-11-25, navegando na ferramenta: no bloco "Probe
#              Signals", os sinais sem disparo (bloco recolhido "Demais
#              sinais") mostravam so o nome e "nada encontrado"; a explicacao
#              estava apenas na dica do mouse desde a UX-007. Ela volta como
#              linha visivel, e a dica continua.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.exporters import html_report as hr


class _No(object):
    """Processo com todos os campos das sondas, so um deles com valor."""

    def __init__(self):
        for campo, _rotulo, modo, _chave in hr._PROBE_SIGNAL_ROWS:
            setattr(self, campo, [] if modo == "list" else 0)
        self.exec_mem_grants = 8
        self.module_args = self.memfd_names = []
        self.deleted_names = self.renamed_names = []


def _explicacao(chave):
    return hr._EXPLICACAO_RISCO_POR_CHAVE[chave]


def _sem_atributos(html):
    """Texto visivel: tira as tags e o conteudo dos atributos (dica)."""
    return re.sub(r"<[^>]+>", " ", html)


def test_sinal_sem_disparo_mostra_a_explicacao_visivel():
    html = hr._render_probe_signals(_No())
    visivel = _sem_atributos(html)
    for campo, _rotulo, _modo, chave in hr._PROBE_SIGNAL_ROWS:
        texto = hr._esc(_explicacao(chave))
        assert texto in visivel, campo


def test_disparado_continua_no_topo_com_explicacao_e_dica_dos_demais_fica():
    html = hr._render_probe_signals(_No())
    topo, demais = html.split("<details", 1)
    assert "Exec Mem Grants (mprotect)" in topo and ">8<" in topo
    assert hr._esc(_explicacao("exec_mem_grant")) in topo
    assert "Demais sinais: 18 sem disparo" in demais
    # A dica do mouse nao se perdeu.
    assert 'title="%s"' % hr._esc(_explicacao("bpf_use")) in demais


# ------------------------------------------------------------------------------
# D-044: os blocos recolhidos ficam. Recolhidos por padrao; abertos so quando ha
# algo que exige atencao (custodia com problema, evento com gatilho).
# ------------------------------------------------------------------------------
def _abertura(html):
    """Atributos da tag <details> (ou None se nao houver bloco recolhido)."""
    m = re.search(r"<details([^>]*)>", html)
    return None if m is None else m.group(1)


def test_sinais_sem_disparo_ficam_recolhidos():
    assert " open" not in _abertura(hr._render_probe_signals(_No()))


def test_bibliotecas_e_descritores_ficam_recolhidos():
    html = hr._recolhido("Bibliotecas dos diretorios do sistema", ["<div>a</div>"])
    assert _abertura(html) is not None and " open" not in _abertura(html)
    assert "(1)" in html
    assert hr._recolhido("vazio", []) == ""


def test_custodia_recolhida_e_aberta_so_com_problema():
    ok = hr.render_custodia_da_captura({
        "record": {"digest": "a" * 64, "agent_key_event": "existing"},
        "check": {"conteudo": "ok", "elo": "ok", "problemas": []}})
    ruim = hr.render_custodia_da_captura({
        "record": {"digest": "c"}, "check": {"problemas": ["elo quebrado"]}})
    assert " open" not in _abertura(ok) and " open" in _abertura(ruim)


def test_eventos_fora_da_janela_recolhidos_sem_gatilho():
    from src.core import vigilancia as V
    reg = V.registro_do_evento("E", 9, 1, 0, "sh", "/usr/bin/curl", agora=5.0)
    bloco = {"modo": "hibrido", "desde": 1.0, "ate": 10.0, "descartados": 0,
             "registros": [reg]}
    assert _abertura(hr.render_eventos_entre_capturas(bloco)) is not None
