# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sinais_das_sondas_explicados.py
# DESCRIPTION: F-423. Each probe signal shows what it looks for, including the ones that did not fire.
#
# On 2026-11-25, browsing the tool: in the "Probe Signals" block, the signals without a hit (collapsed "Demais sinais"
# block) showed only the name and "nada encontrado"; the explanation was only in the mouse hint since UX-007. It comes
# back
# as a visible line, and the hint stays.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import re

from src.core.i18n import sem_acento
from src.exporters import html_report as hr


class _No(object):
    """A process with all the probe fields, only one of them with a value."""

    def __init__(self):
        for campo, _rotulo, modo, _chave in hr._PROBE_SIGNAL_ROWS:
            setattr(self, campo, [] if modo == "list" else 0)
        self.exec_mem_grants = 8
        self.module_args = self.memfd_names = []
        self.deleted_names = self.renamed_names = []


def _explicacao(chave):
    return hr._EXPLICACAO_RISCO_POR_CHAVE[chave]


def _sem_atributos(html):
    """Visible text: strips the tags and the attribute content (hint)."""
    return re.sub(r"<[^>]+>", " ", html)


def test_sinal_sem_disparo_leva_a_chave_e_o_relatorio_traz_a_explicacao():
    """
    F-426 (2026-11-27): the explanation of the signals without a hit goes out once per report (window.SI_SINAIS); each
    row
    carries its key.
    """
    html = hr._render_probe_signals(_No())
    demais = html.split("<details", 1)[1]
    for campo, _rotulo, _modo, chave in hr._PROBE_SIGNAL_ROWS:
        if chave == "exec_mem_grant":
            continue
        assert "data-sig='%s'" % chave in demais, campo
    pagina = hr._com_dicionario_de_sinais("<html><body>x</body></html>")
    sinais = json.loads(re.search(r"window\.SI_SINAIS = (\{.*?\});\nwindow", pagina).group(1).replace(r"\/", "/"))
    for _campo, _rotulo, _modo, chave in hr._PROBE_SIGNAL_ROWS:
        assert _explicacao(chave).split(":")[0][:30] in sem_acento(str(sinais[chave]))


def test_disparado_continua_no_topo_com_explicacao():
    html = hr._render_probe_signals(_No())
    topo, demais = html.split("<details", 1)
    assert "Exec Mem Grants (mprotect)" in topo and ">8<" in topo
    assert hr._esc(_explicacao("exec_mem_grant")) in topo
    assert "Demais sinais: 25 sem disparo" in demais


def test_abrir_o_bloco_mostra_a_explicacao_e_a_dica_no_navegador():
    """F-423 and F-426: with the block open, each signal without a hit shows the text and the hint."""
    import pytest
    from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
    from src.exporters.web_assets import JS_BLOCK
    if caminho_do_chrome() is None:
        pytest.skip("sem Chrome")
    pagina = hr._com_dicionario_de_sinais(
        "<html><body>%s<script>%s</script></body></html>"
        % (hr._render_probe_signals(_No()), JS_BLOCK))
    cenario = """
        var d = document.querySelector('details.probe-calados');
        d.open = true;
        setTimeout(function () {
            var vazios = [], semDica = [];
            d.querySelectorAll('.probe-sig-calado').forEach(function (e) {
                if (!e.textContent) { vazios.push(e.getAttribute('data-sig')); } });
            d.querySelectorAll('td[data-sig]').forEach(function (e) {
                if (!e.title) { semDica.push(e.getAttribute('data-sig')); } });
            siResultado({vazios: vazios, semDica: semDica,
                         total: d.querySelectorAll('.probe-sig-calado').length});
        }, 100);
    """
    r = rodar_no_navegador(pagina, cenario)
    assert r["total"] >= 18 and r["vazios"] == [] and r["semDica"] == []


# ------------------------------------------------------------------------------
# D-044: the collapsed blocks stay. Collapsed by default; open only when there is something that requires attention
# (custody with a problem, event with a trigger).
# ------------------------------------------------------------------------------
def _abertura(html):
    """Attributes of the <details> tag (or None if there is no collapsed block)."""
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


# ------------------------------------------------------------------------------
# F-425: each "Security Forensics" reason with the explanation
# ------------------------------------------------------------------------------
def test_cada_trecho_de_motivo_tem_explicacao():
    for trecho, tag in hr._ICONE_POR_TRECHO_DO_MOTIVO:
        assert hr._explicacao_do_motivo("x " + trecho + " y"), trecho
    assert hr._explicacao_do_motivo("motivo sem badge") == ""


def test_motivo_de_zumbi_mostra_a_explicacao_do_badge():
    from src.core import badges
    explicacao = badges.TAG_MAP["ZOMBIE"][3]
    motivo = "Process is ZOMBIE/DEFUNCT. Parent: 4120"
    assert hr._explicacao_do_motivo(motivo) == explicacao


def test_detalhe_do_zumbi_uma_linha_e_a_explicacao():
    """F-424 and F-425 together, in the rendered detail of a zombie process."""
    from src.collectors.process_tree import ProcessTree, ProcessNode
    from src.core import badges
    tree = ProcessTree()
    for pid, ppid, cmd in ((1, 0, "systemd"), (4120, 1, "python3 artifact_zombie.py"),
                           (4127, 4120, "python3")):
        tree.nodes[pid] = ProcessNode(pid, ppid, cmd, 0)
    tree.nodes[4127].state = "Z"
    tree.aggregate_stats()
    tree.aggregate_stats()
    html = hr._get_details_html(tree.nodes[4127], {}, tree)
    bloco = html.split("Security Forensics", 1)[1].split("det-blk", 1)[0]
    assert bloco.count("Process is ZOMBIE/DEFUNCT") == 1
    assert hr._esc(badges.TAG_MAP["ZOMBIE"][3]) in bloco
