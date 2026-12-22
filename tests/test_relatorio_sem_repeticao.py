# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
F-426: disk data and long hints of the process detail go out once per report and
the page writes them where they belong when the detail opens or before printing.
"""

import io
import re

import pytest

from src.collectors.process_tree import ProcessTree
from src.exporters import html_report as hr

UUID = "0f0e0d0c-1111-2222-3333-444455556666"
MOUNTS = {"/": {"fstype": "btrfs", "name": "sda2", "uuid": UUID, "hctl": "0:0:0:0"},
          "/dados<b>": {"fstype": "ext4", "name": "sdb1", "uuid": "u-2"}}


def _arvore(n=40):
    tree = ProcessTree()
    for pid in range(1, n + 1):
        node = tree.add_or_update(pid, 0 if pid == 1 else 1, "/usr/bin/prog%d" % pid, 0, 120, 0)
        node.open_files = {"/etc/a%d" % pid, "/dados<b>/x", "/proc/meminfo"}
        node.libs = {"/usr/lib64/libc.so.6", "/opt/lib.so"}
    return tree


def _relatorio(tmp_path):
    inv = {"os": {"hostname": "lab", "fqdn": "lab.test"}, "hw": {}, "net": {}, "storage": {"mounts": MOUNTS}, "generated": "",
           "findings": []}
    saida = tmp_path / "r.html"
    assert hr.generate_report(inv, _arvore(), str(saida), "9.9")
    return io.open(str(saida), encoding="utf-8").read()


def test_disco_uma_vez_e_cada_arquivo_com_o_ponto_de_montagem(tmp_path):
    html = _relatorio(tmp_path)
    assert html.count(UUID) <= 3          # dictionary, plus the topology of the header
    assert html.count("data-dk='/'") >= 120
    assert "data-dk='/dados&lt;b&gt;'" in html and "data-dk='/dados<b>" not in html
    assert "(Pseudo/Virtual)" in html


def test_dica_longa_uma_vez(tmp_path):
    html = _relatorio(tmp_path)
    linhas = html[html.index("class=\"det-row\""):html.index("id='si-dicas'")]
    dicas = re.findall(r""" title=(['"])([^'"<>]{60,})\1""", linhas)
    assert max([dicas.count(d) for d in set(dicas)] or [0]) < 40, set(dicas)
    bloco = html[html.index("id='si-dicas'"):]
    bloco = bloco[:bloco.index("</div>")]
    usados = set(int(n) for n in re.findall(r"data-dica='(\d+)'", html))
    assert usados and usados == set(range(bloco.count("<i ")))


def test_dicionario_nao_fecha_o_script():
    ruim = {"/</script><b>": {"fstype": "</script>", "name": "x"}}
    pagina = hr._com_dicionario_de_sinais("<body></body>", ruim, {"texto": 0})
    dados = pagina[pagina.index("window.SI_DISCOS"):pagina.index("</script>")]
    assert "<" not in dados and "\\u003c/script>" in dados


def test_detalhe_sob_demanda_leva_as_proprias_dicas():
    """The piece delivered alone has no block of hints of its own: the text stays in it."""
    html = hr.detalhe_de_um_processo({"storage": {"mounts": MOUNTS}}, _arvore(3), 2)
    assert "data-dica" not in html and "data-dk='/'" in html


def test_ao_abrir_e_ao_imprimir_o_texto_aparece_no_navegador(tmp_path):
    from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
    if caminho_do_chrome() is None:
        pytest.skip("sem Chrome")
    r = rodar_no_navegador(_relatorio(tmp_path), """
        function textos(pid) { return Array.from(document.querySelectorAll(
            '#d-' + pid + ' .disk-str')).map(function (e) { return e.textContent; }); }
        function semDica(pid) { return document.querySelectorAll(
            '#d-' + pid + ' [data-dica]:not([title])').length; }
        var antes = textos(2), semAntes = semDica(2);
        toggleDet(2);
        var aberto = textos(2), semDepois = semDica(2), outro = textos(3);
        window.dispatchEvent(new Event('beforeprint'));
        siResultado({antes: antes, aberto: aberto, outro: outro, impresso: textos(3),
                     semAntes: semAntes, semDepois: semDepois});
    """)
    disco = "(FS:btrfs DEV:/dev/sda2 UUID:%s HCTL:0:0:0:0)" % UUID
    assert disco in r["aberto"] and "(FS:ext4 DEV:/dev/sdb1 UUID:u-2)" in r["aberto"]
    assert disco not in r["antes"] and disco not in r["outro"]
    assert "" not in r["aberto"] and "" not in r["impresso"] and disco in r["impresso"]
    assert r["semAntes"] > 0 and r["semDepois"] == 0
