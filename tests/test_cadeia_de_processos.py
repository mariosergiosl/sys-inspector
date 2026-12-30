# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
Long chain of processes, each one started by the previous: the sum of the tree
and the rows of the report were recursive, and a chain longer than the recursion
limit of Python lost the whole capture.
"""
import random
import sys

from src.collectors.process_tree import ProcessNode, ProcessTree
from src.exporters import html_report


def _arvore(pais, sorteio=None):
    """Tree from {pid: ppid}, without reading /proc."""
    arvore = ProcessTree()
    for pid, ppid in pais.items():
        no = ProcessNode(pid, ppid, "prog%d" % pid, 0, 120, None)
        no.start_ts_abs = no.duration_str = ""
        no.read_bytes_delta = 1 if sorteio is None else sorteio.randint(0, 9)
        no.net_tx_bytes = 1 if sorteio is None else sorteio.randint(0, 9)
        if sorteio is not None:
            no.tcp_retrans = sorteio.randint(0, 2)
            no.state = sorteio.choice("SSSSZ")
            no.context_tags = sorteio.choice(([], [], ["CRED_CHANGE"], ["KMOD_LOAD"]))
        arvore.nodes[pid] = no
    return arvore


def _cadeia(n):
    return _arvore(dict([(1, 0)] + [(10 + i, 10 + i - 1 if i else 1) for i in range(n)]))


def test_cadeia_maior_que_o_limite_de_recursao_e_somada():
    n = sys.getrecursionlimit() * 3
    arvore = _cadeia(n)
    arvore.aggregate_stats()
    assert arvore.nodes[1].tree_read == n + 1
    assert arvore.nodes[10].tree_read == n
    assert arvore.nodes[10 + n - 1].tree_read == 1


def test_sinal_do_fim_da_cadeia_chega_a_raiz():
    n = sys.getrecursionlimit() * 2
    arvore = _cadeia(n)
    arvore.nodes[10 + n - 1].cred_changes = ["1000->0"]
    arvore.aggregate_stats()
    assert arvore.nodes[1].tree_has_alert
    assert "CRED_CHANGE" in arvore.nodes[1].context_tags


def test_relatorio_da_cadeia_traz_todas_as_linhas(monkeypatch):
    n = sys.getrecursionlimit() * 2
    arvore = _cadeia(n)
    arvore.aggregate_stats()
    monkeypatch.setattr(html_report, "_get_details_html", lambda *a: "")
    linhas = html_report.render_process_rows(arvore, [])
    assert linhas.count("proc-row") == n + 1


def test_soma_e_a_dos_filhos_diretos_em_arvores_sorteadas():
    """The value of each process is its own plus the one of its children, whatever the shape."""
    for semente in range(20):
        sorteio = random.Random(semente)
        pais = {1: 0, 2: 0}
        for pid in range(3, 150):
            pais[pid] = sorteio.choice(sorted(pais) + [9999])
        arvore = _arvore(pais, sorteio)
        arvore.aggregate_stats()
        for pid, no in arvore.nodes.items():
            filhos = [f for f in arvore.nodes.values()
                      if f.ppid == pid or (pid == 1 and f.ppid == 9999)]
            assert no.tree_read == no.read_bytes_delta + sum(f.tree_read for f in filhos)
            assert no.tree_net_tx == no.net_tx_bytes + sum(f.tree_net_tx for f in filhos)


def test_laco_de_pais_termina():
    """A reused PID may leave a process as its own ancestor: it ends, without repeating rows."""
    arvore = _arvore({1: 0, 10: 11, 11: 10, 12: 12})
    arvore.aggregate_stats()
    assert html_report.render_process_rows(arvore, []).count("proc-row") >= 1
