# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_dicas_e_titulos_no_idioma.py
# DESCRIPTION: [F-855] The title of the container escape and the tooltips of the process badges are
#              written in one language only.
#
# WHY: on 2026-12-30 the English executive report said "Possible container escape: montagem, troca de
#      namespace", and the Portuguese process tree said "Waiting for Parent PID" and "Network Issues".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
from types import SimpleNamespace

import pytest

from src.core import i18n
from src.detections import fuga_de_conteiner

html_report = pytest.importorskip("src.exporters.html_report", reason="process_tree needs pwd (Linux)")

SINAIS = {"ns_changes": 1, "mount_ops": ["/mnt"], "pivot_roots": ["/nova"], "kernel_module_loads": 1}


@pytest.fixture(autouse=True)
def _volta_ao_portugues():
    yield
    i18n.definir(i18n.PT)


def _titulo(campos):
    processo = dict({c: SINAIS[c] for c in campos}, container_id="abc", cmd="sh")
    achado, = fuga_de_conteiner.detectar(SimpleNamespace(processos={"10": processo}))
    return achado.title


@pytest.mark.parametrize("campos,ingles,portugues", [
    (("ns_changes",), "namespace change", "troca de namespace"),
    (("ns_changes", "mount_ops"), "mount, namespace change", "montagem, troca de namespace"),
    (tuple(sorted(SINAIS)), "kernel module, mount, namespace change, root change",
     "m\u00f3dulo de kernel, montagem, troca de namespace, troca de raiz")])
def test_title_of_the_container_escape(campos, ingles, portugues):
    titulo = _titulo(campos)
    for idioma, esperado in ((i18n.EN, "Possible container escape: " + ingles),
                             (i18n.PT, "Poss\u00edvel fuga de cont\u00eainer: " + portugues)):
        i18n.definir(idioma)
        assert i18n.traduzir_frase(titulo, idioma) == esperado
        assert html.unescape(i18n.traduzir_html("<td>%s</td>" % i18n.esc_rotulo(titulo), idioma)) == "<td>%s</td>" % esperado


def _no(**campos):
    base = dict(pid=10, ppid=7, cmd="filho", username="ana", anomaly_score=0, tree_max_score=0, tcp_drops=2,
                tcp_retrans=0, tree_tcp_drops=5, tree_tcp_retrans=1,
                context_tags=["ZOMBIE"], is_new=False, children=[])
    base.update(campos)
    return SimpleNamespace(**base)


def _dicas(tree, idioma):
    i18n.definir(idioma)
    pagina = i18n.traduzir_html("".join(html_report._render_badges(_no(), tree)), idioma)
    return html.unescape(pagina)


def test_tooltips_of_the_badges():
    pai = {7: _no(pid=7, cmd="/bin/sh -c 'troca de raiz'", username="rede")}
    ingles, portugues = _dicas(pai, i18n.EN), _dicas(pai, i18n.PT)
    for texto in ("Waiting for parent PID: 7", "Parent command: /bin/sh -c 'troca de raiz'", "Parent user: rede",
                  "Network issues: 6 = 5 drops + 1 retransmits."):
        assert texto in ingles and texto not in portugues
    for texto in ("Espera o processo pai: PID 7", "Comando do pai: /bin/sh -c 'troca de raiz'",
                  "Usu\u00e1rio do pai: rede", "Falhas de rede: 6 = 5 drops + 1 retransmits."):
        assert texto in portugues and texto not in ingles


def test_parent_that_is_not_in_the_tree():
    sem_pai = {99: _no(pid=99)}
    assert "The parent process (PID 7) is not in the tree." in _dicas(sem_pai, i18n.EN)
    assert "O processo pai (PID 7) n\u00e3o est\u00e1 na \u00e1rvore." in _dicas(sem_pai, i18n.PT)
