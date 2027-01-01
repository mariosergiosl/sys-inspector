# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_dicas_e_titulos_no_idioma.py
# DESCRIPTION: [F-855, F-856] The title of the container escape and the tooltips of the process badges are
#              written in one language only.
#
# WHY: on 2026-12-30 the English executive report said "Possible container escape: montagem, troca de
#      namespace", and the Portuguese process tree said "Waiting for Parent PID" and "Network Issues".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
import time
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


def _dica(tree, idioma):
    i18n.definir(idioma)
    sem_rede = _no(tree_tcp_drops=0, tree_tcp_retrans=0)
    return html.unescape(i18n.traduzir_html("".join(html_report._render_badges(sem_rede, tree)), idioma))


def test_command_of_the_parent_stays_as_the_host_wrote_it():
    """A command equal to a label of the product is still a command, and quotes do not leave the attribute."""
    for comando in ("Senha", "Comando do pai: x", "a\" onmouseover='b", "execucao de modulo", "%s %d %"):
        for idioma, rotulo in ((i18n.EN, "Parent command: "), (i18n.PT, "Comando do pai: ")):
            assert "\n%s%s\n" % (rotulo, comando) in _dica({7: _no(pid=7, cmd=comando)}, idioma)
    i18n.definir(i18n.PT)
    assert "\" onmouseover" not in "".join(html_report._render_badges(_no(), {7: _no(pid=7, cmd="a\" onmouseover='b")}))


@pytest.mark.parametrize("base", ["abcdefghij/klmno-", "no dia 7, das 07h; ", "\u00e7\u00e3o \u0301"])
def test_four_thousand_zombies_of_a_parent_with_a_long_command(base):
    """[F-856] FAILS on f32a50f: 400 of them took 5.6 s and each tooltip repeated the 32 KiB."""
    pai = {7: _no(pid=7, cmd=(base * 32768)[:32768], username=(base * 32768)[:32768])}
    inicio = time.time()
    pagina = "".join("".join(html_report._render_badges(_no(pid=i, tree_tcp_drops=0, tree_tcp_retrans=0), pai))
                     for i in range(100, 4100))
    assert time.time() - inicio < 5
    assert len(pagina) < 4000 * 2500
    i18n.traduzir_html(pagina, i18n.PT)
    assert time.time() - inicio < 15
    assert "(cortado: 200 de 32768 caracteres)" in pagina


def test_text_longer_than_the_catalogue_costs_little():
    """[F-856] Long text is not a sentence of the catalogue, whoever asks for it."""
    for texto in ("abcdefghij/klmno-" * 2000, "\u00e7\u00e3o " * 8000, "no dia 7, das 07h; " * 1700):
        inicio = time.time()
        for _i in range(300):
            assert html.unescape(i18n.esc_rotulo(texto)) == texto
            i18n.sem_acento(texto[:2000])
        assert time.time() - inicio < 1.5


def test_accents_leave_as_before():
    for texto, simples in (("a\u00e7\u00e3o e \u00c9", "acao e E"), ("e\u0301", "e"), ("\ufb01m", "fim"), ("", ""),
                           ("\u65e5\u672c", "\u65e5\u672c"), ("abc", "abc")):
        assert i18n.sem_acento(texto) == simples


@pytest.mark.parametrize("comando", ["chaos", "collect", "restart", "scap"])
@pytest.mark.parametrize("status", ["PENDING", "SENT", "DONE", "FAILED", "CANCELLED"])
def test_last_request_of_the_host_row_is_accented(comando, status):
    """
    [F-858] On 2026-12-30 the row said "foi concluido as 2026-12-30", with no grave accent on "as".

    The sentence leaves the server accented and the page is translated once more: the text
    looked at is the one after that second pass.
    """
    from src.controllers.server_controller import frase_do_comando
    i18n.definir(i18n.PT)
    pedido = {"command": comando, "status": status, "created_at": 1000.0, "delivered_at": 1010.0,
              "finished_at": 1020.0}
    texto = i18n.traduzir_html(frase_do_comando(pedido, agora=1020.0 + 6500))
    assert " as 19" not in texto and "concluido" not in texto and "execucao" not in texto and "(ha " not in texto
    if status != "SENT":
        assert " \u00e0s 19" in texto
