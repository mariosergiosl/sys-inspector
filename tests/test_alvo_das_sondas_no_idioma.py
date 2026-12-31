# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_alvo_das_sondas_no_idioma.py
# DESCRIPTION: [F-850] In the target of an event of the probes, the path is of the host and the rest
#              ("cortado para 3 bytes") is of the agent: only the second one follows the language.
#
# WHY: on 2026-12-30 the values of the host stopped being translated (F-845), and the English report
#      went back to "(cortado para 3 bytes)", "local (nao IP)" and "mudou de namespace: net" in the
#      table of the events between captures: the two parts are stored together.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
import re

import pytest

from src.core import events, i18n
from src.core.eventfmt import descreve_mknod, descreve_truncate, formata_escuta
from src.core.textos_do_agente import alvo_da_sonda, assunto_do_evento
from src.core.vigilancia import registro_do_evento
from src.exporters import html_report as hr

# (class of the event, target as the agent stores it, target in English)
ALVOS = [
    ("J", descreve_truncate("/x/a.db", 3), "/x/a.db (truncated to 3 bytes)"),
    ("J", descreve_truncate("/x/a.db", 0), "/x/a.db (emptied)"),
    ("J", descreve_truncate("", 0, 7), "descriptor 7 (emptied)"),
    ("J", "/x/a.db (zerado na abertura, tinha 90 bytes)", "/x/a.db (emptied when opened, it had 90 bytes)"),
    ("V", descreve_mknod("/x/r", 0o100000), "/x/r (regular file)"),
    ("V", descreve_mknod("/x/b", 0o060000), "/x/b (block device)"),
    ("V", descreve_mknod("/x/c", 0o020000), "/x/c (character device)"),
    ("V", descreve_mknod("/x/f", 0o010000), "/x/f (fifo)"),
    ("F", "/x/porta (modo 4755)", "/x/porta (mode 4755)"),
    ("F", "(caminho ilegivel) (modo 4755)", "(path not readable) (mode 4755)"),
    ("H", "descritor 9", "descriptor 9"),
    ("L", formata_escuta(1, 0, b"", 0), "local (not IP)"),
    ("A", "aceita de 192.0.2.7 na porta 80", "accepted from 192.0.2.7 on port 80"),
    ("C", "mudou de namespace: net", "changed namespace: net"),
    ("C", "mudou de namespace (tipo nao informado na chamada)", "changed namespace (type not given in the call)"),
    ("C", "processo filho em namespace novo: pid, ipc", "child process in a new namespace: pid, ipc"),
    ("I", "io_uring_setup (8 entradas)", "io_uring_setup (8 entries)"),
    ("P", "pid 5 (pid 2 no espaco de PID de quem chamou)", "pid 5 (pid 2 in the PID namespace of the caller)"),
    ("T", "/mnt (remontagem, fsconfig)", "/mnt (mounted again, fsconfig)"),
    ("T", "/mnt (mount_setattr, flags 0x1)", "/mnt (mount_setattr, flags 0x1)"),
    ("T", "(destino ilegivel) (move_mount, flags 0x4)", "(target not readable) (move_mount, flags 0x4)"),
    ("T", "(destino nao informado na chamada, ou ilegivel) (mount_setattr, flags 0x1)",
     "(target not given in the call, or not readable) (mount_setattr, flags 0x1)"),
]
# What a user of the host can name, in a class where the agent adds nothing or adds the end.
DO_HOST = [("G", "local (nao IP)"), ("G", "descritor 9"), ("U", "/x/a (zerado)"), ("E", "/x/seguranca (arquivo comum)"),
           ("H", "/x/administrador"), ("H", "descritor do disco"), ("T", "/x (zerado)"), ("U", "mudou de namespace: net")]
SEM_ACENTO = re.compile(r"\b(nao|ilegivel|espaco)\b")


@pytest.fixture(autouse=True)
def _volta_ao_portugues():
    yield
    i18n.definir(i18n.PT)


def _tabela(classe, alvo, idioma):
    i18n.definir(idioma)
    bloco = {"modo": "hibrido", "desde": 1.0, "ate": 10.0, "descartados": 0,
             "registros": [registro_do_evento(classe, 9, 1, 0, "prog", alvo, agora=5.0)]}
    return html.unescape(i18n.traduzir_html(hr.render_eventos_entre_capturas(bloco)))


def _na_linha_do_tempo(classe, alvo, idioma):
    eventos = events.events_from_capture(
        {"timestamp": 9.0, "eventos_entre_capturas": {"registros": [
            registro_do_evento(classe, 9, 1, 0, "meu prog", alvo, agora=5.0)]}}, "u")
    evento, = [e for e in eventos if e["type"] == events.EV_KERNEL]
    return assunto_do_evento(evento, idioma)


@pytest.mark.parametrize("classe,alvo,ingles", ALVOS)
def test_what_the_agent_wrote_follows_the_language(classe, alvo, ingles):
    assert alvo_da_sonda(classe, alvo, i18n.EN) == ingles
    assert "<td>%s</td>" % ingles in _tabela(classe, alvo, i18n.EN)
    assert _na_linha_do_tempo(classe, alvo, i18n.EN).endswith(": meu prog " + ingles)
    portugues = alvo_da_sonda(classe, alvo, i18n.PT)
    assert i18n.sem_acento(portugues) == alvo and not SEM_ACENTO.search(portugues), portugues


@pytest.mark.parametrize("idioma", (i18n.EN, i18n.PT))
@pytest.mark.parametrize("classe,alvo", DO_HOST)
def test_what_the_host_named_stays_as_it_came(classe, alvo, idioma):
    assert alvo_da_sonda(classe, alvo, idioma) == alvo
    assert "<td>%s</td>" % alvo in _tabela(classe, alvo, idioma)
    assert _na_linha_do_tempo(classe, alvo, idioma).endswith(": meu prog " + alvo)


LISTAS = {"L": "listening", "A": "accepted", "H": "time_changes", "J": "truncations", "V": "special_files",
          "F": "setid_changes", "C": "ns_children", "T": "mount_ops", "I": "kernel_primitives"}


def _sinais(idioma, **listas):
    class _No(object):
        pass
    no = _No()
    for nome, valor in listas.items():
        setattr(no, nome, valor)
    i18n.definir(idioma)
    return html.unescape(i18n.traduzir_html(hr._render_probe_signals(no)))


@pytest.mark.parametrize("classe,alvo,ingles", [a for a in ALVOS if a[0] in LISTAS])
def test_same_target_in_the_detail_of_the_process(classe, alvo, ingles):
    assert "<td class='ctx-val'>%s<" % ingles in _sinais(i18n.EN, **{LISTAS[classe]: [alvo]})


def test_program_asked_for_by_descriptor():
    pagina = _sinais(i18n.EN, refused_execs=["(descritor 5) senha", "/x/ls (descritor 5)"], execveat_calls=["(descritor 7)"])
    assert "<td class='ctx-val'>(descriptor 5) senha, /x/ls (descritor 5)<" in pagina
    assert "<td class='ctx-val'>(descriptor 7)<" in pagina


@pytest.mark.parametrize("idioma", (i18n.EN, i18n.PT))
def test_name_of_a_memfd_that_imitates_the_agent_stays_in_the_detail_of_the_process(idioma):
    pagina = _sinais(idioma, memfd_created=2, memfd_names=["local (nao IP)", "x (zerado)"])
    assert "<td class='ctx-val'>2 - local (nao IP), x (zerado)<" in pagina


@pytest.mark.parametrize("idioma", (i18n.EN, i18n.PT))
def test_path_with_a_word_of_the_catalogue_before_the_end_of_the_agent(idioma):
    alvo = descreve_truncate("seguranca; administrador", 0)
    fim = "emptied" if idioma == i18n.EN else "zerado"
    assert "<td>seguranca; administrador (%s)</td>" % fim in _tabela("J", alvo, idioma)


def test_old_event_without_the_name_of_the_program_still_works():
    evento = {"type": "kernel.observed", "subject": "arquivo zerado ou cortado: prog /tmp/x (zerado)", "detail": {}}
    assert assunto_do_evento(evento, i18n.EN) == "file emptied or truncated: prog /tmp/x (emptied)"


def test_lgpd_title_is_one_sentence_in_english():
    i18n.definir(i18n.EN)
    pagina, _n = hr.render_controles({"situacao": "avaliado", "tecnicas": []})
    texto = html.unescape(i18n.traduzir_html(pagina))
    assert "tool reference, when the host processes personal data" in texto and "referencia da" not in texto


def test_name_of_the_column_of_the_sources_screen():
    from src.controllers import server_controller as srv

    class _Fontes(object):
        def manifesto(self):
            return {"kev": {"tipo": "kev", "itens": 2, "conteudo_de": "2026-12-20", "obtido_em": 1.0,
                            "sha256": "ab" * 32, "origem": "x", "atribuicao": "CISA"}}
    i18n.definir(i18n.EN)
    pagina = i18n.traduzir_html(srv.corpo_da_tela_das_fontes(_Fontes(), None, hosts=[], estado_timer="enabled"))
    assert "<th>Database</th>" in pagina and "<th>Framework</th>" not in pagina
