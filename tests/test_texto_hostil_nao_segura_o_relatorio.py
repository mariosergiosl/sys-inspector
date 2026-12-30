# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_texto_hostil_nao_segura_o_relatorio.py
# DESCRIPTION: [F-848] The time of a report depends on the size of what the host wrote, not on
#              the content.
#
# WHY: any user of the host chooses the command line of a process and the name of a file. On
#      2026-12-30 the escape of host data looked every value up in the catalogue, and a text with
#      many "; " was looked up once for each piece: 50 processes with a command line of 4,000
#      characters took the report from 0.7 s to more than 50 s, with the server busy.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import copy
import html
import re
import time

import pytest

from src.core import i18n
from tests.test_dado_do_host_fica_como_veio import _captura, _paginas

IDIOMAS = (i18n.EN, i18n.PT)
TAMANHO = 4000
# Pieces that the catalogue, the templates, the mark or the page treat in a special way.
PEDACOS = {
    "lista": "; ", "lista de palavras": "Senha; ", "lista sem espaco": ";", "virgulas": ", ", "dois pontos": ": ",
    "espacos": " ", "tabulacoes": "\t", "linhas": "\n", "menor": "<", "maior": ">", "e comercial": "&",
    "aspas": "'\"", "molde": "%s ", "numero": "%d; ", "marca": "&#0115;", "fim da marca": "&#00115;",
    "lugar do dado": "\ue0000\ue001", "acentos": "\xe7\xe3", "frase": "limite de tentativas do endereco; ",
    "colchetes": "[(", "barras": "\\", "comentario": "<!--", "script": "<script>",
}


@pytest.fixture(autouse=True)
def _volta_ao_portugues():
    yield
    i18n.definir(i18n.PT)


def _hostil(pedaco, n=0, tamanho=TAMANHO):
    return ("usuario %d %s" % (n, pedaco * tamanho))[:tamanho] + "z"


def _tempo(funcao, *args):
    inicio = time.process_time()
    resultado = funcao(*args)
    return time.process_time() - inicio, resultado


@pytest.mark.parametrize("idioma", IDIOMAS)
@pytest.mark.parametrize("nome", sorted(PEDACOS))
def test_escape_and_sentence_take_time_in_proportion_to_the_size(idioma, nome):
    """FAILS on 3e54d6f: 2.15 s for one value of 8,000 characters with "; "."""
    i18n.definir(idioma)
    for inicio in ("usuario ", ""):
        valor = inicio + (PEDACOS[nome] * 32768)[:32768] + "z"
        gasto, seguro = _tempo(i18n.esc, valor)
        assert html.unescape(seguro) == valor or "\x85" in valor
        assert gasto < 0.5, (nome, gasto)
        gasto, _p = _tempo(i18n.frase_com_dado, valor)
        assert gasto < 0.5, (nome, gasto)
        gasto, pagina = _tempo(i18n.traduzir_html, "<td title='%s'>%s</td>" % (seguro, seguro))
        assert gasto < 0.5, (nome, gasto)
        assert pagina == "<td title='%s'>%s</td>" % (seguro, seguro)


@pytest.mark.parametrize("idioma", IDIOMAS)
@pytest.mark.parametrize("nome", ["lista", "lista de palavras", "frase", "espacos", "menor", "e comercial", "molde",
                                  "lugar do dado", "marca"])
def test_whole_report_with_hostile_text_in_every_field(idioma, nome):
    """FAILS on 3e54d6f with "; "."""
    i18n.definir(idioma)

    def captura(pedaco):
        c = _captura(_hostil(pedaco, tamanho=1000))
        for n in range(20):
            c["processes"][str(400 + n)] = dict(copy.deepcopy(c["processes"]["300"]), cmd=_hostil(pedaco, n))
        return c
    _paginas(captura("a"))                      # what is built once does not count
    comum, _p = _tempo(_paginas, captura("a"))
    gasto, _p = _tempo(_paginas, captura(PEDACOS[nome]))
    assert gasto < 4 * comum + 3, (nome, gasto, comum)


@pytest.mark.parametrize("idioma", IDIOMAS)
def test_many_values_shaped_like_the_catalogue_do_not_add_up(idioma):
    """Someone who reads the source can write 2,000 different names that almost match a sentence."""
    i18n.definir(idioma)
    moldes = [c for _p, _f, c in i18n._moldes()]
    valores = []
    for n in range(2000):
        chave = moldes[n % len(moldes)]
        texto = re.sub("%[sd]", lambda m: "a; b; c %d" % n if m.group(0) == "%s" else str(n), chave)
        valores.append((texto + "; ") * (1 + n % 8) + "z")
    i18n.esc("aquece")
    gasto, _r = _tempo(lambda: [i18n.esc(v) for v in valores])
    assert gasto < 6, gasto


FORMAS = {"lista": "no dia %d, das 07h; ", "frase": "aceita de %d na porta 80 ", "moldes": None}


@pytest.mark.parametrize("idioma", IDIOMAS)
@pytest.mark.parametrize("forma", sorted(FORMAS))
def test_lists_of_the_probes_with_names_all_different(idioma, forma):
    """
    FAILS on 74f8db8: 27.7 s with 40 processes and 200 names of 250 characters, the 2 MiB that a
    user may take in a capture. A file name accepts any of these texts.
    """
    from src.exporters import html_report as R
    i18n.definir(idioma)
    campos = [m[0] for m in R._PROBE_SIGNAL_ROWS if m[2] == "list"]
    campos += [m[2].split(":", 1)[1] for m in R._PROBE_SIGNAL_ROWS if ":" in m[2]]
    moldes = [c for _p, _f, c in i18n._moldes()]

    def nome(n, hostil):
        if not hostil:
            return "/tmp/%d/%s" % (n, "b" * 235)
        texto = FORMAS[forma] or re.sub("%[sd]", lambda m: "x; %d" if m.group(0) == "%s" else "%d",
                                        moldes[n % len(moldes)])
        return (texto.replace("%d", str(n)) * 250)[:250]

    def captura(hostil):
        c = _captura("a")
        for p in range(40):
            no = dict(copy.deepcopy(c["processes"]["300"]), cmd="x%d" % p)
            no[campos[p % len(campos)]] = [nome(200 * p + j, hostil) for j in range(200)]
            c["processes"][str(400 + p)] = no
        return c
    comum, _p = _tempo(_paginas, captura(False))
    gasto, _p = _tempo(_paginas, captura(True))
    assert gasto < 3 * comum + 3, (gasto, comum)


def test_long_list_of_the_agent_is_still_translated():
    """The kernel taint list joins sentences with "; ", some with "; " inside."""
    i18n.definir(i18n.EN)
    frase = "limite de tentativas do endereco"
    assert i18n.frase_com_dado("; ".join([frase] * 40)) == "; ".join([i18n.t(frase)] * 40)


def _mudaria(texto, idioma):
    """True when the translation of the page changes this text, without the mark."""
    seguro = html.escape(texto, quote=True)
    return html.unescape(i18n.traduzir_html("<td>%s</td>" % seguro, idioma)) != "<td>%s</td>" % texto \
        or i18n.frase_com_dado(texto, idioma) != texto


def _textos_do_catalogo():
    """Every key, and every template with its values filled in."""
    for d in (i18n.INGLES, i18n.PORTUGUES, i18n.ROTULOS_EM_INGLES, i18n.FRASES_EM_INGLES):
        for chave in d:
            if "%" not in chave:
                yield chave
            elif "\n" not in chave:
                for valor in ("valor", "de; um", "administrador"):
                    yield re.sub("%[sd]", lambda m: valor if m.group(0) == "%s" else "7", chave)
    for uso in i18n._usos_dos_requisitos():
        yield uso


@pytest.mark.parametrize("idioma", IDIOMAS)
def test_nothing_of_the_catalogue_passes_without_the_mark(idioma):
    """esc() compares only the ends of the templates: what the page would change must have the mark."""
    i18n.definir(idioma)
    vistos, sem_marca = 0, []
    for original in _textos_do_catalogo():
        for base in {original, i18n.t(original, i18n.PT)}:
            for texto in (base, "- " + base + ":", "[" + base, " ".join(base.split()) + "; " + base):
                if "&#0" in i18n.esc(texto):
                    vistos += 1
                elif _mudaria(texto, idioma):
                    sem_marca.append(texto)
    assert vistos > 10000
    assert not sem_marca, sem_marca[:20]


def test_common_values_do_not_carry_the_mark():
    """The mark only goes where the catalogue could act, or the page would grow for nothing."""
    i18n.definir(i18n.EN)
    for valor in ("root", "/usr/sbin/sshd -D", "python3 -m http.server 8000", "192.0.2.7:443", "debian138",
                  "sleep 1000", "/usr/lib/systemd/systemd-journald"):
        assert i18n.esc(valor) == valor
