# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_idioma_da_tela_hosts_e_layout_1280.py
# DESCRIPTION: Language of the Hosts screen texts, accents of the report prose,
#              the 1280px layout and the leftover Portuguese comments.
#
#              AUD-225: cadence, agent state, importance tags and the SCAP
#              content requirement were Portuguese on the English screen.
#              AUD-226: the Hosts table summed 1730px of fixed columns and the
#              page scrolled sideways at 1280x800.
#              AUD-227: Portuguese comments left after the en-US pass.
#              AUD-228: English labels on the Portuguese screen, two wrong
#              accents and report prose without accents.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

import pytest

from src.core import i18n
from src.core.i18n import acentuar, definir, t, traduzir_html

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ler(*partes):
    """Source file text."""
    return io.open(os.path.join(RAIZ, *partes), encoding="utf-8").read()


@pytest.fixture
def ingles():
    """Request in English, back to Portuguese afterwards."""
    definir("en")
    yield
    definir("pt-BR")


def test_cadence_and_age_in_english(ingles):
    from src.controllers.server_controller import _human_age
    assert _human_age(18) == "18s ago"
    assert t("em %s") % "11s" == "in 11s"
    assert t("atrasado %s") % "2s" == "late 2s"
    assert t("ciclo %ss") % 30 == "cycle 30s"
    assert t("falou ha %s") % "18s" == "talked 18s ago"


def test_age_in_portuguese_has_no_english():
    from src.controllers.server_controller import _human_age
    definir("pt-BR")
    assert _human_age(27) == u"há 27s"
    assert "ago" not in t("falou ha %s")


def test_importance_tags_in_the_request_language(ingles):
    from src.controllers.server_controller import _rotulo_etiqueta
    assert [_rotulo_etiqueta("criticidade", v) for v in ("baixa", "media", "alta", "critica")] \
        == ["low", "medium", "high", "critical"]
    # Free text tags are data and never change.
    assert _rotulo_etiqueta("dono", "alta") == "alta"


def test_scap_content_name_in_english(ingles):
    from src.controllers.server_controller import _nome_da_coleta
    texto = t("%s: %s instalado") % ("OpenSCAP", _nome_da_coleta("conteudo-scap"))
    assert texto == "OpenSCAP: SCAP content installed"


def test_hosts_screen_has_no_hardcoded_portuguese_cadence():
    codigo = _ler("src", "controllers", "server_controller.py")
    assert 'proximo = "em %s"' not in codigo
    assert 'proximo = "atrasado %s"' not in codigo
    assert ">falou ha %s</div>" not in codigo


def test_hosts_headers_in_portuguese():
    from src.controllers.server_controller import _traduz_cabecalhos_da_manager
    definir("pt-BR")
    html = ('<th>Ultimo contato<span class="col-grip"></span></th>'
            '<th>Tempo ligado<span class="col-grip"></span></th><th>Acao</th>')
    saida = _traduz_cabecalhos_da_manager(html)
    assert u"Último contato" in saida and u"Ação</th>" in saida
    assert "Last Seen" not in saida and ">Action<" not in saida


def test_hosts_headers_in_english(ingles):
    from src.controllers.server_controller import _traduz_cabecalhos_da_manager
    html = '<th>Tempo ligado<span class="col-grip"></span></th><th>Acao</th>'
    saida = _traduz_cabecalhos_da_manager(html)
    assert ">Uptime<" in saida and ">Action</th>" in saida


@pytest.mark.parametrize("ingles_txt,portugues", [
    ("DONE", u"CONCLUÍDO"), ("FAILED", "FALHOU"), ("Findings", "Achados"),
    ("Processes", "Processos"), ("Priority", "Prioridade"), ("Filters", "Filtros"),
    ("Critical", u"Crítica"), ("Negligible", u"Desprezível")])
def test_english_labels_on_the_portuguese_screen(ingles_txt, portugues):
    definir("pt-BR")
    assert traduzir_html("<span>%s</span>" % ingles_txt) == "<span>%s</span>" % portugues


def test_english_labels_stay_in_english(ingles):
    assert traduzir_html("<span>DONE</span>") == "<span>DONE</span>"


def test_two_wrong_accents_fixed():
    fonte = _ler("src", "core", "i18n.py")
    assert "\\u00e9ste relat" not in fonte and "\\u00e9sta instalado" not in fonte
    assert i18n.PORTUGUES["O que este relatorio nao mede ou mediu em parte"].startswith("O que este ")


def test_report_prose_gets_accents_only_in_portuguese():
    assert acentuar("Mes atual; Parametros nao lidos", "pt-BR") == \
        u"Mês atual; Parâmetros não lidos"
    assert acentuar("Mes atual", "en") == "Mes atual"
    # Whole words only: a host name containing a word is not touched.
    assert acentuar("naoexiste-host", "pt-BR") == "naoexiste-host"


def test_report_renderer_applies_accents():
    codigo = _ler("src", "reports", "saidas.py")
    assert "return acentuar(traduzir_frase(texto))" in codigo


def test_timeline_one_host_is_singular():
    codigo = _ler("src", "core", "calendario.py")
    assert codigo.count('" &middot; %d host" if len(r["hosts"]) == 1') == 2


def test_hosts_columns_fit_1280():
    codigo = _ler("src", "controllers", "server_controller.py")
    bloco = codigo.split("@media (max-width: 1400px)")[1].split("}}")[0]
    larguras = [int(x) for x in re.findall(r"--m-w-\w+: (\d+)px", bloco)]
    assert len(larguras) == 9
    # 1280 minus the scrollbar (about 15px) and the body margin (16px).
    assert sum(larguras) <= 1249


def test_menu_is_tighter_on_narrow_screens():
    from src.exporters.estilo_comum import CSS_MENU
    assert "@media (max-width:1700px){.si-menu{gap:2px;padding:0 8px}" in CSS_MENU
    assert "@media (max-width:1400px){.si-menu{gap:0;padding:0 4px}.si-menu .navlink{padding:3px 2px}}" in CSS_MENU


@pytest.mark.parametrize("arquivo", [
    ("src", "version.py"), ("src", "collectors", "process_tree.py")])
def test_leftover_comments_are_ascii_english(arquivo):
    texto = _ler(*arquivo)
    comentarios = [l for l in texto.splitlines() if l.lstrip().startswith("#")]
    assert all(ord(c) < 128 for l in comentarios for c in l)
    assert not any(re.search(r"\b(versao|cabecalho|Papeis)\b", l) for l in comentarios)
