# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_tipo_da_coleta_na_barra.py
# DESCRIPTION: Locks the capture type on the report navigation bar (F-255).
#
# WHY: Requested on 2026-10-09, while evaluating 1.3.1: after running the test scenario on .161, the scenario capture
# (17:36:33, 284 processes) looked the same as its neighbors, with one capture every ~40 s. The agent records the type
# (complete, scenario, idle) and the type reaches the server database, but no screen showed it: get_history did not even
# return it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile
import time

import pytest

from src.core import i18n

from src.core.database import (DatabaseManager, CAPTURE_IDLE, CAPTURE_FULL,
                               CAPTURE_CHAOS)


def _controlador():
    """Server module; requires pwd (Linux), like the other bar tests."""
    return pytest.importorskip(
        "src.controllers.server_controller",
        reason="o controlador importa process_tree, que exige pwd (Linux)")


def _nav(escolhido_id, historico):
    """Chama _navegacao_de_capturas sem subir a pilha HTTP."""
    mod = _controlador()

    class _Portador(object):
        _navegacao_de_capturas = mod.ServerHTTPHandler._navegacao_de_capturas

    return _Portador()._navegacao_de_capturas("uuid-x", {"id": escolhido_id},
                                              historico)


def test_get_history_devolve_o_tipo_da_captura():
    """
    FAILS ON THE PREVIOUS VERSION: get_history did not bring capture_type, and the bar had nowhere to get the type
                                   from.
    """
    d = tempfile.mkdtemp()
    db = DatabaseManager(db_path=os.path.join(d, "t.db"), max_snapshots=100)
    db.insert_snapshot({"x": 1}, agent_uuid="a", capture_type=CAPTURE_CHAOS)
    time.sleep(0.02)
    db.insert_snapshot({"x": 2}, agent_uuid="a", capture_type=CAPTURE_FULL)
    tipos = [r["capture_type"] for r in db.get_history(0, time.time() + 10)]
    assert tipos == [CAPTURE_FULL, CAPTURE_CHAOS]


def test_a_barra_diz_que_a_captura_e_de_cenario():
    """FAILS ON THE PREVIOUS VERSION: the scenario capture could not be told apart."""
    historico = [{"id": 3, "capture_type": "full"},
                 {"id": 2, "capture_type": "chaos"},
                 {"id": 1, "capture_type": "full"}]
    html = _nav(2, historico)
    assert "cenario de teste" in html
    assert 'class="tipo-captura"' in html


def test_a_barra_diz_que_a_captura_e_completa_ou_ociosa():
    historico = [{"id": 2, "capture_type": "idle"},
                 {"id": 1, "capture_type": "full"}]
    assert ">ociosa<" in _nav(2, historico)
    assert ">completa<" in _nav(1, historico)


def test_captura_unica_tambem_diz_o_tipo():
    """Without arrows, the count is still stated, and so is the type (D-020)."""
    html = _nav(1, [{"id": 1, "capture_type": "chaos"}])
    assert "captura 1 de 1" in html
    assert "cenario de teste" in html


def test_tipo_ausente_nao_vira_completa():
    """
    A capture recorded before the column existed: say it was not recorded, never assume 'complete' (D-020, three
    states).
    """
    html = _nav(1, [{"id": 1, "capture_type": None}, {"id": 0}])
    assert "tipo nao registrado" in html
    assert ">completa<" not in html


def test_tipo_desconhecido_aparece_e_nao_injeta_html():
    """
    A type this version does not know appears by name, with a warning, instead of vanishing; and the name goes through
    a
    filter before entering the HTML.
    """
    html = _nav(1, [{"id": 1, "capture_type": "<script>x"}])
    assert "<script>" not in html
    assert "scriptx" in html
    assert "desconhecido" in html


def test_a_seta_avisa_o_tipo_da_vizinha():
    """Decide before clicking: the arrow says which capture type it leads to."""
    historico = [{"id": 3, "capture_type": "full"},
                 {"id": 2, "capture_type": "full"},
                 {"id": 1, "capture_type": "chaos"}]
    html = _nav(2, historico)
    # On 2026-12-22 the label started going through t(), so the arrow is in the screen
    # language (in pt-BR, with the accents of the catalogue).
    assert "mais antiga que esta (%s)" % i18n.t("cenario de teste") in html
    assert "mais recente que esta (%s)" % i18n.t("completa") in html


def test_todo_tipo_gravado_tem_rotulo_na_barra():
    """
    Collision between the agent/database and the screen: a new type in database.py without a label here would appear
    as
    'unknown'. Contract read from the code.
    """
    mod = _controlador()
    # 2026-12-01 (AUD-117): escalation capture with its own type.
    from src.core.database import CAPTURE_TYPES
    assert set(mod._TIPOS_DE_CAPTURA) == set(CAPTURE_TYPES) >= {
        CAPTURE_IDLE, CAPTURE_FULL, CAPTURE_CHAOS}
