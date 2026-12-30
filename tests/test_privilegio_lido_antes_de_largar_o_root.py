# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_privilegio_lido_antes_de_largar_o_root.py
# DESCRIPTION: Capabilities read while a process was root are not charged to the user it became.
#
# WHY: On 2026-12-30 a lab capture had a High finding for "chronyc reload sources": the program starts as root
#      and gives root up at once. The capabilities had been read before the change and the user after it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.collectors import process_security as P
from src.collectors import process_tree
from src.core import forma_da_captura

TODAS = "000001ffffffffff"
TITULO = "Non-root process holds high-impact capabilities"


def _status(real, efetivo, caps):
    return "Uid:\t%d\t%d\t%d\t%d\nCapEff:\t%s\n" % (real, efetivo, efetivo, efetivo, caps)


def _achados(uid, seg, **campos):
    proc = dict(campos, uid=uid, cmd="/opt/x/programa", seguranca=seg)
    return [a for a in P.collect_process_security({"10": proc}) if a.title.startswith(TITULO)]


def test_reading_of_root_is_not_charged_to_the_user():
    assert _achados(985, P.ler_status_seguranca(_status(0, 0, TODAS)), foi_root=True) == []


@pytest.mark.parametrize("campos", [{}, {"foi_root": True, "virou_root": True}])
def test_common_user_that_became_root_is_still_a_finding(campos):
    """The user of a service reaches root before /proc is read, and may give it up afterwards."""
    achado, = _achados(33, P.ler_status_seguranca(_status(0, 0, TODAS)), **campos)
    assert achado.severity == "High" and achado.evidence["uid_efetivo"] == 0


@pytest.mark.parametrize("efetivo", [985, 0])
def test_reading_of_the_user_is_still_a_finding(efetivo):
    """Kept capabilities, and a setuid program (real user common, effective root)."""
    achado, = _achados(985, P.ler_status_seguranca(_status(985, efetivo, TODAS)))
    assert achado.severity == "High"


def test_capture_without_the_field_behaves_as_before():
    seg = P.ler_status_seguranca(_status(985, 985, TODAS))
    del seg["uid_real"]
    assert len(_achados(985, seg)) == 1


@pytest.fixture
def _arvore(monkeypatch):
    """A tree whose process 4242 was read as root; the text of the next reading is set by the test."""
    atual = {"texto": _status(0, 0, TODAS)}
    monkeypatch.setattr(P, "_le", lambda caminho, binario=False: atual["texto"] if caminho.endswith("/status") else None)
    arvore = process_tree.ProcessTree()
    arvore.add_or_update(4242, 1, "/opt/x/programa", 0, 120)
    assert arvore.nodes[4242].seguranca["uid_real"] == 0
    return arvore, atual


@pytest.mark.parametrize("depois, achados", [
    (_status(985, 985, "0" * 16), 0),      # gave everything up
    (None, 0),                             # already ended
    (_status(985, 985, TODAS), 1),         # kept the capabilities on purpose
])
def test_process_that_leaves_root(_arvore, depois, achados):
    arvore, atual = _arvore
    atual["texto"] = depois
    arvore.add_or_update(4242, 1, "programa", 985, 120, troca_identidade=False)
    no = arvore.nodes[4242]
    assert no.uid == 985 and no.foi_root
    assert len(_achados(no.uid, no.seguranca, foi_root=no.foi_root)) == achados
    if not achados:
        assert no.seguranca["uid_efetivo"] == 0      # still the evidence of the root it was


@pytest.mark.parametrize("passos", [[33], [33, 0, 33]])
def test_tree_of_a_service_that_reaches_root(monkeypatch, passos):
    monkeypatch.setattr(P, "_le", lambda caminho, binario=False:
                        _status(0, 0, TODAS) if caminho.endswith("/status") else None)
    arvore = process_tree.ProcessTree()
    for uid in passos:
        arvore.add_or_update(4242, 1, "/opt/x/programa", uid, 120, troca_identidade=False)
    no = arvore.nodes[4242]
    campos = {nome: getattr(no, nome, False) for nome in ("foi_root", "virou_root")}
    assert len(_achados(no.uid, no.seguranca, **campos)) == 1


def test_the_server_accepts_the_field():
    captura = {"processes": {"10": {"pid": 10, "foi_root": True, "virou_root": True,
                                    "seguranca": P.ler_status_seguranca(_status(985, 0, TODAS))}}}
    forma_da_captura.sanear_captura(captura)
    processo = captura["processes"]["10"]
    assert processo["seguranca"]["uid_real"] == 985 and processo["foi_root"] and processo["virou_root"]
    assert "invalid_fields" not in processo
