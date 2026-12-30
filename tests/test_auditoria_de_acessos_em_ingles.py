# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_auditoria_de_acessos_em_ingles.py
# DESCRIPTION: [F-847] Every action, result and reason that the server writes in the access
#              record has a translation for the English screen.
#
# WHY: Until 2026-12-30 the English access screen showed 30 of them in Portuguese ("usuario
#      desativado", "senha atual errada"). The check of the screens only had the few actions
#      that its own database produced; this one reads the calls in the source.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import glob
import html
import io
import os

import pytest

from src.core import i18n

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHAMADAS = ("registrar", "_registrar", "_registrar_acesso")
# The same word in the two languages, and formats that hold only names and numbers.
IGUAIS = {"ok", "login", "logout", "oidc", "%s (%d)", "%s (%s)", "%s: %s", "%s: %s -> %s", "%s: %s -> %s%s"}


def _textos(no):
    """Fixed texts that an argument may hold (constant, conditional, "or", % with a conditional)."""
    valor = getattr(no, "value", getattr(no, "s", None))
    if isinstance(valor, str):
        return [valor]
    if isinstance(no, ast.IfExp):
        return _textos(no.body) + _textos(no.orelse)
    if isinstance(no, ast.BoolOp):
        return [x for v in no.values for x in _textos(v)]
    if isinstance(no, ast.BinOp) and isinstance(no.op, ast.Mod):
        modelo = _textos(no.left)
        if modelo and isinstance(no.right, ast.IfExp):
            return [modelo[0] % x for x in _textos(no.right)]
        return modelo
    return []


def _registrados():
    achados = set()
    for caminho in glob.glob(os.path.join(RAIZ, "src", "controllers", "*.py")) + [
            os.path.join(RAIZ, "src", "core", "autenticacao.py")]:
        with io.open(caminho, encoding="utf-8") as f:
            arvore = ast.parse(f.read())
        for no in ast.walk(arvore):
            if isinstance(no, ast.Call) and getattr(no.func, "attr", getattr(no.func, "id", "")) in CHAMADAS:
                argumentos = list(no.args) + [k.value for k in no.keywords if k.arg in ("acao", "detalhe", "resultado")]
                achados.update(x for a in argumentos for x in _textos(a) if x)
            if isinstance(no, ast.Assign) and getattr(no.targets[0], "id", "") == "motivo" and \
                    caminho.endswith("autenticacao.py"):
                achados.update(_textos(no.value))
    return achados


def test_every_recorded_text_has_english():
    """FAILS on 8b4ce92 with 30 texts."""
    textos = _registrados()
    assert len(textos) > 40 and "usuario desativado" in textos and "travado" in textos
    assert sorted(x for x in textos - IGUAIS if x not in i18n.INGLES) == []


@pytest.mark.parametrize("idioma, esperado", [(i18n.EN, "serial 4f2a"), (i18n.PT, "s\xe9rie 4f2a")])
def test_serial_of_the_certificate_in_the_language(idioma, esperado, tmp_path, monkeypatch):
    from src.controllers import painel_acesso
    from src.core.acessos import RegistroDeAcessos
    corpos = []

    class Ctl(object):
        acessos = RegistroDeAcessos(str(tmp_path / "a.db"))

    class H(object):
        path = "/admin/acessos"

        def _pagina(self, titulo, corpo, voltar="/"):
            return corpo
    Ctl.acessos.registrar("agente x", "192.0.2.1", "", "registro de agente", None, None, tipo="autenticacao",
                          resultado="ok", detalhe="serie 4f2a")
    monkeypatch.setattr(painel_acesso, "_html", lambda h, cod, corpo: corpos.append(corpo))
    i18n.definir(idioma)
    try:
        painel_acesso.tela_acessos(H(), Ctl(), {"perfil": "admin", "usuario": "a"})
        assert "<td>%s</td>" % esperado in html.unescape(i18n.traduzir_html(corpos[0]))
    finally:
        i18n.definir(i18n.PT)
