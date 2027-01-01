# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_contexto_de_seguranca_no_idioma.py
# DESCRIPTION: [F-508] The security context of a process (SELinux, AppArmor or none)
#              in the language of the report. Until 2026-12-23 the labels and their
#              hints were fixed in English and showed in English on the Portuguese report.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import html

import pytest

from src.core import i18n
from src.exporters.html_report import _format_security_context

CASOS = ("unconfined", "", "system_u:system_r:sshd_t:s0-s0:c0.c1023", "/usr/sbin/cupsd (enforce)", "outro")


@pytest.fixture
def idioma():
    anterior = i18n.atual()
    yield i18n.definir
    i18n.definir(anterior)


@pytest.mark.parametrize("ctx", CASOS)
def test_em_portugues_sem_ingles(idioma, ctx):
    """FAILS on d869d06: "[None] No SELinux Context", "Empty", "User : Role", "Name (Mode)", "[Custom/Other]"."""
    idioma("pt-BR")
    texto = _format_security_context(ctx)
    for ingles in ("No SELinux", "mandatory access", "Empty", "User : Role", "Name (Mode)", "Custom/Other"):
        assert ingles not in texto, (ctx, ingles)


@pytest.mark.parametrize("ctx", CASOS)
def test_em_ingles_sem_portugues(idioma, ctx):
    idioma("en")
    texto = _format_security_context(ctx)
    for portugues in ("Sem contexto", "obrigat", "vazio", "Usu", "Nome (Modo)", "[Outro]"):
        assert portugues not in texto, (ctx, portugues)


def test_rotulos_no_ingles_conhecido(idioma):
    idioma("en")
    assert "[None] No SELinux Context / No AppArmor Confinement" in _format_security_context("unconfined")
    assert "(empty)" in _format_security_context("")
    assert "[Custom/Other]" in _format_security_context("outro")
    idioma("pt-BR")
    assert "[Nenhum] Sem contexto SELinux / sem confinamento AppArmor" in _format_security_context("unconfined")
    assert "Usu\xe1rio : Papel : Tipo : N\xedvel" in html.unescape(_format_security_context("a:b:c:d"))
