# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_ci_actions_atuais.py
# DESCRIPTION: CI uses action versions that run on Node.js 24.
#
# WHY: The 1.4.0 CI warned that actions/checkout@v3 and actions/setup-python@v3 run on Node.js 20, being deprecated on
# GitHub (F-270). Checked on 2026-10-11 in the action.yml of each: checkout runs on node24 from v5, setup-python from
# v6.
# CI now uses v7 of both.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MINIMO_NODE24 = {"actions/checkout": 5, "actions/setup-python": 6}


def test_actions_da_ci_rodam_em_node24():
    """REPROVA A 1.4.1: as duas estavam na v3."""
    with io.open(os.path.join(RAIZ, ".github/workflows/ci.yml"),
                 encoding="utf-8") as fh:
        usos = re.findall(r"uses:\s*([\w./-]+)@v(\d+)", fh.read())
    vistos = {nome: int(versao) for nome, versao in usos}
    for nome, minimo in MINIMO_NODE24.items():
        assert nome in vistos, nome
        assert vistos[nome] >= minimo, (nome, vistos[nome])
