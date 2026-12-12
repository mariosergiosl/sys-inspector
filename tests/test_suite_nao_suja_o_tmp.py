# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_suite_nao_suja_o_tmp.py
# DESCRIPTION: Locks the redirection of the suite temporary files to a session folder.
#
# WHY: Measured on 2026-10-10 on the test VM: each suite run left about 430 tmpXXXX directories in /tmp, and there were
# already 16833 since August (F-273). conftest now redirects tempfile to a session folder, deleted at the end when the
# suite
# passes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import sys
import tempfile

import pytest


def test_mkdtemp_cai_na_pasta_da_sessao():
    """FAILS ON THE PREVIOUS VERSION: mkdtemp landed directly in the host /tmp."""
    sessao = os.path.realpath(tempfile.gettempdir())
    assert os.path.basename(sessao).startswith("si-pytest-"), sessao
    d = tempfile.mkdtemp()
    assert os.path.realpath(d).startswith(sessao + os.sep)


def test_o_desvio_vale_antes_da_coleta():
    """
    The chaos test creates its directory in the class body, while the module is imported: the redirection must exist
    before
    that. It uses the module the collection already loaded; importing again would create the directory now, with the
    redirection already done, and the test would pass even without it holding during collection.
    """
    carregados = [m for n, m in list(sys.modules.items())
                  if n.split(".")[-1] == "test_chaos_failure_reporting"]
    if not carregados:
        pytest.skip("rodar junto com tests/test_chaos_failure_reporting.py")
    t = carregados[0]
    sessao = os.path.realpath(tempfile.gettempdir())
    assert os.path.basename(sessao).startswith("si-pytest-"), sessao
    assert os.path.realpath(t._Daemon.CHAOS_LOG_DIR).startswith(sessao + os.sep)


def test_tmp_path_do_pytest_fica_fora_da_pasta_da_sessao(tmp_path):
    """
    FAILS ON THE FIRST VERSION OF THE FIX: with the pytest folder inside the session folder, deleted before its own
                                           cleanup,
    every run ended with FileNotFoundError in pytest-of-root.
    """
    sessao = os.path.realpath(tempfile.gettempdir())
    assert not os.path.realpath(str(tmp_path)).startswith(sessao + os.sep)
