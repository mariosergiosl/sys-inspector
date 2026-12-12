# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/conftest.py
# DESCRIPTION: Shared pytest configuration. Makes 'import src...' work from the repository root, wherever pytest is
# invoked from.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# [F-273] Suite temporaries in a single folder, removed when the suite passes.
# Measured on 2026-10-10 on the test VM: each run left about 430 tmpXXXX directories in /tmp (a t.db database and an
# .agent_id in each), because the tests use tempfile.mkdtemp without cleaning up; there were already 16833 since August.
# This file is imported before collection, so the redirect also catches mkdtemp called in a class body. On failure the
# folder stays, for investigation.
# pytest's own tmp_path stays OUTSIDE the redirect: it cleans its folder at shutdown, after this file, and with that
# folder inside the session folder it complained of FileNotFoundError at the end of every run. pytest already keeps only
# its last three runs.
os.environ.setdefault("PYTEST_DEBUG_TEMPROOT", tempfile.gettempdir())
TMP_DA_SESSAO = tempfile.mkdtemp(prefix="si-pytest-")
tempfile.tempdir = TMP_DA_SESSAO


def pytest_sessionfinish(session, exitstatus):
    """Removes the session temporaries if the suite passed; otherwise says where they are."""
    tempfile.tempdir = None
    if exitstatus == 0:
        shutil.rmtree(TMP_DA_SESSAO, ignore_errors=True)
    else:
        sys.stderr.write("\n[conftest] temporarios mantidos em %s\n"
                         % TMP_DA_SESSAO)
