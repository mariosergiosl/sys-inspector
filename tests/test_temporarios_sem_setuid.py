# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_temporarios_sem_setuid.py
# DESCRIPTION: No run of the tests leaves a setuid program in the temporary folder.
#
# WHY: On 2026-12-31 each test host had 6 to 9 setuid copies of root in /tmp, interpreters of
#      Python among them, left by runs without pytest, that failed or that were interrupted.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import signal
import subprocess
import sys

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLANTA = ("import os, sys, tempfile, time\nsys.path.insert(0, %r)\nimport conftest\n"
          "p = os.path.join(tempfile.mkdtemp(), 'copia')\nopen(p, 'w').close()\nos.chmod(p, 0o4755)\n"
          "print(conftest.TMP_DA_SESSAO)\nsys.stdout.flush()\n" % os.path.join(RAIZ, "tests"))

pytestmark = pytest.mark.skipif(os.name != "posix", reason="setuid is of POSIX")


def _roda(codigo, tmp_path, sinal=None):
    p = subprocess.Popen([sys.executable, "-c", PLANTA + codigo], stdout=subprocess.PIPE, universal_newlines=True,
                         env=dict(os.environ, TMPDIR=str(tmp_path)), cwd=RAIZ)
    pasta = p.stdout.readline().strip()
    if sinal:
        p.send_signal(sinal)
    p.stdout.close()
    p.wait()
    assert pasta.startswith(str(tmp_path))
    return pasta


@pytest.mark.parametrize("codigo, sinal", [("", None), ("raise ValueError('x')", None), ("time.sleep(30)", signal.SIGTERM),
                                           ("time.sleep(30)", signal.SIGINT)], ids=["end", "error", "timeout", "ctrl-c"])
def test_run_without_pytest_removes_its_folder(tmp_path, codigo, sinal):
    """FAILS on 05ba0ea: the folder stayed, with the setuid copy."""
    assert not os.path.exists(_roda(codigo, tmp_path, sinal))


def test_folder_kept_after_a_failure_has_no_setuid(tmp_path):
    """FAILS on 05ba0ea: the folder kept to look into the failure had the copy, also the one of tmp_path."""
    (tmp_path / "tests").mkdir()
    with open(os.path.join(RAIZ, "tests", "conftest.py")) as arq:
        (tmp_path / "tests" / "conftest.py").write_text(arq.read().replace(
            "_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))", "_ROOT = %r" % RAIZ))
    (tmp_path / "tests" / "test_x.py").write_text(
        "import os, tempfile\ndef test_x(tmp_path):\n    for d in (str(tmp_path), tempfile.mkdtemp()):\n"
        "        p = os.path.join(d, 'copia')\n        open(p, 'w').close()\n        os.chmod(p, 0o4755)\n    assert 0\n")
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"], cwd=str(tmp_path),
                       env=dict(os.environ, TMPDIR=str(tmp_path), PYTEST_DEBUG_TEMPROOT=str(tmp_path)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert p.returncode == 1, p.stdout
    achados = [os.path.join(r, n) for r, _d, nomes in os.walk(str(tmp_path)) for n in nomes if n == "copia"]
    assert len(achados) == 2 and [oct(os.stat(a).st_mode & 0o7777) for a in achados] == [oct(0o755)] * 2
