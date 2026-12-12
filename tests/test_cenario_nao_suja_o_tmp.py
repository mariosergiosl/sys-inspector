# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_cenario_nao_suja_o_tmp.py
# DESCRIPTION: The pivot_root test of the scenario leaves no directory on the host.
#
# WHY: Measured on 2026-10-10 while cleaning the VMs: 1742 empty tmp.XXXXXXXXXX directories in /tmp of .161, created by
# the probe_pivot_root loop of chaos_maker.sh, which ran "mktemp -d" inside unshare every 6 s (F-277). The test runs the
# actual script, extracted from chaos_maker.sh, with unshare, mount and sleep replaced: no root, no namespace, without
# touching the host, and counts what was left.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import shutil
import subprocess

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHAOS = os.path.join(RAIZ, "tools", "chaos_maker.sh")
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="exige bash")

# Stand-ins. unshare runs the command after "--" without a namespace; mount fails as it would without root; sleep ends
# the
# loop on the third pass.
STUBS = {
    "unshare": "#!/bin/bash\nwhile [ \"$1\" != \"--\" ]; do shift; done\n"
               "shift\nexec \"$@\"\n",
    "mount": "#!/bin/bash\nexit 1\n",
    "sleep": "#!/bin/bash\nN=$(cat \"$CONTA\" 2>/dev/null || echo 0)\n"
             "N=$((N + 1))\necho \"$N\" > \"$CONTA\"\n"
             "[ \"$N\" -ge 6 ] && kill \"$PPID\"\nexit 0\n",
}


def _script_do_pivot():
    """probe_pivot_root.sh exactly as chaos_maker.sh writes it."""
    with io.open(CHAOS, encoding="utf-8") as fh:
        fonte = fh.read()
    inicio = fonte.index('> "${TEMP_DIR}/probe_pivot_root.sh"')
    corpo = fonte[fonte.index("\n", inicio) + 1:]
    return corpo[:corpo.index("\nEOF\n") + 1]


def _grava_lf(caminho, texto):
    """
    Writes with LF. The newline argument of Path.write_text only exists on Python 3.10+, and the suite runs on the
    Python
    3.6 of Leap 15.6.
    """
    with io.open(str(caminho), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(texto)


def _rodar(tmp_path):
    cenario = tmp_path / "chaos_artifacts"
    tmp_do_host = tmp_path / "tmp_do_host"
    stubs = tmp_path / "stubs"
    for d in (cenario, tmp_do_host, stubs):
        d.mkdir()
    for nome, texto in STUBS.items():
        caminho = stubs / nome
        _grava_lf(caminho, texto)
        os.chmod(str(caminho), 0o755)
    script = cenario / "probe_pivot_root.sh"
    _grava_lf(script, _script_do_pivot())
    env = dict(os.environ)
    env["PATH"] = str(stubs) + os.pathsep + env.get("PATH", "")
    env["TMPDIR"] = str(tmp_do_host)
    env["CONTA"] = str(tmp_path / "conta")
    subprocess.run([BASH, str(script)], env=env, timeout=60,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cenario, tmp_do_host, tmp_path / "conta"


def test_o_laco_do_pivot_nao_deixa_diretorio_no_tmp_do_host(tmp_path):
    """FAILS ON 1.4.1: each pass left an empty directory in /tmp."""
    cenario, tmp_do_host, conta = _rodar(tmp_path)
    assert int(conta.read_text().strip()) >= 3, 'the loop never turned'
    assert os.listdir(str(tmp_do_host)) == []
    assert os.listdir(str(cenario)) == ["probe_pivot_root.sh"]


def test_o_pivot_continua_no_script():
    """
    What the test exists to trigger (pivot_root, mount and the namespace) stays in the script: the fix must not remove
    the
    signal.
    """
    script = _script_do_pivot()
    for trecho in ("unshare --mount --fork", "mount -t tmpfs",
                   "pivot_root . raiz_antiga"):
        assert trecho in script
