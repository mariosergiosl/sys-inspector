# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_cenario_devolve_o_ld_so_preload.py
# DESCRIPTION: [F-846] The test scenario plants its own library in /etc/ld.so.preload and gives
#              the file back at the end. When a second scenario started while the first one was
#              still running, it kept the library of the first as if it were the content of the
#              host, and gave it back after removing the library: every program of the host then
#              complained of a missing file. Seen on 2026-12-30, with two requests in a row.
#
#              The two blocks of the script run here with the paths in a temporary folder.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import subprocess

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLANTADA = "/usr/local/lib/libchaosprobe.so"


def _blocos():
    with open(os.path.join(RAIZ, "tools", "chaos_maker.sh"), encoding="utf-8") as f:
        fonte = f.read()
    planta = re.search(r'^( *)if gcc -shared -fPIC -o /usr/local/lib/libchaosprobe\.so.*?^\1fi$', fonte, re.S | re.M)
    limpa = re.search(r'^    if \[ -f "\$\{TEMP_DIR\}/preload_plantado" \]; then.*?^    fi$', fonte, re.S | re.M)
    assert planta and limpa
    return planta.group(0), limpa.group(0)


def _roda(pasta, bloco, trabalho, antes=""):
    os.makedirs(os.path.join(pasta, trabalho), exist_ok=True)
    # sed gets the line in single quotes and as an expression.
    bloco = bloco.replace("'\\#^" + PLANTADA.replace(".", "\\.") + "$#d'", '"\\\\#^$P/lib.so\\$#d"')
    bloco = bloco.replace("/etc/ld.so.preload", "$P/preload").replace(PLANTADA, "$P/lib.so")
    script = ('P="%s"; TEMP_DIR="$P/%s"\ngcc() { : > "$P/lib.so"; }\ncleaned() { :; }\ndetail() { :; }\n'
              'log_msg() { :; }\n%s\n%s\n' % (pasta, trabalho, antes, bloco))
    subprocess.check_call(["bash", "-c", script])


def _conteudo(pasta):
    caminho = os.path.join(pasta, "preload")
    if not os.path.exists(caminho):
        return None
    with open(caminho) as f:
        return f.read()


@pytest.mark.parametrize("do_host", [None, "/usr/lib/libdohost.so\n"])
@pytest.mark.parametrize("primeiro_a_terminar", ["um", "dois"])
def test_two_scenarios_at_once_give_back_the_file_of_the_host(tmp_path, do_host, primeiro_a_terminar):
    pasta = str(tmp_path)
    if do_host:
        with open(os.path.join(pasta, "preload"), "w") as f:
            f.write(do_host)
    planta, limpa = _blocos()
    _roda(pasta, planta, "um")
    _roda(pasta, planta, "dois")
    ultimo = "dois" if primeiro_a_terminar == "um" else "um"
    _roda(pasta, limpa, primeiro_a_terminar)
    _roda(pasta, limpa, ultimo)
    assert _conteudo(pasta) == do_host
    assert not os.path.exists(os.path.join(pasta, "lib.so"))


@pytest.mark.parametrize("do_host", [None, "/usr/lib/libdohost.so\n"])
def test_one_scenario_gives_back_the_file_of_the_host(tmp_path, do_host):
    pasta = str(tmp_path)
    if do_host:
        with open(os.path.join(pasta, "preload"), "w") as f:
            f.write(do_host)
    planta, limpa = _blocos()
    _roda(pasta, planta, "um")
    assert "lib.so" in _conteudo(pasta)
    _roda(pasta, limpa, "um")
    assert _conteudo(pasta) == do_host


def test_line_that_could_not_be_removed_keeps_the_library(tmp_path):
    """With a full disk the edit fails: the file of the host is not lost, and the library stays with its line."""
    pasta = str(tmp_path)
    with open(os.path.join(pasta, "preload"), "w") as f:
        f.write("/usr/lib/libdohost.so\n")
    planta, limpa = _blocos()
    _roda(pasta, planta, "um")
    _roda(pasta, limpa, "um", antes="sed() { return 4; }")
    assert "/usr/lib/libdohost.so\n" in _conteudo(pasta) and "lib.so\n" in _conteudo(pasta)
    assert os.path.exists(os.path.join(pasta, "lib.so"))
