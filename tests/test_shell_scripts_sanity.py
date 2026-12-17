# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_shell_scripts_sanity.py
# DESCRIPTION: Every shell script of the repository must be EXECUTABLE on the target: no CR, with a shebang, and
# syntactically valid.
#
# WHY: On 2026-08-20 chaos_maker.sh reached the VM with CRLF line endings. bash does not interpret `\r`: the script died
#      at
# line 81, at the first `{`, without executing ONE line. The chaos command fired from the screen answered "setup nao
# confirmado, capturando mesmo assim", the capture came empty, and the obvious reading was "the tool does not detect",
# when
# the truth is the scene never existed.
#
# chaos_maker is the RULER of detection (D-025): it is what proves that what the tool says it detects, it detects. A
# ruler
# that does not run measures nothing, and worse, it measures zero and looks like an answer.
#
# git was right: `.gitattributes` declares `*.sh text eol=lf` and the INDEX had LF. What reintroduced the CR was a
# Windows
# tool writing to the working copy after the checkout, and the deploy copies the working copy. That is why the test
# looks
# at the file ON DISK, and not at what git stores: the disk is what goes to the VM.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import shutil
import subprocess

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _scripts():
    """Every .sh of the repository, outside directories that are not ours."""
    ignorar = {".git", "__pycache__", "venv", ".venv", "build", "dist"}
    achados = []
    for pasta, subdirs, arquivos in os.walk(RAIZ):
        subdirs[:] = [d for d in subdirs if d not in ignorar]
        for nome in arquivos:
            if nome.endswith(".sh"):
                achados.append(os.path.join(pasta, nome))
    return sorted(achados)


SCRIPTS = _scripts()


def test_existe_pelo_menos_um_script():
    """
    Guard against the test passing vacuously. If the scan stops finding scripts (layout change, bug in the walk), the
    tests
    below would pass without checking anything, which is the worst outcome of a contract test.
    """
    assert SCRIPTS, "nenhum .sh encontrado: a varredura quebrou"
    nomes = [os.path.basename(s) for s in SCRIPTS]
    assert "chaos_maker.sh" in nomes, (
        "o chaos_maker sumiu da varredura, e e justamente o script que motivou "
        "este teste")


@pytest.mark.parametrize("caminho", SCRIPTS, ids=os.path.basename)
def test_sem_carriage_return(caminho):
    r"""
    No CR, anywhere. Checking the line ending is not enough: a stray `\r` in the middle of a line breaks the same way.
    """
    with open(caminho, "rb") as fh:
        conteudo = fh.read()
    assert b"\r" not in conteudo, (
        "%s tem CR. O bash no alvo le isso como comando e o script morre antes "
        "de rodar. Converter para LF: "
        "python -c \"p='%s';d=open(p,'rb').read();"
        "open(p,'wb').write(d.replace(b'\\r\\n',b'\\n'))\""
        % (os.path.relpath(caminho, RAIZ), os.path.relpath(caminho, RAIZ)))


@pytest.mark.parametrize("caminho", SCRIPTS, ids=os.path.basename)
def test_tem_shebang(caminho):
    """Without a shebang the script depends on whoever invokes it, and that changes per host."""
    with io.open(caminho, encoding="utf-8", errors="replace") as fh:
        primeira = fh.readline()
    assert primeira.startswith("#!"), (
        "%s nao comeca com shebang" % os.path.relpath(caminho, RAIZ))


@pytest.mark.skipif(shutil.which("bash") is None,
                    reason="bash ausente neste host")
@pytest.mark.parametrize("caminho", SCRIPTS, ids=os.path.basename)
def test_sintaxe_valida(caminho):
    r"""
    `bash -n` reads the whole script without executing anything. It is exactly the check that would have caught the
    CRLF: the
    error that appeared on the VM was "syntax error near unexpected token `$'{\r''".
    """
    r = subprocess.run(["bash", "-n", caminho],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert r.returncode == 0, (
        "%s nao passa em `bash -n`:\n%s"
        % (os.path.relpath(caminho, RAIZ),
           r.stdout.decode("utf-8", "replace")))


@pytest.mark.skipif(shutil.which("bash") is None,
                    reason="bash ausente neste host")
def test_chaos_maker_responde_a_help():
    """
    The ruler must RUN, and not only pass the syntax checker. `--help` is the cheapest proof of that: it exercises
    argument
    parsing, the functions declared up to there and the output, without planting any artifact on the host running the
    test.
    """
    script = os.path.join(RAIZ, "tools", "chaos_maker.sh")
    r = subprocess.run(["bash", script, "--help"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=30)
    saida = r.stdout.decode("utf-8", "replace")
    assert r.returncode == 0, "chaos_maker --help falhou:\n%s" % saida
    assert saida.strip(), 'chaos_maker --help printed nothing'


@pytest.mark.skipif(shutil.which("bash") is None,
                    reason="bash ausente neste host")
def test_chaos_maker_declara_o_marcador_de_pronto():
    """
    The daemon waits for an EXACT string in the log to know the scene is up. If the script stops printing it, or
    changes the
    text, the wait never ends and every round becomes a failure. Two sources of the same fact: here they are tied
    together.
    """
    # The constant is READ FROM THE SOURCE, and not imported: daemon_controller pulls the eBPF engine, which requires
    # bcc,
    # missing on Windows and on any host without a Linux kernel. A contract between two text files should not require a
    # kernel
    # module to be checked.
    controlador = os.path.join(RAIZ, "src", "controllers",
                               "daemon_controller.py")
    with io.open(controlador, encoding="utf-8", errors="replace") as fh:
        py = fh.read()
    achado = re.search(r'CHAOS_READY_MARK\s*=\s*["\'](.+?)["\']', py)
    assert achado, 'CHAOS_READY_MARK not found in daemon_controller.py'
    marcador = achado.group(1)

    script = os.path.join(RAIZ, "tools", "chaos_maker.sh")
    with io.open(script, encoding="utf-8", errors="replace") as fh:
        fonte = fh.read()
    assert marcador in fonte, (
        "o chaos_maker nao imprime mais o marcador %r que o daemon espera; "
        "a espera do cenario nunca terminaria e toda rodada viraria falha"
        % marcador)
