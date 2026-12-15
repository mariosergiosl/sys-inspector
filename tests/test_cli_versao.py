# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_cli_versao.py
# DESCRIPTION: Version option of the main program (2026-12-15): --version and -V print the version of src/version.py,
# answer before the dependency check (a host without PyYAML still gets the version), work after other options, show in
# --help, and are listed in the command line reference in both languages.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import subprocess
import sys

import pytest

from src.version import __version__

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(RAIZ, "main.py")
ESPERADO = "sys-inspector %s" % __version__


def _rodar(args, env=None):
    """Run main.py with the given arguments and return the completed process."""
    # Python 3.6 (Leap 15.x) has no capture_output nor text in subprocess.run.
    return subprocess.run([sys.executable, MAIN] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, timeout=120, cwd=RAIZ, env=env)


@pytest.mark.parametrize("opcao", ["--version", "-V"])
def test_version_option_prints_the_single_source_version(opcao):
    """[2026-12-15] The program had no version option; the version is the one in src/version.py."""
    r = _rodar([opcao])
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == ESPERADO


def test_version_answers_without_the_dependencies(tmp_path):
    """[2026-12-15] Without PyYAML the program starts the auto-setup; --version must answer before that."""
    falso = tmp_path / "yaml"
    falso.mkdir()
    (falso / "__init__.py").write_text("raise ImportError('yaml missing in this test')\n")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(tmp_path)
    r = _rodar(["--version"], env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.strip() == ESPERADO
    assert "Missing critical modules" not in r.stdout


def test_version_works_after_other_options():
    """[2026-12-15] The parser also knows the option, so it works after --config."""
    r = _rodar(["--config", "conf/inexistente.yaml", "--version"])
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == ESPERADO


def test_help_lists_the_version_option():
    """[2026-12-15] The option shows in --help."""
    r = _rodar(["--help"])
    assert r.returncode == 0, r.stderr
    assert "-V, --version" in r.stdout


@pytest.mark.parametrize("rel", [
    "docs/en/configuration-and-cli-reference.md",
    "docs/pt-BR/referencia-configuracao-e-cli.md",
])
def test_cli_reference_lists_the_version_option(rel):
    """[2026-12-15] The command line reference lists the option."""
    with open(os.path.join(RAIZ, rel), encoding="utf-8") as f:
        assert "| `-V`, `--version` |" in f.read()
