# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_packaging.py
# DESCRIPTION: Each role installs only what the role uses.
#
# Measured on a deployed host: installing the agent on the gateway brought twelve web server packages (Flask, Jinja2,
# Werkzeug, Babel and chain) to a host under inspection that would never use them, while the server was forced to
# install
# bcc and kernel headers it never loaded.
#
# The actual cost is not disk: it is attack surface added where no function justifies it, precisely by the tool that
# exists
# to reduce it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

import pytest

SPEC = "sys-inspector.spec"
SETUP = "setup.py"


@pytest.fixture(scope="module")
def spec():
    return io.open(SPEC, encoding="utf-8").read()


def _bloco_do_pacote(spec, nome):
    """Excerpt of the .spec between the declaration of one subpackage and the next."""
    # Concatenation, not formatting: "%package" starts with %p, and the Python % operator would try to interpret it as a
    # format
    # specifier.
    inicio = spec.index("%package " + nome)
    resto = spec[inicio + 1:]
    fim = resto.find("%package")
    if fim == -1:
        fim = resto.find("%prep")
    return resto[:fim]


# ------------------------------------------------------------------------------
# A DIVISAO
# ------------------------------------------------------------------------------
def test_the_two_roles_exist(spec):
    """[2026-12-12] Agent and server; the test scenario ships with the agent."""
    for papel in ("agent", "server"):
        assert "%%package %s" % papel in spec
    assert "%package scenarios" not in spec


def test_the_inspected_host_gets_no_web_server(spec):
    """
    The agent runs on the machine under investigation. A web server there is attack surface without a function, added
    by
    the security tool itself.
    """
    bloco = _bloco_do_pacote(spec, "agent")
    assert "Flask" not in bloco


def test_the_server_needs_no_kernel_probes(spec):
    """
    Server mode runs without bcc, and that was already validated in the lab: one of the lab hosts ran as a server for
    days
    without the module installed.
    """
    bloco = _bloco_do_pacote(spec, "server")
    assert "bcc" not in bloco
    assert "kernel-devel" not in bloco


def test_the_agent_gets_what_collection_requires(spec):
    bloco = _bloco_do_pacote(spec, "agent")
    assert "python3-bcc" in bloco
    assert "kernel-devel" in bloco


def test_the_base_carries_only_what_every_role_needs(spec):
    """Cryptography and configuration reading serve all three roles; web and kernel probes do not."""
    base = spec.split("%package")[0]
    assert "python3-cryptography" in base
    assert "python3-PyYAML" in base
    assert "python3-Flask" not in base
    assert "python3-bcc" not in base


def test_every_subpackage_depends_on_the_base(spec):
    """Without this the versions could diverge between the installed packages."""
    for papel in ("agent", "server"):
        bloco = _bloco_do_pacote(spec, papel)
        assert "Requires:       %{name} = %{version}-%{release}" in bloco


# ------------------------------------------------------------------------------
# THE TEST SCENARIO
# ------------------------------------------------------------------------------
def test_the_scenario_ships_with_the_agent(spec):
    """
    [2026-12-12] The test scenario is installed with every agent: it is run at least once per host to measure what
    the collection sees. The agent replaces the former scenarios package on upgrade.
    """
    agente = spec.split("%files agent")[1].split("%files server")[0]
    assert "%{_bindir}/chaos_maker.sh" in agente
    bloco = _bloco_do_pacote(spec, "agent")
    assert "Provides:       %{name}-scenarios = %{version}-%{release}" in bloco
    assert "Obsoletes:      %{name}-scenarios < %{version}-%{release}" in bloco
    base = spec.split("%files\n")[1].split("%files agent")[0]
    assert "chaos_maker.sh" not in base


# ------------------------------------------------------------------------------
# A SINGLE VERSION
# ------------------------------------------------------------------------------
def test_the_version_has_a_single_source():
    """
    The version was repeated in setup.py, in the .spec and in each header, and had already diverged into five values
    at the
    same time. In a forensic report the version identifies the code that produced the analysis: wrong, it compromises
    reproduction.
    """
    conteudo = io.open(os.path.join("src", "version.py"), encoding="utf-8").read()
    assert "__version__" in conteudo

    setup = io.open(SETUP, encoding="utf-8").read()
    assert "_version['__version__']" in setup
    assert not re.search(r"version\s*=\s*['\"]\d+\.\d+", setup)


def test_the_spec_matches_the_single_source(spec):
    versao = {}
    exec(io.open(os.path.join("src", "version.py"), encoding="utf-8").read(),
         versao)
    assert "Version:        %s" % versao["__version__"] in spec


def test_the_version_module_imports_nothing():
    """
    It is read by setup.py during packaging, when the dependencies do not exist yet. An import here would break the
    package
    build.
    """
    conteudo = io.open(os.path.join("src", "version.py"), encoding="utf-8").read()
    for linha in conteudo.split("\n"):
        assert not linha.startswith("import ")
        assert not linha.startswith("from ")


# ------------------------------------------------------------------------------
# PYPI SEGUE A MESMA DIVISAO
# ------------------------------------------------------------------------------
def test_pypi_offers_the_same_roles():
    setup = io.open(SETUP, encoding="utf-8").read()
    assert "extras_require" in setup
    assert "'server': ['werkzeug']" in setup


def test_pypi_core_does_not_pull_the_web_server():
    setup = io.open(SETUP, encoding="utf-8").read()
    bloco = setup.split("install_requires=[")[1].split("]")[0]
    assert "flask" not in bloco.lower()
