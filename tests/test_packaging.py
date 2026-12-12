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
def test_the_three_roles_exist(spec):
    for papel in ("agent", "server", "scenarios"):
        assert "%%package %s" % papel in spec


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
    for papel in ("agent", "server", "scenarios"):
        bloco = _bloco_do_pacote(spec, papel)
        assert "Requires:       %{name} = %{version}-%{release}" in bloco


# ------------------------------------------------------------------------------
# THE TEST SCENARIO
# ------------------------------------------------------------------------------
def test_the_scenarios_are_a_separate_package(spec):
    """
    Generating attack behavior must not come along with collection: a host in service must not even have the generator
    installed.
    """
    bloco = _bloco_do_pacote(spec, "scenarios")
    assert "chaos_maker.sh" in spec.split("%files scenarios")[1]
    assert "LABORATORY USE ONLY" in bloco


def test_the_scenario_package_states_what_it_is_not(spec):
    """
    The description must make clear that this is a VERIFICATION tool, not an attack tool: it acts only on the local
    host,
    without network scanning, without remote exploitation and without a working exploit. Whoever reads the package
    list of a
    server must understand this without opening the documentation.
    """
    bloco = _bloco_do_pacote(spec, "scenarios")
    assert "no network scanning" in bloco
    assert "no remote exploitation" in bloco
    assert "no functional exploit code" in bloco


def test_the_scenario_package_promises_cleanup(spec):
    bloco = _bloco_do_pacote(spec, "scenarios")
    assert "removed afterwards" in bloco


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
