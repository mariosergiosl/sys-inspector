# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_version_single_source.py
# DESCRIPTION: Guards the version as a SINGLE SOURCE (src/version.py, D-018).
#
# The version has already diverged on several screens: Live mode showed "0.90", the snapshot report "0.90 (Snapshot)",
# live
# "0.61.00" and custody stamped "0.91.0", all hardcoded, while the product was 0.92.0. Each of these is the same class
# of
# bug (silent copy). This test prevents them from coming back: whoever shows or stamps a version must read __version__,
# never a literal.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import inspect

from src.version import __version__


def _src(path):
    return io.open(path, encoding="utf-8").read()


def test_single_source_matches_spec():
    """The package and RPM spec version come from the same source."""
    setup = _src("setup.py")
    spec = _src("sys-inspector.spec")
    # setup.py reads __version__ dynamically; the spec declares the same number.
    assert "_version['__version__']" in setup
    assert ("Version:        %s" % __version__) in spec


# [2026-08-19, C-134] There were three tests here covering the version in web_controller, live_controller and
# snapshot_controller. The three files were removed together with the snapshot, live and local-live modes, and so the
# tests
# left: they covered code that ceased to exist, not a rule that ceased to hold. The same rule is still covered for the
# server and for custody, right below.


def test_server_report_reads_version_from_source():
    """The server report, which is what remained, must not hardcode a version."""
    s = _src("src/controllers/server_controller.py")
    assert "from src.version import __version__" in s


def test_custody_stamps_version_from_source():
    """A custodia carimba a versao real, nao um literal ('0.91.0')."""
    s = _src("src/core/custody.py")
    assert "from src.version import __version__" in s
    assert 'collector_version="0' not in s
    # the signature default is None (resolved to __version__ in the body).
    from src.core.custody import build_for_capture
    sig = inspect.signature(build_for_capture)
    assert sig.parameters["collector_version"].default is None


def test_obs_service_pins_the_current_release_tag():
    """
    The _service versioned in the repo pins the tag of the CURRENT version (vX.Y.Z), not an old one. It was the source
    of
    silent drift: it was stuck at v0.91.0 for consecutive releases because nothing covered it, while the product was
    already
    another.
    """
    s = _src("_service")
    assert ('<param name="revision">v%s</param>' % __version__) in s, \
        "_service nao aponta para a tag v%s" % __version__


def test_obs_service_extracts_the_debian_packaging():
    """
    In 2026-12-15 the release _service extracted only the spec: the Debian and Ubuntu targets would get no .dsc and no
    debian.* files, and set_version ran before the files it rewrites existed. The test project already did both.
    """
    s = _src("_service")
    assert '<param name="files">*/packaging/obs/*</param>' in s
    assert s.index('name="extract_file"') < s.index('name="set_version"'), \
        "set_version tem de vir depois do extract_file"


def test_shell_scripts_share_the_product_version():
    """The scripts of the scenario/install batch mirror the product version."""
    for path in ("tools/chaos_maker.sh", "tools/agent_chaos.sh",
                 "tools/install_deps.sh", "tools/setup_env.sh"):
        s = _src(path)
        assert __version__ in s, path
        # none of the known old versions remains in a header.
        for velho in ("v0.90.15", "v0.70.07", 'VERSION="2.0"'):
            assert velho not in s, "%s ainda tem %s" % (path, velho)


def test_no_log_message_announces_a_literal_version():
    """
    [F-251] A log message that announces a version must read __version__.

    On 2026-10-09 a 1.3.1 agent announced itself as "Universal Collector (v0.80)" and every 1.3.x server warned
    "[BETA] ...
    refactored for v0.80". The log is the first place where one checks WHICH code runs on a host, and the tests above
    looked
    for the version on screen and in custody, not in the log. This one walks every log call of src/ and of main.py
    looking
    for a "vN.N" literal.
    """
    import os
    import re
    chamada = re.compile(r"(?:logger|logging)\.\w+\(([^\n]*)")
    literal = re.compile(r"\bv\d+\.\d+")
    achados = []
    arquivos = ["main.py"]
    for raiz, _dirs, nomes in os.walk("src"):
        arquivos += [os.path.join(raiz, n) for n in nomes if n.endswith(".py")]
    for caminho in arquivos:
        for num, linha in enumerate(_src(caminho).splitlines(), 1):
            m = chamada.search(linha)
            if m and literal.search(m.group(1)):
                achados.append("%s:%d" % (caminho, num))
    assert not achados, (
        "mensagem de log com versao literal, em vez de __version__: %s"
        % ", ".join(achados))
