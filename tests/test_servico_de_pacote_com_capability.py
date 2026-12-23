# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""F-499: a packaged service with capabilities is informational; anything out of place stays High."""

import pytest

from src.collectors import integrity
from src.collectors import process_security as P

EXE = "/usr/lib/rtkit/rtkit-daemon"
GRUPO = "0::/system.slice/rtkit-daemon.service"


@pytest.fixture
def host(tmp_path, monkeypatch):
    pacote, local = tmp_path / "pacote", tmp_path / "local"
    pacote.mkdir()
    local.mkdir()
    (pacote / "rtkit-daemon.service").write_text(u"[Service]\nExecStart=-%s --x\n" % EXE)
    (pacote / "x@.service").write_text(u"[Service]\nExecStart=%s\n" % EXE)
    monkeypatch.setattr(P, "DIRS_DE_UNIT_DE_PACOTE", (str(pacote),))
    monkeypatch.setattr(P, "DIRS_DE_UNIT_LOCAL", (str(local),))
    sem_dono = set()
    monkeypatch.setattr(integrity, "package_owner", lambda p: None if p in sem_dono else "pacote-1")
    return pacote, local, sem_dono


def _achado(exe=EXE, grupo=GRUPO):
    seg = {"caps_altas": ["CAP_DAC_READ_SEARCH"], "cap_eff": "0000000000800004"}
    a, = P.collect_process_security({"9": {"uid": 489, "cmd": "x", "exe_path": exe, "cgroups": [grupo],
                                           "seguranca": seg}})
    return a.severity, a.evidence["packaged_service"]


def test_pasta_de_nome_parecido_nao_vale_como_pacote():
    """[AUD-253] /usr/lib/systemd/system-extra is not the folder of the packages."""
    assert not "/usr/lib/systemd/system-extra/x.service".startswith(P.DIRS_DE_UNIT_DE_PACOTE)
    assert "/usr/lib/systemd/system/x.service".startswith(P.DIRS_DE_UNIT_DE_PACOTE)


@pytest.mark.parametrize("grupo,unit", [
    (GRUPO, "rtkit-daemon.service"),
    ("0::/system.slice/system-x.slice/x@1.service", "x@1.service")])
def test_servico_de_pacote_e_informacao(host, grupo, unit):
    assert _achado(grupo=grupo) == ("Info", unit)


@pytest.mark.parametrize("exe,grupo", [
    (EXE, "0::/user.slice/user-1000.slice/session-2.scope"),
    (EXE, "0::/system.slice/outro.service"),
    (EXE, "0::/system.slice/rtkit-daemon.service/filho"),
    ("/usr/bin/python3.11", GRUPO), ("/tmp/rtkit-daemon", GRUPO), (EXE + " (deleted)", GRUPO), ("", GRUPO)])
def test_fora_do_lugar_continua_alto(host, exe, grupo):
    assert _achado(exe, grupo) == ("High", "")


def test_unit_local_ou_complemento_continua_alto(host):
    _pacote, local, _ = host
    (local / "rtkit-daemon.service.d").mkdir()
    conf = local / "rtkit-daemon.service.d" / "a.conf"
    conf.write_text(u"[Service]\n")
    assert _achado()[0] == "High"
    conf.unlink()
    assert _achado()[0] == "Info"
    (local / "rtkit-daemon.service").write_text(u"[Service]\nExecStart=%s\n" % EXE)
    assert _achado()[0] == "High"


def test_link_de_unit_habilitada_e_aceito(host):
    pacote, local, _ = host
    (local / "rtkit-daemon.service").symlink_to(pacote / "rtkit-daemon.service")
    assert _achado()[0] == "Info"


@pytest.mark.parametrize("qual", ["exe", "unit"])
def test_sem_pacote_continua_alto(host, qual):
    pacote, _local, sem_dono = host
    sem_dono.add(EXE if qual == "exe" else str(pacote / "rtkit-daemon.service"))
    assert _achado() == ("High", "")
