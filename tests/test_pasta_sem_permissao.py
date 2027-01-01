# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_pasta_sem_permissao.py
# DESCRIPTION: [F-565] A folder that cannot be listed does not stop a collector, and
#              the capture says which one was not read. Until 2.0.3 one cron folder
#              without permission stopped the whole cron collector, and the
#              collectors that use glob skipped the folder in silence, as complete.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import os

import pytest

from src import detections
from src.collectors import estado_do_host, packages, persistence as P, process_security as S
from src.core import referencia, standards
from src.core.i18n import traduzir_html
from src.detections import setid_fora_de_pacote as setid
from src.exporters.html_report import render_desfecho_coletores


@pytest.fixture
def negar(monkeypatch):
    """Function that makes the listing of the given folders fail, for root too."""
    negadas = set()
    listar, varrer = os.listdir, os.scandir

    def _com(original):
        def _lista(pasta=".", *a):
            if str(pasta).replace(os.sep, "/") in negadas:
                raise PermissionError(13, "Permission denied", str(pasta))
            return original(pasta, *a)
        return _lista
    monkeypatch.setattr(os, "listdir", _com(listar))
    monkeypatch.setattr(os, "scandir", _com(varrer))
    return lambda *pastas: negadas.update(str(p).replace(os.sep, "/") for p in pastas)


def _persistencia(monkeypatch, so):
    """Outcome of one persistence collector, with the others replaced."""
    for nome in dir(P):
        if nome.startswith("_collect_") and nome != so:
            monkeypatch.setattr(P, nome, lambda: [])
    desfecho = []
    achados = P.collect_persistence(desfecho)
    return achados, [d for d in desfecho if d["situacao"] != "concluido"]


def test_cron_segue_com_as_outras_pastas(monkeypatch, tmp_path, negar):
    """FAILS on 2.0.3: PermissionError, and no scheduled task at all."""
    fechada, aberta = tmp_path / "fechada", tmp_path / "aberta"
    fechada.mkdir()
    aberta.mkdir()
    (aberta / "a00001").write_text("#!/bin/sh\n/tmp/mal.sh\n")
    monkeypatch.setattr(P, "PASTAS_DO_AT", (str(fechada), str(aberta)))
    monkeypatch.setattr(P, "_apply_provenance", lambda achado, _c: achado)
    negar(fechada)
    achados, parciais = _persistencia(monkeypatch, "_collect_cron")
    # Only what the test wrote: the host may have tasks of its own.
    assert [f.target for f in achados if f.severity == "Critical" and f.target.startswith(str(tmp_path))] == [
        str(aberta / "a00001")]
    meu = [d for d in parciais if d["coletor"] == "persistence: cron"]
    assert [d["situacao"] for d in meu] == ["incompleto"] and str(fechada) in meu[0]["motivo"]


@pytest.mark.parametrize("coletor, rotulo, pasta", [
    ("_collect_cron", "cron", "/etc/cron.d"),
    ("_collect_systemd_units", "systemd", "/etc/systemd/system"),
    ("_collect_startup_scripts", "startup scripts", "/etc/profile.d"),
    ("_collect_kernel_modules", "kernel modules", "/etc/modprobe.d"),
    ("_collect_udev_rules", "udev", "/etc/udev/rules.d"),
    ("_collect_pam_modules", "pam", "/etc/pam.d"),
    ("_collect_sudoers", "sudoers", "/etc/sudoers.d")])
def test_cada_coletor_diz_a_pasta_nao_lida(monkeypatch, negar, coletor, rotulo, pasta):
    """FAILS on 2.0.3: complete, without a word about the folder."""
    negar(pasta)
    _achados, parciais = _persistencia(monkeypatch, coletor)
    assert [d["coletor"] for d in parciais if pasta in d.get("motivo", "")] == ["persistence: " + rotulo]


@pytest.mark.parametrize("coletor, sub", [("_collect_authorized_keys", ".ssh"), ("_collect_user_shell_init", "")])
def test_pasta_de_usuario_nao_lida(monkeypatch, tmp_path, negar, coletor, sub):
    pasta = os.path.join(str(tmp_path), sub) if sub else str(tmp_path)
    monkeypatch.setattr(P, "_iter_user_homes", lambda: [("ana", str(tmp_path), "/bin/bash")])
    negar(pasta)
    _achados, parciais = _persistencia(monkeypatch, coletor)
    assert len(parciais) == 1 and pasta in parciais[0]["motivo"]


def test_a_pasta_de_um_coletor_nao_passa_para_o_seguinte(monkeypatch, negar):
    negar("/etc/cron.d")
    monkeypatch.setattr(P, "_collect_startup_scripts", lambda: [])
    desfecho = []
    P.collect_persistence(desfecho)
    assert all("/etc/cron.d" not in d.get("motivo", "") for d in desfecho if d["coletor"] != "persistence: cron")


# ------------------------------------------------------------------------------
# HOST STATE AND THE COMPARISON WITH A REFERENCE MACHINE
# ------------------------------------------------------------------------------
def test_tarefa_em_pasta_nao_lida_nao_vira_retirada(tmp_path, negar):
    """FAILS on 2.0.3: the task of the folder that was not read showed as removed."""
    pasta = tmp_path / "etc" / "cron.d"
    pasta.mkdir(parents=True)
    (pasta / "x").write_text("* * * * * root /usr/bin/id\n")
    antes = {"estado_do_host": estado_do_host.coletar_estado(str(tmp_path))}
    assert "nao_lidas" not in antes["estado_do_host"]
    negar(os.path.join(str(tmp_path), "etc/cron.d"))
    os_glob = estado_do_host.glob.glob
    estado_do_host.glob.glob = lambda p: [] if "cron.d" in p else os_glob(p)
    try:
        depois = {"estado_do_host": estado_do_host.coletar_estado(str(tmp_path))}
    finally:
        estado_do_host.glob.glob = os_glob
    assert depois["estado_do_host"]["nao_lidas"] == {"tarefas": ["/etc/cron.d"]}
    assert referencia.comparar(antes, depois)["tarefas"]["situacao"] == "nao_coletado"
    assert referencia.comparar(antes, antes)["tarefas"]["situacao"] == "igual"


# ------------------------------------------------------------------------------
# SETUID SCAN, PACKAGE DATABASE AND LOCAL DROP-IN OF A UNIT
# ------------------------------------------------------------------------------
def test_varredura_de_setuid_diz_a_pasta_nao_lida(monkeypatch, tmp_path, negar):
    raiz, estado = tmp_path / "raiz", tmp_path / "estado"
    (raiz / "opt" / "fechada").mkdir(parents=True)
    estado.mkdir()
    negar(raiz / "opt" / "fechada")
    for quando in (1000000.0, 1000060.0):       # the scan, and the next capture, which reuses it
        contexto = detections.Contexto(estado_dir=str(estado), raiz=str(raiz), agora=quando)
        desfecho = []
        detections.executar(contexto, desfecho, modulos=[("setid", setid, [])])
        assert desfecho[0]["situacao"] == "incompleto" and "/opt/fechada" in desfecho[0]["motivo"]


def test_banco_de_pacotes_sem_permissao_nao_derruba(monkeypatch, tmp_path, negar):
    """FAILS on 2.0.3: PermissionError."""
    monkeypatch.setattr(packages, "BANCOS_RPM", (str(tmp_path),))
    negar(tmp_path)
    assert packages.marca_do_banco("rpm")


def test_ajuste_local_que_nao_pode_ser_lido_nao_isenta(tmp_path, negar):
    assert S._tem_ajuste_local(str(tmp_path / "nao_existe")) is False
    assert S._tem_ajuste_local(str(tmp_path)) is False
    negar(tmp_path)
    assert S._tem_ajuste_local(str(tmp_path)) is True


# ------------------------------------------------------------------------------
# WHAT THE READER SEES
# ------------------------------------------------------------------------------
DESFECHO = [{"coletor": "udev", "situacao": "concluido"},
            {"coletor": "persistence: cron", "situacao": "incompleto",
             "motivo": "pasta(s) nao lida(s): /var/spool/cron"}]


def test_relatorio_mostra_a_pasta_nos_dois_idiomas():
    html = render_desfecho_coletores(DESFECHO)
    assert "persistence: cron: incomplete (folder(s) not read: /var/spool/cron)" in traduzir_html(html, "en")
    assert "persistence: cron: incompleto (pasta(s) n\u00e3o lida(s): /var/spool/cron)" in traduzir_html(html, "pt")


def test_leitura_incompleta_e_atencao_e_nao_problema():
    situacao, texto = standards._medir_coletores({"collector_outcome": DESFECHO})
    assert situacao == standards.ATENCAO and "persistence: cron" in texto
