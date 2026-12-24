# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""Options of main.py run as the operator runs them; the map of the system asks for each one to have a test."""
import os
import subprocess
import sys

import pytest
import yaml

from tests.test_arquivo_frio import _ambiente

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def rodar(tmp_path):
    db, _d, priv, pub = _ambiente(tmp_path, n=3)
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({
        "general": {"mode": "server"}, "storage": {"sqlite_path": db.db_path},
        "server": {"ssl_cert": str(tmp_path / "tls.pem"), "ssl_key": str(tmp_path / "tls.key")},
        "security": {"public_key_path": pub, "private_key_path": priv}}))
    ambiente = dict(os.environ, PYTHONPATH=RAIZ)

    def _rodar(*args):
        return subprocess.run([sys.executable, os.path.join(RAIZ, "main.py"), "--config", str(cfg)] + list(args),
                              cwd=str(tmp_path), env=ambiente, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True, timeout=120)
    return _rodar


def test_report_to_a_file_with_format_and_filter(rodar, tmp_path):
    saida = tmp_path / "panorama.csv"
    r = rodar("--report", "panorama", "--report-format", "csv", "--report-filter", "desde=2020-01-01",
              "--report-output", str(saida))
    assert r.returncode == 0, r.stdout
    assert saida.stat().st_size > 0 and (saida.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("args, trecho", [
    (("--report", "nao_existe"), "Relatorio desconhecido"),
    (("--report", "panorama", "--report-filter", "cor=azul"), "Filtro invalido"),
    (("--report", "panorama", "--report-filter", "desde=ontem"), "Data invalida"),
    (("--report", "panorama", "--report-format", "docx"), "docx")])
def test_wrong_report_options_are_refused_with_the_reason(rodar, args, trecho):
    r = rodar(*args)
    assert r.returncode == 2 and trecho in r.stdout, r.stdout


def test_report_list_names_the_reports(rodar):
    r = rodar("--report-list")
    assert r.returncode == 0 and "panorama" in r.stdout


def test_cold_archive_of_another_agent_takes_nothing(rodar, tmp_path):
    frio = tmp_path / "frio"
    r = rodar("--archive-cold", str(frio), "--archive-older-than", "1", "--archive-agent", "outro-agente")
    assert r.returncode == 0 and "Nenhuma captura" in r.stdout, r.stdout
    assert not frio.exists() or not list(frio.iterdir())


def test_new_certificate_by_the_command_keeps_the_previous_pair(rodar, tmp_path):
    assert rodar("--regen-tls-cert").returncode == 0
    primeiro = (tmp_path / "tls.pem").read_bytes()
    r = rodar("--regen-tls-cert")
    assert r.returncode == 0 and "par anterior guardado" in r.stdout, r.stdout
    assert (tmp_path / "tls.pem").read_bytes() != primeiro
    assert (tmp_path / "tls.key").stat().st_mode & 0o777 == 0o600
