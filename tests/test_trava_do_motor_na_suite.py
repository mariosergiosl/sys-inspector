# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_trava_do_motor_na_suite.py
# DESCRIPTION: The suite lock that keeps one eBPF engine loaded at a time across
#              the parallel pytest groups (tests/conftest.py).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import subprocess
import sys

import pytest

fcntl = pytest.importorskip("fcntl")

import conftest  # noqa: E402

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_os_dois_motores_carregam_com_a_trava():
    from src.probes import backend, backend_core
    for classe in (backend_core.BackendCore, backend.BackendBcc):
        assert classe.carregar.__name__ == "carregar_com_trava", classe
        assert classe.descarregar.__name__ == "descarregar_com_trava", classe


@pytest.fixture(autouse=True)
def trava_propria(monkeypatch, tmp_path):
    """A lock file of this test only: another group of the suite may hold the real one."""
    monkeypatch.setattr(conftest, "TRAVA_DO_MOTOR", str(tmp_path / "motor.lock"))


def _outro_processo_consegue_a_trava():
    codigo = ("import fcntl, os, sys\n"
              "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)\n"
              "try:\n"
              "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
              "    print('livre')\n"
              "except OSError:\n"
              "    print('presa')\n")
    return subprocess.check_output([sys.executable, "-c", codigo, conftest.TRAVA_DO_MOTOR]).decode().strip()


def _classe_de_motor():
    """A fresh engine double class, wrapped by the suite lock: carregar may fail."""
    class Motor(object):
        def __init__(self, falha=False):
            self.falha = falha

        def carregar(self):
            if self.falha:
                raise RuntimeError("falhou ao carregar")

        def descarregar(self, silencioso=False):
            return None
    conftest._serializar(Motor)
    return Motor


def test_trava_vale_do_carregar_ao_descarregar_e_conta_os_motores():
    motor = _classe_de_motor()
    a, b = motor(), motor()
    assert _outro_processo_consegue_a_trava() == "livre"
    a.carregar()
    b.carregar()
    assert _outro_processo_consegue_a_trava() == "presa"
    a.descarregar()
    assert _outro_processo_consegue_a_trava() == "presa"
    b.descarregar()
    b.descarregar()
    assert _outro_processo_consegue_a_trava() == "livre"


def test_carga_que_falha_solta_a_trava():
    with pytest.raises(RuntimeError):
        _classe_de_motor()(falha=True).carregar()
    assert _outro_processo_consegue_a_trava() == "livre"


def test_envolve_a_classe_uma_vez_so():
    motor = _classe_de_motor()
    antes = motor.carregar
    conftest._serializar(motor)
    assert motor.carregar is antes
