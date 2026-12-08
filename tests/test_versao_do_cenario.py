# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_versao_do_cenario.py
# DESCRIPTION: UX-043: em 2026-12-08 o agente do obsworker rodava o
#              chaos_maker da 1.4.1, sem o modulo ATOMIC, e os 7 artefatos
#              Atomic sairam como "nao estava em execucao na janela", que nao
#              era o fato. O chaos_maker passa a imprimir os modulos da rodada
#              (SI_MODULES), o servidor diz "modulo ausente" e o painel avisa
#              quando o agente esta em versao diferente da do servidor.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import subprocess

import pytest

from src.core import cenario
from src.core.i18n import t
from src.version import __version__

_RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_SCRIPT = os.path.join(_RAIZ, "tools", "chaos_maker.sh")


def _afericao(log_texto):
    log = cenario.modulos_do_log(log_texto)
    return {"linhas": [], "falhas": [], "pulados": log["pulados"], "erros": log["erros"],
            "modulos": log["modulos"], "versao_script": log["versao_script"],
            "log_lido": True, "duracao": None}


def _linha(artefato):
    return {"artifact": artefato, "description": "x", "state": cenario.NAO_GERADO,
            "requires": "", "tool_missing": False}


def test_log_traz_os_modulos_e_a_versao():
    log = cenario.modulos_do_log("\x1b[0;32m[INFO]\x1b[0m SI_MODULES: NET PROBES ATOMIC "
                                 "(chaos_maker 2.0.0)\n")
    assert log["modulos"] == ["NET", "PROBES", "ATOMIC"] and log["versao_script"] == "2.0.0"
    assert cenario.modulos_do_log("[INFO] sem lista")["modulos"] is None


def test_modulo_ausente_no_script_do_agente():
    af = _afericao("[INFO] SI_MODULES: NET PROBES (chaos_maker 1.9.0)\n")
    assert (cenario.motivo_nao_gerado(_linha("atomic_t1070_006_data"), af, "en")
            == "module ATOMIC missing from this agent's chaos_maker (version 1.9.0)")


def test_script_antigo_sem_lista_de_modulos():
    """O caso do obsworker: log lido, sem SI_MODULES, ATOMIC fora."""
    af = _afericao("[INFO] Preparing Environment\n[TYPE] [F-436] Sete sondas\n")
    motivo = cenario.motivo_nao_gerado(_linha("atomic_t1548_001_setuid"), af)
    assert motivo == t("chaos_maker deste agente anterior a 2.0.0: o modulo %s pode nao existir nele") % "ATOMIC"
    assert motivo != t("nao estava em execucao na janela da captura")


def test_modulo_presente_e_artefato_ausente_continua_fora_da_janela():
    af = _afericao("[INFO] SI_MODULES: ATOMIC (chaos_maker 2.0.0)\n")
    assert (cenario.motivo_nao_gerado(_linha("atomic_t1552_004_chave"), af)
            == t("nao estava em execucao na janela da captura"))


def test_script_imprime_a_lista_com_os_codigos_do_servidor():
    texto = open(_SCRIPT, encoding="utf-8").read()
    assert 'log_msg "INFO" "SI_MODULES:${SI_MODULES} (chaos_maker ${SI_SCRIPT_VERSION})"' in texto
    codigos = set(re.findall(r'SI_MODULES="\$\{SI_MODULES\} ([A-Z0-9]+)"', texto))
    assert codigos == set(m for _p, m in cenario._MODULO_DO_ARTEFATO)
    # A lista sai depois de --all ligar os modulos.
    assert texto.index('if [ "$ALL_MODE" = "true" ]') < texto.index("SI_MODULES=\"\"")


@pytest.mark.skipif(not os.path.exists("/bin/bash") or os.name == "nt", reason="bash do Linux")
def test_script_continua_valido_em_bash():
    assert subprocess.call(["bash", "-n", _SCRIPT]) == 0


def test_aviso_de_versao_do_agente():
    from src.controllers.server_controller import aviso_de_versao_do_agente
    assert aviso_de_versao_do_agente(__version__) == ""
    assert aviso_de_versao_do_agente(None) == ""
    aviso = aviso_de_versao_do_agente("1.4.1")
    assert "aviso-versao-agente" in aviso and "1.4.1" in aviso and __version__ in aviso
    assert "color:#ffd166" in aviso
