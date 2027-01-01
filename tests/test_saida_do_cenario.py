# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_saida_do_cenario.py
# DESCRIPTION: Screen of the test scenario: short by default, full with --verbose.
#
# WHY: On 2026-12-22 the chaos_maker printed every process of every module, about a hundred lines, and the --help
#      stopped at the 19th line of the option list, before --atomic, --rootkit, --all and --duration. The agent and
#      the server read the run log, so the agent keeps calling it with --verbose.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import shutil
import subprocess

import pytest

SCRIPT = os.path.join("tools", "chaos_maker.sh")
TEXTO = io.open(SCRIPT, encoding="ascii").read()
BASH = shutil.which("bash")
precisa_bash = pytest.mark.skipif(not BASH or os.name != "posix", reason="needs bash on Linux")


def _funcao(nome):
    m = re.search(r"^%s\(\) \{\n.*?^\}\n" % nome, TEXTO, re.M | re.S)
    assert m, nome
    return m.group(0)


def _rodar(verbose):
    """Runs the screen functions of the script, as they are in it, in both modes."""
    corpo = "\n".join(["VERBOSE=%s" % ("true" if verbose else "false"), "WARNINGS=0", 'CLEANED=""',
                       'NC=""; GREEN=""; YELLOW=""; RED=""; CYAN=""; GREY=""',
                       _funcao("log_msg"), _funcao("detail"), _funcao("cleaned"),
                       'log_msg "TYPE" "[PROC] Process anomalies"',
                       'log_msg "INFO" "   -> Spawning generators..."',
                       'detail "      * Zombie Maker PID: 42"',
                       'log_msg "WARN" "[LOTE2] gcc ausente"',
                       'cleaned "firewall rule removed"; cleaned "work folder removed"',
                       'echo "W=$WARNINGS C=$CLEANED"'])
    return subprocess.run([BASH, "-c", corpo], stdout=subprocess.PIPE, universal_newlines=True,
                          check=True).stdout


@precisa_bash
def test_tela_curta_esconde_o_detalhe_e_mantem_modulo_e_aviso():
    """FAILS on 2.0.3: there was no short mode."""
    curta, longa = _rodar(False), _rodar(True)
    assert "[PROC] Process anomalies" in curta and "gcc ausente" in curta
    assert "Zombie Maker" not in curta and "Spawning generators" not in curta
    assert "Zombie Maker" in longa and "Spawning generators" in longa
    for saida in (curta, longa):
        assert "W=1 C=firewall rule removed; work folder removed" in saida


@precisa_bash
def test_ajuda_lista_todas_as_opcoes():
    """FAILS on 2.0.3: the help stopped after 19 lines of the option list."""
    saida = subprocess.run([BASH, SCRIPT, "--help"], stdout=subprocess.PIPE, universal_newlines=True).stdout
    opcoes = set(re.findall(r"^\s+(--[a-z0-9-]+)(?:\|-v)?\)", TEXTO, re.M))
    assert {"--atomic", "--rootkit", "--all", "--duration", "--verbose", "--version"} <= opcoes
    assert [o for o in opcoes if o not in saida] == []
    assert "PARAMETERS" not in saida


def test_toda_linha_de_processo_passa_pelo_detalhe():
    assert not re.findall(r'^\s*echo "      \* ', TEXTO, re.M)
    assert len(re.findall(r'^\s*detail "      \* ', TEXTO, re.M)) >= 30


@precisa_bash
def test_contagem_de_filhos_nao_conta_a_propria_substituicao():
    """
    AUD-259: "pgrep -c -P $$" inside $( ) counted the command substitution itself;
    measured on .161 on 2026-12-22, 3 for 2 children. The counting lines of cleanup run here
    as they are in the script.
    """
    limpeza = _funcao("cleanup")
    inicio = limpeza.index("    local filhos=0")
    trecho = limpeza[inicio:limpeza.index("    done\n", inicio) + len("    done\n")]
    corpo = "sleep 30 & sleep 30 &\n" + trecho.replace("local ", "") + 'echo "$filhos"; kill $(jobs -p)\n'
    saida = subprocess.run([BASH, "-c", corpo], stdout=subprocess.PIPE, universal_newlines=True).stdout
    assert saida.strip() == "2"


def test_resumo_final_e_codigo_de_saida():
    limpeza = _funcao("cleanup")
    assert '"--- Summary ---"' in limpeza and "${CLEANED:-nothing}" in limpeza
    assert limpeza.index('"--- Summary ---"') < limpeza.index("exit 0")
    # Measured on 2026-12-22: "podman rm -f" answers 0 without the container, and the summary
    # said "container removed" in a run without the container module.
    assert "podman container exists sys-inspector-test-chaos" in limpeza
    assert "docker inspect sys-inspector-test-chaos" in limpeza


def test_quem_le_o_log_roda_com_verbose():
    """The server reads detail lines (rootkit loaded) from the agent's log."""
    daemon = io.open(os.path.join("src", "controllers", "daemon_controller.py"), encoding="utf-8").read()
    assert '"--all", "--rootkit", "--verbose", "--duration"' in daemon
    agente = io.open(os.path.join("tools", "agent_chaos.sh"), encoding="ascii").read()
    assert "${modulos} --verbose --duration" in agente


def test_marcadores_que_o_agente_e_o_servidor_leem_continuam_fora_do_detalhe():
    assert re.search(r'^echo " >>> SYSTEM READY FOR COLLECTION', TEXTO, re.M)
    assert 'log_msg "INFO" "SI_MODULES:${SI_MODULES} (chaos_maker ${SI_SCRIPT_VERSION})"' in TEXTO
    assert TEXTO.count('" SKIPPED') + TEXTO.count('] SKIPPED') >= 10
