# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_captura_marcada_pelo_cenario.py
# DESCRIPTION: Locks the marking of the capture by the OBSERVED scenario (C-154).
#
# WHY: Reported on 2026-10-09 while browsing captures: "while browsing I should see one from chaos_maker, everything is
# the same, as full". Measured on .161: of the 7 captures taken with the scenario alive (17:36:33 to 17:41:39, 284 to
# 348
# processes) only the dedicated one, triggered by the command, came out marked; the other 6 were "full". The mark
# depended on the command having come from the screen.
#
# Decision of 2026-08-20: the scenario identifies itself whenever it is running, wherever it comes from. Only the NAME
# of
# the script (D-034).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

dc = pytest.importorskip(
    "src.controllers.daemon_controller",
    reason="o controlador do agente importa o motor eBPF")

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _arvore(*cmds, uid=0):
    """Minimal serialized tree, in the ProcessTree.to_json() format."""
    return {str(1000 + i): {"pid": 1000 + i, "cmd": c, "uid": uid}
            for i, c in enumerate(cmds)}


@pytest.mark.parametrize("cmd", [
    "/bin/bash /opt/sys-inspector-test/tools/chaos_maker.sh --all --duration 300",
    "bash tools/chaos_maker.sh --all",
    "/usr/bin/chaos_maker.sh --all --duration 60",
    "sh /usr/bin/chaos_maker.sh",
])
def test_cenario_vivo_e_observado(cmd):
    """Command line measured on .161 and the other ways of running it."""
    assert dc.cenario_observado(_arvore("sleep 30", cmd))


@pytest.mark.parametrize("cmd", [
    "vim tools/chaos_maker.sh",
    "cat /tmp/si_chaos_1791578164-16768.log",
    "grep chaos_maker /var/log/messages",
    "/usr/bin/chaos_maker.sh.bak",
    "sleep 300",
    "",
])
def test_o_que_nao_e_o_cenario_rodando(cmd):
    assert not dc.cenario_observado(_arvore(cmd))


def test_script_de_usuario_comum_com_o_nome_do_cenario_nao_conta():
    """[F-610] FAILS on 6a05f87: any user marked the captures of the host as a test."""
    assert not dc.cenario_observado(_arvore("/bin/bash /home/u/chaos_maker.sh", "chaos_maker.sh", uid=1000))
    arvore = {"5952": {"pid": 5952, "uid": 1000, "cmd": "/bin/bash", "open_files": [ABERTO]}}
    assert not dc.cenario_observado(arvore)


def test_arvore_vazia_ou_ausente():
    assert not dc.cenario_observado({})
    assert not dc.cenario_observado(None)


def test_o_tipo_da_captura_considera_a_observacao():
    """FAILS ON THE PREVIOUS VERSION: the type came only from cycle_id == 'chaos'."""
    with io.open(os.path.join(RAIZ, "src/controllers/daemon_controller.py"),
                 encoding="utf-8") as fh:
        fonte = fh.read()
    corpo = fonte.split("def collect_and_store(")[1]
    assert "cenario_observado(full_data.get('processes'))" in corpo
    assert 'cycle_id == "chaos" or observado' in corpo
    assert "full_data['scenario_observed'] = observado" in corpo


ABERTO = ("/opt/sys-inspector-test/tools/chaos_maker.sh [root:root 664] "
          "(FS:ext4 DEV:/dev/system-root)")


def test_shell_nascido_na_janela_com_o_script_aberto():
    """
    FAILS ON THE FIRST VERSION OF THIS FIX: the process born during the capture arrives with cmd only '/bin/bash'; the
    script is in the open files. Exact shape measured in capture 263 of .161 (18:21:50, 394 processes).
    """
    arvore = {"5952": {"pid": 5952, "uid": 0, "cmd": "/bin/bash",
                       "open_files": [ABERTO]}}
    assert dc.cenario_observado(arvore)


def test_editor_com_o_script_aberto_nao_e_o_cenario():
    arvore = {"7000": {"pid": 7000, "uid": 0, "cmd": "vim",
                       "open_files": [ABERTO]}}
    assert not dc.cenario_observado(arvore)


def test_shell_comum_sem_o_script_nao_e_o_cenario():
    arvore = {"7001": {"pid": 7001, "uid": 0, "cmd": "/bin/bash",
                       "open_files": ["/etc/profile [root:root 644]"]}}
    assert not dc.cenario_observado(arvore)
