# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_inicio_da_captura_e_dono_calado.py
# DESCRIPTION: [F-541] Found on 2026-12-24 by running the scenario on seven hosts:
#              a process born between the read of /proc and the open window stayed
#              out of the capture, and a package manager that did not answer was
#              read as "belongs to no package" for a whole day.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import subprocess
import time

import pytest

from src.collectors import integrity
from src.detections import Contexto
from src.detections import setid_fora_de_pacote as M

so_linux = pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="reads /proc")


@pytest.fixture(autouse=True)
def _memoria_limpa():
    integrity.clear_cache()
    yield
    integrity.clear_cache()


# ------------------------------------------------------------------------------
# Process born during the start of the capture
# ------------------------------------------------------------------------------
def _dorme():
    """
    A 'sleep 60' whose command line can already be read.

    Popen returns when the kernel closes the error pipe, in the middle of the execve:
    the program name has changed by then, and /proc/<pid>/cmdline is still empty.
    """
    filho = subprocess.Popen(["sleep", "60"])
    limite = time.time() + 10
    while time.time() < limite:
        with open("/proc/%d/cmdline" % filho.pid, "rb") as arq:
            if arq.read().startswith(b"sleep"):
                break
        time.sleep(0.005)
    return filho


@so_linux
def test_processo_nascido_antes_de_a_janela_abrir_entra_na_captura(monkeypatch):
    E = pytest.importorskip("src.core.engine", reason="engine imports the probe back end")

    class Sondas(object):
        def abrir_canais(self, *_a):
            pass

        def sondar(self, _ms):
            time.sleep(0.02)

        def ajustar(self, *_a):
            pass

    motor = E.SysInspectorEngine({"general": {}, "daemon": {}})
    nascidos = []

    def _carga():
        nascidos.append(_dorme())      # after the read of /proc
        motor.backend = Sondas()
    monkeypatch.setattr(motor, "_init_bpf", _carga)
    monkeypatch.setattr(motor, "_zera_io", lambda: None)
    monkeypatch.setattr(motor, "_define_nivel", lambda _n: None)
    motor.start()
    try:
        no = motor.tree.nodes.get(nascidos[0].pid)
        assert no is not None and no.cmd == "sleep 60" and no.ppid == os.getpid()
    finally:
        motor._poll_ativo = False
        motor.poll_thread.join(5)
        nascidos[0].kill()
        nascidos[0].wait()


@so_linux
def test_segunda_leitura_troca_o_comando_e_nao_repete_os_demais():
    pt = pytest.importorskip("src.collectors.process_tree")
    arvore = pt.ProcessTree()
    filho = _dorme()
    try:
        arvore.scan_proc_fs()
        arvore.nodes[filho.pid].cmd = "python3 pai.py"            # as read before its execve
        lidos = []
        original = arvore._ler_processo
        arvore._ler_processo = lambda c, u, m: lidos.append(c) or original(c, u, m)
        novos = arvore.completar_proc_fs()
        assert filho.pid not in novos and arvore.nodes[filho.pid].cmd == "sleep 60"
        assert "/proc/1" not in lidos
    finally:
        filho.kill()
        filho.wait()


@so_linux
def test_so_o_que_veio_depois_das_leituras_nasceu_na_captura():
    """[F-884] What was in a reading of /proc may be older than the window, even if its first record is an event."""
    pt = pytest.importorskip("src.collectors.process_tree")
    arvore, filhos = pt.ProcessTree(), [_dorme()]

    def evento(p):
        return arvore.add_or_update(p.pid, os.getpid(), "sleep", 0, 120).nasceu_na_captura
    try:
        assert evento(filhos[0]) is False                   # nothing was read: nothing is proved
        arvore.reset()
        arvore.scan_proc_fs()
        assert arvore.nodes[filhos[0].pid].nasceu_na_captura is False
        filhos.append(_dorme())
        assert evento(filhos[1]) is True
        arvore.completar_proc_fs()                          # it was there when the window opened
        assert arvore.nodes[filhos[1].pid].nasceu_na_captura is False
        filhos.append(_dorme())
        assert evento(filhos[2]) is True
        arvore.reset()
        assert arvore.pids_de_antes == set()
    finally:
        for p in filhos:
            p.kill()
            p.wait()


# ------------------------------------------------------------------------------
# Package manager without an answer
# ------------------------------------------------------------------------------
def _gerenciador(monkeypatch, nome, respostas):
    """Only this manager on the host; each query takes the next answer (the last one repeats)."""
    feitas = []
    monkeypatch.setattr(integrity.shutil, "which", lambda n: "/usr/bin/" + n if n == nome else None)
    monkeypatch.setattr(integrity.os.path, "realpath", lambda p: p)
    monkeypatch.setattr(integrity.os.path, "exists", lambda p: True)
    monkeypatch.setattr(integrity, "_usrmerge_variant", lambda p: None)
    monkeypatch.setattr(integrity, "_run",
                        lambda c: feitas.append(c) or (respostas.pop(0) if len(respostas) > 1 else respostas[0]))
    return feitas


CALADO = (integrity.RC_SEM_RESPOSTA, "")


@pytest.mark.parametrize("nome,achou,falha,ninguem", [
    ("dpkg", (0, "openssh-client: /x\n"), CALADO, (1, "")),
    ("rpm", (0, "openssh-10"), (1, ""), (1, "file /x is not owned by any package\n"))])
def test_sem_resposta_nao_e_sem_dono(monkeypatch, nome, achou, falha, ninguem):
    # The second question already finds the owner.
    _gerenciador(monkeypatch, nome, [falha, achou])
    assert integrity.package_owner("/x").startswith("openssh")
    # No answer at all: told apart, and asked again later.
    integrity.clear_cache()
    _gerenciador(monkeypatch, nome, [falha])
    assert integrity.package_owner("/x") is None and integrity.sem_resposta() > 0
    integrity.clear_cache()
    feitas = _gerenciador(monkeypatch, nome, [ninguem])
    assert integrity.package_owner("/x") is None and integrity.sem_resposta() == 0
    integrity.package_owner("/x")
    assert len(feitas) == 1


def test_gerenciador_parado_nao_segura_a_captura(monkeypatch):
    feitas = _gerenciador(monkeypatch, "dpkg", [CALADO])
    for i in range(30):
        integrity.package_owner("/x%d" % i)
    assert len(feitas) == integrity.MAX_SILENCIOS


def test_dpkg_so_instalado_em_host_de_outro_gerenciador_nao_conta(monkeypatch, tmp_path):
    monkeypatch.setattr(integrity, "_DPKG_STATUS", str(tmp_path / "nada"))
    _gerenciador(monkeypatch, "dpkg", [(2, "")])
    assert integrity.package_owner("/x") is None and integrity.sem_resposta() == 0


def _ver(tmp_path, agora):
    return M.detectar(Contexto(raiz=str(tmp_path / "raiz"), estado_dir=str(tmp_path), agora=agora))


@pytest.fixture
def um_setuid(tmp_path, monkeypatch):
    alvo = tmp_path / "raiz" / "usr" / "lib" / "openssh"
    alvo.mkdir(parents=True)
    (alvo / "ssh-keysign").write_text(u"x")
    (alvo / "ssh-keysign").chmod(0o4755)
    item = {"arquivo": "/usr/lib/openssh/ssh-keysign", "modo": "0o4755", "uid": 0, "gid": 0, "setuid": True,
            "mtime": 1.0}
    monkeypatch.setattr(M, "varrer", lambda *a, **k: ([dict(item)], True))
    respostas = []
    monkeypatch.setattr(M, "_dono_de_pacote", lambda _p: respostas.pop(0))
    return tmp_path, respostas


@pytest.mark.parametrize("respostas,titulos", [
    (["sem_resposta", "openssh-client"], [None, None, None]),
    (["sem_resposta", "sem_resposta"], [None, "could not be checked", "could not be checked"]),
    ([None, None], ["outside any package", "outside any package", "outside any package"]),
    ([None, "openssh-client"], ["outside any package", None, None])])
def test_arquivo_setuid_perguntado_de_novo_na_captura_seguinte(um_setuid, respostas, titulos):
    pasta, fila = um_setuid
    fila.extend(respostas)
    for n, esperado in enumerate(titulos):
        achados = _ver(pasta, 1000.0 + n * 60)
        assert [bool(esperado)] == [bool(achados)]
        if esperado:
            assert esperado in achados[0].title
    assert not fila
