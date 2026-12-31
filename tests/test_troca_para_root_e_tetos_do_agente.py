# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_troca_para_root_e_tetos_do_agente.py
# DESCRIPTION: The change to root judged by itself, and the limits of the agent kept for each user.
#
# WHY: On 2026-12-31 the final audit found a change to root hidden by a high capability, official
#      setuid programs taken as strange, a strange one that was running before the agent and took
#      root again without a trigger, and four limits that one user could use up for the others.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import shutil
import subprocess
import threading
from types import SimpleNamespace

import pytest

from src.collectors import process_security as P
from src.collectors.tetos_da_captura import Tetos
from src.core import execucoes as X
from src.core import nome_tls as NT
from src.core import vigilancia as V
from src.detections import root_sem_mediador as R

SO_ROOT = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="creates files of root")
CAPS = "Non-root process holds"
VIROU = "Process became root without sudo"
SUDO, OUTRO = 5, 6                          # inodes
UM_USUARIO = [(1000, 1000, 1000), (100000, 165535, 1000)]


@pytest.fixture
def motor(monkeypatch):
    engine = pytest.importorskip("src.core.engine")
    from src.collectors import process_tree
    m = engine.SysInspectorEngine.__new__(engine.SysInspectorEngine)
    m.lock, m.tree, m.em_janela, m.secundario = threading.RLock(), process_tree.ProcessTree(), True, None
    m.modo, m.ao_gatilho, m.eventos_perdidos = V.MODO_CONTINUO, None, 0
    m._execucoes, m.vigilancia = engine.Execucoes(), V.Vigilancia()
    monkeypatch.setattr(V, "_setuid_do_host", {(0, SUDO, 0): "/usr/bin/sudo"})
    return m


def _trocas(motor, trocas, comm=b"teste"):
    """Credential changes (uid, new uid, new euid, marks, inode); returns the process and its findings."""
    from src.probes.backend_core import EventoT
    pid = os.getpid() + 100000
    for ordem, (uid, novo, efetivo, marcas, inode) in enumerate(trocas):
        evento = EventoT()
        for nome, valor in dict(pid=pid, ppid=1, uid=uid, comm=comm, prio=120, type_id=b"S", new_uid=novo, new_euid=efetivo,
                                marcas=marcas, exe_ino=inode, loginuid=4294967295, quando=10 + ordem).items():
            setattr(evento, nome, valor)
        motor._trata_evento_bpf(evento)
    no = json.loads(json.dumps(motor.tree.to_json()))[str(pid)]
    return no, P.collect_process_security({str(pid): no})


# ------------------------------------------------------------------------------
# [F-866] The change to root and the capabilities are two facts
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("caps, servico", [(["CAP_NET_RAW"], ""), (["CAP_SYS_ADMIN"], ""), (["CAP_NET_RAW"], "x.service")])
def test_a_high_capability_does_not_take_the_place_of_the_change(monkeypatch, caps, servico):
    """FAILS on 163de8f: only the finding of the capability came out, Low or Info."""
    monkeypatch.setattr(P, "_servico_de_pacote", lambda proc: servico)
    proc = {"pid": 7, "uid": 33, "cmd": "x", "root_sem_oficio": 33, "seguranca": {"caps_altas": caps, "uid_real": 33}}
    achados = P.collect_process_security({"7": proc})
    assert sorted(a.title[:len(VIROU)] == VIROU for a in achados) == [False, True]
    troca, = [a for a in achados if a.title.startswith(VIROU)]
    assert (troca.severity, troca.technique) == ("High", "T1068")
    proc.pop("root_sem_oficio")
    achado, = P.collect_process_security({"7": proc})
    assert achado.title.startswith(CAPS)


# ------------------------------------------------------------------------------
# [F-867] The setuid programs in the folders inside the ones of the system
# ------------------------------------------------------------------------------
def _planta(caminho, modo=0o4755, dono=0):
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text("x")
    os.chown(str(caminho), dono, dono)
    os.chmod(str(caminho), modo)


@SO_ROOT
def test_helpers_in_folders_inside_the_ones_of_the_system(tmp_path):
    """FAILS on 163de8f: the list had only the folders of a few distributions, without the ones inside."""
    arvore, fora = tmp_path / "libexec", tmp_path / "opt"
    for parte in ("polkit-1/polkit-agent-helper-1", "sssd/krb5_child", "direto", "x86_64/dbus-1/launch-helper"):
        _planta(arvore / parte)
    _planta(arvore / "a/b/c/fundo-demais")
    _planta(arvore / "comum/sem-setuid", 0o755)
    _planta(arvore / "alheio/de-outro-dono", dono=1000)
    _planta(arvore / "aberta/plantado")
    os.chmod(str(arvore / "aberta"), 0o777)
    _planta(arvore / "de-usuario/plantado")
    os.chown(str(arvore / "de-usuario"), 1000, 1000)
    _planta(arvore / "de-grupo/plantado")
    os.chown(str(arvore / "de-grupo"), 0, 100)
    os.chmod(str(arvore / "de-grupo"), 0o775)
    _planta(fora / "plantado")
    os.symlink(str(fora), str(arvore / "atalho"))
    achados = set(V.programas_setuid((), (str(arvore),)).values())
    assert achados == {str(arvore / p) for p in ("polkit-1/polkit-agent-helper-1", "sssd/krb5_child", "direto",
                                                 "x86_64/dbus-1/launch-helper")}


@SO_ROOT
@pytest.mark.skipif(not shutil.which("find"), reason="needs find")
def test_every_setuid_program_of_a_package_of_this_host_is_known():
    """FAILS on 163de8f in openSUSE, SLES and Oracle Linux."""
    from src.collectors.integrity import package_owner
    conhecidos = set(os.path.realpath(p) for p in V.programas_setuid().values())
    raizes = [r for r in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec") if os.path.isdir(r)]
    achados = subprocess.check_output(["find"] + raizes + ["-type", "f", "-uid", "0", "-perm", "-4000"])
    achados = set(os.path.realpath(p) for p in achados.decode().splitlines())
    assert achados and [p for p in sorted(achados - conhecidos) if package_owner(p)] == []


# ------------------------------------------------------------------------------
# [F-868, F-869, F-874] What the kernel said of the change
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("marcas, inode, regra", [
    (V.M_PROG_SETUID | V.M_PRIVILEGIADO, OUTRO, "root_sem_trocador"),   # it was running before the agent
    (V.M_PROG_SETUID, OUTRO, "root_sem_trocador"),
    (V.M_PROG_SETUID | V.M_PRIVILEGIADO, SUDO, None),
    (V.M_PRIVILEGIADO, 0, None)])                                       # a daemon with root saved
def test_strange_setuid_program_that_takes_root_again(motor, marcas, inode, regra):
    """FAILS on 163de8f: with the effective uid of root before, the program was not looked at."""
    registro = V.registro_do_evento("S", 9, 77, 1000, "x", uid_novo=0, euid_novo=0, marcas=marcas, exe_ino=inode,
                                    exe_dev=0, exe_ger=0)
    assert V.regra_disparada(registro) == regra
    no, achados = _trocas(motor, [(1000, 0, 0, marcas, inode)])
    assert bool([a for a in achados if a.title.startswith(VIROU)]) == bool(regra)
    assert ("root_sem_oficio" in no) == bool(regra)


def test_service_born_root_that_changes_user_and_comes_back(motor, monkeypatch):
    """FAILS on 163de8f: coming back marked it as a common user that became root, a false High."""
    monkeypatch.setattr(P, "_le", lambda caminho, binario=False: "Uid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n"
                        if caminho.endswith("/status") else None)
    ida, volta = (0, 33, 33, V.M_PRIVILEGIADO, 0), (33, 0, 0, V.M_PRIVILEGIADO, 0)
    no, achados = _trocas(motor, [ida, volta, ida])
    assert no["uid"] == 33 and no["foi_root"] and not no.get("virou_root")
    assert [a for a in achados if a.title.startswith(CAPS)] == []


def test_service_born_root_that_comes_back_without_the_privilege(motor):
    """The opposite case: it gave root up for good, and a flaw gave it back."""
    no, achados = _trocas(motor, [(0, 33, 33, V.M_PRIVILEGIADO, 0), (33, 0, 0, 0, 0)])
    assert no["virou_root"] and [a.severity for a in achados if a.title.startswith(VIROU)] == ["High"]


@pytest.mark.parametrize("isencao, achado", [("pid1", False), ("none", True)])
def test_systemd_exemption_is_the_same_inside_the_window(motor, monkeypatch, isencao, achado):
    """FAILS on 163de8f: inside the window the default was always used."""
    monkeypatch.setattr(V, "_do_pid_1", lambda programa: True)
    motor.vigilancia.escalada = SimpleNamespace(isencao_systemd=isencao)
    _no, achados = _trocas(motor, [(33, 0, 0, V.M_CAP_SETUID, 1)], comm=b"(servico)")
    assert bool([a for a in achados if a.title.startswith(VIROU)]) is achado


def test_runuser_is_a_privilege_mediator():
    assert "runuser" in P.MEDIADORES_DE_PRIVILEGIO


# ------------------------------------------------------------------------------
# [F-871] sg changes the group, and explains no root process under it
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("programa, severidade", [("sg", ["High"]), ("newgrp", ["High"]), ("sudo", [])])
def test_change_of_group_does_not_explain_a_root_process(tmp_path, monkeypatch, programa, severidade):
    """FAILS on 163de8f: a process that became root under sg was exempted."""
    monkeypatch.setattr(R, "_instalado", lambda contexto, no, cache: no["exe_path"])
    monkeypatch.setattr(R, "_setuid_root", lambda contexto, exe: exe.endswith(("sg", "newgrp", "sudo")))

    def no(pid, ppid, exe, uid, efetivo=None):
        return {"pid": pid, "ppid": ppid, "exe_path": exe, "cmd": exe, "uid": uid,
                "loginuid": 1000 if ppid else None,
                "seguranca": {"uid_efetivo": uid if efetivo is None else efetivo}}
    nos = [no(1, 0, "/usr/lib/systemd/systemd", 0), no(500, 1, "/usr/sbin/sshd", 0), no(600, 500, "/usr/bin/bash", 1000),
           no(700, 600, "/usr/bin/" + programa, 1000, 0), no(800, 700, "/usr/bin/bash", 0)]
    achados = R.detectar(SimpleNamespace(processos={str(n["pid"]): n for n in nos}, raiz=str(tmp_path)))
    assert [a.severity for a in achados] == severidade      # and none about sg itself
    assert all(a.evidence["pid"] == "800" for a in achados)


# ------------------------------------------------------------------------------
# [F-870, F-872, F-873] Limits of each user, with a room for root
# ------------------------------------------------------------------------------
def test_executions_of_a_user_do_not_take_out_the_one_of_root(motor):
    """FAILS on 163de8f: the oldest one left, of whoever it was, and nothing was counted."""
    fila = X.Execucoes(maximo=4, dono=Tetos(UM_USUARIO).dono)
    motor._execucoes, completos = fila, []
    fila.executou(1, 5, "/usr/bin/id", completos.append, uid=0)
    for i in range(20):
        fila.executou(100 + i, 6, "/bin/true", completos.append, uid=100000 + i)
    assert len(fila._feitas) == 4 and 1 in fila._feitas and fila.sem_pedido == 17
    fila.pedido(X.Pedido(1, 0, 4, "/usr/bin/id", "-u", False, 0))
    assert [p.args for p in completos] == ["-u"]
    # The request of the one that left is not told as a refused execution.
    fila.pedido(X.Pedido(100, 100000, 6, "/bin/true", "", False, 0))
    assert fila.recusados(100 * 10 ** 9) == [] and fila.sem_resposta == 1
    bloco = motor.recolher_vigilancia()
    assert bloco["execucoes_sem_argumentos"] == 20 and "execucoes_sem_argumentos" not in motor.recolher_vigilancia()
    assert not fila._feitas_por and not fila._por_dono


def test_sums_of_a_user_leave_room_for_the_others(monkeypatch):
    """FAILS on 163de8f: the first 2,000 processes took the whole room."""
    monkeypatch.setattr(V, "Tetos", lambda *a: Tetos(UM_USUARIO))
    v = V.Vigilancia()
    parte = V.MAX_PROCESSOS_SOMADOS // 4
    for i in range(V.MAX_PROCESSOS_SOMADOS + 500):
        v.somar(10000 + i, "x", "O", arquivo="/a", uid=100000 + i)
    for uid in (0, 2000):
        v.somar(uid + 5, "y", "R", 10, uid=uid)
    v.somar(10000, "x", "TX", 3)
    bloco = v.recolher(V.MODO_CONTINUO)
    assert {"5", "2005"} <= set(bloco["somados_por_processo"]) and len(bloco["somados_por_processo"]) == parte + 2
    assert bloco["somados_descartados_por"] == [{"uid": 1000, "quantos": V.MAX_PROCESSOS_SOMADOS + 500 - parte}]
    assert "somados_descartados_por" not in v.recolher(V.MODO_CONTINUO)
    for uid in range(3000, 3010):
        for i in range(parte):
            v.somar(uid * 10000 + i, "x", "R", 1, uid=uid)
    for i in range(parte):
        v.somar(50 + i, "r", "R", 1, uid=0)
    assert len(v._somados) == V.MAX_PROCESSOS_SOMADOS and v._somados_por_dono[0] == parte


@pytest.mark.skipif(not os.path.exists("/proc/self/status"), reason="needs /proc")
def test_user_of_a_sum_without_an_event():
    assert V._uid_do_processo(os.getpid()) == os.getuid()
    assert V._uid_do_processo(2 ** 22 + 5) is None and V._uid_do_processo("x") is None


def test_connections_of_the_ids_of_one_user_count_together():
    """FAILS on 163de8f: with the ids of /etc/subuid one user held the room of all of them."""
    nomes = NT.NomesTls(dono=Tetos(UM_USUARIO).dono)
    nomes.receber("de outro", 2000, 0, b"\x16\x03\x01")
    for i in range(2000):
        nomes.receber(i, 100000 + i, 0, b"\x16\x03\x01")
    assert nomes._por_usuario == {2000: 1, 1000: NT.POR_USUARIO}


def test_engine_gives_the_account_to_the_names(motor, monkeypatch):
    from src.core import engine
    monkeypatch.setattr(engine, "tetos", lambda: Tetos(UM_USUARIO))
    assert motor._nomes_tls()._dono(100005) == 1000


def test_new_counts_are_said_in_the_report():
    from src.core import i18n
    from src.core.forma_da_captura import sanear_captura
    from src.exporters.html_report import render_eventos_entre_capturas
    bloco = {"modo": "continuo", "registros": [], "execucoes_sem_argumentos": 3, "somados_descartados": 9,
             "somados_descartados_por": [{"uid": 1000, "quantos": 7}, {"uid": None, "quantos": 2}, "x"]}
    bloco = sanear_captura({"eventos_entre_capturas": bloco})["eventos_entre_capturas"]
    antes = i18n.atual()
    try:
        i18n.definir("en")
        texto = render_eventos_entre_capturas(bloco)
    finally:
        i18n.definir(antes)
    assert "3 execution(s) without the arguments" in texto and "UID 1000: 7; user not identified: 2" in texto
    ruim = {"modo": "continuo", "execucoes_sem_argumentos": "x", "somados_descartados": [], "somados_descartados_por": 5}
    assert set(sanear_captura({"eventos_entre_capturas": ruim})["eventos_entre_capturas"]) == {"modo"}
