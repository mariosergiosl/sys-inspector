# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_privilegio_ambiente_e_coletores_da_auditoria.py
# DESCRIPTION: Effective privilege and risky environment per process (new collection) and the remaining defects of
# process_tree, inventory, events and capture comparison pointed out by the external audit.
#
# WHY: Lot of 2026-11-23 (fourth block). Samples of /proc/<pid>/status and environ follow the format documented in
# proc(5); the lab run checks against .161.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.collectors import process_security as P
from src.core.findings import SEV_HIGH, SEV_LOW, SEV_MEDIUM

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

STATUS = ("Name:\tsvc\nUid:\t1000\t1000\t1000\t1000\n"
          "CapEff:\t0000000000200000\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t0\nSeccomp:\t2\n")


# ------------------------------------------------------------------------------
# RISKY ENVIRONMENT: CLOSED LIST
# ------------------------------------------------------------------------------
def test_so_a_lista_fechada_entra_e_segredo_nunca():
    env = (b"PATH=/bin\0LD_PRELOAD=/tmp/x.so\0AWS_SECRET_ACCESS_KEY=abc\0"
           b"PYTHONPATH=/opt/p\0SENHA=123\0")
    achadas = P.ler_ambiente_de_risco(env)
    assert achadas == {"LD_PRELOAD": "/tmp/x.so", "PYTHONPATH": "/opt/p"}
    assert "AWS_SECRET_ACCESS_KEY" not in str(achadas)


def test_ambiente_nao_lido_e_vazio_sao_diferentes():
    assert P.ler_ambiente_de_risco(None) is None
    assert P.ler_ambiente_de_risco(b"PATH=/bin\0") == {}


# ------------------------------------------------------------------------------
# PRIVILEGIO EFETIVO
# ------------------------------------------------------------------------------
def test_status_com_cap_sys_admin():
    seg = P.ler_status_seguranca(STATUS)
    assert seg == {"cap_eff": "0000000000200000", "cap_bnd": "000001ffffffffff", "caps_altas": ["CAP_SYS_ADMIN"],
                   "uid_real": seg["uid_real"], "uid_efetivo": seg["uid_efetivo"], "no_new_privs": 0, "seccomp": 2}


def test_status_sem_capability_e_kernel_sem_linhas():
    seg = P.ler_status_seguranca("Name:\tx\nCapEff:\t0000000000000000\n")
    assert seg["caps_altas"] == [] and seg["seccomp"] is None
    assert P.ler_status_seguranca(None) is None


def test_achados_de_privilegio_e_de_injecao():
    procs = {
        "10": {"uid": 1000, "cmd": "svc", "seguranca": {"caps_altas":
               ["CAP_SYS_ADMIN"], "cap_eff": "x"}, "env_risco": {}},
        "11": {"uid": 998, "cmd": "networkd", "seguranca": {"caps_altas":
               ["CAP_NET_ADMIN"]}, "env_risco": {}},
        "12": {"uid": 0, "cmd": "root", "seguranca": {"caps_altas":
               ["CAP_SYS_ADMIN"]}, "env_risco": {"LD_PRELOAD": "/tmp/e.so"}},
        "13": {"uid": 1000, "cmd": "ok", "seguranca": {"caps_altas": []},
               "env_risco": {"PYTHONPATH": "/opt"}},
    }
    achados = P.collect_process_security(procs)
    por_alvo = dict((a.target, a) for a in achados if "capabilit" in a.title)
    assert por_alvo["pid:10"].severity == SEV_HIGH
    assert por_alvo["pid:11"].severity == SEV_LOW
    assert "pid:12" not in por_alvo  # root: capability is expected
    injecao = [a for a in achados if "injection" in a.title]
    assert [a.target for a in injecao] == ["pid:12"]
    assert injecao[0].severity == SEV_MEDIUM
    assert injecao[0].technique == "T1574.006"


def test_coletor_novo_entra_no_desfecho():
    fonte = io.open(os.path.join(RAIZ, "src", "collectors", "manager.py"),
                    encoding="utf-8").read()
    assert '_registra(desfecho, "process privileges", "concluido")' in fonte


def test_relatorio_diz_nao_capturado_e_vazio():
    from src.exporters.html_report import render_privilegio_e_ambiente

    class _No(object):
        pass
    antigo = _No()
    assert render_privilegio_e_ambiente(antigo) == ""
    n = _No()
    n.seguranca = None
    n.env_risco = {}
    html = render_privilegio_e_ambiente(n)
    assert "nao capturado" in html and "nenhuma variavel" in html
    n.seguranca = {"caps_altas": ["CAP_SYS_PTRACE"], "cap_eff": "80000",
                   "no_new_privs": 1, "seccomp": 0}
    n.env_risco = {"LD_PRELOAD": "<x>"}
    html = render_privilegio_e_ambiente(n)
    assert "CAP_SYS_PTRACE" in html and "&lt;x&gt;" in html


# ------------------------------------------------------------------------------
# INVENTARIO (auditoria AUD-021)
# ------------------------------------------------------------------------------
def test_todos_os_enderecos_da_interface():
    from src.collectors.system_inventory import enderecos_da_interface
    saida = ("2: eth0    inet 192.168.56.161/24 brd 192.168.56.255 scope global eth0\n"
             "2: eth0    inet 10.0.0.2/8 scope global secondary eth0\n"
             "2: eth0    inet6 fe80::a00:27ff:fe00:1/64 scope link\n")
    assert enderecos_da_interface(saida) == [
        "192.168.56.161", "10.0.0.2", "fe80::a00:27ff:fe00:1"]


@pytest.mark.parametrize("texto, esperado", [
    ("processor\t: 0\nmodel name\t: Intel(R) Xeon(R)\n", "Intel(R) Xeon(R)"),
    ("processor\t: 0\nBogoMIPS\t: 50\nHardware\t: BCM2835\n", "BCM2835"),
    ("processor\t: 0\ncpu\t\t: POWER9 (raw)\n", "POWER9 (raw)"),
    ("processor\t: 0\n", ""),
])
def test_modelo_da_cpu_fora_do_x86(texto, esperado):
    from src.collectors.system_inventory import modelo_da_cpu
    assert modelo_da_cpu(texto) == esperado


def test_resolucao_de_nome_com_prazo():
    import time
    from src.collectors.system_inventory import _com_prazo
    inicio = time.time()
    assert _com_prazo(lambda: time.sleep(5), prazo=0.2) is None
    assert time.time() - inicio < 2
    assert _com_prazo(lambda: "ok") == "ok"


# ------------------------------------------------------------------------------
# EVENTS AND COMPARISON (audit AUD-024B)
# ------------------------------------------------------------------------------
def test_conexao_entra_no_instante_da_captura():
    from src.core.events import events_from_capture, EV_CONNECTION
    payload = {"timestamp": 2000.0, "processes": {"5": {
        "pid": 5, "cmd": "sshd", "start_time": 100.0,
        "connections": ["IPv4 -> 1.2.3.4:443"]}}}
    conexoes = [e for e in events_from_capture(payload, "ag", 1, 0.0)
                if e["type"] == EV_CONNECTION]
    assert conexoes and all(e["ts"] == 2000.0 for e in conexoes)


def test_instante_corrigido_tolera_campos_vazios():
    from src.core.events import corrected_ts
    assert corrected_ts({"ts": None, "clock_offset": None}) == 0.0
    assert corrected_ts({"ts": 10, "clock_offset": 2}) == 8.0


def test_processo_que_troca_a_linha_de_comando_e_mudanca():
    """FAILS on the previous identity, which included the cmd: it became gone+appeared."""
    from src.core.snapshot_diff import diff_snapshots
    base = {"pid": 77, "ppid": 1, "uid": 0, "start_time": 500,
            "exe_path": "/usr/bin/python3", "anomaly_score": 0}
    antes = {"processes": {77: dict(base, cmd="python3 job.py")},
             "findings": []}
    depois = {"processes": {77: dict(base, cmd="[kworker/0:1]")},
              "findings": []}
    r = diff_snapshots(antes, depois)
    assert r["summary"]["changed"] == 1
    assert r["summary"]["appeared"] == 0 and r["summary"]["disappeared"] == 0


# ------------------------------------------------------------------------------
# PROCESS_TREE (auditoria AUD-018B)
# ------------------------------------------------------------------------------
def test_fanotify_so_bloqueia_pela_classe():
    fonte = io.open(os.path.join(RAIZ, "src", "collectors", "process_tree.py"),
                    encoding="utf-8").read()
    assert "FAN_CLASSES_QUE_BLOQUEIAM = 0x4 | 0x8" in fonte
    assert "if hex_flags & FAN_CLASSES_QUE_BLOQUEIAM:" in fonte


def test_ponto_somado_depois_sobe_para_a_subarvore():
    from src.collectors.process_tree import _atualiza_alerta_da_arvore

    class _No(object):
        anomaly_score = 256
        tree_max_score = 0
        tree_has_alert = False
    n = _No()
    _atualiza_alerta_da_arvore(n)
    assert n.tree_max_score == 256 and n.tree_has_alert is True


# ------------------------------------------------------------------------------
# ROOTKIT (auditoria AUD-020)
# ------------------------------------------------------------------------------
def test_modulo_com_sublinhado_acha_arquivo_com_hifen(tmp_path):
    """FAILS on the previous search: it compared the name without normalizing."""
    from src.collectors import rootkit as R
    pasta = tmp_path / "kernel" / "sound"
    pasta.mkdir(parents=True)
    (pasta / "snd-hda-intel.ko.zst").write_text("")
    (pasta / "README").write_text("")
    assert R._caminho_do_ko("snd_hda_intel", base=str(tmp_path)) == \
        str(pasta / "snd-hda-intel.ko.zst")
    assert R._caminho_do_ko("nao_existe", base=str(tmp_path)) is None


def test_arvore_de_modulos_e_percorrida_uma_vez(tmp_path, monkeypatch):
    from src.collectors import rootkit as R
    (tmp_path / "a.ko").write_text("")
    chamadas = []
    original = R.os.walk
    monkeypatch.setattr(R.os, "walk",
                        lambda b: chamadas.append(b) or original(b))
    for nome in ("a", "b", "c"):
        R._caminho_do_ko(nome, base=str(tmp_path))
    assert len(chamadas) == 1


# ------------------------------------------------------------------------------
# NAMESPACES (Parte 4.1 A da auditoria)
# ------------------------------------------------------------------------------
def test_namespaces_que_divergem_do_init():
    init = {"mnt": "mnt:[1]", "net": "net:[2]", "pid": "pid:[3]"}
    proc = {"mnt": "mnt:[9]", "net": "net:[2]", "pid": "pid:[8]"}
    assert P.namespaces_diferentes(proc, init) == ["mnt", "pid"]
    assert P.namespaces_diferentes(dict(init), init) == []
    assert P.namespaces_diferentes(None, init) is None


def test_namespaces_lidos_de_links(tmp_path):
    if not hasattr(os, "symlink") or os.name != "posix":
        pytest.skip("links simbolicos POSIX")
    pasta = tmp_path / "42" / "ns"
    pasta.mkdir(parents=True)
    os.symlink("mnt:[4026531840]", str(pasta / "mnt"))
    assert P.ler_namespaces(42, str(tmp_path)) == {"mnt": "mnt:[4026531840]"}
    assert P.ler_namespaces(43, str(tmp_path)) is None


def test_relatorio_mostra_namespaces():
    from src.exporters.html_report import render_privilegio_e_ambiente

    class _No(object):
        seguranca = None
        env_risco = None
    n = _No()
    n.ns_diff = ["mnt"]
    assert "Namespaces:" in render_privilegio_e_ambiente(n)
    n.ns_diff = []
    assert "os mesmos do PID 1" in render_privilegio_e_ambiente(n)
