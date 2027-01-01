# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_motor_core.py
# DESCRIPTION: CO-RE engine as default and BCC as fallback (D-051, C-024), the engine interface without BCC (F-453:
# AUD-109, AUD-110, AUD-115), the comparison mode (F-454) and the seven new probes in both engines (F-436). The live
# load
# cases only run as root on a host where CO-RE loads (.161); elsewhere they are skipped.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import subprocess
import threading
import time

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(rel):
    return io.open(os.path.join(RAIZ, rel), encoding="utf-8").read()


# ------------------------------------------------------------------------------
# Engine choice
# ------------------------------------------------------------------------------
class _Motor(object):
    def __init__(self, nome, falha=None):
        self.nome, self.falha, self.opcionais = nome, falha, {}
        self.carregado = False

    def carregar(self):
        if self.falha:
            raise RuntimeError(self.falha)
        self.carregado = True


def _criar(config, core_ok=True, core_falha=None, bcc_falha=None):
    from src.probes.selecao import criar_motor
    criados = []

    def core(_log):
        criados.append("core")
        return _Motor("core", core_falha)

    def bcc(_log):
        criados.append("bcc")
        return _Motor("bcc", bcc_falha)
    b, info, sec = criar_motor(config, log=lambda *_a: None,
                               disponivel=lambda: (core_ok, "" if core_ok else "kernel sem BTF"),
                               criar_core=core, criar_bcc=bcc)
    return b, info, sec, criados


def test_auto_escolhe_core_quando_pode():
    b, info, sec, criados = _criar({})
    assert b.nome == "core" and info["motor"] == "core" and sec is None
    assert criados == ["core"] and info["motivo"] == "CO-RE disponivel neste host"


def test_auto_cai_no_bcc_sem_btf_e_quando_o_core_falha():
    b, info, _s, criados = _criar({}, core_ok=False)
    assert b.nome == "bcc" and criados == ["bcc"]
    assert "kernel sem BTF" in info["motivo"]
    b, info, _s, criados = _criar({}, core_falha="bpf_object__load falhou")
    assert b.nome == "bcc" and criados == ["core", "bcc"]
    assert "bpf_object__load falhou" in info["motivo"]


def test_nenhum_motor_diz_os_dois_motivos():
    b, info, _s, _c = _criar({}, core_ok=False, bcc_falha="sem cabecalhos")
    assert b is None and "kernel sem BTF" in info["motivo"] and "sem cabecalhos" in info["motivo"]


def test_modo_forcado_e_comparar():
    b, info, _s, criados = _criar({"daemon": {"probe_engine": "bcc"}})
    assert b.nome == "bcc" and criados == ["bcc"]
    b, info, _s, _c = _criar({"daemon": {"probe_engine": "core"}}, core_ok=False)
    assert b is None
    b, info, sec, criados = _criar({"daemon": {"probe_engine": "comparar"}})
    assert b.nome == "core" and sec.nome == "bcc" and criados == ["core", "bcc"]
    _b, info, _s, _c = _criar({"daemon": {"probe_engine": "outro"}})
    assert info["modo"] == "auto"


def test_disponivel_diz_o_que_falta():
    from src.probes import backend_core as bc

    class _Lib(object):
        def __init__(self, v):
            self.v = v

        def libbpf_major_version(self):
            return self.v[0]

        def libbpf_minor_version(self):
            return self.v[1]

    def _lib(v):
        lib = _Lib(v)
        lib.libbpf_major_version = type("F", (), {"__call__": lambda s: v[0]})()
        lib.libbpf_minor_version = type("F", (), {"__call__": lambda s: v[1]})()
        return lib

    def sim(p):
        return True
    assert bc.disponivel("/o", "6.4.0", existe=lambda p: p != bc.BTF)[1].startswith("kernel sem BTF")
    assert "ring buffer" in bc.disponivel("/o", "5.3.18", existe=sim)[1]
    assert "objeto CO-RE ausente" in bc.disponivel("/o", "6.4", existe=lambda p: p != "/o")[1]
    assert "libbpf.so.1" in bc.disponivel("/o", "6.4", existe=sim, carregar=lambda: None)[1]
    assert "anterior a 1.0" in bc.disponivel("/o", "6.4", existe=sim,
                                             carregar=lambda: _lib((0, 8)))[1]
    assert bc.disponivel("/o", "6.12", existe=sim, carregar=lambda: _lib((1, 2))) == (True, "")


def test_host_sem_bcc_mas_com_core_sobe():
    from src.core import requisitos as rq
    base = dict(release="6.4.0", euid=0, python=(3, 6), sistema="Linux",
                existe=lambda p: False, existe_arquivo=lambda p: False,
                importar_bcc=lambda: "ImportError: bcc")
    assert rq.conferir_host(core=lambda: (True, ""), **base) == ([], [])
    recusas, _a = rq.conferir_host(core=lambda: (False, "sem BTF"), motor="core", **base)
    assert [r["requisito"] for r in recusas] == ["motor CO-RE (daemon.probe_engine: core)"]
    recusas, _a = rq.conferir_host(core=lambda: (True, ""), motor="bcc", **base)
    assert [r["requisito"] for r in recusas] == ["modulo python3-bcc",
                                                 "cabecalhos do kernel em uso"]
    # A kernel with an unrecognized version passes the check (AUD-118).
    recusas, _a = rq.conferir_host(core=lambda: (False, "x"), **dict(base, release="xyz"))
    assert "modulo python3-bcc" in [r["requisito"] for r in recusas]


# ------------------------------------------------------------------------------
# Engine interface (F-453)
# ------------------------------------------------------------------------------
def test_motor_e_interface_nao_importam_o_bcc():
    """AUD-109: engine.py and the interface import without python3-bcc."""
    for rel in ("src/core/engine.py", "src/probes/backend_core.py", "src/probes/selecao.py"):
        assert not re.search(r"^\s*(from bcc|import bcc)", _fonte(rel), re.M), rel
    backend = _fonte("src/probes/backend.py")
    topo = backend.split("class BackendBcc")[0]
    assert not re.search(r"^(from bcc|import bcc)", topo, re.M)


def test_bcc_entrega_o_evento_decodificado():
    """AUD-110: the handler receives the event, never (cpu, data, size)."""
    from src.probes.backend import BackendBcc

    class _Tabela(object):
        def __init__(self):
            self.cb = None

        def event(self, dados):
            return ("decodificado", dados)

        def open_perf_buffer(self, cb, page_cnt=64, lost_cb=None):
            self.cb = cb
    b = BackendBcc(log=lambda *_a: None)
    b.bpf = dict((c, _Tabela()) for c in ("events", "events_raros", "dns_events", "tls_events", "args_events",
                                          "events_de_root", "args_de_root"))
    recebidos = []
    b.abrir_canais({"events": recebidos.append}, lambda *_a: None)
    b.bpf["events"].cb(3, b"cru", 3)
    b.bpf["events_raros"].cb(3, b"raro", 4)         # [F-695] the same handler
    assert recebidos == [("decodificado", b"cru"), ("decodificado", b"raro")]


def _motor_sem_init():
    E = pytest.importorskip("src.core.engine", reason="engine importa process_tree (Linux)")
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock = threading.RLock()
    m.config = {"daemon": {"probe_compare_captures": 2}}
    m.motor_info = {"motor": "core"}
    m._contagem = {"principal": {}, "secundario": {}}
    m._capturas_comparadas = 0
    m.em_janela = True
    return E, m


def test_comparacao_conta_e_solta_o_segundo_motor():
    _E, m = _motor_sem_init()
    m.secundario = object()
    for t in ("E", "E", "O"):
        m._contar("principal", t)
    trata = m._contar_secundario("events")

    class _Ev(object):
        type_id = b"E"
    trata(_Ev())
    m._fecha_comparacao()
    assert m.comparacao["por_tipo"]["E"] == {"principal": 2, "secundario": 1}
    assert m.comparacao["diferencas"] == ["E", "O"]
    assert m.secundario is not None
    m._fecha_comparacao()
    assert m.secundario is None and m._motor_a_soltar is not None


def test_desmonte_nao_solta_o_objeto_com_a_leitura_viva():
    _E, m = _motor_sem_init()

    class _B(object):
        soltou = False

        def ajustar(self, *a):
            pass

        def descarregar(self):
            _B.soltou = True
    para = threading.Event()
    th = threading.Thread(target=para.wait, args=(15,))
    th.start()
    m.backend, m.secundario, m.poll_thread = _B(), None, th
    m.running, m._poll_ativo = True, True
    t0 = time.time()
    m.cleanup()
    assert not _B.soltou and m.backend is not None and time.time() - t0 < 12
    para.set()
    th.join()
    m.cleanup()
    assert _B.soltou and m.backend is None


def test_leitura_que_para_fica_registrada():
    _E, m = _motor_sem_init()

    class _B(object):
        def abrir_canais(self, *a):
            raise OSError(9, "descritor invalido")
    m.backend, m.secundario, m._poll_ativo = _B(), None, True
    m._evento_perdido = lambda n: None
    m._poll_loop()
    assert "descritor invalido" in m.falha_leitura


# ------------------------------------------------------------------------------
# New probes (F-436) and parity between the engines (D-047)
# ------------------------------------------------------------------------------
def test_mesmas_sondas_nos_dois_motores():
    bcc = set(re.findall(r"^int syscall__(\w+)\(", _fonte("src/probes/base_trace.c"), re.M))
    core = set(re.findall(r'SEC\("ksyscall/(\w+)"\)', _fonte("src/probes/core/base_trace.bpf.c")))
    assert bcc == core
    assert {"execveat", "process_vm_writev", "kexec_file_load", "chmod", "fchmodat",
            "io_uring_setup", "userfaultfd"} <= bcc
    from src.probes.backend_core import PROGRAMAS, SEM_LIMITE
    nomes_core = set(re.findall(r"int BPF_\w+\((si_\w+)|^int (si_(?:tp|fx)_\w+)",
                                _fonte("src/probes/core/base_trace.bpf.c"), re.M))
    nomes_core = set(a or b for a, b in nomes_core)
    variantes = set(fexit for fexit, _funcao in SEM_LIMITE.values())
    assert set(p for p, *_ in PROGRAMAS) == nomes_core - variantes
    assert variantes <= nomes_core and set(SEM_LIMITE) <= nomes_core
    assert "filter_pid" not in _fonte("src/probes/core/base_trace.bpf.c")
    assert "BPF_MAP_TYPE_PERF_EVENT_ARRAY" not in _fonte("src/probes/core/base_trace.bpf.c")


def _evento(**campos):
    from src.probes.backend_core import EventoT
    ev = EventoT()
    for k, v in campos.items():
        setattr(ev, k, v)
    return ev


def test_motor_trata_as_sondas_novas():
    E = pytest.importorskip("src.core.engine", reason="engine importa process_tree (Linux)")
    pt = pytest.importorskip("src.collectors.process_tree")
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock = threading.RLock()
    m.tree = pt.ProcessTree()
    m.em_janela = True
    m.secundario = None
    m._execucoes = E.Execucoes()
    pid = os.getpid() + 100000
    base = dict(pid=pid, ppid=1, uid=0, comm=b"teste", prio=120)
    m._execucoes.pedido(E.Pedido(pid, 0, 0, "/bin/true", "", True, 5))
    m._trata_evento_bpf(_evento(type_id=b"E", filename=b"/bin/true", **base))
    m._trata_evento_bpf(_evento(type_id=b"F", filename=b"/tmp/x", valor=0o4755, **base))
    m._trata_evento_bpf(_evento(type_id=b"I", valor=4, **dict(base, prio=0)))
    m._trata_evento_bpf(_evento(type_id=b"I", valor=0x80000, **dict(base, prio=1)))
    m._trata_evento_bpf(_evento(type_id=b"P", inspector_pid=77, **dict(base, prio=-2)))
    m._trata_evento_bpf(_evento(type_id=b"E", filename=b"/bin/ls", proto=0, **base))
    n = m.tree.nodes[pid]
    assert n.execveat_calls == ["/bin/true"]
    assert n.setid_changes == ["/tmp/x (modo 4755)"]
    assert n.kernel_primitives == ["io_uring_setup (4 entradas)", "userfaultfd (flags 0x80000)"]
    assert "process_vm_writev -> pid 77" in n.mem_access
    m.tree.aggregate_stats()
    for tag in ("EXECVEAT", "SETID_BIT", "KERNEL_PRIMITIVE"):
        assert tag in n.context_tags


def test_chamada_recusada_nao_vira_carga_na_janela(monkeypatch):
    """[F-797, F-594] FAILS on 8be973e: a refused finit_module counted as a module loaded."""
    E = pytest.importorskip("src.core.engine", reason="engine importa process_tree (Linux)")
    pt = pytest.importorskip("src.collectors.process_tree")
    from src.core import vigilancia as V
    monkeypatch.setattr(V, "_setuid_do_host", {(0, 5, 0): "/usr/bin/sudo"})
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock, m.tree, m.em_janela, m.secundario = threading.RLock(), pt.ProcessTree(), True, None
    m._probes_opcionais = {"module_load": True}
    pid = os.getpid() + 100000
    base = dict(pid=pid, ppid=1, uid=1000, comm=b"teste", prio=120)
    m._trata_evento_bpf(_evento(type_id=b"M", **base))
    m._trata_evento_bpf(_evento(type_id=b"K", **base))
    m._trata_evento_bpf(_evento(type_id=b"S", new_uid=1000, new_euid=0, marcas=V.M_PROG_SETUID, exe_ino=5, **base))
    no = m.tree.nodes[pid]
    assert (no.kernel_module_loads, no.kexec_calls, no.cred_changes) == (0, 0, [])
    assert len(no.refused_calls) == 2
    m._trata_evento_bpf(_evento(type_id=b"S", new_uid=1000, new_euid=0, exe_ino=6, **base))
    assert no.cred_changes == ["1000->1000 (euid 0)"]
    m._trata_evento_bpf(_evento(type_id=b"M", filename=b"p=1", marcas=V.M_PERMITIDO, **base))
    m._trata_evento_bpf(_evento(type_id=b"M", filename=b"mau", valor=1 << 13,
                                marcas=V.M_PERMITIDO | V.M_ACEITO, **base))
    assert (no.kernel_module_loads, no.module_args, no.modules_loaded) == (1, ["p=1"], ["mau (E)"])
    m._trata_evento_bpf(_evento(type_id=b"K", marcas=V.M_PERMITIDO, **base))
    assert no.kexec_calls == 1


def test_motor_registrado_no_relatorio():
    from src.exporters.html_report import render_motor_das_sondas
    assert "nao registrado" in render_motor_das_sondas(None)
    html = render_motor_das_sondas({"motor": "core", "motivo": "CO-RE disponivel neste host"},
                                   {"principal": "core", "secundario": "bcc",
                                    "por_tipo": {"E": {"principal": 2, "secundario": 2},
                                                 "O": {"principal": 9, "secundario": 8}},
                                    "diferencas": ["O"]})
    assert "CO-RE (libbpf)" in html and "diferenca nos tipos: O" in html


def test_cenario_e_pacote():
    chaos = _fonte("tools/chaos_maker.sh")
    for p in ("probe_f436_execveat", "probe_f436_vm_writev", "probe_f436_kexec_file",
              "probe_f436_setuid", "probe_f436_uring_uffd"):
        assert chaos.count(p) >= 2, p
    assert 'pkill -f "probe_f436_"' in chaos and "ENABLE_SONDAS_NOVAS=true" in chaos
    spec = _fonte("sys-inspector.spec")
    topo = spec.split("%package agent")[0]
    assert "BuildArch:      noarch" not in topo
    agente = spec.split("%package agent")[1].split("%description agent")[0]
    assert "Requires:       libbpf1" in agente and "Recommends:     python3-bcc" in agente
    assert "make -C src/probes/core" in spec


# ------------------------------------------------------------------------------
# Live load (root only, with CO-RE available)
# ------------------------------------------------------------------------------
def _pode_carregar():
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    try:
        from src.probes.backend_core import disponivel
        return disponivel()[0]
    except Exception:
        return False


@pytest.mark.skipif(not _pode_carregar(), reason="precisa de root e do CO-RE disponivel")
def test_core_carrega_ve_execucao_e_solta():
    from src.probes.backend_core import BackendCore
    b = BackendCore(log=lambda *_a: None)
    b.carregar()
    try:
        # chmod and mknod do not exist on aarch64 (only fchmodat and mknodat): an expected absence outside x86_64
        # (AUD-130).
        import platform
        sem = [k for k, v in b.opcionais.items() if not v]
        if platform.machine() != "x86_64":
            sem = [k for k in sem if not k.endswith(("sys_chmod", "sys_mknod", "sys_open",
                                                     "sys_creat"))]
        # fchmodat2 exists since kernel 6.6.
        sem = [k for k in sem if not k.endswith("sys_fchmodat2")]
        assert sem == [], sem
        b.definir_filtro(os.getpid())
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        vistos, args = [], []
        b.abrir_canais({"events": lambda ev: vistos.append(
            (ev.type_id, ev.filename.decode(errors="replace"), int(ev.proto))),
            "args_events": lambda ev: args.append(bytes(ev.args).split(b"\0")[0])},
            lambda *_a: None)
        subprocess.call(["/bin/true", "marca_si_core"])
        fim = time.time() + 3
        while time.time() < fim and not any(f == "/bin/true" for _t, f, _p in vistos):
            b.sondar(100)
        assert (b"E", "/bin/true", 0) in vistos
        assert b"marca_si_core" in args
        assert b.tamanho_errado == 0
    finally:
        b.descarregar()
    assert b._links == [] and b._obj is None
