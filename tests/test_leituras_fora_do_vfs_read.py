# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_leituras_fora_do_vfs_read.py
# DESCRIPTION: Disk time per process for every way of reading (F-518), with many
#              simultaneous calls (F-519), and the other ways to open a file and
#              to set setuid (F-520).
#
#              Measured on 2026-12-23, kernel 6.4: preadv counted 1 operation of
#              about 220, and 64 threads on a slow disk counted 679 of 4,352.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import ctypes
import os
import re
import sys
import tempfile
import threading

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

FORMATO = ("\tfield:void * ctx;\toffset:8;\tsize:8;\tsigned:0;\n"
           "\tfield:void * req;\toffset:16;\tsize:8;\tsigned:0;\n"
           "\tfield:u64 user_data;\toffset:24;\tsize:8;\tsigned:0;\n"
           "\tfield:int res;\toffset:32;\tsize:4;\tsigned:1;\n")


def _fonte(nome):
    with open(os.path.join(RAIZ, nome), encoding="utf-8") as arq:
        return arq.read()


def test_formato_do_fim_do_io_uring_e_conferido_antes_de_anexar():
    from src.probes.backend import formato_uring_conhecido
    assert formato_uring_conhecido(lambda: FORMATO)
    # Before kernel 5.19 there is no req; another layout is refused, not guessed.
    assert not formato_uring_conhecido(lambda: FORMATO.replace("req;", "outro;"))
    assert not formato_uring_conhecido(lambda: FORMATO.replace("offset:32", "offset:24"))
    assert not formato_uring_conhecido(lambda: "")


def test_retorno_do_bcc_pede_espaco_e_aceita_o_padrao():
    from src.probes.backend import BackendBcc, RETORNOS_SIMULTANEOS

    class Antigo(object):
        def __init__(self, aceita):
            self.aceita, self.vistos = aceita, []

        def attach_kretprobe(self, event, fn_name, **extra):
            if extra and not self.aceita:
                raise TypeError("unexpected keyword argument 'maxactive'")
            self.vistos.append((event, extra.get("maxactive")))

    for aceita, esperado in ((True, RETORNOS_SIMULTANEOS), (False, None)):
        b = BackendBcc(log=lambda *_a: None)
        b.bpf = Antigo(aceita)
        b._anexar_retorno("vfs_read", "f")
        assert b.bpf.vistos == [("vfs_read", esperado)]
    # No return probe outside the function that asks for room.
    corpo = _fonte("src/probes/backend.py")
    assert corpo.count("attach_kretprobe(") == 2


class _Lib(object):
    """libbpf with only the choice of the return programs."""

    def __init__(self, sem_btf=()):
        self.sem_btf, self.carga = sem_btf, {}

    def libbpf_find_vmlinux_btf_id(self, funcao, _tipo):
        return -2 if funcao.decode() in self.sem_btf else 7

    def bpf_object__find_program_by_name(self, _obj, nome):
        return nome.decode()

    def bpf_program__set_autoload(self, prog, carrega):
        self.carga[prog] = bool(carrega)
        return 0


def test_core_escolhe_um_retorno_por_funcao():
    from src.probes.backend_core import BackendCore, SEM_LIMITE
    lib = _Lib(sem_btf=("vfs_readv",))
    b = BackendCore(log=lambda *_a: None, objeto="/x", lib=lib)
    b._escolher_retornos(True)
    for kret, (fexit, funcao) in SEM_LIMITE.items():
        assert lib.carga[fexit] is (funcao != "vfs_readv")
        assert lib.carga[kret] is not lib.carga[fexit]
    b._escolher_retornos(False)
    assert b.sem_limite == {} and all(lib.carga[k] for k in SEM_LIMITE)


@pytest.fixture
def sem_trava_do_motor(monkeypatch):
    """The engine doubles load nothing: a lock never released would stop the other groups of the suite."""
    import conftest
    monkeypatch.setattr(conftest, "_prender_motor", lambda: None)
    monkeypatch.setattr(conftest, "_soltar_motor", lambda: None)


def test_core_volta_ao_kretprobe_quando_o_fexit_e_recusado(sem_trava_do_motor):
    from src.probes.backend_core import BackendCore
    b, tentativas = BackendCore(log=lambda *_a: None, objeto="/x", lib=object()), []
    b._prototipos = lambda: None

    def carrega(com_fexit):
        tentativas.append(com_fexit)
        b.sem_limite = {"si_kr_vfs_read": "si_fx_vfs_read"} if com_fexit else {}
        if com_fexit:
            raise RuntimeError("bpf_object__load falhou")
    b._carregar = carrega
    b.carregar()
    assert tentativas == [True, False]

    def falha(com_fexit):
        b.sem_limite = {}
        raise RuntimeError("sem BTF")
    b._carregar = falha
    with pytest.raises(RuntimeError):
        b.carregar()


def test_nome_do_pedido_io_uring_so_depois_do_filtro():
    """FAILS before AUD-313: the name map was written for the agent itself and at any level."""
    fonte = _fonte("src/probes/core/base_trace.bpf.c")
    for nome in ("si_kp_io_read", "si_kp_io_write"):
        corpo = fonte.split("int BPF_KPROBE(%s," % nome)[1].split("\n}")[0]
        assert corpo.index("si_do_agente(") < corpo.index("si_nomeia_uring(pedido)"), nome
        assert "si_should_emit(" in corpo.split("si_nomeia_uring(pedido)")[0], nome


class _LibQueRecusa(_Lib):
    """libbpf enough for _carregar: every program attaches, except the fexit names in `recusa`."""

    def __init__(self, recusa=()):
        _Lib.__init__(self)
        self.recusa, self.ligados = set(recusa), []

    def bpf_object__open_file(self, _caminho, _opcoes):
        return "obj"

    def libbpf_get_error(self, _ponteiro):
        return 0

    def bpf_object__load(self, _obj):
        return 0

    def bpf_object__find_map_by_name(self, _obj, nome):
        return nome

    def bpf_map__fd(self, _mapa):
        return 3

    def bpf_program__fd(self, _prog):
        return 4

    def bpf_program__attach_kprobe(self, prog, _retorno, _funcao):
        return prog

    def bpf_program__attach(self, prog):
        if prog in self.recusa:
            return None
        self.ligados.append(prog)
        return prog

    def bpf_link__destroy(self, _link):
        return 0

    def bpf_object__close(self, _obj):
        return 0


def test_core_fexit_que_nao_anexa_volta_ao_kprobe_so_naquela_funcao(sem_trava_do_motor, monkeypatch):
    """FAILS before AUD-310: the accept probe stayed off and a refused vfs_read fexit dropped every fexit."""
    from src.probes import retornos
    from src.probes.backend_core import BackendCore
    # Without the tracing folder nothing is created in the kernel of the machine that runs the test.
    monkeypatch.setattr(retornos, "pasta_do_rastreio", lambda: None)
    for recusado, kret in (("si_fx_inet_csk_accept", "si_kr_inet_csk_accept"),
                           ("si_fx_vfs_read", "si_kr_vfs_read")):
        lib = _LibQueRecusa(recusa=(recusado,))
        b = BackendCore(log=lambda *_a: None, objeto="/x", lib=lib)
        b._prototipos = lambda: None
        b.carregar()
        assert kret in lib.ligados and recusado not in lib.ligados, recusado
        assert kret not in b.sem_limite and b.retornos_no_limite == [recusado[6:]]
        # The other functions keep their fexit.
        assert "si_fx_vfs_write" in lib.ligados and "si_kr_vfs_write" not in lib.ligados


def test_fchmod_mostra_o_caminho_do_descritor():
    E = pytest.importorskip("src.core.engine", reason="engine importa process_tree (Linux)")
    from src.probes.backend_core import EventoT
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    ev = EventoT(type_id=b"F", proto=2, prio=5, valor=0o4755)
    bruto = b"porta".ljust(32, b"\0") + b"tmp".ljust(32, b"\0")
    ctypes.memmove(ctypes.addressof(ev) + EventoT.filename.offset, bruto, len(bruto))
    assert m._texto_do_evento(ev, "F", "porta") == "/tmp/porta (modo 4755)"
    sem_nome = EventoT(type_id=b"F", proto=2, prio=5, valor=0o4755)
    assert m._texto_do_evento(sem_nome, "F", "") == "descritor 5 (modo 4755)"


# ------------------------------------------------------------------------------
# Live measure (root only)
# ------------------------------------------------------------------------------
def _motores():
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return []
    achados = []
    try:
        from src.probes.backend_core import disponivel
        if disponivel()[0]:
            achados.append("core")
        __import__("bcc")
        achados.append("bcc")
    except Exception:
        pass
    return achados


# Runs in another process: the agent PID is left out of the measure.
CARGA = r"""
import ctypes, os, sys, threading
f = os.open(sys.argv[1], os.O_RDWR)
libc = ctypes.CDLL(None, use_errno=True)
class V(ctypes.Structure):
    _fields_ = [("b", ctypes.c_void_p), ("n", ctypes.c_size_t)]
m = ctypes.create_string_buffer(8192)
v = (V * 2)(V(ctypes.addressof(m), 4096), V(ctypes.addressof(m) + 4096, 4096))
for c in ("preadv", "pwritev"):
    g = getattr(libc, c)
    g.restype = ctypes.c_ssize_t
    for i in range(300):
        assert g(f, v, 2, ctypes.c_long(0)) == 8192
r, w = os.pipe()
def le():
    assert os.read(r, 1) == b"x"
t = [threading.Thread(target=le) for _ in range(100)]
[x.start() for x in t]
import time
# Every thread must already sleep in the pipe before the second counts: under the
# parallel suite a late thread would sleep less (wchan of each task of this process).
def presos():
    n = 0
    for tid in os.listdir("/proc/self/task"):
        try:
            with open("/proc/self/task/%s/wchan" % tid) as w:
                n += "pipe" in w.read()
        except OSError:
            pass
    return n
limite = time.time() + 30
while presos() < 100 and time.time() < limite:
    time.sleep(0.01)
assert presos() == 100, presos()
time.sleep(1)
os.write(w, b"x" * 100)
[x.join() for x in t]
print(os.getpid())
"""


@pytest.mark.parametrize("motor", _motores() or [pytest.param(
    "nenhum", marks=pytest.mark.skip(reason="precisa de root e de um motor"))])
def test_vetor_e_muitas_leituras_ao_mesmo_tempo(motor):
    import subprocess
    if motor == "core":
        from src.probes.backend_core import BackendCore as Motor
    else:
        from src.probes.backend import BackendBcc as Motor
    registros = []
    b = Motor(log=registros.append)
    b.carregar()
    # A silent fall back to kretprobe would keep the kernel limit of simultaneous returns.
    detalhe = (motor, dict(getattr(b, "sem_limite", {}) or {}), registros)
    vivo = [True]
    try:
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": lambda ev: None}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        fio = threading.Thread(target=lambda: [b.sondar(50) for _ in iter(lambda: vivo[0], False)])
        fio.start()
        with tempfile.NamedTemporaryFile() as arq:
            arq.write(b"\0" * 8192)
            arq.flush()
            pid = int(subprocess.check_output([sys.executable, "-c", CARGA, arq.name]).split()[-1])
        soma = [x for x in b.somas_de_io() if x[0] == pid]
    finally:
        vivo[0] = False
        fio.join()
        b.descarregar()
    assert soma, ("processo fora da soma", detalhe)
    _pid, lidos, gravados, latencia, operacoes, _inicio = soma[0]
    assert lidos >= 300 * 8192 and gravados >= 300 * 8192, detalhe
    if motor == "core":
        assert "si_kr_vfs_read" in detalhe[1], detalhe
    # The 100 blocked reads take at least 0.9 s each: with the kernel default most were lost.
    assert latencia >= 100 * 0.9e9, (latencia, operacoes, detalhe)


def test_cabecalho_do_objeto_conta_as_sondas():
    fonte = _fonte("src/probes/core/base_trace.bpf.c")
    from src.probes.backend_core import PROGRAMAS, SEM_LIMITE
    total, variantes, juntas = [int(n) for n in re.search(
        r"\((\d+) probes total; (\d+) are fexit alternatives, so up to (\d+) run at once\)", fonte).groups()]
    assert (juntas, variantes, total) == (len(PROGRAMAS), len(SEM_LIMITE), len(PROGRAMAS) + len(SEM_LIMITE))
    assert total == len(re.findall(r'^SEC\("(?:ksyscall|kprobe|kretprobe|fexit|tp|raw_tp)/', fonte, re.M))
