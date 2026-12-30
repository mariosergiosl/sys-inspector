# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_chamadas_de_mesmo_efeito.py
# DESCRIPTION: Calls with the effect of one the probes observe (F-813 to F-816), made for real
#              and seen by both engines: the newer calls of mount, the older ones of file date,
#              pkey_mprotect, clone in a new namespace; the DNS query sent in more than one
#              buffer; the target of ptrace in another PID namespace.
# AUTHOR: Mario Luz
# ==============================================================================
"""The same effect by another call: each one is recorded, with the right name and number."""
import ctypes
import os
import platform
import subprocess
import sys
import threading
import time

import pytest

from src.core import engine as E
from src.core.eventfmt import nome_dns, nomes_dns
from src.core.vigilancia import M_PID_DE_FORA
from src.probes.backend_core import DnsT, EventoT

COMECO = """
import ctypes, os, socket, struct, subprocess, sys, time
libc = ctypes.CDLL(None, use_errno=True)
def sc(n, *a):
    r = libc.syscall(ctypes.c_long(n), *[ctypes.c_long(x) if isinstance(x, int) else x for x in a])
    return r if r >= 0 else -ctypes.get_errno()
"""
MONTAGENS_NOVAS = COMECO + """
pasta = os.fsencode(sys.argv[1])
assert libc.unshare(0x20000) == 0 and libc.mount(b"none", b"/", None, 0x44000, None) == 0
fs = sc(430, b"tmpfs", 0); assert fs >= 0, fs
assert sc(431, fs, 6, None, None, 0) == 0
mnt = sc(432, fs, 0, 0); assert mnt >= 0, mnt
assert sc(429, mnt, b"", -100, pasta, 4) == 0                    # MOVE_MOUNT_F_EMPTY_PATH
print("dev", os.major(os.stat(pasta).st_dev), os.minor(os.stat(pasta).st_dev), flush=True)
os.mkdir(pasta + b"/dentro")
bind = sc(428, -100, b"/etc", 1); assert bind >= 0, bind         # OPEN_TREE_CLONE
alvo = os.open(pasta + b"/dentro", os.O_PATH)
assert sc(429, bind, b"", alvo, b"", 0x44) == 0                  # the target by its descriptor
fs = sc(433, -100, pasta, 0); assert fs >= 0, fs                 # fspick
assert sc(431, fs, 1, b"size", b"1m", 0) == 0
assert sc(431, fs, 7, None, None, 0) == 0
sc(431, os.open("/etc/passwd", os.O_RDONLY), 7, None, None, 0)   # not a context: refused
attr = struct.pack("QQQQ", 1, 0, 0, 0)                           # MOUNT_ATTR_RDONLY
print("setattr", sc(442, -100, pasta, 0, attr, 32), flush=True)
"""
DATAS = COMECO + """
os.chdir(sys.argv[1])
for n, args in ((132, (b"por_utime", None)), (235, (b"por_utimes", None)), (261, (-100, b"por_futimesat", None)),
                (261, (os.open("sem_nome", os.O_RDWR), None, None))):
    assert sc(n, *args) == 0, n
import mmap
m = mmap.mmap(-1, 12288)
assert sc(329, ctypes.addressof(ctypes.c_char.from_buffer(m)), 12288, 7, -1) == 0
subprocess.check_call(["true"])
import threading
t = threading.Thread(target=int); t.start(); t.join()
sys.stdout.write("comuns\\n"); sys.stdout.flush()
pid = sc(56, 0x4000000 | 17, 0, 0, 0, 0)
if not pid:
    os._exit(0)
os.waitpid(pid, 0)
pid = sc(435, struct.pack("8Q", 0x8000000 | 0x4000000, 0, 0, 0, 17, 0, 0, 0), 64)
if not pid:
    os._exit(0)
if pid > 0:
    os.waitpid(pid, 0)
print("clone3", pid)
"""
CONSULTAS = COMECO + """
import mmap
def consulta(*rotulos):
    return b"\\1\\2\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0" + b"".join(bytes([len(r)]) + r for r in rotulos) + b"\\0\\0\\1\\0\\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("127.0.0.1", 53))
def manda(*partes):
    try:
        s.sendmsg(partes)
    except OSError:
        s.recv
dois = consulta(b"em-dois", b"exemplo", b"test")
um = bytearray(dois[:20] + b"FALSO".ljust(40, b"X"))
manda(memoryview(um)[:20], dois[20:])                   # after the first piece, other bytes in memory
manda(consulta(b"inteira", b"exemplo", b"test"))
tres = consulta(b"em-tres", b"exemplo", b"test")
manda(tres[:3], b"", tres[3:13], tres[13:])
longa = consulta(b"longa" * 12, b"b" * 60, b"c" * 60, b"test")
manda(longa[:50], longa[50:])
picada = consulta(b"picada", b"exemplo", b"test")
manda(*[picada[i:i + 2] for i in range(0, len(picada), 2)])       # more pieces than the probe reads
class Vet(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("tam", ctypes.c_size_t)]
class Msg(ctypes.Structure):
    _fields_ = [("n", ctypes.c_void_p), ("nl", ctypes.c_uint), ("v", ctypes.c_void_p), ("vl", ctypes.c_size_t),
                ("c", ctypes.c_void_p), ("cl", ctypes.c_size_t), ("f", ctypes.c_int)]
bom = ctypes.create_string_buffer(dois[:20], 20)
vet = (Vet * 2)(Vet(ctypes.addressof(bom), 20), Vet(8, 20))       # the second piece cannot be read
msg = Msg(None, 0, ctypes.addressof(vet), 2, None, 0, 0)
sc(46, s.fileno(), ctypes.addressof(msg), 0)
def tenta(dados, flags):
    try:
        s.send(dados, flags)
    except OSError:
        pass
mais = consulta(b"primeira", b"exemplo", b"test")
tenta(mais, 0x8000)                                     # MSG_MORE: the next bytes follow these
tenta(consulta(b"continuacao", b"exemplo", b"test"), 0)
"""
# In a PID namespace of its own (or two): the target by the number it has there.
ALHEIO = COMECO + """
niveis, numero = int(sys.argv[1]), int(sys.argv[2])
for _ in range(niveis):
    assert libc.unshare(0x20000000) == 0
    pid = os.fork()
    if pid:
        os._exit(os.waitpid(pid, 0)[1] >> 8)
if numero:
    with open("/proc/sys/kernel/ns_last_pid", "w") as fh:
        fh.write(str(numero - 1))
alvo = subprocess.Popen(["sleep", sys.argv[3]])
assert numero in (0, alvo.pid), alvo.pid
print(alvo.pid, flush=True)
print(sc(101, 16, alvo.pid, 0, 0), sc(310, alvo.pid, 0, 0, 0, 0, 0), sc(101, 16, 7777, 0, 0), flush=True)
sys.stdin.read()
alvo.kill()
"""


def _motor(nome):
    if not sys.platform.startswith("linux") or os.geteuid() != 0 or platform.machine() != "x86_64":
        pytest.skip("exige root num Linux x86_64")
    if nome == "bcc":
        pytest.importorskip("bcc")
        from src.probes.backend import BackendBcc
        return BackendBcc(log=lambda _m: None)
    from src.probes import backend_core
    pode, motivo = backend_core.disponivel()
    if not pode:
        pytest.skip("CO-RE: " + motivo)
    return backend_core.BackendCore(log=lambda _m: None)


def _copia(tipo, e):
    """The event is memory of the channel: a copy, whose fields the engine reads the same way."""
    c = tipo()
    for campo, _t in tipo._fields_:
        valor = getattr(e, campo, None)
        if campo in ("daddr6", "payload"):
            valor = type(getattr(c, campo))(*bytearray(valor))
        if campo != "filename":
            setattr(c, campo, valor)
    if tipo is EventoT:
        bruto = E.bytes_do_campo(e, "filename", 256)
        ctypes.memmove(ctypes.addressof(c) + EventoT.filename.offset, bruto, len(bruto))
    return c


@pytest.fixture(scope="module", params=["core", "bcc"])
def sondas(request):
    b = _motor(request.param)
    b.recebidos, b.consultas = [], []
    try:
        b.carregar()
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda e: b.recebidos.append(_copia(EventoT, e)),
                        "dns_events": lambda e: b.consultas.append(_copia(DnsT, e))}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        yield b
    finally:
        b.descarregar()


def _le(b, segundos=0.7):
    """By time, not by number of reads: other processes of the host fill them. In the order of the kernel."""
    fim = time.time() + segundos
    while time.time() < fim:
        b.sondar(50)
    b.recebidos.sort(key=lambda e: e.quando)


def _roda(b, texto, *args):
    """(pid, output) of a program, with the events of its end already read."""
    del b.recebidos[:], b.consultas[:]
    p = subprocess.Popen([sys.executable, "-c", texto] + [str(a) for a in args], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, universal_newlines=True)
    saida, erro = p.communicate()
    _le(b)
    assert p.returncode == 0, erro
    return p.pid, saida


def _nome(e):
    return bytes(e.filename).split(b"\0")[0].decode("utf-8", "replace")


def _agente():
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    return m


def _texto(e):
    return _agente()._texto_do_evento(e, e.type_id.decode(), _nome(e))


def test_montagem_pelas_chamadas_novas(sondas, tmp_path, monkeypatch):
    if not getattr(sondas, "opcionais", {}).get(_chave(sondas, "move_mount"), True):
        pytest.skip("this kernel has no move_mount")
    ponto = str(tmp_path / "ponto")
    os.mkdir(ponto)
    pid, saida = _roda(sondas, MONTAGENS_NOVAS, ponto)
    dev = [int(n) for n in saida.split()[1:3]]
    meus = [e for e in sondas.recebidos if e.pid == pid and e.type_id == b"T"]
    novas = [e for e in meus if e.prio == 2]
    assert _texto(novas[0]) == "%s (move_mount, flags 0x4)" % ponto
    assert _texto(novas[1]).endswith("/dentro (move_mount, flags 0x44)")
    remontagens = [e for e in meus if e.prio == 4]
    assert [int(e.valor) for e in remontagens] == [dev[0] << 20 | dev[1], 0]
    monkeypatch.setattr(E.MONTAGENS, "no_host", lambda d, c: ponto + "/" if d == dev[0] << 20 | dev[1] else "..." + c)
    assert [_texto(e) for e in remontagens] == [ponto + " (remontagem, fsconfig)",
                                                "(destino ilegivel) (remontagem, fsconfig)"]
    if "setattr 0" in saida:
        assert [_texto(e) for e in meus if e.prio == 3] == ["%s (mount_setattr, flags 0x1)" % ponto]


def test_remontagem_por_descritor_diz_que_o_destino_nao_foi_informado():
    """[F-824] FAILS on b4bdeb1: mount -o remount of util-linux 2.40 was said to have an unreadable target."""
    from src.core import i18n
    texto = _texto(EventoT(type_id=b"T", prio=3, valor=0x1))
    assert texto == "(destino nao informado na chamada, ou ilegivel) (mount_setattr, flags 0x1)"
    assert _texto(EventoT(type_id=b"T", prio=3, valor=0x1, filename=b"/mnt")) == "/mnt (mount_setattr, flags 0x1)"
    assert _texto(EventoT(type_id=b"T", prio=2, valor=0)) == "(destino ilegivel) (move_mount, flags 0x0)"
    for t in (texto, "(destino ilegivel) (move_mount, flags 0x0)", "(destino ilegivel) (remontagem, fsconfig)",
              "(destino ilegivel) (flags 0x1000)", "(destino ilegivel)"):
        ingles, portugues = (i18n.traduzir_html("<td>%s</td>" % t, i) for i in ("en", "pt-BR"))
        assert "destino" not in ingles and "readable" in ingles and "remontagem" not in ingles
        assert u"ileg\u00edvel" in portugues


def _chave(b, chamada):
    return next((k for k in getattr(b, "opcionais", {}) if (k.decode() if isinstance(k, bytes) else k).endswith(
        "_sys_" + chamada)), None)


def test_montagem_pelo_comando_da_distribuicao(sondas, tmp_path):
    """mount(8) of util-linux 2.40 and newer uses only fsopen and move_mount."""
    del sondas.recebidos[:]
    ponto = str(tmp_path)
    subprocess.check_call(["unshare", "-m", "sh", "-c", "mount -t tmpfs none '%s' && grep -q '%s' /proc/self/mountinfo"
                           % (ponto, ponto)])
    _le(sondas)
    assert [e for e in sondas.recebidos if e.type_id == b"T" and _nome(e) == ponto and e.prio in (0, 2)]


def test_data_memoria_e_namespace_por_outra_chamada(sondas, tmp_path):
    for nome in ("por_utime", "por_utimes", "por_futimesat", "sem_nome"):
        (tmp_path / nome).write_text("x")
    pid, saida = _roda(sondas, DATAS, tmp_path)
    meus = [e for e in sondas.recebidos if e.pid == pid]
    datas = [_texto(e) for e in meus if e.type_id == b"H"]
    assert datas[:3] == ["por_utime", "por_utimes", "por_futimesat"] and datas[3].endswith("/sem_nome")
    assert [(int(e.valor), e.prio) for e in meus if e.type_id == b"Z" and e.valor == 12288] == [(12288, 7)]
    # subprocess and thread before them, without CLONE_NEW*, are not of a namespace.
    esperado = [0x4000011] + ([0xc000000] if "clone3 -38" not in saida else [])
    assert [int(e.valor) for e in meus if e.type_id == b"C"] == esperado


def test_consulta_dns_em_mais_de_um_buffer(sondas):
    pid, _s = _roda(sondas, CONSULTAS)
    vistas = [(nome_dns(e.payload, e.payload_len), bool(e.incompleto)) for e in sondas.consultas if e.pid == pid]
    longa = vistas[3][0]
    assert vistas == [
        ("em-dois.exemplo.test", False), ("inteira.exemplo.test", False), ("em-tres.exemplo.test", False),
        (longa, False), (None, True), (None, True), ("primeira.exemplo.test", False), (None, True)]
    assert longa.startswith("longa" * 12 + "." + "b" * 40)


VARIAS_CONSULTAS = COMECO + """
def consulta(*rotulos):
    return b"\\1\\2\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0" + b"".join(bytes([len(r)]) + r for r in rotulos) + b"\\0\\0\\1\\0\\1"
def tres(prefixo, enche=b"x"):
    return [consulta(prefixo + n, enche, b"test") for n in (b"-um", b"-do", b"-tr")]
def manda(partes, controle, opcao=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("127.0.0.1", 53))
    if opcao:
        s.setsockopt(17, 103, opcao)
    s.sendmsg([b"".join(partes)], controle)
def parte(n):
    return (17, 103, struct.pack("H", n))
ttl = (0, 2, struct.pack("i", 64))
a = tres(b"aa"); manda(a, [parte(len(a[0]))])
a = tres(b"bb"); manda(a[:2] + [a[2][:-4]], [], len(a[0]))         # by the socket, the last one shorter
a = tres(b"cc"); manda(a, [ttl, parte(len(a[0]))])
a = tres(b"dd", b"y" * 50); manda(a, [parte(len(a[0]))])            # only the first fits in the copy
a = tres(b"ee"); manda(a[:1], [ttl] * 9)
a = tres(b"ff"); manda(a[:1], [ttl])
"""


def test_varias_consultas_num_envio_so(sondas):
    """FAILS on 28be20d (F-832): with UDP_SEGMENT only the first name was recorded."""
    pid, _s = _roda(sondas, VARIAS_CONSULTAS)
    vistas = [nomes_dns(e.payload, e.payload_len, e.segmento, e.total) for e in sondas.consultas if e.pid == pid]
    todas = [([p + n + ".x.test" for n in ("-um", "-do", "-tr")], 0) for p in ("aa", "bb", "cc")]
    assert vistas == todas + [(["dd-um." + "y" * 50 + ".test"], 2), (["ee-um.x.test"], 1), (["ff-um.x.test"], 0)]
    m = _agente()
    m.lock, m.em_janela, m._mesmo_processo = threading.Lock(), True, lambda *_a, **_k: "no"
    m._contar, guardados = lambda *_a: None, []
    m._guardar = lambda _no, _lista, nome: guardados.append(nome)
    for e in sondas.consultas:
        if e.pid == pid:
            m._handle_dns_event(e)
    assert guardados == [n for nomes, _f in vistas for n in nomes] and m._consultas_sem_nome == {os.getuid(): 3}


def test_tamanho_de_parte_impossivel_nao_infla_a_contagem():
    """The size comes from the program, and a call the kernel refuses is seen too."""
    assert nomes_dns(b"\1" * 127, 127, 1, 65535) == ([], 128)
    assert nomes_dns(b"", 0, 0, 0) == ([], 0)


PELO_ANEL = COMECO + """
import mmap
p = ctypes.create_string_buffer(120)
fd = sc(425, 8, p)
if fd < 0:
    print("recusado", fd); raise SystemExit(0)
P = struct.unpack("30I", p.raw)
so, co = P[10:20], P[20:30]
sq = mmap.mmap(fd, so[6] + P[0] * 4, offset=0)
sqes = mmap.mmap(fd, P[0] * 64, offset=0x10000000)
cq = mmap.mmap(fd, co[5] + P[1] * 16, offset=0x8000000)
u = lambda m, o: struct.unpack_from("I", m, o)[0]
def pede(op, nome, tam, desvio, sinais, modo=0):
    t = u(sq, so[1]); i = t & u(sq, so[2])
    struct.pack_into("BBHiQQIIQQQQ", sqes, i * 64, op, modo, 0, -100, desvio, ctypes.addressof(nome), tam, sinais, 7, 0, 0, 0)
    struct.pack_into("I", sq, so[6] + i * 4, i); struct.pack_into("I", sq, so[1], t + 1)
    assert sc(426, fd, 1, 1, 1, None, 0) == 1
    c = u(cq, co[0]); r = struct.unpack_from("i", cq, co[5] + (c & u(cq, co[2])) * 16 + 8)[0]
    struct.pack_into("I", cq, co[0], c + 1)
    return r
def nome(n):
    return ctypes.create_string_buffer(os.fsencode(sys.argv[1]) + b"/" + n)
como = ctypes.create_string_buffer(struct.pack("QQQ", os.O_CREAT | os.O_RDWR, 0o600, 0))
print(pede(18, nome(b"pelo-openat"), 0o600, 0, os.O_CREAT | os.O_RDWR) >= 0,
      pede(28, nome(b"pelo-openat2"), 24, ctypes.addressof(como), 0) >= 0,
      pede(18, nome(b"na-fila"), 0o600, 0, os.O_CREAT | os.O_RDWR, 16) >= 0,        # IOSQE_ASYNC
      pede(18, nome(b"nao-existe"), 0, 0, 0) == -2)
"""


def test_arquivo_aberto_pelo_io_uring(sondas, tmp_path):
    """FAILS on 28be20d (F-833): no system call opens the file, and it was in no list."""
    pid, saida = _roda(sondas, PELO_ANEL, tmp_path)
    if "recusado" in saida:
        pytest.skip("io_uring refused by this kernel: %s" % saida.strip())
    assert saida.split() == ["True"] * 4
    vistos = [_nome(e) for e in sondas.recebidos if e.pid == pid and e.type_id == b"O"]
    assert [v[len(str(tmp_path)) + 1:] for v in vistos if v.startswith(str(tmp_path))] == [
        "pelo-openat", "pelo-openat2", "na-fila", "nao-existe"]


@pytest.mark.parametrize("niveis,numero", [(1, 0), (2, 0), (1, 70), (1, 5000), (1, 300000)])
def test_alvo_do_ptrace_em_outro_espaco_de_pid(sondas, niveis, numero):
    with open("/proc/sys/kernel/pid_max") as fh:
        if numero >= int(fh.read()):
            pytest.skip("pid_max")
    del sondas.recebidos[:]
    marca = "%d.%d" % (98765, os.getpid())
    p = subprocess.Popen([sys.executable, "-c", ALHEIO, str(niveis), str(numero), marca], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    la = int(p.stdout.readline() or 0)
    p.stdout.readline()
    host = 0
    for nome in os.listdir("/proc"):
        try:
            with open("/proc/%s/cmdline" % nome, "rb") as fh:
                if nome.isdigit() and fh.read() == b"sleep\0" + marca.encode() + b"\0":
                    host = int(nome)
        except (IOError, OSError):
            pass
    _s, erro = p.communicate("")
    assert la and host and la != host, erro
    _le(sondas)
    meus = [e for e in sondas.recebidos if e.type_id == b"P" and int(e.valor) in (la, 7777)]
    assert [(e.prio, int(e.inspector_pid), int(e.valor), bool(e.marcas & M_PID_DE_FORA)) for e in meus] == [
        (16, host, la, False), (-1, host, la, False), (16, 7777, 7777, True)]
    assert _texto(meus[0]) == "pid %d (pid %d no espaco de PID de quem chamou)" % (host, la)
    assert _texto(meus[2]) == "pid 7777 no espaco de PID de quem chamou, sem o numero do host"


def test_alvo_do_ptrace_no_espaco_do_host_fica_como_estava(sondas):
    texto = COMECO + "sc(101, 16, 999999, 0, 0); sc(101, 0, 0, 0, 0)"
    pid, _s = _roda(sondas, texto)
    meus = [e for e in sondas.recebidos if e.type_id == b"P" and e.pid == pid]
    assert [(int(e.inspector_pid), int(e.valor), e.marcas & M_PID_DE_FORA) for e in meus] == [(999999, 0, 0), (0, 0, 0)]
    assert _texto(meus[0]) == "pid 999999"


CORTES = COMECO + """
os.chdir(sys.argv[1])
def abre(nome, flags):
    os.close(os.open(nome, flags, 0o644))
abre("cheio", os.O_WRONLY | os.O_TRUNC)
abre("cheio", os.O_WRONLY | os.O_TRUNC)                     # already empty: nothing is lost
abre("novo", os.O_WRONLY | os.O_TRUNC | os.O_CREAT)
abre("outro", os.O_RDWR)
abre("/sys/kernel/mm/transparent_hugepage/enabled", os.O_WRONLY | os.O_TRUNC)
os.truncate("outro", 0)
subprocess.check_call(["sh", "-c", "> pelo_shell"])
"""


def test_arquivo_zerado_na_abertura(sondas, tmp_path):
    pasta = "corte"             # the one pytest makes fills the 31 letters of a segment, and gets the mark of a cut
    tmp_path = tmp_path / pasta
    tmp_path.mkdir()
    for nome, tamanho in (("cheio", 11), ("outro", 7), ("pelo_shell", 4321)):
        (tmp_path / nome).write_text("x" * tamanho)
    pid, _s = _roda(sondas, CORTES, tmp_path)
    vistos = [_texto(e) for e in sondas.recebidos if e.type_id == b"J" and pid in (e.pid, e.ppid)]
    assert [t[t.index(pasta):] if pasta in t else t for t in vistos] == [
        pasta + "/cheio (zerado na abertura, tinha 11 bytes)", "outro (zerado)",
        pasta + "/pelo_shell (zerado na abertura, tinha 4321 bytes)"]


class _Vigia(object):
    def __init__(self):
        self.vistos = []

    def registrar(self, registro):
        self.vistos.append(registro)


def _evento(**campos):
    e = EventoT()
    e.pid, e.ppid, e.uid, e.comm = 4242, 1, 1000, b"quem"
    for nome, valor in campos.items():
        setattr(e, nome, valor)
    return e


def test_registro_fora_da_janela_diz_o_numero_certo():
    m = _agente()
    m.modo, m.vigilancia, m.ao_gatilho = "hibrido", _Vigia(), None
    m._fora_da_janela(_evento(type_id=b"P", inspector_pid=2, valor=2, marcas=M_PID_DE_FORA), "P", "")
    m._fora_da_janela(_evento(type_id=b"P", inspector_pid=900, valor=2), "P", "")
    m._fora_da_janela(_evento(type_id=b"P", inspector_pid=900), "P", "")
    m._fora_da_janela(_evento(type_id=b"T", prio=2, valor=4), "T", "/mnt")
    m._fora_da_janela(_evento(type_id=b"T", prio=0, valor=4), "T", "/mnt")
    assert [(r.get("pid_alvo"), r["arquivo"]) for r in m.vigilancia.vistos] == [
        (None, "pid 2 no espaco de PID de quem chamou, sem o numero do host"),
        (900, "pid 900 (pid 2 no espaco de PID de quem chamou)"), (900, ""),
        (None, "/mnt (move_mount, flags 0x4)"), (None, "/mnt")]


def test_consulta_que_nao_se_leu_e_contada_por_usuario():
    import threading
    m = _agente()
    m.lock, m.em_janela, m.backend = threading.RLock(), True, type("B", (), {"medidas_perdidas": lambda s: {}})()
    m._contar = lambda *_a: None
    for uid, incompleto, n in ((1000, 1, 3), (0, 1, 1), (33, 0, 5)):
        for _ in range(n):
            e = DnsT()
            e.uid, e.incompleto = uid, incompleto
            m._handle_dns_event(e)
    assert m._medidas_perdidas() == {"UID 1000": 3, "UID 0": 1}
    assert m._medidas_perdidas() == {}


def _processo_apos(*marcas):
    """The process of the tree after one event of namespace per flag: (valor, prio)."""
    import threading
    from src.collectors.process_tree import ProcessTree
    m = _agente()
    m.lock, m.tree, m.em_janela, m.secundario = threading.RLock(), ProcessTree(), True, None
    m._execucoes = E.Execucoes()
    pid = os.getpid() + 100000
    for valor, prio in marcas:
        m._trata_evento_bpf(EventoT(type_id=b"C", pid=pid, ppid=1, comm=b"systemd", valor=valor, prio=prio))
    m.tree.aggregate_stats()
    return m.tree.nodes[pid]


def test_quem_cria_um_filho_isolado_nao_mudou_de_namespace():
    """[F-820] FAILS on 727e592: systemd, at each daemon-reload, was said to have changed namespace, High."""
    from src.core import risk
    from src.core.findings import SEV_HIGH, SEV_LOW
    no = _processo_apos((0x20000, 0x20000), (0x7e020000, 0x7e020000), (0x20000, 0x20000))
    assert no.ns_changes == 0 and "NS_CHANGE" not in no.context_tags
    assert no.ns_children == ["processo filho em namespace novo: mnt",
                              "processo filho em namespace novo: user, mnt, pid, net, ipc, uts, cgroup"]
    assert "NS_CHILD" in no.context_tags and risk.level(no.anomaly_score) == SEV_LOW
    no = _processo_apos((0, 0x20000))
    assert no.ns_changes == 1 and no.ns_children == [] and risk.level(no.anomaly_score) == SEV_HIGH


def test_unshare_sem_namespace_nao_e_troca_de_namespace():
    """[F-822] FAILS on 1bdb9ff: unshare(CLONE_FS), of what threads share, was a change of namespace, High."""
    no = _processo_apos((0, 0x200), (0, 0x400), (0, 0x40000), (0, 0x600))
    assert no.ns_changes == 0 and "NS_CHANGE" not in no.context_tags
    no = _processo_apos((0, 0x20200), (0, 0))
    assert no.ns_changes == 2
    m = _agente()
    m.modo, m.vigilancia, m.ao_gatilho = "hibrido", _Vigia(), None
    m._fora_da_janela(_evento(type_id=b"C", prio=0x200), "C", "")
    assert m.vigilancia.vistos == []


def test_registro_de_namespace_fora_da_janela_diz_a_chamada_e_o_tipo():
    """[F-821] FAILS on 1bdb9ff: the records of clone, unshare and setns were equal, with no type."""
    m = _agente()
    m.modo, m.vigilancia, m.ao_gatilho = "hibrido", _Vigia(), None
    for valor, prio in ((0x10000000 | 17, 0x10000011), (0, 0x10020000), (0, 0x40000000), (0, 0)):
        m._fora_da_janela(_evento(type_id=b"C", valor=valor, prio=prio), "C", "")
    assert [r["arquivo"] for r in m.vigilancia.vistos] == [
        "processo filho em namespace novo: user", "mudou de namespace: user, mnt", "mudou de namespace: net",
        "mudou de namespace (tipo nao informado na chamada)"]
