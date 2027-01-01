# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_cota_e_canal_raro.py
# DESCRIPTION: F-695, F-696, F-702, F-706. One user that repeats a call does not take from the
#              others the place in the channels of the probes: rare events have a channel, each
#              user has a quota per second, and what was cut or lost is said by user and channel.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import ctypes
import gc
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

import pytest

from src.core import i18n
from src.core import vigilancia as V

COMUM = 54321
SO_ROOT = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="loading probes needs root")
REPETE = {
    "pedido": "try: os.execv('/tmp/nao-existe-si', ['x', 'argumento-comum'])\n except OSError: pass",
    "abre": "try: os.open('/tmp/nao-existe-si-%d' % i, 0)\n except OSError: pass"}


def _motor(monkeypatch, bpf=None):
    E = pytest.importorskip("src.core.engine", reason="the engine reads /proc (Linux only)")
    P = pytest.importorskip("src.collectors.process_tree")
    monkeypatch.setattr(P.ProcessNode, "update_static_info", lambda self: None)
    m = E.SysInspectorEngine({})
    m.backend, m.em_janela = bpf, True
    return m


def _marcas(m):
    return set(n.exec_args for n in m.tree.nodes.values() if n.exec_args.startswith("marca-"))


@SO_ROOT
@pytest.mark.parametrize("chamada", ["pedido", "abre"])
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_rajada_de_um_usuario_nao_tira_a_execucao_de_root(nome, chamada, monkeypatch):
    """FAILS on 6a05f87 and on 4a3889e: the executions of root were lost, or were left without arguments."""
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    b.carregar()
    m = _motor(monkeypatch, b)
    codigo = "import os\ni = 0\nwhile 1:\n i += 1\n " + REPETE[chamada]
    rajada = []
    try:
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": m._handle_bpf_event, "args_events": m._handle_args_event}, m._evento_perdido)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        rajada = [subprocess.Popen([sys.executable, "-c", codigo], preexec_fn=lambda: os.setuid(COMUM),
                                   stderr=subprocess.DEVNULL) for _ in range(3)]
        acabou = []

        def root():
            time.sleep(1.5)
            for i in range(60):
                subprocess.call(["/bin/true", "marca-%d" % i])
                time.sleep(0.02)
            acabou.append(time.time())
        fio = threading.Thread(target=root)
        fio.start()
        # On a busy machine the events wait to be read: up to 20 s for them to arrive, and all are still demanded.
        while not acabou or time.time() < acabou[0] + (1 if len(_marcas(m)) == 60 else 20):
            b.sondar(50)
        fio.join()
        for p in rajada:
            p.kill()
            p.wait()
        bloco = m.recolher_vigilancia()
    finally:
        for p in rajada:
            if p.poll() is None:
                p.kill()
        b.descarregar()
    com_args = _marcas(m)
    # [F-883] A preemptible kernel may skip the probe itself: it counts that, and the capture says it.
    puladas = sum(n for p, n in (bloco.get("passagens_puladas") or {}).items() if "exec" in p)
    assert len(com_args) == 60 or puladas and len(com_args) >= 55, (len(com_args), dict(
        (k, v) for k, v in bloco.items() if "perdid" in k or "cortad" in k or "puladas" in k))
    cortes = [c for c in bloco["cortados_por_usuario"] if c["uid"] == COMUM]
    assert cortes[0]["tipo"] == {"pedido": "pedido", "abre": "outros"}[chamada] and cortes[0]["quantos"] > 1000
    # Another program of root may repeat a rare call, as an installed agent that reads its maps.
    assert not [c for c in bloco["cortados_por_usuario"] if c["uid"] == 0 and c["tipo"] != "rara"]


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_motor_liberado_nao_apaga_os_canais_do_seguinte(nome):
    """[F-819] FAILS on 86f4da3 in BCC: 0 of 40 after the garbage collector, without a loss counted."""
    from tests.test_programas_de_32_bits import _motor as sondas

    def novo(vistos, perdas):
        b = sondas(nome)
        b.carregar()
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": lambda e: None, "args_events": lambda e: vistos.append(e.pid)},
                       lambda *a: perdas.append(a))
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        return b
    ligado = gc.isenabled()
    gc.disable()                       # the moment of the collection is chosen by the test
    try:
        novo([], []).descarregar()
        vistos, perdas = [], []
        b = novo(vistos, perdas)
        try:
            gc.collect()
            pids = []
            for _ in range(40):
                p = subprocess.Popen(["/bin/true", "x"])
                p.wait()
                pids.append(p.pid)
                b.sondar(5)
            fim = time.time() + 1
            while time.time() < fim:
                b.sondar(50)
        finally:
            b.descarregar()
    finally:
        if ligado:
            gc.enable()
    assert set(pids) <= set(vistos) and not perdas


def _entra_em_outro(libc, dono):
    """One more user namespace, created by the id `dono` of the present one, with it as its root."""
    def escreve(nome, texto):
        fd = os.open("/proc/self/" + nome, os.O_WRONLY)
        os.write(fd, texto)
        os.close(fd)
    libc.prctl(4, 1, 0, 0, 0)           # PR_SET_DUMPABLE, lost with the change of uid
    if libc.unshare(0x10000000):
        os._exit(4)
    escreve("setgroups", b"deny")
    for nome in ("uid_map", "gid_map"):         # without both, the kernel accepts no other level
        escreve(nome, b"0 %d 1\n" % dono)


@SO_ROOT
@pytest.mark.parametrize("niveis", [1, 12, 33])
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_uids_de_um_espaco_de_nomes_contam_para_quem_o_criou(nome, niveis):
    """[F-862] The cases of 12 and 33 levels FAIL on 163de8f: they counted for an id of the range."""
    from tests.test_programas_de_32_bits import _motor as sondas
    libc = ctypes.CDLL(None, use_errno=True)
    pronto, vai = os.pipe(), os.pipe()
    filho = os.fork()
    if filho == 0:
        try:
            os.setgid(COMUM)
            os.setuid(COMUM)
            ok = libc.unshare(0x10000000) == 0          # CLONE_NEWUSER
            os.write(pronto[1], b"1" if ok else b"0")
            os.read(vai[0], 1)
            try:
                os.setgid(5)
                os.setuid(5)
            except OSError:
                os._exit(3)     # Ubuntu: AppArmor takes the privileges inside the new namespace
            for i in range(1, niveis):
                _entra_em_outro(libc, 0 if i > 1 else 5)
            fim = time.time() + 1.5
            while time.time() < fim:
                try:
                    os.open("/tmp/nao-existe-si", 0)
                except OSError:
                    pass
        finally:
            os._exit(0)
    b = sondas(nome)
    try:
        if os.read(pronto[0], 1) != b"1":
            pytest.skip("this host does not let a common user create a user namespace")
        for mapa in ("uid_map", "gid_map"):
            with open("/proc/%d/%s" % (filho, mapa), "w") as f:
                f.write("0 3000000 1000\n")
        b.carregar()
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda ev: None}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        os.write(vai[1], b"1")
        fim = time.time() + 2
        while time.time() < fim:
            b.sondar(50)
        cortes = b.cortes()
    finally:
        os.kill(filho, signal.SIGKILL)
        fim_do_filho = os.waitpid(filho, 0)[1]
        for fd in pronto + vai:
            os.close(fd)
        b.descarregar()
    if os.WIFEXITED(fim_do_filho) and os.WEXITSTATUS(fim_do_filho) == 3:
        pytest.skip("this host gives no privilege inside the user namespace of a common user")
    assert not os.WIFEXITED(fim_do_filho) or os.WEXITSTATUS(fim_do_filho) == 0, "the levels were not created"
    # BCC walks 8 levels: the ones deeper than that share one account.
    assert cortes.get((0, COMUM if niveis < 9 or nome == "core" else V.COTA_NO_FUNDO), 0) > 100, cortes
    assert not [uid for _c, uid in cortes if 3000000 <= uid < 3001000]


# ------------------------------------------------------------------------------
# What the agent does with the counts
# ------------------------------------------------------------------------------
class _Cotas(object):
    def __init__(self, *leituras):
        self.leituras = list(leituras)

    def cortes(self):
        return self.leituras.pop(0) if self.leituras else {}


def test_cortes_somados_por_usuario_e_usuario_esquecido_pelo_kernel(monkeypatch):
    # The third read: the kernel forgot the user (LRU) and the count began again.
    m = _motor(monkeypatch, _Cotas({(0, 1000): 10}, {(0, 1000): 25, (6, V.COTA_DO_HOST): 3}, {(0, 1000): 4}))
    m._ler_cortes()
    m._ler_cortes()
    bloco = m.recolher_vigilancia()
    assert bloco["cortados"] == 32
    assert bloco["cortados_por_usuario"] == [{"tipo": "outros", "uid": 1000, "quantos": 29},
                                             {"tipo": "descarte", "uid": None, "quantos": 3}]
    assert "cortados" not in m.recolher_vigilancia()


def test_pedido_sem_resposta_com_perda_no_intervalo_nao_e_tentativa(monkeypatch):
    """The execution may be among the lost ones: it is not known whether the program ran."""
    m = _motor(monkeypatch, _Cotas({(V.COTA_EXECUTA, 1000): 1}))
    from src.core.execucoes import ESPERA_NS, Pedido
    agora = m._agora_ns()
    m.em_janela = False
    for quando in (agora - ESPERA_NS - 1, agora + 60 * 10 ** 9):
        m._execucoes.pedido(Pedido(7, 1000, quando, "/bin/x", "", False, 0))
    m._evento_perdido(5, "events")
    m._evento_perdido(2, "args_events")
    m._recolher_recusadas()
    monkeypatch.setattr(m, "_agora_ns", lambda: agora + 100 * 10 ** 9)
    m._recolher_recusadas()
    bloco = m.recolher_vigilancia()
    assert bloco["execucoes_sem_resposta"] == 1 and bloco["execucoes_recusadas"] == 1
    assert bloco["eventos_perdidos"] == 7 and bloco["perdidos_por_canal"] == {"events": 5, "args_events": 2}


@pytest.mark.parametrize("modo", ["captura", "hibrido"])
def test_relatorio_diz_o_canal_e_o_usuario(modo):
    from src.exporters.html_report import render_eventos_entre_capturas
    bloco = {"modo": modo, "desde": 1.0, "ate": 2.0, "registros": [], "descartados": 0,
             "perdidos_por_canal": {"args_events": 2, "events": 5, "<b>": 1}, "cortados": 40,
             "execucoes_sem_resposta": 1,
             "cortados_por_usuario": [{"tipo": "outros", "uid": 1000, "quantos": 29}, {"tipo": "<i>", "quantos": 1}]}
    antes = i18n.atual()
    try:
        i18n.definir("en")
        html = render_eventos_entre_capturas(bloco, 8)
    finally:
        i18n.definir(antes)
    assert "8 event(s) dropped by the kernel" in html and "requests of execution: 2" in html
    assert "40 event(s) above the quota per second" in html and "UID 1000: 29" in html and "others: 10" in html
    assert "<i>" not in html and "<b>:" not in html


def test_execucao_cortada_deixa_o_usuario_sem_conclusao_na_conferencia():
    """A program without a record is not a finding when the record of its user may have been cut."""
    from src.core.reconciliacao import reconciliar
    processos = dict((str(p), {"pid": p, "ppid": 1, "uid": uid, "cmd": "x", "exe_path": "/usr/bin/x%d" % p,
                               "start_epoch": 500.0}) for p, uid in ((10, 1000), (11, 0)))
    bloco = {"modo": "hibrido", "desde": 100.0, "ate": 900.0, "descartados": 0,
             "registros": [V.registro_do_evento("E", 5, 1, 0, "y", "/usr/bin/y", agora=300.0)]}
    payload = {"processes": processos, "eventos_entre_capturas": bloco, "timestamp": 1000.0, "capture_duration": 15}
    assert not (reconciliar(payload)[0] or {}).get("usuarios_sem_conclusao")
    bloco["cortados_por_usuario"] = [{"tipo": "execucao", "uid": 1000, "quantos": 3}]
    assert reconciliar(payload)[0]["usuarios_sem_conclusao"] == [1000]


def test_execucoes_em_sequencia_nao_repetem_a_leitura_dos_arquivos(monkeypatch):
    """[F-702] Each execution of a process read again the owner of every file it had opened."""
    P = pytest.importorskip("src.collectors.process_tree")
    lidos = []
    monkeypatch.setattr(P.os, "stat", lambda f, **_k: lidos.append(f) or os.lstat("/"))
    no = P.ProcessNode(os.getpid(), 1, "/usr/bin/x", 1000)
    no.open_files = set("/home/ana/%d" % i for i in range(300))
    no.update_static_info()
    primeira = len([f for f in lidos if str(f).startswith("/home/ana/")])
    no.update_static_info()
    assert primeira == 300 and len([f for f in lidos if str(f).startswith("/home/ana/")]) == 300


# ------------------------------------------------------------------------------
# [F-800, F-801] What a user cannot hide behind its own quota
# ------------------------------------------------------------------------------
def _le_ate_o_fim(b, filhos, limite=20):
    """Reads until every program of the test ended by itself, and one second more."""
    fim = time.time() + limite
    while any(p.poll() is None for p in filhos) and time.time() < fim:
        b.sondar(50)
    assert [p.poll() for p in filhos] == [0] * len(filhos), "a program of the test did not end"
    fim = time.time() + 1
    while time.time() < fim:
        b.sondar(50)


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_quem_vira_root_sem_programa_setuid_nao_tem_cota(nome):
    """
    FAILS on d00d923: the user spent the quota of changes of credentials, and the change to root
    of the same second was cut. The change without privilege is made by a program of root that
    holds only CAP_SETUID, the state an exploit that writes the credentials goes through.
    """
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    b.carregar()
    vistos, filhos = [], []
    gasta = ("import ctypes, os, time\n"
             "libc = ctypes.CDLL(None)\n"
             "libc.prctl(8, 1, 0, 0, 0)\n"                      # PR_SET_KEEPCAPS
             "os.setgid({0})\nos.setresuid({0}, {0}, {0})\n"
             "class H(ctypes.Structure): _fields_ = [('v', ctypes.c_uint32), ('p', ctypes.c_int)]\n"
             "D = ctypes.c_uint32 * 6\n"
             "assert libc.capset(ctypes.byref(H(0x20080522, 0)), D(128, 128, 0, 0, 0, 0)) == 0\n").format(COMUM)
    laco = gasta + ("fim = time.time() + 3\n"
                    "while time.time() < fim:\n    os.setresuid(-1, {1}, -1)\n    os.setresuid(-1, {0}, -1)\n"
                    ).format(COMUM, COMUM + 1)
    vira = gasta + "time.sleep(1.5)\nos.setresuid(0, 0, 0)\ntime.sleep(1)\n"
    try:
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda e: vistos.append((e.pid, V.registro_do_evento(
            "S", e.pid, e.ppid, e.uid, e.comm.decode(), **V.fatos_do_evento("S", e)))) if e.type_id == b"S" else None},
            lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        filhos = [subprocess.Popen([sys.executable, "-c", c]) for c in (laco, laco, vira)]
        _le_ate_o_fim(b, filhos)
        cortes = b.cortes()
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
        b.descarregar()
    assert cortes.get((4, COMUM), 0) > 100, "the quota of the user was not spent"
    root, = [r for pid, r in vistos if pid == filhos[2].pid and r["uid"] == COMUM]
    assert (root["uid_novo"], root["euid_novo"]) == (0, 0) and V.regra_disparada(root) == "root_sem_trocador"


@SO_ROOT
@pytest.mark.parametrize("passo", ["os.setresuid(-1, -1, 0)", "os.setresuid(54323, 54323, 0)", "libc.setfsuid(0)"],
                         ids=["saved", "saved-and-others", "files"])
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_root_em_dois_passos_pelo_uid_salvo(nome, passo, monkeypatch):
    """
    [F-861] FAILS on 163de8f: the first step was not an event, and the second came from who already
    had root in the saved uid. A process of root that keeps it there and goes back is common use.
    [F-882] setfsuid(0) FAILS on 0544300: the process wrote a file of root, without any event. A server of
    files, already root, that changes only that uid and goes back is common use.
    """
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    b.carregar()
    m = _motor(monkeypatch, b)
    vistos, filhos = [], []

    def recebe(e):
        if e.type_id == b"S":
            vistos.append((e.pid, V.registro_do_evento(
                "S", e.pid, e.ppid, e.uid, e.comm.decode(), **V.fatos_do_evento("S", e))))
            m._handle_bpf_event(e)      # only these: the files it opens for the others would be more events
    capset = "assert libc.capset(ctypes.byref(H(0x20080522, 0)), D(128, 128, 0, 0, 0, 0)) == 0"
    tira = ("import ctypes, os, time\nlibc = ctypes.CDLL(None)\nlibc.prctl(8, 1, 0, 0, 0)\n"
            "os.setgid({0})\nos.setresuid({0}, {0}, {0})\n"
            "class H(ctypes.Structure): _fields_ = [('v', ctypes.c_uint32), ('p', ctypes.c_int)]\n"
            "D = ctypes.c_uint32 * 6\n"
            "{1}\n").format(COMUM, capset)
    fim = "time.sleep(0.5)\nos.setresuid(0, 0, 0)\ntime.sleep(1)\n"
    ataque = tira + "time.sleep(1)\n%s\n%s\n" % (passo, capset) + fim     # the second capset does not repeat the event
    comum = "import ctypes, os, time\nlibc = ctypes.CDLL(None)\ntime.sleep(1)\n%s\n" % (
        "libc.setfsuid(%d)\nlibc.setfsuid(0)" % COMUM if "fsuid" in passo else
        "os.setresuid({0}, {0}, 0)".format(COMUM)) + fim
    try:
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": recebe}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        filhos = [subprocess.Popen([sys.executable, "-c", c]) for c in (ataque, comum)]
        _le_ate_o_fim(b, filhos)
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
        b.descarregar()
    regras = [[V.regra_disparada(r) for pid, r in vistos if pid == p.pid] for p in filhos]
    # With only the uid of the files, the uid of root taken afterwards is another change to root.
    assert regras[0].count("root_sem_trocador") == (2 if "fsuid" in passo else 1) and not any(regras[1]), regras
    marca, texto = ((V.M_ARQUIVOS_ROOT, "uid of the files (fsuid) became root") if "fsuid" in passo else
                    (V.M_SALVO_ROOT, "saved uid became root"))
    salvo, = [r for pid, r in vistos if pid == filhos[0].pid and r["marcas"] & marca]
    assert i18n.traduzir_frase(salvo["descricao"], "en").startswith(texto)
    mau, bom = (m.tree.nodes.get(p.pid) for p in filhos)      # root changing the uid of the files is no event
    assert mau.root_sem_oficio == COMUM and any("suid 0)" in c for c in mau.cred_changes)
    assert getattr(bom, "root_sem_oficio", None) is None


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_usuarios_na_cota_nao_escondem_as_execucoes_de_root(nome):
    """
    [F-865] FAILS on 163de8f. Measured there with the processors busy and one user within the quotas:
    213 of 219 executions of root without arguments. Here the reader is stopped until the channels
    of the common events are full, and everything runs in one processor (BCC has a channel for each).
    """
    from tests.test_programas_de_32_bits import _motor as sondas
    cpu = {min(os.sched_getaffinity(0))}
    laco = ("import os, time\nfim = time.time() + 9\nwhile time.time() < fim:\n"
            "    for _ in range(4):\n"
            "        try: os.open('/nao-existe-si', 0)\n"
            "        except OSError: pass\n"
            "    try: os.execv('/nao-existe-si', ['x'])\n"
            "    except OSError: pass\n")
    b = sondas(nome)
    b.carregar()
    vistos, perdidos, filhos, de_root = collections.defaultdict(set), collections.Counter(), [], []

    def perda(quantos, canal):
        perdidos[canal] += quantos
    try:
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda e: vistos[e.pid].add(e.type_id),
                        "args_events": lambda e: vistos[e.pid].add(bytes(e.args).split(b"\0")[0])}, perda)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        filhos = [subprocess.Popen([sys.executable, "-c", laco],
                                   preexec_fn=lambda u=u: (os.sched_setaffinity(0, cpu), os.setresuid(u, u, u)))
                  for u in range(41000, 41010)]
        time.sleep(8)
        for i in range(30):
            p = subprocess.Popen(["/bin/true", "de-root-%d" % i], preexec_fn=lambda: os.sched_setaffinity(0, cpu))
            de_root.append((p.pid, ("de-root-%d" % i).encode()))
            p.wait()
        _le_ate_o_fim(b, filhos)
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
        b.descarregar()
    assert perdidos["events"], "the common channel was not full: %s" % perdidos
    faltam = [(pid, vistos[pid]) for pid, texto in de_root if not {b"E", b"X", texto} <= vistos[pid]]
    assert not faltam, "%d of %d, %s" % (len(faltam), len(de_root), faltam[:3])


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_excesso_de_programa_setuid_conta_para_os_usuarios(nome, tmp_path):
    """[F-863] FAILS on 163de8f: above the limit of the host the cuts were of UID 0, and so informative."""
    from tests.test_programas_de_32_bits import _motor as sondas
    plantado = str(tmp_path / "py")
    shutil.copy(os.path.realpath(sys.executable), plantado)
    os.chmod(plantado, 0o4755)
    for pasta in [tmp_path] + list(tmp_path.parents)[:-2]:
        os.chmod(str(pasta), os.stat(str(pasta)).st_mode | 0o055)
    if os.statvfs(plantado).f_flag & os.ST_NOSUID:
        pytest.skip("temporary folder without setuid")
    # Below the quota of each user: only the limit of the host cuts.
    laco = ("import os, time\nu = os.getuid()\nassert os.geteuid() == 0\nfim = time.time() + 5\n"
            "while time.time() < fim:\n    os.setresuid(-1, u, -1)\n    os.setresuid(-1, 0, -1)\n"
            "    time.sleep(0.0125)\n")
    b = sondas(nome)
    b.carregar()
    filhos = []
    try:
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda e: None}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        filhos = [subprocess.Popen([plantado, "-I", "-S", "-c", laco], cwd="/",
                                   preexec_fn=lambda u=u: os.setresuid(u, u, u)) for u in range(40000, 40030)]
        _le_ate_o_fim(b, filhos)
        cortes = b.cortes()
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
        b.descarregar()
    assert not any(p.returncode for p in filhos), "the setuid program did not run"
    assert (4, 0) not in cortes and (4, V.COTA_DO_HOST) not in cortes, cortes
    assert sum(n for (classe, uid), n in cortes.items() if classe == 4 and uid in range(40000, 40030)) > 100


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_volta_a_root_so_com_a_capacidade_nunca_e_cortada(nome):
    """It is the state of an exploit too (F-800): a loop takes it out of the reserved channel, and no quota cuts it."""
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    b.carregar()
    vistos, perdidos = [], []
    laco = ("import ctypes, time\nl = ctypes.CDLL(None)\nassert l.prctl(28, 4, 0, 0, 0) == 0\ntime.sleep(0.5)\n"
            "for i in range(6000):\n    l.setresuid(20000, 20000, 7)\n    l.setresuid(0, 0, 0)\n"
            "    if i % 20 == 0: time.sleep(0.005)\n")
    filhos = []
    try:
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda e: vistos.append(e.pid) if e.type_id == b"S" and e.uid == 20000 else None},
                       lambda *a: perdidos.append(a))
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        filhos = [subprocess.Popen([sys.executable, "-c", laco])]
        _le_ate_o_fim(b, filhos)
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
        b.descarregar()
    assert (vistos.count(filhos[0].pid), perdidos) == (6000, [])


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_abertura_de_arquivos_nao_esconde_chamada_rara(nome):
    """FAILS on d00d923: memfd_create was in the same quota as the opening of files."""
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    b.carregar()
    vistos, filhos = [], []
    base = "import ctypes, os, time\nos.setgid({0})\nos.setuid({0})\nl = ctypes.CDLL(None)\n".format(COMUM)
    abre = base + "fim = time.time() + 3\nwhile time.time() < fim:\n    l.open(b'/nao/existe', 0)\n"
    raro = base + "time.sleep(1)\nfor i in range(20):\n    l.syscall(%d, b'raro-%%d' %% i, 0)\n    time.sleep(0.05)\n" \
        % {"aarch64": 279}.get(os.uname().machine, 319)
    try:
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda e: vistos.append(e.filename) if e.type_id == b"G" else None}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        filhos = [subprocess.Popen([sys.executable, "-c", c]) for c in (abre, abre, raro)]
        _le_ate_o_fim(b, filhos)
        cortes = b.cortes()
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
            p.wait()
        b.descarregar()
    assert cortes.get((0, COMUM), 0) > 1000
    assert len(set(v for v in vistos if v.startswith(b"raro-"))) == 20


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_laco_de_ptrace_nao_esconde_quem_toma_outro_processo(nome):
    """FAILS on 90eaf46 (F-805, F-806): the 20 requests were in the same quota as the loop of a debugger."""
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    b.carregar()
    vistos, filhos = [], []
    base = "import ctypes, os, time\nos.setgid({0})\nos.setuid({0})\nl = ctypes.CDLL(None)\n".format(COMUM)
    # PTRACE_PEEKDATA of a process that is not being traced: refused, and recorded.
    laco = base + "fim = time.time() + 3\nwhile time.time() < fim:\n    l.ptrace(2, 1, 0, 0)\n"
    datas = base + "fim = time.time() + 3\nwhile time.time() < fim:\n    l.truncate(b'/nao/existe', 0)\n"
    escreve = {"aarch64": 271}.get(os.uname().machine, 311)
    toma = base + ("time.sleep(1)\nfor i in range(20):\n"
                   "    l.ptrace(16, 900000 + i, 0, 0)\n    l.ptrace(0x4206, 910000 + i, 0, 0)\n"
                   "    l.syscall(%d, 920000 + i, 0, 0, 0, 0, 0)\n") % escreve
    try:
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": lambda e: vistos.append(e.inspector_pid) if e.type_id == b"P" else None},
                       lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        filhos = [subprocess.Popen([sys.executable, "-c", c]) for c in (laco, datas, toma)]
        _le_ate_o_fim(b, filhos)
        cortes = b.cortes()
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
            p.wait()
        b.descarregar()
    assert cortes.get((9, COMUM), 0) > 1000 and cortes.get((11, COMUM), 0) > 1000, cortes
    assert not cortes.get((8, COMUM)) and not cortes.get((0, COMUM)), cortes
    esperados = set(range(900000, 900020)) | set(range(910000, 910020)) | set(range(920000, 920020))
    assert esperados <= set(vistos), sorted(esperados - set(vistos))


# Calls root can repeat without a pause, all of the rare channel, most of them refused by the kernel.
DE_ROOT = {"bpf reading a map": "l.syscall(321, 4, a, 128)", "bpf unknown command": "l.syscall(321, 9999, a, 128)",
           "bpf asking for data": "l.syscall(321, 15, a, 128)", "setns refused": "l.setns(-1, 0)",
           "finit_module refused": "l.syscall(313, -1, b'', 0)", "ptrace refused": "l.ptrace(16, 0x7ffffff0, 0, 0)"}
# Root that changes its uid and keeps the privilege: a quota for each uid did not limit it.
# The first two FAIL on 74e159c; in the third, no uid is 0 before the return, only CAP_SETUID.
UIDS_DE_ROOT = {
    "uids with the capabilities": "u += 1; l.setresuid(u, u, u)\n    for _ in range(400): l.syscall(313, -1, b'', 0)",
    "return to root by the saved uid": "u += 1; l.setresuid(u % 30000 + 1, u % 30000 + 1, 0); l.setresuid(0, 0, 0)",
    "return to root by CAP_SETUID": "u += 1; l.setresuid(u % 30000 + 1, u % 30000 + 1, 7); l.setresuid(0, 0, 0)"}
CARGAS_POR_LACO = 40


@SO_ROOT
@pytest.mark.skipif(not hasattr(os, "uname") or os.uname().machine != "x86_64", reason="numbers of the calls of x86_64")
@pytest.mark.parametrize("lacos", [DE_ROOT, UIDS_DE_ROOT], ids=["calls", "uids"])
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_laco_de_root_nao_esconde_modulo_aceito(nome, lacos):
    """FAILS on 28be20d (F-830): loads the kernel accepted were lost, because the loop filled the rare channel."""
    from tests.test_programas_de_32_bits import _motor as sondas
    if subprocess.call(["modprobe", "-n", "dummy"], stderr=subprocess.DEVNULL):
        pytest.skip("module dummy not available")
    subprocess.call(["modprobe", "-r", "dummy"], stderr=subprocess.DEVNULL)
    b = sondas(nome)
    b.carregar()
    aceitos, memorias, perdidos, resultado = [0], [], {}, {}
    laco = ("import ctypes\nl = ctypes.CDLL(None)\na = ctypes.create_string_buffer(128)\nu = 20000\n"
            "assert l.prctl(28, 4, 0, 0, 0) == 0          # SECBIT_NO_SETUID_FIXUP\nwhile 1:\n    %s\n")
    carrega = ("import ctypes, subprocess, time\nl = ctypes.CDLL(None)\nfeitas = 0\ntime.sleep(0.7)\n"
               "for i in range(%d):\n    feitas += subprocess.call(['modprobe', 'dummy', 'numdummies=0']) == 0\n"
               "    subprocess.call(['modprobe', '-r', 'dummy'])\n    l.syscall(319, b'raro-%%d' %% i, 0)\n"
               "raise SystemExit(feitas)\n" % CARGAS_POR_LACO)

    def evento(e):
        if e.type_id == b"M" and e.marcas & 32:
            aceitos[0] += 1
        elif e.type_id == b"G" and e.filename.startswith(b"raro-"):
            memorias.append(e.filename)

    def perda(quantos, canal="events", *_a):
        perdidos[canal] = perdidos.get(canal, 0) + int(quantos)
    filhos = []
    try:
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": evento, "args_events": lambda *_a: None}, perda)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        for chamada, codigo in lacos.items():
            aceitos[0], memorias[:] = 0, []
            perdidos.clear()
            filhos = [subprocess.Popen([sys.executable, "-c", c]) for c in (laco % codigo, carrega)]
            while filhos[1].poll() is None:
                b.sondar(50)
            filhos[0].kill()
            filhos[0].wait()
            for _ in range(5):
                b.sondar(50)
            resultado[chamada] = (filhos[1].returncode, aceitos[0], len(set(memorias)), perdidos.get("events_raros", 0))
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
            p.wait()
        b.descarregar()
        subprocess.call(["modprobe", "-r", "dummy"], stderr=subprocess.DEVNULL)
    assert resultado == dict.fromkeys(lacos, (CARGAS_POR_LACO,) * 3 + (0,))


@SO_ROOT
@pytest.mark.skipif(not hasattr(os, "uname") or os.uname().machine != "x86_64", reason="numbers of the calls of x86_64")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_laco_de_root_nao_esconde_execucao_de_outro(nome):
    """What does not fit in the rare channel goes to the common one with a limit, counted for root."""
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    b.carregar()
    vistos, perdidos, filhos = [], {}, []
    laco = "import ctypes\nl = ctypes.CDLL(None)\na = ctypes.create_string_buffer(128)\nwhile 1:\n    %s\n"
    executa = ("import os, subprocess, time\nos.setgid({0})\nos.setuid({0})\ntime.sleep(0.7)\nfor i in range(100):\n"
               "    subprocess.call(['/bin/true'])\n    time.sleep(0.01)\n").format(COMUM)

    def perda(quantos, canal="events", *_a):
        perdidos[canal] = perdidos.get(canal, 0) + int(quantos)
    try:
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": lambda e: vistos.append(e.uid) if e.type_id == b"E" and e.uid == COMUM else None,
                        "args_events": lambda *_a: None}, perda)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        for chamada in ("bpf reading a map", "ptrace refused"):
            del vistos[:]
            filhos = [subprocess.Popen([sys.executable, "-c", c]) for c in (laco % DE_ROOT[chamada], executa)]
            while filhos[1].poll() is None:
                b.sondar(50)
            filhos[0].kill()
            filhos[0].wait()
            for _ in range(5):
                b.sondar(50)
            assert (chamada, len(vistos), perdidos) == (chamada, 100, {})
        assert b.cortes().get((8, 0), 0) > 1000, b.cortes()
    finally:
        for p in filhos:
            if p.poll() is None:
                p.kill()
            p.wait()
        b.descarregar()


def test_corte_de_root_e_informativo():
    """The tools of root that read the maps of the BPF programs reach the limit."""
    from src.core.cota_das_sondas import DESCRICAO_ROOT, achados_da_cota
    achados = achados_da_cota({"cortados_por_usuario": [{"tipo": "rara", "uid": 0, "quantos": 9000}]})
    assert [(a.severity, a.target, a.description) for a in achados] == [("Info", "UID 0", DESCRICAO_ROOT)]
    assert i18n.FRASES_EM_INGLES[DESCRICAO_ROOT].startswith("Um processo de root")


def test_corte_pequeno_de_chamada_rara_fica_na_lista(monkeypatch):
    """FAILS on 90eaf46 (F-807): 200 users with a larger cut of a frequent class pushed it out."""
    from src.core.cota_das_sondas import CLASSES, achados_da_cota
    from src.core.forma_da_captura import sanear_captura
    cortes = dict(((0, 5000 + i), 1000 + i) for i in range(300))
    cortes[(8, 1000)] = 1
    cortes[(11, 1000)] = 2
    m = _motor(monkeypatch, _Cotas({}, cortes))
    m._ler_cortes()
    m._ler_cortes()
    bloco = m.recolher_vigilancia()
    assert bloco["cortados_por_usuario"][:2] == [{"tipo": "rara", "uid": 1000, "quantos": 1},
                                                 {"tipo": "data", "uid": 1000, "quantos": 2}]
    assert dict((nome, V.ORDEM_DOS_CORTES[nome] == 0) for nome in CLASSES) == dict(
        (nome, severidade == "Medium") for nome, (severidade, _o_que) in CLASSES.items())
    assert len(bloco["cortados_por_usuario"]) == 200 and bloco["cortados"] == sum(cortes.values())
    assert [a.severity for a in achados_da_cota(bloco)] == ["Medium", "Info"]
    captura = {"eventos_entre_capturas": {"registros": [{"tipo": "S", "cortados": "<i>"}, {"cortados": 7}]}}
    sanear_captura(captura)
    ruim, bom = captura["eventos_entre_capturas"]["registros"]
    assert ruim.get("cortados") != "<i>" and bom["cortados"] == 7


def test_corte_de_programa_setuid_pede_captura(monkeypatch):
    m = _motor(monkeypatch, _Cotas({(V.COTA_SETUID, 1000): 7}, {(V.COTA_SETUID, 1000): 7, (4, 1000): 9}))
    m.em_janela, avisos = False, []
    m.ao_gatilho = avisos.append
    m._ler_cortes()
    m._ler_cortes()
    assert [(a["regra"], a["registro"]["uid"], a["registro"]["cortados"]) for a in avisos] == [
        ("setuid_acima_da_cota", 1000, 7)]
    registro = m.recolher_vigilancia()["registros"][0]
    assert registro["gatilho"] == "setuid_acima_da_cota"
    assert V.regra_disparada(registro, {"root_sem_trocador"}) == "setuid_acima_da_cota"
    assert V.regra_disparada(registro, {"kexec"}) is None


def test_corte_vira_achado_com_o_usuario():
    from src.core.cota_das_sondas import CLASSES, MAX_USUARIOS, achados_da_cota
    assert set(CLASSES) <= set(V.CLASSES_DA_COTA.values()) and set(V.NOME_DA_CLASSE) == set(V.CLASSES_DA_COTA.values())
    bloco = {"cortados_por_usuario": [
        {"tipo": "outros", "uid": 1000, "quantos": 900}, {"tipo": "rara", "uid": 1000, "quantos": 5},
        {"tipo": "credencial", "uid": 1000, "quantos": 6}, {"tipo": "execucao", "uid": 1000, "quantos": 50},
        {"tipo": "descarte", "uid": None, "quantos": 3}, "x", {"tipo": "rara", "uid": "a"}]}
    achados = achados_da_cota(bloco)
    assert [(a.severity, a.target, a.evidence["cortados"]) for a in achados] == [
        ("Medium", "UID 1000", {"rara": 5, "credencial": 6}), ("Info", "UID 1000", {"execucao": 50})]
    for ruim in (None, {}, {"cortados_por_usuario": 3}, "x"):
        assert achados_da_cota(ruim) == []
    muitos = achados_da_cota({"cortados_por_usuario": [
        {"tipo": "rara", "uid": u, "quantos": u} for u in range(1, 60)]})
    assert len(muitos) == MAX_USUARIOS and muitos[0].target == "UID 59"
    assert muitos[-1].evidence["outros_usuarios"] == 59 - MAX_USUARIOS


# ------------------------------------------------------------------------------
# The rare channel is read before the common one: the load arrives before the program
# ------------------------------------------------------------------------------
@SO_ROOT
@pytest.mark.parametrize("janela", [True, False])
def test_carga_de_modulo_lida_antes_do_programa_que_a_pediu(monkeypatch, janela):
    """The two channels of the CO-RE engine read only after the load ended."""
    from tests.test_programas_de_32_bits import _motor as sondas
    if subprocess.call(["modprobe", "-n", "dummy"], stderr=subprocess.DEVNULL):
        pytest.skip("module dummy not available")
    b = sondas("core")
    b.carregar()
    m = _motor(monkeypatch, b)
    m.em_janela, m._probes_opcionais, ordem = janela, dict(b.opcionais), []
    trata = m._trata_evento_bpf
    monkeypatch.setattr(m, "_trata_evento_bpf", lambda e: ordem.append((e.pid, e.type_id)) or trata(e))
    subprocess.call(["modprobe", "-r", "dummy"], stderr=subprocess.DEVNULL)
    try:
        # Without the test itself: what it reads for each event would be one more event, with no end.
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": m._handle_bpf_event, "args_events": m._handle_args_event}, m._evento_perdido)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        # Adopted by init: outside the window the children of the agent are left out.
        subprocess.check_call(["setsid", "-f", "sh", "-c", "exec modprobe dummy numdummies=1"])
        time.sleep(1.5)
        # poll() reads first the channel that got data first; consume() reads them in the order they
        # were opened, the rare one first: the worst case for the load.
        b.lib.ring_buffer__consume.argtypes = [ctypes.c_void_p]
        assert b.lib.ring_buffer__consume(b._rings[0]) > 0
        pid = [p for p, t in ordem if t == b"M"][0]
        m._recolher_recusadas()
        bloco = m.recolher_vigilancia()
    finally:
        b.descarregar()
        subprocess.call(["modprobe", "-r", "dummy"], stderr=subprocess.DEVNULL)
    tipos = [t for p, t in ordem if p == pid]
    assert tipos.index(b"M") < tipos.index(b"E"), "the rare channel was not read first"
    if janela:
        no = m.tree.nodes[pid]
        assert no.cmd.endswith("/modprobe dummy numdummies=1") and no.exec_args.startswith("dummy numdummies=1")
        assert no.kernel_module_loads == 1 and no.modules_loaded[0].startswith("dummy")
        return
    registros = [r for r in bloco["registros"] if r["pid"] == pid]
    programa = [r for r in registros if r["tipo"] == "E" and r["arquivo"].endswith("/modprobe")][-1]
    assert programa["args"].startswith("dummy numdummies=1")
    cargas = [r for r in registros if r["tipo"] == "M"]
    assert [r.get("gatilho") for r in cargas] == ["modulo_de_kernel", None]
    assert cargas[0]["comm"] == "modprobe" and cargas[1]["arquivo"] == "dummy"
