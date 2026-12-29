# ==============================================================================
# FILE: tests/test_deteccoes_de_desempenho_e_disfarce.py
# DESCRIPTION: [C-210 to C-214, F-517] Kernel thread disguise, program held by an
#              inspector, disk slower than its group, program only in memory, memory
#              that grows until the restart, and the SSH key notice by file. Each one
#              with the case found and the common case that must stay silent.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Detections of 2026-12-23."""

import json
import os
import shutil

import pytest

from src import detections
from src.collectors.medidas_da_janela import MedidasDaJanela, ler_diskstats, tempos
from src.core import correlation, events
from src.detections import (contas_e_chaves, disco_lento, espera_por_inspetor, execucao_na_memoria,
                            memoria_crescente, nome_de_thread_do_kernel)

MB = 1024 * 1024


def _ctx(**k):
    return detections.Contexto(**k)


# --- disk (C-212) -------------------------------------------------------------
def _disco(disco, ms, n=100, grupo="dm-mpath", **k):
    return dict({"disco": disco, "nome": "", "grupo": grupo, "leituras": n, "gravacoes": 0,
                 "ms_leitura": ms, "ms_gravacao": None}, **k)


def test_disco_lento_no_meio_de_iguais():
    discos = [_disco("dm-%d" % i, 1.0) for i in range(6)] + [_disco("dm-9", 84.2, wwid="3600a", nome="dados9")]
    f, = disco_lento.detectar(_ctx(janela={"discos": discos}))
    assert f.title.endswith("dados9") and f.target == "/dev/dm-9"
    assert f.evidence["wwid"] == "3600a" and f.evidence["ms_leitura_dos_outros"] == 1.0
    assert f.evidence["comparado_com"] == 6


@pytest.mark.parametrize("discos", [
    [_disco("a", 1.0), _disco("b", 90.0)],                                   # one neighbor only
    [_disco("a", 1.0), _disco("b", 1.0), _disco("c", 90.0, n=5)],            # few operations
    [_disco("a", 0.2), _disco("b", 0.2), _disco("c", 9.0)],                  # slower, not slow
    [_disco("a", 60.0), _disco("b", 70.0), _disco("c", 90.0)],               # all slow alike
    [_disco("a", 0.2), _disco("b", 0.2), _disco("c", 90.0, grupo="HDD")],    # another kind
])
def test_disco_sem_achado(discos):
    assert disco_lento.detectar(_ctx(janela={"discos": discos})) == []


def _raiz_de_discos(tmp_path, linhas):
    (tmp_path / "proc").mkdir(exist_ok=True)
    (tmp_path / "proc" / "diskstats").write_text("\n".join(linhas) + "\n")
    for nome in ("sda", "sda1", "dm-0"):
        os.makedirs(str(tmp_path / "sys/class/block" / nome / "dm"), exist_ok=True)
    (tmp_path / "sys/class/block/sda1/partition").write_text("1\n")
    (tmp_path / "sys/class/block/dm-0/dm/name").write_text("dados1\n")
    (tmp_path / "sys/class/block/dm-0/dm/uuid").write_text("mpath-3600507\n")
    return str(tmp_path)


def test_tempo_de_cada_disco_na_janela(tmp_path):
    raiz = _raiz_de_discos(tmp_path, ["8 0 sda 10 0 80 100 5 0 40 50 0 0 0", "8 1 sda1 10 0 80 100 5 0 40 50 0 0 0",
                                      "254 0 dm-0 0 0 0 0 0 0 0 0 0 0 0", "7 0 loop0 9 0 9 9 9 0 9 9 0 0 0"])
    antes = ler_diskstats(raiz)
    assert sorted(antes) == ["dm-0", "sda"]
    _raiz_de_discos(tmp_path, ["8 0 sda 10 0 80 100 5 0 40 50 0 0 0", "254 0 dm-0 50 0 400 4000 0 0 0 0 0 0 0"])
    m, = tempos(antes, ler_diskstats(raiz), raiz)
    assert (m["disco"], m["nome"], m["wwid"], m["grupo"]) == ("dm-0", "dados1", "3600507", "dm-mpath")
    assert (m["leituras"], m["ms_leitura"], m["ms_gravacao"]) == (50, 80.0, None)


# --- wait for an inspector (C-211) ---------------------------------------------
class _No(object):
    def __init__(self, modo):
        self.inspector_data = {"mode": modo}


def _fio(tmp_path, pid, espera, nome="postgres"):
    d = tmp_path / "proc" / str(pid) / "task" / str(pid)
    os.makedirs(str(d), exist_ok=True)
    (d / "wchan").write_text(espera)
    (tmp_path / "proc" / str(pid) / "comm").write_text(nome + "\n")


def test_servico_parado_pelo_inspetor(tmp_path):
    m = MedidasDaJanela(raiz=str(tmp_path))
    _fio(tmp_path, 50, "fanotify_handle_event")
    _fio(tmp_path, 60, "do_epoll_wait", "nginx")
    m.iniciar({"40": _No("SYNC (Blocking Inspection)")})
    for i in range(10):
        _fio(tmp_path, 50, "fanotify_handle_event" if i % 2 else "0")
        m.amostrar()
    janela = m.encerrar()
    assert [e["pid"] for e in janela["inspecao"]["esperando"]] == [50]
    processos = {"40": {"exe_path": "/opt/edr/sensor", "cmd": "sensor"}, "50": {"cmd": "postgres"}}
    f, = espera_por_inspetor.detectar(_ctx(processos=processos, janela=janela))
    assert "sensor" in f.title and f.evidence["parte_do_tempo_com_espera"] == "50%"
    assert "5 de 10 leituras" in f.evidence["esperando"][0]


def test_o_proprio_inspetor_esperando_eventos_nao_conta(tmp_path):
    """FAILS before AUD-306: the inspector asleep in fanotify_read counted as held by itself."""
    m = MedidasDaJanela(raiz=str(tmp_path))
    _fio(tmp_path, 40, "fanotify_read", "sensor")
    _fio(tmp_path, 41, "fanotify_read", "outro-sensor")
    m.iniciar({"40": _No("SYNC (Blocking Inspection)")})
    for _i in range(10):
        m.amostrar()
    assert m.encerrar()["inspecao"]["esperando"] == []


def test_wchan_lido_uma_vez_por_thread(tmp_path, monkeypatch):
    """FAILS before AUD-309: wchan was opened once per pattern of ESPERAS_DE_INSPECAO."""
    from src.collectors import medidas_da_janela as mj
    m = MedidasDaJanela(raiz=str(tmp_path))
    _fio(tmp_path, 60, "do_epoll_wait", "nginx")
    m.iniciar({"40": _No("SYNC (Blocking Inspection)")})
    lidos, ler = [], mj._ler

    def conta(caminho, teto=4096):
        if caminho.endswith("wchan"):
            lidos.append(caminho)
        return ler(caminho, teto)
    monkeypatch.setattr(mj, "_ler", conta)
    m.amostrar()
    assert len(lidos) == 1


def test_sem_inspetor_que_bloqueia_nada_e_lido(tmp_path):
    m = MedidasDaJanela(raiz=str(tmp_path))
    m.iniciar({"40": _No("ASYNC (Notification Only)"), "41": object()})
    m.amostrar()
    assert m.leituras == 0 and m.encerrar()["inspecao"] is None
    _achados, inv = detections.executar(_ctx(processos={"1": {}}, janela=m.encerrar()))
    assert [i["situacao"] for i in inv if i["nome"] == "espera_por_inspetor"] == ["nao executado"]


def test_espera_de_um_instante_nao_e_achado(tmp_path):
    m = MedidasDaJanela(raiz=str(tmp_path))
    m.iniciar({"40": _No("SYNC (Blocking Inspection)")})
    for i in range(10):
        _fio(tmp_path, 50, "fanotify_handle_event" if i in (2, 7) else "0")
        m.amostrar()
    assert espera_por_inspetor.detectar(_ctx(janela=m.encerrar())) == []


# --- kernel thread disguise (C-210) --------------------------------------------
def test_disfarce_de_thread_do_kernel():
    achados = nome_de_thread_do_kernel.detectar(_ctx(processos={
        "2": {"cmd": "kthreadd", "ppid": 0}, "30": {"cmd": "kworker/0:1", "ppid": 2},
        "31": {"cmd": "[kworker/u8:3]", "ppid": 1, "exe_path": "/dev/shm/x"},
        "32": {"cmd": "kworker/u8:4 -c", "ppid": 1, "exe_path": "/usr/bin/bash"},
        "33": {"cmd": "/usr/bin/bash [x]", "ppid": 1, "exe_path": "/usr/bin/bash"},
        "34": {"cmd": "[celeryd: w]", "ppid": 1, "exe_path": None}}))
    assert [(f.evidence["pid"], f.severity) for f in achados] == [("31", "High"), ("32", "Medium")]
    assert achados[0].technique == "T1036"


@pytest.mark.parametrize("cmd", ["[celeryd: worker]", "[lxc monitor] /var/lib/lxc web", "[postgres worker]"])
def test_colchetes_com_nome_que_o_kernel_nao_usa(cmd):
    """Programs rewrite their title between brackets; only a kernel name is a disguise."""
    processos = {"5": {"cmd": cmd, "ppid": 1, "exe_path": "/usr/bin/python3.6"}}
    assert nome_de_thread_do_kernel.detectar(_ctx(processos=processos)) == []


# --- only in memory (C-213) ----------------------------------------------------
def test_programa_so_na_memoria(tmp_path):
    os.makedirs(str(tmp_path / "proc/70")), os.makedirs(str(tmp_path / "proc/71"))
    os.makedirs(str(tmp_path / "usr/bin"))
    (tmp_path / "proc/70/exe").write_bytes(b"carga")
    (tmp_path / "proc/71/exe").write_bytes(b"runc")
    (tmp_path / "usr/bin/runc").write_bytes(b"runc")
    base = {"exe_memfd": True, "exe_path": "/memfd:x", "cmd": "x", "exited": False}
    achados = execucao_na_memoria.detectar(_ctx(raiz=str(tmp_path), processos={
        "70": base, "71": dict(base, exe_path="/memfd:runc_cloned:/proc/self/exe"),
        "72": dict(base, exited=True), "73": {"exe_path": "/usr/bin/bash", "exe_memfd": False}}))
    assert [f.evidence["pid"] for f in achados] == ["70"]
    assert achados[0].severity == "High" and len(achados[0].evidence["sha256"]) == 64


# --- memory that grows (C-214) -------------------------------------------------
def _memoria(tmp_path, serie, passo=600, livre_mb=2000):
    """serie: [(pid, MB)], one per capture. Returns the findings of the last capture."""
    os.makedirs(str(tmp_path / "proc"), exist_ok=True)
    (tmp_path / "proc/meminfo").write_text("MemAvailable: %d kB\n" % (livre_mb * 1024))
    achados = []
    for i, (pid, mb) in enumerate(serie):
        no = {"cmd": "/usr/bin/java -jar /srv/pesquisa.jar", "exe_path": "/usr/bin/java", "uid": 1000, "ppid": 9,
              "rss": mb * MB, "start_epoch": 99000.0 + pid, "exited": False}
        achados = memoria_crescente.detectar(_ctx(processos={str(pid): no}, estado_dir=str(tmp_path),
                                                  raiz=str(tmp_path), agora=100000.0 + i * passo))
    return achados


def test_cresce_ate_o_reinicio(tmp_path):
    f, = _memoria(tmp_path, [(10, 60), (10, 130), (10, 200), (11, 20), (11, 90), (11, 190), (12, 15)])
    assert f.title.endswith("java pesquisa.jar") and f.evidence["reinicios_em_24_horas"] == 2
    assert "60 MB a 200 MB, depois 20 MB" in f.evidence["ultimos"][0]


def test_um_reinicio_so_ou_memoria_estavel_nao_e_achado(tmp_path):
    assert _memoria(tmp_path, [(10, 60), (10, 130), (10, 200), (11, 20)]) == []
    (tmp_path / "b").mkdir()
    assert _memoria(tmp_path / "b", [(10, 300), (11, 300), (12, 290), (13, 300)]) == []


def test_crescimento_continuo_com_prazo(tmp_path):
    f, = _memoria(tmp_path, [(10, 100 + 60 * i) for i in range(8)], livre_mb=1800)
    assert f.evidence["mb_por_hora"] == 360.0 and f.evidence["horas_ate_acabar_a_memoria_livre"] == 5.0
    assert f.severity == "Medium"


def test_cache_que_enche_e_para(tmp_path):
    assert _memoria(tmp_path, [(10, 100), (10, 400)] + [(10, 401 - i % 2) for i in range(10)]) == []


def test_programa_com_varios_processos_nao_e_acompanhado(tmp_path):
    no = {"cmd": "w", "exe_path": "/usr/bin/w", "rss": 90 * MB}
    memoria_crescente.detectar(_ctx(processos={"5": no, "6": dict(no)}, estado_dir=str(tmp_path), agora=1.0))
    assert json.loads((tmp_path / "deteccao_memoria_crescente.json").read_text()) == {"programas": {}}


# --- SSH keys by file (F-517) --------------------------------------------------
def test_conta_nova_com_pasta_existente_nao_acusa_chave(tmp_path):
    for d in ("etc", "estado", "root/.ssh"):
        os.makedirs(str(tmp_path / "r" / d) if d != "estado" else str(tmp_path / d))
    r = tmp_path / "r"
    (r / "root/.ssh/authorized_keys").write_text("ssh-ed25519 AAAA1 a\n")
    (r / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n")
    ctx = _ctx(estado_dir=str(tmp_path / "estado"), raiz=str(r))
    contas_e_chaves.detectar(ctx)
    (r / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nsuporte:x:0:0::/root:/bin/bash\n")
    assert [f.title.split(":")[0] for f in contas_e_chaves.detectar(ctx)] == [
        "Account created since the previous capture"]
    (r / "root/.ssh/authorized_keys").write_text("ssh-ed25519 AAAA1 a\nssh-ed25519 AAAA2 b\n")
    f, = contas_e_chaves.detectar(ctx)
    assert f.title == "SSH key added to /root/.ssh/authorized_keys"
    assert f.evidence["conta"] == "root, suporte" and f.evidence["chaves_novas"] == 1
    shutil.rmtree(str(r / "root"))
    assert contas_e_chaves.detectar(ctx) == []


def test_arquivo_em_pasta_irma_da_raiz_fica_com_o_caminho_da_conta(tmp_path):
    """FAILS before AUD-312: /r2 started with the name of the root /r and became /../r2/..."""
    r, irma = tmp_path / "r", tmp_path / "r2"
    os.makedirs(str(irma / "home" / "u" / ".ssh"))
    os.makedirs(str(r))
    os.symlink(str(irma / "home"), str(r / "home"))
    chaves = {"u": {"/home/u/.ssh/authorized_keys": ["abc"]}}
    assert list(contas_e_chaves._por_arquivo(_ctx(raiz=str(r)), chaves)) == ["/home/u/.ssh/authorized_keys"]


# --- connections already open in the correlation ---------------------------------
def test_correlacao_usa_conexao_ja_aberta():
    def proc(cmd, inicio):
        return {"pid": 7, "cmd": cmd, "start_epoch": inicio, "connections": [],
                "established": ["203.0.113.9:443"], "anomaly_score": 8}
    evs = []
    for i in range(3):
        evs += events.events_from_capture({"timestamp": 5000.0 + i, "processes": {
            "7": proc("/dev/shm/agente", 100.0 + i), "8": proc("/usr/sbin/sshd", 50.0)}}, "h1", capture_id=i)
    conexoes = [e for e in evs if e["type"] == events.EV_CONNECTION]
    assert len(conexoes) == 3 and all(e["detail"]["already_open"] for e in conexoes)
    assert [f.title for f in correlation.rule_active_c2(evs)] == ["Persistencia com canal de saida ativo"]
