# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_achados_da_rodada_5.py
# DESCRIPTION: Findings of round 5 of the external audit (AUD-073 to AUD-080),
#              over the round C code (7263ddc). Each case names the finding
#              it exists for; the kernel side (io_soma empty outside the
#              window, network counters per window) was also measured on the
#              .161 host (recorded in the backlog).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes
import http.client
import io
import logging
import os
import re
import threading
import time
from http.server import HTTPServer

import pytest

from src.core import vigilancia as V

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


def _c():
    return io.open(os.path.join(RAIZ, "src/probes/base_trace.c"), encoding="utf-8").read()


def _funcao(c, assinatura, fim="\n}\n"):
    corpo = c[c.index(assinatura):]
    return corpo[:corpo.index(fim)]


# ------------------------------------------------------------------------------
# AUD-073: disk probe feedback by level
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("funcao, letra", [("int si_kr_vfs_read(", "R"),
                                           ("int si_kr_vfs_write(", "W")])
def test_retorno_de_disco_consulta_o_nivel_antes_de_somar(funcao, letra):
    """FAILS on 7263ddc: outside the window the feedback added everything into io_soma."""
    assert "si_fim_de_io(PT_REGS_RC(ctx), '%s')" % letra in _funcao(_c(), funcao, "\n")
    corpo = _funcao(_c(), "int si_fim_de_io(")
    gate = corpo.index("if (si_pode_enviar(tipo)) si_soma_io(")
    assert corpo.index("io_start.delete(&id);") < gate and corpo.index("io_start_root.delete(&id);") < gate


# ------------------------------------------------------------------------------
# AUD-074: escalation lock and DNS/SNI outside the window
# ------------------------------------------------------------------------------
def test_escalada_consistente_com_duas_threads():
    """FAILS on 7263ddc: request (probe thread) and start (loop) without a lock."""
    e = V.Escalada({"daemon": {"escalation": {"min_interval": 30, "max_chain": 20}}},
                   agora=lambda: 0.0)
    assert hasattr(e, "_trava")
    iniciadas = []
    parar = threading.Event()

    def sondas():
        while not parar.is_set():
            e.pedir({"regra": "x"})

    t = threading.Thread(target=sondas)
    t.start()
    try:
        for _ in range(2000):
            if e.tem_pendente():
                info = e.iniciar()
                iniciadas.append(info)
                e.encerrar_cadeia()
    finally:
        parar.set()
        t.join()
    assert iniciadas
    assert all(i["gatilho"] is not None for i in iniciadas)


class _EvNome(object):
    def __init__(self, pid, payload):
        self.pid = pid
        self.comm = b"resolver\0"
        self.payload = payload
        self.payload_len = len(payload)
        self.uid, self.inicio, self.conexao, self.posicao = 0, 0, 1, 0


def _consulta(nome):
    import struct
    cab = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    return cab + b"".join(bytes([len(p)]) + p for p in nome.split(b".")) + b"\0\0\1\0\1"


def _motor(modo):
    E = pytest.importorskip("src.core.engine", reason="engine importa bcc (so Linux)")
    from src.collectors.process_tree import ProcessTree, ProcessNode
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock = threading.Lock()
    m.tree = ProcessTree()
    m.tree.nodes[300] = ProcessNode(300, 1, "/usr/bin/curl", 0)
    m.modo = modo
    m.vigilancia = V.Vigilancia()
    m.eventos_perdidos = 0
    m._execucoes = E.Execucoes()
    return E, m


def _backend_falso(ev):
    """[C-025] Simulated probe engine: returns ev for any channel."""
    from src.probes.backend import BackendBcc

    class _Falso(object):
        bytes_do_campo = staticmethod(BackendBcc.bytes_do_campo)

        def evento(self, canal, dados):
            return ev
    return _Falso()


def test_dns_fora_da_janela_nao_toca_a_arvore():
    """FAILS on 7263ddc: in continuous mode DNS changed the tree outside the window."""
    _E, m = _motor("continuo")
    ev = _EvNome(300, _consulta(b"c2.exemplo.test"))
    m.backend = _backend_falso(ev)
    m.em_janela = False
    m._handle_dns_event(ev)
    assert m.tree.nodes[300].dns_queries == []
    regs = m.vigilancia.recolher("continuo")["registros"]
    assert [(r["tipo"], r["arquivo"]) for r in regs] == [("Q", "c2.exemplo.test")]
    m.em_janela = True
    m._handle_dns_event(ev)
    assert m.tree.nodes[300].dns_queries == ["c2.exemplo.test"]


def test_dns_fora_da_janela_no_hibrido_nao_vira_registro():
    _E, m = _motor("hibrido")
    ev = _EvNome(300, _consulta(b"a.b"))
    m.backend = _backend_falso(ev)
    m.em_janela = False
    m._handle_dns_event(ev)
    assert m.vigilancia.recolher("hibrido")["registros"] == []


# ------------------------------------------------------------------------------
# AUD-075: user memory reads with a version guard
# ------------------------------------------------------------------------------
def test_nenhuma_leitura_de_usuario_sem_a_macro_com_guarda():
    """FAILS on 7263ddc: bpf_probe_read_user* called directly, and the program does not load before 5.5."""
    c = _c()
    corpo = c[c.index("// Placeholder for the Python Agent PID"):]
    for linha in corpo.splitlines():
        if linha.strip().startswith("//"):
            continue
        # Revised on 2026-11-24: the four unguarded forms, user and kernel (two bpf_probe_read_kernel calls were left in
        # DNS and
        # SNI).
        assert not re.search(r"\bbpf_probe_read_(user|kernel)(_str)?\(", linha), linha
    assert "#define SAFE_UREAD_STR(dst, n, src) bpf_probe_read_str(dst, n, src)" in c


def test_dns_e_sni_vao_direto_ao_vetor_antes_do_6_0():
    """
    FAILS on d34abc0. Measured on Leap 15.3 (kernel 5.3.18) on 2026-11-24: before 5.5 the user read also reads kernel
    memory, the iovec array was read as if it were the packet, and DNS and SNI never came out. Before 6.0 (no
    ITER_UBUF)
    the probe goes straight to the array.
    """
    c = _c()
    assert "#if LINUX_VERSION_CODE < KERNEL_VERSION(6,0,0)\n        #define SI_SO_VETOR 1" in c
    for assinatura in ("int si_consulta_dns(", "int si_kp_tcp_sendmsg("):
        assert "SI_SO_VETOR ||" in _funcao(c, assinatura), assinatura


def test_io_start_zerado_ao_abrir_a_janela():
    motor = io.open(os.path.join(RAIZ, "src/core/engine.py"), encoding="utf-8").read()
    corpo = motor[motor.index("    def _zera_io(self):"):]
    corpo = corpo[:corpo.index("\n    def ")]
    from src.probes.backend import MAPAS_EM_ANDAMENTO
    assert "self.backend.zerar(*MAPAS_EM_ANDAMENTO)" in corpo and "io_start" in MAPAS_EM_ANDAMENTO


def test_execve_sem_memset_grande_e_com_contagem_de_argumentos():
    corpo = _funcao(_c(), "int si_pede_execucao(")
    codigo = "\n".join(l for l in corpo.splitlines() if not l.strip().startswith("//"))
    assert "__builtin_memset" not in codigo
    # AUD-077: an empty argv[1] does not discard the others. F-612: the request goes even without arguments.
    assert "\n    else if (si_cabe(SI_COTA_PEDIDO)) args_events.perf_submit(ctx, ae, sizeof(*ae));" in corpo


# ------------------------------------------------------------------------------
# AUD-076: mapas, perdas, stop garantido
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("assinatura", ["TRACEPOINT_PROBE(net, net_dev_xmit) {",
                                        "TRACEPOINT_PROBE(net, netif_receive_skb) {",
                                        "TRACEPOINT_PROBE(tcp, tcp_retransmit_skb) {",
                                        "TRACEPOINT_PROBE(skb, kfree_skb) {"])
def test_contadores_de_rede_so_dentro_da_janela(assinatura):
    corpo = _funcao(_c(), assinatura)
    assert "si_pode_enviar('R')" in corpo
    assert corpo.index("si_pode_enviar('R')") < corpo.index("si_soma_")


@pytest.mark.parametrize("assinatura, letra", [("int si_kp_udp_sendmsg(", "Q"),
                                               ("int si_kp_udpv6_sendmsg(", "Q"),
                                               ("int si_kp_tcp_sendmsg(", "Y")])
def test_dns_e_sni_consultam_o_nivel_antes_de_copiar(assinatura, letra):
    corpo = _funcao(_c(), assinatura)
    depois = corpo[corpo.index("{\n") + 2:]  # after the signature
    primeira = [l.strip() for l in depois.splitlines()
                if l.strip() and not l.strip().startswith("//")][0]
    assert primeira.startswith("if (!si_pode_enviar('%s')) return 0;" % letra)


def test_perda_contada_em_cada_canal():
    """Every channel opens with the engine loss counter (measured, C-025), and says which one it is (F-695)."""
    B = pytest.importorskip("src.probes.backend", reason="backend importa bcc")
    abertos = []

    class _Canal(object):
        def __init__(self, nome):
            self.nome = nome

        def open_perf_buffer(self, tratador, page_cnt=64, lost_cb=None):
            abertos.append((self.nome, page_cnt))
            lost_cb(1)
    b = B.BackendBcc(log=lambda *_a: None)
    b.bpf = {n: _Canal(n) for n in ("events", "events_raros", "dns_events", "tls_events", "args_events",
                                    "events_de_root", "args_de_root")}
    perdas = []
    b.abrir_canais(dict((n, None) for n in b.bpf), lambda n, canal: perdas.append(canal))
    assert perdas == [n for n, _p in abertos] and set(perdas) == set(b.bpf)
    # [F-696] FAILS on 6a05f87: DNS, TLS and the arguments had 32 KiB for each CPU.
    assert all(p >= 16 for _n, p in abertos)


def test_perda_contada_com_a_trava():
    _E, m = _motor("hibrido")
    contou = []
    m.lock.acquire()
    t = threading.Thread(target=lambda: (m._evento_perdido(3), contou.append(1)))
    t.start()
    time.sleep(0.2)
    assert contou == []          # esperou a trava
    m.lock.release()
    t.join(2)
    assert m.eventos_perdidos == 3


def test_soma_do_continuo_tem_teto_de_processos():
    v = V.Vigilancia()
    for pid in range(V.MAX_PROCESSOS_SOMADOS + 5):
        v.somar(pid, "x", "R", 10, uid=0)
    v.somar(1, "x", "TX", 7)
    bloco = v.recolher("continuo")
    assert len(bloco["somados_por_processo"]) == V.MAX_PROCESSOS_SOMADOS
    assert bloco["somados_descartados"] == 5
    assert bloco["somados_por_processo"]["1"]["enviados"] == 7


def test_janela_fecha_mesmo_com_falha_na_espera(monkeypatch):
    """REPROVA 7263ddc: excecao na espera deixava a janela aberta."""
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon_controller importa bcc (so Linux)")
    paradas = []

    class _Motor(object):
        lock = threading.RLock()

        class tree(object):
            nodes = {}

            @staticmethod
            def reset():
                pass

        def start(self):
            pass

        def stop(self):
            paradas.append(1)

    d = object.__new__(D.DaemonController)
    d.logger = logging.getLogger("teste")
    d.capture_duration = 5
    d.shutdown_event = threading.Event()

    def _falha(_s):
        raise RuntimeError("falha na espera")
    monkeypatch.setattr(D.time, "sleep", _falha)
    with pytest.raises(RuntimeError):
        d.collect_and_store(_Motor(), 1)
    assert paradas == [1]


def test_medidas_da_janela_chegam_aos_modulos(monkeypatch):
    """FAILS on d757bb6: the scenario window reused the name and the modules saw no disk."""
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon_controller importa bcc (so Linux)")
    disco = {"disco": "dm-3", "grupo": "dm-outros", "leituras": 108, "ms_leitura": 84.0}

    class _Parar(Exception):
        pass

    class _Trava(object):
        presa = False

        def __enter__(self):
            _Trava.presa = True

        def __exit__(self, *_a):
            _Trava.presa = False

    vistos = []

    class _Medidas(object):
        def iniciar(self, nos):
            # [AUD-308] The tree read when the window opens comes from a copy taken under the engine lock.
            vistos.append((nos, nos is _Arvore.nodes))

        def amostrar(self):
            pass

        def encerrar(self):
            return {"discos": [disco], "inspecao": {"inspetores": [7]}}

    lida_com_trava = []

    class _Nos(dict):
        """Records whether the engine lock is held when the tree is read."""

        def __iter__(self):
            lida_com_trava.append(_Trava.presa)
            return dict.__iter__(self)

        def keys(self):
            lida_com_trava.append(_Trava.presa)
            return dict.keys(self)

        def items(self):
            lida_com_trava.append(_Trava.presa)
            return dict.items(self)

    class _Arvore(object):
        nodes = _Nos({"7": "inspetor"})
        limites, pids_reutilizados = [], 0

        def reset(self):
            pass

        def aggregate_stats(self):
            pass

        def to_json(self):
            return {}

    class _Motor(object):
        tree = _Arvore()
        lock = _Trava()

        def start(self):
            pass

        def stop(self):
            pass

    recebida = []

    def _achados(*_a, **k):
        recebida.append(k.get("janela"))
        raise _Parar()
    monkeypatch.setattr(D, "MedidasDaJanela", _Medidas)
    monkeypatch.setattr(D, "collect_full_inventory", lambda: {})
    monkeypatch.setattr(D, "collect_packages", lambda _c: {})
    monkeypatch.setattr(D, "collect_findings", _achados)
    monkeypatch.setattr(D.conexoes_abertas, "preencher", lambda _n, **_k: None)
    monkeypatch.setattr(D, "cenario_observado", lambda _p: False)
    monkeypatch.setattr(D.time, "sleep", lambda _s: None)
    d = object.__new__(D.DaemonController)
    d.logger = logging.getLogger("teste")
    d.capture_duration = 2
    d.shutdown_event = threading.Event()
    d.config = {}
    d.agent_uuid = "ag"
    d._janela_do_cenario = lambda _o: {"de": 1.0, "ate": 2.0}
    with pytest.raises(_Parar):
        d.collect_and_store(_Motor(), 1)
    assert recebida[0]["discos"] == [disco] and recebida[0]["inspecao"] == {"inspetores": [7]}
    assert vistos == [({"7": "inspetor"}, False)]
    assert lida_com_trava and all(lida_com_trava), lida_com_trava


# ------------------------------------------------------------------------------
# AUD-077: heuristics with the arguments, visible arguments
# ------------------------------------------------------------------------------
class _ArgsEv(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("quando", ctypes.c_uint64),
                ("dirfd", ctypes.c_int32), ("via_fd", ctypes.c_uint8), ("mais", ctypes.c_uint8),
                ("args", ctypes.c_char * 192), ("filename", ctypes.c_char * 256)]


def test_argumentos_tardios_passam_pelas_heuristicas_uma_vez():
    """FAILS on 7263ddc: a short-lived curl lost NET_TOOL."""
    _E, m = _motor("hibrido")
    ev = _ArgsEv(pid=300, mais=0, quando=5, filename=b"/usr/bin/curl")
    bruto = b"-s".ljust(48, b"\0") + b"http://x.test/a.sh"
    ctypes.memmove(ctypes.addressof(ev) + _ArgsEv.args.offset, bruto, len(bruto))
    m.backend = _backend_falso(ev)
    m.em_janela = True
    no = m.tree.nodes[300]
    no._exec_caminho, no._exec_em = "/usr/bin/curl", 6
    m._execucoes.executou(300, 6, "/usr/bin/curl", m._completa_processo(no, "/usr/bin/curl", 6)[0])
    m._handle_args_event(ev)
    assert no.cmd == "/usr/bin/curl -s http://x.test/a.sh"
    assert "NET_TOOL" in no.context_tags
    score = no.anomaly_score
    m._check_heuristics(no)
    assert no.anomaly_score == score          # idempotente


def test_argumentos_de_fora_da_janela_aparecem():
    from src.core.events import events_from_capture, EV_KERNEL
    from src.exporters.html_report import render_eventos_entre_capturas
    reg = dict(V.registro_do_evento("E", 9, 1, 0, "sh", "/usr/bin/curl", agora=5.0),
               args="-s http://x.test")
    payload = {"timestamp": 10.0, "eventos_entre_capturas": {
        "modo": "hibrido", "desde": 1.0, "ate": 10.0, "descartados": 0, "registros": [reg]}}
    ev = [e for e in events_from_capture(payload, "ag") if e["type"] == EV_KERNEL][0]
    assert "http://x.test" in ev["subject"]
    assert "/usr/bin/curl -s http://x.test" in render_eventos_entre_capturas(
        payload["eventos_entre_capturas"])


# ------------------------------------------------------------------------------
# AUD-078: cadence reread even within the same second; allowed_agents as text
# ------------------------------------------------------------------------------
def test_cadencia_forca_a_releitura(tmp_path):
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon_controller importa bcc (so Linux)")
    arq = tmp_path / "config.yaml"
    arq.write_text("daemon:\n  capture_every: 3600\n  idle_mode: true\n")
    d = object.__new__(D.DaemonController)
    d.logger = logging.getLogger("teste")
    d.config_path = str(arq)
    d.capture_every, d.idle_mode = 3600, True
    d._config_mtime = os.path.getmtime(str(arq)) + 999  # what an equal mtime would cause
    vistos = []
    d.reload_config_if_changed = lambda: vistos.append(d._config_mtime)
    d._aplicar_cadencia({"capture_every": 600})
    assert vistos == [-1]


@pytest.mark.parametrize("valor, uuid, esperado", [
    (UUID, UUID, True),
    ("%s, 11111111-2222-3333-4444-555555555555" % UUID, UUID, True),
    (UUID, "11111111-2222-3333-4444-555555555555", False),
    ("", "x", True),
])
def test_allowed_agents_escrito_como_texto(valor, uuid, esperado):
    """REPROVA 7263ddc: texto valia como 'aceitar todos'."""
    srv = pytest.importorskip("src.controllers.server_controller",
                              reason="server_controller importa process_tree (pwd)")
    assert srv.agente_permitido({"server": {"allowed_agents": valor}}, uuid) is esperado


# ------------------------------------------------------------------------------
# AUD-079: selector with ?lang=, keyboard on close and on the Manager
# ------------------------------------------------------------------------------
def test_seletor_troca_o_lang_da_url():
    from src.core.i18n import seletor_de_idioma
    html = seletor_de_idioma()
    assert "u.searchParams.set('lang','en')" in html
    assert "u.searchParams.set('lang','pt-BR')" in html


def test_fechar_da_ajuda_e_manager_pelo_teclado():
    srv = pytest.importorskip("src.controllers.server_controller",
                              reason="server_controller importa process_tree (pwd)")
    bolha = srv._bolha_ajuda("t", "x")
    fechar = bolha[bolha.index("class='fechar-ajuda'"):]
    assert "onkeydown=" in fechar.split(">")[0]
    assert "document.addEventListener('keydown'" in srv.JS_MANAGER_VIVO
    assert "ev.key!=='Enter'&&ev.key!==' '" in srv.JS_MANAGER_VIVO


# ------------------------------------------------------------------------------
# AUD-080: Manager without overlapping requests and stopping on 401; exact routes
# ------------------------------------------------------------------------------
def test_manager_um_pedido_de_cada_vez_e_para_no_401():
    srv = pytest.importorskip("src.controllers.server_controller",
                              reason="server_controller importa process_tree (pwd)")
    js = srv.JS_MANAGER_VIVO
    assert "if(emCurso)return;emCurso=true;" in js
    assert "r.status===401){clearInterval(relogio);" in js


@pytest.fixture
def servidor():
    srv = pytest.importorskip("src.controllers.server_controller",
                              reason="server_controller importa process_tree (pwd)")

    class _Ctl(object):
        auth_enabled = False
        auth_hash = auth_user = ""
        logger = logging.getLogger("teste")
        config = {"server": {}}
        db = None

    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl()
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.parametrize("caminho", ["/executivo/lixo/%s" % UUID, "/cadencia/lixo/%s" % UUID])
def test_rota_com_segmento_a_mais_e_recusada(servidor, caminho):
    """REPROVA 7263ddc: split('/')[-1] aceitava /executivo/<lixo>/<uuid>."""
    c = http.client.HTTPConnection("127.0.0.1", servidor.server_address[1], timeout=10)
    c.request("GET", caminho)
    r = c.getresponse()
    r.read()
    c.close()
    assert r.status == 400
