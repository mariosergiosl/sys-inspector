# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_sondas_motor_e_interface_da_auditoria.py
# DESCRIPTION: eBPF probes, loader, engine, subprocesses, correlation by target and report interface (next block of the
# external audit).
#
# WHY: Lot of 2026-11-23. The probes are only proved in the kernel: the source tests below hold the rule (user read in
#      bind,
# per-thread key, empty probe out) until the lab run, which measures the event. The pivot for orphans was proved in the
# built-in browser with a minimal tree (the old walk up returned an empty chain).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import socket
import struct
import threading
import time

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SONDAS = os.path.join(RAIZ, "src", "probes", "base_trace.c")


@pytest.fixture(scope="module")
def fonte_c():
    return io.open(SONDAS, encoding="utf-8").read()


def _corpo(fonte, assinatura):
    """Body of a C function, from the signature to the first closing brace."""
    ini = fonte.index(assinatura)
    return fonte[ini:fonte.index("\n}\n", ini)]


# ------------------------------------------------------------------------------
# eBPF PROBES (source; the event is measured in the kernel)
# ------------------------------------------------------------------------------
def test_bind_le_o_sockaddr_como_memoria_de_usuario(fonte_c):
    """REPROVA a sonda anterior: SAFE_KREAD_N num ponteiro do processo."""
    corpo = _corpo(fonte_c, "int si_c_bind(")
    assert "si_endereco(data, endereco, 0)" in corpo            # 0: the memory of the program
    assert "SAFE_KREAD" not in corpo
    assert re.search(r"si_le\(.*int do_kernel\) \{\s+return do_kernel \? SAFE_KREAD_N\(para, n, de\) : "
                     r"SAFE_UREAD_N\(para, n, de\);", fonte_c)
    assert "bpf_probe_read_user(dst, n, src)" in fonte_c


def test_latencia_de_io_por_thread_e_sem_o_proprio_agente(fonte_c):
    assert "BPF_HASH(io_start, u64, u64, SI_POSICOES);" in fonte_c
    for funcao in ("int si_inicio_de_io(", "int si_fim_de_io("):
        corpo = _corpo(fonte_c, funcao)
        assert "io_start." in corpo and "&id" in corpo
        assert "FILTER_PID" in corpo, funcao


def test_accept_distingue_ipv6(fonte_c):
    corpo = _corpo(fonte_c, "int si_kr_inet_csk_accept(")
    assert "skc_family" in corpo and "skc_v6_daddr" in corpo
    assert "data->ip_ver = 6" in corpo


def test_sonda_fsnotify_vazia_saiu(fonte_c):
    assert "int kprobe__fsnotify(" not in fonte_c


def test_rascunho_do_sni_e_zerado(fonte_c):
    assert "__builtin_memset(ev->payload, 0, sizeof(ev->payload))" in fonte_c


def test_kfree_skb_confere_as_leituras(fonte_c):
    corpo = _corpo(fonte_c, "TRACEPOINT_PROBE(skb, kfree_skb)")
    assert "if (SAFE_KREAD(&head, &skb->head) || !head) return 0;" in corpo
    assert "iph.version != 4" in corpo
    assert "struct iphdr iph = {};" in corpo


# ------------------------------------------------------------------------------
# PROBE LOADER (audit AUD-013)
# ------------------------------------------------------------------------------
def test_carregador_troca_o_pid_e_recusa_marcador_ausente(monkeypatch):
    from src.probes import loader
    texto = loader.load_probe_source()
    assert "#define FILTER_PID %d" % os.getpid() in texto
    assert "#define FILTER_PID 00000" not in texto

    monkeypatch.setattr(loader, "open",
                        lambda *a, **k: io.StringIO("int x;\n"), raising=False)
    with pytest.raises(ValueError):
        loader.load_probe_source()


# ------------------------------------------------------------------------------
# ACCEPTED CONNECTION EVENT (audit AUD-010)
# ------------------------------------------------------------------------------
def test_conexao_aceita_v4_e_v6():
    from src.core.eventfmt import formata_aceita
    v4 = struct.unpack("I", socket.inet_aton("10.0.0.5"))[0]
    assert formata_aceita(4, v4, b"", 22) == "aceita de 10.0.0.5 na porta 22"
    v6 = socket.inet_pton(socket.AF_INET6, "fe80::1")
    assert formata_aceita(6, 0, v6, 22) == "aceita de [fe80::1] na porta 22"


# ------------------------------------------------------------------------------
# MOTOR (auditoria AUD-029)
# ------------------------------------------------------------------------------
def test_stop_espera_a_thread_fora_do_lock():
    """FAILS on the previous stop: the join inside the lock used up the 2 s."""
    E = pytest.importorskip("src.core.engine", reason="engine importa bcc (so Linux)")
    SysInspectorEngine = E.SysInspectorEngine
    eng = SysInspectorEngine.__new__(SysInspectorEngine)
    eng.lock = threading.Lock()
    eng.running = True
    eng._inicio_janela = time.monotonic() - 15
    duracoes = []
    eng._update_cpu_stats = lambda duration: duracoes.append(duration)
    eng._collect_network_counters = lambda: None

    class _Arvore(object):
        def aggregate_stats(self):
            pass

        def completa_linhas_cortadas(self):
            return []

    eng.tree = _Arvore()

    def callback_que_precisa_do_lock():
        while eng.running:
            time.sleep(0.01)
        with eng.lock:  # the running callback wants the lock
            pass
    eng.poll_thread = threading.Thread(target=callback_que_precisa_do_lock)
    eng.poll_thread.start()
    inicio = time.time()
    eng.stop()
    assert time.time() - inicio < 1.5
    assert not eng.poll_thread.is_alive()
    assert 14 <= duracoes[0] <= 20        # a duracao medida, nao 30 fixos


def test_falha_das_sondas_entra_no_desfecho():
    fonte = io.open(os.path.join(RAIZ, "src", "controllers",
                                 "daemon_controller.py"), encoding="utf-8").read()
    assert '"coletor": "eBPF probes"' in fonte
    motor = io.open(os.path.join(RAIZ, "src", "core", "engine.py"),
                    encoding="utf-8").read()
    # D-051: the failure comes from the reason of the engine choice (CO-RE and BCC).
    assert 'self.falha_bpf = (info.get("motivo") or "")[:300]' in motor


# ------------------------------------------------------------------------------
# SUBPROCESSOS (auditoria AUD-018B, AUD-020, AUD-021, AUD-024B)
# ------------------------------------------------------------------------------
def test_nenhum_subprocesso_sem_timeout_nem_kill_sem_wait():
    problemas = []
    for base, _d, nomes in os.walk(os.path.join(RAIZ, "src")):
        for nome in nomes:
            if not nome.endswith(".py"):
                continue
            caminho = os.path.join(base, nome)
            texto = io.open(caminho, encoding="utf-8").read()
            for m in re.finditer(r"subprocess\.(call|run|check_output)\(", texto):
                trecho = texto[m.start():texto.find(")\n", m.start()) + 1]
                if "timeout" not in trecho:
                    problemas.append("%s: %s sem timeout" % (nome, m.group(0)))
            for m in re.finditer(r"\.kill\(\)", texto):
                if ".wait(" not in texto[m.start():m.start() + 120]:
                    problemas.append("%s: kill sem wait" % nome)
    assert problemas == []


def test_presenca_de_ferramenta_sem_shell(monkeypatch):
    import shutil
    from src.core import capabilities, detection_check
    monkeypatch.setattr(shutil, "which",
                        lambda n: "/usr/bin/" + n if n == "lsattr" else None)
    assert capabilities._tem("lsattr") is True
    assert capabilities._tem("nao-existe; rm -rf /") is False
    fonte = io.open(detection_check.__file__, encoding="utf-8").read()
    assert "command -v" not in fonte


# ------------------------------------------------------------------------------
# CORRELATION BY TARGET (audit AUD-021)
# ------------------------------------------------------------------------------
def test_achado_sobre_binario_liga_ao_processo_que_o_executa():
    from src.collectors.manager import correlate_findings_with_processes
    procs = {"10": {"exe_path": "/opt/x/bin/svc", "cmd": "/opt/x/bin/svc -d"},
             "11": {"exe_path": "/usr/bin/vim", "cmd": "vim /etc/sudoers"}}
    achados = correlate_findings_with_processes(
        [{"target": "/opt/x/bin/svc", "evidence": {}},
         {"target": "/etc/sudoers", "evidence": {}}], procs)
    assert achados[0].get("related_pids") == [10]
    assert "related_pids" not in achados[1]


# ------------------------------------------------------------------------------
# NUCLEO (auditoria AUD-024B)
# ------------------------------------------------------------------------------
def test_ordenacao_aceita_achado_sem_titulo():
    from src.core.findings import Finding, sort_findings, SEV_HIGH, SEV_LOW
    lista = [Finding(None, SEV_LOW, "x"), Finding("b", SEV_HIGH, "x"),
             Finding("a", SEV_LOW, "x")]
    assert [f.title for f in sort_findings(lista)] == ["b", None, "a"]


def test_tamanho_zero_e_nada_enviado():
    from src.core.eventfmt import nome_dns, nome_sni
    lixo = bytes(bytearray(range(200)))
    assert nome_dns(lixo, 0) is None
    assert nome_sni(lixo, 0) is None


def test_captura_tem_um_instante_so():
    from src.core.custody import build_record
    r = build_record({"a": 1}, "ag", "t")
    assert time.strftime("%Y-%m-%dT%H:%M:%SZ",
                         time.gmtime(r["captured_at"])) == r["captured_at_utc"]


# ------------------------------------------------------------------------------
# REPORT INTERFACE (audit AUD-032, AUD-033, AUD-035)
# ------------------------------------------------------------------------------
def test_ajuda_de_findings_e_attack_abre_por_clique():
    """FAILS on the previous report: the ? had no onclick and the CSS only opens on click."""
    from src.exporters.html_report import _report_help
    h = _report_help("Titulo", "<p>corpo</p>")
    assert "onclick='toggleLegend(this)'" in h
    assert "legend-backdrop" in h and "legend-close" in h


def test_pivo_sobe_pelo_pai_exibido():
    from src.exporters import web_assets
    assert "function paiExibido(linha)" in web_assets.JS_BLOCK
    assert "expandeAncestrais(alvoRow)" in web_assets.JS_BLOCK


def test_impressao_libera_altura_e_rolagem():
    from src.exporters import web_assets
    css = web_assets.CSS_BASE
    bloco = css[css.index("@media print"):]
    assert "overflow: visible !important" in bloco
    assert "height: auto !important" in bloco
    assert "if (!win)" in web_assets.JS_BLOCK


def test_telas_do_servidor_sem_traco_solto_no_lugar_do_estado():
    """D-020 (AUD-036B): the dash does not say whether it is empty, not measured or pending."""
    fonte = io.open(os.path.join(RAIZ, "src", "controllers",
                                 "server_controller.py"), encoding="utf-8").read()
    assert re.findall(r'(?:or|=)\s*"-"\s*[),\n]', fonte) == []
