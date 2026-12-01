# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_rodada_a_auditoria.py
# DESCRIPTION: Rodada A da auditoria externa v1.4.1: defeitos da Rodada 3
#              (AUD-050 a AUD-063) e as pendencias de tela F-367, F-368, F-370.
#
# WHY:         2026-11-23. Cada caso reprova o codigo de d6f8e65 no ponto que a
#              auditoria apontou. As sondas eBPF (AUD-056) sao conferidas no
#              fonte aqui e compiladas no kernel da .161 na rodada de teste.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import time

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(*partes):
    return io.open(os.path.join(RAIZ, *partes), encoding="utf-8").read()


# ------------------------------------------------------------------------------
# AUD-050: rpmbuild
# ------------------------------------------------------------------------------
def test_diretorio_dos_links_rc_vem_antes_deles():
    spec = _fonte("sys-inspector.spec")
    mkdir = spec.index("mkdir -p %{buildroot}%{_sbindir}")
    for link in ("rc%{name}\n", "rc%{name}-server\n"):
        assert spec.index("%{_sbindir}/" + link) > mkdir


# ------------------------------------------------------------------------------
# AUD-051, F-368: chaos_maker
# ------------------------------------------------------------------------------
def test_limpeza_tira_o_netem_da_interface_onde_ele_foi_posto():
    script = _fonte("tools", "chaos_maker.sh")
    limpeza = script[script.index("cleanup() {"):]
    limpeza = limpeza[:limpeza.index("\n}\n")]
    assert '[ -n "${NETEM_IFACE:-}" ] && IFACE="${NETEM_IFACE}"' in limpeza


def test_rootkit_de_rodada_anterior_nao_vira_erro():
    script = _fonte("tools", "chaos_maker.sh")
    assert "if [ -d /sys/module/sysinspector_demo_hide ]; then" in script
    assert "sysinspector_demo_hide carregado (rodada anterior)" in script
    assert "RK_HIDE=$((DURATION - 10))" in script
    from src.core.cenario import modulos_do_log
    log = modulos_do_log("      * sysinspector_demo_hide carregado (rodada "
                         "anterior) e ESCONDIDO\n")
    assert log["rootkit_carregado"] is True and not log["erros"]


# ------------------------------------------------------------------------------
# AUD-052: contador zero apagado no painel
# ------------------------------------------------------------------------------
def test_contador_zero_nao_e_texto_verdadeiro():
    """Revisto em 2026-11-24 (AUD-071): mede a celula, nao o texto do codigo."""
    from src.controllers.server_controller import celula_de_severidade
    html = celula_de_severidade({"Critical": 0, "High": "0", "Medium": 2,
                                 "Low": "lixo"})
    celulas = html.split("<span class='sev-cel' ")[1:]
    assert len(celulas) == 4
    apagadas = [c for c in celulas if "background:#2a2a2a" in c]
    assert len(apagadas) == 3                    # 0, "0" e lixo ficam apagados
    assert "background:#ffd166" in celulas[2] and ">2</span>" in celulas[2]


# ------------------------------------------------------------------------------
# AUD-054, AUD-063: contas
# ------------------------------------------------------------------------------
def test_base_de_contas_cortada_descarta_a_linha_parcial(tmp_path, monkeypatch):
    from src.collectors import host_posture as H
    monkeypatch.setattr(H, "MAX_BASE_DE_CONTAS", 40)
    arq = tmp_path / "shadow"
    arq.write_text("root:$6$a$b:1::::::\nana:$6$c$d:1::::::\nbia:$6$e$f:1:\n")
    texto, cortado = H._le_base_de_contas(str(arq))
    assert cortado is True
    estados = H.estados_do_shadow(texto)
    assert "empty" not in estados.values()     # nada de "ana:" virando vazia
    texto, cortado = H._le_base_de_contas(str(tmp_path / "nao-existe"))
    assert texto is None and cortado is False


def test_senha_vazia_no_proprio_passwd():
    from src.collectors import host_posture as H
    contas = H.ler_passwd("root:x:0:0::/root:/bin/bash\n"
                          "semsenha::1001:100::/home/s:/bin/bash\n")
    achados = dict((a.title, a) for a in H.analisar_contas(contas, None))
    assert achados["Accounts with an empty password"].evidence["accounts"] \
        == ["semsenha"]


def test_lsm_vazio_e_lista_vazia(tmp_path):
    from src.collectors import host_posture as H
    (tmp_path / "sys" / "kernel" / "security").mkdir(parents=True)
    (tmp_path / "sys" / "kernel" / "security" / "lsm").write_text("\n")
    postura = H.ler_postura(str(tmp_path / "proc"), str(tmp_path / "sys"))
    assert postura["lsm"] == []


# ------------------------------------------------------------------------------
# AUD-055: motor
# ------------------------------------------------------------------------------
def test_motor_le_a_sonda_dentro_do_try_e_nao_inicia_thread_sem_bpf(monkeypatch):
    """
    Revisto em 2026-11-24 (AUD-071): o motor de verdade, com a leitura da sonda
    falhando. A falha vira falha_bpf, nada de thread de leitura, e a janela
    conta pelo relogio monotonico.
    """
    E = pytest.importorskip("src.core.engine", reason="engine importa bcc")

    def _sem_sonda(nome):
        raise FileNotFoundError("sonda %s ausente" % nome)

    import src.probes.backend as B                       # C-025: a carga mora la
    monkeypatch.setattr(B, "load_probe_source", _sem_sonda)
    # D-051: forcado o BCC, cuja carga falha aqui; o CO-RE nao entra.
    motor = E.SysInspectorEngine({"general": {}, "daemon": {"probe_engine": "bcc"}})
    monkeypatch.setattr(motor.tree, "scan_proc_fs", lambda *a, **k: None)
    antes = time.monotonic()
    motor.start()
    try:
        assert motor.backend is None
        assert "ausente" in motor.falha_bpf
        assert motor.poll_thread is None
        assert antes <= motor._inicio_janela <= time.monotonic()
    finally:
        motor.stop()
    assert motor.running is False


# ------------------------------------------------------------------------------
# AUD-056: sondas
# ------------------------------------------------------------------------------
def test_sondas_com_guardas_de_kernel_e_de_pacote():
    c = _fonte("src", "probes", "base_trace.c")
    i = c.index("__builtin_memset(ev->payload")
    assert "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,2,0)" in c[i - 400:i]
    i = c.index("skc_v6_daddr")
    assert "#if IS_ENABLED(CONFIG_IPV6)" in c[i - 600:i]
    kfree = c[c.index("TRACEPOINT_PROBE(skb, kfree_skb)"):]
    kfree = kfree[:kfree.index("\n}\n")]
    assert "if (network_header == (u16)~0U) return 0;" in kfree
    assert "if (iph.ihl < 5) return 0;" in kfree
    assert "struct tcphdr" not in kfree and "u16 portas[2]" in kfree


# ------------------------------------------------------------------------------
# AUD-057: custodia nao conferida nao e verde
# ------------------------------------------------------------------------------
def test_custodia_sem_conferencia_nao_sai_verde():
    from src.exporters.html_report import render_custodia_da_captura
    html = render_custodia_da_captura({"record": {"digest": "d"},
                                       "check": None})
    assert "nao conferida na gravacao" in html
    assert "sem problema" not in html and "#6bcB77" not in html


# ------------------------------------------------------------------------------
# AUD-059: rotas e enderecos
# ------------------------------------------------------------------------------
def test_rota_na_ordem_nativa_e_endereco_ponto_a_ponto():
    import socket
    import struct
    from src.collectors import system_inventory as S
    n = struct.unpack("=I", socket.inet_aton("192.168.56.1"))[0]
    assert S._ipv4_hex("%08X" % n) == "192.168.56.1"
    assert S.enderecos_da_interface(
        "5: tun0    inet 10.0.0.2 peer 10.0.0.1/32 scope global tun0") \
        == ["10.0.0.2"]


# ------------------------------------------------------------------------------
# AUD-061: caches
# ------------------------------------------------------------------------------
def test_indice_de_modulos_refeito_por_captura_e_init_lido_uma_vez(monkeypatch, tmp_path):
    # Revisto em 2026-11-24 (AUD-071): o indice guardado de uma captura nao
    # chega a seguinte; medido rodando a coleta, nao lendo o codigo.
    from src.collectors import rootkit as K
    K._INDICE_KO["/lib/modules/antigo"] = {"velho": "/lib/modules/antigo/velho.ko"}
    K.collect_rootkit(raiz=str(tmp_path), agora=1000)
    assert "/lib/modules/antigo" not in K._INDICE_KO
    from src.collectors import process_security as P
    lidas = []
    monkeypatch.setattr(P, "ler_namespaces",
                        lambda pid, raiz=P.PROC: lidas.append(pid) or {"mnt": "1"})
    P._CACHE_INIT.update({"quando": 0.0, "ns": None})
    for _ in range(5):
        P.namespaces_do_init()
    assert lidas == [1]


# ------------------------------------------------------------------------------
# AUD-063: bordas
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("unit, esperado", [
    ('ExecStart=/bin/sh -c "timeout 5 /tmp/t"', "/tmp/t"),
    ("ExecStart=/usr/bin/env -u FOO /tmp/x", "/tmp/x"),
    ('ExecStart=/bin/sh -c "env -u A /dev/shm/y"', "/dev/shm/y"),
])
def test_executado_atras_de_timeout_e_env_u(unit, esperado):
    from src.collectors import persistence as P
    assert P.unit_executa_de_caminho_inseguro(unit) == esperado


def test_doas_com_comentario_no_fim_e_loopback_ipv6():
    from src.collectors import persistence as P
    assert P._doas_sem_senha_sem_cmd("permit nopass maria # sem cmd")
    from src.core.outbox import endereco_para_a_frota
    assert endereco_para_a_frota("::1", ["192.168.56.161"]) == "192.168.56.161"


# ------------------------------------------------------------------------------
# F-367: sem captura de cadencia com o cenario de pe
# ------------------------------------------------------------------------------
def test_cadencia_espera_o_fim_do_cenario_e_conta_a_partir_dele():
    # Revisto em 2026-11-24 (AUD-071): a classe de verdade, sem recortar o
    # codigo-fonte por indice de texto.
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon_controller importa bcc")
    d = object.__new__(D.DaemonController)
    d.idle_mode, d.capture_every, d._ultima_captura = True, 300, 100.0
    d._cenario_ate = time.time() + 120
    assert d._motivo_para_capturar() is None
    assert "cenario de teste de pe" in d._porque_nao_capturou()
    d.idle_mode = False                           # nem no modo sem ociosidade
    assert d._motivo_para_capturar() is None
    d.idle_mode = True
    d._cenario_ate = time.time() - 1              # acabou agora
    assert d._motivo_para_capturar() is None      # sem convencional em seguida
    assert d._ultima_captura >= time.time() - 2 and d._cenario_ate == 0


# ------------------------------------------------------------------------------
# F-370: promiscua virtual separada da fisica
# ------------------------------------------------------------------------------
def test_promiscua_virtual_separada(tmp_path):
    from src.collectors import system_inventory as S
    for nome, tem_device in (("eth0", True), ("veth0", False)):
        d = tmp_path / nome
        d.mkdir()
        (d / "flags").write_text("0x1103\n")
        if tem_device:
            (d / "device").mkdir()
    assert S._e_virtual("veth0", str(tmp_path)) is True
    assert S._e_virtual("eth0", str(tmp_path)) is False
    from src.exporters.html_report import render_rotas_arp
    html = render_rotas_arp({"routes": [], "promiscuous": [],
                             "promiscuous_virtual": ["veth0"]})
    assert "virtuais" in html and "FISICA" not in html
