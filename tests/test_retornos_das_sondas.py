# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_retornos_das_sondas.py
# DESCRIPTION: [F-697] Return probes with room for many simultaneous calls where fexit is
#              refused, and what the kernel missed said in the capture.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import signal
import subprocess
import sys
import tempfile
import threading

import pytest

from src.probes import retornos
from tests.test_leituras_fora_do_vfs_read import CARGA

SO_ROOT = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root and the kernel")


def _pasta(tmp_path, perfil="", eventos=()):
    (tmp_path / "kprobe_events").write_text(u"".join(e + u"\n" for e in eventos))
    (tmp_path / "kprobe_profile").write_text(u"" + perfil)
    return str(tmp_path)


def test_evento_pede_espaco_e_nome_proprio(tmp_path):
    pasta = _pasta(tmp_path)
    nomes = [retornos.criar("vfs_read", 4096, pasta) for _ in range(2)]
    retornos.remover(nomes[0], pasta)
    linhas = (tmp_path / "kprobe_events").read_text().split("\n")
    assert linhas[0] == "r4096:sys_inspector/%s vfs_read" % nomes[0]
    assert linhas[2] == "-:sys_inspector/%s" % nomes[0] and nomes[0] != nomes[1]
    assert retornos.pasta_do_rastreio(("/nao/existe", pasta)) == pasta
    assert retornos.pasta_do_rastreio(("/nao/existe",)) is None


def test_conta_so_o_que_este_processo_perdeu(tmp_path):
    pasta = _pasta(tmp_path, "  r_vfs_read_bcc_77      100      7\n  r_vfs_read_bcc_78  100  9\n"
                             "  r_vfs_writev_si_77_0a1b2c3d  5  3\n  p_vfs_read_bcc_77  1  1\n  outro 1 2\n lixo\n")
    assert retornos.perdidos(pasta, 77) == {"vfs_read": 7, "vfs_writev": 3}
    assert retornos.perdidos(str(tmp_path / "nada"), 77) == {}


def test_remove_o_que_um_agente_morto_deixou(tmp_path):
    """FAILS before F-803: the return events of BCC stayed in the kernel until the next boot."""
    eventos = ("r4096:sys_inspector/r_vfs_read_si_77_0a1b vfs_read", "r4096:sys_inspector/r_vfs_read_si_78_0a1b vfs_read",
               "r4096:kprobes/r_inet_csk_accept_bcc_77 inet_csk_accept", "r4096:kprobes/r_vfs_read_bcc_78 vfs_read",
               "r4:kprobes/r_vfs_read_bcc_77 vfs_read", "r4096:kprobes/r_do_exit_bcc_77 do_exit",
               "p:kprobes/p_vfs_read_bcc_77 vfs_read", "r4096:alheio/x vfs_read")
    pasta = _pasta(tmp_path, eventos=eventos)
    assert retornos.limpar_abandonados(pasta, vivo=lambda pid: pid == 78) == 2
    assert (tmp_path / "kprobe_events").read_text().split("\n")[len(eventos):-1] == [
        "-:sys_inspector/r_vfs_read_si_77_0a1b", "-:kprobes/r_inet_csk_accept_bcc_77"]
    assert retornos.limpar_abandonados(str(tmp_path / "nada")) == 0


@SO_ROOT
def test_agente_morto_nao_deixa_evento_no_kernel():
    """The same with the kernel: BCC killed while attached, and the next load."""
    from tests.test_programas_de_32_bits import _motor as sondas
    pasta = retornos.pasta_do_rastreio()
    if pasta is None:
        pytest.skip("tracefs not mounted")
    sondas("bcc")
    codigo = ("from src.probes.backend import BackendBcc\nimport os, signal\nb = BackendBcc(log=lambda *_a: None)\n"
              "b.carregar()\nos.kill(os.getpid(), signal.SIGKILL)\n")
    morto = subprocess.Popen([sys.executable, "-c", codigo], stderr=subprocess.DEVNULL)
    if morto.wait() != -signal.SIGKILL:
        pytest.skip("BCC does not load on this kernel")

    def deixados():
        with open(os.path.join(pasta, "kprobe_events")) as arq:
            return [ln for ln in arq if "_bcc_%d " % morto.pid in ln]
    assert len(deixados()) == 5
    assert retornos.limpar_abandonados() >= 5 and deixados() == []


def test_captura_e_relatorio_dizem_o_que_nao_foi_contado(monkeypatch):
    from src.core import forma_da_captura
    from src.core import i18n
    from src.exporters.html_report import render_eventos_entre_capturas
    from tests.test_cota_e_canal_raro import _Cotas, _motor
    motor = _Cotas({}, {}, {}, {})
    totais = [{"vfs_read": 7}, {"vfs_read": 7}, {"vfs_read": 10, "vfs_write": 2}]
    motor.medidas_perdidas, motor.retornos_no_limite = lambda: totais.pop(0), ["vfs_read", "vfs_read"]
    m = _motor(monkeypatch, motor)
    blocos = [m.recolher_vigilancia() for _ in range(3)]
    assert [b.get("medidas_perdidas") for b in blocos] == [{"vfs_read": 7}, None, {"vfs_read": 3, "vfs_write": 2}]
    assert blocos[0]["retornos_no_limite"] == ["vfs_read"]
    captura = {"eventos_entre_capturas": dict(blocos[2])}
    forma_da_captura.sanear_captura(captura)
    assert captura["eventos_entre_capturas"]["medidas_perdidas"] == blocos[2]["medidas_perdidas"]
    antes = i18n.atual()
    try:
        i18n.definir("pt-BR")
        texto = render_eventos_entre_capturas(blocos[2])
    finally:
        i18n.definir(antes)
    assert "vfs_read: 3; vfs_write: 2" in texto and "5 medida(s)" in texto
    assert "com o limite de chamadas" in texto


@SO_ROOT
def test_core_sem_fexit_acompanha_muitas_leituras(monkeypatch):
    """FAILS before F-697: of 100 blocked reads, the kernel default kept 10, or twice the CPUs."""
    from src.probes.backend_core import BackendCore
    if retornos.pasta_do_rastreio() is None:
        pytest.skip("tracefs not mounted")
    b = BackendCore(log=lambda *_a: None)
    normal = b._carregar
    monkeypatch.setattr(b, "_carregar", lambda com_fexit: normal(False))
    b.carregar()
    vivo = [True]
    fio = threading.Thread(target=lambda: [b.sondar(50) for _ in iter(lambda: vivo[0], False)])
    try:
        assert b.sem_limite == {} and getattr(b, "retornos_no_limite", []) == []
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": lambda ev: None}, lambda *_a: None)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        fio.start()
        with tempfile.NamedTemporaryFile() as arq:
            arq.write(b"\0" * 8192)
            arq.flush()
            pid = int(subprocess.check_output([sys.executable, "-c", CARGA, arq.name]).split()[-1])
        soma, = [x for x in b.somas_de_io() if x[0] == pid]
        assert soma[3] >= 100 * 0.9e9, soma
        assert not any(b.medidas_perdidas().values())
    finally:
        vivo[0] = False
        if fio.ident:
            fio.join()
        b.descarregar()
    pasta = os.path.join(retornos.pasta_do_rastreio(), "events", retornos.GRUPO)
    assert not [n for n in (os.listdir(pasta) if os.path.isdir(pasta) else []) if "_si_%d_" % os.getpid() in n]


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_kernel_conta_o_retorno_que_perdeu(nome, monkeypatch):
    """With room for one call, the others of 100 at the same time are counted, not silent."""
    from src.probes import backend, backend_core
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    monkeypatch.setattr(backend, "RETORNOS_SIMULTANEOS", 1)
    monkeypatch.setattr(backend_core, "RETORNOS_SIMULTANEOS", 1)
    if nome == "core":
        normal = b._carregar
        monkeypatch.setattr(b, "_carregar", lambda com_fexit: normal(False))
    b.carregar()
    try:
        with tempfile.NamedTemporaryFile() as arq:
            arq.write(b"\0" * 8192)
            arq.flush()
            subprocess.check_output([sys.executable, "-c", CARGA, arq.name])
        assert b.medidas_perdidas().get("vfs_read", 0) >= 50, b.medidas_perdidas()
    finally:
        b.descarregar()


def test_passagens_puladas_pelo_kernel_sao_ditas(monkeypatch, tmp_path):
    """[F-883] FAILS on 94208aa: the count was in the kernel, and neither the capture nor the report said it."""
    from src.core import forma_da_captura
    from src.core import i18n
    from src.exporters.html_report import render_eventos_entre_capturas
    from tests.test_cota_e_canal_raro import _Cotas, _motor
    for fd, texto in (("7", "prog_id:\t9\nrun_cnt:\t5\nrecursion_misses:\t41\n"),
                      ("8", "prog_id:\t9\nrecursion_misses:\t0\n"), ("9", "prog_id:\t9\n")):
        (tmp_path / fd).write_text(u"" + texto)
    fds = {"si_sys_execve": 7, "si_sys_openat": 8, "si_sys_bpf": 9, "si_sys_ptrace": 10}
    assert retornos.puladas(fds, str(tmp_path)) == {"si_sys_execve": 41}      # 5.11 says nothing; 10 is gone
    motor = _Cotas({}, {}, {}, {})
    totais = [{"si_sys_execve": 7}, {"si_sys_execve": 7}, {"si_sys_execve": 10, "si_sys_openat": 2}]
    motor.passagens_puladas = lambda: totais.pop(0)
    m = _motor(monkeypatch, motor)
    blocos = [m.recolher_vigilancia() for _ in range(3)]
    assert [b.get("passagens_puladas") for b in blocos] == [
        {"si_sys_execve": 7}, None, {"si_sys_execve": 3, "si_sys_openat": 2}]
    captura = {"eventos_entre_capturas": dict(blocos[2])}
    forma_da_captura.sanear_captura(captura)
    assert captura["eventos_entre_capturas"]["passagens_puladas"] == blocos[2]["passagens_puladas"]
    antes = i18n.atual()
    try:
        for idioma, frase in (("pt-BR", "5 passagem(ns) por sondas pulada(s)"), ("en", "5 run(s) of the probes skipped")):
            i18n.definir(idioma)
            texto = render_eventos_entre_capturas(blocos[2])
            assert frase in texto and "si_sys_execve: 3; si_sys_openat: 2" in texto
            assert frase[2:] not in render_eventos_entre_capturas(blocos[1])
            assert frase[2:] not in render_eventos_entre_capturas(dict(blocos[1], passagens_puladas="x"))
    finally:
        i18n.definir(antes)


@SO_ROOT
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_cada_sonda_anexada_tem_a_contagem_lida(nome):
    """[F-883] In the kernel: every attached program is asked, and what is said is what the kernel counts."""
    from tests.test_programas_de_32_bits import _motor as sondas
    b = sondas(nome)
    pedidos = {}
    lida = retornos.puladas
    try:
        b.carregar()
        retornos.puladas = lambda programas: pedidos.update(programas) or lida(programas)
        assert all(n >= 0 for n in b.passagens_puladas().values())
        assert len(pedidos) >= 60, sorted(pedidos)
        for programa, fd in pedidos.items():
            with open("/proc/self/fdinfo/%d" % fd) as arq:
                assert "prog_id:" in arq.read(), programa
    finally:
        retornos.puladas = lida
        b.descarregar()
