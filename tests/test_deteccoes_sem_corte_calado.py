# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_deteccoes_sem_corte_calado.py
# DESCRIPTION: [F-571] The collectors that look at processes: the item right after the old
#              limit is found, what belongs to root comes first, and a limit that still cuts
#              is in the outcome of the capture.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil

import pytest

from src.collectors import conexoes_abertas as CA
from src.collectors import hidden, host_posture, packages
from src.collectors import system_inventory as SI
from src.collectors.process_security import MAX_ENVIRON, ler_ambiente_de_risco
from src.core.referencia import comparar
from src.detections import (Contexto, executar, execucao_na_memoria, memoria_crescente as MC,
                            namespace_e_packet as NP, primeira_execucao, shell_reverso, utilitario_renomeado as UR,
                            yara_arquivos as Y)
from src.exporters import html_report as hr

so_linux = pytest.mark.skipif(os.name == "nt", reason="links and folders of /proc")


def _roda(modulo, processos, raiz, **mais):
    contexto = Contexto(processos=processos, raiz=str(raiz), **mais)
    desfecho = []
    achados, _i = executar(contexto, desfecho, modulos=[(modulo.META["nome"], modulo, [])])
    return achados, desfecho[0]


# ------------------------------------------------------------------------------
# HIDDEN PROCESSES
# ------------------------------------------------------------------------------
def _coleta(monkeypatch):
    from src.collectors import manager
    for nome in ("collect_persistence",):
        monkeypatch.setattr(manager, nome, lambda _d: [])
    desfecho = []
    achados = manager.collect_findings({}, {}, desfecho)
    return achados, dict((d["coletor"], d) for d in desfecho)


def test_falha_na_listagem_de_proc_nao_termina_concluido(monkeypatch):
    monkeypatch.setattr(hidden, "PROC", "/pasta/que/nao/existe")
    _a, desfecho = _coleta(monkeypatch)
    assert desfecho["hidden processes"]["situacao"] == "falhou"
    assert "processos ocultos nao conferidos" in desfecho["hidden processes"]["motivo"]


def test_uma_parte_falha_e_a_outra_entrega(monkeypatch):
    def explode():
        raise RuntimeError("proc indisponivel")
    monkeypatch.setattr(hidden, "find_hidden_pids", explode)
    monkeypatch.setattr(hidden, "find_hidden_threads", lambda: [{"pid": 7, "declared": 3, "listed": 2}])
    achados, desfecho = _coleta(monkeypatch)
    assert [a.target for a in achados if a.category == "hidden"] == ["pid:7"]
    assert desfecho["hidden processes"]["situacao"] == "falhou"
    assert "proc indisponivel" in desfecho["hidden processes"]["motivo"]


# ------------------------------------------------------------------------------
# YARA
# ------------------------------------------------------------------------------
class _Regras(object):
    """Rule "mau", which matches the text MAU; "lento" in the file exceeds the time."""

    def match(self, data, timeout):
        if b"lento" in data:
            raise RuntimeError("timeout de %s" % timeout)
        return [type("Casou", (), {"rule": "mau", "tags": []})()] if b"MAU" in data else []


class _Yara(object):
    @staticmethod
    def compile(filepaths):
        return _Regras()


def _yara(raiz, processos, **cfg):
    regras = raiz / "regras"
    regras.mkdir(exist_ok=True)
    (regras / "x.yar").write_text("")
    contexto = Contexto(processos=processos, raiz=str(raiz), config={"forensics": {"yara": dict(
        cfg, enabled=True, rules_dir=str(regras))}})
    achados = Y.detectar(contexto, yara_mod=_Yara)
    return [a.target for a in achados], contexto


def _programas(raiz, quantos, uid=1000):
    (raiz / "opt").mkdir(exist_ok=True)
    nos = {}
    for n in range(quantos):
        (raiz / ("opt/p%03d" % n)).write_bytes(b"x")
        nos[str(100 + n)] = {"exe_path": "/opt/p%03d" % n, "uid": uid, "anomaly_score": 1}
    return nos


def test_yara_ve_o_programa_80_e_o_de_30_mb(tmp_path):
    nos = _programas(tmp_path, 80)
    (tmp_path / "opt/p079").write_bytes(b"MAU")
    (tmp_path / "opt/p078").write_bytes(b"\0" * (30 * 1048576) + b"MAU")
    alvos, contexto = _yara(tmp_path, nos)
    assert alvos == ["/opt/p078", "/opt/p079"] and not contexto.limites and not contexto.cortados


def test_yara_root_antes_do_usuario_e_limite_no_desfecho(tmp_path):
    nos = _programas(tmp_path, 20)
    (tmp_path / "opt/doroot").write_bytes(b"MAU")
    nos["9999"] = {"exe_path": "/opt/doroot", "uid": 0, "anomaly_score": 1}
    alvos, contexto = _yara(tmp_path, nos, max_files=5)
    assert alvos == ["/opt/doroot"]
    assert [m % tuple(p) for m, p in contexto.limites] == [
        "regras YARA conferidas nos primeiros 5 executaveis de 21"]


def test_yara_arquivo_grande_ou_lento_fica_so_ele_sem_conferir(tmp_path):
    nos = _programas(tmp_path, 3)
    (tmp_path / "opt/p000").write_bytes(b"\0" * (2 * 1048576))
    (tmp_path / "opt/p001").write_bytes(b"lento")
    _a, contexto = _yara(tmp_path, nos, max_mb=1)
    assert contexto.cortados == ["/opt/p000", "/opt/p001"] and not contexto.limites


def test_yara_tempo_total_no_desfecho(tmp_path, monkeypatch):
    monkeypatch.setattr(Y, "TETO_S", -1.0)
    _a, contexto = _yara(tmp_path, _programas(tmp_path, 3))
    assert "3 executavel(is) sem conferir" in contexto.limites[0][0] % tuple(contexto.limites[0][1])


# ------------------------------------------------------------------------------
# RENAMED UTILITY
# ------------------------------------------------------------------------------
def _sistema(raiz, arquivos):
    (raiz / "usr/bin").mkdir(parents=True, exist_ok=True)
    (raiz / "home/ana").mkdir(parents=True, exist_ok=True)
    for nome, dado in arquivos.items():
        with open(str(raiz / "usr/bin" / nome), "wb") as arq:
            arq.write(dado)


def test_utilitario_de_70_mb_renomeado(tmp_path):
    _sistema(tmp_path, {"grande": b"\1" * (70 * 1048576)})
    shutil.copy(str(tmp_path / "usr/bin/grande"), str(tmp_path / "home/ana/x"))
    achados, desfecho = _roda(UR, {"5": {"exe_path": "/home/ana/x", "uid": 1000}}, tmp_path)
    assert len(achados) == 1 and desfecho["situacao"] == "concluido"


def test_utilitario_depois_dos_oito_e_dos_64_mb(tmp_path):
    """Twelve utilities of 8 MB: the total of 64 MB ended before the last ones."""
    tamanho = 8 * 1048576
    _sistema(tmp_path, dict(("u%02d" % n, bytes(bytearray([n])) * tamanho) for n in range(12)))
    nos = {}
    for n in range(12):
        shutil.copy(str(tmp_path / ("usr/bin/u%02d" % n)), str(tmp_path / ("home/ana/c%02d" % n)))
        nos[str(10 + n)] = {"exe_path": "/home/ana/c%02d" % n, "uid": 1000}
    achados, desfecho = _roda(UR, nos, tmp_path)
    assert len(achados) == 12 and desfecho["situacao"] == "concluido"


def test_utilitario_limites_no_desfecho(tmp_path, monkeypatch):
    _sistema(tmp_path, {"a": b"\1" * 5000})
    shutil.copy(str(tmp_path / "usr/bin/a"), str(tmp_path / "home/ana/x"))
    nos = {"5": {"exe_path": "/home/ana/x", "uid": 1000}}
    monkeypatch.setattr(UR, "MAX_BYTES", 1000)
    assert _roda(UR, nos, tmp_path)[1]["nao_lidas"] == ["/home/ana/x"]
    monkeypatch.setattr(UR, "MAX_BYTES", 10000)
    monkeypatch.setattr(UR, "TETO_S", -1.0)
    achados, desfecho = _roda(UR, nos, tmp_path)
    assert achados == [] and "parou no limite" in desfecho["motivo"] and "nao_lidas" not in desfecho


def test_programa_em_memoria_grande_continua_achado(tmp_path, monkeypatch):
    monkeypatch.setattr(execucao_na_memoria, "MAX_BYTES", 10)
    (tmp_path / "proc/5").mkdir(parents=True)
    (tmp_path / "proc/5/exe").write_bytes(b"x" * 100)
    achados, _d = _roda(execucao_na_memoria, {"5": {"exe_memfd": True, "exe_path": "/memfd:x", "uid": 0}}, tmp_path)
    assert len(achados) == 1


# ------------------------------------------------------------------------------
# AF_PACKET, CONNECTIONS AND REVERSE SHELL
# ------------------------------------------------------------------------------
def _proc(raiz, pid, usuario="user:[9]", rede="net:[1]", sockets=(), sobra=0, tabelas=None):
    pasta = raiz / "proc" / str(pid)
    (pasta / "ns").mkdir(parents=True)
    (pasta / "fd").mkdir()
    (pasta / "net").mkdir()
    os.symlink(usuario, str(pasta / "ns/user"))
    os.symlink(rede, str(pasta / "ns/net"))
    for n in range(sobra):
        os.symlink("/dev/null", str(pasta / "fd" / str(n)))
    for n, inode in enumerate(sockets):
        os.symlink("socket:[%s]" % inode, str(pasta / "fd" / str(sobra + n)))
    for nome, texto in (tabelas or {}).items():
        (pasta / "net" / nome).write_text(texto)


PACKET = "sk RefCnt Type Proto Iface R Rmem User Inode\nffff 3 3 0003 2 1 0 0 777\n"


@so_linux
def test_af_packet_depois_de_5000_processos_e_4096_descritores(tmp_path):
    _proc(tmp_path, 1, usuario="user:[1]")
    _proc(tmp_path, 9000, sockets=("777",), sobra=4200, tabelas={"packet": PACKET})
    nos = dict((str(n), {"pid": n, "uid": 1000}) for n in range(2, 5100))
    nos["9000"] = {"pid": 9000, "uid": 1000, "exe_path": "/usr/bin/x"}
    achados, desfecho = _roda(NP, nos, tmp_path)
    assert len(achados) == 1 and desfecho["situacao"] == "concluido"


@so_linux
def test_af_packet_sem_pid_1_ou_sem_tempo_nao_termina_concluido(tmp_path, monkeypatch):
    assert "/proc/1/ns/user" in _roda(NP, {"5": {"pid": 5}}, tmp_path)[1]["motivo"]
    _proc(tmp_path, 1, usuario="user:[1]")
    monkeypatch.setattr(NP, "TETO_S", -1.0)
    assert "AF_PACKET parou" in _roda(NP, {"5": {"pid": 5}}, tmp_path)[1]["motivo"]


class _No(object):
    def __init__(self, uid=0):
        self.uid, self.exited, self.connections, self.established = uid, False, [], []


TCP = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
       "   0: 0100000A:C000 0500000A:01BB 01 00000000:00000000 00:00000000 00000000 0 0 888 1\n")


@so_linux
def test_conexao_na_rede_70(tmp_path):
    nos = {}
    for n in range(70):
        _proc(tmp_path, 100 + n, rede="net:[%d]" % n, sockets=("888",), tabelas={"tcp": TCP})
        nos[100 + n] = _No()
    limites = []
    assert CA.preencher(nos, str(tmp_path / "proc"), limites) == 70 and limites == []


@so_linux
def test_conexoes_root_primeiro_e_limites_no_desfecho(tmp_path, monkeypatch):
    monkeypatch.setattr(CA, "MAX_REDES", 3)
    nos = {}
    for n in range(10):
        _proc(tmp_path, 100 + n, rede="net:[%d]" % n, sockets=("888",), tabelas={"tcp": TCP})
        nos[100 + n] = _No(uid=0 if n == 9 else 1000)
    limites = []
    CA.preencher(nos, str(tmp_path / "proc"), limites)
    assert nos[109].established and [m % tuple(p) for m, p in limites] == [
        "conexoes abertas lidas so nas primeiras 3 redes"]
    monkeypatch.setattr(CA, "MAX_LINHAS", 1)
    limites = []
    CA.preencher({109: _No()}, str(tmp_path / "proc"), limites)
    assert "lida so ate 1 linhas" in limites[0][0] % tuple(limites[0][1])


def test_total_de_conexoes_na_tela(tmp_path):
    from src.core import i18n
    i18n.definir("pt-BR")
    assert hr._contagem_ou_estado([1, 2], 30) == "2 de 30" and hr._contagem_ou_estado([1, 2]) == "2"


@so_linux
def test_shell_reverso_depois_de_8_mb_da_tabela(tmp_path):
    linha = "   0: 0100000A:C000 0500000A:01BB 06 00000000:00000000 00:00000000 00000000 0 0 0 1\n"
    (tmp_path / "proc/net").mkdir(parents=True)
    (tmp_path / "proc/net/tcp").write_text(TCP.splitlines(True)[0] + linha * 110000 + TCP.splitlines(True)[1])
    (tmp_path / "proc/5/fd").mkdir(parents=True)
    for fd in "012":
        os.symlink("socket:[888]", str(tmp_path / "proc/5/fd" / fd))
    achados, _d = _roda(shell_reverso, {"5": {"exe_path": "/bin/bash", "uid": 1000}}, tmp_path)
    assert len(achados) == 1


@so_linux
def test_shell_reverso_dentro_de_um_conteiner(tmp_path):
    """The connection is only in the table of the network of the container; a local socket stays out."""
    (tmp_path / "proc/net").mkdir(parents=True)
    (tmp_path / "proc/net/tcp").write_text(TCP.splitlines(True)[0])
    for pid, rede, inode in ((5, "net:[7]", "888"), (6, "net:[7]", "999"), (7, "net:[1]", "888")):
        _proc(tmp_path, pid, rede=rede, sockets=(inode,) * 3, tabelas={
            "tcp": TCP if rede == "net:[7]" else TCP.splitlines(True)[0]})
    nos = dict((str(p), {"pid": p, "exe_path": "/bin/bash", "uid": 0}) for p in (5, 6, 7))
    achados, _d = _roda(shell_reverso, nos, tmp_path)
    assert [a.evidence["pid"] for a in achados] == ["5"]


# ------------------------------------------------------------------------------
# ENVIRONMENT, MEMORY, FIRST EXECUTION, ACCOUNTS, NETWORK AND PORTS
# ------------------------------------------------------------------------------
def test_ld_preload_depois_de_64_kb_do_ambiente():
    bruto = b"A=" + b"x" * (5 * 1048576) + b"\0LD_PRELOAD=/tmp/x.so\0"
    assert "LD_PRELOAD" in str(ler_ambiente_de_risco(bruto)) and MAX_ENVIRON > 6 * 1048576


def _memoria(quantos, uid):
    return dict((str(n + uid + 10), {"exe_path": "/usr/bin/p%d_%s" % (uid, chr(97 + n % 26) * (n // 26 + 1)),
                                     "cmd": "x", "rss": 60 * MC.MB, "uid": uid}) for n in range(quantos))


def test_memoria_de_mais_de_200_programas():
    programas, limites = {}, []
    MC.atualizar(programas, _memoria(300, 1000), 1.0, limites)
    assert len(programas) == 300 and limites == []


def test_memoria_guarda_os_do_root(monkeypatch):
    monkeypatch.setattr(MC, "MAX_PROGRAMAS", 5)
    processos = _memoria(20, 1000)
    processos["5"] = {"exe_path": "/usr/sbin/doroot", "cmd": "x", "rss": 51 * MC.MB, "uid": 0}
    programas, limites = {}, []
    MC.atualizar(programas, processos, 1.0, limites)
    assert [p["pid"] for p in programas.values() if p["root"]] == [5]
    assert [m % tuple(p) for m, p in limites] == ["memoria acompanhada em 5 programas de 21"]


def test_primeira_execucao_mostra_a_do_root(tmp_path):
    for _n in range(primeira_execucao.CAPTURAS_PARA_A_BASE):
        _roda(primeira_execucao, {"1": {"exe_path": "/sbin/init", "uid": 0}}, tmp_path, estado_dir=str(tmp_path))
    nos = dict((str(n), {"exe_path": "/home/a/%03d" % n, "uid": 1000}) for n in range(2, 100))
    nos["500"] = {"exe_path": "/usr/sbin/zz", "uid": 0}
    achado = _roda(primeira_execucao, nos, tmp_path, estado_dir=str(tmp_path))[0][0]
    assert achado.evidence["executaveis"][0] == "/usr/sbin/zz" and achado.evidence["base_no_limite"] is False


def test_contas_sem_leitura_ou_cortadas_no_desfecho(tmp_path, monkeypatch):
    nao_lidas, limites = [], []
    assert host_posture.collect_accounts(nao_lidas, limites, str(tmp_path)) == [] and nao_lidas == ["/etc/passwd"]
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n" * 10)
    (tmp_path / "etc/shadow").write_text("root:!:1::::::\n")
    nao_lidas, limites = [], []
    host_posture.collect_accounts(nao_lidas, limites, str(tmp_path))
    assert nao_lidas == [] and limites == []
    monkeypatch.setattr(host_posture, "MAX_BASE_DE_CONTAS", 100)
    host_posture.collect_accounts(nao_lidas, limites, str(tmp_path))
    assert [m % tuple(p) for m, p in limites] == ["/etc/passwd lido so ate 100 bytes"]


def test_corte_de_rotas_e_dito_no_bloco(monkeypatch):
    from src.core import i18n
    i18n.definir("pt-BR")
    rota = "eth0 0000000A 0100000A 0003 0 0 0 00FFFFFF 0 0 0\n"
    textos = {"/proc/net/route": "Iface\n" + rota * 5000, "/proc/net/arp": "IP\n", "/proc/net/ipv6_route": ""}
    monkeypatch.setattr(SI, "_le_proc", lambda c: textos.get(c))
    bloco = SI.get_net_info()
    assert bloco["network_totals"] == {"routes": 5000}
    assert "%d de 5000" % len(bloco["routes"]) in hr.render_rotas_arp(bloco)


def _portas(quantas, teto=None, programa="srv"):
    bloco = {"enabled": True, "items": [], "listening": {"10": ["tcp 0.0.0.0:%d" % (8000 + n) for n in range(quantas)]}}
    if teto:
        bloco["listening_max"] = teto
    return {"packages": bloco, "processes": {"10": {"exe_path": "/usr/bin/" + programa}}}


def test_porta_11_do_programa_difere_da_referencia():
    r = comparar(_portas(11, 1000), _portas(12, 1000))["portas"]
    assert r["acrescentados"] == ["srv tcp 0.0.0.0:8011"] and packages.MAX_ENDERECOS >= 1000


def test_referencia_antiga_com_10_portas_nao_gera_porta_nova():
    antiga, nova = _portas(10), _portas(12, 1000)
    nova["packages"]["listening"]["20"] = ["tcp 0.0.0.0:9999"]
    nova["processes"]["20"] = {"exe_path": "/usr/bin/outro"}
    assert comparar(antiga, nova)["portas"]["acrescentados"] == ["outro tcp 0.0.0.0:9999"]
