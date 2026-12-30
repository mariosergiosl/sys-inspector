# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_conexoes_ja_abertas.py
# DESCRIPTION: [F-515] An outgoing connection made before the capture reaches the
#              process, its finding and the report; [F-516] one program in a temporary
#              folder is one finding, whatever the number of processes that carry it.
#              Both measured on 2026-12-23, on a host with a simulated intrusion.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import socket
import sys

import pytest

from src.collectors import conexoes_abertas as CA
from src.collectors.process_tree import ProcessNode, ProcessTree
from src.core import i18n
from src.core.entrada_do_agente import reconstruir_arvore
from src.detections import Contexto, pasta_temporaria as PT, shell_reverso
from src.exporters import html_report as hr

CAB = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
FORA = "IPv4 -> 192.168.56.161:4444"


def _linha(local, remoto, estado, inode):
    return "   0: %s %s %s 00000000:00000000 00:00000000 00000000    33        0 %s 1\n" % (local, remoto, estado, inode)


def _hex(ip, porta):
    """Address as the kernel of this host writes it in /proc/net/tcp."""
    crus = socket.inet_aton(ip)
    return "%08X:%04X" % (int.from_bytes(crus, sys.byteorder), porta)


def test_saida_estabelecida_entra_e_entrada_fica_de_fora():
    texto = CAB + (_linha(_hex("0.0.0.0", 22), _hex("0.0.0.0", 0), "0A", 10)
                   + _linha(_hex("192.168.56.177", 22), _hex("192.168.56.1", 50000), "01", 11)
                   + _linha(_hex("192.168.56.177", 50316), _hex("192.168.56.161", 4444), "01", 12)
                   + _linha(_hex("192.168.56.177", 50400), _hex("192.168.56.161", 443), "06", 0)
                   + "linha quebrada\n")
    assert CA.ler_saidas([texto]) == {"12": FORA}


def test_porta_em_escuta_na_tabela_v6_tambem_exclui():
    v6 = CAB + _linha("0" * 32 + ":0016", "0" * 32 + ":0000", "0A", 20)
    v4 = CAB + _linha(_hex("192.168.56.177", 22), _hex("192.168.56.1", 50000), "01", 21)
    assert CA.ler_saidas([v4, v6]) == {}


def test_ipv4_escrito_como_ipv6_sai_como_ipv4():
    partes = [b"\0\0\0\0", b"\0\0\0\0", b"\0\0\xff\xff", socket.inet_aton("192.168.56.161")]
    remoto = "".join("%08X" % int.from_bytes(p, sys.byteorder) for p in partes) + ":115C"
    assert CA.ler_saidas([CAB + _linha("0" * 32 + ":C000", remoto, "01", 30)]) == {"30": FORA}


def _proc_falso(tmp_path, pid, inodes, tabela, rede="net:[1]"):
    base = tmp_path / str(pid)
    (base / "fd").mkdir(parents=True)
    (base / "ns").mkdir()
    (base / "net").mkdir()
    (base / "net" / "tcp").write_text(tabela)
    try:
        for n, inode in enumerate(inodes):
            os.symlink("socket:[%s]" % inode, str(base / "fd" / str(n)))
        os.symlink(rede, str(base / "ns" / "net"))
    except (OSError, NotImplementedError):
        pytest.skip("no permission to create a symbolic link")


def test_cada_rede_de_conteiner_usa_a_propria_tabela(tmp_path):
    _proc_falso(tmp_path, 7, [12], CAB + _linha(_hex("10.0.0.2", 50000), _hex("192.168.56.161", 4444), "01", 12))
    _proc_falso(tmp_path, 8, [13], CAB + _linha(_hex("10.0.0.3", 50000), _hex("192.0.2.9", 443), "01", 13), "net:[2]")
    nos = {7: ProcessNode(7, 1, "a", 0), 8: ProcessNode(8, 1, "b", 0), 9: ProcessNode(9, 1, "c", 0)}
    assert CA.preencher(nos, str(tmp_path)) == 2
    assert [nos[p].established for p in (7, 8, 9)] == [[FORA], ["IPv4 -> 192.0.2.9:443"], []]


def test_conexao_vista_pela_sonda_nao_se_repete_e_encerrado_nao_e_lido(tmp_path):
    tabela = CAB + _linha(_hex("10.0.0.2", 50000), _hex("192.168.56.161", 4444), "01", 12)
    _proc_falso(tmp_path, 7, [12], tabela)
    vista, encerrado = ProcessNode(7, 1, "a", 0), ProcessNode(7, 1, "a", 0)
    vista.connections, encerrado.exited = [FORA], True
    assert CA.preencher({7: vista}, str(tmp_path)) == 0 and vista.established == []
    assert CA.preencher({7: encerrado}, str(tmp_path)) == 0 and encerrado.established == []


@pytest.mark.skipif(not os.path.isdir("/proc/self/net"), reason="needs /proc")
def test_conexao_aberta_neste_processo_aparece():
    escuta = socket.socket()
    escuta.bind(("127.0.0.1", 0))
    escuta.listen(1)
    saida = socket.create_connection(escuta.getsockname())
    try:
        no = ProcessNode(os.getpid(), 1, "pytest", 0)
        CA.preencher({os.getpid(): no})
        assert "IPv4 -> 127.0.0.1:%d" % escuta.getsockname()[1] in no.established
    finally:
        saida.close()
        escuta.close()


def _p(pid, cmd, exe, ppid=1, **extra):
    no = {"pid": pid, "cmd": cmd, "exe_path": exe, "ppid": ppid, "uid": 33}
    no.update(extra)
    return no


def _ctx(tmp_path, processos, *arquivos):
    for rel in arquivos:
        alvo = tmp_path / rel.lstrip("/")
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text("x")
    return Contexto(processos=processos, raiz=str(tmp_path))


KW = "/dev/shm/.kworker_u8"


def test_programa_ligado_antes_da_captura_e_alto(tmp_path):
    """Capture 63728: connected to 192.168.56.161:4444 and the finding was Medium."""
    ctx = _ctx(tmp_path, {17721: _p(17721, "[kworker/u8:3] -c x", KW, established=[FORA])}, KW)
    achado, = PT.detectar(ctx)
    assert achado.severity == "High" and achado.evidence["conexoes_fora_do_host"] == [FORA]


def test_uma_cadeia_e_um_achado_do_programa(tmp_path):
    """Capture 63728: runuser, timeout and the program were three findings of the same file."""
    linha = "timeout 240 /dev/shm/.sshd_aux 240"
    processos = {17716: _p(17716, "runuser -u www-data -- " + linha, "/usr/sbin/runuser"),
                 17718: _p(17718, linha, "/usr/bin/timeout", 17716),
                 17722: _p(17722, "/dev/shm/.sshd_aux 240", "/dev/shm/.sshd_aux (deleted)", 17718, exe_deleted=True)}
    for chaves in (int, str):
        achado, = PT.detectar(_ctx(tmp_path, dict((chaves(k), v) for k, v in processos.items())))
        assert achado.severity == "High" and str(achado.evidence["pid"]) == "17722"
        assert len(achado.evidence["processos_da_cadeia"]) == 2 and achado.target.startswith("pid 17722 ")


def test_gravidade_da_cadeia_e_a_maior(tmp_path):
    """The child that holds the connection counts, even when the finding points to its parent."""
    processos = {5: _p(5, "/bin/bash /tmp/m.sh", "/usr/bin/bash"),
                 6: _p(6, "/bin/bash /tmp/m.sh", "/usr/bin/bash", 5, established=[FORA])}
    achado, = PT.detectar(_ctx(tmp_path, processos, "/tmp/m.sh"))
    assert achado.evidence["pid"] == 5 and achado.severity == "High"


def test_programas_diferentes_ou_sem_parentesco_continuam_separados(tmp_path):
    processos = {5: _p(5, "/tmp/a", "/tmp/a"), 6: _p(6, "/tmp/b", "/tmp/b", 5), 7: _p(7, "/tmp/a", "/tmp/a")}
    achados = PT.detectar(_ctx(tmp_path, processos, "/tmp/a", "/tmp/b"))
    assert sorted(a.evidence["pid"] for a in achados) == [5, 6, 7]


def test_so_o_repassador_na_captura_continua_achado(tmp_path):
    achado, = PT.detectar(_ctx(tmp_path, {5: _p(5, "timeout 9 /tmp/a", "/usr/bin/timeout")}, "/tmp/a"))
    assert achado.evidence["pid"] == 5


@pytest.mark.parametrize("pid", [1, 4194305])     # one that is in the machine, and one above pid_max
def test_shell_reverso_mostra_o_destino(pid, monkeypatch):
    monkeypatch.setattr(shell_reverso, "descritores_em_socket", lambda c, p: {"0": "socket:[1]", "1": "socket:[1]"})
    monkeypatch.setattr(shell_reverso, "inodes_de_rede", lambda c, _pid=None: {"1"})
    achado, = shell_reverso.detectar(Contexto(processos={pid: _p(pid, "bash -i", "/usr/bin/bash", established=[FORA])}))
    assert achado.evidence["conexoes"] == [FORA]


def test_campo_atravessa_o_servidor_e_aparece_no_relatorio():
    arvore = ProcessTree()
    arvore.nodes = {9: ProcessNode(9, 1, "x", 0)}
    arvore.nodes[9].established = [FORA]
    volta = reconstruir_arvore({"processes": dict((str(k), v) for k, v in arvore.to_json().items())},
                               ProcessTree, ProcessNode)
    assert volta.nodes[9].established == [FORA]
    assert i18n.t("Abertas antes da captura", "en") == "Open before the capture"
    html = hr._get_details_html(volta.nodes[9], {}, volta)
    assert "Abertas antes da captura" in html and "IPv4 -&gt; 192.168.56.161:4444" in html
    assert "No active connections" not in html
    volta.nodes[9].established = []
    html = hr._get_details_html(volta.nodes[9], {}, volta)
    assert "Abertas antes da captura" not in html and "No active connections" in html
