# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_limites_de_conexao.py
# DESCRIPTION: A connection that announces a body and does not send it, or sends it one
#              byte at a time, ends by time; and neither one address nor all of them
#              together take every connection of the server.
#
# WHY: On 2026-12-29, 1,020 connections with an incomplete body, with no password and no token, left the server
#      without file descriptors and no agent could deliver. The cases marked FAILS fail on 5fb652c.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

import pytest

pytest.importorskip("pwd")

from src.controllers import server_controller  # noqa: E402

try:
    from src.core import conexao_do_agente  # noqa: E402
except ImportError:         # source older than the correction
    conexao_do_agente = None

limites = getattr(server_controller, "limites", None)
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPTURA = server_controller.PATH_INGEST


class _Tratador(server_controller.ServerHTTPHandler):
    def do_POST(self):
        n = len(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(n).encode("ascii"))

    def log_message(self, *a):
        pass


@pytest.fixture
def servidor(tmp_path, monkeypatch):
    monkeypatch.setattr(_Tratador, "timeout", 2)
    for nome, valor in (("FOLGA_DO_FORMULARIO", 1), ("FOLGA_DA_CAPTURA", 2), ("TAXA_MINIMA", 1000)):
        if limites:
            monkeypatch.setattr(limites, nome, valor)
    s = server_controller.ThreadingHTTPServer(("0.0.0.0", 0), _Tratador)
    dono = server_controller.ServerController.__new__(server_controller.ServerController)
    dono.logger = logging.getLogger("teste")
    dono.config = {"server": {"ssl_cert": str(tmp_path / "c.pem"), "ssl_key": str(tmp_path / "k.pem")}}
    assert dono._wrap_tls(s)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


def _tls(s, origem="127.0.0.1"):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    cru = socket.create_connection(("127.0.0.1", s.server_address[1]), 5, (origem, 0))
    try:
        return c.wrap_socket(cru)
    except Exception:
        cru.close()
        raise


def _ler(c):
    tudo = b""
    while True:
        parte = c.recv(4096)
        if not parte:
            return tudo
        tudo += parte


def _cabecalho(tamanho, rota="/login"):
    return ("POST %s HTTP/1.0\r\nContent-Length: %d\r\n\r\n" % (rota, tamanho)).encode("ascii")


def _tempo_ate_fechar(c, limite=6):
    antes = time.time()
    c.settimeout(limite)
    try:
        _ler(c)
    except socket.timeout:
        pytest.fail("the connection was still open after %d seconds" % limite)
    except (ConnectionError, ssl.SSLError):
        pass
    return time.time() - antes


@pytest.mark.parametrize("rota,limite", [("/login", 2), (CAPTURA, 3)])
def test_corpo_que_para_no_meio_e_encerrado(servidor, rota, limite):
    """FAILS: it stayed open for ever."""
    with _tls(servidor) as c:
        c.sendall(_cabecalho(1000, rota) + b"ab")
        assert _tempo_ate_fechar(c) < limite


def _gotejar_ate_fechar(c):
    """One byte each 0.2 s, in one thread, until the server answers or closes. Returns the seconds it took."""
    antes = time.time()
    c.settimeout(0.2)
    while time.time() - antes < 15:
        try:
            c.sendall(b"a")
            c.recv(4096)
            break
        except socket.timeout:
            continue
        except (OSError, ValueError):
            break
    return time.time() - antes


@pytest.mark.parametrize("inicio", [b"GET / HTTP/1.0\r\nX: ", _cabecalho(100000)])
def test_um_byte_por_vez_nao_prolonga_o_prazo(servidor, inicio):
    """FAILS, in the headers and in the body: the limit was for each read."""
    with _tls(servidor) as c:
        c.sendall(inicio)
        assert 1 < _gotejar_ate_fechar(c) < 4


def test_captura_grande_em_rede_lenta_entra_inteira(servidor):
    """Longer than the fixed part of the limit, at twice the minimum rate."""
    with _tls(servidor) as c:
        c.settimeout(10)
        c.sendall(_cabecalho(8000, CAPTURA))
        antes = time.time()
        for _ in range(20):
            c.sendall(b"x" * 400)
            time.sleep(0.2)
        assert time.time() - antes > 3
        assert _ler(c).endswith(b"8000")


def test_um_endereco_nao_toma_as_vagas_dos_outros(servidor):
    """FAILS: the server had no limit but the descriptors of the process."""
    servidor.vagas = limites.Vagas(total=50, por_endereco=5) if limites else None
    presas = []
    try:
        for _ in range(20):
            c = socket.create_connection(("127.0.0.1", servidor.server_address[1]), 5, ("127.0.0.2", 0))
            presas.append(c)
        time.sleep(0.3)
        assert servidor.vagas._abertas == {"127.0.0.2": 5}
        with _tls(servidor) as c:
            c.sendall(_cabecalho(2) + b"ok")
            assert _ler(c).endswith(b"2")
    finally:
        for c in presas:
            c.close()


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs a port below 1024")
def test_agente_entrega_com_as_vagas_do_endereco_ocupadas(servidor, caplog):
    """[F-589] FAILS on 6a05f87: a common user holding the 64 connections kept the captures from leaving."""
    servidor.vagas = limites.Vagas(total=50, por_endereco=5)
    presas = [socket.create_connection(("127.0.0.1", servidor.server_address[1]), 5) for _ in range(5)]
    contexto = ssl.create_default_context()
    contexto.check_hostname, contexto.verify_mode = False, ssl.CERT_NONE
    pedido = urllib.request.Request("https://127.0.0.1:%d/api/v1/ingest" % servidor.server_address[1],
                                    data=b"x" * 10, method="POST")
    try:
        time.sleep(0.3)
        for _ in range(3):          # the port of the previous one is still in TIME_WAIT
            with conexao_do_agente.abrir(pedido, contexto, 10) as resposta:
                assert resposta.read() == b"10"
        assert "below 1024" in caplog.text
    finally:
        for c in presas:
            c.close()


def test_sem_privilegio_o_erro_e_o_da_primeira_tentativa(servidor, monkeypatch):
    servidor.vagas = limites.Vagas(total=1, por_endereco=1)
    presa = socket.create_connection(("127.0.0.1", servidor.server_address[1]), 5)

    def _negada(*_a, **_k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(conexao_do_agente._ConexaoDeRoot, "connect", _negada)
    contexto = ssl.create_default_context()
    contexto.check_hostname, contexto.verify_mode = False, ssl.CERT_NONE
    pedido = urllib.request.Request("https://127.0.0.1:%d/" % servidor.server_address[1])
    try:
        time.sleep(0.3)
        with pytest.raises((urllib.error.URLError, OSError)) as erro:
            conexao_do_agente.abrir(pedido, contexto, 10)
        assert "Permission" not in str(erro.value)
    finally:
        presa.close()


def test_a_reserva_e_so_para_porta_de_root_e_tem_fim():
    v = limites.Vagas(total=10, por_endereco=4)
    assert [v.ocupar("a", 40000) for _ in range(6)] == [True] * 4 + [False] * 2
    assert [v.ocupar("a", 700) for _ in range(limites.RESERVA_POR_ENDERECO + 1)] == [
        True] * limites.RESERVA_POR_ENDERECO + [False]
    assert not v.ocupar("b", 40000)                 # the total of the common ones is over
    assert v.ocupar("b", 700)


def test_portas_com_dono_ficam_de_fora(tmp_path):
    servicos, lista = tmp_path / "services", tmp_path / "blacklist"
    servicos.write_text("# x\nldaps 636/tcp # y\nimaps\t993/tcp\n")
    lista.write_text("# z\n631 # cups\n")
    assert conexao_do_agente.portas_com_dono(str(servicos), str(lista)) == {636, 993, 631}
    assert conexao_do_agente.portas_com_dono(str(tmp_path / "n"), str(tmp_path / "n")) == set()


def test_as_vagas_voltam_quando_a_conexao_acaba(servidor, monkeypatch):
    servidor.vagas = limites.Vagas(total=3, por_endereco=3)
    for _ in range(10):
        with _tls(servidor) as c:
            c.sendall(_cabecalho(2) + b"ok")
            assert _ler(c).endswith(b"2")
        fim = time.time() + 2
        while servidor.vagas._n and time.time() < fim:
            time.sleep(0.01)
    assert servidor.vagas._n == 0 and servidor.vagas._abertas == {}

    def _sem_linha(*_a):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(threading.Thread, "start", _sem_linha)
    a, b = socket.socketpair()
    with pytest.raises(RuntimeError):
        servidor.process_request(a, ("127.0.0.9", 1))
    assert servidor.vagas._n == 0
    a.close()
    b.close()


def test_recusas_vao_ao_log_uma_vez_por_intervalo(caplog):
    v = limites.Vagas(total=0, por_endereco=1)
    assert v.ocupar("a") and not v.ocupar("a") and not v.ocupar("a") and v.ocupar("b")
    assert len([r for r in caplog.records if "refused" in r.getMessage()]) == 1


def test_limites_da_configuracao(caplog):
    v = limites.vagas_da_config({"max_connections": 9, "max_connections_per_address": "x"})
    assert (v.total, v.por_endereco) == (9, limites.MAXIMO_POR_ENDERECO)
    assert "max_connections_per_address" in caplog.text
    assert limites.vagas_da_config(None).total == limites.MAXIMO_DE_CONEXOES


def test_servico_tem_descritores_para_as_duas_portas():
    """FAILS: the unit had the default of systemd, 1024."""
    with open(os.path.join(RAIZ, "systemd", "sys-inspector-server.service"), encoding="utf-8") as arq:
        achado = re.search(r"^LimitNOFILE=(\d+)$", arq.read(), re.M)
    assert achado and int(achado.group(1)) >= 4 * limites.MAXIMO_DE_CONEXOES
