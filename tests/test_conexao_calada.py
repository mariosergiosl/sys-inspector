# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_conexao_calada.py
# DESCRIPTION: Connections that send nothing do not stop the server.
#
# WHY: On 2026-12-22, one TCP connection that sent nothing stopped the panel and the agent port, with no password and
#      no token: the TLS handshake ran in the thread that accepts connections, with no time limit.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import socket
import ssl
import threading
import time

import pytest

pytest.importorskip("pwd")

from src.controllers import server_controller  # noqa: E402


class _Tratador(server_controller.ServerHTTPHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        """Echo of the body size, read after the headers."""
        n = len(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(n).encode("ascii"))

    def log_message(self, *a):
        pass


@pytest.fixture
def porta(tmp_path, monkeypatch):
    monkeypatch.setattr(server_controller, "LIMITE_DO_HANDSHAKE", 2, raising=False)
    monkeypatch.setattr(_Tratador, "timeout", 2, raising=False)
    s = server_controller.ThreadingHTTPServer(("127.0.0.1", 0), _Tratador)
    # The TLS is assembled by the server's own method, not by the test.
    dono = server_controller.ServerController.__new__(server_controller.ServerController)
    dono.logger = logging.getLogger("teste")
    dono.config = {"server": {"ssl_cert": str(tmp_path / "c.pem"), "ssl_key": str(tmp_path / "k.pem")}}
    assert dono._wrap_tls(s)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_address[1]
    s.shutdown()
    s.server_close()


def _tls(porta):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    return c.wrap_socket(socket.create_connection(("127.0.0.1", porta), 5))


def _ler(s):
    tudo = b""
    while True:
        parte = s.recv(4096)
        if not parte:
            return tudo
        tudo += parte


def _pedir(porta):
    with _tls(porta) as s:
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        return _ler(s)


@pytest.mark.parametrize("quantas", [1, 50])
def test_conexoes_caladas_nao_param_o_servidor(porta, quantas):
    """FAILS on 2.0.3 with a single one."""
    caladas = [socket.create_connection(("127.0.0.1", porta), 5) for _ in range(quantas)]
    antes = time.time()
    assert _pedir(porta).endswith(b"ok")
    assert time.time() - antes < 1.5
    # And they are closed by the limit, instead of holding a thread for ever.
    for c in caladas:
        c.settimeout(6)
        try:
            assert c.recv(1) == b""
        except ConnectionError:
            pass
        c.close()


def test_tls_pronto_sem_pedido_tambem_e_encerrado(porta):
    with _tls(porta) as s:
        s.settimeout(6)
        assert s.recv(1) == b""


def test_corpo_lento_nao_e_cortado(porta):
    """A capture on a slow link takes longer than the header limit and still arrives whole."""
    with _tls(porta) as s:
        s.settimeout(10)
        s.sendall(b"POST / HTTP/1.0\r\nContent-Length: 4\r\n\r\nab")
        time.sleep(2.6)
        s.sendall(b"cd")
        assert _ler(s).endswith(b"4")


def test_sem_contexto_tls_nada_e_servido():
    """No clear text, not even by mistake in the assembly (D-033)."""
    s = server_controller.ThreadingHTTPServer(("127.0.0.1", 0), _Tratador)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(s.server_address, 5) as c:
            c.sendall(b"GET / HTTP/1.0\r\n\r\n")
            try:
                assert _ler(c) == b""
            except ConnectionError:
                pass
    finally:
        s.shutdown()
        s.server_close()


def test_fila_de_conexoes_maior_que_a_padrao():
    assert server_controller.ThreadingHTTPServer.request_queue_size >= 128
