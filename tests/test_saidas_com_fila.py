# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_saidas_com_fila.py
# DESCRIPTION: [C-098, C-101, C-207] Outputs with a queue in the database and a pointer per
#              destination. Every destination here is a receiver listening on this machine,
#              and what is checked is what arrived on it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import email
import hashlib
import hmac
import json
import os
import re
import socket
import sqlite3
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from src.core import destinos as D
from src.core.fila_de_saida import FilaDeSaida

AGENTE = "11111111-2222-3333-4444-555555555555"
AGORA = 1800000000.25


def _achado(marca="fp1", severidade="High", **extra):
    return dict({"fingerprint": marca, "severity": severidade, "title": "Deleted binary running",
                 "description": "Runs from /srv/segredo", "target": "/srv/segredo/x", "technique": "T1070.004",
                 "category": "process", "source": "heuristic", "confidence": "Certain"}, **extra)


class _Receptor(object):
    """HTTP receiver: keeps every request and answers what respostas says (default 200)."""

    def __init__(self):
        self.pedidos, self.respostas = [], []
        fora = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                corpo = self.rfile.read(int(self.headers["Content-Length"]))
                fora.pedidos.append((self.path, dict((k.lower(), v) for k, v in self.headers.items()), corpo))
                r = fora.respostas.pop(0) if fora.respostas else (200, b"{}", {})
                r = r(corpo) if callable(r) else r
                self.send_response(r[0])
                for k, v in r[2].items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(r[1])))
                self.end_headers()
                self.wfile.write(r[1])

            def log_message(self, *a):
                pass
        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, args=(0.02,), daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]

    def fechar(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def receptor():
    r = _Receptor()
    yield r
    r.fechar()


@pytest.fixture
def segredo(tmp_path):
    p = tmp_path / "segredo"
    p.write_text("chave-de-teste\n")
    os.chmod(str(p), 0o600)
    return str(p)


def _fila(tmp_path, *destinos, **geral):
    capturas = geral.pop("capturas", {})
    return FilaDeSaida(str(tmp_path / "f.db"), {"exports": dict(geral, destinations=list(destinos))}, "2.1.0",
                       abrir=capturas.get, url_da_captura=lambda a, c: "https://painel.test/agent/%s?capture=%s" % (a, c))


def _so(fila, agora=AGORA):
    return fila.rodada(fila.destinos[0], agora)


# ------------------------------------------------------------------------------
# Queue
# ------------------------------------------------------------------------------
def test_destino_parado_nao_perde_nem_atrasa_o_outro(tmp_path, receptor, segredo):
    parado = {"name": "parado", "type": "gelf", "url": "http://127.0.0.1:1"}
    fila = _fila(tmp_path, parado, {"name": "vivo", "type": "gelf", "url": receptor.url})
    assert fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA) == 1
    ruim, bom = fila.destinos
    fila.rodada(ruim, AGORA)
    fila.rodada(bom, AGORA)
    assert len(receptor.pedidos) == 1 and receptor.pedidos[0][0] == "/gelf"
    e = fila.estado("parado")
    assert (e["sent"], e["errors"], e["last_id"], e["next_try"]) == (0, 1, 0, AGORA + 5)
    fila.rodada(ruim, AGORA + 4)
    assert fila.estado("parado")["errors"] == 1, "it does not try before the pause ends"
    fila.rodada(ruim, AGORA + 6)
    assert fila.estado("parado")["next_try"] == AGORA + 6 + 10
    # The destination comes back: the same finding arrives.
    ruim.url = receptor.url + "/gelf"
    fila.rodada(ruim, AGORA + 20)
    assert fila.estado("parado")["sent"] == 1 and len(receptor.pedidos) == 2


@pytest.mark.parametrize("resposta", [b"nao e http\r\n\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ncu",
                                      b"HTTP/1.1 503 X\r\nContent-Length: 50\r\n\r\ncurto"])
def test_resposta_que_nao_e_http_conta_como_falha(tmp_path, resposta):
    """[AUD-275] FAILS on c02f382: BadStatusLine and IncompleteRead went past the count and the pause."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)

    def atender():
        c = s.accept()[0]
        c.recv(65536)
        c.sendall(resposta)
        c.close()
    threading.Thread(target=atender, daemon=True).start()
    fila = _fila(tmp_path, {"name": "g", "type": "gelf", "url": "http://127.0.0.1:%d" % s.getsockname()[1]})
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    _so(fila)
    s.close()
    e = fila.estado("g")
    assert (e["sent"], e["errors"], e["next_try"]) == (0, 1, AGORA + 5) and e["last_error"]


def test_message_id_com_nome_de_exibicao(tmp_path, segredo):
    """[AUD-281] FAILS on c02f382 with '...@x.test>>'."""
    cfg = dict(_cfg_email(25, segredo, None), **{"from": "Sys Inspector <si@x.test>"})
    msg = _fila(tmp_path, cfg).destinos[0].mensagem(
        {"capture_id": 7, "id": 1, "host": "h1", "url": "https://p.test/7", "ts": AGORA, "agent_uuid": AGENTE,
         "achados": [_achado()]})
    assert msg["Message-ID"] == "<sys-inspector.7.1@x.test>"


def test_reinicio_do_servidor_nao_perde_nem_repete(tmp_path, receptor):
    cfg = {"name": "g", "type": "gelf", "url": receptor.url}
    fila = _fila(tmp_path, cfg)
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    de_novo = _fila(tmp_path, cfg, capturas={7: {"findings": [_achado(), _achado("outro")]}})
    _so(de_novo)
    assert len(receptor.pedidos) == 1, "only the finding that was new"
    terceira = _fila(tmp_path, cfg)
    _so(terceira)
    assert terceira.acrescentar(AGENTE, "h1", 8, [_achado()], AGORA + 60) == 0
    assert terceira.acrescentar(AGENTE, "h1", 9, [_achado()], AGORA + 86401) == 1
    assert len(receptor.pedidos) == 1


def test_banco_nao_guarda_o_conteudo_do_achado(tmp_path, receptor):
    fila = _fila(tmp_path, {"name": "g", "type": "gelf", "url": receptor.url})
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    conn = sqlite3.connect(str(tmp_path / "f.db"))
    tudo = "\n".join(conn.iterdump())
    conn.close()
    assert "segredo" not in tudo and "Deleted binary" not in tudo and "fp1" in tudo


def test_prazo_vencido_e_captura_apagada_sao_contados(tmp_path, receptor):
    cfg = {"name": "g", "type": "gelf", "url": receptor.url}
    _fila(tmp_path, cfg).acrescentar(AGENTE, "h1", 7, [_achado(), _achado("b")], AGORA)
    fila = _fila(tmp_path, cfg, max_age_hours=1)
    fila.acrescentar(AGENTE, "h1", 8, [_achado("c")], AGORA + 7000)
    fila._recentes.clear()
    _so(fila, AGORA + 7200)     # the first is past the hour, the second no longer opens
    while _so(fila, AGORA + 7200):
        pass
    e = fila.estado("g")
    assert (e["dropped"], e["sent"]) == (3, 0) and not receptor.pedidos and e["last_id"] == 2


def test_destino_novo_comeca_de_agora_e_severidade_e_por_destino(tmp_path, receptor):
    velho = {"name": "velho", "type": "gelf", "url": receptor.url, "min_severity": "Low"}
    _fila(tmp_path, velho).acrescentar(AGENTE, "h1", 1, [_achado()], AGORA)
    fila = _fila(tmp_path, velho, {"name": "novo", "type": "gelf", "url": receptor.url, "min_severity": "Critical"})
    fila.acrescentar(AGENTE, "h1", 2, [_achado("b", "Low"), _achado("c", "Critical")], AGORA)
    while fila.rodada(fila.destinos[1], AGORA):
        pass
    assert [json.loads(p[2].decode())["_finding_id"] for p in receptor.pedidos] == ["2-c"]


def test_limpeza_espera_o_destino_mais_atrasado(tmp_path, receptor):
    fila = _fila(tmp_path, {"name": "a", "type": "gelf", "url": receptor.url},
                 {"name": "b", "type": "gelf", "url": "http://127.0.0.1:1"})
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    fila.rodada(fila.destinos[0], AGORA)
    fila.limpar(AGORA)
    assert [s["waiting"] for s in fila.situacao()] == [0, 1]
    fila.limpar(AGORA + 80 * 3600)
    assert [s["waiting"] for s in fila.situacao()] == [0, 0]


def test_quem_trabalha_entrega_logo_e_para(tmp_path, receptor):
    fila = _fila(tmp_path, {"name": "g", "type": "gelf", "url": receptor.url})
    parar = threading.Event()
    fila.iniciar(parar)
    time.sleep(0.3)
    fila.acrescentar(AGENTE, "h1", 7, [_achado()])
    fim = time.time() + 3
    while not receptor.pedidos and time.time() < fim:
        time.sleep(0.02)
    parar.set()
    assert len(receptor.pedidos) == 1


def test_ingestao_nao_espera_o_destino(tmp_path):
    """A destination that accepts and never answers."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    parar = threading.Event()
    try:
        fila = _fila(tmp_path, {"name": "mudo", "type": "gelf", "url": "http://127.0.0.1:%d" % s.getsockname()[1]})
        fila.iniciar(parar)
        inicio = time.time()
        for i in range(20):
            fila.acrescentar(AGENTE, "h1", i, [_achado("f%d" % i)])
        assert time.time() - inicio < 2
    finally:
        parar.set()
        s.close()


# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("cfg", [
    {"type": "gelf", "url": "https://x.test"}, {"name": "a b", "type": "gelf", "url": "https://x.test"},
    {"name": "a", "type": "nenhum"}, {"name": "a", "type": "gelf"}, {"name": "a", "type": "gelf", "url": "file:///etc"},
    {"name": "a", "type": "gelf", "url": "http://x.test"}, {"name": "a", "type": "gelf", "url": "http://127.0.0.1.x.test"},
    {"name": "a", "type": "gelf", "url": "https://u:s@x.test"}, {"name": "a", "type": "webhook", "url": "https://x.test"},
    {"name": "a", "type": "splunk", "url": "https://x.test"},
    {"name": "a", "type": "gelf", "url": "https://x.test", "min_severity": "x"},
    {"name": "a", "type": "email", "host": "m", "from": "a@x.test", "to": ["b@x.test"], "security": "none"},
    {"name": "a", "type": "email", "host": "m", "from": "a@x.test", "to": []},
    {"name": "a", "type": "syslog", "host": "m", "protocol": "http"}, "texto"])
def test_destino_errado_fica_de_fora_com_o_motivo(tmp_path, cfg):
    fila = _fila(tmp_path, cfg)
    assert not fila.ligada and len(fila.recusados) == 1 and fila.recusados[0][1]
    assert fila.acrescentar(AGENTE, "h", 1, [_achado()], AGORA) == 0


# ------------------------------------------------------------------------------
# Formats, read on the receiver
# ------------------------------------------------------------------------------
def _confere_webhook(cab, corpo, segredo, agora, vistos):
    """The receiver of the documentation: signature, age and repetition."""
    instante = cab["x-sysinspector-timestamp"]
    certa = hmac.new(segredo, instante.encode() + b"." + corpo, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(cab["x-sysinspector-signature"], "sha256=" + certa):
        return "assinatura"
    if abs(agora - int(instante)) > 300:
        return "atrasado"
    if certa in vistos:
        return "repetido"
    vistos.add(certa)
    return "aceito"


def test_webhook_assinado(tmp_path, receptor, segredo):
    fila = _fila(tmp_path, {"name": "w", "type": "webhook", "url": receptor.url + "/x", "secret_file": segredo})
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    _so(fila)
    _caminho, cab, corpo = receptor.pedidos[0]
    dado = json.loads(corpo.decode())
    assert dado["text"] and dado["host"] == "h1" and dado["capture_url"].endswith("?capture=7")
    assert dado["findings"][0]["id"] == "7-fp1" and dado["findings"][0]["technique"] == "T1070.004"
    assert b"segredo" not in corpo, "path and description stay in the tool"
    chave, vistos, agora = b"chave-de-teste", set(), time.time()
    assert _confere_webhook(cab, corpo, chave, agora, vistos) == "aceito"
    assert _confere_webhook(cab, corpo, chave, agora, vistos) == "repetido"
    assert _confere_webhook(cab, corpo.replace(b"High", b"Info"), chave, agora, vistos) == "assinatura"
    assert _confere_webhook(cab, corpo, b"outra", agora, vistos) == "assinatura"
    assert _confere_webhook(cab, corpo, chave, agora + 3600, set()) == "atrasado"
    assert _confere_webhook(dict(cab, **{"x-sysinspector-timestamp": str(int(agora) + 9)}), corpo, chave, agora,
                            set()) == "assinatura"


def test_segredo_trocado_vale_sem_reiniciar(tmp_path, receptor, segredo):
    fila = _fila(tmp_path, {"name": "s", "type": "splunk", "url": receptor.url, "secret_file": segredo})
    with open(segredo, "w") as fh:
        fh.write("")
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    _so(fila)
    assert not receptor.pedidos and fila.estado("s")["errors"] == 1
    with open(segredo, "w") as fh:
        fh.write("nova\n")
    _so(fila, AGORA + 10)
    assert receptor.pedidos[0][1]["authorization"] == "Splunk nova"


def test_splunk(tmp_path, receptor, segredo):
    fila = _fila(tmp_path, {"name": "s", "type": "splunk", "url": receptor.url, "secret_file": segredo, "index": "sec"})
    fila.acrescentar(AGENTE, "h1", 7, [_achado(), _achado("b", "Critical")], AGORA)
    receptor.respostas = [(400, b'{"text":"Incorrect index","code":7}', {}),
                          (503, b'{"text":"Server is busy","code":9}', {"Retry-After": "40"}),
                          (200, b'{"text":"Success","code":0}', {})]
    _so(fila)
    assert "Incorrect index" in fila.estado("s")["last_error"], "a wrong index is solved by the operator"
    _so(fila, AGORA + 5)
    assert fila.estado("s")["next_try"] == AGORA + 45, "the wait the destination asked for"
    _so(fila, AGORA + 45)
    caminho, _cab, corpo = receptor.pedidos[-1]
    linhas = [json.loads(x) for x in corpo.decode().split("\n")]
    assert caminho == "/services/collector/event" and len(linhas) == 2
    assert linhas[0]["index"] == "sec" and linhas[0]["time"] == AGORA and linhas[0]["event"]["class_uid"] == 2004
    e = fila.estado("s")
    assert (e["sent"], e["errors"], e["last_error"]) == (2, 2, "")


@pytest.mark.parametrize("tipo, codigo, corpo, esperado", [
    ("splunk", 403, b'{"text":"Invalid token","code":4}', "HTTP 403: Invalid token"),
    ("elastic", 401, b'{"error":{"type":"security_exception",'
                     b'"reason":"unable to authenticate with provided credentials"},"status":401}',
     "HTTP 401: unable to authenticate with provided credentials"),
    ("gelf", 404, b'{"message":"HTTP 404 Not Found"}', "HTTP 404: HTTP 404 Not Found"),
    ("otlp", 502, b"<html><head><title>502 Bad Gateway</title></head>\n<body>nginx</body></html>",
     "HTTP 502: 502 Bad Gateway nginx"),
    ("splunk", 503, b"", "HTTP 503"),
])
def test_motivo_do_destino_aparece(tmp_path, receptor, segredo, tipo, codigo, corpo, esperado):
    """[F-507] FAILS on 67fe8fd: only "HTTP 403" was kept, without what the destination answered."""
    cfg = {"name": "d", "type": tipo, "url": receptor.url}
    if tipo in ("splunk", "elastic"):
        cfg["secret_file"] = segredo
    fila = _fila(tmp_path, cfg)
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    receptor.respostas = [(codigo, corpo, {})]
    _so(fila)
    e = fila.estado("d")
    assert (e["sent"], e["last_error"]) == (0, esperado)


def test_motivo_curto_numa_linha_e_sem_o_segredo(tmp_path, receptor, segredo):
    """[F-507] A destination that echoes the token, or answers a long text with control characters."""
    fila = _fila(tmp_path, {"name": "s", "type": "splunk", "url": receptor.url, "secret_file": segredo})
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    longo = "linha\r\n\x1b[31mvermelho\x00 " + "x" * 500
    receptor.respostas = [(403, json.dumps({"text": "Invalid token chave-de-teste"}).encode(), {}),
                          (401, longo.encode(), {"Authorization": "Splunk chave-de-teste"})]
    _so(fila)
    erro = fila.estado("s")["last_error"]
    assert erro == "HTTP 403: Invalid token ***" and "chave-de-teste" not in erro
    _so(fila, AGORA + 60)
    erro = fila.estado("s")["last_error"]
    assert erro.startswith("HTTP 401: linha [31mvermelho x") and erro.endswith("...")
    assert len(erro) == len("HTTP 401: ") + D.MAXIMO_MOTIVO and erro.isprintable()
    assert "chave-de-teste" not in erro, "headers of the answer are never read"


def test_conteudo_recusado_nao_leva_os_outros(tmp_path, receptor, segredo):
    fila = _fila(tmp_path, {"name": "s", "type": "splunk", "url": receptor.url, "secret_file": segredo})
    for i in range(3):
        fila.acrescentar(AGENTE, "h1", i, [_achado("f%d" % i)], AGORA)

    def responde(corpo):
        return (400, b'{"code":6}', {}) if b"1-f1" in corpo else (200, b"{}", {})
    receptor.respostas = [responde] * 4
    _so(fila)
    e = fila.estado("s")
    assert (e["sent"], e["refused"], e["errors"], e["last_id"]) == (2, 1, 0, 3)


def _itens(*codigos):
    return (200, json.dumps({"errors": True, "items": [{"create": {"status": c}} for c in codigos]}).encode(), {})


def test_elasticsearch(tmp_path, receptor, segredo):
    fila = _fila(tmp_path, {"name": "e", "type": "elastic", "url": receptor.url, "secret_file": segredo})
    fila.acrescentar(AGENTE, "h1", 7, [_achado("a"), _achado("b"), _achado("c")], AGORA)
    receptor.respostas = [_itens(201, 429, 201), _itens(409, 201, 400)]
    _so(fila)
    _so(fila, AGORA + 5)
    caminho, cab, corpo = receptor.pedidos[1]
    linhas = corpo.decode().split("\n")
    assert caminho == "/_bulk" and cab["content-type"] == "application/x-ndjson" and linhas[-1] == ""
    assert cab["authorization"] == "ApiKey chave-de-teste"
    assert json.loads(linhas[0]) == {"create": {"_index": "logs-sys_inspector-default", "_id": "7-a"}}
    assert json.loads(linhas[1])["@timestamp"] == "2027-01-15T08:00:00.250Z"
    e = fila.estado("e")
    assert (e["sent"], e["refused"], e["errors"]) == (2, 1, 1)


def test_opentelemetry(tmp_path, receptor):
    fila = _fila(tmp_path, {"name": "o", "type": "otlp", "url": receptor.url})
    fila.acrescentar(AGENTE, "h1", 7, [_achado(), _achado("b")], AGORA)
    receptor.respostas = [(200, b'{"partialSuccess":{"rejectedLogRecords":"1"}}', {})]
    _so(fila)
    caminho, _cab, corpo = receptor.pedidos[0]
    recurso = json.loads(corpo.decode())["resourceLogs"][0]
    registro = recurso["scopeLogs"][0]["logRecords"][0]
    assert caminho == "/v1/logs" and registro["timeUnixNano"] == "1800000000250000000"
    assert registro["severityNumber"] == 17 and registro["body"] == {"stringValue": "Deleted binary running"}
    assert {"key": "host.name", "value": {"stringValue": "h1"}} in recurso["resource"]["attributes"]
    assert (fila.estado("o")["sent"], fila.estado("o")["refused"]) == (1, 1)


def test_leef_nao_deixa_o_host_criar_campo():
    evento = {"ts": AGORA, "url": "https://p/1", "host": "h|1", "agent_uuid": AGENTE, "capture_id": 7}
    linha = D.linha_leef(evento, _achado(title="a\tsev=1\nLEEF:2.0|x", category="c|d"), "2.1.0")
    cab, attrs = linha.split("|x09|")
    assert cab == "LEEF:2.0|Sys-Inspector|Sys-Inspector|2.1.0|heuristic.c d"
    pares = dict(p.split("=", 1) for p in attrs.split("\t"))
    assert pares["sev"] == "8" and pares["devTime"] == "1800000000250" and "\n" not in linha
    assert pares["title"] == "a sev=1 LEEF:2.0|x"


def test_syslog_leef_por_tcp(tmp_path):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    s.settimeout(5)
    recebido = []

    def ouvir():
        c, _ = s.accept()
        c.settimeout(5)
        dados = b""
        while True:
            pedaco = c.recv(65536)
            if not pedaco:
                break
            dados += pedaco
        recebido.append(dados)
        c.close()
    th = threading.Thread(target=ouvir)
    th.start()
    fila = _fila(tmp_path, {"name": "q", "type": "syslog", "host": "127.0.0.1", "port": s.getsockname()[1]})
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    _so(fila)
    th.join(5)
    s.close()
    m = re.match(br"(\d+) (<163>1 2027-01-15T08:00:00\.250Z \S+ sys-inspector - - - LEEF:2\.0\|.*)", recebido[0], re.S)
    assert m and int(m.group(1)) == len(m.group(2)) and fila.estado("q")["sent"] == 1


# ------------------------------------------------------------------------------
# E-mail
# ------------------------------------------------------------------------------
def _smtp(cert, com_tls=True):
    """Small SMTP server with STARTTLS; returns (port, received list, thread)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    s.settimeout(10)
    visto = []

    def atender():
        c, _ = s.accept()
        c.settimeout(10)
        c.sendall(b"220 t\r\n")
        f = c.makefile("rb")
        cifrado = False
        while True:
            linha = f.readline()
            if not linha:
                break
            verbo = linha.split()[0].upper()
            visto.append((cifrado, linha))
            if verbo == b"EHLO":
                c.sendall(b"250-t\r\n" + (b"250-STARTTLS\r\n" if com_tls and not cifrado else b"") + b"250 AUTH PLAIN\r\n")
            elif verbo == b"STARTTLS":
                c.sendall(b"220 ok\r\n")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(*cert)
                try:
                    c = ctx.wrap_socket(c, server_side=True)
                except (ssl.SSLError, OSError):
                    break
                f, cifrado = c.makefile("rb"), True
            elif verbo == b"AUTH":
                c.sendall(b"235 ok\r\n")
            elif verbo == b"DATA":
                c.sendall(b"354 go\r\n")
                corpo = b""
                while not corpo.endswith(b"\r\n.\r\n"):
                    corpo += f.readline()
                visto.append((cifrado, corpo))
                c.sendall(b"250 ok\r\n")
            elif verbo == b"QUIT":
                c.sendall(b"221 bye\r\n")
                break
            else:
                c.sendall(b"250 ok\r\n")
        c.close()
        s.close()
    th = threading.Thread(target=atender, daemon=True)
    th.start()
    return s.getsockname()[1], visto, th


@pytest.fixture(scope="module")
def certificado(tmp_path_factory):
    from src.core.tls import ensure_self_signed_cert
    pasta = tmp_path_factory.mktemp("cert")
    par = (str(pasta / "c.pem"), str(pasta / "k.pem"))
    ensure_self_signed_cert(*par)
    return par


def _cfg_email(porta, segredo, ca):
    return {"name": "m", "type": "email", "host": "localhost", "port": porta, "username": "u", "secret_file": segredo,
            "from": "si@x.test", "to": ["soc@x.test"], "ca_file": ca}


def test_email_por_starttls_sem_a_captura(tmp_path, segredo, certificado):
    porta, visto, th = _smtp(certificado)
    fila = _fila(tmp_path, _cfg_email(porta, segredo, certificado[0]))
    fila.acrescentar(AGENTE, "h1\r\nBcc: x@x.test", 7, [_achado()], AGORA)
    _so(fila)
    th.join(5)
    assert fila.estado("m")["sent"] == 1, fila.estado("m")
    corpo = visto[-2][1] if visto[-1][1].startswith(b"quit") or visto[-1][1].startswith(b"QUIT") else visto[-1][1]
    assert b"Subject: [Sys-Inspector] High: 1 finding(s) on h1" in corpo and b"\r\nBcc:" not in corpo
    # The body is read as a mail reader does: with a long line it goes in quoted-printable,
    # and "capture=" shows as "=3D", or cut in two, in the text of the connection.
    texto = email.message_from_bytes(corpo).get_payload(decode=True)
    assert b"T1070.004" in texto and b"capture=7" in texto and b"segredo" not in corpo + texto
    assert all(cifrado for cifrado, linha in visto if linha.upper().startswith((b"AUTH", b"MAIL", b"DATA")))


@pytest.mark.parametrize("com_tls, confia", [(False, True), (True, False)])
def test_email_nao_sai_sem_tls_conferido(tmp_path, segredo, certificado, com_tls, confia):
    porta, visto, th = _smtp(certificado, com_tls)
    fila = _fila(tmp_path, _cfg_email(porta, segredo, certificado[0] if confia else None))
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    _so(fila)
    th.join(5)
    assert fila.estado("m")["errors"] == 1
    assert not [x for _c, x in visto if x.upper().startswith((b"AUTH", b"MAIL"))]


def test_metricas_por_destino(tmp_path, receptor):
    fila = _fila(tmp_path, {"name": "g", "type": "gelf", "url": receptor.url})
    fila.acrescentar(AGENTE, "h1", 7, [_achado()], AGORA)
    s = fila.situacao()[0]
    assert (s["name"], s["type"], s["waiting"], s["address"]) == ("g", "gelf", 1, receptor.url + "/gelf")
