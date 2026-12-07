# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_saida_cef.py
# DESCRIPTION: Saida dos achados por syslog CEF (rodada H, 2026-12-04): escape
#              do cabecalho e da extensao, escala de severidade, cabecalho do
#              RFC 5424, janela de repeticao por host e achado, envio por UDP,
#              TCP e TLS (contagem de octetos do RFC 6587) para receptores
#              locais, falha de envio sem excecao e configuracao invalida.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import socket
import ssl
import threading

import pytest

from src.core import saida_cef
from src.core.saida_cef import SaidaCEF, linha_cef, mensagem_syslog

ACHADO = {"fingerprint": "abc123", "title": "Shell | reverso", "severity": "High",
          "source": "ebpf", "category": "rede", "target": "bash=1",
          "description": "linha 1\nlinha 2 com \\ barra", "technique": "T1059.004"}


def test_linha_cef_escapa_cabecalho_e_extensao():
    linha = linha_cef(ACHADO, "lab", "agente-a", 7, "2.0.0", 1000.5, url="https://x/agent/a")
    assert linha.startswith("CEF:0|Sys-Inspector|Sys-Inspector|2.0.0|ebpf.rede|"
                            "Shell \\| reverso|8|")
    assert "cs2=bash\\=1" in linha
    assert "msg=linha 1\\nlinha 2 com \\\\ barra" in linha
    assert "rt=1000500" in linha and "externalId=abc123" in linha
    assert "cs3Label=captureId cs3=7" in linha and "request=https://x/agent/a" in linha
    assert "\n" not in linha


def test_severidade_e_cabecalho_do_syslog():
    assert [saida_cef.SEVERIDADE_CEF[s] for s in ("Info", "Low", "Medium", "High", "Critical")] \
        == [1, 3, 5, 8, 10]
    m = mensagem_syslog("CEF:0|x", "Critical", "local4", "srv", 0.25)
    # local4 (20) * 8 + critico (2) = 162
    assert m == "<162>1 1970-01-01T00:00:00.250Z srv sys-inspector - - - CEF:0|x"


def _cfg(**kw):
    base = {"enabled": True, "host": "127.0.0.1", "port": 1, "protocol": "udp",
            "min_severity": "Medium"}
    base.update(kw)
    return {"siem": base}


def test_janela_de_repeticao_e_corte_de_severidade():
    s = SaidaCEF(_cfg(repeat_window=60))
    info = dict(ACHADO, fingerprint="i", severity="Info")
    assert s.selecionar("a", [ACHADO, info], 100) == [ACHADO]
    s._enviados[("a", "abc123")] = 100
    assert s.selecionar("a", [ACHADO], 130) == []
    assert s.selecionar("b", [ACHADO], 130) == [ACHADO]
    assert s.selecionar("a", [ACHADO], 161) == [ACHADO]


def test_configuracao_invalida():
    for errado in ({"host": ""}, {"protocol": "http"}, {"min_severity": "Grave"},
                   {"facility": "kern9"}):
        with pytest.raises(ValueError):
            SaidaCEF(_cfg(**errado))
    assert SaidaCEF({}).enviar("h", "a", 1, [ACHADO]) == {"sent": 0, "skipped": "disabled"}


def test_envio_por_udp():
    receptor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receptor.bind(("127.0.0.1", 0))
    receptor.settimeout(5)
    s = SaidaCEF(_cfg(port=receptor.getsockname()[1]))
    assert s.enviar("lab", "agente-a", 7, [ACHADO], agora=1000.0) == {"sent": 1}
    dado = receptor.recv(65535).decode("utf-8")
    receptor.close()
    assert dado.startswith("<163>1 ") and "CEF:0|Sys-Inspector" in dado
    # Repetido dentro da janela: nada sai.
    assert s.enviar("lab", "agente-a", 8, [ACHADO], agora=1001.0) == {"sent": 0}


def _receptor_tcp(contexto=None):
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.bind(("127.0.0.1", 0))
    servidor.listen(1)
    servidor.settimeout(10)
    recebido = []

    def atender():
        conexao, _ = servidor.accept()
        if contexto is not None:
            conexao = contexto.wrap_socket(conexao, server_side=True)
        partes = []
        while True:
            bloco = conexao.recv(65535)
            if not bloco:
                break
            partes.append(bloco)
        recebido.append(b"".join(partes))
        conexao.close()
    t = threading.Thread(target=atender)
    t.daemon = True
    t.start()
    return servidor, t, recebido


def _quadros(dado):
    """Separa as mensagens enquadradas por contagem de octetos."""
    saida = []
    while dado:
        tamanho, _, resto = dado.partition(b" ")
        n = int(tamanho)
        saida.append(resto[:n].decode("utf-8"))
        dado = resto[n:]
    return saida


def test_envio_por_tcp_com_contagem_de_octetos():
    servidor, t, recebido = _receptor_tcp()
    s = SaidaCEF(_cfg(port=servidor.getsockname()[1], protocol="tcp"))
    outro = dict(ACHADO, fingerprint="def456")
    assert s.enviar("lab", "agente-a", 7, [ACHADO, outro], agora=1000.0) == {"sent": 2}
    t.join(10)
    servidor.close()
    quadros = _quadros(recebido[0])
    assert len(quadros) == 2 and all("CEF:0|" in q for q in quadros)
    assert "externalId=def456" in quadros[1]


def test_envio_por_tls(tmp_path):
    from src.core import tls
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    tls.ensure_self_signed_cert(cert, chave, common_name="localhost")
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(cert, chave)
    servidor, t, recebido = _receptor_tcp(contexto)
    s = SaidaCEF(_cfg(host="localhost", port=servidor.getsockname()[1], protocol="tls",
                      ca_file=cert))
    assert s.enviar("lab", "agente-a", 7, [ACHADO], agora=1000.0) == {"sent": 1}
    t.join(10)
    servidor.close()
    assert "CEF:0|" in _quadros(recebido[0])[0]


def test_falha_de_envio_nao_levanta_e_nao_marca_como_enviado():
    livre = socket.socket()
    livre.bind(("127.0.0.1", 0))
    porta = livre.getsockname()[1]
    livre.close()
    s = SaidaCEF(_cfg(port=porta, protocol="tcp"))
    r = s.enviar("lab", "agente-a", 7, [ACHADO], agora=1000.0)
    assert r["sent"] == 0 and r.get("error")
    assert s.selecionar("agente-a", [ACHADO], 1001.0) == [ACHADO]


def test_servidor_envia_na_ingestao():
    from src.controllers import server_controller as srv
    codigo = open(srv.__file__, encoding="utf-8").read()
    assert "self.siem = SaidaCEF(config, __version__)" in codigo
    assert "self.siem.enfileirar(host.get(\"hostname\") or agent_uuid, agent_uuid, snap_id," \
        in codigo
