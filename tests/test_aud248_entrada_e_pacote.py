"""Options of the container entrypoints and the agents entry bundle (AUD-248).

In 2026-12-18 the audit of 2.0.2 found three defects:

- containers/server/entrypoint.sh ran 'shift 2' on --bundle-out,
  --server-name, --server-port and --ca without checking that the value was
  there; with the option last, set -e ended the script with a shell error
  instead of the usage, and --server-port accepted 0 or 70000;
- containers/agent/entrypoint.sh said in the usage that the container runs
  privileged, while run-agent.sh runs it with a list of capabilities;
- exportar_pacote_do_agente() failed with FileNotFoundError when the folder
  of the bundle did not exist, and an error before os.replace left the
  partial .si-bundle-* file beside the destination.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tarfile

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

from src.core import provisionamento as prov  # noqa: E402

SERVIDOR = os.path.join(RAIZ, "containers", "server", "entrypoint.sh")
AGENTE = os.path.join(RAIZ, "containers", "agent", "entrypoint.sh")
RUN_AGENT = os.path.join(RAIZ, "containers", "agent", "run-agent.sh")

precisa_bash = pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt",
                                  reason="bash of a Linux host needed")


def _ler(caminho):
    with open(caminho, encoding="utf-8") as arq:
        return arq.read()


def _rodar(*opcoes):
    saida = subprocess.run(["bash", SERVIDOR] + list(opcoes), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=30)
    return saida.returncode, saida.stdout.decode("utf-8", "replace")


# ------------------------------------------------------------------------------
# Server entrypoint: option without value and port range
# ------------------------------------------------------------------------------
@precisa_bash
@pytest.mark.parametrize("opcoes", [
    ("--bundle-out",),
    ("--server-name", "si.example.org", "--bundle-out"),
    ("--bundle-out", "/tmp/b.tgz", "--server-name"),
    ("--bundle-out", "/tmp/b.tgz", "--server-name", "si.example.org", "--server-port"),
    ("--bundle-out", "/tmp/b.tgz", "--server-name", "si.example.org", "--ca"),
])
def test_opcao_sem_valor_para_com_uso(opcoes):
    rc, texto = _rodar(*opcoes)
    assert rc == 2, texto
    assert "needs a value" in texto, texto
    assert "Usage:" in texto
    assert "shift count" not in texto and "out of range" not in texto


@precisa_bash
@pytest.mark.parametrize("porta", ["0", "65536", "70000", "abc", "-1", "84 43", "0000000443"])
def test_porta_fora_da_faixa_e_recusada(porta):
    rc, texto = _rodar("--bundle-out", "/tmp/b.tgz", "--server-name", "si.example.org",
                       "--server-port", porta)
    assert rc == 2, texto
    assert "from 1 to 65535" in texto


@precisa_bash
@pytest.mark.parametrize("porta", ["1", "8443", "65535"])
def test_porta_valida_passa_da_conferencia(porta):
    """A valid port goes on to the next step (configuration or bundle), never the port error."""
    rc, texto = _rodar("--bundle-out", "/tmp/si-aud248-nao-gravar.tgz", "--server-name",
                       "si.example.org", "--server-port", porta)
    assert "from 1 to 65535" not in texto and "needs a value" not in texto, texto
    assert rc != 2, texto


def test_servidor_confere_quantidade_antes_do_shift():
    """Static check, also on Windows: every shift 2 of write_bundle is guarded by $# -lt 2."""
    funcao = _ler(SERVIDOR).split("write_bundle() {")[1].split("\n}\n")[0]
    assert funcao.count("shift 2 ;;") == 1
    assert '[ $# -lt 2 ]' in funcao.split("shift 2 ;;")[0]
    assert "65535" in funcao


# ------------------------------------------------------------------------------
# Agent entrypoint: usage matches run-agent.sh
# ------------------------------------------------------------------------------
def _uso_do_agente():
    return _ler(AGENTE).split("usage() {")[1].split("\n}\n")[0]


def test_uso_do_agente_nao_manda_rodar_privilegiado():
    uso = _uso_do_agente()
    assert "privileged" not in uso.lower(), uso


def test_uso_do_agente_cita_as_capacidades_do_run_agent():
    caps = re.search(r'^CAPS="([^"]+)"', _ler(RUN_AGENT), re.M).group(1).split()
    assert len(caps) >= 6
    uso = re.sub(r'"\s*\n\s*echo "', " ", _uso_do_agente())
    for cap in caps:
        assert cap in uso, cap
    for trecho in ("--pid=host", "--network=host", "seccomp", "SELinux", "AppArmor"):
        assert trecho in uso, trecho


@precisa_bash
def test_ajuda_do_agente_em_execucao():
    saida = subprocess.run(["bash", AGENTE, "--help"], stdout=subprocess.PIPE,
                           universal_newlines=True, timeout=30)
    assert saida.returncode == 0
    assert "privileged" not in saida.stdout.lower()
    assert "DAC_READ_SEARCH" in saida.stdout and "PERFMON" in saida.stdout


# ------------------------------------------------------------------------------
# exportar_pacote_do_agente: missing folder and partial file
# ------------------------------------------------------------------------------
def _entradas(tmp_path):
    publica = tmp_path / "public_key.pem"
    cert = tmp_path / "server_cert.pem"
    publica.write_text("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
    cert.write_text("-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n")
    args = argparse.Namespace(server_name="si.example.org", server_port=8443)
    return str(publica), str(cert), args


def test_pacote_cria_a_pasta_que_nao_existe(tmp_path):
    publica, cert, args = _entradas(tmp_path)
    destino = tmp_path / "nova" / "sub" / "agent-bundle.tar.gz"
    prov.exportar_pacote_do_agente(str(destino), publica, cert, "token-de-teste", args)
    assert destino.is_file()
    with tarfile.open(str(destino)) as tar:
        assert "agent.json" in tar.getnames()
    if os.name != "nt":
        assert oct(os.stat(str(destino)).st_mode & 0o777) == oct(0o600)
    assert [n for n in os.listdir(str(destino.parent)) if n.startswith(".si-bundle-")] == []


@pytest.mark.parametrize("onde", ["tarfile", "replace"])
def test_erro_antes_do_replace_nao_deixa_arquivo_parcial(tmp_path, monkeypatch, onde):
    publica, cert, args = _entradas(tmp_path)
    pasta = tmp_path / "saida"
    pasta.mkdir()
    destino = pasta / "agent-bundle.tar.gz"

    def falha(*_a, **_k):
        raise OSError("disco cheio (simulado)")

    if onde == "tarfile":
        real = prov.tarfile.TarFile.addfile
        contagem = {"n": 0}

        def addfile(self, *a, **k):
            contagem["n"] += 1
            if contagem["n"] == 2:
                falha()
            return real(self, *a, **k)
        monkeypatch.setattr(prov.tarfile.TarFile, "addfile", addfile)
    else:
        monkeypatch.setattr(prov.os, "replace", falha)
    with pytest.raises(OSError, match="simulado"):
        prov.exportar_pacote_do_agente(str(destino), publica, cert, "token-de-teste", args)
    assert os.listdir(str(pasta)) == []


def test_erro_nao_apaga_pacote_anterior(tmp_path, monkeypatch):
    """The previous bundle stays when the new one fails (the replace is the last step)."""
    publica, cert, args = _entradas(tmp_path)
    destino = tmp_path / "agent-bundle.tar.gz"
    destino.write_bytes(b"anterior")

    def falha(*_a, **_k):
        raise OSError("falha simulada")
    monkeypatch.setattr(prov.os, "replace", falha)
    with pytest.raises(OSError):
        prov.exportar_pacote_do_agente(str(destino), publica, cert, "token-de-teste", args)
    assert destino.read_bytes() == b"anterior"
    assert sorted(os.listdir(str(tmp_path))) == ["agent-bundle.tar.gz", "public_key.pem",
                                                 "server_cert.pem"]
