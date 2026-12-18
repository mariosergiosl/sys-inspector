"""Entry bundle of the agents written by the server container.

In 2026-12-17 there was no working way to enrol agents in a server that runs
from the container image: 'init-server --bundle-out' refuses to run as the
server user ('exige root'), and as root it rewrote config.yaml as root 0640,
which the server could no longer read after a restart. The certificate of the
container also carried only the container names, so an agent on another host
refused it. The entrypoint now has --bundle-out (no root, nothing rewritten)
and SI_TLS_SAN (host names in the certificate on the first start).
"""

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRYPOINT = os.path.join(RAIZ, "containers", "server", "entrypoint.sh")
MODELO = os.path.join(RAIZ, "containers", "server", "config.yaml.template")
COMPOSE = os.path.join(RAIZ, "containers", "server", "docker-compose.yml")

precisa_bash = pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt",
                                  reason="bash of a Linux host needed")


def _ler(caminho):
    with open(caminho, encoding="utf-8") as arq:
        return arq.read()


def _bloco(delimitador):
    """Python block of the entrypoint between <<'DELIM' and DELIM."""
    script = _ler(ENTRYPOINT)
    return script.split("<<'%s'\n" % delimitador)[1].split("\n%s" % delimitador)[0]


def _servidor(tmp_path, san=("192.0.2.10",)):
    """Config, certificate and key pair as the server writes them on its first start."""
    pytest.importorskip("cryptography")
    import yaml
    sys.path.insert(0, RAIZ)
    from src.core.crypto import generate_key_pair
    from src.core.tls import ensure_self_signed_cert
    cert = tmp_path / "server_cert.pem"
    ensure_self_signed_cert(str(cert), str(tmp_path / "server_key.pem"), extras=san, ips=[])
    generate_key_pair(str(tmp_path / "private_key.pem"), str(tmp_path / "public_key.pem"))
    conf = tmp_path / "config.yaml"
    conf.write_text(yaml.safe_dump({
        "general": {"mode": "server"},
        "security": {"public_key_path": str(tmp_path / "public_key.pem"),
                     "private_key_path": str(tmp_path / "private_key.pem")},
        "server": {"ssl_cert": str(cert), "ssl_key": str(tmp_path / "server_key.pem"),
                   "auth_token": "token-de-teste-123"}}))
    os.chmod(str(conf), 0o600)
    return conf


def _gravar_pacote(tmp_path, conf, nome, porta="8443", ca=""):
    prog = tmp_path / "pacote.py"
    prog.write_text(_bloco("BUNDLEEOF"))
    destino = tmp_path / "agent-bundle.tar.gz"
    saida = subprocess.run([sys.executable, str(prog), RAIZ, str(conf), str(destino), nome, porta, ca],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=str(tmp_path))
    return saida.returncode, saida.stdout.decode("utf-8", "replace"), destino


def test_pacote_leva_nome_porta_token_certificado_e_chave(tmp_path):
    conf = _servidor(tmp_path)
    antes = conf.read_bytes()
    rc, texto, destino = _gravar_pacote(tmp_path, conf, "192.0.2.10", "18443")
    assert rc == 0, texto
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(str(destino)).st_mode) == 0o600
    with tarfile.open(str(destino)) as tar:
        nomes = sorted(tar.getnames())
        agente = json.load(io.TextIOWrapper(tar.extractfile("agent.json"), "utf-8"))
    assert "public_key.pem" in nomes and "agent.json" in nomes and "manifesto.json" in nomes
    assert agente["daemon"] == {"server_ip": "192.0.2.10", "server_port": 18443,
                                "auth_token": "token-de-teste-123", "verify_tls": True}
    # Nothing in the configuration is rewritten (init-server rewrote it as root 0640).
    assert conf.read_bytes() == antes
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(str(conf)).st_mode) == 0o600


def test_pacote_recusa_nome_fora_do_certificado(tmp_path):
    conf = _servidor(tmp_path)
    rc, texto, destino = _gravar_pacote(tmp_path, conf, "203.0.113.7")
    assert rc == 1
    assert "SI_TLS_SAN" in texto and "203.0.113.7" in texto
    assert not destino.exists()


def test_pacote_aceita_nome_dns_do_certificado(tmp_path):
    conf = _servidor(tmp_path, san=("si.example.org",))
    rc, texto, _ = _gravar_pacote(tmp_path, conf, "SI.example.org")
    assert rc == 0, texto


def test_pacote_recusa_token_ausente(tmp_path):
    import yaml
    conf = _servidor(tmp_path)
    dados = yaml.safe_load(conf.read_text())
    dados["server"]["auth_token"] = "__AUTH_TOKEN__"
    conf.write_text(yaml.safe_dump(dados))
    rc, texto, _ = _gravar_pacote(tmp_path, conf, "192.0.2.10")
    assert rc == 1 and "auth_token" in texto


def test_primeira_subida_grava_os_nomes_do_host(tmp_path):
    pytest.importorskip("werkzeug.security")
    import yaml
    prog = tmp_path / "escreve.py"
    prog.write_text(_bloco("PYEOF"))
    conf = tmp_path / "config.yaml"
    subprocess.check_call([sys.executable, str(prog), MODELO, str(conf), str(tmp_path / "senha"),
                           "", "", "si.example.org, 192.0.2.10"])
    assert yaml.safe_load(conf.read_text())["server"]["tls_san"] == ["si.example.org", "192.0.2.10"]


def test_primeira_subida_sem_nomes_mantem_lista_vazia(tmp_path):
    pytest.importorskip("werkzeug.security")
    import yaml
    prog = tmp_path / "escreve.py"
    prog.write_text(_bloco("PYEOF"))
    conf = tmp_path / "config.yaml"
    subprocess.check_call([sys.executable, str(prog), MODELO, str(conf), str(tmp_path / "senha"), "", ""])
    assert yaml.safe_load(conf.read_text())["server"]["tls_san"] == []


def test_primeira_subida_recusa_nome_com_aspas(tmp_path):
    pytest.importorskip("werkzeug.security")
    prog = tmp_path / "escreve.py"
    prog.write_text(_bloco("PYEOF"))
    conf = tmp_path / "config.yaml"
    rc = subprocess.call([sys.executable, str(prog), MODELO, str(conf), str(tmp_path / "senha"),
                          "", "", 'a"b'])
    assert rc == 1 and not conf.exists()


@precisa_bash
def test_opcao_exige_nome_e_destino_e_para_sem_subir_o_servidor(tmp_path):
    """--bundle-out without --server-name stops with 2 and never execs the server."""
    saida = subprocess.run(["bash", ENTRYPOINT, "--bundle-out", str(tmp_path / "b.tar.gz")],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    texto = saida.stdout.decode("utf-8", "replace")
    assert saida.returncode == 2, texto
    assert "--server-name are required" in texto
    assert "script concluido" not in texto


@precisa_bash
def test_versao_e_ajuda_citam_a_opcao(tmp_path):
    ajuda = subprocess.run(["bash", ENTRYPOINT, "--help"], stdout=subprocess.PIPE, timeout=30)
    assert b"--bundle-out" in ajuda.stdout and b"SI_TLS_SAN" in ajuda.stdout
    versao = subprocess.run(["bash", ENTRYPOINT, "--version"], stdout=subprocess.PIPE, timeout=30)
    assert versao.stdout.strip() == b"1.5"


def test_compose_repassa_os_nomes_do_host():
    texto = _ler(COMPOSE)
    assert 'SI_TLS_SAN: "${SI_TLS_SAN:-}"' in texto


def test_readmes_do_conteiner_documentam_o_cadastro_de_agentes():
    for nome in ("README.md", "README.pt-BR.md"):
        texto = _ler(os.path.join(RAIZ, "containers", "server", nome))
        assert "--bundle-out" in texto and "SI_TLS_SAN" in texto and "podman cp" in texto, nome
