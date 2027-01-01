# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_provisionamento.py
# DESCRIPTION: Provisioning by role (audit section 6.7, D-049): init-server, init-agent, entry package, daemon.ca_cert,
# public key route, unit resource cap (C-095). The local PostgreSQL case only runs for real as root on a host with psql
# (.161), with the test database and user dropped at the end.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import http.client
import io
import json
import logging
import os
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import threading
from http.server import HTTPServer

import pytest
import yaml

from src.core import provisionamento as pv

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _modo(caminho):
    return stat.S_IMODE(os.stat(caminho).st_mode)


# ------------------------------------------------------------------------------
# Editing config.yaml as text
# ------------------------------------------------------------------------------
def test_definir_troca_mantem_comentario_e_insere():
    texto = ("network:\n  bind_port: 8080 # porta\n  auth:\n    enabled: false  # login\n"
             "    username: \"admin\"\nserver:\n  ssl_cert: \"/a\"\n")
    t = pv.definir(texto, ["network", "auth", "enabled"], True)
    assert "    enabled: true  # login\n" in t
    t = pv.definir(t, ["server", "auth_token"], "x\"y")
    assert t.splitlines()[6] == '  auth_token: "x\\"y"'
    assert yaml.safe_load(t)["server"]["auth_token"] == 'x"y'
    t = pv.definir(t, ["network", "bind_port"], 8443)
    assert "  bind_port: 8443 # porta" in t
    with pytest.raises(ValueError):
        pv.definir(t, ["daemon", "x"], 1)
    assert pv.definir("a:\r\n  b: 1\r\n", ["a", "b"], 2) == "a:\r\n  b: 2\r\n"


def test_definir_no_config_do_pacote_muda_so_a_chave():
    original = io.open(os.path.join(RAIZ, "conf", "config.yaml"), encoding="utf-8",
                       newline="").read()
    novo = pv.definir(original, ["daemon", "server_ip"], "sys-inspector.lab")
    antes, depois = yaml.safe_load(original), yaml.safe_load(novo)
    assert depois["daemon"]["server_ip"] == "sys-inspector.lab"
    depois["daemon"]["server_ip"] = antes["daemon"]["server_ip"]
    assert antes == depois
    assert len(original.splitlines()) == len(novo.splitlines())


# ------------------------------------------------------------------------------
# init-server
# ------------------------------------------------------------------------------
def _pasta_de_config(tmp_path):
    pasta = tmp_path / "etc"
    pasta.mkdir()
    texto = io.open(os.path.join(RAIZ, "conf", "config.yaml"), encoding="utf-8",
                    newline="").read()
    for chave, valor in ((["security", "public_key_path"], str(pasta / "public_key.pem")),
                         (["security", "private_key_path"], str(pasta / "private_key.pem")),
                         (["server", "ssl_cert"], str(pasta / "server_cert.pem")),
                         (["server", "ssl_key"], str(pasta / "server_key.pem"))):
        texto = pv.definir(texto, chave, valor)
    (pasta / "config.yaml").write_text(texto)
    return pasta


def _args(*argv):
    return pv.parser().parse_args(list(argv))


@pytest.fixture(scope="module")
def servidor_provisionado(tmp_path_factory):
    pytest.importorskip("werkzeug")
    tmp = tmp_path_factory.mktemp("prov")
    pasta = _pasta_de_config(tmp)
    pacote = tmp / "agent-onboarding.tar.gz"
    rc = pv.init_server(_args("init-server", "--db", "sqlite", "--bundle-out", str(pacote),
                              "--server-name", "sys-inspector.lab"),
                        pasta=str(pasta), saida=lambda *_a: None)
    return rc, pasta, pacote


def test_init_server_grava_segredos_e_config(servidor_provisionado):
    rc, pasta, _p = servidor_provisionado
    assert rc == pv.SAIDA_OK
    cfg = yaml.safe_load((pasta / "config.yaml").read_text())
    assert cfg["general"]["mode"] == "server"
    assert cfg["storage"]["type"] == "sqlite"
    token = (pasta / "agent_token").read_text().strip()
    assert cfg["server"]["auth_token"] == token and len(token) >= 40
    assert cfg["network"]["auth"]["enabled"] is True
    from werkzeug.security import check_password_hash
    senha = (pasta / "painel-senha").read_text().strip()
    assert check_password_hash(cfg["network"]["auth"]["password_hash"], senha)
    for nome, modo in (("agent_token", 0o600), ("painel-senha", 0o600),
                       ("private_key.pem", 0o600), ("config.yaml", 0o640)):
        assert _modo(str(pasta / nome)) == modo, nome
    assert (pasta / "server_cert.pem").exists() and (pasta / "public_key.pem").exists()


def test_init_server_e_idempotente(servidor_provisionado):
    _rc, pasta, _p = servidor_provisionado
    token = (pasta / "agent_token").read_text()
    chave = (pasta / "private_key.pem").read_bytes()
    saida = []
    rc = pv.init_server(_args("init-server", "--db", "sqlite"), pasta=str(pasta),
                        saida=saida.append)
    assert rc == pv.SAIDA_OK
    assert (pasta / "agent_token").read_text() == token
    assert (pasta / "private_key.pem").read_bytes() == chave
    assert any("ja definido" in s for s in saida)
    # [AUD-238] The message names the file in use (here the single config.yaml).
    assert any("config.yaml ja estava" in s for s in saida)


def test_pacote_do_agente_nunca_leva_a_chave_privada(servidor_provisionado):
    _rc, pasta, pacote = servidor_provisionado
    assert _modo(str(pacote)) == 0o600
    with tarfile.open(str(pacote)) as tar:
        assert sorted(tar.getnames()) == ["agent.json", "manifesto.json", "public_key.pem",
                                          "server_ca.pem"]
        trecho = json.load(tar.extractfile("agent.json"))["daemon"]
    assert trecho["server_ip"] == "sys-inspector.lab" and trecho["verify_tls"] is True
    assert trecho["auth_token"] == (pasta / "agent_token").read_text().strip()


def test_postgresql_local_idempotente(tmp_path):
    chamadas = []
    estado = {"role": False, "db": False}

    def executar(cmd, entrada=None):
        # [AUD-119] The SQL arrives through standard input, never on the command line.
        assert not any("PASSWORD" in c for c in cmd)
        sql = (entrada or "").rstrip(";" + chr(10)) or cmd[-1]
        chamadas.append(sql)
        if "FROM pg_roles" in sql:
            return 0, "1\n" if estado["role"] else "\n"
        if "FROM pg_database" in sql:
            return 0, "1\n" if estado["db"] else "\n"
        if "CREATE ROLE" in sql or "ALTER ROLE" in sql:
            estado["role"] = True
        if "CREATE DATABASE" in sql:
            estado["db"] = True
        return 0, ""
    pgpass = str(tmp_path / "pgpass")
    dsn = pv.preparar_postgresql_local("sysinspector", "sysinspector", pgpass,
                                       executar=executar, passos=pv.Passos(lambda *_a: None))
    assert dsn == "postgresql://sysinspector@127.0.0.1:5432/sysinspector?passfile=" + pgpass
    assert _modo(pgpass) == 0o600 and io.open(pgpass).read().startswith(
        "127.0.0.1:5432:sysinspector:sysinspector:")
    assert any(c.startswith("CREATE ROLE sysinspector LOGIN PASSWORD") for c in chamadas)
    chamadas.clear()
    pv.preparar_postgresql_local("sysinspector", "sysinspector", pgpass, executar=executar,
                                 passos=pv.Passos(lambda *_a: None))
    assert not any("CREATE" in c or "ALTER" in c for c in chamadas)
    with pytest.raises(ValueError):
        pv.preparar_postgresql_local("x; DROP", "u", pgpass, executar=executar)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0
                    or shutil.which("psql") is None or shutil.which("runuser") is None,
                    reason="precisa de root e do PostgreSQL local")
def test_postgresql_local_de_verdade(tmp_path):
    pgpass = str(tmp_path / "pgpass")
    os.chmod(str(tmp_path), 0o755)
    _rc, hba0 = pv._executar(["runuser", "-u", "postgres", "--", "psql", "-tAc", "SHOW hba_file"])
    pasta0 = os.path.dirname(hba0.strip())
    antes_bak = set(n for n in os.listdir(pasta0) if n.startswith("pg_hba.conf.bak-")) \
        if os.path.isdir(pasta0) else set()
    try:
        dsn = pv.preparar_postgresql_local("si_prov_teste", "si_prov_teste", pgpass,
                                           passos=pv.Passos(lambda *_a: None))
        rc, saida = pv._executar(["runuser", "-u", "postgres", "--", "psql", "-tAc",
                                  "SELECT datname FROM pg_database WHERE datname = 'si_prov_teste'"])
        assert saida.strip() == "si_prov_teste"
        ok, motivo = pv.testar_banco(dsn)
        print("conexao antes do pg_hba:", ok, motivo[:120])
        if not ok:
            assert "authentication failed" in motivo
            assert pv.liberar_no_pg_hba("si_prov_teste", "si_prov_teste",
                                        passos=pv.Passos(lambda *_a: None))
            ok, motivo = pv.testar_banco(dsn)
        assert ok, motivo
        # Running again does not duplicate the line.
        assert not pv.liberar_no_pg_hba("si_prov_teste", "si_prov_teste",
                                        passos=pv.Passos(lambda *_a: None))
    finally:
        rc, hba = pv._executar(["runuser", "-u", "postgres", "--", "psql", "-tAc",
                                "SHOW hba_file"])
        hba = hba.strip()
        if hba.startswith("/") and os.path.exists(hba):
            linhas = io.open(hba, encoding="utf-8").read().split(chr(10))
            fica = [l for i, l in enumerate(linhas)
                    if "si_prov_teste" not in l
                    and not (l.startswith("# sys-inspector init-server") and i + 1 < len(linhas)
                             and "si_prov_teste" in linhas[i + 1])]
            io.open(hba, "w", encoding="utf-8").write(chr(10).join(fica))
            # The copy liberar_no_pg_hba left belongs to this test: it goes too.
            pasta_hba = os.path.dirname(hba)
            for nome in os.listdir(pasta_hba):
                if nome.startswith("pg_hba.conf.bak-") and nome not in antes_bak:
                    os.unlink(os.path.join(pasta_hba, nome))
            pv._executar(["runuser", "-u", "postgres", "--", "psql", "-tAc",
                          "SELECT pg_reload_conf()"])
        pv._executar(["runuser", "-u", "postgres", "--", "psql", "-c",
                      "DROP DATABASE IF EXISTS si_prov_teste"])
        pv._executar(["runuser", "-u", "postgres", "--", "psql", "-c",
                      "DROP ROLE IF EXISTS si_prov_teste"])


# ------------------------------------------------------------------------------
# init-agent
# ------------------------------------------------------------------------------
def _pasta_de_agente(tmp_path):
    pasta = tmp_path / "agente"
    pasta.mkdir()
    texto = io.open(os.path.join(RAIZ, "conf", "config.yaml"), encoding="utf-8",
                    newline="").read()
    texto = pv.definir(texto, ["security", "public_key_path"], str(pasta / "public_key.pem"))
    texto = pv.definir(texto, ["storage", "sqlite_path"], str(tmp_path / "estado" / "agent.db"))
    (pasta / "config.yaml").write_text(texto)
    return pasta


def test_init_agent_pelo_pacote(servidor_provisionado, tmp_path):
    _rc, pasta_srv, pacote = servidor_provisionado
    pasta = _pasta_de_agente(tmp_path)
    pem = (pasta_srv / "public_key.pem").read_bytes()
    pedidos = []

    def pedir(servidor, porta, token, ca):
        pedidos.append((servidor, porta, token, os.path.basename(ca)))
        return pem
    rc = pv.init_agent(_args("init-agent", "--bundle", str(pacote), "--port", "8443"),
                       pasta=str(pasta), saida=lambda *_a: None,
                       enviar=lambda *_a: "registrada", pedir=pedir)
    assert rc == pv.SAIDA_OK
    cfg = yaml.safe_load((pasta / "config.yaml").read_text())
    d = cfg["daemon"]
    assert (d["server_ip"], d["server_port"], d["verify_tls"]) == ("sys-inspector.lab", 8443, True)
    assert d["ca_cert"] == str(pasta / "server_ca.pem")
    assert cfg["security"]["private_key_path"] == "" and cfg["general"]["mode"] == "daemon"
    assert (pasta / "public_key.pem").read_bytes() == pem
    assert pedidos[0][0] == "sys-inspector.lab" and pedidos[0][3] == "server_ca.pem"


def test_init_agent_recusa_chave_diferente_e_pacote_adulterado(servidor_provisionado, tmp_path):
    _rc, _pasta_srv, pacote = servidor_provisionado
    pasta = _pasta_de_agente(tmp_path)
    rc = pv.init_agent(_args("init-agent", "--bundle", str(pacote)), pasta=str(pasta),
                       enviar=lambda *_a: "registrada", saida=lambda *_a: None,
                       pedir=lambda *a: b"-----BEGIN PUBLIC KEY-----\noutra\n")
    assert rc == pv.SAIDA_RECUSA
    # Package with the key swapped: the manifest does not match.
    adulterado = tmp_path / "adulterado.tar.gz"
    with tarfile.open(str(pacote)) as tar:
        tar.extractall(str(tmp_path / "x"))
    (tmp_path / "x" / "public_key.pem").write_text("-----BEGIN PUBLIC KEY-----\nfalsa\n")
    with tarfile.open(str(adulterado), "w:gz") as tar:
        for nome in ("public_key.pem", "server_ca.pem", "agent.json", "manifesto.json"):
            tar.add(str(tmp_path / "x" / nome), arcname=nome)
    rc = pv.init_agent(_args("init-agent", "--bundle", str(adulterado)), pasta=str(pasta),
                       enviar=lambda *_a: "registrada", saida=lambda *_a: None, pedir=lambda *a: b"")
    assert rc == pv.SAIDA_RECUSA


def test_buscar_chave_exige_a_impressao(servidor_provisionado, tmp_path):
    _rc, pasta_srv, _p = servidor_provisionado
    pasta = _pasta_de_agente(tmp_path)
    pem = (pasta_srv / "public_key.pem").read_bytes()
    token = tmp_path / "token"
    token.write_text((pasta_srv / "agent_token").read_text())
    base = ["init-agent", "--server", "srv", "--token-file", str(token),
            "--ca", str(pasta_srv / "server_cert.pem"), "--fetch-pubkey"]
    assert pv.init_agent(_args(*base), pasta=str(pasta), enviar=lambda *_a: "registrada", saida=lambda *_a: None,
                         pedir=lambda *a: pem) == pv.SAIDA_RECUSA
    assert pv.init_agent(_args(*(base + ["--pubkey-sha256", "0" * 64])), pasta=str(pasta),
                         enviar=lambda *_a: "registrada", saida=lambda *_a: None,
                         pedir=lambda *a: pem) == pv.SAIDA_RECUSA
    certo = hashlib.sha256(pem).hexdigest()
    assert pv.init_agent(_args(*(base + ["--pubkey-sha256", certo])), pasta=str(pasta),
                         enviar=lambda *_a: "registrada", saida=lambda *_a: None, pedir=lambda *a: pem) == pv.SAIDA_OK


def test_agente_confia_na_ca_do_config(servidor_provisionado):
    _rc, pasta_srv, _p = servidor_provisionado
    from src.core.outbox import Outbox

    class _Db(object):
        agent_id = "x"
    o = Outbox(_Db(), {"daemon": {"server_ip": "srv", "auth_token": "t",
                                  "ca_cert": str(pasta_srv / "server_cert.pem")}})
    ctx = o._ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    # Only the given certificate (the self-signed one is not a CA: it counts in x509).
    assert ctx.cert_store_stats()["x509"] == 1


# ------------------------------------------------------------------------------
# Public key route, command line, unit
# ------------------------------------------------------------------------------
def test_rota_da_chave_publica(servidor_provisionado):
    _rc, pasta_srv, _p = servidor_provisionado
    from src.controllers import server_controller as srv

    class _Ctl(object):
        auth_enabled = False
        auth_hash = auth_user = ""
        logger = logging.getLogger("teste")
        ingest_token = "tok"
        config = {"security": {"public_key_path": str(pasta_srv / "public_key.pem")}}
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        porta = httpd.server_address[1]
        for cab, esperado in (({}, 401), ({"Authorization": "Bearer tok"}, 200)):
            c = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
            c.request("POST", pv.PATH_PUBKEY, body=b"{}",
                      headers=dict(cab, **{"Content-Type": "application/json"}))
            r = c.getresponse()
            corpo = r.read()
            assert r.status == esperado
        dados = json.loads(corpo)
        assert dados["public_key_pem"] == (pasta_srv / "public_key.pem").read_text()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_linha_de_comando_e_unit():
    r = subprocess.run([sys.executable, "main.py", "init-server", "--help"], cwd=RAIZ,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=60)
    assert r.returncode == 0 and "--bundle-out" in r.stdout and "--db" in r.stdout
    unit = io.open(os.path.join(RAIZ, "systemd", "sys-inspector.service")).read()
    for linha in ("CPUQuota=50%", "MemoryHigh=512M", "MemoryMax=768M", "Nice=5"):
        assert linha in unit


# ------------------------------------------------------------------------------
# [2026-12-12] The packages install one file per role (config-agent.yaml,
# config-server.yaml) and no config.yaml, while init-agent and init-server only
# looked for config.yaml: on a package install both stopped with "config.yaml
# ausente: instale o pacote", the package being installed.
# ------------------------------------------------------------------------------
def test_init_agent_edits_the_role_file_of_the_packages(servidor_provisionado, tmp_path):
    """With only config-agent.yaml in the folder, init-agent provisions that file."""
    _rc, pasta_srv, pacote = servidor_provisionado
    pasta = _pasta_de_agente(tmp_path)
    os.rename(str(pasta / "config.yaml"), str(pasta / "config-agent.yaml"))
    pem = (pasta_srv / "public_key.pem").read_bytes()
    rc = pv.init_agent(_args("init-agent", "--bundle", str(pacote), "--port", "8443"),
                       pasta=str(pasta), saida=lambda *_a: None,
                       enviar=lambda *_a: "registrada", pedir=lambda *_a: pem)
    assert rc == pv.SAIDA_OK
    assert not (pasta / "config.yaml").exists()
    cfg = yaml.safe_load((pasta / "config-agent.yaml").read_text())
    assert cfg["daemon"]["server_ip"] == "sys-inspector.lab"
    assert cfg["general"]["mode"] == "daemon"


def test_role_file_wins_and_single_file_is_the_fallback(tmp_path):
    """The role file wins; config.yaml (containers, source installs) is the fallback."""
    pasta = str(tmp_path)
    assert pv.config_do_papel(pasta, "agent").endswith("config-agent.yaml")
    (tmp_path / "config.yaml").write_text("general: {}\n")
    assert pv.config_do_papel(pasta, "server").endswith(os.sep + "config.yaml")
    (tmp_path / "config-server.yaml").write_text("general: {}\n")
    assert pv.config_do_papel(pasta, "server").endswith("config-server.yaml")
    assert pv.config_do_papel(pasta, "agent").endswith(os.sep + "config.yaml")


def test_missing_role_file_message_names_the_package_file(tmp_path):
    """Without any file, the refusal names the file the package installs."""
    saida = []
    rc = pv.init_agent(_args("init-agent", "--server", "https://192.0.2.1:8080"),
                       pasta=str(tmp_path), saida=saida.append, pedir=lambda *_a: b"")
    assert rc == pv.SAIDA_RECUSA
    assert any("config-agent.yaml ausente" in str(s) for s in saida), saida


def test_vagrant_lab_installs_the_role_files_the_units_read():
    """The Vagrant provisioning installs the file each unit reads; the scenario is on by default."""
    for papel, arq in (("agent", "config-agent.yaml"), ("server", "config-server.yaml")):
        texto = io.open(os.path.join(RAIZ, "examples", "lab-vagrant", "provision-%s.sh" % papel),
                        encoding="utf-8").read()
        unit = "sys-inspector.service" if papel == "agent" else "sys-inspector-server.service"
        assert "/etc/sys-inspector/%s" % arq in io.open(os.path.join(RAIZ, "systemd", unit),
                                                        encoding="utf-8").read()
        assert "/etc/sys-inspector/%s" % arq in texto
        assert "/etc/sys-inspector/config.yaml\n" not in texto
    agente = io.open(os.path.join(RAIZ, "examples", "lab-vagrant", "provision-agent.sh"),
                     encoding="utf-8").read()
    assert "allow_scenarios" not in agente


def test_duas_gravacoes_no_mesmo_segundo_guardam_as_duas_copias(tmp_path, monkeypatch):
    """FAILS on 1534313: the second dated copy of the same second raised FileExistsError.

    Measured on 2026-12-17 in the agent container: init-agent and force_core_engine
    wrote config.yaml in the same second and the container restarted twice.
    """
    monkeypatch.setattr(pv.time, "strftime", lambda formato: "20261217-192707")
    arquivo = str(tmp_path / "config.yaml")
    pv.gravar(arquivo, "a: 1\n", modo=0o600)
    pv.gravar(arquivo, "a: 2\n", modo=0o600)
    pv.gravar(arquivo, "a: 3\n", modo=0o600)
    assert pv.ler(arquivo) == "a: 3\n"
    assert pv.ler(arquivo + ".bak-20261217-192707") == "a: 1\n"
    assert pv.ler(arquivo + ".bak-20261217-192707-1") == "a: 2\n"
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(arquivo + ".bak-20261217-192707-1").st_mode) == 0o600
