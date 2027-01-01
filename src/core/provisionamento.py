# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/provisionamento.py
# DESCRIPTION: Provisioning by role (section 6.7 of the audit, D-049):
#
#              sys-inspector init-server  server config, agents token,
#                                         panel password, custody
#                                         key pair, TLS certificate, database
#                                         (local PostgreSQL by default, D-049;
#                                         SQLite or remote PostgreSQL on request)
#                                         and, on request, the agents enrollment
#                                         package.
#              sys-inspector init-agent   agent config pointing to the
#                                         server, analyst public key,
#                                         server CA (daemon.ca_cert), connection
#                                         test and, on request, the service.
#
#              Idempotent: what already exists stays, and the report says it stayed;
#              --force regenerates token, password and keys (the old ones keep the
#              date suffix). Secrets go to 0600 files, never to the
#              screen nor to the command line (token and password come in through a
#              file). config.yaml is edited as text, key by key: the
#              comments of the package file stay.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import argparse
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

from src.core import conexao_do_agente

PASTA = "/etc/sys-inspector"
CONFIG = os.path.join(PASTA, "config.yaml")
# One file per role since the packages split the configuration: the systemd units
# read config-server.yaml and config-agent.yaml, and config.yaml is no longer
# installed. The single config.yaml stays as the fallback of the container
# images and of source installs.
ARQ_DO_PAPEL = {"server": "config-server.yaml", "agent": "config-agent.yaml"}


def config_do_papel(pasta, papel):
    """
    Path of the configuration file of the role in the folder.

    The role file wins when it exists; otherwise config.yaml. When neither exists,
    returns the role file, so the message names the file the package installs.
    """
    do_papel = os.path.join(pasta, ARQ_DO_PAPEL[papel])
    unico = os.path.join(pasta, "config.yaml")
    if os.path.exists(do_papel) or not os.path.exists(unico):
        return do_papel
    return unico


ARQ_TOKEN = "agent_token"            # agents token (0600)
ARQ_SENHA = "painel-senha"           # panel password in clear, for the operator (0600)
ARQ_PGPASS = "pgpass"                # .pgpass format (0600)
ARQ_CA_DO_AGENTE = "server_ca.pem"
PATH_PUBKEY = "/api/v1/pubkey"
PATH_AGENT_KEY = "/api/v1/agent-key"
MAX_MEMBRO = 1048576                 # ceiling of each package file and of the response
SAIDA_OK, SAIDA_FALHA, SAIDA_RECUSA = 0, 1, 2


# ------------------------------------------------------------------------------
# EDITING CONFIG.YAML AS TEXT
# ------------------------------------------------------------------------------
def valor_yaml(valor):
    """Value written in YAML: text in double quotes (valid JSON and YAML)."""
    if isinstance(valor, bool):
        return "true" if valor else "false"
    if isinstance(valor, (int, float)):
        return str(valor)
    return json.dumps(str(valor))


def definir(texto, caminho, valor):
    """
    Replaces the value of the `caminho` key (e.g. ["daemon", "server_ip"] or
    ["network", "auth", "enabled"]) keeping the line indentation and comment; without the
    key, inserts it right after the block header. Raises ValueError without the block.
    """
    nl = "\r\n" if "\r\n" in texto else "\n"
    linhas = texto.split(nl)
    ini, fim, recuo = 0, len(linhas), -1
    for nivel, chave in enumerate(caminho[:-1]):
        alvo = re.compile(r"^" + " " * (2 * nivel) + re.escape(chave) + r":\s*(#.*)?$")
        achou = None
        for i in range(ini, fim):
            if alvo.match(linhas[i]):
                achou = i
                break
        if achou is None:
            raise ValueError("bloco %s ausente no config.yaml" % ".".join(caminho[:nivel + 1]))
        ini, recuo = achou + 1, 2 * nivel
        fim = len(linhas)
        for i in range(ini, len(linhas)):
            m = re.match(r"^(\s*)\S", linhas[i])
            if m and not linhas[i].lstrip().startswith("#") and len(m.group(1)) <= recuo:
                fim = i
                break
    dentro = " " * (2 * (len(caminho) - 1))
    padrao = re.compile(r"^" + dentro + re.escape(caminho[-1]) + r":(\s*)([^#]*?)(\s*#.*)?$")
    for i in range(ini, fim):
        m = padrao.match(linhas[i])
        if m:
            linhas[i] = "%s%s: %s%s" % (dentro, caminho[-1], valor_yaml(valor), m.group(3) or "")
            return nl.join(linhas)
    linhas.insert(ini, "%s%s: %s" % (dentro, caminho[-1], valor_yaml(valor)))
    return nl.join(linhas)


def ler(caminho):
    with io.open(caminho, encoding="utf-8", newline="") as arq:
        return arq.read()


def gravar(caminho, conteudo, modo=0o640, guardar_anterior=True):
    """
    Writes through a temporary file and rename. Content different from the previous one
    leaves the previous copy with the date suffix.
    """
    pasta = os.path.dirname(os.path.abspath(caminho))
    os.makedirs(pasta, exist_ok=True)
    if guardar_anterior and os.path.exists(caminho):
        if ler_bytes(caminho) == (conteudo.encode("utf-8") if isinstance(conteudo, str)
                                  else conteudo):
            return False
        copiar_protegido(caminho, nome_da_copia(caminho))
    fd, tmp = tempfile.mkstemp(prefix=".si-", dir=pasta)
    try:
        with os.fdopen(fd, "wb") as arq:
            arq.write(conteudo.encode("utf-8") if isinstance(conteudo, str) else conteudo)
        os.chmod(tmp, modo)
        os.replace(tmp, caminho)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return True


def nome_da_copia(caminho):
    """
    Free name for the dated copy of a file: <file>.bak-<date-time>, with -1, -2...
    when a copy of the same second exists. Measured on 2026-12-17 in the agent
    container: init-agent and the start that follows wrote config.yaml in the
    same second, and the second copy failed with FileExistsError (O_EXCL).
    """
    base = "%s.bak-%s" % (caminho, time.strftime("%Y%m%d-%H%M%S"))
    nome, n = base, 0
    while os.path.lexists(nome):
        n += 1
        nome = "%s-%d" % (base, n)
    return nome


def copiar_protegido(origem, destino):
    """
    [AUD-122] A copy born in 0600 (O_EXCL), with the source owner: the copy of
    a file with a token or password never exists readable by another account.
    """
    dados = ler_bytes(origem)
    # O_BINARY (Windows only): without it the copy gets CRLF line endings.
    fd = os.open(destino, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                 0o600)
    try:
        os.write(fd, dados)
    finally:
        os.close(fd)
    st = os.stat(origem)
    try:
        os.chown(destino, st.st_uid, st.st_gid)
    except (PermissionError, AttributeError):
        pass
    return destino


def ler_bytes(caminho):
    with open(caminho, "rb") as arq:
        return arq.read()


def sha256_de(caminho):
    return hashlib.sha256(ler_bytes(caminho)).hexdigest()


def carregar_yaml(texto):
    import yaml
    return yaml.safe_load(texto) or {}


# ------------------------------------------------------------------------------
# STEPS REPORT
# ------------------------------------------------------------------------------
class Passos(object):
    """Each step: what was done, what was already there, what failed."""

    def __init__(self, saida=print):
        self.itens = []
        self._saida = saida

    def feito(self, texto):
        self.itens.append(("feito", texto))
        self._saida("[+] %s" % texto)

    def mantido(self, texto):
        self.itens.append(("mantido", texto))
        self._saida("[=] %s" % texto)

    def aviso(self, texto):
        self.itens.append(("aviso", texto))
        self._saida("[!] %s" % texto)

    def falha(self, texto):
        self.itens.append(("falha", texto))
        self._saida("[X] %s" % texto)

    @property
    def falhou(self):
        return any(t == "falha" for t, _x in self.itens)


# ------------------------------------------------------------------------------
# SERVIDOR
# ------------------------------------------------------------------------------
def _executar(comando, entrada=None):
    """Runs a command without a shell; returns (code, output)."""
    try:
        r = subprocess.run(comando, input=entrada, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True, timeout=120)
    except subprocess.TimeoutExpired:
        return 124, "%s: sem resposta em 120 s" % " ".join(comando[:6])
    return r.returncode, r.stdout


def _campo_pgpass(valor):
    """[AUD-120] .pgpass field: \\ and : escaped; a line break is refused."""
    valor = str(valor)
    if "\n" in valor or "\r" in valor:
        raise ValueError("campo do pgpass com quebra de linha")
    return valor.replace("\\", "\\\\").replace(":", "\\:")


def linha_pgpass(host, porta, banco, usuario, senha):
    """One .pgpass line (libpq format), with the fields escaped."""
    return ":".join(_campo_pgpass(v) for v in (host, porta, banco, usuario, senha))


def _host_valido(host):
    """[AUD-124] DNS name or IPv4/IPv6 address, with no slash, space or other separator."""
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.match(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z",
                             host or ""))


def host_na_url(host):
    """[AUD-139] IPv6 address in brackets in the URL; name and IPv4 as they are."""
    import ipaddress
    try:
        if ipaddress.ip_address(host).version == 6:
            return "[%s]" % host
    except ValueError:
        pass
    return host


def _porta_valida(porta):
    try:
        return 1 <= int(porta) <= 65535
    except (TypeError, ValueError):
        return False


def _identificador(nome):
    if not re.match(r"^[a-z_][a-z0-9_]{0,62}\Z", nome or ""):
        raise ValueError("nome de banco ou usuario invalido: %r" % nome)
    return nome


def preparar_postgresql_local(banco, usuario, pgpass, executar=_executar, passos=None):
    """
    Creates the user and the database in the local PostgreSQL, through the postgres account,
    idempotently; the password goes to pgpass (0600). Returns the DSN.
    """
    passos = passos or Passos()
    banco, usuario = _identificador(banco), _identificador(usuario)

    def psql(sql):
        # [AUD-119] The SQL goes through standard input: never on the command line
        # (ps, /proc/<pid>/cmdline, auditd and the execve probe itself).
        return executar(["runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1",
                         "-tA"], entrada=sql + ";\n")
    rc, saida = psql("SELECT 1 FROM pg_roles WHERE rolname = '%s'" % usuario)
    if rc != 0:
        raise RuntimeError("psql como postgres falhou (o PostgreSQL esta instalado e "
                           "ativo?): %s" % saida.strip()[:300])
    existe_usuario = saida.strip() == "1"
    if not existe_usuario or not os.path.exists(pgpass):
        senha = secrets.token_urlsafe(32)
        verbo = "ALTER" if existe_usuario else "CREATE"
        rc, _saida = psql("%s ROLE %s LOGIN PASSWORD '%s'" % (verbo, usuario, senha))
        if rc != 0:
            # The psql output may repeat the command, which carries the password: it does not go in.
            raise RuntimeError("criar o usuario %s falhou (codigo %d; saida omitida por "
                               "conter a senha)" % (usuario, rc))
        gravar(pgpass, linha_pgpass("127.0.0.1", 5432, banco, usuario, senha) + "\n",
               modo=0o600, guardar_anterior=False)
        passos.feito("usuario %s do PostgreSQL %s; senha em %s (0600)"
                     % (usuario, "com senha nova" if existe_usuario else "criado", pgpass))
    else:
        passos.mantido("usuario %s do PostgreSQL ja existe, com a senha em %s" % (usuario, pgpass))
    rc, saida = psql("SELECT 1 FROM pg_database WHERE datname = '%s'" % banco)
    if saida.strip() != "1":
        rc, saida = psql("CREATE DATABASE %s OWNER %s" % (banco, usuario))
        if rc != 0:
            raise RuntimeError("criar o banco %s falhou: %s" % (banco, saida.strip()[:300]))
        passos.feito("banco %s criado, dono %s" % (banco, usuario))
    else:
        passos.mantido("banco %s ja existe" % banco)
    return "postgresql://%s@127.0.0.1:5432/%s?passfile=%s" % (usuario, banco, pgpass)


def liberar_no_pg_hba(banco, usuario, executar=_executar, passos=None):
    """
    Adds at the top of pg_hba.conf a line only for this database and user
    (scram-sha-256 password on 127.0.0.1), copying the file first, and reloads
    the configuration. Measured on 2026-12-01 on .161 (openSUSE Leap 15.6,
    PostgreSQL 16): the package pg_hba authenticates 127.0.0.1 by ident, and the
    pgpass password does not work without this line.
    """
    passos = passos or Passos()
    banco, usuario = _identificador(banco), _identificador(usuario)
    rc, saida = executar(["runuser", "-u", "postgres", "--", "psql", "-tAc", "SHOW hba_file"])
    hba = saida.strip()
    if rc != 0 or not hba.startswith("/"):
        raise RuntimeError("nao achei o pg_hba.conf: %s" % saida.strip()[:200])
    linha = "host    %s    %s    127.0.0.1/32    scram-sha-256" % (banco, usuario)
    texto = ler(hba)
    if linha in texto:
        passos.mantido("pg_hba.conf ja libera %s para %s" % (banco, usuario))
        return False
    copia = copiar_protegido(hba, nome_da_copia(hba))
    novo = "\n".join(["# sys-inspector init-server (%s): senha para o banco do servidor"
                      % time.strftime("%Y-%m-%d"), linha, texto])
    # Atomic write, with the owner and mode of the original (AUD-130).
    st = os.stat(hba)
    fd, tmp = tempfile.mkstemp(prefix=".si-hba-", dir=os.path.dirname(hba))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as arq:
            arq.write(novo)
        os.chmod(tmp, stat_modo(st))
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
        os.replace(tmp, hba)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    rc, saida = executar(["runuser", "-u", "postgres", "--", "psql", "-tAc",
                          "SELECT pg_reload_conf()"])
    if rc != 0:
        raise RuntimeError("recarregar o PostgreSQL falhou: %s" % saida.strip()[:200])
    passos.feito("pg_hba.conf libera %s para %s por senha (copia anterior em %s)"
                 % (banco, usuario, copia))
    return True


def stat_modo(st):
    import stat as _stat
    return _stat.S_IMODE(st.st_mode)


def sql_para_dba(banco, usuario):
    """Creation SQL for the DBA of a remote PostgreSQL."""
    return ("CREATE ROLE %s LOGIN PASSWORD '<senha do arquivo pgpass>';\n"
            "CREATE DATABASE %s OWNER %s;\n" % (usuario, banco, usuario))


def testar_banco(dsn):
    """(True, "") when the connection opens; (False, reason)."""
    try:
        from src.core import sqldb
        conn = sqldb.conectar(dsn)
        conn.execute("SELECT 1")
        conn.close()
        return True, ""
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:300])


def init_server(args, pasta=PASTA, executar=_executar, saida=print, testar=testar_banco):
    """Provisions the server role. Returns the exit code."""
    passos = Passos(saida)
    config = config_do_papel(pasta, "server")
    if not os.path.exists(config):
        passos.falha("%s ausente: instale o pacote sys-inspector-server" % config)
        return SAIDA_RECUSA
    texto = ler(config)
    atual = carregar_yaml(texto)
    texto = definir(texto, ["general", "mode"], "server")

    # Custody keys: the private one stays only on the server.
    seg = atual.get("security") or {}
    privada = seg.get("private_key_path") or os.path.join(pasta, "private_key.pem")
    publica = seg.get("public_key_path") or os.path.join(pasta, "public_key.pem")
    if os.path.exists(privada) and os.path.exists(publica) and not args.force:
        passos.mantido("par de chaves de custodia em %s e %s" % (privada, publica))
    else:
        from src.core.crypto import generate_key_pair
        for velho in (privada, publica):
            if os.path.exists(velho):
                shutil.move(velho, "%s.bak-%s" % (velho, time.strftime("%Y%m%d-%H%M%S")))
        generate_key_pair(privada, publica)
        passos.feito("par de chaves de custodia RSA-4096 gerado (%s 0600, %s 0644)"
                     % (privada, publica))
    texto = definir(texto, ["security", "private_key_path"], privada)
    texto = definir(texto, ["security", "public_key_path"], publica)

    # Certificado TLS.
    srv = atual.get("server") or {}
    cert = srv.get("ssl_cert") or os.path.join(pasta, "server_cert.pem")
    chave_tls = srv.get("ssl_key") or os.path.join(pasta, "server_key.pem")
    if os.path.exists(cert) and os.path.exists(chave_tls):
        passos.mantido("certificado TLS em %s" % cert)
    else:
        from src.core.tls import ensure_self_signed_cert
        ensure_self_signed_cert(cert, chave_tls, extras=tuple(srv.get("tls_san") or ()))
        passos.feito("certificado TLS autoassinado em %s (com os nomes e enderecos do host)"
                     % cert)

    # Agents token.
    arq_token = os.path.join(pasta, ARQ_TOKEN)
    token = (srv.get("auth_token") or "").strip()
    if token and token != "CHANGE_ME" and not args.force:
        passos.mantido("token dos agentes ja definido (server.auth_token)")
    else:
        token = secrets.token_urlsafe(32)
        passos.feito("token dos agentes novo em %s (0600)" % arq_token)
    gravar(arq_token, token + "\n", modo=0o600, guardar_anterior=False)
    texto = definir(texto, ["server", "auth_token"], token)

    # Panel password (login on).
    auth = ((atual.get("network") or {}).get("auth") or {})
    arq_senha = os.path.join(pasta, ARQ_SENHA)
    if auth.get("password_hash") and not args.force:
        passos.mantido("senha do painel ja definida (network.auth.password_hash)")
    else:
        from werkzeug.security import generate_password_hash
        senha = secrets.token_urlsafe(18)
        gravar(arq_senha, senha + "\n", modo=0o600, guardar_anterior=False)
        texto = definir(texto, ["network", "auth", "password_hash"],
                        generate_password_hash(senha))
        passos.feito("senha do painel nova em %s (0600); usuario %s"
                     % (arq_senha, auth.get("username") or "admin"))
    texto = definir(texto, ["network", "auth", "enabled"], True)

    # Database (D-049: PostgreSQL by default on the server).
    pgpass = os.path.join(pasta, ARQ_PGPASS)
    if args.db == "sqlite":
        texto = definir(texto, ["storage", "type"], "sqlite")
        passos.feito("banco SQLite (storage.sqlite_path)")
    elif args.pg_host:
        try:
            _identificador(args.pg_db)
            _identificador(args.pg_user)
        except ValueError as exc:
            passos.falha(str(exc))
            return SAIDA_RECUSA
        if not _host_valido(args.pg_host) or not _porta_valida(args.pg_port):
            passos.falha("--pg-host ou --pg-port invalido")
            return SAIDA_RECUSA
        if not args.pg_password_file:
            passos.falha("PostgreSQL remoto pede --pg-password-file com a senha do usuario")
            return SAIDA_RECUSA
        senha_pg = ler(args.pg_password_file).strip()
        try:
            conteudo = linha_pgpass(args.pg_host, args.pg_port, args.pg_db, args.pg_user,
                                    senha_pg) + "\n"
        except ValueError as exc:
            passos.falha("senha do PostgreSQL remoto recusada: %s" % exc)
            return SAIDA_RECUSA
        gravar(pgpass, conteudo, modo=0o600, guardar_anterior=False)
        dsn = "postgresql://%s@%s:%d/%s?passfile=%s" % (args.pg_user, host_na_url(args.pg_host),
                                                        args.pg_port, args.pg_db, pgpass)
        texto = definir(texto, ["storage", "type"], "postgresql")
        texto = definir(texto, ["storage", "postgresql_dsn"], dsn)
        saida("--- SQL para o DBA do servidor %s ---\n%s" % (args.pg_host,
                                                             sql_para_dba(args.pg_db, args.pg_user)))
        ok, motivo = testar(dsn)
        (passos.feito if ok else passos.aviso)(
            "PostgreSQL remoto %s:%d: %s" % (args.pg_host, args.pg_port,
                                             "conexao aberta" if ok else "sem conexao (%s); "
                                             "aplicar o SQL acima e repetir" % motivo))
    else:
        try:
            dsn = preparar_postgresql_local(args.pg_db, args.pg_user, pgpass,
                                            executar=executar, passos=passos)
        except Exception as exc:
            passos.falha("PostgreSQL local: %s. Sem PostgreSQL neste host, use --db sqlite"
                         % exc)
            return SAIDA_FALHA
        texto = definir(texto, ["storage", "type"], "postgresql")
        texto = definir(texto, ["storage", "postgresql_dsn"], dsn)
        ok, motivo = testar(dsn)
        if not ok and "authentication failed" in motivo:
            try:
                liberar_no_pg_hba(args.pg_db, args.pg_user, executar=executar, passos=passos)
                ok, motivo = testar(dsn)
            except Exception as exc:
                motivo = "%s; ajuste do pg_hba.conf falhou: %s" % (motivo, exc)
        if ok:
            passos.feito("conexao com o PostgreSQL local conferida")
        else:
            passos.falha("o servidor nao conecta no PostgreSQL local (%s). Confira no "
                         "pg_hba.conf uma linha 'host %s %s 127.0.0.1/32 scram-sha-256' "
                         "(ou md5) e recarregue o PostgreSQL" % (motivo, args.pg_db, args.pg_user))

    if gravar(config, texto, modo=0o640):
        # [AUD-238] The file is config-server.yaml (or the one given): name it.
        passos.feito("Configuracao do servidor gravada em %s (a versao anterior ficou com "
                     "o sufixo .bak-<data>)" % config)
    else:
        passos.mantido("%s ja estava com estes valores" % os.path.basename(config))

    if args.bundle_out:
        exportar_pacote_do_agente(args.bundle_out, publica, cert, token, args,
                                  ca=args.ca or cert)
        passos.feito("pacote de entrada dos agentes em %s (0600; leva o token)"
                     % args.bundle_out)
    return SAIDA_FALHA if passos.falhou else SAIDA_OK


def exportar_pacote_do_agente(destino, publica, cert, token, args, ca=None):
    """
    Agents enrollment package: analyst public key, server certificate (or CA)
    and the daemon section. It NEVER carries the private key.
    """
    trecho = {"daemon": {"server_ip": args.server_name or _nome_do_host(),
                         "server_port": int(args.server_port), "auth_token": token,
                         "verify_tls": True}}
    manifesto = {"public_key_sha256": sha256_de(publica),
                 "server_ca_sha256": sha256_de(ca or cert), "gerado_em": time.time()}
    with tempfile.TemporaryDirectory() as tmp:
        for nome, origem in (("public_key.pem", publica), (ARQ_CA_DO_AGENTE, ca or cert)):
            shutil.copy2(origem, os.path.join(tmp, nome))
        with io.open(os.path.join(tmp, "agent.json"), "w", encoding="utf-8") as arq:
            json.dump(trecho, arq, indent=2)
        with io.open(os.path.join(tmp, "manifesto.json"), "w", encoding="utf-8") as arq:
            json.dump(manifesto, arq, indent=2)
        # [AUD-248] The folder of the bundle may not exist yet (mkstemp failed
        # with FileNotFoundError), and an error before os.replace left the
        # partial .si-bundle-* file beside the destination.
        pasta = os.path.dirname(os.path.abspath(destino)) or "."
        os.makedirs(pasta, mode=0o700, exist_ok=True)
        fd, tmp_tar = tempfile.mkstemp(prefix=".si-bundle-", dir=pasta)
        os.close(fd)
        try:
            with tarfile.open(tmp_tar, "w:gz") as tar:
                for nome in ("public_key.pem", ARQ_CA_DO_AGENTE, "agent.json", "manifesto.json"):
                    info = tar.gettarinfo(os.path.join(tmp, nome), arcname=nome)
                    info.mode = 0o600
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    with open(os.path.join(tmp, nome), "rb") as dado:
                        tar.addfile(info, dado)
            os.chmod(tmp_tar, 0o600)
            os.replace(tmp_tar, destino)
        except BaseException:
            try:
                os.unlink(tmp_tar)
            except OSError:
                pass
            raise


def _nome_do_host():
    import socket
    return socket.getfqdn() or socket.gethostname()


# ------------------------------------------------------------------------------
# AGENTE
# ------------------------------------------------------------------------------
def contexto_tls(ca):
    """Context that trusts only the given CA (or certificate), TLS 1.2 or newer."""
    from src.core.tls import confia_no_fixado, tls_minimo_12
    return confia_no_fixado(tls_minimo_12(ssl.create_default_context(cafile=ca)))


def pedir_chave_publica(servidor, porta, token, ca, abrir=None):
    """
    Fetches the analyst public key from the server (authenticated POST). It proves at
    the same time that the address, the certificate and the token are valid.
    """
    if not _host_valido(servidor) or not _porta_valida(porta):
        raise ValueError("servidor ou porta invalidos: %r:%r" % (servidor, porta))
    abrir = abrir or (lambda req, ctx: conexao_do_agente.abrir(req, ctx, 15))
    req = urllib.request.Request(
        "https://%s:%d%s" % (host_na_url(servidor), int(porta), PATH_PUBKEY), data=b"{}",
        method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with abrir(req, contexto_tls(ca)) as resp:
        bruto = resp.read(MAX_MEMBRO + 1)
    if len(bruto) > MAX_MEMBRO:
        raise RuntimeError("resposta do servidor acima de %d bytes" % MAX_MEMBRO)
    dados = json.loads(bruto.decode("utf-8"))
    pem = dados.get("public_key_pem") or ""
    if "BEGIN PUBLIC KEY" not in pem:
        raise RuntimeError("o servidor nao devolveu uma chave publica")
    return pem.encode("utf-8")


def identidade_do_agente(config):
    """
    [F-488] (uuid, public PEM, fingerprint, signature) of this agent, creating the
    UUID and the key pair in the state folder when they do not exist yet.
    """
    import base64
    from src.core import crypto, identidade_agente
    from src.core.chaves_agentes import impressao_do_pem, pedido_de_cadastro
    from src.core.custody import MARCA_DE_CHAVE_NOVA, caminhos_da_identidade
    from src.core.database import DEFAULT_DB_PATH, agent_id_da_pasta

    class _Estado(object):
        db_path = (config.get("storage") or {}).get("sqlite_path") or DEFAULT_DB_PATH
        estado_dir = os.path.dirname(db_path) or "."
        agent_id = None
    if not os.path.isdir(_Estado.estado_dir):
        os.makedirs(_Estado.estado_dir)
    uuid = _Estado.agent_id = agent_id_da_pasta(_Estado.estado_dir)
    identidade = identidade_agente.abrir(_Estado, config)
    if (identidade.guarda == identidade_agente.GUARDA_ARQUIVO
            and identidade.evento == crypto.IDENTITY_CREATED):
        privada = caminhos_da_identidade(_Estado, config)[0]
        io.open(privada + MARCA_DE_CHAVE_NOVA, "w").close()
    pem = identidade.pem
    impressao = impressao_do_pem(pem)
    assinatura = identidade.assinar(pedido_de_cadastro(uuid, impressao))
    return uuid, pem, impressao, base64.b64encode(assinatura).decode("ascii")


def enviar_chave_do_agente(servidor, porta, token, ca, uuid, pem, assinatura, guarda="",
                           abrir=None):
    """
    Sends the public signing key to the server, with where the private one is kept
    ("file" or "tpm"). Returns the state of the enrollment.
    """
    abrir = abrir or (lambda req, ctx: conexao_do_agente.abrir(req, ctx, 15))
    corpo = json.dumps({"agent_uuid": uuid, "public_key_pem": pem, "signature": assinatura,
                        "agent_key_store": guarda})
    req = urllib.request.Request(
        "https://%s:%d%s" % (host_na_url(servidor), int(porta), PATH_AGENT_KEY),
        data=corpo.encode("utf-8"), method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with abrir(req, contexto_tls(ca)) as resp:
        return json.loads(resp.read(MAX_MEMBRO).decode("utf-8")).get("status")


def _cadastrar_chave(passos, config, servidor, porta, token, ca, alcancado, enviar):
    """
    [F-488] Creates the signing key and enrolls it before the first capture. A failure
    here does not stop the provisioning: the key still goes with the first capture.
    """
    from src.core.identidade_agente import guarda_pedida
    try:
        uuid, pem, impressao, assinatura = identidade_do_agente(config)
    except Exception as exc:
        passos.aviso("chave de assinatura do agente nao criada agora: %s" % exc)
        return
    passos.feito("agente %s, chave de assinatura %s" % (uuid, impressao))
    depois = "ela segue com a primeira captura"
    if not alcancado:
        passos.aviso("chave de assinatura nao enviada, servidor sem resposta; " + depois)
        return
    try:
        estado = enviar(servidor, porta, token, ca, uuid, pem, assinatura,
                        guarda_pedida(config))
    except Exception as exc:
        passos.aviso("chave de assinatura nao cadastrada (%s); %s" % (exc, depois))
        return
    if estado in ("registrada", "igual"):
        passos.feito("chave de assinatura cadastrada no servidor")
    elif estado == "pendente":
        passos.aviso("o servidor ja tem outra chave deste agente; confira a impressao e "
                     "aprove a troca no servidor: --mode server --approve-agent-key %s" % uuid)
    else:
        passos.aviso("o servidor recusou a chave de assinatura (%s); %s" % (estado, depois))


def _abrir_pacote(caminho, pasta_tmp):
    """
    Reads the enrollment package without tar.extract: only the four expected names, each
    one a regular file of at most MAX_MEMBRO bytes, and the two SHA-256 of the
    manifest checked (public key and server certificate, AUD-123).
    """
    esperados = ("public_key.pem", ARQ_CA_DO_AGENTE, "agent.json", "manifesto.json")
    conteudo = {}
    with tarfile.open(caminho, "r:gz") as tar:
        membros = tar.getmembers()
        if len(membros) != len(esperados) or set(m.name for m in membros) != set(esperados):
            raise RuntimeError("pacote com conteudo inesperado: %s"
                               % sorted(m.name for m in membros))
        for membro in membros:
            if not membro.isfile() or membro.size > MAX_MEMBRO:
                raise RuntimeError("membro recusado: %s" % membro.name)
            dados = tar.extractfile(membro).read(MAX_MEMBRO + 1)
            if len(dados) > MAX_MEMBRO:
                raise RuntimeError("membro acima do teto: %s" % membro.name)
            conteudo[membro.name] = dados
    for nome, dados in conteudo.items():
        fd = os.open(os.path.join(pasta_tmp, nome), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as arq:
            arq.write(dados)
    trecho = (json.loads(conteudo["agent.json"].decode("utf-8")) or {}).get("daemon") or {}
    manifesto = json.loads(conteudo["manifesto.json"].decode("utf-8")) or {}
    for nome, chave in (("public_key.pem", "public_key_sha256"),
                        (ARQ_CA_DO_AGENTE, "server_ca_sha256")):
        if not hmac.compare_digest(hashlib.sha256(conteudo[nome]).hexdigest(),
                                   str(manifesto.get(chave) or "")):
            raise RuntimeError("%s do pacote nao bate com o manifesto" % nome)
    return trecho


def init_agent(args, pasta=PASTA, saida=print, pedir=pedir_chave_publica, executar=_executar,
               enviar=enviar_chave_do_agente):
    """Provisions the agent role. Returns the exit code."""
    passos = Passos(saida)
    config = config_do_papel(pasta, "agent")
    if not os.path.exists(config):
        passos.falha("%s ausente: instale o pacote sys-inspector-agent" % config)
        return SAIDA_RECUSA
    texto = ler(config)
    atual = carregar_yaml(texto)
    seg = atual.get("security") or {}
    publica = seg.get("public_key_path") or os.path.join(pasta, "public_key.pem")
    ca_destino = os.path.join(pasta, ARQ_CA_DO_AGENTE)
    # [AUD-130] An already provisioned agent (its own token in the config) only changes with --force.
    token_atual = ((atual.get("daemon") or {}).get("auth_token") or "").strip()
    if token_atual and token_atual != "CHANGE_ME" and not args.force:
        passos.falha("agente ja provisionado (daemon.auth_token definido); use --force "
                     "para trocar servidor, token e chave")
        return SAIDA_RECUSA
    # [AUD-130] The expected fingerprint is checked BEFORE the token leaves the host.
    if args.fetch_pubkey and not re.match(r"^[0-9a-fA-F]{64}\Z", args.pubkey_sha256 or ""):
        passos.falha("--fetch-pubkey exige --pubkey-sha256 com 64 digitos hexadecimais "
                     "(impressao conferida fora da rede)")
        return SAIDA_RECUSA

    with tempfile.TemporaryDirectory() as tmp:
        if args.bundle:
            try:
                trecho = _abrir_pacote(args.bundle, tmp)
            except Exception as exc:
                passos.falha("pacote %s recusado: %s" % (args.bundle, exc))
                return SAIDA_RECUSA
            servidor = args.server or trecho.get("server_ip")
            porta = int(args.port or trecho.get("server_port") or 443)
            token = trecho.get("auth_token") or ""
            ca_origem = os.path.join(tmp, ARQ_CA_DO_AGENTE)
            pem = ler_bytes(os.path.join(tmp, "public_key.pem"))
            passos.feito("pacote de entrada %s conferido pelo manifesto" % args.bundle)
        else:
            if not (args.server and args.token_file and args.ca):
                passos.falha("sem --bundle, informe --server, --token-file e --ca")
                return SAIDA_RECUSA
            servidor, porta = args.server, int(args.port or 443)
            token = ler(args.token_file).strip()
            ca_origem = args.ca
            pem = None
        if not servidor or not token:
            passos.falha("servidor ou token ausentes")
            return SAIDA_RECUSA
        # [AUD-139] An invalid address does not reach config.yaml, with or without
        # --fetch-pubkey.
        if not _host_valido(servidor) or not _porta_valida(porta):
            passos.falha("servidor ou porta invalidos: %r:%r" % (servidor, porta))
            return SAIDA_RECUSA

        # Connection, certificate and token, in a single round trip; the key comes along.
        try:
            recebida = pedir(servidor, porta, token, ca_origem)
            passos.feito("servidor %s:%d respondeu com TLS conferido pela CA e o token aceito"
                         % (servidor, porta))
        except Exception as exc:
            recebida = None
            (passos.falha if args.fetch_pubkey else passos.aviso)(
                "servidor %s:%d sem resposta valida: %s" % (servidor, porta, exc))
        if args.fetch_pubkey:
            if recebida is None:
                return SAIDA_FALHA
            if not hmac.compare_digest(hashlib.sha256(recebida).hexdigest(),
                                       args.pubkey_sha256.lower()):
                passos.falha("chave publica recebida nao bate com --pubkey-sha256")
                return SAIDA_RECUSA
            pem = recebida
        elif pem is not None and recebida is not None and recebida != pem:
            passos.falha("a chave publica do servidor difere da do pacote")
            return SAIDA_RECUSA
        if pem is None:
            if not args.public_key:
                passos.falha("sem --bundle nem --fetch-pubkey, informe --public-key")
                return SAIDA_RECUSA
            pem = ler_bytes(args.public_key)

        gravar(publica, pem, modo=0o644)
        passos.feito("chave publica do analista em %s" % publica)
        gravar(ca_destino, ler_bytes(ca_origem), modo=0o644)
        passos.feito("certificado do servidor em %s (daemon.ca_cert)" % ca_destino)
        gravar(os.path.join(pasta, ARQ_TOKEN), token + "\n", modo=0o600, guardar_anterior=False)

    for caminho, valor in ((["general", "mode"], "daemon"),
                           (["daemon", "server_ip"], servidor),
                           (["daemon", "server_port"], porta),
                           (["daemon", "auth_token"], token),
                           (["daemon", "verify_tls"], True),
                           (["daemon", "ca_cert"], ca_destino),
                           (["security", "public_key_path"], publica),
                           (["security", "private_key_path"], ""),
                           (["storage", "type"], "sqlite")):
        texto = definir(texto, caminho, valor)
    if gravar(config, texto, modo=0o640):
        passos.feito("Configuracao do agente gravada em %s" % config)
    else:
        passos.mantido("%s ja estava com estes valores" % os.path.basename(config))
    _cadastrar_chave(passos, carregar_yaml(texto), servidor, porta, token, ca_destino,
                     recebida is not None, enviar)
    if args.enable:
        rc, out = executar(["systemctl", "enable", "--now", "sys-inspector.service"])
        (passos.feito if rc == 0 else passos.falha)(
            "servico sys-inspector.service %s" % ("habilitado e iniciado" if rc == 0
                                                  else "nao iniciou: %s" % out.strip()[:200]))
    return SAIDA_FALHA if passos.falhou else SAIDA_OK


# ------------------------------------------------------------------------------
# COMMAND LINE
# ------------------------------------------------------------------------------
def parser():
    p = argparse.ArgumentParser(prog="sys-inspector", description="Provisionamento por papel")
    sub = p.add_subparsers(dest="papel")
    s = sub.add_parser("init-server", help="provisiona o servidor")
    s.add_argument("--db", choices=("postgresql", "sqlite"), default="postgresql",
                   help="banco do servidor (padrao: PostgreSQL local, D-049)")
    s.add_argument("--pg-host", help="PostgreSQL remoto (sem: o local, criado aqui)")
    s.add_argument("--pg-port", type=int, default=5432)
    s.add_argument("--pg-db", default="sysinspector")
    s.add_argument("--pg-user", default="sysinspector")
    s.add_argument("--pg-password-file", help="arquivo com a senha do PostgreSQL remoto")
    s.add_argument("--bundle-out", help="grava o pacote de entrada dos agentes (.tar.gz)")
    s.add_argument("--server-name", help="nome do servidor que os agentes usam")
    s.add_argument("--server-port", type=int, default=8443)
    s.add_argument("--ca", help="CA que assinou o certificado do servidor (vai no pacote)")
    s.add_argument("--force", action="store_true", help="regera token, senha e chaves")
    a = sub.add_parser("init-agent", help="provisiona o agente")
    a.add_argument("--bundle", help="pacote de entrada gerado pelo init-server")
    a.add_argument("--server")
    a.add_argument("--port", type=int)
    a.add_argument("--token-file", help="arquivo com o token dos agentes")
    a.add_argument("--ca", help="certificado do servidor ou a CA que o assinou")
    a.add_argument("--public-key", help="chave publica do analista (arquivo)")
    a.add_argument("--fetch-pubkey", action="store_true",
                   help="busca a chave publica no servidor (exige --pubkey-sha256)")
    a.add_argument("--pubkey-sha256", help="SHA-256 esperado da chave publica")
    a.add_argument("--enable", action="store_true", help="habilita e inicia o servico")
    a.add_argument("--force", action="store_true",
                   help="reprovisiona um agente que ja tem servidor e token")
    return p


def principal(argv=None):
    args = parser().parse_args(argv)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[X] o provisionamento grava em %s e exige root" % PASTA)
        return SAIDA_RECUSA
    if args.papel == "init-server":
        return init_server(args)
    if args.papel == "init-agent":
        return init_agent(args)
    parser().print_help()
    return SAIDA_RECUSA


if __name__ == "__main__":
    sys.exit(principal())
