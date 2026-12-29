# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/backup.py
# DESCRIPTION: Server backup and restore: the configuration
#              file, the SQLite database (consistent copy through the SQLite
#              backup API, with the server running), every absolute path
#              cited in the configuration (keys, certificates, secret
#              files) and the server secrets folder (panel session
#              key, initial password, agent CA). It produces a .tar.gz in 0600
#              with a MANIFESTO.json that keeps the source path, the mode and the
#              SHA-256 of each file. Restore checks every SHA-256
#              before writing anything, and never deletes: an existing file is only
#              replaced with 'forcar', and the previous version stays beside it with a
#              date suffix, together with the -wal, -shm and -journal of the
#              database, which SQLite would apply over the new one. The database
#              goes through integrity_check and the count of captures before it
#              takes the place of the previous one, and the restore refuses a
#              database in use.
#              A PostgreSQL database is out: its copy is pg_dump.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import time

from src.core import sqldb
from src.core.tar_seguro import (ErroDeTar, blocos_do_membro, conferir_membros,
                                 gravar_exclusivo_em_blocos, ler_membro)

MANIFESTO = "MANIFESTO.json"

# [REV-036] Configuration keys that name files of the tool itself. Only values
# under keys with these endings enter the copy: the agent section lists host
# files to watch (tripwires: /etc/shadow, /etc/sudoers, /root/.ssh/...), and
# taking every absolute path of the configuration copied and restored them.
SUFIXOS_DA_FERRAMENTA = ("_file", "_files", "_path", "_paths", "_cert", "_key",
                         "_ca", "_dir", "_dirs", "cafile", "certfile", "keyfile")
# The database goes through the SQLite copy; the others are not configuration files.
CHAVES_FORA_DA_COPIA = ("sqlite_path", "log_path", "exe_path")
# Host files the copy never takes nor writes, whatever the configuration says.
ARQUIVOS_DO_SISTEMA = ("/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group",
                       "/etc/sudoers", "/etc/crontab", "/etc/ld.so.preload",
                       "/etc/hosts", "/etc/fstab")
PASTAS_DO_SISTEMA = ("/etc/sudoers.d", "/etc/ssh", "/root", "/etc/cron.d",
                     "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
                     "/etc/cron.monthly", "/etc/pam.d", "/etc/security",
                     "/etc/systemd", "/usr/lib/systemd", "/etc/profile.d",
                     "/etc/sysconfig", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                     "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/boot",
                     "/proc", "/sys", "/dev", "/home")
# [AUD-233] Folders of the tool: a direct restore writes only here or where the
# configuration of the server that restores names a file.
PASTAS_DA_FERRAMENTA = ("/etc/sys-inspector", "/var/lib/sys-inspector")
FORMATO = 1
PREFIXO = "sys-inspector-backup"


class ErroDeBackup(Exception):
    """Failure that prevents the backup or the restore; the message says why."""


def _sha256(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as arq:
        for bloco in iter(lambda: arq.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def do_sistema(caminho):
    """[REV-036] True for a host file the copy never takes nor restores."""
    c = os.path.normpath(caminho).replace("\\", "/")
    return (c in ARQUIVOS_DO_SISTEMA
            or any(c == p or c.startswith(p + "/") for p in PASTAS_DO_SISTEMA))


def _chave_da_ferramenta(chave):
    chave = (chave or "").lower()
    return chave not in CHAVES_FORA_DA_COPIA and chave.endswith(SUFIXOS_DA_FERRAMENTA)


def _caminhos_da_config(valor, saida, chave="", existentes=True):
    """
    Absolute paths named by the tool keys of the configuration (REV-036).

    existentes=False also returns paths that do not exist here: the restore
    checks destinations against the configuration inside the copy, on a server
    where they may not exist yet (REV-008).
    """
    if isinstance(valor, dict):
        for k, v in valor.items():
            _caminhos_da_config(v, saida, str(k), existentes)
    elif isinstance(valor, (list, tuple)):
        for v in valor:
            _caminhos_da_config(v, saida, chave, existentes)
    elif (isinstance(valor, str) and _chave_da_ferramenta(chave) and os.path.isabs(valor)
            and (not existentes or os.path.exists(valor)) and not do_sistema(valor)):
        saida.add(os.path.abspath(valor))


def _expandir(caminhos):
    """Regular files of the paths (folders walked), without links."""
    arquivos = set()
    for c in caminhos:
        if os.path.isdir(c):
            for raiz, _pastas, nomes in os.walk(c):
                for n in nomes:
                    p = os.path.join(raiz, n)
                    if os.path.isfile(p) and not os.path.islink(p):
                        arquivos.add(os.path.abspath(p))
        elif os.path.isfile(c) and not os.path.islink(c):
            arquivos.add(os.path.abspath(c))
    return arquivos


def itens_da_copia(config, caminho_config):
    """
    (banco_sqlite, arquivos): the database is copied separately; arquivos is the sorted
    list of the rest (configuration, cited paths, secrets folder).
    """
    storage = (config or {}).get("storage") or {}
    destino = sqldb.destino_da_config(storage)
    if sqldb.motor_do_destino(destino) == sqldb.MOTOR_POSTGRESQL:
        raise ErroDeBackup("Banco PostgreSQL: a copia do banco e feita pelo pg_dump. "
                           "Esta copia cobre so o banco SQLite (storage.sqlite_path).")
    banco = os.path.abspath(destino)
    caminhos = {os.path.abspath(caminho_config)}
    _caminhos_da_config(config, caminhos)
    try:
        from src.controllers.server_controller import caminhos_tls
        pasta_segredos = os.path.dirname(os.path.abspath(caminhos_tls(config)[0]))
        if os.path.isdir(pasta_segredos):
            caminhos.add(pasta_segredos)
    except Exception:
        pass
    arquivos = set(a for a in _expandir(caminhos) if not do_sistema(a))
    # The database and its journal files are not taken raw: they go through the backup API.
    arquivos -= {banco, banco + "-wal", banco + "-shm", banco + "-journal"}
    # The database folder is never copied whole (downloaded databases, agent state).
    pasta_banco = os.path.dirname(banco) + os.sep
    arquivos = set(a for a in arquivos if not a.startswith(pasta_banco)
                   or a in caminhos)
    return banco, sorted(arquivos)


def _copia_do_banco(banco, destino):
    """Consistent SQLite copy, valid with the server writing."""
    if not os.path.isfile(banco):
        raise ErroDeBackup("Banco nao encontrado: %s" % banco)
    # Python 3.6 has no Connection.backup: the layer uses VACUUM INTO there.
    sqldb.copiar_sqlite(banco, destino)


def criar(config, caminho_config, pasta_destino, agora=None, versao=""):
    """Writes the copy in pasta_destino and returns (path, manifest)."""
    agora = time.time() if agora is None else agora
    banco, arquivos = itens_da_copia(config, caminho_config)
    os.makedirs(pasta_destino, exist_ok=True)
    nome = "%s-%s.tar.gz" % (PREFIXO, time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(agora)))
    final = os.path.join(pasta_destino, nome)
    if os.path.exists(final):
        raise ErroDeBackup("Ja existe: %s" % final)
    trabalho = tempfile.mkdtemp(prefix="si-backup-")
    try:
        copia_banco = os.path.join(trabalho, "banco.db")
        _copia_do_banco(banco, copia_banco)
        itens = [{"origem": banco, "nome": "arquivos/banco.db", "papel": "banco",
                  "capturas": sqldb.conferir_sqlite(copia_banco)[1],
                  "modo": os.stat(banco).st_mode & 0o7777, "local": copia_banco}]
        for i, a in enumerate(arquivos):
            # [REV-035] Each file is copied first and the hash, the size and the
            # tar come from the copy: a file changed during the backup (the
            # agent rewriting its config.yaml) made the tar fail with
            # "unexpected end of data" or carry content different from the hash.
            local = os.path.join(trabalho, "%04d" % i)
            shutil.copyfile(a, local, follow_symlinks=False)
            itens.append({"origem": a, "nome": "arquivos/%04d_%s" % (i, os.path.basename(a)),
                          "papel": "arquivo", "modo": os.stat(a).st_mode & 0o7777, "local": local})
        for item in itens:
            item["sha256"] = _sha256(item["local"])
            item["tamanho"] = os.path.getsize(item["local"])
        manifesto = {"formato": FORMATO, "criado": agora, "versao": versao,
                     "config": os.path.abspath(caminho_config),
                     "itens": [dict((k, v) for k, v in it.items() if k != "local")
                               for it in itens]}
        parcial = final + ".parcial"
        antigo = os.umask(0o077)
        concluida = False
        try:
            with tarfile.open(parcial, "w:gz") as tar:
                dado = json.dumps(manifesto, indent=1, sort_keys=True).encode("utf-8")
                info = tarfile.TarInfo(MANIFESTO)
                info.size, info.mtime, info.mode = len(dado), int(agora), 0o600
                tar.addfile(info, io.BytesIO(dado))
                for it in itens:
                    # Entry built here: no host owner or group in the copy;
                    # the source mode stays in the manifest.
                    info = tarfile.TarInfo(it["nome"])
                    info.size, info.mtime, info.mode = it["tamanho"], int(agora), 0o600
                    with open(it["local"], "rb") as arq:
                        tar.addfile(info, arq)
            os.chmod(parcial, 0o600)
            os.rename(parcial, final)
            concluida = True
        finally:
            os.umask(antigo)
            # [REV-035] A failed copy no longer leaves the .parcial (1.1 GB in the
            # lab) in the destination folder.
            if not concluida and os.path.lexists(parcial):
                os.remove(parcial)
    finally:
        shutil.rmtree(trabalho, ignore_errors=True)
    return final, manifesto


def _ler(arquivo):
    """
    Manifest of the copy, with the SHA-256 of every item checked.

    [REV-007] Each item is hashed in blocks and nothing is kept: the copy holds
    the whole database, and keeping every item in memory took the sum of the
    copy (a 2 GB database on a 2 GB server ended in MemoryError).
    """
    with tarfile.open(arquivo, "r:gz") as tar:
        try:
            conferir_membros(tar)
            manifesto = json.loads(ler_membro(tar, MANIFESTO, 64 * 1024 * 1024).decode("utf-8"))
        except ErroDeTar as exc:
            raise ErroDeBackup("Copia recusada: %s" % exc)
        except ValueError:
            raise ErroDeBackup("Arquivo sem MANIFESTO.json legivel: nao e uma copia valida.")
        if manifesto.get("formato") != FORMATO:
            raise ErroDeBackup("Formato de copia desconhecido: %s" % manifesto.get("formato"))
        for it in manifesto.get("itens") or []:
            resumo = hashlib.sha256()
            try:
                for dado in blocos_do_membro(tar, it["nome"]):
                    resumo.update(dado)
            except (KeyError, ErroDeTar) as exc:
                raise ErroDeBackup("Item ausente ou invalido na copia: %s (%s)"
                                   % (it.get("nome"), exc))
            if resumo.hexdigest() != it.get("sha256"):
                raise ErroDeBackup("SHA-256 diferente do manifesto em %s (%s): copia "
                                   "corrompida ou alterada." % (it["nome"], it.get("origem")))
            origem = it.get("origem") or ""
            partes = origem.replace("\\", "/").split("/")
            if not os.path.isabs(origem) or ".." in partes:
                raise ErroDeBackup("Caminho de origem invalido no manifesto: %r" % origem)
        _conferir_destinos(tar, manifesto)
    return manifesto


def _conferir_destinos(tar, manifesto):
    """
    [REV-008] Every destination must be a file of the tool according to the
    configuration inside the copy (the same rule the backup uses to choose the
    files), and never a host file. Without this, an altered copy wrote, as
    root, wherever its manifest said (/etc/cron.d/x, /root/.ssh/authorized_keys).
    """
    import yaml
    itens = manifesto.get("itens") or []
    config_destino = manifesto.get("config") or ""
    if not config_destino.endswith((".yaml", ".yml")) or do_sistema(config_destino):
        raise ErroDeBackup("Configuracao com caminho recusado no manifesto: %r" % config_destino)
    item_config = [it for it in itens if it.get("origem") == config_destino]
    if not item_config:
        raise ErroDeBackup("Copia sem o arquivo de configuracao citado no manifesto.")
    try:
        config = yaml.safe_load(ler_membro(tar, item_config[0]["nome"], 16 * 1024 * 1024)) or {}
    except (ErroDeTar, yaml.YAMLError) as exc:
        raise ErroDeBackup("Configuracao da copia ilegivel: %s" % exc)
    permitidos = {os.path.abspath(config_destino)}
    _caminhos_da_config(config, permitidos, existentes=False)
    banco = os.path.abspath(sqldb.destino_da_config((config or {}).get("storage") or {}))
    pastas = set(p + os.sep for p in permitidos)
    try:
        from src.controllers.server_controller import caminhos_tls
        pastas.add(os.path.dirname(os.path.abspath(caminhos_tls(config)[0])) + os.sep)
    except Exception:
        pass
    for it in itens:
        origem = os.path.abspath(it.get("origem") or "")
        if it.get("papel") == "banco":
            aceito = origem == banco
        else:
            aceito = origem in permitidos or any(origem.startswith(p) for p in pastas)
        if not aceito or do_sistema(origem):
            raise ErroDeBackup("Destino fora dos arquivos da ferramenta no manifesto: %s" % origem)


def conferir(arquivo):
    """Checks the copy without writing anything; returns the manifest."""
    return _ler(arquivo)


def destinos_do_servidor(config, caminho_config):
    """
    [AUD-233] (files, folders) a direct restore may write: the tool folders and what
    the configuration of the server that restores names (the file itself, its tool
    keys, the SQLite database and the folder of the TLS pair). The configuration
    inside the copy does not count: an altered copy chose its own destinations
    (a TLS path in /etc/ld.so.conf.d made that folder writable, as root).
    """
    arquivos = set()
    pastas = set(os.path.abspath(p) + os.sep for p in PASTAS_DA_FERRAMENTA)
    if caminho_config:
        arquivos.add(os.path.abspath(caminho_config))
    if config:
        _caminhos_da_config(config, arquivos, existentes=False)
        destino = sqldb.destino_da_config((config.get("storage") or {}))
        if sqldb.motor_do_destino(destino) != sqldb.MOTOR_POSTGRESQL:
            arquivos.add(os.path.abspath(destino))
        try:
            from src.controllers.server_controller import caminhos_tls
            pastas.add(os.path.dirname(os.path.abspath(caminhos_tls(config)[0])) + os.sep)
        except Exception:
            pass
    return arquivos, pastas


def _conferir_no_servidor(manifesto, config, caminho_config):
    """[AUD-233] Refuses, before writing anything, a destination this server does not name."""
    arquivos, pastas = destinos_do_servidor(config, caminho_config)
    for it in manifesto.get("itens") or []:
        origem = os.path.abspath(it.get("origem") or "")
        if do_sistema(origem) or not (origem in arquivos
                                      or any(origem.startswith(p) for p in pastas)):
            raise ErroDeBackup(
                "Destino que a configuracao deste servidor nao cita: %s. Restaure com "
                "--restore-root numa pasta de ensaio e copie o arquivo a mao, ou cite o "
                "caminho na configuracao deste servidor antes de restaurar." % origem)


def _destino(origem, raiz):
    if not raiz:
        return origem
    destino = os.path.join(raiz, os.path.splitdrive(origem)[1].lstrip("/\\"))
    base = os.path.realpath(raiz)
    if os.path.commonpath([base, os.path.realpath(destino)]) != base:
        raise ErroDeBackup("Destino fora da raiz de restauracao: %r" % origem)
    return destino


def restaurar(arquivo, raiz=None, forcar=False, agora=None, config=None, caminho_config=None):
    """
    Restores the copy. raiz != None writes everything under it (a trial without touching the
    server). Without raiz, every destination must be named by config/caminho_config, the
    configuration of the server that restores, or be in a tool folder (AUD-233).
    Returns {"gravados": [...], "guardados": [...], "banco": {...}}.
    """
    agora = time.time() if agora is None else agora
    manifesto = _ler(arquivo)
    if not raiz:
        _conferir_no_servidor(manifesto, config, caminho_config)
    # The database first: when it is refused, no other file was replaced.
    itens = sorted(manifesto["itens"], key=lambda it: it.get("papel") != "banco")
    destinos = [(it, _destino(it["origem"], raiz)) for it in itens]
    existentes = [d for _it, d in destinos if os.path.exists(d)]
    if existentes and not forcar:
        raise ErroDeBackup("Ja existem %d arquivo(s) no destino (primeiro: %s). Use a opcao "
                           "de forcar: a versao atual de cada um fica guardada ao lado."
                           % (len(existentes), existentes[0]))
    for it, destino in destinos:
        quem = sqldb.em_uso(destino) if it.get("papel") == "banco" else ""
        if quem:
            raise ErroDeBackup("Banco em uso (%s): %s. Pare o servidor "
                               "(systemctl stop sys-inspector-server) e repita." % (destino, quem))
    sufixo = ".antes-restauracao-%s" % time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(agora))
    resultado = {"gravados": [], "guardados": [], "banco": None}
    # [REV-007] Second pass over the copy: each item goes from the tar to the
    # .parcial in blocks, hashed again while written.
    with tarfile.open(arquivo, "r:gz") as tar:
        for it, destino in destinos:
            os.makedirs(os.path.dirname(destino) or ".", exist_ok=True)
            parcial = destino + ".parcial"
            if os.path.lexists(parcial):
                os.remove(parcial)
            try:
                gravado = gravar_exclusivo_em_blocos(parcial, blocos_do_membro(tar, it["nome"]),
                                                     it.get("modo") or 0o600)
            except ErroDeTar as exc:
                os.remove(parcial)
                raise ErroDeBackup("Item invalido na copia: %s (%s)" % (it["nome"], exc))
            if gravado != it["sha256"]:
                os.remove(parcial)
                raise ErroDeBackup("SHA-256 diferente ao gravar: %s" % destino)
            sqldb.gravar_no_disco(parcial)
            do_banco = it.get("papel") == "banco"
            if do_banco:
                # Checked before the current database leaves its place.
                try:
                    na_copia = _conferir_banco(parcial, it.get("capturas"))
                except ErroDeBackup:
                    os.remove(parcial)
                    raise
                finally:
                    # A read-only connection leaves its own -wal and -shm behind.
                    for ao_lado in sqldb.AUXILIARES_DO_SQLITE:
                        if os.path.lexists(parcial + ao_lado):
                            os.remove(parcial + ao_lado)
            # The files beside the database go first: with the new one in place, SQLite
            # would apply the old -wal over it. The suffix goes before "-wal", so the
            # guarded database opens with everything it had.
            for ao_lado in (sqldb.AUXILIARES_DO_SQLITE if do_banco else ()) + ("",):
                if os.path.lexists(destino + ao_lado):
                    guarda = destino + sufixo + ao_lado
                    os.rename(destino + ao_lado, guarda)
                    resultado["guardados"].append(guarda)
            os.rename(parcial, destino)
            sqldb.gravar_no_disco(os.path.dirname(destino) or ".")
            if _sha256(destino) != it["sha256"]:
                raise ErroDeBackup("SHA-256 diferente depois de gravar: %s" % destino)
            resultado["gravados"].append(destino)
            if do_banco:
                resultado["banco"] = _conferir_banco(destino, na_copia["capturas"])
    return resultado


def _conferir_banco(caminho, esperadas=None):
    """integrity_check and count of captures; esperadas: the count of the copy, when it has one."""
    try:
        integro, capturas = sqldb.conferir_sqlite(caminho)
    except sqldb.sqlite3.Error as exc:
        raise ErroDeBackup("Banco da copia ilegivel: %s" % exc)
    if integro != "ok":
        raise ErroDeBackup("Banco restaurado reprovou o integrity_check: %s" % integro)
    if esperadas is not None and capturas != esperadas:
        raise ErroDeBackup("Banco com %s captura(s), e a copia tem %s: %s"
                           % (capturas, esperadas, caminho))
    return {"caminho": caminho, "integrity_check": integro, "capturas": capturas}
