# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/backup.py
# DESCRIPTION: Copia de seguranca e restauracao do servidor: o arquivo de
#              configuracao, o banco SQLite (copia consistente pela API de
#              backup do SQLite, com o servidor no ar), todo caminho absoluto
#              citado na configuracao (chaves, certificados, arquivos de
#              segredo) e a pasta de segredos do servidor (chave das sessoes do
#              painel, senha inicial, CA dos agentes). Sai um .tar.gz em 0600
#              com um MANIFESTO.json que guarda o caminho de origem, o modo e o
#              SHA-256 de cada arquivo. A restauracao confere todos os SHA-256
#              antes de gravar qualquer coisa, nunca apaga: arquivo existente so
#              e substituido com 'forcar', e a versao anterior fica ao lado com
#              sufixo de data. O banco restaurado passa pelo integrity_check.
#              Banco PostgreSQL fica fora: a copia dele e o pg_dump.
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
from src.core.tar_seguro import ErroDeTar, conferir_membros, gravar_exclusivo, ler_membro

MANIFESTO = "MANIFESTO.json"
FORMATO = 1
PREFIXO = "sys-inspector-backup"


class ErroDeBackup(Exception):
    """Falha que impede a copia ou a restauracao; a mensagem diz o motivo."""


def _sha256(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as arq:
        for bloco in iter(lambda: arq.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def _caminhos_da_config(valor, saida):
    """Toda string da configuracao que e caminho absoluto existente."""
    if isinstance(valor, dict):
        for v in valor.values():
            _caminhos_da_config(v, saida)
    elif isinstance(valor, (list, tuple)):
        for v in valor:
            _caminhos_da_config(v, saida)
    elif isinstance(valor, str) and os.path.isabs(valor) and os.path.exists(valor):
        saida.add(os.path.abspath(valor))


def _expandir(caminhos):
    """Arquivos regulares dos caminhos (pastas percorridas), sem links."""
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
    (banco_sqlite, arquivos): o banco e copiado a parte; arquivos e a lista
    ordenada do resto (configuracao, caminhos citados, pasta de segredos).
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
    arquivos = _expandir(caminhos)
    # O banco e seus arquivos de diario nao entram crus: saem pela API de backup.
    arquivos -= {banco, banco + "-wal", banco + "-shm", banco + "-journal"}
    # A pasta do banco nunca e copiada inteira (bases baixadas, estado do agente).
    pasta_banco = os.path.dirname(banco) + os.sep
    arquivos = set(a for a in arquivos if not a.startswith(pasta_banco)
                   or a in caminhos)
    return banco, sorted(arquivos)


def _copia_do_banco(banco, destino):
    """Copia consistente do SQLite, valida com o servidor gravando."""
    if not os.path.isfile(banco):
        raise ErroDeBackup("Banco nao encontrado: %s" % banco)
    # Python 3.6 nao tem Connection.backup: a camada usa VACUUM INTO nele.
    sqldb.copiar_sqlite(banco, destino)


def criar(config, caminho_config, pasta_destino, agora=None, versao=""):
    """Grava a copia em pasta_destino e devolve (caminho, manifesto)."""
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
                  "modo": os.stat(banco).st_mode & 0o7777, "local": copia_banco}]
        for i, a in enumerate(arquivos):
            itens.append({"origem": a, "nome": "arquivos/%04d_%s" % (i, os.path.basename(a)),
                          "papel": "arquivo", "modo": os.stat(a).st_mode & 0o7777, "local": a})
        for item in itens:
            item["sha256"] = _sha256(item["local"])
            item["tamanho"] = os.path.getsize(item["local"])
        manifesto = {"formato": FORMATO, "criado": agora, "versao": versao,
                     "config": os.path.abspath(caminho_config),
                     "itens": [dict((k, v) for k, v in it.items() if k != "local")
                               for it in itens]}
        parcial = final + ".parcial"
        antigo = os.umask(0o077)
        try:
            with tarfile.open(parcial, "w:gz") as tar:
                dado = json.dumps(manifesto, indent=1, sort_keys=True).encode("utf-8")
                info = tarfile.TarInfo(MANIFESTO)
                info.size, info.mtime, info.mode = len(dado), int(agora), 0o600
                tar.addfile(info, io.BytesIO(dado))
                for it in itens:
                    # Entrada montada aqui: sem dono nem grupo do host na copia;
                    # o modo de origem fica no manifesto.
                    info = tarfile.TarInfo(it["nome"])
                    info.size, info.mtime, info.mode = it["tamanho"], int(agora), 0o600
                    with open(it["local"], "rb") as arq:
                        tar.addfile(info, arq)
        finally:
            os.umask(antigo)
        os.chmod(parcial, 0o600)
        os.rename(parcial, final)
    finally:
        shutil.rmtree(trabalho, ignore_errors=True)
    return final, manifesto


def _ler(arquivo):
    """Manifesto e conteudo de cada item, com o SHA-256 conferido."""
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
        conteudos = {}
        for it in manifesto.get("itens") or []:
            try:
                dado = ler_membro(tar, it["nome"])
            except (KeyError, ErroDeTar) as exc:
                raise ErroDeBackup("Item ausente ou invalido na copia: %s (%s)"
                                   % (it.get("nome"), exc))
            if hashlib.sha256(dado).hexdigest() != it.get("sha256"):
                raise ErroDeBackup("SHA-256 diferente do manifesto em %s (%s): copia "
                                   "corrompida ou alterada." % (it["nome"], it.get("origem")))
            origem = it.get("origem") or ""
            partes = origem.replace("\\", "/").split("/")
            if not os.path.isabs(origem) or ".." in partes:
                raise ErroDeBackup("Caminho de origem invalido no manifesto: %r" % origem)
            conteudos[it["nome"]] = dado
    return manifesto, conteudos


def conferir(arquivo):
    """Confere a copia sem gravar nada; devolve o manifesto."""
    return _ler(arquivo)[0]


def _destino(origem, raiz):
    if not raiz:
        return origem
    destino = os.path.join(raiz, os.path.splitdrive(origem)[1].lstrip("/\\"))
    base = os.path.realpath(raiz)
    if os.path.commonpath([base, os.path.realpath(destino)]) != base:
        raise ErroDeBackup("Destino fora da raiz de restauracao: %r" % origem)
    return destino


def restaurar(arquivo, raiz=None, forcar=False, agora=None):
    """
    Restaura a copia. raiz != None grava tudo debaixo dela (ensaio sem tocar no
    servidor). Devolve {"gravados": [...], "guardados": [...], "banco": {...}}.
    """
    agora = time.time() if agora is None else agora
    manifesto, conteudos = _ler(arquivo)
    destinos = [(it, _destino(it["origem"], raiz)) for it in manifesto["itens"]]
    existentes = [d for _it, d in destinos if os.path.exists(d)]
    if existentes and not forcar:
        raise ErroDeBackup("Ja existem %d arquivo(s) no destino (primeiro: %s). Use a opcao "
                           "de forcar: a versao atual de cada um fica guardada ao lado."
                           % (len(existentes), existentes[0]))
    sufixo = ".antes-restauracao-%s" % time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(agora))
    resultado = {"gravados": [], "guardados": [], "banco": None}
    for it, destino in destinos:
        os.makedirs(os.path.dirname(destino) or ".", exist_ok=True)
        if os.path.exists(destino):
            guarda = destino + sufixo
            os.rename(destino, guarda)
            resultado["guardados"].append(guarda)
        parcial = destino + ".parcial"
        if os.path.lexists(parcial):
            os.remove(parcial)
        gravar_exclusivo(parcial, conteudos[it["nome"]], it.get("modo") or 0o600)
        os.rename(parcial, destino)
        if _sha256(destino) != it["sha256"]:
            raise ErroDeBackup("SHA-256 diferente depois de gravar: %s" % destino)
        resultado["gravados"].append(destino)
        if it.get("papel") == "banco":
            resultado["banco"] = _conferir_banco(destino)
    return resultado


def _conferir_banco(caminho):
    integro, capturas = sqldb.conferir_sqlite(caminho)
    if integro != "ok":
        raise ErroDeBackup("Banco restaurado reprovou o integrity_check: %s" % integro)
    return {"caminho": caminho, "integrity_check": integro, "capturas": capturas}
