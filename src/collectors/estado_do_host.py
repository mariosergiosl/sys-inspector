# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/estado_do_host.py
# DESCRIPTION: Host state that a reference machine is compared on (C-049): enabled
#              systemd units, local accounts (no password field) and scheduled
#              tasks (cron files with their SHA-256).
#
# WHY: Measured on 2026-12-22 with two equal copies of Leap 15.6: packages and
#      listening ports compare without noise, but the running services differ
#      only by the moment of the capture (rsyslog had not started yet on one).
#      The enabled units do not depend on that moment. Accounts and scheduled
#      tasks were not collected at all: the added account only showed as a
#      finding against the previous capture of the same host. Everything here is
#      read from files, with no command and no network, and stays small.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import glob
import hashlib
import os

from src.core.linhas_de_texto import campos_da_conta, linhas_de_contas

# [F-571] Until 2026-12-29 the ceilings were 2,000 items and 1 MB per file, with nothing
# saying when one cut: the account after them did not differ from the reference. Measured
# that day on nine hosts: up to 36 accounts and tasks of up to 18 KB.
MAX_ITENS = 10000
MAX_ARQUIVO = 64 * 1024 * 1024
MOTIVO_ITENS = "estado do host cortado em %s itens: %s"
ARQUIVOS_DE_TAREFA = ("etc/crontab", "etc/anacrontab", "etc/cron.d/*", "etc/cron.hourly/*", "etc/cron.daily/*",
                      "etc/cron.weekly/*", "etc/cron.monthly/*", "var/spool/cron/*", "var/spool/cron/tabs/*",
                      "var/spool/cron/crontabs/*", "var/spool/at/*", "var/spool/atjobs/*",
                      "var/spool/cron/atjobs/*")


def _caminho(raiz, rel):
    return os.path.join(raiz, rel)


def _anota_ilegivel(raiz, rel, nao_lidas):
    """[F-565] Notes in nao_lidas a folder that exists and cannot be listed: glob says nothing about it."""
    try:
        os.listdir(_caminho(raiz, rel))
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError:
        if nao_lidas is not None and "/" + rel not in nao_lidas:
            nao_lidas.append("/" + rel)


def servicos_habilitados(raiz="/", nao_lidas=None):
    """Names of the units linked in a *.wants or *.requires folder of /etc/systemd/system."""
    nomes = set()
    _anota_ilegivel(raiz, "etc/systemd/system", nao_lidas)
    for pasta in glob.glob(_caminho(raiz, "etc/systemd/system/*.wants")) + \
            glob.glob(_caminho(raiz, "etc/systemd/system/*.requires")):
        try:
            for nome in os.listdir(pasta):
                if "." in nome:
                    nomes.add(nome)
        except OSError:
            _anota_ilegivel(raiz, "etc/systemd/system/" + os.path.basename(pasta), nao_lidas)
            continue
    return sorted(nomes)


def contas(raiz="/"):
    """Local accounts from /etc/passwd: name, uid, gid, home and shell. The password field is never read out."""
    saida = []
    try:
        with open(_caminho(raiz, "etc/passwd"), "r", encoding="utf-8", errors="replace", newline="\n") as arq:
            for linha in linhas_de_contas(arq.read()):
                partes = campos_da_conta(linha)
                if not partes or not partes[0] or partes[0].startswith(("+", "-")):
                    continue
                try:
                    uid, gid = int(partes[2]), int(partes[3])
                except ValueError:
                    continue
                saida.append({"nome": partes[0], "uid": uid, "gid": gid, "home": partes[5], "shell": partes[6]})
    except (IOError, OSError):
        return None
    # The accounts with the powers of root first: a cut leaves out the others.
    return sorted(saida, key=lambda c: c["uid"] != 0)


def _sha256(caminho):
    h = hashlib.sha256()
    lidos = 0
    with open(caminho, "rb") as arq:
        while True:
            bloco = arq.read(65536)
            if not bloco:
                break
            lidos += len(bloco)
            if lidos > MAX_ARQUIVO:
                return None
            h.update(bloco)
    return h.hexdigest()


def tarefas(raiz="/", nao_lidas=None, cortados=None):
    """
    Cron and at files with their SHA-256 (content is not copied: it may hold secrets),
    those of root first. A file above MAX_ARQUIVO goes without the SHA-256 and in cortados.
    """
    saida = []
    raiz_abs = os.path.abspath(raiz)
    for padrao in ARQUIVOS_DE_TAREFA:
        if padrao.endswith("/*"):
            _anota_ilegivel(raiz, padrao[:-2], nao_lidas)
        for caminho in sorted(glob.glob(_caminho(raiz, padrao))):
            if not os.path.isfile(caminho) or os.path.islink(caminho):
                continue
            rel = "/" + os.path.relpath(os.path.abspath(caminho), raiz_abs).replace(os.sep, "/")
            try:
                dono, digest = os.stat(caminho).st_uid, _sha256(caminho)
            except FileNotFoundError:
                continue            # the task ran, or was removed, after the folder was listed
            except (IOError, OSError):
                dono, digest = 0, None
            if digest is None and cortados is not None:
                cortados.append(rel)
            saida.append((dono != 0, {"arquivo": rel, "sha256": digest}))
    return [t for _comum, t in sorted(saida, key=lambda x: x[0])]


def coletar_estado(raiz="/", limites=None, cortados=None):
    """
    Block "estado_do_host" of the capture; each part None when unreadable. "nao_lidas"
    names, per part, the folders that could not be listed: the comparison does not take
    what was in them as removed. "cortes" names the parts above MAX_ITENS, and
    "fontes_de_tarefa" the places read, which an older reference may not have read.

    PARAMETER limites, cortados: lists for the outcome (desfecho_da_leitura).
    """
    servicos, agendadas = [], []
    bloco = {"servicos_habilitados": servicos_habilitados(raiz, servicos), "contas": contas(raiz),
             "tarefas": tarefas(raiz, agendadas, cortados), "fontes_de_tarefa": list(ARQUIVOS_DE_TAREFA)}
    cortes = [p for p in ("servicos_habilitados", "contas", "tarefas") if len(bloco[p] or []) > MAX_ITENS]
    for parte in cortes:
        bloco[parte] = bloco[parte][:MAX_ITENS]
    if cortes:
        bloco["cortes"] = cortes
        if limites is not None:
            limites.append((MOTIVO_ITENS, [MAX_ITENS, ", ".join(cortes)]))
    nao_lidas = dict((k, v) for k, v in (("servicos_habilitados", servicos), ("tarefas", agendadas)) if v)
    if nao_lidas:
        bloco["nao_lidas"] = nao_lidas
    return bloco
