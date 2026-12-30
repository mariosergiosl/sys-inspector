# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/execucao_na_memoria.py
# DESCRIPTION: Program that runs only from memory (C-213, T1620): the executable is
#              an anonymous memory file (memfd_create), with nothing on disk. The
#              process already had a mark and a score; as a finding it is listed,
#              alerts and starts the escalation.
#
#              runc and crun copy themselves to memory before entering a container;
#              with the same content as the installed one, they are left out.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

from src.core.findings import (Finding, SEV_HIGH, SRC_HEURISTIC, CONF_CONFIRMED, make_referral)
from src.detections._comum import caminho, root_primeiro
from src.detections.utilitario_renomeado import _sha256

META = {
    "nome": "execucao_na_memoria",
    "versao": "1.0",
    "descricao": "Programa executado so da memoria, sem arquivo em disco",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1620"],
}

# Installed programs that run from a memory copy of themselves.
COPIAS_CONHECIDAS = ("/usr/bin/runc", "/usr/sbin/runc", "/usr/bin/crun", "/usr/lib/cri-o-runc/sbin/runc",
                     "/usr/local/bin/runc", "/usr/local/sbin/runc", "/usr/libexec/crio/runc")


# A bigger program in memory is reported all the same, without the SHA-256.
MIB = 1024 * 1024
MAX_BYTES = 64 * MIB
MAX_POR_USUARIO = 256 * MIB      # read in one capture for the programs of one user
MOTIVO_SEM_SHA = "%s programas em memoria sem o SHA-256: a leitura passou de %s MiB por usuario"


def _resumo(arquivo):
    try:
        return _sha256(arquivo, MAX_BYTES)
    except OSError:
        return None


def _cabe(contexto, no, arquivo):
    """[F-617] Whether this file still fits in what the capture reads for the user."""
    try:
        tamanho = os.stat(arquivo).st_size
    except OSError:
        return True       # gone: there is nothing to read
    if tamanho > MAX_BYTES:
        return True       # not read, see _resumo
    return contexto.tetos.cabe("programa em memoria", _uid(no), tamanho, total=MAX_POR_USUARIO)


def _uid(no):
    try:
        return int(no.get("uid"))
    except (TypeError, ValueError):
        return None


def detectar(contexto):
    achados, conhecidos, sem_sha = [], None, 0
    for pid, no in root_primeiro(contexto.processos):
        if not no.get("exe_memfd") or no.get("exited"):
            continue
        arquivo, sha = caminho(contexto, "/proc", str(pid), "exe"), None
        if _cabe(contexto, no, arquivo):
            sha = _resumo(arquivo)
        else:
            sem_sha += 1
        if sha:
            if conhecidos is None:
                conhecidos = set(filter(None, (_resumo(caminho(contexto, c)) for c in COPIAS_CONHECIDAS
                                               if os.path.exists(caminho(contexto, c)))))
            if sha in conhecidos:
                continue
        nome = (no.get("exe_path") or "/memfd:")[len("/memfd:"):] or "?"
        achados.append(Finding(
            title="Program running only from memory: %s" % nome,
            severity=SEV_HIGH, source=SRC_HEURISTIC, category="process",
            target="pid %s (%s)" % (pid, (no.get("cmd") or nome)[:120]),
            description=("The executable of this process is an anonymous memory file: there is nothing "
                         "on disk to examine, and what is running is lost when the process ends."),
            evidence=dict((k, v) for k, v in (
                ("pid", pid), ("nome_do_arquivo_na_memoria", nome), ("sha256", sha),
                ("tamanho", no.get("exe_size")), ("ppid", no.get("ppid")), ("uid", no.get("uid"))) if v is not None),
            technique="T1620", confidence=CONF_CONFIRMED,
            recommendation=("Copy the program from /proc/<pid>/exe before ending the process: it is the "
                            "only copy. Then look for whoever loaded it, starting with the parent "
                            "process."),
            referral=make_referral(
                "Copia de /proc/<pid>/exe e da memoria do processo",
                "nao ha arquivo em disco: a copia se perde com o fim do processo",
                "pid %s" % pid)))
    if sem_sha:
        contexto.limites.append((MOTIVO_SEM_SHA, [sem_sha, MAX_POR_USUARIO // MIB]))
    return achados
