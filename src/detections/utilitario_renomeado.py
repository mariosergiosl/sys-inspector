# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/utilitario_renomeado.py
# DESCRIPTION: System utility copied under another name and run from outside
#              the program folders (T1036.003, Masquerading: Rename
#              System Utilities). The executable of each process running outside
#              /usr/bin, /bin and the like is compared, by size and then
#              by SHA-256, with the system binaries; identical content with a
#              different name is the finding. Identical content is a measured fact,
#              so the confidence is confirmed.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import os
import stat
import time

from src.core.findings import Finding, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED, make_referral
from src.detections._comum import caminho, descricao_do_processo, DIRS_DE_PROGRAMA_INSTALADO, root_primeiro

META = {
    "nome": "utilitario_renomeado",
    "versao": "1.2",
    "descricao": "Binario do sistema copiado com outro nome e executado fora dos diretorios "
                 "de programa",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1036.003"],
}

# Where the utilities compared with the process executable live.
DIRS_DO_SISTEMA = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
# Ceilings: the size of the binary and the time of the whole module. [F-501] Eight
# candidates per size missed a renamed copy: Debian has 20 utilities with the same size.
# [F-571] And a total of 64 MB read, with binaries above it left out, missed others with
# nothing saying so; only files of the same size are read, so the time limit is enough.
MAX_BYTES = 1024 * 1024 * 1024
TETO_S = 30.0
TETO_POR_USUARIO_S = 10.0
MOTIVO_USUARIO = "%s programas sem comparar com os utilitarios do sistema: limite de %s segundos por usuario"
MOTIVO_TEMPO = "a procura de utilitarios renomeados parou no limite de %s segundos"


def _sha256(arquivo, teto=None):
    """
    [AUD-204] Opens without blocking (a FIFO does not hang), checks on the open
    descriptor that it is a regular file (no window between stat and open) and reads
    at most the ceiling. Raises OSError otherwise.
    """
    teto = MAX_BYTES if teto is None else teto
    fd = os.open(arquivo, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("nao e arquivo regular: %s" % arquivo)
        if st.st_size > teto:
            raise OSError("maior que %d bytes: %s" % (teto, arquivo))
        h, lidos = hashlib.sha256(), 0
        with os.fdopen(fd, "rb") as arq:
            fd = None
            while lidos < teto:
                bloco = arq.read(min(1024 * 1024, teto - lidos))
                if not bloco:
                    break
                h.update(bloco)
                lidos += len(bloco)
            if arq.read(1):
                raise OSError("cresceu alem de %d bytes: %s" % (teto, arquivo))
        return h.hexdigest()
    finally:
        if fd is not None:
            os.close(fd)


def indice_do_sistema(contexto):
    """{size: [host path]} of the regular binaries of DIRS_DO_SISTEMA."""
    indice, vistos = {}, set()
    for pasta in DIRS_DO_SISTEMA:
        real = caminho(contexto, pasta)
        try:
            nomes = os.listdir(real)
        except OSError:
            continue
        for nome in nomes:
            arquivo = os.path.join(real, nome)
            try:
                st = os.stat(arquivo)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                continue
            # /bin may be a link to /usr/bin: the same file is counted once.
            chave = (st.st_dev, st.st_ino)
            if chave in vistos:
                continue
            vistos.add(chave)
            indice.setdefault(st.st_size, []).append((pasta + "/" + nome, arquivo))
    return indice


def _executavel(contexto, pid, no):
    """(displayed path, path to read) of the process executable, or None."""
    exe = (no.get("exe_path") or "").replace(" (deleted)", "")
    pelo_proc = caminho(contexto, "/proc", str(pid), "exe")
    if os.path.exists(pelo_proc):
        return exe or pelo_proc, pelo_proc
    if exe and os.path.exists(caminho(contexto, exe)):
        return exe, caminho(contexto, exe)
    return None


def detectar(contexto):
    achados = []
    indice, hashes, prazo = None, {}, time.time() + TETO_S
    # [F-623] The hash of each file once, whatever the number of processes that run it, and a
    # part of the time for each common user.
    proprios, gasto, fora = {}, {}, 0
    for pid, no in root_primeiro(contexto.processos):
        if no.get("exited"):
            continue
        exe = (no.get("exe_path") or "").replace(" (deleted)", "")
        if not exe or exe.startswith(DIRS_DE_PROGRAMA_INSTALADO):
            continue
        alvo = _executavel(contexto, pid, no)
        if alvo is None:
            continue
        exibido, ler = alvo
        try:
            st = os.stat(ler)
        except OSError:
            continue
        tamanho, marca = st.st_size, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if not tamanho:
            continue
        if indice is None:
            indice = indice_do_sistema(contexto)
        candidatos = indice.get(tamanho) or []
        if not candidatos:
            continue
        if tamanho > MAX_BYTES:
            contexto.cortados.append(exe)
            continue
        if time.time() > prazo:
            contexto.limites.append((MOTIVO_TEMPO, ["%g" % TETO_S]))
            break
        if marca not in proprios:
            dono = contexto.tetos.dono(no.get("uid"))
            if dono != 0 and gasto.get(dono, 0.0) > TETO_POR_USUARIO_S:
                fora += 1
                continue
            inicio = time.time()
            try:
                proprios[marca] = _sha256(ler)
            except OSError:
                proprios[marca] = None
            gasto[dono] = gasto.get(dono, 0.0) + time.time() - inicio
        proprio = proprios[marca]
        if proprio is None:
            continue
        nome = os.path.basename(exe)
        for mostrado, arquivo in candidatos:
            if arquivo not in hashes:
                try:
                    hashes[arquivo] = _sha256(arquivo)
                except OSError:
                    hashes[arquivo] = None
            if hashes[arquivo] != proprio or os.path.basename(mostrado) == nome:
                continue
            achados.append(Finding(
                title="System utility %s running renamed as %s" % (os.path.basename(mostrado),
                                                                   nome),
                severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="process",
                target=descricao_do_processo(pid, no),
                description=("The executable of this process has the same content (SHA-256) "
                             "as a system utility, but another name and another directory. "
                             "Renaming a system tool hides what is running from lists and "
                             "rules that look at the name."),
                evidence={"pid": pid, "executavel": exibido, "original": mostrado,
                          "sha256": proprio, "ppid": no.get("ppid"), "uid": no.get("uid")},
                technique="T1036.003", confidence=CONF_CONFIRMED,
                recommendation=("Find who copied the file (parent process, shell history, "
                                "file times) and what the renamed copy is used for."),
                referral=make_referral(
                    "Copia do executavel renomeado e da linha do tempo do diretorio",
                    "o nome e o diretorio da copia dizem a intencao de quem a criou",
                    "pid %s" % pid)))
            break
    if fora:
        contexto.limites.append((MOTIVO_USUARIO, [fora, "%g" % TETO_POR_USUARIO_S]))
    return achados
