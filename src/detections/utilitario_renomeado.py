# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/utilitario_renomeado.py
# DESCRIPTION: Utilitario do sistema copiado com outro nome e executado de fora
#              dos diretorios de programa (T1036.003, Masquerading: Rename
#              System Utilities). O executavel de cada processo que roda fora
#              de /usr/bin, /bin e afins e comparado, pelo tamanho e depois
#              pelo SHA-256, com os binarios do sistema; conteudo identico com
#              nome diferente e o achado. Conteudo identico e fato medido, por
#              isso a confianca e confirmada.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import os
import stat

from src.core.findings import Finding, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED, make_referral
from src.detections._comum import (caminho, descricao_do_processo, DIRS_DE_PROGRAMA_INSTALADO)

META = {
    "nome": "utilitario_renomeado",
    "versao": "1.0",
    "descricao": "Binario do sistema copiado com outro nome e executado fora dos diretorios "
                 "de programa",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1036.003"],
}

# Onde ficam os utilitarios que se comparam com o executavel do processo.
DIRS_DO_SISTEMA = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
# Tetos: binario maior que isso nao e lido, e por tamanho no maximo tantos
# candidatos sao comparados por hash (o custo fica limitado em qualquer host).
MAX_BYTES = 64 * 1024 * 1024
MAX_CANDIDATOS = 8


def _sha256(arquivo):
    """
    [AUD-204] Abre sem bloquear (FIFO nao trava), confere no descritor aberto
    que e arquivo regular (sem janela entre stat e open) e le no maximo
    MAX_BYTES. Levanta OSError fora disso.
    """
    fd = os.open(arquivo, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("nao e arquivo regular: %s" % arquivo)
        if st.st_size > MAX_BYTES:
            raise OSError("maior que %d bytes: %s" % (MAX_BYTES, arquivo))
        h, lidos = hashlib.sha256(), 0
        with os.fdopen(fd, "rb") as arq:
            fd = None
            while lidos < MAX_BYTES:
                bloco = arq.read(min(1024 * 1024, MAX_BYTES - lidos))
                if not bloco:
                    break
                h.update(bloco)
                lidos += len(bloco)
            if arq.read(1):
                raise OSError("cresceu alem de %d bytes: %s" % (MAX_BYTES, arquivo))
        return h.hexdigest()
    finally:
        if fd is not None:
            os.close(fd)


def indice_do_sistema(contexto):
    """{tamanho: [caminho no host]} dos binarios regulares dos DIRS_DO_SISTEMA."""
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
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > MAX_BYTES:
                continue
            # /bin pode ser link para /usr/bin: o mesmo arquivo entra uma vez.
            chave = (st.st_dev, st.st_ino)
            if chave in vistos:
                continue
            vistos.add(chave)
            indice.setdefault(st.st_size, []).append((pasta + "/" + nome, arquivo))
    return indice


def _executavel(contexto, pid, no):
    """(caminho exibido, caminho para ler) do executavel do processo, ou None."""
    exe = (no.get("exe_path") or "").replace(" (deleted)", "")
    pelo_proc = caminho(contexto, "/proc", str(pid), "exe")
    if os.path.exists(pelo_proc):
        return exe or pelo_proc, pelo_proc
    if exe and os.path.exists(caminho(contexto, exe)):
        return exe, caminho(contexto, exe)
    return None


def detectar(contexto):
    achados = []
    indice, hashes = None, {}
    for pid, no in (contexto.processos or {}).items():
        if not isinstance(no, dict) or no.get("exited"):
            continue
        exe = (no.get("exe_path") or "").replace(" (deleted)", "")
        if not exe or exe.startswith(DIRS_DE_PROGRAMA_INSTALADO):
            continue
        alvo = _executavel(contexto, pid, no)
        if alvo is None:
            continue
        exibido, ler = alvo
        try:
            tamanho = os.stat(ler).st_size
        except OSError:
            continue
        if not tamanho or tamanho > MAX_BYTES:
            continue
        if indice is None:
            indice = indice_do_sistema(contexto)
        candidatos = indice.get(tamanho) or []
        if not candidatos:
            continue
        try:
            proprio = _sha256(ler)
        except OSError:
            continue
        nome = os.path.basename(exe)
        for mostrado, arquivo in candidatos[:MAX_CANDIDATOS]:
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
    return achados
