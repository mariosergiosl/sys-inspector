# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/contas_e_chaves.py
# DESCRIPTION: New account and added SSH key (C-041, the missing part:
#              duplicate UID 0 already had a rule). Compares /etc/passwd and the
#              authorized_keys of each account with what the agent saw in the
#              previous capture, kept in the state folder. The first capture is
#              the baseline and says so.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import os
import stat

from src.core.findings import (Finding, SEV_HIGH, SEV_INFO, SEV_MEDIUM, SRC_HEURISTIC,
                               CONF_CONFIRMED)
from src.detections._comum import NaoExecutado, caminho, ler_estado, gravar_estado

META = {
    "nome": "contas_e_chaves",
    "versao": "1.1",
    "descricao": "Conta criada, UID trocado e chave SSH acrescentada desde a captura anterior",
    "custo": "ocioso",
    "precisa": ["estado"],
    "motor_minimo": "1.4.1",
    "emite": ["T1136.001", "T1098.004"],
}

MAX_CONTAS = 2000
ARQUIVOS_DE_CHAVE = (".ssh/authorized_keys", ".ssh/authorized_keys2")


def ler_contas(contexto):
    """{nome: {"uid": int, "home": str}} do /etc/passwd."""
    try:
        with open(caminho(contexto, "/etc/passwd"), "r", errors="replace") as arq:
            linhas = arq.read(4 * 1024 * 1024).splitlines()
    except OSError as exc:
        raise NaoExecutado("/etc/passwd ilegivel: %s" % exc)
    contas = {}
    for linha in linhas[:MAX_CONTAS]:
        partes = linha.split(":")
        if len(partes) >= 7 and partes[0] and not partes[0].startswith("#"):
            try:
                contas[partes[0]] = {"uid": int(partes[2]), "home": partes[5]}
            except ValueError:
                continue
    return contas


def ler_arquivo_comum(arquivo, teto):
    """
    [AUD-133] Text of a file controlled by a local user, read as root:
    without following a symbolic link in the last component, without blocking
    on a FIFO and only if it is a regular file. None when it cannot be read that way.
    """
    try:
        fd = os.open(arquivo, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as arq:
            fd = None
            return arq.read(teto).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


def ler_chaves(contexto, home):
    """{file: [key lines]} of the account authorized_keys (only those that exist)."""
    saida = {}
    for rel in ARQUIVOS_DE_CHAVE:
        arquivo = os.path.join(home or "/nonexistent", rel)
        texto = ler_arquivo_comum(caminho(contexto, arquivo), 1024 * 1024)
        if texto is None:
            continue
        linhas = [l.strip() for l in texto.splitlines()]
        saida[arquivo] = sorted(hashlib.sha256(l.encode()).hexdigest()[:16]
                                for l in linhas if l and not l.startswith("#"))
    return saida


def _por_arquivo(contexto, chaves):
    """{file: (accounts, keys)}: each file once, by its canonical path inside the root."""
    raiz = os.path.realpath(caminho(contexto, "/"))
    saida = {}
    for nome, arquivos in sorted(chaves.items()):
        for arquivo, linhas in arquivos.items():
            pleno = os.path.realpath(caminho(contexto, arquivo))
            # [AUD-312] A sibling folder that starts with the root name (/r and /r2) is outside it.
            dentro = os.path.join("/", os.path.relpath(pleno, raiz)) \
                if os.path.commonpath([pleno, raiz]) == raiz else arquivo
            nomes, todas = saida.setdefault(dentro, ([], set()))
            nomes.append(nome)
            todas.update(linhas)
    return saida


def detectar(contexto):
    contas = ler_contas(contexto)
    chaves = {}
    for nome, c in contas.items():
        if c["home"] and c["home"] not in ("/", "/nonexistent"):
            achado = ler_chaves(contexto, c["home"])
            if achado:
                chaves[nome] = achado
    anterior = ler_estado(contexto, "contas_e_chaves", {})
    gravar_estado(contexto, "contas_e_chaves", {"contas": contas, "chaves": chaves})
    if not anterior:
        return [Finding(
            title="Account and SSH key baseline recorded", severity=SEV_INFO,
            source=SRC_HEURISTIC, category="accounts", target="/etc/passwd",
            description=("First capture with this check: the accounts and authorized_keys "
                         "seen now are the baseline; the next captures report what changes."),
            evidence={"contas": len(contas), "contas_com_chave": len(chaves)},
            confidence=CONF_CONFIRMED)]
    achados = []
    antes_contas = anterior.get("contas") or {}
    for nome, c in sorted(contas.items()):
        velho = antes_contas.get(nome)
        if velho is None:
            achados.append(Finding(
                title="Account created since the previous capture: %s" % nome,
                severity=SEV_HIGH if c["uid"] == 0 else SEV_MEDIUM, source=SRC_HEURISTIC,
                category="accounts", target=nome,
                description=("The account did not exist in the previous capture. A local "
                             "account created outside the provisioning process is a way back "
                             "into the host."),
                evidence={"uid": c["uid"], "home": c["home"]}, technique="T1136.001",
                confidence=CONF_CONFIRMED))
        elif velho.get("uid") != c["uid"] and c["uid"] == 0:
            achados.append(Finding(
                title="Account turned into UID 0 since the previous capture: %s" % nome,
                severity=SEV_HIGH, source=SRC_HEURISTIC, category="accounts", target=nome,
                description="The account now has the UID of root.",
                evidence={"uid_antes": velho.get("uid"), "uid_agora": 0},
                technique="T1136.001", confidence=CONF_CONFIRMED))
    # [F-517] Compared by FILE, not by account: two accounts with the same home share the
    # file, and an account created over an existing home adds no key to it.
    velhas = _por_arquivo(contexto, anterior.get("chaves") or {})
    for arquivo, (nomes, linhas) in sorted(_por_arquivo(contexto, chaves).items()):
        novas = sorted(linhas - velhas.get(arquivo, ((), set()))[1])
        if novas:
            achados.append(Finding(
                title="SSH key added to %s" % arquivo,
                severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="accounts",
                target=arquivo,
                description=("authorized_keys gained keys since the previous capture: "
                             "whoever holds the matching private key logs in as %s." % ", ".join(nomes)),
                evidence={"conta": ", ".join(nomes), "chaves_novas": len(novas),
                          "impressoes_curtas": novas[:10]},
                technique="T1098.004", confidence=CONF_CONFIRMED))
    return achados
