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
                               CONF_CONFIRMED, CONF_HEURISTIC)
from src.core.linhas_de_texto import ate_o_nulo, campos_da_conta, linhas_de_contas
from src.detections._comum import NaoExecutado, caminho, ler_estado, gravar_estado

META = {
    "nome": "contas_e_chaves",
    "versao": "1.2",
    "descricao": "Conta criada, UID trocado e chave SSH acrescentada desde a captura anterior",
    "custo": "ocioso",
    "precisa": ["estado"],
    "motor_minimo": "1.4.1",
    "emite": ["T1136.001", "T1098.004"],
}

# [F-571] Until 2026-12-29: the first 2,000 accounts and the first 1 MB of each key file,
# with nothing saying so. TETO_ANTIGO recognizes the state such a capture left.
MAX_PASSWD = 64 * 1024 * 1024
MAX_CHAVES = 4 * 1024 * 1024
TETO_ANTIGO = 2000
MOTIVO_PASSWD = "contas de /etc/passwd lidas so ate %s bytes"
MOTIVO_ANTERIOR = "a captura anterior nao leu todas as contas: as criadas depois dela nao foram conferidas"
ARQUIVOS_DE_CHAVE = (".ssh/authorized_keys", ".ssh/authorized_keys2")
# [F-619] Lines of one file kept between captures; a file of 4 MB may have two million.
MAX_LINHAS_DE_CHAVE = 20000


def _a_conta_le(st, conta):
    """Whether the permission bits let the account read the file."""
    if conta is None or conta.get("uid") in (0, st.st_uid) or st.st_mode & stat.S_IROTH:
        return True
    return bool(conta.get("gid") == st.st_gid and st.st_mode & stat.S_IRGRP)


def ler_contas(contexto):
    """{nome: {"uid": int, "gid": int, "home": str}} do /etc/passwd."""
    try:
        with open(caminho(contexto, "/etc/passwd"), "r", errors="replace", newline="\n") as arq:
            texto = arq.read(MAX_PASSWD + 1)
    except OSError as exc:
        raise NaoExecutado("/etc/passwd ilegivel: %s" % exc)
    if len(texto) > MAX_PASSWD:
        contexto.limites.append((MOTIVO_PASSWD, [MAX_PASSWD]))
    contas = {}
    for linha in linhas_de_contas(texto[:MAX_PASSWD]):
        partes = campos_da_conta(linha)
        if partes and partes[0]:
            try:
                contas[partes[0]] = {"uid": int(partes[2]), "gid": int(partes[3]), "home": partes[5]}
            except ValueError:
                continue
    return contas


def ler_arquivo_comum(arquivo, teto, conta=None):
    """
    [AUD-133] Text of a file controlled by a local user, read as root:
    without following a symbolic link in the last component, without blocking
    on a FIFO and only if it is a regular file. None when it cannot be read that way.

    PARAMETER conta: {"uid", "gid"} of the account the file is read for. [F-631] O_NOFOLLOW
    looks only at the last name; with ~/.ssh as a link to the folder of another account,
    the file belongs to that one, and sshd, which reads it as the user, does not open it.
    """
    try:
        fd = os.open(arquivo, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not _a_conta_le(st, conta):
            return None
        with os.fdopen(fd, "rb") as arq:
            fd = None
            return arq.read(teto).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


def ler_chaves(contexto, home, conta=None):
    """{file: [key lines]} of the account authorized_keys (only those that exist)."""
    saida = {}
    for rel in ARQUIVOS_DE_CHAVE:
        arquivo = os.path.join(home or "/nonexistent", rel)
        pleno = caminho(contexto, arquivo)
        texto = ler_arquivo_comum(pleno, MAX_CHAVES, conta)
        if texto is None:
            continue
        try:
            if os.lstat(pleno).st_size > MAX_CHAVES and arquivo not in contexto.cortados:
                contexto.cortados.append(arquivo)
        except OSError:
            pass
        linhas = [l.strip() for l in ate_o_nulo(texto).split("\n")]
        linhas = [l for l in linhas if l and not l.startswith("#")]
        if len(linhas) > MAX_LINHAS_DE_CHAVE and arquivo not in contexto.cortados:
            contexto.cortados.append(arquivo)
        saida[arquivo] = sorted(hashlib.sha256(l.encode()).hexdigest()[:16] for l in linhas[:MAX_LINHAS_DE_CHAVE])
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


DESCRICAO_NAO_LIDAS = (
    "The previous capture did not read this file to its end, because it was above the limit of size or of lines. "
    "These keys may have been there already or may be new: there is no way to tell, so compare them with the ones "
    "the account should have.")


def detectar(contexto):
    contas = ler_contas(contexto)
    chaves = {}
    for nome, c in contas.items():
        if c["home"] and c["home"] not in ("/", "/nonexistent"):
            achado = ler_chaves(contexto, c["home"], c)
            if achado:
                chaves[nome] = achado
    anterior = ler_estado(contexto, "contas_e_chaves", {})
    gravar_estado(contexto, "contas_e_chaves", {"contas": contas, "chaves": chaves,
                                                "inteiro": not contexto.limites, "cortados": contexto.cortados})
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
    # What the previous capture did not read is not new.
    leu_todas = anterior.get("inteiro", len(antes_contas) < TETO_ANTIGO)
    if not leu_todas:
        contexto.limites.append((MOTIVO_ANTERIOR, []))
    for nome, c in sorted(contas.items()):
        velho = antes_contas.get(nome)
        if velho is None and not leu_todas:
            continue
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
    cortados = set(_por_arquivo(contexto, {"": dict.fromkeys(anterior.get("cortados") or [], ())}))
    for arquivo, (nomes, linhas) in sorted(_por_arquivo(contexto, chaves).items()):
        if not leu_todas and not any(n in antes_contas for n in nomes):
            continue
        novas = sorted(linhas - velhas.get(arquivo, ((), set()))[1])
        if novas and arquivo in cortados:
            # [F-622] The owner of the file makes it pass the ceiling, adds a key and cuts it back.
            achados.append(Finding(
                title="SSH keys that the previous capture did not read in %s" % arquivo,
                severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="accounts", target=arquivo,
                description=DESCRICAO_NAO_LIDAS,
                evidence={"conta": ", ".join(nomes), "chaves_nao_lidas_antes": len(novas),
                          "impressoes_curtas": novas[:10]},
                technique="T1098.004", confidence=CONF_HEURISTIC))
        elif novas:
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
