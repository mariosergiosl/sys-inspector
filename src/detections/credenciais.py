# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/credenciais.py
# DESCRIPTION: Access to credentials stored in files (C-040, the missing
#              part): user and host SSH private keys, the GnuPG and GNOME
#              keyrings, and the browser password database, opened during the
#              window by a program that is not their natural owner. Reading
#              /etc/shadow already had its own rule; reading /proc/<pid>/mem comes
#              in through the foreign memory access signal (engine.py).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.core.findings import Finding, SEV_HIGH, SEV_LOW, SEV_MEDIUM, SRC_EBPF, CONF_PROBABLE
from src.core.linhas_de_texto import campos_da_conta, linhas_de_contas
from src.detections._comum import (PASTAS_INSEGURAS, caminho, nome_do_programa, descricao_do_processo,
                                   pode_ler, programa_instalado)

META = {
    "nome": "credenciais",
    "versao": "1.1",
    "descricao": "Chave privada, chaveiro ou banco de senhas aberto por programa alheio",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "1.4.1",
    "emite": ["T1552.004", "T1555", "T1555.003"],
}

# [F-621] scp, sftp, rsync and git are not owners of the SSH key: they start ssh, which reads
# it. One of them with the key open is copying it.
# (path pattern, what it is, technique, severity, programs that open it by trade)
ALVOS = (
    (re.compile(r"/\.ssh/id_(rsa|dsa|ecdsa|ed25519)(_sk)?$"), "chave privada SSH de usuario",
     "T1552.004", SEV_HIGH, ("ssh", "ssh-add", "ssh-agent", "ssh-keygen")),
    (re.compile(r"^/etc/ssh/ssh_host_\w+_key$"), "chave privada SSH do host", "T1552.004",
     SEV_HIGH, ("sshd", "sshd-session", "sshd-auth", "ssh-keygen", "ssh-keysign")),
    (re.compile(r"/\.gnupg/(private-keys-v1\.d/|secring\.gpg$)"), "chaveiro privado do GnuPG",
     "T1552.004", SEV_HIGH, ("gpg", "gpg2", "gpg-agent", "gpgsm")),
    (re.compile(r"/\.local/share/keyrings/"), "chaveiro do GNOME", "T1555", SEV_MEDIUM,
     ("gnome-keyring-d", "gnome-keyring-daemon", "seahorse")),
    (re.compile(r"/(Login Data|logins\.json|key[34]\.db)$"), "banco de senhas do navegador",
     "T1555.003", SEV_MEDIUM, ("firefox", "firefox-bin", "chrome", "chromium", "brave",
                               "msedge")),
)


DESCRICAO = (
    "A program that does not own this kind of credential opened it during the capture window. Collecting keys and "
    "saved passwords is the step before lateral movement.")
DESCRICAO_TENTATIVA = (
    "A program that does not own this kind of credential asked to open it during the capture window, and has no "
    "permission to read the file. The credential was not read; the attempt says what the program was looking for.")
MAX_NA_EVIDENCIA = 20


def _pastas_de_contas(contexto):
    """Home folders of the accounts of the host, with the final slash."""
    pastas = {"/root/", "/home/"}
    try:
        with open(caminho(contexto, "/etc/passwd"), "r", errors="replace", newline="\n") as arq:
            for linha in linhas_de_contas(arq.read()):
                partes = campos_da_conta(linha)
                if partes and partes[5].startswith("/") and partes[5].strip("/"):
                    pastas.add(partes[5].rstrip("/") + "/")
    except OSError:
        pass
    return tuple(p for p in pastas if not (p + "x").startswith(PASTAS_INSEGURAS))


def _gravidade(arquivo, severidade, recusado, pastas):
    """
    [F-613] A refused opening is at most Medium. [F-632] So is a file with the name of a
    credential outside the home folder of an account: anyone creates one.
    """
    if recusado or not (arquivo.startswith("/etc/") or arquivo.startswith(pastas)):
        return SEV_MEDIUM if severidade == SEV_HIGH else SEV_LOW
    return severidade


def detectar(contexto):
    achados, pastas = [], None
    for pid, no in (contexto.processos or {}).items():
        if not isinstance(no, dict):
            continue
        programa = nome_do_programa(no)
        # [AUD-131] Legitimate owner only through the installed executable: "ssh"
        # copied to /tmp or running deleted does not pass the list.
        dono = programa_instalado(no)
        grupos = {}
        for arquivo in sorted(no.get("open_files") or []):
            for padrao, oque, tecnica, severidade, donos in ALVOS:
                if not padrao.search(arquivo) or (dono and dono in donos):
                    continue
                pastas = pastas or _pastas_de_contas(contexto)
                leitura = pode_ler(contexto, pid, no, arquivo)
                chave = (oque, tecnica, _gravidade(arquivo, severidade, leitura is False, pastas), leitura is False)
                grupos.setdefault(chave, []).append(arquivo)
        for (oque, tecnica, severidade, recusado), arquivos in grupos.items():
            achados.append(Finding(
                title=("Attempt to open a credential file by %s: %s" if recusado
                       else "Credential file opened by %s: %s") % (programa or "?", oque),
                severity=severidade, source=SRC_EBPF, category="credentials",
                target=arquivos[0] + (" (+%d)" % (len(arquivos) - 1) if len(arquivos) > 1 else ""),
                description=DESCRICAO_TENTATIVA if recusado else DESCRICAO,
                evidence={"pid": pid, "programa": programa, "arquivo": arquivos[0],
                          "arquivos": arquivos[:MAX_NA_EVIDENCIA], "total": len(arquivos),
                          "processo": descricao_do_processo(pid, no), "sem_permissao": recusado,
                          "uid": no.get("uid")},
                technique=tecnica, confidence=CONF_PROBABLE,
                recommendation=("Find who started the program and what else it tried to read." if recusado else
                                "Treat the credential as exposed: rotate it and check "
                                "where it was used after this moment.")))
    return achados
