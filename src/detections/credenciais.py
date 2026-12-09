# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/credenciais.py
# DESCRIPTION: Acesso a credenciais guardadas em arquivo (C-040, a parte que
#              faltava): chave privada SSH de usuario e de host, chaveiro do
#              GnuPG e do GNOME, e banco de senhas do navegador, abertos na
#              janela por um programa que nao e o dono natural deles. A leitura
#              de /etc/shadow ja tinha regra propria; a de /proc/<pid>/mem entra
#              pelo sinal de acesso a memoria alheia (engine.py).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.core.findings import Finding, SEV_HIGH, SEV_MEDIUM, SRC_EBPF, CONF_PROBABLE
from src.detections._comum import (nome_do_programa, descricao_do_processo,
                                   programa_instalado)

META = {
    "nome": "credenciais",
    "versao": "1.0",
    "descricao": "Chave privada, chaveiro ou banco de senhas aberto por programa alheio",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "1.4.1",
    "emite": ["T1552.004", "T1555", "T1555.003"],
}

# (padrao do caminho, o que e, tecnica, severidade, programas que o abrem por oficio)
ALVOS = (
    (re.compile(r"/\.ssh/id_(rsa|dsa|ecdsa|ed25519)(_sk)?$"), "chave privada SSH de usuario",
     "T1552.004", SEV_HIGH, ("ssh", "ssh-add", "ssh-agent", "ssh-keygen", "scp", "sftp",
                             "git", "rsync")),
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


def detectar(contexto):
    achados = []
    for pid, no in (contexto.processos or {}).items():
        if not isinstance(no, dict):
            continue
        programa = nome_do_programa(no)
        # [AUD-131] Dono legitimo so pelo executavel instalado: "ssh" copiado
        # para /tmp ou rodando apagado nao passa pela lista.
        dono = programa_instalado(no)
        for arquivo in sorted(no.get("open_files") or []):
            for padrao, oque, tecnica, severidade, donos in ALVOS:
                if not padrao.search(arquivo) or (dono and dono in donos):
                    continue
                achados.append(Finding(
                    title="Credential file opened by %s: %s" % (programa or "?", oque),
                    severity=severidade, source=SRC_EBPF, category="credentials",
                    target=arquivo,
                    description=("A program that does not own this kind of credential "
                                 "opened it during the capture window. Collecting keys and "
                                 "saved passwords is the step before lateral movement."),
                    evidence={"pid": pid, "programa": programa, "arquivo": arquivo,
                              "processo": descricao_do_processo(pid, no),
                              "uid": no.get("uid")},
                    technique=tecnica, confidence=CONF_PROBABLE,
                    recommendation=("Treat the credential as exposed: rotate it and check "
                                    "where it was used after this moment.")))
    return achados
