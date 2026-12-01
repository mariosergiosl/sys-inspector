# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/detections/shell_reverso.py
# DESCRIPTION: Shell reverso (C-039): um interpretador de comandos cuja entrada
#              ou saida padrao e um socket. E a forma de `bash -i >& /dev/tcp/..`,
#              `nc -e /bin/sh`, `socat exec:sh` e do shell aberto por um
#              servico explorado: o shell fala com a rede em vez de um terminal.
#              Sinal medido no /proc do host no instante da captura (os
#              descritores 0, 1 e 2 apontam para "socket:[inode]").
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

from src.core.findings import Finding, SEV_HIGH, SRC_HEURISTIC, CONF_PROBABLE, make_referral
from src.detections._comum import caminho, nome_do_programa, descricao_do_processo

META = {
    "nome": "shell_reverso",
    "versao": "1.0",
    "descricao": "Interpretador de comandos com entrada ou saida padrao num socket",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "1.4.1",
    "emite": ["T1059.004"],
}

SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "tcsh", "csh",
                    "busybox", "rbash"))


def descritores_em_socket(contexto, pid):
    """{fd: alvo} dos descritores 0, 1 e 2 que apontam para socket."""
    saida = {}
    for fd in ("0", "1", "2"):
        try:
            alvo = os.readlink(caminho(contexto, "/proc", str(pid), "fd", fd))
        except OSError:
            continue
        if alvo.startswith("socket:"):
            saida[fd] = alvo
    return saida


def detectar(contexto):
    achados = []
    for pid, no in (contexto.processos or {}).items():
        if not isinstance(no, dict) or no.get("exited"):
            continue
        programa = nome_do_programa(no)
        if programa not in SHELLS:
            continue
        sockets = descritores_em_socket(contexto, pid)
        # Entrada E saida no socket: um shell interativo de terminal nunca tem.
        if "0" not in sockets or "1" not in sockets:
            continue
        achados.append(Finding(
            title="Reverse shell: %s with standard input and output on a socket" % programa,
            severity=SEV_HIGH, source=SRC_HEURISTIC, category="process",
            target=descricao_do_processo(pid, no),
            description=("The command interpreter reads its commands from a network socket "
                         "and writes the answers back to it, instead of a terminal. That is "
                         "the shape of a reverse shell or of a shell opened by an exploited "
                         "service."),
            evidence={"pid": pid, "descritores": sockets,
                      "conexoes": list(no.get("connections") or [])[:10],
                      "ppid": no.get("ppid"), "uid": no.get("uid")},
            technique="T1059.004", confidence=CONF_PROBABLE,
            recommendation=("Identify the remote end in the connections of the process and "
                            "of its parent, and isolate the host before ending the process."),
            referral=make_referral(
                "Captura de trafego e da memoria do processo antes de encerra-lo",
                "o comando que chega pelo socket so existe em transito e na memoria",
                "pid %s" % pid)))
    return achados
