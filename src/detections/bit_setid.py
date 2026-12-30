# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/bit_setid.py
# DESCRIPTION: setuid or setgid bit set outside the package manager
#              (T1548.001). The chmod probe (F-436) marks the process with
#              SETID_BIT and keeps the file and mode in setid_changes; this
#              module turns the mark into a finding, with the file and mode.
#              Setting the bit is the way to leave a way back to root; the
#              package installer does it on its own binaries, which is why
#              rpm, dpkg and the like are left out.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.core.findings import Finding, SEV_LOW, SEV_MEDIUM, SRC_HEURISTIC, CONF_PROBABLE, make_referral
from src.detections._comum import pode_mudar_modo, nome_do_programa, programa_instalado, descricao_do_processo

META = {
    "nome": "bit_setid",
    "versao": "1.1",
    "descricao": "Bit setuid ou setgid ligado por processo que nao e o gerenciador de pacotes",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1548.001"],
}

# Programs that install packages and set the bit on the binaries they ship.
GERENCIADORES = frozenset(("rpm", "rpmkeys", "dpkg", "zypper", "apt", "apt-get", "dnf", "yum",
                           "microdnf", "pacman", "apk", "rpm-ostree", "transactional-update",
                           "snapd", "flatpak", "packagekitd"))


DESCRICAO = (
    "A process that is not the package manager turned on the setuid or setgid bit of a file. A file with the "
    "bit runs with the owner's privilege, which is the usual way to keep a way back to root.")
DESCRICAO_TENTATIVA = (
    "A process asked to turn on the setuid or setgid bit of a file that is not its own, without the power to do it: "
    "the kernel refuses. The mode of the file did not change; the attempt says what the process was after.")
MAX_NA_EVIDENCIA = 10
_RE_MUDANCA = re.compile(r"^(.*) \(modo [0-7]+\)$", re.S)


def _recusada(contexto, pid, no, mudanca):
    """[F-614] The process has no power over the mode of the file: what the probe saw is only the request."""
    casou = _RE_MUDANCA.match(mudanca) if isinstance(mudanca, str) else None
    return bool(casou) and pode_mudar_modo(contexto, pid, no, casou.group(1)) is False


def detectar(contexto):
    achados = []
    for pid, no in (contexto.processos or {}).items():
        if not isinstance(no, dict):
            continue
        mudancas = [m for m in (no.get("setid_changes") or []) if m]
        # [AUD-201] Only the manager installed in a system folder is left
        # out; /tmp/rpm or /dev/shm/dpkg are still findings.
        if not mudancas or programa_instalado(no) in GERENCIADORES:
            continue
        recusadas = [m for m in mudancas if _recusada(contexto, pid, no, m)]
        for tentativa, lista in ((False, [m for m in mudancas if m not in recusadas]), (True, recusadas)):
            if not lista:
                continue
            achados.append(Finding(
                title=("Attempt to set the setuid or setgid bit by %s" if tentativa
                       else "Setuid or setgid bit set by %s") % (nome_do_programa(no) or "pid %s" % pid),
                severity=SEV_LOW if tentativa else SEV_MEDIUM, source=SRC_HEURISTIC, category="process",
                target=descricao_do_processo(pid, no), description=DESCRICAO_TENTATIVA if tentativa else DESCRICAO,
                evidence={"pid": pid, "arquivos": lista[:MAX_NA_EVIDENCIA], "total": len(lista),
                          "sem_permissao": tentativa, "ppid": no.get("ppid"), "uid": no.get("uid")},
                technique="T1548.001", confidence=CONF_PROBABLE,
                recommendation=("Find who started the process and what else it tried." if tentativa else
                                "Check the owner and the content of each file, compare it with the "
                                "package that should own it, and remove the bit if nothing "
                                "explains it."),
                referral=None if tentativa else make_referral(
                    "Copia e hash de cada arquivo com o bit, antes de qualquer correcao",
                    "o arquivo e a prova; remover o bit ou apagar perde o estado encontrado",
                    "pid %s" % pid)))
    return achados
