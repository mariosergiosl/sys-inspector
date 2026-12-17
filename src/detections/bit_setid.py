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

from src.core.findings import Finding, SEV_MEDIUM, SRC_HEURISTIC, CONF_PROBABLE, make_referral
from src.detections._comum import nome_do_programa, programa_instalado, descricao_do_processo

META = {
    "nome": "bit_setid",
    "versao": "1.0",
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
        achados.append(Finding(
            title="Setuid or setgid bit set by %s" % (nome_do_programa(no) or "pid %s" % pid),
            severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="process",
            target=descricao_do_processo(pid, no),
            description=("A process that is not the package manager turned on the setuid or "
                         "setgid bit of a file. A file with the bit runs with the owner's "
                         "privilege, which is the usual way to keep a way back to root."),
            evidence={"pid": pid, "arquivos": mudancas[:10], "ppid": no.get("ppid"),
                      "uid": no.get("uid")},
            technique="T1548.001", confidence=CONF_PROBABLE,
            recommendation=("Check the owner and the content of each file, compare it with the "
                            "package that should own it, and remove the bit if nothing "
                            "explains it."),
            referral=make_referral(
                "Copia e hash de cada arquivo com o bit, antes de qualquer correcao",
                "o arquivo e a prova; remover o bit ou apagar perde o estado encontrado",
                "pid %s" % pid)))
    return achados
