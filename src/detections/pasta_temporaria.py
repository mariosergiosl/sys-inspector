# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/pasta_temporaria.py
# DESCRIPTION: Program running from a temporary folder (/tmp, /dev/shm, /var/tmp,
#              /run/shm): its executable is there, or an interpreter received a
#              program that is there (F-398).
#
# WHY: Until 2.0.3 this was only the UNSAFE badge and a score on the process
#      tree. A sleep copied to /dev/shm got the badge and no finding, and the
#      escalation, which only follows new findings, stopped at the first capture
#      (measured on .161 on 2026-11-24). Measured on 2026-12-22 in 2,210 captures
#      of 13 hosts with the rule of src/core/temp_exec.py: 30 processes, all on
#      .161 (26 package installation scripts, left out below, and 4 of the test
#      suite). AppImage files and ".run" installers also run from /tmp and are
#      legitimate: alone the finding is Medium, and High only with an outgoing
#      connection off the host or with the file already removed from the disk.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ipaddress
import os
import re

from src.core.findings import Finding, SEV_HIGH, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED, make_referral
from src.core.temp_exec import PASTAS_TEMPORARIAS, e_script_de_instalacao, programa_em_pasta_temporaria
from src.detections._comum import caminho, descricao_do_processo

META = {
    "nome": "pasta_temporaria",
    "versao": "1.0",
    "descricao": "Programa executado de /tmp, /dev/shm, /var/tmp ou /run/shm",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": [],
}

# "IPv4 -> 10.0.0.5:443" and "IPv6 -> [::1]:22", as written by src/core/eventfmt.py.
_RE_DESTINO = re.compile(r"->\s*\[?([0-9A-Fa-f:.]+)\]?:\d+\s*$")


def programa_executado(no):
    """Path in a temporary folder that the process runs from: executable or script, or None."""
    exe = (no.get("exe_path") or "").replace(" (deleted)", "")
    if exe.startswith(PASTAS_TEMPORARIAS):
        return exe
    return programa_em_pasta_temporaria(no.get("cmd"))


def conexoes_fora_do_host(no):
    """Outgoing connections of the process to an address that is not the host itself."""
    fora = []
    for texto in no.get("connections") or []:
        m = _RE_DESTINO.search(str(texto))
        if not m:
            continue
        try:
            endereco = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if not (endereco.is_loopback or endereco.is_unspecified):
            fora.append(str(texto))
    return fora


def _no_do_pai(processos, no):
    ppid = no.get("ppid")
    return processos.get(ppid) or processos.get(str(ppid)) or {}


def _apagado(contexto, pid, no, programa):
    """True when the program file is gone: the executable marked deleted, or the script missing."""
    exe = no.get("exe_path") or ""
    if no.get("exe_deleted") or exe.endswith(" (deleted)"):
        return True
    if exe.replace(" (deleted)", "") == programa:
        return False
    # A script handed to an interpreter: the interpreter is on disk, the script may not be.
    return not os.path.exists(caminho(contexto, programa))


def detectar(contexto):
    achados = []
    processos = contexto.processos or {}
    for pid, no in processos.items():
        if not isinstance(no, dict) or no.get("exited"):
            continue
        programa = programa_executado(no)
        if not programa:
            continue
        pai = _no_do_pai(processos, no)
        if e_script_de_instalacao(programa, pai.get("exe_path")):
            continue
        fora = conexoes_fora_do_host(no)
        apagado = _apagado(contexto, pid, no, programa)
        motivos = []
        if fora:
            motivos.append("it has outgoing connections off the host")
        if apagado:
            motivos.append("the file is no longer on the disk")
        severidade = SEV_HIGH if motivos else SEV_MEDIUM
        descricao = ("This process runs a program stored in a temporary folder, where any user can "
                     "write and where a downloaded payload is usually dropped. AppImage files and "
                     "installers also run from there, so alone this is Medium.")
        if motivos:
            descricao += " High because %s." % " and ".join(motivos)
        achados.append(Finding(
            title="Program running from a temporary folder: %s" % programa,
            severity=severidade, source=SRC_HEURISTIC, category="process",
            target=descricao_do_processo(pid, no),
            description=descricao,
            evidence={"pid": pid, "programa": programa, "executavel": no.get("exe_path"),
                      "ppid": no.get("ppid"), "uid": no.get("uid"),
                      "conexoes_fora_do_host": fora[:10], "arquivo_apagado": apagado},
            confidence=CONF_CONFIRMED,
            recommendation=("Keep a copy of the program (from /proc/<pid>/exe when the file is gone), "
                            "then find who wrote it to the folder and what it connects to."),
            referral=make_referral(
                "Copia do programa da pasta temporaria e da linha do tempo da pasta",
                "o conteudo do programa e quem o gravou dizem se e carga baixada ou instalador",
                "pid %s" % pid)))
    return achados
