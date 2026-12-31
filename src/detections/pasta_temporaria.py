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
from collections import OrderedDict

from src.core.findings import Finding, SEV_HIGH, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED, make_referral
from src.core.temp_exec import (CORTE, PASTAS_TEMPORARIAS, VIA_ABERTO, VIA_COMECO, VIA_LINHA, VIA_PASTA_DO_PAI, e_repassador,
                                e_script_de_instalacao, programa_em_pasta_temporaria)
from src.detections._comum import caminho, descricao_do_processo

META = {
    "nome": "pasta_temporaria",
    "versao": "1.5",
    "descricao": "Programa executado de /tmp, /dev/shm, /var/tmp ou /run/shm",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1059.004"],
}

# Whole sentences, one per case, so the catalogue translates each one (src/core/i18n.py).
_BASE = ("This process runs a program stored in a temporary folder, where any user can write and where a "
         "downloaded payload is usually dropped. AppImage files and installers also run from there, so alone "
         "this is Medium.")
_MOTIVOS = {
    (False, False): "",
    (True, False): " High because it has outgoing connections off the host.",
    (False, True): " High because the file is no longer on the disk.",
    (True, True): " High because it has outgoing connections off the host and the file is no longer on the disk.",
}
# [F-892] How the script is known, when it is not from the command line.
_COMO = {
    VIA_LINHA: "",
    VIA_COMECO: " The command line reached the capture cut in the middle of the path of the script: the rest of it "
                "comes from the file that the interpreter opened with that beginning.",
    VIA_ABERTO: " The command line reached the capture cut, before the name of the script: this is the first file "
                "the interpreter opened after it started, besides its own, and it may be data that the program read.",
    VIA_PASTA_DO_PAI: " The process ended before its current folder was read: the relative path was completed with "
                      "the folder of its parent, where the file exists.",
}
DESCRICOES = dict(((fora, apagado, via), _BASE + motivo + como)
                  for (fora, apagado), motivo in _MOTIVOS.items() for via, como in _COMO.items()
                  if not (apagado and via == VIA_ABERTO))
RECOMENDACAO = ("Keep a copy of the program (from /proc/<pid>/exe when the file is gone), then find who wrote "
                "it to the folder and what it connects to.")

_SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "ash", "busybox")

# "IPv4 -> 10.0.0.5:443" and "IPv6 -> [::1]:22", as written by src/core/eventfmt.py.
_RE_DESTINO = re.compile(r"->\s*\[?([0-9A-Fa-f:.]+)\]?:\d+\s*$")


def programa_executado(no):
    """Path in a temporary folder that the process runs from: executable or script, or None."""
    exe = (no.get("exe_path") or "").replace(" (deleted)", "")
    if exe.startswith(PASTAS_TEMPORARIAS):
        return exe
    # Found by the agent, which knows the current folder and what the interpreter opened (F-892).
    # A capture of an agent without the field has only the line.
    return no["temp_program"] if "temp_program" in no else programa_em_pasta_temporaria(no.get("cmd"))


def conexoes_fora_do_host(no):
    """Outgoing connections of the process to an address that is not the host itself."""
    fora = []
    for texto in list(no.get("connections") or []) + list(no.get("established") or []):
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


def tecnica(no, programa):
    """
    [AUD-261] ATT&CK technique of the fact, when there is one: a script handed to a Unix
    shell is T1059.004. ATT&CK has no technique for the folder a binary runs from, so a
    program executed directly, or by another interpreter, goes without one instead of a
    guessed mapping.
    """
    exe = (no.get("exe_path") or "").replace(" (deleted)", "")
    if exe == programa:
        return ""
    primeiro = (str(no.get("cmd") or "").split() or [""])[0].rsplit("/", 1)[-1].lower()
    return "T1059.004" if primeiro in _SHELLS or exe.rsplit("/", 1)[-1] in _SHELLS else ""


def _no_do_pai(processos, no):
    ppid = no.get("ppid")
    return processos.get(ppid) or processos.get(str(ppid)) or {}


def _apagado(contexto, pid, no, programa):
    """True when the program file is gone: the executable marked deleted, or the script missing."""
    exe = no.get("exe_path") or ""
    if no.get("exe_deleted") or exe.endswith(" (deleted)"):
        return True
    if programa.endswith(CORTE) or no.get("container_id") or "mnt" in (no.get("ns_diff") or ()):
        return False            # not the whole path, or a path of another disk: nothing to look for here
    # The executable itself or a script handed to an interpreter: a process that ended
    # has no deleted mark, so the disk answers (AUD-260).
    return not os.path.exists(caminho(contexto, programa))


def _executavel(no):
    return (no.get("exe_path") or "").replace(" (deleted)", "")


def _raiz_da_cadeia(processos, candidatos, pid):
    """Topmost process, going up by the parents, that carries the same program."""
    programa, vistos = candidatos[pid], set()
    while pid not in vistos:
        vistos.add(pid)
        ppid = processos[pid].get("ppid")
        pai = ppid if ppid in candidatos else str(ppid)
        if candidatos.get(pai) != programa:
            break
        pid = pai
    return pid


def _quem_executa(processos, programa, membros):
    """
    [F-516] The process that runs the program, among those of one chain: the program
    itself, else its interpreter, and only then a command that starts another one
    (timeout, runuser). Alive before ended, parent before child.
    """
    def ordem(item):
        posicao, pid = item
        no = processos[pid]
        exe = _executavel(no)
        nome = (exe or (str(no.get("cmd") or "").split() or [""])[0]).rsplit("/", 1)[-1]
        classe = 0 if exe == programa else (2 if e_repassador(nome) else 1)
        return classe, bool(no.get("exited")), posicao
    return min(enumerate(membros), key=ordem)[1]


def _profundidade(processos, pid):
    passos, vistos = 0, set()
    while pid in processos and pid not in vistos:
        vistos.add(pid)
        ppid = processos[pid].get("ppid") if isinstance(processos[pid], dict) else None
        pid = ppid if ppid in processos else str(ppid)
        passos += 1
    return passos


def cadeias(contexto):
    """
    [F-516] [(program, pid that runs it, [pids of the chain])]. The commands that started
    the program (runuser, timeout, sh -c) and its copies carry the same path in the
    command line: one program is one finding, not one per process.
    """
    processos = contexto.processos or {}
    candidatos = {}
    for pid, no in processos.items():
        # [AUD-260] A process that ended inside the capture window counts too: a short
        # payload run from /dev/shm is exactly the case, and it may be gone by the end.
        if not isinstance(no, dict):
            continue
        programa = programa_executado(no)
        if not programa:
            continue
        pai = _no_do_pai(processos, no)
        if e_script_de_instalacao(programa, pai.get("exe_path"), pai.get("uid"), pai.get("open_files")):
            continue
        candidatos[pid] = programa
    grupos = OrderedDict()
    for pid in candidatos:
        grupos.setdefault(_raiz_da_cadeia(processos, candidatos, pid), []).append(pid)
    saida = []
    for raiz, membros in grupos.items():
        membros.sort(key=lambda p: (_profundidade(processos, p), int(p)))
        saida.append((candidatos[raiz], _quem_executa(processos, candidatos[raiz], membros), membros))
    return saida


def detectar(contexto):
    achados = []
    processos = contexto.processos or {}
    for programa, pid, membros in cadeias(contexto):
        no = processos[pid]
        fora = sorted(set(c for p in membros for c in conexoes_fora_do_host(processos[p])))
        apagado = any(_apagado(contexto, p, processos[p], programa) for p in membros)
        via = no.get("temp_program_via") if no.get("temp_program") == programa else VIA_LINHA
        via = via if via in _COMO else VIA_LINHA
        # [F-893] A temporary file read and removed is common: it says nothing when it may not be the program.
        grave = apagado and via != VIA_ABERTO
        severidade = SEV_HIGH if (fora or grave) else SEV_MEDIUM
        descricao = DESCRICOES[(bool(fora), bool(grave), via)]
        achados.append(Finding(
            title="Program running from a temporary folder: %s" % programa,
            severity=severidade, source=SRC_HEURISTIC, category="process",
            target=descricao_do_processo(pid, no),
            description=descricao,
            evidence={"pid": pid, "programa": programa, "executavel": no.get("exe_path"),
                      "ppid": no.get("ppid"), "uid": no.get("uid"),
                      "conexoes_fora_do_host": fora[:10], "total_de_conexoes": len(fora),
                      "total_de_processos": len(membros), "arquivo_apagado": apagado,
                      "encerrado": all(bool(processos[p].get("exited")) for p in membros),
                      "processos_da_cadeia": [descricao_do_processo(p, processos[p])
                                              for p in membros if p != pid][:20]},
            technique=tecnica(no, programa), confidence=CONF_CONFIRMED,
            recommendation=RECOMENDACAO,
            referral=make_referral(
                "Copia do programa da pasta temporaria e da linha do tempo da pasta",
                "o conteudo do programa e quem o gravou dizem se e carga baixada ou instalador",
                "pid %s" % pid)))
    return achados
