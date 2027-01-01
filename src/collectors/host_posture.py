# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/host_posture.py
# DESCRIPTION: Local accounts (duplicate UID 0, system account with a shell,
#              empty password) and kernel hardening posture (protection
#              sysctl, Lockdown, active LSMs, FIPS, boot command line).
#
# WHY:         Part 4.1 C and D of the external audit v1.4.1 (2026-11-20), items
#              C-040 and C-041 of the backlog. A second account with UID 0 is root under
#              another name; a service account with a shell becomes a login door;
#              and the kernel posture says how much the host resists before
#              any finding.
#
# PRIVACY: only the STATE of each account comes out of /etc/shadow (no
#              password, locked, with password). The hash is never read for the capture.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

from src.core.linhas_de_texto import campos_da_conta, linhas_de_contas
from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SEV_LOW,
                               SEV_INFO, SRC_HEURISTIC, CONF_CONFIRMED)

# Shells that give no interactive session.
SHELLS_SEM_LOGIN = ("nologin", "false", "sync", "shutdown", "halt", "")
# Accounts below this UID are system accounts (login.defs, SYS_UID_MAX typically 999).
UID_MINIMO_DE_PESSOA = 1000
# System accounts that, by distribution convention, have a shell.
CONTAS_DE_SISTEMA_COM_SHELL = ("root", "sync", "shutdown", "halt")

# Hardening parameters read from /proc/sys, with the value that protects.
# Source of the meanings: Documentation/admin-guide/sysctl/kernel.rst and fs.rst.
SYSCTL_DE_ENDURECIMENTO = (
    ("kernel.kptr_restrict", "kernel/kptr_restrict"),
    ("kernel.dmesg_restrict", "kernel/dmesg_restrict"),
    ("kernel.yama.ptrace_scope", "kernel/yama/ptrace_scope"),
    ("kernel.unprivileged_bpf_disabled", "kernel/unprivileged_bpf_disabled"),
    ("kernel.modules_disabled", "kernel/modules_disabled"),
    ("kernel.kexec_load_disabled", "kernel/kexec_load_disabled"),
    ("kernel.randomize_va_space", "kernel/randomize_va_space"),
    ("fs.protected_hardlinks", "fs/protected_hardlinks"),
    ("fs.protected_symlinks", "fs/protected_symlinks"),
    ("crypto.fips_enabled", "crypto/fips_enabled"),
)


# Read ceiling of the account databases. It was 64 KiB: an /etc/shadow with about
# 450 accounts was cut in the middle of a line, the final line "usuario:" became
# an empty password (High false positive) and the accounts after the cut vanished
# (AUD-054).
MAX_BASE_DE_CONTAS = 16 * 1024 * 1024


def _le(caminho, limite=65536):
    """Text of a file, or None when it cannot be read."""
    try:
        with open(caminho, "r", errors="replace", newline="\n") as fh:
            return fh.read(limite)
    except (IOError, OSError):
        return None


def _le_base_de_contas(caminho):
    """
    (text, truncated) of passwd or shadow, with no partial line.

    When the ceiling is reached, the last line (possibly cut) is
    discarded and the caller states in the inventory that the read was partial.
    """
    texto = _le(caminho, MAX_BASE_DE_CONTAS + 1)
    if texto is None:
        return None, False
    if len(texto) <= MAX_BASE_DE_CONTAS:
        return texto, False
    texto = texto[:MAX_BASE_DE_CONTAS]
    return texto[:texto.rfind("\n") + 1], True


# ------------------------------------------------------------------------------
# CONTAS
# ------------------------------------------------------------------------------
def ler_passwd(texto):
    """Accounts from /etc/passwd: list of dicts nome, uid, home, shell."""
    contas = []
    for linha in linhas_de_contas(texto):
        c = campos_da_conta(linha)
        if c is None:
            continue
        try:
            uid = int(c[2])
        except ValueError:
            continue
        # EMPTY password field in passwd itself (without the "x" that says to look at
        # shadow) is a login without a password (AUD-063).
        contas.append({"name": c[0], "uid": uid, "home": c[5], "shell": c[6],
                       "passwd_empty": c[1] == ""})
    return contas


def estados_do_shadow(texto):
    """
    Password state of each account from /etc/shadow, WITHOUT the hash.

    Returns a dict name -> "empty" (empty field: logs in without a password),
    "locked" (starts with ! or *) or "set".
    """
    estados = {}
    for linha in linhas_de_contas(texto):
        c = linha.split(":")
        if len(c) < 2 or not c[0]:
            continue
        campo = c[1]
        if campo == "":
            estados[c[0]] = "empty"
        elif campo[0] in "!*":
            estados[c[0]] = "locked"
        else:
            estados[c[0]] = "set"
    return estados


def _tem_shell_interativo(shell):
    """Whether the account shell opens an interactive session."""
    return os.path.basename(shell or "") not in SHELLS_SEM_LOGIN


def analisar_contas(contas, estados, truncado=False):
    """
    Account findings from passwd (and shadow, when read).

    PARAMETER contas: output of ler_passwd.
    PARAMETER estados: output of estados_do_shadow, or None (unreadable shadow).
    """
    achados = []
    raiz_extra = [c for c in contas if c["uid"] == 0 and c["name"] != "root"]
    if raiz_extra:
        achados.append(Finding(
            title="Additional account with UID 0",
            severity=SEV_HIGH, source=SRC_HEURISTIC, category="accounts",
            target="/etc/passwd",
            description=("Accounts other than root have UID 0: %s. Any of them "
                         "is root under another name, a classic way to keep "
                         "privileged access hidden from a review that looks "
                         "for 'root'." % ", ".join(c["name"] for c in raiz_extra)),
            evidence={"accounts": raiz_extra},
            technique="T1136.001", confidence=CONF_CONFIRMED))

    sistema_com_shell = [
        c for c in contas
        if 0 < c["uid"] < UID_MINIMO_DE_PESSOA
        and c["name"] not in CONTAS_DE_SISTEMA_COM_SHELL
        and _tem_shell_interativo(c["shell"])
        and (estados is None or estados.get(c["name"]) != "locked")]
    if sistema_com_shell:
        achados.append(Finding(
            title="System accounts with an interactive shell",
            severity=SEV_LOW, source=SRC_HEURISTIC, category="accounts",
            target="/etc/passwd",
            description=("Service accounts below UID %d have a login shell and "
                         "are not locked. Some packages ship them like this; an "
                         "account that should only run a service can also be "
                         "used to log in." % UID_MINIMO_DE_PESSOA),
            evidence={"accounts": sistema_com_shell[:50], "count": len(sistema_com_shell)},
            technique="T1078.003"))

    vazias = sorted(set(
        [n for n, e in (estados or {}).items() if e == "empty"]
        + [c["name"] for c in contas if c.get("passwd_empty")]))
    if vazias:
        achados.append(Finding(
            title="Accounts with an empty password",
            severity=SEV_HIGH, source=SRC_HEURISTIC, category="accounts",
            target="/etc/shadow, /etc/passwd",
            description=("These accounts have an empty password field: "
                         "anyone can log in as them where the service "
                         "accepts it (console, su, some PAM stacks)."),
            evidence={"accounts": vazias},
            technique="T1078.003", confidence=CONF_CONFIRMED))

    achados.append(Finding(
        title="Local accounts inventoried", severity=SEV_INFO,
        source=SRC_HEURISTIC, category="accounts",
        target="/etc/passwd, /etc/shadow",
        description=("Local accounts read in this capture."
                     if estados is not None else
                     "Local accounts read; /etc/shadow could NOT be read, so "
                     "empty and locked passwords were NOT checked."),
        evidence={"count": len(contas),
                  "with_shell": sum(1 for c in contas
                                    if _tem_shell_interativo(c["shell"])),
                  "shadow_read": estados is not None,
                  "truncated": bool(truncado)}))
    return achados


MOTIVO_BASE_CORTADA = "%s lido so ate %s bytes"


def collect_accounts(nao_lidas=None, limites=None, raiz=""):
    """
    Reads passwd and shadow (optional root, for tests) and returns the findings.

    PARAMETER nao_lidas, limites: lists for the outcome (desfecho_da_leitura): a file that
    could not be read, and one above the ceiling (F-571).
    """
    nao_lidas = [] if nao_lidas is None else nao_lidas
    limites = [] if limites is None else limites
    passwd, corte_p = _le_base_de_contas(os.path.join(raiz or "/", "etc/passwd"))
    if passwd is None:
        nao_lidas.append("/etc/passwd")
        return []
    shadow, corte_s = _le_base_de_contas(os.path.join(raiz or "/", "etc/shadow"))
    if shadow is None:
        nao_lidas.append("/etc/shadow")
    limites.extend((MOTIVO_BASE_CORTADA, [nome, MAX_BASE_DE_CONTAS])
                   for nome, corte in (("/etc/passwd", corte_p), ("/etc/shadow", corte_s)) if corte)
    return analisar_contas(ler_passwd(passwd),
                           estados_do_shadow(shadow) if shadow is not None
                           else None, truncado=corte_p or corte_s)


# ------------------------------------------------------------------------------
# POSTURA DO KERNEL
# ------------------------------------------------------------------------------
def ler_postura(raiz_proc="/proc", raiz_sys="/sys"):
    """
    Kernel hardening posture.

    Each value is the text read, or None when the source does not exist or cannot
    be read (D-020: not read is not off).
    """
    postura = {}
    for nome, caminho in SYSCTL_DE_ENDURECIMENTO:
        valor = _le(os.path.join(raiz_proc, "sys", caminho))
        postura[nome] = valor.strip() if valor is not None else None
    lockdown = _le(os.path.join(raiz_sys, "kernel/security/lockdown"))
    if lockdown is not None:
        # Format "none [integrity] confidentiality": the active one is in brackets.
        ativo = [p.strip("[]") for p in lockdown.split()
                 if p.startswith("[")]
        lockdown = ativo[0] if ativo else lockdown.strip()
    postura["lockdown"] = lockdown
    lsm = _le(os.path.join(raiz_sys, "kernel/security/lsm"))
    # A file read and empty is an empty list, not [""] (AUD-063); not read is None.
    postura["lsm"] = ([m for m in lsm.strip().split(",") if m]
                      if lsm is not None else None)
    cmdline = _le(os.path.join(raiz_proc, "cmdline"))
    postura["cmdline"] = cmdline.strip() if cmdline else None
    return postura


def analisar_postura(postura):
    """Posture findings: inventory always; ASLR off is Medium."""
    achados = []
    if postura.get("kernel.randomize_va_space") == "0":
        achados.append(Finding(
            title="Address space layout randomization disabled",
            severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="kernel",
            target="/proc/sys/kernel/randomize_va_space",
            description=("kernel.randomize_va_space is 0: memory addresses are "
                         "predictable, which makes memory corruption exploits "
                         "reliable. Disabling it is also a known step before "
                         "running an exploit."),
            evidence={"value": "0"}, technique="T1562.001",
            confidence=CONF_CONFIRMED))
    achados.append(Finding(
        title="Kernel hardening posture", severity=SEV_INFO,
        source=SRC_HEURISTIC, category="kernel", target="/proc/sys, /sys",
        description=("Hardening parameters, Lockdown mode and active security "
                     "modules at capture time. A value of null was not read, "
                     "which is not the same as disabled."),
        evidence=postura))
    return achados


def collect_kernel_posture():
    """Reads and analyzes the host kernel posture."""
    return analisar_postura(ler_postura())
