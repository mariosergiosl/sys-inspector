# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/host_posture.py
# DESCRIPTION: Contas locais (UID 0 duplicado, conta de sistema com shell,
#              senha vazia) e postura de endurecimento do kernel (sysctl de
#              protecao, Lockdown, LSMs ativos, FIPS, linha de boot).
#
# WHY:         Parte 4.1 C e D da auditoria externa v1.4.1 (2026-11-20), itens
#              C-040 e C-041 do backlog. Uma segunda conta com UID 0 e root com
#              outro nome; uma conta de servico com shell vira porta de login;
#              e a postura do kernel diz o quanto o host resiste antes de
#              qualquer achado.
#
# PRIVACIDADE: do /etc/shadow sai so o ESTADO de cada conta (sem senha,
#              bloqueada, com senha). O hash nunca e lido para a captura.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SEV_LOW,
                               SEV_INFO, SRC_HEURISTIC, CONF_CONFIRMED)

# Shells que nao dao sessao interativa.
SHELLS_SEM_LOGIN = ("nologin", "false", "sync", "shutdown", "halt", "")
# Contas abaixo deste UID sao de sistema (login.defs, SYS_UID_MAX tipico 999).
UID_MINIMO_DE_PESSOA = 1000
# Contas de sistema que, por convencao das distribuicoes, tem shell.
CONTAS_DE_SISTEMA_COM_SHELL = ("root", "sync", "shutdown", "halt")

# Parametros de endurecimento lidos de /proc/sys, com o valor que protege.
# Fonte dos significados: Documentation/admin-guide/sysctl/kernel.rst e fs.rst.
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


# Teto de leitura das bases de contas. Era 64 KiB: um /etc/shadow com umas
# 450 contas era cortado no meio de uma linha, a linha final "usuario:" virava
# senha vazia (falso positivo High) e as contas depois do corte sumiam
# (AUD-054).
MAX_BASE_DE_CONTAS = 16 * 1024 * 1024


def _le(caminho, limite=65536):
    """Texto de um arquivo, ou None quando nao pode ser lido."""
    try:
        with open(caminho, "r", errors="replace") as fh:
            return fh.read(limite)
    except (IOError, OSError):
        return None


def _le_base_de_contas(caminho):
    """
    (texto, truncado) de passwd ou shadow, sem linha parcial.

    Quando o teto e atingido, a ultima linha (possivelmente cortada) e
    descartada e o chamador diz no inventario que a leitura foi parcial.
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
    """Contas de /etc/passwd: lista de dicts nome, uid, home, shell."""
    contas = []
    for linha in (texto or "").splitlines():
        if not linha or linha.startswith("#"):
            continue
        c = linha.split(":")
        if len(c) < 7:
            continue
        try:
            uid = int(c[2])
        except ValueError:
            continue
        # Campo de senha VAZIO no proprio passwd (sem o "x" que manda olhar o
        # shadow) e login sem senha (AUD-063).
        contas.append({"name": c[0], "uid": uid, "home": c[5], "shell": c[6],
                       "passwd_empty": c[1] == ""})
    return contas


def estados_do_shadow(texto):
    """
    Estado da senha de cada conta de /etc/shadow, SEM o hash.

    Devolve dict nome -> "empty" (campo vazio: entra sem senha), "locked"
    (comeca com ! ou *) ou "set".
    """
    estados = {}
    for linha in (texto or "").splitlines():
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
    """Se o shell da conta abre sessao interativa."""
    return os.path.basename(shell or "") not in SHELLS_SEM_LOGIN


def analisar_contas(contas, estados, truncado=False):
    """
    Achados de contas a partir de passwd (e shadow, quando lido).

    PARAMETER contas: saida de ler_passwd.
    PARAMETER estados: saida de estados_do_shadow, ou None (shadow ilegivel).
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
            evidence={"accounts": sistema_com_shell[:50]},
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


def collect_accounts(raiz=""):
    """Le passwd e shadow (raiz opcional, para teste) e devolve os achados."""
    passwd, corte_p = _le_base_de_contas(os.path.join(raiz or "/", "etc/passwd"))
    if passwd is None:
        return []
    shadow, corte_s = _le_base_de_contas(os.path.join(raiz or "/", "etc/shadow"))
    return analisar_contas(ler_passwd(passwd),
                           estados_do_shadow(shadow) if shadow is not None
                           else None, truncado=corte_p or corte_s)


# ------------------------------------------------------------------------------
# POSTURA DO KERNEL
# ------------------------------------------------------------------------------
def ler_postura(raiz_proc="/proc", raiz_sys="/sys"):
    """
    Postura de endurecimento do kernel.

    Cada valor e o texto lido, ou None quando a fonte nao existe ou nao pode
    ser lida (D-020: nao lido nao e desligado).
    """
    postura = {}
    for nome, caminho in SYSCTL_DE_ENDURECIMENTO:
        valor = _le(os.path.join(raiz_proc, "sys", caminho))
        postura[nome] = valor.strip() if valor is not None else None
    lockdown = _le(os.path.join(raiz_sys, "kernel/security/lockdown"))
    if lockdown is not None:
        # Formato "none [integrity] confidentiality": o ativo vem entre colchetes.
        ativo = [p.strip("[]") for p in lockdown.split()
                 if p.startswith("[")]
        lockdown = ativo[0] if ativo else lockdown.strip()
    postura["lockdown"] = lockdown
    lsm = _le(os.path.join(raiz_sys, "kernel/security/lsm"))
    # Arquivo lido e vazio e lista vazia, nao [""] (AUD-063); nao lido e None.
    postura["lsm"] = ([m for m in lsm.strip().split(",") if m]
                      if lsm is not None else None)
    cmdline = _le(os.path.join(raiz_proc, "cmdline"))
    postura["cmdline"] = cmdline.strip()[:1000] if cmdline else None
    return postura


def analisar_postura(postura):
    """Achados da postura: inventario sempre; ASLR desligado e Medium."""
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
    """Le e analisa a postura do kernel do host."""
    return analisar_postura(ler_postura())
