# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/process_security.py
# DESCRIPTION: Risky environment and effective privilege of each process: a
#              CLOSED list of environment variables (LD_PRELOAD, LD_AUDIT and
#              similar) and the effective capabilities, NoNewPrivs and Seccomp from
#              /proc/<pid>/status.
#
# WHY:         Part 4.1 A of the external audit v1.4.1 (2026-11-20). An
#              LD_PRELOAD in a process environment injects code into everything
#              it executes, and a regular account with CAP_SYS_ADMIN is root without
#              uid 0; neither showed in the capture.
#
# PRIVACY: only the keys of the closed list are kept from environ. An
#              application secret (AWS_SECRET_ACCESS_KEY, passwords in variables) never
#              enters the capture, not even its name.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import os
import re

from src.core.textos_do_agente import MOLDE_ARQUIVO_DE_CREDENCIAL, MOLDE_TENTATIVA_DE_CREDENCIAL

from src.core.findings import (Finding, SEV_INFO, SEV_HIGH, SEV_MEDIUM, SEV_LOW,
                               SRC_HEURISTIC, CONF_CONFIRMED, CONF_HEURISTIC)

LOG = logging.getLogger("ProcSecurity")

PROC = "/proc"

# Variables that change what the process loads or executes. Closed list: the
# rest of the environment is discarded on read.
AMBIENTE_DE_RISCO = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH",
                     "PROMPT_COMMAND", "BASH_ENV", "HISTFILE", "HISTSIZE")
# Those that inject a library into everything the process executes.
AMBIENTE_DE_INJECAO = ("LD_PRELOAD", "LD_AUDIT")

# [F-571] Above what execve accepts for arguments and environment together (6 MB, 3/4 of
# the default stack limit). With 64 KB, a big variable in front hid an LD_PRELOAD.
MAX_ENVIRON = 8 * 1024 * 1024
MAX_VALOR = 300
MARCA_DE_CORTE = "... (%d)"      # [F-660] with the size of the whole value
MAX_PROCESSOS_NO_ACHADO = 50

# High-impact capability bits (include/uapi/linux/capability.h).
CAPS_ALTAS = {
    1: "CAP_DAC_OVERRIDE",
    # CAP_DAC_READ_SEARCH reads any file (shadow included) and
    # CAP_SETUID becomes any uid: equivalent to root (AUD-058).
    2: "CAP_DAC_READ_SEARCH",
    7: "CAP_SETUID",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    16: "CAP_SYS_MODULE",
    19: "CAP_SYS_PTRACE",
    21: "CAP_SYS_ADMIN",
    39: "CAP_BPF",
}


# The network ones are common in legitimate services without root (systemd-networkd,
# resolvers, diagnostic tools): alone, the finding is Low. The
# others are equivalent to root and the finding is High.
CAPS_DE_REDE = ("CAP_NET_ADMIN", "CAP_NET_RAW")


def severidade_das_caps(caps):
    """High with a root-equivalent capability; Low with only the network ones."""
    if any(c not in CAPS_DE_REDE for c in caps or []):
        return SEV_HIGH
    return SEV_LOW if caps else None


def ler_ambiente_de_risco(bruto):
    """
    Variables of the closed list found in an environ (bytes separated by NUL).

    PARAMETER bruto: content of /proc/<pid>/environ, or None.
    Returns a dict name -> value (truncated); None when bruto is None.
    """
    if bruto is None:
        return None
    achadas = {}
    for item in bruto[:MAX_ENVIRON].split(b"\0"):
        if b"=" not in item:
            continue
        nome, valor = item.split(b"=", 1)
        nome = nome.decode("ascii", "replace")
        if nome in AMBIENTE_DE_RISCO:
            texto = valor.decode("utf-8", "replace")
            achadas[nome] = texto[:MAX_VALOR] + (MARCA_DE_CORTE % len(texto) if len(texto) > MAX_VALOR else "")
    return achadas


def ler_status_seguranca(texto):
    """
    Effective and bounding capabilities, NoNewPrivs and Seccomp from /proc/<pid>/status.

    Returns a dict with cap_eff and cap_bnd (hex), caps_altas (names), uid_real, uid_efetivo,
    no_new_privs and seccomp (integers, or None when the kernel does not provide the
    line); None without text. cap_bnd (C-204): a privileged container run by a common
    user has CapEff zero, but keeps the bounding set of the host.
    """
    if texto is None:
        return None
    campos = {}
    for linha in texto.split("\n"):
        if ":" in linha:
            chave, valor = linha.split(":", 1)
            campos[chave.strip()] = valor.strip()
    cap_eff = campos.get("CapEff")
    try:
        bits = int(cap_eff, 16) if cap_eff else 0
    except ValueError:
        bits = 0
        cap_eff = None

    def _inteiro(nome):
        try:
            return int(campos[nome])
        except (KeyError, ValueError):
            return None
    # "Uid:" brings four numbers: who started it, effective, saved and file system.
    uids = campos.get("Uid", "").split()
    return {"cap_eff": cap_eff,
            "cap_bnd": campos.get("CapBnd"),
            "uid_real": int(uids[0]) if uids and uids[0].isdigit() else None,
            "uid_efetivo": int(uids[1]) if len(uids) > 1 and uids[1].isdigit() else None,
            "caps_altas": [n for b, n in sorted(CAPS_ALTAS.items())
                           if bits & (1 << b)],
            "no_new_privs": _inteiro("NoNewPrivs"),
            "seccomp": _inteiro("Seccomp")}


def _le(caminho, binario=False):
    """Content of a /proc file, or None when it cannot be read."""
    try:
        # [F-829] Always as bytes: the name of the process, inside status, is any bytes.
        with open(caminho, "rb") as fh:
            return fh.read(MAX_ENVIRON) if binario else fh.read().decode("utf-8", "backslashreplace")
    except (IOError, OSError):
        return None


TIPOS_DE_NAMESPACE = ("user", "mnt", "net", "pid", "ipc", "uts", "cgroup")


def ler_namespaces(pid, raiz=PROC):
    """
    Namespaces of a process: type -> identifier ("mnt:[4026531840]").

    Returns None when none can be read (process ended, no
    permission).
    """
    ns = {}
    for tipo in TIPOS_DE_NAMESPACE:
        try:
            ns[tipo] = os.readlink("%s/%s/ns/%s" % (raiz, pid, tipo))
        except (OSError, AttributeError):
            continue
    return ns or None


_CACHE_INIT = {"quando": 0.0, "ns": None}


def namespaces_do_init(validade=30.0):
    """
    Namespaces of PID 1, read once per capture.

    They were read again for each process (seven readlink per PID, for nothing:
    PID 1 does not change namespace during a capture) (AUD-061).
    """
    import time
    agora = time.monotonic()
    if _CACHE_INIT["ns"] is None or agora - _CACHE_INIT["quando"] > validade:
        _CACHE_INIT["ns"] = ler_namespaces(1)
        _CACHE_INIT["quando"] = agora
    return _CACHE_INIT["ns"]


def namespaces_diferentes(do_processo, do_init):
    """
    Types in which the process is in a namespace different from PID 1.

    Inventory data, with no finding: systemd services with PrivateTmp or
    ProtectSystem already run in their own mount namespace, and a container
    diverges in almost all of them. The value is in reading it with the context (Part
    4.1 A of the audit). None when one of the two was not read.
    """
    if not do_processo or not do_init:
        return None
    return sorted(t for t, v in do_processo.items()
                  if t in do_init and do_init[t] != v)


def coletar_do_processo(pid, raiz=PROC):
    """(ambiente_de_risco, seguranca) of a PID; each may be None."""
    return (ler_ambiente_de_risco(_le("%s/%d/environ" % (raiz, pid), True)),
            ler_status_seguranca(_le("%s/%d/status" % (raiz, pid))))


def privilegio_depois_de_largar_o_root(pid, antes, raiz=PROC):
    """
    [F-839] Security of a process that just left root: a new reading when it kept high-impact capabilities.

    Otherwise the reading made as root stays, because other rules use it as evidence that the process
    was root; uid_real tells whose reading it is.
    """
    agora = ler_status_seguranca(_le("%s/%d/status" % (raiz, pid)))
    return agora if agora and agora["caps_altas"] and agora["uid_real"] else antes


# Credential files and who has a reason to open them (C-040). A program
# outside the list that opens /etc/shadow in the window is a password hash read.
ARQUIVOS_DE_CREDENCIAL = ("/etc/shadow", "/etc/gshadow", "/etc/security/opasswd")
MEDIADORES_DE_CREDENCIAL = (
    # sshd-session and sshd-auth: OpenSSH 9.8 and later split sshd in programs of
    # their own; every SSH login on SLES 16 showed as an attack (F-496).
    # runuser: su for root, from the same package; it opens a PAM session.
    "sshd", "sshd-session", "sshd-auth", "login", "su", "runuser", "sudo", "sudo-rs", "sudoedit", "passwd", "chpasswd",
    "chage", "useradd", "usermod", "userdel", "groupadd", "groupmod",
    "groupdel", "gpasswd", "newgrp", "vipw", "vigr", "pwck", "grpck",
    "pwconv", "pwunconv", "grpconv", "unix_chkpwd", "unix2_chkpwd", "sssd",
    "sssd_be", "nscd", "systemd", "systemd-logind", "systemd-userdbd",
    "systemd-userwork",      # worker of systemd-userdbd, same package (F-501)
    "gdm", "gdm-session-worker", "lightdm", "sddm", "polkitd", "cron",
    "crond", "atd", "dovecot", "saslauthd", "shadow", "pam_tally2",
    "faillock", "rpm", "zypper", "dnf", "yum", "apt", "dpkg")


# [AUD-058] Only an executable installed in a system folder counts as a
# mediator. An "sshd" copied to /tmp or /dev/shm has the same name.
DIRS_DE_MEDIADOR = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/",
                    "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/")


# [F-493, F-496] Programs that hold capabilities on behalf of a common user while
# they do their job: sudo waiting for the command, su with an open session, sshd
# checking a login. Narrower than the credential list on purpose.
DESCRICAO_TROCA_PARA_ROOT = (
    "The kernel recorded this process going from a common user to root, and the program that did it is not one of "
    "the setuid programs of the system (sudo, su, pkexec and the others). An exploited service, a kernel bug or a "
    "setuid file left behind does this. A setuid program installed in another folder, such as /opt, and a sudo that "
    "runs inside a container look the same: check who installed it.")

MEDIADORES_DE_PRIVILEGIO = (
    "sshd", "sshd-session", "sshd-auth", "login", "su", "sudo", "sudo-rs", "sudoedit",
    "passwd", "chage", "gpasswd", "newgrp", "unix_chkpwd", "unix2_chkpwd",
    # The other setuid programs of the distributions, as measured for root_sem_mediador.
    "runuser", "pkexec", "polkit-agent-helper-1", "doas", "chsh", "chfn", "expiry", "crontab", "mount", "umount", "fusermount",
    "fusermount3", "newuidmap", "newgidmap", "pam_timestamp_check", "userhelper", "dbus-daemon-launch-helper")


def _root_pelo_bit(proc, exe):
    """
    [F-885] True when the power comes from the setuid bit of a program of the system (exim4, that delivers the mail).

    The effective user is root, the program was in the list the agent reads when it starts (only
    folders where root alone writes, and no interpreter), and the kernel saw no other way to root.
    """
    from src.core.vigilancia import caminho_de_setuid_conhecido
    return ((proc.get("seguranca") or {}).get("uid_efetivo") == 0 and not proc.get("root_sem_oficio")
            and caminho_de_setuid_conhecido(exe))


def _orfao_de_setuid(proc, seg):
    """
    [F-887] Setuid program that was running when this child was born, or "" (sudo on Debian leaves one behind).

    The parent is gone and nothing proves that it was that program: the finding stays, as information,
    like the orphan of the rule of root without a mediator. The effective user has to be root with the
    real one still common, which is how a setuid program leaves its children.
    """
    from src.collectors.integrity import package_owner
    programa = proc.get("orfao_de_setuid") or ""
    if not programa or not proc.get("exited") or proc.get("exe_path") or proc.get("exec_path") \
            or proc.get("root_sem_oficio") or seg.get("uid_efetivo") != 0 or not seg.get("uid_real"):
        return ""
    return programa if package_owner(programa) else ""


def _mediador_de_privilegio(proc):
    """
    True when the capabilities belong to an installed privilege mediator.

    Name, folder and package owner must agree: a setuid copy of bash called
    "sudo", even inside a system folder, belongs to no package. Without the
    executable path (old capture, process already gone) nothing is proven.
    """
    if not proc.get("exe_path") and proc.get("programa_provado"):
        proc = dict(proc, exe_path=proc["programa_provado"])
    exe = (proc.get("exe_path") or "").strip()
    if not exe or (_programa(proc) not in MEDIADORES_DE_PRIVILEGIO and not _root_pelo_bit(proc, exe)):
        return False
    from src.collectors.integrity import package_owner
    return bool(package_owner(exe))


# With the final slash: startswith would accept /usr/lib/systemd/system-extra.
DIRS_DE_UNIT_DE_PACOTE = ("/usr/lib/systemd/system/", "/lib/systemd/system/")
DIRS_DE_UNIT_LOCAL = ("/etc/systemd/system", "/run/systemd/system")
_SERVICO = re.compile(r"/system\.slice/(?:[^/]+\.slice/)*([A-Za-z0-9:_.@\\-]+\.service)$")


def _tem_ajuste_local(pasta):
    """True when the drop-in folder has a .conf, or cannot be listed: unread is not the same as absent (F-565)."""
    try:
        return any(n.endswith(".conf") for n in os.listdir(pasta))
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True


def _servico_de_pacote(proc):
    """
    Unit of a packaged system service whose own program holds the capabilities,
    or "" (F-499: rtkit-daemon showed as High in every capture).

    Everything must agree: installed program that belongs to a package, process
    inside the service cgroup, ExecStart naming that same program, unit file
    from a package, and no local unit or drop-in in its place. A copy started
    outside systemd, a script run by an interpreter or a changed unit stays High.
    """
    exe = (proc.get("exe_path") or "").strip()
    if not exe or not _programa(proc):
        return ""
    achados = [_SERVICO.search(str(c)) for c in proc.get("cgroups") or []]
    unit = next((m.group(1) for m in achados if m), "")
    if not unit:
        return ""
    nomes = [unit]
    if "@" in unit:
        nomes.append(unit.split("@", 1)[0] + "@.service")
    for nome in nomes:
        for pasta in DIRS_DE_UNIT_LOCAL:
            local = os.path.join(pasta, nome)
            # An enabled instance is a link in /etc to the package file.
            if (os.path.lexists(local) and not os.path.realpath(local).startswith(
                    DIRS_DE_UNIT_DE_PACOTE)) or _tem_ajuste_local(local + ".d"):
                return ""
    arquivo = next((os.path.join(d, n) for n in nomes for d in DIRS_DE_UNIT_DE_PACOTE
                    if os.path.isfile(os.path.join(d, n))), "")
    if not arquivo:
        return ""
    try:
        with open(arquivo, "r", encoding="utf-8", errors="replace") as f:
            comandos = re.findall(r"^ExecStart=[-@:+!|]*(\S+)", f.read(), re.M)
    except OSError:
        return ""
    if os.path.realpath(exe) not in [os.path.realpath(c) for c in comandos]:
        return ""
    from src.collectors.integrity import package_owner
    return unit if package_owner(exe) and package_owner(arquivo) else ""


def _programa(proc):
    """
    Name of the executable the process actually runs.

    It comes from the executable path (/proc/<pid>/exe, stored as exe_path) and, for a
    process that ended before it was read, from the program the kernel was asked to run
    (exec_path). Never from argv[0]: whoever executes chooses it (exec -a sshd ...), and
    "sshd:" in the command line was enough to enter the mediator list (AUD-058, F-630).

    Returns "" (no mediator) when the binary was deleted from disk, runs from memory
    (/memfd:) or sits outside DIRS_DE_MEDIADOR: the name does not prove the program.
    """
    from src.detections._comum import programa_instalado
    exe = proc.get("exe_path") or proc.get("exec_path") or ""
    return programa_instalado(proc) if exe.startswith(DIRS_DE_MEDIADOR) else ""


def _script_perl_de_pacote(proc):
    """
    Packaged Perl script this process runs, or "" (F-501).

    Perl opens /etc/shadow by itself whenever a script asks for the whole record
    of an account (getpwuid in list context); debconf does it in every package
    update of Debian and Ubuntu. perl -e and a script outside a package do not count.
    """
    exe = (proc.get("exe_path") or "").strip()
    if not re.match(r"^/usr/bin/perl[0-9.]*$", exe):
        return ""
    partes = (proc.get("cmd") or "").split()
    if partes and os.path.basename(partes[0]) == os.path.basename(exe):
        partes = partes[1:]
        while partes and partes[0] in ("-w", "-W", "-T", "-wT"):
            partes = partes[1:]
    if not partes or not partes[0].startswith(DIRS_DE_MEDIADOR + ("/usr/share/",)):
        return ""
    from src.collectors.integrity import package_owner
    return partes[0] if package_owner(exe) and package_owner(partes[0]) else ""


def _e_o_proprio_agente(pid):
    """
    The agent reads shadow for the account inventory; it is not a finding.

    By the PID of the process itself, not by the command line: any
    program with "main.py --mode" in its line escaped (AUD-058).
    """
    try:
        return int(pid) == os.getpid()
    except (TypeError, ValueError):
        return False


def _tentativa_de_leitura(pid, proc, nome, cmd, arquivos):
    """[F-613] Finding of a request to open a credential file the process has no permission to read."""
    achado = Finding(
        title="Attempt to open a credential file with no permission to read it (PID %s)" % pid,
        severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="credentials", target="pid:%s" % pid,
        description=("%s asked to open %s during the capture, and the file does not let this process read it. The "
                     "password hashes were not read; the attempt says what the process was looking for."
                     % (nome, ", ".join(arquivos))),
        evidence={"pid": pid, "cmd": cmd, "files": arquivos, "uid": proc.get("uid"), "sem_permissao": True},
        technique="T1003.008", confidence=CONF_HEURISTIC)
    molde_t, molde_d = MOLDE_TENTATIVA_DE_CREDENCIAL
    achado.textos = {"title": [molde_t, [str(pid)]], "description": [molde_d, [nome, ", ".join(arquivos)]]}
    return achado


def achado_troca_para_root(pid, proc):
    """A common user that the kernel showed reaching root by no known way (root_sem_oficio, of the engine)."""
    return Finding(
        title="Process became root without sudo, su or another known program (PID %s)" % pid,
        severity=SEV_HIGH, source=SRC_HEURISTIC, category="privilege", target="pid:%s" % pid,
        description=DESCRICAO_TROCA_PARA_ROOT,
        evidence={"pid": pid, "uid": proc.get("uid"), "uid_antes": proc.get("root_sem_oficio"),
                  "programa_da_troca": proc.get("programa_da_troca") or "", "cmd": (proc.get("cmd") or "")[:160],
                  "loginuid": proc.get("loginuid"), "cred_changes": proc.get("cred_changes") or []},
        technique="T1068", confidence=CONF_CONFIRMED)


def _da_sessao_de_um_usuario(proc):
    """Root process with the login of a common user: root_sem_mediador answers for it."""
    from src.detections.root_sem_mediador import candidato
    return candidato(proc)


def collect_process_security(processos, contexto=None):
    """
    Findings from what the tree already collected (env_risco and seguranca).

    - A non-root account with a high-impact capability: High, confirmed (the
      kernel declared the capability); Low when they are only the network ones.
    - A common user that reached root by no known way: High, confirmed (the
      kernel recorded the change and the program that made it).
    - LD_PRELOAD or LD_AUDIT in the environment: Medium, heuristic (there are
      legitimate uses, such as fakeroot and memory allocators).

    PARAMETER processos: dict pid -> process data (serialized capture).
    PARAMETER contexto: another root for the files, in tests.
    """
    from src.detections._comum import pode_ler
    achados, com_injecao = [], {}
    for pid, proc in (processos or {}).items():
        if not isinstance(proc, dict):
            continue
        cmd = (proc.get("cmd") or "")[:160]
        seg = proc.get("seguranca") or {}
        try:
            uid = int(proc.get("uid"))
        except (TypeError, ValueError):
            uid = None
        # [F-839] Capabilities read while it was root say nothing about the user it became. Only for a
        # process that started as root and left it: a common user that became root stays a finding.
        era_root = seg.get("uid_real") == 0 and proc.get("foi_root") and not proc.get("virou_root")
        if uid not in (None, 0) and seg.get("caps_altas") and not era_root and not _mediador_de_privilegio(proc):
            servico = _servico_de_pacote(proc)
            orfao = _orfao_de_setuid(proc, seg)
            achados.append(Finding(
                title="Non-root process holds high-impact capabilities (PID %s)"
                      % pid,
                severity=SEV_INFO if servico or orfao else severidade_das_caps(seg["caps_altas"]),
                source=SRC_HEURISTIC, category="privilege",
                target="pid:%s" % pid,
                description=("Process of uid %d runs with %s. These capabilities "
                             "give root-level power without uid 0 (module "
                             "loading, reading other processes, raw network, "
                             "bypassing file permissions)."
                             % (uid, ", ".join(seg["caps_altas"]))),
                evidence={"pid": pid, "uid": uid, "uid_efetivo": seg.get("uid_efetivo"),
                          "cmd": cmd, "cap_eff": seg.get("cap_eff"),
                          "no_new_privs": seg.get("no_new_privs"),
                          "seccomp": seg.get("seccomp"),
                          "packaged_service": servico, "child_of_setuid_program": orfao},
                technique="T1548", confidence=CONF_CONFIRMED))
        # [F-866] A fact of its own: until 2026-12-31 a high capability took the place of this finding.
        if proc.get("root_sem_oficio") and not _da_sessao_de_um_usuario(proc):
            achados.append(achado_troca_para_root(pid, proc))
        abertos = [f for f in (proc.get("open_files") or [])
                   if str(f) in ARQUIVOS_DE_CREDENCIAL]
        programa = _programa(proc)
        if abertos and programa not in MEDIADORES_DE_CREDENCIAL \
                and not _e_o_proprio_agente(pid):
            # [F-613] The probe sees the request, not the answer: without permission, it is an attempt.
            recusados = [f for f in abertos if pode_ler(contexto, pid, proc, str(f)) is False]
            abertos = [f for f in abertos if f not in recusados]
            nome = programa or os.path.basename(proc.get("exe_path") or proc.get("exec_path") or "") or "?"
            if recusados:
                achados.append(_tentativa_de_leitura(pid, proc, nome, cmd, sorted(set(recusados))))
        else:
            abertos = []
        if abertos:
            # Low, not absent: the command line can be forged by the process.
            script = _script_perl_de_pacote(proc)
            achados.append(Finding(
                title="Credential file opened by an unexpected program (PID %s)"
                      % pid,
                severity=SEV_LOW if script else SEV_HIGH,
                source=SRC_HEURISTIC, category="credentials",
                target="pid:%s" % pid,
                description=("%s opened %s during the capture. Only "
                             "authentication and account tools have a reason to "
                             "read password hashes; any other program doing it "
                             "is a credential dump candidate."
                             % (nome, ", ".join(sorted(set(abertos))))),
                evidence={"pid": pid, "cmd": cmd, "files": sorted(set(abertos)),
                          "packaged_script": script},
                technique="T1003.008", confidence=CONF_HEURISTIC))
            # [F-480] Template and parts next to the English text: the screen builds
            # title and description in the language of the request.
            molde_t, molde_d = MOLDE_ARQUIVO_DE_CREDENCIAL
            achados[-1].textos = {
                "title": [molde_t, [str(pid)]],
                "description": [molde_d, [nome, ", ".join(sorted(set(abertos)))]]}
        env = proc.get("env_risco") or {}
        injecao = dict((k, v) for k, v in env.items()
                       if k in AMBIENTE_DE_INJECAO and v)
        if injecao:
            com_injecao.setdefault((uid, tuple(sorted(injecao.items()))), []).append((pid, cmd))
    achados.extend(_achados_de_injecao(com_injecao))
    return achados


def _achados_de_injecao(grupos):
    """
    [F-650] One finding per user and value of the variables, with its processes: the variable
    goes down to every child, and each one used to be a finding of its own.
    """
    from src.collectors.process_tree import tetos
    achados, fora = [], {}
    for (uid, itens), processos in sorted(grupos.items(), key=lambda g: str(g[0])):
        dono = tetos().dono(uid)
        if uid not in (None, 0):
            fora.setdefault(dono, [0, 0])
            if fora[dono][0] >= MAX_PROCESSOS_NO_ACHADO:
                fora[dono][1] += len(processos)
                continue
            fora[dono][0] += 1
        injecao = dict(itens)
        processos.sort(key=lambda p: int(p[0]) if str(p[0]).isdigit() else 0)
        pid, cmd = processos[0]
        achados.append(Finding(
            title="Library injection variable in process environment "
                  "(PID %s)" % pid,
            severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="process",
            target="pid:%s" % pid,
            description=("%s loads the listed library into every program "
                         "this process starts. Legitimate tools use it "
                         "(fakeroot, memory allocators); a library from a "
                         "writable directory or unknown to the host is "
                         "injection." % " and ".join(sorted(injecao))),
            evidence={"pid": pid, "cmd": cmd, "uid": uid, "variables": injecao,
                      "processes": [p for p, _c in processos[:MAX_PROCESSOS_NO_ACHADO]],
                      "total_processes": len(processos)},
            technique="T1574.006", confidence=CONF_HEURISTIC))
        achados[-1].dono_dos_restantes = dono
    for achado in achados:
        restantes = fora.get(achado.__dict__.pop("dono_dos_restantes"), [0, 0])
        if restantes[1]:
            achado.evidence["processes_with_other_values_not_listed"] = restantes[1]
    return achados
