# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/root_sem_mediador.py
# DESCRIPTION: Root process of a common user's login session with no legitimate
#              mediator (sudo, su, pkexec, another setuid program of a package)
#              between it and the login (rule AM-001-L1, C-202).
#
# WHY: A local privilege escalation (an exploited kernel bug, a strange setuid
#      file) leaves a root process that still carries the loginuid of the user
#      who logged in, with no mediator in the parent chain. Measured on
#      2026-12-22 in 590,394 processes of 13 hosts: 649 root processes with a
#      common user's loginuid; 303 had sudo in the chain and 331 were sshd and
#      lightdm themselves, which receive the login user and stay root. The 15
#      left were orphans adopted by systemd (gpg-agent, the user systemd), and an
#      orphan of a legitimate sudo looks the same as the orphan of an attack, so
#      an orphan is Info. A fixed name list is not enough: the setuid programs
#      that change to root differ by distribution, so a setuid-root file that
#      belongs to a package counts, with the measured names as support.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import stat

from src.core.findings import Finding, SEV_HIGH, SEV_INFO, SRC_HEURISTIC, CONF_PROBABLE, make_referral
from src.detections._comum import caminho, descricao_do_processo

META = {
    "nome": "root_sem_mediador",
    "versao": "1.0",
    "descricao": "Processo root da sessao de um usuario comum sem sudo, su ou outro mediador entre os pais",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1068"],
}

# loginuid of a process no login session set (kernel default, (uid_t)-1).
SEM_LOGIN = (None, -1, 4294967295)

# Services that receive the login user and stay root while they serve the session.
SERVICOS_DE_LOGIN = ("sshd", "sshd-session", "sshd-auth", "login", "lightdm", "gdm", "gdm3", "gdm-session-worker",
                     "sddm", "sddm-helper", "xdm", "systemd-logind", "cron", "crond", "atd")

# Setuid programs measured on 2026-12-22 in five images and on .161 (support for the
# setuid bit, which a copy outside the package may lack after a reinstall).
MEDIADORES = ("sudo", "sudo-rs", "sudoedit", "su", "runuser", "pkexec", "doas", "gpasswd", "passwd",
              "chsh", "chfn", "chage", "expiry", "crontab", "mount", "umount", "fusermount", "fusermount3",
              "newuidmap", "newgidmap", "unix_chkpwd", "unix2_chkpwd", "pam_timestamp_check", "userhelper",
              "polkit-agent-helper-1", "dbus-daemon-launch-helper", "systemd-run")

# [F-888] The ones whose job is to run a command as root, in a child or in the same process.
EXECUTAM_COMO_ROOT = ("sudo", "sudo-rs", "su", "runuser", "pkexec", "doas", "userhelper")

# [F-871] They change the group only, and stay as root as the parent of the command of the user:
# legitimate themselves, and no explanation for a root process under them.
SO_TROCAM_O_GRUPO = ("newgrp", "sg")

DIRS_DO_SISTEMA = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
                   "/lib/", "/lib64/")
MAX_PAIS_NA_EVIDENCIA = 20
MAX_DO_SERVICO_NA_EVIDENCIA = 20


def _dono_de_pacote(exe):
    from src.collectors.integrity import package_owner
    return package_owner(exe)


def _exe(no):
    """[F-886] Path of the program; of one that ended before it was read, the one the kernel proved."""
    return (no.get("exe_path") or no.get("programa_provado") or "").strip()


def _nome(no):
    exe = _exe(no).replace(" (deleted)", "")
    if exe:
        return exe.rsplit("/", 1)[-1]
    cmd = (no.get("cmd") or "").split()
    return cmd[0].rsplit("/", 1)[-1] if cmd else ""


def _instalado(contexto, no, cache):
    """
    Executable path when it sits in a system folder, is on disk and belongs to a package; else "".

    [F-635] A program whose file is no longer the one it runs (an update of the package
    replaced it) counts only when the image in execution belongs to root.
    """
    exe = _exe(no)
    if not exe or exe.endswith(" (deleted)") or not exe.startswith(DIRS_DO_SISTEMA):
        return ""
    if no.get("exe_deleted") and not _imagem_do_root(contexto, no.get("pid")):
        return ""
    if exe not in cache:
        cache[exe] = bool(os.path.exists(caminho(contexto, exe)) and _dono_de_pacote(exe))
    return exe if cache[exe] else ""


def _imagem_do_root(contexto, pid):
    try:
        return os.stat(caminho(contexto, "/proc", str(pid), "exe")).st_uid == 0
    except OSError:
        return False


def _setuid_root(contexto, exe):
    try:
        st = os.stat(caminho(contexto, exe))
    except OSError:
        return False
    return bool(st.st_mode & stat.S_ISUID) and st.st_uid == 0


def _root_por_mediador(contexto, no, cache):
    """
    [F-888] True when the kernel saw this process reach root by a program that runs commands as root.

    pkexec, and `exec sudo` in some cases, runs the command in its own process. Another setuid
    program that ends up running a shell was exploited, and stays a finding.
    """
    programa = no.get("root_por") or ""
    return bool(programa.rsplit("/", 1)[-1] in EXECUTAM_COMO_ROOT and not no.get("root_sem_oficio")
                and _instalado(contexto, {"exe_path": programa}, cache))


def papel(contexto, no, cache):
    """'login', 'mediador', 'grupo' or '' for a process of the chain."""
    if _root_por_mediador(contexto, no, cache):
        return "mediador"
    exe = _instalado(contexto, no, cache)
    if not exe:
        return ""
    nome = _nome(no)
    if nome in SERVICOS_DE_LOGIN:
        return "login"
    if nome in SO_TROCAM_O_GRUPO:
        return "grupo"
    # What reached root by no known way may run su afterwards: it explains nothing under it.
    if (nome in MEDIADORES or _setuid_root(contexto, exe)) and not no.get("root_sem_oficio"):
        return "mediador"
    return ""


def _uid(valor):
    try:
        return int(valor)
    except (TypeError, ValueError):
        return None


def _efetivo(no):
    return _uid((no.get("seguranca") or {}).get("uid_efetivo"))


def candidato(no):
    """True for a root process (real or effective) that carries a common user's loginuid."""
    login = _uid(no.get("loginuid"))
    if login in SEM_LOGIN or login == 0:
        return False
    return _uid(no.get("uid")) == 0 or _efetivo(no) == 0


def cadeia(processos, no):
    """Parents of the process, closest first, up to PID 1 or a parent not in the capture (generator)."""
    vistos, atual = set(), no
    while True:
        ppid = _uid(atual.get("ppid"))
        if ppid in (None, 0) or ppid in vistos:
            break
        vistos.add(ppid)
        pai = processos.get(ppid) or processos.get(str(ppid))
        if not isinstance(pai, dict):
            yield ppid, None
            break
        yield ppid, pai
        if ppid == 1:
            break
        atual = pai


def _adotado(contexto, pid, no, cache):
    """
    Reached PID 1 or a user systemd without passing the login: the original parent is gone.

    [F-609] The user systemd is the installed program started by PID 1; any process can
    call itself systemd.
    """
    if pid == 1:
        return True
    return (_uid(no.get("ppid")) == 1 and _nome(no) == "systemd"
            and bool(_instalado(contexto, no, cache)))


def seguir(contexto, processos, no, cache, desfechos):
    """
    (outcome, first parents) of the chain of a process.

    [F-611] The chain is followed to its end: with a ceiling of levels, a user hid an
    escalation behind that many processes. `desfechos` keeps the outcome from each parent
    on, so each process is read once, whatever the number of root processes under it.
    """
    passos, pais, desfecho = [], [], "adotado"
    for ppid, pai in cadeia(processos, no):
        if pai is None:
            desfecho = "fora_da_captura"
            break
        if ppid in desfechos and len(passos) >= MAX_PAIS_NA_EVIDENCIA:
            desfecho = desfechos[ppid]
            break
        funcao = papel(contexto, pai, cache)
        pais.append(ppid)
        if len(passos) < MAX_PAIS_NA_EVIDENCIA:
            passos.append({"pid": ppid, "programa": _nome(pai), "uid": _uid(pai.get("uid")), "papel": funcao})
        if funcao and funcao != "grupo":
            desfecho = funcao
            break
        if _adotado(contexto, ppid, pai, cache):
            break
    desfechos.update((p, desfecho) for p in pais)
    return desfecho, passos


def _sempre_root(no):
    """Root since it was born, during the capture, with no change of user seen by the kernel."""
    return bool(no.get("nasceu_na_captura") and _uid(no.get("uid")) == 0 and _efetivo(no) in (0, None)
                and not no.get("cred_changes") and not no.get("foi_root") and not no.get("virou_root")
                and not no.get("root_sem_oficio"))


def do_servico_de_login(processos, no, passos):
    """
    [F-884] True for a program that the login service itself ran as root (the messages of
    /etc/update-motd.d on Debian and Ubuntu, a script of pam_exec).

    Each process up to the service was born root during the capture, and the service is root. An
    escalation has the user in between: the shell that was his, or the change to root. A chain
    longer than the evidence keeps is not proved.
    """
    if not passos or passos[-1]["papel"] != "login" or passos[-1]["uid"] != 0 or not _sempre_root(no):
        return False
    pais = [processos.get(p["pid"]) or processos.get(str(p["pid"])) or {} for p in passos]
    return not pais[-1].get("root_sem_oficio") and all(_sempre_root(pai) for pai in pais[:-1])


def _achado_do_servico(iniciados):
    return Finding(
        title="Programs that the login service ran as root before the session of the user",
        severity=SEV_INFO, source=SRC_HEURISTIC, category="process", target="login",
        description=DESCRICAO_DO_SERVICO,
        evidence={"quantos": len(iniciados), "processos": iniciados[:MAX_DO_SERVICO_NA_EVIDENCIA]},
        technique="", confidence=CONF_PROBABLE, recommendation=RECOMENDACAO)


def detectar(contexto):
    achados, do_servico = [], []
    processos = contexto.processos or {}
    cache, desfechos = {}, {}
    for pid, no in processos.items():
        if not isinstance(no, dict) or not candidato(no):
            continue
        # What the kernel saw comes first: an exploited program can run su in its own PID afterwards.
        if not no.get("root_sem_oficio") and papel(contexto, no, cache):
            continue      # sshd, lightdm, sudo and the setuid programs themselves
        desfecho, passos = seguir(contexto, processos, no, cache, desfechos)
        if desfecho != "login" and no.get("root_sem_oficio"):
            # The chain leaves the doubt, and the kernel saw the change itself.
            from src.collectors.process_security import achado_troca_para_root
            achados.append(achado_troca_para_root(pid, no))
            continue
        if desfecho == "mediador":
            continue
        if desfecho == "login" and do_servico_de_login(processos, no, passos):
            do_servico.append({"pid": pid, "cmd": (no.get("cmd") or "")[:160], "servico": passos[-1]["programa"],
                               "loginuser": no.get("loginuser")})
            continue
        so_efetivo = _uid(no.get("uid")) != 0
        if desfecho == "login":
            severidade = SEV_HIGH
            titulo = "Root process in a user session with no sudo, su or other mediator"
            descricao = DESCRICAO_ESCALADA
        else:
            severidade = SEV_INFO
            titulo = "Root process of a user session whose original parent is gone"
            descricao = DESCRICAO_ORFAO
        achados.append(Finding(
            title=titulo, severity=severidade, source=SRC_HEURISTIC, category="process",
            target=descricao_do_processo(pid, no), description=descricao,
            evidence={"pid": pid, "uid": no.get("uid"), "uid_efetivo": _efetivo(no),
                      "loginuid": no.get("loginuid"), "loginuser": no.get("loginuser"),
                      "so_efetivo": so_efetivo, "cadeia": passos, "desfecho": desfecho,
                      "encerrado": bool(no.get("exited"))},
            technique="T1068" if severidade == SEV_HIGH else "", confidence=CONF_PROBABLE,
            recommendation=RECOMENDACAO,
            referral=make_referral(
                "Aquisicao de memoria do host e linha do tempo da sessao do usuario",
                "a escalada pode ter vindo de uma falha do kernel, que a captura nao mostra",
                "pid %s" % pid) if severidade == SEV_HIGH else None))
    if do_servico:
        achados.append(_achado_do_servico(do_servico))
    return achados


DESCRICAO_ESCALADA = (
    "This process runs as root but carries the loginuid of a common user, and between it and that user's login "
    "there is no sudo, su, pkexec or other setuid program of a package. A local privilege escalation, through a "
    "kernel bug or a strange setuid file, leaves exactly this. The rule does not see an attack that starts in a "
    "service with no login user, nor one that runs after a legitimate sudo.")
DESCRICAO_ORFAO = (
    "This process runs as root with the loginuid of a common user, and its original parent is gone (it was "
    "adopted by systemd). The orphan of a legitimate sudo looks the same as the orphan of an escalation, so this "
    "is information: check the session of that user in the authentication log.")
DESCRICAO_DO_SERVICO = (
    "The login service, still as root, ran these programs while it opened the session of a common user: the "
    "messages of /etc/update-motd.d or a script of PAM do it. All of them were born as root during the capture, "
    "with no change of user up to the service.")
RECOMENDACAO = (
    "Compare the session of the user in the authentication log (sudo, su, polkit) with the start time of the "
    "process, and look at how the parent chain reached root.")
