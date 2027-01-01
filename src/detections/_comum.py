# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/_comum.py
# DESCRIPTION: Support for the detection modules (not a module: it starts with "_"
#              and discovery skips it): state kept between captures, in the agent
#              state folder, and /proc reading with an alternate root.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import json
import os
import stat
import tempfile


class NaoExecutado(Exception):
    """The module cannot run in this capture; the message says why."""


def caminho(contexto, *partes):
    """Path inside the context root ('/' on the host; another folder in tests)."""
    raiz = getattr(contexto, "raiz", "/") or "/"
    return os.path.join(raiz, *[p.lstrip("/") for p in partes])


PASTAS_INSEGURAS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")


def do_root(no):
    """True when the process runs with the uid of root."""
    return str(no.get("uid")) == "0"


def em_turnos(itens, dono):
    """
    The items of root, in their order, and then one of each common user at a time.

    PARAMETER dono: function that gives the uid of an item. A ceiling applied to this order
    is never used up by one common user (F-571, F-623).
    """
    filas = collections.OrderedDict()
    for item in itens:
        filas.setdefault(str(dono(item)), collections.deque()).append(item)
    saida = list(filas.pop("0", ()))
    while filas:
        for uid in list(filas):
            saida.append(filas[uid].popleft())
            if not filas[uid]:
                del filas[uid]
    return saida


def root_primeiro(processos):
    """
    [F-571] [(pid, node)] in the order every module with a ceiling reads them: root, then one
    process of each common user at a time, those that run from an unsafe folder before. A
    user who starts many processes does not push out what belongs to root or to the others.
    """
    def ordem(item):
        pid, no = item
        exe = no.get("exe_path") or ""
        return not exe.startswith(PASTAS_INSEGURAS), int(pid) if str(pid).isdigit() else 0
    return em_turnos(sorted(((p, n) for p, n in (processos or {}).items() if isinstance(n, dict)), key=ordem),
                     lambda item: item[1].get("uid"))


CAPS_DE_LEITURA = (1 << 1) | (1 << 2)      # CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH
CAPS_DE_DONO = 1 << 3                      # CAP_FOWNER


def _so_de_usuario_comum(contexto, no, caps):
    """
    Whether the process has only the power of its uid: True, False, or None when not known.

    A process that ended has no /proc: its program then answers, when it is known and has
    neither the setuid or setgid bit nor capabilities of its own.
    """
    if do_root(no):
        return False
    if no.get("uid") is None or no.get("foi_root") or no.get("container_id") or "mnt" in (no.get("ns_diff") or ()):
        return None      # it had the power before, or the path is of another mount table
    seg = no.get("seguranca") or {}
    if seg.get("uid_efetivo") is not None and seg.get("cap_eff") is not None:
        try:
            return seg["uid_efetivo"] != 0 and not int(str(seg["cap_eff"]), 16) & caps
        except ValueError:
            return None
    exe = no.get("exe_path") or no.get("exec_path") or ""
    if not exe.startswith("/") or no.get("exe_deleted"):
        return None
    try:
        arquivo = caminho(contexto, exe)
        if os.stat(arquivo).st_mode & (stat.S_ISUID | stat.S_ISGID):
            return None
        return None if "security.capability" in os.listxattr(arquivo) else True
    except (OSError, AttributeError):
        return None


def _grupos(contexto, pid, no):
    """Groups of the process, from /proc or, when it ended, those of the account; None when not known."""
    try:
        with open(caminho(contexto, "/proc", str(pid), "status"), errors="replace", newline="\n") as arq:
            linhas = dict(l.split(":", 1) for l in arq if l.startswith(("Gid:", "Groups:")))
        return set(int(g) for g in (linhas["Gid"] + linhas["Groups"]).split())
    except (OSError, KeyError, ValueError):
        pass
    try:
        import pwd
        conta = pwd.getpwuid(int(no.get("uid")))
        return set(os.getgrouplist(conta.pw_name, conta.pw_gid))
    except (ImportError, KeyError, ValueError, TypeError, OSError):
        return None


def pode_ler(contexto, pid, no, arquivo):
    """
    [F-613] Whether the process has permission to read the file: True, False, or None when
    it cannot be told. The probe sees the request to open a file, not the answer of the
    kernel, so a refused one is only an attempt.
    """
    comum = _so_de_usuario_comum(contexto, no, CAPS_DE_LEITURA)
    if comum is False:
        return True
    try:
        alvo = caminho(contexto, arquivo)
        st = os.stat(alvo)
        uids = (str(no.get("uid")), str((no.get("seguranca") or {}).get("uid_efetivo")))
        if str(st.st_uid) in uids or st.st_mode & stat.S_IROTH:
            return True
        if comum is None or "system.posix_acl_access" in os.listxattr(alvo):
            return None
    except (OSError, AttributeError):
        return None
    if st.st_mode & stat.S_IRGRP:
        grupos = _grupos(contexto, pid, no)
        return None if grupos is None else st.st_gid in grupos
    return False


def pode_mudar_modo(contexto, pid, no, arquivo):
    """[F-614] Whether the process may change the mode of the file: True, False, or None when it cannot be told."""
    comum = _so_de_usuario_comum(contexto, no, CAPS_DE_DONO)
    if comum is False:
        return True
    if not arquivo.startswith("/"):
        try:
            arquivo = os.path.join(os.readlink(caminho(contexto, "/proc", str(pid), "cwd")), arquivo)
        except OSError:
            return None
    try:
        dono = str(os.stat(caminho(contexto, arquivo)).st_uid)
    except OSError:
        return None
    if dono in (str(no.get("uid")), str((no.get("seguranca") or {}).get("uid_efetivo"))):
        return True
    return None if comum is None else False


def ler_estado(contexto, nome, padrao):
    """Module state written in the previous capture, or the default."""
    if not contexto.estado_dir:
        return padrao
    arquivo = os.path.join(contexto.estado_dir, "deteccao_%s.json" % nome)
    try:
        with open(arquivo, "r", errors="replace") as arq:
            valor = json.load(arq)
        return valor if isinstance(valor, type(padrao)) else padrao
    except Exception:
        return padrao


def gravar_estado(contexto, nome, valor):
    """Writes the state through a temporary file and rename, 0600."""
    if not contexto.estado_dir:
        return
    arquivo = os.path.join(contexto.estado_dir, "deteccao_%s.json" % nome)
    fd, tmp = tempfile.mkstemp(prefix=".deteccao-", dir=contexto.estado_dir)
    try:
        with os.fdopen(fd, "w") as arq:
            json.dump(valor, arq)
        os.chmod(tmp, 0o600)
        os.replace(tmp, arquivo)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def nome_do_programa(no):
    """Program name of a captured process: from the executable, else from the command."""
    exe = (no.get("exe_path") or "").replace(" (deleted)", "")
    if exe:
        return os.path.basename(exe)
    cmd = (no.get("cmd") or "").split()
    return os.path.basename(cmd[0]) if cmd else ""


# [AUD-131] Folders where programs installed by the system live: those of
# AUD-058 (src/collectors/process_security.py) plus /opt, where browsers
# packaged by the vendor install themselves (only root writes there).
DIRS_DE_PROGRAMA_INSTALADO = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/",
                              "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/", "/opt/")


def programa_instalado(no):
    """
    [AUD-131] Program name only when the executable proves what it is:
    installed in a system folder, still on disk and outside /memfd:.
    Otherwise "" (no legitimate owner).

    [F-620] A process that ended before /proc was read has no executable; the program the
    kernel was asked to run (exec_path) answers for it. Never argv[0], which the process
    chooses.
    """
    exe = (no.get("exe_path") or no.get("exec_path") or "").strip()
    if (no.get("exe_deleted") or exe.endswith(" (deleted)") or os.path.normpath(exe or "/") != exe
            or not exe.startswith(DIRS_DE_PROGRAMA_INSTALADO)):
        return ""
    return os.path.basename(exe)


def descricao_do_processo(pid, no):
    return "pid %s (%s)" % (pid, (no.get("cmd") or nome_do_programa(no) or "?")[:120])
