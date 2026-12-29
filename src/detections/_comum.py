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

import json
import os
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


def root_primeiro(processos):
    """
    [F-571] [(pid, node)] in the order every module with a ceiling reads them: root, then
    what runs from an unsafe folder, then the others. A common user who starts many
    processes does not push out of the ceiling what belongs to root.
    """
    def ordem(item):
        pid, no = item
        exe = no.get("exe_path") or ""
        return (0 if do_root(no) else 1 if exe.startswith(PASTAS_INSEGURAS) else 2,
                int(pid) if str(pid).isdigit() else 0)
    return sorted(((p, n) for p, n in (processos or {}).items() if isinstance(n, dict)), key=ordem)


def ler_estado(contexto, nome, padrao):
    """Module state written in the previous capture, or the default."""
    if not contexto.estado_dir:
        return padrao
    arquivo = os.path.join(contexto.estado_dir, "deteccao_%s.json" % nome)
    try:
        with open(arquivo, "r") as arq:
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
    Otherwise "" (no legitimate owner). Without exe_path, the command name (old
    capture), as before.
    """
    exe = (no.get("exe_path") or "").strip()
    if exe:
        if (exe.startswith("/memfd:") or exe.endswith(" (deleted)")
                or not exe.startswith(DIRS_DE_PROGRAMA_INSTALADO)):
            return ""
        return os.path.basename(exe)
    cmd = (no.get("cmd") or "").split()
    return os.path.basename(cmd[0]) if cmd else ""


def descricao_do_processo(pid, no):
    return "pid %s (%s)" % (pid, (no.get("cmd") or nome_do_programa(no) or "?")[:120])
