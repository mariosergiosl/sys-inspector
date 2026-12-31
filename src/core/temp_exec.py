# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/temp_exec.py
# DESCRIPTION: Which file of a temporary folder a command line EXECUTES.
#
# WHY: Until 2.0.3 any argument starting with /tmp counted, and "mktemp -d /tmp/x",
#      "rm -rf /tmp/x", "vim /tmp/notes.txt" and "tar czf /tmp/b.tgz /etc" showed as
#      Critical with the text "Executed from unsafe path" (F-485). Measured on
#      2026-12-22 in 266,668 stored processes of 13 hosts: 379 accused, 30 with
#      this rule.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
"""
What counts: the program itself in the folder, or the program handed to an
interpreter, also behind commands that only start another one (env, nohup, timeout).
"""

import re

from src.core.correlation import e_interpretador

PASTAS_TEMPORARIAS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")

# Commands that start the program given in their arguments: name -> (short options
# that take a value in the next argument, own arguments before the program).
_REPASSADORES = {
    "env": ("uCS", 0), "nohup": ("", 0), "setsid": ("", 0), "timeout": ("ks", 1),
    "nice": ("n", 0), "ionice": ("cnp", 0), "stdbuf": ("ioe", 0), "time": ("fo", 0),
    "sudo": ("ugCDhpRrTUt", 0), "doas": ("uC", 0), "chrt": ("TPD", 1), "taskset": ("", 1),
    "flock": ("wE", 1), "xargs": ("aEdILnPs", 0), "strace": ("abeEoOpPsSuX", 0),
    "chroot": ("", 1), "unshare": ("SG", 0), "nsenter": ("tSG", 0), "watch": ("n", 0),
    "exec": ("a", 0), "command": ("", 0), "source": ("", 0), ".": ("", 0), "busybox": ("", 0),
    "systemd-run": ("ptuEMH", 0), "runuser": ("ugG", 0),
}
# The dynamic loader runs the file it receives.
_RE_CARREGADOR = re.compile(r"^ld(-linux.*|-musl.*|\d*)\.so(\.\d+)*$")

_INTERPRETADORES_A_MAIS = ("java", "gawk", "mawk", "tclsh", "expect", "fish", "pypy", "pypy3", "nodejs")
_SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "ash", "fish")

# Options of interpreters whose next argument is a value, and not the program.
_OPCOES_COM_VALOR = {
    "bash": ("-O", "+O", "-o", "+o"), "python": ("-W", "-X"), "ruby": ("-I", "-E"),
    "perl": ("-I",), "php": ("-d", "-c", "-z"), "java": ("-cp", "-classpath", "--class-path"),
}
_RE_ATRIBUICAO = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_RE_FIM_DE_COMANDO = re.compile(r"(;|&&|\|\||\||&|\n)")


def e_repassador(nome):
    """True for a command that only starts the program given in its arguments (timeout, runuser)."""
    return nome in _REPASSADORES


def _nome(token):
    return token.rsplit("/", 1)[-1].lower()


def _temporario(token):
    return token if token.startswith(PASTAS_TEMPORARIAS) else None


def _do_repassador(nome, argumentos):
    """Command line that the command starts, without its own options and arguments."""
    com_valor, proprios = _REPASSADORES[nome]
    i = 0
    while i < len(argumentos):
        arg = argumentos[i]
        if arg == "--":
            i += 1
            break
        if arg.startswith("-") and len(arg) > 1:
            # "-n 5" takes the next one; "-n5" and "--adjustment=5" do not.
            i += 2 if len(arg) == 2 and arg[1] in com_valor else 1
        elif _RE_ATRIBUICAO.match(arg):
            i += 1
        elif proprios:
            proprios -= 1
            i += 1
        else:
            break
    return argumentos[i:]


def _do_interpretador(nome, argumentos, nivel):
    """Program an interpreter runs, when it is in a temporary folder."""
    familia = nome.rstrip("0123456789.")
    com_valor = _OPCOES_COM_VALOR.get("bash" if familia in _SHELLS else familia, ())
    i = 0
    while i < len(argumentos):
        arg = argumentos[i]
        if arg in com_valor:
            i += 2
        elif familia in _SHELLS and re.match(r"^-[abd-z]*c[a-z]*$", arg):
            # What follows is a command line of its own, after any other option.
            resto = argumentos[i + 1:]
            while resto and resto[0].startswith("-"):
                resto = resto[1:]
            return _da_linha(" ".join(resto), nivel + 1)
        elif arg in ("-c", "-e", "-m", "-r") and familia not in ("java",) + _SHELLS:
            # Code or module: no program file. "node -r file" loads the file.
            return _temporario(argumentos[i + 1]) if i + 1 < len(argumentos) else None
        elif arg in ("-f", "-jar"):
            # The program is this file; what comes next is data.
            return _temporario(argumentos[i + 1]) if i + 1 < len(argumentos) else None
        elif arg.startswith("-") or arg.startswith("+"):
            i += 1
        else:
            # Also the file of a long option not listed ("--rcfile x"): a wrong guess
            # here can only be about a file handed to an interpreter.
            achado = _temporario(arg)
            if achado or not (i and argumentos[i - 1].startswith("--")):
                return achado
            i += 1
    return None


def _da_linha(linha, nivel=0):
    if nivel > 5:
        return None
    for trecho in _RE_FIM_DE_COMANDO.split(linha):
        tokens = [x for x in (p.strip("'\"") for p in trecho.split()) if x]
        while tokens and _RE_ATRIBUICAO.match(tokens[0]):
            tokens = tokens[1:]
        for _ in range(6):
            if not tokens:
                break
            achado = _temporario(tokens[0])
            nome = _nome(tokens[0])
            if achado:
                return achado
            if nome in _REPASSADORES:
                tokens = _do_repassador(nome, tokens[1:])
                continue
            if _RE_CARREGADOR.match(nome):
                tokens = [x for x in tokens[1:] if not x.startswith("--")]
                continue
            if e_interpretador(nome) or nome in _INTERPRETADORES_A_MAIS + _SHELLS:
                achado = _do_interpretador(nome, tokens[1:], nivel)
                if achado:
                    return achado
            break
    return None


def programa_em_pasta_temporaria(cmdline):
    """
    Path of the temporary folder that the command line executes, or None.

    A path that is only read, written or removed does not count.
    """
    if not cmdline:
        return None
    # [F-618] The whole line that the capture keeps (tetos_da_captura.py): cut at 4,096
    # characters, one long argument in front hid the script.
    return _da_linha(str(cmdline))


# Programs that run installation scripts from /var/tmp/rpm-tmp.*. rpmbuild does it too, but
# with what the author of the .spec wrote, and any user runs it (F-633).
_INSTALADORES = ("rpm", "zypper", "dnf", "dnf5", "dnf-3", "yum", "packagekitd", "zypp-rpm",
                 "rpm-ostree", "microdnf")
_PASTAS_DO_SISTEMA = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/",
                      "/usr/libexec/")
# [F-859] The dnf of RHEL 8 to 10 and of Amazon Linux is a Python program: the kernel gives
# the interpreter as the executable. The command line is not proof; the lock of the package
# database, open in a process of root, is: the transaction keeps it open until the end.
_RE_PYTHON = re.compile(r"(platform-)?python\d*(\.\d+)*")
_TRAVAS_DO_RPM = ("/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock")


def e_script_de_instalacao(caminho, exe_do_pai, uid_do_pai, arquivos_do_pai=()):
    """
    True for /var/tmp/rpm-tmp.* started by the installed package manager, run by root.

    The name alone is not enough: anyone can create a file called rpm-tmp.x.
    """
    exe = exe_do_pai or ""
    if str(uid_do_pai) != "0" or not (caminho or "").startswith("/var/tmp/rpm-tmp."):
        return False
    if not exe.startswith(_PASTAS_DO_SISTEMA):
        return False
    if _nome(exe) in _INSTALADORES:
        return True
    return bool(_RE_PYTHON.fullmatch(_nome(exe))) and any(t in (arquivos_do_pai or ()) for t in _TRAVAS_DO_RPM)
