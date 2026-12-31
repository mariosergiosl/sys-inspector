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

import collections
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

# [F-892] Options of each family of interpreter. In a group ("-eo", "-uW"), the letters are read in order:
#   valor     takes the rest of the group, or the next argument
#   codigo    the same, and what it takes is the program: there is no file
#   arquivo   the same, and what it takes is the file of the program
#   carrega   the same, and what it takes is a file or a module executed before the program
#   junto     takes the rest of the group and nothing else
# "longas" are the long options that take the next argument.
_OPCOES = {
    "shell": {"longas": ("rcfile", "init-file")},
    "fish": {"valor": "dfo", "codigo": "c", "carrega": "C", "longas": ("init-command", "features", "debug")},
    "python": {"valor": "WXQ", "codigo": "cm", "longas": ("check-hash-based-pycs",)},
    "perl": {"valor": "I", "codigo": "eE", "junto": "MmixCDFVd"},
    "ruby": {"valor": "IEC", "codigo": "e", "carrega": "r", "junto": "ixKTWF"},
    "node": {"valor": "C", "codigo": "ep", "carrega": "r", "longas": (
        "require", "import", "loader", "experimental-loader", "conditions", "input-type", "title")},
    "php": {"valor": "dczStg", "codigo": "rBRE", "arquivo": "fF"},
    "lua": {"valor": "elW"},
    "awk": {"valor": "Fv", "arquivo": "fE", "carrega": "il", "longas": ("field-separator", "assign")},
    "expect": {"valor": "c", "arquivo": "fb"},
    "tclsh": {},
    "java": {"longas": ("cp", "classpath", "class-path", "p", "module-path", "upgrade-module-path", "add-modules",
                        "add-exports", "add-opens", "add-reads", "source", "limit-modules")},
}
_FAMILIAS = {"pypy": "python", "gawk": "awk", "mawk": "awk", "nodejs": "node"}
_FAMILIAS.update((nome, "shell") for nome in _SHELLS if nome != "fish")
_LONGAS_DO_SHELL = ("debug", "debugger", "dump-po-strings", "dump-strings", "help", "init-file", "login", "noediting",
                    "noprofile", "norc", "posix", "pretty-print", "rcfile", "restricted", "verbose", "version",
                    "wordexp")
_RE_ATRIBUICAO = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_RE_FIM_DE_COMANDO = re.compile(r"(;|&&|\|\||\||&|\n)")

CORTE, NAO_LIDO = "...", "[?]"      # as src/core/eventfmt.py writes them
MAX_ABERTOS = 16                    # opened files of an interpreter kept in their order

# What an interpreter opens for itself before the program it was given. A shell opens little: a script under
# /usr/lib or /usr/share is a script.
_RE_DE_TODOS = (r"^/(etc|proc|sys|boot|var/lib|var/cache)/|^/dev/|^/run/(?!user/)|\.so(\.\d+)*$"
                r"|/\.(bash|zsh|ksh|mksh)[a-z_]*$|/\.z(shrc|shenv|profile|login)$|/\.(profile|inputrc|terminfo)(/|$)")
_RE_DO_SHELL = re.compile(
    _RE_DE_TODOS + r"|^/usr/(lib|lib64|share|lib/[^/]+|lib/locale/[^/]+)/(locale|gconv|terminfo|C\.utf8)(/|$)")
_RE_DO_INTERPRETADOR = re.compile(
    _RE_DE_TODOS + r"|^/(usr/(local/)?)?(lib|lib32|lib64|libexec|share|include)/|/lib(64)?/(python|perl|ruby|lua)"
    r"|/(site|dist)-packages(/|$)|/(pyvenv\.cfg|package\.json|php[^/]*\.ini|orig-prefix\.txt|pybuilddir\.txt)$"
    r"|/python[\d.]+t?(\.zip|\._pth)$|/\.gem/")

# How the file of the program is known.
VIA_LINHA, VIA_COMECO, VIA_ABERTO, VIA_PASTA_DO_PAI = "linha", "comeco", "aberto", "pasta_do_pai"


def e_repassador(nome):
    """True for a command that only starts the program given in its arguments (timeout, runuser)."""
    return nome in _REPASSADORES


def _nome(token):
    return token.rsplit("/", 1)[-1].lower()


def nome_da_familia(nome):
    """Kind of interpreter of a program: "shell", "python", "java"."""
    nome = _nome(nome or "")
    familia = nome.rstrip("0123456789.")
    return _FAMILIAS.get(familia, familia)


def interpreta(nome):
    """True for the name, or the path, of a program that runs the file it is given."""
    nome = _nome(nome or "")
    return e_interpretador(nome) or nome in _INTERPRETADORES_A_MAIS + _SHELLS


def usa_a_pasta_atual(programa):
    """[F-896] Whether the current folder may be needed to know the file that this program, given by its path, runs."""
    return not programa.startswith("/") or interpreta(programa) or e_repassador(_nome(programa))


def sem_voltas(caminho, pasta=None):
    """
    [F-892] The absolute path in its direct form, by the text only: nothing is read from the disk, which may be another
    one (container). None for a relative path without the folder it starts from.

    Without "//", "." and "..", and past /proc/<any>/root, which is "/" again, and /proc/self/cwd.
    """
    if not caminho.startswith("/"):
        if not pasta or not pasta.startswith("/"):
            return None
        caminho = pasta + "/" + caminho
    if "/." not in caminho and "//" not in caminho and not caminho.startswith("/proc/") and caminho[-1] != "/":
        return caminho                  # [F-896] nearly all of them: this runs at each file opened
    partes = []
    for parte in caminho.split("/"):
        if parte in ("", "."):
            continue
        if parte == "..":
            del partes[-1:]
            continue
        partes.append(parte)
        if partes[0] == "proc" and (len(partes) == 3 or (len(partes) == 5 and partes[2] == "task")):
            if parte == "root":
                partes = []
            elif parte == "cwd" and partes[1] in ("self", "thread-self") and pasta:
                partes = [p for p in pasta.split("/") if p]
    return "/" + "/".join(partes)


def _temporario(token, pasta=None):
    """The direct path of the file, when it is in a temporary folder."""
    caminho = sem_voltas(token, pasta)
    return caminho if caminho and caminho.startswith(PASTAS_TEMPORARIAS) else None


class _Falta(object):
    """The line ended, for the capture, before the file of the program: `comeco` is what was seen of its path."""
    def __init__(self, comeco=""):
        self.comeco = comeco


class _Leitor(object):
    """What a command line executes: a text, or the list of the program and its arguments."""

    def __init__(self, pasta=None, cortada=False):
        self.pasta = pasta
        self.cortada = cortada
        self.separados = False

    def executa(self, linha):
        """Path in a temporary folder, _Falta (only of a cut line) or None."""
        self.separados = isinstance(linha, (list, tuple))
        # [F-892] No shell reads these arguments: ";" or a space in one of them is only text.
        return self._do_comando(list(linha) if self.separados else _tokens(str(linha)), 0)

    def _arquivo(self, token, familia=""):
        """File handed to the interpreter: its path in a temporary folder, _Falta or None."""
        if self.cortada and token == NAO_LIDO:
            return _Falta()
        if self.cortada and token.endswith(CORTE):
            return _Falta(token[:-len(CORTE)])
        if not token.startswith("/") and familia == "java" and not token.endswith((".java", ".jar")):
            return None                                         # the name of a class
        return _temporario(token, self.pasta)

    def _do_grupo(self, familia, arg, argumentos, i):
        """(position after the option, whether the program was decided, answer) of an option of one dash."""
        opcoes = _OPCOES.get(familia, {})
        letras = arg[1:]
        for j, letra in enumerate(letras):
            if familia in ("perl", "ruby") and letra in "l0" or letra.isdigit():
                continue
            if letra in opcoes.get("junto", ""):
                return i + 1, False, None
            if not any(letra in opcoes.get(tipo, "") for tipo in ("valor", "codigo", "arquivo", "carrega")):
                continue
            resto = letras[j + 1:]
            depois = i + (1 if resto else 2)
            valor = resto or (argumentos[i + 1] if i + 1 < len(argumentos) else "")
            if letra in opcoes.get("arquivo", ""):
                return depois, True, self._arquivo(valor) if valor else None
            if letra in opcoes.get("codigo", ""):
                return depois, True, _temporario(valor)
            if letra in opcoes.get("carrega", "") and _temporario(valor):
                return depois, True, _temporario(valor)
            return depois, False, None
        return i + 1, False, None

    def _do_shell(self, argumentos, nivel):
        """The same, for the shells: "o" and "O" take one argument each, "c" and "s" say there is no file."""
        i, comando, entrada = 0, False, False
        while i < len(argumentos):
            arg = argumentos[i]
            if self.cortada and arg in (CORTE, NAO_LIDO):
                break
            if arg in ("-", "--"):
                i += 1
                break
            if arg[:1] not in ("-", "+") or len(arg) == 1:      # [F-908] an empty argument is not an option
                break
            i += 1
            longa = arg.lstrip("-").split("=")[0]
            if arg.startswith("--") or longa in _LONGAS_DO_SHELL:
                if longa in _OPCOES["shell"]["longas"]:
                    valor = "".join(argumentos[i:i + 1])
                    if _temporario(valor):
                        return _temporario(valor)               # the shell executes this file too
                    i += 1
                continue
            comando = comando or (arg[0] == "-" and "c" in arg)
            entrada = entrada or (arg[0] == "-" and "s" in arg)
            i += arg.count("o") + arg.count("O")
        resto = argumentos[i:]
        if comando:
            # What follows is a command line of its own.
            return self._do_texto(resto[0] if self.separados else " ".join(resto), nivel + 1) if resto else None
        if entrada:
            return None
        return self._arquivo(resto[0]) if resto else None

    def _do_interpretador(self, nome, argumentos, nivel):
        """Program an interpreter runs: its path in a temporary folder, _Falta, or None."""
        familia = nome_da_familia(nome)
        if familia == "shell":
            return self._do_shell(argumentos, nivel)
        longas = _OPCOES.get(familia, {}).get("longas", ())
        i = 0
        while i < len(argumentos):
            arg = argumentos[i]
            if self.cortada and arg in (CORTE, NAO_LIDO):
                # awk has no file of a program without "-f": what it opens is data (F-893).
                return None if familia == "awk" else _Falta()
            if arg == "-":
                return None                                     # the program comes from the standard input
            if arg == "--":
                i += 1
                break
            if familia == "java" and arg == "-jar":
                i += 1
                break
            if familia == "java" and arg in ("-m", "--module"):
                return None
            if arg.startswith("--") or (familia == "java" and arg.startswith("-")):
                i += 1
                if arg.lstrip("-") in longas:
                    if arg.lstrip("-") in ("require", "import", "loader", "experimental-loader") \
                            and i < len(argumentos) and _temporario(argumentos[i]):
                        return _temporario(argumentos[i])
                    i += 1
                elif arg.startswith("--") and "=" not in arg and i + 1 < len(argumentos) \
                        and not argumentos[i].startswith("-") \
                        and not self._arquivo(argumentos[i], familia):
                    # The value of a long option not listed ("--opcao x"): a wrong guess here can only be
                    # about a file handed to an interpreter.
                    i += 1
                continue
            if arg.startswith("-"):
                i, decidido, achado = self._do_grupo(familia, arg, argumentos, i)
                if decidido:
                    return achado
                continue
            if familia == "awk":
                return None                                     # the text of the program
            break
        return self._arquivo(argumentos[i], familia) if i < len(argumentos) else None

    def _do_texto(self, texto, nivel):
        """The same, for the text given to "sh -c", which may have more than one command."""
        if nivel > 5:
            return None
        pasta, separados, self.separados = self.pasta, self.separados, False
        try:
            for n, trecho in enumerate(_RE_FIM_DE_COMANDO.split(texto)):
                # After the first command, the folder may be another one ("cd x; ./y").
                self.pasta = None if n else pasta
                achado = self._do_comando(_tokens(trecho), nivel)
                # What was cut is of a text, not of the arguments of this program.
                if achado and not isinstance(achado, _Falta):
                    return achado
        finally:
            self.pasta, self.separados = pasta, separados
        return None

    def _do_comando(self, tokens, nivel):
        """The same, for one command."""
        while tokens and _RE_ATRIBUICAO.match(tokens[0]):
            tokens = tokens[1:]
        for _ in range(6):
            if not tokens:
                break
            # A name without a folder is looked for in PATH, not in the current folder; with a space, it is a
            # title the process gave to itself ("sshd: user/x").
            achado = _temporario(tokens[0], None if " " in tokens[0] else self.pasta) if "/" in tokens[0] else None
            nome = _nome(tokens[0])
            if achado:
                return achado
            if nome in _REPASSADORES:
                tokens = _do_repassador(nome, tokens[1:])
                continue
            if _RE_CARREGADOR.match(nome):
                tokens = [x for x in tokens[1:] if not x.startswith("--")]
                continue
            if interpreta(nome):
                return self._do_interpretador(nome, tokens[1:], nivel)
            break
        return None


def _tokens(texto):
    return [x for x in (p.strip("'\"") for p in texto.split()) if x]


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


def programa_em_pasta_temporaria(cmdline, pasta=None):
    """
    Path of the temporary folder that the command line executes, or None.

    A path that is only read, written or removed does not count.
    PARAMETER cmdline: the text, or the list of the program and its arguments, which is better:
              in the text, an argument with a space looks like two.
    PARAMETER pasta: current folder of the process, for a relative path.
    """
    if not cmdline:
        return None
    # [F-618] The whole line that the capture keeps (tetos_da_captura.py): cut at 4,096
    # characters, one long argument in front hid the script.
    return _Leitor(pasta).executa(cmdline)


class Abertos(object):
    """
    [F-892] Files a process opened, without what an interpreter opens for itself.

    In a temporary folder nothing is left out: a script there may have any name. An interpreter
    installed there is a finding by its own path.

    The execution and the openings may come by different channels, and be read out of order: the
    latest openings wait for the execution that is before them.
    """
    __slots__ = ("_soltos", "_desde", "_do_programa", "_familia")

    def __init__(self):
        self._soltos = collections.deque(maxlen=MAX_ABERTOS)
        self._desde, self._do_programa, self._familia = 0, None, ""

    def executou(self, programa, quando):
        """A new program started at this instant."""
        self._desde, self._familia = quando, nome_da_familia(programa)
        self._do_programa = [x for x in self._soltos if x[0] >= quando] if interpreta(programa) else None

    def abriu(self, arquivo, quando):
        if arquivo in ("", "."):
            return
        direto = sem_voltas(arquivo)            # None for a relative path: the folder is not known here
        if direto and not direto.startswith(PASTAS_TEMPORARIAS) \
                and (_RE_DO_SHELL if self._familia == "shell" else _RE_DO_INTERPRETADOR).search(direto):
            return
        self._soltos.append((quando, arquivo))
        if self._do_programa is not None and quando >= self._desde and len(self._do_programa) < MAX_ABERTOS:
            self._do_programa.append((quando, arquivo))

    def em_ordem(self):
        """What the program opened since it started, the first one first; empty when it is not an interpreter."""
        return [nome for _quando, nome in sorted(self._do_programa or ())
                if self._familia != "java" or nome.endswith((".jar", ".java", ".class"))]


def le_linha_cortada(linha, pasta=None):
    """What is known by a line that reached the capture cut: a path, _Falta when it ends before the program, or None."""
    return _Leitor(pasta, cortada=True).executa(linha or "")


def programa_dos_abertos(lido, abertos, pasta=None):
    """
    [F-892] (path in a temporary folder, how it is known), or (None, ""), from the answer of le_linha_cortada.

    When the line ends before the file of the program, that file is the one the interpreter
    opened that begins as the piece seen in the line (VIA_COMECO) or, without a piece, the first
    it opened that is not of its own (VIA_ABERTO), which may be data: a "-c" may be in the part
    not seen. A file opened after it is not looked at.
    PARAMETER abertos: files opened by the process, in order (Abertos).
    """
    if not isinstance(lido, _Falta):
        return lido, VIA_LINHA if lido else ""
    for arquivo in abertos or ():
        if arquivo.startswith(lido.comeco):
            programa = _temporario(arquivo, pasta)
            return programa, (VIA_COMECO if lido.comeco else VIA_ABERTO) if programa else ""
    # Not seen being opened: the piece may be enough to know the folder.
    programa = _temporario(lido.comeco, pasta) if lido.comeco.startswith("/") else None
    return (programa + CORTE, VIA_LINHA) if programa else (None, "")


def programa_de_linha_cortada(linha, abertos, pasta=None):
    """The two steps above, at once."""
    return programa_dos_abertos(le_linha_cortada(linha, pasta), abertos, pasta)


def linha_cortada(texto):
    """True when the arguments, as src/core/eventfmt.py writes them, are not all there."""
    return any(x == NAO_LIDO or x.endswith(CORTE) for x in (texto or "").split())


def argumentos_separados(bruto, maximo=-1):
    """[program, argument, ...] of the bytes of /proc/<pid>/cmdline; no more than `maximo` of them."""
    partes = bruto.decode("utf-8", "backslashreplace").split("\0", maximo)
    return partes[:-1] if partes[-1] == "" or len(partes) == maximo + 1 else partes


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
