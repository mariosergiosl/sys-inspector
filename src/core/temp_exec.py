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

# [F-902] Options of each family of interpreter, short and long, by what they do with the argument they take (the
# rest of a group like "-eo", the text after "=" of a long one, or the next argument):
#   valor     nothing that matters here
#   texto     commands executed before the program
#   comando   the commands are the program, and what follows are its arguments
#   fim       the program is a text or a module, and what follows are its arguments
#   codigo    the program is a text, but options may still follow
#   junto_de  a text executed together with the program, which is in another option or is the standard input
#   arquivo   the file of the program
#   carrega   a file executed before the program
#   ajuste    a setting, which in PHP may name a file to execute
#   pasta     the current folder is changed
#   classes   files and folders of classes, separated by ":"
#   jar       the file of the program, of any name
#   longa     the name of a long option
# "junto" are the letters that take the rest of the group and nothing else. A letter not listed takes nothing.
# Checked on 2026-12-31 by running bash, dash, python3, perl, ruby, gawk, mawk, tclsh, lua and java; zsh, ksh, fish,
# node, php and expect by their manuals only.
_CURTAS = {
    "fish": {"valor": "dfoDp", "texto": "C", "comando": "c"},
    "python": {"valor": "WXQ", "fim": "cm"},
    "perl": {"valor": "I", "codigo": "eE", "junto": "MmixCDFVd"},
    "ruby": {"valor": "IE", "codigo": "e", "carrega": "r", "pasta": "CX", "junto": "ixKTWF"},
    "node": {"valor": "C", "codigo": "ep", "carrega": "r"},
    "php": {"valor": "ctS", "ajuste": "d", "codigo": "rR", "junto_de": "BE", "arquivo": "fF", "carrega": "z"},
    "lua": {"valor": "el"},
    "awk": {"valor": "Fv", "codigo": "e", "arquivo": "fE", "carrega": "il", "longa": "W", "junto": "dDLop"},
    "expect": {"valor": "cD", "arquivo": "fb"},
}
_LONGAS = {
    "shell": {"carrega": "rcfile init-file", "valor": "emulate"},
    "fish": {"valor": "debug debug-output debug-stack-frames features profile profile-startup",
             "texto": "init-command", "comando": "command"},
    "python": {"valor": "check-hash-based-pycs"},
    "ruby": {"valor": "encoding external-encoding internal-encoding enable disable backtrace-limit"},
    "node": {"valor": "conditions input-type title env-file stack-trace-limit diagnostic-dir redirect-warnings "
                      "icu-data-dir openssl-config trace-event-categories unhandled-rejections dns-result-order "
                      "test-name-pattern test-reporter-destination watch-path experimental-default-type",
             "codigo": "eval print",
             "carrega": "require import loader experimental-loader test-reporter test-global-setup snapshot-blob"},
    "php": {"valor": "php-ini docroot server rf rfunction rc rclass re rextension rz rzendextension ri rextinfo",
            "ajuste": "define", "codigo": "run process-code",
            "junto_de": "process-begin process-end", "arquivo": "file process-file",
            "carrega": "zend-extension"},
    "awk": {"valor": "field-separator assign", "codigo": "source", "arquivo": "file exec", "carrega": "include load"},
    "tclsh": {"valor": "encoding"},
    "java": {"valor": "add-modules add-exports add-opens add-reads limit-modules patch-module source d describe-module",
             "classes": "cp classpath class-path p module-path upgrade-module-path", "fim": "m module", "jar": "jar"},
}
_CURTAS = dict((f, dict((letra, tipo) for tipo, letras in x.items() for letra in letras)) for f, x in _CURTAS.items())
_LONGAS = dict((f, dict((nome, tipo) for tipo, nomes in x.items() for nome in nomes.split())) for f, x in _LONGAS.items())
_ABREVIAM = ("awk", "fish")         # getopt_long: "--fil=x" is "--file=x"
_DO_JAVA = (("-javaagent:", "carrega"), ("-agentpath:", "carrega"), ("-Xbootclasspath/a:", "classes"),
            ("-Xbootclasspath/p:", "classes"), ("-Xbootclasspath:", "classes"))
_AJUSTES_QUE_CARREGAM = ("auto_prepend_file", "auto_append_file", "extension", "zend_extension")
_TERMINACAO = {"ruby": ".rb", "node": ".js", "awk": ".awk"}     # of a file named without one
# Libraries that come with gawk: "-i inplace" is looked for in the current folder first, but it is not there.
_BIBLIOTECAS_DO_AWK = ("assert", "bits2str", "cliff_rand", "ctime", "ftrans", "getopt", "gettime", "group",
                       "have_mpfr", "inplace", "intdiv0", "join", "libintl", "noassign", "ns_passwd", "ord", "passwd",
                       "processarray", "quicksort", "readable", "readfile", "rewind", "round", "shellquote",
                       "strtonum", "tocsv", "walkarray", "zerofile")
_DO_CARREGADOR = ("--library-path", "--glibc-hwcaps-prepend", "--glibc-hwcaps-mask", "--inhibit-rpath", "--argv0")
_DO_CARREGADOR_ABRE = ("--preload", "--audit")
_FAMILIAS = {"pypy": "python", "gawk": "awk", "mawk": "awk", "nodejs": "node"}
_FAMILIAS.update((nome, "shell") for nome in _SHELLS if nome != "fish")
_LONGAS_DO_SHELL = ("debug", "debugger", "dump-po-strings", "dump-strings", "help", "init-file", "login", "noediting",
                    "noprofile", "norc", "posix", "pretty-print", "rcfile", "restricted", "verbose", "version",
                    "wordexp", "emulate")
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
    caminho = sem_voltas(token, pasta) if token else None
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

    def _valor(self, argumentos, i):
        """The argument an option takes; CORTE when the line was cut before it."""
        return argumentos[i] if i < len(argumentos) else CORTE if self.cortada else ""

    def _opcao(self, familia, arg, argumentos, i):
        """(what the option does, or None; its argument; position after both) of the option `arg`, at `i`."""
        if familia == "java":
            for comeco, tipo in _DO_JAVA:
                if arg.startswith(comeco):
                    valor = arg[len(comeco):]
                    return tipo, valor.split("=")[0] if tipo == "carrega" else valor, i + 1
        if arg.startswith("--") or familia in ("java", "tclsh"):
            return self._opcao_longa(familia, arg, argumentos, i)
        letras = arg[1:]
        for j, letra in enumerate(letras):
            if familia in ("perl", "ruby") and letra in "l0" or letra.isdigit():
                continue
            tipo = _CURTAS.get(familia, {}).get(letra)
            if tipo == "junto":
                break
            if tipo is None:
                continue
            resto = letras[j + 1:]
            valor = resto or self._valor(argumentos, i + 1)
            depois = i + (1 if resto else 2)
            if familia == "node" and tipo == "codigo" and not resto and valor.startswith("-"):
                depois = i + 1                                  # "-p" alone
            if tipo == "longa":
                if valor in (CORTE, NAO_LIDO):
                    return "carrega", valor, depois
                return self._opcao_longa(familia, "--" + valor, argumentos, depois - 1)
            return tipo, valor, depois
        return None, "", i + 1

    def _opcao_longa(self, familia, arg, argumentos, i):
        nome, igual, valor = arg.lstrip("-").partition("=")
        if familia == "node":
            nome = nome.replace("_", "-")
        longas = _LONGAS.get(familia, {})
        tipo = longas.get(nome)
        if tipo is None and nome and familia in _ABREVIAM:
            possiveis = [n for n in longas if n.startswith(nome)]
            tipo = longas[possiveis[0]] if len(possiveis) == 1 else None
        if tipo:
            return (tipo, valor, i + 1) if igual else (tipo, self._valor(argumentos, i + 1), i + 2)
        if arg.startswith("--") and not igual and i + 2 < len(argumentos) \
                and not argumentos[i + 1].startswith("-") and not self._arquivo(argumentos[i + 1], familia):
            # The value of a long option not listed ("--opcao x"): a wrong guess here can only be
            # about a file handed to an interpreter.
            return None, "", i + 2
        return None, "", i + 1

    def _carregado(self, familia, valor):
        """File executed before the program: its path in a temporary folder, _Falta or None (also for a name that is
        not looked for in the current folder)."""
        if self.cortada and (valor == NAO_LIDO or valor.endswith(CORTE)):
            return self._arquivo(valor)
        if familia == "node" and valor.startswith("file://"):
            valor = valor[len("file://"):]
        fim, nome = _TERMINACAO.get(familia, ""), valor.rsplit("/", 1)[-1]
        if familia in ("ruby", "node", "php") and not valor.startswith(("/", "./", "../")) \
                or familia == "awk" and valor in _BIBLIOTECAS_DO_AWK or not nome:
            return None
        return _temporario(valor if "." in nome else valor + fim, self.pasta)

    def _das_classes(self, valor):
        """First file of a temporary folder in a list of classes, or _Falta when the list was cut. A folder of classes
        does not say which file is executed."""
        partes = valor.split(":")
        for parte in partes:
            achado = _temporario(parte, self.pasta) if parte.endswith((".jar", ".zip", ".war")) else None
            if achado:
                return achado
        return _Falta() if self.cortada and (valor == NAO_LIDO or valor.endswith(CORTE)) else None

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
            longa = arg.lstrip("-")
            if arg.startswith("--") or longa in _LONGAS_DO_SHELL:
                # bash refuses "--rcfile=x" (measured): only the next argument counts.
                tipo = _LONGAS["shell"].get(longa)
                if tipo:
                    valor, i = self._valor(argumentos, i), i + 1
                    achado = self._carregado("shell", valor) if tipo == "carrega" else None
                    if achado:
                        return achado                           # the shell executes this file too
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
        return self._arquivo(self._valor(argumentos, i))

    def _do_interpretador(self, nome, argumentos, nivel):
        """Program an interpreter runs: its path in a temporary folder, _Falta, or None."""
        familia, pasta = nome_da_familia(nome), self.pasta
        if familia == "shell":
            return self._do_shell(argumentos, nivel)
        try:
            return self._das_opcoes(familia, argumentos, nivel)
        finally:
            self.pasta = pasta

    def _das_opcoes(self, familia, argumentos, nivel):
        """
        [F-902] A line cut before the program was seen is _Falta, whatever the option before the cut; None only
        after an option that says there is no file, and for awk, whose program is a text without "-f": what it
        opens is data (F-893).
        """
        i, sem_arquivo, classes = 0, familia == "awk", None
        while i < len(argumentos):
            arg = argumentos[i]
            if self.cortada and arg in (CORTE, NAO_LIDO):
                break
            if arg == "-":
                return classes                                  # the program comes from the standard input
            if arg == "--":
                i += 1
                break
            if not arg.startswith("-"):
                break
            tipo, valor, i = self._opcao(familia, arg, argumentos, i)
            if tipo == "fim":
                return classes
            if tipo == "jar":
                return self._arquivo(valor)                     # the list of classes is not used
            if tipo in ("texto", "comando"):
                achado = self._do_texto(valor, nivel + 1)
                if achado or tipo == "comando":
                    return achado
            elif tipo == "pasta":
                self.pasta = sem_voltas(valor, self.pasta) if valor not in (CORTE, NAO_LIDO) else None
            elif tipo == "classes":
                classes = classes or self._das_classes(valor)
            elif tipo == "ajuste":
                nome, _igual, valor = valor.partition("=")
                valor = valor.strip("'\"")
                # An extension without a folder is looked for in the folder of the extensions.
                procura = nome in _AJUSTES_QUE_CARREGAM and ("/" in valor or "extension" not in nome)
                achado = _temporario(valor, self.pasta) if procura else None
                if achado:
                    return achado
            elif tipo in ("arquivo", "carrega"):
                achado = self._arquivo(valor) if tipo == "arquivo" else self._carregado(familia, valor)
                if achado:
                    return achado
            sem_arquivo = sem_arquivo or tipo in ("codigo", "arquivo") or (tipo == "junto_de" and not self.cortada)
        if sem_arquivo:
            return classes
        return self._arquivo(self._valor(argumentos, i), familia) or classes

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
                tokens, achado = _do_carregador(tokens[1:], self.pasta)
                if achado:
                    return achado
                continue
            if interpreta(nome):
                return self._do_interpretador(nome, tokens[1:], nivel)
            break
        return None


def _tokens(texto):
    return [x for x in (p.strip("'\"") for p in texto.split()) if x]


def _do_carregador(argumentos, pasta):
    """(command line the dynamic loader runs, library of a temporary folder it was told to load, or None)."""
    i = 0
    while i < len(argumentos) and argumentos[i].startswith("--"):
        if argumentos[i] in _DO_CARREGADOR_ABRE:
            for biblioteca in re.split("[: ]", "".join(argumentos[i + 1:i + 2])):
                achado = _temporario(biblioteca, pasta) if "/" in biblioteca else None
                if achado:
                    return [], achado
        i += 2 if argumentos[i] in _DO_CARREGADOR + _DO_CARREGADOR_ABRE else 1
    return argumentos[i:], None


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
