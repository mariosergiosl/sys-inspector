# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/persistence.py
# DESCRIPTION: Enumerates Linux persistence mechanisms, the first thing a
#              forensic examiner checks after a suspected compromise: how would
#              the intruder survive a reboot?
#
#              Covered: systemd units, cron/at, rc.local and shell rc files,
#              ld.so.preload, kernel module autoload, udev rules, PAM modules
#              and per-user authorized_keys.
#
#              Emits normalized Finding objects (src/core/findings.py) with the
#              raw evidence attached, so the analyst can verify the reasoning.
#
# DESIGN:      A healthy system has hundreds of units and cron entries, so a
#              plain listing would be noise. Baseline items are reported as a
#              single Info inventory finding; severity is raised only for the
#              indicators that actually matter (unsafe paths, world-writable
#              files, hidden names, recent modification, ld.so.preload).
#
# NOTES:       Read-only. Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import os
import re
import glob
import time
import stat
import shlex
import logging

from src.core.findings import (Finding, SEV_INFO, SEV_LOW, SEV_MEDIUM,
                               SEV_HIGH, SEV_CRITICAL, SRC_PERSISTENCE,
                               CONF_CONFIRMED, CONF_PROBABLE, CONF_HEURISTIC,
                               CUSTODY_NONE, CUSTODY_METADATA, make_referral, desfecho_da_leitura, do_coletor)
from src.core.linhas_de_texto import ate_o_nulo, campos_da_conta, linhas_de_contas
from src.collectors.integrity import describe_provenance, clear_cache

LOG = logging.getLogger("Persistence")

# Severity weights, to compare without depending on the import order.
SEVERITY_RANK = {SEV_INFO: 0, SEV_LOW: 1, SEV_MEDIUM: 2,
                 SEV_HIGH: 3, SEV_CRITICAL: 4}

# Folders from which a legitimate system binary is normally NOT executed.
# Persistence pointing here is a strong indicator of compromise.
UNSAFE_PREFIXES = ("/tmp", "/dev/shm", "/var/tmp", "/run/shm", "/home")

# Window to consider a change "recent" (24h), a sign of new activity.
RECENT_WINDOW_SEC = 24 * 3600

# [F-571] What is read to be analyzed is not what goes in the evidence. Until 2026-12-29
# both were 8 KB: a sudoers rule after 8 KB of comments was not seen, and the collector
# ended as complete. Measured on nine hosts that day: the biggest file has 257 KB (udev),
# and reading whole every file of this module takes at most 5 ms.
MAX_ANALISE = 2 * 1024 * 1024      # characters of each file analyzed
MAX_CONTAS = 64 * 1024 * 1024      # of /etc/passwd: about 800 thousand accounts
MAX_READ_BYTES = 8192              # characters of the file kept in the evidence
MAX_LINHA = 500                    # characters of a line kept in the evidence
MAX_COMENTARIOS = 100              # key comments kept in the evidence (key_count has the total)
MOTIVO_CONTAS = "contas de /etc/passwd lidas so ate %s bytes"


# ------------------------------------------------------------------------------
# HELPERS
# ------------------------------------------------------------------------------
def _read_text(path, limit=MAX_ANALISE):
    """
    Text of a file, '' on error. A file longer than the limit is noted in
    _ARQUIVOS_CORTADOS, which goes in the outcome of the collector.
    """
    try:
        with open(path, "r", errors="replace", newline="\n") as handle:     # [F-828] keeps the carriage return
            texto = handle.read(limit + 1)
    except Exception:
        return ""
    if len(texto) > limit:
        _nota_corte(path)
    return texto[:limit]


def _linhas_do_systemd(texto):
    """
    [F-827] The text with the line ends of systemd and udev, for which a null and a
    carriage return end the line too: what came after them runs, and was read here as
    the tail of a comment or of a value. Measured on systemd 254, 255 and 262.
    """
    return re.sub(r"\r\n?|\x00", "\n", texto) if texto else texto


def _como_o_shell_le(texto):
    """[F-827] The text without nulls, which the shell skips: /t<null>mp/x runs /tmp/x."""
    return texto.replace("\0", "") if texto else texto


# [F-571] Files read only up to the ceiling, and limits that cut the collector now running.
_ARQUIVOS_CORTADOS = []
_LIMITES = []


def _nota_corte(path):
    LOG.warning("File analyzed only in part: %s", path)
    if path not in _ARQUIVOS_CORTADOS:
        _ARQUIVOS_CORTADOS.append(path)


def _linha_do_achado(texto, achado, confere=None):
    """
    (position, "number: line") of the line where the finding is, or (-1, None).

    PARAMETER confere: function of the line that says it is the one that runs, and not a
    mention in a comment; without a line it accepts, the first one with the text counts.
    """
    primeira, pos = (-1, None), texto.find(achado) if achado else -1
    while pos >= 0:
        inicio = texto.rfind("\n", 0, pos) + 1
        fim = texto.find("\n", pos)
        fim = len(texto) if fim < 0 else fim
        linha = texto[inicio:fim]
        if primeira[1] is None or (confere and confere(linha)):
            corte = max(0, pos - inicio - MAX_LINHA // 2)
            esta = (pos, "%d: %s" % (texto.count("\n", 0, pos) + 1, linha[corte:corte + MAX_LINHA].strip()))
            if confere is None or confere(linha):
                return esta
            primeira = esta
        pos = texto.find(achado, fim)
    return primeira


def _trecho(texto, achado=None, confere=None):
    """
    Evidence of a text: its first MAX_READ_BYTES characters, the total when it is longer,
    and the line of the finding when it comes after that.
    """
    evidencia = {"content": texto[:MAX_READ_BYTES]}
    if len(texto) > MAX_READ_BYTES:
        evidencia["content_total"] = len(texto)
        pos, linha = _linha_do_achado(texto, achado, confere)
        if linha and pos + len(achado) > MAX_READ_BYTES:
            evidencia["matched_line"] = linha
    return evidencia


def _regras_na_evidencia(regras, achado=None):
    """The first 20 rules, each one cut, and the one of the finding even when it comes after."""
    escolhidas = regras[:20]
    if achado and not any(achado in r for r in escolhidas):
        escolhidas = escolhidas + [r for r in regras[20:] if achado in r][:1]
    saida = []
    for r in escolhidas:
        corte = max(0, r.find(achado) - MAX_LINHA // 2) if achado else 0
        saida.append(r[corte:corte + MAX_LINHA])
    return saida


# [F-565] Folders the collector now running could not list. collect_persistence empties it
# before each collector and puts what is left in the outcome.
_PASTAS_NAO_LIDAS = []


def _listar(pasta):
    """
    Names in the folder, sorted. A folder that exists and cannot be listed is noted in
    _PASTAS_NAO_LIDAS and gives an empty list, so the collector goes on with the others.
    """
    try:
        return sorted(os.listdir(pasta))
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError as exc:
        LOG.warning("Folder not read: %s (%s)", pasta, exc)
        if pasta not in _PASTAS_NAO_LIDAS:
            _PASTAS_NAO_LIDAS.append(pasta)
        return []


def _glob(pasta, padrao):
    """glob.glob of one folder; it is silent about a folder it cannot list, and _listar is not."""
    _listar(pasta)
    return sorted(glob.glob(os.path.join(pasta, padrao)))


def _conta_da_pasta(home):
    """[F-631] Uid and group of who owns the home folder: only what this account can read is of it."""
    try:
        st = os.stat(home)
        return {"uid": st.st_uid, "gid": st.st_gid}
    except OSError:
        return None


def _read_user_text(path, limit=MAX_ANALISE, conta=None):
    """
    [REV-016] Text of a file inside a user folder, read as root: no symbolic link
    followed, no FIFO opened, regular files only. None when it cannot be read
    that way (the same reader as the accounts and keys detection).
    """
    from src.detections.contas_e_chaves import ler_arquivo_comum
    texto = ler_arquivo_comum(path, limit, conta)
    try:
        if texto is not None and os.lstat(path).st_size > limit:
            _nota_corte(path)
    except OSError:
        pass
    return texto


def _user_link_finding(user, path, technique):
    """
    [REV-016] A startup or key file of an account that is a symbolic link is a
    signal by itself: it is recorded with its target and never followed, so the
    agent does not read, as root, a file the user could not read.
    """
    try:
        destino = os.readlink(path)
    except OSError:
        destino = "?"
    return Finding(
        title="Arquivo de %s e um link simbolico (nao seguido)" % user,
        severity=SEV_LOW, source=SRC_PERSISTENCE, category="persistence",
        target=path,
        description=("A file in the account folder points to %s. The agent "
                     "does not follow links in user folders." % destino),
        evidence={"user": user, "link_target": destino},
        technique=technique)


def _stat_info(path):
    """
    Collects forensic metadata of the path: MAC times, owner and permissions.
    Returns an empty dict if the path is inaccessible.

    Permission is evaluated on the TARGET (os.stat), not on the link: on Linux every
    symlink has mode 0777, so using lstat would mark as "world
    writable" every unit enabled in /etc/systemd/system (which are symlinks to
    /usr/lib), producing false positives in bulk. The MAC times come from lstat, which
    describes the enumerated item itself.
    """
    try:
        lst = os.lstat(path)
    except Exception:
        return {}

    is_link = stat.S_ISLNK(lst.st_mode)
    perm_st = lst
    if is_link:
        try:
            perm_st = os.stat(path)  # follows the link to evaluate the effective permission
        except Exception:
            perm_st = None  # dangling link: no target to evaluate

    return {
        "path": path,
        "size": lst.st_size,
        "uid": lst.st_uid,
        "gid": lst.st_gid,
        "mode": oct(stat.S_IMODE(perm_st.st_mode)) if perm_st else "dangling",
        "mtime": lst.st_mtime,
        "ctime": lst.st_ctime,
        "atime": lst.st_atime,
        "world_writable": bool(perm_st.st_mode & stat.S_IWOTH) if perm_st else False,
        "is_symlink": is_link,
        "link_target": os.path.realpath(path) if is_link else None,
    }


def _is_recent(meta):
    """True if the file was modified within the recent window."""
    mtime = meta.get("mtime")
    if not mtime:
        return False
    return (time.time() - mtime) < RECENT_WINDOW_SEC


def _mudou_com_data_antiga(meta):
    """
    [F-655] True when the inode changed in the recent window and the modification date is
    older: the owner of the file sets that date (touch -d), and not the one of the inode.

    A package installed today also gives an old date to a new file. That is not a sign: the
    file belongs to a package and has what the package installed.
    """
    ctime = meta.get("ctime")
    if not ctime or time.time() - ctime >= RECENT_WINDOW_SEC or _is_recent(meta):
        return False
    if meta.get("uid") != 0:
        return True
    prov = describe_provenance(meta.get("path"))
    # Without a check of the content nothing is said, as before.
    return not (prov.get("packaged") and prov.get("verified") is not False) and not prov.get("unanswered")


def _has_unsafe_path(text, prefixes=UNSAFE_PREFIXES):
    """
    Looks for a reference to suspicious execution paths inside a configuration
    text. Returns the path found or None.

    The lookbehind ensures the prefix sits at a path boundary: without
    it, "/tmp" would match INSIDE "/var/tmp/backdoor" and the finding would report a
    nonexistent path ("/tmp/backdoor"). The search starts at the prefix itself
    to return only the path, without the text before it (e.g. "ExecStart=").
    """
    if not text:
        return None
    for prefix in prefixes:
        pattern = r"(?<![\w/.-])%s/[^\s\"';|)]*" % re.escape(prefix)
        match = re.search(pattern, text)
        if match:
            return match.group(0)[:4096]
    return None


# ------------------------------------------------------------------------------
# EXECUTION OF AN UNSAFE PATH IN A UNIT (F-310)
# ------------------------------------------------------------------------------
# Only what the unit EXECUTES counts: the executable of each Exec*=, and, when it is a
# shell with -c, the first command of each part of the script; when it is an
# interpreter, the script it receives. Until 2026-11-20 any mention of the
# folder in the text counted, and the package klog.service (alias bootmsg.service)
# became "executes from an unsafe path" because it READS /dev/shm/initrd.msg with
# `test -s` and `cat`.
_SHELLS = ("sh", "bash", "dash", "zsh", "ksh")
_INTERPRETADORES_UNIT = _SHELLS + ("python", "python2", "python3", "perl",
                                   "ruby", "node", "php", "lua")
_PALAVRAS_SHELL = ("if", "then", "else", "elif", "fi", "do", "done", "while",
                   "until", "for", "!", "exec", "nohup", "time", "command")
# [F-564] Spaces of the line only: with \s, a unit full of blank lines took quadratic
# time, and "ExecStart=" (which clears the list) swallowed the command of the next line.
_RE_EXEC = re.compile(r"^[^\S\n]*Exec[A-Za-z]*[^\S\n]*=[^\S\n]*(\S.*)$", re.M)
# Commands that execute the next argument; ". " and "source" read the file and
# execute it in the shell itself, and "eval" executes the text.
_REPASSADORES = ("env", "nice", "nohup", "setsid", "stdbuf", "ionice",
                 "chrt", "timeout", "exec")
_EXECUTA_ARQUIVO = (".", "source", "eval")
# Options of the forwarders that consume the next token.
_OPCOES_COM_ARGUMENTO = ("-u", "--unset", "-C", "--chdir", "-s", "--signal",
                         "-k", "--kill-after", "-n", "--adjustment")
_RE_ATRIBUICAO = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _inseguro(token):
    """Is the token a path in an unsafe folder? Returns the path or None."""
    return _has_unsafe_path(token) if token and token.startswith("/") else None


def _nome(token):
    """Executable name without folder and without version suffix."""
    nome = os.path.basename(token or "")
    return nome.rstrip("0123456789.")


def _primeiro_comando_inseguro(script):
    """First unsafe path EXECUTED by a shell script, or None."""
    for trecho in re.split(r";|&&|\|\||\||\n", script or ""):
        palavras = collections.deque(trecho.split())
        while palavras and (palavras[0] in _PALAVRAS_SHELL
                            or _RE_ATRIBUICAO.match(palavras[0])
                            or _nome(palavras[0]) in _REPASSADORES
                            or palavras[0].startswith("-")
                            or re.match(r"^\d+[smhd]?$", palavras[0])):
            # An option that takes an argument (env -u NAME) skips both; the number
            # of "timeout 5" is not the executed one either (AUD-063).
            # [AUD-065] An option at the end of the part, without argument: nothing to skip.
            if palavras[0] in _OPCOES_COM_ARGUMENTO and len(palavras) > 1:
                palavras.popleft()
            palavras.popleft()
        palavras = list(palavras)
        if not palavras:
            continue
        achado = _inseguro(palavras[0])
        if achado:
            return achado
        if palavras[0] in _EXECUTA_ARQUIVO:
            for arg in palavras[1:]:
                achado = _inseguro(arg.strip("'\""))
                if achado:
                    return achado
            continue
        if _nome(palavras[0]) in _INTERPRETADORES_UNIT:
            for arg in palavras[1:]:
                if not arg.startswith("-"):
                    achado = _inseguro(arg)
                    if achado:
                        return achado
                    break
    return None


# [F-571] shlex joins each word character by character: a quoted word of 1 MB took minutes.
# A long line goes through these expressions instead, with the same result (tested).
_LINHA_LONGA = 16384
_RE_PALAVRA = re.compile(r"""(?:[^\s"'\\]|\\.|"(?:[^"\\]|\\.)*"|'[^']*')+""", re.S)
_RE_ASPAS = re.compile(r"""\\(.)|"((?:[^"\\]|\\.)*)"|'([^']*)'""", re.S)
_RE_ESCAPE_EM_ASPAS = re.compile(r'\\(["\\])')


def _sem_aspas(m):
    if m.group(1) is not None:
        return m.group(1)
    if m.group(2) is not None:
        return _RE_ESCAPE_EM_ASPAS.sub(r"\1", m.group(2))
    return m.group(3)


def _palavras_longas(valor):
    """The words of a line as shlex.split gives them, in linear time; ValueError when a quote is open."""
    palavras, fim = [], 0
    for m in _RE_PALAVRA.finditer(valor):
        if valor[fim:m.start()].strip():
            raise ValueError("No closing quotation")
        palavras.append(_RE_ASPAS.sub(_sem_aspas, m.group(0)))
        fim = m.end()
    if valor[fim:].strip():
        raise ValueError("No closing quotation")
    return palavras


def unit_executa_de_caminho_inseguro(conteudo):
    """
    Unsafe path that a systemd unit actually executes, or None.

    PARAMETER conteudo: text of the unit.
    """
    # A line ending in a backslash continues on the next one (systemd.syntax).
    texto = re.sub(r"\\\r?\n", " ", conteudo or "")
    for valor in _RE_EXEC.findall(texto):
        valor = valor.strip().lstrip("-@:+!")
        try:
            tokens = shlex.split(valor) if len(valor) < _LINHA_LONGA else _palavras_longas(valor)
        except ValueError:
            tokens = valor.split()
        # An invoker that only forwards the command (/usr/bin/env, nice, setsid):
        # what actually runs is the first argument after the options.
        tokens = collections.deque(tokens)       # taken from the start in linear time
        while tokens and _nome(tokens[0]) in _REPASSADORES:
            tokens.popleft()
            while tokens and (tokens[0].startswith("-")
                              or _RE_ATRIBUICAO.match(tokens[0])
                              or re.match(r"^\d+[smhd]?$", tokens[0])):
                # env -u NAME /tmp/x: the option and its argument (AUD-063).
                if tokens.popleft() in _OPCOES_COM_ARGUMENTO and tokens:
                    tokens.popleft()
        tokens = list(tokens)
        if not tokens:
            continue
        exe = tokens[0]
        achado = _inseguro(exe)
        if achado:
            return achado
        nome = _nome(exe)
        # -c may come grouped with other options (sh -ec "...").
        pos_c = [i for i, t in enumerate(tokens[1:], 1)
                 if re.match(r"^-[A-Zabd-z]*c[A-Za-z]*$", t)]
        if nome in _SHELLS and pos_c:
            i = pos_c[0]
            if i + 1 < len(tokens):
                achado = _primeiro_comando_inseguro(tokens[i + 1])
                if achado:
                    return achado
        elif nome in _INTERPRETADORES_UNIT:
            for arg in tokens[1:]:
                if not arg.startswith("-"):
                    achado = _inseguro(arg)
                    if achado:
                        return achado
                    break
    return None


# ------------------------------------------------------------------------------
# SUDOERS, DOAS AND PER-USER SHELL STARTUP (C-169)
# ------------------------------------------------------------------------------
# Prefixes for USER files: without /home, which in a .bashrc is the person's
# own folder (PATH=$HOME/bin) and not a sign of anything.
UNSAFE_PREFIXES_USUARIO = ("/tmp", "/dev/shm", "/var/tmp", "/run/shm")
ARQUIVOS_SHELL_USUARIO = (".bashrc", ".bash_profile", ".bash_login",
                          ".profile", ".zshrc", ".zprofile", ".bash_logout")
ARQUIVOS_SHELL_SISTEMA = ("/etc/bashrc", "/etc/zshrc", "/etc/zprofile",
                          "/etc/zsh/zshrc", "/etc/csh.cshrc")


def _nao_e_comentario(linha):
    return not linha.lstrip(" \t").startswith("#")


def _linhas_efetivas(texto):
    """
    Lines that are neither comments nor blank.

    [F-828] Only the line feed ends a line, and only space and tab are skipped: for the
    shell and cron a carriage return or a form feed before "#" is part of a word, and
    what comes after it runs.
    """
    linhas = (l.strip(" \t") for l in (texto or "").split("\n"))
    return [l for l in linhas if l and not l.startswith("#")]


def _doas_sem_senha_sem_cmd(regra):
    """
    A doas rule that allows without password and without restricting the command.

    The options come between permit and the identity in any order
    (permit keepenv nopass maria); until 2026-11-20 only "permit nopass" at the
    start was recognized.
    """
    # A comment at the end of the line (permit nopass maria # x) is removed first: doas
    # has no other use for "#" (AUD-063).
    palavras = regra.split("#", 1)[0].split()
    if not palavras or palavras[0] != "permit":
        return False
    return "nopass" in palavras and "cmd" not in palavras


def _collect_sudoers():
    """
    sudo and doas rules: who can become root, and what runs when they do.

    Finding: a rule that executes something from an unsafe folder (High), a
    NOPASSWD rule without command restriction (Low: common in labs and in service
    accounts, but it is exactly escalation without a password) and a file with
    suspicious attributes. The inventory counts the files read.
    """
    findings = []
    caminhos = ["/etc/sudoers"] + _glob("/etc/sudoers.d", "*")
    caminhos += ["/etc/doas.conf", "/usr/local/etc/doas.conf"]
    lidos = 0
    ilegiveis = []
    for path in caminhos:
        if not os.path.isfile(path):
            continue
        lidos += 1
        # _read_text returns "" without telling an empty file from a file without
        # read permission; without this check the inventory counted as
        # read a sudoers nobody read.
        if not os.access(path, os.R_OK):
            ilegiveis.append(path)
        meta = _stat_info(path)
        bruto = _read_text(path)
        regras = _linhas_efetivas(ate_o_nulo(bruto))
        unsafe = _has_unsafe_path("\n".join(regras), UNSAFE_PREFIXES_USUARIO)
        livres = [r for r in regras
                  if re.search(r"NOPASSWD\s*:\s*ALL\b", r)
                  or _doas_sem_senha_sem_cmd(r)]
        severity, reasons = _escalate(meta, base=SEV_INFO, com_nulo="\0" in bruto)
        if unsafe:
            findings.append(_apply_provenance(Finding(
                title="Regra de sudo/doas executa comando de caminho inseguro",
                severity=SEV_HIGH, source=SRC_PERSISTENCE,
                category="persistence", target=path,
                description=("A privilege rule lets a user run, as root, a "
                             "program stored in a world-writable directory: "
                             "whoever writes there becomes root."),
                evidence={"reference": unsafe, "rules": _regras_na_evidencia(regras, unsafe),
                          "meta": meta},
                technique="T1548.003"), path))
        if livres:
            findings.append(_apply_provenance(Finding(
                title="Regra de sudo/doas sem senha e sem restricao de comando",
                severity=SEV_LOW, source=SRC_PERSISTENCE,
                category="persistence", target=path,
                description=("These rules grant root without a password for "
                             "any command. Common for service and lab accounts, "
                             "and also the shortest path to privilege for "
                             "anyone holding those accounts."),
                evidence={"rules": _regras_na_evidencia(livres), "rule_count": len(livres), "meta": meta},
                technique="T1548.003"), path))
        if severity in (SEV_MEDIUM, SEV_HIGH):
            findings.append(_apply_provenance(Finding(
                title="Arquivo de regra de privilegio com atributos suspeitos",
                severity=severity, source=SRC_PERSISTENCE,
                category="persistence", target=path,
                description="Flagged by: %s." % ", ".join(reasons),
                evidence={"meta": meta}, technique="T1548.003"), path))
    if lidos:
        findings.append(Finding(
            title="Regras de privilegio inventariadas", severity=SEV_INFO,
            source=SRC_PERSISTENCE, category="persistence",
            target="/etc/sudoers, /etc/sudoers.d, doas.conf",
            description=("sudo and doas rule files read in this capture."
                         if not ilegiveis else
                         "sudo and doas rule files found; %d could not be read "
                         "and were NOT checked." % len(ilegiveis)),
            evidence={"count": lidos - len(ilegiveis),
                      "unreadable": ilegiveis}))
    return findings


def _collect_user_shell_init():
    """
    Shell startup files of each account and the system ones that the
    startup script collector does not read (/etc/bashrc, zsh).

    They run at each login of that account: a command planted there comes back whenever
    the person logs in, with no service, no cron and no root.
    """
    findings = []
    candidatos = [(None, p) for p in ARQUIVOS_SHELL_SISTEMA]
    for usuario, home, _shell in _iter_user_homes():
        if not home or home == "/" or not os.path.isdir(home):
            continue
        _listar(home)
        for nome in ARQUIVOS_SHELL_USUARIO:
            candidatos.append((usuario, os.path.join(home, nome)))
    lidos = 0
    for usuario, path in candidatos:
        if usuario and os.path.islink(path):
            findings.append(_user_link_finding(usuario, path, "T1546.004"))
            continue
        if not os.path.isfile(path):
            continue
        if usuario:
            content = _read_user_text(path)
            if content is None:
                continue
        else:
            content = _read_text(path)
        com_nulo = "\0" in content
        content = _como_o_shell_le(content)
        lidos += 1
        meta = _stat_info(path)
        prefixos = UNSAFE_PREFIXES_USUARIO if usuario else UNSAFE_PREFIXES
        unsafe = _has_unsafe_path("\n".join(_linhas_efetivas(content)),
                                  prefixos)
        severity, reasons = _escalate(meta, base=SEV_INFO,
                                      nome_oculto_esperado=bool(usuario), com_nulo=com_nulo)
        if unsafe:
            finding = Finding(
                title=(("Arquivo de inicializacao do shell de %s referencia caminho inseguro" % usuario)
                       if usuario else "Arquivo de inicializacao do shell referencia caminho inseguro"),
                severity=SEV_HIGH, source=SRC_PERSISTENCE,
                category="persistence", target=path,
                description=("A shell startup file runs content from a "
                             "world-writable directory at every login."),
                evidence=dict(_trecho(content, unsafe, _nao_e_comentario), reference=unsafe, meta=meta),
                technique="T1546.004")
            findings.append(_apply_provenance(finding, path) if not usuario
                            else finding)
        elif severity in (SEV_MEDIUM, SEV_HIGH):
            findings.append(Finding(
                title=(("Arquivo de inicializacao do shell de %s modificado recentemente" % usuario)
                       if usuario else "Arquivo de inicializacao do shell modificado recentemente"),
                severity=severity, source=SRC_PERSISTENCE,
                category="persistence", target=path,
                description="Flagged by: %s." % ", ".join(reasons),
                evidence={"meta": meta}, technique="T1546.004"))
    if lidos:
        findings.append(Finding(
            title="Arquivos de inicializacao do shell inventariados", severity=SEV_INFO,
            source=SRC_PERSISTENCE, category="persistence",
            target="~/.bashrc, ~/.profile, /etc/bashrc, zsh",
            description="Per-user and extra system shell startup files read.",
            evidence={"count": lidos}))
    return findings


def _apply_provenance(finding, path):
    """
    Adjusts the finding by the file provenance and attaches the evidence.

    A persistence mechanism that BELONGS to a package is expected system
    software, and must not shout as a compromise; one that belongs to no
    package was put there by someone, and that is the signal that matters.
    A packaged file that no longer matches its source package is the worst
    case: a tampered system.

    Returns the finding itself, already adjusted.
    """
    prov = describe_provenance(path)
    finding.evidence["provenance"] = prov

    if prov.get("packaged"):
        if prov.get("verified") is False:
            # Tampering with a system file: raises to the maximum.
            finding.severity = SEV_CRITICAL
            finding.description += (
                " This file belongs to package %s but no longer matches what "
                "the package installed (%s), which indicates tampering."
                % (prov.get("package"), ", ".join(prov.get("issues") or [])))
        elif prov.get("verified") is None:
            # Belongs to a package, but integrity was NOT verified (today:
            # a host without rpm, like Debian/Ubuntu). Until 2026-11-20 this case fell
            # into the branch below, together with the verified one: a Critical finding
            # became Low with the text "matches what the package installed",
            # a claim nobody checked. The severity stays as is and
            # the text says what is actually known.
            finding.description += (
                " This artifact belongs to the installed package %s, but its "
                "integrity against the package could not be verified on this "
                "host." % prov.get("package"))
        else:
            # Belongs to a package and is intact: expected system behavior.
            if SEVERITY_RANK.get(finding.severity, 0) > SEVERITY_RANK[SEV_LOW]:
                finding.severity = SEV_LOW
            finding.description += (
                " This artifact belongs to the installed package %s and matches "
                "what the package shipped, so it is expected system software."
                % prov.get("package"))
    elif prov.get("unanswered"):
        # [F-647] No answer is not "of no package".
        finding.description += (
            " The package manager did not answer, so it is not known whether this artifact belongs to a package.")
    elif prov.get("package") is None and finding.severity != SEV_INFO:
        finding.description += (
            " This artifact does not belong to any installed package, so it was "
            "placed on the system outside package management.")

    # [C-135] Referral for analysis: an artifact outside a package, or from a tampered
    # package, can only be concluded by examining the file; the report must not
    # suggest that the hosts list closes the analysis on its own.
    fora = ((prov.get("package") is None and not prov.get("unanswered"))
            or (prov.get("packaged") and prov.get("verified") is False))
    if fora and SEVERITY_RANK.get(finding.severity, 0) >= SEVERITY_RANK[SEV_MEDIUM] and not finding.referral:
        finding.referral = make_referral(
            "Exame do arquivo fora do host: conteudo, quem o criou, quando, e o que ele executa",
            ("arquivo de pacote que nao confere com o pacote" if prov.get("packaged")
             else "mecanismo de persistencia colocado fora do gerenciador de pacotes"),
            path)
    return finding


def _lido_inteiro(texto):
    """
    [AUD-250] Whether _read_text reached the end of the file. It stops at
    MAX_ANALISE characters, so a shorter text is the whole file. The size in
    bytes does not prove it: each invalid byte grows to three when encoded back.
    """
    return bool(texto) and len(texto) < MAX_ANALISE


# [F-501] [F-825] [F-826] The two files netplan writes again under /run at each boot, and every line each
# one may have, as netplan 1.1.2 writes them. An exemption by the first word of a command let the others
# pass: a second command after ";", or a setting that changes which program runs (BindPaths, RootDirectory).
_FIXAS_DO_NETPLAN = {
    "/run/systemd/system/netplan-ovs-cleanup.service": frozenset([
        "[Unit]", "Description=OpenVSwitch configuration for cleanup", "DefaultDependencies=no",
        "Wants=ovsdb-server.service", "After=ovsdb-server.service",
        "ConditionFileIsExecutable=/usr/bin/ovs-vsctl", "Before=network.target", "Wants=network.target",
        "[Service]", "Type=oneshot", "TimeoutStartSec=10s", "StartLimitBurst=0",
        "ExecStart=/usr/sbin/netplan apply --only-ovs-cleanup"]),
    "/run/systemd/system/systemd-networkd-wait-online.service.d/10-netplan.conf": frozenset([
        "[Unit]", "ConditionPathIsSymbolicLink=/run/systemd/generator/network-online.target.wants/"
        "systemd-networkd-wait-online.service", "[Service]", "ExecStart="]),
}
_RE_ESPERA_DO_NETPLAN = re.compile(
    r"ExecStart=((?:/usr)?/lib/systemd/systemd-networkd-wait-online)(?: --any -o routable)?"
    r"(?: -i [A-Za-z0-9][A-Za-z0-9_.@-]*(?::[a-z-]+)?)*\Z")


def _unidade_do_netplan(path, conteudo):
    """
    [F-501] Whether this file is one of the two netplan writes again under /run at
    each boot and at each systemctl daemon-reload, so its date is always recent.
    Every line must be one netplan writes there, whole, and the program that runs
    must be packaged. A file longer than what was read is never accepted.
    """
    fixas = _FIXAS_DO_NETPLAN.get(path)
    if fixas is None or not _lido_inteiro(conteudo):
        return False
    programas = set()
    for linha in conteudo.split("\n"):
        linha = linha.strip(" \t")
        espera = _RE_ESPERA_DO_NETPLAN.match(linha) if path.endswith(".conf") else None
        if espera:
            programas.add(espera.group(1))
        elif linha and linha not in fixas:
            return False
        elif linha.startswith("ExecStart=/"):
            programas.add("/usr/sbin/netplan")
    from src.collectors.integrity import package_owner
    return bool(programas) and all(
        package_owner(p) or (p.startswith("/lib/") and package_owner("/usr" + p)) for p in programas)


def _so_comentarios(texto):
    """
    [F-501] Whether the whole file is made of comments and blank lines, so it
    schedules nothing: the .placeholder that Debian ships in /etc/cron.*. A file
    longer than what was read is never declared empty.
    """
    if not _lido_inteiro(texto):
        return False
    return not [l for l in _linhas_efetivas(texto) if l != "\r"]


def _escalate(meta, base=SEV_LOW, nome_oculto_esperado=False, com_nulo=False):
    """
    Adjusts the severity of a persistence item by the forensic indicators
    present in the metadata (world-writable, hidden
    name, recent change).
    """
    severity = base
    reasons = []
    if meta.get("world_writable"):
        severity = SEV_HIGH
        reasons.append("world-writable")
    name = os.path.basename(meta.get("path", ""))
    # A name with a dot is only "hidden" when the mechanism does not expect a dot: the
    # .bashrc and .profile of each account ARE the expected name. Until 2026-11-20
    # every user shell file came out High for "hidden name".
    if name.startswith(".") and not nome_oculto_esperado:
        severity = SEV_HIGH
        reasons.append("hidden name")
    if com_nulo:
        severity = SEV_HIGH         # no tool writes a null in these files, and it hides a line
        reasons.append("null character in the text")
    if _is_recent(meta):
        # An Info base is raised too: sudoers and shell files start at Info, and
        # their recent change stayed invisible (only Low was raised).
        if severity in (SEV_INFO, SEV_LOW):
            severity = SEV_MEDIUM
        reasons.append("modified in the last 24h")
    elif _mudou_com_data_antiga(meta):
        if severity in (SEV_INFO, SEV_LOW):
            severity = SEV_MEDIUM
        reasons.append("changed in the last 24h with an older modification date")
    return severity, reasons


# ------------------------------------------------------------------------------
# COLLECTORS (one per persistence mechanism)
# ------------------------------------------------------------------------------
# Writable folders where an immutable file is anomalous (persistence/anti-
# removal). A legitimate system rarely sets +i on a file in /tmp.
IMMUTABLE_WATCH_DIRS = ("/tmp", "/dev/shm", "/var/tmp")


def _collect_immutable_files():
    """
    Immutable (chattr +i) or append-only (+a) files in writable folders.

    A file that cannot be removed even by root without first removing the
    attribute is an ANTI-REMOVAL technique: the artifact resists cleanup by normal
    means. In /tmp that is anomalous, because a legitimate system does not set +i there.

    WHY IT IS A FINDING, and not a label stuck on the init process: the detection
    has to run DETERMINISTICALLY in every capture, decrypted on the server through the
    same path as the other persistence findings. The previous version added
    a bit to the anomaly_score of PID 1 inside the eBPF engine, and there the detection
    was intermittent. A finding in the collector is the single, reliable source.

    Uses the same bounded scanner (file ceiling, time budget, without
    following socket/FIFO) as process_tree, so two scans of the same fact
    do not diverge.
    """
    from src.collectors.process_tree import _immutable_files_in

    findings = []
    for entrada in _immutable_files_in(IMMUTABLE_WATCH_DIRS, limites=_LIMITES):
        caminho = entrada.rsplit(" (", 1)[0]
        atributos = entrada.rsplit(" (", 1)[-1].rstrip(")")
        meta = _stat_info(caminho)
        findings.append(Finding(
            title="Arquivo imutavel em diretorio gravavel",
            severity=SEV_HIGH,
            source=SRC_PERSISTENCE,
            category="persistence",
            target=caminho,
            description=(
                "A file under a world-writable directory carries the immutable "
                "or append-only attribute. It cannot be removed, even by root, "
                "until the attribute is cleared, which is an anti-removal "
                "technique: the artifact survives ordinary cleanup. Legitimate "
                "software does not mark files immutable under /tmp."),
            evidence={"attributes": atributos, "meta": meta},
            technique="T1222.002",
            confidence=CONF_PROBABLE,
            recommendation=(
                "Inspect the file before removing it. To delete, clear the "
                "attribute first ('chattr -i <path>'), then remove. Investigate "
                "what created it and whether it is referenced by a persistence "
                "mechanism."),
        ))
    return findings


def _collect_ld_preload():
    """
    /etc/ld.so.preload forces a library to load into EVERY dynamically
    linked process. It is rare on legitimate systems and is the classic signature
    of userland rootkits, so any content here is treated as serious.
    """
    findings = []
    path = "/etc/ld.so.preload"
    if not os.path.exists(path):
        return findings

    meta = _stat_info(path)
    content = _read_text(path).strip()
    findings.append(Finding(
        title="ld.so.preload presente",
        severity=SEV_CRITICAL if content else SEV_HIGH,
        source=SRC_PERSISTENCE,
        category="persistence",
        target=path,
        description=("/etc/ld.so.preload forces a shared library into every "
                     "dynamically linked process. It is uncommon on clean "
                     "systems and is a classic userland rootkit technique."),
        evidence=dict(_trecho(content), meta=meta),
        technique="T1574.006",
        confidence=CONF_PROBABLE,
        recommendation=("Verify each listed library against the owning package; "
                        "an unpackaged library here indicates compromise."),
    ))
    return findings


def _collect_systemd_units():
    """
    Enumerates systemd units outside the package folders and highlights those that
    point to unsafe paths or were changed recently.
    """
    findings = []
    unit_dirs = list(PASTAS_DE_UNIT)
    total = 0

    for directory in unit_dirs:
        # [F-641] A drop-in changes ExecStart without touching the unit, a packaged one included.
        for path in _glob(directory, "*.service") + _glob(directory, "*service.d/*.conf"):
            meta = _stat_info(path)
            target_link = meta.get("link_target") or ""

            # A MASKED unit (systemctl mask -> symlink to /dev/null) is a
            # DISABLED service, the opposite of a persistence risk. Since
            # /dev/null has mode 0666, without this branch it would be flagged as
            # "world-writable". It enters neither the inventory nor a finding.
            if meta.get("is_symlink") and target_link == "/dev/null":
                continue

            total += 1
            bruto = _read_text(path)
            content = _linhas_do_systemd(bruto)
            # Only what the unit executes (F-310), not any mention in the text.
            unsafe = unit_executa_de_caminho_inseguro(content)
            severity, reasons = _escalate(meta, base=SEV_INFO, com_nulo="\0" in bruto)
            if path.endswith(".conf") and severity == SEV_MEDIUM and _ajuste_que_nao_executa(content, meta):
                severity, reasons = SEV_INFO, []        # limits, order: nothing that runs

            # A unit that is a symlink to a package file (/usr/lib, /lib) only
            # means an ENABLED service, not a local definition; it does not escalate by
            # attributes. An unsafe path in the content still matters.
            if meta.get("is_symlink") and os.path.realpath(path).startswith(("/usr/lib/systemd/", "/lib/systemd/")):
                severity, reasons = SEV_INFO, []
            elif severity == SEV_MEDIUM and _unidade_do_netplan(path, content):
                severity, reasons = SEV_INFO, []

            if unsafe:
                finding = Finding(
                    title="Unidade do systemd executa de caminho inseguro",
                    severity=SEV_CRITICAL,
                    source=SRC_PERSISTENCE,
                    category="persistence",
                    target=path,
                    description=("A systemd service runs a binary from a "
                                 "world-writable or user-controlled directory, "
                                 "which is how malware commonly survives reboot."),
                    evidence=dict(_trecho(content, unsafe, unit_executa_de_caminho_inseguro), reference=unsafe,
                                  meta=meta),
                    technique="T1543.002",
                    recommendation="Inspect the referenced binary and the unit origin.",
                )
                findings.append(_apply_provenance(finding, path))
            elif severity in (SEV_MEDIUM, SEV_HIGH):
                findings.append(Finding(
                    title="Unidade do systemd com atributos suspeitos",
                    severity=severity,
                    source=SRC_PERSISTENCE,
                    category="persistence",
                    target=path,
                    description="Local systemd unit flagged by: %s." % ", ".join(reasons),
                    evidence=dict(_trecho(content), meta=meta),
                    technique="T1543.002",
                ))

    de_usuario, das_contas = _units_das_contas()
    total += de_usuario
    findings.extend(das_contas)
    if total:
        findings.append(Finding(
            title="Unidades locais do systemd inventariadas",
            severity=SEV_INFO,
            source=SRC_PERSISTENCE,
            category="persistence",
            target=", ".join(unit_dirs),
            description="Baseline count of systemd units outside package directories.",
            evidence={"count": total, "user_units": de_usuario},
        ))
    return findings


PASTAS_DE_UNIT = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                  "/etc/systemd/user")
PASTAS_DE_UNIT_DA_CONTA = (".config/systemd/user", ".local/share/systemd/user")
MAX_UNITS_POR_CONTA = 200
MOTIVO_UNITS = "unidades do systemd de %s lidas so ate %s"
# [F-826] Settings that neither run, nor start, nor change what runs. A closed list: the one of what runs
# left out BindPaths, RootImage, PassEnvironment, OnSuccess and Wants.
_RE_AJUSTE_INERTE = re.compile(
    r"(?:After|Before|Description|Documentation|Restart|RestartSec|WatchdogSec|Nice|Slice|Delegate|KillMode|"
    r"KillSignal|(?:Condition|Assert|Limit|Memory|CPU|IO|Tasks|Timeout|StartLimit|OOM)[A-Za-z]+)\s*=")


def _ajuste_que_nao_executa(conteudo, meta):
    """Whether every line of this drop-in is a section, a comment or an inert setting, and it was read whole."""
    if meta.get("size") == 0:
        return True
    return _lido_inteiro(conteudo) and all(
        re.match(r"\[\w+\]\Z", l) or l.startswith(";") or _RE_AJUSTE_INERTE.match(l)
        for l in _linhas_efetivas(conteudo))


def _units_das_contas():
    """
    [F-641] (units read, findings) of the systemd units of each account.

    They run at the login of the account, or at boot with linger, and need no root to be put
    there. The home folder is where they are expected to run from; the temporary ones are not.
    """
    lidas, achados = 0, []
    for usuario, home, _shell in _iter_user_homes():
        if not home or home == "/":
            continue
        caminhos = [c for p in PASTAS_DE_UNIT_DA_CONTA for padrao in ("*.service", "*service.d/*.conf")
                    for c in _glob(os.path.join(home, p), padrao)]
        if len(caminhos) > MAX_UNITS_POR_CONTA:
            _LIMITES.append((MOTIVO_UNITS, [usuario, MAX_UNITS_POR_CONTA]))
        conta = _conta_da_pasta(home) if caminhos else None
        for path in caminhos[:MAX_UNITS_POR_CONTA]:
            if os.path.islink(path):
                # "systemctl --user enable" links to a unit of the system; mask, to /dev/null.
                if not os.path.realpath(path).startswith((
                        "/usr/lib/systemd/", "/lib/systemd/", "/etc/systemd/", "/dev/null")):
                    achados.append(_user_link_finding(usuario, path, "T1543.002"))
                continue
            bruto = _read_user_text(path, conta=conta)
            if bruto is None:
                continue
            content = _linhas_do_systemd(bruto)
            lidas += 1
            meta = _stat_info(path)
            unsafe = unit_executa_de_caminho_inseguro(content)
            unsafe = _has_unsafe_path(unsafe, UNSAFE_PREFIXES_USUARIO) if unsafe else None
            severity, reasons = _escalate(meta, base=SEV_INFO, com_nulo="\0" in bruto)
            if unsafe:
                achados.append(Finding(
                    title="Unidade do systemd de %s executa de caminho inseguro" % usuario,
                    severity=SEV_HIGH, source=SRC_PERSISTENCE, category="persistence", target=path,
                    description=("A systemd unit of this account runs a program from a world-writable directory "
                                 "whenever the account logs in."),
                    evidence=dict(_trecho(content, unsafe, _nao_e_comentario), user=usuario, reference=unsafe,
                                  meta=meta),
                    technique="T1543.002",
                    recommendation="Inspect the referenced binary and the unit origin."))
            elif severity in (SEV_MEDIUM, SEV_HIGH):
                achados.append(Finding(
                    title="Unidade do systemd de %s com atributos suspeitos" % usuario,
                    severity=severity, source=SRC_PERSISTENCE, category="persistence", target=path,
                    description="Local systemd unit flagged by: %s." % ", ".join(reasons),
                    evidence=dict(_trecho(content), user=usuario, meta=meta), technique="T1543.002"))
    return lidas, achados


# Queue of at(1): openSUSE and SLES; Fedora, Oracle and Amazon Linux; Debian and Ubuntu.
# Crontabs of the users: Red Hat and Fedora; Debian and Ubuntu; openSUSE and SLES.
PASTAS_DE_USUARIO_DO_CRON = ("/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs")
PASTAS_DE_SCRIPT_DO_CRON = ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")
PASTAS_DO_AT = ("/var/spool/atjobs", "/var/spool/at", "/var/spool/cron/atjobs")
_VALOR_DO_AT = r"""(?:\\.|"\n"|[^\\"$`;|&<>()\s])*"""
_RE_AMBIENTE_DO_AT = re.compile(r"^([A-Za-z_]\w*)=(%s); export \1\n" % _VALOR_DO_AT, re.M)
_RE_PASTA_DO_AT = re.compile(r"^cd %s \|\| \{\n\s*echo 'Execution directory inaccessible' >&2\n"
                             r"\s*exit 1\n\}\n" % _VALOR_DO_AT, re.M)
# Variables that make a program load or run a file.
_AMBIENTE_QUE_EXECUTA = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "BASH_ENV", "ENV")


def _comandos_do_at(texto):
    """
    [F-502] What an at job runs. The file also carries the whole environment and
    the folder of who scheduled it: that is no execution, and may hold secrets.
    The variables that load code stay, and of PATH only its temporary folders.
    Only the exact form at(1) writes, with everything escaped, is taken out.
    """
    def _fica(m):
        nome, valor = m.groups()
        if nome == "PATH":
            pastas = [p.rstrip("/") + "/" for p in valor.split(":")]
            pastas = [p for p in pastas if _has_unsafe_path(p, UNSAFE_PREFIXES_USUARIO)]
            return "PATH=%s; export PATH\n" % ":".join(pastas) if pastas else ""
        return m.group(0) if nome in _AMBIENTE_QUE_EXECUTA else ""
    return _RE_PASTA_DO_AT.sub("", _RE_AMBIENTE_DO_AT.sub(_fica, texto))


def _como_o_anacron_le(texto):
    """
    [F-831] The table as anacron reads it: a null is skipped, and a backslash at the end of a
    line joins the next one, also in a comment. Measured on 2.3 and cronie 1.5.7 to 1.7.2.
    """
    return texto.replace("\0", "").replace("\\\n", "") if texto else texto


def _pasta_do_path_com_barra(linha):
    """[F-831] PATH=/tmp:/usr/bin runs what is in /tmp, with no slash after the folder."""
    if not re.match(r"(export[ \t]+)?PATH[ \t]*=", linha):
        return linha
    return re.sub(r"(?<![\w/.-])(%s)(?=[:;\"' \t]|$)" % "|".join(UNSAFE_PREFIXES), r"\1/", linha)


def _collect_cron():
    """
    Enumerates scheduled tasks (system crontabs, anacrontab, cron.d, periodic
    folders and user crontabs) looking for execution of unsafe paths.
    """
    findings = []
    targets = ["/etc/crontab", "/etc/anacrontab", "/etc/cron.d", "/etc/at.allow"] + list(PASTAS_DE_SCRIPT_DO_CRON)
    targets += list(PASTAS_DE_USUARIO_DO_CRON) + list(PASTAS_DO_AT)
    total = 0

    for target in targets:
        if os.path.isfile(target):
            paths = [target]
        else:
            paths = [os.path.join(target, n) for n in _listar(target)]

        for path in paths:
            if not os.path.isfile(path):
                continue
            meta = _stat_info(path)
            bruto = _read_text(path)
            # [F-828] The shell skips a null; cron ends the line there.
            de_shell = target in PASTAS_DO_AT or target in PASTAS_DE_SCRIPT_DO_CRON
            content = _como_o_shell_le(bruto) if de_shell else ate_o_nulo(bruto)
            if target == "/etc/anacrontab":
                content = _como_o_anacron_le(bruto)
            if target in PASTAS_DO_AT:
                if (os.path.basename(path) == ".SEQ" and not meta.get("world_writable")
                        and re.match(r"[0-9a-f]{0,8}\n?\Z", content)):
                    continue        # the job counter of at(1), not a job
                content = _comandos_do_at(content)
            total += 1
            # [F-640] A path in a comment runs nothing. In the crontab of a common user, its own
            # folder is the expected place, and what runs has only the power of that user.
            de_usuario = target in PASTAS_DE_USUARIO_DO_CRON and meta.get("uid") != 0 \
                and os.path.basename(path) != "root"
            unsafe = _has_unsafe_path("\n".join(_pasta_do_path_com_barra(l) for l in _linhas_efetivas(content)),
                                      UNSAFE_PREFIXES_USUARIO if de_usuario else UNSAFE_PREFIXES)
            severity, reasons = _escalate(meta, base=SEV_INFO,
                                          nome_oculto_esperado=_so_comentarios(content), com_nulo="\0" in bruto)

            if unsafe:
                finding = Finding(
                    title="Tarefa agendada executa de caminho inseguro",
                    severity=SEV_HIGH if de_usuario else SEV_CRITICAL,
                    source=SRC_PERSISTENCE,
                    category="persistence",
                    target=path,
                    description=("A cron/at entry executes a binary from a "
                                 "user-writable directory, a common way to "
                                 "re-establish access on a schedule."),
                    evidence=dict(_trecho(content, unsafe, _nao_e_comentario), reference=unsafe, meta=meta),
                    technique="T1053.003",
                    recommendation="Verify the scheduled command and who installed it.",
                )
                findings.append(_apply_provenance(finding, path))
            elif severity in (SEV_MEDIUM, SEV_HIGH):
                findings.append(Finding(
                    title="Tarefa agendada com atributos suspeitos",
                    severity=severity,
                    source=SRC_PERSISTENCE,
                    category="persistence",
                    target=path,
                    description="Cron/at entry flagged by: %s." % ", ".join(reasons),
                    evidence=dict(_trecho(content), meta=meta),
                    technique="T1053.003",
                ))

    if total:
        findings.append(Finding(
            title="Tarefas agendadas inventariadas",
            severity=SEV_INFO,
            source=SRC_PERSISTENCE,
            category="persistence",
            target="cron/at",
            description="Baseline count of cron/at entries found on the host.",
            evidence={"count": total},
        ))
    return findings


def _collect_startup_scripts():
    """
    Checks rc.local and the shell startup scripts, which run at
    each boot or each login and are discreet persistence points.
    """
    findings = []
    candidates = ["/etc/rc.local", "/etc/rc.d/rc.local", "/etc/bash.bashrc",
                  "/etc/profile", "/etc/environment"]
    candidates.extend(_glob("/etc/profile.d", "*.sh"))

    for path in candidates:
        if not os.path.isfile(path):
            continue
        meta = _stat_info(path)
        bruto = _read_text(path)
        content = _como_o_shell_le(bruto)
        unsafe = _has_unsafe_path("\n".join(_linhas_efetivas(content)))
        severity, reasons = _escalate(meta, base=SEV_INFO, com_nulo="\0" in bruto)

        if unsafe:
            findings.append(Finding(
                title="Script de inicializacao referencia caminho inseguro",
                severity=SEV_HIGH,
                source=SRC_PERSISTENCE,
                category="persistence",
                target=path,
                description=("A boot or login script executes content from a "
                             "user-writable directory."),
                evidence=dict(_trecho(content, unsafe, _nao_e_comentario), reference=unsafe, meta=meta),
                technique="T1037",
            ))
        elif severity in (SEV_MEDIUM, SEV_HIGH):
            findings.append(Finding(
                title="Script de inicializacao modificado recentemente",
                severity=severity,
                source=SRC_PERSISTENCE,
                category="persistence",
                target=path,
                description="Startup script flagged by: %s." % ", ".join(reasons),
                evidence={"meta": meta},
                technique="T1037",
            ))
    return findings


def _collect_kernel_modules():
    """
    Checks kernel module autoload. A malicious module loaded at
    boot gives the intruder the most privileged level of persistence.
    """
    findings = []
    conf_paths = []
    for directory in ("/etc/modules-load.d", "/etc/modprobe.d"):
        conf_paths.extend(_glob(directory, "*"))
    if os.path.isfile("/etc/modules"):
        conf_paths.append("/etc/modules")

    for path in conf_paths:
        if not os.path.isfile(path):
            continue
        meta = _stat_info(path)
        content = _read_text(path)
        severity, reasons = _escalate(meta, base=SEV_INFO, com_nulo="\0" in content)
        if severity in (SEV_MEDIUM, SEV_HIGH):
            findings.append(Finding(
                title="Configuracao de carga automatica de modulo do kernel alterada",
                severity=severity,
                source=SRC_PERSISTENCE,
                category="persistence",
                target=path,
                description=("Kernel module autoload config flagged by: %s. A "
                             "malicious module loaded at boot yields kernel-level "
                             "persistence." % ", ".join(reasons)),
                evidence=dict(_trecho(content), meta=meta),
                technique="T1547.006",
            ))
    return findings


def _collect_udev_rules():
    """
    udev rules can run programs when devices are connected, serving as a
    little-monitored persistence trigger.
    """
    findings = []
    for directory in ("/etc/udev/rules.d", "/run/udev/rules.d"):
        for path in _glob(directory, "*.rules"):
            meta = _stat_info(path)
            content = _linhas_do_systemd(_read_text(path))
            efetivas = "\n".join(_linhas_efetivas(content))
            unsafe = _has_unsafe_path(efetivas)
            if unsafe or "RUN" in efetivas:
                severity = SEV_HIGH if unsafe else SEV_LOW
                findings.append(Finding(
                    title="Regra do udev executa programa",
                    severity=severity,
                    source=SRC_PERSISTENCE,
                    category="persistence",
                    target=path,
                    description=("A udev rule runs a program on device events, "
                                 "which can be abused as a persistence trigger."),
                    evidence=dict(_trecho(content, unsafe or "RUN", _nao_e_comentario),
                                  reference=unsafe or "RUN directive", meta=meta),
                    technique="T1547",
                ))
    return findings


def _collect_pam_modules():
    """
    PAM modules intercept authentication; a tampered module captures
    credentials or installs an access backdoor.
    """
    findings = []
    for path in _glob("/etc/pam.d", "*"):
        if not os.path.isfile(path):
            continue
        meta = _stat_info(path)
        bruto = _read_text(path)
        content = ate_o_nulo(bruto)
        unsafe = _has_unsafe_path("\n".join(_linhas_efetivas(content)))
        severity, reasons = _escalate(meta, base=SEV_INFO, com_nulo="\0" in bruto)

        if unsafe:
            findings.append(Finding(
                title="Configuracao do PAM referencia caminho inseguro",
                severity=SEV_CRITICAL,
                source=SRC_PERSISTENCE,
                category="persistence",
                target=path,
                description=("A PAM stack loads a module from a user-writable "
                             "location, which can capture credentials or grant "
                             "unauthorized access."),
                evidence=dict(_trecho(content, unsafe, _nao_e_comentario), reference=unsafe, meta=meta),
                technique="T1556.003",
            ))
        elif severity in (SEV_MEDIUM, SEV_HIGH):
            findings.append(Finding(
                title="Configuracao do PAM modificada recentemente",
                severity=severity,
                source=SRC_PERSISTENCE,
                category="persistence",
                target=path,
                description="PAM config flagged by: %s." % ", ".join(reasons),
                evidence={"meta": meta},
                technique="T1556.003",
            ))
    return findings


def _iter_user_homes():
    """
    Walks the local accounts of /etc/passwd, returning (user, home, shell).
    Avoids depending on the pwd module to keep the read auditable.
    """
    entries = []
    content = _read_text("/etc/passwd", limit=MAX_CONTAS)
    if len(content) >= MAX_CONTAS:
        _LIMITES.append((MOTIVO_CONTAS, [MAX_CONTAS]))
    for line in linhas_de_contas(content):
        parts = campos_da_conta(line)
        if parts:
            entries.append((parts[0], parts[5], parts[6]))
    return entries


def _collect_authorized_keys():
    """
    Authorized SSH keys are the most common form of persistent access: it is enough
    to add a line to the victim's authorized_keys.
    """
    findings = []
    for user, home, _shell in _iter_user_homes():
        if not home or not os.path.isdir(home):
            continue
        _listar(os.path.join(home, ".ssh"))
        for name in ("authorized_keys", "authorized_keys2"):
            path = os.path.join(home, ".ssh", name)
            if os.path.islink(path):
                findings.append(_user_link_finding(user, path, "T1098.004"))
                continue
            if not os.path.isfile(path):
                continue

            content = _read_user_text(path, conta=_conta_da_pasta(home))
            if content is None:
                continue
            meta = _stat_info(path)
            keys = _linhas_efetivas(ate_o_nulo(content))
            if not keys:
                continue

            severity, reasons = _escalate(meta, base=SEV_INFO, com_nulo="\0" in content)
            # The comment/identity of each key helps to recognize its owner.
            comments = []
            for key in keys:
                fields = key.split()
                comments.append(fields[-1][:MAX_LINHA] if len(fields) >= 3 else "(no comment)")

            if severity in (SEV_MEDIUM, SEV_HIGH):
                title = "authorized_keys do SSH modificado recentemente"
                description = ("Authorized SSH keys for user '%s' flagged by: %s. "
                               "Adding a key is the most common way to keep "
                               "persistent remote access." % (user, ", ".join(reasons)))
            else:
                title = "Chaves autorizadas do SSH presentes"
                description = ("User '%s' accepts %d SSH key(s) for remote login. "
                               "Confirm every key belongs to an authorized "
                               "operator." % (user, len(keys)))
                severity = SEV_LOW

            findings.append(Finding(
                title=title,
                severity=severity,
                source=SRC_PERSISTENCE,
                category="persistence",
                target=path,
                description=description,
                evidence={"user": user, "key_count": len(keys),
                          "key_comments": comments[:MAX_COMENTARIOS], "meta": meta},
                technique="T1098.004",
                recommendation="Match each key against your inventory of authorized operators.",
            ))
    return findings


# ------------------------------------------------------------------------------
# CONFIDENCE AND CUSTODY (finding answer contract, D-022)
# ------------------------------------------------------------------------------
def _assign_confidence_custody(finding):
    """
    Fills confidence and custody from STRUCTURED signals of the finding, never
    from the title text (that would be one more copy of the same fact). It does not
    overwrite what the collector already declared explicitly.

    Custody: if there is file metadata ('meta') in the evidence, the artifact was
    stat'ed, so the level is 'metadata only' (hash/copy are roadmap); otherwise nothing
    was preserved (e.g. inventory by count).

    Confidence (only when the collector did not declare it): an inventory/count (Info) is a
    confirmed fact; a finding that extracted a concrete REFERENCE to a binary in an
    unsafe path is a strong indication (likely); the others, escalated by attribute
    or mtime, stay heuristic, which admits false positives.
    """
    ev = finding.evidence or {}
    if not finding.custody:
        finding.custody = {"level": CUSTODY_METADATA if "meta" in ev
                           else CUSTODY_NONE}
    if finding.confidence is None:
        if finding.severity == SEV_INFO:
            finding.confidence = CONF_CONFIRMED
        elif ev.get("reference"):
            finding.confidence = CONF_PROBABLE
        else:
            finding.confidence = CONF_HEURISTIC
    return finding


# ------------------------------------------------------------------------------
# ENTRY POINT
# ------------------------------------------------------------------------------
def collect_persistence(desfecho=None):
    """
    Runs all persistence collectors and returns the list of Findings.

    Each collector is isolated: a failure (permission, missing path) is recorded
    and does not stop the others, so the capture is never lost because of a
    mechanism unavailable on the host.
    """
    collectors = (
        ("ld.so.preload", _collect_ld_preload),
        ("immutable files", _collect_immutable_files),
        ("systemd", _collect_systemd_units),
        ("cron", _collect_cron),
        ("startup scripts", _collect_startup_scripts),
        ("kernel modules", _collect_kernel_modules),
        ("udev", _collect_udev_rules),
        ("pam", _collect_pam_modules),
        ("authorized_keys", _collect_authorized_keys),
        ("sudoers", _collect_sudoers),
        ("user shell init", _collect_user_shell_init),
    )

    # The package check is memoized per path. In the agent the process
    # lives for days, and without clearing at each capture a file verified intact in
    # the first one stayed "intact" after being tampered (found on 2026-11-20:
    # clear_cache existed and nobody called it).
    clear_cache()

    findings = []
    for name, func in collectors:
        del _PASTAS_NAO_LIDAS[:], _ARQUIVOS_CORTADOS[:], _LIMITES[:]
        try:
            findings.extend(do_coletor(func(), "persistence: %s" % name))
            if desfecho is not None:
                desfecho.append(dict({"coletor": "persistence: %s" % name},
                                     **desfecho_da_leitura(_PASTAS_NAO_LIDAS, _LIMITES, _ARQUIVOS_CORTADOS)))
        except Exception as exc:
            LOG.error("Persistence collector '%s' failed: %s", name, exc)
            if desfecho is not None:
                desfecho.append({"coletor": "persistence: %s" % name,
                                 "situacao": "falhou",
                                 "motivo": str(exc)[:200]})
    return [_assign_confidence_custody(f) for f in findings]
