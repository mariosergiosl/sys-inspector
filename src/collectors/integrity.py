# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/integrity.py
# DESCRIPTION: Provenance and integrity of files on disk, answering two
#              questions a forensic examiner asks about any suspicious artifact:
#              does it belong to an installed package, and has it been modified
#              since it was installed?
#
# WHY IT MATTERS:
#              A systemd unit or cron entry that belongs to a package is
#              expected system software. One that belongs to no package was put
#              there by someone, which is the actual signal. And a packaged file
#              that no longer matches what the package shipped is a tampered
#              system file, one of the strongest indicators of compromise.
#
# NOTES:       Read-only. Degrades silently on systems without a package
#              manager (returns unknown), never breaking a capture.
#              Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import shutil
import logging
import subprocess
import tempfile
import time

LOG = logging.getLogger("Integrity")

# Querying the package manager costs one process per file; the capture
# repeats the same paths, so the result is memoized.
_owner_cache = {}
_verify_cache = {}

# Time ceiling per query: a damaged RPM database must not hang the capture.
_CMD_TIMEOUT = 10

# [F-541] Queries the package manager left without an answer since the cache was
# cleared. "Did not answer" is not "belongs to no package": the caller compares the
# count before and after, and past the ceiling nobody is asked again in the capture.
_silencios = [0]
MAX_SILENCIOS = 3
# [F-669] Seconds the package manager may take in one capture, all its answers together. After
# them nobody is asked again, and what was left counts as a query without an answer.
TETO_DE_CONSULTAS_S = 120.0
_gasto = [0.0]
_DPKG_STATUS = "/var/lib/dpkg/status"

# [F-580] Files asked in one run of the package manager. One run per file took 8 ms (rpm) to
# 24 ms (dpkg) on 2026-12-29: 500 setuid files left in /tmp by a common user added 11 to 32
# seconds to each capture. 501 files in one run: 0.03 second. The database read from
# a slow disk costs rpm up to 130 ms per packaged file (Oracle Linux 9.5 with 1 GB): 50 of them
# stay below _CMD_TIMEOUT, and 500 files of no package are still 10 runs.
LOTE_DE_DONOS = 50
MAX_BYTES_DO_LOTE = 500000
# With one of these "dpkg -S" takes the path as a pattern (dpkg-query(1)).
_CORINGAS_DPKG = "*?[\\"
_TODOS_COM_CORINGA = ["*\\**", "*\\?*", "*\\[*", "*\\\\*"]

# rpm -V attribute codes that indicate relevant tampering with the content.
# See rpm(8): 5=digest(md5), S=size, M=mode, U=user, G=group, T=mtime.
_VERIFY_MEANING = {
    "5": "content digest differs",
    "S": "size differs",
    "M": "permissions differ",
    "U": "owner differs",
    "G": "group differs",
    "L": "symlink target differs",
    "D": "device number differs",
    "T": "modification time differs",
}


RC_SEM_RESPOSTA = -1


def _run(cmd, ambiente=None):
    """Runs a short command and returns (rc, stdout). Never raises."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=ambiente)
        try:
            out, _err = proc.communicate(timeout=_CMD_TIMEOUT)
        except Exception:
            # kill without wait left the child a zombie until the agent ended.
            proc.kill()
            try:
                proc.wait(timeout=_CMD_TIMEOUT)
            except Exception:
                pass
            # [AUD-143] Our own code (not 1): "did not answer" must not be
            # read as an answer of the command.
            return RC_SEM_RESPOSTA, ""
        return proc.returncode, out.decode("utf-8", "replace")
    except Exception as exc:
        LOG.debug("command failed %s: %s", cmd, exc)
        return RC_SEM_RESPOSTA, ""


def sem_resposta():
    """Queries left without an answer since the cache was cleared (F-541)."""
    return _silencios[0]


def _perguntar(cmd, respondeu):
    """
    Asks the package manager, a second time when the first gives no answer.

    PARAMETER respondeu: function of (rc, stdout) that says whether it is an answer.
    """
    rc, out = RC_SEM_RESPOSTA, ""
    for _tentativa in range(2):
        if _silencios[0] >= MAX_SILENCIOS or _gasto[0] >= TETO_DE_CONSULTAS_S:
            _silencios[0] += 1
            return RC_SEM_RESPOSTA, ""
        inicio = time.monotonic()
        rc, out = _run(cmd)
        _gasto[0] += time.monotonic() - inicio
        if respondeu(rc, out):
            return rc, out
        _silencios[0] += 1
    return rc, out


def _dpkg_respondeu(rc, _out):
    """dpkg -S: 0 found, 1 not found; anything else is an error, unless dpkg manages nothing here."""
    if rc in (0, 1):
        return True
    try:
        return rc != RC_SEM_RESPOSTA and os.path.getsize(_DPKG_STATUS) == 0
    except OSError:
        return True      # the tool is installed on a host of another package manager


def has_package_manager():
    """True if there is a queryable package manager on this host."""
    return bool(shutil.which("rpm") or shutil.which("dpkg"))


def package_owner(path):
    """
    Returns the package that owns the file, or None if it belongs to none.

    None also when nobody answered: sem_resposta() grows in that case, and the
    result is not memoized (F-541).

    The path is resolved before the query: units enabled in
    /etc/systemd/system are symlinks to the package file in
    /usr/lib/systemd/system, and asking about the link would wrongly answer
    that nobody owns it.
    """
    if not path or chr(0) in path:
        return None

    try:
        real = os.path.realpath(path)
    except Exception:
        real = path

    if real in _owner_cache:
        return _owner_cache[real]

    owner = None
    antes = sem_resposta()
    # Asks rpm first, then dpkg. The binary existing is not enough for
    # the system to use that manager: the Ubuntu runner ships rpm with an empty
    # database, and asking only it would answer "no owner" for a file that
    # actually belongs to a dpkg package. Trying both and keeping the first
    # positive answer keeps the provenance right on both bases.
    if shutil.which("rpm"):
        # "not owned" comes out on stdout with code 1; a database error only on stderr.
        rc, out = _perguntar(["rpm", "-qf", "--queryformat", "%{NAME}-%{VERSION}-%{RELEASE}", real],
                             lambda c, s: c == 0 or bool(s) or not os.path.exists(real))
        if rc == 0 and out and "not owned" not in out:
            owner = out.strip()
    if owner is None and shutil.which("dpkg"):
        owner = _dpkg_owner(path)

    if owner or sem_resposta() == antes:
        _owner_cache[real] = owner
    return owner


def _na_saida(caminho):
    """The path as _run gives it back: a name with bytes outside UTF-8 comes with a mark in their place."""
    return caminho.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _lote_rpm(reais):
    """
    {path: owner or None} from one "rpm -qf"; None when it gave no usable answer.

    Each path is followed by a marker, a file of no package: what comes before each message
    about the marker belongs to the path in that position. A path whose answer is not exactly
    an owner, or the message that nobody owns it, stays out of the result.
    """
    try:
        fd, marcador = tempfile.mkstemp(prefix="si-marcador-")
    except (IOError, OSError):
        return None
    os.close(fd)
    marcador = os.path.realpath(marcador)
    try:
        args = [a for real in reais for a in (real, marcador)]
        _rc, out = _run(["rpm", "-qf", "--queryformat", "%{NAME}-%{VERSION}-%{RELEASE}\\n"] + args,
                        dict(os.environ, LC_ALL="C", LANG="C"))
    finally:
        try:
            os.unlink(marcador)
        except OSError:
            pass
    grupos = out.split("file %s is not owned by any package\n" % marcador)
    if len(grupos) != len(reais) + 1 or grupos[-1].strip():
        return None
    donos = {}
    for real, texto in zip(reais, grupos):
        texto = texto.rstrip("\n")
        if texto == "file %s is not owned by any package" % _na_saida(real):
            donos[real] = None
        elif texto and not re.search(r"[^A-Za-z0-9._+~^\n-]", texto):
            # A file of two packages: package_owner gives the two names together.
            donos[real] = texto.replace("\n", "")
    return donos


def _lote_dpkg(caminhos):
    """{path: owner or None} from one "dpkg -S" with every spelling; None when it did not answer."""
    grafias = dict((c, _grafias_dpkg(c)) for c in caminhos)
    exatos = sorted(set(g for lista in grafias.values() for g in lista if not any(x in g for x in _CORINGAS_DPKG)))
    pedidos = [exatos] if exatos else []
    if len(exatos) < len(set(g for lista in grafias.values() for g in lista)):
        # Asked one by one, each pattern goes through the whole database. The packaged paths with
        # one of these characters are few: all of them come at once and are compared as text.
        pedidos.append(_TODOS_COM_CORINGA)
    achados = {}
    for args in pedidos:
        rc, out = _run(["dpkg", "-S"] + args)
        if not _dpkg_respondeu(rc, out):
            return None
        for linha in out.splitlines():
            dono = _parse_dpkg_search(linha)
            if dono and ": " in linha:
                achados.setdefault(linha.split(": ", 1)[1], dono)
    return dict((c, next((achados[_na_saida(g)] for g in lista if _na_saida(g) in achados), None))
                for c, lista in grafias.items())


def preparar_donos(caminhos):
    """
    [F-580] Asks the owner of many files in few runs, for package_owner to answer from memory.

    Only a sure answer is kept: a path the run did not answer clearly is asked alone by
    package_owner, with the same rules as before, and does not change the answer of the
    others. A package manager that gives no answer is not asked again here.
    """
    por_real = {}
    for caminho in caminhos:
        if not caminho or chr(0) in caminho:
            continue
        try:
            real = os.path.realpath(caminho)
        except Exception:
            real = caminho
        if real not in _owner_cache:
            por_real.setdefault(real, caminho)
    lotes, atual, tamanho = [], [], 0
    for real in sorted(por_real):
        if atual and (len(atual) >= LOTE_DE_DONOS or tamanho > MAX_BYTES_DO_LOTE):
            lotes.append(atual)
            atual, tamanho = [], 0
        atual.append(real)
        tamanho += len(real) + len(por_real[real])
    if atual:
        lotes.append(atual)
    tem_rpm, tem_dpkg = bool(shutil.which("rpm")), bool(shutil.which("dpkg"))
    if not (tem_rpm or tem_dpkg):
        return
    for lote in lotes:
        if _silencios[0] >= MAX_SILENCIOS:
            return
        donos = _lote_rpm(lote) if tem_rpm else dict((real, None) for real in lote)
        if donos is None:
            return
        if tem_dpkg:
            faltam = [real for real in lote if real in donos and donos[real] is None]
            do_dpkg = _lote_dpkg([por_real[real] for real in faltam]) if faltam else {}
            if do_dpkg is None:
                _owner_cache.update((real, dono) for real, dono in donos.items() if dono)
                return
            donos.update((real, do_dpkg[por_real[real]]) for real in faltam)
        _owner_cache.update(donos)


def _rpm_owns(path):
    """
    True only if rpm recognizes the file as belonging to a
    package. Only rpm can verify the installed content (rpm -V); on a dpkg
    host, or on a host where the rpm binary exists but does not manage the system,
    this check does not apply.
    """
    if not shutil.which("rpm"):
        return False
    rc, out = _perguntar(["rpm", "-qf", path], lambda c, s: c == 0 or bool(s) or not os.path.exists(path))
    return rc == 0 and "not owned" not in out


def _usrmerge_variant(path):
    """
    Switches a path between /bin and /usr/bin (and the like) to work around
    usrmerge. On those systems /bin is a link to /usr/bin, but the dpkg database
    records the path in the form the package installed, so the query needs
    to try both spellings.
    """
    if path.startswith("/usr/"):
        return path[4:]
    if path.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/")):
        return "/usr" + path
    return None


def _parse_dpkg_search(out, com_arquitetura=False):
    """
    Package name in the output of 'dpkg -S', ignoring diversion lines. The
    line is "package[:arch][, other]: path"; com_arquitetura keeps the ":arch".
    """
    for line in out.splitlines():
        if not line or "diversion" in line or ":" not in line:
            continue
        if com_arquitetura and ": " in line:
            return line.split(": ", 1)[0].split(",")[0].strip()
        return line.split(":", 1)[0].split(",")[0].strip()
    return None


_dpkg_verify_cache = {}


def _grafias_dpkg(path):
    """Spellings to look for in the dpkg database, in order: the path, the resolved one, with and without /usr."""
    try:
        real = os.path.realpath(path)
    except Exception:
        real = path
    grafias = []
    for base in (path, real):
        if not base:
            continue
        for cand in (base, _usrmerge_variant(base)):
            if cand and cand not in grafias:
                grafias.append(cand)
    return grafias


def _dpkg_owner(path, com_arquitetura=False):
    """
    Owner through dpkg, resilient to usrmerge and to alternative symlinks.

    The queried path may differ from the one dpkg recorded: with usrmerge
    /bin is a link to /usr/bin, and /bin/sh is an alternative symlink that
    resolves to dash. Tries the original path, the resolved one and the variants
    with and without /usr, keeping the first valid answer.
    """
    for cand in _grafias_dpkg(path):
        # The name of a file is not a pattern: "/usr/lib/*" is not every file of /usr/lib.
        literal = "".join("\\" + c if c in _CORINGAS_DPKG else c for c in cand)
        rc, out = _perguntar(["dpkg", "-S", literal], _dpkg_respondeu)
        if rc == 0:
            pkg = _parse_dpkg_search(out, com_arquitetura)
            if pkg:
                return pkg
    return None


def verify_file(path):
    """
    Checks the file against what the package installed.

    Returns None when there is no way to verify (no owning package or no
    manager), an empty list when the file is intact, or the list of
    differences found (content, size, permissions, owner).

    A system file that no longer matches its source package is a
    strong indicator of tampering.
    """
    if not path:
        return None

    try:
        real = os.path.realpath(path)
    except Exception:
        real = path

    if real in _verify_cache:
        return _verify_cache[real]

    result, antes = None, sem_resposta()
    # Only verifies when rpm itself owns the file. Running rpm -Vf on a
    # dpkg file produces empty output, which would be read as "intact" and would hide
    # tampering on a Debian/Ubuntu host. With no rpm owner, the result stays
    # None (unknown), which is the honest answer.
    if _rpm_owns(real):
        rc, out = _perguntar(["rpm", "-Vf", real], lambda c, s: c != RC_SEM_RESPOSTA)
        if rc == RC_SEM_RESPOSTA:
            # [AUD-143] No answer from rpm: unknown, never intact.
            result = None
        elif rc == 0 and not out.strip():
            result = []  # integro
        else:
            issues = []
            for line in out.splitlines():
                parsed = parse_verify_line(line)
                if not parsed:
                    continue
                attrs, fname = parsed
                # rpm -Vf verifies the whole package; our line is what matters.
                if os.path.realpath(fname) != real:
                    continue
                # "missing" has no attribute letter, and without this line the
                # file deleted from disk came out with no difference, as intact.
                if attrs == "missing":
                    issues.append("file is missing from disk")
                    continue
                for code, meaning in _VERIFY_MEANING.items():
                    if code in attrs:
                        issues.append(meaning)
            result = issues
    elif shutil.which("dpkg"):
        result = _verificar_pelo_dpkg(path, real)

    if result is not None or sem_resposta() == antes:
        # [F-666] No answer is not kept: the next one to ask may have it.
        _verify_cache[real] = result
    return result


def _verificar_pelo_dpkg(path, real):
    """
    [F-081] Check on a Debian/Ubuntu host: "dpkg --verify <package>".
    dpkg only checks the content digest (position 3 of the line, the "5") and the
    deleted file ("missing"); the line only shows when there is a difference.
    None with no owning package; an empty list when the package does not flag the file.
    """
    pacote = _dpkg_owner(path, com_arquitetura=True)
    if not pacote:
        return None
    # [AUD-150] One run per package in the capture (files of the same package
    # reuse the output), and the name with the architecture (pkg:amd64): without it
    # dpkg refuses a package installed for more than one architecture.
    if pacote not in _dpkg_verify_cache:
        resposta = _perguntar(["dpkg", "--verify", pacote], lambda c, s: c != RC_SEM_RESPOSTA)
        if resposta[0] == RC_SEM_RESPOSTA:
            return None
        _dpkg_verify_cache[pacote] = resposta
    rc, out = _dpkg_verify_cache[pacote]
    if rc not in (0, 1):
        return None
    problemas = []
    for linha in out.splitlines():
        lido = parse_verify_line(linha)
        if not lido:
            continue
        configuracao = bool(re.match(r"^\S+\s+c\s+/", linha))
        attrs, fname = lido
        candidatos = {fname, _usrmerge_variant(fname) or fname}
        try:
            candidatos.add(os.path.realpath(fname))
        except Exception:
            pass
        if real not in candidatos and path not in candidatos:
            continue
        if attrs == "missing":
            problemas.append("file is missing from disk")
        elif len(attrs) >= 3 and attrs[2] == "5":
            # An edited configuration file is administration routine; an
            # altered binary is not. The two sentences separate the cases.
            problemas.append("configuration file differs from the package" if configuracao
                             else _VERIFY_MEANING["5"])
    return problemas


def parse_verify_line(line):
    """
    Splits an `rpm -V` line into (attributes, path).

    The format is "SM5DLUGTP <type> <path>", where <type> is a letter that only
    shows for files marked in the package: c (%config), d (%doc), g (%ghost),
    l (%license) and r (%readme). Until 2026-11-20 the reader split only at the first
    space, the path became "c /etc/pam.d/sshd", did not match the file and the
    tampering of a configuration file came out as "intact". "missing"
    in place of the attributes is the file deleted from disk.

    PARAMETER line: one line of the rpm -V output.
    Returns (attrs, path) or None when the line is not about a file.
    """
    parts = line.split(None, 1)
    if len(parts) != 2:
        return None
    attrs, resto = parts[0], parts[1].strip()
    tipo = re.match(r"^[cdglr]\s+(/.*)$", resto)
    if tipo:
        resto = tipo.group(1)
    if not resto.startswith("/"):
        return None
    return attrs, resto


def describe_provenance(path):
    """
    Summarizes the provenance of a path to attach as evidence.

    Keys: package (owner or None), packaged (bool), verified (True/False/None)
    and issues (list of differences when tampered).
    """
    antes = sem_resposta()
    owner = package_owner(path)
    info = {
        "package": owner,
        "packaged": bool(owner),
        "verified": None,
        "issues": [],
    }
    if owner is None and sem_resposta() != antes:
        info["unanswered"] = True       # [F-647] nobody said that it is of no package
    if owner:
        issues = verify_file(path)
        if issues is None:
            info["verified"] = None
        else:
            info["verified"] = not issues
            info["issues"] = issues
    return info


def clear_cache():
    """Clears the memoization (used in tests and between long captures)."""
    _owner_cache.clear()
    _verify_cache.clear()
    _dpkg_verify_cache.clear()
    _silencios[0] = 0
    _gasto[0] = 0.0
