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
_DPKG_STATUS = "/var/lib/dpkg/status"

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


def _run(cmd):
    """Runs a short command and returns (rc, stdout). Never raises."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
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
        if _silencios[0] >= MAX_SILENCIOS:
            _silencios[0] += 1
            return RC_SEM_RESPOSTA, ""
        rc, out = _run(cmd)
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


def _rpm_owns(path):
    """
    True only if rpm recognizes the file as belonging to a
    package. Only rpm can verify the installed content (rpm -V); on a dpkg
    host, or on a host where the rpm binary exists but does not manage the system,
    this check does not apply.
    """
    if not shutil.which("rpm"):
        return False
    rc, out = _run(["rpm", "-qf", path])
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


def _dpkg_owner(path, com_arquitetura=False):
    """
    Owner through dpkg, resilient to usrmerge and to alternative symlinks.

    The queried path may differ from the one dpkg recorded: with usrmerge
    /bin is a link to /usr/bin, and /bin/sh is an alternative symlink that
    resolves to dash. Tries the original path, the resolved one and the variants
    with and without /usr, keeping the first valid answer.
    """
    try:
        real = os.path.realpath(path)
    except Exception:
        real = path

    candidates = []
    for base in (path, real):
        if not base:
            continue
        for cand in (base, _usrmerge_variant(base)):
            if cand and cand not in candidates:
                candidates.append(cand)

    for cand in candidates:
        rc, out = _perguntar(["dpkg", "-S", cand], _dpkg_respondeu)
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

    result = None
    # Only verifies when rpm itself owns the file. Running rpm -Vf on a
    # dpkg file produces empty output, which would be read as "intact" and would hide
    # tampering on a Debian/Ubuntu host. With no rpm owner, the result stays
    # None (unknown), which is the honest answer.
    if _rpm_owns(real):
        rc, out = _run(["rpm", "-Vf", real])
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
        _dpkg_verify_cache[pacote] = _run(["dpkg", "--verify", pacote])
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
    owner = package_owner(path)
    info = {
        "package": owner,
        "packaged": bool(owner),
        "verified": None,
        "issues": [],
    }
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
