# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/vulndb.py
# DESCRIPTION: Vulnerability data on the server and the crossing with the
#              packages of a capture (C-068, C-069; D-039, D-041).
#
#              Sources: the OVAL of SUSE and openSUSE (one file per product,
#              CC-BY-4.0), the EPSS of FIRST and the KEV catalog of CISA
#              (CC0 1.0). The server downloads them on command or imports a
#              file given by the operator; both paths store the same way, with
#              SHA-256, date and origin, under <estado_dir>/vuln/. The agent
#              never reaches the internet.
#
#              The OVAL is evaluated here against the inventory the agent
#              sends. The SUSE files use one test type only (rpminfo_test:
#              package name, EVR compared by less than / greater than or equal
#              / equals, architecture by pattern, version equals), measured on
#              25/11/2026 in the files of openSUSE Leap 15.6 and SLE 15 SP6.
#              Any other test or state element makes the definition "not
#              evaluated", never "not vulnerable" (D-039).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import bz2
import contextlib
import gzip
import hashlib
import io
import json
import logging
import lzma
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET

try:
    import fcntl
except ImportError:         # the tests of the readers also run outside Linux
    fcntl = None

LOG = logging.getLogger("Fontes")

# Address of each source. {produto} is the OVAL file name without extension.
FONTES_PADRAO = {
    "oval": "https://ftp.suse.com/pub/projects/security/oval/{produto}.xml.gz",
    "epss": "https://epss.cyentia.com/epss_scores-current.csv.gz",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}
ATRIBUICAO = {
    "oval": "OVAL data provided by SUSE under CC-BY-4.0 "
            "(https://www.suse.com/support/security/oval/)",
    "epss": "EPSS scores by FIRST (https://www.first.org/epss/)",
    "kev": "CISA Known Exploited Vulnerabilities catalog, CC0 1.0 "
           "(https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
}
TIPOS = ("oval", "epss", "kev")
PRAZO_DOWNLOAD_S = 300
TAMANHO_MAXIMO = 512 * 1024 * 1024   # no legitimate file comes close

# Priority limits, configurable in vulnerability.priority.
EPSS_PROVAVEL = 0.1      # probability of exploitation in 30 days
CVSS_ALTO = 7.0


class FonteInvalida(ValueError):
    """A file that is not of the declared type, or that could not be read."""


# ------------------------------------------------------------------------------
# rpm version comparison
# ------------------------------------------------------------------------------
def _alnum(c):
    return ("0" <= c <= "9") or ("a" <= c <= "z") or ("A" <= c <= "Z")


def _digito(c):
    return "0" <= c <= "9"


def rpmvercmp(a, b):
    """
    Compares two versions like rpm's rpmvercmp: -1, 0 or 1.

    Follows the rpm algorithm (lib/rpmvercmp.c): separators are ignored,
    numeric or alphabetic segments are compared one by one, a number beats a
    letter, '~' sorts before everything and '^' (rpm 4.15 onwards) sorts after the
    end and before any other segment. Only ASCII counts as letter or
    digit, as in rpm.
    """
    if a == b:
        return 0
    i, j = 0, 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not _alnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < lb and not _alnum(b[j]) and b[j] not in "~^":
            j += 1
        ca = a[i] if i < la else ""
        cb = b[j] if j < lb else ""
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i += 1
            j += 1
            continue
        if ca == "^" or cb == "^":
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i += 1
            j += 1
            continue
        if not (ca and cb):
            break
        ini_a, ini_b = i, j
        if _digito(ca):
            while i < la and _digito(a[i]):
                i += 1
            while j < lb and _digito(b[j]):
                j += 1
            numerico = True
        else:
            while i < la and _alnum(a[i]) and not _digito(a[i]):
                i += 1
            while j < lb and _alnum(b[j]) and not _digito(b[j]):
                j += 1
            numerico = False
        seg_a, seg_b = a[ini_a:i], b[ini_b:j]
        if not seg_a:
            return -1
        if not seg_b:
            return 1 if numerico else -1
        if numerico:
            seg_a = seg_a.lstrip("0")
            seg_b = seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return 1 if len(seg_a) > len(seg_b) else -1
        if seg_a != seg_b:
            return 1 if seg_a > seg_b else -1
    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


def _ordem_deb(c):
    """Weight of a character in the non-numeric part (dpkg, lib/dpkg/version.c)."""
    if c == "~":
        return -1
    if _digito(c):
        return 0
    if not c:
        return 0
    if ("a" <= c <= "z") or ("A" <= c <= "Z"):
        return ord(c)
    return ord(c) + 256


def _debvercmp_parte(a, b):
    i, j = 0, 0
    while i < len(a) or j < len(b):
        diferenca = 0
        while (i < len(a) and not _digito(a[i])) or (j < len(b) and not _digito(b[j])):
            ca = a[i] if i < len(a) and not _digito(a[i]) else ""
            cb = b[j] if j < len(b) and not _digito(b[j]) else ""
            oa, ob = _ordem_deb(ca), _ordem_deb(cb)
            if oa != ob:
                return -1 if oa < ob else 1
            if ca:
                i += 1
            if cb:
                j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and _digito(a[i]) and j < len(b) and _digito(b[j]):
            if not diferenca:
                diferenca = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and _digito(a[i]):
            return 1
        if j < len(b) and _digito(b[j]):
            return -1
        if diferenca:
            return -1 if diferenca < 0 else 1
    return 0


def debvercmp(a, b):
    """
    [F-442] Compares two Debian versions ([epoch:]upstream[-revision]) like
    dpkg: -1, 0 or 1. '~' sorts before everything, including the end.
    """
    def partes(v):
        v = str(v or "")
        epoch, resto = ("0", v)
        if ":" in v:
            epoch, resto = v.split(":", 1)
        up, rev = (resto.rsplit("-", 1) if "-" in resto else (resto, "0"))
        try:
            return int(epoch or 0), up, rev
        except ValueError:
            return 0, up, rev
    ea, ua, ra = partes(a)
    eb, ub, rb = partes(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _debvercmp_parte(ua, ub) or _debvercmp_parte(ra, rb)


def ler_evr(texto):
    """'[epoch:]versao[-release]' em (epoch, versao, release)."""
    epoch, resto = "0", texto or ""
    if ":" in resto:
        epoch, resto = resto.split(":", 1)
    versao, release = resto, ""
    if "-" in resto:
        versao, release = resto.rsplit("-", 1)
    return (epoch or "0", versao, release)


def comparar_evr(a, b):
    """Compares (epoch, version, release) like rpm; an empty release does not count."""
    try:
        ea, eb = int(a[0] or 0), int(b[0] or 0)
    except ValueError:
        ea, eb = 0, 0
    if ea != eb:
        return 1 if ea > eb else -1
    r = rpmvercmp(a[1], b[1])
    if r or not a[2] or not b[2]:
        return r
    return rpmvercmp(a[2], b[2])


def evr_do_pacote(item):
    """(epoch, version, release) of an inventory line."""
    return (str(item[1] or "0"), item[2] or "", item[3] or "")


def texto_evr(evr):
    """Readable form: epoch only when different from zero."""
    epoch, versao, release = evr
    base = "%s-%s" % (versao, release) if release else versao
    return base if str(epoch) in ("", "0") else "%s:%s" % (epoch, base)


# ------------------------------------------------------------------------------
# Reading the sources
# ------------------------------------------------------------------------------
def _local(tag):
    return tag.split("}", 1)[-1]


# Ceiling of the DECOMPRESSED content (AUD-092). Measured on 2026-11-26: the largest
# file, the SLE 15 SP6 OVAL, is 239,812,896 bytes decompressed; the ceiling
# leaves eight times that of room and stops a small file that inflates endlessly.
TETO_DESCOMPACTADO = 2 * 1024 * 1024 * 1024
# Doctype and entity declarations do not show in the SUSE, NIST
# and Mappings Explorer files (measured on 2026-11-26); refused, they close entity
# expansion in the old expat of Python 3.6 (AUD-092, AUD-099).
_PROIBIDO_XML = (b"<!DOCTYPE", b"<!ENTITY")


def recusar_declaracoes_xml(dados):
    """
    Raises FonteInvalida if the XML piece declares a doctype or entity, in
    UTF-8 or UTF-16 (both byte orders; AUD-101).
    """
    for marca in _PROIBIDO_XML:
        texto = marca.decode("ascii")
        for forma in (marca, texto.encode("utf-16-le"), texto.encode("utf-16-be")):
            if forma in dados:
                raise FonteInvalida("XML com %s recusado" % texto)


class _LeitorLimitado(io.RawIOBase):
    """Read with a byte ceiling and, for XML, refusal of DOCTYPE and ENTITY."""

    def __init__(self, bruto, teto, xml=False):
        super(_LeitorLimitado, self).__init__()
        self._bruto = bruto
        self._teto = teto
        self._xml = xml
        self._lidos = 0
        self._cauda = b""

    def readable(self):
        return True

    def readinto(self, destino):
        dados = self._bruto.read(len(destino))
        self._lidos += len(dados)
        if self._lidos > self._teto:
            raise FonteInvalida("conteudo descompactado acima do teto de %d bytes"
                                % self._teto)
        if self._xml and dados:
            # The tail covers a marker split between two blocks.
            recusar_declaracoes_xml(self._cauda + dados)
            # [AUD-101] Blocks smaller than 16 bytes do not erase the previous tail.
            self._cauda = (self._cauda + dados)[-32:]
        destino[:len(dados)] = dados
        return len(dados)

    def close(self):
        try:
            self._bruto.close()
        finally:
            super(_LeitorLimitado, self).close()


SEM_ZSTD = "programa zstd ausente neste servidor: instale o pacote zstd"


class _LeitorZstd(object):
    """[F-476] Zstandard through the zstd program: the Python standard library only reads it from 3.14 on."""

    def __init__(self, caminho):
        try:
            self._proc = subprocess.Popen(["zstd", "-dcq", "--", caminho], stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError:
            raise FonteInvalida(SEM_ZSTD)

    def read(self, n):
        dados = self._proc.stdout.read(n)
        if not dados and self._proc.wait() != 0:
            raise FonteInvalida("arquivo zstd ilegivel ou incompleto")
        return dados

    def close(self):
        if self._proc.poll() is None:
            self._proc.kill()
        self._proc.stdout.close()
        self._proc.wait()


def abrir_fonte(caminho, xml=False, teto=None):
    """
    Raw or compressed file (gzip, bzip2, xz, zstd), by the header and not by the name,
    read with a ceiling on the decompressed content (AUD-092).
    """
    with open(caminho, "rb") as arq:
        cabeca = arq.read(6)
    if cabeca[:2] == b"\x1f\x8b":
        bruto = gzip.open(caminho, "rb")
    elif cabeca[:3] == b"BZh":
        # [F-442] Red Hat, Oracle, Debian and Ubuntu publish OVAL in bzip2.
        bruto = bz2.open(caminho, "rb")
    elif cabeca == b"\xfd7zXZ\x00":
        bruto = lzma.open(caminho, "rb")
    elif cabeca[:4] == b"\x28\xb5\x2f\xfd":
        bruto = _LeitorZstd(caminho)
    else:
        bruto = open(caminho, "rb")
    return io.BufferedReader(_LeitorLimitado(bruto, teto or TETO_DESCOMPACTADO, xml))


def _cvss(texto):
    """'7.5/CVSS:3.1/AV:N/...' em (7.5, 'CVSS:3.1/AV:N/...')."""
    if not texto or "/" not in texto:
        return None, None
    nota, vetor = texto.split("/", 1)
    try:
        return float(nota), vetor
    except ValueError:
        return None, texto


def _soltar(el, pilha):
    """Clears the read element and removes it from the parent (iterparse with a stack of open ones)."""
    el.clear()
    if pilha:
        try:
            pilha[-1].remove(el)
        except ValueError:
            pass


def ler_oval(caminho):
    """
    Compact index of a SUSE OVAL.

    {"meta": {...}, "testes": [...], "defs": [...]}. Each test is
    [name, check, state], with state {"evr": [op, evr], "arch": pattern,
    "version": [op, value]} or None when it carries an element this reading does not
    evaluate. Each definition keeps the CVE, the severity, CVSS 3 and 4 and the criteria
    tree: [operator, children], where a child is another tree or the test
    number. Read through iterparse: the SLE 15 file has hundreds of MB
    decompressed.
    """
    testes_por_id, objetos, estados, arquivos, variaveis = {}, {}, {}, {}, {}
    do_kernel, estados_kernel = {}, {}        # [F-468] uname and calculated variables
    defs = []
    meta = {"generated": None, "product_name": None, "schema": None}
    origem = abrir_fonte(caminho, xml=True)
    try:
        pilha = []
        for evento, el in ET.iterparse(origem, events=("start", "end")):
            # [AUD-150] With the stack of open ones, an already read element leaves the parent:
            # just clearing left the skeleton of each one stuck to the root.
            if evento == "start":
                pilha.append(el)
                continue
            pilha.pop()
            t = _local(el.tag)
            if t == "timestamp" and meta["generated"] is None:
                meta["generated"] = (el.text or "").strip()
            elif t == "product_name" and meta["product_name"] is None:
                meta["product_name"] = (el.text or "").strip()
            elif t == "schema_version" and meta["schema"] is None:
                meta["schema"] = (el.text or "").strip()
            elif t == "definition":
                defs.append(_ler_definicao(el))
                _soltar(el, pilha)
            elif t.endswith("_test") and el.get("id"):
                if t in ("rpminfo_test", "dpkginfo_test"):
                    obj = est = None
                    n_estados = 0
                    for filho in el:
                        if _local(filho.tag) == "object":
                            obj = filho.get("object_ref")
                        elif _local(filho.tag) == "state":
                            est = filho.get("state_ref")
                            n_estados += 1
                    # More than one state combines through state_operator, which is not
                    # evaluated here: the test stays "not evaluated" (AUD-091).
                    testes_por_id[el.get("id")] = None if n_estados > 1 else {
                        "obj": obj, "est": est,
                        "check": el.get("check") or "all",
                        "existencia": el.get("check_existence"),
                        "deb": t == "dpkginfo_test"}
                elif t == "rpmverifyfile_test":
                    # [F-442] "Red Hat Enterprise Linux N is installed" (check
                    # at least one) and "must be installed" (none satisfy): the
                    # OVAL was chosen from /etc/os-release, so the
                    # first counts as met and the second as false.
                    # [AUD-148] Only when the object is the system version
                    # file; any other file stays not evaluated.
                    obj = next((f.get("object_ref") for f in el
                                if _local(f.tag) == "object"), None)
                    testes_por_id[el.get("id")] = {
                        "plataforma": t, "obj": obj,
                        "nega": (el.get("check") or "") == "none satisfy"}
                elif t in ("family_test", "textfilecontent54_test"):
                    obj = next((f.get("object_ref") for f in el
                                if _local(f.tag) == "object"), None)
                    testes_por_id[el.get("id")] = {"plataforma": t, "obj": obj}
                elif t in ("uname_test", "variable_test"):
                    testes_por_id[el.get("id")] = _teste_do_kernel(el, t)
                else:
                    testes_por_id[el.get("id")] = None
                _soltar(el, pilha)
            elif t in ("uname_object", "variable_object", "local_variable") and el.get("id"):
                do_kernel[el.get("id")] = _objeto_do_kernel(el, t)
                _soltar(el, pilha)
            elif t in ("uname_state", "variable_state") and el.get("id"):
                estados_kernel[el.get("id")] = _estado_do_kernel(el, t)
                _soltar(el, pilha)
            elif t == "constant_variable" and el.get("id"):
                # [F-442] Ubuntu: the package name comes from a variable with one
                # or more values (binary packages of the same source).
                variaveis[el.get("id")] = [(f.text or "").strip() for f in el
                                           if _local(f.tag) == "value" and (f.text or "").strip()]
                _soltar(el, pilha)
            elif t == "rpmverifyfile_object" and el.get("id"):
                arquivos[el.get("id")] = next(((f.text or "").strip() for f in el
                                               if _local(f.tag) == "filepath"), "")
                _soltar(el, pilha)
            elif t == "textfilecontent54_object" and el.get("id"):
                caminho = next(((f.text or "").strip() for f in el
                                if _local(f.tag) == "filepath"), "")
                arquivos[el.get("id")] = caminho
                _soltar(el, pilha)
            elif t in ("rpminfo_object", "dpkginfo_object") and el.get("id"):
                nome = None
                outro = False
                for filho in el:
                    if _local(filho.tag) == "name" and not filho.attrib:
                        nome = (filho.text or "").strip()
                    elif (_local(filho.tag) == "name" and filho.get("var_ref")
                          and (filho.get("var_check") or "at least one") == "at least one"):
                        nome = ("VAR", filho.get("var_ref"))
                    else:
                        outro = True
                objetos[el.get("id")] = None if outro else nome
                _soltar(el, pilha)
            elif t in ("rpminfo_state", "dpkginfo_state") and el.get("id"):
                estado = {}
                for filho in el:
                    nome = _local(filho.tag)
                    op = filho.get("operation") or "equals"
                    valor = (filho.text or "").strip()
                    if nome == "evr" and op in ("less than", "greater than or equal",
                                                "equals"):
                        estado["evr"] = [op, valor]
                    elif nome == "arch" and op == "pattern match":
                        estado["arch"] = valor
                    elif nome == "arch" and op == "equals":
                        # [F-442] Measured on 2026-12-02: 593 states of the
                        # RHEL 9 OVAL compare the architecture by equality.
                        estado["arch"] = "^%s$" % re.escape(valor)
                    elif nome == "version" and op == "equals":
                        estado["version"] = ["equals", valor]
                    elif nome in ("version", "release") and op == "pattern match":
                        # [F-442] Oracle Linux: "^9" in the version of the release package.
                        estado[nome + "_padrao"] = valor
                    elif nome == "signature_keyid" and op == "equals":
                        estado["signature_keyid"] = valor.lower()
                    else:
                        estado = None
                        break
                if estado is not None and t == "dpkginfo_state":
                    estado["deb"] = True
                estados[el.get("id")] = estado
                _soltar(el, pilha)
    except (ET.ParseError, OSError, EOFError) as exc:
        raise FonteInvalida("OVAL ilegivel: %s" % exc)
    except RecursionError:
        # [AUD-152] Last barrier: nesting that still overflows the stack
        # refuses the file, instead of bringing down the server or the command.
        raise FonteInvalida("OVAL ilegivel: aninhamento de criterios profundo demais")
    finally:
        origem.close()
    if not defs:
        raise FonteInvalida("arquivo sem definicoes OVAL")
    # Tests numbered once; the tree keeps the number.
    numero, testes = {}, []
    for ident, teste in testes_por_id.items():
        if teste is None:
            compacto = None
        elif "kernel" in teste:
            compacto = _compacto_do_kernel(teste, do_kernel, estados_kernel)
        elif "plataforma" in teste:
            # [F-442] Family or system version file: met, because the
            # OVAL was chosen by the host system. Any other file: not evaluated.
            if teste["plataforma"] == "rpmverifyfile_test":
                if arquivos.get(teste["obj"]) in ARQUIVOS_DE_VERSAO:
                    compacto = [NAO_PLATAFORMA if teste.get("nega") else PLATAFORMA, "", {}]
                else:
                    compacto = None
            else:
                atendido = (teste["plataforma"] == "family_test"
                            or arquivos.get(teste["obj"]) in ARQUIVOS_DE_VERSAO)
                compacto = [PLATAFORMA, "", {}] if atendido else None
        else:
            nome = objetos.get(teste["obj"])
            if isinstance(nome, tuple):
                nome = variaveis.get(nome[1]) or None
            if not nome or teste["existencia"] not in (None, "at_least_one_exists"):
                compacto = None
            elif teste["est"] is None:
                compacto = [nome, teste["check"], {"deb": True} if teste["deb"] else {}]
            else:
                estado = estados.get(teste["est"])
                compacto = None if estado is None else [nome, teste["check"], estado]
        numero[ident] = len(testes)
        testes.append(compacto)
    for d in defs:
        d["arvore"] = _numerar(d.pop("criterios"), numero)
    meta["definitions"] = len(defs)
    return {"meta": meta, "testes": testes, "defs": defs}


def _teste_do_kernel(el, tipo):
    """[F-468] uname_test or variable_test with one object and one state; None otherwise."""
    objetos = [f.get("object_ref") for f in el if _local(f.tag) == "object"]
    estados = [f.get("state_ref") for f in el if _local(f.tag) == "state"]
    if len(objetos) != 1 or len(estados) != 1:
        return None
    if (el.get("check") or "all") not in ("all", "at least one"):
        return None        # a single kernel runs: both mean "it satisfies"
    if el.get("check_existence") not in (None, "at_least_one_exists", "all_exist"):
        return None
    return {"kernel": tipo, "obj": objetos[0], "est": estados[0]}


def _objeto_do_kernel(el, tipo):
    """
    ["uname"], ["var", id] or ["montada", prefix, pattern, uname object id]; None for any
    other form. The only calculated variable known is the one of Ubuntu: a literal
    ("0:") joined to the part of the running kernel release a pattern captures.
    """
    filhos = list(el)
    if tipo == "uname_object":
        return ["uname"] if not filhos else None
    if tipo == "variable_object":
        if len(filhos) == 1 and _local(filhos[0].tag) == "var_ref":
            return ["var", (filhos[0].text or "").strip()]
        return None
    if len(filhos) != 1 or _local(filhos[0].tag) != "concat":
        return None
    partes = list(filhos[0])
    if [_local(p.tag) for p in partes] != ["literal_component", "regex_capture"]:
        return None
    alvo = list(partes[1])
    if (len(alvo) != 1 or _local(alvo[0].tag) != "object_component"
            or alvo[0].get("item_field") != "os_release"):
        return None
    return ["montada", (partes[0].text or "").strip(), partes[1].get("pattern") or "", alvo[0].get("object_ref")]


def _estado_do_kernel(el, tipo):
    """
    [operation, value] of the condition of the state, plus the machine when uname_state
    asks for it too (the riscv64 kernels of Ubuntu); None for any other form.
    """
    filhos = list(el)
    if tipo == "uname_state" and len(filhos) == 2 and _local(filhos[0].tag) == "machine_class":
        maquina, filhos = filhos[0], filhos[1:]
        if (maquina.get("operation") or "equals") != "equals" or _local(filhos[0].tag) != "os_release":
            return None
        resto = _estado_do_kernel(filhos, tipo)
        return resto and resto + [(maquina.text or "").strip()]
    if len(filhos) != 1:
        return None
    f = filhos[0]
    op, valor = f.get("operation") or "equals", (f.text or "").strip()
    if tipo == "uname_state":
        return [op, valor] if _local(f.tag) == "os_release" and op in ("pattern match", "equals") else None
    if (_local(f.tag) == "value" and f.get("datatype") == "debian_evr_string"
            and op in ("less than", "greater than or equal", "equals")):
        return [op, valor]
    return None


def _compacto_do_kernel(teste, objetos, estados):
    """Stored form of a test of the running kernel; None when some part is not evaluated."""
    objeto, estado = objetos.get(teste["obj"]), estados.get(teste["est"])
    if not objeto or not estado:
        return None
    if teste["kernel"] == "uname_test":
        return [KERNEL_EM_EXECUCAO, "", {"release": estado}] if objeto == ["uname"] else None
    montada = objetos.get(objeto[1]) if objeto[0] == "var" else None
    if not montada or montada[0] != "montada" or objetos.get(montada[3]) != ["uname"]:
        return None
    return [VERSAO_DO_KERNEL, "", {"evr": estado, "prefixo": montada[1], "captura": montada[2]}]


def _ler_criterios(el, nivel=0):
    """
    Criteria tree with the test id on the leaves.

    [AUD-152] Beyond PROFUNDIDADE_MAXIMA levels the branch becomes None (not
    evaluated), the same ceiling as evaluation: an endlessly nested <criteria> does not
    get to overflow the Python stack during reading.
    """
    if nivel > PROFUNDIDADE_MAXIMA:
        return None
    filhos = []
    for filho in el:
        t = _local(filho.tag)
        if t == "criteria":
            filhos.append(_ler_criterios(filho, nivel + 1))
        elif t == "criterion":
            filhos.append(["T", filho.get("test_ref"),
                           filho.get("negate") == "true"])
        elif t == "extend_definition":
            # Reference to another definition: it is not resolved here, so the branch
            # stays "not evaluated" (D-039). Ignored, it left the empty AND
            # true (AUD-091). Measured on 2026-11-26: it does not show in the SUSE OVAL
            # of Leap 15.3, 15.6 and SLE 15 SP6.
            filhos.append(["X", filho.get("definition_ref"),
                           filho.get("negate") == "true"])
    return [el.get("operator") or "AND", el.get("negate") == "true", filhos]


def _numerar(arvore, numero, nivel=0):
    if arvore is None or nivel > PROFUNDIDADE_MAXIMA:
        return None
    if arvore[0] == "T":
        return ["T", numero.get(arvore[1], -1), arvore[2]]
    if arvore[0] == "X":
        return arvore
    return [arvore[0], arvore[1], [_numerar(f, numero, nivel + 1) for f in arvore[2]]]


def _ler_definicao(el):
    d = {"id": el.get("id"), "classe": el.get("class"), "cve": None,
         "titulo": None, "gravidade": None, "cvss3": None, "cvss3_vetor": None,
         "cvss4": None, "cvss4_vetor": None, "plataformas": [],
         "criterios": None}
    for filho in el:
        t = _local(filho.tag)
        if t == "metadata":
            for m in filho.iter():
                tm = _local(m.tag)
                if tm == "title" and d["titulo"] is None:
                    d["titulo"] = (m.text or "").strip()
                elif tm == "platform":
                    d["plataformas"].append((m.text or "").strip())
                elif tm == "severity":
                    d["gravidade"] = (m.text or "").strip()
                elif tm == "reference" and m.get("source") == "CVE" and not d["cve"]:
                    ref = (m.get("ref_id") or "").split()
                    d["cve"] = ref[-1] if ref else None
                elif tm == "cve" and (m.get("cvss_vector") or "").startswith("CVSS:3"):
                    # [F-468] Ubuntu: score and vector in attributes of their own.
                    d["cvss3"], d["cvss3_vetor"] = _cvss("%s/%s" % (m.get("cvss_score"), m.get("cvss_vector")))
                elif tm == "cve" and "suse.com" in (m.get("href") or ""):
                    if m.get("cvss3"):
                        d["cvss3"], d["cvss3_vetor"] = _cvss(m.get("cvss3"))
                    if m.get("cvss4"):
                        d["cvss4"], d["cvss4_vetor"] = _cvss(m.get("cvss4"))
        elif t == "criteria":
            d["criterios"] = _ler_criterios(filho)
    if not d["cve"] and d["titulo"] and d["titulo"].startswith("CVE-"):
        d["cve"] = d["titulo"].split()[0]
    return d


def ler_epss(caminho):
    """{"meta": {model_version, score_date}, "scores": {cve: [epss, percentil]}}."""
    meta, scores = {}, {}
    try:
        with io.TextIOWrapper(abrir_fonte(caminho), encoding="utf-8") as arq:
            for linha in arq:
                linha = linha.strip()
                if not linha:
                    continue
                if linha.startswith("#"):
                    for par in linha[1:].split(","):
                        if ":" in par:
                            k, v = par.split(":", 1)
                            meta[k.strip()] = v.strip()
                    continue
                partes = linha.split(",")
                if len(partes) < 3 or not partes[0].startswith("CVE-"):
                    continue
                try:
                    scores[partes[0]] = [float(partes[1]), float(partes[2])]
                except ValueError:
                    continue
    except (OSError, UnicodeDecodeError) as exc:
        raise FonteInvalida("EPSS ilegivel: %s" % exc)
    if not scores:
        raise FonteInvalida("arquivo sem linhas de EPSS (cve,epss,percentile)")
    return {"meta": meta, "scores": scores}


def ler_kev(caminho):
    """{"meta": {...}, "cves": {cve: {dateAdded, dueDate, ransomware, nome}}}."""
    try:
        with io.TextIOWrapper(abrir_fonte(caminho), encoding="utf-8") as arq:
            dados = json.load(arq)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise FonteInvalida("KEV ilegivel: %s" % exc)
    lista = dados.get("vulnerabilities") if isinstance(dados, dict) else None
    if not isinstance(lista, list):
        raise FonteInvalida("arquivo sem a lista 'vulnerabilities' do KEV")
    cves = {}
    for v in lista:
        cve = (v or {}).get("cveID")
        if cve:
            cves[cve] = {"dateAdded": v.get("dateAdded"),
                         "dueDate": v.get("dueDate"),
                         "ransomware": v.get("knownRansomwareCampaignUse"),
                         "nome": v.get("vulnerabilityName"),
                         # CWE of the vulnerability, when the catalogue reports it
                         # (field "cwes"); the SUSE OVAL carries no CWE.
                         "cwes": [c for c in (v.get("cwes") or []) if isinstance(c, str)]}
    return {"meta": {"catalogVersion": dados.get("catalogVersion"),
                     "dateReleased": dados.get("dateReleased"),
                     "count": dados.get("count")},
            "cves": cves}


def ler_base_do_produto(caminho):
    """
    [F-476] Index of the vulnerability base of a product, whatever the vendor publishes:
    OVAL, updateinfo.xml (Fedora, Amazon Linux) or the reduced Red Hat file. The
    choice is by the content, never by the name.
    """
    from src.core import avisos_rpm         # it reads with the functions of this module
    origem = abrir_fonte(caminho)
    try:
        inicio = origem.read(4096)
    except (OSError, EOFError) as exc:
        raise FonteInvalida("arquivo ilegivel: %s" % exc)
    finally:
        origem.close()
    if avisos_rpm.FORMATO.encode("ascii") in inicio:
        return avisos_rpm.ler_reduzido(caminho)
    if b"<updates" in inicio:
        return avisos_rpm.ler_updateinfo(caminho)
    return ler_oval(caminho)


LEITORES = {"oval": ler_base_do_produto, "epss": ler_epss, "kev": ler_kev}


# ------------------------------------------------------------------------------
# Armazenamento
# ------------------------------------------------------------------------------
def _sha256(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as arq:
        for bloco in iter(lambda: arq.read(1024 * 1024), b""):
            h.update(bloco)
    return h.hexdigest()


def _gravar_json_gz(caminho, dados):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(caminho), prefix=".tmp-")
    os.close(fd)
    try:
        with gzip.open(tmp, "wt", encoding="utf-8") as arq:
            json.dump(dados, arq, separators=(",", ":"))
        os.replace(tmp, caminho)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def user_agent():
    """Client name in downloads: generic, with no data about who operates it."""
    try:
        from src.version import __version__
    except ImportError:
        __version__ = "0"
    return "sys-inspector/%s" % __version__


def abrir_url_padrao(url, timeout=None):
    """
    urlopen with its own User-Agent. Measured on 2026-11-26: csrc.nist.gov
    answers 403 to the default urllib User-Agent ("Python-urllib/3.6") and 200
    to "sys-inspector/1.4"; the environment proxy (https_proxy) still applies.
    """
    abridor = urllib.request.build_opener(RedirecionamentoSoHttps())
    pedido = urllib.request.Request(url, headers={"User-Agent": user_agent()})
    return abridor.open(pedido, timeout=timeout)


class RedirecionamentoSoHttps(urllib.request.HTTPRedirectHandler):
    """Follows redirection only to https:// (AUD-094)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Refuses a destination that is not https://; the rest follows the urllib default."""
        if not str(newurl).lower().startswith("https://"):
            raise FonteInvalida("redirecionamento recusado para %r: so https:// e aceito"
                                % newurl)
        return urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)


def ler_resposta(resposta, destino=None):
    """
    Reads the whole HTTP response with the TAMANHO_MAXIMO ceiling and always closes it
    (AUD-094). With a destination, writes into it and returns None; without, returns the bytes.
    """
    partes = []
    lidos = 0
    try:
        while True:
            bloco = resposta.read(1024 * 1024)
            if not bloco:
                break
            lidos += len(bloco)
            if lidos > TAMANHO_MAXIMO:
                raise FonteInvalida("download acima do teto de %d bytes" % TAMANHO_MAXIMO)
            if destino is not None:
                destino.write(bloco)
            else:
                partes.append(bloco)
    finally:
        fechar = getattr(resposta, "close", None)
        if fechar:
            fechar()
    return None if destino is not None else b"".join(partes)


def _nome_seguro(texto):
    """Product name: letters, digits, dot, underscore and hyphen, not starting with a dot."""
    # [AUD-098] No dot at the start: "." and ".." went through the filter.
    if not re.match(r"^[A-Za-z0-9_-][A-Za-z0-9._-]*\Z", texto or ""):
        raise ValueError("nome de fonte invalido: %r" % texto)
    return texto


class Fontes(object):
    """
    Vulnerability files kept by the server.

    <pasta>/<chave>.raw       the file as it came (downloaded or imported);
    <pasta>/<chave>.idx.json.gz  the index read from it;
    <pasta>/fontes.json       the manifest: type, product, origin, SHA-256,
                              size, date obtained and content date.

    The key is the type, or "oval-<produto>" for OVAL, which is one per product.
    Replacing a source replaces the three parts together (F-533): the new files
    are written under temporary names, <pasta>/.troca-<chave>.json records the
    replacement, and only then the names change. A stop in the middle is
    finished by the next reading. A lock on the folder keeps two processes (daily
    update and import by command) from writing the manifest at the same time.

    Types, readers, addresses and attribution come from the class attributes, so
    another base kept the same way (src/core/controls.py) reuses
    the storage without copying the code.
    """

    TIPOS = TIPOS
    LEITORES = LEITORES
    FONTES_PADRAO = FONTES_PADRAO
    ATRIBUICAO = ATRIBUICAO

    def __init__(self, pasta):
        self.pasta = pasta
        self._cache = {}
        # The server serves each request in a thread (ThreadingHTTPServer):
        # cache reading and swapping go through this lock (AUD-095).
        self._trava = threading.Lock()

    def _manifesto_caminho(self):
        return os.path.join(self.pasta, "fontes.json")

    @contextlib.contextmanager
    def _so_um_grava(self):
        """[F-533] Lock on the folder, between processes and threads; each call opens its own descriptor."""
        if fcntl is None:
            yield
            return
        fd = os.open(self.pasta, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _trocas_paradas(self):
        try:
            return sorted(n for n in os.listdir(self.pasta) if n.startswith(".troca-") and n.endswith(".json"))
        except OSError:
            return []

    @staticmethod
    def _conferir_registro(nome, troca):
        """Raises ValueError when the record cannot be finished: a field missing or of another type."""
        chave = troca.get("chave") if isinstance(troca, dict) else None
        if not isinstance(chave, str) or nome != ".troca-%s.json" % chave:
            raise ValueError("sem a chave da base")
        if not isinstance(troca.get("entrada"), dict):
            raise ValueError("sem a entrada do manifesto")
        arquivos = troca.get("arquivos")
        if not isinstance(arquivos, list) or sorted(
                par[1] if isinstance(par, list) and len(par) == 2 and isinstance(par[0], str) else ""
                for par in arquivos) != [chave + ".idx.json.gz", chave + ".raw"]:
            raise ValueError("sem a lista dos dois arquivos da base")

    def _terminar_trocas(self):
        """Finishes the replacements recorded and not finished. Called with the lock held."""
        for nome in self._trocas_paradas():
            registro = os.path.join(self.pasta, nome)
            try:
                with open(registro, "r", encoding="utf-8") as arq:
                    troca = json.load(arq)
                self._conferir_registro(nome, troca)
            except (ValueError, TypeError) as exc:
                # A record that cannot be finished would refuse every later import.
                LOG.error("Registro de troca de base ilegivel ou incompleto, descartado: %s: %s. "
                          "Importe a base de novo.", registro, exc)
                os.unlink(registro)
                continue
            for temporario, destino in troca["arquivos"]:
                temporario = os.path.join(self.pasta, os.path.basename(temporario))
                # Absent: this name had already changed before the stop.
                if os.path.exists(temporario):
                    os.replace(temporario, os.path.join(self.pasta, os.path.basename(destino)))
            manifesto = self._ler_manifesto()
            manifesto[troca["chave"]] = troca["entrada"]
            self._gravar_manifesto(manifesto)
            os.unlink(registro)

    def manifesto(self):
        """Manifest of the sources; finishes first a replacement that stopped in the middle."""
        if self._trocas_paradas():
            try:
                with self._so_um_grava():
                    self._terminar_trocas()
            except (OSError, ValueError, KeyError, TypeError) as exc:
                LOG.error("Troca de base parada no meio nao pode ser terminada em %s: %s", self.pasta, exc)
        return self._ler_manifesto()

    def _ler_manifesto(self):
        try:
            with open(self._manifesto_caminho(), "r", encoding="utf-8") as arq:
                dados = json.load(arq)
        except (OSError, ValueError):
            return {}
        # [AUD-151] Entries stored before the fix: attribution redone on
        # reading, and the path on the server of each base (UX-030).
        for chave, entrada in (dados.items() if isinstance(dados, dict) else []):
            if isinstance(entrada, dict) and entrada.get("tipo"):
                if entrada["tipo"] == "oval":
                    entrada["atribuicao"] = atribuicao("oval", entrada.get("produto"))
                elif entrada["tipo"] in self.ATRIBUICAO:
                    entrada["atribuicao"] = self.ATRIBUICAO[entrada["tipo"]]
                entrada["caminho"] = os.path.join(self.pasta, chave + ".raw")
        return dados

    def _gravar_manifesto(self, dados):
        os.makedirs(self.pasta, exist_ok=True)
        self._gravar_json(self._manifesto_caminho(), dados)

    def _gravar_json(self, caminho, dados):
        fd, tmp = tempfile.mkstemp(dir=self.pasta, prefix=".tmp-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as arq:
                json.dump(dados, arq, indent=1, sort_keys=True)
                arq.flush()
                os.fsync(arq.fileno())
            os.replace(tmp, caminho)
        finally:
            # [AUD-098] A failure before replace leaves no .tmp-* behind.
            if os.path.exists(tmp):
                os.unlink(tmp)

    @classmethod
    def chave(cls, tipo, produto=None):
        if tipo not in cls.TIPOS:
            raise ValueError("tipo de fonte invalido: %r" % tipo)
        if tipo == "oval":
            return "oval-" + _nome_seguro(produto)
        return tipo

    def guardar(self, tipo, arquivo, origem, produto=None):
        """
        Reads, checks and stores a file; returns the manifest entry.

        The file is read BEFORE replacing the previous one: an invalid file does not
        erase the good source that already existed.
        """
        chave = self.chave(tipo, produto)
        os.makedirs(self.pasta, exist_ok=True)
        tamanho = os.path.getsize(arquivo)
        if tamanho > TAMANHO_MAXIMO:
            raise FonteInvalida("arquivo de %d bytes, acima do teto de %d"
                                % (tamanho, TAMANHO_MAXIMO))
        indice = self.LEITORES[tipo](arquivo)
        fd, novo_raw = tempfile.mkstemp(dir=self.pasta, prefix=".tmp-")
        os.close(fd)
        novo_indice = novo_raw + ".idx"
        registro = os.path.join(self.pasta, ".troca-%s.json" % chave)
        try:
            shutil.copyfile(arquivo, novo_raw)
            _gravar_json_gz(novo_indice, indice)
            for caminho in (novo_raw, novo_indice):
                with open(caminho, "rb+") as arq:
                    os.fsync(arq.fileno())
            entrada = self._entrada(tipo, produto, origem, indice, novo_raw, tamanho)
            with self._so_um_grava():
                self._terminar_trocas()
                self._gravar_json(registro, {"chave": chave, "entrada": entrada, "arquivos": [
                    [os.path.basename(novo_raw), chave + ".raw"],
                    [os.path.basename(novo_indice), chave + ".idx.json.gz"]]})
                self._terminar_trocas()
        finally:
            # [AUD-098] Before the record, a failure leaves nothing behind; after it, the files belong
            # to the replacement, which the next reading finishes.
            if not os.path.exists(registro):
                for caminho in (novo_raw, novo_indice):
                    if os.path.exists(caminho):
                        os.unlink(caminho)
        with self._trava:
            self._cache.pop(chave, None)
        return entrada

    def _entrada(self, tipo, produto, origem, indice, arquivo, tamanho):
        """Manifest entry of a source."""
        meta = indice.get("meta", {})
        entrada = {"tipo": tipo, "produto": produto, "origem": origem,
                   "sha256": _sha256(arquivo), "tamanho": tamanho,
                   "obtido_em": time.time(),
                   "atribuicao": (atribuicao(tipo, produto) if tipo == "oval"
                                  else self.ATRIBUICAO[tipo]),
                   "conteudo_de": (meta.get("generated")
                                   or meta.get("score_date")
                                   or meta.get("dateReleased")
                                   or meta.get("conteudo_de")),
                   "itens": (meta.get("definitions")
                             or len(indice.get("scores", {}))
                             or len(indice.get("cves", {}))
                             or meta.get("itens"))}
        if meta.get("sha256_do_acervo"):
            entrada["sha256_do_acervo"] = meta["sha256_do_acervo"]
        return entrada

    def importar(self, tipo, arquivo, produto=None):
        """
        Manual import (D-041): the recorded origin is the file. The whole Red Hat archive
        (tar.zst) is reduced first; what is stored is the reduced file (F-476).
        """
        origem = "importado de %s" % os.path.abspath(arquivo)
        if tipo == "oval" and produto == "rhel-10":
            from src.core import avisos_rpm
            with open(arquivo, "rb") as arq:
                acervo = arq.read(4) == avisos_rpm.MAGIA_ZSTD
            if acervo:
                os.makedirs(self.pasta, exist_ok=True)
                reduzido = avisos_rpm.importar_acervo(arquivo, self.pasta)
                try:
                    return self.guardar(tipo, reduzido, origem, produto)
                finally:
                    os.unlink(reduzido)
        return self.guardar(tipo, arquivo, origem, produto)

    def baixar(self, tipo, produto=None, url=None, abrir_url=None):
        """
        Download on command (D-041). Honours the environment proxy
        (https_proxy), with a deadline; the file goes through the same check as the
        import.
        """
        from src.core import avisos_rpm
        por_partes = url is None and tipo == "oval" and avisos_rpm.endereco(produto)
        if url is None:
            # Only OVAL has a product in the address; EPSS and KEV are a single file.
            if tipo == "oval":
                url = url_do_oval(produto)
            else:
                url = self.FONTES_PADRAO[tipo].format(produto="")
        if not url.startswith("https://"):
            raise ValueError("so endereco https:// e aceito: %r" % url)
        if abrir_url is None:
            abrir_url = abrir_url_padrao
        os.makedirs(self.pasta, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.pasta, prefix=".dl-")
        try:
            with os.fdopen(fd, "wb") as destino:
                if por_partes:
                    atual = self.manifesto().get(self.chave(tipo, produto)) or {}
                    url = avisos_rpm.baixar(produto, destino, tmp, abrir_url, atual.get("sha256_do_acervo"))
                else:
                    ler_resposta(abrir_url(url, timeout=PRAZO_DOWNLOAD_S), destino)
            if url is None:
                # [F-476] Same archive as the one stored: only the date of the check changes.
                with self._so_um_grava():
                    self._terminar_trocas()
                    manifesto = self._ler_manifesto()
                    atual = manifesto[self.chave(tipo, produto)]
                    atual["obtido_em"] = time.time()
                    self._gravar_manifesto(manifesto)
                return atual
            return self.guardar(tipo, tmp, "baixado de %s" % url, produto)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def indice(self, chave):
        """
        Index read from a stored source, or None.

        The cache is valid while the SHA-256 of the source in the manifest is the same: the
        import and the download run in another process (command line), and
        the running server needs to see the new source without restarting.
        """
        marca = (self.manifesto().get(chave) or {}).get("sha256")
        if marca is None:
            return None
        with self._trava:
            guardado = self._cache.get(chave)
        if guardado and guardado[0] == marca:
            return guardado[1]
        caminho = os.path.join(self.pasta, chave + ".idx.json.gz")
        try:
            with gzip.open(caminho, "rt", encoding="utf-8") as arq:
                dados = json.load(arq)
        except (OSError, ValueError):
            return None
        with self._trava:
            self._cache[chave] = (marca, dados)
        return dados


# ------------------------------------------------------------------------------
# Capture product
# ------------------------------------------------------------------------------
# [F-442] OVAL address of each distribution. The addresses outside SUSE were
# written from each vendor documentation and were not yet downloaded
# and read by the tool: the first import of each one is the check.
CODINOMES_DEBIAN = {"11": "bullseye", "12": "bookworm", "13": "trixie"}
CODINOMES_UBUNTU = {"20.04": "focal", "22.04": "jammy", "24.04": "noble"}


FORNECEDOR_DO_OVAL = (
    ("rhel-10", "CSAF VEX data provided by Red Hat under CC-BY-4.0 "
                "(https://security.access.redhat.com/data/csaf/v2/vex/), reduced to RHEL 10"),
    ("amzn-", "Security advisories provided by Amazon (https://alas.aws.amazon.com/alas2023.html)"),
    ("fedora-", "Security updates provided by the Fedora Project (https://bodhi.fedoraproject.org/)"),
    ("rhel-", "OVAL data provided by Red Hat (https://security.access.redhat.com/data/oval/v2/)"),
    ("ol", "OVAL data provided by Oracle (https://linux.oracle.com/security/oval/)"),
    ("debian-", "OVAL data provided by the Debian Security Team "
                "(https://www.debian.org/security/oval/)"),
    ("ubuntu-", "OVAL data provided by Canonical (https://security-metadata.canonical.com/oval/)"),
)


def atribuicao(tipo, produto=None):
    """
    [AUD-151] Source attribution by vendor: another distribution's
    OVAL came out with the SUSE attribution.
    """
    if tipo == "oval" and produto:
        for prefixo, texto in FORNECEDOR_DO_OVAL:
            if str(produto).startswith(prefixo) and (prefixo != "ol"
                                                     or re.match(r"^ol\d+\Z", str(produto))):
                return texto
    return ATRIBUICAO[tipo]


def produtos_dos_hosts(hosts):
    """
    OVAL product of each registered host, by the os_id and os_version_id the
    agent sends at check-in. Returns (por_produto, sem_fonte, sem_dado):
    por_produto {product: [host]}, sem_fonte [(host, "id version")] and sem_dado
    [host] (agent that does not send the fields yet).
    """
    por_produto, sem_fonte, sem_dado = {}, [], []
    for h in hosts or []:
        nome = h.get("hostname") or h.get("uuid") or "?"
        if not h.get("os_id"):
            sem_dado.append(nome)
            continue
        produto = produto_oval({"id": h.get("os_id"),
                                "version_id": h.get("os_version_id") or ""})
        if produto:
            por_produto.setdefault(produto, []).append(nome)
        else:
            sem_fonte.append((nome, "%s %s" % (h.get("os_id"), h.get("os_version_id") or "")))
    return por_produto, sem_fonte, sem_dado


def produtos_a_baixar(pedidos, hosts, manifesto):
    """
    List of OVAL products of --vuln-baixar. The special value "hosts" becomes the
    products of the registered hosts plus the OVAL already stored (what the weekly
    timer updates); the other values pass as they came, without repetition.
    """
    saida = []
    for pedido in pedidos or []:
        if pedido == "hosts":
            novos = sorted(produtos_dos_hosts(hosts)[0])
            novos += sorted((e or {}).get("produto") for e in (manifesto or {}).values()
                            if (e or {}).get("tipo") == "oval" and (e or {}).get("produto"))
        else:
            novos = [pedido]
        for p in novos:
            if p not in saida:
                saida.append(p)
    return saida


def url_do_oval(produto):
    """OVAL address of the product (name returned by produto_oval)."""
    from src.core import avisos_rpm
    produto = str(produto or "")
    if avisos_rpm.endereco(produto):
        return avisos_rpm.endereco(produto)
    if produto.startswith("rhel-"):
        n = produto[5:]
        return ("https://security.access.redhat.com/data/oval/v2/RHEL%s/rhel-%s.oval.xml.bz2"
                % (n, n))
    if re.match(r"^ol\d+\Z", produto):
        return "https://linux.oracle.com/security/oval/com.oracle.elsa-%s.xml.bz2" % produto
    if produto.startswith("debian-") and produto[7:] in CODINOMES_DEBIAN:
        return ("https://www.debian.org/security/oval/oval-definitions-%s.xml.bz2"
                % CODINOMES_DEBIAN[produto[7:]])
    if produto.startswith("ubuntu-") and produto[7:] in CODINOMES_UBUNTU:
        return ("https://security-metadata.canonical.com/oval/com.ubuntu.%s.cve.oval.xml.bz2"
                % CODINOMES_UBUNTU[produto[7:]])
    return FONTES_PADRAO["oval"].format(produto=_nome_seguro(produto))


RHEL_COM_OVAL = ("5", "6", "7", "8", "9")


def produto_oval(os_release):
    """
    SUSE OVAL file name for the capture system, or None.

    openSUSE Leap 15.6 -> opensuse.leap.15.6; SLES/SLED/SLE 15 SP6 (VERSION_ID
    15.6) -> suse.linux.enterprise.15-sp6; 15 (no SP) -> ...15; 16.0 ->
    suse.linux.enterprise.16.0. Other distributions have no source yet.
    """
    ident = (os_release or {}).get("id", "")
    versao = (os_release or {}).get("version_id", "")
    if not re.match(r"^\d+(\.\d+)?\Z", versao):
        return None
    if ident == "opensuse-leap":
        return "opensuse.leap." + versao
    principal = versao.split(".")[0]
    # [F-442] Other distributions. Rocky and AlmaLinux use the Red Hat OVAL:
    # same package versions, different signing key (the finding comes out as
    # "different signature", D-043).
    if ident in ("rhel", "rocky", "almalinux", "centos"):
        # Red Hat publishes OVAL v2 only up to RHEL 9: on 2026-12-09 the folder
        # https://security.access.redhat.com/data/oval/v2/ listed RHEL5 to
        # RHEL9, and RHEL10/ answered 404. RHEL 10 comes from the CSAF VEX (F-476).
        return "rhel-" + principal if principal in RHEL_COM_OVAL + ("10",) else None
    if ident == "fedora" and re.match(r"^\d{2}\Z", versao):
        return "fedora-" + versao
    if ident == "amzn" and versao == "2023":
        return "amzn-2023"
    if ident == "ol":
        return "ol" + principal
    if ident == "debian":
        return "debian-" + principal
    if ident == "ubuntu" and re.match(r"^\d{2}\.\d{2}\Z", versao):
        return "ubuntu-" + versao
    # [F-476] Files listed on 2026-12-22 in https://ftp.suse.com/pub/projects/security/oval/.
    if ident == "sle-micro" and principal in ("5", "6"):
        return "suse.linux.enterprise.micro." + versao
    if ident == "sl-micro" and principal == "6":
        return "suse.linux.micro." + versao
    if ident == "opensuse-leap-micro" and principal == "5":
        return "opensuse.leap.micro." + versao
    if ident in ("sles", "sled", "sles_sap", "sle_hpc"):
        principal, _, menor = versao.partition(".")
        if principal == "15":
            return "suse.linux.enterprise.15" + ("-sp" + menor if menor and menor != "0" else "")
        if principal == "16":
            return "suse.linux.enterprise." + versao
    return None


# ------------------------------------------------------------------------------
# OVAL evaluation and crossing
# ------------------------------------------------------------------------------
_PADROES = {}
TETO_DO_PADRAO = 200
# Nested repetition ("(a+)+", "(.*)*"): the classic form of exponential
# backtracking. Refused before compiling.
_ANINHADO = re.compile(r"\([^()]*[+*][^()]*\)\s*[+*{]")


def padrao_seguro(texto):
    """
    [AUD-144] Regular expression coming from OVAL, compiled once; None when it
    goes past the size, has nested repetition or does not compile. The test that uses it
    stays not evaluated (None), without bringing down the whole crossing.
    """
    if texto in _PADROES:
        return _PADROES[texto]
    compilado = None
    if isinstance(texto, str) and len(texto) <= TETO_DO_PADRAO and not _ANINHADO.search(texto):
        try:
            compilado = re.compile(texto)
        except (re.error, RecursionError, OverflowError):
            compilado = None
    if len(_PADROES) < 10000:
        _PADROES[texto] = compilado
    return compilado


PLATAFORMA = "__plataforma__"
NAO_PLATAFORMA = "__nao_plataforma__"
KERNEL_EM_EXECUCAO = "__kernel_em_execucao__"
VERSAO_DO_KERNEL = "__versao_do_kernel__"
ARQUIVOS_DE_VERSAO = ("/etc/debian_version", "/etc/lsb-release", "/etc/os-release",
                      "/etc/redhat-release", "/etc/oracle-release", "/etc/system-release")


_MENOR_DO_PACOTE = re.compile(r"\.el\d+_(\d+)")


def _menor_do_pacote(item):
    """Minor version of the distribution the package was built for (el10_3: 3), or None."""
    achado = _MENOR_DO_PACOTE.search(item[3] or "")
    return int(achado.group(1)) if achado else None


def _menor_do_host(por_nome):
    """Minor version of the host: the highest among its packages, or None without any."""
    menores = [m for itens in por_nome.values() for m in map(_menor_do_pacote, itens) if m is not None]
    return max(menores) if menores else None


def _avaliar_por_menor(teste, por_nome, menor):
    """
    [F-476] The same package fixed in several minor versions, each with its own number.
    The fix that applies is the one of the minor version of the host; without one there,
    the last before it, which the host already includes; only then the first after it. A
    package of an earlier minor version, kept by the host, also counts as fixed when it
    reached the fix of its own. Returns (value, items, fixed version).
    """
    nome, _check, estado = teste
    itens = por_nome.get(nome) or []
    linhas = estado["evr_por_menor"]
    por_linha = dict((int(m), evr) for m, evr in linhas)
    ate_o_host = [m for m in por_linha if menor is None or m <= menor]
    aplicavel = por_linha[max(ate_o_host) if ate_o_host else min(por_linha)]
    for item in itens:
        evr = evr_do_pacote(item)
        do_pacote = por_linha.get(_menor_do_pacote(item))
        if comparar_evr(evr, ler_evr(aplicavel)) >= 0 or (
                do_pacote and comparar_evr(evr, ler_evr(do_pacote)) >= 0):
            return False, [], None
    return bool(itens), itens, aplicavel


def _avaliar_teste(teste, por_nome, relaxar_assinatura=False):
    """
    True, False or None (not evaluated) for an rpminfo_test.

    Default check_existence (at_least_one_exists): with no package of that name, the
    test is false. Then, check over the items: "at least one" (some
    satisfy), "all" (all satisfy), "none satisfy" (none satisfies).
    An item whose comparison cannot be done (signature missing in the inventory)
    makes the test not evaluated. It also returns the items that satisfied, for the
    evidence.

    relaxar_assinatura: the signing key test counts as met.
    It only serves the second evaluation, which separates "vulnerable version with a package
    signed by another key" from the strict result (D-043).
    """
    if teste is None:
        return None, []
    if teste[0] == PLATAFORMA:
        return True, []
    if teste[0] == NAO_PLATAFORMA:
        return False, []
    nome, check, estado = teste
    if relaxar_assinatura and "signature_keyid" in estado:
        estado = dict((k, v) for k, v in estado.items() if k != "signature_keyid")
    if isinstance(nome, list):
        itens = [i for n in nome for i in por_nome.get(n, [])]
    else:
        itens = por_nome.get(nome, [])
    if not itens:
        return False, []
    resultados = [(_satisfaz(i, estado), i) for i in itens]
    if any(r is None for r, _ in resultados):
        return None, []
    satisfazem = [i for r, i in resultados if r]
    if check == "at least one":
        return bool(satisfazem), satisfazem
    if check == "all":
        return len(satisfazem) == len(itens), satisfazem
    if check == "none satisfy":
        # True: no installed one reaches the state version; the installed ones
        # are the evidence (AUD-096, kernel pattern in the SUSE OVAL).
        return not satisfazem, ([] if satisfazem else itens)
    return None, []


# Name uname -m gives to the native architecture of dpkg.
MAQUINA_DO_DPKG = {"amd64": "x86_64", "arm64": "aarch64", "riscv64": "riscv64", "ppc64el": "ppc64le",
                   "s390x": "s390x", "armhf": "armv7l", "i386": "i686"}


def _maquina(por_nome):
    """Machine of the host by the architecture of its own dpkg package; None without it."""
    itens = por_nome.get("dpkg") or []
    return MAQUINA_DO_DPKG.get(itens[0][4]) if len(itens) == 1 else None


def _avaliar_kernel(teste, kernel, maquina=None):
    """
    [F-468] Test over the running kernel (uname -r of the capture): the release against
    the pattern of the package, or its version against the fixed one. Without the
    release, or with a release the pattern does not read, not evaluated.
    """
    if not kernel:
        return None
    estado = teste[2]
    if teste[0] == KERNEL_EM_EXECUCAO:
        op, valor = estado["release"][:2]
        padrao = padrao_seguro(valor) if op == "pattern match" else None
        if op == "pattern match" and padrao is None:
            return None
        casa = bool(padrao.search(kernel)) if padrao else kernel == valor
        if casa and len(estado["release"]) > 2:
            return None if maquina is None else maquina == estado["release"][2]
        return casa
    padrao = padrao_seguro(estado["captura"])
    achado = padrao.search(kernel) if padrao else None
    if not achado or not achado.groups():
        return None
    op, valor = estado["evr"]
    r = debvercmp(estado["prefixo"] + (achado.group(1) or ""), valor)
    return {"less than": r < 0, "greater than or equal": r >= 0, "equals": r == 0}[op]


def _item_do_kernel(kernel, por_nome):
    """Inventory line of the running kernel image; without it, a line with the release only."""
    for nome in ("linux-image-" + kernel, "linux-image-unsigned-" + kernel):
        if por_nome.get(nome):
            return por_nome[nome][0]
    versao, _, resto = kernel.partition("-")
    return ["linux-image-" + kernel, "", versao, resto, ""]


def _satisfaz(item, estado):
    """True, False, or None when the inventory does not carry the requested data."""
    for chave, campo in (("arch", 4), ("version_padrao", 2), ("release_padrao", 3)):
        if chave in estado:
            padrao = padrao_seguro(estado[chave])
            if padrao is None:
                return None
            if not padrao.search(item[campo] or ""):
                return False
    if "version" in estado and (item[2] or "") != estado["version"][1]:
        return False

    if "signature_keyid" in estado:
        chave = item[8] if len(item) > 8 else None
        if not chave:
            return None
        if chave.lower() != estado["signature_keyid"]:
            return False
    if "evr" in estado:
        op, valor = estado["evr"]
        if estado.get("deb"):
            r = debvercmp(texto_evr(evr_do_pacote(item)), valor)
        else:
            r = comparar_evr(evr_do_pacote(item), ler_evr(valor))
        if op == "less than" and not r < 0:
            return False
        if op == "greater than or equal" and not r >= 0:
            return False
        if op == "equals" and r != 0:
            return False
    return True


PROFUNDIDADE_MAXIMA = 64


def _avaliar(arvore, testes, por_nome, memo, evidencia, relaxar=False, nivel=0):
    """Three-valued OVAL logic: True, False or None (not evaluated)."""
    if arvore is None or nivel > PROFUNDIDADE_MAXIMA:
        # [AUD-148] Tree too deep: not evaluated, without RecursionError.
        return None
    if arvore[0] == "T":
        idx, negar = arvore[1], arvore[2]
        if idx < 0 or idx >= len(testes):
            valor, itens = None, []
        elif idx in memo:
            valor, itens = memo[idx]
        elif testes[idx] and testes[idx][0] in (KERNEL_EM_EXECUCAO, VERSAO_DO_KERNEL):
            kernel = memo.get("__kernel__")
            valor = _avaliar_kernel(testes[idx], kernel, _maquina(por_nome))
            itens = [_item_do_kernel(kernel, por_nome)] if valor else []
            memo[idx] = (valor, itens)
        elif testes[idx] and "evr_por_menor" in testes[idx][2]:
            if "__menor__" not in memo:
                memo["__menor__"] = _menor_do_host(por_nome)
            valor, itens, corrigido = _avaliar_por_menor(testes[idx], por_nome, memo["__menor__"])
            if valor and not negar:
                evidencia.append((testes[idx][0], itens, corrigido))
            return (not valor) if negar else valor
        else:
            valor, itens = _avaliar_teste(testes[idx], por_nome, relaxar)
            memo[idx] = (valor, itens)
        op_evr = testes[idx][2].get("evr", [""])[0] if valor is True else ""
        # "less than X" matches the vulnerable installed one; "none satisfy" with ">= X"
        # says no installed one reaches X. In both, X is the fixed version.
        if valor is True and not negar and itens and (
                op_evr == "less than"
                or (testes[idx][1] == "none satisfy" and op_evr == "greater than or equal")):
            evidencia.append((testes[idx][0], itens, testes[idx][2]["evr"][1]))
        elif valor is True and not negar and itens and (
                testes[idx][0] == KERNEL_EM_EXECUCAO or testes[idx][2] in ({"deb": True}, {"sem_correcao": True})):
            # Ubuntu and Debian: affected with no fixed version cited, by the kernel that
            # runs or by the package just being installed.
            evidencia.append((testes[idx][0], itens, None))
        if valor is None:
            return None
        return (not valor) if negar else valor
    if arvore[0] == "X":
        # [F-442] extend_definition: evaluates the cited definition (Ubuntu cites the
        # inventory one "Ubuntu 24.04 is installed" in every definition).
        # An unknown definition or a circular reference: not evaluated.
        defs = memo.get("__defs__") or {}
        pilha = memo.setdefault("__pilha__", [])
        alvo = defs.get(arvore[1])
        if alvo is None or arvore[1] in pilha:
            return None
        chave = "__x__" + arvore[1]
        if chave not in memo:
            pilha.append(arvore[1])
            try:
                memo[chave] = _avaliar(alvo, testes, por_nome, memo, [], relaxar, nivel + 1)
            finally:
                pilha.pop()
        valor = memo[chave]
        if valor is None:
            return None
        return (not valor) if arvore[2] else valor
    operador, negar, filhos = arvore
    do_ramo = []
    valores = [_avaliar(f, testes, por_nome, memo, do_ramo, relaxar, nivel + 1)
               for f in filhos]
    if operador == "OR":
        r = True if True in valores else (None if None in valores else False)
    elif operador == "AND":
        r = False if False in valores else (None if None in valores else True)
    else:
        # XOR and ONE are not evaluated here (AUD-091): before, they fell into AND.
        return None
    if r is None:
        return None
    if r and not negar:
        # [F-468] Evidence only of the branch that is true: the version test of another
        # kernel variant is met alone, and gave the fixed version of that variant.
        evidencia.extend(do_ramo)
    return (not r) if negar else r


def _usa_assinatura(arvore, testes):
    """Does the tree have any signing key test?"""
    if arvore is None:
        return False
    if arvore[0] == "T":
        t = testes[arvore[1]] if 0 <= arvore[1] < len(testes) else None
        return bool(t) and "signature_keyid" in t[2]
    if arvore[0] == "X":
        return False
    return any(_usa_assinatura(f, testes) for f in arvore[2])


def avaliar_oval(indice, itens, kernel=None):
    """
    True definitions (vulnerability present) for the inventory.

    Two evaluations (D-043). The first follows the OVAL strictly. The second, only for
    the false or not evaluated definitions that test the signing key,
    considers that test met: true there, the definition comes out in the category
    "assinatura_diferente", that is, a vulnerable version in a package signed by a
    key different from the one the OVAL expects.

    Returns (findings, not_evaluated): finding = {definition, category, packages:
    [{name, arch, installed, fixed_in}]}; not_evaluated counts the
    definitions that not even the second evaluation resolved. fixed_in is "" when the
    OVAL cites no fixed version.

    kernel: release of the running kernel (uname -r), for the Ubuntu tests (F-468).
    """
    por_nome = {}
    for item in itens:
        por_nome.setdefault(item[0], []).append(item)
    testes = indice["testes"]
    referencias = dict((d.get("id"), d.get("arvore")) for d in indice["defs"] if d.get("id"))
    memo, memo_relaxado = ({"__defs__": referencias, "__kernel__": kernel},
                           {"__defs__": referencias, "__kernel__": kernel})
    achados, nao_avaliadas = [], 0
    # Inventory with no key at all (agent older than 2026-11-25): the second
    # evaluation does not know whether the key is another one, only that it was not checked.
    tem_chave = any(len(i) > 8 and i[8] for i in itens)
    rotulo_relaxado = "assinatura_diferente" if tem_chave else "assinatura_nao_conferida"
    for d in indice["defs"]:
        # An inventory or compliance definition is not a vulnerability:
        # true, it says the product is installed (AUD-091).
        if d.get("classe") not in (None, "vulnerability", "patch"):
            continue
        evidencia = []
        categoria = "vulneravel"
        r = _avaliar(d.get("arvore"), testes, por_nome, memo, evidencia)
        if r is not True and _usa_assinatura(d.get("arvore"), testes):
            evidencia = []
            r2 = _avaliar(d.get("arvore"), testes, por_nome, memo_relaxado,
                          evidencia, relaxar=True)
            if r2 is True:
                r, categoria = True, rotulo_relaxado
        if r is None:
            nao_avaliadas += 1
        elif r:
            pacotes = []
            vistos = set()
            for _nome, casados, corrigido in sorted(evidencia, key=lambda e: e[2] is None):
                for item in casados:
                    chave = (item[0], item[4], evr_do_pacote(item))   # [F-742] several versions installed
                    if chave in vistos:
                        continue
                    vistos.add(chave)
                    pacotes.append({"nome": item[0], "arch": item[4],
                                    "instalado": texto_evr(evr_do_pacote(item)),
                                    "corrigido_em": texto_evr(ler_evr(corrigido)) if corrigido else ""})
            achados.append({"definicao": d, "categoria": categoria,
                            "pacotes": pacotes})
    return achados, nao_avaliadas


def prioridade(linha, epss_provavel=EPSS_PROVAVEL, cvss_alto=CVSS_ALTO):
    """
    Tool rule, documented, not an external score:

    imediata   in use (binary or loaded library) and with exploitation
               recorded in KEV or EPSS >= epss_provavel;
    alta       in use and CVSS >= cvss_alto (without a score, severity critical,
               important or high), or in KEV even without use;
    planejar   the rest, with or without a published fix.
    """
    em_uso = bool(linha.get("em_uso"))
    explorada = bool(linha.get("kev")) or (linha.get("epss") or 0) >= epss_provavel
    nota = max(linha.get("cvss4") or 0, linha.get("cvss3") or 0)
    grave = nota >= cvss_alto
    if linha.get("cvss4") is None and linha.get("cvss3") is None:
        # [F-476] Fedora and Amazon Linux publish the severity, and no score.
        grave = str(linha.get("gravidade") or "").strip().lower() in ("critical", "important", "high")
    if em_uso and explorada:
        return "imediata"
    if (em_uso and grave) or linha.get("kev"):
        return "alta"
    return "planejar"


ORDEM_PRIORIDADE = {"imediata": 0, "alta": 1, "planejar": 2, "conferir": 3}


def cruzar(bloco_pacotes, fontes, config=None, kernel=None):
    """
    Vulnerabilities of the capture: product OVAL x inventory, with EPSS, KEV,
    use and priority. It also says what was missing to evaluate, without assuming.
    """
    cfg = ((config or {}).get("vulnerability") or {}).get("priority") or {}
    limite_epss = float(cfg.get("epss_probable", EPSS_PROVAVEL))
    limite_cvss = float(cfg.get("cvss_high", CVSS_ALTO))
    bloco = bloco_pacotes or {}
    resposta = {"produto": None, "fonte_oval": None, "fonte_epss": None,
                "fonte_kev": None, "linhas": [], "nao_avaliadas": 0,
                "situacao": None, "copias_apagadas": []}
    itens = bloco.get("items") or []
    uso = bloco.get("in_use") or {}
    resposta["copias_apagadas"] = sorted(
        [{"pacote": p, "pids": r.get("pids", []), "n": r.get("n", 0)}
         for p, r in uso.items() if r.get("apagado")], key=lambda x: x["pacote"])
    if not bloco or bloco.get("enabled") is False:
        resposta["situacao"] = "captura sem inventario de pacotes"
        return resposta
    if bloco.get("manager") not in ("rpm", "dpkg"):
        resposta["situacao"] = ("sem fonte de vulnerabilidade para o gerenciador %s"
                                % (bloco.get("manager") or "desconhecido"))
        return resposta
    produto = produto_oval(bloco.get("os"))
    resposta["produto"] = produto
    if not produto:
        resposta["situacao"] = "distribuicao sem fonte OVAL mapeada (%s %s)" % (
            (bloco.get("os") or {}).get("id"), (bloco.get("os") or {}).get("version_id"))
        return resposta
    manifesto = fontes.manifesto()
    chave_oval = Fontes.chave("oval", produto)
    indice = fontes.indice(chave_oval)
    if indice is None:
        resposta["situacao"] = ("OVAL de %s ainda nao obtido: baixe ou importe "
                                "(sys-inspector --vuln-baixar)" % produto)
        return resposta
    resposta["fonte_oval"] = manifesto.get(chave_oval)
    epss = fontes.indice("epss")
    kev = fontes.indice("kev")
    resposta["fonte_epss"] = manifesto.get("epss") if epss else None
    resposta["fonte_kev"] = manifesto.get("kev") if kev else None
    achados, nao_avaliadas = avaliar_oval(indice, itens, kernel)
    resposta["nao_avaliadas"] = nao_avaliadas
    for achado in achados:
        d = achado["definicao"]
        cve = d.get("cve")
        nomes = [p["nome"] for p in achado["pacotes"]]
        uso_def = [dict(uso[n], pacote=n) for n in nomes if n in uso]
        # Listening addresses of the processes that use the package, at the time of the
        # capture ("listening" block of the agent): a vulnerable package in use AND
        # exposed on the network.
        # The new agent sends "escuta" per package, from all its processes;
        # the search by the cited pids stays for older captures (AUD-096).
        escutando = (bloco.get("listening") or {})
        escuta = sorted(set(e for u in uso_def for p in u.get("pids", [])
                            for e in escutando.get(str(p), []))
                        | set(e for u in uso_def for e in (u.get("escuta") or [])))
        categoria = achado.get("categoria", "vulneravel")
        if produto == "rhel-10" and (bloco.get("os") or {}).get("id") != "rhel" and categoria == "vulneravel":
            # Rocky and AlmaLinux 10 with the Red Hat data, which has no key test: the
            # same category their version 9 gets from the OVAL (D-043).
            categoria = "assinatura_diferente"
        linha = {"cve": cve, "titulo": d.get("titulo"),
                 "categoria": categoria,
                 "gravidade": d.get("gravidade"),
                 "cvss3": d.get("cvss3"), "cvss3_vetor": d.get("cvss3_vetor"),
                 "cvss4": d.get("cvss4"), "cvss4_vetor": d.get("cvss4_vetor"),
                 "pacotes": achado["pacotes"], "em_uso": uso_def, "escuta": escuta,
                 "epss": None, "epss_percentil": None, "kev": None}
        if epss and cve in epss["scores"]:
            linha["epss"], linha["epss_percentil"] = epss["scores"][cve]
        if kev and cve in kev["cves"]:
            linha["kev"] = kev["cves"][cve]
        # Only the strict result gets an action priority. The different signature
        # category stays to be checked: the product OVAL does not evaluate a
        # package signed by another key (measured on Leap 15.3 on 2026-11-25:
        # 8 strictly true definitions, 653 with the signature relaxed).
        if linha["categoria"] == "vulneravel":
            linha["prioridade"] = prioridade(linha, limite_epss, limite_cvss)
        else:
            linha["prioridade"] = "conferir"
        resposta["linhas"].append(linha)
    resposta["linhas"].sort(key=lambda l: (
        ORDEM_PRIORIDADE[l["prioridade"]],
        -max(l.get("cvss4") or 0, l.get("cvss3") or 0), l.get("cve") or ""))
    resposta["situacao"] = "avaliado"
    return resposta
