# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/avisos_rpm.py
# DESCRIPTION: [F-476] Security advisories of the distributions without OVAL, read into
#              the same index vulndb.ler_oval produces, so the evaluation, the screens
#              and the reports do not change:
#              - Fedora and Amazon Linux 2023: updateinfo.xml of the update repository;
#              - RHEL 10 (and Rocky, AlmaLinux): the CSAF VEX archive of Red Hat, read as
#                a stream, in blocks, and reduced to what concerns RHEL 10.
#              Measured on 2026-12-22: the archive has 82,994 files, 493 MB compressed and
#              28.3 GB open, the largest with 210 MB; whole in json.loads, it took 870 MB
#              of memory. The reduced file is what the server keeps, and it can be
#              imported in a server without internet.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import threading
import xml.etree.ElementTree as ET

from src.core import vulndb

FORMATO = "sys-inspector-avisos-1"
MAGIA_ZSTD = b"\x28\xb5\x2f\xfd"
BLOCO = 1024 * 1024
TETO_DA_LINHA = 16 * 1024 * 1024            # a file without line breaks is refused, not accumulated
TETO_DO_ACERVO = 2 * 1024 * 1024 * 1024     # compressed archive (493 MB on 2026-12-20)
# [AUD-271] The open archive is only counted, never stored: on 2026-12-20 it had 28.3 GB
# and 82,994 files. The ceilings stop a small file built to open without end.
TETO_ABERTO = 100 * 1024 * 1024 * 1024
TETO_DE_ARQUIVOS = 1000000
VEX = "https://security.access.redhat.com/data/csaf/v2/vex/"
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_SHA256 = re.compile(r"^[0-9a-f]{64}\Z")


def _falha(texto, *args):
    return vulndb.FonteInvalida(texto % args if args else texto)


# ------------------------------------------------------------------------------
# Index in the format of vulndb.ler_oval
# ------------------------------------------------------------------------------
def montar_indice(entradas, meta):
    """
    Index of the advisories. Each entry: {"cve", "titulo", "gravidade", "cvss3",
    "cvss3_vetor", "corrigidos": {package: evr}, "afetados": [package]}.

    A fixed package becomes "no installed version reaches the fixed one", which also
    works for the kernel, installed in several versions at the same time. An affected one
    without a fix becomes "the package is installed", with no fixed version.

    RHEL 10 fixes the same package in more than one minor version, each with a number
    of its own (kernel 211.69.1.el10_2 and 264.24.1.el10_3): there the value is
    {"2": evr, "3": evr}, and the evaluation picks the one of the host.
    """
    testes, numero, defs = [], {}, []

    def teste(chave, valor):
        if chave not in numero:
            numero[chave] = len(testes)
            testes.append(valor)
        return ["T", numero[chave], False]

    for e in entradas:
        folhas = []
        for nome, evr in sorted((e.get("corrigidos") or {}).items()):
            if isinstance(evr, dict) and len(evr) > 1:
                linhas = sorted([int(menor), texto] for menor, texto in evr.items())
                folhas.append(teste((nome, str(linhas)), [nome, "none satisfy", {"evr_por_menor": linhas}]))
                continue
            evr = list(evr.values())[0] if isinstance(evr, dict) else evr
            folhas.append(teste((nome, evr), [nome, "none satisfy", {"evr": ["greater than or equal", evr]}]))
        folhas += [teste((nome, None), [nome, "at least one", {"sem_correcao": True}])
                   for nome in sorted(e.get("afetados") or [])]
        if not folhas:
            continue
        defs.append({"id": e["cve"], "classe": "vulnerability", "cve": e["cve"], "titulo": e.get("titulo"),
                     "gravidade": e.get("gravidade"), "cvss3": e.get("cvss3"),
                     "cvss3_vetor": e.get("cvss3_vetor"), "cvss4": None, "cvss4_vetor": None,
                     "plataformas": [], "arvore": ["OR", False, folhas]})
    if not defs:
        raise _falha("arquivo sem avisos de seguranca com CVE")
    meta = dict(meta, definitions=len(defs))
    return {"meta": meta, "testes": testes, "defs": defs}


def _menor(corrigidos, nome, evr):
    """Keeps the first version that fixes: later advisories repeat the CVE with newer ones."""
    atual = corrigidos.get(nome)
    if atual is None or vulndb.comparar_evr(vulndb.ler_evr(evr), vulndb.ler_evr(atual)) < 0:
        corrigidos[nome] = evr


def _interessa(nome, arch):
    return arch not in ("src", "nosrc") and not nome.endswith(("-debuginfo", "-debugsource"))


# ------------------------------------------------------------------------------
# updateinfo.xml (Fedora and Amazon Linux)
# ------------------------------------------------------------------------------
def ler_updateinfo(caminho):
    """Index of an updateinfo.xml: security updates that cite at least one CVE."""
    por_cve, sem_cve, gerado = {}, 0, None
    origem = vulndb.abrir_fonte(caminho, xml=True)
    try:
        raiz = None
        for evento, el in ET.iterparse(origem, events=("start", "end")):
            if evento == "start":
                raiz = el if raiz is None else raiz
                continue
            if el.tag != "update":
                continue
            if el.get("type") == "security":
                for campo in ("updated", "issued"):
                    no = el.find(campo)
                    data = no.get("date") if no is not None else None
                    if data and (gerado is None or data > gerado):
                        gerado = data
                sem_cve += 0 if _ler_update(el, por_cve) else 1
            raiz.clear()
    except (ET.ParseError, OSError, EOFError) as exc:
        raise _falha("updateinfo ilegivel: %s", exc)
    finally:
        origem.close()
    return montar_indice([por_cve[c] for c in sorted(por_cve)],
                         {"generated": gerado, "product_name": "updateinfo", "schema": None,
                          "sem_cve": sem_cve})


def _ler_update(el, por_cve):
    """Adds the packages of one <update> to the CVEs it cites; False when it cites none."""
    def texto(campo):
        return (el.findtext(campo) or "").strip()

    citado = " ".join([texto("title"), texto("summary")]
                      + [" ".join(r.get(a) or "" for a in ("id", "title", "href"))
                         for r in el.iter("reference")])
    cves = set(_CVE.findall(citado)) or set(_CVE.findall(texto("description")))
    if not cves:
        return False
    pacotes = {}
    for p in el.iter("package"):
        nome = p.get("name")
        if nome and p.get("version") and _interessa(nome, p.get("arch")):
            _menor(pacotes, nome, "%s:%s-%s" % (p.get("epoch") or "0", p.get("version"), p.get("release") or ""))
    for cve in cves:
        entrada = por_cve.setdefault(cve, {
            "cve": cve, "titulo": "%s (%s)" % (cve, texto("id")), "gravidade": texto("severity") or None,
            "corrigidos": {}})
        for nome, evr in pacotes.items():
            _menor(entrada["corrigidos"], nome, evr)
    return True


# ------------------------------------------------------------------------------
# CSAF VEX (Red Hat)
# ------------------------------------------------------------------------------
_CHAVE = re.compile(br'"(\w+)"\s*:\s*[\[{]')
_PRODUTO_10 = re.compile(br'"((?:[A-Za-z0-9]+-10\.|red_hat_enterprise_linux_10:)[^"]{1,300})"')
# Main stream of a minor version (10.0.Z, 10.2.GA). The extended ones, paid apart
# (10.0.Z.E2S), carry fixes older versions of the package that most hosts do not receive.
_CANAL = re.compile(r"^[A-Za-z0-9]+-10\.(\d+)(?:\.\d+)?\.(?:Z|GA|MAIN)(?:\.MAIN(?:\.EUS)?)?\Z")
_NEVRA = re.compile(r"^(.+)-(\d+):([^-:]+)-([^-:]+)\.(\w+)\Z")
# [AUD-270] Only a score from 0 to 10 and an ASCII vector: anything else is a file without a score.
_NOTA = re.compile(br'"baseScore"\s*:\s*(10(?:\.0)?|\d(?:\.\d)?)\s*,[^{}]*?'
                   br'"vectorString"\s*:\s*"(CVSS:3[\x21\x23-\x7e]{0,200})"')
_SITUACOES = (b"fixed", b"known_affected", b"known_not_affected", b"under_investigation", b"first_fixed",
              b"first_affected", b"last_affected", b"recommended")


def ler_vex(arq, cve):
    """
    What one VEX file says about RHEL 10, or None. The file comes in blocks of 1 MB and
    is never whole in memory: the identifiers of product_status are strings of one line
    each, found by pattern, and the reading stops as soon as nothing else matters.
    """
    entrada = {"cve": cve, "titulo": None, "gravidade": None, "cvss3": None, "cvss3_vetor": None,
               "corrigidos": {}, "afetados": []}
    afetados, resto, fase, lista, primeiro = set(), b"", "antes", None, True
    while True:
        bloco = arq.read(BLOCO)
        dados = resto + bloco
        if primeiro:
            _cabecalho_vex(dados, entrada)
            primeiro = False
        if bloco:
            corte = dados.rfind(b"\n") + 1
            if len(dados) - corte > TETO_DA_LINHA:
                raise _falha("arquivo VEX de %s sem quebras de linha", cve)
            dados, resto = dados[:corte], dados[corte:]
        if fase == "antes":
            pos = dados.find(b'"product_status"')
            if pos >= 0:
                fase, dados = "situacao", dados[pos + len(b'"product_status"'):]
        if fase == "situacao":
            fase, lista = _ler_situacao(dados, lista, entrada["corrigidos"], afetados)
            if fase == "nota" and not (entrada["corrigidos"] or afetados):
                return None
        if fase == "nota":
            achado = _NOTA.search(dados)
            if achado:
                entrada["cvss3"], entrada["cvss3_vetor"] = float(achado.group(1)), achado.group(2).decode("ascii")
                break
            # A score split between two blocks: the end of this one goes to the next.
            resto = dados[-4096:] + resto
        if not bloco:
            break
    entrada["afetados"] = sorted(afetados - set(entrada["corrigidos"]))
    return entrada if entrada["corrigidos"] or entrada["afetados"] else None


def _cabecalho_vex(dados, entrada):
    """Severity and title, in the document block, at the beginning of the file."""
    achado = re.search(br'"aggregate_severity"\s*:\s*\{[^{}]*"text"\s*:\s*"([^"]{1,40})"', dados)
    if achado:
        entrada["gravidade"] = achado.group(1).decode("utf-8", "replace")
    achado = re.search(br'\n    "title"\s*:\s*("(?:[^"\\\n]|\\.){1,600}")', dados)
    titulo = None
    if achado:
        try:
            titulo = json.loads(achado.group(1).decode("utf-8", "replace"))
        except ValueError:
            titulo = None
    entrada["titulo"] = "%s: %s" % (entrada["cve"], titulo) if titulo else entrada["cve"]


def _ler_situacao(dados, lista, corrigidos, afetados):
    """Reads one block of product_status; returns (next phase, list left open)."""
    pos = 0
    while True:
        chave = _CHAVE.search(dados, pos)
        trecho = dados[pos:chave.start() if chave else len(dados)]
        if lista in (b"fixed", b"known_affected") and (b"-10." in trecho or b"linux_10:" in trecho):
            for ident in _PRODUTO_10.findall(trecho):
                _guardar_produto(ident.decode("utf-8", "replace"), lista, corrigidos, afetados)
        if chave is None:
            return "situacao", lista
        lista, pos = chave.group(1), chave.end()
        if lista not in _SITUACOES:
            return "nota", None


def _guardar_produto(ident, lista, corrigidos, afetados):
    canal, _, pacote = ident.partition(":")
    if lista == b"known_affected":
        nome, _, arch = pacote.rpartition(".")
        if arch == "src":
            return
        if canal == "red_hat_enterprise_linux_10" and "/" not in pacote and _interessa(pacote, None):
            afetados.add(nome if nome and arch in ("x86_64", "aarch64", "ppc64le", "s390x", "noarch") else pacote)
        return
    partes = _NEVRA.match(pacote)
    linha = _CANAL.match(canal)
    if partes and linha and _interessa(partes.group(1), partes.group(5)):
        _menor(corrigidos.setdefault(partes.group(1), {}), linha.group(1), "%s:%s-%s" % partes.group(2, 3, 4))


class _Bomba(threading.Thread):
    """Feeds the zstd program with the archive, adding up the SHA-256 on the way."""

    def __init__(self, origem, destino):
        super(_Bomba, self).__init__(name="vex-archive", daemon=True)
        self.origem, self.destino, self.soma = origem, destino, hashlib.sha256()
        self.lidos, self.erro = 0, None

    def run(self):
        try:
            while True:
                bloco = self.origem.read(BLOCO)
                if not bloco:
                    break
                self.lidos += len(bloco)
                if self.lidos > TETO_DO_ACERVO:
                    raise _falha("acervo acima do teto de %d bytes", TETO_DO_ACERVO)
                self.soma.update(bloco)
                self.destino.write(bloco)
        except Exception as exc:        # re-raised by the reader, in the thread that called
            self.erro = exc
        finally:
            try:
                self.destino.close()
            except OSError:
                pass


class _Contada(object):
    """Output of the zstd program, refused above the ceiling of open bytes (AUD-271)."""

    def __init__(self, origem):
        self.origem, self.lidos = origem, 0

    def read(self, tamanho=BLOCO):
        bloco = self.origem.read(tamanho)
        self.lidos += len(bloco)
        if self.lidos > TETO_ABERTO:
            raise _falha("acervo aberto acima do teto de %d bytes", TETO_ABERTO)
        return bloco


def reduzir_vex(origem, destino, nome, sha256=None):
    """
    Reads the Red Hat archive (object with read) and writes the reduced file, gzip JSON.

    PARAMETER sha256: sum published by Red Hat; different from the one read, nothing is
                      written. The SHA-256 read stays in the reduced file.
    """
    try:
        proc = subprocess.Popen(["zstd", "-dcq"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
    except OSError:
        raise _falha(vulndb.SEM_ZSTD)
    bomba = _Bomba(origem, proc.stdin)
    bomba.start()
    entradas, arquivos, membros, erro, concluido = [], 0, 0, None, False
    aberto = _Contada(proc.stdout)
    try:
        with tarfile.open(fileobj=aberto, mode="r|") as acervo:
            for membro in acervo:
                acervo.members = []          # the list of what was read is not used, and only grows
                membros += 1
                if membros > TETO_DE_ARQUIVOS:
                    raise _falha("acervo com mais de %d arquivos", TETO_DE_ARQUIVOS)
                cve = os.path.basename(membro.name)[:-5].upper()
                if not membro.isfile() or not membro.name.endswith(".json") or not _CVE.match(cve):
                    continue
                arquivos += 1
                entrada = ler_vex(acervo.extractfile(membro), cve)
                if entrada:
                    entradas.append(entrada)
        while aberto.read(BLOCO):            # tail of the tar, so that the sum covers the whole file
            pass
        concluido = True
    except (tarfile.TarError, OSError, EOFError) as exc:
        erro = exc
    finally:
        # [AUD-269] Any exception ends the program, also the ones not caught above: with the
        # origin stopped, zstd would wait for data and wait() would never return.
        interrompido = not concluido or bomba.erro is not None
        if interrompido:
            proc.kill()
        proc.stdout.close()
        bomba.join(5 if interrompido else 60)
        codigo = proc.wait()
    if isinstance(bomba.erro, vulndb.FonteInvalida):
        raise bomba.erro
    if erro is not None or bomba.erro is not None or codigo != 0:
        raise _falha("acervo da Red Hat ilegivel ou incompleto: %s", bomba.erro or erro or "zstd %s" % codigo)
    lido = bomba.soma.hexdigest()
    if sha256 and lido != sha256:
        raise _falha("SHA-256 do acervo da Red Hat nao confere")
    if not entradas:
        raise _falha("acervo da Red Hat sem aviso do RHEL 10")
    data = re.search(r"\d{4}-\d{2}-\d{2}", nome or "")
    entradas.sort(key=lambda e: e["cve"])
    with gzip.open(destino, "wt", encoding="utf-8") as arq:
        json.dump({"formato": FORMATO, "produto": "rhel-10", "acervo": nome, "sha256_do_acervo": lido,
                   "conferido": bool(sha256), "generated": data.group(0) if data else None,
                   "arquivos_lidos": arquivos, "entradas": entradas}, arq)
    return arquivos, len(entradas)


def ler_reduzido(caminho):
    """Index of the reduced file."""
    origem = vulndb.abrir_fonte(caminho)
    try:
        dados = json.loads(origem.read().decode("utf-8"))
        meta = {"generated": dados.get("generated"), "product_name": dados.get("acervo"), "schema": None,
                "sha256_do_acervo": dados.get("sha256_do_acervo")}
        return montar_indice(dados["entradas"], meta)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, EOFError) as exc:
        raise _falha("arquivo reduzido ilegivel: %s", exc)
    finally:
        origem.close()


# ------------------------------------------------------------------------------
# Download
# ------------------------------------------------------------------------------
def endereco(produto):
    """Starting address of the product, or None when it is not one of this module."""
    produto = str(produto or "")
    if produto == "rhel-10":
        return VEX + "archive_latest.txt"
    if produto == "amzn-2023":
        return "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list"
    if re.match(r"^fedora-\d{2}\Z", produto):
        return ("https://dl.fedoraproject.org/pub/fedora/linux/updates/%s/Everything/x86_64/repodata/repomd.xml"
                % produto[7:])
    return None


def baixar(produto, destino, caminho, abrir_url, guardado=None):
    """
    Downloads the advisories of the product into destino, open for writing at caminho;
    returns the address the content came from. Each file is checked by the SHA-256 the vendor
    publishes next to it.

    PARAMETER guardado: SHA-256 of the Red Hat archive already stored. When it is still the
                        published one, nothing is downloaded and the answer is None: the
                        update runs every day and the archive has about 500 MB.
    """
    inicio = endereco(produto)

    def pequeno(url):
        return vulndb.ler_resposta(abrir_url(url, timeout=vulndb.PRAZO_DOWNLOAD_S)).decode("utf-8", "replace")

    if produto == "rhel-10":
        nome = pequeno(inicio).strip()
        if not re.match(r"^csaf_vex_[\w.-]+\.tar\.zst\Z", nome):
            raise _falha("nome inesperado do acervo da Red Hat")
        soma = (pequeno(VEX + nome + ".sha256").split() or [""])[0]
        if not _SHA256.match(soma):
            raise _falha("SHA-256 do acervo da Red Hat ausente")
        if soma == guardado:
            return None
        resposta = abrir_url(VEX + nome, timeout=vulndb.PRAZO_DOWNLOAD_S)
        try:
            reduzir_vex(resposta, caminho, nome, soma)
        finally:
            resposta.close()
        return VEX + nome
    repomd = inicio
    if produto == "amzn-2023":
        base = (pequeno(inicio).split() or [""])[0]
        if not re.match(r"^https://cdn\.amazonlinux\.com/[\w./-]+/\Z", base) or ".." in base:
            raise _falha("endereco inesperado do repositorio da Amazon")
        repomd = base + "repodata/repomd.xml"
    local, soma = _updateinfo_do_repomd(pequeno(repomd))
    url = repomd[:-len("repodata/repomd.xml")] + local
    vulndb.ler_resposta(abrir_url(url, timeout=vulndb.PRAZO_DOWNLOAD_S), destino)
    destino.flush()
    lido = hashlib.sha256()
    with open(caminho, "rb") as arq:
        for bloco in iter(lambda: arq.read(BLOCO), b""):
            lido.update(bloco)
    if lido.hexdigest() != soma:
        raise _falha("SHA-256 do updateinfo nao confere com o repomd.xml")
    return url


def _updateinfo_do_repomd(texto):
    """(path, sha256) of the updateinfo cited by repomd.xml, in a compression that is read here."""
    vulndb.recusar_declaracoes_xml(texto.encode("utf-8"))
    try:
        raiz = ET.fromstring(texto.encode("utf-8"))
    except ET.ParseError as exc:
        raise _falha("repomd.xml ilegivel: %s", exc)
    ns = "{http://linux.duke.edu/metadata/repo}"
    achados = []
    for dado in raiz.iter(ns + "data"):
        local, soma = dado.find(ns + "location"), dado.find(ns + "checksum")
        if dado.get("type") != "updateinfo" or local is None or soma is None:
            continue
        caminho, valor = local.get("href") or "", (soma.text or "").strip()
        ordem = [i for i, fim in enumerate((".gz", ".xz", ".bz2", ".zst")) if caminho.endswith(fim)]
        if (ordem and soma.get("type") == "sha256" and _SHA256.match(valor)
                and re.match(r"^repodata/[\w.-]+\Z", caminho)):
            achados.append((ordem[0], caminho, valor))
    if not achados:
        raise _falha("repomd.xml sem updateinfo legivel")
    return min(achados)[1:]


def importar_acervo(arquivo, pasta):
    """Archive of Red Hat brought by hand (tar.zst): path of the reduced file, to be erased by the caller."""
    fd, tmp = tempfile.mkstemp(dir=pasta, prefix=".vex-")
    os.close(fd)
    try:
        with io.open(arquivo, "rb") as origem:
            reduzir_vex(origem, tmp, os.path.basename(arquivo))
    except Exception:
        os.unlink(tmp)
        raise
    return tmp
