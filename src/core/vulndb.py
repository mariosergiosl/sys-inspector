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
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET

# Endereco de cada fonte. {produto} e o nome do arquivo do OVAL sem extensao.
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
TAMANHO_MAXIMO = 512 * 1024 * 1024   # nenhum arquivo legitimo chega perto

# Limites da prioridade, configuraveis em vulnerability.priority.
EPSS_PROVAVEL = 0.1      # probabilidade de exploracao em 30 dias
CVSS_ALTO = 7.0


class FonteInvalida(ValueError):
    """Arquivo que nao e do tipo declarado, ou que nao deu para ler."""


# ------------------------------------------------------------------------------
# Comparacao de versao do rpm
# ------------------------------------------------------------------------------
def _alnum(c):
    return ("0" <= c <= "9") or ("a" <= c <= "z") or ("A" <= c <= "Z")


def _digito(c):
    return "0" <= c <= "9"


def rpmvercmp(a, b):
    """
    Compara duas versoes como o rpmvercmp do rpm: -1, 0 ou 1.

    Segue o algoritmo do rpm (lib/rpmvercmp.c): separadores sao ignorados,
    segmentos numericos ou alfabeticos sao comparados um a um, numero vence
    letra, '~' ordena antes de tudo e '^' (rpm 4.15 em diante) ordena depois do
    fim e antes de qualquer outro segmento. Apenas ASCII conta como letra ou
    digito, como no rpm.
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
    """Peso de um caractere na parte nao numerica (dpkg, lib/dpkg/version.c)."""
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
    [F-442] Compara duas versoes do Debian ([epoch:]upstream[-revisao]) como o
    dpkg: -1, 0 ou 1. '~' ordena antes de tudo, inclusive do fim.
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
    """Compara (epoch, versao, release) como o rpm; release vazio nao conta."""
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
    """(epoch, versao, release) de uma linha do inventario."""
    return (str(item[1] or "0"), item[2] or "", item[3] or "")


def texto_evr(evr):
    """Forma legivel: epoch so quando diferente de zero."""
    epoch, versao, release = evr
    base = "%s-%s" % (versao, release) if release else versao
    return base if str(epoch) in ("", "0") else "%s:%s" % (epoch, base)


# ------------------------------------------------------------------------------
# Leitura das fontes
# ------------------------------------------------------------------------------
def _local(tag):
    return tag.split("}", 1)[-1]


# Teto do conteudo DESCOMPACTADO (AUD-092). Medido em 2026-11-26: o maior
# arquivo, o OVAL do SLE 15 SP6, tem 239.812.896 bytes descompactado; o teto
# deixa oito vezes isso de folga e barra o arquivo pequeno que infla sem fim.
TETO_DESCOMPACTADO = 2 * 1024 * 1024 * 1024
# Declaracao de tipo e de entidade nao aparecem nos arquivos da SUSE, do NIST
# e do Mappings Explorer (medido em 2026-11-26); recusadas, fecham a expansao
# de entidades no expat antigo do Python 3.6 (AUD-092, AUD-099).
_PROIBIDO_XML = (b"<!DOCTYPE", b"<!ENTITY")


def recusar_declaracoes_xml(dados):
    """
    Levanta FonteInvalida se o trecho de XML declara tipo ou entidade, em
    UTF-8 ou em UTF-16 (as duas ordens de bytes; AUD-101).
    """
    for marca in _PROIBIDO_XML:
        texto = marca.decode("ascii")
        for forma in (marca, texto.encode("utf-16-le"), texto.encode("utf-16-be")):
            if forma in dados:
                raise FonteInvalida("XML com %s recusado" % texto)


class _LeitorLimitado(io.RawIOBase):
    """Leitura com teto de bytes e, para XML, recusa de DOCTYPE e ENTITY."""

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
            # A cauda cobre a marca partida entre dois blocos.
            recusar_declaracoes_xml(self._cauda + dados)
            # [AUD-101] Blocos menores que 16 bytes nao apagam a cauda anterior.
            self._cauda = (self._cauda + dados)[-32:]
        destino[:len(dados)] = dados
        return len(dados)

    def close(self):
        try:
            self._bruto.close()
        finally:
            super(_LeitorLimitado, self).close()


def _abrir(caminho, xml=False, teto=None):
    """
    Arquivo cru ou compactado com gzip, pelo cabecalho e nao pelo nome, lido
    com teto do conteudo descompactado (AUD-092).
    """
    with open(caminho, "rb") as arq:
        cabeca = arq.read(3)
    if cabeca[:2] == b"\x1f\x8b":
        bruto = gzip.open(caminho, "rb")
    elif cabeca == b"BZh":
        # [F-442] Red Hat, Oracle, Debian e Ubuntu publicam o OVAL em bzip2.
        bruto = bz2.open(caminho, "rb")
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
    """Limpa o elemento lido e o tira do pai (iterparse com pilha de abertos)."""
    el.clear()
    if pilha:
        try:
            pilha[-1].remove(el)
        except ValueError:
            pass


def ler_oval(caminho):
    """
    Indice compacto de um OVAL da SUSE.

    {"meta": {...}, "testes": [...], "defs": [...]}. Cada teste e
    [nome, check, estado], com estado {"evr": [op, evr], "arch": padrao,
    "version": [op, valor]} ou None quando traz elemento que esta leitura nao
    avalia. Cada definicao guarda o CVE, a gravidade, o CVSS 3 e 4 e a arvore
    de criterios: [operador, filhos], onde filho e outra arvore ou o numero do
    teste. Lido por iterparse: o arquivo do SLE 15 tem centenas de MB
    descompactado.
    """
    testes_por_id, objetos, estados, arquivos, variaveis = {}, {}, {}, {}, {}
    defs = []
    meta = {"generated": None, "product_name": None, "schema": None}
    origem = _abrir(caminho, xml=True)
    try:
        pilha = []
        for evento, el in ET.iterparse(origem, events=("start", "end")):
            # [AUD-150] Com a pilha dos abertos, o elemento ja lido sai do pai:
            # so limpar deixava o esqueleto de cada um preso na raiz.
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
                    # Mais de um state combina por state_operator, que nao e
                    # avaliado aqui: o teste fica "nao avaliado" (AUD-091).
                    testes_por_id[el.get("id")] = None if n_estados > 1 else {
                        "obj": obj, "est": est,
                        "check": el.get("check") or "all",
                        "existencia": el.get("check_existence"),
                        "deb": t == "dpkginfo_test"}
                elif t == "rpmverifyfile_test":
                    # [F-442] "Red Hat Enterprise Linux N is installed" (check
                    # at least one) e "must be installed" (none satisfy): o
                    # OVAL foi escolhido pelo /etc/os-release, entao o
                    # primeiro conta como atendido e o segundo como falso.
                    # [AUD-148] So quando o objeto e o arquivo de versao do
                    # sistema; outro arquivo fica nao avaliado.
                    obj = next((f.get("object_ref") for f in el
                                if _local(f.tag) == "object"), None)
                    testes_por_id[el.get("id")] = {
                        "plataforma": t, "obj": obj,
                        "nega": (el.get("check") or "") == "none satisfy"}
                elif t in ("family_test", "textfilecontent54_test"):
                    obj = next((f.get("object_ref") for f in el
                                if _local(f.tag) == "object"), None)
                    testes_por_id[el.get("id")] = {"plataforma": t, "obj": obj}
                else:
                    testes_por_id[el.get("id")] = None
                _soltar(el, pilha)
            elif t == "constant_variable" and el.get("id"):
                # [F-442] Ubuntu: o nome do pacote vem de uma variavel com um
                # ou mais valores (pacotes binarios do mesmo fonte).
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
                        # [F-442] Medido em 2026-12-02: 593 estados do OVAL do
                        # RHEL 9 comparam a arquitetura por igualdade.
                        estado["arch"] = "^%s$" % re.escape(valor)
                    elif nome == "version" and op == "equals":
                        estado["version"] = ["equals", valor]
                    elif nome in ("version", "release") and op == "pattern match":
                        # [F-442] Oracle Linux: "^9" na versao do pacote de release.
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
        # [AUD-152] Ultima barreira: aninhamento que ainda estoure a pilha
        # recusa o arquivo, em vez de derrubar o servidor ou o comando.
        raise FonteInvalida("OVAL ilegivel: aninhamento de criterios profundo demais")
    finally:
        origem.close()
    if not defs:
        raise FonteInvalida("arquivo sem definicoes OVAL")
    # Testes numerados uma vez; a arvore guarda o numero.
    numero, testes = {}, []
    for ident, teste in testes_por_id.items():
        if teste is None:
            compacto = None
        elif "plataforma" in teste:
            # [F-442] Familia ou arquivo de versao do sistema: atendido, porque o
            # OVAL foi escolhido pelo sistema do host. Outro arquivo: nao avaliado.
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


def _ler_criterios(el, nivel=0):
    """
    Arvore de criterios com o id do teste nas folhas.

    [AUD-152] Alem de PROFUNDIDADE_MAXIMA niveis o ramo vira None (nao
    avaliado), o mesmo teto da avaliacao: um <criteria> aninhado sem fim nao
    chega a estourar a pilha do Python durante a leitura.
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
            # Referencia a outra definicao: nao e resolvida aqui, entao o ramo
            # fica "nao avaliado" (D-039). Ignorada, deixava o AND vazio
            # verdadeiro (AUD-091). Medido em 2026-11-26: nao aparece nos OVAL
            # da SUSE do Leap 15.3, 15.6 e SLE 15 SP6.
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
        with io.TextIOWrapper(_abrir(caminho), encoding="utf-8") as arq:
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
        with io.TextIOWrapper(_abrir(caminho), encoding="utf-8") as arq:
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
                         # CWE da vulnerabilidade, quando o catalogo informa
                         # (campo "cwes"); o OVAL da SUSE nao traz CWE.
                         "cwes": [c for c in (v.get("cwes") or []) if isinstance(c, str)]}
    return {"meta": {"catalogVersion": dados.get("catalogVersion"),
                     "dateReleased": dados.get("dateReleased"),
                     "count": dados.get("count")},
            "cves": cves}


LEITORES = {"oval": ler_oval, "epss": ler_epss, "kev": ler_kev}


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
    """Nome do cliente nos downloads: generico, sem dado de quem opera."""
    try:
        from src.version import __version__
    except ImportError:
        __version__ = "0"
    return "sys-inspector/%s" % __version__


def abrir_url_padrao(url, timeout=None):
    """
    urlopen com User-Agent proprio. Medido em 2026-11-26: o csrc.nist.gov
    responde 403 ao User-Agent padrao do urllib ("Python-urllib/3.6") e 200
    ao "sys-inspector/1.4"; o proxy do ambiente (https_proxy) continua valendo.
    """
    abridor = urllib.request.build_opener(RedirecionamentoSoHttps())
    pedido = urllib.request.Request(url, headers={"User-Agent": user_agent()})
    return abridor.open(pedido, timeout=timeout)


class RedirecionamentoSoHttps(urllib.request.HTTPRedirectHandler):
    """Segue redirecionamento so para https:// (AUD-094)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Recusa o destino que nao for https://; o resto segue o padrao do urllib."""
        if not str(newurl).lower().startswith("https://"):
            raise FonteInvalida("redirecionamento recusado para %r: so https:// e aceito"
                                % newurl)
        return urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)


def ler_resposta(resposta, destino=None):
    """
    Le a resposta HTTP inteira com o teto TAMANHO_MAXIMO e a fecha sempre
    (AUD-094). Com destino, grava nele e devolve None; sem, devolve os bytes.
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
    """Nome de produto: letras, digitos, ponto, sublinhado e hifen, sem comecar por ponto."""
    # [AUD-098] Sem ponto no inicio: "." e ".." passavam pelo filtro.
    if not re.match(r"^[A-Za-z0-9_-][A-Za-z0-9._-]*\Z", texto or ""):
        raise ValueError("nome de fonte invalido: %r" % texto)
    return texto


class Fontes(object):
    """
    Arquivos de vulnerabilidade guardados pelo servidor.

    <pasta>/<chave>.raw       o arquivo como veio (baixado ou importado);
    <pasta>/<chave>.idx.json.gz  o indice lido dele;
    <pasta>/fontes.json       o manifesto: tipo, produto, origem, SHA-256,
                              tamanho, data de obtencao e data do conteudo.

    A chave e o tipo, ou "oval-<produto>" para o OVAL, que e um por produto.
    Trocar uma fonte substitui as tres partes juntas.

    Tipos, leitores, enderecos e atribuicao vem dos atributos da classe, para
    que outra base guardada do mesmo jeito (src/core/controls.py) reaproveite
    o armazenamento sem copiar o codigo.
    """

    TIPOS = TIPOS
    LEITORES = LEITORES
    FONTES_PADRAO = FONTES_PADRAO
    ATRIBUICAO = ATRIBUICAO

    def __init__(self, pasta):
        self.pasta = pasta
        self._cache = {}
        # O servidor atende cada pedido numa thread (ThreadingHTTPServer):
        # leitura e troca do cache passam por esta trava (AUD-095).
        self._trava = threading.Lock()

    def _manifesto_caminho(self):
        return os.path.join(self.pasta, "fontes.json")

    def manifesto(self):
        try:
            with open(self._manifesto_caminho(), "r", encoding="utf-8") as arq:
                dados = json.load(arq)
        except (OSError, ValueError):
            return {}
        # [AUD-151] Entradas gravadas antes da correcao: atribuicao refeita na
        # leitura, e o caminho no servidor de cada base (UX-030).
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
        fd, tmp = tempfile.mkstemp(dir=self.pasta, prefix=".tmp-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as arq:
                json.dump(dados, arq, indent=1, sort_keys=True)
            os.replace(tmp, self._manifesto_caminho())
        finally:
            # [AUD-098] Falha antes do replace nao deixa .tmp-* para tras.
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
        Le, confere e guarda um arquivo; devolve a entrada do manifesto.

        O arquivo e lido ANTES de substituir o anterior: arquivo invalido nao
        apaga a fonte boa que ja existia.
        """
        chave = self.chave(tipo, produto)
        os.makedirs(self.pasta, exist_ok=True)
        tamanho = os.path.getsize(arquivo)
        if tamanho > TAMANHO_MAXIMO:
            raise FonteInvalida("arquivo de %d bytes, acima do teto de %d"
                                % (tamanho, TAMANHO_MAXIMO))
        indice = self.LEITORES[tipo](arquivo)
        destino_raw = os.path.join(self.pasta, chave + ".raw")
        fd, tmp = tempfile.mkstemp(dir=self.pasta, prefix=".tmp-")
        os.close(fd)
        try:
            shutil.copyfile(arquivo, tmp)
            os.replace(tmp, destino_raw)
        finally:
            if os.path.exists(tmp):        # [AUD-098]
                os.unlink(tmp)
        _gravar_json_gz(os.path.join(self.pasta, chave + ".idx.json.gz"), indice)
        meta = indice.get("meta", {})
        entrada = {"tipo": tipo, "produto": produto, "origem": origem,
                   "sha256": _sha256(destino_raw), "tamanho": tamanho,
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
        manifesto = self.manifesto()
        manifesto[chave] = entrada
        self._gravar_manifesto(manifesto)
        with self._trava:
            self._cache.pop(chave, None)
        return entrada

    def importar(self, tipo, arquivo, produto=None):
        """Importacao manual (D-041): a origem registrada e o arquivo."""
        return self.guardar(tipo, arquivo, "importado de %s" % os.path.abspath(arquivo),
                            produto)

    def baixar(self, tipo, produto=None, url=None, abrir_url=None):
        """
        Download sob comando (D-041). Respeita o proxy do ambiente
        (https_proxy), com prazo; o arquivo passa pela mesma conferencia da
        importacao.
        """
        if url is None:
            # So o OVAL tem produto no endereco; EPSS e KEV sao um arquivo so.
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
                ler_resposta(abrir_url(url, timeout=PRAZO_DOWNLOAD_S), destino)
            return self.guardar(tipo, tmp, "baixado de %s" % url, produto)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def indice(self, chave):
        """
        Indice lido de uma fonte guardada, ou None.

        O cache vale enquanto o SHA-256 da fonte no manifesto e o mesmo: a
        importacao e o download rodam em outro processo (linha de comando), e
        o servidor no ar precisa enxergar a fonte nova sem reiniciar.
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
# Produto da captura
# ------------------------------------------------------------------------------
# [F-442] Endereco do OVAL de cada distribuicao. Os enderecos fora da SUSE foram
# escritos a partir da documentacao de cada fornecedor e ainda nao foram baixados
# e lidos pela ferramenta: a primeira importacao de cada um e a conferencia.
CODINOMES_DEBIAN = {"11": "bullseye", "12": "bookworm", "13": "trixie"}
CODINOMES_UBUNTU = {"20.04": "focal", "22.04": "jammy", "24.04": "noble"}


FORNECEDOR_DO_OVAL = (
    ("rhel-", "OVAL data provided by Red Hat (https://security.access.redhat.com/data/oval/v2/)"),
    ("ol", "OVAL data provided by Oracle (https://linux.oracle.com/security/oval/)"),
    ("debian-", "OVAL data provided by the Debian Security Team "
                "(https://www.debian.org/security/oval/)"),
    ("ubuntu-", "OVAL data provided by Canonical (https://security-metadata.canonical.com/oval/)"),
)


def atribuicao(tipo, produto=None):
    """
    [AUD-151] Atribuicao da fonte pelo fornecedor: o OVAL de outra
    distribuicao saia com a atribuicao da SUSE.
    """
    if tipo == "oval" and produto:
        for prefixo, texto in FORNECEDOR_DO_OVAL:
            if str(produto).startswith(prefixo) and (prefixo != "ol"
                                                     or re.match(r"^ol\d+$", str(produto))):
                return texto
    return ATRIBUICAO[tipo]


def produtos_dos_hosts(hosts):
    """
    Produto OVAL de cada host registrado, pelo os_id e os_version_id que o
    agente manda no check-in. Devolve (por_produto, sem_fonte, sem_dado):
    por_produto {produto: [host]}, sem_fonte [(host, "id versao")] e sem_dado
    [host] (agente que ainda nao manda os campos).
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
    Lista de produtos OVAL do --vuln-baixar. O valor especial "hosts" vira os
    produtos dos hosts registrados mais os OVAL ja guardados (o que o timer
    semanal atualiza); os demais valores passam como vieram, sem repetir.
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
    """Endereco do OVAL do produto (nome devolvido por produto_oval)."""
    produto = str(produto or "")
    if produto.startswith("rhel-"):
        n = produto[5:]
        return ("https://security.access.redhat.com/data/oval/v2/RHEL%s/rhel-%s.oval.xml.bz2"
                % (n, n))
    if re.match(r"^ol\d+$", produto):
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
    Nome do arquivo OVAL da SUSE para o sistema da captura, ou None.

    openSUSE Leap 15.6 -> opensuse.leap.15.6; SLES/SLED/SLE 15 SP6 (VERSION_ID
    15.6) -> suse.linux.enterprise.15-sp6; 15 (sem SP) -> ...15; 16.0 ->
    suse.linux.enterprise.16.0. Outras distribuicoes ainda nao tem fonte.
    """
    ident = (os_release or {}).get("id", "")
    versao = (os_release or {}).get("version_id", "")
    if not re.match(r"^\d+(\.\d+)?$", versao):
        return None
    if ident == "opensuse-leap":
        return "opensuse.leap." + versao
    principal = versao.split(".")[0]
    # [F-442] Outras distribuicoes. Rocky e AlmaLinux usam o OVAL da Red Hat:
    # mesmas versoes de pacote, chave de assinatura diferente (o achado sai como
    # "assinatura diferente", D-043).
    if ident in ("rhel", "rocky", "almalinux", "centos"):
        # A Red Hat publica o OVAL v2 so ate o RHEL 9: em 2026-12-09 a pasta
        # https://security.access.redhat.com/data/oval/v2/ listava RHEL5 a
        # RHEL9, e RHEL10/ respondia 404.
        return "rhel-" + principal if principal in RHEL_COM_OVAL else None
    if ident == "ol":
        return "ol" + principal
    if ident == "debian":
        return "debian-" + principal
    if ident == "ubuntu" and re.match(r"^\d{2}\.\d{2}$", versao):
        return "ubuntu-" + versao
    if ident in ("sles", "sled", "sles_sap", "sle_hpc", "sle-micro", "sl-micro"):
        if ident in ("sle-micro", "sl-micro"):
            return None   # SLE Micro tem arquivo proprio, ainda nao mapeado
        principal, _, menor = versao.partition(".")
        if principal == "15":
            return "suse.linux.enterprise.15" + ("-sp" + menor if menor and menor != "0" else "")
        if principal == "16":
            return "suse.linux.enterprise." + versao
    return None


# ------------------------------------------------------------------------------
# Avaliacao do OVAL e cruzamento
# ------------------------------------------------------------------------------
_PADROES = {}
TETO_DO_PADRAO = 200
# Repeticao aninhada ("(a+)+", "(.*)*"): a forma classica de retrocesso
# exponencial. Recusada antes de compilar.
_ANINHADO = re.compile(r"\([^()]*[+*][^()]*\)\s*[+*{]")


def padrao_seguro(texto):
    """
    [AUD-144] Expressao regular vinda do OVAL, compilada uma vez; None quando
    passa do tamanho, tem repeticao aninhada ou nao compila. O teste que a usa
    fica nao avaliado (None), sem derrubar o cruzamento inteiro.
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
ARQUIVOS_DE_VERSAO = ("/etc/debian_version", "/etc/lsb-release", "/etc/os-release",
                      "/etc/redhat-release", "/etc/oracle-release", "/etc/system-release")


def _avaliar_teste(teste, por_nome, relaxar_assinatura=False):
    """
    True, False ou None (nao avaliado) para um rpminfo_test.

    check_existence padrao (at_least_one_exists): sem pacote com o nome, o
    teste e falso. Depois, check sobre os itens: "at least one" (algum
    satisfaz), "all" (todos satisfazem), "none satisfy" (nenhum satisfaz).
    Item cuja comparacao nao da para fazer (assinatura ausente no inventario)
    torna o teste nao avaliado. Devolve tambem os itens que satisfizeram, para a
    evidencia.

    relaxar_assinatura: o teste de chave de assinatura conta como atendido.
    Serve so para a segunda avaliacao, que separa "versao vulneravel com pacote
    assinado por outra chave" do resultado a risca (D-043).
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
        # Verdadeiro: nenhum instalado chega a versao do state; os instalados
        # sao a evidencia (AUD-096, padrao do kernel no OVAL da SUSE).
        return not satisfazem, ([] if satisfazem else itens)
    return None, []


def _satisfaz(item, estado):
    """True, False, ou None quando o inventario nao traz o dado pedido."""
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
    """Logica de tres valores do OVAL: True, False ou None (nao avaliado)."""
    if arvore is None or nivel > PROFUNDIDADE_MAXIMA:
        # [AUD-148] Arvore funda demais: nao avaliado, sem RecursionError.
        return None
    if arvore[0] == "T":
        idx, negar = arvore[1], arvore[2]
        if idx < 0 or idx >= len(testes):
            valor, itens = None, []
        elif idx in memo:
            valor, itens = memo[idx]
        else:
            valor, itens = _avaliar_teste(testes[idx], por_nome, relaxar)
            memo[idx] = (valor, itens)
        op_evr = testes[idx][2].get("evr", [""])[0] if valor is True else ""
        # "less than X" casa o instalado vulneravel; "none satisfy" com ">= X"
        # diz que nenhum instalado chega a X. Nos dois, X e a versao corrigida.
        if valor is True and not negar and itens and (
                op_evr == "less than"
                or (testes[idx][1] == "none satisfy" and op_evr == "greater than or equal")):
            evidencia.append((testes[idx][0], itens, testes[idx][2]["evr"][1]))
        if valor is None:
            return None
        return (not valor) if negar else valor
    if arvore[0] == "X":
        # [F-442] extend_definition: avalia a definicao citada (o Ubuntu cita a
        # de inventario "Ubuntu 24.04 esta instalado" em toda definicao).
        # Definicao desconhecida ou referencia circular: nao avaliado.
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
    valores = [_avaliar(f, testes, por_nome, memo, evidencia, relaxar, nivel + 1)
               for f in filhos]
    if operador == "OR":
        r = True if True in valores else (None if None in valores else False)
    elif operador == "AND":
        r = False if False in valores else (None if None in valores else True)
    else:
        # XOR e ONE nao sao avaliados aqui (AUD-091): antes caiam no AND.
        return None
    if r is None:
        return None
    return (not r) if negar else r


def _usa_assinatura(arvore, testes):
    """A arvore tem algum teste de chave de assinatura?"""
    if arvore is None:
        return False
    if arvore[0] == "T":
        t = testes[arvore[1]] if 0 <= arvore[1] < len(testes) else None
        return bool(t) and "signature_keyid" in t[2]
    if arvore[0] == "X":
        return False
    return any(_usa_assinatura(f, testes) for f in arvore[2])


def avaliar_oval(indice, itens):
    """
    Definicoes verdadeiras (vulnerabilidade presente) para o inventario.

    Duas avaliacoes (D-043). A primeira segue o OVAL a risca. A segunda, so para
    as definicoes falsas ou nao avaliadas que testam chave de assinatura,
    considera esse teste atendido: verdadeira ali, a definicao sai na categoria
    "assinatura_diferente", ou seja, versao vulneravel num pacote assinado por
    chave diferente da que o OVAL espera.

    Devolve (achados, nao_avaliadas): achado = {definicao, categoria, pacotes:
    [{nome, arch, instalado, corrigido_em}]}; nao_avaliadas conta as
    definicoes que nem a segunda avaliacao resolveu.
    """
    por_nome = {}
    for item in itens:
        por_nome.setdefault(item[0], []).append(item)
    testes = indice["testes"]
    referencias = dict((d.get("id"), d.get("arvore")) for d in indice["defs"] if d.get("id"))
    memo, memo_relaxado = {"__defs__": referencias}, {"__defs__": referencias}
    achados, nao_avaliadas = [], 0
    # Inventario sem chave nenhuma (agente anterior a 25/11/2026): a segunda
    # avaliacao nao sabe se a chave e outra, so que nao foi conferida.
    tem_chave = any(len(i) > 8 and i[8] for i in itens)
    rotulo_relaxado = "assinatura_diferente" if tem_chave else "assinatura_nao_conferida"
    for d in indice["defs"]:
        # Definicao de inventario ou de conformidade nao e vulnerabilidade:
        # verdadeira, ela diz que o produto esta instalado (AUD-091).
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
            for _nome, casados, corrigido in evidencia:
                for item in casados:
                    chave = (item[0], item[4])
                    if chave in vistos:
                        continue
                    vistos.add(chave)
                    pacotes.append({"nome": item[0], "arch": item[4],
                                    "instalado": texto_evr(evr_do_pacote(item)),
                                    "corrigido_em": texto_evr(ler_evr(corrigido))})
            achados.append({"definicao": d, "categoria": categoria,
                            "pacotes": pacotes})
    return achados, nao_avaliadas


def prioridade(linha, epss_provavel=EPSS_PROVAVEL, cvss_alto=CVSS_ALTO):
    """
    Regra da ferramenta, documentada, nao uma pontuacao externa:

    imediata   em uso (binario ou biblioteca carregada) e com exploracao
               registrada no KEV ou EPSS >= epss_provavel;
    alta       em uso e CVSS >= cvss_alto, ou no KEV mesmo sem uso;
    planejar   o restante, que ja tem correcao publicada.
    """
    em_uso = bool(linha.get("em_uso"))
    explorada = bool(linha.get("kev")) or (linha.get("epss") or 0) >= epss_provavel
    nota = max(linha.get("cvss4") or 0, linha.get("cvss3") or 0)
    if em_uso and explorada:
        return "imediata"
    if (em_uso and nota >= cvss_alto) or linha.get("kev"):
        return "alta"
    return "planejar"


ORDEM_PRIORIDADE = {"imediata": 0, "alta": 1, "planejar": 2, "conferir": 3}


def cruzar(bloco_pacotes, fontes, config=None):
    """
    Vulnerabilidades da captura: OVAL do produto x inventario, com EPSS, KEV,
    uso e prioridade. Diz tambem o que faltou para avaliar, sem presumir.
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
    achados, nao_avaliadas = avaliar_oval(indice, itens)
    resposta["nao_avaliadas"] = nao_avaliadas
    for achado in achados:
        d = achado["definicao"]
        cve = d.get("cve")
        nomes = [p["nome"] for p in achado["pacotes"]]
        uso_def = [dict(uso[n], pacote=n) for n in nomes if n in uso]
        # Enderecos em escuta dos processos que usam o pacote, no momento da
        # captura (bloco "listening" do agente): pacote vulneravel em uso E
        # exposto na rede.
        # O agente novo manda "escuta" por pacote, de todos os processos dele;
        # a busca pelos pids citados fica para captura anterior (AUD-096).
        escutando = (bloco.get("listening") or {})
        escuta = sorted(set(e for u in uso_def for p in u.get("pids", [])
                            for e in escutando.get(str(p), []))
                        | set(e for u in uso_def for e in (u.get("escuta") or [])))
        linha = {"cve": cve, "titulo": d.get("titulo"),
                 "categoria": achado.get("categoria", "vulneravel"),
                 "gravidade": d.get("gravidade"),
                 "cvss3": d.get("cvss3"), "cvss3_vetor": d.get("cvss3_vetor"),
                 "cvss4": d.get("cvss4"), "cvss4_vetor": d.get("cvss4_vetor"),
                 "pacotes": achado["pacotes"], "em_uso": uso_def, "escuta": escuta,
                 "epss": None, "epss_percentil": None, "kev": None}
        if epss and cve in epss["scores"]:
            linha["epss"], linha["epss_percentil"] = epss["scores"][cve]
        if kev and cve in kev["cves"]:
            linha["kev"] = kev["cves"][cve]
        # So o resultado a risca recebe prioridade de acao. A categoria de
        # assinatura diferente fica para conferir: o OVAL do produto nao avalia
        # pacote assinado por outra chave (medido no Leap 15.3 em 25/11/2026:
        # 8 definicoes verdadeiras a risca, 653 com a assinatura relevada).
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
