# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/controls.py
# DESCRIPTION: Third layer of C-183: which control and which response each
#              ATT&CK technique of a capture touches.
#
#              Only mappings published by the owners of each base are used,
#              and the server downloads them on command or imports a file
#              given by the operator, stored like the vulnerability data
#              (vulndb.Fontes, under <estado_dir>/controles/). Nothing is
#              shipped in the package. Formats measured on 2026-11-26 in the
#              files kept in sys-inspector-feeds/2026-11-26/ (ORIGEM.md):
#
#              - Center for Threat-Informed Defense, Mappings Explorer
#                (Apache 2.0): ATT&CK to NIST SP 800-53 Rev. 5 and ATT&CK to
#                CIS Controls 8.1.2, JSON with metadata and mapping_objects;
#              - NIST OLIR, CSF 2.0 Reference Tool (public information): one
#                xlsx whose sheet "CSF 2.0" links each subcategory to SP
#                800-53, ISO/IEC 27001:2022, PCI DSS and CIS Controls;
#              - MITRE D3FEND (MITRE terms of use): the per-technique API
#                (/api/offensive-technique/attack/<id>.json), whose
#                off_to_def bindings hold the countermeasures already
#                inferred through the digital artifacts.
#
#              CSF 2.0, ISO/IEC 27001 and PCI DSS are reached through the SP
#              800-53 controls of the technique, so the screen says the link
#              is indirect. LGPD has no published mapping from ATT&CK: its
#              block is the tool's own reference, and says so.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import json
import os
import re
import tempfile
import zipfile
import xml.etree.ElementTree as ET

from src.core import vulndb
from src.core.vulndb import FonteInvalida

_CTID = ("https://raw.githubusercontent.com/center-for-threat-informed-defense/"
         "mappings-explorer/main/mappings/")
FONTES_PADRAO = {
    "ctid_80053": _CTID + "nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/"
                          "nist_800_53-rev5_attack-16.1-enterprise.json",
    "ctid_cis": _CTID + "cis/attack-19.1/cis-8.1.2/enterprise/"
                        "cis-8.1.2_attack-19.1-enterprise.json",
    "olir": "https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all",
    "d3fend": "https://d3fend.mitre.org/api/offensive-technique/attack/{tecnica}.json",
}
ATRIBUICAO = {
    "ctid_80053": "Mappings Explorer, Center for Threat-Informed Defense, Apache License 2.0 "
                  "(https://ctid.mitre.org/mappings/)",
    "ctid_cis": "Mappings Explorer, Center for Threat-Informed Defense, Apache License 2.0 "
                "(https://ctid.mitre.org/mappings/)",
    "olir": "NIST CSF 2.0 Reference Tool, informative references (NIST OLIR), public "
            "information (https://www.nist.gov/cyberframework/informative-references)",
    "d3fend": "MITRE D3FEND, (c) The MITRE Corporation, used under the D3FEND terms of use "
              "(https://d3fend.mitre.org/tou)",
}
TIPOS = ("ctid_80053", "ctid_cis", "olir", "d3fend")
FORMATO_D3FEND = "sys-inspector-d3fend-1"

# Prefixes of the NIST OLIR informative references the tab uses.
PREFIXO_80053 = "SP 800-53 Rev 5"
PREFIXOS_POR_CSF = (("iso27001", "ISO/IEC 27001"), ("pci", "PCI DSS"),
                    ("cis_csf", "CIS Controls v8.1"))

_NS_XLSX = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
_RID = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


# ------------------------------------------------------------------------------
# Leitores
# ------------------------------------------------------------------------------
def controle_80053(texto):
    """
    SP 800-53 identifier without leading zero and without enhancement:
    "AC-02" and "AC-02(01)" become "AC-2". CTID and NIST write it differently.
    """
    m = re.match(r"^\s*([A-Z]{2})-0*(\d+)", texto or "")
    return "%s-%s" % (m.group(1), m.group(2)) if m else None


def tecnica_mae(tid):
    """T1053.003 -> T1053; a technique without sub-technique -> None."""
    return tid.split(".")[0] if tid and "." in tid else None


def ler_ctid(caminho):
    """Mappings Explorer mapping: only the "mitigates" links."""
    try:
        with open(caminho, "r", encoding="utf-8") as arq:
            dados = json.load(arq)
        meta = dados["metadata"]
        objetos = dados["mapping_objects"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise FonteInvalida("nao e um mapeamento do Mappings Explorer: %s" % exc)
    por_tecnica = {}
    na_base = set()
    for obj in objetos:
        if obj.get("attack_object_id"):
            na_base.add(obj["attack_object_id"])
        if obj.get("mapping_type") != "mitigates" or not obj.get("capability_id"):
            continue
        lista = por_tecnica.setdefault(obj.get("attack_object_id"), [])
        item = [obj["capability_id"], obj.get("capability_description") or "",
                obj.get("capability_group") or ""]
        if item not in lista:
            lista.append(item)
    if not por_tecnica:
        raise FonteInvalida("mapeamento sem nenhuma ligacao 'mitigates'")
    return {"meta": {"conteudo_de": meta.get("last_update"),
                     "itens": sum(len(v) for v in por_tecnica.values()),
                     "attack_version": meta.get("attack_version"),
                     "base": meta.get("mapping_framework"),
                     "versao_base": meta.get("mapping_framework_version")},
            "por_tecnica": por_tecnica,
            # Techniques the base cites, with or without a control ("non_mappable"):
            # separates "the base says there is no control" from "out of the base".
            "na_base": sorted(na_base),
            "grupos": meta.get("capability_groups") or {}}


# Ceiling of each XML inside the .xlsx (AUD-099). Measured on 2026-11-26: the largest,
# xl/sharedStrings.xml of the NIST spreadsheet, is 1,276,566 bytes uncompressed.
TETO_XML_XLSX = 64 * 1024 * 1024


def _xml_do_zip(z, nome):
    """
    Reads an XML from inside the .xlsx with an uncompressed size ceiling and without a
    type or entity declaration (AUD-099), and returns the root.
    """
    info = z.getinfo(nome)
    if info.file_size > TETO_XML_XLSX:
        raise FonteInvalida("%s declara %d bytes, acima do teto de %d"
                            % (nome, info.file_size, TETO_XML_XLSX))
    with z.open(info) as arq:
        # The declared size can lie: reads at most one byte past the ceiling.
        dados = arq.read(TETO_XML_XLSX + 1)
    if len(dados) > TETO_XML_XLSX:
        raise FonteInvalida("%s passa do teto de %d bytes" % (nome, TETO_XML_XLSX))
    vulndb.recusar_declaracoes_xml(dados)
    return ET.fromstring(dados)


def _celulas_xlsx(z, caminho, compartilhadas):
    """Rows of a sheet as a list of {column: text}."""
    linhas = []
    raiz = _xml_do_zip(z, caminho)
    for row in raiz.findall(".//m:sheetData/m:row", _NS_XLSX):
        cel = {}
        for c in row.findall("m:c", _NS_XLSX):
            v = c.find("m:v", _NS_XLSX)
            if c.get("t") == "inlineStr":
                txt = "".join(t.text or "" for t in c.iter("{%s}t" % _NS_XLSX["m"]))
            elif v is None:
                continue
            elif c.get("t") == "s":
                txt = compartilhadas[int(v.text)]
            else:
                txt = v.text
            cel[c.get("r").rstrip("0123456789")] = txt or ""
        linhas.append(cel)
    return linhas


def _data_excel(serial):
    """Excel date serial number to YYYY-MM-DD, or None."""
    try:
        dia = datetime.date(1899, 12, 30) + datetime.timedelta(days=int(float(serial)))
        return dia.isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


def _abas_e_linhas(caminho):
    """
    Opens the .xlsx (closed on exit, AUD-100) and returns ({sheet: rows}) of the
    "Introduction" and "CSF 2.0" sheets. Any read failure becomes FonteInvalida.
    """
    try:
        with zipfile.ZipFile(caminho) as z:
            compartilhadas = []
            if "xl/sharedStrings.xml" in z.namelist():
                raiz = _xml_do_zip(z, "xl/sharedStrings.xml")
                for si in raiz.findall("m:si", _NS_XLSX):
                    compartilhadas.append("".join(t.text or ""
                                                  for t in si.iter("{%s}t" % _NS_XLSX["m"])))
            livro = _xml_do_zip(z, "xl/workbook.xml")
            rels = _xml_do_zip(z, "xl/_rels/workbook.xml.rels")
            alvo = dict((r.get("Id"), r.get("Target")) for r in rels)
            abas = {}
            for sh in livro.find("m:sheets", _NS_XLSX):
                destino = alvo[sh.get(_RID)].lstrip("/")
                abas[sh.get("name")] = destino if destino.startswith("xl/") else "xl/" + destino
            if "CSF 2.0" not in abas:
                raise FonteInvalida("planilha sem a aba 'CSF 2.0'")
            return dict((nome, _celulas_xlsx(z, abas[nome], compartilhadas))
                        for nome in ("Introduction", "CSF 2.0") if nome in abas)
    except FonteInvalida:
        raise
    except (OSError, KeyError, ValueError, IndexError, TypeError, AttributeError,
            zipfile.BadZipFile, ET.ParseError) as exc:
        raise FonteInvalida("nao e a planilha do CSF 2.0 Reference Tool: %s" % exc)


def ler_olir(caminho):
    """CSF 2.0 Reference Tool spreadsheet: subcategories and references."""
    planilha = _abas_e_linhas(caminho)
    gerado = None
    for cel in planilha.get("Introduction", []):
        if (cel.get("A") or "").strip() == "Generated Date":
            gerado = _data_excel(cel.get("B"))
    subcategorias = {}
    por_80053 = {}
    funcao = ""
    for cel in planilha["CSF 2.0"]:
        if (cel.get("A") or "").strip() and "(" in cel["A"]:
            funcao = cel["A"].split(":")[0].strip()
        m = re.match(r"^\s*([A-Z]{2}\.[A-Z]{2}-\d{2})\s*:\s*(.*)", cel.get("C") or "", re.S)
        if not m:
            continue
        sub = m.group(1)
        refs = dict((chave, []) for chave, _p in PREFIXOS_POR_CSF)
        for linha in (cel.get("E") or "").splitlines():
            if ":" not in linha:
                continue
            prefixo, item = [p.strip() for p in linha.split(":", 1)]
            if prefixo.startswith(PREFIXO_80053):
                ctl = controle_80053(item)
                if ctl:
                    lista = por_80053.setdefault(ctl, [])
                    if sub not in lista:
                        lista.append(sub)
                continue
            # [AUD-103] NIST writes "Mandatory Clause: None" when there is no
            # linked clause (66 times in the 2026-11-26 spreadsheet): it is not an item.
            if item.rstrip().endswith(": None") or item.strip() == "None":
                continue
            for chave, alvo_prefixo in PREFIXOS_POR_CSF:
                if prefixo == alvo_prefixo and item not in refs[chave]:
                    refs[chave].append(item)
        subcategorias[sub] = {"texto": m.group(2).strip(), "funcao": funcao, "refs": refs}
    if not subcategorias or not por_80053:
        raise FonteInvalida("aba 'CSF 2.0' sem subcategorias ligadas ao SP 800-53")
    return {"meta": {"conteudo_de": gerado, "itens": len(subcategorias)},
            "subcategorias": subcategorias, "por_80053": por_80053}


def ler_d3fend(caminho):
    """
    D3FEND API responses per technique, in a single file:
    {"formato": "sys-inspector-d3fend-1", "obtido_em": ..., "tecnicas": {id: resposta}}.
    On manual import the plain {id: response} dictionary is accepted too.
    """
    try:
        with open(caminho, "r", encoding="utf-8") as arq:
            dados = json.load(arq)
    except (OSError, ValueError) as exc:
        raise FonteInvalida("nao e JSON: %s" % exc)
    if not isinstance(dados, dict):
        raise FonteInvalida("esperado um objeto JSON")
    respostas = dados.get("tecnicas") if "tecnicas" in dados else dados
    por_tecnica = {}
    for tid, resposta in (respostas or {}).items():
        if not re.match(r"^T\d{4}(\.\d{3})?\Z", str(tid)):
            continue
        try:
            ligacoes = resposta["off_to_def"]["results"]["bindings"]
        except (KeyError, TypeError):
            continue
        lista = []
        for b in ligacoes:
            def v(chave):
                return (b.get(chave) or {}).get("value") or ""
            item = [v("def_tech_id"), v("def_tech_label"), v("def_tactic_label"),
                    v("off_artifact_label"), v("def_artifact_label")]
            if item[0] and item not in lista:
                lista.append(item)
        por_tecnica[tid] = lista
    if not por_tecnica:
        raise FonteInvalida("nenhuma resposta da API do D3FEND reconhecida")
    falhas = dados.get("falhas") if isinstance(dados.get("falhas"), dict) else {}
    return {"meta": {"conteudo_de": dados.get("obtido_em"),
                     "itens": sum(len(v) for v in por_tecnica.values()),
                     "tecnicas": len(por_tecnica), "nao_obtidas": len(falhas)},
            "por_tecnica": por_tecnica, "na_base": sorted(por_tecnica),
            "nao_obtidas": sorted(str(t) for t in falhas)}


LEITORES = {"ctid_80053": ler_ctid, "ctid_cis": ler_ctid, "olir": ler_olir,
            "d3fend": ler_d3fend}


# ------------------------------------------------------------------------------
# Armazenamento
# ------------------------------------------------------------------------------
def tecnicas_para_d3fend():
    """The techniques of the local catalogue and the parent techniques, to download from D3FEND."""
    from src.core.attack import TECHNIQUES
    ids = set(TECHNIQUES)
    ids.update(m for m in (tecnica_mae(t) for t in TECHNIQUES) if m)
    return sorted(ids)


ID_TECNICA = re.compile(r"^T\d{4}(\.\d{3})?\Z")


class FontesDeControles(vulndb.Fontes):
    """Control bases stored like the vulnerability ones."""

    TIPOS = TIPOS
    LEITORES = LEITORES
    FONTES_PADRAO = FONTES_PADRAO
    ATRIBUICAO = ATRIBUICAO

    def baixar(self, tipo, produto=None, url=None, abrir_url=None, tecnicas=None):
        """
        D3FEND is one request per technique (those of the local catalogue and the
        parent techniques), gathered into a single file before the check. The other
        bases are one file each, through the vulndb path.
        """
        if tipo != "d3fend":
            return vulndb.Fontes.baixar(self, tipo, produto, url, abrir_url)
        modelo = url or self.FONTES_PADRAO["d3fend"]
        if not modelo.startswith("https://"):
            raise ValueError("so endereco https:// e aceito: %r" % modelo)
        if abrir_url is None:
            abrir_url = vulndb.abrir_url_padrao
        respostas, falhas = {}, {}
        total = 0
        lista = list(tecnicas or tecnicas_para_d3fend())
        # The id goes into the URL: only the ATT&CK technique format, checked on the whole
        # list before the first request (AUD-100).
        invalidos = [t for t in lista if not ID_TECNICA.match(str(t))]
        if invalidos:
            raise ValueError("identificador de tecnica invalido: %r" % invalidos[0])
        for tid in lista:
            # A technique that fails (404, 429, network) does not bring down the others: it stays
            # recorded and shows as "nao avaliado" on screen (AUD-100).
            try:
                corpo = vulndb.ler_resposta(abrir_url(modelo.format(tecnica=tid),
                                                      timeout=vulndb.PRAZO_DOWNLOAD_S))
                total += len(corpo)
                if total > vulndb.TAMANHO_MAXIMO:
                    raise FonteInvalida("respostas do D3FEND acima do teto de %d bytes"
                                        % vulndb.TAMANHO_MAXIMO)
                respostas[tid] = json.loads(corpo.decode("utf-8"))
            except FonteInvalida:
                raise
            except Exception as exc:
                falhas[tid] = str(exc)[:200]
        if not respostas:
            raise FonteInvalida("nenhuma tecnica obtida do D3FEND; primeira falha: %s"
                                % (next(iter(falhas.values()), "sem tecnica pedida")))
        os.makedirs(self.pasta, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.pasta, prefix=".dl-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as destino:
                json.dump({"formato": FORMATO_D3FEND,
                           "obtido_em": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
                           "tecnicas": respostas, "falhas": falhas}, destino)
            return self.guardar("d3fend", tmp, "baixado de %s" % modelo)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


# D3FEND tactics, in matrix order, with the meaning of each one summarized from the
# ontology's own definition (d3fend.json, field d3f:definition, read on
# 2026-11-26 in the copy kept in sys-inspector-feeds/2026-11-26/d3fend/).
TATICAS_D3FEND = (
    ("Model", "entender o que se defende: engenharia de seguranca e analise de "
              "vulnerabilidade, ameaca e risco dos sistemas"),
    ("Harden", "aumentar o custo da exploracao, em geral antes de o sistema entrar "
               "em operacao"),
    ("Detect", "identificar acesso do adversario ou atividade nao autorizada"),
    ("Isolate", "criar barreiras logicas ou fisicas que reduzem as chances de novos "
                "acessos"),
    ("Deceive", "oferecer ao atacante um ambiente observado ou controlado"),
    ("Evict", "remover o adversario da rede ou do sistema"),
    ("Restore", "devolver o sistema a um estado melhor"),
)


# ------------------------------------------------------------------------------
# LGPD: referencia propria da ferramenta
# ------------------------------------------------------------------------------
URL_LGPD = "https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm"
# Text read on 2026-11-26 at the address above. A literal excerpt when short;
# the others are marked as a summary.
REFERENCIA_LGPD = (
    ("art. 6, VIII", "adocao de medidas para prevenir a ocorrencia de danos em virtude do "
                     "tratamento de dados pessoais", True),
    ("art. 46", "medidas de seguranca, tecnicas e administrativas, aptas a proteger os dados "
                "pessoais de acessos nao autorizados", False),
    ("art. 48", "comunicar a autoridade nacional e ao titular a ocorrencia de incidente de "
                "seguranca que possa acarretar risco ou dano relevante", False),
    ("art. 48, par. 1, IV", "os riscos relacionados ao incidente", True),
    ("art. 48, par. 1, VI", "as medidas que foram ou que serao adotadas para reverter ou "
                            "mitigar os efeitos do prejuizo", True),
    ("art. 49", "sistemas usados no tratamento de dados pessoais estruturados para atender "
                "aos requisitos de seguranca", False),
)


# GDPR (Regulation (EU) 2016/679): a reference of its own, the LGPD pair in the
# inputs report for incident notification (F-467). The excerpts are
# summaries of the content of each article, not literal text.
URL_GDPR = "https://eur-lex.europa.eu/eli/reg/2016/679/oj"
REFERENCIA_GDPR = (
    ("art. 32", "seguranca do tratamento: medidas tecnicas e organizativas adequadas ao risco",
     False),
    ("art. 33", "notificacao de violacao de dados pessoais a autoridade de controle, em ate "
                "72 horas apos o conhecimento", False),
    ("art. 34", "comunicacao da violacao ao titular quando houver risco elevado aos seus "
                "direitos e liberdades", False),
)


def referencia_gdpr():
    """GDPR block: applies to the capture, not to a technique."""
    return {"url": URL_GDPR, "propria": True,
            "aplica_se": "quando o host trata dados pessoais de titulares na Uniao Europeia",
            "itens": [{"local": l, "trecho": t, "literal": lit}
                      for l, t, lit in REFERENCIA_GDPR]}


def referencia_lgpd():
    """LGPD block: applies to the capture, not to a technique."""
    return {"url": URL_LGPD, "propria": True,
            "aplica_se": "quando o host trata dados pessoais",
            "itens": [{"local": l, "trecho": t, "literal": lit}
                      for l, t, lit in REFERENCIA_LGPD]}


# ------------------------------------------------------------------------------
# Cruzamento
# ------------------------------------------------------------------------------
def _da_tecnica(indice, tid):
    """
    (items, pela_mae) of the technique; without a link of its own, tries the parent technique.
    Returns None in the items when neither the technique nor the parent is in the base: out
    of the base is not the same as "the base says there is no control" (empty list).
    """
    por = (indice or {}).get("por_tecnica") or {}
    na_base = set((indice or {}).get("na_base") or por)
    if por.get(tid):
        return por[tid], False
    mae = tecnica_mae(tid)
    if mae and por.get(mae):
        return por[mae], True
    if tid in na_base or (mae and mae in na_base):
        return [], False
    return None, False


def cruzar(tecnicas, fontes):
    """
    Controls and response of each technique of the capture. A base with no stored source
    is "nao avaliado" (D-020), never an empty list that looks like "nothing applies".
    """
    manifesto = fontes.manifesto() if fontes else {}
    indices = dict((tipo, fontes.indice(tipo) if fontes else None) for tipo in TIPOS)
    resultado = {"fontes": dict((tipo, manifesto.get(tipo)) for tipo in TIPOS),
                 "nao_avaliado": [tipo for tipo in TIPOS if indices[tipo] is None],
                 "lgpd": referencia_lgpd(), "gdpr": referencia_gdpr(), "tecnicas": []}
    if not tecnicas:
        resultado["situacao"] = "captura sem tecnica ATT&CK"
        return resultado
    if all(indices[t] is None for t in TIPOS):
        resultado["situacao"] = ("nenhuma base de controles guardada no servidor "
                                 "(--controles-baixar)")
    else:
        resultado["situacao"] = "avaliado"
    olir = indices["olir"] or {}
    for tid in tecnicas:
        linha = {"tecnica": tid}
        for chave, tipo in (("d3fend", "d3fend"), ("nist", "ctid_80053"), ("cis", "ctid_cis")):
            if indices[tipo] is None:
                linha[chave], linha[chave + "_estado"] = None, "nao avaliado"
                linha[chave + "_pela_mae"] = False
                continue
            if tid in (indices[tipo].get("nao_obtidas") or []):
                linha[chave], linha[chave + "_estado"] = None, "nao avaliado"
                linha[chave + "_pela_mae"] = False
                continue
            itens, pela_mae = _da_tecnica(indices[tipo], tid)
            linha[chave] = itens
            linha[chave + "_pela_mae"] = pela_mae
            linha[chave + "_estado"] = ("fora da base" if itens is None
                                        else "sem controle publicado" if not itens
                                        else "ligado")
        csf = []
        if linha["nist"] and indices["olir"] is not None:
            for ctl in linha["nist"]:
                for sub in olir.get("por_80053", {}).get(controle_80053(ctl[0]) or "", []):
                    if sub not in csf:
                        csf.append(sub)
        # CSF, ISO and PCI come through the 800-53 controls: without them, not assessed.
        linha["csf"] = (sorted(csf) if indices["olir"] is not None
                        and linha["nist"] is not None else None)
        for chave, _p in PREFIXOS_POR_CSF:
            if linha["csf"] is None:
                linha[chave] = None
                continue
            vistos = []
            for sub in linha["csf"]:
                for item in olir["subcategorias"].get(sub, {}).get("refs", {}).get(chave, []):
                    if item not in vistos:
                        vistos.append(item)
            linha[chave] = vistos
        resultado["tecnicas"].append(linha)
    resultado["subcategorias"] = dict(
        (sub, olir.get("subcategorias", {}).get(sub))
        for l in resultado["tecnicas"] for sub in (l.get("csf") or []))
    return resultado
