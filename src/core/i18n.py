# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/i18n.py
# DESCRIPTION: Interface language of the server screens and of the executive
#              report (F-062). Portuguese is the base text, written in the code
#              as it always was; the English catalog maps each Portuguese text
#              to its translation. A text with no translation comes out in
#              Portuguese, so a forgotten entry is visible and never empty.
#              The pt-BR catalog (PORTUGUES) maps the same base text to its
#              accented form; the base text stays US-ASCII and is the key of
#              both catalogs. Only screen text goes through t(): data from
#              the collection, CSV and JSON keep the base text.
#
#              The language is chosen per request, in this order: ?lang= in the
#              address, the si_lang cookie (set by the PT / EN switch of the
#              menu), general.language in the configuration, Accept-Language,
#              and pt-BR. It lives in a thread-local value, because the server
#              answers each request in its own thread.
#
# NOTES:       Compatible with Python 3.6. Strings in US-ASCII, like the rest
#              of the code: the Portuguese base text has no accents, and the
#              accented forms are written as \u escapes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import functools
import html as _html
import itertools
import re
import threading
import unicodedata

try:
    from http.cookies import SimpleCookie
except ImportError:  # pragma: no cover
    SimpleCookie = None
try:
    import urllib.parse as _urlparse
except ImportError:  # pragma: no cover
    _urlparse = None

PT = "pt-BR"
EN = "en"
IDIOMAS = (PT, EN)
NOME_DO_COOKIE = "si_lang"

_local = threading.local()


def normalizar(valor):
    """pt-BR, en or None for a text in any language."""
    texto = str(valor or "").strip().lower().replace("_", "-")
    if texto.startswith("en"):
        return EN
    if texto.startswith("pt"):
        return PT
    return None


def definir(idioma):
    """Language of the request in progress in this thread."""
    _local.idioma = normalizar(idioma) or PT


def atual():
    """Language of the request in progress; pt-BR outside a request."""
    return getattr(_local, "idioma", PT)


def idioma_do_pedido(caminho, cabecalhos, config=None):
    """
    Language chosen for an HTTP request.

    PARAMETER caminho: self.path (with the query).
    PARAMETER cabecalhos: mapping of the request headers.
    PARAMETER config: server configuration (general.language).
    """
    if _urlparse is not None:
        consulta = _urlparse.parse_qs(_urlparse.urlparse(caminho or "").query)
        escolhido = normalizar((consulta.get("lang") or [""])[0])
        if escolhido:
            return escolhido
    bruto = (cabecalhos.get("Cookie") or "") if cabecalhos else ""
    if bruto and SimpleCookie is not None:
        biscoito = SimpleCookie()
        try:
            biscoito.load(bruto)
        except Exception:
            biscoito = {}
        if NOME_DO_COOKIE in biscoito:
            escolhido = normalizar(biscoito[NOME_DO_COOKIE].value)
            if escolhido:
                return escolhido
    geral = ((config or {}).get("general") or {}).get("language")
    if normalizar(geral):
        return normalizar(geral)
    aceita = (cabecalhos.get("Accept-Language") or "") if cabecalhos else ""
    primeiro = aceita.split(",")[0].split(";")[0]
    return normalizar(primeiro) or PT


def t(texto, idioma=None):
    """Text in the request language. Without a translation, the base text (Portuguese)."""
    idioma = idioma or atual()
    if idioma == EN:
        return INGLES.get(texto, texto)
    return _com_acentos(PORTUGUES.get(texto, texto)) if texto in INGLES or texto in PORTUGUES else texto


# Pieces of the HTML: markup, comment and the text between them.
# [AUD-196] script and style come in whole, with their content: a "<" of a
# JavaScript comparison does not open markup nor swallow the closing tag.
_PEDACOS_HTML = re.compile(r"(<!--.*?-->|<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<[^>]*>)",
                           re.S | re.I)
_BLOCO_INTEIRO = re.compile(r"^<(script|style)\b.*</\1\s*>$", re.S | re.I)
_ABRE_FECHA = re.compile(r"^<\s*(/?)\s*([A-Za-z0-9]+)")
_ATRIBUTO = re.compile(r"""(\s(?:title|placeholder|aria-label)=)(['"])([^'"<>]*)\2""")
# Inside these elements the text is data (collection, code, script), never a label.
# [AUD-215] td left the list: the cell carries data as well as label, state and
# screen button, and only a whole node that is a catalogue key (or a template, whose
# values stay as they came) changes; collection data is not a catalogue sentence.
_SEM_TRADUCAO = ("code", "pre", "script", "style", "textarea", "kbd", "samp")


_VALOR = re.compile(r"%[sd]")
# [AUD-195] Text longer than this does not go through templates. [AUD-221] It was 300
# and silently skipped the SCAP content instructions (384 and 388 characters of
# template, plus the parts). [AUD-223] Matching is linear (_casar_molde), so
# the ceiling only limits the work per text, it does not prevent backtracking.
_MOLDE_TETO = 1200
_MOLDES = None
_MOLDES_TRAVA = threading.Lock()


_NUMERO = re.compile(r"-?\d+")


def _molde_de(chave):
    """
    Key template: (fixed parts, value types), and the non-empty fixed pieces
    for the quick filter. %d only matches a number; %s matches text without a line
    break.
    """
    partes = _VALOR.split(chave)
    return (tuple(partes), tuple(_VALOR.findall(chave))), tuple(p for p in partes if p.strip())


def _casar_molde(molde, texto, original=None):
    """
    [AUD-223] Values of the text by the template, or None. Linear search (str.find,
    piece by piece, no backtracking): the regex with several lazy groups
    cost O(N^4) on a long text that almost matched (2.19 s with 1175
    characters). Each value is the piece up to the first occurrence of the next
    fixed piece; the last fixed piece anchors at the end of the text.
    [F-514] `texto` may be `original` without accents: the values come from `original`, or the
    data of the host would lose the accents it has.
    """
    fonte = original if original is not None and all(len(sem_acento(c)) == 1 for c in original) else texto
    partes, tipos = molde
    if not texto.startswith(partes[0]):
        return None
    fim = len(texto) - len(partes[-1])
    if fim < len(partes[0]) or not texto.endswith(partes[-1]):
        return None
    pos, valores = len(partes[0]), []
    for i, tipo in enumerate(tipos):
        if i == len(tipos) - 1:
            corte = fim
        else:
            corte = texto.find(partes[i + 1], pos, fim)
            if corte < 0:
                return None
        valor = texto[pos:corte]
        if tipo == "%d" and not _NUMERO.fullmatch(valor):
            return None
        if "\n" in valor:
            return None
        valores.append(fonte[pos:corte])
        pos = corte + len(partes[i + 1])
    if pos > len(texto) or (tipos and corte != fim):
        return None
    return tuple(valores)


# [F-845] Mark of host data: the first and the last character as numeric references with one and
# with two leading zeros. The browser shows the same text, and escaped host data cannot forge it,
# because its "&" is escaped.
_DADO = re.compile(r"&#0[1-9]\d*;.*?&#00[1-9]\d*;", re.S)
_NO_LUGAR_DO_DADO = re.compile("\ue000(\\d+)\ue001")
# Longer texts are looked up every time, so that the memory of the answers has a limit.
_LEMBRADO_ATE = 200
# [F-848] First letters that separate the templates in _por_pontas.
_LETRAS_DA_PONTA = 4
# [F-848] Limits of a list joined by "; ": pieces of one item and size of the whole list. The
# template with most "; " has 4, and the kernel taint list, the longest one, has under 5,000.
_PEDACOS_POR_ITEM = 12
_LISTA_TETO = 8000


_PONTAS = {}


def _por_pontas(nome, moldes):
    """
    Templates by their first letters: {first letters: ((start, end, fixed pieces, template, key),
    ...)}, in the order of `moldes`. The ones that start with a value, or with fewer letters, are in
    every list, and alone under "".
    """
    if nome not in _PONTAS:
        soltos, pontas = [], {}
        for ordem, (padrao, fixos, chave) in enumerate(moldes()):
            inicio = padrao[0][0]
            item = (ordem, (inicio, padrao[0][-1], fixos, padrao, chave))
            (pontas.setdefault(inicio[:_LETRAS_DA_PONTA], []) if len(inicio) >= _LETRAS_DA_PONTA
             else soltos).append(item)
        _PONTAS[nome] = dict((letras, tuple(m for _o, m in sorted(lista + soltos, key=lambda x: x[0])))
                             for letras, lista in list(pontas.items()) + [("", [])])
    return _PONTAS[nome]


def _que_casam(nome, moldes, texto):
    """
    [F-848] Templates that may match the text, most specific first. Going through all of them for
    each text let a user of the host, who writes names and command lines, hold the report.
    """
    pontas = _por_pontas(nome, moldes)
    for inicio, fim, fixos, padrao, chave in pontas.get(texto[:_LETRAS_DA_PONTA]) or pontas[""]:
        if texto.startswith(inicio) and texto.endswith(fim) and all(x in texto for x in fixos):
            yield padrao, chave


def _chave_muda(chave, texto, idioma):
    """True when `texto`, which is the key with or without accents, is written otherwise in this language."""
    if chave in ROTULOS_EM_INGLES:
        return idioma == PT and ROTULOS_EM_INGLES[chave] != texto
    if chave in INGLES or chave in PORTUGUES or chave in _usos_dos_requisitos():
        return t(chave, idioma) != texto
    return idioma == PT and chave in FRASES_EM_INGLES


def _preenchido(chave, valores):
    """The template with these values, or None when it does not take them."""
    try:
        return _VALOR.sub("%s", chave) % valores
    except (TypeError, ValueError):
        return None


def _pode_ser_traduzido(texto, idioma, fundo=0):
    """
    [F-848] False only when the catalogue cannot change this text on a screen in this language; in
    doubt, True, which costs a mark that nobody sees. Any user of the host writes command lines, so
    the cost cannot depend on the content: long text, a long list and text with other spacing are
    not looked up, and the rest is compared with the keys and with the two ends of the templates.
    """
    if len(texto) > _MOLDE_TETO or fundo > 2 or " ".join(texto.split()) != texto:
        return True
    if len(texto) > _LEMBRADO_ATE and "; " in texto:
        return True
    simples = sem_acento(texto)
    if " ".join(simples.split()) != simples or " This " in simples:
        return True
    pares = [(texto, texto), (simples, texto)]
    partes = _separa_moldura(texto)
    if partes and (partes[0] or partes[2]):
        pares += [(partes[1], partes[1]), (sem_acento(partes[1]), partes[1])]
    for c, original in collections.OrderedDict.fromkeys(pares):
        if c.startswith(_TITULOS_DE_CREDENCIAL) or c in _TITULOS_DA_FUGA:
            return True
        # A value inside a sentence is not a key: it stays as it came (_valor_no_idioma).
        if (not fundo or " " in c) and _chave_muda(c, original, idioma):
            return True
        if idioma == PT and any(_casar_molde(p, c) is not None for p, _c in _que_casam("en", _moldes_em_ingles, c)):
            return True
        for padrao, chave in _que_casam("pt", _moldes, c):
            valores = _casar_molde(padrao, c, original)
            if valores is None:
                continue
            if _preenchido(t(chave, idioma), valores) != original:
                return True
            if any(" " in v and _pode_ser_traduzido(v, idioma, fundo + 1) for v in valores):
                return True
    # A list changes only when its first item is a sentence of the catalogue.
    itens = texto.split("; ", _PEDACOS_POR_ITEM)
    return any(_pode_ser_traduzido("; ".join(itens[:n]), idioma, fundo + 1)
               for n in range(1, min(len(itens), _PEDACOS_POR_ITEM + 1)))


_pode_ser_traduzido_lembrado = functools.lru_cache(maxsize=20000)(_pode_ser_traduzido)


def esc(valor):
    """
    Value escaped for HTML (text or attribute) that stays as it is on the screen. An account
    called "seguranca" is not a label: what the catalogue could change is marked and traduzir_html
    does not touch it. For text of the product, use esc_rotulo.
    """
    texto = "" if valor is None else str(valor)
    seguro = _html.escape(texto, quote=True)
    miolo = texto.strip()
    if len(miolo) < 2 or not _LETRA_ASCII.search(miolo):
        return seguro
    procura = _pode_ser_traduzido_lembrado if len(texto) <= _LEMBRADO_ATE else _pode_ser_traduzido
    if not procura(texto, atual()):
        return seguro
    marcado = "&#0%d;%s&#00%d;" % (ord(miolo[0]), _html.escape(miolo[1:-1], quote=True), ord(miolo[-1]))
    inicio = texto.index(miolo)
    return texto[:inicio] + marcado + texto[inicio + len(miolo):]


def esc_rotulo(texto):
    """Text of the product (label, state, reason) in the language of the request, escaped for HTML."""
    texto = "" if texto is None else str(texto)
    novo = _troca(_html.escape(texto.strip(), quote=False), atual())
    return _html.escape(texto if novo is None else _html.unescape(novo), quote=True)


def esc_ou(valor, rotulo):
    """The value of the host, as esc() does, or the text of the product when there is none."""
    return esc(valor) if valor else esc_rotulo(rotulo)


# [AUD-215] Keys with %s/%d used only by t() (exact lookup) when building
# sentences: too generic for a template, they would swap words of unrelated sentences.
SO_POR_T = frozenset([
    "Espera o processo pai: PID %s",
    "Comando do pai: %s",
    "... (cortado: %d de %d caracteres)",
    "Usuario do pai: %s",
    "O processo pai (PID %s) nao esta na arvore.",
    "Falhas de rede: %d = %d drops + %d retransmits.",
    'serie %s',
    'sem rota (entrada nula do kernel)',
    'inverter',
    'criado por',
    'direta',
    'metrica',
    'sem resposta',
    'antes:',
    'depois:',
    'executavel',
    'dono (UID)',
    'processo pai',
    'linha de comando',
    '%d processo(s)',
    "(%d dia(s))",
    "Usuario <b>%s</b>, perfil <b>%s</b>, entrada %s%s.",
    "%s de %d",
    " e ",
    "no dia %s, das %02dh",
    "Cadeia %s: %s.",
    " em <b>%s</b>",
    "em %s",
    "ha %s",
    "%s em %s",
    "agente %s",
    "instante %s",
    "%s: %s (%s)",
    "as %s",
    "%d de %d",
    "%s (ha %s)",
    "desde %s",
    "%s falhou",
    "modo %s",
])

# [AUD-215] Minimum fixed letters of a template. With fewer, it matches unrelated
# sentences: "%s em %s" swapped the "em" of any sentence for "on".
_MOLDE_LETRAS = 5


# Templates below the letter floor whose fixed text cannot appear in an unrelated sentence.
_MOLDES_CURTOS = frozenset(["sha256 %s"])


def molde_aceito(chave):
    """True when the key with %s/%d has at least _MOLDE_LETRAS fixed letters."""
    return (chave in _MOLDES_CURTOS
            or len(re.sub(r"[^A-Za-z]", "", _VALOR.sub("", chave))) >= _MOLDE_LETRAS)


def _moldes():
    """
    Keys with %s or %d become templates: the text node that matches the template is
    translated and the values go in as they came (data is not translated). A template
    with fewer than _MOLDE_LETRAS fixed letters is left out, because it would match
    unrelated sentences; matching is always of the whole node.
    [AUD-215] The old cut, at 8 letters, silently discarded valid
    templates like "%d aviso(s)". [AUD-197] Built once, under a lock,
    in an immutable tuple.
    """
    global _MOLDES
    if _MOLDES is None:
        with _MOLDES_TRAVA:
            if _MOLDES is None:
                lista = []
                for chave in INGLES:
                    if not _VALOR.search(chave) or "%%" in chave or chave in SO_POR_T:
                        continue
                    if not molde_aceito(chave):
                        continue
                    padrao, fixos = _molde_de(chave)
                    lista.append((padrao, fixos, chave))
                # [AUD-215] The most specific template (more fixed text) matches
                # first: "(%d atencao, %d atendido)" before "(%s)".
                lista.sort(key=lambda m: -sum(len(f) for f in m[1]))
                _MOLDES = tuple(lista)
    return _MOLDES


_LETRA_ASCII = re.compile(r"[A-Za-z]")


_USOS = None


def _usos_dos_requisitos():
    """[F-514] What each required package is for: product text inside the "how to fix" sentence."""
    global _USOS
    if _USOS is None:
        from src.core.pacotes_requisitos import REQUISITOS
        _USOS = frozenset(uso for uso, _pacotes in REQUISITOS.values() if " " in uso)
    return _USOS


def _valor_no_idioma(valor, idioma, fundo, lista=True):
    """
    [F-486] Template value that is itself a whole product sentence (it matches a
    template, such as a kernel taint flag with its explanation), in the language.
    A value equal to a single catalogue key is host data (a user called "Senha")
    and stays as it came. A list joined by "; " changes only when every item is a
    whole catalogue sentence or matches a template.
    """
    if not isinstance(valor, str) or fundo > 2 or not valor.strip():
        return valor
    if sem_acento(valor) in _usos_dos_requisitos():
        return t(sem_acento(valor), idioma)
    novo = _pelo_molde(valor, idioma, fundo + 1, None, lista)
    if novo is None and sem_acento(valor) != valor:
        novo = _pelo_molde(sem_acento(valor), idioma, fundo + 1, valor, lista)
    if novo is not None:
        return novo
    if lista and "; " in valor and len(valor) <= _LISTA_TETO:
        # An item may itself hold "; " (a taint flag explanation does): pieces are
        # joined until the run matches a template, and any leftover keeps it all.
        trocadas, juntando = [], []
        for parte in valor.split("; "):
            juntando.append(parte)
            item = "; ".join(juntando)
            # Inside a list a whole catalogue sentence is product text; a single word
            # ("Senha; Usuario") is still host data (AUD-255).
            if item in INGLES and " " in item.strip():
                novo = t(item, idioma)
            else:
                novo = _pelo_molde(item, idioma, fundo + 1)
            if novo is not None:
                trocadas.append(novo)
                juntando = []
            elif len(juntando) == _PEDACOS_POR_ITEM:
                return valor
        if trocadas and not juntando:
            return "; ".join(trocadas)
    return valor


def _pelo_molde(texto, idioma, fundo=0, original=None, lista=True):
    """Text translated by the template that matches, or None."""
    # [REV-040] A template matches the whole node, fixed text included, and every
    # accepted template has at least _MOLDE_LETRAS fixed letters: a node with fewer
    # letters (CVE id, version, number) cannot match any. Before this, each such
    # node walked all the templates, and the 6,526-row vulnerability table took 20 s.
    if len(_LETRA_ASCII.findall(texto)) < _MOLDE_LETRAS:
        return None
    longo = len(texto) > _MOLDE_TETO
    for padrao, chave in _que_casam("pt", _moldes, texto):
        # [AUD-215] The ceiling applies to a template with %s; with only %d matching is linear.
        if longo and "%s" in chave:
            continue
        valores = _casar_molde(padrao, texto, original)
        if valores is not None:
            destino = _VALOR.sub("%s", t(chave, idioma))
            try:
                return destino % tuple(_valor_no_idioma(v, idioma, fundo, lista) for v in valores)
            except (TypeError, ValueError):
                return None
    return None


def sem_acento(texto):
    """Text without accent marks (the catalogue key is US-ASCII)."""
    # [F-856] Letter by letter only where there is something besides ASCII: a command line has 32 KiB.
    return _FORA_DO_ASCII.sub(_sem_as_marcas, texto)


_FORA_DO_ASCII = re.compile(r"[^\x00-\x7f]+")


def _sem_as_marcas(m):
    return "".join(c for c in unicodedata.normalize("NFKD", m.group(0)) if not unicodedata.combining(c))


# [AUD-215] Frame of the label: symbols and punctuation before (icon, ": ", "- ")
# and colon or semicolon after. The core is what goes to the catalogue.
# [F-564] Cut from both ends, in linear time. One expression for the three parts took
# cubic time on a long run of spaces, and any user of the host writes a command line.
_ANTES_DO_ROTULO = re.compile(r"[^\w\s(\[\"']*\s*", re.U)
_FIM_DO_ROTULO = ":;" + chr(0xb7) + "("


def _separa_moldura(texto):
    """(before, label, after) of the text, or None when no label starts after the symbols."""
    inicio = _ANTES_DO_ROTULO.match(texto).end()
    if inicio == len(texto) or not (texto[inicio].isalnum() or texto[inicio] == "_"):
        return None
    rotulo = texto.rstrip()
    if rotulo[-1] in _FIM_DO_ROTULO:
        rotulo = rotulo[:-1].rstrip()
    return texto[:inicio], rotulo[inicio:], texto[len(rotulo):]


# [AUD-228] Labels written in English in the source (command states, tabs of the
# capture report, severities). Not catalogue keys, which are Portuguese text:
# on the Portuguese screen they show in Portuguese, on the English one as they are.
ROTULOS_EM_INGLES = {
    # [F-532] Header and button of the process table.
    'CLEAR': 'LIMPAR',
    'UNSAFE': 'INSEGURO',
    'PROCESS ROLE: Security Inspector. Holds FANOTIFY handle.':
        'PAPEL DO PROCESSO: inspetor de seguran\xe7a. Tem um descritor do fanotify aberto.',
    'IMPACT: Sync mode causes direct I/O latency on target processes.':
        'IMPACTO: o modo s\xedncrono atrasa a E/S dos processos inspecionados.',
    'INTEGRITY: Binary file has been deleted from disk while running':
        'INTEGRIDADE: o execut\xe1vel foi apagado do disco com o processo em execu\xe7\xe3o',
    'Credential Changes': 'Trocas de credencial',
    'Kernel Modules Loaded': 'M\xf3dulos de kernel carregados',
    'Module Load Parameters': 'Par\xe2metros de carga de m\xf3dulo',
    'Calls Refused by the Kernel (attempt)': 'Chamadas recusadas pelo kernel (tentativa)',
    'Programs Asked For and Not Executed (attempt)': 'Programas pedidos e n\xe3o executados (tentativa)',
    'Listening': 'Em escuta',
    'Accepted Connections': 'Conex\xf5es aceitas',
    'Memory Access': 'Acesso \xe0 mem\xf3ria de outro processo',
    'Memfd Created': 'Arquivos s\xf3 em mem\xf3ria (memfd)',
    'Exec Mem Grants (mprotect)': 'Mem\xf3ria tornada execut\xe1vel (mprotect)',
    'BPF Calls': 'Chamadas bpf()',
    'Files Deleted': 'Arquivos apagados',
    'Files Renamed': 'Arquivos renomeados',
    'File Times Changed (utimensat/utimes)': 'Datas de arquivo alteradas (utimensat/utimes)',
    'Files Truncated': 'Arquivos zerados ou cortados',
    'Special Files Created (mknod)': 'Arquivos especiais criados (mknod)',
    'Executed by Descriptor (execveat)': 'Executado por descritor (execveat)',
    'Setuid/Setgid Bit Set (chmod)': 'Bit setuid ou setgid ligado (chmod)',
    'Namespace Changes': 'Trocas de namespace',
    'Processes Created in a New Namespace (clone)': 'Processos criados em namespace novo (clone)',
    'Kexec Calls': 'Chamadas kexec',
    'DNS Queries': 'Consultas DNS',
    'Mount Operations': 'Montagens',
    'Pivot Root': 'Troca de raiz (pivot_root)',
    'Probe Signals': 'Sinais das sondas',
    'Modified (mtime)': 'Modificado (mtime)',
    'Changed (ctime)': 'Alterado (ctime)',
    'Accessed (atime)': 'Acessado (atime)',
    'Standard Process': 'Processo comum',
    'Security Inspector (EDR/AV)': 'Inspetor de seguran\xe7a (EDR/AV)',
    'Running': 'Em execu\xe7\xe3o',
    'BLOCKED PACKETS SUMMARY': 'PACOTES BLOQUEADOS',
    'Drops': 'Descartes',
    'Kernel Limits (v1/v2)': 'Limites do kernel (v1/v2)',
    'Restart the agent (queued)': 'Reiniciar o agente (entra na fila)',
    'Standard: Normal application.\nInspector: Security tool monitoring other processes via Fanotify.':
        'Comum: aplica\xe7\xe3o normal.\nInspetor: ferramenta de seguran\xe7a que acompanha outros processos pelo fanotify.',
    'Active SSH Connection': 'Sess\xe3o SSH ativa',
    'Running via Sudo': 'Executado via sudo',
    'Crypto Mining Signature': 'Assinatura de minera\xe7\xe3o de criptomoeda',
    'Unsafe Path (/tmp, /dev/shm)': 'Caminho inseguro (/tmp, /dev/shm)',
    'Security Inspectors - EDR/AV': 'Inspetores de seguran\xe7a (EDR/AV)',
    'Process Frozen by EDR/AV (Wchan Wait)': 'Processo parado \xe0 espera do EDR/AV (wchan)',
    'Accessing GPU Resources': 'Uso da GPU',
    'Containerized Process': 'Processo em cont\xeainer',
    'Zombie Process': 'Processo zumbi',
    'Immutable File Attribute': 'Arquivo com atributo imut\xe1vel',
    'restarting': 'reiniciando',
    'Important': 'Importante',
    'Moderate': 'Moderada',
    # Answer of an agent older than the request.
    'unknown command': 'comando desconhecido por este agente',
    # [F-532] Labels of the report written in English in the source.
    'System': 'Sistema',
    'Storage Topology': 'Topologia de armazenamento',
    'Network Topology': 'Topologia de rede',
    'Print': 'Imprimir',
    'Other names': 'Outros nomes',
    'Agent UUID': 'UUID do agente',
    'OS': 'Sistema operacional',
    'Uptime': 'Tempo ligado',
    'Memory': 'Mem\xf3ria',
    'Active Connections': 'Conex\xf5es ativas',
    'Active Files': 'Arquivos em uso',
    'Anomaly Score Rules': 'Regras do anomaly score',
    'Disk Latency': 'Lat\xeancia de disco',
    'Executable Provenance': 'Proced\xeancia do execut\xe1vel',
    'Exit Status': 'C\xf3digo de sa\xedda',
    'Full Command': 'Comando completo',
    'Invalid in capture': 'Inv\xe1lido na captura',
    'Life Time': 'Tempo de vida',
    'Loaded Libraries': 'Bibliotecas carregadas',
    'Memory Usage': 'Uso de mem\xf3ria',
    'N/A (No libs captured)': 'N/A (nenhuma biblioteca capturada)',
    'Network Errors': 'Erros de rede',
    'Network Resilience': 'Resili\xeancia de rede',
    'New Process': 'Processo novo',
    'New Processes': 'Processos novos',
    'No active connections': 'Nenhuma conex\xe3o ativa',
    'No file activity': 'Nenhuma atividade de arquivo',
    'No process data captured. Check permissions or BPF status.':
        'Nenhum dado de processo capturado. Confira as permiss\xf5es ou o estado do BPF.',
    'Process Ancestry': 'Ascend\xeancia do processo',
    'Process Role': 'Papel do processo',
    'Reset Tree View': 'Restaurar a \xe1rvore',
    'Resource Limits': 'Limites de recursos',
    'Risky env': 'Vari\xe1veis de risco',
    'Save PDF': 'Salvar em PDF',
    'Security Forensics': 'Seguran\xe7a e evid\xeancias',
    'Security': 'Seguran\xe7a',
    'Session I/O': 'E/S na sess\xe3o',
    'Session Network': 'Rede na sess\xe3o',
    'Started ON': 'Iniciado em',
    'Top CPU Usage': 'Maior uso de CPU',
    'Top Disk I/O': 'Maior E/S de disco',
    'Top Memory (RSS)': 'Maior uso de mem\xf3ria (RSS)',
    'Top Network Activity': 'Maior atividade de rede',
    'Top Priority (Nice)': 'Maior prioridade (Nice)',
    'User/UID': 'Usu\xe1rio/UID',
    'Current Disk I/O (Bytes/sec) - Hot Activity': 'E/S de disco atual (bytes por segundo)',
    'Total Disk I/O during Session (Accumulated in Tree)': 'E/S de disco total na sess\xe3o (acumulada na \xe1rvore)',
    'Network Receive: Current Delta / Total Session': 'Rede recebida: varia\xe7\xe3o atual / total da sess\xe3o',
    'Network Transmit: Current Delta / Total Session': 'Rede enviada: varia\xe7\xe3o atual / total da sess\xe3o',
    'Disk \u0394': 'Disco \u0394',
    'Disk \u03a3': 'Disco \u03a3',
    'I/O Hot': 'E/S atual',
    'I/O Hist': 'E/S total',
    'Net TX': 'Rede TX',
    'Net RX': 'Rede RX',
    'Command Tree': '\xc1rvore de comandos',
    'Duration': 'Dura\xe7\xe3o',
    'User': 'Usu\xe1rio',
    'Alerts': 'Alertas',
    "DONE": "CONCLU\u00cdDO",
    "FAILED": "FALHOU",
    "PENDING": "PENDENTE",
    "SENT": "ENVIADO",
    "CANCELLED": "CANCELADO",
    "Findings": "Achados",
    "Processes": "Processos",
    "Priority": "Prioridade",
    "Process By": "Processo por",
    "Filters": "Filtros",
    "Critical": "Cr\u00edtica",
    "High": "Alta",
    "Medium": "M\u00e9dia",
    "Low": "Baixa",
    "Negligible": "Desprez\u00edvel",
    "CPU %": "% de CPU",
}


# [REV-043, REV-045] Finding texts the collectors store in English (persistence
# descriptions, recommendations). The stored text does not change (CSV, JSON, API and
# old captures): on the Portuguese screen they show in Portuguese, on the English one as
# they are. With %s/%d they are templates; the values go in as they came, except the
# reasons of MOTIVOS_EM_INGLES, which are fixed labels of the agent and not host data.
FRASES_EM_INGLES = {
    # [F-532] Values of the detail of a process, of the compliance history and of the custody.
    'Executed from unsafe path: %s': 'Executado de caminho inseguro: %s',
    'LOCATION: Executed from temporary directory: %s': 'LOCAL: executado de diret\xf3rio tempor\xe1rio: %s',
    'Executable deleted from disk while running: %s':
        'Execut\xe1vel apagado do disco com o processo em execu\xe7\xe3o: %s',
    'Fileless execution from memory: %s': 'Execu\xe7\xe3o a partir da mem\xf3ria, sem arquivo em disco: %s',
    'GPU Hardware Access: %s': 'Acesso \xe0 GPU: %s',
    'GPU Library Loaded: %s': 'Biblioteca de GPU carregada: %s',
    'Unsafe Library Path: %s': 'Biblioteca carregada de caminho inseguro: %s',
    'Heuristic Name Match: %s': 'Nome suspeito pela heur\xedstica: %s',
    'Latency: Waiting for %s': 'Lat\xeancia: \xe0 espera de %s',
    'Process is ZOMBIE/DEFUNCT. Parent: %s': 'Processo zumbi (defunct). Processo pai: %s',
    'Filesystem Anomaly: %s': 'Anomalia no sistema de arquivos: %s',
    'INSPECTION TYPE: %s (Flags: %s)': 'TIPO DE INSPE\xc7\xc3O: %s (op\xe7\xf5es: %s)',
    '... and %d more unique blocked targets.': '... e mais %d destinos bloqueados.',
    'Exited (code %d)': 'Encerrado (c\xf3digo %d)',
    'Total: %sms | Avg: %sms | Ops: %d': 'Total: %sms | M\xe9dia: %sms | Opera\xe7\xf5es: %d',
    'Sudo:Yes / SSH:Yes': 'Sudo: sim / SSH: sim',
    'Sudo:Yes / SSH:No': 'Sudo: sim / SSH: n\xe3o',
    'Sudo:No / SSH:Yes': 'Sudo: n\xe3o / SSH: sim',
    'Sudo:No / SSH:No': 'Sudo: n\xe3o / SSH: n\xe3o',
    '%d pass': '%d aprovadas',
    '%d fail': '%d violadas',
    'record %d: agent key changed without a creation event':
        'registro %d: chave do agente trocada sem evento de cria\xe7\xe3o',
    'Filter processes (PID, User, Disk, Alert)...':
        'Filtrar processos (PID, usu\xe1rio, disco, alerta)...',
    'record %d does not link to the previous capture (expected previous_digest %s, found %s)':
        'registro %d n\xe3o se liga \xe0 captura anterior (previous_digest esperado %s, encontrado %s)',
    'record %d has no digest':
        'registro %d sem digest',
    "This file belongs to package %s but no longer matches what the package installed (%s), which indicates "
    "tampering.":
        "Este arquivo pertence ao pacote %s, mas n\u00e3o confere mais com o que o pacote instalou (%s), o que "
        "indica adultera\u00e7\u00e3o.",
    "This artifact belongs to the installed package %s, but its integrity against the package could not be "
    "verified on this host.":
        "Este artefato pertence ao pacote instalado %s, mas n\u00e3o foi poss\u00edvel conferir neste host se ele "
        "continua igual ao do pacote.",
    "This artifact belongs to the installed package %s and matches what the package shipped, so it is expected "
    "system software.":
        "Este artefato pertence ao pacote instalado %s e confere com o que o pacote trouxe, portanto \u00e9 "
        "programa esperado do sistema.",
    "This artifact does not belong to any installed package, so it was placed on the system outside package "
    "management.":
        "Este artefato n\u00e3o pertence a nenhum pacote instalado, portanto foi colocado no sistema fora do "
        "gerenciador de pacotes.",
    "Verify each listed library against the owning package; an unpackaged library here indicates compromise.":
        "Conferir cada biblioteca listada contra o pacote dono; uma biblioteca sem pacote aqui indica "
        "comprometimento.",
    "Inspect the file before removing it. To delete, clear the attribute first ('chattr -i <path>'), then "
    "remove. Investigate what created it and whether it is referenced by a persistence mechanism.":
        "Inspecionar o arquivo antes de remov\u00ea-lo. Para apagar, retirar o atributo primeiro ('chattr -i "
        "<caminho>') e depois remover. Investigar o que o criou e se ele \u00e9 referenciado por algum "
        "mecanismo de persist\u00eancia.",
    "Inspect the referenced binary and the unit origin.":
        "Inspecionar o bin\u00e1rio referenciado e a origem da unit.",
    "Verify the scheduled command and who installed it.":
        "Conferir o comando agendado e quem o instalou.",
    "Match each key against your inventory of authorized operators.":
        "Conferir cada chave contra o invent\u00e1rio de operadores autorizados.",
    "Check the owner and the content of each file, compare it with the package that should own it, and remove "
    "the bit if nothing explains it.":
        "Conferir o dono e o conte\u00fado de cada arquivo, comparar com o pacote que deveria ser dono dele e "
        "retirar o bit se nada o explicar.",
    "Treat the credential as exposed: rotate it and check where it was used after this moment.":
        "Tratar a credencial como exposta: troc\u00e1-la e verificar onde foi usada depois deste momento.",
    "Identify the remote end in the connections of the process and of its parent, and isolate the host before "
    "ending the process.":
        "Identificar a ponta remota nas conex\u00f5es do processo e do processo pai, e isolar o host antes de "
        "encerrar o processo.",
    "Find who copied the file (parent process, shell history, file times) and what the renamed copy is used "
    "for.":
        "Descobrir quem copiou o arquivo (processo pai, hist\u00f3rico do shell, hor\u00e1rios do arquivo) e "
        "para que a c\u00f3pia renomeada \u00e9 usada.",
    "A file in the account folder points to %s. The agent does not follow links in user folders.":
        "Um arquivo na pasta da conta aponta para %s. O agente n\u00e3o segue links em pastas de "
        "usu\u00e1rios.",
    "/etc/ld.so.preload forces a shared library into every dynamically linked process. It is uncommon on clean "
    "systems and is a classic userland rootkit technique.":
        "O /etc/ld.so.preload for\u00e7a uma biblioteca compartilhada em todo processo ligado dinamicamente. "
        "\u00c9 incomum em sistemas limpos e \u00e9 uma t\u00e9cnica cl\u00e1ssica de rootkit em espa\u00e7o "
        "de usu\u00e1rio.",
    "Authorized SSH keys for user '%s' flagged by: %s. Adding a key is the most common way to keep persistent "
    "remote access.":
        "Chaves SSH autorizadas do usu\u00e1rio '%s' sinalizadas por: %s. Acrescentar uma chave \u00e9 a forma "
        "mais comum de manter acesso remoto persistente.",
    "User '%s' accepts %d SSH key(s) for remote login. Confirm every key belongs to an authorized operator.":
        "O usu\u00e1rio '%s' aceita %d chave(s) SSH para login remoto. Confirmar que cada chave pertence a um "
        "operador autorizado.",
    "sudo and doas rule files read in this capture.":
        "Arquivos de regras do sudo e do doas lidos nesta captura.",
    "sudo and doas rule files found; %d could not be read and were NOT checked.":
        "Arquivos de regras do sudo e do doas encontrados; %d n\u00e3o puderam ser lidos e N\u00c3O foram "
        "conferidos.",
    "A shell startup file runs content from a world-writable directory at every login.":
        "Um arquivo de inicializa\u00e7\u00e3o do shell executa, a cada login, conte\u00fado de um "
        "diret\u00f3rio grav\u00e1vel por qualquer usu\u00e1rio.",
    "Per-user and extra system shell startup files read.":
        "Arquivos de inicializa\u00e7\u00e3o do shell por usu\u00e1rio e extras do sistema lidos.",
    "A file under a world-writable directory carries the immutable or append-only attribute. It cannot be "
    "removed, even by root, until the attribute is cleared, which is an anti-removal technique: the artifact "
    "survives ordinary cleanup. Legitimate software does not mark files immutable under /tmp.":
        "Um arquivo em diret\u00f3rio grav\u00e1vel por qualquer usu\u00e1rio tem o atributo imut\u00e1vel ou "
        "de s\u00f3 acr\u00e9scimo. Ele n\u00e3o pode ser removido, nem pelo root, at\u00e9 o atributo ser "
        "retirado, o que \u00e9 uma t\u00e9cnica contra remo\u00e7\u00e3o: o artefato sobrevive \u00e0 limpeza "
        "comum. Software leg\u00edtimo n\u00e3o marca arquivos como imut\u00e1veis em /tmp.",
    "Baseline count of systemd units outside package directories.":
        "Contagem de refer\u00eancia das units do systemd fora dos diret\u00f3rios de pacotes.",
    "Baseline count of cron/at entries found on the host.":
        "Contagem de refer\u00eancia das entradas de cron/at encontradas no host.",
    "A systemd service runs a binary from a world-writable or user-controlled directory, which is how malware "
    "commonly survives reboot.":
        "Um servi\u00e7o do systemd executa um bin\u00e1rio de diret\u00f3rio grav\u00e1vel por qualquer "
        "usu\u00e1rio ou controlado por usu\u00e1rio, que \u00e9 como malware costuma sobreviver ao "
        "rein\u00edcio.",
    "A cron/at entry executes a binary from a user-writable directory, a common way to re-establish access on "
    "a schedule.":
        "Uma entrada de cron/at executa um bin\u00e1rio de diret\u00f3rio grav\u00e1vel por usu\u00e1rio, "
        "forma comum de restabelecer acesso por agendamento.",
    "A boot or login script executes content from a user-writable directory.":
        "Um script de boot ou de login executa conte\u00fado de diret\u00f3rio grav\u00e1vel por usu\u00e1rio.",
    "Kernel module autoload config flagged by: %s. A malicious module loaded at boot yields kernel-level "
    "persistence.":
        "Configura\u00e7\u00e3o de carga autom\u00e1tica de m\u00f3dulo do kernel sinalizada por: %s. Um "
        "m\u00f3dulo malicioso carregado no boot d\u00e1 persist\u00eancia no n\u00edvel do kernel.",
    "A PAM stack loads a module from a user-writable location, which can capture credentials or grant "
    "unauthorized access.":
        "Uma pilha do PAM carrega um m\u00f3dulo de local grav\u00e1vel por usu\u00e1rio, o que pode capturar "
        "credenciais ou conceder acesso n\u00e3o autorizado.",
    "A privilege rule lets a user run, as root, a program stored in a world-writable directory: whoever writes "
    "there becomes root.":
        "Uma regra de privil\u00e9gio deixa um usu\u00e1rio executar como root um programa guardado em "
        "diret\u00f3rio grav\u00e1vel por qualquer usu\u00e1rio: quem escreve ali vira root.",
    "These rules grant root without a password for any command. Common for service and lab accounts, and also "
    "the shortest path to privilege for anyone holding those accounts.":
        "Estas regras concedem root sem senha para qualquer comando. Comum em contas de servi\u00e7o e de "
        "laborat\u00f3rio, e tamb\u00e9m o caminho mais curto para o privil\u00e9gio de quem tem essas contas.",
    "Flagged by: %s.":
        "Sinalizado por: %s.",
    "Startup script flagged by: %s.":
        "Script de inicializa\u00e7\u00e3o sinalizado por: %s.",
    "A udev rule runs a program on device events, which can be abused as a persistence trigger.":
        "Uma regra do udev executa um programa em eventos de dispositivo, o que pode ser usado como gatilho de "
        "persist\u00eancia.",
    "PAM config flagged by: %s.":
        "Configura\u00e7\u00e3o do PAM sinalizada por: %s.",
    "Local systemd unit flagged by: %s.":
        "Unit local do systemd sinalizada por: %s.",
    "Cron/at entry flagged by: %s.":
        "Entrada de cron/at sinalizada por: %s.",
    "Local accounts read in this capture.":
        "Contas locais lidas nesta captura.",
    "Local accounts read; /etc/shadow could NOT be read, so empty and locked passwords were NOT checked.":
        "Contas locais lidas; o /etc/shadow N\u00c3O p\u00f4de ser lido, ent\u00e3o senhas vazias e bloqueadas "
        "N\u00c3O foram conferidas.",
    "Hardening parameters, Lockdown mode and active security modules at capture time. A value of null was not "
    "read, which is not the same as disabled.":
        "Par\u00e2metros de endurecimento, modo Lockdown e m\u00f3dulos de seguran\u00e7a ativos no momento da "
        "captura. Um valor null n\u00e3o foi lido, o que n\u00e3o \u00e9 o mesmo que desligado.",
    "Accounts other than root have UID 0: %s. Any of them is root under another name, a classic way to keep "
    "privileged access hidden from a review that looks for 'root'.":
        "Contas al\u00e9m do root t\u00eam UID 0: %s. Qualquer uma delas \u00e9 root com outro nome, forma "
        "cl\u00e1ssica de manter acesso privilegiado escondido de uma revis\u00e3o que procura por 'root'.",
    "Service accounts below UID %d have a login shell and are not locked. Some packages ship them like this; "
    "an account that should only run a service can also be used to log in.":
        "Contas de servi\u00e7o abaixo do UID %d t\u00eam shell de login e n\u00e3o est\u00e3o bloqueadas. "
        "Alguns pacotes as entregam assim; uma conta que deveria s\u00f3 rodar um servi\u00e7o tamb\u00e9m "
        "pode ser usada para entrar.",
    "These accounts have an empty password field: anyone can log in as them where the service accepts it "
    "(console, su, some PAM stacks).":
        "Estas contas t\u00eam o campo de senha vazio: qualquer pessoa pode entrar com elas onde o "
        "servi\u00e7o aceita (console, su, algumas pilhas do PAM).",
    "kernel.randomize_va_space is 0: memory addresses are predictable, which makes memory corruption exploits "
    "reliable. Disabling it is also a known step before running an exploit.":
        "kernel.randomize_va_space est\u00e1 em 0: os endere\u00e7os de mem\u00f3ria s\u00e3o "
        "previs\u00edveis, o que torna confi\u00e1veis os exploits de corrup\u00e7\u00e3o de mem\u00f3ria. "
        "Deslig\u00e1-lo tamb\u00e9m \u00e9 um passo conhecido antes de rodar um exploit.",
    "Process of uid %d runs with %s. These capabilities give root-level power without uid 0 (module loading, "
    "reading other processes, raw network, bypassing file permissions).":
        "Processo do uid %d roda com %s. Essas capacidades d\u00e3o poder de root sem uid 0 (carga de "
        "m\u00f3dulo, leitura de outros processos, rede crua, contorno das permiss\u00f5es de arquivo).",
    "%s loads the listed library into every program this process starts. Legitimate tools use it (fakeroot, "
    "memory allocators); a library from a writable directory or unknown to the host is injection.":
        "%s carrega a biblioteca listada em todo programa que este processo inicia. Ferramentas leg\u00edtimas "
        "usam isso (fakeroot, alocadores de mem\u00f3ria); uma biblioteca de diret\u00f3rio grav\u00e1vel ou "
        "desconhecida do host \u00e9 inje\u00e7\u00e3o.",
    "A process that is not the package manager turned on the setuid or setgid bit of a file. A file with the "
    "bit runs with the owner's privilege, which is the usual way to keep a way back to root.":
        "Um processo que n\u00e3o \u00e9 o gerenciador de pacotes ligou o bit setuid ou setgid de um arquivo. "
        "Um arquivo com o bit roda com o privil\u00e9gio do dono, que \u00e9 a forma usual de manter um "
        "caminho de volta ao root.",
    "First capture with this check: the accounts and authorized_keys seen now are the baseline; the next "
    "captures report what changes.":
        "Primeira captura com esta verifica\u00e7\u00e3o: as contas e os authorized_keys vistos agora s\u00e3o "
        "a refer\u00eancia; as pr\u00f3ximas capturas relatam o que mudar.",
    "The account did not exist in the previous capture. A local account created outside the provisioning "
    "process is a way back into the host.":
        "A conta n\u00e3o existia na captura anterior. Uma conta local criada fora do processo de "
        "provisionamento \u00e9 um caminho de volta ao host.",
    "The account now has the UID of root.":
        "A conta agora tem o UID do root.",
    "authorized_keys gained keys since the previous capture: whoever holds the matching private key logs in as "
    "%s.":
        "O authorized_keys ganhou chaves desde a captura anterior: quem tem a chave privada correspondente "
        "entra como %s.",
    "A program that does not own this kind of credential opened it during the capture window. Collecting keys "
    "and saved passwords is the step before lateral movement.":
        "Um programa que n\u00e3o \u00e9 dono deste tipo de credencial a abriu durante a janela de captura. "
        "Coletar chaves e senhas salvas \u00e9 o passo anterior ao movimento lateral.",
    "A process inside a container did what crosses the container boundary: entering another namespace, "
    "mounting, swapping the root or loading a kernel module. Container runtimes do this while starting a "
    "container; a process already running inside one, not.":
        "Um processo dentro de um cont\u00eainer fez o que atravessa o limite do cont\u00eainer: entrar em "
        "outro namespace, montar, trocar a raiz ou carregar um m\u00f3dulo do kernel. Os runtimes de "
        "cont\u00eainer fazem isso ao iniciar um cont\u00eainer; um processo j\u00e1 rodando dentro de um, "
        "n\u00e3o.",
    "These executables ran now and in none of the previous %d captures of this agent. Package updates also "
    "produce new executables; the rest is what changed in how the host is used.":
        "Estes execut\u00e1veis rodaram agora e em nenhuma das %d capturas anteriores deste agente. "
        "Atualiza\u00e7\u00f5es de pacote tamb\u00e9m produzem execut\u00e1veis novos; o resto \u00e9 o que "
        "mudou no uso do host.",
    "The command interpreter reads its commands from a network socket and writes the answers back to it, "
    "instead of a terminal. That is the shape of a reverse shell or of a shell opened by an exploited service.":
        "O interpretador de comandos l\u00ea os comandos de um socket de rede e escreve as respostas nele, em "
        "vez de um terminal. \u00c9 a forma de um shell reverso ou de um shell aberto por um servi\u00e7o "
        "explorado.",
    "The executable of this process has the same content (SHA-256) as a system utility, but another name and "
    "another directory. Renaming a system tool hides what is running from lists and rules that look at the "
    "name.":
        "O execut\u00e1vel deste processo tem o mesmo conte\u00fado (SHA-256) de um utilit\u00e1rio do "
        "sistema, mas outro nome e outro diret\u00f3rio. Renomear uma ferramenta do sistema esconde o que "
        "est\u00e1 rodando de listas e regras que olham o nome.",
    "The average response time of this disk in the capture is at least five times the median of the "
    "other disks of the same kind. A program that spreads its data over all of them, such as a "
    "database, waits for the slowest one.":
        "O tempo m\u00e9dio de resposta deste disco na captura \u00e9 pelo menos cinco vezes a mediana "
        "dos outros discos do mesmo tipo. Um programa que espalha os dados por todos eles, como um banco "
        "de dados, espera pelo mais lento.",
    "Give the WWID and the LUN of this disk to whoever looks after the storage and ask for the state "
    "of its parity group and disks. On the host, check the multipath paths and the kernel messages of "
    "the disk.":
        "Passar o WWID e a LUN deste disco a quem cuida do storage e pedir o estado do grupo de paridade "
        "e dos discos dele. No host, conferir os caminhos do multipath e as mensagens do kernel sobre o "
        "disco.",
    "A program that inspects the files opened by the others was making them wait: the kernel holds "
    "each one until the answer comes. A service in this state answers late or times out, with no "
    "error of its own.":
        "Um programa que inspeciona os arquivos abertos pelos outros estava fazendo com que eles "
        "esperassem: o kernel segura cada um at\u00e9 a resposta chegar. Um servi\u00e7o nesse estado "
        "responde tarde ou estoura o tempo, sem erro pr\u00f3prio.",
    "Compare the service with the inspection suspended for a short, authorized test. If the wait "
    "disappears, ask the vendor for an exclusion of the folders and programs of the service, or for "
    "the non-blocking mode.":
        "Comparar o servi\u00e7o com a inspe\u00e7\u00e3o suspensa num teste curto e autorizado. Se a "
        "espera sumir, pedir ao fornecedor a exclus\u00e3o das pastas e dos programas do servi\u00e7o, ou "
        "o modo que n\u00e3o bloqueia.",
    "This process shows the name of a kernel thread, but it has an executable, which kernel threads "
    "do not have. The name was chosen to go unnoticed in the process list.":
        "Este processo mostra o nome de uma thread do kernel, mas tem um execut\u00e1vel, o que as "
        "threads do kernel n\u00e3o t\u00eam. O nome foi escolhido para passar despercebido na lista de "
        "processos.",
    "Find who started it and when, and preserve the executable and the memory before ending the "
    "process.":
        "Descobrir quem o iniciou e quando, e preservar o execut\u00e1vel e a mem\u00f3ria antes de "
        "encerrar o processo.",
    "The executable of this process is an anonymous memory file: there is nothing on disk to examine, "
    "and what is running is lost when the process ends.":
        "O execut\u00e1vel deste processo \u00e9 um arquivo an\u00f4nimo na mem\u00f3ria: n\u00e3o "
        "h\u00e1 nada em disco para examinar, e o que est\u00e1 rodando se perde quando o processo "
        "termina.",
    "Copy the program from /proc/<pid>/exe before ending the process: it is the only copy. Then look "
    "for whoever loaded it, starting with the parent process.":
        "Copiar o programa de /proc/<pid>/exe antes de encerrar o processo: \u00e9 a \u00fanica "
        "c\u00f3pia. Depois, procurar quem o carregou, come\u00e7ando pelo processo pai.",
    "The memory of this program grew between captures and fell each time a new process took its "
    "place. That is the shape of memory that is never released and is only recovered by a restart, "
    "planned or not.":
        "A mem\u00f3ria deste programa cresceu entre as capturas e caiu cada vez que um processo novo "
        "tomou o lugar dele. \u00c9 a forma de mem\u00f3ria que nunca \u00e9 liberada e s\u00f3 volta com "
        "um rein\u00edcio, planejado ou n\u00e3o.",
    "Compare the times of the restarts with the scheduled ones and with the log of the program: a "
    "restart nobody planned may come from the program itself. Ask the developer for the memory "
    "analysis of the component that grows.":
        "Comparar os hor\u00e1rios dos rein\u00edcios com os agendados e com o log do programa: um "
        "rein\u00edcio que ningu\u00e9m planejou pode vir do pr\u00f3prio programa. Pedir ao "
        "desenvolvedor a an\u00e1lise de mem\u00f3ria do componente que cresce.",
    "The memory of this program grew in almost every capture of the observed period. A cache being "
    "filled grows and stops; memory that is never released does not stop.":
        "A mem\u00f3ria deste programa cresceu em quase todas as capturas do per\u00edodo observado. Um "
        "cache que est\u00e1 enchendo cresce e para; mem\u00f3ria que nunca \u00e9 liberada n\u00e3o "
        "para.",
    "Follow the next captures: if the growth does not stop, ask the developer for the memory analysis "
    "before the host runs out of memory.":
        "Acompanhar as pr\u00f3ximas capturas: se o crescimento n\u00e3o parar, pedir ao desenvolvedor a "
        "an\u00e1lise de mem\u00f3ria antes que o host fique sem mem\u00f3ria.",
    "An operator YARA rule matched the executable of a running process.":
        "Uma regra YARA do operador casou com o execut\u00e1vel de um processo em execu\u00e7\u00e3o.",
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because it has outgoing connections off the host.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque tem conex\xf5es de sa\xedda para fora do host.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because the file is no longer on the disk.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque o arquivo n\xe3o est\xe1 mais no disco.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because it has outgoing connections off the host and the file is no longer on the disk.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque tem conex\xf5es de sa\xedda para fora do host e o arquivo n\xe3o est\xe1 mais no disco.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. The command line reached the capture cut, before the name of the script: this is the first file the interpreter opened after it started, besides its own, and it may be data that the program read.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. A linha de comando chegou cortada \xe0 captura, antes do nome do script: este \xe9 o primeiro arquivo que o interpretador abriu depois de come\xe7ar, fora os dele mesmo, e pode ser um dado lido pelo programa.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. The command line reached the capture cut in the middle of the path of the script: the rest of it comes from the file that the interpreter opened with that beginning.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. A linha de comando chegou cortada \xe0 captura no meio do caminho do script: o resto dele vem do arquivo que o interpretador abriu com esse come\xe7o.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because it has outgoing connections off the host. The command line reached the capture cut, before the name of the script: this is the first file the interpreter opened after it started, besides its own, and it may be data that the program read.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque tem conex\xf5es de sa\xedda para fora do host. A linha de comando chegou cortada \xe0 captura, antes do nome do script: este \xe9 o primeiro arquivo que o interpretador abriu depois de come\xe7ar, fora os dele mesmo, e pode ser um dado lido pelo programa.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because it has outgoing connections off the host. The command line reached the capture cut in the middle of the path of the script: the rest of it comes from the file that the interpreter opened with that beginning.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque tem conex\xf5es de sa\xedda para fora do host. A linha de comando chegou cortada \xe0 captura no meio do caminho do script: o resto dele vem do arquivo que o interpretador abriu com esse come\xe7o.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because the file is no longer on the disk. The command line reached the capture cut in the middle of the path of the script: the rest of it comes from the file that the interpreter opened with that beginning.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque o arquivo n\xe3o est\xe1 mais no disco. A linha de comando chegou cortada \xe0 captura no meio do caminho do script: o resto dele vem do arquivo que o interpretador abriu com esse come\xe7o.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because it has outgoing connections off the host and the file is no longer on the disk. The command line reached the capture cut in the middle of the path of the script: the rest of it comes from the file that the interpreter opened with that beginning.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque tem conex\xf5es de sa\xedda para fora do host e o arquivo n\xe3o est\xe1 mais no disco. A linha de comando chegou cortada \xe0 captura no meio do caminho do script: o resto dele vem do arquivo que o interpretador abriu com esse come\xe7o.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. The process ended before its current folder was read: the relative path was completed with the folder of its parent, where the file exists.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. O processo terminou antes que a pasta atual dele fosse lida: o caminho relativo foi completado com a pasta do processo pai, onde o arquivo existe.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because it has outgoing connections off the host. The process ended before its current folder was read: the relative path was completed with the folder of its parent, where the file exists.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque tem conex\xf5es de sa\xedda para fora do host. O processo terminou antes que a pasta atual dele fosse lida: o caminho relativo foi completado com a pasta do processo pai, onde o arquivo existe.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because the file is no longer on the disk. The process ended before its current folder was read: the relative path was completed with the folder of its parent, where the file exists.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque o arquivo n\xe3o est\xe1 mais no disco. O processo terminou antes que a pasta atual dele fosse lida: o caminho relativo foi completado com a pasta do processo pai, onde o arquivo existe.',
    'This process runs a program stored in a temporary folder, where any user can write and where a downloaded payload is usually dropped. AppImage files and installers also run from there, so alone this is Medium. High because it has outgoing connections off the host and the file is no longer on the disk. The process ended before its current folder was read: the relative path was completed with the folder of its parent, where the file exists.':
        'Este processo executa um programa guardado numa pasta tempor\xe1ria, onde qualquer usu\xe1rio pode gravar e onde uma carga baixada costuma ser deixada. Arquivos AppImage e instaladores tamb\xe9m rodam de l\xe1, por isso sozinho \xe9 m\xe9dio. Alto porque tem conex\xf5es de sa\xedda para fora do host e o arquivo n\xe3o est\xe1 mais no disco. O processo terminou antes que a pasta atual dele fosse lida: o caminho relativo foi completado com a pasta do processo pai, onde o arquivo existe.',
    'Keep a copy of the program (from /proc/<pid>/exe when the file is gone), then find who wrote it to the folder and what it connects to.':
        'Guarde uma c\xf3pia do programa (de /proc/<pid>/exe quando o arquivo sumiu) e depois descubra quem o gravou na pasta e para onde ele se conecta.',
    "This process runs as root but carries the loginuid of a common user, and between it and that user's login there is no sudo, su, pkexec or other setuid program of a package. A local privilege escalation, through a kernel bug or a strange setuid file, leaves exactly this. The rule does not see an attack that starts in a service with no login user, nor one that runs after a legitimate sudo.":
        'Este processo roda como root, mas leva o loginuid de um usu\xe1rio comum, e entre ele e o login desse usu\xe1rio n\xe3o h\xe1 sudo, su, pkexec nem outro programa setuid de pacote. Uma escalada local de privil\xe9gio, por falha do kernel ou por um arquivo setuid estranho, deixa exatamente isso. A regra n\xe3o v\xea um ataque que come\xe7a num servi\xe7o sem usu\xe1rio de login, nem um que roda depois de um sudo leg\xedtimo.',
    'This process runs as root with the loginuid of a common user, and its original parent is gone (it was adopted by systemd). The orphan of a legitimate sudo looks the same as the orphan of an escalation, so this is information: check the session of that user in the authentication log.':
        'Este processo roda como root com o loginuid de um usu\xe1rio comum, e o pai original sumiu (foi adotado pelo systemd). O \xf3rf\xe3o de um sudo leg\xedtimo \xe9 igual ao \xf3rf\xe3o de uma escalada, por isso isto \xe9 informa\xe7\xe3o: confira a sess\xe3o desse usu\xe1rio no log de autentica\xe7\xe3o.',
    'Compare the session of the user in the authentication log (sudo, su, polkit) with the start time of the process, and look at how the parent chain reached root.':
        'Compare a sess\xe3o do usu\xe1rio no log de autentica\xe7\xe3o (sudo, su, polkit) com a hora de in\xedcio do processo e veja como a cadeia de pais chegou a root.',
    'A process of this container keeps the same capability bounding set as PID 1 of the host and runs with Seccomp off, which is what the runtime gives a container started with --privileged. From it, root inside the container reaches the host devices, loads kernel modules and mounts the host file system. Kubernetes components and monitoring agents may run this way on purpose.':
        'Um processo deste cont\xeainer mant\xe9m o mesmo conjunto limite de capabilities do PID 1 do host e roda com o Seccomp desligado, que \xe9 o que o runtime d\xe1 a um cont\xeainer iniciado com --privileged. A partir dele, o root de dentro do cont\xeainer alcan\xe7a os dispositivos do host, carrega m\xf3dulos de kernel e monta o sistema de arquivos do host. Componentes de Kubernetes e agentes de monitora\xe7\xe3o podem rodar assim de prop\xf3sito.',
    'The Sys-Inspector agent itself runs in this container with full host privilege (same capability bounding set as PID 1 and Seccomp off). It is shown so the operator sees it; it is expected when the agent was deployed as a privileged container.':
        'O pr\xf3prio agente do Sys-Inspector roda neste cont\xeainer com privil\xe9gio total do host (mesmo conjunto limite de capabilities do PID 1 e Seccomp desligado). Ele aparece para o operador ver; \xe9 esperado quando o agente foi implantado como cont\xeainer privilegiado.',
    'A process of this container has part of the host privilege: a high capability that runtimes leave out by default (CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE or CAP_BPF) in its bounding set, or Seccomp off. It is not the full --privileged mode, so this is information.':
        'Um processo deste cont\xeainer tem parte do privil\xe9gio do host: uma capability alta que os runtimes deixam de fora por padr\xe3o (CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE ou CAP_BPF) no conjunto limite, ou o Seccomp desligado. N\xe3o \xe9 o modo --privileged completo, por isso \xe9 informa\xe7\xe3o.',
    'Confirm in the runtime (podman inspect or docker inspect with the container id) the image, who started it and why it needs this privilege; without a reason, start it again without --privileged.':
        'Confirme no runtime (podman inspect ou docker inspect com o id do cont\xeainer) a imagem, quem o iniciou e por que ele precisa desse privil\xe9gio; sem motivo, inicie-o de novo sem --privileged.',
    'These processes are alive in this capture and started between the previous capture and this window, but the probes kept no execution record for them, and the kernel declared no lost events. The probes did not see the launch: they were detached at that moment, or the program was started in a way that avoided them.':
        'Estes processos est\xe3o vivos nesta captura e come\xe7aram entre a captura anterior e esta janela, mas as sondas n\xe3o guardaram registro de execu\xe7\xe3o para eles, e o kernel n\xe3o declarou eventos perdidos. As sondas n\xe3o viram o in\xedcio: estavam desligadas naquele momento, ou o programa foi iniciado de um modo que as evitou.',
    'These processes started between the previous capture and this window with no execution record, but the kernel dropped events in the same interval, so the missing record may be one of them. The check cannot conclude.':
        'Estes processos come\xe7aram entre a captura anterior e esta janela sem registro de execu\xe7\xe3o, mas o kernel descartou eventos no mesmo intervalo, ent\xe3o o registro que falta pode ser um deles. A confer\xeancia n\xe3o conclui.',
    'These processes started between the previous capture and this window with no execution record, but the kernel or the agent left events out in the same interval, so the missing record may be one of them. The check cannot conclude.':
        'Estes processos come\xe7aram entre a captura anterior e esta janela sem registro de execu\xe7\xe3o, mas o kernel ou o agente deixou eventos de fora no mesmo intervalo, ent\xe3o o registro que falta pode ser um deles. A confer\xeancia n\xe3o conclui.',
    'This user made more calls in one second than the probes record for one user. Common use does not reach these numbers: the calls that were cut have no detail in the capture, and a burst like this one hides the calls that come before an exploit.':
        'Este usu\xe1rio fez mais chamadas em um segundo do que as sondas registram de um usu\xe1rio. O uso comum n\xe3o chega a esses n\xfameros: as chamadas cortadas n\xe3o t\xeam detalhe na captura, e uma rajada assim esconde as chamadas que antecedem uma explora\xe7\xe3o.',
    'This user made more calls in one second than the probes record for one user. A shell loop, a debugger or a DNS resolver reaches these numbers. The calls that were cut have no detail in the capture.':
        'Este usu\xe1rio fez mais chamadas em um segundo do que as sondas registram de um usu\xe1rio. Um la\xe7o de shell, um depurador ou um resolvedor de DNS chega a esses n\xfameros. As chamadas cortadas n\xe3o t\xeam detalhe na captura.',
    'A process of root repeated these calls more often than the probes record in one second. A tool that reads the maps of the BPF programs reaches these numbers. The calls that were cut have no detail in the capture.':
        'Um processo de root repetiu estas chamadas mais vezes do que as sondas registram em um segundo. Uma ferramenta que l\xea os mapas dos programas BPF chega a esses n\xfameros. As chamadas cortadas n\xe3o t\xeam detalhe na captura.',
    'Identify the process of this user that repeats the calls (processes of the capture, system log of the same minute) and look at what else the user did in the interval.':
        'Identificar o processo deste usu\xe1rio que repete as chamadas (processos da captura, log do sistema do mesmo minuto) e ver o que mais o usu\xe1rio fez no intervalo.',
    'Compare the start of each process with the agent log (restarts, probes detached) and with the system log of the same minute; a process with no explanation goes to memory acquisition.':
        'Compare o in\xedcio de cada processo com o log do agente (rein\xedcios, sondas desligadas) e com o log do sistema no mesmo minuto; processo sem explica\xe7\xe3o vai para aquisi\xe7\xe3o de mem\xf3ria.',
    'This file carries the setuid or setgid bit and belongs to no installed package. Whoever runs it gets the identity of its owner or group, so a setuid copy of a shell or of an interpreter outside the packages is a ready way back to root. Software installed by hand (in /opt, for example) may need it; then it is known to the administrator.':
        'Este arquivo tem o bit setuid ou setgid e n\xe3o pertence a nenhum pacote instalado. Quem o executa ganha a identidade do dono ou do grupo dele, ent\xe3o uma c\xf3pia setuid de um shell ou de um interpretador fora dos pacotes \xe9 um caminho pronto de volta ao root. Software instalado \xe0 m\xe3o (em /opt, por exemplo) pode precisar dele; ent\xe3o o administrador o conhece.',
    'Confirm who installed the file and why it needs the bit (ls -l, the file hash, the package manager); without a reason, remove the bit with chmod u-s,g-s.':
        'Confirme quem instalou o arquivo e por que ele precisa do bit (ls -l, o hash do arquivo, o gerenciador de pacotes); sem motivo, retire o bit com chmod u-s,g-s.',
    "This process runs in a user namespace other than the host's and holds a raw packet socket (AF_PACKET). A common user can create a user namespace, become root inside it and open such a socket; that is the usual first step of privilege escalations through the packet socket code of the kernel. Rootless containers that capture traffic do the same, and then the container is known.":
        'Este processo roda num namespace de usu\xe1rio diferente do host e tem um socket de pacotes bruto (AF_PACKET). Um usu\xe1rio comum pode criar um namespace de usu\xe1rio, virar root dentro dele e abrir esse socket; \xe9 o primeiro passo comum das escaladas de privil\xe9gio pelo c\xf3digo de sockets de pacote do kernel. Cont\xeaineres sem root que capturam tr\xe1fego fazem o mesmo, e ent\xe3o o cont\xeainer \xe9 conhecido.',
    'Identify who started the process and the namespace (the user, the parent, the container), and compare the kernel with the fixes for the packet socket flaws; without a reason, end the process. Setting user.max_user_namespaces to 0 blocks the sequence where common users do not need namespaces.':
        'Identifique quem iniciou o processo e o namespace (o usu\xe1rio, o pai, o cont\xeainer) e compare o kernel com as corre\xe7\xf5es das falhas de socket de pacote; sem motivo, encerre o processo. Ajustar user.max_user_namespaces para 0 bloqueia a sequ\xeancia onde usu\xe1rios comuns n\xe3o precisam de namespaces.',
    # [F-509] Titles of the detection modules. The stored title is part of the finding
    # fingerprint (Finding.fingerprint), so it stays in English and only the screen changes.
    'Attempt to open a credential file by %s: %s':
        'Tentativa de abrir arquivo de credencial por %s: %s',
    'A program that does not own this kind of credential asked to open it during the capture window, and has no permission to read the file. The credential was not read; the attempt says what the program was looking for.':
        'Um programa que n\xe3o \xe9 dono deste tipo de credencial pediu para abri-la durante a janela de captura, e n\xe3o tem permiss\xe3o de leitura no arquivo. A credencial n\xe3o foi lida; a tentativa diz o que o programa procurava.',
    'Find who started the program and what else it tried to read.':
        'Descubra quem iniciou o programa e o que mais ele tentou ler.',
    'Attempt to set the setuid or setgid bit by %s':
        'Tentativa de ligar o bit setuid ou setgid por %s',
    'A process asked to turn on the setuid or setgid bit of a file that is not its own, without the power to do it: the kernel refuses. The mode of the file did not change; the attempt says what the process was after.':
        'Um processo pediu para ligar o bit setuid ou setgid de um arquivo que n\xe3o \xe9 dele, sem poder para isso: o kernel recusa. O modo do arquivo n\xe3o mudou; a tentativa diz o que o processo queria.',
    'Find who started the process and what else it tried.':
        'Descubra quem iniciou o processo e o que mais ele tentou.',
    'SSH keys that the previous capture did not read in %s':
        'Chaves SSH que a captura anterior n\xe3o leu em %s',
    'The previous capture did not read this file to its end, because it was above the limit of size or of lines. These keys may have been there already or may be new: there is no way to tell, so compare them with the ones the account should have.':
        'A captura anterior n\xe3o leu este arquivo at\xe9 o fim, porque ele estava acima do limite de tamanho ou de linhas. Estas chaves podem j\xe1 estar l\xe1 ou ser novas: n\xe3o h\xe1 como dizer, ent\xe3o compare-as com as que a conta deve ter.',
    'Attempt to open a credential file with no permission to read it (PID %s)':
        'Tentativa de abrir arquivo de credencial sem permiss\xe3o de leitura (PID %s)',
    'A systemd unit of this account runs a program from a world-writable directory whenever the account logs in.':
        'Uma unidade do systemd desta conta executa um programa de uma pasta em que todos gravam sempre que a conta faz login.',
    'The package manager did not answer, so it is not known whether this artifact belongs to a package.':
        'O gerenciador de pacotes n\xe3o respondeu; por isso n\xe3o se sabe se este artefato pertence a um pacote.',
    'Compliance findings left out of the list: %d':
        'Achados de conformidade fora da lista: %d',
    'The evaluation violated more rules than the %d that become findings. %d of the others were seen in execution. All of them are in the compliance section of the report.':
        'A avalia\xe7\xe3o teve mais regras violadas do que as %d que viram achado. %d das outras foram vistas em execu\xe7\xe3o. Todas est\xe3o na se\xe7\xe3o de conformidade do relat\xf3rio.',
    'Open the compliance section of the report, or the compliance screen of the host.':
        'Abrir a se\xe7\xe3o de conformidade do relat\xf3rio, ou a tela de conformidade do host.',
    'Setuid or setgid bit set by %s':
        'Bit setuid ou setgid aplicado por %s',
    'Account and SSH key baseline recorded':
        'Linha de base de contas e chaves SSH registrada',
    'Account created since the previous capture: %s':
        'Conta criada desde a captura anterior: %s',
    'Account turned into UID 0 since the previous capture: %s':
        'Conta transformada em UID 0 desde a captura anterior: %s',
    'SSH key added to %s':
        'Chave SSH acrescentada a %s',
    'Privileged container of the Sys-Inspector agent':
        'Cont\xeainer privilegiado do agente do Sys-Inspector',
    'Privileged container (full host privilege)':
        'Cont\xeainer privilegiado (privil\xe9gio total do host)',
    'Container with part of the host privilege':
        'Cont\xeainer com parte do privil\xe9gio do host',
    'Credential file opened by %s: %s':
        'Arquivo de credencial aberto por %s: %s',
    'Possible container escape: %s':
        'Poss\xedvel fuga de cont\xeainer: %s',
    'AF_PACKET socket inside its own user namespace: pid %s (%s)':
        'Socket AF_PACKET dentro de um namespace de usu\xe1rio pr\xf3prio: pid %s (%s)',
    'Program running from a temporary folder: %s':
        'Programa executando de uma pasta tempor\xe1ria: %s',
    '%d executable(s) never seen on this host before':
        '%d execut\xe1vel(is) nunca visto(s) antes neste host',
    'Programs that the login service ran as root before the session of the user':
        'Programas que o servi\xe7o de login executou como root antes da sess\xe3o do usu\xe1rio',
    'The login service, still as root, ran these programs while it opened the session of a common user: the messages of /etc/update-motd.d or a script of PAM do it. All of them were born as root during the capture, with no change of user up to the service.':
        'O servi\xe7o de login, ainda como root, executou estes programas enquanto abria a sess\xe3o de um usu\xe1rio comum: as mensagens de /etc/update-motd.d ou um script do PAM fazem isso. Todos nasceram como root durante a captura, sem troca de usu\xe1rio at\xe9 o servi\xe7o.',
    'Root process in a user session with no sudo, su or other mediator':
        'Processo root numa sess\xe3o de usu\xe1rio sem sudo, su ou outro mediador',
    'Root process of a user session whose original parent is gone':
        'Processo root de uma sess\xe3o de usu\xe1rio cujo pai original n\xe3o existe mais',
    '%s file whose package could not be checked: %s':
        'Arquivo %s sem confirma\u00e7\u00e3o do pacote: %s',
    'This file carries the setuid or setgid bit, and the package manager of the host did not answer in two '
    'captures, so it is not known whether a package owns it. Whoever runs it gets the identity of its owner or '
    'group: ask the package manager by hand, and find out why it does not answer.':
        'Este arquivo tem o bit setuid ou setgid, e o gerenciador de pacotes do host n\u00e3o respondeu em '
        'duas capturas: n\u00e3o se sabe se ele pertence a um pacote. Quem o executa recebe a identidade do dono '
        'ou do grupo dele: pergunte ao gerenciador de pacotes \u00e0 m\u00e3o e descubra por que n\u00e3o responde.',
    'This file carries the setuid or setgid bit, and the package manager of the host did not answer in two '
    'captures, so it is not known whether a package owns it. Whoever runs it gets the identity of its owner or '
    'group: ask the package manager by hand, and find out why it does not answer.'
    ' The last scan did not reach this file: the scan that last saw it was on %s.':
        'Este arquivo tem o bit setuid ou setgid, e o gerenciador de pacotes do host n\u00e3o respondeu em '
        'duas capturas: n\u00e3o se sabe se ele pertence a um pacote. Quem o executa recebe a identidade do dono '
        'ou do grupo dele: pergunte ao gerenciador de pacotes \u00e0 m\u00e3o e descubra por que n\u00e3o responde.'
        ' A \xfaltima varredura n\xe3o chegou a este arquivo: a que o viu por \xfaltimo foi em %s.',
    'This file carries the setuid or setgid bit and belongs to no installed package. Whoever runs it gets the identity of its owner or group, so a setuid copy of a shell or of an interpreter outside the packages is a ready way back to root. Software installed by hand (in /opt, for example) may need it; then it is known to the administrator.'
    ' The last scan did not reach this file: the scan that last saw it was on %s.':
        'Este arquivo tem o bit setuid ou setgid e n\xe3o pertence a nenhum pacote instalado. Quem o executa ganha a identidade do dono ou do grupo dele, ent\xe3o uma c\xf3pia setuid de um shell ou de um interpretador fora dos pacotes \xe9 um caminho pronto de volta ao root. Software instalado \xe0 m\xe3o (em /opt, por exemplo) pode precisar dele; ent\xe3o o administrador o conhece.'
        ' A \xfaltima varredura n\xe3o chegou a este arquivo: a que o viu por \xfaltimo foi em %s.',
    '%s file outside any package: %s':
        'Arquivo %s fora de qualquer pacote: %s',
    'Reverse shell: %s with standard input and output on a socket':
        'Shell reverso: %s com entrada e sa\xedda padr\xe3o num socket',
    'YARA rule %s matched %s':
        'A regra YARA %s casou com %s',
    "Disk slower than the others of its kind: %s":
        "Disco mais lento que os outros do mesmo tipo: %s",
    "Processes held by the inspection of %s":
        "Processos parados pela inspe\u00e7\u00e3o de %s",
    "Program disguised as the kernel thread %s":
        "Programa disfar\u00e7ado de thread do kernel: %s",
    "Program running only from memory: %s":
        "Programa rodando s\u00f3 da mem\u00f3ria: %s",
    "Memory grows until the program is restarted: %s":
        "Mem\u00f3ria cresce at\u00e9 o programa ser reiniciado: %s",
    "Memory of the program keeps growing: %s":
        "Mem\u00f3ria do programa n\u00e3o para de crescer: %s",
    'System utility %s running renamed as %s':
        'Utilit\xe1rio do sistema %s executando renomeado como %s',
    # [F-509] Titles of the findings of the collectors, stored in English.
    'Local accounts inventoried':
        'Contas locais inventariadas',
    'Kernel hardening posture':
        'Prote\xe7\xf5es do kernel',
    'Additional account with UID 0':
        'Conta adicional com UID 0',
    'System accounts with an interactive shell':
        'Contas de sistema com shell interativo',
    'Accounts with an empty password':
        'Contas com senha vazia',
    'Address space layout randomization disabled':
        'Aleatoriza\xe7\xe3o do espa\xe7o de endere\xe7os (ASLR) desligada',
    'Process became root without sudo, su or another known program (PID %s)':
        'Processo virou root sem sudo, su nem outro programa conhecido (PID %s)',
    'The kernel recorded this process going from a common user to root, and the program that did it is not one of the setuid programs of the system (sudo, su, pkexec and the others). An exploited service, a kernel bug or a setuid file left behind does this. A setuid program installed in another folder, such as /opt, and a sudo that runs inside a container look the same: check who installed it.':
        'O kernel registrou este processo passando de usu\xe1rio comum a root, e o programa que fez a troca n\xe3o \xe9 um dos programas setuid do sistema (sudo, su, pkexec e os demais). Um servi\xe7o explorado, uma falha do kernel ou um arquivo setuid deixado para tr\xe1s fazem isso. Um programa setuid instalado em outra pasta, como /opt, e um sudo executado dentro de um cont\xeainer t\xeam a mesma apar\xeancia: confira quem o instalou.',
    'Non-root process holds high-impact capabilities (PID %s)':
        'Processo sem root com capabilities de alto impacto (PID %s)',
    'Credential file opened by an unexpected program (PID %s)':
        'Arquivo de credencial aberto por um programa inesperado (PID %s)',
    'Library injection variable in process environment (PID %s)':
        'Vari\xe1vel de inje\xe7\xe3o de biblioteca no ambiente do processo (PID %s)',
    'Processes started between captures with no kernel record':
        'Processos iniciados entre capturas sem registro do kernel',
    'Calls of a user above the quota of the probes':
        'Chamadas de um usu\xe1rio acima da cota das sondas',
    'Repeated calls of a user above the quota of the probes, within reach of common use':
        'Chamadas repetidas de um usu\xe1rio acima da cota das sondas, ao alcance do uso comum',
    'Processes started between captures not reconcilable (kernel dropped events)':
        'Processos iniciados entre capturas sem como conciliar (o kernel descartou eventos)',
}

# [REV-043] Reasons joined by ", " in the "flagged by" descriptions of persistence.
MOTIVOS_EM_INGLES = {
    "world-writable": "grav\u00e1vel por qualquer usu\u00e1rio",
    "hidden name": "nome oculto",
    "null character in the text": "caractere nulo no texto",
    "modified in the last 24h": "modificado nas \u00faltimas 24h",
    "changed in the last 24h with an older modification date":
        "mudado nas \u00faltimas 24h, com data de modifica\u00e7\u00e3o mais antiga",
}


def _no_catalogo(chave, idioma):
    """Translation of the key (direct, without accents or by template), or None."""
    # [F-856] Twice the ceiling of a template covers a description plus the sentence of the package.
    if len(chave) > 2 * _MOLDE_TETO:
        return None
    return (_busca_lembrada if len(chave) <= _LEMBRADO_ATE else _busca_no_catalogo)(chave, idioma)


def _busca_no_catalogo(chave, idioma):
    """The search of _no_catalogo, which goes through every template when there is no key."""
    # [AUD-215] Text broken over several lines in the source arrives with breaks and
    # indentation: whitespace is normalized before the lookup.
    if chave in ROTULOS_EM_INGLES:
        return ROTULOS_EM_INGLES[chave] if idioma == PT else chave
    candidatas = [chave, sem_acento(chave)]
    junto = " ".join(chave.split())
    if junto != chave:
        candidatas += [junto, sem_acento(junto)]
    # [F-769] The same text twice went through every template twice.
    candidatas = list(collections.OrderedDict.fromkeys(candidatas))
    for candidata in candidatas:
        if candidata in INGLES or candidata in PORTUGUES:
            return t(candidata, idioma)
    if junto in _TITULOS_DA_FUGA:
        return _TITULOS_DA_FUGA[junto][0 if idioma == PT else 1]
    novo = _com_frase_do_pacote(junto, idioma) or _com_tipo_de_credencial(junto, idioma)
    if novo is not None:
        return novo
    for candidata in candidatas:
        novo = _pelo_molde(candidata, idioma, 0, next((o for o in (chave, junto) if len(o) == len(candidata)
                                                       and sem_acento(o) == candidata), None))
        if novo is not None and novo != candidata:
            return novo
    for candidata in candidatas:
        novo = _frase_em_ingles(candidata, idioma)
        if novo is not None:
            return novo
    return None


# The same label is asked for when the piece is written and again when the page is translated.
_busca_lembrada = functools.lru_cache(maxsize=20000)(_busca_no_catalogo)


# [F-514] The persistence collector appends to the description a sentence about the package of
# the file. The two together are not a key: each one is translated on its own.
_FRASE_DO_PACOTE = re.compile(r"^(.+?[.!?)]) (This (?:artifact (?:belongs|does not belong)|file belongs) .+)$", re.S)


def _com_frase_do_pacote(texto, idioma):
    """Description plus the sentence about the package, in Portuguese, or None."""
    if idioma != PT or " This " not in texto:
        return None
    m = _FRASE_DO_PACOTE.match(texto)
    if not m:
        return None
    antes, pacote = _no_catalogo(m.group(1), idioma), _frase_em_ingles(m.group(2), idioma)
    if antes is None or pacote is None:
        return None
    return antes + " " + pacote


# The title of the credential detection is English and ends with the kind of credential, which is
# a catalogue key in Portuguese.
_TITULOS_DE_CREDENCIAL = ("Credential file opened by ", "Attempt to open a credential file by ")


def _com_tipo_de_credencial(texto, idioma):
    """Title of the credential detection with both parts in the language, or None."""
    if not texto.startswith(_TITULOS_DE_CREDENCIAL):
        return None
    inicio, separador, tipo = texto.rpartition(": ")
    if not separador or tipo not in INGLES:
        return None
    if idioma == EN:
        return inicio + separador + INGLES[tipo]
    return _frase_em_ingles(texto, idioma)


# [F-855] The title of the container escape is English and brings the names of the signals seen,
# which are Portuguese: with the general template they would stay as they came, like host data.
_SINAIS_DA_FUGA = (("modulo de kernel", "kernel module"), ("montagem", "mount"),
                   ("troca de namespace", "namespace change"), ("troca de raiz", "root change"))


def _titulos_da_fuga():
    """Every title the detection can write: title -> (Portuguese, English)."""
    molde = "Possible container escape: %s"
    titulos = {}
    for quantos in range(1, len(_SINAIS_DA_FUGA) + 1):
        for sinais in itertools.combinations(_SINAIS_DA_FUGA, quantos):
            nomes = ", ".join(n for n, _i in sinais)
            titulos[molde % nomes] = (FRASES_EM_INGLES[molde] % nomes.replace("modulo", "m\u00f3dulo"),
                                      molde % ", ".join(i for _n, i in sinais))
    return titulos


_TITULOS_DA_FUGA = _titulos_da_fuga()


_MOLDES_EM_INGLES = None


def _moldes_em_ingles():
    """[REV-043] Templates of FRASES_EM_INGLES (keys with %s/%d), most specific first."""
    global _MOLDES_EM_INGLES
    if _MOLDES_EM_INGLES is None:
        lista = [_molde_de(chave) + (chave,) for chave in FRASES_EM_INGLES if _VALOR.search(chave)]
        lista.sort(key=lambda m: -sum(len(f) for f in m[1]))
        _MOLDES_EM_INGLES = tuple(lista)
    return _MOLDES_EM_INGLES


def _motivos_no_idioma(valor):
    """Reasons list ("a, b") in Portuguese when every item is a known reason; else as it came."""
    itens = valor.split(", ")
    if valor and all(i in MOTIVOS_EM_INGLES for i in itens):
        return ", ".join(MOTIVOS_EM_INGLES[i] for i in itens)
    return valor


def _frase_em_ingles(texto, idioma):
    """
    [REV-043, REV-045] Text a collector stores in English: in Portuguese on the
    Portuguese screen, None on the English one (it stays as it came).
    """
    if idioma != PT:
        return None
    if texto in FRASES_EM_INGLES:
        return _com_acentos(FRASES_EM_INGLES[texto])
    if len(texto) > _MOLDE_TETO:
        return None
    for padrao, chave in _que_casam("en", _moldes_em_ingles, texto):
        valores = _casar_molde(padrao, texto)
        if valores is not None:
            destino = _VALOR.sub("%s", _com_acentos(FRASES_EM_INGLES[chave]))
            try:
                # Only the value right after "flagged by: " is a reasons list; the
                # others (user, path, count) are host data and stay as they came.
                return destino % tuple(
                    _motivos_no_idioma(str(v)) if padrao[0][i].lower().endswith("flagged by: ")
                    else t(str(v), idioma) if i and chave.startswith(_TITULOS_DE_CREDENCIAL) else str(v)
                    for i, v in enumerate(valores))
            except (TypeError, ValueError):
                return None
    return None


def _emoldurado(chave, idioma):
    """
    [AUD-215] Symbol or punctuation around the label ("&#128100; Conta",
    ": descricao", "Custodia:"): they stay as they came, and only the label changes.
    Plain text in the language, or None.
    """
    partes = _separa_moldura(chave)
    if not partes or not (partes[0] or partes[2]):
        return None
    miolo = _no_catalogo(partes[1], idioma)
    if miolo is None:
        return None
    return partes[0] + miolo + partes[2]


def _troca(texto, idioma):
    """Catalogue text in the language, or None if the text is neither a key nor matches a template."""
    if "&#0" in texto:
        dados = _DADO.findall(texto)
        if dados:
            # With the sign of the placeholder already in the text, the node stays as it came.
            if texto == dados[0] or "\ue000" in texto:
                return None
            ordem = iter(range(len(dados)))
            novo = _troca(_DADO.sub(lambda m: "\ue000%d\ue001" % next(ordem), texto), idioma)
            return None if novo is None else _NO_LUGAR_DO_DADO.sub(lambda m: dados[int(m.group(1))], novo)
    chave = _html.unescape(texto)
    novo = _no_catalogo(chave, idioma)
    if novo is None:
        novo = _emoldurado(chave, idioma)
    return None if novo is None else _html.escape(novo, quote=False)


def _texto_do_literal(miolo, idioma):
    """
    [AUD-215] Translation of the core of a JS literal, or None. Besides the whole
    key: the label with punctuation around it ("), tentando de novo") and the
    text with HTML markup inside ("<span ...>Frase.</span>"), only the
    text pieces. Both only with a space in the core: a selector and a class
    name ('.ocultar') are never translated.
    """
    # [AUD-236] Status codes and English labels (DONE, PENDING, Findings) are
    # data in a script: a comparison with the translated literal would break.
    if miolo in ROTULOS_EM_INGLES:
        return None
    novo = _no_catalogo(miolo, idioma)
    if novo is not None or " " not in miolo:
        return novo
    if "<" not in miolo:
        return _emoldurado(miolo, idioma)
    partes = re.split(r"(<[^>]*>)", miolo)
    mudou = False
    for i, parte in enumerate(partes):
        if parte.startswith("<") or len(re.sub(r"[^A-Za-z]", "", parte)) < 4:
            continue
        nucleo = parte.strip()
        trad = _no_catalogo(nucleo, idioma) or _emoldurado(nucleo, idioma)
        if trad is not None and trad != nucleo:
            ini = parte.index(nucleo)
            partes[i] = parte[:ini] + trad + parte[ini + len(nucleo):]
            mudou = True
    return "".join(partes) if mudou else None


# [AUD-215] Interface text inside JavaScript: only a literal in single
# quotes that is entirely a catalogue key (JSON data uses
# double quotes and stays as it came).
_LITERAL_JS = re.compile(r"'((?:[^'\\\n]|\\.)*)'")
_SCRIPT_DE_DADOS = re.compile(r"^<script\b[^>]*type=['\"]?application/(?:ld\+)?json", re.I)


def _literal_js(m, idioma):
    """JS literal translated when it is entirely a key; otherwise, as it came."""
    bruto = m.group(1)
    miolo = bruto.strip()
    if len(re.sub(r"[^A-Za-z]", "", miolo)) < 4:
        return m.group(0)
    # Line breaks and escaped quotes become the key text; any other escape,
    # the literal stays as it came.
    if "\\" in miolo:
        miolo = miolo.replace("\\n", "\n").replace("\\'", "'")
        if "\\" in miolo:
            return m.group(0)
        bruto = bruto.replace("\\n", "\n").replace("\\'", "'")
    novo = _texto_do_literal(miolo, idioma)
    if novo is None or novo == miolo:
        return m.group(0)

    def _js(texto):
        return texto.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n")
    ini = bruto.index(miolo)
    return "'" + _js(bruto[:ini]) + _js(novo) + _js(bruto[ini + len(miolo):]) + "'"


def _traduz_script(bloco, idioma):
    """Interface literals of a script block; data JSON stays as it came."""
    if _SCRIPT_DE_DADOS.match(bloco) or not bloco[:7].lower() == "<script":
        return bloco
    return _LITERAL_JS.sub(lambda m: _literal_js(m, idioma), bloco)


def _atributo(a, idioma):
    """title, placeholder or aria-label translated by the catalogue, or as it came."""
    novo = _troca(a.group(3).strip(), idioma) if a.group(3).strip() else None
    if novo is None:
        return a.group(0)
    return "%s%s%s%s" % (a.group(1), a.group(2),
                         novo.replace(a.group(2), "&#39;" if a.group(2) == "'" else "&quot;"),
                         a.group(2))


# [AUD-228] Words that server-written report prose (titles, sections, notes,
# warnings) still writes without accents. Applied only to that prose, never to
# host data, which stays as it came.
_ACENTOS = {
    "acao": "a\u00e7\u00e3o",
    "acoes": "a\u00e7\u00f5es",
    "afericao": "aferi\u00e7\u00e3o",
    "ate": "at\u00e9",
    "atribuicao": "atribui\u00e7\u00e3o",
    "avaliacao": "avalia\u00e7\u00e3o",
    "avaliacoes": "avalia\u00e7\u00f5es",
    "botoes": "bot\u00f5es",
    "cenario": "cen\u00e1rio",
    "cenarios": "cen\u00e1rios",
    "comparacao": "compara\u00e7\u00e3o",
    "conferencia": "confer\u00eancia",
    "conteiner": "cont\u00eainer",
    "conteudo": "conte\u00fado",
    "custodia": "cust\u00f3dia",
    "definicao": "defini\u00e7\u00e3o",
    "destroi": "destr\u00f3i",
    "deteccao": "detec\u00e7\u00e3o",
    "distribuicao": "distribui\u00e7\u00e3o",
    "duracao": "dura\u00e7\u00e3o",
    "emergencia": "emerg\u00eancia",
    "historico": "hist\u00f3rico",
    "indice": "\u00edndice",
    "ingestao": "ingest\u00e3o",
    "inicio": "in\u00edcio",
    "lapide": "l\u00e1pide",
    "ligacao": "liga\u00e7\u00e3o",
    "mes": "m\u00eas",
    "nao": "n\u00e3o",
    "padrao": "padr\u00e3o",
    "parametros": "par\u00e2metros",
    "periodo": "per\u00edodo",
    "referencia": "refer\u00eancia",
    "reinicio": "rein\u00edcio",
    "relatorio": "relat\u00f3rio",
    "relatorios": "relat\u00f3rios",
    "relogio": "rel\u00f3gio",
    "sab": "s\u00e1b",
    "seguranca": "seguran\u00e7a",
    "serie": "s\u00e9rie",
    "taticas": "t\u00e1ticas",
    "tecnica": "t\u00e9cnica",
    "tecnicas": "t\u00e9cnicas",
    "ultima": "\u00faltima",
    "ultimas": "\u00faltimas",
    "ultimo": "\u00faltimo",
    "ultimos": "\u00faltimos",
    "usuario": "usu\u00e1rio",
    "usuarios": "usu\u00e1rios",
    "versao": "vers\u00e3o",
}
# [AUD-236] A word glued to a hyphen, a slash or a dot followed by a letter is part
# of a name (cenario.yaml, /var/lib/acao, usuario-x), not prose: it stays as it is.
_ACENTOS_RE = re.compile(r"(?<![\w./-])(" + "|".join(sorted(_ACENTOS, key=len, reverse=True))
                         + r")(?![\w/-]|\.\w)", re.I)


# [F-514] Words whose only spelling has an accent, for the catalogue: whole sentences written by the
# product, where a word is never host data. Words with two spellings (e, esta, da, publica) are not
# here: each sentence with one of them has its own entry in PORTUGUES.
_ACENTOS_DO_CATALOGO = dict(_ACENTOS, **{
    "saude": "sa\u00fade",
    "invalido": "inv\u00e1lido",
    "invalidos": "inv\u00e1lidos",
    "invalida": "inv\u00e1lida",
    "exportacao": "exporta\u00e7\u00e3o",
    "exportacoes": "exporta\u00e7\u00f5es",
    "metricas": "m\u00e9tricas",
    "metrica": "m\u00e9trica",
    "sugestoes": "sugest\u00f5es",
    "remocoes": "remo\u00e7\u00f5es",
    "aceitavel": "aceit\u00e1vel",
    "acessorio": "acess\u00f3rio",
    "adicao": "adi\u00e7\u00e3o",
    "administracao": "administra\u00e7\u00e3o",
    "adocao": "ado\u00e7\u00e3o",
    "adulteracao": "adultera\u00e7\u00e3o",
    "adversarios": "advers\u00e1rios",
    "advertencia": "advert\u00eancia",
    "advertencias": "advert\u00eancias",
    "alcancavel": "alcan\u00e7\u00e1vel",
    "aleatoria": "aleat\u00f3ria",
    "aleatorio": "aleat\u00f3rio",
    "aleatorizacao": "aleatoriza\u00e7\u00e3o",
    "alem": "al\u00e9m",
    "alguem": "algu\u00e9m",
    "alteracao": "altera\u00e7\u00e3o",
    "alteracoes": "altera\u00e7\u00f5es",
    "ameaca": "amea\u00e7a",
    "ameacas": "amea\u00e7as",
    "anomalo": "an\u00f4malo",
    "anonima": "an\u00f4nima",
    "anonimos": "an\u00f4nimos",
    "aplicacao": "aplica\u00e7\u00e3o",
    "apos": "ap\u00f3s",
    "aquisicao": "aquisi\u00e7\u00e3o",
    "area": "\u00e1rea",
    "areas": "\u00e1reas",
    "artificio": "artif\u00edcio",
    "arvore": "\u00e1rvore",
    "arvores": "\u00e1rvores",
    "atencao": "aten\u00e7\u00e3o",
    "atraves": "atrav\u00e9s",
    "atualizacao": "atualiza\u00e7\u00e3o",
    "auditavel": "audit\u00e1vel",
    "ausencia": "aus\u00eancia",
    "autenticacao": "autentica\u00e7\u00e3o",
    "automatica": "autom\u00e1tica",
    "automaticas": "autom\u00e1ticas",
    "automatico": "autom\u00e1tico",
    "automaticos": "autom\u00e1ticos",
    "basica": "b\u00e1sica",
    "basico": "b\u00e1sico",
    "beneficio": "benef\u00edcio",
    "binario": "bin\u00e1rio",
    "binarios": "bin\u00e1rios",
    "cabecalho": "cabe\u00e7alho",
    "cabecalhos": "cabe\u00e7alhos",
    "cadencia": "cad\u00eancia",
    "calendario": "calend\u00e1rio",
    "cartao": "cart\u00e3o",
    "cartoes": "cart\u00f5es",
    "cientifico": "cient\u00edfico",
    "classica": "cl\u00e1ssica",
    "classicas": "cl\u00e1ssicas",
    "classico": "cl\u00e1ssico",
    "codigo": "c\u00f3digo",
    "codigos": "c\u00f3digos",
    "coincidencia": "coincid\u00eancia",
    "comeco": "come\u00e7o",
    "comparavel": "compar\u00e1vel",
    "compativel": "compat\u00edvel",
    "composicao": "composi\u00e7\u00e3o",
    "computacao": "computa\u00e7\u00e3o",
    "comunicacao": "comunica\u00e7\u00e3o",
    "concluido": "conclu\u00eddo",
    "conclusao": "conclus\u00e3o",
    "condicao": "condi\u00e7\u00e3o",
    "condicoes": "condi\u00e7\u00f5es",
    "conexao": "conex\u00e3o",
    "conexoes": "conex\u00f5es",
    "confianca": "confian\u00e7a",
    "confiavel": "confi\u00e1vel",
    "configuracao": "configura\u00e7\u00e3o",
    "confirmacao": "confirma\u00e7\u00e3o",
    "consistencia": "consist\u00eancia",
    "construcao": "constru\u00e7\u00e3o",
    "contem": "cont\u00e9m",
    "contrario": "contr\u00e1rio",
    "copias": "c\u00f3pias",
    "correcao": "corre\u00e7\u00e3o",
    "correcoes": "corre\u00e7\u00f5es",
    "correlacao": "correla\u00e7\u00e3o",
    "criterio": "crit\u00e9rio",
    "criterios": "crit\u00e9rios",
    "criticas": "cr\u00edticas",
    "critico": "cr\u00edtico",
    "criticos": "cr\u00edticos",
    "curriculo": "curr\u00edculo",
    "decisao": "decis\u00e3o",
    "declaracao": "declara\u00e7\u00e3o",
    "dependencia": "depend\u00eancia",
    "dependencias": "depend\u00eancias",
    "descartavel": "descart\u00e1vel",
    "descricao": "descri\u00e7\u00e3o",
    "descricoes": "descri\u00e7\u00f5es",
    "destinatario": "destinat\u00e1rio",
    "destinatarios": "destinat\u00e1rios",
    "deteccoes": "detec\u00e7\u00f5es",
    "diario": "di\u00e1rio",
    "diferenca": "diferen\u00e7a",
    "dificil": "dif\u00edcil",
    "dificilimo": "dific\u00edlimo",
    "direcao": "dire\u00e7\u00e3o",
    "diretorio": "diret\u00f3rio",
    "diretorios": "diret\u00f3rios",
    "disponiveis": "dispon\u00edveis",
    "disponivel": "dispon\u00edvel",
    "distribuicoes": "distribui\u00e7\u00f5es",
    "divergencia": "diverg\u00eancia",
    "dominio": "dom\u00ednio",
    "economica": "econ\u00f4mica",
    "edicao": "edi\u00e7\u00e3o",
    "edificio": "edif\u00edcio",
    "eletronica": "eletr\u00f4nica",
    "eletronico": "eletr\u00f4nico",
    "elevacao": "eleva\u00e7\u00e3o",
    "emergencias": "emerg\u00eancias",
    "enderecado": "endere\u00e7ado",
    "endereco": "endere\u00e7o",
    "enderecos": "endere\u00e7os",
    "entao": "ent\u00e3o",
    "espaco": "espa\u00e7o",
    "especifica": "espec\u00edfica",
    "especifico": "espec\u00edfico",
    "especificos": "espec\u00edficos",
    "estagios": "est\u00e1gios",
    "estavel": "est\u00e1vel",
    "evidencia": "evid\u00eancia",
    "evidencias": "evid\u00eancias",
    "excecao": "exce\u00e7\u00e3o",
    "execucao": "execu\u00e7\u00e3o",
    "execucoes": "execu\u00e7\u00f5es",
    "executaveis": "execut\u00e1veis",
    "executavel": "execut\u00e1vel",
    "exercicio": "exerc\u00edcio",
    "exfiltracao": "exfiltra\u00e7\u00e3o",
    "exibicao": "exibi\u00e7\u00e3o",
    "existencia": "exist\u00eancia",
    "experiencia": "experi\u00eancia",
    "explicacao": "explica\u00e7\u00e3o",
    "explicito": "expl\u00edcito",
    "exploracao": "explora\u00e7\u00e3o",
    "extracao": "extra\u00e7\u00e3o",
    "facil": "f\u00e1cil",
    "fisicos": "f\u00edsicos",
    "forca": "for\u00e7a",
    "frequencia": "frequ\u00eancia",
    "funcao": "fun\u00e7\u00e3o",
    "funcoes": "fun\u00e7\u00f5es",
    "generico": "gen\u00e9rico",
    "geracao": "gera\u00e7\u00e3o",
    "grafica": "gr\u00e1fica",
    "grafico": "gr\u00e1fico",
    "gravacao": "grava\u00e7\u00e3o",
    "gravaveis": "grav\u00e1veis",
    "gravavel": "grav\u00e1vel",
    "ha": "h\u00e1",
    "heuristica": "heur\u00edstica",
    "heuristico": "heur\u00edstico",
    "hibrido": "h\u00edbrido",
    "hipotese": "hip\u00f3tese",
    "historica": "hist\u00f3rica",
    "historicas": "hist\u00f3ricas",
    "horario": "hor\u00e1rio",
    "icone": "\u00edcone",
    "icones": "\u00edcones",
    "identico": "id\u00eantico",
    "identificacao": "identifica\u00e7\u00e3o",
    "ilegivel": "ileg\u00edvel",
    "impossivel": "imposs\u00edvel",
    "impressao": "impress\u00e3o",
    "imprevisiveis": "imprevis\u00edveis",
    "imutavel": "imut\u00e1vel",
    "inalteravel": "inalter\u00e1vel",
    "incompativel": "incompat\u00edvel",
    "indices": "\u00edndices",
    "indicio": "ind\u00edcio",
    "inferencia": "infer\u00eancia",
    "informacao": "informa\u00e7\u00e3o",
    "informacoes": "informa\u00e7\u00f5es",
    "inicializacao": "inicializa\u00e7\u00e3o",
    "injecao": "inje\u00e7\u00e3o",
    "inspecao": "inspe\u00e7\u00e3o",
    "instalacao": "instala\u00e7\u00e3o",
    "instalacoes": "instala\u00e7\u00f5es",
    "instavel": "inst\u00e1vel",
    "instrumentacao": "instrumenta\u00e7\u00e3o",
    "integro": "\u00edntegro",
    "integros": "\u00edntegros",
    "intencao": "inten\u00e7\u00e3o",
    "intermediario": "intermedi\u00e1rio",
    "introducao": "introdu\u00e7\u00e3o",
    "inutil": "in\u00fatil",
    "inventario": "invent\u00e1rio",
    "investigacao": "investiga\u00e7\u00e3o",
    "invisivel": "invis\u00edvel",
    "ja": "j\u00e1",
    "juridica": "jur\u00eddica",
    "laboratorio": "laborat\u00f3rio",
    "legitima": "leg\u00edtima",
    "legitimas": "leg\u00edtimas",
    "legitimo": "leg\u00edtimo",
    "legivel": "leg\u00edvel",
    "licenca": "licen\u00e7a",
    "logica": "l\u00f3gica",
    "logico": "l\u00f3gico",
    "mantem": "mant\u00e9m",
    "maquina": "m\u00e1quina",
    "maquinas": "m\u00e1quinas",
    "matricula": "matr\u00edcula",
    "maxima": "m\u00e1xima",
    "maximo": "m\u00e1ximo",
    "medicao": "medi\u00e7\u00e3o",
    "medio": "m\u00e9dio",
    "memoria": "mem\u00f3ria",
    "metodo": "m\u00e9todo",
    "midia": "m\u00eddia",
    "mineracao": "minera\u00e7\u00e3o",
    "minima": "m\u00ednima",
    "minimo": "m\u00ednimo",
    "modificacao": "modifica\u00e7\u00e3o",
    "modulo": "m\u00f3dulo",
    "mudanca": "mudan\u00e7a",
    "navegacao": "navega\u00e7\u00e3o",
    "necessaria": "necess\u00e1ria",
    "necessario": "necess\u00e1rio",
    "necessarios": "necess\u00e1rios",
    "negacao": "nega\u00e7\u00e3o",
    "ninguem": "ningu\u00e9m",
    "niveis": "n\u00edveis",
    "nivel": "n\u00edvel",
    "notificacao": "notifica\u00e7\u00e3o",
    "numero": "n\u00famero",
    "numeros": "n\u00fameros",
    "obrigatoria": "obrigat\u00f3ria",
    "obrigatorias": "obrigat\u00f3rias",
    "obrigatorio": "obrigat\u00f3rio",
    "obrigatorios": "obrigat\u00f3rios",
    "observacao": "observa\u00e7\u00e3o",
    "observacoes": "observa\u00e7\u00f5es",
    "observaveis": "observ\u00e1veis",
    "ocorrencia": "ocorr\u00eancia",
    "ocorrencias": "ocorr\u00eancias",
    "opcao": "op\u00e7\u00e3o",
    "opcoes": "op\u00e7\u00f5es",
    "operacao": "opera\u00e7\u00e3o",
    "operacoes": "opera\u00e7\u00f5es",
    "orfao": "\u00f3rf\u00e3o",
    "orfaos": "\u00f3rf\u00e3os",
    "padroes": "padr\u00f5es",
    "pagina": "p\u00e1gina",
    "paginas": "p\u00e1ginas",
    "paineis": "pain\u00e9is",
    "pericia": "per\u00edcia",
    "periodicas": "peri\u00f3dicas",
    "permissao": "permiss\u00e3o",
    "permissoes": "permiss\u00f5es",
    "persistencia": "persist\u00eancia",
    "porem": "por\u00e9m",
    "portatil": "port\u00e1til",
    "portugues": "portugu\u00eas",
    "posicao": "posi\u00e7\u00e3o",
    "possiveis": "poss\u00edveis",
    "possivel": "poss\u00edvel",
    "preco": "pre\u00e7o",
    "prejuizo": "preju\u00edzo",
    "presenca": "presen\u00e7a",
    "presencas": "presen\u00e7as",
    "primario": "prim\u00e1rio",
    "principio": "princ\u00edpio",
    "principios": "princ\u00edpios",
    "priorizacao": "prioriza\u00e7\u00e3o",
    "privilegio": "privil\u00e9gio",
    "privilegios": "privil\u00e9gios",
    "procedencia": "proced\u00eancia",
    "producao": "produ\u00e7\u00e3o",
    "progressao": "progress\u00e3o",
    "promiscuas": "prom\u00edscuas",
    "promiscuo": "prom\u00edscuo",
    "proposito": "prop\u00f3sito",
    "propria": "pr\u00f3pria",
    "proprietario": "propriet\u00e1rio",
    "proprio": "pr\u00f3prio",
    "protecao": "prote\u00e7\u00e3o",
    "provavel": "prov\u00e1vel",
    "proxima": "pr\u00f3xima",
    "proximo": "pr\u00f3ximo",
    "publico": "p\u00fablico",
    "rapido": "r\u00e1pido",
    "rastreavel": "rastre\u00e1vel",
    "razao": "raz\u00e3o",
    "razoes": "raz\u00f5es",
    "recomendacao": "recomenda\u00e7\u00e3o",
    "reconstrucao": "reconstru\u00e7\u00e3o",
    "recuperavel": "recuper\u00e1vel",
    "redacao": "reda\u00e7\u00e3o",
    "reducao": "redu\u00e7\u00e3o",
    "referencias": "refer\u00eancias",
    "regiao": "regi\u00e3o",
    "regioes": "regi\u00f5es",
    "relacao": "rela\u00e7\u00e3o",
    "remocao": "remo\u00e7\u00e3o",
    "removivel": "remov\u00edvel",
    "repositorio": "reposit\u00f3rio",
    "repositorios": "reposit\u00f3rios",
    "representacao": "representa\u00e7\u00e3o",
    "resiliencia": "resili\u00eancia",
    "resolucao": "resolu\u00e7\u00e3o",
    "resolvivel": "resolv\u00edvel",
    "responsaveis": "respons\u00e1veis",
    "responsavel": "respons\u00e1vel",
    "restricao": "restri\u00e7\u00e3o",
    "retencao": "reten\u00e7\u00e3o",
    "retransmissoes": "retransmiss\u00f5es",
    "rotacao": "rota\u00e7\u00e3o",
    "rotulo": "r\u00f3tulo",
    "saida": "sa\u00edda",
    "sao": "s\u00e3o",
    "saudavel": "saud\u00e1vel",
    "secoes": "se\u00e7\u00f5es",
    "secundario": "secund\u00e1rio",
    "selecao": "sele\u00e7\u00e3o",
    "sensiveis": "sens\u00edveis",
    "sensivel": "sens\u00edvel",
    "sequencia": "sequ\u00eancia",
    "sera": "ser\u00e1",
    "serao": "ser\u00e3o",
    "servico": "servi\u00e7o",
    "sessao": "sess\u00e3o",
    "sessoes": "sess\u00f5es",
    "silencio": "sil\u00eancio",
    "simbolos": "s\u00edmbolos",
    "sitio": "s\u00edtio",
    "situacao": "situa\u00e7\u00e3o",
    "so": "s\u00f3",
    "sugestao": "sugest\u00e3o",
    "tambem": "tamb\u00e9m",
    "tao": "t\u00e3o",
    "tatica": "t\u00e1tica",
    "tecnico": "t\u00e9cnico",
    "tecnicos": "t\u00e9cnicos",
    "temporaria": "tempor\u00e1ria",
    "temporario": "tempor\u00e1rio",
    "temporarios": "tempor\u00e1rios",
    "tendencia": "tend\u00eancia",
    "territorio": "territ\u00f3rio",
    "titulo": "t\u00edtulo",
    "titulos": "t\u00edtulos",
    "traducao": "tradu\u00e7\u00e3o",
    "trajetoria": "trajet\u00f3ria",
    "transferencia": "transfer\u00eancia",
    "transito": "tr\u00e2nsito",
    "transparencia": "transpar\u00eancia",
    "tres": "tr\u00eas",
    "unica": "\u00fanica",
    "unico": "\u00fanico",
    "uteis": "\u00fateis",
    "util": "\u00fatil",
    "utilitario": "utilit\u00e1rio",
    "utilizavel": "utiliz\u00e1vel",
    "valido": "v\u00e1lido",
    "validos": "v\u00e1lidos",
    "variacao": "varia\u00e7\u00e3o",
    "variaveis": "vari\u00e1veis",
    "variavel": "vari\u00e1vel",
    "varios": "v\u00e1rios",
    "veiculo": "ve\u00edculo",
    "verificacao": "verifica\u00e7\u00e3o",
    "versoes": "vers\u00f5es",
    "vigilancia": "vigil\u00e2ncia",
    "violacao": "viola\u00e7\u00e3o",
    "visao": "vis\u00e3o",
    "visiveis": "vis\u00edveis",
    "visualizacao": "visualiza\u00e7\u00e3o",
    "voce": "voc\u00ea",
    "volatil": "vol\u00e1til",
    "vulneraveis": "vulner\u00e1veis",
    "vulneravel": "vulner\u00e1vel",
})
_CATALOGO_RE = re.compile(r"(?<![\w./-])(" + "|".join(sorted(_ACENTOS_DO_CATALOGO, key=len, reverse=True))
                          + r")(?![\w/-]|\.\w)", re.I)
_JA_ACENTUADAS = {}


def _com_acentos(texto):
    """A catalogue sentence with its accents. The catalogue is finite, so each one is worked out once."""
    pronta = _JA_ACENTUADAS.get(texto)
    if pronta is None:
        pronta = _CATALOGO_RE.sub(lambda m: _na_mesma_caixa(m.group(0), _ACENTOS_DO_CATALOGO), texto)
        if texto in INGLES or texto in PORTUGUES:
            _JA_ACENTUADAS[texto] = pronta
    return pronta


def _na_mesma_caixa(palavra, acentos):
    nova = acentos[palavra.lower()]
    if palavra.isupper() and len(palavra) > 1:
        return nova.upper()
    return nova[0].upper() + nova[1:] if palavra[0].isupper() else nova


def acentuar(texto, idioma=None):
    """Server prose with the accents of the Portuguese words; unchanged in English."""
    if not texto or (idioma or atual()) != PT:
        return texto

    return _ACENTOS_RE.sub(lambda m: _na_mesma_caixa(m.group(0), _ACENTOS), texto)


def traduzir_frase(texto, idioma=None):
    """Plain text (no HTML) through the catalogue, including by template; without a key, as it came."""
    if not texto:
        return texto
    return _no_catalogo(texto, idioma or atual()) or texto


def frase_com_dado(texto, idioma=None, lista=True):
    """
    Text of a capture that is either a sentence of the agent ("aceita de 192.0.2.7 na porta 80")
    or only what the host wrote (a file, a name): the sentence is translated, the rest stays.
    With lista=False a text joined by "; " is not looked up item by item: the probes never write one.
    """
    return _valor_no_idioma(texto, idioma or atual(), 0, lista)


def lang_html(idioma=None):
    """Value of the html lang attribute in the request language."""
    return "en" if (idioma or atual()) == EN else "pt-BR"


def traduzir_texto(texto, idioma=None):
    """Loose text (already escaped for HTML) through the catalogue; without a key, as it came."""
    return _troca(texto or "", idioma or atual()) or texto


def traduzir_html(pagina, idioma=None):
    """
    Replaces in the finished HTML, through the catalogue, each text node and each title,
    placeholder and aria-label that is entirely a key (edge spaces
    kept). Text and attributes inside code, pre, script, style,
    textarea, kbd and samp stay as they are: that is where collection data goes, which is never
    translated.
    """
    idioma = idioma or atual()
    pedacos = _PEDACOS_HTML.split(pagina or "")
    dentro = dict((nome, 0) for nome in _SEM_TRADUCAO)
    # [REV-040] The same text repeats in every row of a big table: it is looked up once.
    ja_traduzido, atributos_traduzidos = {}, {}

    def _troca_lembrada(texto):
        if texto not in ja_traduzido:
            ja_traduzido[texto] = _troca(texto, idioma)
        return ja_traduzido[texto]

    def _atributo_lembrado(a):
        if a.group(0) not in atributos_traduzidos:
            atributos_traduzidos[a.group(0)] = _atributo(a, idioma)
        return atributos_traduzidos[a.group(0)]
    for i, pedaco in enumerate(pedacos):
        if not pedaco:
            continue
        if i % 2:
            if pedaco.startswith("<!--"):
                continue
            if _BLOCO_INTEIRO.match(pedaco):
                pedacos[i] = _traduz_script(pedaco, idioma)
                continue
            m = _ABRE_FECHA.match(pedaco)
            if not m:
                continue
            nome = m.group(2).lower()
            if nome in dentro and not pedaco.rstrip().endswith("/>"):
                dentro[nome] = max(0, dentro[nome] + (-1 if m.group(1) else 1))
            # [AUD-196] A tag attribute inside (or opening) a data area stays as it came.
            if any(dentro.values()):
                continue
            if "title=" in pedaco or "placeholder=" in pedaco or "aria-label=" in pedaco:
                pedacos[i] = _ATRIBUTO.sub(_atributo_lembrado, pedaco)
            continue
        if any(dentro.values()):
            continue
        miolo = pedaco.strip()
        if not miolo:
            continue
        novo = _troca_lembrada(miolo)
        if novo is not None:
            ini = pedaco.index(miolo)
            pedacos[i] = pedaco[:ini] + novo + pedaco[ini + len(miolo):]
    return "".join(pedacos)


def seletor_de_idioma():
    """
    PT / EN links of the menu. They set the cookie and reload the same page, without
    losing the capture or the URL filters.
    """
    partes = []
    for codigo, rotulo in ((PT, "PT"), (EN, "EN")):
        marca = ("font-weight:bold;color:#fff" if atual() == codigo
                 else "color:#4ec9b0")
        partes.append(
            "<a href='#' class='navlink si-lang' data-lang='%s' style='%s' "
            "title='%s' onclick=\"document.cookie='%s=%s;path=/;samesite=strict';"
            # [AUD-079] The ?lang= of the URL beats the cookie: just reloading kept
            # the old language. Swaps the parameter, if any, and reloads.
            # [UX-043] window.URL: in the inline onclick the name URL resolves first
            # as document.URL (text), and the constructor without window broke the click.
            "var u=new window.URL(location.href);if(u.searchParams.has('lang'))"
            "{u.searchParams.set('lang','%s');location.href=u.toString();}"
            "else{location.reload();}return false;\">%s</a>"
            % (codigo, marca, t("Idioma da interface"), NOME_DO_COOKIE, codigo,
               codigo, rotulo))
    return "<span class='si-idiomas' style='margin-left:8px'>%s</span>" % (
        "<span style='color:#a0a0a0'>|</span>".join(partes))


# ------------------------------------------------------------------------------
# CATALOGO INGLES (texto base em portugues -> ingles)
# ------------------------------------------------------------------------------
INGLES = {
    "Afericao do cenario de teste":
        "Test scenario check",
    "rede (trafego TCP/UDP/DNS)":
        "network (TCP/UDP/DNS traffic)",
    "firewall (conexoes bloqueadas)":
        "firewall (blocked connections)",
    "disco (carga de E/S)":
        "disk (I/O load)",
    "processos (zumbi, binario apagado, caminho gravavel)":
        "processes (zombie, deleted binary, writable path)",
    "fanotify (falso EDR)":
        "fanotify (fake EDR)",
    "rootkit de kernel (modulo escondido)":
        "kernel rootkit (hidden module)",
    "sysinspector_demo_hide.ko nao encontrado. Compile-o a partir de tools/rootkit_demo do "
    "codigo-fonte (make) para o kernel deste host e copie para %s, ou informe o caminho em "
    "SI_ROOTKIT_KO":
        "sysinspector_demo_hide.ko not found. Build it from tools/rootkit_demo of the source code "
        "(make) for the kernel of this host and copy it to %s, or give the path in SI_ROOTKIT_KO",
    "insmod falhou (Secure Boot? modulo ja carregado?)":
        "insmod failed (Secure Boot? module already loaded?)",
    "Copiar a memoria antes de conter":
        "Copy the memory before containing",
    "%s com sinal de codigo em memoria (regiao gravavel e executavel, binario trocado em execucao, "
    "biblioteca fora de local confiavel ou processo oculto)":
        "%s with signs of code in memory (writable and executable region, binary replaced while "
        "running, library outside a trusted location or hidden process)",
    "Antes de isolar o host, encerrar esses processos ou reiniciar, faca a aquisicao da memoria "
    "deles: o que esta so em memoria se perde com o processo. Em programas com compilacao em tempo "
    "de execucao (navegadores, Java, Node.js) a regiao gravavel e executavel pode ser normal; "
    "confira o processo de cada item.":
        "Before isolating the host, ending these processes or restarting, acquire their memory: what is "
        "only in memory is lost with the process. In programs that compile at run time (browsers, Java, "
        "Node.js) the writable and executable region may be normal; check the process of each item.",
    "processo sem PID no achado":
        "process without a PID in the finding",
    "desligado (forensics.yara.enabled: false)":
        "disabled (forensics.yara.enabled: false)",
    "nenhuma regra .yar ou .yara em %s":
        "no .yar or .yara rule in %s",
    "pasta de regras ausente: %s":
        "rules folder missing: %s",
    "/etc/passwd ilegivel: %s":
        "/etc/passwd cannot be read: %s",
    "regiao":
        "region",
    "%d processo":
        "%d process",
    "%d processos":
        "%d processes",
    "%d motivo":
        "%d reason",
    "%d motivos":
        "%d reasons",
    "achados":
        "findings",
    "mineracao":
        "mining",
    "NAO DETECTADO":
        "NOT DETECTED",
    "conteiner":
        "container",
    "chave privada SSH de usuario":
        "private SSH key of a user",
    "chave privada SSH do host":
        "private SSH key of the host",
    "chaveiro privado do GnuPG":
        "private GnuPG keyring",
    "chaveiro do GNOME":
        "GNOME keyring",
    "banco de senhas do navegador":
        "password database of the browser",
    'commit_creds trocou o uid do processo. Acontece em todo sudo, su, programa setuid e '
    'servico que larga privilegio ao subir, e e a rotina do host. Por isso o sinal e so '
    'informativo: a troca para root sem sudo, su ou PAM entre os processos pais tem achado '
    'proprio (processo root sem mediador).':
        'commit_creds changed the uid of the process. It happens on every sudo, su, setuid program '
        'and service that drops privilege at startup, and it is the routine of the host. For that '
        'reason the signal is informational only: a switch to root without sudo, su or PAM among '
        'the parent processes has its own finding (root process without a mediator).',
    'Rodando via sudo. Rotina de elevacao administrativa por si so; o que pede atencao e a '
    'troca de uid sem sudo, su ou PAM entre os processos pais, que tem achado proprio '
    '(processo root sem mediador).':
        'Running through sudo. Administrative elevation routine by itself; what calls for '
        'attention is a uid change without sudo, su or PAM among the parent processes, which has '
        'its own finding (root process without a mediator).',
    "leitura %s ms (%s)":
        "read %s ms (%s)",
    "gravacao %s ms (%s)":
        "write %s ms (%s)",
    "Tempo medio de resposta durante a captura e numero de operacoes":
        "Average response time during the capture and number of operations",
    "Disco com tempo de resposta muito acima dos outros do mesmo tipo":
        "Disk with a response time far above the others of the same kind",
    "Processos parados a espera de um programa que inspeciona os arquivos abertos":
        "Processes stopped waiting for a program that inspects the opened files",
    "Programa comum que se apresenta com o nome de uma thread do kernel":
        "Ordinary program that shows itself with the name of a kernel thread",
    "Programa executado so da memoria, sem arquivo em disco":
        "Program run only from memory, with no file on disk",
    "Memoria de um programa que cresce entre capturas ate ele ser reiniciado":
        "Memory of a program that grows between captures until it is restarted",
    "Copia do executavel e da memoria do processo":
        "Copy of the executable and of the memory of the process",
    "o nome mostrado e falso: so o executavel diz o que esta rodando":
        "the name shown is false: only the executable says what is running",
    "Copia de /proc/<pid>/exe e da memoria do processo":
        "Copy of /proc/<pid>/exe and of the memory of the process",
    "nao ha arquivo em disco: a copia se perde com o fim do processo":
        "there is no file on disk: the copy is lost when the process ends",
    "Abertas antes da captura":
        "Open before the capture",
    "achado novo na captura de escalada: %s":
        "new finding in the escalation capture: %s",
    "o host reiniciou sem parada limpa do agente":
        "the host restarted without a clean stop of the agent",
    "carga de 5 min %s por CPU (limiar %s)":
        "5-minute load %s per CPU (threshold %s)",
    "/var com %s ocupado (limiar %s)":
        "/var %s full (threshold %s)",
    "/etc/ld.so.preload apareceu":
        "/etc/ld.so.preload appeared",
    "/etc/ld.so.preload alterado":
        "/etc/ld.so.preload changed",
    "Teto da cadeia atingido: o achado novo desta captura nao disparou outra.":
        "Chain limit reached: the new finding of this capture did not trigger another one.",
    "Captura de escalada %s de %s":
        "Escalation capture %s of %s",
    "%s s, disparada por: %s%s. Achados novos nesta captura: %s.":
        "%s s, triggered by: %s%s. New findings in this capture: %s.",
    "processo virou root sem sudo, su ou servico conhecido":
        "process became root without sudo, su or a known service",
    "programa executado de /tmp, /dev/shm ou /var/tmp":
        "program run from /tmp, /dev/shm or /var/tmp",
    "ferramenta de conta executada (useradd, usermod, ...)":
        "account tool run (useradd, usermod, ...)",
    "kexec_load (troca do kernel em execucao)":
        "kexec_load (change of the running kernel)",
    "programa executado":
        "program executed",
    "troca de credencial":
        "credential change",
    "modulo de kernel carregado":
        "kernel module loaded",
    "uso de bpf()":
        "use of bpf()",
    "troca de namespace":
        "namespace change",
    "montagem ou troca de raiz":
        "mount or root change",
    "socket passando a escutar":
        "socket starting to listen",
    "arquivo apagado ou renomeado":
        "file deleted or renamed",
    "conexao de saida":
        "outgoing connection",
    "conexao aceita":
        "accepted connection",
    "data de arquivo alterada":
        "file date changed",
    "arquivo especial criado":
        "special file created",
    "bit setuid ou setgid ligado":
        "setuid or setgid bit turned on",
    "io_uring ou userfaultfd criado":
        "io_uring or userfaultfd created",
    "consulta DNS":
        "DNS query",
    "nome do destino TLS (SNI)":
        "TLS destination name (SNI)",
    "decifrou a captura":
        "decrypted the capture",
    "observado no host":
        "observed on the host",
    "comando do painel":
        "panel command",
    "O cenario de teste (%s) terminou ha %s s: o agente o viu de %s a %s (%s). Artefatos que ele "
    "deixou ainda podem aparecer nesta captura.":
        "The test scenario (%s) ended %s s ago: the agent saw it from %s to %s (%s). Artifacts it left "
        "may still show in this capture.",
    "Espera o processo pai: PID %s": "Waiting for parent PID: %s",
    "Comando do pai: %s": "Parent command: %s",
    "... (cortado: %d de %d caracteres)": "... (cut: %d of %d characters)",
    "Usuario do pai: %s": "Parent user: %s",
    "O processo pai (PID %s) nao esta na arvore.": "The parent process (PID %s) is not in the tree.",
    "Falhas de rede: %d = %d drops + %d retransmits.": "Network issues: %d = %d drops + %d retransmits.",
    "O numero cobre este processo E todos os descendentes dele.":
        "The number covers this process AND all its descendants.",
    "Deste processo: %d drops, %d retransmits.":
        "Of this process: %d drops, %d retransmits.",
    "Dos descendentes: %d drops, %d retransmits.":
        "Of the descendants: %d drops, %d retransmits.",
    "Por isso o badge do pai pode ser maior que a soma visivel dos filhos que estao expandidos: os "
    "que ainda nao foram abertos tambem entram na conta.":
        "That is why the badge of the parent may be greater than the visible sum of the expanded "
        "children: those not opened yet also count.",
    "fora da base":
        "not in the base",
    "sem controle publicado":
        "no published control",
    "(pela tecnica-mae)":
        "(by the parent technique)",
    "(pelo artefato %s)":
        "(by the artifact %s)",
    "Nenhum arquivo com nome aberto.":
        "No named file open.",
    "%d registro(s) alem dos %d exibidos":
        "%d record(s) beyond the %d shown",
    "%d registro(s) acima do teto do agente, contados e nao guardados":
        "%d record(s) above the limit of the agent, counted and not kept",
    "I/O e arquivos de %d processo(s) somados":
        "I/O and files of %d process(es) added up",
    "%d arquivo(s) temporario(s) do banco do servidor sys-inspector desta maquina, contados e nao "
    "listados":
        "%d temporary file(s) of the database of the sys-inspector server on this machine, counted and "
        "not listed",
    "presente em TODAS as %d capturas":
        "present in ALL %d captures",
    "sem desfecho ainda":
        "no outcome yet",
    "%d de %d capturas":
        "%d of %d captures",
    "%d de %d capturas; cada captura levou %d s":
        "%d of %d captures; each capture took %d s",
    "%d de %d capturas; %d puladas pela carga do host":
        "%d of %d captures; %d skipped because of the host load",
    "aceita de %s na porta %d":
        "accepted from %s on port %d",
    "token cobre o digest %s, genTime %s; assinatura da TSA conferida contra o ca_cert":
        "the token covers the digest %s, genTime %s; TSA signature checked against the ca_cert",
    "token cobre o digest %s, genTime %s; assinatura da TSA nao conferida (sem ca_cert)":
        "the token covers the digest %s, genTime %s; TSA signature not checked (no ca_cert)",
    "token cobre o digest %s, genTime %s; assinatura da TSA nao conferida (sem openssl)":
        "the token covers the digest %s, genTime %s; TSA signature not checked (no openssl)",
    "token cobre o digest %s, genTime %s; openssl falhou: %s":
        "the token covers the digest %s, genTime %s; openssl failed: %s",
    "assinatura da TSA recusada pelo openssl: %s":
        "TSA signature refused by openssl: %s",
    # [F-852] States and problems of the custody check, shown only when something went wrong.
    '%d cenarios pendentes ou em andamento:':
        '%d scenarios waiting or running:',
    'sem custodia':
        'no custody record',
    'captura sem registro de custodia':
        'capture without a custody record',
    'falha ao decifrar':
        'decryption failed',
    'nao conferido (sem a chave do analista)':
        'not checked (without the key of the analyst)',
    'o conteudo nao corresponde ao digest registrado':
        'the content does not match the recorded digest',
    'cadeia reiniciada':
        'chain restarted',
    'a captura declara inicio de cadeia, mas o servidor ja guarda capturas anteriores deste agente':
        'the capture declares the start of a chain, but the server already keeps earlier captures of this agent',
    'anterior nao guardada aqui':
        'previous one not kept here',
    'a captura anterior deste agente nao esta no servidor':
        'the previous capture of this agent is not on the server',
    'o elo nao aponta para a captura anterior guardada (captura perdida ou fora de ordem)':
        'the link does not point to the previous stored capture (capture lost or out of order)',
    'trocada sem declaracao':
        'changed without a declaration',
    'a chave do agente mudou sem evento de criacao':
        'the key of the agent changed without a creation event',
    'a assinatura do agente nao confere com o registro':
        'the signature of the agent does not match the record',
    'nao conferida: o servidor nao tem a chave publica do agente, so a impressao digital':
        'not checked: the server does not have the public key of the agent, only the fingerprint',
    'sem carimbo de tempo externo':
        'no external timestamp',
    'carimbo pedido a %s, ainda sem resposta':
        'timestamp requested from %s, no answer yet',
    'TSA recusou o pedido (PKIStatus %d)':
        'the TSA refused the request (PKIStatus %d)',
    'o token da TSA nao cobre o digest pedido':
        'the token of the TSA does not cover the requested digest',
    'o token da TSA nao traz o nonce do pedido':
        'the token of the TSA does not bring the nonce of the request',
    'URL da TSA recusada':
        'TSA URL refused',
    'falha ao medir: %s':
        'measurement failed: %s',
    '%d coletor(es) concluido(s), cada um com o desfecho registrado':
        '%d collector(s) completed, each one with its outcome recorded',
    'o digest a carimbar precisa ter 32 bytes (SHA-256)':
        'the digest to timestamp must have 32 bytes (SHA-256)',
    'DER truncado':
        'truncated DER',
    'comprimento DER invalido':
        'invalid DER length',
    'token sem SignedData':
        'token without SignedData',
    'SignedData incompleto':
        'incomplete SignedData',
    'o token nao traz TSTInfo':
        'the token does not bring TSTInfo',
    'eContent fora do formato DER esperado':
        'eContent outside the expected DER format',
    'TSTInfo incompleto':
        'incomplete TSTInfo',
    'messageImprint fora do formato DER esperado':
        'messageImprint outside the expected DER format',
    'messageImprint incompleto':
        'incomplete messageImprint',
    'algoritmo do messageImprint ausente':
        'messageImprint algorithm missing',
    'genTime fora do formato DER esperado':
        'genTime outside the expected DER format',
    'resposta nao e um TimeStampResp':
        'the answer is not a TimeStampResp',
    'resposta vazia':
        'empty answer',
    'PKIStatusInfo sem status':
        'PKIStatusInfo without a status',
    'resposta com tipo %s':
        'answer with type %s',
    'resposta maior que %d bytes':
        'answer larger than %d bytes',
    "o token nao cobre o registro desta captura":
        "the token does not cover the record of this capture",
    "token ilegivel: %s":
        "unreadable token: %s",
    "carimbo nao obtido: %s":
        "timestamp not obtained: %s",
    "Controles e resposta:":
        "Controls and response:",
    '%s: %d achado(s) na ultima captura':
        '%s: %d finding(s) in the latest capture',
    'Outros enderecos deste host':
        'Other addresses of this host',
    '%d arquivo(s) temporario(s) do banco do servidor sys-inspector desta maquina, contados e nao listados.':
        '%d temporary file(s) of the database of the sys-inspector server on this machine, counted and not listed.',
    'manter e documentar a historia cronologica do vestigio':
        'keep and document the chronological history of the trace',
    'entender o que se defende: engenharia de seguranca e analise de vulnerabilidade, ameaca e risco dos sistemas':
        'understand what is defended: security engineering and analysis of vulnerability, threat and risk of the systems',
    'aumentar o custo da exploracao, em geral antes de o sistema entrar em operacao':
        'raise the cost of exploitation, usually before the system goes into operation',
    'identificar acesso do adversario ou atividade nao autorizada':
        'identify adversary access or unauthorized activity',
    'criar barreiras logicas ou fisicas que reduzem as chances de novos acessos':
        'create logical or physical barriers that reduce the chances of further access',
    'oferecer ao atacante um ambiente observado ou controlado':
        'offer the attacker an observed or controlled environment',
    'remover o adversario da rede ou do sistema':
        'remove the adversary from the network or the system',
    'devolver o sistema a um estado melhor':
        'return the system to a better state',
    'a base nao cita esta tecnica':
        'the base does not mention this technique',
    'a base cita a tecnica sem controle ligado':
        'the base mentions the technique without a linked control',
    'sem controle do SP 800-53 para esta tecnica, logo sem caminho ao CSF 2.0':
        'no SP 800-53 control for this technique, so no path to CSF 2.0',
    'nao avaliado: depende do SP 800-53 e do NIST OLIR':
        'not evaluated: depends on SP 800-53 and NIST OLIR',
    'o SP 800-53 cita a tecnica sem controle ligado, logo sem caminho ao CSF 2.0':
        'SP 800-53 mentions the technique without a linked control, so no path to CSF 2.0',
    'nenhuma subcategoria ligada aos controles':
        'no subcategory linked to the controls',
    '%d subcategoria(s) do CSF 2.0, %d item(ns) da ISO/IEC 27001:2022, %d requisito(s) do PCI DSS':
        '%d CSF 2.0 subcategory(ies), %d ISO/IEC 27001:2022 item(s), %d PCI DSS requirement(s)',
    'Tabela com as %d capturas mais recentes de %d; a serie acima foi conferida inteira.':
        'Table with the %d most recent captures of %d; the series above was checked in full.',
    'maquina de referencia':
        'reference machine',
    'CPU media':
        'Average CPU',
    'Acao sem descricao nesta versao.':
        'Action without a description in this version.',
    ': conteudo de %s, %s, SHA-256 %s. %s':
        ': content of %s, %s, SHA-256 %s. %s',
    'Se a TSA recusar o pedido ou nao responder, a captura fica guardada do mesmo jeito, mas sem o carimbo, e o '
    'pedido nao se repete. Servico publico tem limite de pedidos e nao garante resposta. Se todas as capturas '
    'precisam do carimbo, sem falhas, contrate um servico ou mantenha o seu.':
        'If the TSA refuses the request or does not answer, the capture is kept all the same, but without the '
        'timestamp, and the request is not repeated. A public service limits the requests and does not guarantee an '
        'answer. If every capture needs the timestamp, without failures, contract a service or run your own.',
    "provisionamento":
        "provisioning",
    "na fila: %s; a mais antiga ha %s":
        "queued: %s; the oldest one for %s",
    "em dia":
        "up to date",
    "perdidas antes da entrega: %s":
        "lost before delivery: %s",
    "Entrega das capturas":
        "Capture delivery",
    "%d captura(s) perdida(s) no agente antes da entrega. O registro assinado chegou e o elo "
    "confere; o conteudo nao existe mais.":
        "%d capture(s) lost on the agent before delivery. The signed record arrived and the link "
        "checks; the content no longer exists.",
    "%s: %d captura(s) perdida(s) no agente antes da entrega; o registro assinado chegou e o elo "
    "confere.":
        "%s: %d capture(s) lost on the agent before delivery; the signed record arrived and the "
        "link checks.",
    "A captura foi perdida no agente antes da entrega: o conteudo nunca chegou. O registro "
    "assinado e o resumo dos achados estao na cadeia de custodia.":
        "The capture was lost on the agent before delivery: its content never arrived. The "
        "signed record and the findings summary are in the chain of custody.",
    "perdida no agente":
        "lost on the agent",
    "perdida no agente: fila cheia":
        "lost on the agent: queue full",
    "perdida no agente: pouco disco livre":
        "lost on the agent: low free disk",
    "perdida no agente: teto de capturas da versao 2.0.3 ou anterior":
        "lost on the agent: capture ceiling of version 2.0.3 or older",
    "perdida no agente antes da entrega":
        "lost on the agent before delivery",
    "Captura mais antiga a entregar, ha":
        "Oldest capture waiting for delivery, age",
    "Capturas perdidas antes da entrega":
        "Captures lost before delivery",
    # [AUD-225] Hosts screen: cadence, agent state, importance tags and the
    # SCAP content requirement on /capabilities.
    "ha %s": "%s ago",
    "em %s": "in %s",
    "atrasado %s": "late %s",
    "ciclo %ss": "cycle %ss",
    "falou ha %s": "talked %s ago",
    "conteudo SCAP": "SCAP content",
    "baixa": "low",
    "media": "medium",
    "alta": "high",
    "critica": "critical",
    "Tempo ligado": "Uptime",
    # Menu e moldura
    "Hosts": "Hosts",
    "Linha do tempo": "Timeline",
    "Capturas / Coletas": "Captures / Collections",
    "Fila": "Queue",
    "Registro de comandos": "Command log",
    "Cenarios": "Scenarios",
    "Capacidades": "Capabilities",
    "Fontes": "Sources",
    "Retencao": "Retention",
    "Agente ocioso": "Idle agent",
    "vitais e escalada": "vitals and escalation",
    "Vitais, alarmes de arquivo, rede e escalada deste agente":
        "Vitals, file alarms, network and escalation of this agent",
    "Ajustes da escalada gravados: o agente aplica no proximo check-in.":
        "Escalation settings saved: the agent applies them on the next check-in.",
    "Sugestoes dispensadas.": "Suggestions dismissed.",
    "Retencao: pedido aplicado; ver o resultado no log do servidor e os numeros abaixo.":
        "Retention: request applied; see the result in the server log and the numbers below.",
    "Vitais do host e saude do agente": "Host vitals and agent health",
    "Alarmes de arquivo": "File alarms",
    "Rede (contadores do kernel)": "Network (kernel counters)",
    "Sugestoes de captura": "Capture suggestions",
    "Escalada deste agente": "Escalation of this agent",
    "Pedir captura agora": "Request a capture now",
    "Dispensar sugestoes": "Dismiss suggestions",
    "Gravar ajustes deste agente": "Save this agent's settings",
    "definido para este agente": "set for this agent",
    "vem do config.yaml do agente": "comes from the agent's config.yaml",
    "usar o global": "use the global value",
    "Capturas completas": "Full captures",
    "Capturas de escalada": "Escalation captures",
    "Relogio nao medido (sem chrony) em:": "Clock not measured (no chrony) on:",
    "A ordem entre eventos de hosts diferentes pode estar errada por esse desvio.":
        "The order between events of different hosts may be wrong by that offset.",
    "arquivo vigiado apareceu ou sumiu": "watched file appeared or vanished",
    "arquivo vigiado mudou": "watched file changed",
    "sugestao(oes) de captura": "capture suggestion(s)",
    "heartbeat ha %s": "heartbeat %s ago",
    "observado em": "observed at",
    "Cobertura ATT&CK": "ATT&CK coverage",
    "dias": "days", "no total": "in total", "por agente": "per agent", "ou": "or",
    "sem limite": "no limit", "nao informado": "not informed",
    "Para que serve: controlar quanto do banco do servidor cada tipo de captura ocupa, e quando o conteudo antigo sai.":
        "What it is for: control how much of the server database each capture type takes, and when old content leaves.",
    "Quando usar: o banco cresce mais que o disco aguenta, ou uma investigacao terminou e o conteudo dela nao precisa mais ficar.":
        "When to use it: the database grows beyond what the disk holds, or an investigation ended and its content no longer needs to stay.",
    "Lapide: o conteudo pesado da captura sai; o digest, a assinatura e o carimbo ficam, e a cadeia de custodia continua conferivel.":
        "Tombstone: the heavy content of the capture leaves; the digest, the signature and the stamp stay, and the custody chain stays verifiable.",
    "Limpeza manual: com N dias, sai o que tem mais de N dias; com o campo vazio, valem os limites do tipo (idade, total e por agente).":
        "Manual cleanup: with N days, what is older than N days leaves; with the field empty, the limits of the type apply (age, total and per agent).",
    "sem heartbeat": "no heartbeat",
    "Capturas de cenario de teste": "Test scenario captures",
    "Heartbeats do agente ocioso": "Idle agent heartbeats",
    "automatico ligado": "automatic on",
    "automatico desligado": "automatic off",
    "ligar o automatico": "turn automatic on",
    "desligar o automatico": "turn automatic off",
    "Limpeza manual": "Manual cleanup",
    "Idioma da interface": "Interface language",
    "Voltar": "Back",
    # Feedback messages of the actions
    "Pedido enfileirado: o agente executa no proximo check-in.":
        "Request queued: the agent runs it on its next check-in.",
    "Pedido recusado: ja existe um igual em andamento para este agente, ou o "
    "comando nao e permitido.":
        "Request refused: an identical one is already in progress for this "
        "agent, or the command is not allowed.",
    "Pedido cancelado.": "Request cancelled.",
    "Pedidos que aguardavam foram cancelados.": "Waiting requests were cancelled.",
    "Prioridade alterada.": "Priority changed.",
    "A acao falhou no servidor: ver o log do servidor.":
        "The action failed on the server: see the server log.",
    "Nova cadencia enfileirada: o agente aplica no proximo check-in e grava no "
    "config.yaml dele.":
        "New cadence queued: the agent applies it on its next check-in and "
        "writes it to its config.yaml.",
    "Cadencia recusada: capture_every precisa ser 0 ou de 60 a 604800 segundos.":
        "Cadence refused: capture_every must be 0 or 60 to 604800 seconds.",
    # Paginas de erro
    "Erro": "Error",
    "Codigo HTTP": "HTTP status",
    "Esta acao so e aceita pelos botoes do painel (POST). Abrir o endereco dela "
    "numa aba nao enfileira nada.":
        "This action is only accepted from the panel buttons (POST). Opening "
        "its address in a tab queues nothing.",
    "Acao recusada: o pedido nao saiu deste painel.":
        "Action refused: the request did not come from this panel.",
    "Identificador invalido.": "Invalid identifier.",
    "Agente nao encontrado, ou nenhuma captura recebida dele ainda.":
        "Agent not found, or no capture received from it yet.",
    "A captura pedida nao existe para este host.":
        "The requested capture does not exist for this host.",
    "A captura foi expurgada: o conteudo saiu do banco, e a linha e o resumo continuam na "
    "cadeia de custodia.":
        "The capture was purged: its content left the database, and its row and summary stay in "
        "the chain of custody.",
    "A captura existe, mas nao pode ser decifrada com a chave deste servidor. O motivo esta "
    "no log do servidor.":
        "The capture exists, but it could not be decrypted with this server key. The reason is in "
        "the server log.",
    "A captura existe, mas o relatorio dela nao pode ser gerado. O motivo esta no log do "
    "servidor.":
        "The capture exists, but its report could not be generated. The reason is in the server "
        "log.",
    "A sessao continua aberta: a saida e pelo botao abaixo, ou pelo botao Sair da tela Conta.":
        "The session is still open: leave with the button below, or with the Sign out button of "
        "the Account screen.",
    "A sessao tinha vencido e o pedido nao foi executado: repita a acao.":
        "The session had expired and the request was not carried out: repeat the action.",
    "Etiquetas recusadas: um campo preenchido tem caracteres nao aceitos. Nada foi gravado; "
    "os valores anteriores continuam.":
        "Labels refused: a filled field has characters that are not accepted. Nothing was saved; "
        "the previous values stay.",
    "Ajustes recusados: um campo preenchido esta fora da faixa aceita. Nada foi gravado; os "
    "valores anteriores continuam.":
        "Settings refused: a filled field is out of the accepted range. Nothing was saved; the "
        "previous values stay.",
    "Token sem agente serve so para registrar agente novo. Para reinstalar um agente que ja "
    "tem certificado ativo, informe o uuid dele.":
        "A token without an agent serves only to enroll a new agent. To reinstall an agent that "
        "already has an active certificate, give its uuid.",
    "Cenario de teste desligado neste agente (daemon.allow_scenarios: false no config.yaml do "
    "agente)":
        "Test scenario disabled on this agent (daemon.allow_scenarios: false in the agent "
        "config.yaml)",
    "Regra de sudo/doas executa comando de caminho inseguro":
        "sudo/doas rule runs a command from an unsafe path",
    "Regra de sudo/doas sem senha e sem restricao de comando":
        "Passwordless sudo/doas rule without command restriction",
    "Arquivo de regra de privilegio com atributos suspeitos":
        "Privilege rule file with suspicious attributes",
    "Regras de privilegio inventariadas":
        "Privilege rules inventoried",
    "Arquivos de inicializacao do shell inventariados":
        "Shell startup files inventoried",
    "Arquivo imutavel em diretorio gravavel":
        "Immutable file in a writable directory",
    "ld.so.preload presente":
        "ld.so.preload is present",
    "Unidade do systemd executa de caminho inseguro":
        "systemd unit executes from an unsafe path",
    "Unidade do systemd com atributos suspeitos":
        "systemd unit with suspicious attributes",
    "Unidades locais do systemd inventariadas":
        "Local systemd units inventoried",
    "Tarefa agendada executa de caminho inseguro":
        "Scheduled task runs from an unsafe path",
    "Tarefa agendada com atributos suspeitos":
        "Scheduled task with suspicious attributes",
    "Tarefas agendadas inventariadas":
        "Scheduled tasks inventoried",
    "Script de inicializacao referencia caminho inseguro":
        "Startup script references an unsafe path",
    "Script de inicializacao modificado recentemente":
        "Startup script recently modified",
    "Configuracao de carga automatica de modulo do kernel alterada":
        "Kernel module autoload configuration changed",
    "Regra do udev executa programa":
        "udev rule executes a program",
    "Configuracao do PAM referencia caminho inseguro":
        "PAM configuration references an unsafe path",
    "Configuracao do PAM modificada recentemente":
        "PAM configuration recently modified",
    "authorized_keys do SSH modificado recentemente":
        "SSH authorized_keys recently modified",
    "Chaves autorizadas do SSH presentes":
        "SSH authorized keys present",
    "Arquivo de inicializacao do shell de %s referencia caminho inseguro":
        "Shell startup file of %s references an unsafe path",
    "Arquivo de inicializacao do shell referencia caminho inseguro":
        "Shell startup file references an unsafe path",
    "Arquivo de inicializacao do shell de %s modificado recentemente":
        "Shell startup file of %s recently modified",
    "Arquivo de inicializacao do shell modificado recentemente":
        "Shell startup file recently modified",
    "Arquivo de %s e um link simbolico (nao seguido)":
        "File of %s is a symbolic link (not followed)",
    "a serie comeca antes deste banco: o primeiro registro aponta para a captura %s, que nao "
    "esta no servidor":
        "the series starts before this database: the first record points to capture %s, which is "
        "not on the server",
    "O sys-inspector-feeds.timer nao esta ligado neste servidor (estado: %s): as bases nao se "
    "atualizam sozinhas. Para ligar: sudo systemctl enable --now sys-inspector-feeds.timer":
        "sys-inspector-feeds.timer is not enabled on this server (state: %s): the bases are not "
        "updated on their own. To enable it: sudo systemctl enable --now "
        "sys-inspector-feeds.timer",
    "Nao foi possivel consultar o sys-inspector-feeds.timer; confira com: systemctl "
    "is-enabled sys-inspector-feeds.timer":
        "Could not query sys-inspector-feeds.timer; check with: systemctl is-enabled "
        "sys-inspector-feeds.timer",
    "%d de %d avaliadas":
        "%d of %d evaluated",
    "O perfil administrador permite: tudo, inclusive usuarios, certificados e acoes de risco.":
        "The administrator profile allows: everything, including users, certificates and risky "
        "actions.",
    "O perfil analista permite: telas, relatorios e pedidos aos agentes.":
        "The analyst profile allows: screens, reports and requests to the agents.",
    "O perfil auditor permite: leitura das telas e do registro de acessos.":
        "The auditor profile allows: reading the screens and the access record.",
    "administrador":
        "administrator",
    "analista":
        "analyst",
    "tornar administrador":
        "make administrator",
    "tornar analista":
        "make analyst",
    "tornar auditor":
        "make auditor",
    "desativar":
        "disable",
    "reativar":
        "re-enable",
    "nova senha":
        "new password",
    "desligar 2o fator":
        "turn off 2nd factor",
    "revogar tokens da API":
        "revoke API tokens",
    "encerrar sessoes":
        "end sessions",
    "Senha atual errada.":
        "Wrong current password.",
    "Codigo errado.":
        "Wrong code.",
    "O segundo fator ja esta ligado; desligue-o antes de gerar outro.":
        "The second factor is already on; turn it off before generating another.",
    "A tela estava desatualizada: o perfil de %s ja tinha mudado; nada foi alterado.":
        "The screen was out of date: the profile of %s had already changed; nothing was changed.",
    "O usuario %s ja tem esse perfil; nada foi alterado.":
        "User %s already has that profile; nothing was changed.",
    "Perfil de %s: %s -> %s; as sessoes abertas do usuario foram encerradas.":
        "Profile of %s: %s -> %s; the user's open sessions were ended.",
    "Conta desativada.":
        "Account disabled.",
    "Conta reativada.":
        "Account re-enabled.",
    "Segundo fator desligado.":
        "Second factor turned off.",
    "cadencia gravada em %s: capture_every=%ss, idle_mode=%s":
        "cadence written to %s: capture_every=%ss, idle_mode=%s",
    "Pede uma captura agora; o agente executa no proximo check-in":
        "Requests a capture now; the agent runs it at the next check-in",
    "capturar agora":
        "capture now",
    "cadencia":
        "cadence",
    "Pagina nao encontrada.": "Page not found.",
    "Nenhuma captura deste agente ainda.": "No captures from this agent yet.",
    "Agente nao encontrado.": "Agent not found.",
    "Informe as duas capturas a comparar.": "Give the two captures to compare.",
    "Captura nao encontrada para este agente.": "Capture not found for this agent.",
    "Captura nao encontrada, ou nao foi possivel decifra-la.":
        "Capture not found, or it could not be decrypted.",
    "Processo nao encontrado nesta captura.": "Process not found in this capture.",
    "PID ou captura invalidos.": "Invalid PID or capture.",
    "Este painel exige usuario e senha.": "This panel requires a user and password.",
    # Manager
    "Hostname / UUID": "Hostname / UUID",
    "Severidade": "Severity",
    "Proxima / cadencia": "Next / cadence",
    "Status do agente": "Agent status",
    "agente(s)": "agent(s)",
    "Detalhe de todos os processos": "Detail of all processes",
    # Cadencia
    "Cadencia de captura": "Capture cadence",
    "cadencia nao informada pelo agente": "cadence not reported by the agent",
    "captura a cada ciclo (modo ocioso desligado)":
        "captures every cycle (idle mode off)",
    "so por pedido (cadencia desligada)": "on request only (cadence off)",
    "captura a cada": "captures every",
    "Captura a cada (segundos, 0 ou 60 a 604800)":
        "Capture every (seconds, 0 or 60 to 604800)",
    "Modo ocioso": "Idle mode",
    "manter como esta": "keep as is",
    "ligado": "on",
    "desligado": "off",
    "aplicar a todos os agentes": "apply to all agents",
    "enfileirar": "queue",
    "Com o modo ocioso ligado, o agente so conversa com o servidor a cada ciclo e "
    "faz a captura pesada na cadencia abaixo (0 desliga: so por pedido). Com ele "
    "desligado, captura a cada ciclo e a cadencia nao se aplica. O agente valida "
    "o pedido, grava daemon.capture_every e daemon.idle_mode no proprio "
    "config.yaml e rele a configuracao; o desfecho aparece no Registro de "
    "comandos.":
        "With idle mode on, the agent only talks to the server each cycle and "
        "runs the heavy capture at the cadence below (0 turns it off: on request "
        "only). With it off, it captures every cycle and the cadence does not "
        "apply. The agent validates the request, writes daemon.capture_every and "
        "daemon.idle_mode to its own config.yaml and reloads the configuration; "
        "the outcome shows in the Command log.",
    "Ver e mudar a cadencia de captura deste agente":
        "See and change the capture cadence of this agent",
    # Relatorio executivo
    "Relatorio executivo": "Executive report",
    "Relatorio executivo desta captura": "Executive report of this capture",
    "Host": "Host",
    "Captura": "Capture",
    "Gerado por": "Generated by",
    "Situacao do host nesta captura": "Host status in this capture",
    "Acao imediata: ha achado critico.": "Immediate action: there is a critical finding.",
    "Investigar hoje: ha achado de severidade alta.":
        "Investigate today: there is a high severity finding.",
    "Acompanhar: ha achados de severidade media.":
        "Follow up: there are medium severity findings.",
    "Sem achado que peca acao nesta captura.":
        "No finding that calls for action in this capture.",
    "Achados por severidade": "Findings by severity",
    "O que pede acao": "What calls for action",
    "Achado": "Finding",
    "O que fazer": "What to do",
    "O que a acao destroi": "What the action destroys",
    "sem recomendacao registrada no achado": "no recommendation recorded in the finding",
    "e mais %d achado(s) no relatorio tecnico.":
        "and %d more finding(s) in the technical report.",
    "Antes de conter": "Before containment",
    "O host pede aquisicao de memoria antes de qualquer acao de contencao.":
        "The host calls for memory acquisition before any containment action.",
    "Integridade da captura": "Capture integrity",
    "Assinatura e encadeamento conferidos na gravacao.":
        "Signature and chain checked when stored.",
    "A conferencia da custodia apontou problema: ver o relatorio tecnico.":
        "The custody check reported a problem: see the technical report.",
    "Captura gravada sem registro de custodia.":
        "Capture stored without a custody record.",
    "Custodia nao conferida na gravacao desta captura.":
        "Custody not checked when this capture was stored.",
    "O que nao foi medido": "What was not measured",
    "Todos os coletores concluiram.": "All collectors finished.",
    "Desfecho dos coletores nao registrado nesta captura.":
        "Collector outcome not recorded in this capture.",
    "coletor(es) nao concluiram; a ausencia de achado deles nao significa nada "
    "encontrado:":
        "collector(s) did not finish; the absence of findings from them does not "
        "mean nothing was found:",
    "Captura feita com o cenario de teste em execucao: os achados misturam "
    "artefatos plantados pelo teste com o que mais acontecia no host.":
        "Capture taken with the test scenario running: the findings mix "
        "artifacts planted by the test with whatever else was happening on the "
        "host.",
    "Relatorio tecnico": "Technical report",
    "Captura disparada por escalada": "Capture triggered by escalation",
    "Imprimir / PDF": "Print / PDF",
    # 2026-12-04: labels, Health screen.
    "Ambiente": "Environment",
    "Criticidade": "Criticality",
    "Dono": "Owner",
    "Etiquetas": "Labels",
    "Gravar": "Save",
    "Sair": "Sign out",
    "Letras, numeros, espaco e . _ @ -, ate 40 caracteres. Campo vazio remove a etiqueta.":
        "Letters, digits, space and . _ @ -, up to 40 characters. An empty field removes "
        "the label.",
    "Voltar para Hosts": "Back to Hosts",
    "limpar filtro": "clear filter",
    "todos": "all",
    "Etiquetas gravadas.": "Labels saved.",
    "Saude": "Health",
    "Saude do servidor": "Server health",
    "As mesmas metricas saem em /metrics, no formato do Prometheus (lido tambem pelo "
    "OpenTelemetry Collector), com um token da tela Conta no cabecalho Authorization: "
    "Bearer.":
        "The same metrics are served at /metrics in Prometheus format (also read by the "
        "OpenTelemetry Collector), with a token from the Account screen in the "
        "Authorization: Bearer header.",
    "Metrica": "Metric",
    "Rotulos": "Labels",
    "Valor": "Value",
    "Descricao": "Description",
    # [UX-034] Severity with the names of the criticality filter.
    "Critica": "Critical",
    "Alta": "High",
    "Media": "Medium",
    "Baixa": "Low",
    "Nenhum host tem etiquetas ainda: cadastre pelo icone de etiqueta na linha do host "
    "(coluna Hostname / UUID).":
        "No host has labels yet: add them with the label icon on the host row "
        "(Hostname / UUID column).",
    "Host(s):": "Host(s):",
    "nao identificado": "not identified",
    "todos os hosts": "all hosts",
    "todas": "all",
    "Busca": "Search",
    "comando, caminho, usuario": "command, path, user",
    "Filtrar": "Filter",
    "Pagina": "Page",
    "de": "of",
    "linhas": "rows",
    "capturas": "captures",
    "pior severidade:": "worst severity:",
    "ultima captura": "latest capture",
    "calendario deste host": "calendar of this host",
    "linha do tempo deste host": "timeline of this host",
    "Hosts neste mes": "Hosts this month",
    "Hosts no mes": "Hosts this month",
    "Calendario do mes": "Month calendar",
    "Todos os hosts": "All hosts",
    "Abrir": "Open",
    "Importancia": "Importance",
    "Status": "Status",
    "Todos": "All",
    "Ativos": "Active",
    "Mudos": "Silent",
    "Todas": "All",
    "Alta+": "High+",
    "Media+": "Medium+",
    "Com achados": "With findings",
    "Severidade dos achados": "Findings severity",
    "Etiquetas do host:": "Host labels:",
    "hostname, IP ou FQDN": "hostname, IP or FQDN",
    "+ etiqueta": "+ label",
    "etiquetas": "labels",
    "Ultimo contato (hora local)": "Last contact (local time)",
    "Ha quanto tempo": "How long ago",
    "sem achados": "no findings",
    "nao informada": "not reported",
    "nao medido": "not measured",
    "Ultimo contato por host": "Last contact per host",
    "Estado": "State",
    "Ultimo contato": "Last contact",
    "Nenhum agente registrado.": "No agent registered.",
    "Metricas tecnicas (/metrics)": "Technical metrics (/metrics)",
    "Servidor": "Server",
    "no ar ha": "up for",
    "Agentes": "Agents",
    "ativos": "active",
    "mudos": "silent",
    "Achados (ultima captura de cada host)": "Findings (latest capture of each host)",
    "Capturas guardadas": "Stored captures",
    "fila de ingestao": "ingest queue",
    "pendentes": "pending",
    "com falha": "failed",
    "esgotadas": "exhausted",
    "Muitas tentativas deste endereco. Espere um minuto e tente de novo.":
        "Too many attempts from this address. Wait one minute and try again.",
    "limite de tentativas do endereco": "limit of attempts of the address",
    "muitas senhas erradas para este usuario: respostas atrasadas":
        "many wrong passwords for this user: answers delayed",
    "token compartilhado; o agente tem certificado valido": "shared token; the agent has a valid certificate",
    "travada para %d endereco(s)": "locked for %d address(es)",
    "o servidor tem a chave e nao conseguiu decifrar a captura (pacote corrompido ou adulterado, ou chave publica "
    "do agente diferente da do servidor)":
        "the server has the key and could not decrypt the capture (package corrupted or tampered with, or public key "
        "of the agent different from the one of the server)",
    "%d sem gravar, com as tentativas esgotadas": "%d not stored, all attempts used",
    "%d gravadas, com etapa pendente e as tentativas esgotadas":
        "%d stored, with a step pending and all attempts used",
    "a entrega trouxe campos com tipo invalido, que foram ignorados":
        "the delivery had fields of the wrong type, which were ignored",
    "SIEM": "SIEM",
    "eventos enviados": "events sent",
    "erros": "errors",
    "descartados": "dropped",
    "Banco": "Database",
    "livre no disco": "free on disk",
    "agente ativo": "agent active",
    "agente mudo": "agent silent",
    # Screens of the idle agent, retention, scenarios and coverage
    "Automatico": "Automatic",
    "Banco local": "Local database",
    "Boot do host": "Host boot",
    "Carga (1, 5, 15 min)": "Load (1, 5, 15 min)",
    "Descritores abertos do agente": "Agent open descriptors",
    "Detectada por": "Detected by",
    "Disco": "Disk",
    "Exercitada pelo cenario": "Exercised by the scenario",
    "Falhas de entrega seguidas": "Consecutive delivery failures",
    "Fila local nao entregue": "Local queue not delivered",
    "Heartbeats nao entram na cadeia e saem por linha. A limpeza automatica das capturas vem "
    "desligada: apagar evidencia sozinho nao e decisao de software.":
        "Heartbeats are not part of the chain and are removed row by row. Automatic cleanup of captures "
        "ships disabled: deleting evidence on its own is not a software decision.",
    "Limites do tipo:": "Type limits:",
    "Limpar agora o anterior a": "Clean up now anything older than",
    "Limpar agora? Capturas viram lapide (o conteudo sai, digest e assinatura ficam); heartbeats saem "
    "de vez.":
        "Clean up now? Captures become tombstones (the content goes, digest and signature stay); "
        "heartbeats are removed for good.",
    "Memoria disponivel": "Available memory",
    "Memoria do agente (RSS)": "Agent memory (RSS)",
    "Modo da retencao:": "Retention mode:",
    "Nenhum alarme de arquivo informado ainda (agente antigo, ou heartbeat desligado).":
        "No file alarm reported yet (old agent, or heartbeat disabled).",
    "Nenhuma sugestao pendente.": "No pending suggestion.",
    "No modo forensic nada e apagado, nem pela limpeza manual.":
        "In forensic mode nothing is deleted, not even by manual cleanup.",
    "Nome e tatica": "Name and tactic",
    "O valor em vigor aparece em negrito, com a origem. O global e o config.yaml do agente "
    "(daemon.escalation), informado no heartbeat. Campo vazio volta ao global. O agente recebe os "
    "ajustes no proximo check-in. O intervalo minimo e obrigatorio no modo auto: sem ele, um host em "
    "carga sustentada pediria captura a cada heartbeat.":
        "The value in force is shown in bold, with its origin. The global value is the agent config.yaml "
        "(daemon.escalation), reported in the heartbeat. An empty field goes back to the global value. "
        "The agent receives the settings at the next check-in. The minimum interval is mandatory in auto "
        "mode: without it, a host under sustained load would ask for a capture at every heartbeat.",
    "Recebido em": "Received at",
    "Sem contadores de rede ainda.": "No network counters yet.",
    "Sem heartbeat recebido.": "No heartbeat received.",
    "Sessoes abertas": "Open sessions",
    "Situacao": "Status",
    "Sockets TCP em uso por heartbeat": "TCP sockets in use per heartbeat",
    "Sockets TCP em uso: ultimo %s, maior %s no periodo; TIME_WAIT %s; orfaos %s; %d heartbeats.":
        "TCP sockets in use: last %s, highest %s in the period; TIME_WAIT %s; orphans %s; %d heartbeats.",
    "Tecnica": "Technique",
    "Tipo": "Type",
    "Ultima captura pesada ha": "Last full capture",
    "Ultimo boot": "Last boot",
    "Uso": "Usage",
    "Verde: inalterado desde a base. Ambar: o arquivo mudou nas ultimas 24 h. Vermelho: apareceu ou "
    "sumiu nas ultimas 24 h. Cinza: nao existe neste host. So o que muda vai ao servidor.":
        "Green: unchanged since the baseline. Amber: the file changed in the last 24 h. Red: it appeared "
        "or disappeared in the last 24 h. Grey: it does not exist on this host. Only what changes goes to "
        "the server.",
    "alterado": "changed",
    "ausente": "absent",
    "conteudo:": "content:",
    "desligada": "off",
    "dias (vazio: limites do tipo)": "days (empty: type limits)",
    "inalterado": "unchanged",
    "lapides": "tombstones",
    "ligada": "on",
    "limpar": "clean up",
    "mais antigo:": "oldest:",
    "nenhum artefato": "no artifact",
    "nenhum detector": "no detector",
    "origem:": "origin:",
    "registros": "records",
    "reinicio com parada limpa": "restart with a clean stop",
    "reiniciou sem parada limpa do agente": "restarted without a clean agent stop",
    "sem verbete": "no entry",
    "ultima mudanca:": "last change:",
    # Reports screen and reports
    "Este relatorio decifra a ultima captura completa de cada host; cada abertura fica no registro de "
    "acessos a evidencia.":
        "This report decrypts the latest full capture of each host; each opening is recorded in the "
        "evidence access log.",
    "Panorama executivo de risco": "Executive risk overview",
    "Hosts em alerta": "Hosts on alert",
    "Sem contato": "No contact",
    "Achados criticos": "Critical findings",
    "Achados altos": "High findings",
    "Hosts com mais achados graves (ultima captura)": "Hosts with the most severe findings (latest capture)",
    "Criticos": "Critical",
    "Altos": "High",
    "Nivel de alerta": "Alert level",
    "Vulnerabilidades por host ficam no relatorio de priorizacao e no de evolucao no tempo.":
        "Vulnerabilities per host are in the prioritization report and in the evolution over time report.",
    "Placar por grupo, dono e ambiente": "Scoreboard by group, owner and environment",
    "Conformidade OpenSCAP de varios hosts e deriva": "OpenSCAP compliance across hosts and drift",
    "Hosts com rodada": "Hosts with a run",
    "Regras violadas distintas": "Distinct failed rules",
    "Ultima rodada por host e perfil": "Latest run per host and profile",
    "Perfil": "Profile",
    "Rodada": "Run",
    "Passou": "Passed",
    "Falhou": "Failed",
    "Pontuacao": "Score",
    "Regras violadas em mais hosts": "Rules failed on the most hosts",
    "Regra": "Rule",
    "Quais": "Which",
    "Deriva entre as duas ultimas rodadas": "Drift between the last two runs",
    "Anterior": "Previous",
    "Atual": "Current",
    "Passaram a falhar": "Started failing",
    "Voltaram a passar": "Passing again",
    "Regras que passaram a falhar (ate 20)": "Rules that started failing (up to 20)",
    "Matriz de controles tocados": "Matrix of touched controls",
    "Tecnicas observadas": "Observed techniques",
    "Tecnicas e controles": "Techniques and controls",
    "Nome": "Name",
    "Tatica": "Tactic",
    "NIST SP 800-53": "NIST SP 800-53",
    "CIS v8": "CIS v8",
    "NIST CSF 2.0": "NIST CSF 2.0",
    "D3FEND": "D3FEND",
    "Auditoria de acesso a evidencia": "Evidence access audit",
    "Acessos listados": "Listed accesses",
    "Acessos por usuario": "Accesses per user",
    "Usuario": "User",
    "Acessos": "Accesses",
    "Linha": "Row",
    "Instante": "Instant",
    "Origem": "Origin",
    "Acao": "Action",
    "Resultado": "Result",
    "Inventario de software e SBOM de varios hosts": "Software inventory and SBOM across hosts",
    "Pacotes e versoes distintos": "Distinct packages and versions",
    "Distribuicao": "Distribution",
    "Gerenciador": "Manager",
    "Pacotes": "Packages",
    "Em uso": "In use",
    "Pacotes com versoes diferentes": "Packages with different versions",
    "Pacotes com versoes diferentes entre hosts da mesma distribuicao":
        "Packages with different versions across hosts of the same distribution",
    "Pacote": "Package",
    "Versoes": "Versions",
    "Versao (hosts)": "Version (hosts)",
    "A comparacao de versoes e feita so entre hosts da mesma distribuicao: distribuicoes diferentes "
    "tem versoes diferentes por natureza.":
        "Versions are compared only between hosts of the same distribution: different distributions have "
        "different versions by nature.",
    "O SBOM completo de cada host (CycloneDX 1.5 e SPDX 2.3) sai na pagina Pacotes do host.":
        "The full SBOM of each host (CycloneDX 1.5 and SPDX 2.3) is on the host Packages page.",
    "Endurecimento de kernel e contas locais": "Kernel hardening and local accounts",
    "Parametros do kernel fora do recomendado": "Kernel parameters outside the recommendation",
    "Problemas em contas locais": "Local account problems",
    "Por host": "Per host",
    "Kernel fora do recomendado": "Kernel outside the recommendation",
    "Contas locais": "Local accounts",
    "Kernel: parametros fora do recomendado": "Kernel: parameters outside the recommendation",
    "Parametro": "Parameter",
    "Valor lido": "Value read",
    "Recomendado": "Recommended",
    "Por que": "Why",
    "Problema": "Problem",
    "Contas (ate 20)": "Accounts (up to 20)",
    "Recomendacoes conforme o CIS Benchmark para Linux e a documentacao do kernel "
    "(admin-guide/sysctl); confira o perfil adotado pela sua organizacao.":
        "Recommendations follow the CIS Benchmark for Linux and the kernel documentation "
        "(admin-guide/sysctl); check the profile adopted by your organization.",
    "Insumos para comunicacao de incidente": "Inputs for incident notification",
    "Hosts com achado grave": "Hosts with a severe finding",
    "Primeiro registro grave": "First severe record",
    "Ultimo registro grave": "Last severe record",
    "Eventos graves lidos": "Severe events read",
    "Hosts afetados": "Affected hosts",
    "IP": "IP",
    "Achados graves": "Severe findings",
    "Alvo": "Target",
    "Tecnicas ATT&CK": "ATT&CK techniques",
    "Quais dados pessoais o host trata nao e medido pela ferramenta: a categoria dos dados e o numero "
    "de titulares vem do responsavel pelo sistema.":
        "Which personal data the host processes is not measured by the tool: the data category and the "
        "number of data subjects come from the system owner.",
    "Referencias proprias: LGPD art. 48 e Resolucao CD/ANPD n. 15/2024; GDPR arts. 33 e 34. O texto "
    "da comunicacao nao e gerado por este relatorio.":
        "Own references: LGPD art. 48 and Resolution CD/ANPD no. 15/2024; GDPR arts. 33 and 34. The "
        "notification text is not generated by this report.",
    "Correlacao e campanhas entre hosts": "Correlation and campaigns across hosts",
    "Eventos analisados": "Events analyzed",
    "Conclusoes": "Conclusions",
    "Conclusoes da correlacao": "Correlation conclusions",
    "Conclusao": "Conclusion",
    "Vezes": "Times",
    "Mapa de calor ATT&CK e contramedidas D3FEND": "ATT&CK heat map and D3FEND countermeasures",
    "Tecnicas": "Techniques",
    "Taticas": "Tactics",
    "Por tatica": "Per tactic",
    "Ocorrencias": "Occurrences",
    "Por tecnica": "Per technique",
    "Contramedidas D3FEND": "D3FEND countermeasures",
    "Persistencia, rootkit, privilegios e memoria em varios hosts":
        "Persistence, rootkit, privileges and memory across hosts",
    "Eventos": "Events",
    "Categoria": "Category",
    "Evento": "Event",
    "O detalhe de cada achado (evidencia, alvo completo) fica na captura cifrada; abra pela coluna "
    "Captura na pagina do host.":
        "The detail of each finding (evidence, full target) is in the encrypted capture; open it from the "
        "Capture column on the host page.",
    "STIX de varios hosts": "STIX across hosts",
    "Hosts no bundle": "Hosts in the bundle",
    "Objetos": "Objects",
    "Objetos STIX": "STIX objects",
    "Priorizacao de vulnerabilidades por execucao": "Vulnerability prioritization by execution",
    "Hosts avaliados": "Hosts assessed",
    "CVEs distintos": "Distinct CVEs",
    "Prioridade imediata": "Immediate priority",
    "Prioridade alta": "High priority",
    "Imediata": "Immediate",
    "Planejar": "Plan",
    "Conferir": "Check",
    "Por CVE (pior prioridade entre os hosts)": "Per CVE (worst priority across hosts)",
    "CVE": "CVE",
    "Prioridade": "Priority",
    "SSVC aproximado": "Approximate SSVC",
    "CVSS": "CVSS",
    "EPSS": "EPSS",
    "KEV": "KEV",
    "Em uso em": "In use on",
    "Quais hosts (ate 10)": "Which hosts (up to 10)",
    "Prioridade imediata e alta, por host": "Immediate and high priority, per host",
    "Escuta": "Listening",
    "SSVC aproximado: Act, Attend e Track pela exploracao (KEV ou EPSS >= 0,1) e pela exposicao "
    "(pacote em uso, endereco em escuta); sem impacto na missao, que a ferramenta nao mede. Track* = "
    "exploracao ou exposicao, nao as duas.":
        "Approximate SSVC: Act, Attend and Track by exploitation (KEV or EPSS >= 0.1) and by exposure "
        "(package in use, listening address); without mission impact, which the tool does not measure. "
        "Track* = exploitation or exposure, not both.",
    "A lista por host traz so as prioridades imediata e alta, tambem no CSV e no JSON; planejar e "
    "conferir aparecem na tabela por CVE e na contagem por host.":
        "The per-host list carries only immediate and high priorities, also in the CSV and JSON; plan and "
        "check appear in the per-CVE table and in the per-host count.",
    "Servicos que precisam reiniciar apos atualizacao": "Services that need a restart after an update",
    "Pacotes com copia apagada em uso": "Packages with a deleted copy in use",
    "Processos usando a versao antiga (apagada do disco)":
        "Processes using the old version (deleted from disk)",
    "Processos": "Processes",
    "Processo (PID), ate 20": "Process (PID), up to 20",
    "Integridade de pacotes e cadeia de suprimentos": "Package integrity and supply chain",
    "Sem assinatura": "Unsigned",
    "Chaves distintas": "Distinct keys",
    "Copias apagadas em uso": "Deleted copies in use",
    "Pacotes sem assinatura": "Unsigned packages",
    "Fornecedor": "Vendor",
    "Definicoes OVAL que nao avaliam a risca (outra chave de assinatura)":
        "OVAL definitions that do not evaluate strictly (other signing key)",
    "Evolucao das vulnerabilidades no tempo": "Vulnerability evolution over time",
    "Por dia (UTC, ultima captura de cada host no dia)":
        "Per day (UTC, latest capture of each host that day)",
    "Dia": "Day",
    "Total": "Total",
    "Situacao mais recente por host": "Latest status per host",
    "Contagens guardadas em claro para este relatorio; o detalhe de cada CVE fica cifrado com a chave "
    "do analista.":
        "Counts kept in clear for this report; the detail of each CVE stays encrypted with the analyst "
        "key.",
    "Saude e cobertura dos agentes": "Agent health and coverage",
    "Sem captura recebida": "No capture received",
    "Ultima captura": "Latest capture",
    "Ultimo heartbeat": "Last heartbeat",
    "Desvio de relogio (s)": "Clock offset (s)",
    "Alarmes": "Alarms",
    "Tendencia de recursos dos hosts": "Host resource trend",
    "Por host e dia (UTC)": "Per host and day (UTC)",
    "Capturas": "Captures",
    "CPU media (%)": "Average CPU (%)",
    "CPU maxima (%)": "Maximum CPU (%)",
    "Memoria media (MB)": "Average memory (MB)",
    "Memoria maxima (MB)": "Maximum memory (MB)",
    "Capturas em alerta": "Captures on alert",
    "Operacao do servidor e retencao": "Server operation and retention",
    "Metricas (as mesmas do /metrics)": "Metrics (the same as /metrics)",
    "Configuracao de retencao e armazenamento": "Retention and storage configuration",
    "Comandos remotos e afericao dos cenarios": "Remote commands and scenario checks",
    "Por comando": "Per command",
    "Comando": "Command",
    "Concluidos": "Completed",
    "Falharam": "Failed",
    "Pendentes": "Pending",
    "Cancelados": "Cancelled",
    "Comandos": "Commands",
    "Id": "Id",
    "Pedido por": "Requested by",
    "Pedido em": "Requested at",
    "Concluido em": "Completed at",
    "Certidao da cadeia de custodia da serie": "Chain of custody certificate of the series",
    "Series que conferem": "Series that verify",
    "Serie por host": "Series per host",
    "Com registro de custodia": "With custody record",
    "Arquivadas ou apagadas": "Archived or deleted",
    "Primeira": "First",
    "Ultima": "Last",
    "Cadeia": "Chain",
    "Resumo da ultima": "Digest of the last",
    "Problemas encontrados na conferencia": "Problems found in the check",
    "A conferencia usa os registros de custodia guardados (elos, resumos e continuidade da chave do "
    "agente), sem decifrar as capturas.":
        "The check uses the stored custody records (links, digests and agent key continuity), without "
        "decrypting the captures.",
    "Linha do tempo forense corrigida": "Corrected forensic timeline",
    "Eventos (instante corrigido pelo desvio de relogio de cada host)":
        "Events (instant corrected by each host clock offset)",
    "Instante corrigido": "Corrected instant",
    "Instante no host": "Instant on the host",
    "Desvio (s)": "Offset (s)",
    "Eventos em OCSF": "Events in OCSF",
    "Eventos exportados": "Exported events",
    "Classes OCSF": "OCSF classes",
    "Classe": "Class",
    "Detection Finding (2004)": "Detection Finding (2004)",
    "Base Event (0)": "Base Event (0)",
    "Eventos que nao sao achado saem como Base Event; o tipo original fica em "
    "unmapped.sys_inspector_type.":
        "Events that are not findings go out as Base Event; the original type is in "
        "unmapped.sys_inspector_type.",
    "Proveniencia em CASE/UCO": "Provenance in CASE/UCO",
    "Capturas exportadas por host": "Exported captures per host",
    "O prefixo kb: identifica os objetos deste arquivo; troque pelo da sua base de conhecimento ao "
    "importar.":
        "The kb: prefix identifies the objects of this file; replace it with your knowledge base prefix "
        "on import.",
    "Hosts em alerta, achados graves e conformidade em uma pagina.":
        "Hosts on alert, severe findings and compliance on one page.",
    "Qual e a situacao de risco agora e quais hosts pedem atencao primeiro? Para a reuniao de gestao "
    "e o acompanhamento semanal.":
        "What is the risk status now and which hosts need attention first? For the management meeting and "
        "the weekly follow-up.",
    "Achados e hosts em alerta somados por etiqueta.": "Findings and hosts on alert summed by label.",
    "Qual area, dono ou ambiente concentra os problemas? Para cobrar cada responsavel pelo que e "
    "dele.":
        "Which area, owner or environment concentrates the problems? To hold each owner accountable for "
        "their part.",
    "Executivo de uma captura": "Executive summary of a capture",
    "Resumo para gestao de um host, na pagina do host.": "Management summary of a host, on the host page.",
    "O que aconteceu neste host, em linguagem de gestao, para decidir a resposta.":
        "What happened on this host, in management language, to decide the response.",
    "Ultima rodada por perfil, regras violadas em mais hosts e deriva.":
        "Latest run per profile, rules failed on the most hosts and drift.",
    "Os hosts seguem o perfil de seguranca adotado e o que piorou desde a rodada anterior? Para "
    "auditoria e para a fila de correcao.":
        "Do the hosts follow the adopted security profile and what got worse since the previous run? For "
        "audit and for the remediation queue.",
    "Tecnicas observadas ligadas a NIST SP 800-53, CIS v8, CSF 2.0 e D3FEND.":
        "Observed techniques linked to NIST SP 800-53, CIS v8, CSF 2.0 and D3FEND.",
    "Quais controles das normas foram postos a prova pelo que foi observado? Para a auditoria ligar "
    "cada achado ao controle.":
        "Which controls of the standards were put to the test by what was observed? For the audit to link "
        "each finding to its control.",
    "Quem abriu qual captura, quando e de onde, com o estado da cadeia de hashes.":
        "Who opened which capture, when and from where, with the state of the hash chain.",
    "Quem viu a evidencia e quando? Para provar que o acesso a capturas foi controlado e registrado.":
        "Who saw the evidence and when? To prove that access to captures was controlled and recorded.",
    "Pacotes por host e versoes divergentes entre hosts da mesma distribuicao.":
        "Packages per host and diverging versions across hosts of the same distribution.",
    "O que esta instalado e onde ha versoes diferentes do mesmo pacote? Para inventario, licencas e "
    "padronizacao.":
        "What is installed and where are there different versions of the same package? For inventory, "
        "licenses and standardization.",
    "Parametros do kernel fora do recomendado e problemas em contas locais.":
        "Kernel parameters outside the recommendation and local account problems.",
    "Quais parametros de protecao do kernel e quais contas estao fora do recomendado, e o que ajustar "
    "em cada host.":
        "Which kernel protection parameters and which accounts are outside the recommendation, and what "
        "to adjust on each host.",
    "Hosts afetados, periodo, achados graves e tecnicas, para a comunicacao.":
        "Affected hosts, period, severe findings and techniques, for the notification.",
    "Quais fatos tecnicos a comunicacao do incidente precisa (hosts, periodo, o que foi visto)? Para "
    "o DPO e o juridico redigirem.":
        "Which technical facts does the incident notification need (hosts, period, what was seen)? For "
        "the DPO and legal to write it.",
    "Conclusoes das regras de correlacao sobre os eventos do periodo.":
        "Conclusions of the correlation rules over the events of the period.",
    "O mesmo ataque aparece em mais de um host? Para o SOC enxergar campanhas.":
        "Does the same attack appear on more than one host? For the SOC to see campaigns.",
    "Ocorrencias por tatica e tecnica, com as contramedidas.":
        "Occurrences per tactic and technique, with the countermeasures.",
    "Que tipo de comportamento de ataque foi mais visto e que defesa cobre cada tecnica? Para "
    "priorizar deteccao e protecao.":
        "Which kind of attack behavior was seen most and which defense covers each technique? To "
        "prioritize detection and protection.",
    "Comparacao de duas capturas": "Comparison of two captures",
    "O que mudou entre as duas ultimas capturas completas de um host.":
        "What changed between the last two full captures of a host.",
    "O que mudou no host entre antes e depois de um evento?":
        "What changed on the host before and after an event?",
    "Visao em 3 camadas": "3-layer view",
    "Comportamento, vulnerabilidade e conformidade de um host, na pagina do host.":
        "Behavior, vulnerability and compliance of a host, on the host page.",
    "Uma visao unica do host para entregar a quem corrige.":
        "A single view of the host to hand to whoever fixes it.",
    "Eventos dessas quatro classes em todos os hosts filtrados.":
        "Events of these four classes on all filtered hosts.",
    "Alguem se instalou para ficar, escondeu-se ou ganhou privilegio? Para a caca a ameacas.":
        "Did someone settle in to stay, hide or gain privilege? For threat hunting.",
    "Bundle STIX 2.1 com os achados da ultima captura de cada host.":
        "STIX 2.1 bundle with the findings of the latest capture of each host.",
    "Pacote de intercambio para plataformas de inteligencia (MISP, OpenCTI). A pagina so resume; o "
    "arquivo STIX e o que se importa.":
        "Exchange package for intelligence platforms (MISP, OpenCTI). The page only summarizes; the STIX "
        "file is what gets imported.",
    "CVEs por prioridade, em uso e em escuta, com SSVC aproximado.":
        "CVEs by priority, in use and listening, with approximate SSVC.",
    "Quais vulnerabilidades corrigir primeiro, considerando o que esta de fato em execucao e exposto?":
        "Which vulnerabilities to fix first, considering what is actually running and exposed?",
    "Processos que ainda usam a versao antiga de um pacote atualizado.":
        "Processes still using the old version of an updated package.",
    "O pacote foi atualizado, mas o processo antigo continua rodando? Para planejar os reinicios que "
    "completam a correcao.":
        "The package was updated, but is the old process still running? To plan the restarts that "
        "complete the fix.",
    "Pacotes sem assinatura, chaves por host e definicoes de outra chave.":
        "Unsigned packages, keys per host and definitions from another key.",
    "Ha software instalado sem assinatura ou de fornecedor inesperado?":
        "Is there software installed unsigned or from an unexpected vendor?",
    "Contagens por dia e por host, pelo indice em claro.":
        "Counts per day and per host, from the clear index.",
    "O backlog de vulnerabilidades esta diminuindo? Para acompanhar a gestao de correcoes ao longo do "
    "tempo.":
        "Is the vulnerability backlog shrinking? To follow remediation management over time.",
    "Contato, ultima captura, heartbeat, desvio de relogio e alarmes.":
        "Contact, latest capture, heartbeat, clock offset and alarms.",
    "Todos os hosts estao sendo observados e com relogio confiavel?":
        "Are all hosts being observed and with a reliable clock?",
    "CPU e memoria por host e dia.": "CPU and memory per host and day.",
    "Algum host esta perto do limite de CPU ou memoria? Para capacidade.":
        "Is any host close to its CPU or memory limit? For capacity.",
    "Metricas do servidor e a configuracao de retencao.": "Server metrics and the retention configuration.",
    "O servidor esta saudavel e guardando as capturas pelo tempo definido?":
        "Is the server healthy and keeping captures for the defined time?",
    "Comandos pedidos, por estado e por tipo.": "Requested commands, by state and by type.",
    "Quais comandos foram pedidos aos agentes, por quem, e se concluiram.":
        "Which commands were requested from the agents, by whom, and whether they completed.",
    "Relatorio pericial de uma captura": "Forensic report of a capture",
    "Relatorio tecnico pericial completo de uma captura, na pagina do host.":
        "Full technical forensic report of a capture, on the host page.",
    "O documento tecnico de uma captura para pericia e processo.":
        "The technical document of a capture for forensic examination and legal proceedings.",
    "Conferencia da serie de capturas de cada host, sem decifrar.":
        "Check of each host capture series, without decrypting.",
    "A serie de capturas esta integra, sem lacuna nem adulteracao?":
        "Is the capture series intact, without gaps or tampering?",
    "Eventos dos hosts no instante corrigido pelo desvio de relogio.":
        "Host events at the instant corrected by the clock offset.",
    "Em que ordem as coisas aconteceram entre hosts, com o relogio corrigido?":
        "In which order did things happen across hosts, with the clock corrected?",
    "Eventos do periodo em OCSF 1.1 (JSON Lines), para SIEM e data lake.":
        "Events of the period in OCSF 1.1 (JSON Lines), for SIEM and data lake.",
    "Pacote de intercambio para SIEM e data lake. A pagina so resume; o arquivo OCSF (JSON Lines) e o "
    "que se importa.":
        "Exchange package for SIEM and data lake. The page only summarizes; the OCSF file (JSON Lines) is "
        "what gets imported.",
    "Capturas e resumos SHA-256 em CASE/UCO (JSON-LD), para ferramentas forenses.":
        "Captures and SHA-256 digests in CASE/UCO (JSON-LD), for forensic tools.",
    "Pacote de intercambio para ferramentas forenses. A pagina so resume; o arquivo CASE/UCO "
    "(JSON-LD) e o que se importa.":
        "Exchange package for forensic tools. The page only summarizes; the CASE/UCO file (JSON-LD) is "
        "what gets imported.",
    "Banco do servidor indisponivel: nenhum host listado.": "Server database unavailable: no host listed.",
    "Linha do tempo de eventos indisponivel.": "Event timeline unavailable.",
    "Servidor sem chave privada do analista ou sem registro de acessos: nenhuma captura foi "
    "decifrada.":
        "Server without the analyst private key or without an access log: no capture was decrypted.",
    "O filtro de periodo nao se aplica: vale a ultima captura de cada host.":
        "The period filter does not apply: the latest capture of each host is used.",
    "Conformidade OpenSCAP (ultima rodada por perfil)": "OpenSCAP compliance (latest run per profile)",
    "Regras violadas": "Failed rules",
    "Rodadas do OpenSCAP indisponiveis.": "OpenSCAP runs unavailable.",
    "Em alerta": "On alert",
    "Medios": "Medium",
    "Baixos": "Low",
    "Bases de controles indisponiveis neste servidor.": "Control bases unavailable on this server.",
    "LGPD (referencia propria, quando o host trata dados pessoais)":
        "LGPD (own reference, when the host processes personal data)",
    "Dispositivo": "Provision",
    "Trecho": "Excerpt",
    "GDPR (referencia propria, quando o host trata dados pessoais de titulares na Uniao Europeia)":
        "GDPR (own reference, when the host processes personal data of data subjects in the European "
        "Union)",
    "Resumo": "Summary",
    "Registro de acessos indisponivel.": "Access log unavailable.",
    "Cadeia conferida ate a linha": "Chain verified up to row",
    "Conferida em": "Verified at",
    "A cadeia de hashes ainda nao foi conferida neste servidor.":
        "The hash chain has not been verified on this server yet.",
    "Base D3FEND nao guardada no servidor: contramedidas nao avaliadas.":
        "D3FEND base not stored on the server: countermeasures not assessed.",
    "Indice de vulnerabilidades indisponivel: rode --report-index no servidor.":
        "Vulnerability index unavailable: run --report-index on the server.",
    "Banco do servidor indisponivel.": "Server database unavailable.",
    "Sem periodo informado: ultimos 30 dias.": "No period given: last 30 days.",
    "Metricas do servidor indisponiveis.": "Server metrics unavailable.",
    "Fila de comandos indisponivel.": "Command queue unavailable.",
    "A cadeia e conferida sempre inteira, desde a primeira captura; o periodo recorta so as contagens "
    "e as datas exibidas.":
        "The chain is always verified whole, from the first capture; the period only narrows the counts "
        "and the dates shown.",
    "Fontes de vulnerabilidade indisponiveis neste servidor: CVEs nao avaliados; o que vem do "
    "inventario da captura continua no relatorio.":
        "Vulnerability sources unavailable on this server: CVEs not assessed; what comes from the capture "
        "inventory remains in the report.",
    "Diretoria e gestao": "Board and management",
    "Auditoria, GRC e protecao de dados": "Audit, GRC and data protection",
    "SOC e resposta a incidente": "SOC and incident response",
    "Gestao de vulnerabilidades": "Vulnerability management",
    "Operacoes e infraestrutura": "Operations and infrastructure",
    "Pericia": "Forensics",
    "Intercambio com outras ferramentas": "Exchange with other tools",
    "Diretoria": "Board",
    "Perfil OpenSCAP": "OpenSCAP profile",
    "Desde (UTC)": "From (UTC)",
    "Ate (UTC)": "Until (UTC)",
    "Time": "Team",
    "Recolher todos": "Collapse all",
    "Expandir todos": "Expand all",
    "Os filtros acima valem para o relatorio do botao clicado; o relatorio diz quais filtros usou e "
    "quais nao se aplicam. O PDF sai do botao Imprimir da pagina HTML. Datas e horarios em UTC.":
        "The filters above apply to the report of the button clicked; the report says which filters it "
        "used and which do not apply. The PDF comes from the Print button of the HTML page. Dates and "
        "times in UTC.",
    "nenhum": "none",
    "decifra capturas": "decrypts captures",
    "dados em claro": "data in clear",
    "escolha o host": "choose the host",
    "o host escolhido (a captura se escolhe na pagina do host)":
        "the chosen host (the capture is chosen on the host page)",
    "Filtros:": "Filters:",
    "Relatorios": "Reports",
    "host": "host",
    "ambiente": "environment",
    "criticidade": "criticality",
    "dono": "owner",
    "desde": "from",
    "ate": "until",
    "perfil OpenSCAP": "OpenSCAP profile",
    "Escolha o relatorio e o host.": "Choose the report and the host.",
    "Relatorio desconhecido.": "Unknown report.",
    "Sem permissao para este relatorio.": "No permission for this report.",
    "Formato desconhecido.": "Unknown format.",
    "Gerado em": "Generated at",
    "Filtros": "Filters",
    "Imprimir ou salvar em PDF": "Print or save as PDF",
    "Sem linhas.": "No rows.",
    "SHA-256 dos dados": "SHA-256 of the data",
    "O que este relatorio nao mede ou mediu em parte":
        "What this report does not measure or measured in part",
    "Versao do servidor": "Server version",
    "Relatorio": "Report",
    "Baixar": "Download",
    "Para que serve": "What it is for",
    "Normas e referencias": "Standards and references",
    "Mostrando %d de %d linhas. A tabela completa esta no CSV e no JSON.":
        "Showing %d of %d rows. The full table is in the CSV and the JSON.",
    # Teams of the Reports screen
    "Blue Team": "Blue Team",
    "Red Team": "Red Team",
    "Gray Team": "Gray Team",
    "GRC": "GRC",
    "Ops": "Ops",
    # Node texts of the access, calendar, scenario, packages, 3 layers and agent report screens
    "Observability suite: painel do servidor": "Observability suite: server panel",
    "Senha": "Password",
    "Codigo do segundo fator": "Second factor code",
    "(opcional: so se estiver ligado na conta)": "(optional: only if enabled on the account)",
    "Entrar": "Sign in",
    "Senha atual": "Current password",
    "Tokens da API": "API tokens",
    "Leitura em JSON de hosts, capturas e achados em /api/pub/v1, com o perfil desta conta. Cada "
    "leitura de captura entra no registro de acessos.":
        "JSON reading of hosts, captures and findings at /api/pub/v1, with the profile of this account. "
        "Each capture read goes into the access log.",
    "Entrada": "Sign-in",
    "2o fator": "2nd factor",
    "Ultimo login": "Last login",
    "Sessoes": "Sessions",
    "Acoes": "Actions",
    "Novo usuario local": "New local user",
    "A senha inicial aparece uma vez e a troca e exigida no primeiro login. Usuarios do provedor "
    "corporativo (OIDC) entram sem cadastro, com o perfil dos grupos dele.":
        "The initial password is shown once and must be changed at the first login. Users of the "
        "corporate provider (OIDC) sign in without registration, with the profile of their groups.",
    "Busca (acao, detalhe, origem)": "Search (action, detail, origin)",
    "Limpar": "Clear",
    "Conferir a cadeia inteira": "Verify the whole chain",
    "Quando": "When",
    "Detalhe": "Detail",
    "A identidade por certificado esta desligada: os agentes usam o token compartilhado "
    "(server.agent_auth_mode = token). Para ligar, defina server.agent_port e server.agent_auth_mode "
    "(hibrido ou mtls).":
        "Certificate identity is off: the agents use the shared token (server.agent_auth_mode = token). "
        "To turn it on, set server.agent_port and server.agent_auth_mode (hibrido or mtls).",
    "Modo:": "Mode:",
    "Certificados emitidos": "Issued certificates",
    "Certificados do agente revogados: %d.": "Certificates of the agent revoked: %d.",
    "Revogar um certificado revoga todos os do mesmo agente ainda dentro da validade.":
        "Revoking a certificate revokes every certificate of the same agent still within validity.",
    "Nada a revogar.": "Nothing to revoke.",
    "Token revogado.": "Token revoked.",
    "Token (aparece so agora):": "Token (shown only now):",
    "Agente": "Agent",
    "Serie": "Serial",
    "Vence": "Expires",
    "Token de registro": "Registration token",
    "Rotulo": "Label",
    "So para o agente (uuid, opcional)": "Only for the agent (uuid, optional)",
    "Usos": "Uses",
    "Validade (min)": "Validity (min)",
    "Entrar pelo provedor corporativo (OIDC)": "Sign in through the corporate provider (OIDC)",
    ", perfil": ", profile",
    "Usuarios": "Users",
    "Certificados dos agentes": "Agent certificates",
    "Registro de acessos": "Access log",
    "Sessao": "Session",
    "Criado": "Created",
    "Ultimo uso": "Last use",
    "Token criado. Copie agora: ele nao aparece de novo.":
        "Token created. Copy it now: it is not shown again.",
    "Uso:": "Usage:",
    "Mais antigos": "Older",
    "Administracao": "Administration",
    "Trocar a senha": "Change the password",
    "O endereco deste segredo nao cabe num QR code; use a entrada manual abaixo.":
        "The address of this secret does not fit in a QR code; use the manual entry below.",
    "Segundo fator": "Second factor",
    "Leia o QR code no aplicativo autenticador (Ente Auth, por exemplo) e confirme com o primeiro "
    "codigo. O QR e o segredo aparecem so agora.":
        "Scan the QR code in the authenticator app (Ente Auth, for example) and confirm with the first "
        "code. The QR and the secret are shown only now.",
    "Entrada manual: segredo": "Manual entry: secret",
    ", TOTP, SHA1, 6 digitos, 30 segundos.": ", TOTP, SHA1, 6 digits, 30 seconds.",
    "Codigo": "Code",
    "Ligado.": "On.",
    "Desligado. Codigo de 6 digitos de um aplicativo autenticador, pedido a cada login.":
        "Off. 6-digit code from an authenticator app, asked at each login.",
    "mudou": "changed",
    ": a captura tem achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": the capture has Medium or higher findings different from the previous capture of the same "
        "host.",
    "fora do padrao": "out of pattern",
    ": o total de achados Medio ou acima difere do valor mais comum nas ultimas capturas daquele host "
    "(ate doze, nas 24 horas anteriores, sem as do cenario de teste, e com pelo menos tres para "
    "comparar).":
        ": the total of Medium or higher findings differs from the most common value in the latest "
        "captures of that host (up to twelve, in the previous 24 hours, without the test scenario ones, "
        "and with at least three to compare).",
    "lacuna": "gap",
    "critico,": "critical,",
    "alto,": "high,",
    "medio,": "medium,",
    "Nenhum achado Baixo ou acima": "No Low or higher finding",
    "nada encontrado": "nothing found",
    "Ajuda": "Help",
    "Fechar": "Close",
    "Como ler:": "How to read:",
    "cada dia mostra as capturas e os achados delas por severidade, com a letra e a quantidade (":
        "each day shows the captures and their findings by severity, with the letter and the count (",
    "baixo; A15 sao 15 achados altos).": "low; H15 is 15 high findings).",
    "marca captura do cenario de teste.": "marks a test scenario capture.",
    ": achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": Medium or higher findings different from the previous capture of the same host.",
    ": total de achados diferente do comum no host.":
        ": total of findings different from the usual on the host.",
    ": intervalo bem maior que o tipico.": ": interval much longer than the typical one.",
    "Capturado": "Captured",
    "e o instante no agente;": "is the instant on the agent;",
    "Coletado": "Collected",
    ", quando o servidor recebeu.": ", when the server received it.",
    "Horas do dia": "Hours of the day",
    "novos": "new",
    "relatorio": "report",
    "Capturas com achados Medio ou acima diferentes da anterior do mesmo host":
        "Captures with Medium or higher findings different from the previous one of the same host",
    "Capturas cujo total de achados Medio ou acima difere do mais comum do host":
        "Captures whose total of Medium or higher findings differs from the most common of the host",
    "Intervalos sem captura bem maiores que o tipico do host":
        "Intervals without capture much longer than the typical of the host",
    "Clique para listar so esta hora": "Click to list only this hour",
    "Coletado menos capturado: quanto a captura levou para chegar ao servidor":
        "Collected minus captured: how long the capture took to reach the server",
    "Atraso da coleta": "Collection delay",
    "Captura sem data na custodia: usada a data de coleta":
        "Capture without a date in custody: collection date used",
    "sem evento": "no event",
    "Achados que apareceram pela primeira vez neste dia":
        "Findings that appeared for the first time on this day",
    "Demais eventos: processos, conexoes, arquivos, persistencia, sessoes, comandos":
        "Other events: processes, connections, files, persistence, sessions, commands",
    "sem captura": "no capture",
    "varios": "several",
    "primeira": "first",
    "ultima": "last",
    "eventos": "events",
    "Cores da faixa:": "Band colors:",
    "registro de comandos": "command log",
    "Artefato": "Artifact",
    "O que e": "What it is",
    "abrir o relatorio do cenario": "open the scenario report",
    "Modulos que NAO rodaram nesta rodada:": "Modules that did NOT run in this round:",
    "Versao": "Version",
    "Arq.": "Arch.",
    "Chave de assinatura": "Signing key",
    "Processos (PID)": "Processes (PID)",
    "Em escuta": "Listening",
    "CVEs": "CVEs",
    "Licenca": "License",
    "Buscar por nome, versao, fornecedor ou CVE": "Search by name, version, vendor or CVE",
    "Buscar pacote": "Search package",
    "Chave GPG que assinou o pacote, lida da assinatura do cabecalho RPM (Key ID); o numero entre "
    "parenteses e de pacotes":
        "GPG key that signed the package, read from the RPM header signature (Key ID); the number in "
        "parentheses is the count of packages",
    "Host:": "Host:",
    "Com CVE": "With CVE",
    "Chave GPG:": "GPG key:",
    "nao": "no",
    "nenhuma": "none",
    "sem CVSS": "no CVSS",
    "Vulnerabilidades com acao": "Vulnerabilities with action",
    "Conformidade SCAP": "SCAP compliance",
    "Resposta por tecnica (MITRE D3FEND)": "Response per technique (MITRE D3FEND)",
    "Acao forense dos achados": "Forensic action of the findings",
    "Correcao das vulnerabilidades": "Vulnerability remediation",
    "NIST SP 800-61": "NIST SP 800-61",
    "Controles tocados (NIST SP 800-53, CIS, CSF 2.0)": "Touched controls (NIST SP 800-53, CIS, CSF 2.0)",
    "Mostra so os itens ligados ao selecionado; liga sozinho ao clicar num item":
        "Shows only the items linked to the selected one; turns on by itself when an item is clicked",
    "So ligados": "Linked only",
    "Limpar (Esc)": "Clear (Esc)",
    "1. Fato tecnico": "1. Technical fact",
    "2. Resposta": "2. Response",
    "3. Custodia e governanca": "3. Custody and governance",
    "Nenhum processo desta captura casa com o filtro.": "No process of this capture matches the filter.",
    "Mostrar ou ocultar System, Storage e Network, para dar espaco a arvore":
        "Show or hide System, Storage and Network, to give room to the tree",
    "Ordem sugerida para ler este relatorio": "Suggested order to read this report",
    "Ocultar inventario": "Hide inventory",
    "o que esta errado": "what is wrong",
    "quem executa": "who runs it",
    "Vulnerabilidades": "Vulnerabilities",
    "o que esta exposto": "what is exposed",
    "como foi colhido": "how it was collected",
    "Controles": "Controls",
    "o que mitiga e responde": "what mitigates and responds",
    "que tecnica e": "which technique it is",
    "Legenda dos badges": "Badge legend",
    "Badges da arvore de processos": "Process tree badges",
    "Sinais do anomaly score (campo de bits)": "Anomaly score signals (bit field)",
    # Templates of sentences with a value in the middle
    "Validade em dias (ate %d)": "Validity in days (up to %d)",
    ", porta dos agentes %s.": ", agent port %s.",
    "Usuario %s criado. Senha inicial (aparece so agora): %s":
        "User %s created. Initial password (shown only now): %s",
    "Senha nova (ao menos %d caracteres)": "New password (at least %d characters)",
    "rompida na linha %s": "broken at row %s",
    "%d fora do padrao": "%d out of pattern",
    "Nenhuma captura em %s.": "No capture on %s.",
    "Capturas de %s%s": "Captures of %s%s",
    "(%d capturas em %d grupos)": "(%d captures in %d groups)",
    "%d achado(s) Medio ou acima; o comum nas %d capturas anteriores deste host e %d":
        "%d Medium or higher finding(s); the usual in the %d previous captures of this host is %d",
    "%s sem captura antes desta": "%s without a capture before this one",
    "%d host(s) com achado novo": "%d host(s) with a new finding",
    "%d capturas iguais": "%d identical captures",
    "ver as %d capturas": "see the %d captures",
    "Baixo de %d a %d": "Low from %d to %d",
    "%sCenario%s: entregue ao agente, hora de entrega nao registrada":
        "%sScenario%s: delivered to the agent, delivery time not recorded",
    "%sCenario pedido%s: aguardando o agente buscar o pedido (pedido ha":
        "%sScenario requested%s: waiting for the agent to fetch the request (pending for",
    "%sCenario%s MONTANDO e capturando: ha": "%sScenario%s SETTING UP and capturing: for",
    "%sCENARIO ATIVO%s: rodando ha": "%sSCENARIO ACTIVE%s: running for",
    "de %s, faltam": "of %s, remaining",
    "(termina as %s)": "(ends at %s)",
    "%scaptura ja feita as %s (unica da rodada)": "%scapture already taken at %s (the only one of the round)",
    "%sUltimo cenario%s: %s a %s (%s), encerrado": "%sLast scenario%s: %s to %s (%s), finished",
    "%sCenario%s FALHOU: ver o registro de comandos": "%sScenario%s FAILED: see the command log",
    "%sCenario%s cancelado": "%sScenario%s cancelled",
    "%d artefato(s) gerado(s) e NAO detectado(s)": "%d artifact(s) generated and NOT detected",
    "tudo o que foi gerado foi detectado (%d de %d), mas o cenario NAO rodou completo":
        "everything generated was detected (%d of %d), but the scenario did NOT run completely",
    "cenario completo: %d de %d detectados": "complete scenario: %d of %d detected",
    "%sAfericao do cenario de teste: %s": "%sTest scenario check: %s",
    "(%s): %d em uso por algum processo, %d com CVE de acao ou a conferir, %d com endereco em escuta. "
    "Assinatura: %s.":
        "(%s): %d in use by some process, %d with a CVE to act on or to check, %d with a listening "
        "address. Signature: %s.",
    "| Captura: %s | Gerado por Sys-Inspector v%s": "| Capture: %s | Generated by Sys-Inspector v%s",
    "%d sem assinatura; por chave: %s": "%d unsigned; per key: %s",
    "Ver todas as %d CVEs (maior CVSS: %s)": "See all %d CVEs (highest CVSS: %s)",
    "Vulnerabilidades nao avaliadas nesta captura (%s): a coluna CVE fica vazia por isso, nao por "
    "ausencia de CVE.":
        "Vulnerabilities not assessed in this capture (%s): the CVE column is empty because of that, not "
        "because there is no CVE.",
    "Sys-Inspector | Visao em 3 camadas | %s": "Sys-Inspector | 3-layer view | %s",
    "LGPD: referencia da ferramenta, %s": "LGPD: tool reference, %s",
    "Coleta e custodia desta captura (%s)": "Collection and custody of this capture (%s)",
    "Nenhuma vulnerabilidade com prioridade de acao (%s).": "No vulnerability with action priority (%s).",
    "e mais %d na aba Vulnerabilidades do relatorio.":
        "and %d more in the Vulnerabilities tab of the report.",
    # UX-043: clarity of the report tabs
    "%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem":
        "%d finding(s) above Info; %d Info record(s) are not counted here",
    "%d aviso(s)": "%d warning(s)",
    "%d com problema": "%d with a problem",
    "Abrir o processo na aba Processes": "Open the process in the Processes tab",
    "Como usar esta aba:": "How to use this tab:",
    "Criterio": "Criterion",
    "Matriz de controles deste host no painel": "Control matrix of this host in the dashboard",
    "Mostra os achados que citam esta tecnica": "Shows the findings that cite this technique",
    "Normas: NIST SP 800-53, CIS, CSF 2.0, ISO/IEC 27001, PCI DSS e LGPD":
        "Standards: NIST SP 800-53, CIS, CSF 2.0, ISO/IEC 27001, PCI DSS and LGPD",
    "O processo terminou antes da captura e nao esta na arvore":
        "The process ended before the capture and is not in the tree",
    "O que fazer (MITRE D3FEND)": "What to do (MITRE D3FEND)",
    "Outras": "Others",
    "PID %s (encerrado)": "PID %s (ended)",
    "Referencia da ferramenta, no topo da aba": "Tool reference, at the top of the tab",
    "Sem acao do D3FEND ligada a esta tecnica": "No D3FEND action linked to this technique",
    "Ver achados": "See findings",
    "abra o cartao da tecnica; o bloco O que fazer traz as acoes do D3FEND (detectar, isolar, "
    "endurecer, remover) e o botao Ver achados volta aos achados que a citam. As normas ficam "
    "recolhidas no fim do cartao.":
        "open the technique card; the What to do block lists the D3FEND actions (detect, isolate, harden, "
        "evict) and the See findings button goes back to the findings that cite it. The standards stay "
        "collapsed at the end of the card.",
    "erro no modulo: %s": "module error: %s",
    "modulo pulado nesta rodada": "module skipped in this run",
    "modulo pulado: %s": "module skipped: %s",
    "nao estava em execucao na janela da captura": "was not running during the capture window",
    "sem %s no host": "no %s on the host",
    # Custody: agent signature and RFC 3161 stamp (2026-12-08)
    'captura %s: assinatura do agente invalida ou com chave divergente':
        'capture %s: agent signature invalid or made with a different key',
    'captura %s: o carimbo de tempo nao cobre o registro':
        'capture %s: the timestamp does not cover the record',
    'conferida':
        'verified',
    'invalida':
        'invalid',
    'chave divergente':
        'key mismatch',
    'sem chave cadastrada':
        'no registered key',
    'sem assinatura':
        'unsigned',
    'valido':
        'valid',
    'invalido':
        'invalid',
    'erro':
        'error',
    'nao conferido':
        'not checked',
    'pendente':
        'pending',
    'tofu':
        'trust on first use',
    'cadastro':
        'registered by the administrator',
    'troca aprovada':
        'approved change',
    'Chave de assinatura cadastrada: %s (%s, %s)':
        'Registered signing key: %s (%s, %s)',
    'Nenhuma chave de assinatura cadastrada para este agente: as assinaturas nao sao conferidas.':
        'No signing key registered for this agent: signatures are not checked.',
    'Assinaturas conferidas agora: %d de %d.':
        'Signatures verified now: %d of %d.',
    'Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com carimbo valido.':
        'RFC 3161 timestamp on (%s): %d capture(s) with a valid timestamp.',
    'Carimbo de tempo RFC 3161 desligado (custody.tsa).':
        'RFC 3161 timestamp off (custody.tsa).',
    "esperava": "expected",
    "a marca %s no processo": "the %s mark on the process",
    "um achado %s ligado ao processo ou a um filho dele": "a %s finding linked to the process or to a child of it",
    " e ": " and ",
    "atendido": "met",
    "atencao": "attention",
    "com problema": "with a problem",
    "Detectar": "Detect",
    "Isolar": "Isolate",
    "Endurecer": "Harden",
    "Remover": "Evict",
    "Planejar patch": "Plan the patch",
    "Conferir origem": "Check the source",
    "Corrigir agora": "Fix now",
    "Priorizar o patch": "Prioritize the patch",
    "Agendar na proxima manutencao": "Schedule for the next maintenance window",
    "Verificar se o mantenedor ou o repositorio aplicou o patch":
        "Check whether the maintainer or the repository applied the patch",
    # UX-043: version of the chaos_maker and of the agent
    "modulo %s ausente no chaos_maker deste agente (versao %s)":
        "module %s missing from this agent's chaos_maker (version %s)",
    "chaos_maker deste agente anterior a 2.0.0: o modulo %s pode nao existir nele":
        "this agent's chaos_maker predates 2.0.0: module %s may not exist in it",
    "Agente na versao %s e servidor na %s: atualize o agente antes do cenario":
        "Agent on version %s and server on %s: update the agent before the scenario",
    "Clique no host para abrir o resumo; o atalho leva a captura mais recente dele.": "Click a host to open its summary; the shortcut opens its latest capture.",
    # /fontes screen.
    "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece so no servidor: os agentes nao precisam de instalacao nem de download para estas bases. Esta tela so mostra o que esta guardado; baixar e importar sao feitos no servidor, pelo comando, e a data do conteudo e a do arquivo publicado, nao a do download.":
        "Databases the server uses to cross-check the captures. The cross-check runs only on the server: the agents need no installation or download for these databases. This page only shows what is stored; downloading and importing are done on the server, by command, and the content date is the one of the published file, not of the download.",
    "Nenhuma base guardada: as abas do relatorio mostram \"nao avaliado\".":
        "No database stored: the report tabs show \"not evaluated\".",
    "Para atualizar, no servidor:":
        "To update, on the server:",
    "Nao guardada(s):":
        "Not stored:",
    "Para trazer, no servidor:":
        "To get them, on the server:",
    "Produtos OVAL dos hosts registrados":
        "OVAL products of the registered hosts",
    "Produto":
        "Product",
    "guardado":
        "stored",
    "falta baixar":
        "not downloaded",
    "Para baixar os que faltam, no servidor:":
        "To download the missing ones, on the server:",
    "Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"nao avaliado\"):":
        "No OVAL source mapped (the vulnerabilities tab shows \"not evaluated\"):",
    "Agente sem os_id no registro (versao anterior):":
        "Agent without os_id in its registration (older version):",
    # [AUD-215] Screens and routes in EN without Portuguese text: labels, hints,
    # warnings and templates (%d and %s) measured by rendering the lab screens.
    "A ferramenta olhou e nao havia valor. A ausencia aqui e uma observacao, e nao uma falha de captura.":
        "The tool looked and there was no value. The absence here is an observation, not a capture failure.",
    "Capabilities de alto impacto que o processo tem efetivas (CapEff), como CAP_SYS_ADMIN, CAP_SYS_PTRACE e "
    "CAP_NET_ADMIN, que dao poder de root parcial. NoNewPrivs %d impede ganhar privilegio por setuid; Seccomp %d "
    "indica filtro de chamadas de sistema ligado.":
        "High-impact capabilities the process holds as effective (CapEff), such as CAP_SYS_ADMIN, CAP_SYS_PTRACE "
        "and CAP_NET_ADMIN, which give partial root power. NoNewPrivs %d prevents gaining privilege through "
        "setuid; Seccomp %d means a system call filter is active.",
    "So variaveis de uma lista fechada (LD_PRELOAD, LD_AUDIT, PYTHONPATH e semelhantes); o resto do ambiente nao e "
    "lido.":
        "Only variables from a closed list (LD_PRELOAD, LD_AUDIT, PYTHONPATH and similar); the rest of the "
        "environment is not read.",
    "Namespaces em que o processo difere do PID %d. Servico com PrivateTmp e conteiner divergem por construcao; "
    "ler junto do contexto.":
        "Namespaces in which the process differs from PID %d. A service with PrivateTmp and a container differ by "
        "design; read together with the context.",
    "Contadores deste processo, sem os filhos.":
        "Counters of this process, without its children.",
    "Deste processo: Retransmits":
        "This process: Retransmits",
    "Este processo mais TODOS os descendentes. E este o numero que o badge da arvore exibe, somado.":
        "This process plus ALL its descendants. This is the number the tree badge shows, summed.",
    "(dado bruto das sondas eBPF, nesta captura)":
        "(raw eBPF probe data, in this capture)",
    "Detalhe deste processo omitido nesta visualizacao, que mostra so o detalhe dos processos com sinal. Use "
    "'Detalhe de todos os processos' na barra do relatorio. O arquivo baixado traz sempre o detalhe completo.":
        "Detail of this process omitted in this view, which shows only the detail of processes with a signal. Use "
        "'Detail of all processes' in the report bar. The downloaded file always carries the full detail.",
    "nao capturado":
        "not captured",
    "Nenhuma sonda disparou para este processo nesta captura.":
        "No probe fired for this process in this capture.",
    "Demais sinais: %d sem disparo (a sonda olhou e nao havia)":
        "Other signals: %d without firing (the probe looked and there was nothing)",
    "nenhum motivo de seguranca disparou para este processo nesta captura":
        "no security reason fired for this process in this capture",
    "Baixar o relatorio desta captura como arquivo, para anexar. Vem sempre completo.":
        "Download the report of this capture as a file, to attach. It is always complete.",
    "A linha de comando aponta para /tmp, /dev/shm ou /var/tmp. Software instalado nao roda de la; e o local "
    "escolhido justamente por ser gravavel por qualquer um. Cobre tambem biblioteca carregada de diretorio nao "
    "confiavel (mesmo badge, dois caminhos de deteccao: linha de comando e mapas de memoria).":
        "The command line points to /tmp, /dev/shm or /var/tmp. Installed software does not run from there; it is "
        "the place chosen precisely because anyone can write to it. Also covers a library loaded from an untrusted "
        "directory (same badge, two detection paths: command line and memory maps).",
    "Bibliotecas dos diretorios do sistema (%d)":
        "Libraries from the system directories (%d)",
    "Qual coletor produziu este achado (ebpf, persistence, integrity, heuristic...)":
        "Which collector produced this finding (ebpf, persistence, integrity, heuristic...)",
    "Como esta captura foi colhida e conferida, frente as normas":
        "How this capture was collected and checked, against the standards",
    "Coleta e Custodia":
        "Collection and Custody",
    "Custodia: o que foi preservado do artefato para a pericia. A aquisicao e DIRIGIDA (D-%d): hash, metadado e um "
    "recorte pequeno, o suficiente para identificar e direcionar. A massa que PROVA e trabalho de analise "
    "aprofundada, fora do host.":
        "Custody: what was preserved of the artifact for forensic analysis. The acquisition is DIRECTED (D-%d): "
        "hash, metadata and a small excerpt, enough to identify and direct. The bulk that PROVES is in-depth "
        "analysis work, off the host.",
    "Custodia":
        "Custody",
    "sem binario em disco (processo de kernel, ou caminho ilegivel)":
        "no binary on disk (kernel process, or unreadable path)",
    "O achado nao aponta processo.":
        "The finding does not point to a process.",
    "Sem processo, nao ha pacote em uso a cruzar.":
        "Without a process, there is no package in use to cross-check.",
    "Controles e Resposta":
        "Controls and Response",
    "Acao recomendada":
        "Recommended action",
    "Antes de agir, o que a acao destroi":
        "Before acting, what the action destroys",
    "local (nao IP)":
        "local (not IP)",
    "Descarregar o modulo (rmmod) tira da memoria o codigo que provaria o rootkit, e um rootkit pode recusar ou "
    "falsear a descarga. Adquirir a memoria do kernel antes.":
        "Unloading the module (rmmod) removes from memory the code that would prove the rootkit, and a rootkit may "
        "refuse or fake the unload. Acquire the kernel memory first.",
    "Cruzar o horario da carga com o log de autenticacao e com o historico de comandos: quem estava no host "
    "naquele minuto.":
        "Cross-check the load time with the authentication log and the command history: who was on the host at "
        "that minute.",
    "Resposta (D%dFEND) e controles que mitigam a tecnica T%d.%d":
        "Response (D%dFEND) and controls that mitigate technique T%d.%d",
    "Descricao da tecnica T%d.%d":
        "Description of technique T%d.%d",
    "nao avaliado: base nao guardada no servidor":
        "not evaluated: base not stored on the server",
    "Conta":
        "Account",
    "O modulo entrou no kernel %d segundos apos o boot. Carga fora do boot e rotina em muitos casos (automontagem "
    "de midia, sistema de arquivos usado pela primeira vez, DKMS), e por isso sozinha nao acusa nada. Ela importa "
    "por ser o PRIMEIRO passo obrigatorio de todo rootkit de modulo: nao existe rootkit de kernel que nao tenha "
    "sido carregado em algum momento. Pertence a um pacote instalado, o que e a explicacao legitima mais comum.":
        "The module entered the kernel %d seconds after boot. Loading outside boot is routine in many cases (media "
        "automount, a file system used for the first time, DKMS), and so on its own it accuses nothing. It matters "
        "because it is the FIRST mandatory step of every module rootkit: there is no kernel rootkit that was not "
        "loaded at some point. It belongs to an installed package, which is the most common legitimate explanation.",
    "Fixar esta linha no topo":
        "Pin this row to the top",
    "Subir esta linha":
        "Move this row up",
    "Descer esta linha":
        "Move this row down",
    "Ocultar este host inativo da lista":
        "Hide this inactive host from the list",
    "Editar as etiquetas deste agente":
        "Edit the labels of this agent",
    "Critical: %d achado(s) na ultima captura":
        "Critical: %d finding(s) in the latest capture",
    "Ha quanto tempo o HOST esta ligado (desde o boot)":
        "How long the HOST has been up (since boot)",
    "Ha quanto tempo o AGENTE esta capturando (desde que subiu)":
        "How long the AGENT has been capturing (since it started)",
    "O AGENTE passou de dois ciclos sem falar com o servidor. O host pode estar de pe: isto e o estado do AGENTE":
        "The AGENT went more than two cycles without talking to the server. The host may be up: this is the state "
        "of the AGENT",
    "Ultima vez que este AGENTE falou com o servidor":
        "Last time this AGENT talked to the server",
    "Abrir o relatorio deste agente":
        "Open the report of this agent",
    "Capturas anteriores deste agente e comparacao entre duas: mostra o que mudou de uma para a outra":
        "Earlier captures of this agent and comparison between two: shows what changed from one to the other",
    "Solicitar captura agora. Entra na fila e o agente executa no proximo check-in (ate ~%d ciclo); a captura leva "
    "o tempo configurado (capture_duration)":
        "Request a capture now. It enters the queue and the agent runs it at the next check-in (up to ~%d cycle); "
        "the capture takes the configured time (capture_duration)",
    "APENAS LAB: gera cenario de teste, ESPERA ficar pronto e captura em seguida. Entra na fila; o agente executa "
    "no proximo check-in":
        "LAB ONLY: generates the test scenario, WAITS for it to be ready and captures right after. It enters the "
        "queue; the agent runs it at the next check-in",
    "Avaliar a conformidade com o OpenSCAP (perfil padrao do servidor). Entra na fila; o agente executa no proximo "
    "check-in. Exige oscap e o conteudo SCAP no host; o resultado sai na tela Conformidade":
        "Evaluate compliance with OpenSCAP (server default profile). It enters the queue; the agent runs it at the "
        "next check-in. Requires oscap and the SCAP content on the host; the result shows on the Compliance screen",
    "Conformidade (OpenSCAP): rodadas, deriva entre elas e pedido por perfil":
        "Compliance (OpenSCAP): runs, drift between them and request by profile",
    "Reiniciar o agente (entra na fila)":
        "Restart the agent (enters the queue)",
    "Fila de comandos: %d pedido(s) aguardando este agente perguntar. Clique para ver, cancelar ou limpar. Nao "
    "confundir com a fila de ingestao (capturas), na tela Fila.":
        "Command queue: %d request(s) waiting for this agent to ask. Click to view, cancel or clear. Not to be "
        "confused with the ingestion queue (captures), on the Queue screen.",
    "Ultimo pedido":
        "Last request",
    "no agente: cenario + captura":
        "on the agent: scenario + capture",
    "Sem eBPF a captura se reduz ao que /proc mostra":
        "Without eBPF the capture is reduced to what /proc shows",
    "Sem privilegio o relatorio sai incompleto sem erro aparente":
        "Without privilege the report comes out incomplete with no visible error",
    "APENAS LAB: executa o cenario de teste, que planta artefatos conhecidos para aferir a deteccao.":
        "LAB ONLY: runs the test scenario, which plants known artifacts to gauge detection.",
    "Relatorio mais recente deste agente":
        "Most recent report of this agent",
    "Capturas deste agente, para achar a que este comando produziu":
        "Captures of this agent, to find the one this command produced",
    "Eventos deste agente na janela que cobre este comando":
        "Events of this agent in the window that covers this command",
    "Investigacao: atende este agente primeiro":
        "Investigation: serve this agent first",
    "Baixa: atende depois dos demais":
        "Low: serve it after the others",
    "Segundos desde o ultimo contato do agente.":
        "Seconds since the agent's last contact.",
    "nenhuma variavel da lista verificada":
        "no variable from the checked list",
    "Dominio resolvido pelo processo, capturado no proprio pacote. Puro registro por enquanto; e o insumo da "
    "analise de periodicidade de beaconing (regra futura, ainda nao implementada).":
        "Domain resolved by the process, captured from the packet itself. Plain record for now; it is the input of "
        "the beaconing periodicity analysis (future rule, not implemented yet).",
    "%d captura(s) seguinte(s) iguais":
        "%d following capture(s) identical",
    "desde ha %dm":
        "for %dm",
    "A propria ferramenta de seguranca do host. Aparece para explicar o que esta observando o sistema, nao como "
    "suspeita.":
        "The host's own security tool. It appears to explain what is observing the system, not as a suspect.",
    "O achado nao cita tecnica ATT&CK.":
        "The finding does not cite an ATT&CK technique.",
    "Medium: %d achado(s) na ultima captura":
        "Medium: %d finding(s) in the latest capture",
    "High: %d achado(s) na ultima captura":
        "High: %d finding(s) in the latest capture",
    "leitura de memoria de outro processo":
        "read memory of another process",
    "Confianca (provavel): forte indicio, coerente, mas nao confirmado":
        "Confidence (probable): strong indication, coherent, but not confirmed",
    "Quantos achados citam esta tecnica":
        "How many findings cite this technique",
    "Resposta (D%dFEND) e controles que mitigam esta tecnica":
        "Response (D%dFEND) and controls that mitigate this technique",
    "Ver controles":
        "View controls",
    "Controles e resposta: D%dFEND: nao avaliado; do NIST SP %d-%d: nao avaliado; CIS: nao avaliado.":
        "Controls and response: D%dFEND: not evaluated; NIST SP %d-%d: not evaluated; CIS: not evaluated.",
    "Descricao da tecnica na aba ATT&CK":
        "Description of the technique in the ATT&CK tab",
    "CSF %d.%d, ISO/IEC %d, PCI DSS (pelos controles do %d-%d)":
        "CSF %d.%d, ISO/IEC %d, PCI DSS (through the %d-%d controls)",
    "nao avaliado: depende do SP %d-%d e do NIST OLIR":
        "not evaluated: depends on SP %d-%d and NIST OLIR",
    "Rotulo sem representacao visual definida: o coletor sinalizou algo que esta tela ainda nao sabe desenhar":
        "Label without a defined visual representation: the collector flagged something this screen cannot draw yet",
    "nao avaliado":
        "not evaluated",
    "%d-%d: nao avaliado":
        "%d-%d: not evaluated",
    "CIS: nao avaliado":
        "CIS: not evaluated",
    "CSF %d.%d: nao avaliado":
        "CSF %d.%d: not evaluated",
    "O executavel sumiu do disco com o processo vivo. Apagar a amostra apos executar e tecnica corrente para "
    "impedir analise (ATT&CK T%d.%d).":
        "The executable vanished from disk while the process is alive. Deleting the sample after running it is a "
        "common technique to prevent analysis (ATT&CK T%d.%d).",
    "mount() executado por este processo. Volume normal e alto (systemd, autofs, runtime de conteiner, "
    "automontagem de midia). O que muda a leitura e a companhia: montagem com MS_BIND logo depois de uma troca de "
    "namespace e a forma corrente de trazer um caminho do host para dentro de um conteiner.":
        "mount() run by this process. Normal and high volume (systemd, autofs, container runtime, media "
        "automount). What changes the reading is the company: a mount with MS_BIND right after a namespace change "
        "is the usual way to bring a host path into a container.",
    "pivot_root substitui a raiz que o processo enxerga. Fora de um runtime de conteiner iniciando um conteiner, e "
    "o passo que transforma uma troca de namespace em acesso efetivo a outra arvore de arquivos, e e a segunda "
    "metade de uma fuga de conteiner: a primeira (setns/unshare) ja tem sinal proprio, e as duas no mesmo processo "
    "descrevem a fuga inteira.":
        "pivot_root replaces the root the process sees. Outside a container runtime starting a container, it is "
        "the step that turns a namespace change into effective access to another file tree, and it is the second "
        "half of a container escape: the first (setns/unshare) already has its own signal, and both in the same "
        "process describe the whole escape.",
    "Ver processo":
        "View process",
    "abrir o relatorio do host":
        "open the host report",
    "Outros nomes pelos quais este host e conhecido (aliases e DNS reverso)":
        "Other names by which this host is known (aliases and reverse DNS)",
    "inet_csk_accept: alguem do lado de fora se conectou a este processo. Rotina de servidor; util para saber quem "
    "entrou em processo que nao deveria aceitar conexao nenhuma.":
        "inet_csk_accept: someone from outside connected to this process. Server routine; useful to know who got "
        "into a process that should not accept any connection.",
    "nenhuma capability de alto impacto":
        "no high-impact capability",
    "Achados da captura mais recente de cada host, somados.":
        "Findings of the most recent capture of each host, summed.",
    "ptrace ou process_vm_readv contra outro PID. Tecnica corrente de dump de credencial em memoria e de injecao "
    "de codigo em processo alheio.":
        "ptrace or process_vm_readv against another PID. Common technique for dumping credentials from memory and "
        "for injecting code into another process.",
    "memfd_create monta a base da execucao fileless, mas tambem e uso corrente de software legitimo (systemd, "
    "navegadores, IPC via shared-memory). So vira execucao de fato quando o processo roda a partir dai; esse caso "
    "mais forte ja tem sinal proprio (binario apagado/memfd em execucao).":
        "memfd_create builds the base of fileless execution, but is also common in legitimate software (systemd, "
        "browsers, IPC via shared memory). It only becomes actual execution when the process runs from there; that "
        "stronger case already has its own signal (deleted/memfd binary in execution).",
    "vfs_unlink. Volume normal e alto (rm, gerenciador de pacote); o julgamento fino sobre padrao anti-forense "
    "fica para a regra que cruza com o restante do comportamento do processo.":
        "vfs_unlink. Normal and high volume (rm, package manager); the fine judgment about an anti-forensic "
        "pattern is left to the rule that cross-checks with the rest of the process behavior.",
    "chmod ou fchmodat com setuid ou setgid. O instalador de pacotes faz isso nos binarios dele; fora dele, e o "
    "jeito de deixar uma porta de volta a root (T%d.%d).":
        "chmod or fchmodat with setuid or setgid. The package installer does this to its binaries; outside it, it "
        "is the way to leave a way back to root (T%d.%d).",
    "o que esta ferramenta NAO conclui, e quem conclui":
        "what this tool does NOT conclude, and who concludes",
    "Por que este achado a motiva":
        "Why this finding motivates it",
    "Identificador do processo envolvido.":
        "Identifier of the process involved.",
    "Filtra a aba Findings para os %d achado(s) que citam esta tecnica":
        "Filters the Findings tab to the %d finding(s) that cite this technique",
    "Os achados desta tecnica sao sobre arquivo, conta ou kernel, e nao sobre um processo":
        "The findings of this technique are about a file, an account or the kernel, not about a process",
    "achados sem processo":
        "findings without a process",
    "nao guardada no servidor (--controles-baixar).":
        "not stored on the server (--controles-baixar).",
    "sem ancestral capturado nesta janela":
        "no ancestor captured in this window",
    "sem tecnica ATT&CK":
        "no ATT&CK technique",
    "Achados distintos do dia; clique para abrir a lista de eventos do dia":
        "Distinct findings of the day; click to open the list of events of the day",
    "mprotect trocou uma pagina de memoria para executavel. Assinatura classica de shellcode desempacotado em "
    "runtime ou de JIT abusado.":
        "mprotect switched a memory page to executable. Classic signature of shellcode unpacked at runtime or of "
        "abused JIT.",
    "Chamada a bpf() por um processo que nao e o proprio coletor. E a mesma capacidade usada por rootkits modernos "
    "de eBPF; raro em processo comum.":
        "Call to bpf() by a process that is not the collector itself. It is the same capability used by modern "
        "eBPF rootkits; rare in an ordinary process.",
    "Nome do servidor declarado em claro pelo proprio ClientHello, no socket da conexao. Alcanca o que o DNS nao "
    "alcanca: destino resolvido por cache, endereco fixo sem consulta, ou resolucao por DoH. Puro registro, como o "
    "DNS: o valor esta em cruzar o nome com listas de ameaca e em amarrar o nome ao fluxo que de fato aconteceu, e "
    "nao a uma consulta feita ao lado dele.":
        "Server name declared in clear text by the ClientHello itself, on the connection socket. It reaches what "
        "DNS does not: a destination resolved from cache, a fixed address without a lookup, or resolution through "
        "DoH. Plain record, like DNS: the value is in cross-checking the name with threat lists and in tying the "
        "name to the flow that actually happened, and not to a lookup made next to it.",
    "utimensat ou utimes: a data de acesso ou de modificacao de um arquivo foi trocada. E o que o touch -d e o cp -p fazem, "
    "e tambem o que se faz para esconder quando um arquivo foi plantado (timestomp, T%d.%d).":
        "utimensat or utimes: the access or modification date of a file was changed. It is what touch -d and cp -p do, and "
        "also what is done to hide when a file was planted (timestomp, T%d.%d).",
    "Apagar, mover ou editar o arquivo destroi o inode e as datas (mtime, ctime), que sustentam a linha do tempo. "
    "Copiar com hash e metadados antes.":
        "Deleting, moving or editing the file destroys the inode and the dates (mtime, ctime), which support the "
        "timeline. Copy with hash and metadata first.",
    "Encerrar o processo apaga a memoria dele, que pode ser a unica copia do codigo injetado ou do binario ja "
    "apagado do disco. Adquirir a memoria (e o /proc/<pid>/exe) antes de encerrar.":
        "Killing the process erases its memory, which may be the only copy of the injected code or of the binary "
        "already deleted from disk. Acquire the memory (and /proc/<pid>/exe) before killing.",
    "Contagem de itens inventariados nesta captura (baseline).":
        "Count of items inventoried in this capture (baseline).",
    "Fila de ingestao por estado.":
        "Ingestion queue by state.",
    "Recolher os detalhes de todos os hosts":
        "Collapse the details of all hosts",
    "Low: %d achado(s) na ultima captura":
        "Low: %d finding(s) in the latest capture",
    "cenario de teste foi concluido as %d-%d-%d %d:%d:%d (ha %dh %dm). Nada em execucao agora.":
        "test scenario finished at %d-%d-%d %d:%d:%d (%dh %dm ago). Nothing running now.",
    "(nao avaliado)":
        "(not evaluated)",
    "Terminou e aguarda o pai recolher o status. E rotina de sistema; so informa quando acumula ou quando o pai "
    "desapareceu.":
        "It ended and waits for the parent to collect the status. It is system routine; it only matters when it "
        "piles up or when the parent is gone.",
    "mknod ou mknodat: dispositivo de bloco ou de caractere, fifo ou socket criado por este processo. Fora do udev "
    "e de scripts com mkfifo, um dispositivo criado a mao da acesso direto a disco ou memoria.":
        "mknod or mknodat: block or character device, fifo or socket created by this process. Outside udev and "
        "scripts with mkfifo, a hand-made device gives direct access to disk or memory.",
    "arquivo so em memoria (memfd)":
        "file only in memory (memfd)",
    "memoria tornada executavel":
        "memory made executable",
    "Nao remover o arquivo antes de preservar a biblioteca: ela e a amostra. Remover /etc/ld.so.preload tambem NAO "
    "desmapeia a biblioteca dos processos que ja estao rodando, que continuam com ela em memoria ate reiniciarem.":
        "Do not remove the file before preserving the library: it is the sample. Removing /etc/ld.so.preload also "
        "does NOT unmap the library from the processes already running, which keep it in memory until they restart.",
    "Copia e hash de cada arquivo com o bit, antes de qualquer correcao":
        "Copy and hash of each file with the bit, before any correction",
    "o arquivo e a prova; remover o bit ou apagar perde o estado encontrado":
        "the file is the evidence; removing the bit or deleting loses the state found",
    "O coletor nao declarou a confianca deste achado":
        "The collector did not declare the confidence of this finding",
    "confianca nao informada":
        "confidence not reported",
    "Cada cor e uma severidade, com a letra e a quantidade":
        "Each color is a severity, with the letter and the count",
    "baixo. Info fica de fora: e inventario e aparece em toda captura. A borda do dia (ou da hora) tem a cor da "
    "severidade mais alta presente.":
        "low. Info is left out: it is inventory and appears in every capture. The border of the day (or the hour) "
        "has the color of the highest severity present.",
    "o intervalo desde a captura anterior foi bem maior que o tipico recente do host (agente parado, host "
    "desligado ou entrega interrompida); quando a cadencia muda, como ao passar ao modo ocioso, so as primeiras "
    "capturas da cadencia nova sao marcadas. Achados Baixos variam com a atividade normal e nao disparam nenhuma "
    "destas marcas.":
        "the interval since the previous capture was much larger than the recent typical for the host (agent "
        "stopped, host off or delivery interrupted); when the cadence changes, as when moving to idle mode, only "
        "the first captures of the new cadence are marked. Low findings vary with normal activity and trigger none "
        "of these marks.",
    "Capacidades dos hosts":
        "Host capabilities",
    "Cenario de teste":
        "Test scenario",
    "Pedido (Local)":
        "Request (Local)",
    "Pedido (UTC)":
        "Request (UTC)",
    "captura %d":
        "capture %d",
    "visto em %d de %d capturas":
        "seen in %d of %d captures",
    "auto: captura sozinho":
        "auto: captures on its own",
    "agora: uma captura":
        "now: one capture",
    "Isencao do systemd na troca para root":
        "systemd exemption on the switch to root",
    "pid1: so enquanto roda o programa do PID 1":
        "pid1: only while it runs the program of PID 1",
    "name: pelo nome, mais frouxa":
        "name: by the name, looser",
    "none: nenhuma isencao":
        "none: no exemption",
    "Agentes por estado (regra da tela Hosts).":
        "Agents by state (Hosts screen rule).",
    "A tabela se atualiza sozinha a cada %d s, sem recarregar a pagina":
        "The table refreshes on its own every %d s, without reloading the page",
    "atualiza a cada %d s":
        "refreshes every %d s",
    "Estado do agente":
        "Agent state",
    "Nome curto e UUID estavel da origem da captura":
        "Short name and stable UUID of the capture source",
    "Achados da ultima captura, por severidade":
        "Findings of the latest capture, by severity",
    "Momento da ultima captura recebida, hora local e UTC":
        "Time of the latest capture received, local time and UTC",
    "AGENDADOR: proxima captura esperada, a partir do ciclo do agente (capture_duration + interval). O agente "
    "captura sozinho nessa cadencia; o icone de captura na acao pede uma captura agora, fora do ciclo.":
        "SCHEDULER: next expected capture, from the agent cycle (capture_duration + interval). The agent captures "
        "on its own at that cadence; the capture icon in the action requests a capture now, outside the cycle.",
    "Uptime do host (desde o boot) e do agente (desde que subiu)":
        "Uptime of the host (since boot) and of the agent (since it started)",
    "Estado do AGENTE, nao do host: verde = falou com o servidor dentro do intervalo esperado; vermelho = passou "
    "de dois ciclos sem falar":
        "State of the AGENT, not of the host: green = talked to the server within the expected interval; red = "
        "went more than two cycles without talking",
    "Abrir relatorio, historico, pedir captura agora, cenario de teste (lab), reiniciar":
        "Open report, history, request capture now, test scenario (lab), restart",
    "Voltar para a tela Manager":
        "Back to the Manager screen",
    "Momento em que o agente capturou estes dados. O relatorio descreve o host NAQUELE instante, e nao agora. "
    "Coletado pelo servidor em %d-%d-%d %d:%d:%d (atraso de %ds).":
        "Time when the agent captured this data. The report describes the host AT THAT instant, not now. Collected "
        "by the server at %d-%d-%d %d:%d:%d (delay of %ds).",
    "Captura anterior, mais antiga que esta (cenario de teste)":
        "Previous capture, older than this one (test scenario)",
    "Posicao desta captura na linha do tempo deste agente, da mais antiga para a mais recente.":
        "Position of this capture in the timeline of this agent, from the oldest to the most recent.",
    "captura %d de %d":
        "capture %d of %d",
    "Captura feita logo depois de o chaos_maker montar o cenario de teste. Os achados desta captura foram "
    "PLANTADOS de proposito no laboratorio.":
        "Capture made right after chaos_maker set up the test scenario. The findings of this capture were PLANTED "
        "on purpose in the lab.",
    "cenario de teste":
        "test scenario",
    "Proxima captura, mais recente que esta (completa)":
        "Next capture, more recent than this one (complete)",
    "Ir para a captura mais recente deste agente":
        "Go to the most recent capture of this agent",
    "Baixar este relatorio como arquivo, para anexar. Vem sempre completo e identico ao que esta na tela, sem a "
    "barra de navegacao.":
        "Download this report as a file, to attach. It is always complete and identical to what is on screen, "
        "without the navigation bar.",
    "Capturas anteriores deste agente e comparacao entre duas":
        "Earlier captures of this agent and comparison between two",
    "Calendario de achados deste host":
        "Findings calendar of this host",
    "Calendario de capturas e coletas deste host":
        "Calendar of captures and collections of this host",
    "Por padrao a tela traz so o detalhe dos processos com sinal, para o relatorio grande abrir rapido. O arquivo "
    "baixado e sempre completo.":
        "By default the screen brings only the detail of processes with a signal, so the large report opens fast. "
        "The downloaded file is always complete.",
    "Fato tecnico, resposta e custodia desta captura, ligados entre si (nova aba)":
        "Technical fact, response and custody of this capture, linked together (new tab)",
    "Inventario de pacotes desta captura e o SBOM (CycloneDX e SPDX) para baixar (nova aba)":
        "Package inventory of this capture and the SBOM (CycloneDX and SPDX) to download (new tab)",
    "Pacotes / SBOM":
        "Packages / SBOM",
    "Achados desta captura em STIX %d.%d, para importar no MISP ou no OpenCTI":
        "Findings of this capture in STIX %d.%d, to import into MISP or OpenCTI",
    "Solicitar captura agora: entra na fila, o agente executa no proximo check-in (ate ~%d ciclo)":
        "Request a capture now: it enters the queue, the agent runs it at the next check-in (up to ~%d cycle)",
    "APENAS LAB: cenario de teste por %ds, depois captura":
        "LAB ONLY: test scenario for %ds, then capture",
    "Conformidade pelo OpenSCAP: rodadas, deriva entre elas e pedido de avaliacao por perfil":
        "Compliance through OpenSCAP: runs, drift between them and evaluation request by profile",
    "Conformidade (OpenSCAP)":
        "Compliance (OpenSCAP)",
    "relogio do host conferido (desvio abaixo de %d s)":
        "host clock checked (deviation below %d s)",
    "Nome qualificado. Vazio significa que 'hostname -f' nao resolve neste host, o que e comum e legitimo.":
        "Qualified name. Empty means 'hostname -f' does not resolve on this host, which is common and legitimate.",
    "Identificador estavel da origem da captura: hostname e endereco mudam, este nao.":
        "Stable identifier of the capture source: hostname and address change, this one does not.",
    "Rotas e vizinhos lidos de /proc/net/route, /proc/net/ipv%d_route e /proc/net/arp no instante da captura.":
        "Routes and neighbors read from /proc/net/route, /proc/net/ipv%d_route and /proc/net/arp at the instant of "
        "the capture.",
    "Esta captura foi feita com o cenario de teste (chaos_maker) em execucao, PID %d, %d, %d. Os achados podem "
    "misturar artefatos plantados pelo teste com o que mais acontecia no host; o relatorio nao separa uns dos "
    "outros.":
        "This capture was made with the test scenario (chaos_maker) running, PID %d, %d, %d. The findings may mix "
        "artifacts planted by the test with whatever else was happening on the host; the report does not separate "
        "one from the other.",
    "Achados":
        "Findings",
    "(%d tecnicas)":
        "(%d techniques)",
    "Binario apagado do disco com o processo em execucao":
        "Binary deleted from disk with the process running",
    "Acessou memoria de outro processo (ptrace/process_vm_readv)":
        "Accessed memory of another process (ptrace/process_vm_readv)",
    "Criou memoria de arquivo anonima (memfd_create)":
        "Created an anonymous file in memory (memfd_create)",
    "Concedeu execucao a regiao de memoria (mprotect)":
        "Granted execution to a memory region (mprotect)",
    "Processo novo nesta captura, ausente na anterior.":
        "New process in this capture, absent from the previous one.",
    "Sozinho e neutro (todo host cria processos o tempo todo). O valor forense esta em CRUZAR com o resto da "
    "arvore: processo novo com caminho gravavel, ou novo direto sob PID %d sem passar por um gerenciador de "
    "servico conhecido, pesa mais que o badge isolado.":
        "Alone it is neutral (every host creates processes all the time). The forensic value is in CROSS-CHECKING "
        "with the rest of the tree: a new process with a writable path, or new directly under PID %d without going "
        "through a known service manager, weighs more than the badge alone.",
    "Falhas de rede: retransmissoes TCP mais pacotes descartados, somadas, deste processo E DE TODOS OS "
    "DESCENDENTES dele.":
        "Network failures: TCP retransmissions plus dropped packets, summed, of this process AND ALL ITS "
        "DESCENDANTS.",
    "Pode ser so problema de infraestrutura (link instavel, MTU errado). Tambem e a assinatura de C%d mal "
    "configurado ou de exfiltracao para um destino que bloqueia/reseta a conexao repetidamente. O badge do pai "
    "pode ser MAIOR que a soma dos filhos visiveis: ele conta a subarvore inteira, inclusive os ramos ainda nao "
    "expandidos. O painel de detalhe mostra as duas leituras, deste processo e com os descendentes.":
        "It may be just an infrastructure problem (unstable link, wrong MTU). It is also the signature of a "
        "misconfigured C%d or of exfiltration to a destination that blocks/resets the connection repeatedly. The "
        "parent badge may be LARGER than the sum of the visible children: it counts the whole subtree, including "
        "branches not expanded yet. The detail panel shows both readings, this process alone and with the "
        "descendants.",
    "Sessao SSH ativa: de entrada (o processo sshd da sessao) ou de saida (o cliente ssh). O servico sshd que "
    "apenas escuta, o ssh-agent e o ssh-keygen nao acendem. Rotina de administracao remota; o valor forense esta "
    "em cruzar QUEM entrou (loginuid) e QUANDO com o log de autenticacao do host, nao no badge isolado.":
        "Active SSH session: incoming (the sshd process of the session) or outgoing (the ssh client). The sshd "
        "service that only listens, ssh-agent and ssh-keygen do not light up. Remote administration routine; the "
        "forensic value is in cross-checking WHO logged in (loginuid) and WHEN with the host authentication log, "
        "not in the badge alone.",
    "Processo congelado aguardando decisao de um EDR/AV via fanotify (o kernel PAUSA o processo ate o inspector "
    "responder). Congelamento prolongado pode ser o proprio EDR travado, ou um ataque de negacao de servico contra "
    "ele: o incidente pode estar no inspector, nao no alvo.":
        "Process frozen waiting for an EDR/AV decision through fanotify (the kernel PAUSES the process until the "
        "inspector answers). Prolonged freezing may be the EDR itself stuck, or a denial of service attack against "
        "it: the incident may be in the inspector, not in the target.",
    "Processo dentro de um conteiner (identificado pelo cgroup). Isola do host, mas tambem e o ponto de partida de "
    "toda fuga de conteiner: o proximo passo a checar e o badge NS_CHANGE (setns/unshare) no mesmo processo ou nos "
    "descendentes dele.":
        "Process inside a container (identified by the cgroup). It is isolated from the host, but it is also the "
        "starting point of every container escape: the next step to check is the NS_CHANGE badge (setns/unshare) "
        "in the same process or in its descendants.",
    "Clique num icone da barra de Filters para isolar so os processos com aquele sinal. Esta lista e a mesma fonte "
    "que desenha os icones (src/core/badges.py): nunca fica desatualizada em relacao aos botoes ao lado.":
        "Click an icon in the Filters bar to isolate only the processes with that signal. This list is the same "
        "source that draws the icons (src/core/badges.py): it never gets out of date with the buttons beside it.",
    "A linha de comando aponta para /tmp, /dev/shm ou /var/tmp. Software instalado nao roda de la; e o local "
    "escolhido justamente por ser gravavel por qualquer um.":
        "The command line points to /tmp, /dev/shm or /var/tmp. Installed software does not run from there; it is "
        "the place chosen precisely because anyone can write to it.",
    "Carregou biblioteca fora dos diretorios do sistema, caminho usado para injetar codigo em processo legitimo.":
        "Loaded a library from outside the system directories, a path used to inject code into a legitimate "
        "process.",
    "Retransmissoes ou descartes TCP no processo. Indica problema de rede ou destino que nao responde; sozinho nao "
    "e indicio de seguranca.":
        "TCP retransmissions or drops in the process. Indicates a network problem or a destination that does not "
        "answer; alone it is not a security indicator.",
    "Cada bit e um sinal observado. O VALOR somado nao mede gravidade: o nivel exibido vem dos sinais presentes, e "
    "sobe um degrau quando dois ou mais de peso coincidem.":
        "Each bit is an observed signal. The summed VALUE does not measure severity: the level shown comes from "
        "the signals present, and goes up one step when two or more weighty ones coincide.",
    "Fora da janela (modo hibrido): %d evento(s) de seguranca, %d com gatilho, de %d-%d-%d %d:%d:%d a %d-%d-%d "
    "%d:%d:%d.":
        "Outside the window (hybrid mode): %d security event(s), %d with a trigger, from %d-%d-%d %d:%d:%d to "
        "%d-%d-%d %d:%d:%d.",
    "Processo":
        "Process",
    "%d registro(s) alem dos %d exibidos.":
        "%d record(s) beyond the %d shown.",
    "Custodia desta captura: sem problema na conferencia":
        "Custody of this capture: no problem in the check",
    "impressao da chave do agente":
        "agent key fingerprint",
    "conferida com a chave publica cadastrada do agente":
        "checked against the registered public key of the agent",
    "Coletores nesta captura: %d concluido(s)":
        "Collectors in this capture: %d completed",
    "%d nao concluido(s)":
        "%d not completed",
    "a ausencia de achado deles NAO significa nada encontrado.":
        "their absence of findings does NOT mean nothing was found.",
    "deteccao yara_arquivos v%d.%d: nao executado (desligado (forensics.yara.enabled: false))":
        "detection yara_arquivos v%d.%d: not run (disabled (forensics.yara.enabled: false))",
    "Motor das sondas":
        "Probe engine",
    "Limpa o filtro de severidade e volta a mostrar todos os achados desta captura":
        "Clears the severity filter and shows all findings of this capture again",
    "Ver todos os niveis":
        "View all levels",
    "Como ler os achados":
        "How to read the findings",
    "Cada linha e um":
        "Each row is a",
    "achado":
        "finding",
    "o que foi encontrado, quao grave, QUEM encontrou (a fonte) e a evidencia bruta que sustenta a conclusao. "
    "Clique num achado para abrir a evidencia, a acao recomendada, a":
        "what was found, how severe, WHO found it (the source) and the raw evidence that supports the conclusion. "
        "Click a finding to open the evidence, the recommended action, the",
    "custodia":
        "custody",
    "Severidade e o que fazer":
        "Severity and what to do",
    "inventario: referencia, sem acao":
        "inventory: reference, no action",
    "A severidade sai da leitura unica do score (os sinais nomeados). A":
        "Severity comes from the single reading of the score (the named signals). The",
    "ao lado dela modula tudo: uma heuristica critica pede confirmacao antes de conclusao.":
        "next to it modulates everything: a critical heuristic calls for confirmation before conclusion.",
    "clique para ver so aquela severidade; 'Ver todos os niveis' limpa o filtro.":
        "click to see only that severity; 'View all levels' clears the filter.",
    "Quando o achado diz respeito a um processo, aparece 'Ver processo', que leva a ele na arvore. Isso acontece "
    "em dois casos: o achado nomeia o PID, ou o caminho que ele denuncia esta sendo executado por alguem. Se o "
    "processo ja nao estiver nesta captura, a tela diz isso: e resposta, nao falha.":
        "When the finding concerns a process, 'View process' appears, which takes you to it in the tree. This "
        "happens in two cases: the finding names the PID, or the path it reports is being executed by someone. If "
        "the process is no longer in this capture, the screen says so: it is an answer, not a failure.",
    "%d achado(s)":
        "%d finding(s)",
    "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, antes de "
    "qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: e assim que um "
    "rootkit de espaco de usuario esconde arquivo, processo e conexao sem precisar entrar no kernel. Uso legitimo "
    "existe e e raro (instrumentacao, malloc alternativo). A biblioteca listada nao pertence a pacote nenhum.":
        "The /etc/ld.so.preload file makes this library load into EVERY process started on the host, before any "
        "other. Whoever controls that file controls what each program on the host sees: that is how a user-space "
        "rootkit hides files, processes and connections without entering the kernel. Legitimate use exists and is "
        "rare (instrumentation, alternative malloc). The listed library belongs to no package.",
    "nao adquirido: aquisicao desligada na configuracao deste agente":
        "not acquired: acquisition disabled in the configuration of this agent",
    "A ferramenta prova que a biblioteca e carregada em todo processo e diz de onde ela veio. O que ela esconde so "
    "se descobre lendo o codigo dela.":
        "The tool proves that the library is loaded into every process and says where it came from. What it hides "
        "is only found out by reading its code.",
    "Leva ao processo na arvore (PID %d). Se ele nao estiver nesta captura, a tela diz isso em vez de falhar em "
    "silencio.":
        "Takes you to the process in the tree (PID %d). If it is not in this capture, the screen says so instead "
        "of failing silently.",
    "Leva ao processo na arvore (PID %d)":
        "Takes you to the process in the tree (PID %d)",
    "Destaca as vulnerabilidades dos pacotes usados por estes processos (PID %d)":
        "Highlights the vulnerabilities of the packages used by these processes (PID %d)",
    "Desabilitar ou apagar a conta pode avisar o atacante (sessao derrubada, tarefa agendada falhando) e apaga o "
    "historico ligado a ela. Registrar sessoes abertas, chaves autorizadas e tarefas da conta antes.":
        "Disabling or deleting the account may warn the attacker (session dropped, scheduled task failing) and "
        "erases the history tied to it. Record open sessions, authorized keys and tasks of the account first.",
    "processo":
        "process",
    "Captura de trafego e da memoria do processo antes de encerra-lo":
        "Capture of the traffic and of the process memory before killing it",
    "o comando que chega pelo socket so existe em transito e na memoria":
        "the command that arrives through the socket only exists in transit and in memory",
    "Usuario dono do mecanismo (ex.: dono do authorized_keys).":
        "User who owns the mechanism (e.g. owner of authorized_keys).",
    "Quantas chaves SSH aceitam login para este usuario.":
        "How many SSH keys accept login for this user.",
    "Comentario/identidade de cada chave, para reconhecer o dono.":
        "Comment/identity of each key, to recognize the owner.",
    "MITRE ATT&CK e um catalogo publico de tecnicas de adversarios documentadas a partir de ataques observados. As "
    "tecnicas abaixo, na ordem do kill chain, sao as citadas pelos achados desta captura. As descricoes ficam "
    "locais, para o relatorio ser legivel offline.":
        "MITRE ATT&CK is a public catalog of adversary techniques documented from observed attacks. The techniques "
        "below, in kill chain order, are those cited by the findings of this capture. The descriptions are kept "
        "locally, so the report is readable offline.",
    "tecnicas de ataque":
        "attack techniques",
    "As tecnicas abaixo sao as que os achados desta captura citam, apresentadas na":
        "The techniques below are those the findings of this capture cite, presented in",
    "(das primeiras taticas as ultimas), para se ler como uma progressao e nao como etiquetas soltas. O numero e "
    "quantos achados citam cada uma.":
        "(from the first tactics to the last), to be read as a progression and not as loose labels. The number is "
        "how many findings cite each one.",
    "As descricoes ficam guardadas localmente, para o relatorio continuar legivel sem internet; o link leva ao "
    "MITRE para quem tiver conexao.":
        "The descriptions are stored locally, so the report stays readable without internet; the link goes to "
        "MITRE for those who have a connection.",
    "Nome e tatica nos termos oficiais do MITRE ATT&CK for Enterprise; descricao curta em portugues, escrita para "
    "este relatorio a partir de":
        "Name and tactic in the official terms of MITRE ATT&CK for Enterprise; short description in Portuguese, "
        "written for this report from",
    "A versao do ATT&CK de cada verbete nao e registrada no catalogo local (src/core/attack.py).":
        "The ATT&CK version of each entry is not recorded in the local catalog (src/core/attack.py).",
    "%d tecnica(s)":
        "%d technique(s)",
    "em %d tatica(s): %d ligada(s) a processo, %d com controle ou resposta publicada.":
        "in %d tactic(s): %d tied to a process, %d with a published control or response.",
    "Cada coluna e uma tatica, na ordem do kill chain; cada quadrado e uma tecnica citada pelos achados. A cor da "
    "borda e a pior severidade entre esses achados":
        "Each column is a tactic, in kill chain order; each square is a technique cited by the findings. The "
        "border color is the worst severity among those findings",
    "Leva aos processos (PID %d) apontados pelos achados desta tecnica":
        "Takes you to the processes (PID %d) pointed to by the findings of this technique",
    "Comandos executados por um interpretador de shell. Num shell reverso, o interpretador recebe os comandos pela "
    "rede, de quem controla o host.":
        "Commands run by a shell interpreter. In a reverse shell, the interpreter receives the commands over the "
        "network, from whoever controls the host.",
    "Adicionar uma chave publica ao authorized_keys da acesso remoto silencioso e sem senha, que sobrevive a troca "
    "de senha.":
        "Adding a public key to authorized_keys gives silent, passwordless remote access that survives a password "
        "change.",
    "Precarregar uma biblioteca pelo ld.so.preload injeta codigo do atacante em todo processo dinamicamente "
    "ligado, o classico rootkit de userland.":
        "Preloading a library through ld.so.preload injects attacker code into every dynamically linked process, "
        "the classic userland rootkit.",
    "Leva aos processos (PID %d,%d) apontados pelos achados desta tecnica":
        "Takes you to the processes (PID %d,%d) pointed to by the findings of this technique",
    "Ver %d processos":
        "View %d processes",
    "Ligar o bit setuid ou setgid num executavel faz ele rodar com o dono do arquivo, normalmente root: e uma "
    "porta de volta ao privilegio que sobrevive a troca de senha.":
        "Setting the setuid or setgid bit on an executable makes it run as the file owner, usually root: it is a "
        "way back to privilege that survives a password change.",
    "Mudar atributos do arquivo, como o flag imutavel, faz o artefato resistir a remocao e a inspecao; e tecnica "
    "comum de anti-forense e anti-remocao sobre o proprio arquivo.":
        "Changing file attributes, such as the immutable flag, makes the artifact resist removal and inspection; "
        "it is a common anti-forensic and anti-removal technique on the file itself.",
    "Evidencia tecnica desta captura frente as normas de coleta e custodia: o que cada uma pede e o que a captura "
    "registrou. Nao e declaracao de conformidade juridica; os requisitos administrativos, fisicos e de "
    "procedimento humano ficam fora do que o agente mede.":
        "Technical evidence of this capture against the collection and custody standards: what each one asks and "
        "what the capture recorded. It is not a statement of legal compliance; the administrative, physical and "
        "human procedure requirements are outside what the agent measures.",
    "Normas e base de cada uma (%d)":
        "Standards and the basis of each one (%d)",
    "CPP, arts. %d-A a %d-F: Cadeia de custodia (Decreto-Lei %d.%d/%d, redacao da Lei %d.%d/%d) (texto oficial "
    "lido em %d-%d-%d)":
        "CPP, arts. %d-A to %d-F: Chain of custody (Decreto-Lei %d.%d/%d, as worded by Lei %d.%d/%d) (official "
        "text read on %d-%d-%d)",
    "Medido nesta captura":
        "Measured in this capture",
    "Identificacao do equipamento e da sessao":
        "Identification of the equipment and of the session",
    "Instante da captura e desvio do relogio do host":
        "Capture instant and host clock deviation",
    "Integridade e cadeia de custodia da captura":
        "Integrity and chain of custody of the capture",
    "Assinatura do agente conferida no servidor":
        "Agent signature checked on the server",
    "tabela de processos coletada; rede (rotas, ARP, interfaces) coletada; eventos fora da janela registrados "
    "(modo hibrido)":
        "process table collected; network (routes, ARP, interfaces) collected; events outside the window recorded "
        "(hybrid mode)",
    "coleta":
        "collection",
    "Desfecho de cada coletor e limites da aquisicao":
        "Outcome of each collector and limits of the acquisition",
    "coletor(es) nao executado(s): deteccao yara_arquivos v%d.%d":
        "collector(s) not run: detection yara_arquivos v%d.%d",
    "coleta e exame":
        "collection and examination",
    "Registro do metodo: versao do coletor, caso e operador":
        "Method record: collector version, case and operator",
    "versao do coletor %d.%d.%d":
        "collector version %d.%d.%d",
    "captura feita com o cenario de teste em execucao: o host foi alterado de proposito pelo teste":
        "capture made with the test scenario running: the host was changed on purpose by the test",
    "evitar que se altere o estado das coisas":
        "prevent the state of things from being changed",
    "Para cada tecnica ATT&CK desta captura: a resposta (MITRE D%dFEND), os controles que a mitigam (NIST SP %d-%d "
    "e CIS Controls, pelos mapeamentos do Center for Threat-Informed Defense) e, pelos controles do %d-%d, as "
    "subcategorias do NIST CSF %d.%d e os itens da ISO/IEC %d:%d e do PCI DSS que o NIST liga a elas. Ligacao "
    "indireta: o controle mitiga a tecnica, o que nao diz que o host o atende. Situacao: nenhuma base de controles "
    "guardada no servidor (--controles-baixar).":
        "For each ATT&CK technique of this capture: the response (MITRE D%dFEND), the controls that mitigate it "
        "(NIST SP %d-%d and CIS Controls, through the Center for Threat-Informed Defense mappings) and, through "
        "the %d-%d controls, the NIST CSF %d.%d subcategories and the ISO/IEC %d:%d and PCI DSS items that NIST "
        "ties to them. Indirect link: the control mitigates the technique, which does not say the host meets it. "
        "Status: no control base stored on the server (--controles-baixar).",
    "LGPD (Lei %d.%d/%d): referencia da ferramenta, quando o host trata dados pessoais":
        "LGPD (Lei %d.%d/%d): tool reference, when the host processes personal data",
    "Nao ha mapeamento publicado da LGPD a partir do ATT&CK; estes artigos sao a referencia da propria ferramenta, "
    "nao do legislador. Texto em":
        "There is no published mapping of the LGPD from ATT&CK; these articles are the tool's own reference, not "
        "the legislator's. Text at",
    "medidas de seguranca, tecnicas e administrativas, aptas a proteger os dados pessoais de acessos nao "
    "autorizados":
        "security measures, technical and administrative, able to protect personal data from unauthorized access",
    "Abre todos os cartoes":
        "Opens all cards",
    "Expandir todas":
        "Expand all",
    "Recolhe todos os cartoes":
        "Collapses all cards",
    "Recolher todas":
        "Collapse all",
    "Sys-Inspector v%d.%d.%d | Capturas / Coletas: todos os hosts":
        "Sys-Inspector v%d.%d.%d | Captures / Collections: all hosts",
    "Capturas / Coletas: todos os hosts":
        "Captures / Collections: all hosts",
    "Composicao da pior captura do dia; clique para listar as capturas":
        "Composition of the worst capture of the day; click to list the captures",
    "Critico: %d achado(s) na pior captura do dia":
        "Critical: %d finding(s) in the worst capture of the day",
    "Alto: %d achado(s) na pior captura do dia":
        "High: %d finding(s) in the worst capture of the day",
    "Medio: %d achado(s) na pior captura do dia":
        "Medium: %d finding(s) in the worst capture of the day",
    "Baixo: %d achado(s) na pior captura do dia":
        "Low: %d finding(s) in the worst capture of the day",
    "Sys-Inspector v%d.%d.%d | Capacidades dos hosts":
        "Sys-Inspector v%d.%d.%d | Host capabilities",
    "%d agente(s). O que cada host consegue medir (BTF verde: motor CO-RE, sem compilador) e exercitar. Cenario de "
    "teste limitado so diz que faltam ferramentas para as simulacoes; a captura normal nao muda. Verde = "
    "disponivel; vermelho = ausente.":
        "%d agent(s). What each host can measure (green BTF: CO-RE engine, no compiler) and exercise. A limited "
        "test scenario only says tools are missing for the simulations; the normal capture does not change. Green "
        "= available; red = missing.",
    "quanto vale um relatorio produzido neste host. Sem eBPF a captura se reduz ao que /proc mostra; sem "
    "privilegio ela sai incompleta SEM erro aparente, que e o pior caso, porque o relatorio parece integro.":
        "how much a report produced on this host is worth. Without eBPF the capture is reduced to what /proc "
        "shows; without privilege it comes out incomplete WITHOUT a visible error, which is the worst case, "
        "because the report looks intact.",
    "o que a afericao pode cobrar deste host. Um agente com cenario limitado nao acusa menos por falha da "
    "ferramenta: ele nao tem como gerar o que falta.":
        "what the gauging can demand from this host. An agent with a limited scenario does not report less because "
        "of a tool failure: it has no way to generate what is missing.",
    "As duas colunas existem porque as situacoes opostas (a deteccao falhou, ou nao havia o que detectar) produzem "
    "o mesmo resultado visivel: a ausencia. Sem esta tela, o analista deduz, e deduzir errado aqui leva a tratar "
    "host saudavel como comprometido, ou o contrario.":
        "The two columns exist because the opposite situations (detection failed, or there was nothing to detect) "
        "produce the same visible result: absence. Without this screen, the analyst guesses, and guessing wrong "
        "here leads to treating a healthy host as compromised, or the opposite.",
    "podman: o Amazon Linux %d nao publica o podman.":
        "podman: Amazon Linux %d does not publish podman.",
    "yara: o Amazon Linux %d nao publica o python%d-yara.":
        "yara: Amazon Linux %d does not publish python%d-yara.",
    "yara: python%d-yara ausente nos repositorios padrao do AlmaLinux; habilitar um repositorio que o publique "
    "antes de instalar.":
        "yara: python%d-yara missing from the default AlmaLinux repositories; enable a repository that publishes "
        "it before installing.",
    "yara: python%d-yara ausente nos repositorios padrao do Rocky; habilitar um repositorio que o publique antes "
    "de instalar.":
        "yara: python%d-yara missing from the default Rocky repositories; enable a repository that publishes it "
        "before installing.",
    "Cada linha e uma rodada do gerador de cenarios de teste, usada para provar que as deteccoes funcionam: o "
    "cenario sobe no agente, a captura e feita com ele de pe, e o relatorio dessa captura traz a afericao (o que "
    "foi gerado contra o que foi detectado).":
        "Each row is a run of the test scenario generator, used to prove that the detections work: the scenario "
        "comes up on the agent, the capture is made with it running, and the report of that capture carries the "
        "gauging (what was generated against what was detected).",
    "Cobertura ATT&CK: cenario x deteccao":
        "ATT&CK coverage: scenario x detection",
    "pedido na fila: o agente ainda nao buscou":
        "request in the queue: the agent has not fetched it yet",
    "entregue ao agente: cenario subindo e captura em curso":
        "delivered to the agent: scenario coming up and capture in progress",
    "captura feita: o cenario segue de pe ate o fim previsto":
        "capture done: the scenario stays up until the planned end",
    "o cenario terminou":
        "the scenario ended",
    "a rodada falhou: o motivo esta no registro de comandos":
        "the run failed: the reason is in the command log",
    "pedido cancelado antes de rodar":
        "request cancelled before running",
    "Avaliacao pelo OpenSCAP com o conteudo SCAP instalado no host (scap-security-guide). O agente roda a "
    "avaliacao so quando pedida aqui; o resultado chega na captura seguinte, cruzado com o que ela observou em "
    "execucao. O script de correcao e o que o proprio OpenSCAP gera: a ferramenta nao o executa. Um perfil que o "
    "conteudo do host nao traz volta recusado, com a lista dos perfis disponiveis.":
        "Evaluation through OpenSCAP with the SCAP content installed on the host (scap-security-guide). The agent "
        "runs the evaluation only when requested here; the result arrives in the next capture, cross-checked with "
        "what it observed running. The remediation script is the one OpenSCAP itself generates: the tool does not "
        "run it. A profile the host content does not carry comes back refused, with the list of available profiles.",
    "o agente so avalia se os dois estiverem instalados nele; sem eles o pedido volta com o motivo.":
        "the agent only evaluates if both are installed on it; without them the request comes back with the reason.",
    "Nenhuma avaliacao recebida deste agente. Se o pedido ja foi feito, o desfecho aparece na fila de comandos: "
    "sem o oscap ou sem o conteudo SCAP no host, o agente responde o motivo.":
        "No evaluation received from this agent. If the request was already made, the outcome shows in the command "
        "queue: without oscap or without the SCAP content on the host, the agent answers with the reason.",
    "historico":
        "history",
    "integra, %d registro(s) de custodia, %d captura(s) so com lapide (conteudo removido, elo preservado; %d delas "
    "em arquivo frio: nenhum), %d sem registro de custodia.":
        "intact, %d custody record(s), %d capture(s) with only a tombstone (content removed, link preserved; %d of "
        "them in cold storage: none), %d without a custody record.",
    "%d captura(s) conferida(s), %d com problema. Capturas gravadas antes desta conferencia existir aparecem como "
    "nao conferidas.":
        "%d capture(s) checked, %d with a problem. Captures stored before this check existed show as not checked.",
    "primeira captura":
        "first capture",
    "deteccao yara_arquivos v%d.%d: nao executado":
        "detection yara_arquivos v%d.%d: not run",
    "Controles e resposta (CTID, NIST OLIR, D%dFEND)":
        "Controls and response (CTID, NIST OLIR, D%dFEND)",
    "Ver os eventos deste agente em ordem, junto com os dos demais hosts":
        "View the events of this agent in order, together with those of the other hosts",
    "linha do tempo deste agente":
        "timeline of this agent",
    "Abrir o relatorio da captura mais recente":
        "Open the report of the most recent capture",
    "relatorio atual":
        "current report",
    "Conferir a cadeia de custodia das capturas deste agente":
        "Check the chain of custody of the captures of this agent",
    "O numero ao lado do rotulo e um campo de bits: cada bit e um sinal observado, e o valor em si nao mede "
    "gravidade. O nivel exibido e o maior entre os sinais presentes, elevado um degrau quando dois ou mais sinais "
    "de peso coincidem no mesmo processo.":
        "The number next to the label is a bit field: each bit is an observed signal, and the value itself does "
        "not measure severity. The level shown is the highest among the signals present, raised one step when two "
        "or more weighty signals coincide in the same process.",
    "As %d capturas mais recentes, da mais antiga (esquerda) para a mais nova (direita). Cada marca e uma captura "
    "em que o comando estava presente. Reaparecer sempre indica persistencia ativa: o artefato volta depois de "
    "morto. Aparecer uma vez so sugere acao pontual. Sao incidentes diferentes.":
        "The %d most recent captures, from the oldest (left) to the newest (right). Each mark is a capture in "
        "which the command was present. Reappearing every time indicates active persistence: the artifact comes "
        "back after being killed. Appearing only once suggests a one-off action. They are different incidents.",
    "Presenca nas capturas":
        "Presence in the captures",
    "Exibindo as %d capturas mais recentes de %d guardadas. As mais antigas continuam no banco e entram na "
    "comparacao pelo endereco /diff.":
        "Showing the %d most recent captures of %d stored. The older ones remain in the database and enter the "
        "comparison through the /diff address.",
    "Comparar capturas":
        "Compare captures",
    "%d capturas. A comparacao roda no servidor: o relatorio completo passa de %dMB e nao caberia no navegador.":
        "%d captures. The comparison runs on the server: the complete report exceeds %dMB and would not fit in the "
        "browser.",
    "Momento da captura":
        "Capture time",
    "Risco (pior processo)":
        "Risk (worst process)",
    "Comparar esta captura com a imediatamente anterior (#%d)":
        "Compare this capture with the immediately previous one (#%d)",
    "Avaliado: nenhum sinal de risco levantado neste processo":
        "Evaluated: no risk signal raised in this process",
    "E a captura mais antiga guardada deste agente: nao ha anterior com que comparar":
        "This is the oldest stored capture of this agent: there is no previous one to compare with",
    "nenhuma anterior":
        "no previous one",
    "Todos os pedidos enviados do servidor aos agentes (captura, cenario de teste, OpenSCAP, cadencia, reinicio), "
    "com quem pediu e o desfecho.":
        "All requests sent from the server to the agents (capture, test scenario, OpenSCAP, cadence, restart), "
        "with who requested and the outcome.",
    "%d pedido(s), do mais recente para o mais antigo. Recarrega sozinho a cada %ds.":
        "%d request(s), from the most recent to the oldest. Reloads on its own every %ds.",
    "Como ler este registro":
        "How to read this log",
    "o pedido esta na fila; o servidor NUNCA inicia conexao com o host inspecionado, quem busca e o agente.":
        "the request is in the queue; the server NEVER initiates a connection with the inspected host, the agent "
        "is the one that fetches.",
    "foi entregue ao agente. Entregue nao e aceito: o desfecho so se conhece quando ele reporta.":
        "was delivered to the agent. Delivered is not accepted: the outcome is only known when it reports.",
    "o agente reportou conclusao.":
        "the agent reported completion.",
    "tempo ate o agente recolher o pedido, limitado pelo ciclo dele.":
        "time until the agent collects the request, bounded by its cycle.",
    "tempo de execucao no agente.":
        "execution time on the agent.",
    "Os atalhos de cada linha levam ao efeito do comando: o relatorio, a lista de capturas e a janela da linha do "
    "tempo que cobre aquele momento.":
        "The shortcuts of each row lead to the effect of the command: the report, the list of captures and the "
        "timeline window that covers that moment.",
    "Clique num item para destacar o que se liga a ele nas outras camadas, pela tecnica ATT&CK, pelo processo ou "
    "pela CVE; clique de novo, ou Esc, para limpar. A ligacao vem de mapeamentos publicados (CTID, MITRE D%dFEND, "
    "NIST OLIR), salvo onde diz \"referencia da ferramenta\"; controle ligado nao quer dizer controle atendido.":
        "Click an item to highlight what is linked to it in the other layers, through the ATT&CK technique, the "
        "process or the CVE; click again, or Esc, to clear. The link comes from published mappings (CTID, MITRE "
        "D%dFEND, NIST OLIR), except where it says \"tool reference\"; a linked control does not mean a met "
        "control.",
    "Achados (%d)":
        "Findings (%d)",
    "CWE vem do catalogo KEV, quando a CVE esta nele; o OVAL da SUSE nao traz CWE. SSVC aproximado no relatorio de "
    "priorizacao de vulnerabilidades, na tela Relatorios.":
        "CWE comes from the KEV catalog, when the CVE is in it; the SUSE OVAL does not carry CWE. Approximate SSVC "
        "in the vulnerability prioritization report, on the Reports screen.",
    "Medida pelo OpenSCAP (oscap) no agente, quando o pacote esta instalado e uma rodada foi pedida: resultado, "
    "regras violadas e deriva na tela Conformidade do host (F-%d).":
        "Measured by OpenSCAP (oscap) on the agent, when the package is installed and a run was requested: result, "
        "violated rules and drift on the host Compliance screen (F-%d).",
    "Nenhuma correcao com prioridade de acao.":
        "No correction with action priority.",
    "Sem ligacao: nao ha mapeamento publicado das tecnicas ATT&CK para as fases do NIST SP %d-%d, e a ferramenta "
    "nao cria um.":
        "No link: there is no published mapping of the ATT&CK techniques to the phases of NIST SP %d-%d, and the "
        "tool does not create one.",
    "Os requisitos valem para a captura inteira, nao para um achado.":
        "The requirements apply to the whole capture, not to a finding.",
    "Intervalo minimo entre capturas de escalada (s)":
        "Minimum interval between escalation captures (s)",
    "Capturas por cadeia":
        "Captures per chain",
    "Duracao de cada captura de escalada (s)":
        "Duration of each escalation capture (s)",
    "rajada: %d capturas de %d s":
        "burst: %d captures of %d s",
    "Modo suggest: o agente nao captura sozinho. Cada gatilho vira sugestao nesta tela, e a captura so acontece se "
    "alguem pedir. Use apenas com operador acompanhando o console o tempo todo: sem isso, o incidente das tres da "
    "manha nao gera coleta.":
        "Suggest mode: the agent does not capture on its own. Each trigger becomes a suggestion on this screen, "
        "and the capture only happens if someone requests it. Use only with an operator watching the console all "
        "the time: without that, the three a.m. incident produces no collection.",
    "Ordem em que o servidor grava as capturas quando varios hosts enviam ao mesmo tempo: numero menor e atendido "
    "primeiro (padrao %d). Os botoes so mudam algo quando ha capturas aguardando.":
        "Order in which the server stores the captures when several hosts send at the same time: a lower number is "
        "served first (default %d). The buttons only change something when there are captures waiting.",
    "O que esta fila faz":
        "What this queue does",
    "Toda captura passa por aqui antes de virar evidencia guardada, venha da rede ou da coleta local. A fila "
    "existe para o servidor nao ser derrubado por todos os hosts reportando ao mesmo tempo.":
        "Every capture goes through here before becoming stored evidence, whether it comes from the network or "
        "from local collection. The queue exists so the server is not brought down by all hosts reporting at the "
        "same time.",
    "Numa investigacao, porem, um host importa mais que os outros. A prioridade coloca esse host na frente sem "
    "parar a coleta dos demais":
        "In an investigation, however, one host matters more than the others. The priority puts that host in front "
        "without stopping the collection of the others",
    "Uma captura so e descartada da fila depois que o servidor CONFIRMA que ela esta guardada, e nao quando a "
    "recebe.":
        "A capture is only discarded from the queue after the server CONFIRMS it is stored, and not when it "
        "receives it.",
    "Capturas recebidas e ainda nao gravadas":
        "Captures received and not stored yet",
    "Capturas ja gravadas como evidencia":
        "Captures already stored as evidence",
    "Capturas nao gravadas, ou gravadas com etapa pendente. O servidor tenta de novo, com espera crescente, por "
    "cerca de um dia.":
        "Captures not stored, or stored with a step pending. The server tries again, with a growing wait, for about "
        "one day.",
    "Capturas que gastaram todas as tentativas. O conteudo continua na fila: corrija a causa, que esta no log do "
    "servidor, e reinicie o servico para tentar de novo.":
        "Captures that used all the attempts. The content is still in the queue: correct the cause, which is in the "
        "server log, and restart the service to try again.",
    "Versao do servidor.":
        "Server version.",
    "Inicio do processo do servidor (epoch).":
        "Start of the server process (epoch).",
    "Pedidos na fila de comandos aguardando o agente.":
        "Requests in the command queue waiting for the agent.",
    "Capturas guardadas no banco.":
        "Captures stored in the database.",
    "Sys-Inspector v%d.%d.%d | Linha do tempo: todos os hosts":
        "Sys-Inspector v%d.%d.%d | Timeline: all hosts",
    "Linha do tempo: todos os hosts":
        "Timeline: all hosts",
    "Clique num dia para a lista de eventos daquele dia. A lista por janela recente continua em":
        "Click a day for the list of events of that day. The list by recent window is still at",
    "ultima hora":
        "last hour",
    "Borda: severidade mais alta do dia. Faixa: composicao por severidade (C critico, A alto, M medio, B baixo; "
    "Info fica fora). Aqui a faixa conta os achados distintos do dia (o mesmo achado do mesmo host conta uma vez).":
        "Border: highest severity of the day. Strip: composition by severity (C critical, H high, M medium, L low; "
        "Info is left out). Here the strip counts the distinct findings of the day (the same finding of the same "
        "host counts once).",
    "achados vistos pela primeira vez. Clique no dia para a lista completa de eventos.":
        "findings seen for the first time. Click the day for the complete list of events.",
    "Critico: %d achado(s)":
        "Critical: %d finding(s)",
    "Alto: %d achado(s)":
        "High: %d finding(s)",
    "Medio: %d achado(s)":
        "Medium: %d finding(s)",
    "Baixo: %d achado(s)":
        "Low: %d finding(s)",
    "Objeto afetado: caminho de arquivo, unit, PID ou usuario. %s":
        "Affected object: file path, unit, PID or user. %s",
    "Biblioteca pre-carregada em todo processo do host: %s":
        "Library preloaded into every process on the host: %s",
    "OVAL de %s ainda nao obtido: baixe ou importe (sys-inspector --vuln-baixar)":
        "OVAL of %s not obtained yet: download or import it (sys-inspector --vuln-baixar)",
    "Vulnerabilidades nao avaliadas: %s.":
        "Vulnerabilities not evaluated: %s.",
    "%d apontam processo, %d citam tecnica ATT&CK (%d tecnica(s) distinta(s)); fonte(s): %s.":
        "%d point to a process, %d cite an ATT&CK technique (%d distinct technique(s)); source(s): %s.",
    "Falta no host: %s":
        "Missing on the host: %s",
    "Encaminhar: %s (%s), objeto %s":
        "Forward: %s (%s), object %s",
    "%s (%s): instalar no host com '%s %s'.":
        "%s (%s): install on the host with '%s %s'.",
    "%s (%s): pacote %s.":
        "%s (%s): package %s.",
    # Used only by t() in pacotes_requisitos: too short for a template (_MOLDE_LETRAS).
    "%s em %s":
        "%s on %s",
    "O servidor ja tem atualizacao diaria agendada pelo sys-inspector-feeds.timer "
    "(instalado e ligado pelo pacote do servidor).":
        "The server already has a daily update scheduled through sys-inspector-feeds.timer "
        "(installed and enabled by the server package).",
    "Para atualizar ja, vulnerabilidades e controles:":
        "To update now, vulnerabilities and controls:",
    "Somente controles:":
        "Controls only:",
    "Historico do agente":
        "Agent history",
    "Cadeia de custodia":
        "Chain of custody",
    "Sys-Inspector | Pacotes | %s":
        "Sys-Inspector | Packages | %s",
    "%d capturas":
        "%d captures",
    "%d achados":
        "%d findings",
    "%d achado(s), PID %s":
        "%d finding(s), PID %s",
    "chaos rodando por %ds; pronto para captura (log %s); captura de %ds entregue":
        "chaos running for %ds; ready for capture (log %s); capture of %ds delivered",
    "chaos rodando por %ds; pronto para captura (log %s)":
        "chaos running for %ds; ready for capture (log %s)",
    "Nao foi possivel carregar o detalhe":
        "Could not load the detail",
    "). Feche e abra a linha para tentar de novo, ou use ":
        "). Close and open the row to try again, or use ",
    "%s (%s): sem pacote indicado.":
        "%s (%s): no package indicated.",
    "(%d tecnica)":
        "(%d technique)",
    "Ver todos os pacotes e baixar o SBOM":
        "View all packages and download the SBOM",
    "agregado de um processo filho":
        "aggregate of a child process",
    "agregado de filho":
        "child aggregate",
    "+%d de bit(s) que esta versao ainda nao sabe nomear":
        "+%d of bit(s) this version cannot name yet",
    "Severidade %s (score %d), o pior da subarvore.\nEste processo soma %d.\nSinais no maximo da subarvore:\n%s":
        "Severity %s (score %d), the worst of the subtree.\nThis process adds up to %d.\nSignals at the subtree "
        "maximum:\n%s",
    "Severidade %s. O numero e um campo de bits, nao uma magnitude: cada bit e um sinal observado.\nSinais "
    "presentes (score %d):\n%s":
        "Severity %s. The number is a bit field, not a magnitude: each bit is an observed signal.\nSignals present "
        "(score %d):\n%s",
    "Campo de bits: %d":
        "Bit field: %d",
    "quando o host trata dados pessoais":
        "when the host processes personal data",
    "LGPD: referencia da ferramenta, quando o host trata dados pessoais":
        "LGPD: tool reference, when the host processes personal data",
    "Coleta e custodia desta captura (%d atencao, %d atendido, %d nao medido)":
        "Collection and custody of this capture (%d attention, %d met, %d not measured)",
    "avaliacao de conformidade (OpenSCAP)":
        "compliance evaluation (OpenSCAP)",
    "Analise necessaria":
        "Analysis needed",
    "pessoas que tiverem acesso ao vestigio armazenado deverao ser identificadas":
        "people who have access to the stored evidence shall be identified",
    "data, hora e nome de quem coletou e acondicionou":
        "date, time and name of who collected and packed it",
    "cenario de teste: compilar os binarios do cenario":
        "test scenario: compile the scenario binaries",
    "cenario de teste: conteiner":
        "test scenario: container",
    "cenario de teste: conteiner (alternativa ao podman)":
        "test scenario: container (alternative to podman)",
    "cenario de teste: controle de trafego":
        "test scenario: traffic control",
    "cenario de teste: regra de firewall":
        "test scenario: firewall rule",
    "cenario de teste: atributo imutavel":
        "test scenario: immutable attribute",
    "cenario de teste: elevacao":
        "test scenario: elevation",
    "deteccao por regras YARA (modulo yara-python)":
        "detection by YARA rules (yara-python module)",
    "cenario de teste: scripts do cenario":
        "test scenario: scenario scripts",
    "executa de diretorio gravavel":
        "runs from a writable directory",
    "binario apagado em execucao":
        "deleted binary in execution",
    "atributo imutavel":
        "immutable attribute",
    "assinatura de mineracao / uso de GPU":
        "mining signature / GPU use",
    "biblioteca de local nao confiavel":
        "library from an untrusted location",
    "ferramenta de rede":
        "network tool",
    "falha de rede":
        "network failure",
    "EDR/AV":
        "EDR/AV",
    "processo defunto":
        "defunct process",
    "carregou kernel via kexec":
        "loaded a kernel through kexec",
    "acessou memoria de outro processo":
        "accessed memory of another process",
    "concedeu execucao a regiao de memoria":
        "granted execution to a memory region",
    "uso de eBPF por terceiro":
        "eBPF use by a third party",
    "mudou de namespace":
        "changed namespace",
    "carregou modulo de kernel":
        "loaded a kernel module",
    "mudanca de credencial (uid)":
        "credential change (uid)",
    "criou memoria de arquivo anonima":
        "created an anonymous file in memory",
    "abriu porta de escuta":
        "opened a listening port",
    "aceitou conexao de entrada":
        "accepted an incoming connection",
    "apagou arquivo":
        "deleted a file",
    "renomeou arquivo":
        "renamed a file",
    "alterou data de arquivo":
        "changed a file date",
    "zerou ou cortou arquivo":
        "emptied or truncated a file",
    "executou por descritor (execveat)":
        "ran through a descriptor (execveat)",
    "ligou bit setuid ou setgid":
        "set the setuid or setgid bit",
    "criou io_uring ou userfaultfd":
        "created io_uring or userfaultfd",
    "criou arquivo especial":
        "created a special file",
    "consulta DNS observada":
        "DNS lookup observed",
    "trocou a raiz do sistema de arquivos":
        "switched the file system root",
    "montou sistema de arquivos":
        "mounted a file system",
    "nome do destino em conexao TLS (SNI)":
        "destination name in a TLS connection (SNI)",
    "O executavel sumiu do disco com o processo vivo. Apagar a amostra apos executar e tecnica corrente para "
    "impedir analise (ATT&CK T1070.004).":
        "The executable vanished from disk while the process is alive. Deleting the sample after running it is a "
        "common technique to prevent analysis (ATT&CK T1070.004).",
    "Arquivo marcado como imutavel, o que impede remocao pelos meios comuns e e usado tanto por endurecimento "
    "legitimo quanto por persistencia.":
        "File marked as immutable, which prevents removal by common means and is used both by legitimate hardening "
        "and by persistence.",
    "Nome ou acesso a dispositivo compativel com mineracao. Legitimo em host de computacao grafica, anomalo em "
    "servidor.":
        "Name of, or access to, a device compatible with mining. Legitimate on a graphics computing host, "
        "anomalous on a server.",
    "Utilitario de transferencia ou tunel (netcat e similares). Comum em administracao, e tambem o primeiro passo "
    "de exfiltracao.":
        "Transfer or tunnel utility (netcat and similar). Common in administration, and also the first step of "
        "exfiltration.",
    "Troca do kernel em execucao por outro, sem reboot completo. Uso legitimo existe (kdump, atualizacao ao vivo), "
    "mas e raro fora de boot e e o unico ponto que da a um atacante controle total do kernel sem derrubar a "
    "maquina.":
        "Replacement of the running kernel by another, without a full reboot. Legitimate use exists (kdump, live "
        "update), but it is rare outside boot and it is the only point that gives an attacker full control of the "
        "kernel without bringing the machine down.",
    "setns ou unshare. E o movimento central de uma fuga de conteiner: sair do isolamento para o namespace do host "
    "ou de outro conteiner.":
        "setns or unshare. It is the central move of a container escape: leaving the isolation for the namespace "
        "of the host or of another container.",
    "init_module ou finit_module fora do boot. Vetor classico de rootkit de kernel; administracao legitima "
    "normalmente passa por modprobe no boot.":
        "init_module or finit_module outside boot. Classic kernel rootkit vector; legitimate administration "
        "normally goes through modprobe at boot.",
    "bind() passou o socket a escutar. Rotina de qualquer servico, e tambem o primeiro passo de um shell reverso "
    "ou backdoor com porta propria.":
        "bind() put the socket to listen. Routine for any service, and also the first step of a reverse shell or "
        "of a backdoor with its own port.",
    "vfs_rename. Tao comum quanto apagar (rotacao de log, mv); mesma ressalva do sinal anterior.":
        "vfs_rename. As common as deleting (log rotation, mv); same caveat as the previous signal.",
    "truncate ou ftruncate: o arquivo continua existindo e o conteudo some. Rotacao de log por copytruncate faz "
    "isso; zerar um log de autenticacao para apagar o rastro tambem (T1070.002).":
        "truncate or ftruncate: the file still exists and the content is gone. Log rotation through copytruncate "
        "does this; emptying an authentication log to erase the trail does too (T1070.002).",
    "execveat roda um programa a partir de um descritor aberto. Com um descritor de memfd_create e AT_EMPTY_PATH, "
    "e a execucao que nunca toca o disco (fileless, T1620); fora disso, uso raro em software comum.":
        "execveat runs a program from an open descriptor. With a memfd_create descriptor and AT_EMPTY_PATH, it is "
        "the execution that never touches the disk (fileless, T1620); outside that, rare use in ordinary software.",
    "io_uring_setup ou userfaultfd. Bancos de dados, QEMU e CRIU usam; o io_uring tambem faz E/S sem passar pelas "
    "chamadas de sistema que as outras sondas veem, e o userfaultfd e primitiva conhecida de exploracao de corrida "
    "no kernel.":
        "io_uring_setup or userfaultfd. Databases, QEMU and CRIU use them; io_uring also does I/O without going "
        "through the system calls the other probes see, and userfaultfd is a known primitive for exploiting kernel "
        "races.",
    # [AUD-215] Texts found by the regression test with synthetic data.
    "Cadeia de custodia (Decreto-Lei 3.689/1941, redacao da Lei 13.964/2019)":
        "Chain of custody (Decree-Law 3,689/1941, as amended by Law 13,964/2019)",
    "Nao avaliadas: o servidor nao guarda as fontes de vulnerabilidade (--vuln-baixar).":
        "Not evaluated: the server does not store the vulnerability sources (--vuln-baixar).",
    "Nao avaliada: o servidor nao cruzou esta captura com as bases de controles (--controles-baixar).":
        "Not evaluated: the server did not cross-check this capture with the control bases (--controles-baixar).",
    "Aliases de /etc/hosts e DNS reverso por interface. O mesmo host aparece com nomes diferentes em logs de sistemas diferentes.":
        "Aliases from /etc/hosts and reverse DNS per interface. The same host appears with different names in logs of different systems.",
    "Esta captura NAO produziu este campo, entao nada se pode concluir a partir da ausencia dele. Costuma acontecer com relatorio gerado por agente anterior a versao que passou a capturar o campo.":
        "This capture did NOT produce this field, so nothing can be concluded from its absence. It usually happens with a report generated by an agent older than the version that started capturing the field.",
    "Nome do destino em conexao TLS (SNI)":
        "Destination name in a TLS connection (SNI)",
    "Zerou ou cortou arquivo (truncate)":
        "Emptied or truncated a file (truncate)",
    "Ligou bit setuid ou setgid (chmod)":
        "Set the setuid or setgid bit (chmod)",
    "Criou io_uring ou userfaultfd":
        "Created io_uring or userfaultfd",
    "Rotulo tecnico (o que a sonda observou) e, logo abaixo em cinza, o que isso costuma significar para seguranca e pericia.":
        "Technical label (what the probe observed) and, right below in gray, what it usually means for security and forensics.",
    "Fora da janela de captura: nao observado (agente sem a vigilancia entre capturas).":
        "Outside the capture window: not observed (agent without monitoring between captures).",
    "Motor das sondas nao registrado nesta captura.":
        "Probe engine not recorded in this capture.",
    "Mecanismos de deteccao nao registrados nesta captura.":
        "Detection mechanisms not recorded in this capture.",
    "Prioridade (clique para filtrar):":
        "Priority (click to filter):",
    "nada preservado: nada do artefato foi retido para pericia":
        "nothing preserved: nothing of the artifact was retained for forensic analysis",
    "nada preservado":
        "nothing preserved",
    "Evidencia":
        "Evidence",
    "Sem evidencia bruta anexada.":
        "No raw evidence attached.",
    "Nenhuma tecnica ATT&CK foi referenciada nesta captura.":
        "No ATT&CK technique was referenced in this capture.",
    "Vulnerabilidades nao avaliadas nesta geracao do relatorio (sem dado de vulnerabilidade disponivel aqui).":
        "Vulnerabilities not evaluated in this report generation (no vulnerability data available here).",
    "captura gravada sem registro de custodia":
        "capture stored without a custody record",
    "captura sem identificacao do agente e do host":
        "capture without identification of the agent and the host",
    "captura sem registro do desfecho de cada coletor":
        "capture without a record of the outcome of each collector",
    "versao do coletor nao registrada":
        "collector version not recorded",
    "o agente nao grava relatorio nem arquivo de trabalho no host inspecionado (propriedade do projeto, D-025); nao ha medicao por captura":
        "the agent writes no report or work file on the inspected host (project property, D-025); there is no per-capture measurement",
    "Registro de quem acessou a evidencia":
        "Record of who accessed the evidence",
    "relatorio gerado fora do servidor: o registro de acessos so existe no servidor":
        "report generated outside the server: the access record only exists on the server",
    "Controles nao avaliados: o servidor nao cruzou esta captura com as bases de controles.":
        "Controls not evaluated: the server did not cross-check this capture with the control bases.",
    "Com os descendentes: Retransmits: %d | Drops: %d":
        "With the descendants: Retransmits: %d | Drops: %d",
    "Nao avaliadas: o servidor nao guarda as fontes de vulnerabilidade":
        "Not evaluated: the server does not store the vulnerability sources",
    "Nao avaliada: o servidor nao cruzou esta captura com as bases de controles":
        "Not evaluated: the server did not cross-check this capture with the control bases",
    "o servidor nao guarda as fontes de vulnerabilidade":
        "the server does not store the vulnerability sources",
    "Nenhum achado traz recomendacao ou encaminhamento.":
        "No finding carries a recommendation or referral.",
    "Nao avaliada (sem fontes de vulnerabilidade).":
        "Not evaluated (no vulnerability sources).",
    "Nao avaliados (sem as bases de controles no servidor).":
        "Not evaluated (no control bases on the server).",
    "Telas do servidor":
        "Server screens",
    "Enderecos deste host. O primeiro e o usado na rota de saida ate o servidor":
        "Addresses of this host. The first is the one used on the outgoing route to the server",
    "Nomes de dominio deste host. O principal em destaque; os demais sao aliases e reverso de DNS":
        "Domain names of this host. The main one highlighted; the others are aliases and reverse DNS",
    "Deteccao":
        "Detection",
    "e o padrao e 50, o que deixa espaco tanto para adiantar quanto para atrasar.":
        "and the default is 50, which leaves room both to move ahead and to move back.",
    "falhou, ou passou de 600s sem desfecho e foi encerrado como sem retorno.":
        "failed, or went past 600s without an outcome and was closed as without return.",
    "Nenhum pedido registrado.":
        "No request recorded.",
    "Nenhuma rodada de cenario registrada.":
        "No scenario run recorded.",
    "Tamanho do banco SQLite com o diario WAL.":
        "Size of the SQLite database with the WAL journal.",
    "Espaco livre na pasta do banco.":
        "Free space in the database folder.",
    "agente %s":
        "agent %s",
    "instante %s":
        "instant %s",
    "desvio do relogio do host nao medido nesta captura":
        "host clock deviation not measured in this capture",
    "desvio medido de %s s":
        "measured deviation of %s s",
    "tabela de processos coletada":
        "process table collected",
    "tabela de processos ausente":
        "process table missing",
    "rede (rotas, ARP, interfaces) coletada":
        "network (routes, ARP, interfaces) collected",
    "rede (rotas, ARP, interfaces) ausente":
        "network (routes, ARP, interfaces) missing",
    "eventos fora da janela registrados (modo %s)":
        "events outside the window recorded (%s mode)",
    "%d evento(s) descartado(s) pelo kernel":
        "%d event(s) dropped by the kernel",
    "texto integral lido em %s":
        "full text read on %s",
    "resumo publico lido em %s (norma paga)":
        "public summary read on %s (paid standard)",
    "secoes %s lidas em %s":
        "sections %s read on %s",
    "texto oficial lido em %s":
        "official text read on %s",
    "%s: %s (%s)":
        "%s: %s (%s)",
    "pacotes .deb nao trazem chave por pacote: a confianca vem da assinatura do repositorio":
        "deb packages carry no per-package key: the trust comes from the repository signature",
    "discos":
        "disks",
    # [AUD-215] Page titles passed to _pagina().
    "Cenarios de teste": "Test scenarios",
    "Comparacao de capturas": "Capture comparison",
    "Fila de ingestao": "Ingest queue",
    # [AUD-215] Labels and meanings of the badges (src/core/badges.py).
    "Mudanca de credencial (uid) via commit_creds":
        "Credential change (uid) via commit_creds",
    "Carregou modulo de kernel (init_module/finit_module)":
        "Loaded a kernel module (init_module/finit_module)",
    "Abriu porta de escuta (bind)":
        "Opened a listening port (bind)",
    "Aceitou conexao de entrada (inet_csk_accept)":
        "Accepted an incoming connection (inet_csk_accept)",
    "Uso de eBPF por terceiro (bpf syscall)":
        "eBPF use by a third party (bpf syscall)",
    "Apagou arquivo (vfs_unlink)":
        "Deleted a file (vfs_unlink)",
    "Renomeou arquivo (vfs_rename)":
        "Renamed a file (vfs_rename)",
    "Mudou de namespace (setns/unshare)":
        "Changed namespace (setns/unshare)",
    "Carregou kernel via kexec_load":
        "Loaded a kernel via kexec_load",
    "Consulta DNS observada":
        "DNS query observed",
    "Montou sistema de arquivos (mount)":
        "Mounted a file system (mount)",
    "Trocou a raiz do sistema de arquivos (pivot_root)":
        "Changed the file system root (pivot_root)",
    "Alterou data de arquivo (utimensat/utimes)":
        "Changed a file date (utimensat/utimes)",
    "utimensat ou utimes: a data de acesso ou de modificacao de um arquivo foi trocada. E o que o touch -d e o cp -p fazem, e tambem o que se faz para esconder quando um arquivo foi plantado (timestomp, T1070.006).":
        "utimensat or utimes: the access or modification date of a file was changed. It is what touch -d and cp -p do, and also what is done to hide when a file was planted (timestomp, T1070.006).",
    "Criou arquivo especial (mknod)":
        "Created a special file (mknod)",
    "Executou por descritor (execveat)":
        "Executed through a descriptor (execveat)",
    "chmod ou fchmodat com setuid ou setgid. O instalador de pacotes faz isso nos binarios dele; fora dele, e o jeito de deixar uma porta de volta a root (T1548.001).":
        "chmod or fchmodat with setuid or setgid. The package installer does this on its own binaries; outside it, it is the way to leave a way back to root (T1548.001).",
    "resumo":
        "abstract",
    # [F-480] Texts the agent stores with template and parts (src/core/scap.py and
    # the credential file finding in src/collectors/process_security.py).
    # The English of the finding is exactly the text the collector stores.
    "oscap ausente no host (comando nao encontrado no PATH)":
        "oscap missing on the host (command not found in PATH)",
    "conteudo SCAP ausente: nenhum de %s em %s; presentes, de outras versoes ou distribuicoes: %s":
        "SCAP content missing: none of %s in %s; present, from other versions or distributions: %s",
    "conteudo SCAP ausente: nenhum de %s em %s; a pasta nao tem nenhum conteudo SCAP":
        "SCAP content missing: none of %s in %s; the folder has no SCAP content",
    "conteudo SCAP ausente: nenhum de nenhum arquivo previsto em %s; presentes, de outras versoes ou "
    "distribuicoes: %s":
        "SCAP content missing: no expected file in %s; present, from other versions or distributions: %s",
    "conteudo SCAP ausente: nenhum de nenhum arquivo previsto em %s; a pasta nao tem nenhum conteudo SCAP":
        "SCAP content missing: no expected file in %s; the folder has no SCAP content",
    "oscap info falhou: %s": "oscap info failed: %s",
    "perfil '%s' nao existe neste conteudo; disponiveis: %s":
        "profile '%s' does not exist in this content; available: %s",
    "perfil '%s' nao existe neste conteudo; disponiveis: nenhum":
        "profile '%s' does not exist in this content; available: none",
    "oscap passou de %ss (daemon.scap.timeout)": "oscap took longer than %ss (daemon.scap.timeout)",
    "oscap terminou com %s: %s": "oscap ended with %s: %s",
    "arquivo ausente: %s": "file missing: %s",
    "o pacote de conteudo SCAP esta instalado, mas nao traz o arquivo desta versao "
    "da distribuicao (procurado: %s; presentes em %s: %s). Reinstalar o pacote nao "
    "resolve. Sem conteudo oficial para esta versao, a alternativa e apontar "
    "daemon.scap.datastream no config.yaml do agente para o arquivo da versao mais "
    "proxima, sabendo que as regras sao de outra versao e o resultado e aproximado.":
        "the SCAP content package is installed, but it does not ship the file for this "
        "distribution version (looked for: %s; present in %s: %s). Reinstalling the package "
        "does not help. Without official content for this version, the alternative is to point "
        "daemon.scap.datastream in the agent config.yaml to the file of the closest version, "
        "knowing that the rules belong to another version and the result is approximate.",
    "o pacote de conteudo SCAP esta instalado, mas nao traz o arquivo desta versao "
    "da distribuicao (procurado: nenhum; presentes em %s: %s). Reinstalar o pacote nao "
    "resolve. Sem conteudo oficial para esta versao, a alternativa e apontar "
    "daemon.scap.datastream no config.yaml do agente para o arquivo da versao mais "
    "proxima, sabendo que as regras sao de outra versao e o resultado e aproximado.":
        "the SCAP content package is installed, but it does not ship the file for this "
        "distribution version (looked for: none; present in %s: %s). Reinstalling the package "
        "does not help. Without official content for this version, the alternative is to point "
        "daemon.scap.datastream in the agent config.yaml to the file of the closest version, "
        "knowing that the rules belong to another version and the result is approximate.",
    "Arquivo de credencial aberto por programa inesperado (PID %s)":
        "Credential file opened by an unexpected program (PID %s)",
    "%s abriu %s durante a captura. So ferramentas de autenticacao e de contas tem motivo "
    "para ler hashes de senha; qualquer outro programa fazendo isso e candidato a extracao "
    "de credenciais.":
        "%s opened %s during the capture. Only authentication and account tools have a reason "
        "to read password hashes; any other program doing it is a credential dump candidate.",
    "Tentativa de abrir arquivo de credencial sem permissao de leitura (PID %s)":
        "Attempt to open a credential file with no permission to read it (PID %s)",
    "%s pediu para abrir %s durante a captura, e o arquivo nao permite a leitura por este processo. "
    "Os hashes de senha nao foram lidos; a tentativa diz o que o processo procurava.":
        "%s asked to open %s during the capture, and the file does not let this process read it. The "
        "password hashes were not read; the attempt says what the process was looking for.",
    "avaliacao falhou": "evaluation failed",
    "avaliacao nao executada": "evaluation not run",
    "avaliacao concluida": "evaluation completed",
    # [AUD-234] Agent column of the main screen.
    "desde ha %s": "for %s",
    "%s: %s (filtrar)": "%s: %s (filter)",
    # REV-055: descriptions of the collectors and detections, stored in Portuguese.
    "O kernel confirma que este PID existe, mas ele nao aparece na listagem de /proc, que e a fonte usada por "
    "ps e top. Nao ha configuracao legitima que produza essa divergencia; ocultacao deliberada e a explicacao "
    "esperada. A divergencia foi confirmada em leituras sucessivas, o que descarta um processo de vida curta.":
        "The kernel confirms that this PID exists, but it does not appear in the /proc listing, which is the "
        "source used by ps and top. No legitimate configuration produces this divergence; deliberate hiding is "
        "the expected explanation. The divergence was confirmed in successive readings, which rules out a "
        "short-lived process.",
    "O processo declara %d threads mas %d aparecem em task/. Esconder uma thread custa menos ao atacante do "
    "que esconder o processo inteiro e escapa de qualquer ferramenta que so conte processos. Uma leitura feita "
    "durante criacao ou termino de thread tambem produz essa diferenca, entao o achado pede confirmacao antes "
    "de conclusao.":
        "The process declares %d threads but %d appear in task/. Hiding a thread costs the attacker less than "
        "hiding the whole process and escapes any tool that only counts processes. A reading taken while a "
        "thread is created or ends also produces this difference, so the finding asks for confirmation before "
        "a conclusion.",
    "O processo carregou codigo de fora dos diretorios do sistema, a partir de arquivo gravavel por qualquer "
    "usuario ou que ja nao existe. Quem pode escrever nesse arquivo executa codigo dentro deste processo, com "
    "os privilegios dele.":
        "The process loaded code from outside the system directories, from a file writable by any user or that "
        "no longer exists. Whoever can write to that file runs code inside this process, with its privileges.",
    "O modulo aparece em %s e NAO aparece em %s. Estas fontes descrevem o mesmo fato e deveriam concordar. Um "
    "modulo que se remove da lista que o administrador consulta, mantendo o codigo carregado, e a definicao "
    "operacional de um rootkit de kernel: nao ha uso legitimo conhecido para essa combinacao.":
        "The module appears in %s and does NOT appear in %s. These sources describe the same fact and should "
        "agree. A module that removes itself from the list the administrator checks, keeping its code loaded, "
        "is the operational definition of a kernel rootkit: there is no known legitimate use for this "
        "combination.",
    "O modulo consta da lista de modulos mas nao tem entrada correspondente na arvore de objetos do kernel. O "
    "caso benigno existe (leitura feita no exato instante de uma carga ou descarga), e por isso este achado "
    "nasce como indicio e nao como fato: se ele persistir entre capturas, deixa de ser corrida e passa a ser "
    "divergencia.":
        "The module is in the module list but has no matching entry in the kernel object tree. The benign case "
        "exists (a reading taken at the exact moment of a load or unload), so this finding starts as an "
        "indication and not as a fact: if it persists between captures, it is no longer a race and becomes a "
        "divergence.",
    "%d regiao(oes), %d KB no total, aceitam escrita e execucao ao mesmo tempo. Um programa compilado nao "
    "precisa disso: seu codigo fica em regiao apenas de leitura. Este processo gera codigo em tempo de "
    "execucao por natureza (JIT), o que explica o achado sem inocenta-lo.":
        "%d region(s), %d KB in total, accept writing and execution at the same time. A compiled program does "
        "not need this: its code lives in a read-only region. This process generates code at run time by "
        "nature (JIT), which explains the finding without clearing it.",
    "%d regiao(oes), %d KB no total, aceitam escrita e execucao ao mesmo tempo. Um programa compilado nao "
    "precisa disso: seu codigo fica em regiao apenas de leitura. Nao ha explicacao legitima aparente: e a "
    "assinatura de codigo escrito e executado em tempo de execucao, como faz shellcode injetado.":
        "%d region(s), %d KB in total, accept writing and execution at the same time. A compiled program does "
        "not need this: its code lives in a read-only region. There is no apparent legitimate explanation: it "
        "is the signature of code written and executed at run time, as injected shellcode does.",
    "O processo executa o arquivo de inode %s, mas o caminho aponta hoje para o inode %s: o binario foi "
    "trocado com o processo ainda rodando. Uma verificacao feita apenas no disco nao perceberia, porque o "
    "disco ja mostra o arquivo novo, coerente consigo mesmo.":
        "The process runs the file of inode %s, but the path now points to inode %s: the binary was replaced "
        "while the process was still running. A check made only on disk would not notice, because the disk "
        "already shows the new file, consistent with itself.",
    "O processo executa o arquivo de inode %s, mas o caminho aponta hoje para o inode %s: o binario foi "
    "trocado com o processo ainda rodando. Uma verificacao feita apenas no disco nao perceberia, porque o "
    "disco ja mostra o arquivo novo, coerente consigo mesmo. O arquivo atual pertence ao pacote %s e confere "
    "com ele: o mais provavel e uma atualizacao de pacote com o processo ainda rodando a versao anterior, que "
    "precisa ser reiniciado.":
        "The process runs the file of inode %s, but the path now points to inode %s: the binary was replaced "
        "while the process was still running. A check made only on disk would not notice, because the disk "
        "already shows the new file, consistent with itself. The current file belongs to package %s and "
        "matches it: most likely a package update with the process still running the previous version, which "
        "needs a restart.",
    "O modulo entrou no kernel %d segundos apos o boot. Carga fora do boot e rotina em muitos casos "
    "(automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS), e por isso sozinha nao acusa "
    "nada. Ela importa por ser o PRIMEIRO passo obrigatorio de todo rootkit de modulo: nao existe rootkit de "
    "kernel que nao tenha sido carregado em algum momento.":
        "The module entered the kernel %d seconds after boot. Loading outside boot is routine in many cases "
        "(media automount, a file system used for the first time, DKMS), so on its own it accuses nothing. It "
        "matters because it is the FIRST mandatory step of every module rootkit: there is no kernel rootkit "
        "that was not loaded at some point.",
    "O modulo entrou no kernel %d segundos apos o boot. Carga fora do boot e rotina em muitos casos "
    "(automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS), e por isso sozinha nao acusa "
    "nada. Ela importa por ser o PRIMEIRO passo obrigatorio de todo rootkit de modulo: nao existe rootkit de "
    "kernel que nao tenha sido carregado em algum momento. Este nao pertence a pacote nenhum instalado, o que "
    "estreita bastante o conjunto de explicacoes legitimas.":
        "The module entered the kernel %d seconds after boot. Loading outside boot is routine in many cases "
        "(media automount, a file system used for the first time, DKMS), so on its own it accuses nothing. It "
        "matters because it is the FIRST mandatory step of every module rootkit: there is no kernel rootkit "
        "that was not loaded at some point. This one belongs to no installed package, which narrows the set of "
        "legitimate explanations a lot.",
    "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, antes "
    "de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: e assim que "
    "um rootkit de espaco de usuario esconde arquivo, processo e conexao sem precisar entrar no kernel. Uso "
    "legitimo existe e e raro (instrumentacao, malloc alternativo).":
        "The /etc/ld.so.preload file makes this library load into EVERY process started on the host, before "
        "any other. Whoever controls that file controls what each program on the host sees: that is how a "
        "user-space rootkit hides files, processes and connections without entering the kernel. Legitimate use "
        "exists and is rare (instrumentation, alternative malloc).",
    "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, antes "
    "de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: e assim que "
    "um rootkit de espaco de usuario esconde arquivo, processo e conexao sem precisar entrar no kernel. Uso "
    "legitimo existe e e raro (instrumentacao, malloc alternativo). O arquivo listado nem sequer existe, o que "
    "costuma ser resto de uma tentativa mal feita ou de uma limpeza parcial.":
        "The /etc/ld.so.preload file makes this library load into EVERY process started on the host, before "
        "any other. Whoever controls that file controls what each program on the host sees: that is how a "
        "user-space rootkit hides files, processes and connections without entering the kernel. Legitimate use "
        "exists and is rare (instrumentation, alternative malloc). The listed file does not even exist, which "
        "is usually what is left of a botched attempt or of a partial cleanup.",
    "O kernel registra, desde o boot, que aceitou codigo nestas condicoes: %s. Este registro e CUMULATIVO e "
    "nao volta atras: ele vale mesmo que o modulo responsavel ja tenha sido descarregado e nao apareca em "
    "nenhuma lista de modulos. E, por isso, a unica fonte que enxerga um modulo que passou por aqui e saiu. "
    "Modulos carregados agora com essa marca: %s. A lista na evidencia diz de que arquivo cada um veio, se "
    "pertence a algum pacote e quem o assinou.":
        "Since boot, the kernel records that it accepted code under these conditions: %s. This record is "
        "CUMULATIVE and never goes back: it holds even if the responsible module was already unloaded and "
        "appears in no module list. That is why it is the only source that sees a module that came and went. "
        "Modules loaded now with this mark: %s. The list in the evidence says which file each came from, "
        "whether it belongs to a package and who signed it.",
    "O kernel registra, desde o boot, que aceitou codigo nestas condicoes: %s. Este registro e CUMULATIVO e "
    "nao volta atras: ele vale mesmo que o modulo responsavel ja tenha sido descarregado e nao apareca em "
    "nenhuma lista de modulos. E, por isso, a unica fonte que enxerga um modulo que passou por aqui e saiu. "
    "NENHUM modulo carregado agora leva essa marca: o modulo responsavel entrou no kernel e ja foi "
    "descarregado.":
        "Since boot, the kernel records that it accepted code under these conditions: %s. This record is "
        "CUMULATIVE and never goes back: it holds even if the responsible module was already unloaded and "
        "appears in no module list. That is why it is the only source that sees a module that came and went. "
        "NO module loaded now carries this mark: the responsible module entered the kernel and was already "
        "unloaded.",
    # REV-045: recommendations of the collectors, stored in Portuguese.
    "Preservar a memoria do host ANTES de qualquer intervencao: matar o processo destroi a evidencia. Comparar "
    "com uma listagem obtida por outro caminho e verificar a integridade dos binarios de ps, top e do proprio "
    "modulo de /proc.":
        "Preserve the host memory BEFORE any intervention: killing the process destroys the evidence. Compare "
        "with a listing obtained another way and check the integrity of the ps and top binaries and of the "
        "/proc module itself.",
    "Repetir a leitura: se a diferenca persistir em capturas sucessivas, deixa de ser explicavel por corrida "
    "de leitura.":
        "Repeat the reading: if the difference persists in successive captures, it is no longer explained by a "
        "read race.",
    "Capturar a memoria do processo ANTES de qualquer acao: encerra-lo apaga exatamente o conteudo que "
    "provaria a injecao. Comparar as regioes com as de um processo equivalente sabidamente integro.":
        "Capture the process memory BEFORE any action: ending it erases exactly the content that would prove "
        "the injection. Compare the regions with those of an equivalent process known to be intact.",
    "Preservar o arquivo atual e, se possivel, extrair o original ainda mapeado em memoria. Comparar com a "
    "versao do pacote e conferir o horario da troca contra o log.":
        "Preserve the current file and, if possible, extract the original still mapped in memory. Compare it "
        "with the package version and check the time of the swap against the log.",
    "Conferir a procedencia do arquivo e quem pode escrever nele. Verificar LD_PRELOAD e /etc/ld.so.preload no "
    "ambiente do processo.":
        "Check where the file came from and who can write to it. Check LD_PRELOAD and /etc/ld.so.preload in "
        "the process environment.",
    "Confirmar a procedencia de %s: um modulo fora da arvore, sem pacote dono ou sem assinatura so e legitimo "
    "se o host usa aquele driver (DKMS, adicionais de virtualizacao, driver de terceiro). O que nao tiver "
    "explicacao e o ponto de partida.":
        "Confirm where %s came from: an out-of-tree, unpackaged or unsigned module is only legitimate if the "
        "host uses that driver (DKMS, virtualization additions, third-party driver). Whatever has no "
        "explanation is the starting point.",
    "O modulo que marcou o kernel nao esta mais carregado. O kernel registra o nome dele no momento da carga: "
    "procurar no log do kernel desde o boot (journalctl -k, mensagens 'tainting kernel' e 'module verification "
    "failed') e cruzar com quem tinha privilegio para carregar modulos nesse instante.":
        "The module that marked the kernel is no longer loaded. The kernel records its name at load time: "
        "search the kernel log since boot (journalctl -k, messages 'tainting kernel' and 'module verification "
        "failed') and cross it with who had the privilege to load modules at that moment.",
    "Nao descarregar o modulo nem reiniciar o host antes de preservar evidencia: os dois apagam o estado que "
    "sustenta este achado. Isolar o host na rede e tratar como comprometido no nivel do kernel, o que "
    "significa que NENHUMA resposta deste host e confiavel, inclusive as desta ferramenta.":
        "Do not unload the module or reboot the host before preserving evidence: both erase the state that "
        "supports this finding. Isolate the host on the network and treat it as compromised at kernel level, "
        "which means that NO answer from this host is reliable, including those of this tool.",
    "Conferir se o achado se repete na proxima captura. Divergencia persistente entre as duas fontes pede o "
    "mesmo tratamento de um modulo escondido.":
        "Check whether the finding repeats in the next capture. A persistent divergence between the two "
        "sources calls for the same handling as a hidden module.",
    "Preservar memoria e o binario ANTES de encerrar. Localizar o mecanismo que o traz de volta (unit, cron, "
    "ld.so.preload) em vez de matar o processo. Bloquear os destinos observados e verificar se outros hosts "
    "falam com os mesmos.":
        "Preserve memory and the binary BEFORE ending it. Find the mechanism that brings it back (unit, cron, "
        "ld.so.preload) instead of killing the process. Block the observed destinations and check whether "
        "other hosts talk to the same ones.",
    "Reconstituir a janela completa em torno do intervalo. Conferir se o processo gatilho criou o arquivo, "
    "comparando horario de modificacao com o inicio dele.":
        "Rebuild the full window around the interval. Check whether the triggering process created the file, "
        "comparing the modification time with its start.",
    "Procurar o que os hosts afetados tem em comum: imagem de origem, credencial compartilhada, rede, janela "
    "de manutencao. Verificar todos os hosts antes de limpar qualquer um.":
        "Look for what the affected hosts have in common: source image, shared credential, network, "
        "maintenance window. Check every host before cleaning any of them.",
    "Tratar como um incidente unico, e nao como achados avulsos. Reconstituir a ordem dos estagios na linha do "
    "tempo deste host e conter a etapa mais avancada primeiro (canal de comando ou exfiltracao, se presentes).":
        "Treat it as a single incident, not as separate findings. Rebuild the order of the stages on the "
        "timeline of this host and contain the most advanced stage first (command channel or exfiltration, if "
        "present).",
    "Conferir o destino em listas de ameaca e o dono do programa; se nao for software conhecido, preservar a "
    "memoria do processo e bloquear o destino.":
        "Check the destination against threat lists and the owner of the program; if it is not known software, "
        "preserve the process memory and block the destination.",
    "O script de correcao gerado pelo OpenSCAP para esta avaliacao esta na tela de conformidade do host; a "
    "ferramenta nao o executa.":
        "The remediation script generated by OpenSCAP for this evaluation is on the compliance screen of the "
        "host; the tool does not run it.",
    # AUD-221 (Capabilities, OpenSCAP request) and the /conformidade screen.
    "Avaliar agora": "Evaluate now",
    "Requisitos atendidos neste host: oscap e conteudo SCAP": "Requirements met on this host: oscap and SCAP content",
    "agente ainda nao identificado": "agent not identified yet",
    "ainda nao reportou (agente anterior a esta versao)": "not reported yet (agent older than this version)",
    "capacidades nao informadas pelo agente": "capabilities not reported by the agent",
    "kernel nao reportado": "kernel not reported",
    "nao informado pelo agente (versao anterior)": "not reported by the agent (older version)",
    "BTF no kernel permite o motor CO-RE": "BTF in the kernel enables the CO-RE engine",
    "Muda como conteiner e limite de recurso sao identificados":
        "Changes how containers and resource limits are identified",
    "limitado: falta %s": "limited: missing %s",
    "completo": "complete",
    "%s: %s instalado": "%s: %s installed",
    "%s: falta %s": "%s: missing %s",
    "Coletas pedidas sob demanda que dependem de pacote no host":
        "On-demand collections that depend on a package on the host",
    "Coletas que dependem de instalacao": "Collections that depend on installation",
    "Sistema": "System",
    "Ultimo pedido de avaliacao:": "Last evaluation request:",
    "A avaliacao nao rodou.": "The evaluation did not run.",
    "Motivo exato: %s": "Exact reason: %s",
    "Como resolver:": "How to fix:",
    "sem estado": "no status",
    "o agente nao informou o motivo": "the agent did not report the reason",
    "SEM eBPF": "NO eBPF",
    "SEM root": "NO root",
    "cenario limitado: falta %s": "limited scenario: missing %s",
    "capacidades desconhecidas (agente antigo)": "unknown capabilities (old agent)",
    "nenhuma avaliacao": "no evaluation",
    "nenhum pedido": "no request",
    "Avaliacoes": "Evaluations",
    "Ultima (Local)": "Last (Local)",
    "Ultima (UTC)": "Last (UTC)",
    "Regras com falha": "Failed rules",
    "Conformidade": "Compliance",
    "Avaliacoes do OpenSCAP de todos os hosts: quantas cada um tem, a ultima e o ultimo pedido. Pedido que "
    "falhou (sem oscap, sem conteudo SCAP, perfil inexistente) aparece com o motivo; a avaliacao se pede na "
    "pagina do host.":
        "OpenSCAP evaluations of all hosts: how many each one has, the last one and the last request. A failed "
        "request (no oscap, no SCAP content, missing profile) appears with the reason; an evaluation is "
        "requested on the host page.",
    "%d host(s) com avaliacao, %d sem avaliacao, %d com o ultimo pedido falhado.":
        "%d host(s) with an evaluation, %d without an evaluation, %d with the last request failed.",
    "Duas perguntas diferentes": "Two different questions",
    "Controles tocados": "Touched controls",
    "Controles tocados: %s": "Touched controls: %s",
    "Controle": "Control",
    "no lugar de %s, ausente no conteudo do host": "instead of %s, missing from the host content",
    "Mostrar avisos": "Show notices",
    "Recolher avisos": "Collapse notices",
    "%d pedidos em andamento ou recentes": "%d running or recent requests",
    "Base": "Framework",
    "Base de dados": "Database",
    "modo %s": "mode %s",
    "(caminho ilegivel)": "(path not readable)",
    "(destino nao informado na chamada, ou ilegivel)": "(target not given in the call, or not readable)",
    # [AUD-217] Catalogue reports (/relatorios/<chave>): warnings, notes and
    # the values the server writes into the cells.
    'Este relatorio mostra o estado atual: o filtro de periodo nao se aplica.':
        'This report shows the current state: the period filter does not apply.',
    'Sem periodo informado: %s (de %s ate agora). Informe Desde e Ate para outro intervalo.':
        'No period given: %s (from %s until now). Fill in From and To for another range.',
    'ultimos 7 dias': 'last 7 days',
    'ultimas 24 horas': 'last 24 hours',
    'Sem captura completa legivel: %s.': 'No readable full capture: %s.',
    'Parametros nao lidos em ao menos um host (nao lido nao e desligado): %s.':
        'Parameters not read on at least one host (not read is not disabled): %s.',
    'Linhas %d a %d ainda nao conferidas: use "Conferir a cadeia inteira" na tela Registro de acessos.':
        'Lines %d to %d not checked yet: use "Check the whole chain" on the Access record screen.',
    'Base %s nao guardada no servidor: coluna nao avaliada.': 'Base %s not stored on the server: column not evaluated.',
    'Controles: %s.': 'Controls: %s.',
    'Correlacao falhou: %s': 'Correlation failed: %s',
    '%s: pacotes .deb nao trazem chave por pacote; a confianca vem do repositorio.':
        '%s: .deb packages carry no per-package key; trust comes from the repository.',
    '%s: teto de %d registros lidos; a conferencia cobre so os primeiros.':
        '%s: limit of %d records read; the check covers only the first ones.',
    '%d capturas ainda fora do indice: rode --report-index para incluir.':
        '%d captures still outside the index: run --report-index to include them.',
    'Teto de %d capturas atingido.': 'Limit of %d captures reached.',
    'Teto de %d capturas atingido: estreite o periodo ou filtre os hosts.':
        'Limit of %d captures reached: narrow the period or filter the hosts.',
    'Teto de %d comandos mais recentes atingido.': 'Limit of %d most recent commands reached.',
    'Teto de %d eventos atingido: o periodo foi lido a partir do mais recente. Estreite o periodo para ver o inicio.':
        'Limit of %d events reached: the period was read from the most recent. Narrow the period to see the beginning.',
    'Teto de %d hosts decifrados atingido; filtre por ambiente ou dono.':
        'Limit of %d decrypted hosts reached; filter by environment or owner.',
    'Teto de %d linhas do indice atingido: estreite o periodo.': 'Limit of %d index lines reached: narrow the period.',
    'Teto de %d linhas mais recentes atingido.': 'Limit of %d most recent lines reached.',
    'Teto de %d rodadas do OpenSCAP atingido: estreite o periodo.': 'Limit of %d OpenSCAP runs reached: narrow the period.',
    'Filtro(s) sem efeito neste relatorio: %s.': 'Filter(s) without effect on this report: %s.',
    'A assinatura de cada registro e conferida com a chave publica cadastrada do agente; o carimbo RFC 3161, quando houver, e conferido contra o proprio registro, sem rede, e a assinatura da TSA vem da conferencia feita na gravacao contra o ca_cert.':
        'The signature of each record is checked against the registered public key of the agent; the RFC 3161 timestamp, when present, is checked against the record itself, without network, and the TSA signature comes from the check done at storage against the ca_cert.',
    'Assinaturas conferidas': 'Checked signatures',
    'Carimbos RFC 3161 validos': 'Valid RFC 3161 timestamps',
    '%d de %d': '%d of %d',
    'ASLR completo: enderecos de memoria imprevisiveis para exploits.':
        'Full ASLR: memory addresses unpredictable for exploits.',
    'Oculta enderecos do kernel em /proc de usuarios sem privilegio.':
        'Hides kernel addresses in /proc from unprivileged users.',
    'Impede usuario comum de ler o log do kernel (enderecos e detalhes).':
        'Prevents ordinary users from reading the kernel log (addresses and details).',
    'Limita ptrace ao processo pai: dificulta ler memoria de outro processo.':
        'Limits ptrace to the parent process: makes reading another process memory harder.',
    'Usuario sem privilegio nao carrega programas eBPF.': 'Unprivileged users cannot load eBPF programs.',
    'Bloqueia hardlink para arquivo de outro dono (escalada por /tmp).':
        'Blocks hard links to files of another owner (escalation through /tmp).',
    'Bloqueia seguir symlink de outro dono em diretorio compartilhado.':
        'Blocks following symlinks of another owner in a shared directory.',
    'Kernel lockdown impede alterar o kernel em execucao, mesmo como root.':
        'Kernel lockdown prevents changing the running kernel, even as root.',
    'Sem modulo de seguranca ativo, so as permissoes Unix protegem o host.':
        'Without an active security module, only Unix permissions protect the host.',
    'SELinux ou AppArmor ativo': 'SELinux or AppArmor active',
    '1 ou 2': '1 or 2',
    '1 ou mais': '1 or more',
    '(nenhum)': '(none)',
    'Deixar so o root com UID 0; conferir quem criou a conta e remover ou trocar o UID.':
        'Keep only root with UID 0; check who created the account and remove it or change the UID.',
    'Trocar o shell das contas de sistema para /sbin/nologin ou /usr/sbin/nologin.':
        'Change the shell of system accounts to /sbin/nologin or /usr/sbin/nologin.',
    'Definir senha ou bloquear a conta (passwd -l).': 'Set a password or lock the account (passwd -l).',
    'Memoria': 'Memory',
    'Persistencia': 'Persistence',
    'Privilegio': 'Privilege',
    'persistencia': 'persistence',
    'privilegio': 'privilege',
    'memoria': 'memory',
    'ativo': 'active',
    'sem contato': 'no contact',
    'confere': 'matches',
    'rompida': 'broken',
    'sem registro': 'no record',
    '(sem etiqueta)': '(no tag)',
    'sim': 'yes',
    'evidencia': 'evidence',
    'autenticacao': 'authentication',
    'administracao': 'administration',
    'recusado': 'refused',
    'sem efeito': 'no effect',
    'vulneravel': 'vulnerable',
    'assinatura_diferente': 'different signature',
    'assinatura_nao_conferida': 'signature not checked',
    'sem fontes': 'no sources',
    'login por Basic': 'Basic login',
    'token de registro criado': 'enrollment token created',
    'token de registro revogado': 'enrollment token revoked',
    'certificado revogado': 'certificate revoked',
    'registro de agente': 'agent enrollment',
    'usuario %s: %d': 'user %s: %d',
    'segundo_fator': 'second factor',
    'agente ja registrado; token sem vinculo ao uuid': 'agent already enrolled; token not bound to the uuid',
    'token invalido, vencido ou esgotado': 'token invalid, expired or used up',
    'token do agente': 'agent token',
    'troca de certificado': 'certificate change',
    'troca de senha': 'password change',
    'troca de chave do agente aprovada': 'agent key change approved',
    'troca de chave do agente recusada': 'agent key change refused',
    'baixou a configuracao sanitizada': 'downloaded the sanitized configuration',
    'baixou correcao do OpenSCAP': 'downloaded an OpenSCAP fix',
    'leu a colecao TAXII': 'read the TAXII collection',
    'leu os achados pela API': 'read the findings through the API',
    'configuracao alterada': 'configuration changed',
    'configuracao nao aplicada': 'configuration not applied',
    'configuracao recusada na conferencia': 'configuration refused by the check',
    'configuracao: alteracao em espera cancelada': 'configuration: waiting change cancelled',
    'codigo errado': 'wrong code',
    'senha atual errada': 'wrong current password',
    'desativado': 'disabled',
    'travado': 'locked',
    'credencial': 'credential',
    'segundo fator iniciado': 'second factor started',
    'segundo fator ligado': 'second factor turned on',
    'segundo fator ja ligado': 'second factor already on',
    'segundo fator ligado ou troca de senha pendente: so pela tela de login':
        'second factor on or password change pending: only through the login screen',
    'token da API criado': 'API token created',
    'usuario desativado': 'user disabled',
    'usuario reativado': 'user enabled again',
    'serie %s': 'serial %s',
    'adocao de medidas para prevenir a ocorrencia de danos em virtude do tratamento de dados pessoais':
        'adoption of measures to prevent damage from the processing of personal data',
    'comunicar a autoridade nacional e ao titular a ocorrencia de incidente de seguranca que possa acarretar risco ou dano relevante':
        'notify the national authority and the data subject of a security incident that may cause relevant risk or damage',
    'os riscos relacionados ao incidente': 'the risks related to the incident',
    'as medidas que foram ou que serao adotadas para reverter ou mitigar os efeitos do prejuizo':
        'the measures taken or to be taken to reverse or mitigate the effects of the harm',
    'sistemas usados no tratamento de dados pessoais estruturados para atender aos requisitos de seguranca':
        'systems used to process personal data built to meet the security requirements',
    'seguranca do tratamento: medidas tecnicas e organizativas adequadas ao risco':
        'security of processing: technical and organisational measures appropriate to the risk',
    'notificacao de violacao de dados pessoais a autoridade de controle, em ate 72 horas apos o conhecimento':
        'notification of a personal data breach to the supervisory authority, within 72 hours of becoming aware',
    'comunicacao da violacao ao titular quando houver risco elevado aos seus direitos e liberdades':
        'communication of the breach to the data subject when there is a high risk to their rights and freedoms',
    "abrir": "open",
    "seguranca": "security",
    "assinatura diferente": "different signature",
    # [AUD-215] Request trail in the manager and in the log.
    "%s (ha %s)": "%s (%s ago)",
    "Agora:": "Now:",
    "Ultimo pedido:": "Last request:",
    "%s aguardando o agente buscar o pedido": "%s waiting for the agent to fetch the request",
    "pedido as %s": "requested at %s",
    "%s em execucao no agente": "%s running on the agent",
    "desde %s": "since %s",
    "hora de entrega nao registrada": "delivery time not recorded",
    "%s falhou": "%s failed",
    "%s foi cancelado": "%s was cancelled",
    "%s foi concluido": "%s was completed",
    "hora do desfecho nao registrada": "outcome time not recorded",
    "Nada em execucao agora.": "Nothing running now.",
    "pedido": "request",
    "captura sob demanda": "on-demand capture",
    "reinicio do agente": "agent restart",
    "troca de cadencia": "cadence change",
    "enfileirado": "queued",
    "no agente: capturando": "on the agent: capturing",
    "no agente: reiniciando": "on the agent: restarting",
    "no agente": "on the agent",
    "concluido": "done",
    "falhou": "failed",
    "cancelado": "cancelled",
    "as %s": "at %s",
    "ha": "for",
    # [AUD-215] Custody and access record rows (standards).
    "painel sem autenticacao": "dashboard without authentication",
    "baixou o relatorio": "downloaded the report",
    "abriu o relatorio": "opened the report",
    "abriu o executivo": "opened the executive report",
    "abriu a visao em 3 camadas": "opened the three-layer view",
    "abriu os pacotes": "opened the packages",
    "baixou o SBOM": "downloaded the SBOM",
    "baixou o STIX": "downloaded the STIX",
    "abriu o detalhe de processo": "opened the process detail",
    "comparou capturas": "compared captures",
    "leu para a linha do tempo": "read for the timeline",
    "(acima de %s s)": "(above %s s)",
    "sem impressao digital": "no fingerprint",
    "impressao no registro %s": "fingerprint in the record %s",
    "assinatura nao conferida na gravacao desta captura": "signature not checked when this capture was stored",
    "digest %s; conteudo: %s; elo com a anterior: %s; chave %s; assinatura: %s":
        "digest %s; content: %s; link to the previous: %s; key %s; signature: %s",
    "digest %s, chave %s; conferencia nao feita na gravacao":
        "digest %s, key %s; check not done at storage",
    "sem impressao digital da chave": "no key fingerprint",
    "nao conferida": "not checked",
    "invalida: o registro nao corresponde a assinatura": "invalid: the record does not match the signature",
    "chave divergente da cadastrada para o agente": "key differs from the one registered for the agent",
    "nao conferida: agente sem chave publica cadastrada": "not checked: agent without a registered public key",
    "captura sem assinatura do agente": "capture without the agent signature",
    "%d acesso(s) a esta captura registrados no servidor, com usuario, origem e rota; cadeia de %d registro(s) "
    "conferida. Ultimos: %s":
        "%d access(es) to this capture recorded on the server, with user, origin and route; chain of %d "
        "record(s) checked. Latest: %s",
    "registro de acessos alterado: a cadeia rompe na linha %s; %d acesso(s) a esta captura registrados":
        "access record altered: the chain breaks at line %s; %d access(es) to this capture recorded",
    "o registro de acessos nao pode ser lido: %s": "the access record could not be read: %s",
    "origem nao informada": "origin not informed",
    # [AUD-215] JavaScript texts (panel, report, three-layer view).
    "Clique para remover o filtro":
        "Click to remove the filter",
    "Linha fixada no topo: clique para soltar":
        "Row pinned to the top: click to unpin",
    "CENARIO DE TESTE: so em host de laboratorio descartavel.\n\nO cenario planta artefatos de ataque no host (processos, arquivos, trafego) e carrega um modulo de kernel de demonstracao, que marca o kernel como tainted ate o proximo boot. Em host com EDR/antivirus ativo ele dispara os alertas desse produto.\n\nConfirmar o cenario neste host?":
        "TEST SCENARIO: only on a disposable lab host.\n\nThe scenario plants attack artifacts on the host (processes, files, traffic) and loads a demonstration kernel module, which marks the kernel as tainted until the next boot. On a host with an active EDR/antivirus it triggers the alerts of that product.\n\nConfirm the scenario on this host?",
    "Avaliar a conformidade com o OpenSCAP neste host?\n\nO agente roda o oscap no proximo check-in, com uso de CPU e disco por alguns minutos. O resultado sai na tela Conformidade.":
        "Evaluate compliance with OpenSCAP on this host?\n\nThe agent runs oscap at the next check-in, using CPU and disk for a few minutes. The result appears on the Compliance screen.",
    "Reiniciar o agente? Uma captura em andamento e interrompida.":
        "Restart the agent? A capture in progress is interrupted.",
    "Cancelar todos os pedidos que aguardam, em todos os agentes? Um pedido ja entregue ao agente nao e afetado.":
        "Cancel all waiting requests, on all agents? A request already delivered to the agent is not affected.",
    "Cancelar todos os pedidos que aguardam este agente?":
        "Cancel all requests waiting for this agent?",
    "Voltar a mostrar este host":
        "Show this host again",
    "Expandir os detalhes de todos os hosts":
        "Expand the details of all hosts",
    "sessao expirada: recarregue a pagina para entrar de novo":
        "session expired: reload the page to sign in again",
    "host(s) inativo(s) oculto(s)":
        "inactive host(s) hidden",
    "esconder":
        "hide",
    "falha ao atualizar":
        "update failed",
    "tentando de novo":
        "trying again",
    "Mostrar inventario":
        "Show inventory",
    "). Feche e abra a linha para tentar de novo, ou use":
        "). Close and open the row to try again, or use",
    "\"Detalhe de todos os processos\".":
        "\"Detail of all processes\".",
    "(ordenados)":
        "(sorted)",
    "(arvore: ramos recolhidos nao contam)":
        "(tree: collapsed branches do not count)",
    "Filtro aplicado:":
        "Filter applied:",
    "Foram examinados":
        "Examined:",
    "processos.":
        "processes.",
    "Isto e uma resposta, e nao uma falha: o sinal":
        "This is an answer, not a failure: the signal",
    "procurado nao esta presente nesta captura. Use LIMPAR para voltar a":
        "searched for is not present in this capture. Use CLEAR to go back to the",
    "arvore inteira.":
        "whole tree.",
    "(nenhum processo nesta captura)":
        "(no process in this capture)",
    "O navegador bloqueou a janela de impressao. Permita janelas":
        "The browser blocked the print window. Allow pop-ups",
    "para esta pagina e tente de novo.":
        "for this page and try again.",
    "nao esta nesta captura. Ele":
        "is not in this capture. It",
    "pode ter terminado antes dela: procure-o no historico":
        "may have ended before it: look for it in the history",
    "de capturas deste agente.":
        "of captures of this agent.",
    "Nenhum achado para":
        "No findings for",
    "a severidade":
        "severity",
    "a tecnica":
        "technique",
    "o PID":
        "PID",
    "nesta captura. Isto e resposta, e nao falha.":
        "in this capture. This is an answer, not a failure.",
    "A tecnica":
        "Technique",
    "nao esta listada nesta captura.":
        "is not listed in this capture.",
    "Mostrando so os achados da tecnica":
        "Showing only the findings of technique",
    ". Use \"Ver todos os niveis\" para limpar o filtro.":
        ". Use \"View all levels\" to clear the filter.",
    "Nenhuma vulnerabilidade desta captura esta ligada aos processos":
        "No vulnerability of this capture is linked to the processes",
    "deste achado (PID":
        "of this finding (PID",
    "vulnerabilidade(s) ligada(s) aos processos deste achado, em destaque.":
        "vulnerability(ies) linked to the processes of this finding, highlighted.",
    "nao tem linha na aba Vulnerabilidades desta captura.":
        "has no row in the Vulnerabilities tab of this capture.",
    "esta na lista \"A conferir\" (pacote vulneravel":
        "is in the \"To check\" list (vulnerable package",
    "assinado por outra chave), aberta e em destaque.":
        "signed by another key), open and highlighted.",
    "nao tem linha na aba Controles e Resposta":
        "has no row in the Controls and Response tab",
    "desta captura.":
        "of this capture.",
    "Mostrando os":
        "Showing",
    "achado(s) destes processos.":
        "finding(s) of these processes.",
    "Nenhum achado desta captura cita estes processos (PID":
        "No finding of this capture cites these processes (PID",
    "Nenhum item ligado a esta selecao.":
        "No item linked to this selection.",
    "Nenhum item selecionado.":
        "No item selected.",
    # [F-486] Screens that showed Portuguese with the interface in English, found on 2026-12-22
    # with a database that has hosts, captures, events and commands.
    'Cancela este pedido antes de ele sair para o agente. O registro permanece, marcado como cancelado.':
        'Cancels this request before it goes out to the agent. The record stays, marked as cancelled.',
    'Captura anterior, mais antiga que esta':
        'Previous capture, older than this one',
    'Proxima captura, mais recente que esta':
        'Next capture, more recent than this one',
    'completa':
        'complete',
    'escalada':
        'escalation',
    'ociosa':
        'idle',
    'tipo nao registrado':
        'type not recorded',
    'Captura completa do ciclo do agente: eBPF, inventario e achados.':
        'Full capture of the agent cycle: eBPF, inventory and findings.',
    'Captura completa disparada por um gatilho (regra das sondas, vital do host ou alarme de arquivo); fica separada das periodicas na retencao.':
        'Full capture fired by a trigger (probe rule, host vital or file alarm); kept apart from the periodic ones in retention.',
    'Heartbeat do modo ocioso: custo e tamanho fixos, sem a captura pesada.':
        'Idle mode heartbeat: fixed cost and size, without the heavy capture.',
    'Captura gravada antes de o tipo passar a ser registrado.':
        'Capture stored before the type started being recorded.',
    'Tipo de captura desconhecido por esta versao do servidor.':
        'Capture type unknown to this server version.',
    'Captura sob demanda: o agente captura agora, em vez de esperar o proximo ciclo.':
        'On-demand capture: the agent captures now instead of waiting for the next cycle.',
    'Reinicia o processo do agente no host inspecionado.':
        'Restarts the agent process on the inspected host.',
    'azul':
        'blue',
    'amarelo':
        'yellow',
    'laranja':
        'orange',
    'verde':
        'green',
    'vermelho':
        'red',
    'cinza':
        'grey',
    ' em <b>%s</b>':
        ' on <b>%s</b>',
    '&#9760; Cenario%s: entregue ao agente, hora de entrega nao registrada':
        '&#9760; Scenario%s: delivered to the agent, delivery time not recorded',
    "&#9760; Cenario pedido%s: aguardando o agente buscar o pedido (pedido ha <span data-cen-desde='%d'>%s</span>)":
        "&#9760; Scenario requested%s: waiting for the agent to fetch the request (requested <span data-cen-desde='%d'>%s</span> ago)",
    "&#9760; Cenario%s MONTANDO e capturando: ha <span data-cen-desde='%d'>%s</span>":
        "&#9760; Scenario%s SETTING UP and capturing: for <span data-cen-desde='%d'>%s</span>",
    "&#9760; CENARIO ATIVO%s: rodando ha <span data-cen-desde='%d'>%s</span> de %s, faltam <b><span data-cen-ate='%d'>%s</span></b> (termina as %s)":
        "&#9760; SCENARIO ACTIVE%s: running for <span data-cen-desde='%d'>%s</span> of %s, <b><span data-cen-ate='%d'>%s</span></b> left (ends at %s)",
    ' &middot; captura ja feita as %s (unica da rodada)':
        ' &middot; capture already taken at %s (the only one of the run)',
    '&#9760; Ultimo cenario%s: %s a %s (%s), encerrado':
        '&#9760; Last scenario%s: %s to %s (%s), ended',
    '&#9760; Cenario%s FALHOU: ver o registro de comandos':
        '&#9760; Scenario%s FAILED: see the command log',
    '&#9760; Cenario%s cancelado':
        '&#9760; Scenario%s cancelled',
    ' &middot; relatorio assim que a captura chegar':
        ' &middot; report as soon as the capture arrives',
    'encerrando':
        'ending',
    'Distribuicao nao informada pelo agente':
        'Distribution not reported by the agent',
    'distribuicao nao informada':
        'distribution not reported',
    'Distribuicao do host (/etc/os-release)':
        'Host distribution (/etc/os-release)',
    'Requisitos neste host (%s)':
        'Requirements on this host (%s)',
    'Endereco usado na rota ate o servidor':
        'Address used on the route to the server',
    'Tecnica ainda sem verbete no catalogo local desta versao. O identificador e valido; o que falta e a legenda.':
        'Technique without an entry in the local catalogue of this version yet. The identifier is valid; what is missing is the caption.',
    'Momento em que o servidor recebeu estes dados. Esta captura nao traz o instante em que o agente a fez.':
        'Moment the server received this data. This capture does not carry the instant the agent took it.',
    'coletado em %s':
        'collected at %s',
    'O AGENTE falou com o servidor dentro do intervalo esperado':
        'The AGENT talked to the server within the expected interval',
    'Padrao':
        'Default',
    'host sem FQDN resolvivel (sem dominio configurado)':
        'host without a resolvable FQDN (no domain configured)',
    'sem FQDN':
        'no FQDN',
    'sem FQDN e sem IP':
        'no FQDN and no IP',
    '(resumo)':
        '(summary)',
    '%s, %d registro(s) de custodia, %d captura(s) so com lapide (conteudo removido, elo preservado; %d delas em arquivo frio: %s), %d sem registro de custodia.':
        '%s, %d custody record(s), %d capture(s) with only a tombstone (content removed, link kept; %d of them in cold storage: %s), %d without a custody record.',
    'com ruptura':
        'broken',
    'nada a conferir (nenhum registro de custodia)':
        'nothing to check (no custody record)',
    'elos integros, com problema na gravacao':
        'links intact, with a problem at write time',
    'integra nos registros existentes, com captura(s) sem registro de custodia':
        'intact in the existing records, with capture(s) without a custody record',
    'integra, com perda declarada pelo agente':
        'intact, with a loss declared by the agent',
    'integra':
        'intact',
    'Gravada em':
        'Stored at',
    'Guarda':
        'Kept as',
    'Conteudo x digest':
        'Content x digest',
    'Elo':
        'Link',
    'Chave':
        'Key',
    'Assinatura':
        'Signature',
    'Carimbo RFC 3161':
        'RFC 3161 timestamp',
    'Problemas':
        'Problems',
    'conteudo':
        'content',
    'lapide':
        'tombstone',
    'Captura #%s (%s) &rarr; #%s (%s)<br>%d processos antes, %d depois':
        'Capture #%s (%s) &rarr; #%s (%s)<br>%d processes before, %d after',
    'achados novos':
        'new findings',
    'apareceram':
        'appeared',
    'alterados':
        'changed',
    'sumiram':
        'gone',
    'achados que sumiram':
        'findings gone',
    'Achados novos':
        'New findings',
    'Apareceram na captura mais recente e nao existiam antes.':
        'They appeared in the most recent capture and did not exist before.',
    'Processos que apareceram':
        'Processes that appeared',
    'Nao existiam na captura anterior. Um processo novo com risco alto e o ponto de partida usual da investigacao.':
        'They did not exist in the previous capture. A new high-risk process is the usual starting point of the investigation.',
    'Processos alterados':
        'Changed processes',
    'Continuaram vivos, mas algo mudo neles: executavel, dono, processo pai ou linha de comando. Uso de CPU e memoria sao ignorados de proposito, porque oscilam a cada ciclo e afogariam o que importa.':
        'Still alive, but something changed in them: executable, owner, parent process or command line. CPU and memory use are ignored on purpose, because they vary every cycle and would drown what matters.',
    'Processos que sumiram':
        'Processes that disappeared',
    'Existiam antes e nao existem mais. Importa tanto quanto o que surgiu: pode ser o artefato que se apagou depois de agir.':
        'They existed before and no longer do. It matters as much as what appeared: it may be the artifact that deleted itself after acting.',
    'Achados que deixaram de aparecer':
        'Findings that stopped appearing',
    'Sumir nao significa resolvido: o artefato pode ter sido removido para encobrir rastro. O fato e relatado; a conclusao cabe ao analista.':
        "Disappearing does not mean resolved: the artifact may have been removed to cover its tracks. The fact is reported; the conclusion is the analyst's.",
    'Nenhum.':
        'None.',
    'Custodia desta captura: nao conferida na gravacao':
        'Custody of this capture: not checked at write time',
    'Custodia desta captura: com problema':
        'Custody of this capture: with a problem',
    'Custodia desta captura: atencao':
        'Custody of this capture: attention',
    'Custodia desta captura: sem registro (captura gravada sem custodia).':
        'Custody of this capture: no record (capture stored without custody).',
    'elo com a anterior':
        'link to the previous one',
    'evento de identidade':
        'identity event',
    'nao registrado':
        'not recorded',
    'conferido na gravacao: conteudo':
        'checked at write time: content',
    'conferido na gravacao: elo':
        'checked at write time: link',
    'conferido na gravacao: chave':
        'checked at write time: key',
    'assinatura':
        'signature',
    'conferencia na gravacao':
        'check at write time',
    'nao conferida (captura anterior a conferencia)':
        'not checked (capture older than the check)',
    'Chave do agente CRIADA nesta captura: inicio de identidade nova.':
        'Agent key CREATED in this capture: start of a new identity.',
    'Fontes e atribuicao (%d)':
        'Sources and attribution (%d)',
    'Nenhuma tecnica ATT&CK nesta captura.':
        'No ATT&CK technique in this capture.',
    'distribuicao sem fonte OVAL mapeada (%s %s)':
        'distribution without a mapped OVAL source (%s %s)',
    'captura sem inventario de pacotes':
        'capture without a package inventory',
    'sem fonte de vulnerabilidade para o gerenciador %s':
        'no vulnerability source for the %s package manager',
    'captura sem tecnica ATT&CK':
        'capture without an ATT&CK technique',
    'nenhuma base de controles guardada no servidor (--controles-baixar)':
        'no control base stored on the server (--controles-baixar)',
    'desvio do relogio do host nao medido':
        'host clock offset not measured',
    'aguardando o agente':
        'waiting for the agent',
    'nao entregue':
        'not delivered',
    'Para cada tecnica ATT&CK desta captura: a resposta (MITRE D%dFEND), os controles que a mitigam (NIST SP %d-%d e CIS Controls, pelos mapeamentos do Center for Threat-Informed Defense) e, pelos controles do %d-%d, as subcategorias do NIST CSF %d.%d e os itens da ISO/IEC %d:%d e do PCI DSS que o NIST liga a elas. Ligacao indireta: o controle mitiga a tecnica, o que nao diz que o host o atende. Situacao: %s.':
        'For each ATT&CK technique of this capture: the response (MITRE D%dFEND), the controls that mitigate it (NIST SP %d-%d and CIS Controls, through the Center for Threat-Informed Defense mappings) and, through the %d-%d controls, the NIST CSF %d.%d subcategories and the ISO/IEC %d:%d and PCI DSS items that NIST ties to them. Indirect link: the control mitigates the technique, which does not say the host meets it. Status: %s.',
    'processo iniciou':
        'process started',
    'processo terminou':
        'process ended',
    'conexao de rede':
        'network connection',
    'arquivo gravado':
        'file written',
    'arquivo apagado':
        'file deleted',
    'captura':
        'capture',
    'sessao/autenticacao':
        'session/authentication',
    'comando executado':
        'command executed',
    'visto pelas sondas fora da janela':
        'seen by the probes outside the window',
    'sinal do agente ocioso':
        'idle agent signal',
    'registro do journald':
        'journald record',
    'registro do auditd':
        'auditd record',
    'clique para ver so este tipo':
        'click to see only this type',
    'clique para remover este filtro':
        'click to remove this filter',
    'Instante corrigido pelo desvio de relogio do host, para ser comparavel entre maquinas':
        'Instant corrected by the host clock offset, so it is comparable across machines',
    'Hora':
        'Time',
    'Natureza do evento; o icone repete o do filtro acima':
        'Nature of the event; the icon repeats the one of the filter above',
    'O que aconteceu':
        'What happened',
    'Tecnica MITRE ATT&CK associada, quando ha. Passe o mouse para o nome e a tatica.':
        'Associated MITRE ATT&CK technique, when there is one. Hover for the name and the tactic.',
    'Nivel de risco e, ao lado, o numero cru do anomaly score. O numero e um campo de bits: cada bit e um sinal observado, nao uma magnitude. Veja o ? acima.':
        'Risk level and, next to it, the raw anomaly score number. The number is a bit field: each bit is an observed signal, not a magnitude. See the ? above.',
    'Risco':
        'Risk',
    'A seta em espiral abre este processo na arvore da captura de onde o evento saiu; o relogio indica que a hora ja foi corrigida pelo desvio do host':
        'The spiral arrow opens this process in the tree of the capture the event came from; the clock means the time was already corrected by the host offset',
    'Arvore / relogio':
        'Tree / clock',
    'Janela':
        'Window',
    'Tipo de evento':
        'Event type',
    'Abrir a captura de onde este evento saiu':
        'Open the capture this event came from',
    'Abrir este processo na arvore da captura de onde este evento saiu. Se ainda assim ele nao aparecer, a propria tela avisa.':
        'Open this process in the tree of the capture this event came from. If it still does not show, the screen itself says so.',
    'na janela de %d minuto(s)':
        'in the window of %d minute(s)',
    'no dia %s':
        'on %s',
    'no dia %s, das %02dh':
        'on %s, from %02dh',
    'na captura #%d':
        'in capture #%d',
    'agente <b>%s</b>':
        'agent <b>%s</b>',
    '%d tipo(s) de evento':
        '%d event type(s)',
    'todos os tipos':
        'all types',
    'Filtrado por %s: exibindo %d de %d evento(s) %s. %s':
        'Filtered by %s: showing %d of %d event(s) %s. %s',
    'Exibindo so os %d eventos mais recentes %s; ha mais. Escolha uma hora na faixa acima, restrinja por tipo de evento, ou abra o dia pelo calendario de Capturas / Coletas e escolha uma captura.':
        'Showing only the %d most recent events %s; there are more. Pick an hour on the bar above, narrow by event type, or open the day from the Captures / Collections calendar and pick a capture.',
    '%d eventos no total':
        '%d events in total',
    'total de eventos nao pode ser lido (ver o log do servidor)':
        'total of events cannot be read (see the server log)',
    '%s; %d %s, em %d linha(s): o evento repetido aparece uma vez, com a contagem. Ordem cronologica corrigida pelo desvio de relogio de cada host. A correlacao acima analisa exatamente esta janela. O simbolo &#8631; leva do evento ao processo na arvore do relatorio.':
        '%s; %d %s, in %d row(s): a repeated event shows once, with the count. Chronological order corrected by the clock offset of each host. The correlation above analyses exactly this window. The &#8631; symbol leads from the event to the process in the report tree.',
    'janeiro':
        'January',
    'fevereiro':
        'February',
    'marco':
        'March',
    'abril':
        'April',
    'maio':
        'May',
    'junho':
        'June',
    'julho':
        'July',
    'agosto':
        'August',
    'setembro':
        'September',
    'outubro':
        'October',
    'novembro':
        'November',
    'dezembro':
        'December',
    '%s de %d':
        '%s %d',
    'seg':
        'Mon',
    'ter':
        'Tue',
    'qua':
        'Wed',
    'qui':
        'Thu',
    'sex':
        'Fri',
    'sab':
        'Sat',
    'dom':
        'Sun',
    'Hoje':
        'Today',
    'Mes atual':
        'Current month',
    '%d mudaram':
        '%d changed',
    '%d host(s) a olhar':
        '%d host(s) to look at',
    '%d eventos':
        '%d events',
    '%d lacuna(s)':
        '%d gap(s)',
    'Como ler o calendario':
        'How to read the calendar',
    'aguardando':
        'waiting',
    'processadas':
        'processed',
    'Na fila':
        'In the queue',
    'numero MENOR e atendido primeiro':
        'LOWER number is served first',
    'Falhas':
        'Failures',
    'Espera':
        'Wait',
    'Duracao':
        'Duration',
    'Solicitante':
        'Requester',
    'cancelar':
        'cancel',
    'comparar':
        'compare',
    'Comparar':
        'Compare',
    'Fonte':
        'Source',
    'conferir a cadeia':
        'check the chain',
    'Serie conferida agora:':
        'Series checked now:',
    'Conferencia na gravacao:':
        'Check at write time:',
    'Rupturas na serie:':
        'Breaks in the series:',
    '%d pacote(s)':
        '%d package(s)',
    'Vulnerabilidades (OVAL, EPSS, KEV)':
        'Vulnerabilities (OVAL, EPSS, KEV)',
    'conteudo SCAP da distribuicao (perfis e regras)':
        'SCAP content of the distribution (profiles and rules)',
    'conforme docs/en/standards-compliance.md':
        'per docs/en/standards-compliance.md',
    'Nome curto que o proprio host responde.':
        'Short name the host itself answers to.',
    'Remove o filtro':
        'Removes the filter',
    'confianca':
        'confidence',
    'artefato ativo de alto risco: conter agora (confirmar, preservar, isolar)':
        'active high-risk artifact: contain now (confirm, preserve, isolate)',
    'forte indicio: investigar hoje':
        'strong indication: investigate today',
    'sinal relevante: revisar no turno':
        'relevant signal: review within the shift',
    'contexto de risco: registrar, baseline':
        'risk context: record, baseline',
    'Os selos coloridos no topo sao':
        'The colored badges at the top are',
    'legenda E filtros':
        'legend AND filters',
    'Requisito':
        'Requirement',
    'Normas que pedem':
        'Standards that require',
    'sincronia de tempo':
        'time synchronization',
    'protecao contra adulteracao':
        'protection against tampering',
    'Carimbo de tempo externo (RFC 3161)':
        'External timestamp (RFC 3161)',
    'carimbo de tempo externo desligado (custody.tsa)':
        'external timestamp turned off (custody.tsa)',
    'Ordem de volatilidade e perdas registradas':
        'Order of volatility and recorded losses',
    'Minima alteracao do host inspecionado':
        'Minimal change to the inspected host',
    'NIST CSF 2.0, referencias informativas (NIST OLIR)':
        'NIST CSF 2.0, informative references (NIST OLIR)',
    'Cadeia %s: %s.':
        'Chain %s: %s.',
    'desde o ultimo ponto conferido':
        'since the last checked point',
    '%d registro(s) conferidos':
        '%d record(s) checked',
    'Obtida em':
        'Obtained on',
    'Conteudo de':
        'Content from',
    'Itens':
        'Items',
    'Atribuicao':
        'Attribution',
    'baixado de %s':
        'downloaded from %s',
    'captura de %ss concluida e entregue':
        '%ss capture completed and delivered',
    'Controles e resposta (CTID, NIST OLIR, D3FEND)':
        'Controls and response (CTID, NIST OLIR, D3FEND)',
    '(%d dia(s))':
        '(%d day(s))',
    'no servidor:':
        'on the server:',
    'Controles e resposta: nao avaliados nesta captura.':
        'Controls and response: not evaluated in this capture.',
    '%d com controle ou resposta publicada':
        '%d with a published control or response',
    'defesa(s) D3FEND':
        'D3FEND defense(s)',
    'controle(s) do NIST SP 800-53':
        'NIST SP 800-53 control(s)',
    'salvaguarda(s) CIS':
        'CIS safeguard(s)',
    'Processo ativo ausente da listagem de /proc (PID %d)':
        'Running process missing from the /proc listing (PID %d)',
    'Contagem de threads divergente no PID %d':
        'Thread count mismatch on PID %d',
    'Memoria gravavel e executavel em %s (PID %d)':
        'Writable and executable memory in %s (PID %d)',
    'Binario em execucao foi substituido no disco (PID %d)':
        'Running binary was replaced on disk (PID %d)',
    'Biblioteca carregada de local nao confiavel (PID %d)':
        'Library loaded from an untrusted place (PID %d)',
    'Desmontagem e analise do conteudo da regiao de memoria (engenharia reversa, ou comparacao contra amostra conhecida). Se o processo ainda estiver vivo, dump completo do processo antes de encerra-lo.':
        'Disassembly and analysis of the content of the memory region (reverse engineering, or comparison against a known sample). If the process is still alive, a full dump of the process before ending it.',
    'A ferramenta observa a PERMISSAO da regiao (escrita e execucao ao mesmo tempo) e preserva hash e recorte dela, o que identifica o objeto e sustenta a leitura do padrao. O que ela nao faz, por escopo declarado (D-032), e concluir O QUE aquele codigo executa: isso exige analise aprofundada do conteudo integral, fora do host.':
        'The tool observes the PERMISSION of the region (writing and execution at the same time) and preserves its hash and an excerpt, which identifies the object and supports the reading of the pattern. What it does not do, by declared scope (D-032), is conclude WHAT that code runs: that requires an in-depth analysis of the whole content, off the host.',
    'pid:%d regiao %s-%s (%d KB) em %s':
        'pid:%d region %s-%s (%d KB) in %s',
    'Analise da amostra substituta (desmontagem, execucao em ambiente controlado, comparacao com a versao legitima do pacote) e extracao do binario ORIGINAL, que so existe hoje mapeado na memoria do processo.':
        'Analysis of the replacement sample (disassembly, execution in a controlled environment, comparison with the legitimate package version) and extraction of the ORIGINAL binary, which today only exists mapped in the process memory.',
    'A ferramenta prova a TROCA (o inode mapeado difere do inode em disco) e preserva a identidade do arquivo atual. Ela nao recupera o binario original nem determina o que a versao nova faz: o primeiro exige reconstrucao a partir da memoria, o segundo exige analise do conteudo integral.':
        'The tool proves the REPLACEMENT (the mapped inode differs from the inode on disk) and preserves the identity of the current file. It does not recover the original binary nor determine what the new version does: the first requires a rebuild from memory, the second an analysis of the whole content.',
    'pid:%d arquivo %s (inode mapeado %s, em disco %s)':
        'pid:%d file %s (mapped inode %s, on disk %s)',
    'Analise da biblioteca carregada: quais simbolos ela substitui, e se ela intercepta chamadas do processo hospedeiro (rootkit de espaco de usuario).':
        'Analysis of the loaded library: which symbols it replaces, and whether it intercepts calls of the host process (user space rootkit).',
    'A ferramenta ve DE ONDE a biblioteca veio e quem pode escrever nela, e preserva hash e recorte. Dizer se ela sequestra o processo depende do conteudo dela, que e analise aprofundada, fora do host.':
        'The tool sees WHERE the library came from and who can write to it, and preserves the hash and an excerpt. Saying whether it hijacks the process depends on its content, which is an in-depth analysis, off the host.',
    'pid:%d biblioteca %s':
        'pid:%d library %s',
    'Aquisicao de memoria do kernel e analise do modulo carregado (extracao do codigo a partir da imagem, comparacao com o .ko em disco se ele existir). Analise feita em outro host, nunca no proprio host suspeito.':
        'Acquisition of kernel memory and analysis of the loaded module (extraction of the code from the image, comparison with the .ko on disk if it exists). Analysis done on another host, never on the suspect host itself.',
    'A ferramenta prova a DIVERGENCIA entre fontes, que e o indicio. Ela nao consegue ler o codigo do modulo escondido: no nivel do kernel, quem esconde o modulo tambem controla as respostas que este agente recebe.':
        'The tool proves the DIVERGENCE between sources, which is the indication. It cannot read the code of the hidden module: at kernel level, whoever hides the module also controls the answers this agent receives.',
    "modulo de kernel '%s' no host inspecionado":
        "kernel module '%s' on the inspected host",
    'Analise da biblioteca: quais simbolos da libc ela substitui (readdir, open, stat, e as funcoes de listagem de rede sao as classicas), e o que ela filtra.':
        'Analysis of the library: which libc symbols it replaces (readdir, open, stat, and the network listing functions are the classic ones), and what it filters.',
    'arquivo %s, listado em %s':
        'file %s, listed in %s',
    '%s (com initstate=%s)':
        '%s (with initstate=%s)',
    'Encaminhamento para analise':
        'Referral for analysis',
    'modulos_com_a_marca':
        'modules with the mark',
    # Parts of the kernel module description built by the agent (rootkit.py).
    '%s [%s]; carregado no boot (%s, +%ds)':
        '%s [%s]; loaded at boot (%s, +%ds)',
    '%s [%s]; carregado DEPOIS do boot (%s, %sh apos o boot)':
        '%s [%s]; loaded AFTER boot (%s, %sh after boot)',
    '%s [%s]; carregado em %s':
        '%s [%s]; loaded at %s',
    '%s [%s]; instante de carga nao disponivel':
        '%s [%s]; load time not available',
    'arquivo %s':
        'file %s',
    'arquivo .ko nao localizado':
        '.ko file not found',
    'confere com o modulo na memoria (srcversion)':
        'matches the module in memory (srcversion)',
    'DIFERE do modulo na memoria (srcversion): o arquivo em disco nao e o que esta carregado':
        'DIFFERS from the module in memory (srcversion): the file on disk is not the one loaded',
    'sem srcversion para conferir com a memoria':
        'no srcversion to check against memory',
    'sha256 %s':
        'sha256 %s',
    'sha256 indisponivel':
        'sha256 unavailable',
    'pacote: %s':
        'package: %s',
    'pacote: nenhum pacote o possui':
        'package: no package owns it',
    'pacote: nao foi possivel consultar':
        'package: could not be queried',
    'assinatura: %s':
        'signature: %s',
    'assinatura: sem assinatura':
        'signature: unsigned',
    'assinatura: nao foi possivel consultar':
        'signature: could not be queried',
    'nenhum modulo carregado agora leva a marca':
        'no module loaded now carries the mark',
    'Persistencia com canal de saida ativo':
        'Persistence with an active outbound channel',
    'Tres sinais que isolados nao justificariam acao aparecem no MESMO processo: ele executa de diretorio gravavel por qualquer usuario, mantem conexao de saida, e reapareceu em %d execucoes. Juntos deixam de ser tres observacoes e passam a ser uma: um artefato que se mantem vivo e fala com fora. Encerrar o processo nao encerra o problema, porque ele retorna.':
        'Three signals that alone would not justify action show in the SAME process: it runs from a folder writable by any user, keeps an outbound connection, and came back in %d runs. Together they stop being three observations and become one: an artifact that keeps itself alive and talks to the outside. Ending the process does not end the problem, because it comes back.',
    'Persistencia criada logo apos atividade suspeita':
        'Persistence created right after suspicious activity',
    'O mecanismo de persistencia foi criado %d segundo(s) depois de um processo suspeito iniciar. A proximidade nao prova causa, mas a ordem inverte o onus: nesse intervalo, coincidencia e explicacao menos economica que a sequencia. Nenhuma captura isolada mostraria isso, porque ordem nao e propriedade de um retrato.':
        'The persistence mechanism was created %d second(s) after a suspicious process started. Proximity does not prove cause, but the order shifts the burden: in that interval, coincidence is a less economical explanation than the sequence. No single capture would show this, because order is not a property of a snapshot.',
    'Mesmo artefato observado em %d hosts':
        'Same artifact seen on %d hosts',
    'O mesmo artefato aparece em maquinas diferentes. Um host comprometido e um incidente; varios com o mesmo artefato sao uma campanha, e a resposta e outra: limpar as maquinas nao encerra nada enquanto o vetor comum continuar de pe.':
        'The same artifact shows on different machines. One compromised host is an incident; several with the same artifact are a campaign, and the response is different: cleaning the machines ends nothing while the common vector stays in place.',
    'Cadeia ATT&CK: %d taticas no mesmo host':
        'ATT&CK chain: %d tactics on the same host',
    'Sinais de %d taticas distintas do ATT&CK aparecem no mesmo host, na ordem do kill chain: %s. Cada achado, isolado, e uma observacao; atravessando varios estagios, eles descrevem uma progressao. Quanto mais estagios cobertos, menos economica fica a hipotese de que sao achados independentes.':
        'Signals of %d distinct ATT&CK tactics show on the same host, in kill chain order: %s. Each finding, alone, is an observation; across several stages, they describe a progression. The more stages covered, the less economical the hypothesis that they are independent findings.',
    'Conexao de saida periodica (possivel beacon)':
        'Periodic outbound connection (possible beacon)',
    'A mesma conexao se repetiu %d vezes, a cada %s s em media, com variacao de %s entre os intervalos. Programa legitimo que consulta um servidor faz isso (atualizador, monitor); um canal de comando tambem, e e o padrao classico do beacon.':
        'The same connection repeated %d times, every %s s on average, with a variation of %s between the intervals. A legitimate program that polls a server does this (updater, monitor); a command channel does too, and it is the classic beacon pattern.',
    "O OpenSCAP avaliou a regra '%s' do perfil '%s' com resultado '%s'.%s":
        "OpenSCAP evaluated rule '%s' of profile '%s' with result '%s'.%s",
    'Controles e resposta: %s.':
        'Controls and response: %s.',
    'nao avaliados nesta captura':
        'not evaluated in this capture',
    'em %d tatica(s): %d ligada(s) a processo, %s.':
        'in %d tactic(s): %d tied to a process, %s.',
    'controles nao avaliados nesta captura':
        'controls not evaluated in this capture',
    'Este agente tem uma unica captura armazenada, entao nao ha o que navegar.':
        'This agent has a single stored capture, so there is nothing to navigate.',
    'captura 1 de 1':
        'capture 1 of 1',
    'Interface em modo promiscuo recebe trafego destinado a outras maquinas: captura de rede (ATT&CK T1040), ou ponte e conteiner que precisam disso.':
        'An interface in promiscuous mode receives traffic meant for other machines: network capture (ATT&CK T1040), or a bridge or container that needs it.',
    'Interfaces virtuais (ponta de bridge de conteiner, veth, tun) ficam em modo promiscuo por construcao.':
        'Virtual interfaces (container bridge end, veth, tun) are in promiscuous mode by design.',
    'Promiscuas virtuais (bridge/conteiner): %s':
        'Virtual promiscuous (bridge/container): %s',
    'Interface(s) FISICA(S) em modo promiscuo: %s':
        'PHYSICAL interface(s) in promiscuous mode: %s',
    'Rotas':
        'Routes',
    'Confianca (%s): %s':
        'Confidence (%s): %s',
    'confirmado':
        'confirmed',
    'provavel':
        'probable',
    'heuristico':
        'heuristic',
    'fato verificado: o objeto foi lido ou existe':
        'verified fact: the object was read or exists',
    'forte indicio, coerente, mas nao confirmado':
        'strong indication, coherent, but not confirmed',
    'regra local; admite falso positivo conhecido':
        'local rule; admits a known false positive',
    'Clique para ver na aba ATT&CK.':
        'Click to see it in the ATT&CK tab.',
    'tecnica MITRE ATT&CK':
        'MITRE ATT&CK technique',
    'Resposta (D3FEND) e controles que mitigam a tecnica %s':
        'Response (D3FEND) and controls that mitigate technique %s',
    'Descricao da tecnica %s':
        'Description of technique %s',
    'Resposta (D3FEND) e controles que mitigam esta tecnica':
        'Response (D3FEND) and controls that mitigate this technique',
    'Resposta (D3FEND)':
        'Response (D3FEND)',
    'O alvo efetivo que o mecanismo dispara: o que de fato roda.':
        'The effective target the mechanism fires: what actually runs.',
    'A linha literal encontrada no arquivo: a prova crua.':
        'The literal line found in the file: the raw proof.',
    'Metadados do arquivo (dono, permissao, datas mtime/ctime/atime): permite datar o artefato e ver quem podia escrever.':
        'File metadata (owner, permission, mtime/ctime/atime dates): dates the artifact and shows who could write it.',
    'Veio de pacote? verificado? Separa o que pertence ao sistema do que foi plantado (packaged:false = fora do gerenciador).':
        'Did it come from a package? verified? Separates what belongs to the system from what was planted (packaged:false = outside the package manager).',
    'Atributos do arquivo lidos por lsattr (ex.: imutavel).':
        'File attributes read by lsattr (e.g. immutable).',
    'Bibliotecas carregadas de local nao confiavel pelo processo.':
        'Libraries loaded from an untrusted place by the process.',
    'Regioes de memoria gravaveis e executaveis ao mesmo tempo.':
        'Memory regions writable and executable at the same time.',
    'Tamanho total das regioes suspeitas, em KB.':
        'Total size of the suspicious regions, in KB.',
    'Se o processo gera codigo por natureza (JIT), o que explica o W+X sem inocenta-lo.':
        'Whether the process generates code by nature (JIT), which explains the W+X without clearing it.',
    'Linha de comando do processo envolvido.':
        'Command line of the process involved.',
    'Inode do binario que o processo esta executando em memoria.':
        'Inode of the binary the process is running in memory.',
    'Inode do binario no disco agora: se difere, foi trocado.':
        'Inode of the binary on disk now: if it differs, it was replaced.',
    'Referencia no MITRE':
        'Reference at MITRE',
    'Referencia no MITRE: %s':
        'Reference at MITRE: %s',
    'Fechar o detalhe do PID %d':
        'Close the detail of PID %d',
    'Fechar detalhe':
        'Close detail',
    'arquivo zerado ou cortado':
        'file emptied or truncated',
    'descritor %s':
        'descriptor %s',
    '%s (zerado)':
        '%s (emptied)',
    '%s (cortado para %d bytes)':
        '%s (truncated to %d bytes)',
    '%s depois de: %s':
        '%s after: %s',
    'kernel sem BTF (%s ausente)':
        'kernel without BTF (%s missing)',
    '%s (kernel sem BTF (%s ausente))':
        '%s (kernel without BTF (%s missing))',
    'nenhum motor de sondas carregou: %s':
        'no probe engine loaded: %s',
    'CO-RE disponivel neste host':
        'CO-RE available on this host',
    'BCC pedido na configuracao':
        'BCC requested in the configuration',
    'Mecanismos de deteccao':
        'Detection mechanisms',
    'nao executado':
        'not run',
    'Kernel tainted por modulo de procedencia irregular':
        'Kernel tainted by a module of irregular origin',
    'Modulo de kernel carregado fora do boot: %s':
        'Kernel module loaded outside boot: %s',
    'Modulo de kernel ausente da lista de modulos: %s':
        'Kernel module missing from the module list: %s',
    'Modulo em /proc/modules sem objeto em /sys/module: %s':
        'Module in /proc/modules without an object in /sys/module: %s',
    'modulo proprietario carregado':
        'proprietary module loaded',
    'modulo carregado a forca':
        'module force-loaded',
    'modulo descarregado a forca':
        'module force-unloaded',
    'modulo fora da arvore do kernel':
        'module outside the kernel tree',
    'modulo NAO ASSINADO':
        'UNSIGNED module',
    'P (modulo proprietario carregado): Sobe com qualquer driver de codigo fechado (nvidia, VirtualBox). Sozinho nao e indicio de nada.':
        'P (proprietary module loaded): Comes up with any closed-source driver (nvidia, VirtualBox). Alone it is no indication of anything.',
    'F (modulo carregado a forca): Alguem usou insmod --force para carregar um modulo que o kernel recusaria. E o contorno explicito de uma verificacao de seguranca.':
        'F (module force-loaded): Someone used insmod --force to load a module the kernel would refuse. It is the explicit bypass of a security check.',
    'R (modulo descarregado a forca): Descarga forcada de modulo. Fora de desenvolvimento de driver, e manobra de quem esta mexendo no kernel em execucao.':
        'R (module force-unloaded): Forced module unload. Outside driver development, it is the move of someone tampering with the running kernel.',
    'O (modulo fora da arvore do kernel): Modulo que nao veio com o kernel da distribuicao. Legitimo em host com DKMS ou driver de terceiro; e tambem o estado que TODO rootkit de modulo deixa para tras.':
        'O (module outside the kernel tree): A module that did not come with the distribution kernel. Legitimate on a host with DKMS or a third-party driver; it is also the state EVERY module rootkit leaves behind.',
    'E (modulo NAO ASSINADO): Modulo sem assinatura valida entrou no kernel. Num host com Secure Boot isso nao deveria ser possivel; nos demais, e o rastro mais direto de codigo de kernel de procedencia desconhecida.':
        'E (UNSIGNED module): A module without a valid signature entered the kernel. On a host with Secure Boot this should not be possible; on the others, it is the most direct trace of kernel code of unknown origin.',
    'so metadado':
        'metadata only',
    'metadado + hash':
        'metadata + hash',
    'metadado + hash + copia':
        'metadata + hash + copy',
    'O que e a matriz ATT&CK':
        'What the ATT&CK matrix is',
    'MITRE ATT&CK e um catalogo publico de':
        'MITRE ATT&CK is a public catalogue of',
    'documentadas a partir de ataques observados, organizadas por':
        'documented from observed attacks, organized by',
    'tatica':
        'tactic',
    '(o objetivo do atacante naquele passo: executar, persistir, evadir, exfiltrar...).':
        "(the attacker's goal at that step: execute, persist, evade, exfiltrate...).",
    'ordem do kill chain':
        'kill chain order',
    'Fonte do catalogo':
        'Catalogue source',
    '. Clique para ir ao cartao.':
        '. Click to go to the card.',
    'Tatica(s)':
        'Tactic(s)',
    'os mesmos do PID 1':
        'the same as PID 1',
    'TLS SNI (nome do destino)':
        'TLS SNI (destination name)',
    'Nenhuma biblioteca fora dos diretorios do sistema.':
        'No library outside the system directories.',
    'Sockets, pipes e descritores anonimos (%d)':
        'Sockets, pipes and anonymous descriptors (%d)',
    'Ler o /etc/shadow da os hashes de senha das contas, que podem ser quebrados fora do host para reaproveitar as credenciais.':
        'Reading /etc/shadow gives the password hashes of the accounts, which can be cracked off the host to reuse the credentials.',
    'Codigo que esconde processos, arquivos ou conexoes das ferramentas que um administrador usaria, de modo que o sistema relata errado o proprio estado.':
        'Code that hides processes, files or connections from the tools an administrator would use, so the system reports its own state wrongly.',
    'O artefato assume o nome ou o local de um software legitimo para sobreviver a um olhar apressado na lista de processos.':
        'The artifact takes the name or the place of legitimate software to survive a hurried look at the process list.',
    'Um utilitario do sistema e copiado com outro nome e executado assim, para escapar de regras que procuram o nome original do programa.':
        'A system utility is copied under another name and run that way, to escape rules that look for the original program name.',
    'Um mecanismo de agendamento relanca o payload sozinho, o que transforma uma execucao pontual em algo que volta.':
        'A scheduling mechanism relaunches the payload by itself, which turns a one-off execution into something that comes back.',
    'Uma conta local criada pelo atacante, como uma segunda conta com UID 0, garante acesso que sobrevive a troca de senha das contas conhecidas.':
        'A local account created by the attacker, such as a second account with UID 0, keeps access that survives a password change of the known accounts.',
    'Uma conta local utilizavel (sem senha, ou de servico com shell) e uma porta de entrada que nao depende de malware.':
        'A usable local account (without a password, or a service account with a shell) is a way in that does not depend on malware.',
    'Desligar uma protecao do sistema, como a aleatorizacao de enderecos, torna a exploracao confiavel e e passo comum antes de um exploit.':
        'Turning off a system protection, such as address randomization, makes exploitation reliable and is a common step before an exploit.',
    'Codigo do atacante roda DENTRO de um processo legitimo, herdando a identidade e os privilegios dele e sem deixar um processo separado para notar.':
        'Attacker code runs INSIDE a legitimate process, inheriting its identity and privileges and leaving no separate process to notice.',
    'Uma interface em modo promiscuo recebe trafego destinado a outras maquinas, o que permite capturar credenciais e mapear a rede.':
        'An interface in promiscuous mode receives traffic meant for other machines, which allows capturing credentials and mapping the network.',
    'Leitura de chaves privadas (SSH, GnuPG) guardadas em arquivo, para entrar em outros hosts com a identidade do dono da chave.':
        'Reading private keys (SSH, GnuPG) kept in files, to enter other hosts with the identity of the key owner.',
    'Leitura de chaveiros do sistema ou do ambiente grafico, onde ficam senhas e tokens salvos pelo usuario.':
        'Reading keyrings of the system or of the desktop, where passwords and tokens saved by the user are kept.',
    'Leitura do banco de senhas salvas pelo navegador, que guarda o login de sites e sistemas internos do usuario.':
        "Reading the browser's saved password store, which keeps the user's logins to sites and internal systems.",
    'Processo de dentro de um conteiner que alcanca o host: troca de namespace, montagem do sistema de arquivos do host, nova raiz ou carga de modulo de kernel.':
        'A process inside a container that reaches the host: namespace change, mount of the host file system, new root or kernel module load.',
    'Carregar e executar codigo direto da memoria (memfd_create seguido de execveat) evita gravar o binario em disco, onde o antivirus e a pericia o encontrariam.':
        'Loading and running code straight from memory (memfd_create followed by execveat) avoids writing the binary to disk, where the antivirus and the forensic examination would find it.',
    'Trocar a data de acesso ou de modificacao de um arquivo esconde quando ele foi plantado ou alterado, e quebra a linha do tempo montada pelas datas do sistema de arquivos.':
        'Changing the access or modification date of a file hides when it was planted or changed, and breaks the timeline built from the file system dates.',
    'Zerar ou cortar um log (truncate) apaga o rastro sem apagar o arquivo, e por isso nao aparece como arquivo removido.':
        'Emptying or cutting a log (truncate) erases the trace without deleting the file, so it does not show as a removed file.',
    'Apagar o proprio binario ou os artefatos depois de executar impede a analise do arquivo e e tecnica corrente de anti-forense.':
        'Deleting its own binary or the artifacts after running prevents the analysis of the file and is a common anti-forensic technique.',
    'O trafego de comando e controle se esconde dentro de um protocolo comum, entao a conexao parece uso normal de aplicacao.':
        'Command and control traffic hides inside a common protocol, so the connection looks like normal application use.',
    'Usa credenciais legitimas em vez de malware, e por isso a atividade passa por toda checagem que pergunta se o usuario tem permissao.':
        'It uses legitimate credentials instead of malware, so the activity passes every check that asks whether the user has permission.',
    'Scripts executados no boot ou no logon rodam o codigo do atacante automaticamente toda vez que o sistema sobe ou um usuario entra.':
        'Scripts run at boot or logon run the attacker code automatically every time the system starts or a user logs in.',
    'Uma entrada de cron relanca o payload do atacante em horario marcado, restaurando o acesso mesmo depois de o processo ser morto.':
        'A cron entry relaunches the attacker payload at a set time, restoring access even after the process is killed.',
    'Privilegio obtido por mecanismo do sistema em vez de credencial de root, como uma capability de alto impacto numa conta comum.':
        'Privilege obtained through a system mechanism instead of a root credential, such as a high-impact capability on a common account.',
    'Uma regra de sudo ou doas permissiva (sem senha, sem restricao de comando, ou executando algo de diretorio gravavel) da root a quem controla a conta ou o arquivo.':
        'A permissive sudo or doas rule (no password, no command restriction, or running something from a writable folder) gives root to whoever controls the account or the file.',
    'Um comando plantado no .bashrc, .profile ou equivalente roda a cada login daquela conta, sem servico, sem cron e sem root.':
        'A command planted in .bashrc, .profile or equivalent runs at every login of that account, with no service, no cron and no root.',
    'Uma unit do systemd sobe o payload no boot, em geral como root, e pode reinicia-lo sozinho quando ele morre.':
        'A systemd unit starts the payload at boot, usually as root, and can restart it by itself when it dies.',
    'Mecanismo generico de autostart que roda o codigo do atacante como parte da inicializacao do sistema ou do usuario.':
        'A generic autostart mechanism that runs the attacker code as part of the system or user startup.',
    'Um modulo de kernel malicioso carregado no boot da a forma mais privilegiada de persistencia e pode esconder outros artefatos.':
        'A malicious kernel module loaded at boot gives the most privileged form of persistence and can hide other artifacts.',
    'Uma pilha PAM adulterada pode capturar credenciais no login ou aceitar uma senha de backdoor.':
        'A tampered PAM stack can capture credentials at login or accept a backdoor password.',
    'Ligar o segundo fator':
        'Turn on the second factor',
    'Criar token':
        'Create token',
    'Criar':
        'Create',
    'Usuario <b>%s</b>, perfil <b>%s</b>, entrada %s%s.':
        'User <b>%s</b>, profile <b>%s</b>, %s sign-in%s.',
    ', conta de emergencia':
        ', emergency account',
    'ativa':
        'active',
    'travada':
        'locked',
    'sem resultado':
        'no result',
    'usuario criado':
        'user created',
    'usuario perfil alterado':
        'user profile changed',
    'usuario senha redefinida':
        'user password reset',
    'usuario sessoes encerradas':
        'user sessions ended',
    'segundo fator desligado':
        'second factor turned off',
    'token da API revogado':
        'API token revoked',
    'tokens da API revogados':
        'API tokens revoked',
    'Componentes remotos do conteudo nao avaliados (o agente nao busca na rede): %s. As correcoes de pacote que eles conferem sao cruzadas pelo servidor na aba Vulnerabilidades.':
        'Remote components of the content not evaluated (the agent does not fetch from the network): %s. The package fixes they check are crossed by the server on the Vulnerabilities tab.',
    'Aquisicao de memoria do host e analise do que oculta o processo':
        'Acquisition of the host memory and analysis of what hides the process',
    'a ocultacao acontece no kernel ou na biblioteca, fora do alcance da captura':
        'the hiding happens in the kernel or in the library, out of the reach of the capture',
    'Exame do arquivo fora do host: conteudo, quem o criou, quando, e o que ele executa':
        'Examination of the file off the host: content, who created it, when, and what it runs',
    'arquivo de pacote que nao confere com o pacote':
        'package file that does not match the package',
    'mecanismo de persistencia colocado fora do gerenciador de pacotes':
        'persistence mechanism placed outside the package manager',
    'revisao da configuracao do host contra o perfil %s':
        'review of the host configuration against profile %s',
    'o OpenSCAP mediu a regra como %s':
        'OpenSCAP measured the rule as %s',
    'Exame do conteiner e do host a partir da imagem e das montagens':
        'Examination of the container and of the host from the image and the mounts',
    'a captura mostra o movimento, nao o que foi alcancado no host':
        'the capture shows the movement, not what was reached on the host',
    'Copia do programa da pasta temporaria e da linha do tempo da pasta':
        'Copy of the program in the temporary folder and of the folder timeline',
    'o conteudo do programa e quem o gravou dizem se e carga baixada ou instalador':
        'the program content and who wrote it say whether it is a downloaded payload or an installer',
    'Copia do executavel renomeado e da linha do tempo do diretorio':
        'Copy of the renamed executable and of the directory timeline',
    'o nome e o diretorio da copia dizem a intencao de quem a criou':
        'the name and the directory of the copy say the intent of whoever created it',
    'Analise do binario fora do host (engenharia reversa)':
        'Analysis of the binary off the host (reverse engineering)',
    'a regra diz que o padrao existe, nao o que ele faz':
        'the rule says the pattern exists, not what it does',
    'Falha explorada no kernel ou num programa privilegiado para virar root sem passar por um mecanismo legitimo de elevacao, como sudo ou su.':
        'A flaw in the kernel or in a privileged program is exploited to become root without going through a legitimate elevation mechanism, such as sudo or su.',
    'Aquisicao de memoria do host e linha do tempo da sessao do usuario':
        'Acquisition of the host memory and timeline of the user session',
    'a escalada pode ter vindo de uma falha do kernel, que a captura nao mostra':
        'the escalation may have come from a kernel flaw, which the capture does not show',
    'Configuracao do conteiner no runtime (inspect) e das montagens do host':
        'Container configuration in the runtime (inspect) and the host mounts',
    'a captura mostra o privilegio, nao a imagem nem quem iniciou o conteiner':
        'the capture shows the privilege, not the image nor who started the container',
    'inferido da serie de capturas':
        'inferred from the series of captures',
    'processo encerrado':
        'process ended',
    'processo alterado':
        'process changed',
    'achado deixou de aparecer':
        'finding no longer shown',
    'entre a captura de %s e a de %s':
        'between the capture of %s and that of %s',
    'Inferido pela comparacao das duas capturas, nao medido.':
        'Inferred by comparing the two captures, not measured.',
    'Conferencia com os registros do kernel: %d processo(s) iniciado(s) entre as capturas, %d sem registro de execucao.':
        'Check against the kernel records: %d process(es) started between the captures, %d with no execution record.',
    'O kernel descartou eventos no intervalo; a conferencia nao conclui.':
        'The kernel dropped events in the interval; the check does not conclude.',
    'Maquina de referencia gravada.':
        'Reference machine saved.',
    'Referencia recusada: a captura informada nao existe para o host escolhido. Nada foi gravado.':
        'Reference refused: the capture given does not exist for the chosen host. Nothing was saved.',
    'Maquina de referencia':
        'Reference machine',
    'o resumo da captura de referencia mudou desde a escolha: confira a cadeia de custodia':
        'the digest of the reference capture changed since it was chosen: check the custody chain',
    'a captura de referencia tem problema na conferencia de custodia':
        'the reference capture has a problem in the custody check',
    'resumo e custodia da captura de referencia conferidos':
        'digest and custody of the reference capture checked',
    'Referencia: %s, captura #%s, escolhida por %s em %s; %s.':
        'Reference: %s, capture #%s, chosen by %s on %s; %s.',
    'Host de referencia':
        'Reference host',
    'Remover referencia':
        'Remove reference',
    'Sem numero de captura, vale a mais recente do host escolhido no momento de gravar. Uma referencia ja invadida ensina o errado: escolha uma captura conferida.':
        'Without a capture number, the most recent capture of the chosen host at the moment of saving is used. A reference already compromised teaches the wrong thing: choose a checked capture.',
    'Nao foi possivel decifrar uma das duas capturas.':
        'One of the two captures could not be decrypted.',
    'Portas em escuta (programa e porta)':
        'Listening ports (program and port)',
    'Servicos habilitados':
        'Enabled services',
    'Tarefas agendadas':
        'Scheduled tasks',
    'nao capturado na %s':
        'not captured in the %s',
    'referencia':
        'reference',
    'igual':
        'same',
    '%d diferenca(s)':
        '%d difference(s)',
    'so nesta captura':
        'only in this capture',
    'so na referencia':
        'only in the reference',
    'diferente':
        'different',
    'ver a lista':
        'see the list',
    'Ultima captura deste host (#%s) contra a referencia':
        'Last capture of this host (#%s) against the reference',
    'Dado':
        'Data',
    ' maquina de referencia':
        ' reference machine',
    'Comparar a ultima captura com a de uma maquina de referencia':
        'Compare the last capture with that of a reference machine',
    'hora inteira':
        'whole hour',
    'Eventos deste trecho de 10 minutos':
        'Events of this 10-minute band',
    'Trecho:':
        'Band:',
    'no dia %s, das %02d:%02d as %02d:%02d':
        'on %s, from %02d:%02d to %02d:%02d',
    'Trecho analisado: %s, %d evento(s).':
        'Slice analyzed: %s, %d event(s).',
    'Exibindo so os %d eventos mais recentes %s, a partir de %s; ha mais antes. Escolha uma hora e um trecho de 10 minutos na faixa de horas, ou restrinja por tipo de evento.':
        'Showing only the %d most recent events %s, from %s on; there are more before. Choose an hour and a 10-minute band in the strip of hours, or narrow by event type.',
    'Manager':
        'Manager',
    'Calendario':
        'Calendar',
    'Eventos (linha do tempo)':
        'Events (timeline)',
    'Comparar esta captura com a imediatamente anterior':
        'Compare this capture with the one right before it',
    'Comparar com a ultima captura antes do cenario de teste':
        'Compare with the last capture before the test scenario',
    'Antes do cenario':
        'Before the scenario',
    'Todas as capturas deste agente e a comparacao entre quaisquer duas':
        'All captures of this agent and the comparison between any two',
    'Calendario deste host: capturas e eventos, nas duas abas':
        'Calendar of this host: captures and events, in the two tabs',
    'Calendario deste host':
        'Calendar of this host',
    'Eventos da hora desta captura, na linha do tempo':
        'Events of the hour of this capture, in the timeline',
    'Eventos desta hora':
        'Events of this hour',
    'Onde voce esta':
        'Where you are',
    'Ir para data e hora':
        'Go to date and time',
    'abrir a captura mais proxima':
        'open the closest capture',
    'ou por data e hora:':
        'or by date and time:',
    'Exibindo as %d capturas mais recentes de %d guardadas. Para as mais antigas, escolha o dia no calendario ou compare por data e hora no quadro abaixo.':
        'Showing the %d most recent captures of %d kept. For the older ones, choose the day in the calendar or compare by date and time in the box below.',
    ' comparar com a anterior':
        ' compare with the previous one',
    'comparar com a anterior':
        'compare with the previous one',
    'comparar com antes do cenario':
        'compare with before the scenario',
    'Captura mais grave do dia:':
        'Most severe capture of the day:',
    'Cenario de teste neste dia:':
        'Test scenario on this day:',
    'relatorio do cenario':
        'scenario report',
    'Sys-Inspector v%d.%d.%d | Calendario: todos os hosts':
        'Sys-Inspector v%d.%d.%d | Calendar: all hosts',
    'Calendario: todos os hosts':
        'Calendar: all hosts',
    'Nenhuma captura deste agente nesse dia.':
        'No captures from this agent on that day.',
    'Calendario: %s':
        'Calendar: %s',
    'sem versao corrigida':
        'no fixed version',
    '<b>%d vulnerabilidade(s)</b> no produto <code>%s</code>: %d imediata(s), %d alta(s), %d a planejar. Sem correcao publicada: %d. Definicoes nao avaliadas: %d.':
        '<b>%d vulnerability(ies)</b> in product <code>%s</code>: %d immediate, %d high, %d to plan. With no fix published: %d. Definitions not evaluated: %d.',
    'Esta fonte so lista o que ja tem correcao: vulnerabilidade sem correcao publicada nao aparece aqui.':
        'This source lists only what already has a fix: a vulnerability with no fix published does not show here.',
    'Nenhuma vulnerabilidade da fonte atinge os pacotes desta captura.':
        'No vulnerability of the source affects the packages of this capture.',
    'A conferir: pacote vulneravel assinado por outra chave (%d)':
        'To check: vulnerable package signed by another key (%d)',
    'em uso e com exploracao registrada (KEV) ou provavel (EPSS)':
        'in use and with exploitation recorded (KEV) or likely (EPSS)',
    'em uso com CVSS alto, ou com exploracao registrada no KEV':
        'in use with a high CVSS, or with exploitation recorded in the KEV',
    'demais casos: sem uso observado ou sem sinal de exploracao':
        'other cases: no use observed or no sign of exploitation',
    'pacote com o mesmo nome e versao de um vulneravel, assinado por outra chave, que a fonte do produto nao avalia':
        'package with the same name and version of a vulnerable one, signed by another key, which the source of the product does not evaluate',
    'Mais %d vulnerabilidade(s) sem correcao publicada e fora do KEV nao aparecem nesta pagina. A lista completa esta no menu Relatorios, em Priorizacao de vulnerabilidades por execucao, com exportacao em CSV.':
        '%d more vulnerability(ies) with no fix published and outside the KEV are not on this page. The full list is in the Reports menu, in Vulnerability prioritization by execution, with CSV export.',
    'ignora as permissoes de leitura, gravacao e execucao dos arquivos':
        'bypasses the read, write and execute permissions of files',
    'le qualquer arquivo e percorre qualquer pasta, sem olhar as permissoes':
        'reads any file and searches any directory, regardless of permissions',
    'troca de usuario, inclusive para root':
        'switches to any user, including root',
    'altera interfaces de rede, rotas e firewall':
        'changes network interfaces, routes and firewall',
    'abre sockets brutos: le e forja pacotes de rede':
        'opens raw sockets: reads and forges network packets',
    'carrega e remove modulos do kernel':
        'loads and removes kernel modules',
    'le e altera a memoria de outros processos':
        'reads and changes the memory of other processes',
    'administracao ampla do sistema (montagens, namespaces e outras); quase equivale a root':
        'broad system administration (mounts, namespaces and others); almost the same as root',
    'carrega programas eBPF no kernel':
        'loads eBPF programs into the kernel',
    'desligado: um programa executado por este processo pode ganhar privilegio, por setuid por exemplo':
        'off: a program run by this process can gain privilege, through setuid for example',
    'ligado: nenhum programa executado por este processo ganha privilegio':
        'on: no program run by this process gains privilege',
    'sem filtro de chamadas de sistema':
        'no system call filter',
    'modo estrito: so read, write, exit e sigreturn':
        'strict mode: only read, write, exit and sigreturn',
    'com filtro de chamadas de sistema':
        'with a system call filter',
    'mascara das capabilities efetivas: nenhuma ativa':
        'mask of the effective capabilities: none active',
    'mascara das capabilities efetivas: todas ativas, o normal de um processo de root sem restricao':
        'mask of the effective capabilities: all active, normal for an unrestricted root process',
    'mascara das capabilities efetivas: parte delas ativa':
        'mask of the effective capabilities: some of them active',
    'nao obtida':
        'not obtained',
    '%s; conteudo de %s; obtido %s; SHA-256 %s':
        '%s; content of %s; obtained %s; SHA-256 %s',
    'executa o binario':
        'runs the binary',
    'usa copia apagada':
        'uses a deleted copy',
    'escuta na rede':
        'listens on the network',
    '%d processo(s)':
        '%d process(es)',
    'pelo menos %d processo(s)':
        'at least %d process(es)',
    'Leva ao processo na arvore (PID %s)':
        'Goes to the process in the tree (PID %s)',
    'Mostra os achados destes processos':
        'Shows the findings of these processes',
    'sem uso observado':
        'no use observed',
    'sim, desde':
        'yes, since',
    'percentil':
        'percentile',
    'sem dado':
        'no data',
    'Gravidade':
        'Severity',
    'Pacote (instalado &rarr; corrigido)':
        'Package (installed &rarr; fixed)',
    'Uso nesta captura':
        'Use in this capture',
    'Fontes e criterio':
        'Sources and criterion',
    'Prioridade (regra da ferramenta): imediata = %s; alta = %s; planejar = %s; conferir = %s.':
        'Priority (rule of the tool): immediate = %s; high = %s; to plan = %s; to check = %s.',
    'Mostrar so:':
        'Show only:',
    'no KEV':
        'in the KEV',
    'em uso':
        'in use',
    'escutando na rede':
        'listening on the network',
    'Processos que ainda usam a copia apagada de um arquivo do pacote, a versao antiga em memoria (%d)':
        'Processes still using the deleted copy of a package file, the old version in memory (%d)',
    'Vulnerabilidades nao avaliadas':
        'Vulnerabilities not evaluated',
    'capturado em':
        'captured at',
    'coletado em':
        'collected at',
    'inverter':
        'swap',
    '%d linha(s) oculta(s) pelos filtros.':
        '%d row(s) hidden by the filters.',
    'criado por':
        'created by',
    'Abrir este processo na arvore da captura #%s':
        'Open this process in the tree of capture #%s',
    '(sem linha de comando)':
        '(no command line)',
    'Abrir este achado na captura #%s':
        'Open this finding in capture #%s',
    'Abrir o relatorio desta captura':
        'Open the report of this capture',
    'A captura escolhida como depois e mais antiga que a de antes: o que aparece aqui como novo, na verdade, deixou de existir. Use inverter para ler na ordem do tempo.':
        'The capture chosen as after is older than the one chosen as before: what shows here as new has, in fact, ceased to exist. Use swap to read in time order.',
    'Intervalo entre as duas: %s.':
        'Time between the two: %s.',
    'pai [%s] nao esta nesta captura: a origem se perdeu':
        'parent [%s] is not in this capture: the origin was lost',
    'ver como era na captura #%s':
        'see how it was in capture #%s',
    '%d com risco alto.':
        '%d with high risk.',
    'Exibindo %d de %d.':
        'Showing %d of %d.',
    'mostrar so o que tem risco ou achado':
        'show only what has risk or a finding',
    'ocultar threads do kernel (%d)':
        'hide kernel threads (%d)',
    'direta':
        'direct',
    'metrica':
        'metric',
    'sem resposta':
        'no answer',
    'antes:':
        'before:',
    'depois:':
        'after:',
    'risco alto: examinar primeiro':
        'high risk: examine first',
    'rede: conexao ativa':
        'network: active connection',
    'caminho gravavel por qualquer usuario':
        'path writable by any user',
    'root: alcance total':
        'root: full reach',
    'pai e o init: servico, ou processo que perdeu quem o criou':
        'parent is init: a service, or a process that lost its creator',
    'executavel':
        'executable',
    'dono (UID)':
        'owner (UID)',
    'processo pai':
        'parent process',
    'linha de comando':
        'command line',
    'thread do kernel':
        'kernel thread',
    'Criada pelo proprio kernel: roda como root por natureza':
        'Created by the kernel itself: it runs as root by nature',
    'Comando e origem':
        'Command and origin',
    'Sinais':
        'Signals',
    'Executa a partir de diretorio gravavel por qualquer um':
        'Runs from a directory writable by anyone',
    'Risco alto o bastante para ser examinado primeiro':
        'Risk high enough to be examined first',
    'Pai e o init: perdeu o processo que o criou, o que apaga a origem':
        'The parent is init: it lost the process that created it, which erases the origin',
    'Tinha conexao de rede ativa no momento da captura':
        'Had an active network connection at the time of the capture',
    'Rodava como root: o alcance de um comprometimento e total':
        'Ran as root: the reach of a compromise is total',
    'Continuaram vivos, mas algo mudou neles: executavel, dono, processo pai ou linha de comando. Uso de CPU e memoria sao ignorados de proposito, porque oscilam a cada ciclo e esconderiam o que importa.':
        'They stayed alive, but something changed in them: executable, owner, parent process or command line. CPU and memory use are ignored on purpose, because they vary on every cycle and would hide what matters.',
    'Existiam antes e nao existem mais. Importa tanto quanto o que surgiu: pode ser o artefato que se apagou depois de agir. Cada um abre na captura de antes, onde ainda existia.':
        'They existed before and no longer do. It matters as much as what appeared: it may be the artifact that erased itself after acting. Each one opens in the earlier capture, where it still existed.',
    'Este achado nao esta nesta captura.':
        'This finding is not in this capture.',
    'sem rota (entrada nula do kernel)':
        'no route (null entry of the kernel)',
    'nunca':
        'never',
    'Eventos em JSON Lines, para SIEM e data lake.':
        'Events in JSON Lines, for SIEM and data lake.',
    'Eventos com o relogio de cada host corrigido.':
        'Events with the clock of each host corrected.',
    'Proveniencia das capturas, para ferramentas de pericia.':
        'Provenance of the captures, for forensic tools.',
    'Todos os relatorios saem em HTML, CSV e JSON.':
        'Every report comes out in HTML, CSV and JSON.',
    'Achados de uma captura, para o MISP e o OpenCTI.':
        'Findings of one capture, for MISP and OpenCTI.',
    'Pacotes instalados no host.':
        'Packages installed on the host.',
    'Uma pagina para imprimir ou guardar em PDF.':
        'One page to print or save as PDF.',
    'Achados de todos os hosts, para o MISP e o OpenCTI.':
        'Findings of all hosts, for MISP and OpenCTI.',
    'Os alertas por Telegram e webhook simples estao ligados.':
        'The alerts by Telegram and simple webhook are on.',
    'Baixar agora':
        'Download now',
    'Saidas automaticas':
        'Automatic outputs',
    'Enderecos para outros programas':
        'Addresses for other programs',
    'Estes enderecos pedem um token, criado em':
        'These addresses ask for a token, created in',
    'Destino recusado na configuracao:':
        'Destination refused in the configuration:',
    'Nenhuma saida automatica ligada. Elas ficam nas secoes exports e siem do arquivo de configuracao.':
        'No automatic output is on. They are in the exports and siem sections of the configuration file.',
    'Destino':
        'Destination',
    'Endereco':
        'Address',
    'A partir de':
        'Severity from',
    'Capturas a espera':
        'Captures waiting',
    'Entregues':
        'Delivered',
    'Tentativas com erro':
        'Failed attempts',
    'Recusados':
        'Refused',
    'Vencidos':
        'Expired',
    'Ultima entrega':
        'Last delivery',
    'Exportacao':
        'Exports',
    'nada enviado ainda':
        'nothing sent yet',
    'Hosts, capturas e achados em JSON.':
        'Hosts, captures and findings in JSON.',
    'Metricas do servidor.':
        'Server metrics.',
    'sem entrega, nova tentativa em':
        'no delivery, new attempt in',
    'enviando':
        'sending',
    'Escolha um host para baixar STIX e SBOM da ultima captura.':
        'Choose a host to download STIX and SBOM of its last capture.',
    'Colecao STIX que o outro programa vem buscar.':
        'STIX collection the other program comes to fetch.',
    'Desligada: ligue com um destino do tipo taxii.':
        'Off: turn it on with a destination of type taxii.',
    'Exportar':
        'Export',
    'Todos os formatos desta captura: STIX, SBOM, OCSF e outros (nova aba)':
        'Every format of this capture: STIX, SBOM, OCSF and others (new tab)',
    'capturas puladas pela carga do host: %d':
        'captures skipped because of the host load: %d',
    'a cada':
        'every',
    'por':
        'for',
    'Inicio e fim':
        'Start and end',
    'Espaco estimado':
        'Estimated space',
    'Com este intervalo o host fica capturando quase o tempo todo.':
        'With this interval the host is capturing almost all the time.',
    'uma vez por dia as':
        'once a day at',
    'Nome do plano':
        'Plan name',
    'Agora, por um tempo':
        'Now, for a while',
    'intervalo em segundos':
        'interval in seconds',
    'duracao em minutos':
        'duration in minutes',
    'Uma vez por dia':
        'Once a day',
    'hora do servidor':
        'server time',
    'Calcular':
        'Estimate',
    'Mostra o espaco e a carga antes de criar.':
        'Shows the space and the load before creating it.',
    'Terminou em':
        'Ended at',
    'Termina em':
        'Ends at',
    'Espaco usado':
        'Space used',
    'estimado':
        'estimated',
    'Capturas feitas':
        'Captures made',
    'Capturas perdidas':
        'Captures lost',
    'Observacao':
        'Note',
    'Planos':
        'Plans',
    'A captura que nao saiu na hora fica como perdida e nao e refeita depois.':
        'A capture that was not made on time is marked as lost and is not made later.',
    '%d por host, %d no total':
        '%d per host, %d in total',
    'Carga no servidor':
        'Load on the server',
    'Criar o plano':
        'Create the plan',
    'por %d dia(s)':
        'for %d day(s)',
    'e tambem os hosts com a etiqueta':
        'and also the hosts with the label',
    'Cancelar plano':
        'Cancel plan',
    '%d host(s)':
        '%d host(s)',
    '%.0f capturas por minuto':
        '%.0f captures per minute',
    'Buscam pedidos mais devagar e podem perder o comeco:':
        'They ask for requests less often and may miss the beginning:',
    'Plano de coleta':
        'Collection plan',
    'Nenhum plano criado.':
        'No plan created.',
    'Novo plano':
        'New plan',
    'com espaco livre de':
        'with free space of',
    'Confirmar o plano de coleta':
        'Confirm the collection plan',
    'em curso':
        'in progress',
    'terminado':
        'finished',
    'interrompido':
        'stopped',
    'cancelado por %s':
        'cancelled by %s',
    'disco do servidor com %d MB livres':
        'server disk with %d MB free',
    'teto de espaco do plano atingido: %d MB':
        'space ceiling of the plan reached: %d MB',
    'fim do plano':
        'end of the plan',
    'o agente nao buscou o pedido a tempo':
        'the agent did not pick up the request in time',
    'o agente recebeu o pedido e nao respondeu':
        'the agent received the request and did not answer',
    'o agente desta versao nao conhece o plano de coleta':
        'the agent of this version does not know the collection plan',
    'Campo sem numero inteiro: %s':
        'Field without a whole number: %s',
    'Valor fora da faixa em %s: de %d a %d':
        'Value out of range in %s: from %d to %d',
    'Hora invalida: use HH:MM.':
        'Invalid time: use HH:MM.',
    'Escolha ao menos um host.':
        'Choose at least one host.',
    'Hosts demais: %d, com teto de %d por plano.':
        'Too many hosts: %d, with a ceiling of %d per plan.',
    'A duracao e menor que o intervalo.':
        'The duration is shorter than the interval.',
    'Tipo de plano desconhecido.':
        'Unknown kind of plan.',
    'Carga demais para o servidor: %.0f capturas por minuto com os planos em curso, com teto de %.0f.':
        'Too much load for the server: %.0f captures per minute with the plans in progress, with a ceiling of %.0f.',
    'Espaco estimado de %.0f MB, com teto de %.0f MB por plano.':
        'Estimated space of %.0f MB, with a ceiling of %.0f MB per plan.',
    'O disco do servidor ficaria com menos de %.0f MB livres.':
        'The server disk would have less than %.0f MB free.',
    'intervalo':
        'interval',
    'duracao':
        'duration',
    'Plano de coleta criado.':
        'Collection plan created.',
    'Plano de coleta cancelado. A rajada em curso termina sozinha em ate 3 minutos.':
        'Collection plan cancelled. The burst in progress ends by itself in up to 3 minutes.',
    'Plano de coleta recusado: confira de novo os tetos e a situacao dele.':
        'Collection plan refused: check the ceilings and its state again.',
    'rajada do plano de coleta':
        'burst of the collection plan',
    'cada captura leva %d s neste host: use um intervalo maior':
        'each capture takes %d s on this host: use a longer interval',
    'Onde a chave fica, informado pelo agente: %s':
        'Where the key is kept, as stated by the agent: %s',
    'onde a chave fica, informado pelo agente':
        'where the key is kept, as stated by the agent',
    'Onde fica, informado pelo agente':
        'Where it is kept, as stated by the agent',
    'arquivo no host':
        'file on the host',
    'TPM 2.0 do host':
        'TPM 2.0 of the host',
    'Chave anterior: %s (%s), de %s a %s; motivo da saida: %s':
        'Previous key: %s (%s), from %s to %s; why it left: %s',
    'troca assinada pela chave anterior':
        'change signed by the previous key',
    'trocada, com a troca assinada pela chave anterior':
        'changed, with the change signed by the previous key',
    'A troca pendente esta assinada pela chave atual, que fica no TPM. Mesmo assim depende de aprovacao, porque o root do host pode pedir assinaturas ao TPM.':
        'The pending change is signed by the present key, which is in the TPM. It still needs approval, because root on the host can ask the TPM for signatures.',
    'Chaves de assinatura dos agentes':
        'Signing keys of the agents',
    'Como entrou':
        'How it was enrolled',
    'Desde':
        'Since',
    'Ate':
        'Until',
    'Chave do agente TROCADA nesta captura, com a troca assinada pela chave anterior:':
        'Agent key CHANGED in this capture, with the change signed by the previous key:',
    'Troca de chave aprovada. As capturas que esperavam por ela passam a conferir.':
        'Key change approved. The captures that were waiting for it now check.',
    'Nada foi aprovado: a chave pendente nao e mais a que estava na tela. Confira a impressao digital abaixo.':
        'Nothing was approved: the pending key is no longer the one on the screen. Check the fingerprint below.',
    'Nada foi aprovado: marque a confirmacao antes de aprovar.':
        'Nothing was approved: tick the confirmation before approving.',
    'A troca nao esta assinada pela chave atual. Isso acontece quando o agente e reinstalado, e tambem quando outra maquina se passa por ele.':
        'The change is not signed by the present key. This happens when the agent is reinstalled, and also when another machine impersonates it.',
    'Chave cadastrada':
        'Enrolled key',
    'Chave nova':
        'New key',
    'recebida em':
        'received on',
    'Confirmei com o responsavel pelo host que esta troca foi feita de proposito.':
        'I confirmed with the person in charge of the host that this change was made on purpose.',
    'Aprovar a chave nova':
        'Approve the new key',
    'So um administrador do painel pode aprovar a chave nova.':
        'Only an administrator of the panel can approve the new key.',
    'Troca de chave esperando aprovacao':
        'Key change waiting for approval',
    'Para conferir no host: a chave nova aparece no log do agente como "Agent signing key". Sem aprovar, as capturas continuam guardadas, marcadas como assinadas com chave diferente da cadastrada.':
        'To check on the host: the new key appears in the agent log as "Agent signing key". Without the approval, the captures are still stored, marked as signed with a key different from the enrolled one.',
    'ver a troca e aprovar':
        'see the change and approve',
    'Resolvido: a chave foi aprovada em':
        'Settled: the key was approved on',
    'Aprovada ou cadastrada por: %s':
        'Approved or enrolled by: %s',
    'Troca de chave recusada. A chave recusada nao volta a ficar pendente, e as capturas assinadas com ela continuam marcadas.':
        'Key change refused. The refused key never waits again, and the captures signed by it stay marked.',
    'Nada foi recusado: a chave pendente nao e mais a que estava na tela. Confira a impressao digital abaixo.':
        'Nothing was refused: the pending key is no longer the one on the screen. Check the fingerprint below.',
    'Nada foi recusado: marque a confirmacao antes de recusar.':
        'Nothing was refused: tick the confirmation before refusing.',
    'Confirmei com o responsavel pelo host que esta troca nao foi feita por ele. A chave recusada nao podera ser aprovada depois.':
        'I confirmed with the person in charge of the host that this change was not made by them. The refused key cannot be approved later.',
    'Recusar a chave nova':
        'Refuse the new key',
    'Assinada com uma chave recusada em':
        'Signed with a key refused on',
    'Chave recusada: %s (%s), em %s, por %s':
        'Refused key: %s (%s), on %s, by %s',
    'A mesma leitura apareceu %d vezes nesta janela':
        'The same reading appeared %d times in this window',
    'visto %d vezes':
        'seen %d times',
    'Leitura da sequencia':
        'Reading of the sequence',
    'Sinais que isolados nao justificariam acao e que, juntos, descrevem uma so coisa. Nenhuma destas afirmacoes conclui comprometimento: dizem o que foi observado e o que verificar.':
        'Signals that alone would not justify action and that, together, describe a single thing. None of these statements concludes a compromise: they say what was observed and what to check.',
    'usuario':
        'user',
    'filho de %s':
        'child of %s',
    'e mais %d':
        'and %d more',
    'O mesmo evento (tipo, host, assunto, severidade e PID) apareceu %d vezes; a linha mostra a primeira. Clique para ver quando, e a captura de cada vez.':
        'The same event (type, host, subject, severity and PID) appeared %d times; the row shows the first one. Click to see when, and the capture of each time.',
    'visto %d vezes, de %s a %s':
        'seen %d times, from %s to %s',
    'Abrir a captura #%s deste host':
        'Open capture #%s of this host',
    'Abrir a captura deste achado':
        'Open the capture of this finding',
    'O processo roda sem controle de acesso obrigatorio (MAC) aplicado.':
        'Process is running without mandatory access control enforcement.',
    '[Nenhum] Sem contexto SELinux / sem confinamento AppArmor':
        '[None] No SELinux Context / No AppArmor Confinement',
    'vazio':
        'empty',
    'Contexto SELinux:\nUsuario : Papel : Tipo : Nivel':
        'SELinux Context:\nUser : Role : Type : Level',
    'Perfil AppArmor:\nNome (Modo)':
        'AppArmor Profile:\nName (Mode)',
    '[Outro]':
        '[Custom/Other]',
    # [F-510] [F-511] Custody of all hosts and the refused key enrolled later.
    'troca de chave esperando aprovacao':
        'key change waiting for approval',
    'com problema na gravacao':
        'with a problem at storage time',
    'sem captura conferida':
        'no checked capture',
    'nada pendente':
        'nothing pending',
    'nao lido':
        'not read',
    'assinada pela chave atual':
        'signed by the current key',
    'sem assinatura da chave atual':
        'not signed by the current key',
    'Aprovar':
        'Approve',
    'Recusar':
        'Refuse',
    'Confira cada chave nova com o responsavel pelo host. Ela aparece no log do agente como "Agent signing key".':
        'Check each new key with the person responsible for the host. It appears in the agent log as "Agent signing key".',
    'Chaves':
        'Keys',
    'Onde fica a chave nova':
        'Where the new key is kept',
    'Recebida em':
        'Received at',
    'Decisao':
        'Decision',
    '%d host(s): %d com troca de chave esperando, %d com problema na gravacao, %d sem captura conferida, %d sem nada pendente.':
        '%d host(s): %d with a key change waiting, %d with a problem at storage time, %d with no checked capture, %d with nothing pending.',
    'abrir a cadeia':
        'open the chain',
    'Os numeros vem da conferencia feita quando cada captura foi gravada. A serie inteira e as assinaturas sao conferidas de novo ao abrir a cadeia do host.':
        'The numbers come from the check made when each capture was stored. The whole series and the signatures are checked again when the chain of the host is opened.',
    'Com problema':
        'With a problem',
    'Ultimo problema':
        'Last problem',
    'Nao conferidas':
        'Not checked',
    'Hosts com troca de chave esperando aprovacao':
        'Hosts with a key change waiting for approval',
    'cadastrada depois pelo administrador, em %s':
        'enrolled later by the administrator, at %s',
    'Troca de chave pendente de aprovacao: %s':
        'Key change waiting for approval: %s',
    'Abrir a cadeia de custodia deste host':
        'Open the custody chain of this host',
    # [F-509] Titles of the compliance findings.
    'Regra de conformidade violada e observada em execucao: %s':
        'Compliance rule violated and seen in execution: %s',
    'Regra de conformidade de severidade alta violada: %s':
        'High severity compliance rule violated: %s',
    # [F-513] Settings screen.
    'Configurar destinos':
        'Configure destinations',
    'Alterar os limites':
        'Change the limits',
    '%s: %d captura(s) perderiam o conteudo na primeira limpeza, contra %d hoje.':
        '%s: %d capture(s) would lose their content in the first cleanup, against %d today.',
    '%s: os achados seguem sem cifra pela rede.':
        '%s: the findings travel the network unencrypted.',
    '(oculto)':
        '(hidden)',
    'A alteracao nao subiu e foi desfeita:':
        'The change did not come up and was undone:',
    'A alteracao pela tela esta desligada no arquivo do servidor (settings_screen.enabled). O que tinha sido mudado por aqui esta ignorado, e vale so o arquivo.':
        'Changing settings on the screen is turned off in the server file (settings_screen.enabled). What had been changed here is ignored, and only the file counts.',
    'A configuracao em vigor, em YAML, sem credenciais nem caminhos.':
        'The configuration in force, in YAML, without credentials or paths.',
    'contagem em andamento':
        'count in progress',
    'Eventos da Linha do tempo':
        'Timeline events',
    'Saem os que passam de %d dias. O prazo muda em Configuracoes.':
        'Those older than %d days leave. The period is changed in Settings.',
    'Nenhum evento sai. O prazo muda em Configuracoes.':
        'No event leaves. The period is changed in Settings.',
    'Prazo dos eventos da Linha do tempo, em dias':
        'Period of the Timeline events, in days',
    '%d evento(s) da Linha do tempo sairiam na primeira limpeza, contra %d hoje.':
        '%d Timeline event(s) would leave at the first cleanup, against %d today.',
    'Os eventos sao as linhas da Linha do tempo: programas iniciados, conexoes e achados, tirados das capturas. Os mais antigos que este prazo saem sozinhos, aos poucos, e nao voltam. O valor 0 guarda todos, e no modo Forense nenhum sai.':
        'The events are the rows of the Timeline: programs started, connections and findings, taken from the captures. Those older than this period leave by themselves, little by little, and do not come back. The value 0 keeps them all, and in Forensic mode none leaves.',
    'Os eventos ocupam boa parte do banco. A captura de onde vieram segue os limites acima, por isso um prazo menor aqui nao apaga evidencia assinada: apaga a linha do tempo pronta para consulta.':
        'The events take a good part of the database. The capture they came from follows the limits above, so a shorter period here does not delete signed evidence: it deletes the timeline ready to be read.',
    'trafego TCP/UDP/DNS':
        'TCP/UDP/DNS traffic',
    'conexoes bloqueadas por firewall':
        'connections blocked by a firewall',
    'carga de disco':
        'disk load',
    'biblioteca carregada de caminho gravavel':
        'library loaded from a writable path',
    'processo zumbi':
        'zombie process',
    'simulacao de fanotify':
        'fanotify simulation',
    'binario executado de caminho gravavel':
        'program run from a writable path',
    'binario apagado com o processo vivo':
        'program deleted while its process runs',
    'assinatura de mineracao':
        'mining signature',
    'processo que se apresenta como seguranca':
        'process that presents itself as a security product',
    'processo congelado pelo falso EDR':
        'process frozen by the fake EDR',
    'execucao por descritor (memfd)':
        'execution by descriptor (memfd)',
    'kexec_file_load de kernel do cenario':
        'kexec_file_load of a kernel of the scenario',
    'bit setuid em arquivo do cenario':
        'setuid bit on a file of the scenario',
    'io_uring e userfaultfd':
        'io_uring and userfaultfd',
    'escrita na memoria de outro processo':
        'write to the memory of another process',
    'shell reverso para ouvinte local':
        'reverse shell to a local listener',
    'setuid numa copia propria':
        'setuid on a copy of its own',
    'utilitario renomeado (cp de /bin/sleep)':
        'renamed utility (cp of /bin/sleep)',
    'historico do shell apagado':
        'shell history wiped',
    'base64 decodificado para o shell':
        'base64 decoded to the shell',
    'chave privada falsa lida por programa alheio':
        'fake private key read by a program that does not own it',
    'arquivo de senhas falso lido por programa alheio':
        'fake password file read by a program that does not own it',
    'programa com nome de thread do kernel':
        'program with the name of a kernel thread',
    'pagina de memoria gravavel e executavel':
        'memory page writable and executable',
    'socket de pacotes em namespace de usuario proprio':
        'packet socket in a user namespace of its own',
    'arquivo imutavel em pasta temporaria':
        'immutable file in a temporary folder',
    'processo sem root com capacidade de rede':
        'process without root with a network capability',
    'chaveiro falso lido por programa alheio':
        'fake keyring read by a program that does not own it',
    'senhas falsas de navegador lidas por programa alheio':
        'fake browser passwords read by a program that does not own them',
    'LD_PRELOAD no ambiente de um processo':
        'LD_PRELOAD in the environment of a process',
    'processo com cara de conteiner que monta e troca de namespace':
        'process that looks like one of a container, mounts and changes namespace',
    'programa executado so da memoria':
        'program run only from memory',
    'detectada, provada so nos testes automaticos':
        'detected, proven only in the automatic tests',
    'detectada, provada so nos testes automaticos: %d':
        'detected, proven only in the automatic tests: %d',
    'sem etapa: mudaria contas, servicos ou configuracao do host':
        'no step: it would change accounts, services or the configuration of the host',
    'sem etapa: o servidor compara varias capturas ou varios hosts':
        'no step: the server compares several captures or several hosts',
    'sem etapa: exige carregar modulo no kernel':
        'no step: it needs a module loaded in the kernel',
    'O que o cenario de teste exercita contra o que a ferramenta detecta. Tecnica exercitada e nao detectada e lacuna medida. O cenario so mexe no que ele mesmo cria: a tecnica que exigiria mudar o host e provada com dados simulados, nos testes automaticos. A afericao de cada rodada, na captura do cenario, diz se a deteccao de fato aconteceu.':
        'What the test scenario exercises against what the tool detects. A technique exercised and not detected is a measured gap. The scenario only touches what it creates: a technique that would need a change in the host is proven with simulated data, in the automatic tests. The check of each round, in the scenario capture, says whether the detection actually happened.',
    'A limpeza automatica de cada tipo se liga e desliga na tela':
        'The automatic cleanup of each type is turned on and off on the screen',
    'A partir da severidade':
        'From this severity on',
    'A tela esta desligada no arquivo do servidor (settings_screen.enabled).':
        'The screen is turned off in the server file (settings_screen.enabled).',
    'Achados citados por mensagem':
        'Findings listed per message',
    'Alertas':
        'Alerts',
    'Alteracao':
        'Change',
    'Alteracao aplicada, sem reiniciar o servidor.':
        'Change applied, without restarting the server.',
    'Alteracao cancelada antes de valer.':
        'Change cancelled before it took effect.',
    'Alteracao guardada. Ela so comeca a valer no horario mostrado na secao.':
        'Change stored. It only takes effect at the time shown in the section.',
    'Alteracao nao encontrada.':
        'Change not found.',
    'Alteracoes feitas por esta tela':
        'Changes made on this screen',
    'Aplicar':
        'Apply',
    'Arquivo do segredo':
        'Secret file',
    'Arquivo fora da lista oferecida pela tela.':
        'File outside the list offered by the screen.',
    'Baixar copia sanitizada':
        'Download sanitized copy',
    'Banco de dados':
        'Database',
    'Cabecalho que leva o segredo':
        'Header that carries the secret',
    'Cada alteracao e conferida antes, pede a sua senha de novo, fica no registro de acessos e pode ser desfeita. O arquivo do servidor nunca e alterado: o que muda aqui fica no banco e vale por cima dele.':
        'Each change is checked first, asks for your password again, goes to the access record and can be undone. The server file is never changed: what changes here stays in the database and prevails over it.',
    'Cancelar a alteracao que espera':
        'Cancel the waiting change',
    'Carimbo de tempo RFC 3161':
        'RFC 3161 timestamp',
    'Certificado da CA da TSA':
        'CA certificate of the TSA',
    'Certificado da CA do destino':
        'CA certificate of the destination',
    'Chaves e pastas do servidor':
        'Server keys and folders',
    'Codigo errado: nada foi alterado.':
        'Wrong code: nothing was changed.',
    'Como o prazo ou o limite diminui, a alteracao so comeca a valer em %s. Ate la ela pode ser cancelada; depois, o conteudo apagado nao volta.':
        'Because the period or the limit gets smaller, the change only takes effect at %s. Until then it can be cancelled; after that, erased content does not come back.',
    'Completa':
        'Full',
    'Conferencia do certificado dos destinos':
        'Certificate check of the destinations',
    'Conferido. Nada foi alterado ainda.':
        'Checked. Nothing has been changed yet.',
    'Configuracoes':
        'Settings',
    'Conta travada por tentativas demais: nada foi alterado.':
        'Account locked by too many attempts: nothing was changed.',
    'Credencial e certificado dos agentes':
        'Agent credential and certificate',
    'Credencial nao entra no endereco: ela fica num arquivo no servidor.':
        'A credential does not go in the address: it stays in a file on the server.',
    'Depois':
        'After',
    'Descartar o que nao foi entregue em, em horas':
        'Drop what was not delivered within, in hours',
    'Desligar a conferencia permite que alguem no meio da rede se passe pelo destino.':
        'Turning the check off lets someone in the middle of the network pose as the destination.',
    'Destinatarios':
        'Recipients',
    'Destino alterado':
        'Destination changed',
    'Destino nao encontrado.':
        'Destination not found.',
    'Destino removido':
        'Destination removed',
    'Destinos de exportacao':
        'Export destinations',
    'Dias guardados na colecao':
        'Days kept in the collection',
    'E o que decide quem pode entregar evidencia ao servidor.':
        'It decides who may deliver evidence to the server.',
    'Editar':
        'Edit',
    'Edite network e server no arquivo, confira o certificado e reinicie o servico.':
        'Edit network and server in the file, check the certificate and restart the service.',
    'Edite network.auth no arquivo do servidor e reinicie o servico. Usuarios e senhas ficam na tela Conta.':
        'Edit network.auth in the server file and restart the service. Users and passwords are on the Account screen.',
    'Edite notify e siem no arquivo e reinicie. Para uma saida nova, prefira um destino de exportacao desta tela.':
        'Edit notify and siem in the file and restart. For a new output, prefer an export destination on this screen.',
    'Edite security no arquivo, com a copia de seguranca feita, e reinicie o servico.':
        'Edit security in the file, after making a backup, and restart the service.',
    'Edite server no arquivo e reinicie. A troca do token tem um periodo em que o antigo ainda vale.':
        'Edit server in the file and restart. The token change has a period in which the old one is still valid.',
    'Elas decidem quem abre as capturas. Uma pasta errada faria o servidor ler ou gravar onde nao deve.':
        'They decide who opens the captures. A wrong folder would make the server read or write where it must not.',
    'Endereco (https)':
        'Address (https)',
    'Endereco da TSA':
        'TSA address',
    'Endereco desta propria maquina ou de rede local de enlace: so pelo arquivo do servidor.':
        'Address of this machine itself or link-local: only through the server file.',
    'Endereco fora da lista settings_screen.allowed_hosts do arquivo do servidor.':
        'Address outside the settings_screen.allowed_hosts list of the server file.',
    'Endereco invalido.':
        'Invalid address.',
    'Entregar sem som':
        'Deliver silently',
    'Enviar alertas':
        'Send alerts',
    'Escalada':
        'Escalation',
    'Espaco maximo, em MB':
        'Maximum space, in MB',
    'Espera por pedido, em segundos':
        'Wait per request, in seconds',
    'Esta alteracao ja estava valendo ou ja tinha sido cancelada.':
        'This change was already in effect or had already been cancelled.',
    'Esta conta entra pelo provedor de identidade e nao tem senha aqui para confirmar. Entre com um administrador local para aplicar.':
        'This account signs in through the identity provider and has no password here to confirm. Sign in with a local administrator to apply.',
    'Esta secao mudou depois que a tela foi aberta. Abra de novo e confira.':
        'This section changed after the screen was opened. Open it again and check.',
    'Este arquivo de segredo ja foi usado com outro endereco e nao e enviado a um novo. Crie no servidor um arquivo export-... para este destino.':
        'This secret file was already used with another address and is not sent to a new one. Create an export-... file on the server for this destination.',
    'Facility':
        'Facility',
    'Forense (nao apaga nada)':
        'Forensic (erases nothing)',
    'Formato':
        'Format',
    'Formulario invalido.':
        'Invalid form.',
    'Idade maxima, em dias':
        'Maximum age, in days',
    'Indice':
        'Index',
    'Informe um endereco completo que comece por %s.':
        'Give a complete address starting with %s.',
    'Ja existe um destino com esse nome.':
        'There is already a destination with this name.',
    'Limites de cada tipo de captura':
        'Limits of each capture type',
    'Login, segundo fator e OIDC':
        'Login, second factor and OIDC',
    'Manual':
        'Manual',
    'Manual de instalacao e configuracao':
        'Installation and configuration guide',
    'Maximo por agente':
        'Maximum per agent',
    'Modo':
        'Mode',
    'Modo de retencao desconhecido.':
        'Unknown retention mode.',
    'Nada foi alterado.':
        'Nothing was changed.',
    'Nada mudaria: os valores sao os mesmos que ja estao valendo.':
        'Nothing would change: the values are the same ones already in force.',
    'Nao repetir o mesmo achado por, em segundos':
        'Do not repeat the same finding for, in seconds',
    'Nenhum Telegram nem webhook esta configurado no arquivo do servidor: ligar aqui ainda nao entrega nada.':
        'No Telegram or webhook is configured in the server file: turning it on here does not deliver anything yet.',
    'Nenhum destino configurado.':
        'No destination configured.',
    'Nenhuma alteracao feita por esta tela.':
        'No change made on this screen.',
    'Novo destino:':
        'New destination:',
    'O arquivo do servidor nao tem esta secao: vale o padrao da ferramenta.':
        'The server file does not have this section: the tool default applies.',
    'O endereco do webhook simples e o token do Telegram sao a propria credencial.':
        'The address of the simple webhook and the Telegram token are the credential itself.',
    'O estado de cada entrega aparece na tela':
        'The state of each delivery shows on the screen',
    'O pedido a TSA vai sem TLS. Ele leva so o resumo da captura.':
        'The request to the TSA goes without TLS. It carries only the digest of the capture.',
    'O que so muda no servidor':
        'What only changes on the server',
    'O valor anterior e o novo de cada opcao estao no':
        'The previous and the new value of each option are in the',
    'Ociosa (heartbeat)':
        'Idle (heartbeat)',
    'Opcao':
        'Option',
    'Opcao fora da lista desta tela.':
        'Option outside the list of this screen.',
    'Pare o servico, copie os dados com a ferramenta de copia, edite storage e inicie de novo.':
        'Stop the service, copy the data with the copy tool, edit storage and start again.',
    'Pedir o carimbo de cada captura nova':
        'Request a timestamp for each new capture',
    'Porta':
        'Port',
    'Porta, endereco e certificado TLS':
        'Port, address and TLS certificate',
    'Protecao (TLS)':
        'Protection (TLS)',
    'Protocolo':
        'Protocol',
    'Quem':
        'Who',
    'Quem controlasse uma sessao do painel poderia trocar quem entra nele.':
        'Whoever controlled a dashboard session could change who gets into it.',
    'Referencia de configuracao e CLI':
        'Configuration and CLI reference',
    'Remetente':
        'Sender',
    'Retencao das capturas':
        'Capture retention',
    'Secao':
        'Section',
    'Seguranca (apaga pelos limites)':
        'Security (erases by the limits)',
    'Sem o certificado da CA, a assinatura da TSA nao sera conferida.':
        'Without the CA certificate, the TSA signature will not be checked.',
    'Senha errada: nada foi alterado.':
        'Wrong password: nothing was changed.',
    'Severidade desconhecida.':
        'Unknown severity.',
    'So no arquivo do servidor, e so para laboratorio.':
        'Only in the server file, and only for a laboratory.',
    'So uma colecao TAXII por servidor.':
        'Only one TAXII collection per server.',
    'Sourcetype':
        'Sourcetype',
    'Sua senha':
        'Your password',
    'Telegram, webhook simples e saida CEF antiga':
        'Telegram, simple webhook and older CEF output',
    'Texto com caractere de controle ou longo demais.':
        'Text with a control character or too long.',
    'Titulo da colecao':
        'Collection title',
    'Trocar o banco com o servidor no ar deixaria capturas divididas entre dois bancos.':
        'Changing the database with the server running would leave captures split between two databases.',
    'Um erro aqui derruba o proprio painel e corta os agentes, que confiam neste certificado.':
        'A mistake here takes the dashboard itself down and cuts off the agents, which trust this certificate.',
    'Uma alteracao de %s espera ate %s para valer.':
        'A change by %s waits until %s to take effect.',
    'Uma alteracao guardada nao subiu neste servidor e os valores anteriores continuam:':
        'A stored change did not come up on this server and the previous values remain:',
    'Usuario do e-mail':
        'E-mail user',
    'Valendo pela tela':
        'Set on this screen',
    'Valendo pelo arquivo do servidor.':
        'Set by the server file.',
    'Volta a uma alteracao anterior':
        'Back to an earlier change',
    'Volta ao arquivo do servidor':
        'Back to the server file',
    'Voltar a esta':
        'Go back to this one',
    'Voltar ao arquivo do servidor':
        'Go back to the server file',
    'Voltar sem alterar':
        'Go back without changing',
    'cancelada':
        'cancelled',
    'configurado':
        'configured',
    'desde %s, por %s.':
        'since %s, by %s.',
    'espera ate %s':
        'waits until %s',
    'novo destino':
        'new destination',
    'o arquivo escolhido nao existe mais no servidor, ou virou um link.':
        'the chosen file no longer exists on the server, or became a link.',
    'use um numero inteiro de %d a %d.':
        'use a whole number from %d to %d.',
    'name: use de 1 a 64 letras, numeros, ponto, hifen ou sublinhado':
        'name: use 1 to 64 letters, digits, dot, hyphen or underscore',
    'secret_file e obrigatorio neste tipo':
        'secret_file is required for this type',
    'url: informe um endereco https completo':
        'url: give a complete https address',
    'url: a credencial vai em secret_file, nunca no endereco':
        'url: the credential goes in secret_file, never in the address',
    'secret_header invalido':
        'invalid secret_header',
    'security deve ser starttls ou tls: e-mail sem TLS nao e aceito':
        'security must be starttls or tls: e-mail without TLS is not accepted',
    'informe host, from e to':
        'give host, from and to',
    'secret_file e obrigatorio com username':
        'secret_file is required with username',
    'informe host e protocol (udp, tcp ou tls)':
        'give host and protocol (udp, tcp or tls)',
    'facility desconhecida: %s':
        'unknown facility: %s',
    'Uma TSA (autoridade de carimbo do tempo) e um servico, em geral de outra organizacao, que assina a data e a hora. O servidor manda a ela o resumo SHA-256 do registro de custodia de cada captura nova e guarda a resposta assinada. Isso prova que a captura ja existia naquele instante, sem depender do relogio dos hosts nem do servidor. O conteudo da captura nao sai daqui. O protocolo e o da RFC 3161.':
        'A TSA (time stamping authority) is a service, usually from another organization, that signs the date and time. The server sends it the SHA-256 digest of the custody record of each new capture and keeps the signed answer. This proves that the capture already existed at that instant, without relying on the clock of the hosts or of the server. The content of the capture does not leave this server. The protocol is RFC 3161.',
    'O Sys-Inspector pede e confere o carimbo, mas nao traz uma TSA nem da suporte ao servico dela, que e de terceiros. Para uso continuo, a sua organizacao deve contratar uma TSA ou manter a propria. So para testar, ha servicos publicos que nao pedem cadastro, como a FreeTSA (`https://freetsa.org/tsr`) e a DigiCert (`http://timestamp.digicert.com`). Para evidencia que vai a um processo, confirme antes que a TSA escolhida e aceita ali, porque o valor da prova depende de quem opera o servico.':
        'Sys-Inspector requests and verifies the timestamp, but it does not include a TSA nor give support for its service, which belongs to third parties. For continuous use, your organization should contract a TSA or run its own. Only for testing, there are public services that need no registration, such as FreeTSA (`https://freetsa.org/tsr`) and DigiCert (`http://timestamp.digicert.com`). For evidence that goes to court, confirm first that the chosen TSA is accepted there, because the value of the proof depends on who runs the service.',
    'Para ligar sao necessarias tres coisas: o endereco da TSA, o certificado da autoridade dela copiado para este servidor e a saida de rede deste servidor ate ela. Vale para todos os hosts, e so para as capturas novas. Para confirmar que funcionou, espere a proxima captura e abra o menu Custodia, o nome do host e a coluna do carimbo.':
        'Three things are needed to turn it on: the address of the TSA, the certificate of its authority copied to this server, and network access from this server to it. It applies to all hosts, and only to new captures. To confirm that it worked, wait for the next capture and open the Custody menu, the host name and the timestamp column.',
    'Aqui se decide por quanto tempo o conteudo das capturas fica no banco deste servidor. Quando uma captura sai, o conteudo e apagado e nao volta, nem desfazendo a alteracao. Ficam o resumo, a assinatura e o carimbo, e por isso a cadeia de custodia continua conferivel.':
        'This decides how long the content of the captures stays in the database of this server. When a capture leaves, its content is erased and does not come back, not even by undoing the change. The digest, the signature and the timestamp stay, so the chain of custody can still be verified.',
    'Os limites so apagam nos tipos com a limpeza automatica ligada, o que se faz na tela Retencao. De fabrica ela esta ligada so para o sinal de vida dos agentes: mudar os numeros dos outros tipos sem ligar a limpeza nao apaga nada.':
        'The limits only erase in the types with automatic cleanup turned on, which is done on the Retention screen. By default it is on only for the agent heartbeat: changing the numbers of the other types without turning the cleanup on erases nothing.',
    'O servidor pode mandar os achados novos a outros sistemas, como um SIEM, um coletor de registros ou uma caixa de e-mail. Cada destino recebe a partir da severidade escolhida para ele e tem o proprio lugar na fila: se um parar, os outros continuam, e ele recebe o atraso quando voltar.':
        'The server can send new findings to other systems, such as a SIEM, a log collector or a mailbox. Each destination receives from the severity chosen for it and keeps its own place in the queue: if one stops, the others go on, and it receives the backlog when it returns.',
    'Se o destino usa token ou senha, grave esse segredo num arquivo deste servidor antes de criar o destino; o formulario de cada tipo diz o que o arquivo deve ter. Depois escolha o tipo em Novo destino, preencha e confira. O estado de cada entrega, com o motivo quando o destino recusa, aparece na tela Exportacao.':
        'If the destination uses a token or a password, store that secret in a file on this server before creating the destination; the form of each type says what the file must contain. Then choose the type under New destination, fill it in and check it. The state of each delivery, with the reason when the destination refuses it, is on the Export screen.',
    'O alerta e uma mensagem curta para uma pessoa, pelo Telegram ou por um webhook, quando uma captura traz um achado novo. Ela leva o host, o titulo, a severidade e o link da captura, nunca o conteudo. Para mandar os achados a um SIEM, use os destinos de exportacao.':
        'An alert is a short message to a person, through Telegram or a webhook, when a capture brings a new finding. It carries the host, the title, the severity and the link to the capture, never the content. To send findings to a SIEM, use the export destinations.',
    'Para onde a mensagem vai e definido no arquivo do servidor, porque o token do Telegram e o endereco do webhook sao a propria credencial: `notify.telegram_token_file` e `notify.telegram_chat_file` para o Telegram, `notify.webhook_url` para o webhook. Com isso pronto, esta tela liga, desliga e ajusta os avisos.':
        'Where the message goes is set in the server file, because the Telegram token and the webhook address are the credential itself: `notify.telegram_token_file` and `notify.telegram_chat_file` for Telegram, `notify.webhook_url` for the webhook. Once that is ready, this screen turns the alerts on and off and adjusts them.',
    'Estas opcoes ficam so no arquivo do servidor, porque um erro nelas derruba o painel ou abre o acesso a evidencia. Para mudar uma delas, entre no servidor como root, faca uma copia do `/etc/sys-inspector/config-server.yaml`, edite o arquivo e reinicie com `systemctl restart sys-inspector-server`. No conteiner, edite o arquivo montado e reinicie o conteiner.':
        'These settings stay only in the server file, because a mistake in them takes the dashboard down or opens access to the evidence. To change one, log in to the server as root, make a copy of `/etc/sys-inspector/config-server.yaml`, edit the file and restart with `systemctl restart sys-inspector-server`. In the container, edit the mounted file and restart the container.',
    'Marcada, cada captura nova faz um pedido a TSA. O pedido corre numa fila propria: se a TSA demorar ou cair, a captura e gravada do mesmo jeito, e o erro fica registrado. Desmarcar interrompe os pedidos novos; os carimbos ja guardados continuam valendo.':
        'When checked, each new capture makes one request to the TSA. The request runs in its own queue: if the TSA is slow or down, the capture is stored all the same, and the error is recorded. Unchecking stops new requests; the timestamps already stored remain valid.',
    'Copie o endereco completo da documentacao da TSA, por exemplo `https://freetsa.org/tsr`. Com `https` o pedido vai cifrado. Com `http` ele vai aberto, mas leva so o resumo, e a assinatura da resposta e conferida do mesmo jeito.':
        'Copy the full address from the documentation of the TSA, for example `https://freetsa.org/tsr`. With `https` the request is encrypted. With `http` it goes in the clear, but it carries only the digest, and the signature of the answer is verified all the same.',
    'Se houver firewall, libere a saida deste servidor para esse endereco. Como e um pedido por captura, confira antes o limite de uso do servico. A FreeTSA aceita um pedido por segundo de cada endereco IP.':
        'If there is a firewall, allow this server to reach that address. As there is one request per capture, check the usage limit of the service first. FreeTSA accepts one request per second from each IP address.',
    'Com este certificado o servidor confere se a resposta foi assinada mesmo por essa TSA. Escolha o da autoridade (CA) da TSA, marcado na lista como autoridade, e nao o da propria TSA. Sem nenhum, o carimbo e guardado, mas aparece como assinatura nao conferida; com o de outra TSA, aparece como invalido.':
        'With this certificate the server verifies that the answer was really signed by that TSA. Choose the one of the authority (CA) of the TSA, shown in the list as authority, and not the one of the TSA itself. With none, the timestamp is stored but shows as signature not verified; with the one of another TSA, it shows as invalid.',
    'Se ele nao esta na lista, copie o arquivo para `{pasta}` neste servidor e abra esta tela de novo. O da FreeTSA esta em `https://freetsa.org/files/cacert.pem`. O da DigiCert e o DigiCert Trusted Root G4, que no openSUSE e no SLES ja existe em `/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem`. Antes de usar um arquivo baixado, compare a impressao digital dele com a publicada pela TSA: `openssl x509 -in cacert.pem -noout -fingerprint -sha256`.':
        'If it is not in the list, copy the file to `{pasta}` on this server and open this screen again. The one of FreeTSA is at `https://freetsa.org/files/cacert.pem`. The one of DigiCert is DigiCert Trusted Root G4, which on openSUSE and SLES already exists at `/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem`. Before using a downloaded file, compare its fingerprint with the one published by the TSA: `openssl x509 -in cacert.pem -noout -fingerprint -sha256`.',
    'Quanto o servidor espera por cada resposta, de 1 a 60 segundos. Comece com 5 e aumente so se houver capturas sem carimbo por tempo esgotado. Um valor alto com uma TSA fora do ar atrasa a fila dos carimbos, nunca a gravacao das capturas.':
        'How long the server waits for each answer, from 1 to 60 seconds. Start with 5 and raise it only if captures are left without a timestamp because the time ran out. A high value with a TSA that is down delays the timestamp queue, never the storing of captures.',
    'O modo Seguranca apaga pelos limites abaixo. E o indicado para o monitoramento do dia a dia: controla o disco e ajuda a nao guardar dados pessoais alem do necessario (LGPD, arts. 15 e 16).':
        'Security mode erases by the limits below. It suits day-to-day monitoring: it controls disk usage and helps not to keep personal data longer than needed (LGPD, arts. 15 and 16).',
    'O modo Forense nao apaga nada, nem pela limpeza manual. Use quando as capturas sao evidencia e tem de ser preservadas (ISO/IEC 27037). O banco cresce sem limite, entao acompanhe o espaco em disco.':
        'Forensic mode erases nothing, not even by manual cleanup. Use it when the captures are evidence and must be preserved (ISO/IEC 27037). The database grows without limit, so watch the disk space.',
    'Basta passar de um dos limites para sair, e saem primeiro as capturas mais antigas. O valor 0 desliga aquele limite. Completa e a captura normal; Escalada e a que o agente faz ao achar algo grave; Cenario de teste e a feita durante o `chaos_maker.sh`; Ociosa e o sinal de vida do agente.':
        'Going over any one of the limits is enough to leave, and the oldest captures leave first. The value 0 turns that limit off. Full is the normal capture; Escalation is the one the agent makes when it finds something serious; Test scenario is the one made while `chaos_maker.sh` runs; Idle is the agent heartbeat.',
    'Antes de reduzir, confira o prazo exigido pela sua organizacao ou por ordem judicial, porque um prazo menor perde evidencia. Por isso uma reducao so comeca a valer 24 horas depois de aplicada e pode ser cancelada ate la. Um aumento vale na hora.':
        'Before reducing, check the period required by your organization or by a court order, because a shorter one loses evidence. That is why a reduction only takes effect 24 hours after it is applied and can be cancelled until then. An increase takes effect at once.',
    'Um problema que continua aberto aparece em toda captura. O mesmo achado do mesmo host e enviado uma vez e so volta a ser enviado depois deste intervalo. 86400 e um dia e 3600 e uma hora. Vale para todos os destinos: um intervalo curto enche o SIEM de repeticoes, e um longo demora a lembrar o que ficou sem tratamento.':
        'A problem that stays open shows up in every capture. The same finding of the same host is sent once and is only sent again after this interval. 86400 is one day and 3600 is one hour. It applies to all destinations: a short interval fills the SIEM with repeats, and a long one is slow to remind you of what was left untreated.',
    'Se um destino ficar fora do ar por mais tempo que isto, os achados mais velhos deixam de ser enviados a ele e entram na contagem de descartados. Eles continuam neste servidor. O padrao, 72, sao tres dias.':
        'If a destination stays down for longer than this, the older findings are no longer sent to it and are counted as dropped. They remain on this server. The default, 72, is three days.',
    'Marcada, cada captura com achado novo, a partir da severidade abaixo, gera uma mensagem. O nome do host e o titulo do achado passam pelo servico que entrega a mensagem, que e de outra organizacao: confira se isso e permitido na sua.':
        'When checked, each capture with a new finding, from the severity below, produces one message. The host name and the finding title go through the service that delivers the message, which belongs to another organization: check whether yours allows it.',
    'Escolha Alta ou Critica para avisar so do que precisa de acao logo. Com Media ou menos chegam muitas mensagens, e as importantes se perdem entre elas. O que fica abaixo continua no painel.':
        'Choose High or Critical to be told only about what needs action soon. With Medium or lower many messages arrive, and the important ones get lost among them. What is below stays on the dashboard.',
    'O mesmo achado do mesmo host so gera outra mensagem depois deste intervalo. 3600 e uma hora e 86400 e um dia. Aumente se o mesmo aviso chega repetido enquanto alguem ja trata o problema.':
        'The same finding of the same host only produces another message after this interval. 3600 is one hour and 86400 is one day. Raise it if the same alert keeps arriving while someone is already handling the problem.',
    'Quantos achados a mensagem descreve quando uma captura traz varios. Os outros entram como um numero no fim da mensagem, e todos estao no relatorio da captura.':
        'How many findings the message describes when a capture brings several. The others appear as a number at the end of the message, and all of them are in the capture report.',
    'So para o Telegram: a mensagem chega sem tocar o aparelho. Serve para um grupo acompanhado em horario de trabalho. Nao marque se alguem precisa ser acordado por um achado critico.':
        'Telegram only: the message arrives without ringing the phone. It suits a group watched during working hours. Leave it unchecked if someone has to be woken up by a critical finding.',
    'Um nome curto para reconhecer o destino, como `splunk-soc`: de 1 a 64 letras, numeros, ponto, hifen ou sublinhado. Ele nao muda depois, porque marca o lugar do destino na fila.':
        'A short name to recognize the destination, such as `splunk-soc`: 1 to 64 letters, digits, dots, hyphens or underscores. It does not change later, because it marks the place of the destination in the queue.',
    'O destino recebe os achados desta severidade para cima. Alta e um bom comeco; escolha Media ou Baixa se o SIEM vai correlacionar com outras fontes e suporta o volume.':
        'The destination receives findings of this severity and above. High is a good start; choose Medium or Low if the SIEM will correlate them with other sources and can take the volume.',
    'So `https` e aceito, e nunca esta propria maquina. Se houver firewall, libere a saida deste servidor para esse endereco e porta.':
        'Only `https` is accepted, and never this machine itself. If there is a firewall, allow this server to reach that address and port.',
    'Os achados levam o nome do host e podem levar nomes de processos e caminhos de arquivos. Quem opera o destino passa a ve-los: confira se ele pode receber esses dados, inclusive pela LGPD quando houver dado pessoal.':
        'Findings carry the host name and may carry process names and file paths. Whoever runs the destination will see them: check whether it may receive that data, including under the LGPD when there is personal data.',
    'O nome ou o endereco IP do servidor que recebe, sem `https://`. Nunca esta propria maquina. Se houver firewall, libere a saida deste servidor para ele.':
        'The name or IP address of the receiving server, without `https://`. Never this machine itself. If there is a firewall, allow this server to reach it.',
    'O valor nao e digitado aqui. Crie o arquivo neste servidor com nome comecado por `export-`, por exemplo `install -m 600 /dev/null {pasta}/export-soc`, cole o valor nele com um editor e abra esta tela de novo: ele aparece na lista. O dono tem de ser o usuario que roda o servidor.':
        'The value is not typed here. Create the file on this server with a name starting with `export-`, for example `install -m 600 /dev/null {pasta}/export-soc`, paste the value into it with an editor and open this screen again: it shows up in the list. The owner must be the user that runs the server.',
    'O arquivo e lido a cada envio, entao trocar o valor nao pede reinicio. Um arquivo ja usado com um endereco nao e enviado a outro: para um destino novo, crie outro arquivo.':
        'The file is read at each delivery, so changing the value needs no restart. A file already used with one address is not sent to another: for a new destination, create another file.',
    'Escolha so se o certificado do destino foi emitido por uma autoridade interna da sua organizacao. Nesse caso, copie o certificado dessa autoridade para `{pasta}`. Com nenhum, valem as autoridades publicas ja instaladas no sistema. Com o certificado errado, nada e entregue, e o erro aparece na tela Exportacao.':
        'Choose one only if the certificate of the destination was issued by an internal authority of your organization. In that case, copy the certificate of that authority to `{pasta}`. With none, the public authorities already installed on the system apply. With the wrong certificate, nothing is delivered, and the error shows on the Export screen.',
    'Vazia, usa 587 com `starttls` e 465 com `tls`.':
        'When empty, uses 587 with `starttls` and 465 with `tls`.',
    'A porta em que o SIEM escuta. Vazia, usa 514. Com `tls`, muitos usam a 6514.':
        'The port the SIEM listens on. When empty, uses 514. With `tls`, many use 6514.',
    '`starttls` comeca a conexao e passa a cifrar em seguida; `tls` cifra desde o inicio. Use o que o servidor de e-mail pedir. Envio sem cifra nao e aceito.':
        '`starttls` opens the connection and then switches to encryption; `tls` encrypts from the start. Use what the mail server asks for. Unencrypted delivery is not accepted.',
    'A conta que envia, se o servidor de e-mail pedir login. Com ela, o arquivo do segredo passa a ser obrigatorio. Deixe vazio se o servidor aceita o envio sem login.':
        'The account that sends, if the mail server asks for a login. With it, the secret file becomes mandatory. Leave it empty if the server accepts mail without a login.',
    'O endereco que aparece como remetente, por exemplo `sys-inspector@example.org`. O servidor de e-mail precisa aceitar esse remetente.':
        'The address shown as the sender, for example `sys-inspector@example.org`. The mail server must accept that sender.',
    'Um ou mais enderecos, separados por virgula.':
        'One or more addresses, separated by commas.',
    'O indice que recebe os eventos, que precisa existir e estar liberado para o token. Vazio, vale o indice padrao do token.':
        'The index that receives the events, which must exist and be allowed for the token. When empty, the default index of the token applies.',
    'O indice ou fluxo de dados que recebe os eventos. Vazio, usa `logs-sys_inspector-default`.':
        'The index or data stream that receives the events. When empty, uses `logs-sys_inspector-default`.',
    'O nome com que o Splunk classifica os eventos. Vazio, usa `sys_inspector:ocsf`. Mude so se ja existe uma regra sua para outro nome.':
        'The name Splunk uses to classify the events. When empty, uses `sys_inspector:ocsf`. Change it only if you already have a rule for another name.',
    'O cabecalho HTTP em que o conteudo do arquivo do segredo e enviado. Vazio, usa `Authorization`. Mude so se o coletor pedir outro, como `X-API-Key`.':
        'The HTTP header in which the content of the secret file is sent. When empty, uses `Authorization`. Change it only if the collector asks for another one, such as `X-API-Key`.',
    'Prefira `tls`, que cifra e confere o destino. `tcp` e `udp` seguem abertos na rede, e com `udp` nao ha como saber se o achado chegou.':
        'Prefer `tls`, which encrypts and verifies the destination. `tcp` and `udp` go in the clear, and with `udp` there is no way to know whether the finding arrived.',
    '`leef` e o formato do IBM QRadar. `cef` e lido por ArcSight e por varios outros SIEMs.':
        '`leef` is the format of IBM QRadar. `cef` is read by ArcSight and by several other SIEMs.',
    'A categoria do syslog, usada pelo SIEM para separar as origens. Vazia, usa `local4`.':
        'The syslog category, used by the SIEM to separate the sources. When empty, uses `local4`.',
    'O nome com que a colecao aparece para quem a le. Vazio, usa `Sys-Inspector findings`.':
        'The name the collection shows to whoever reads it. When empty, uses `Sys-Inspector findings`.',
    'Por quantos dias um achado fica na colecao depois de visto pela ultima vez. Vazio, usa 90. As capturas nao sao afetadas.':
        'For how many days a finding stays in the collection after it was last seen. When empty, uses 90. The captures are not affected.',
    'Manda um JSON assinado a um programa seu ou a uma ferramenta de automacao, um envio por captura. Quem recebe confere a assinatura com o mesmo segredo; o formato e um exemplo pronto estao no manual de API e integracoes, secao 2.2.':
        'Sends signed JSON to a program of yours or to an automation tool, one delivery per capture. The receiver verifies the signature with the same secret; the format and a ready example are in the API and integrations manual, section 2.2.',
    'O arquivo do segredo guarda uma frase secreta criada por voce e igual a configurada em quem recebe. Ela assina cada envio e nunca e enviada.':
        'The secret file holds a secret phrase created by you and equal to the one configured at the receiver. It signs each delivery and is never sent.',
    'Manda os achados ao HTTP Event Collector (HEC) do Splunk. No Splunk, crie um token em Settings, Data inputs, HTTP Event Collector. O endereco e o do servidor com a porta do HEC, como `https://splunk.example.org:8088`; o resto do caminho e acrescentado sozinho.':
        'Sends the findings to the Splunk HTTP Event Collector (HEC). In Splunk, create a token under Settings, Data inputs, HTTP Event Collector. The address is the server with the HEC port, such as `https://splunk.example.org:8088`; the rest of the path is added automatically.',
    'O arquivo do segredo guarda so o token do HEC.':
        'The secret file holds only the HEC token.',
    'Grava os achados num indice do Elasticsearch. O endereco e o do servidor com a porta, como `https://elastic.example.org:9200`; o resto do caminho e acrescentado sozinho.':
        'Writes the findings to an Elasticsearch index. The address is the server with the port, such as `https://elastic.example.org:9200`; the rest of the path is added automatically.',
    'O arquivo do segredo guarda a chave de API no formato `encoded`, mostrado quando ela e criada. A chave precisa de `monitor` no cluster e de `auto_configure`, `create_doc` e `view_index_metadata` no indice.':
        'The secret file holds the API key in the `encoded` format, shown when it is created. The key needs `monitor` on the cluster and `auto_configure`, `create_doc` and `view_index_metadata` on the index.',
    'Manda os achados como registros a um OpenTelemetry Collector, que os repassa a outros sistemas. O endereco e o do receptor OTLP por HTTP, como `https://otel.example.org:4318`; o resto do caminho e acrescentado sozinho.':
        'Sends the findings as log records to an OpenTelemetry Collector, which forwards them to other systems. The address is the OTLP receiver over HTTP, such as `https://otel.example.org:4318`; the rest of the path is added automatically.',
    'O arquivo do segredo so e necessario se o coletor pedir autenticacao, e guarda o valor inteiro do cabecalho, por exemplo `Bearer` seguido do token.':
        'The secret file is only needed if the collector asks for authentication, and holds the whole value of the header, for example `Bearer` followed by the token.',
    'Manda os achados ao Graylog. No Graylog, crie uma entrada GELF HTTP com TLS e use o endereco dela, como `https://graylog.example.org:12201`; o resto do caminho e acrescentado sozinho. Nao usa segredo.':
        'Sends the findings to Graylog. In Graylog, create a GELF HTTP input with TLS and use its address, such as `https://graylog.example.org:12201`; the rest of the path is added automatically. It uses no secret.',
    'Manda um resumo por captura, com o link para o relatorio. Peca a quem cuida do e-mail o servidor de envio, a protecao usada e uma conta para isso.':
        'Sends one summary per capture, with the link to the report. Ask whoever runs the mail service for the outgoing server, the protection in use and an account for it.',
    'O arquivo do segredo guarda a senha dessa conta. Alguns servicos pedem uma senha de aplicativo no lugar da senha comum.':
        'The secret file holds the password of that account. Some services require an app password instead of the usual one.',
    'Manda os achados a um SIEM que recebe syslog, como o IBM QRadar. No SIEM, cadastre este servidor como origem e veja em que porta e protocolo ele escuta. Nao usa segredo.':
        'Sends the findings to a SIEM that receives syslog, such as IBM QRadar. In the SIEM, register this server as a source and see on which port and protocol it listens. It uses no secret.',
    'Aqui nada e enviado: outro programa vem buscar os achados, em STIX 2.1, no endereco `/taxii2/` deste servidor. Ele entra com um token de API, criado no menu Conta. So uma colecao por servidor.':
        'Nothing is sent here: another program comes to fetch the findings, in STIX 2.1, at the `/taxii2/` address of this server. It logs in with an API token, created in the Account menu. Only one collection per server.',
    'autoridade':
        'authority',
    'nao e autoridade':
        'not an authority',
    'Falta o endereco da TSA, o servico que assina a hora. Para testar, use um servico publico, como https://freetsa.org/tsr. A explicacao completa esta no quadro do carimbo.':
        'The address of the TSA, the service that signs the time, is missing. For testing, use a public service, such as https://freetsa.org/tsr. The full explanation is in the timestamp section.',
    'Mais detalhes:':
        'More details:',
    'API e integracoes':
        'API and integrations',
    'Motivo e como mudar':
        'Reason and how to change it',
    # [F-532] Screens with data, seen while taking the captures of the version.
    "confianca no primeiro contato": "trust on first use",
    "avaliado": "evaluated",
    "atualizado as": "updated at",
    "Carregando o detalhe do PID": "Loading the detail of PID",
    "Exibindo __V__ de __T__ processos": "Showing __V__ of __T__ processes",
    'io_uring_setup (%d entradas)': 'io_uring_setup (%d entries)',
    '%s (linha de comando)': '%s (command line)',
    'login da conta de emergencia': 'login of the emergency account',
    'inseguro': 'unsafe',
    'novos %d': 'new %d',
    'Nome principal': 'Main name',
    'Marcas': 'Marks',
    '%s (plano %d)': '%s (plan %d)',
    'revogado': 'revoked',
    'vencido': 'expired',
    'encerrado': 'finished',
    'Comportamento ao longo do tempo': 'Behavior over time',
    'Risco (maior observado)': 'Risk (highest seen)',
    '%s vizinho(s)': '%s neighbor(s)',
    'Objeto': 'Object',
    'modo': 'mode',
    'varredura': 'scan',
    'varredura_completa': 'complete scan',
    'visto_em': 'last seen on',
    'total_com_bit': 'total with the bit',
    'uid_efetivo': 'effective uid',
    "arquivo": "file",
    "captura #%s": "capture #%s",
    "Rajada do plano de coleta: varias capturas seguidas no intervalo do plano.":
        "Burst of the collection plan: several captures in a row at the interval of the plan.",
    "Muda de quanto em quanto tempo o agente captura.":
        "Changes how often the agent captures.",
    "Avaliacao do OpenSCAP no host, com o perfil pedido.":
        "OpenSCAP evaluation on the host, with the requested profile.",
    'zerado': 'emptied',
    'cortado para %d bytes': 'truncated to %d bytes',
    'arquivo vigiado apareceu': 'watched file appeared',
    'arquivo vigiado sumiu': 'watched file is gone',
    'arquivo vigiado alterado': 'watched file changed',
    'gatilho dos vitais': 'vitals trigger',
    'API REST': 'REST API',
    '%d de %d pacote(s)':
        '%d of %d package(s)',
    'Cada coluna e uma hora: quantas capturas houve, a faixa da pior delas e as marcas (':
        'Each column is one hour: how many captures there were, the bar of the worst of them and the marks (',
    'mudaram,':
        'changed,',
    'fora do padrao, cen cenario de teste). Clique numa hora para listar so ela.':
        'off the pattern, cen test scenario). Click an hour to list only it.',
    'Critico': 'Critical',
    'Alto': 'High',
    'Medio': 'Medium',
    'Baixo': 'Low',
    'Critico: %d achado(s) no maximo do grupo':
        'Critical: %d finding(s) in the maximum of the group',
    'Alto: %d achado(s) no maximo do grupo':
        'High: %d finding(s) in the maximum of the group',
    'Medio: %d achado(s) no maximo do grupo':
        'Medium: %d finding(s) in the maximum of the group',
    'Baixo: %d achado(s) no maximo do grupo':
        'Low: %d finding(s) in the maximum of the group',
    'Critico: %d achado(s) na pior captura desta hora':
        'Critical: %d finding(s) in the worst capture of this hour',
    'Alto: %d achado(s) na pior captura desta hora':
        'High: %d finding(s) in the worst capture of this hour',
    'Medio: %d achado(s) na pior captura desta hora':
        'Medium: %d finding(s) in the worst capture of this hour',
    'Baixo: %d achado(s) na pior captura desta hora':
        'Low: %d finding(s) in the worst capture of this hour',
    '%d captura(s) com achados Medio ou acima diferentes da anterior':
        '%d capture(s) with findings Medium or above different from the previous one',
    '%d captura(s) fora do padrao do host':
        '%d capture(s) off the pattern of the host',
    '%d captura(s) de cenario de teste':
        '%d capture(s) of a test scenario',
    "a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de aprovacao do administrador.":
        "the capture was signed with a key other than the one enrolled for the agent; the change needs the approval of the administrator.",
    "CWE nao informado":
        "CWE not stated",
    "em uso, PID %s":
        "in use, PID %s",
    "Mais %d captura(s) neste grupo: escolha uma hora na faixa de horas para listar todas.":
        "%d more capture(s) in this group: choose an hour in the strip of hours to list all of them.",
    "%s (arquivo comum)":
        "%s (regular file)",
    "%s (dispositivo de bloco)":
        "%s (block device)",
    "%s (dispositivo de caractere)":
        "%s (character device)",
    "Passaram a falhar: nenhuma":
        "Now failing: none",
    "Voltaram a passar: nenhuma":
        "Passing again: none",
    "Novas no conteudo: nenhuma":
        "New in the content: none",
    "Removidas do conteudo: nenhuma":
        "Removed from the content: none",
    'suggest: so sugere, o operador decide':
        'suggest: only suggests, the operator decides',
    'Limiar de carga (media de 5 min por CPU)':
        'Load threshold (5-minute average per CPU)',
    'calendario de achados':
        'findings calendar',
    'dia inteiro':
        'whole day',
    'Cada coluna e uma hora: quantos eventos houve, a faixa dos achados distintos daquela hora (o mesmo achado do mesmo host conta uma vez) e quantos achados apareceram pela primeira vez no dia. Clique numa hora para ver so ela.':
        'Each column is one hour: how many events there were, the bar of the distinct findings of that hour (the same finding on the same host counts once) and how many findings appeared for the first time that day. Click an hour to see only it.',
    '%d evento(s) nesta hora':
        '%d event(s) in this hour',
    'Critico: %d achado(s) distintos nesta hora':
        'Critical: %d distinct finding(s) in this hour',
    'Alto: %d achado(s) distintos nesta hora':
        'High: %d distinct finding(s) in this hour',
    'Medio: %d achado(s) distintos nesta hora':
        'Medium: %d distinct finding(s) in this hour',
    'Baixo: %d achado(s) distintos nesta hora':
        'Low: %d distinct finding(s) in this hour',
    '%d achado(s) vistos pela primeira vez no dia':
        '%d finding(s) seen for the first time that day',
    'Conformidade da ultima rodada':
        'Compliance of the last run',
    '(%d de %d regras avaliadas aprovadas)':
        '(%d of %d evaluated rules passed)',
    'aprovadas':
        'passed',
    'violadas':
        'violated',
    'nao aplicaveis':
        'not applicable',
    '%d fora do perfil':
        '%d outside the profile',
    'Regras do conteudo SCAP que nao fazem parte do perfil avaliado':
        'Rules of the SCAP content that are not part of the evaluated profile',
    'Sem deriva desde a rodada de':
        'No drift since the run of',
    'Sem deriva desde a rodada de %s':
        'No drift since the run of %s',
    '(perfil %s): mesmos resultados, %d regras violadas.':
        '(profile %s): same results, %d rules violated.',
    '(perfil %s): mesmos resultados, %d regra violada.':
        '(profile %s): same results, %d rule violated.',
    'Deriva desde a rodada de %s':
        'Drift since the run of %s',
    '(perfil %s)':
        '(profile %s)',
    'Passaram a falhar: %s':
        'Now failing: %s',
    'Voltaram a passar: %s':
        'Passing again: %s',
    'Novas no conteudo: %s':
        'New in the content: %s',
    'Novas no conteudo':
        'New in the content',
    'Removidas do conteudo: %s':
        'Removed from the content: %s',
    'Removidas do conteudo':
        'Removed from the content',
    'Deriva: so ha uma rodada do perfil %s; a comparacao comeca na segunda.':
        'Drift: there is only one run of the profile %s; the comparison starts at the second.',
    'Regras violadas na ultima rodada (%d)':
        'Rules violated in the last run (%d)',
    'Nenhuma.':
        'None.',
    'Nao informada':
        'Not stated',
    'titulo nao guardado nesta rodada':
        'title not stored in this run',
    'Buscar regra ou titulo':
        'Search rule or title',
    'Todas as severidades':
        'All severities',
    'Todos os dominios':
        'All domains',
    'Dominio':
        'Domain',
    'Vista em execucao':
        'Seen running',
    'Rodadas':
        'Runs',
    'Ver rodadas do perfil':
        'Show the runs of the profile',
    'Conteudo':
        'Content',
    'Violadas e vistas em execucao':
        'Violated and seen running',
    'Script de correcao do OpenSCAP':
        'OpenSCAP remediation script',
    'aprovadas sobre avaliadas':
        'passed out of evaluated',
    'sem avaliadas':
        'none evaluated',
    'Nenhuma regra violada (sem correcao necessaria)':
        'No rule violated (no remediation needed)',
    'oscap: presente no host (reportado pelo agente)':
        'oscap: present on the host (reported by the agent)',
    'conteudo-scap: presente no host (reportado pelo agente)':
        'SCAP content: present on the host (reported by the agent)',
    'a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de aprovacao do administrador':
        'the capture was signed with a key other than the one enrolled for the agent; the change needs the approval of the administrator',
    'chave nova declarada':
        'new key declared',
    'detectada, sem cenario que a prove: %d':
        'detected, with no scenario that proves it: %d',
    'detectada, sem cenario que a prove':
        'detected, with no scenario that proves it',
    'exercitada, sem deteccao (lacuna medida): %d':
        'exercised, with no detection (measured gap): %d',
    'exercitada, sem deteccao (lacuna medida)':
        'exercised, with no detection (measured gap)',
    'exercitada e detectada: %d':
        'exercised and detected: %d',
    'exercitada e detectada':
        'exercised and detected',
    'deteccao espera_por_inspetor v%d.%d: nao executado (falta: inspecao)':
        'detection espera_por_inspetor v%d.%d: not run (missing: inspection of the host)',
    'deteccao disco_lento v%d.%d: nao executado (falta: discos)':
        'detection disco_lento v%d.%d: not run (missing: disks)',
    'deteccao %s v%d.%d':
        'detection %s v%d.%d',
    'coletor(es) nao executado(s): %s':
        'collector(s) not run: %s',
    'coletor(es) com leitura incompleta: %s':
        'collector(s) with an incomplete reading: %s',
    'incompleto':
        'incomplete',
    'mais de %s pastas nao lidas, entre elas: %s':
        'more than %s folders not read, among them: %s',
    'a varredura parou no limite de %s segundos':
        'the scan stopped at the limit of %s seconds',
    '%s arquivos fora de pacote, guardados so os primeiros %s':
        '%s files outside packages, only the first %s kept',
    '%s achados, no relatorio so os primeiros %s':
        '%s findings, only the first %s in the report',
    'arquivo(s) nao analisado(s) por inteiro: %s':
        'file(s) not analyzed whole: %s',
    'contas de /etc/passwd lidas so ate %s bytes':
        'accounts of /etc/passwd read only up to %s bytes',
    'a busca de arquivos imutaveis parou no limite de %s segundos':
        'the search for immutable files stopped at the limit of %s seconds',
    'a busca de arquivos imutaveis parou no limite de %s arquivos':
        'the search for immutable files stopped at the limit of %s files',
    'a busca de arquivos imutaveis parou no limite de %s achados':
        'the search for immutable files stopped at the limit of %s findings',
    'arquivos imutaveis nao conferidos: o host nao tem o %s':
        'immutable files not checked: the host does not have %s',
    '%s arquivo(s) sem resposta do lsattr':
        '%s file(s) without an answer from lsattr',
    'Tamanho do texto analisado, em caracteres; o trecho mostrado e o comeco dele.':
        'Size of the analyzed text, in characters; the excerpt shown is the start of it.',
    'A linha do achado, com o numero dela, quando ela vem depois do trecho mostrado.':
        'The line of the finding, with its number, when it comes after the excerpt shown.',
    'Quantas regras do arquivo tem esse efeito; a lista mostra as primeiras.':
        'How many rules of the file have this effect; the list shows the first ones.',
    'estado do host cortado em %s itens: %s':
        'host state cut at %s items: %s',
    'a captura anterior nao leu todas as contas: as criadas depois dela nao foram conferidas':
        'the previous capture did not read every account: those created after it were not checked',
    'a listagem de /proc falhou: processos ocultos nao conferidos':
        'listing /proc failed: hidden processes not checked',
    '%s lido so ate %s bytes':
        '%s read only up to %s bytes',
    'regras YARA conferidas nos primeiros %s executaveis de %s':
        'YARA rules checked on the first %s executables of %s',
    'a conferencia das regras YARA parou no limite de %s segundos: %s executavel(is) sem conferir':
        'the check of the YARA rules stopped at the limit of %s seconds: %s executable(s) not checked',
    'a procura de utilitarios renomeados parou no limite de %s segundos':
        'the search for renamed utilities stopped at the limit of %s seconds',
    'a procura de sockets AF_PACKET parou no limite de %s segundos':
        'the search for AF_PACKET sockets stopped at the limit of %s seconds',
    'namespace de usuario do host (%s) nao lido':
        'user namespace of the host (%s) not read',
    'conexoes abertas lidas so nas primeiras %s redes':
        'open connections read only on the first %s networks',
    'tabela de conexoes %s lida so ate %s linhas':
        'connection table %s read only up to %s lines',
    'memoria acompanhada em %s programas de %s':
        'memory followed on %s programs of %s',
    '%s arquivos com o bit sem conferir o pacote: ja havia %s fora de pacote':
        '%s files with the bit whose package was not checked: there were already %s outside packages',
    '%s arquivos com o bit no host, analisados so %s, os do root primeiro':
        '%s files with the bit on the host, only %s analyzed, those of root first',
    '%s pastas de usuario comum sem ler: a fila de pastas chegou ao limite':
        '%s folders of common users not read: the queue of folders reached its limit',
    'Mesmo processo: mesmo PID e mesmo inicio registrado pelo kernel, no mesmo boot.':
        'Same process: same PID and same start recorded by the kernel, in the same boot.',
    '%d processo(s) comparado(s) so pelo PID e pelo programa, porque uma das capturas nao tem o inicio registrado pelo kernel (captura anterior a 2.1.0, ou processo que terminou antes da leitura): um PID reutilizado pelo mesmo programa nao aparece como processo novo.':
        '%d process(es) compared only by PID and program, because one of the captures does not have the start recorded by the kernel (a capture before 2.1.0, or a process that ended before it was read): a PID reused by the same program does not show as a new process.',
    'O host reiniciou entre as duas capturas: nenhum processo de antes pode ser o mesmo de depois.':
        'The host restarted between the two captures: no process from before can be the same as one from after.',
    'inicio nao conhecido: a data e a de quando o processo foi visto':
        'start not known: the date is the one when the process was seen',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda nao registrou quem carregou modulo nesse intervalo.':
        'The module was not loaded in the capture of %s and is in the one of %s, in the same boot. A load after the boot is routine in many cases (media automount, a file system used for the first time, DKMS) and on its own accuses nothing. It matters because it is the first step of every module rootkit. The probe did not record who loaded a module in that interval.',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda registrou carga de modulo por %s, sem informar o nome do modulo: a ligacao com este e provavel, nao confirmada.':
        'The module was not loaded in the capture of %s and is in the one of %s, in the same boot. A load after the boot is routine in many cases (media automount, a file system used for the first time, DKMS) and on its own accuses nothing. It matters because it is the first step of every module rootkit. The probe recorded a module load by %s, without the name of the module: the link with this one is probable, not confirmed.',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda registrou carga de modulo por %s, sem informar o nome do modulo. Candidatos, os modulos novos do intervalo: %s.':
        'The module was not loaded in the capture of %s and is in the one of %s, in the same boot. A load after the boot is routine in many cases (media automount, a file system used for the first time, DKMS) and on its own accuses nothing. It matters because it is the first step of every module rootkit. The probe recorded a module load by %s, without the name of the module. Candidates, the new modules of the interval: %s.',
    'Cruzar o intervalo entre as duas capturas com o log de autenticacao e com o historico de comandos: quem estava no host nesse periodo.':
        'Cross the interval between the two captures with the authentication log and the command history: who was on the host in that period.',
    'Modulo de kernel fora de pacote: %s':
        'Kernel module outside any package: %s',
    'Modulos de kernel fora de pacote: %d':
        'Kernel modules outside any package: %d',
    'O modulo esta carregado e nao ha arquivo com o nome dele em /lib/modules: foi carregado de outro lugar, ou o arquivo foi apagado depois. Modulo fora de pacote e legitimo quando o host usa aquele driver (DKMS, adicionais do VirtualBox, driver de terceiro). Sem essa explicacao, e codigo de origem desconhecida dentro do kernel.':
        'The module is loaded and there is no file with its name in /lib/modules: it was loaded from another place, or the file was deleted afterwards. A module outside packages is legitimate when the host uses that driver (DKMS, VirtualBox additions, a third-party driver). Without that explanation, it is code of unknown origin inside the kernel.',
    'O arquivo do modulo, %s, nao pertence a pacote nenhum instalado. Modulo fora de pacote e legitimo quando o host usa aquele driver (DKMS, adicionais do VirtualBox, driver de terceiro). Sem essa explicacao, e codigo de origem desconhecida dentro do kernel.':
        'The file of the module, %s, belongs to no installed package. A module outside packages is legitimate when the host uses that driver (DKMS, VirtualBox additions, a third-party driver). Without that explanation, it is code of unknown origin inside the kernel.',
    'O modulo na memoria nao e o do arquivo %s: o srcversion dos dois difere. Acontece quando o pacote do modulo foi atualizado e o host ainda nao reiniciou. Sem essa explicacao, e codigo de origem desconhecida dentro do kernel.':
        'The module in memory is not the one of the file %s: their srcversion differs. It happens when the package of the module was updated and the host has not restarted yet. Without that explanation, it is code of unknown origin inside the kernel.',
    'Confirmar a procedencia do modulo com quem administra o host. Se nao houver explicacao, preservar o arquivo e a memoria do kernel antes de descarregar o modulo ou reiniciar.':
        'Confirm the origin of the module with whoever runs the host. If there is no explanation, preserve the file and the kernel memory before unloading the module or restarting.',
    '%s [%s]; data compativel com o boot (%s, +%ds)':
        '%s [%s]; date compatible with the boot (%s, +%ds)',
    '%s [%s]; hora de carga nao conhecida':
        '%s [%s]; load time not known',
    '%s [%s]; apareceu entre as capturas de %s e %s':
        '%s [%s]; appeared between the captures of %s and %s',
    'sem resposta de: %s':
        'no answer from: %s',
    '%d dos %d modulos carregados nao conferem com arquivo de um pacote instalado. Sem arquivo em /lib/modules: %d; causa provavel, o pacote do kernel em uso foi removido e o host ainda nao reiniciou. Diferentes do arquivo em disco: %d; causa provavel, o pacote foi atualizado e o host ainda nao reiniciou. Com arquivo que nenhum pacote possui: %d; causa provavel, um kernel compilado neste host.':
        '%d of the %d loaded modules do not match a file of an installed package. Without a file in /lib/modules: %d; probable cause, the package of the running kernel was removed and the host has not restarted yet. Different from the file on disk: %d; probable cause, the package was updated and the host has not restarted yet. With a file no package owns: %d; probable cause, a kernel built on this host.',
    'Conferir no historico do gerenciador de pacotes se o kernel foi removido ou atualizado depois do boot, ou se foi compilado neste host. Se nada disso aconteceu, tratar os modulos da lista como de origem desconhecida.':
        'Check in the history of the package manager whether the kernel was removed or updated after the boot, or whether it was built on this host. If none of that happened, treat the modules of the list as of unknown origin.',
    'Nao calculado: arquivo de %s, acima do limite de %s por arquivo.':
        'Not calculated: file of %s, above the limit of %s per file.',
    'Nao calculado: arquivo de %s; o limite de leitura desta captura para este usuario ja tinha sido usado. Se o programa continuar em execucao, a proxima captura tenta de novo.':
        'Not calculated: file of %s; the read limit of this capture for this user had already been used. If the program keeps running, the next capture tries again.',
    'Nao calculado: o arquivo (%s) mudou durante a leitura.':
        'Not calculated: the file (%s) changed during the read.',
    'Nao calculado: a montagem remota %s nao respondeu.':
        'Not calculated: the remote mount %s did not answer.',
    'outros usuarios':
        'other users',
    'outros: %d':
        'others: %d',
    '%d registro(s) entre capturas fora da linha do tempo, acima do teto do servidor':
        '%d record(s) between captures left out of the timeline, above the server ceiling',
    '%d linha(s) de log do host fora da linha do tempo, acima do teto do servidor':
        '%d host log line(s) left out of the timeline, above the server ceiling',
    'Capturas por regra em cada cadeia (o total da cadeia e o dobro)':
        'Captures per rule in each chain (the whole chain has twice as many)',
    'Nao calculado: a espera desta captura por montagens remotas para este usuario ja tinha sido usada (montagem %s).':
        'Not calculated: the time this capture waits for remote mounts for this user had already been used (mount %s).',
    '%s processos nao guardados, acima do limite por usuario (usuarios: %s)':
        '%s processes not kept, above the limit per user (users: %s)',
    '%s registros nao guardados, acima do limite por processo ou por usuario (usuarios: %s)':
        '%s records not kept, above the limit per process or per user (users: %s)',
    '%s linhas de comando guardadas so no comeco (usuarios: %s)':
        '%s command lines kept only at the beginning (users: %s)',
    'linhas de comando examinadas so em parte em %s processos, acima do limite por usuario (usuarios: %s)':
        'command lines examined only in part in %s processes, above the limit per user (users: %s)',
    'descritores nao lidos em %s processos, acima do limite (usuarios: %s)':
        'descriptors not read in %s processes, above the limit (users: %s)',
    'linha de comando: %s de %s caracteres; SHA-256 do texto inteiro: %s':
        'command line: %s of %s characters; SHA-256 of the whole text: %s',
    '%s: %s registros nao guardados, acima do limite':
        '%s: %s records not kept, above the limit',
    'Cortado na captura':
        'Cut in the capture',
    'perdida no agente: captura maior do que o servidor aceita':
        'lost on the agent: capture larger than the server accepts',
    'tentativa de carga de modulo por usuario comum, nao confirmada':
        'attempt by a common user to load a module, not confirmed',
    'tentativa de troca do kernel (kexec) por usuario comum, nao confirmada':
        'attempt by a common user to replace the kernel (kexec), not confirmed',
    'modulo de kernel carregado, confirmado pela lista de modulos: %s':
        'kernel module loaded, confirmed by the module list: %s',
    'imagem de kernel carregada por kexec, confirmada':
        'kernel image loaded by kexec, confirmed',
    'usuario nao identificado':
        'user not identified',
    '%d abertura(s) de arquivo acima do limite por processo, contadas e nao listadas':
        '%d file opening(s) above the limit per process, counted and not listed',
    '%d medida(s) de processos acima do limite de processos somados, nao guardadas':
        '%d measure(s) of processes above the limit of summed processes, not kept',
    '(nome ilegivel)':
        '(name not readable)',
    '(parametros ilegiveis)':
        '(parameters not readable)',
    '(linha de comando ilegivel)':
        '(command line not readable)',
    '(endereco ilegivel)':
        '(address not readable)',
    'processo filho com opcoes ilegiveis':
        'child process with unreadable options',
    'argumentos de programa executado':
        'arguments of an executed program',
    'argumentos: [?] esta no lugar do que nao pode ser lido da memoria do processo':
        'arguments: [?] stands for what could not be read from the memory of the process',
    '%d execucao(oes) sem os argumentos, que nao chegaram ao agente':
        '%d execution(s) without the arguments, which did not reach the agent',
    'Numero invalido no campo %s.':
        'Invalid number in the field %s.',
    'argumentos de %d execucao(oes) sem o registro correspondente, descartados':
        'arguments of %d execution(s) without the matching record, dropped',
    'e mais %d na captura':
        'and %d more in the capture',
    '%d vezes, a ultima em':
        '%d times, the last one on',
    'agente parado de %s a %s: nada foi observado nesse periodo':
        'agent stopped from %s to %s: nothing was observed in that period',
    'O agente deixou registros de execucao de fora; a conferencia nao conclui para: %s.':
        'The agent left execution records out; the check does not conclude for: %s.',
    '%s achados de processos de usuarios comuns fora do relatorio, acima do limite por usuario: %s':
        '%s findings about processes of common users left out of the report, above the limit per user: %s',
    '%s programas em memoria sem o SHA-256: a leitura passou de %s MiB por usuario':
        '%s programs in memory without the SHA-256: the reading passed %s MiB per user',
    '%s programas sem comparar com os utilitarios do sistema: limite de %s segundos por usuario':
        '%s programs not compared with the system utilities: limit of %s seconds per user',
    '%s processos sem a leitura dos descritores: limite de %s segundos por usuario':
        '%s processes without the reading of their descriptors: limit of %s seconds per user',
    '%s arquivos com o bit sem conferir o pacote: a consulta passou de %s segundos':
        '%s files with the bit and no check of the package: the questions passed %s seconds',
    'mensagens do journald acima do limite de %s: ficam as mais recentes, metade para root e o resto dividido entre os usuarios':
        'journald messages above the limit of %s: the most recent ones are kept, half for root and the rest shared among the users',
    'eventos do auditd acima do limite de %s: ficam os mais recentes, metade para root e o resto dividido entre os usuarios':
        'auditd events above the limit of %s: the most recent ones are kept, half for root and the rest shared among the users',
    'auditd lido so nos ultimos %s MiB do arquivo, que nao alcancam o inicio do intervalo':
        'auditd read only in the last %s MiB of the file, which do not reach the start of the interval',
    'Unidade do systemd de %s executa de caminho inseguro':
        'systemd unit of %s runs from an unsafe path',
    'Unidade do systemd de %s com atributos suspeitos':
        'systemd unit of %s with suspicious attributes',
    'unidades do systemd de %s lidas so ate %s':
        'systemd units of %s read only up to %s',
    'conexoes abertas sem ler em %s processos: limite de %s segundos por usuario':
        'open connections not read in %s processes: limit of %s seconds per user',
    'arquivos em uso: %d processos de usuarios comuns nao lidos, acima do limite por usuario':
        'files in use: %d processes of common users not read, above the limit per user',
    '%s processo(s) fora da arvore, porque o /proc deles nao foi lido: PID %s':
        '%s process(es) out of the tree, because their /proc was not read: PID %s',
    '%s PID(s) usados por mais de um processo na captura: o anterior fica resumido no processo atual':
        '%s PID(s) used by more than one process in the capture: the earlier one is summarized in the present process',
    'modulos escondidos nao conferidos, lista ilegivel: %s':
        'hidden modules not checked, unreadable list: %s',
    'mapa de memoria de %s processo(s) nao conferido: limite de linhas por usuario':
        'memory map of %s process(es) not checked: limit of lines per user',
    'Identificador fora do formato do ATT&CK, mostrado como veio na captura.':
        'Identifier not in the ATT&CK format, shown as it came in the capture.',
    'Tecnica sem verbete no catalogo local desta versao: o formato e o do ATT&CK, e a existencia dela nao foi conferida.':
        'Technique with no entry in the local catalogue of this version: the format is that of ATT&CK, and its existence was not checked.',
    'Este identificador ainda nao esta no catalogo local desta versao. O formato e o do ATT&CK; a existencia dele nao foi conferida.':
        'This identifier is not in the local catalogue of this version yet. The format is that of ATT&CK; its existence was not checked.',
    '%d dado(s) desta captura vieram em tipo ou tamanho invalido e ficaram fora das telas. A ausencia deles nao significa nada encontrado. A captura guardada nao mudou. Dados:':
        '%d value(s) of this capture came with an invalid type or size and were left out of the screens. Their absence does not mean nothing was found. The stored capture did not change. Values:',
    '%d processo(s) fora da linha do tempo, acima do teto do servidor':
        '%d process(es) left out of the timeline, above the server ceiling',
    '%d conexao(oes) fora da linha do tempo, alem das 10 primeiras de cada processo':
        '%d connection(s) left out of the timeline, beyond the first 10 of each process',
    '%d diferenca(s) entre as duas capturas fora da linha do tempo, acima do teto do servidor; a comparacao das duas mostra todas':
        '%d difference(s) between the two captures left out of the timeline, above the server ceiling; the comparison of the two shows all of them',
    'diferencas fora da linha do tempo':
        'differences left out of the timeline',
    'Ha outros processos acima deste na cadeia.':
        'There are other processes above this one in the chain.',
    'Nenhum achado foi produzido nesta captura, e ela nao comprova que todos os coletores terminaram: a ausencia aqui pode ser falta de leitura.':
        'No finding came out of this capture, and it does not prove that all the collectors finished: the absence here may be a lack of reading.',
    'Exibindo os %d pedidos mais recentes. Escolha um estado, ou a fila de um host, para ver os outros.':
        'Showing the %d most recent requests. Choose a state, or the queue of one host, to see the others.',
    'Ultima vez em que o agente falou com o servidor, com ou sem captura, hora local e UTC':
        'Last time the agent talked to the server, with or without a capture, local time and UTC',
    'Baixar este relatorio como arquivo, para anexar. Vem sempre completo, com o detalhe de todos os processos, inclusive os que esta tela mostra sem detalhe.':
        'Download this report as a file, to attach. It always comes complete, with the detail of every process, including the ones this screen shows without detail.',
    'Exibindo as %d rodadas mais recentes; ha outras mais antigas.':
        'Showing the %d most recent runs; there are older ones.',
    'As %d capturas mais recentes, da mais antiga (esquerda) para a mais nova (direita). Cada marca e uma captura em que o comando estava presente. Estar em todas pode ser um processo que nunca parou ou um que volta depois de encerrado (persistencia ativa): compare o PID e o inicio dele entre duas capturas. Aparecer uma vez so sugere acao pontual.':
        'The %d most recent captures, from the oldest (left) to the newest (right). Each mark is a capture in which the command was present. Being in all of them may be a process that never stopped, or one that comes back after being killed (active persistence): compare its PID and its start between two captures. Appearing only once suggests a one-off action.',
    'nao da para dizer: a lista do outro lado foi cortada na captura':
        'cannot tell: the list of the other side was cut in the capture',
    'O filtro de periodo vale para os eventos; os achados sao os da ultima captura de cada host.':
        'The period filter applies to the events; the findings are those of the latest capture of each host.',
    'Hosts com achados graves: a tabela mostra %d de %d.':
        'Hosts with severe findings: the table shows %d of %d.',
    'Lidas as %d rodadas mais recentes do OpenSCAP: um host com rodada so mais antiga que elas nao aparece.':
        'The %d most recent OpenSCAP runs were read: a host with only older runs is not shown.',
    'Teto de %d registros lidos: %d host(s) ficaram de fora. Filtre os hosts.':
        'Ceiling of %d records read: %d host(s) were left out. Filter the hosts.',
    '%s: a tabela de problemas mostra %d de %d.':
        '%s: the table of problems shows %d of %d.',
    '%d host(s) nao foram lidos por causa do teto.':
        '%d host(s) were not read because of the ceiling.',
    'Achados que nao tinham aparecido antes no mes exibido':
        'Findings that had not appeared before in the month shown',
    'achados que nao tinham aparecido antes no mes exibido. Clique no dia para a lista completa de eventos.':
        'findings that had not appeared before in the month shown. Click the day for the complete list of events.',
    'Outra conferencia da cadeia inteira esta em andamento. Tente de novo em instantes.':
        'Another check of the whole chain is running. Try again in a moment.',
    'O filtro de usuario mostra as contas e os 500 primeiros nomes do registro. Para outro nome, use a busca.':
        'The user filter shows the accounts and the first 500 names of the record. For another name, use the search.',
    'Exibindo as 30 alteracoes mais recentes.':
        'Showing the 30 most recent changes.',
    'Exibindo os 50 planos mais recentes.':
        'Showing the 50 most recent plans.',
    'Dos hosts com troca de chave esperando, %d com problema tambem na gravacao.':
        'Of the hosts with a key change waiting, %d also with a problem in the write.',
    'Limite de %d tokens validos por usuario: revogue um que nao usa mais.':
        'Limit of %d valid tokens per user: revoke one you no longer use.',
    'versao do coletor %s; nao registrado: caso e operador':
        'collector version %s; not recorded: case and operator',
    'versao do coletor %s; caso %s; nao registrado: operador':
        'collector version %s; case %s; not recorded: operator',
    'versao do coletor %s; operador %s; nao registrado: caso':
        'collector version %s; operator %s; not recorded: case',
    'versao do coletor %s; caso %s; operador %s':
        'collector version %s; case %s; operator %s',
    'O horario ou o desvio de relogio informado pelo host nao era possivel e foi recusado: o evento mostra a hora escrita pelo host, sem o desvio, ou a hora do recebimento.':
        'The time or the clock offset given by the host was not possible and was refused: the event shows the time written by the host, without the offset, or the time of the reception.',
    'modulo de kernel sem assinatura valida ou fora da arvore do kernel':
        'kernel module without a valid signature or out of the kernel tree',
    'modulo de kernel sem assinatura valida ou fora da arvore do kernel: %s':
        'kernel module without a valid signature or out of the kernel tree: %s',
    'modulo de kernel carregado a pedido do proprio kernel':
        'kernel module loaded at the request of the kernel itself',
    'modulo de kernel carregado, sem assinatura valida ou fora da arvore do kernel':
        'kernel module loaded, without a valid signature or out of the kernel tree',
    'troca para root por programa setuid do sistema':
        'change to root by a setuid program of the system',
    'troca para root por programa setuid fora da lista do sistema':
        'change to root by a setuid program that is not on the system list',
    'troca para root sem programa setuid':
        'change to root without a setuid program',
    'uid de arquivos (fsuid) passou a root sem programa setuid: le e grava como root':
        'uid of the files (fsuid) became root without a setuid program: it reads and writes as root',
    'uid salvo passou a root sem programa setuid: o processo vira root quando quiser':
        'saved uid became root without a setuid program: the process is root when it wants',
    'chamada de carga de modulo sem permissao, recusada pelo kernel':
        'call to load a module without permission, refused by the kernel',
    'chamada de kexec sem permissao, recusada pelo kernel':
        'kexec call without permission, refused by the kernel',
    'carga automatica de modulo, pedida pelo kernel':
        'automatic module load, requested by the kernel',
    'pedido de carga de modulo de kernel':
        'request to load a kernel module',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda registrou a carga deste modulo por %s.':
        'The module was not loaded in the capture of %s and is in the one of %s, in the same boot. A load after the boot is routine in many cases (automatic mount of media, a file system used for the first time, DKMS) and alone accuses nothing. It matters because it is the first step of every module rootkit. The probe recorded the load of this module by %s.',
    'Parametros da carga: o texto entregue ao kernel no pedido de carga de um modulo. O pedido pode ter sido recusado; os modulos aceitos ficam em Kernel Modules Loaded.':
        'Load parameters: the text handed to the kernel in the request to load a module. The request may have been refused; the accepted modules are in Kernel Modules Loaded.',
    'Chamada recusada: o processo pediu para carregar modulo ou trocar o kernel sem a permissao que o kernel exige. Nada foi carregado. Serve para mostrar a tentativa, nunca como prova de que houve carga.':
        'Refused call: the process asked to load a module or to change the kernel without the permission the kernel requires. Nothing was loaded. It shows the attempt, and is never proof of a load.',
    '%d linha(s) de comando examinada(s) so em parte entre as capturas, acima do limite por usuario':
        '%d command line(s) examined only in part between the captures, above the limit per user',
    'linha de comando: %s caracteres; o resto nao foi lido, acima do limite por usuario':
        'command line: %s characters; the rest was not read, above the limit per user',
    '%d pedido(s) de execucao de programa sem execucao confirmada pelo kernel, contados e nao listados':
        '%d request(s) to execute a program without an execution confirmed by the kernel, counted and not listed',
    'Programa pedido e nao executado: o processo pediu a execucao e o kernel nao a confirmou (arquivo inexistente, sem permissao ou formato invalido). O processo continuou com o programa que tinha. A procura de um comando nas pastas do PATH nao entra aqui.':
        'Program asked for and not executed: the process asked for the execution and the kernel did not confirm it (file that does not exist, no permission or invalid format). The process went on with the program it had. The search of a command in the folders of PATH is not here.',
    '%d evento(s) descartado(s) pelo kernel por buffer cheio':
        '%d event(s) dropped by the kernel because the buffer was full',
    '%d evento(s) acima da cota por segundo, contados e nao listados':
        '%d event(s) above the quota per second, counted and not listed',
    '%d evento(s) acima da cota por segundo':
        '%d event(s) above the quota per second',
    '%d pedido(s) de execucao sem resposta, com perda de eventos no intervalo: nao se sabe se foram executados':
        '%d request(s) of execution without an answer, with events lost in the interval: it is not known whether they were executed',
    'espacos de nomes alem de 8 niveis':
        'user namespaces above 8 levels',
    'execucoes de root':
        'executions of root',
    'pedidos de execucao de root':
        'execution requests of root',
    'todo o host':
        'the whole host',
    'eventos raros':
        'rare events',
    'pedidos de execucao':
        'requests of execution',
    'arquivos, conexoes e outras chamadas':
        'files, connections and other calls',
    'nomes de DNS e TLS':
        'DNS and TLS names',
    'fim de processo':
        'end of process',
    'pacotes descartados':
        'dropped packets',
    'trocas para root por programa setuid':
        'changes to root by a setuid program',
    'ptrace e memoria de outro processo':
        'ptrace and memory of another process',
    'portas em escuta':
        'listening ports',
    'trocas para root por programa setuid acima da cota do usuario, nao examinadas':
        'changes to root by a setuid program above the quota of the user, not examined',
    'Este kernel nao conta as passagens por sondas que ele pula: nao se sabe se houve alguma.':
        'This kernel does not count the runs of the probes that it skips: it is not known whether there were any.',
    '%d passagem(ns) por sondas pulada(s) pelo kernel, com outro programa eBPF ou uma leitura de mapa na mesma CPU: o que passou ali nesse instante nao consta':
        '%d run(s) of the probes skipped by the kernel, with another eBPF program or a read of a map on the same CPU: what passed there at that moment is missing',
    '%d medida(s) de leitura, gravacao, rede ou conexao aceita nao contada(s)':
        '%d measure(s) of reads, writes, network or accepted connections not counted',
    'Funcoes com o limite de chamadas simultaneas do kernel: %s':
        'Functions with the kernel limit of simultaneous calls: %s',
    'mapa cheio':
        'map full',
    'chamadas raras (memfd, bpf, namespaces, montagem, modulo recusado, acesso a outro processo)':
        'rare calls (memfd, bpf, namespaces, mounts, refused module, access to another process)',
    'data de arquivo alterada e arquivo cortado':
        'date of a file changed and file cut',
    '%s -> pid %d (pid %d no espaco de PID de quem chamou)':
        '%s -> pid %d (pid %d in the PID namespace of the caller)',
    '%s -> pid %d no espaco de PID de quem chamou, sem o numero do host':
        '%s -> pid %d in the PID namespace of the caller, without the number in the host',
    'pid %d (pid %d no espaco de PID de quem chamou)':
        'pid %d (pid %d in the PID namespace of the caller)',
    'pid %d no espaco de PID de quem chamou, sem o numero do host':
        'pid %d in the PID namespace of the caller, without the number in the host',
    '%s (remontagem, fsconfig)':
        '%s (mounted again, fsconfig)',
    '%s (zerado na abertura, tinha %d bytes)':
        '%s (emptied when opened, it had %d bytes)',
    'processo filho em namespace novo: %s':
        'child process in a new namespace: %s',
    'troca ou criacao de namespace':
        'namespace changed or created',
    'criou processo em namespace novo':
        'created a process in a new namespace',
    'Criou processo em namespace novo (clone)':
        'Created a process in a new namespace (clone)',
    'clone ou clone3 com CLONE_NEW*. Quem chama continua onde estava; quem nasce no namespace novo e o processo filho. O systemd, os runtimes de conteiner, o bwrap e os navegadores fazem isso na rotina. O que importa e o que o filho faz depois: montagem, troca de raiz e modulo tem sinal proprio nele.':
        'clone or clone3 with CLONE_NEW*. The caller stays where it was; the one born in the new namespace is the child process. systemd, container runtimes, bwrap and browsers do it routinely. What matters is what the child does next: mount, root switch and module have a signal of their own in it.',
    'mudou de namespace: %s':
        'changed namespace: %s',
    'mudou de namespace (tipo nao informado na chamada)':
        'changed namespace (type not given in the call)',
    '(destino ilegivel)':
        '(target not readable)',
    '(destino ilegivel) (remontagem, fsconfig)':
        '(target not readable) (mounted again, fsconfig)',
    '(destino ilegivel) (%s)':
        '(target not readable) (%s)',
    '(destino nao informado na chamada, ou ilegivel) (%s)':
        '(target not given in the call, or not readable) (%s)',
    'pasta(s) nao lida(s): %s':
        'folder(s) not read: %s',
    '%s: incompleto (pasta(s) nao lida(s): %s)':
        '%s: incomplete (folder(s) not read: %s)',
    'achado nao conferido':
        'finding not checked',
    'achados nao conferidos':
        'findings not checked',
    'Achados que nao puderam ser conferidos':
        'Findings that could not be checked',
    'O coletor nao terminou a leitura: %s':
        'The collector did not finish the reading: %s',
    'Nao conferido na captura #%s: %s':
        'Not checked in capture #%s: %s',
    'O coletor destes achados nao terminou a leitura em uma das duas capturas: nao da para dizer se '
    'deixaram de aparecer nem se sao novos.':
        'The collector of these findings did not finish the reading in one of the two captures: it is not '
        'possible to say whether they are no longer shown or whether they are new.',
    'coletor(es) sem conclusao: %s':
        'collector(s) that did not finish: %s',
    'Leva aos processos (PID %s) apontados pelos achados desta tecnica':
        'Goes to the processes (PID %s) pointed at by the findings of this technique',
    'sem controle do SP 800-53, logo sem caminho ao CSF 2.0':
        'no SP 800-53 control, so no path to CSF 2.0',
    'CSF 2.0: sem controle do SP 800-53, logo sem caminho ao CSF 2.0':
        'CSF 2.0: no SP 800-53 control, so no path to CSF 2.0',
    'cancelado por plano de coleta, janela perdida antes da entrega':
        'cancelled by the collection plan, window missed before delivery',
    'cadencia gravada em %s: capture_every=%ss, idle_mode=ligado':
        'cadence written to %s: capture_every=%ss, idle_mode=on',
    'cadencia gravada em %s: capture_every=%ss, idle_mode=desligado':
        'cadence written to %s: capture_every=%ss, idle_mode=off',
}


# ------------------------------------------------------------------------------
# PT-BR CATALOGUE (base text without accents -> accented text, in \u escapes)
# ------------------------------------------------------------------------------
PORTUGUES = {
    "espacos de nomes alem de 8 niveis": "espa\u00e7os de nomes al\u00e9m de 8 n\u00edveis",
    "execucoes de root": "execu\u00e7\u00f5es de root",
    "pedidos de execucao de root": "pedidos de execu\u00e7\u00e3o de root",
    "Usuario do pai: %s": "Usu\u00e1rio do pai: %s",
    "O processo pai (PID %s) nao esta na arvore.": "O processo pai (PID %s) n\u00e3o est\u00e1 na \u00e1rvore.",
    "a captura anterior deste agente nao esta no servidor":
        "a captura anterior deste agente n\u00e3o est\u00e1 no servidor",
    "a chave do agente mudou sem evento de criacao": "a chave do agente mudou sem evento de cria\u00e7\u00e3o",
    "resposta nao e um TimeStampResp": "resposta n\u00e3o \u00e9 um TimeStampResp",
    "nao conferida: o servidor nao tem a chave publica do agente, so a impressao digital":
        "n\u00e3o conferida: o servidor n\u00e3o tem a chave p\u00fablica do agente, s\u00f3 a impress\u00e3o digital",
    "Afericao do cenario de teste":
        "Aferi\u00e7\u00e3o do cen\u00e1rio de teste",
    "rede (trafego TCP/UDP/DNS)":
        "rede (tr\u00e1fego TCP/UDP/DNS)",
    "firewall (conexoes bloqueadas)":
        "firewall (conex\u00f5es bloqueadas)",
    "processos (zumbi, binario apagado, caminho gravavel)":
        "processos (zumbi, bin\u00e1rio apagado, caminho grav\u00e1vel)",
    "rootkit de kernel (modulo escondido)":
        "rootkit de kernel (m\u00f3dulo escondido)",
    "sysinspector_demo_hide.ko nao encontrado. Compile-o a partir de tools/rootkit_demo do "
    "codigo-fonte (make) para o kernel deste host e copie para %s, ou informe o caminho em "
    "SI_ROOTKIT_KO":
        "sysinspector_demo_hide.ko n\u00e3o encontrado. Compile-o a partir de tools/rootkit_demo do "
        "c\u00f3digo-fonte (make) para o kernel deste host e copie para %s, ou informe o caminho em "
        "SI_ROOTKIT_KO",
    "insmod falhou (Secure Boot? modulo ja carregado?)":
        "insmod falhou (Secure Boot? m\u00f3dulo j\u00e1 carregado?)",
    "Copiar a memoria antes de conter":
        "Copiar a mem\u00f3ria antes de conter",
    "%s com sinal de codigo em memoria (regiao gravavel e executavel, binario trocado em execucao, "
    "biblioteca fora de local confiavel ou processo oculto)":
        "%s com sinal de c\u00f3digo em mem\u00f3ria (regi\u00e3o grav\u00e1vel e execut\u00e1vel, "
        "bin\u00e1rio trocado em execu\u00e7\u00e3o, biblioteca fora de local confi\u00e1vel ou "
        "processo oculto)",
    "Antes de isolar o host, encerrar esses processos ou reiniciar, faca a aquisicao da memoria "
    "deles: o que esta so em memoria se perde com o processo. Em programas com compilacao em tempo "
    "de execucao (navegadores, Java, Node.js) a regiao gravavel e executavel pode ser normal; "
    "confira o processo de cada item.":
        "Antes de isolar o host, encerrar esses processos ou reiniciar, fa\u00e7a a aquisi\u00e7\u00e3o "
        "da mem\u00f3ria deles: o que est\u00e1 s\u00f3 em mem\u00f3ria se perde com o processo. Em "
        "programas com compila\u00e7\u00e3o em tempo de execu\u00e7\u00e3o (navegadores, Java, Node.js) "
        "a regi\u00e3o grav\u00e1vel e execut\u00e1vel pode ser normal; confira o processo de cada item.",
    "/etc/passwd ilegivel: %s":
        "/etc/passwd ileg\u00edvel: %s",
    "regiao":
        "regi\u00e3o",
    "mineracao":
        "minera\u00e7\u00e3o",
    "NAO DETECTADO":
        "N\u00c3O DETECTADO",
    "conteiner":
        "cont\u00eainer",
    "chave privada SSH de usuario":
        "chave privada SSH de usu\u00e1rio",
    'Isencao do systemd na troca para root':
        'Isen\xe7\xe3o do systemd na troca para root',
    'pid1: so enquanto roda o programa do PID 1':
        'pid1: s\xf3 enquanto roda o programa do PID 1',
    'none: nenhuma isencao':
        'none: nenhuma isen\xe7\xe3o',
    'commit_creds trocou o uid do processo. Acontece em todo sudo, su, programa setuid e '
    'servico que larga privilegio ao subir, e e a rotina do host. Por isso o sinal e so '
    'informativo: a troca para root sem sudo, su ou PAM entre os processos pais tem achado '
    'proprio (processo root sem mediador).':
        'commit_creds trocou o uid do processo. Acontece em todo sudo, su, programa setuid e servi\xe7o que larga privil\xe9gio ao subir, e \xe9 a rotina do host. Por isso o sinal \xe9 s\xf3 informativo: a troca para root sem sudo, su ou PAM entre os processos pais t\xeam achado pr\xf3prio (processo root sem mediador).',
    'Rodando via sudo. Rotina de elevacao administrativa por si so; o que pede atencao e a '
    'troca de uid sem sudo, su ou PAM entre os processos pais, que tem achado proprio '
    '(processo root sem mediador).':
        'Rodando via sudo. Rotina de eleva\xe7\xe3o administrativa por si s\xf3; o que pede aten\xe7\xe3o \xe9 a '
        'troca de uid sem sudo, su ou PAM entre os processos pais, que tem achado pr\xf3prio '
        '(processo root sem mediador).',
    "DIFERE do modulo na memoria (srcversion): o arquivo em disco nao e o que esta carregado":
        "DIFERE do m\u00f3dulo na mem\u00f3ria (srcversion): o arquivo em disco n\u00e3o \u00e9 o que est\u00e1 carregado",
    "gravacao %s ms (%s)":
        "grava\u00e7\u00e3o %s ms (%s)",
    "Tempo medio de resposta durante a captura e numero de operacoes":
        "Tempo m\u00e9dio de resposta durante a captura e n\u00famero de opera\u00e7\u00f5es",
    "Processos parados a espera de um programa que inspeciona os arquivos abertos":
        "Processos parados \u00e0 espera de um programa que inspeciona os arquivos abertos",
    "Programa executado so da memoria, sem arquivo em disco":
        "Programa executado s\u00f3 da mem\u00f3ria, sem arquivo em disco",
    "Memoria de um programa que cresce entre capturas ate ele ser reiniciado":
        "Mem\u00f3ria de um programa que cresce entre capturas at\u00e9 ele ser reiniciado",
    "Copia do executavel e da memoria do processo":
        "C\u00f3pia do execut\u00e1vel e da mem\u00f3ria do processo",
    "o nome mostrado e falso: so o executavel diz o que esta rodando":
        "o nome mostrado \u00e9 falso: s\u00f3 o execut\u00e1vel diz o que est\u00e1 rodando",
    "Copia de /proc/<pid>/exe e da memoria do processo":
        "C\u00f3pia de /proc/<pid>/exe e da mem\u00f3ria do processo",
    "nao ha arquivo em disco: a copia se perde com o fim do processo":
        "n\u00e3o h\u00e1 arquivo em disco: a c\u00f3pia se perde com o fim do processo",
    "Teto da cadeia atingido: o achado novo desta captura nao disparou outra.":
        "Teto da cadeia atingido: o achado novo desta captura n\u00e3o disparou outra.",
    "processo virou root sem sudo, su ou servico conhecido":
        "processo virou root sem sudo, su ou servi\u00e7o conhecido",
    "kexec_load (troca do kernel em execucao)":
        "kexec_load (troca do kernel em execu\u00e7\u00e3o)",
    "modulo de kernel carregado":
        "m\u00f3dulo de kernel carregado",
    "conexao de saida":
        "conex\u00e3o de sa\u00edda",
    "conexao aceita":
        "conex\u00e3o aceita",
    "O cenario de teste (%s) terminou ha %s s: o agente o viu de %s a %s (%s). Artefatos que ele "
    "deixou ainda podem aparecer nesta captura.":
        "O cen\u00e1rio de teste (%s) terminou h\u00e1 %s s: o agente o viu de %s a %s (%s). Artefatos "
        "que ele deixou ainda podem aparecer nesta captura.",
    "O numero cobre este processo E todos os descendentes dele.":
        "O n\u00famero cobre este processo E todos os descendentes dele.",
    "Por isso o badge do pai pode ser maior que a soma visivel dos filhos que estao expandidos: os "
    "que ainda nao foram abertos tambem entram na conta.":
        "Por isso o badge do pai pode ser maior que a soma vis\u00edvel dos filhos que est\u00e3o "
        "expandidos: os que ainda n\u00e3o foram abertos tamb\u00e9m entram na conta.",
    "(pela tecnica-mae)":
        "(pela t\u00e9cnica-m\u00e3e)",
    "%d registro(s) alem dos %d exibidos":
        "%d registro(s) al\u00e9m dos %d exibidos",
    "%d registro(s) acima do teto do agente, contados e nao guardados":
        "%d registro(s) acima do teto do agente, contados e n\u00e3o guardados",
    "%d arquivo(s) temporario(s) do banco do servidor sys-inspector desta maquina, contados e nao "
    "listados":
        "%d arquivo(s) tempor\u00e1rio(s) do banco do servidor sys-inspector desta m\u00e1quina, contados "
        "e n\u00e3o listados",
    "token cobre o digest %s, genTime %s; assinatura da TSA nao conferida (sem ca_cert)":
        "token cobre o digest %s, genTime %s; assinatura da TSA n\u00e3o conferida (sem ca_cert)",
    "token cobre o digest %s, genTime %s; assinatura da TSA nao conferida (sem openssl)":
        "token cobre o digest %s, genTime %s; assinatura da TSA n\u00e3o conferida (sem openssl)",
    "o token nao cobre o registro desta captura":
        "o token n\u00e3o cobre o registro desta captura",
    "token ilegivel: %s":
        "token ileg\u00edvel: %s",
    "carimbo nao obtido: %s":
        "carimbo n\u00e3o obtido: %s",
    'entender o que se defende: engenharia de seguranca e analise de vulnerabilidade, ameaca e risco dos sistemas':
        'entender o que se defende: engenharia de seguran\xe7a e an\xe1lise de vulnerabilidade, amea\xe7a e risco dos sistemas',
    'manter e documentar a historia cronologica do vestigio':
        'manter e documentar a hist\xf3ria cronol\xf3gica do vest\xedgio',
    'criar barreiras logicas ou fisicas que reduzem as chances de novos acessos':
        'criar barreiras l\xf3gicas ou f\xedsicas que reduzem as chances de novos acessos',
    '%s: %d achado(s) na ultima captura':
        '%s: %d achado(s) na \xfaltima captura',
    'remover o adversario da rede ou do sistema':
        'remover o advers\xe1rio da rede ou do sistema',
    'identificar acesso do adversario ou atividade nao autorizada':
        'identificar acesso do advers\xe1rio ou atividade n\xe3o autorizada',
    'CPU media':
        'CPU m\xe9dia',
    ': conteudo de %s, %s, SHA-256 %s. %s':
        ': conte\xfado de %s, %s, SHA-256 %s. %s',
    "na fila: %s; a mais antiga ha %s":
        "na fila: %s; a mais antiga h\xe1 %s",
    "%d captura(s) perdida(s) no agente antes da entrega. O registro assinado chegou e o elo "
    "confere; o conteudo nao existe mais.":
        "%d captura(s) perdida(s) no agente antes da entrega. O registro assinado chegou e o elo "
        "confere; o conte\xfado n\xe3o existe mais.",
    "A captura foi perdida no agente antes da entrega: o conteudo nunca chegou. O registro "
    "assinado e o resumo dos achados estao na cadeia de custodia.":
        "A captura foi perdida no agente antes da entrega: o conte\xfado nunca chegou. O "
        "registro assinado e o resumo dos achados est\xe3o na cadeia de cust\xf3dia.",
    "perdida no agente: teto de capturas da versao 2.0.3 ou anterior":
        "perdida no agente: teto de capturas da vers\xe3o 2.0.3 ou anterior",
    "Captura mais antiga a entregar, ha":
        "Captura mais antiga a entregar, h\xe1",
    # [AUD-228] Accented forms and Portuguese labels for English words.
    "Taticas":
        "T\u00e1ticas",
    "A ferramenta olhou e nao havia valor. A ausencia aqui e uma observacao, e nao uma falha de captura.":
        'A ferramenta olhou e n\xe3o havia valor. A aus\xeancia aqui \xe9 uma observa\xe7\xe3o, e n\xe3o uma '
        'falha de captura.',
    "So variaveis de uma lista fechada (LD_PRELOAD, LD_AUDIT, PYTHONPATH e semelhantes); o resto do ambiente nao e lido.":
        'S\xf3 vari\xe1veis de uma lista fechada (LD_PRELOAD, LD_AUDIT, PYTHONPATH e semelhantes); o resto do '
        'ambiente n\xe3o \xe9 lido.',
    "Namespaces em que o processo difere do PID %d. Servico com PrivateTmp e conteiner divergem por construcao; ler junto do contexto.":
        "Namespaces em que o processo difere do PID %d. Servico com PrivateTmp e cont\u00eainer divergem por construcao; ler junto do contexto.",
    "Detalhe deste processo omitido nesta visualizacao, que mostra so o detalhe dos processos com sinal. Use 'Detalhe de todos os processos' na barra do relatorio. O arquivo baixado traz sempre o detalhe completo.":
        "Detalhe deste processo omitido nesta visualizacao, que mostra s\u00f3 o detalhe dos processos com sinal. Use 'Detalhe de todos os processos' na barra do relat\u00f3rio. O arquivo baixado traz sempre o detalhe completo.",
    "nao capturado":
        "n\u00e3o capturado",
    "Demais sinais: %d sem disparo (a sonda olhou e nao havia)":
        "Demais sinais: %d sem disparo (a sonda olhou e n\u00e3o havia)",
    "nenhum motivo de seguranca disparou para este processo nesta captura":
        "nenhum motivo de seguran\u00e7a disparou para este processo nesta captura",
    "Baixar o relatorio desta captura como arquivo, para anexar. Vem sempre completo.":
        "Baixar o relat\u00f3rio desta captura como arquivo, para anexar. Vem sempre completo.",
    "A linha de comando aponta para /tmp, /dev/shm ou /var/tmp. Software instalado nao roda de la; e o local escolhido justamente por ser gravavel por qualquer um. Cobre tambem biblioteca carregada de diretorio nao confiavel (mesmo badge, dois caminhos de deteccao: linha de comando e mapas de memoria).":
        'A linha de comando aponta para /tmp, /dev/shm ou /var/tmp. Software instalado n\xe3o roda de la; \xe9 '
        'o local escolhido justamente por ser grav\xe1vel por qualquer um. Cobre tamb\xe9m biblioteca '
        'carregada de diret\xf3rio n\xe3o confi\xe1vel (mesmo badge, dois caminhos de detec\xe7\xe3o: linha de '
        'comando e mapas de mem\xf3ria).',
    "Custodia: o que foi preservado do artefato para a pericia. A aquisicao e DIRIGIDA (D-%d): hash, metadado e um recorte pequeno, o suficiente para identificar e direcionar. A massa que PROVA e trabalho de analise aprofundada, fora do host.":
        'Cust\xf3dia: o que foi preservado do artefato para a per\xedcia. A aquisi\xe7\xe3o \xe9 DIRIGIDA (D-%d): hash, metadado e um recorte pequeno, o suficiente para identificar e direcionar. A massa que PROVA \xe9 trabalho de an\xe1lise aprofundada, fora do host.',
    "Custodia":
        "Cust\u00f3dia",
    "O achado nao aponta processo.":
        "O achado n\u00e3o aponta processo.",
    "Sem processo, nao ha pacote em uso a cruzar.":
        "Sem processo, n\u00e3o ha pacote em uso a cruzar.",
    "Acao recomendada":
        "A\u00e7\u00e3o recomendada",
    "Antes de agir, o que a acao destroi":
        "Antes de agir, o que a a\u00e7\u00e3o destr\u00f3i",
    "local (nao IP)":
        "local (n\u00e3o IP)",
    "Cruzar o horario da carga com o log de autenticacao e com o historico de comandos: quem estava no host naquele minuto.":
        "Cruzar o horario da carga com o log de autenticacao e com o hist\u00f3rico de comandos: quem estava no host naquele minuto.",
    "Resposta (D%dFEND) e controles que mitigam a tecnica T%d.%d":
        "Resposta (D%dFEND) e controles que mitigam a t\u00e9cnica T%d.%d",
    "Descricao da tecnica T%d.%d":
        "Descricao da t\u00e9cnica T%d.%d",
    "nao avaliado: base nao guardada no servidor":
        "n\u00e3o avaliado: base n\u00e3o guardada no servidor",
    "O modulo entrou no kernel %d segundos apos o boot. Carga fora do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS), e por isso sozinha nao acusa nada. Ela importa por ser o PRIMEIRO passo obrigatorio de todo rootkit de modulo: nao existe rootkit de kernel que nao tenha sido carregado em algum momento. Pertence a um pacote instalado, o que e a explicacao legitima mais comum.":
        'O m\xf3dulo entrou no kernel %d segundos ap\xf3s o boot. Carga fora do boot \xe9 rotina em muitos '
        'casos (automontagem de m\xeddia, sistema de arquivos usado pela primeira vez, DKMS), e por isso '
        'sozinha n\xe3o acusa nada. Ela importa por ser o PRIMEIRO passo obrigat\xf3rio de todo rootkit de '
        'm\xf3dulo: n\xe3o existe rootkit de kernel que n\xe3o tenha sido carregado em algum momento. Pertence '
        'a um pacote instalado, o que \xe9 a explica\xe7\xe3o leg\xedtima mais comum.',
    "Critical: %d achado(s) na ultima captura":
        "Critical: %d achado(s) na \u00faltima captura",
    "Ultima vez que este AGENTE falou com o servidor":
        "\u00daltima vez que este AGENTE falou com o servidor",
    "Abrir o relatorio deste agente":
        "Abrir o relat\u00f3rio deste agente",
    "Capturas anteriores deste agente e comparacao entre duas: mostra o que mudou de uma para a outra":
        "Capturas anteriores deste agente e compara\u00e7\u00e3o entre duas: mostra o que mudou de uma para a outra",
    "Solicitar captura agora. Entra na fila e o agente executa no proximo check-in (ate ~%d ciclo); a captura leva o tempo configurado (capture_duration)":
        "Solicitar captura agora. Entra na fila e o agente executa no pr\u00f3ximo check-in (at\u00e9 ~%d ciclo); a captura leva o tempo configurado (capture_duration)",
    "APENAS LAB: gera cenario de teste, ESPERA ficar pronto e captura em seguida. Entra na fila; o agente executa no proximo check-in":
        "APENAS LAB: gera cen\u00e1rio de teste, ESPERA ficar pronto e captura em seguida. Entra na fila; o agente executa no pr\u00f3ximo check-in",
    "Avaliar a conformidade com o OpenSCAP (perfil padrao do servidor). Entra na fila; o agente executa no proximo check-in. Exige oscap e o conteudo SCAP no host; o resultado sai na tela Conformidade":
        "Avaliar a conformidade com o OpenSCAP (perfil padr\u00e3o do servidor). Entra na fila; o agente executa no pr\u00f3ximo check-in. Exige oscap e o conte\u00fado SCAP no host; o resultado sai na tela Conformidade",
    "Fila de comandos: %d pedido(s) aguardando este agente perguntar. Clique para ver, cancelar ou limpar. Nao confundir com a fila de ingestao (capturas), na tela Fila.":
        "Fila de comandos: %d pedido(s) aguardando este agente perguntar. Clique para ver, cancelar ou limpar. N\u00e3o confundir com a fila de ingest\u00e3o (capturas), na tela Fila.",
    "APENAS LAB: executa o cenario de teste, que planta artefatos conhecidos para aferir a deteccao.":
        "APENAS LAB: executa o cen\u00e1rio de teste, que planta artefatos conhecidos para aferir a detec\u00e7\u00e3o.",
    "Relatorio mais recente deste agente":
        "Relat\u00f3rio mais recente deste agente",
    "Segundos desde o ultimo contato do agente.":
        "Segundos desde o \u00faltimo contato do agente.",
    "Dominio resolvido pelo processo, capturado no proprio pacote. Puro registro por enquanto; e o insumo da analise de periodicidade de beaconing (regra futura, ainda nao implementada).":
        'Dom\xednio resolvido pelo processo, capturado no pr\xf3prio pacote. Puro registro por enquanto; \xe9 '
        'o insumo da an\xe1lise de periodicidade de beaconing (regra futura, ainda n\xe3o implementada).',
    "A propria ferramenta de seguranca do host. Aparece para explicar o que esta observando o sistema, nao como suspeita.":
        'A pr\xf3pria ferramenta de seguran\xe7a do host. Aparece para explicar o que est\xe1 observando o '
        'sistema, n\xe3o como suspeita.',
    "O achado nao cita tecnica ATT&CK.":
        "O achado n\u00e3o cita t\u00e9cnica ATT&CK.",
    "Medium: %d achado(s) na ultima captura":
        "Medium: %d achado(s) na \u00faltima captura",
    "High: %d achado(s) na ultima captura":
        "High: %d achado(s) na \u00faltima captura",
    "Confianca (provavel): forte indicio, coerente, mas nao confirmado":
        "Confianca (provavel): forte indicio, coerente, mas n\u00e3o confirmado",
    "Quantos achados citam esta tecnica":
        "Quantos achados citam esta t\u00e9cnica",
    "Resposta (D%dFEND) e controles que mitigam esta tecnica":
        "Resposta (D%dFEND) e controles que mitigam esta t\u00e9cnica",
    "Controles e resposta: D%dFEND: nao avaliado; do NIST SP %d-%d: nao avaliado; CIS: nao avaliado.":
        "Controles e resposta: D%dFEND: n\u00e3o avaliado; do NIST SP %d-%d: n\u00e3o avaliado; CIS: n\u00e3o avaliado.",
    "Descricao da tecnica na aba ATT&CK":
        "Descricao da t\u00e9cnica na aba ATT&CK",
    "nao avaliado: depende do SP %d-%d e do NIST OLIR":
        "n\u00e3o avaliado: depende do SP %d-%d e do NIST OLIR",
    "Rotulo sem representacao visual definida: o coletor sinalizou algo que esta tela ainda nao sabe desenhar":
        "Rotulo sem representacao visual definida: o coletor sinalizou algo que esta tela ainda n\u00e3o sabe desenhar",
    "nao avaliado":
        "n\u00e3o avaliado",
    "%d-%d: nao avaliado":
        "%d-%d: n\u00e3o avaliado",
    "CIS: nao avaliado":
        "CIS: n\u00e3o avaliado",
    "CSF %d.%d: nao avaliado":
        "CSF %d.%d: n\u00e3o avaliado",
    "O executavel sumiu do disco com o processo vivo. Apagar a amostra apos executar e tecnica corrente para impedir analise (ATT&CK T%d.%d).":
        'O execut\xe1vel sumiu do disco com o processo vivo. Apagar a amostra ap\xf3s executar e t\xe9cnica '
        'corrente para impedir an\xe1lise (ATT&CK T%d.%d).',
    "mount() executado por este processo. Volume normal e alto (systemd, autofs, runtime de conteiner, automontagem de midia). O que muda a leitura e a companhia: montagem com MS_BIND logo depois de uma troca de namespace e a forma corrente de trazer um caminho do host para dentro de um conteiner.":
        'mount() executado por este processo. Volume normal \xe9 alto (systemd, autofs, runtime de '
        'cont\xeainer, automontagem de m\xeddia). O que muda a leitura \xe9 a companhia: montagem com MS_BIND '
        'logo depois de uma troca de namespace \xe9 a forma corrente de trazer um caminho do host para dentro '
        'de um cont\xeainer.',
    "pivot_root substitui a raiz que o processo enxerga. Fora de um runtime de conteiner iniciando um conteiner, e o passo que transforma uma troca de namespace em acesso efetivo a outra arvore de arquivos, e e a segunda metade de uma fuga de conteiner: a primeira (setns/unshare) ja tem sinal proprio, e as duas no mesmo processo descrevem a fuga inteira.":
        'pivot_root substitui a raiz que o processo enxerga. Fora de um runtime de cont\xeainer iniciando um '
        'cont\xeainer, \xe9 o passo que transforma uma troca de namespace em acesso efetivo a outra \xe1rvore '
        'de arquivos, e \xe9 a segunda metade de uma fuga de cont\xeainer: a primeira (setns/unshare) j\xe1 '
        'tem sinal pr\xf3prio, e as duas no mesmo processo descrevem a fuga inteira.',
    "abrir o relatorio do host":
        "abrir o relat\u00f3rio do host",
    "inet_csk_accept: alguem do lado de fora se conectou a este processo. Rotina de servidor; util para saber quem entrou em processo que nao deveria aceitar conexao nenhuma.":
        "inet_csk_accept: alguem do lado de fora se conectou a este processo. Rotina de servidor; util para saber quem entrou em processo que n\u00e3o deveria aceitar conexao nenhuma.",
    "ptrace ou process_vm_readv contra outro PID. Tecnica corrente de dump de credencial em memoria e de injecao de codigo em processo alheio.":
        "ptrace ou process_vm_readv contra outro PID. T\u00e9cnica corrente de dump de credencial em memoria e de injecao de codigo em processo alheio.",
    "vfs_unlink. Volume normal e alto (rm, gerenciador de pacote); o julgamento fino sobre padrao anti-forense fica para a regra que cruza com o restante do comportamento do processo.":
        'vfs_unlink. Volume normal \xe9 alto (rm, gerenciador de pacote); o julgamento fino sobre padr\xe3o '
        'anti-forense fica para a regra que cruza com o restante do comportamento do processo.',
    "o que esta ferramenta NAO conclui, e quem conclui":
        "o que esta ferramenta N\u00c3O conclui, e quem conclui",
    "Filtra a aba Findings para os %d achado(s) que citam esta tecnica":
        "Filtra a aba Findings para os %d achado(s) que citam esta t\u00e9cnica",
    "Os achados desta tecnica sao sobre arquivo, conta ou kernel, e nao sobre um processo":
        "Os achados desta t\u00e9cnica sao sobre arquivo, conta ou kernel, e n\u00e3o sobre um processo",
    "nao guardada no servidor (--controles-baixar).":
        "n\u00e3o guardada no servidor (--controles-baixar).",
    "sem tecnica ATT&CK":
        "sem t\u00e9cnica ATT&CK",
    "Chamada a bpf() por um processo que nao e o proprio coletor. E a mesma capacidade usada por rootkits modernos de eBPF; raro em processo comum.":
        'Chamada a bpf() por um processo que n\xe3o \xe9 o pr\xf3prio coletor. \xc9 a mesma capacidade usada '
        'por rootkits modernos de eBPF; raro em processo comum.',
    "Nome do servidor declarado em claro pelo proprio ClientHello, no socket da conexao. Alcanca o que o DNS nao alcanca: destino resolvido por cache, endereco fixo sem consulta, ou resolucao por DoH. Puro registro, como o DNS: o valor esta em cruzar o nome com listas de ameaca e em amarrar o nome ao fluxo que de fato aconteceu, e nao a uma consulta feita ao lado dele.":
        'Nome do servidor declarado em claro pelo pr\xf3prio ClientHello, no socket da conex\xe3o. Alcan\xe7a o que o DNS n\xe3o alcan\xe7a: destino resolvido por cache, endere\xe7o fixo sem consulta, ou resolu\xe7\xe3o por DoH. Puro registro, como o DNS: o valor est\xe1 em cruzar o nome com listas de amea\xe7a e em amarrar o nome ao fluxo que de fato aconteceu, e n\xe3o a uma consulta feita ao lado dele.',
    "Apagar, mover ou editar o arquivo destroi o inode e as datas (mtime, ctime), que sustentam a linha do tempo. Copiar com hash e metadados antes.":
        "Apagar, mover ou editar o arquivo destr\u00f3i o inode e as datas (mtime, ctime), que sustentam a linha do tempo. Copiar com hash e metadados antes.",
    "Fila de ingestao por estado.":
        "Fila de ingest\u00e3o por estado.",
    "Low: %d achado(s) na ultima captura":
        "Low: %d achado(s) na \u00faltima captura",
    "cenario de teste foi concluido as %d-%d-%d %d:%d:%d (ha %dh %dm). Nada em execucao agora.":
        "cen\u00e1rio de teste foi conclu\u00eddo \u00e0s %d-%d-%d %d:%d:%d (h\u00e1 %dh %dm). Nada em execu\u00e7\u00e3o agora.",
    "Nao remover o arquivo antes de preservar a biblioteca: ela e a amostra. Remover /etc/ld.so.preload tambem NAO desmapeia a biblioteca dos processos que ja estao rodando, que continuam com ela em memoria ate reiniciarem.":
        'N\xe3o remover o arquivo antes de preservar a biblioteca: ela \xe9 a amostra. Remover /etc/ld.so.preload tamb\xe9m N\xc3O desmapeia a biblioteca dos processos que j\xe1 est\xe3o rodando, que continuam com ela em mem\xf3ria at\xe9 reiniciarem.',
    "O coletor nao declarou a confianca deste achado":
        "O coletor n\u00e3o declarou a confianca deste achado",
    "confianca nao informada":
        "confianca n\u00e3o informada",
    "o intervalo desde a captura anterior foi bem maior que o tipico recente do host (agente parado, host desligado ou entrega interrompida); quando a cadencia muda, como ao passar ao modo ocioso, so as primeiras capturas da cadencia nova sao marcadas. Achados Baixos variam com a atividade normal e nao disparam nenhuma destas marcas.":
        'o intervalo desde a captura anterior foi bem maior que o t\xedpico recente do host (agente parado, host desligado ou entrega interrompida); quando a cad\xeancia muda, como ao passar ao modo ocioso, s\xf3 as primeiras capturas da cad\xeancia nova s\xe3o marcadas. Achados Baixos variam com a atividade normal e n\xe3o disparam nenhuma destas marcas.',
    "Achados da ultima captura, por severidade":
        "Achados da \u00faltima captura, por severidade",
    "Momento da ultima captura recebida, hora local e UTC":
        "Momento da \u00faltima captura recebida, hora local e UTC",
    "AGENDADOR: proxima captura esperada, a partir do ciclo do agente (capture_duration + interval). O agente captura sozinho nessa cadencia; o icone de captura na acao pede uma captura agora, fora do ciclo.":
        "AGENDADOR: pr\u00f3xima captura esperada, a partir do ciclo do agente (capture_duration + interval). O agente captura sozinho nessa cadencia; o icone de captura na a\u00e7\u00e3o pede uma captura agora, fora do ciclo.",
    "Estado do AGENTE, nao do host: verde = falou com o servidor dentro do intervalo esperado; vermelho = passou de dois ciclos sem falar":
        "Estado do AGENTE, n\u00e3o do host: verde = falou com o servidor dentro do intervalo esperado; vermelho = passou de dois ciclos sem falar",
    "Abrir relatorio, historico, pedir captura agora, cenario de teste (lab), reiniciar":
        "Abrir relat\u00f3rio, hist\u00f3rico, pedir captura agora, cen\u00e1rio de teste (lab), reiniciar",
    "Momento em que o agente capturou estes dados. O relatorio descreve o host NAQUELE instante, e nao agora. Coletado pelo servidor em %d-%d-%d %d:%d:%d (atraso de %ds).":
        "Momento em que o agente capturou estes dados. O relat\u00f3rio descreve o host NAQUELE instante, e n\u00e3o agora. Coletado pelo servidor em %d-%d-%d %d:%d:%d (atraso de %ds).",
    "Captura anterior, mais antiga que esta (cenario de teste)":
        "Captura anterior, mais antiga que esta (cen\u00e1rio de teste)",
    "Captura feita logo depois de o chaos_maker montar o cenario de teste. Os achados desta captura foram PLANTADOS de proposito no laboratorio.":
        "Captura feita logo depois de o chaos_maker montar o cen\u00e1rio de teste. Os achados desta captura foram PLANTADOS de proposito no laborat\u00f3rio.",
    "Baixar este relatorio como arquivo, para anexar. Vem sempre completo e identico ao que esta na tela, sem a barra de navegacao.":
        'Baixar este relat\xf3rio como arquivo, para anexar. Vem sempre completo e id\xeantico ao que est\xe1 '
        'na tela, sem a barra de navega\xe7\xe3o.',
    "Capturas anteriores deste agente e comparacao entre duas":
        "Capturas anteriores deste agente e compara\u00e7\u00e3o entre duas",
    "Por padrao a tela traz so o detalhe dos processos com sinal, para o relatorio grande abrir rapido. O arquivo baixado e sempre completo.":
        'Por padr\xe3o a tela traz s\xf3 o detalhe dos processos com sinal, para o relat\xf3rio grande abrir '
        'r\xe1pido. O arquivo baixado \xe9 sempre completo.',
    "Fato tecnico, resposta e custodia desta captura, ligados entre si (nova aba)":
        "Fato tecnico, resposta e cust\u00f3dia desta captura, ligados entre si (nova aba)",
    "Solicitar captura agora: entra na fila, o agente executa no proximo check-in (ate ~%d ciclo)":
        "Solicitar captura agora: entra na fila, o agente executa no pr\u00f3ximo check-in (at\u00e9 ~%d ciclo)",
    "APENAS LAB: cenario de teste por %ds, depois captura":
        "APENAS LAB: cen\u00e1rio de teste por %ds, depois captura",
    "Conformidade pelo OpenSCAP: rodadas, deriva entre elas e pedido de avaliacao por perfil":
        "Conformidade pelo OpenSCAP: rodadas, deriva entre elas e pedido de avalia\u00e7\u00e3o por perfil",
    "relogio do host conferido (desvio abaixo de %d s)":
        "rel\u00f3gio do host conferido (desvio abaixo de %d s)",
    "Nome qualificado. Vazio significa que 'hostname -f' nao resolve neste host, o que e comum e legitimo.":
        "Nome qualificado. Vazio significa que 'hostname -f' n\xe3o resolve neste host, o que \xe9 comum e "
        'leg\xedtimo.',
    "Identificador estavel da origem da captura: hostname e endereco mudam, este nao.":
        "Identificador estavel da origem da captura: hostname e endereco mudam, este n\u00e3o.",
    "Esta captura foi feita com o cenario de teste (chaos_maker) em execucao, PID %d, %d, %d. Os achados podem misturar artefatos plantados pelo teste com o que mais acontecia no host; o relatorio nao separa uns dos outros.":
        "Esta captura foi feita com o cen\u00e1rio de teste (chaos_maker) em execucao, PID %d, %d, %d. Os achados podem misturar artefatos plantados pelo teste com o que mais acontecia no host; o relat\u00f3rio n\u00e3o separa uns dos outros.",
    "Pode ser so problema de infraestrutura (link instavel, MTU errado). Tambem e a assinatura de C%d mal configurado ou de exfiltracao para um destino que bloqueia/reseta a conexao repetidamente. O badge do pai pode ser MAIOR que a soma dos filhos visiveis: ele conta a subarvore inteira, inclusive os ramos ainda nao expandidos. O painel de detalhe mostra as duas leituras, deste processo e com os descendentes.":
        'Pode ser s\xf3 problema de infraestrutura (link inst\xe1vel, MTU errado). Tamb\xe9m \xe9 a assinatura de C%d mal configurado ou de exfiltra\xe7\xe3o para um destino que bloqueia/reseta a conex\xe3o repetidamente. O badge do pai pode ser MAIOR que a soma dos filhos vis\xedveis: ele conta a sub\xe1rvore inteira, inclusive os ramos ainda n\xe3o expandidos. O painel de detalhe mostra as duas leituras, deste processo e com os descendentes.',
    "Sessao SSH ativa: de entrada (o processo sshd da sessao) ou de saida (o cliente ssh). O servico sshd que apenas escuta, o ssh-agent e o ssh-keygen nao acendem. Rotina de administracao remota; o valor forense esta em cruzar QUEM entrou (loginuid) e QUANDO com o log de autenticacao do host, nao no badge isolado.":
        'Sess\xe3o SSH ativa: de entrada (o processo sshd da sess\xe3o) ou de sa\xedda (o cliente ssh). O '
        'servi\xe7o sshd que apenas escuta, o ssh-agent e o ssh-keygen n\xe3o acendem. Rotina de '
        'administra\xe7\xe3o remota; o valor forense est\xe1 em cruzar QUEM entrou (loginuid) e QUANDO com o '
        'log de autentica\xe7\xe3o do host, n\xe3o no badge isolado.',
    "Processo congelado aguardando decisao de um EDR/AV via fanotify (o kernel PAUSA o processo ate o inspector responder). Congelamento prolongado pode ser o proprio EDR travado, ou um ataque de negacao de servico contra ele: o incidente pode estar no inspector, nao no alvo.":
        "Processo congelado aguardando decisao de um EDR/AV via fanotify (o kernel PAUSA o processo at\u00e9 o inspector responder). Congelamento prolongado pode ser o proprio EDR travado, ou um ataque de negacao de servico contra ele: o incidente pode estar no inspector, n\u00e3o no alvo.",
    "Processo dentro de um conteiner (identificado pelo cgroup). Isola do host, mas tambem e o ponto de partida de toda fuga de conteiner: o proximo passo a checar e o badge NS_CHANGE (setns/unshare) no mesmo processo ou nos descendentes dele.":
        'Processo dentro de um cont\xeainer (identificado pelo cgroup). Isola do host, mas tamb\xe9m \xe9 o '
        'ponto de partida de toda fuga de cont\xeainer: o pr\xf3ximo passo a checar e o badge NS_CHANGE '
        '(setns/unshare) no mesmo processo ou nos descendentes dele.',
    "Clique num icone da barra de Filters para isolar so os processos com aquele sinal. Esta lista e a mesma fonte que desenha os icones (src/core/badges.py): nunca fica desatualizada em relacao aos botoes ao lado.":
        'Clique num \xedcone da barra de Filters para isolar s\xf3 os processos com aquele sinal. Esta lista '
        '\xe9 a mesma fonte que desenha os \xedcones (src/core/badges.py): nunca fica desatualizada em '
        'rela\xe7\xe3o aos bot\xf5es ao lado.',
    "A linha de comando aponta para /tmp, /dev/shm ou /var/tmp. Software instalado nao roda de la; e o local escolhido justamente por ser gravavel por qualquer um.":
        'A linha de comando aponta para /tmp, /dev/shm ou /var/tmp. Software instalado n\xe3o roda de la; \xe9 '
        'o local escolhido justamente por ser grav\xe1vel por qualquer um.',
    "Retransmissoes ou descartes TCP no processo. Indica problema de rede ou destino que nao responde; sozinho nao e indicio de seguranca.":
        'Retransmiss\xf5es ou descartes TCP no processo. Indica problema de rede ou destino que n\xe3o '
        'responde; sozinho n\xe3o \xe9 ind\xedcio de seguran\xe7a.',
    "Cada bit e um sinal observado. O VALOR somado nao mede gravidade: o nivel exibido vem dos sinais presentes, e sobe um degrau quando dois ou mais de peso coincidem.":
        "Cada bit \u00e9 um sinal observado. O VALOR somado n\u00e3o mede gravidade: o nivel exibido vem dos sinais presentes, e sobe um degrau quando dois ou mais de peso coincidem.",
    "Fora da janela (modo hibrido): %d evento(s) de seguranca, %d com gatilho, de %d-%d-%d %d:%d:%d a %d-%d-%d %d:%d:%d.":
        "Fora da janela (modo hibrido): %d evento(s) de seguran\u00e7a, %d com gatilho, de %d-%d-%d %d:%d:%d a %d-%d-%d %d:%d:%d.",
    "Custodia desta captura: sem problema na conferencia":
        "Cust\u00f3dia desta captura: sem problema na confer\u00eancia",
    "%d nao concluido(s)":
        "%d n\u00e3o concluido(s)",
    "a ausencia de achado deles NAO significa nada encontrado.":
        "a ausencia de achado deles N\u00c3O significa nada encontrado.",
    "deteccao yara_arquivos v%d.%d: nao executado (desligado (forensics.yara.enabled: false))":
        "detec\u00e7\u00e3o yara_arquivos v%d.%d: n\u00e3o executado (desligado (forensics.yara.enabled: false))",
    "o que foi encontrado, quao grave, QUEM encontrou (a fonte) e a evidencia bruta que sustenta a conclusao. Clique num achado para abrir a evidencia, a acao recomendada, a":
        "o que foi encontrado, quao grave, QUEM encontrou (a fonte) e a evidencia bruta que sustenta a conclusao. Clique num achado para abrir a evidencia, a a\u00e7\u00e3o recomendada, a",
    "custodia":
        "cust\u00f3dia",
    "inventario: referencia, sem acao":
        "inventario: refer\u00eancia, sem a\u00e7\u00e3o",
    "Quando o achado diz respeito a um processo, aparece 'Ver processo', que leva a ele na arvore. Isso acontece em dois casos: o achado nomeia o PID, ou o caminho que ele denuncia esta sendo executado por alguem. Se o processo ja nao estiver nesta captura, a tela diz isso: e resposta, nao falha.":
        "Quando o achado diz respeito a um processo, aparece 'Ver processo', que leva a ele na \xe1rvore. Isso "
        'acontece em dois casos: o achado nomeia o PID, ou o caminho que ele denuncia est\xe1 sendo executado '
        'por algu\xe9m. Se o processo j\xe1 n\xe3o estiver nesta captura, a tela diz isso: \xe9 resposta, n\xe3o '
        'falha.',
    "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, antes de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: e assim que um rootkit de espaco de usuario esconde arquivo, processo e conexao sem precisar entrar no kernel. Uso legitimo existe e e raro (instrumentacao, malloc alternativo). A biblioteca listada nao pertence a pacote nenhum.":
        'O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, '
        'antes de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: '
        '\xe9 assim que um rootkit de espa\xe7o de usu\xe1rio esconde arquivo, processo e conex\xe3o sem '
        'precisar entrar no kernel. Uso leg\xedtimo existe e \xe9 raro (instrumenta\xe7\xe3o, malloc '
        'alternativo). A biblioteca listada n\xe3o pertence a pacote nenhum.',
    "nao adquirido: aquisicao desligada na configuracao deste agente":
        "n\u00e3o adquirido: aquisicao desligada na configuracao deste agente",
    "Leva ao processo na arvore (PID %d). Se ele nao estiver nesta captura, a tela diz isso em vez de falhar em silencio.":
        "Leva ao processo na arvore (PID %d). Se ele n\u00e3o estiver nesta captura, a tela diz isso em vez de falhar em silencio.",
    "Desabilitar ou apagar a conta pode avisar o atacante (sessao derrubada, tarefa agendada falhando) e apaga o historico ligado a ela. Registrar sessoes abertas, chaves autorizadas e tarefas da conta antes.":
        "Desabilitar ou apagar a conta pode avisar o atacante (sessao derrubada, tarefa agendada falhando) e apaga o hist\u00f3rico ligado a ela. Registrar sessoes abertas, chaves autorizadas e tarefas da conta antes.",
    "Usuario dono do mecanismo (ex.: dono do authorized_keys).":
        "Usu\u00e1rio dono do mecanismo (ex.: dono do authorized_keys).",
    "Quantas chaves SSH aceitam login para este usuario.":
        "Quantas chaves SSH aceitam login para este usu\u00e1rio.",
    "MITRE ATT&CK e um catalogo publico de tecnicas de adversarios documentadas a partir de ataques observados. As tecnicas abaixo, na ordem do kill chain, sao as citadas pelos achados desta captura. As descricoes ficam locais, para o relatorio ser legivel offline.":
        'MITRE ATT&CK \xe9 um cat\xe1logo p\xfablico de t\xe9cnicas de advers\xe1rios documentadas a partir de '
        'ataques observados. As t\xe9cnicas abaixo, na ordem do kill chain, s\xe3o as citadas pelos achados '
        'desta captura. As descri\xe7\xf5es ficam locais, para o relat\xf3rio ser leg\xedvel offline.',
    "tecnicas de ataque":
        "t\u00e9cnicas de ataque",
    "As tecnicas abaixo sao as que os achados desta captura citam, apresentadas na":
        "As t\u00e9cnicas abaixo sao as que os achados desta captura citam, apresentadas na",
    "(das primeiras taticas as ultimas), para se ler como uma progressao e nao como etiquetas soltas. O numero e quantos achados citam cada uma.":
        '(das primeiras t\xe1ticas as \xfaltimas), para se ler como uma progress\xe3o e n\xe3o como etiquetas '
        'soltas. O n\xfamero \xe9 quantos achados citam cada uma.',
    "As descricoes ficam guardadas localmente, para o relatorio continuar legivel sem internet; o link leva ao MITRE para quem tiver conexao.":
        "As descricoes ficam guardadas localmente, para o relat\u00f3rio continuar legivel sem internet; o link leva ao MITRE para quem tiver conexao.",
    "Nome e tatica nos termos oficiais do MITRE ATT&CK for Enterprise; descricao curta em portugues, escrita para este relatorio a partir de":
        "Nome e tatica nos termos oficiais do MITRE ATT&CK for Enterprise; descricao curta em portugues, escrita para este relat\u00f3rio a partir de",
    "A versao do ATT&CK de cada verbete nao e registrada no catalogo local (src/core/attack.py).":
        'A vers\xe3o do ATT&CK de cada verbete n\xe3o \xe9 registrada no cat\xe1logo local (src/core/attack.py).',
    "%d tecnica(s)":
        "%d t\u00e9cnica(s)",
    "Cada coluna e uma tatica, na ordem do kill chain; cada quadrado e uma tecnica citada pelos achados. A cor da borda e a pior severidade entre esses achados":
        'Cada coluna \xe9 uma t\xe1tica, na ordem do kill chain; cada quadrado \xe9 uma t\xe9cnica citada '
        'pelos achados. A cor da borda \xe9 a pior severidade entre esses achados',
    "Leva aos processos (PID %d) apontados pelos achados desta tecnica":
        "Leva aos processos (PID %d) apontados pelos achados desta t\u00e9cnica",
    "Leva aos processos (PID %d,%d) apontados pelos achados desta tecnica":
        "Leva aos processos (PID %d,%d) apontados pelos achados desta t\u00e9cnica",
    "Mudar atributos do arquivo, como o flag imutavel, faz o artefato resistir a remocao e a inspecao; e tecnica comum de anti-forense e anti-remocao sobre o proprio arquivo.":
        'Mudar atributos do arquivo, como o flag imut\xe1vel, faz o artefato resistir \xe0 remo\xe7\xe3o e \xe0 inspe\xe7\xe3o; \xe9 t\xe9cnica comum de anti-forense e anti-remo\xe7\xe3o sobre o pr\xf3prio arquivo.',
    "Evidencia tecnica desta captura frente as normas de coleta e custodia: o que cada uma pede e o que a captura registrou. Nao e declaracao de conformidade juridica; os requisitos administrativos, fisicos e de procedimento humano ficam fora do que o agente mede.":
        'Evid\xeancia t\xe9cnica desta captura frente \xe0s normas de coleta e cust\xf3dia: o que cada uma pede e o que a captura registrou. N\xe3o \xe9 declara\xe7\xe3o de conformidade jur\xeddica; os requisitos administrativos, f\xedsicos e de procedimento humano ficam fora do que o agente mede.',
    "CPP, arts. %d-A a %d-F: Cadeia de custodia (Decreto-Lei %d.%d/%d, redacao da Lei %d.%d/%d) (texto oficial lido em %d-%d-%d)":
        "CPP, arts. %d-A a %d-F: Cadeia de cust\u00f3dia (Decreto-Lei %d.%d/%d, redacao da Lei %d.%d/%d) (texto oficial lido em %d-%d-%d)",
    "Instante da captura e desvio do relogio do host":
        "Instante da captura e desvio do rel\u00f3gio do host",
    "Integridade e cadeia de custodia da captura":
        "Integridade e cadeia de cust\u00f3dia da captura",
    "coletor(es) nao executado(s): deteccao yara_arquivos v%d.%d":
        "coletor(es) n\u00e3o executado(s): detec\u00e7\u00e3o yara_arquivos v%d.%d",
    "Registro do metodo: versao do coletor, caso e operador":
        "Registro do metodo: vers\u00e3o do coletor, caso e operador",
    "versao do coletor %d.%d.%d":
        "vers\u00e3o do coletor %d.%d.%d",
    "captura feita com o cenario de teste em execucao: o host foi alterado de proposito pelo teste":
        "captura feita com o cen\u00e1rio de teste em execucao: o host foi alterado de proposito pelo teste",
    "Para cada tecnica ATT&CK desta captura: a resposta (MITRE D%dFEND), os controles que a mitigam (NIST SP %d-%d e CIS Controls, pelos mapeamentos do Center for Threat-Informed Defense) e, pelos controles do %d-%d, as subcategorias do NIST CSF %d.%d e os itens da ISO/IEC %d:%d e do PCI DSS que o NIST liga a elas. Ligacao indireta: o controle mitiga a tecnica, o que nao diz que o host o atende. Situacao: nenhuma base de controles guardada no servidor (--controles-baixar).":
        "Para cada t\u00e9cnica ATT&CK desta captura: a resposta (MITRE D%dFEND), os controles que a mitigam (NIST SP %d-%d e CIS Controls, pelos mapeamentos do Center for Threat-Informed Defense) e, pelos controles do %d-%d, as subcategorias do NIST CSF %d.%d e os itens da ISO/IEC %d:%d e do PCI DSS que o NIST liga a elas. Liga\u00e7\u00e3o indireta: o controle mitiga a t\u00e9cnica, o que n\u00e3o diz que o host o atende. Situacao: nenhuma base de controles guardada no servidor (--controles-baixar).",
    "LGPD (Lei %d.%d/%d): referencia da ferramenta, quando o host trata dados pessoais":
        "LGPD (Lei %d.%d/%d): refer\u00eancia da ferramenta, quando o host trata dados pessoais",
    "Nao ha mapeamento publicado da LGPD a partir do ATT&CK; estes artigos sao a referencia da propria ferramenta, nao do legislador. Texto em":
        "N\u00e3o ha mapeamento publicado da LGPD a partir do ATT&CK; estes artigos sao a refer\u00eancia da propria ferramenta, n\u00e3o do legislador. Texto em",
    "medidas de seguranca, tecnicas e administrativas, aptas a proteger os dados pessoais de acessos nao autorizados":
        "medidas de seguran\u00e7a, t\u00e9cnicas e administrativas, aptas a proteger os dados pessoais de acessos n\u00e3o autorizados",
    "podman: o Amazon Linux %d nao publica o podman.":
        "podman: o Amazon Linux %d n\u00e3o publica o podman.",
    "yara: o Amazon Linux %d nao publica o python%d-yara.":
        "yara: o Amazon Linux %d n\u00e3o publica o python%d-yara.",
    "yara: python%d-yara ausente nos repositorios padrao do AlmaLinux; habilitar um repositorio que o publique antes de instalar.":
        "yara: python%d-yara ausente nos repositorios padr\u00e3o do AlmaLinux; habilitar um repositorio que o publique antes de instalar.",
    "yara: python%d-yara ausente nos repositorios padrao do Rocky; habilitar um repositorio que o publique antes de instalar.":
        "yara: python%d-yara ausente nos repositorios padr\u00e3o do Rocky; habilitar um repositorio que o publique antes de instalar.",
    "Cada linha e uma rodada do gerador de cenarios de teste, usada para provar que as deteccoes funcionam: o cenario sobe no agente, a captura e feita com ele de pe, e o relatorio dessa captura traz a afericao (o que foi gerado contra o que foi detectado).":
        'Cada linha \xe9 uma rodada do gerador de cen\xe1rios de teste, usada para provar que as detec\xe7\xf5es funcionam: o cen\xe1rio sobe no agente, a captura \xe9 feita com ele de p\xe9, e o relat\xf3rio dessa captura traz a aferi\xe7\xe3o (o que foi gerado contra o que foi detectado).',
    "Cobertura ATT&CK: cenario x deteccao":
        "Cobertura ATT&CK: cen\u00e1rio x detec\u00e7\u00e3o",
    "pedido na fila: o agente ainda nao buscou":
        "pedido na fila: o agente ainda n\u00e3o buscou",
    "entregue ao agente: cenario subindo e captura em curso":
        "entregue ao agente: cen\u00e1rio subindo e captura em curso",
    "captura feita: o cenario segue de pe ate o fim previsto":
        'captura feita: o cen\xe1rio segue de p\xe9 at\xe9 o fim previsto',
    "o cenario terminou":
        "o cen\u00e1rio terminou",
    "Avaliacao pelo OpenSCAP com o conteudo SCAP instalado no host (scap-security-guide). O agente roda a avaliacao so quando pedida aqui; o resultado chega na captura seguinte, cruzado com o que ela observou em execucao. O script de correcao e o que o proprio OpenSCAP gera: a ferramenta nao o executa. Um perfil que o conteudo do host nao traz volta recusado, com a lista dos perfis disponiveis.":
        'Avalia\xe7\xe3o pelo OpenSCAP com o conte\xfado SCAP instalado no host (scap-security-guide). O '
        'agente roda a avalia\xe7\xe3o s\xf3 quando pedida aqui; o resultado chega na captura seguinte, '
        'cruzado com o que ela observou em execu\xe7\xe3o. O script de corre\xe7\xe3o \xe9 o que o pr\xf3prio '
        'OpenSCAP gera: a ferramenta n\xe3o o executa. Um perfil que o conte\xfado do host n\xe3o traz volta '
        'recusado, com a lista dos perfis dispon\xedveis.',
    "Nenhuma avaliacao recebida deste agente. Se o pedido ja foi feito, o desfecho aparece na fila de comandos: sem o oscap ou sem o conteudo SCAP no host, o agente responde o motivo.":
        "Nenhuma avalia\u00e7\u00e3o recebida deste agente. Se o pedido j\u00e1 foi feito, o desfecho aparece na fila de comandos: sem o oscap ou sem o conte\u00fado SCAP no host, o agente responde o motivo.",
    "historico":
        "hist\u00f3rico",
    "integra, %d registro(s) de custodia, %d captura(s) so com lapide (conteudo removido, elo preservado; %d delas em arquivo frio: nenhum), %d sem registro de custodia.":
        '\xedntegra, %d registro(s) de cust\xf3dia, %d captura(s) s\xf3 com l\xe1pide (conte\xfado removido, elo preservado; %d delas em arquivo frio: nenhum), %d sem registro de cust\xf3dia.',
    "%d captura(s) conferida(s), %d com problema. Capturas gravadas antes desta conferencia existir aparecem como nao conferidas.":
        "%d captura(s) conferida(s), %d com problema. Capturas gravadas antes desta confer\u00eancia existir aparecem como n\u00e3o conferidas.",
    "deteccao yara_arquivos v%d.%d: nao executado":
        "detec\u00e7\u00e3o yara_arquivos v%d.%d: n\u00e3o executado",
    "Abrir o relatorio da captura mais recente":
        "Abrir o relat\u00f3rio da captura mais recente",
    "relatorio atual":
        "relat\u00f3rio atual",
    "Conferir a cadeia de custodia das capturas deste agente":
        "Conferir a cadeia de cust\u00f3dia das capturas deste agente",
    "O numero ao lado do rotulo e um campo de bits: cada bit e um sinal observado, e o valor em si nao mede gravidade. O nivel exibido e o maior entre os sinais presentes, elevado um degrau quando dois ou mais sinais de peso coincidem no mesmo processo.":
        'O n\xfamero ao lado do r\xf3tulo \xe9 um campo de bits: cada bit \xe9 um sinal observado, e o valor em si n\xe3o mede gravidade. O n\xedvel exibido e o maior entre os sinais presentes, elevado um degrau quando dois ou mais sinais de peso coincidem no mesmo processo.',
    "As %d capturas mais recentes, da mais antiga (esquerda) para a mais nova (direita). Cada marca e uma captura em que o comando estava presente. Reaparecer sempre indica persistencia ativa: o artefato volta depois de morto. Aparecer uma vez so sugere acao pontual. Sao incidentes diferentes.":
        'As %d capturas mais recentes, da mais antiga (esquerda) para a mais nova (direita). Cada marca \xe9 '
        'uma captura em que o comando estava presente. Reaparecer sempre indica persist\xeancia ativa: o '
        'artefato volta depois de morto. Aparecer uma vez s\xf3 sugere a\xe7\xe3o pontual. S\xe3o incidentes '
        'diferentes.',
    "Exibindo as %d capturas mais recentes de %d guardadas. As mais antigas continuam no banco e entram na comparacao pelo endereco /diff.":
        "Exibindo as %d capturas mais recentes de %d guardadas. As mais antigas continuam no banco e entram na compara\u00e7\u00e3o pelo endereco /diff.",
    "%d capturas. A comparacao roda no servidor: o relatorio completo passa de %dMB e nao caberia no navegador.":
        "%d capturas. A compara\u00e7\u00e3o roda no servidor: o relat\u00f3rio completo passa de %dMB e n\u00e3o caberia no navegador.",
    "E a captura mais antiga guardada deste agente: nao ha anterior com que comparar":
        "E a captura mais antiga guardada deste agente: n\u00e3o ha anterior com que comparar",
    "Todos os pedidos enviados do servidor aos agentes (captura, cenario de teste, OpenSCAP, cadencia, reinicio), com quem pediu e o desfecho.":
        "Todos os pedidos enviados do servidor aos agentes (captura, cen\u00e1rio de teste, OpenSCAP, cadencia, rein\u00edcio), com quem pediu e o desfecho.",
    "foi entregue ao agente. Entregue nao e aceito: o desfecho so se conhece quando ele reporta.":
        'foi entregue ao agente. Entregue n\xe3o \xe9 aceito: o desfecho s\xf3 se conhece quando ele reporta.',
    "tempo ate o agente recolher o pedido, limitado pelo ciclo dele.":
        "tempo at\u00e9 o agente recolher o pedido, limitado pelo ciclo dele.",
    "Os atalhos de cada linha levam ao efeito do comando: o relatorio, a lista de capturas e a janela da linha do tempo que cobre aquele momento.":
        "Os atalhos de cada linha levam ao efeito do comando: o relat\u00f3rio, a lista de capturas e a janela da linha do tempo que cobre aquele momento.",
    "Clique num item para destacar o que se liga a ele nas outras camadas, pela tecnica ATT&CK, pelo processo ou pela CVE; clique de novo, ou Esc, para limpar. A ligacao vem de mapeamentos publicados (CTID, MITRE D%dFEND, NIST OLIR), salvo onde diz \"referencia da ferramenta\"; controle ligado nao quer dizer controle atendido.":
        "Clique num item para destacar o que se liga a ele nas outras camadas, pela t\u00e9cnica ATT&CK, pelo processo ou pela CVE; clique de novo, ou Esc, para limpar. A liga\u00e7\u00e3o vem de mapeamentos publicados (CTID, MITRE D%dFEND, NIST OLIR), salvo onde diz \"refer\u00eancia da ferramenta\"; controle ligado n\u00e3o quer dizer controle atendido.",
    "CWE vem do catalogo KEV, quando a CVE esta nele; o OVAL da SUSE nao traz CWE. SSVC aproximado no relatorio de priorizacao de vulnerabilidades, na tela Relatorios.":
        'CWE vem do cat\xe1logo KEV, quando a CVE est\xe1 nele; o OVAL da SUSE n\xe3o traz CWE. SSVC aproximado no relat\xf3rio de prioriza\xe7\xe3o de vulnerabilidades, na tela Relat\xf3rios.',
    "Nenhuma correcao com prioridade de acao.":
        "Nenhuma correcao com prioridade de a\u00e7\u00e3o.",
    "Sem ligacao: nao ha mapeamento publicado das tecnicas ATT&CK para as fases do NIST SP %d-%d, e a ferramenta nao cria um.":
        "Sem liga\u00e7\u00e3o: n\u00e3o ha mapeamento publicado das t\u00e9cnicas ATT&CK para as fases do NIST SP %d-%d, e a ferramenta n\u00e3o cria um.",
    "Os requisitos valem para a captura inteira, nao para um achado.":
        "Os requisitos valem para a captura inteira, n\u00e3o para um achado.",
    "Duracao de cada captura de escalada (s)":
        "Dura\u00e7\u00e3o de cada captura de escalada (s)",
    "Modo suggest: o agente nao captura sozinho. Cada gatilho vira sugestao nesta tela, e a captura so acontece se alguem pedir. Use apenas com operador acompanhando o console o tempo todo: sem isso, o incidente das tres da manha nao gera coleta.":
        "Modo suggest: o agente n\u00e3o captura sozinho. Cada gatilho vira sugestao nesta tela, e a captura s\u00f3 acontece se alguem pedir. Use apenas com operador acompanhando o console o tempo todo: sem isso, o incidente das tres da manha n\u00e3o gera coleta.",
    "Ordem em que o servidor grava as capturas quando varios hosts enviam ao mesmo tempo: numero menor e atendido primeiro (padrao %d). Os botoes so mudam algo quando ha capturas aguardando.":
        'Ordem em que o servidor grava as capturas quando v\xe1rios hosts enviam ao mesmo tempo: n\xfamero '
        'menor \xe9 atendido primeiro (padr\xe3o %d). Os bot\xf5es s\xf3 mudam algo quando h\xe1 capturas '
        'aguardando.',
    "Toda captura passa por aqui antes de virar evidencia guardada, venha da rede ou da coleta local. A fila existe para o servidor nao ser derrubado por todos os hosts reportando ao mesmo tempo.":
        "Toda captura passa por aqui antes de virar evidencia guardada, venha da rede ou da coleta local. A fila existe para o servidor n\u00e3o ser derrubado por todos os hosts reportando ao mesmo tempo.",
    "Uma captura so e descartada da fila depois que o servidor CONFIRMA que ela esta guardada, e nao quando a recebe.":
        'Uma captura s\xf3 \xe9 descartada da fila depois que o servidor CONFIRMA que ela est\xe1 guardada, e n\xe3o quando a recebe.',
    "Capturas recebidas e ainda nao gravadas":
        "Capturas recebidas e ainda n\u00e3o gravadas",
    "Capturas nao gravadas, ou gravadas com etapa pendente. O servidor tenta de novo, com espera crescente, por cerca de um dia.":
        'Capturas n\xe3o gravadas, ou gravadas com etapa pendente. O servidor tenta de novo, com espera crescente, por '
        'cerca de um dia.',
    "Capturas que gastaram todas as tentativas. O conteudo continua na fila: corrija a causa, que esta no log do servidor, e reinicie o servico para tentar de novo.":
        'Capturas que gastaram todas as tentativas. O conte\xfado continua na fila: corrija a causa, que est\xe1 no log do '
        'servidor, e reinicie o servi\xe7o para tentar de novo.',
    "Muitas tentativas deste endereco. Espere um minuto e tente de novo.":
        'Muitas tentativas deste endere\xe7o. Espere um minuto e tente de novo.',
    "limite de tentativas do endereco":
        'limite de tentativas do endere\xe7o',
    "muitas senhas erradas para este usuario: respostas atrasadas":
        'muitas senhas erradas para este usu\xe1rio: respostas atrasadas',
    "token compartilhado; o agente tem certificado valido":
        'token compartilhado; o agente tem certificado v\xe1lido',
    "travada para %d endereco(s)":
        'travada para %d endere\xe7o(s)',
    "o servidor tem a chave e nao conseguiu decifrar a captura (pacote corrompido ou adulterado, ou chave publica "
    "do agente diferente da do servidor)":
        'o servidor tem a chave e n\xe3o conseguiu decifrar a captura (pacote corrompido ou adulterado, ou chave '
        'p\xfablica do agente diferente da do servidor)',
    "a entrega trouxe campos com tipo invalido, que foram ignorados":
        'a entrega trouxe campos com tipo inv\xe1lido, que foram ignorados',
    "Versao do servidor.":
        "Vers\u00e3o do servidor.",
    "Inicio do processo do servidor (epoch).":
        "In\u00edcio do processo do servidor (epoch).",
    "ultima hora":
        "\u00faltima hora",
    "Objeto afetado: caminho de arquivo, unit, PID ou usuario. %s":
        "Objeto afetado: caminho de arquivo, unit, PID ou usu\u00e1rio. %s",
    "OVAL de %s ainda nao obtido: baixe ou importe (sys-inspector --vuln-baixar)":
        "OVAL de %s ainda n\u00e3o obtido: baixe ou importe (sys-inspector --vuln-baixar)",
    "Vulnerabilidades nao avaliadas: %s.":
        "Vulnerabilidades n\u00e3o avaliadas: %s.",
    "%d apontam processo, %d citam tecnica ATT&CK (%d tecnica(s) distinta(s)); fonte(s): %s.":
        "%d apontam processo, %d citam t\u00e9cnica ATT&CK (%d t\u00e9cnica(s) distinta(s)); fonte(s): %s.",
    "Historico do agente":
        "Hist\u00f3rico do agente",
    "Cadeia de custodia":
        "Cadeia de cust\u00f3dia",
    "Nao foi possivel carregar o detalhe":
        "N\u00e3o foi possivel carregar o detalhe",
    "avaliacao de conformidade (OpenSCAP)":
        "avalia\u00e7\u00e3o de conformidade (OpenSCAP)",
    "Analise necessaria":
        "An\u00e1lise necess\u00e1ria",
    "pessoas que tiverem acesso ao vestigio armazenado deverao ser identificadas":
        "pessoas que tiverem acesso ao vest\u00edgio armazenado dever\u00e3o ser identificadas",
    "cenario de teste: compilar os binarios do cenario":
        "cen\u00e1rio de teste: compilar os bin\u00e1rios do cen\u00e1rio",
    "cenario de teste: conteiner":
        "cen\u00e1rio de teste: cont\u00eainer",
    "cenario de teste: conteiner (alternativa ao podman)":
        "cen\u00e1rio de teste: cont\u00eainer (alternativa ao podman)",
    "cenario de teste: controle de trafego":
        "cen\u00e1rio de teste: controle de tr\u00e1fego",
    "cenario de teste: regra de firewall":
        "cen\u00e1rio de teste: regra de firewall",
    "cenario de teste: atributo imutavel":
        "cen\u00e1rio de teste: atributo imutavel",
    "cenario de teste: elevacao":
        "cen\u00e1rio de teste: elevacao",
    "deteccao por regras YARA (modulo yara-python)":
        "detec\u00e7\u00e3o por regras YARA (m\u00f3dulo yara-python)",
    "cenario de teste: scripts do cenario":
        "cen\u00e1rio de teste: scripts do cen\u00e1rio",
    "biblioteca de local nao confiavel":
        "biblioteca de local n\u00e3o confiavel",
    "O executavel sumiu do disco com o processo vivo. Apagar a amostra apos executar e tecnica corrente para impedir analise (ATT&CK T1070.004).":
        'O execut\xe1vel sumiu do disco com o processo vivo. Apagar a amostra ap\xf3s executar e t\xe9cnica '
        'corrente para impedir an\xe1lise (ATT&CK T1070.004).',
    "setns ou unshare. E o movimento central de uma fuga de conteiner: sair do isolamento para o namespace do host ou de outro conteiner.":
        "setns ou unshare. E o movimento central de uma fuga de cont\u00eainer: sair do isolamento para o namespace do host ou de outro cont\u00eainer.",
    "truncate ou ftruncate: o arquivo continua existindo e o conteudo some. Rotacao de log por copytruncate faz isso; zerar um log de autenticacao para apagar o rastro tambem (T1070.002).":
        "truncate ou ftruncate: o arquivo continua existindo e o conte\u00fado some. Rotacao de log por copytruncate faz isso; zerar um log de autenticacao para apagar o rastro tamb\u00e9m (T1070.002).",
    "Cadeia de custodia (Decreto-Lei 3.689/1941, redacao da Lei 13.964/2019)":
        "Cadeia de cust\u00f3dia (Decreto-Lei 3.689/1941, redacao da Lei 13.964/2019)",
    "Nao avaliadas: o servidor nao guarda as fontes de vulnerabilidade (--vuln-baixar).":
        "N\u00e3o avaliadas: o servidor n\u00e3o guarda as fontes de vulnerabilidade (--vuln-baixar).",
    "Nao avaliada: o servidor nao cruzou esta captura com as bases de controles (--controles-baixar).":
        "N\u00e3o avaliada: o servidor n\u00e3o cruzou esta captura com as bases de controles (--controles-baixar).",
    "Esta captura NAO produziu este campo, entao nada se pode concluir a partir da ausencia dele. Costuma acontecer com relatorio gerado por agente anterior a versao que passou a capturar o campo.":
        'Esta captura N\xc3O produziu este campo, ent\xe3o nada se pode concluir a partir da aus\xeancia dele. '
        'Costuma acontecer com relat\xf3rio gerado por agente anterior \xe0 vers\xe3o que passou a capturar o '
        'campo.',
    "Rotulo tecnico (o que a sonda observou) e, logo abaixo em cinza, o que isso costuma significar para seguranca e pericia.":
        "Rotulo tecnico (o que a sonda observou) e, logo abaixo em cinza, o que isso costuma significar para seguran\u00e7a e pericia.",
    "Fora da janela de captura: nao observado (agente sem a vigilancia entre capturas).":
        "Fora da janela de captura: n\u00e3o observado (agente sem a vigilancia entre capturas).",
    "Motor das sondas nao registrado nesta captura.":
        "Motor das sondas n\u00e3o registrado nesta captura.",
    "Mecanismos de deteccao nao registrados nesta captura.":
        "Mecanismos de detec\u00e7\u00e3o n\u00e3o registrados nesta captura.",
    "Nenhuma tecnica ATT&CK foi referenciada nesta captura.":
        "Nenhuma t\u00e9cnica ATT&CK foi referenciada nesta captura.",
    "Vulnerabilidades nao avaliadas nesta geracao do relatorio (sem dado de vulnerabilidade disponivel aqui).":
        "Vulnerabilidades n\u00e3o avaliadas nesta geracao do relat\u00f3rio (sem dado de vulnerabilidade disponivel aqui).",
    "captura gravada sem registro de custodia":
        "captura gravada sem registro de cust\u00f3dia",
    "versao do coletor nao registrada":
        "vers\u00e3o do coletor n\u00e3o registrada",
    "o agente nao grava relatorio nem arquivo de trabalho no host inspecionado (propriedade do projeto, D-025); nao ha medicao por captura":
        "o agente n\u00e3o grava relat\u00f3rio nem arquivo de trabalho no host inspecionado (propriedade do projeto, D-025); n\u00e3o ha medicao por captura",
    "relatorio gerado fora do servidor: o registro de acessos so existe no servidor":
        "relat\u00f3rio gerado fora do servidor: o registro de acessos s\u00f3 existe no servidor",
    "Controles nao avaliados: o servidor nao cruzou esta captura com as bases de controles.":
        "Controles n\u00e3o avaliados: o servidor n\u00e3o cruzou esta captura com as bases de controles.",
    "Nao avaliadas: o servidor nao guarda as fontes de vulnerabilidade":
        "N\u00e3o avaliadas: o servidor n\u00e3o guarda as fontes de vulnerabilidade",
    "Nao avaliada: o servidor nao cruzou esta captura com as bases de controles":
        "N\u00e3o avaliada: o servidor n\u00e3o cruzou esta captura com as bases de controles",
    "o servidor nao guarda as fontes de vulnerabilidade":
        "o servidor n\u00e3o guarda as fontes de vulnerabilidade",
    "Nao avaliada (sem fontes de vulnerabilidade).":
        "N\u00e3o avaliada (sem fontes de vulnerabilidade).",
    "Nao avaliados (sem as bases de controles no servidor).":
        "N\u00e3o avaliados (sem as bases de controles no servidor).",
    "Enderecos deste host. O primeiro e o usado na rota de saida ate o servidor":
        'Endere\xe7os deste host. O primeiro \xe9 o usado na rota de sa\xedda at\xe9 o servidor',
    "Deteccao":
        "Detec\u00e7\u00e3o",
    "e o padrao e 50, o que deixa espaco tanto para adiantar quanto para atrasar.":
        'e o padr\xe3o \xe9 50, o que deixa espa\xe7o tanto para adiantar quanto para atrasar.',
    "Nenhuma rodada de cenario registrada.":
        "Nenhuma rodada de cen\u00e1rio registrada.",
    "Cenarios de teste":
        "Cen\u00e1rios de teste",
    "Comparacao de capturas":
        "Compara\u00e7\u00e3o de capturas",
    "Fila de ingestao":
        "Fila de ingest\u00e3o",
    "conteudo SCAP ausente: nenhum de nenhum arquivo previsto em %s; presentes, de outras versoes ou distribuicoes: %s":
        "conte\u00fado SCAP ausente: nenhum de nenhum arquivo previsto em %s; presentes, de outras versoes ou distribuicoes: %s",
    "conteudo SCAP ausente: nenhum de nenhum arquivo previsto em %s; a pasta nao tem nenhum conteudo SCAP":
        "conte\u00fado SCAP ausente: nenhum de nenhum arquivo previsto em %s; a pasta n\u00e3o tem nenhum conte\u00fado SCAP",
    "o pacote de conteudo SCAP esta instalado, mas nao traz o arquivo desta versao da distribuicao (procurado: %s; presentes em %s: %s). Reinstalar o pacote nao resolve. Sem conteudo oficial para esta versao, a alternativa e apontar daemon.scap.datastream no config.yaml do agente para o arquivo da versao mais proxima, sabendo que as regras sao de outra versao e o resultado e aproximado.":
        'o pacote de conte\xfado SCAP est\xe1 instalado, mas n\xe3o traz o arquivo desta vers\xe3o da '
        'distribui\xe7\xe3o (procurado: %s; presentes em %s: %s). Reinstalar o pacote n\xe3o resolve. Sem '
        'conte\xfado oficial para esta vers\xe3o, a alternativa \xe9 apontar daemon.scap.datastream no '
        'config.yaml do agente para o arquivo da vers\xe3o mais pr\xf3xima, sabendo que as regras s\xe3o de '
        'outra vers\xe3o e o resultado \xe9 aproximado.',
    "o pacote de conteudo SCAP esta instalado, mas nao traz o arquivo desta versao da distribuicao (procurado: nenhum; presentes em %s: %s). Reinstalar o pacote nao resolve. Sem conteudo oficial para esta versao, a alternativa e apontar daemon.scap.datastream no config.yaml do agente para o arquivo da versao mais proxima, sabendo que as regras sao de outra versao e o resultado e aproximado.":
        'o pacote de conte\xfado SCAP est\xe1 instalado, mas n\xe3o traz o arquivo desta vers\xe3o da '
        'distribui\xe7\xe3o (procurado: nenhum; presentes em %s: %s). Reinstalar o pacote n\xe3o resolve. Sem '
        'conte\xfado oficial para esta vers\xe3o, a alternativa \xe9 apontar daemon.scap.datastream no '
        'config.yaml do agente para o arquivo da vers\xe3o mais pr\xf3xima, sabendo que as regras s\xe3o de '
        'outra vers\xe3o e o resultado \xe9 aproximado.',
    "nenhuma avaliacao":
        "nenhuma avalia\u00e7\u00e3o",
    "Este relatorio mostra o estado atual: o filtro de periodo nao se aplica.":
        "Este relat\u00f3rio mostra o estado atual: o filtro de per\u00edodo n\u00e3o se aplica.",
    "Sem periodo informado: %s (de %s ate agora). Informe Desde e Ate para outro intervalo.":
        "Sem per\u00edodo informado: %s (de %s at\u00e9 agora). Informe Desde e At\u00e9 para outro intervalo.",
    "ultimos 7 dias":
        "\u00faltimos 7 dias",
    "ultimas 24 horas":
        "\u00faltimas 24 horas",
    "Parametros nao lidos em ao menos um host (nao lido nao e desligado): %s.":
        'Par\xe2metros n\xe3o lidos em ao menos um host (n\xe3o lido n\xe3o \xe9 desligado): %s.',
    "Linhas %d a %d ainda nao conferidas: use \"Conferir a cadeia inteira\" na tela Registro de acessos.":
        "Linhas %d a %d ainda n\u00e3o conferidas: use \"Conferir a cadeia inteira\" na tela Registro de acessos.",
    "Base %s nao guardada no servidor: coluna nao avaliada.":
        "Base %s n\u00e3o guardada no servidor: coluna n\u00e3o avaliada.",
    "%s: pacotes .deb nao trazem chave por pacote; a confianca vem do repositorio.":
        "%s: pacotes .deb n\u00e3o trazem chave por pacote; a confianca vem do repositorio.",
    "%s: teto de %d registros lidos; a conferencia cobre so os primeiros.":
        "%s: teto de %d registros lidos; a confer\u00eancia cobre s\u00f3 os primeiros.",
    "%d capturas ainda fora do indice: rode --report-index para incluir.":
        "%d capturas ainda fora do \u00edndice: rode --report-index para incluir.",
    "Teto de %d capturas atingido: estreite o periodo ou filtre os hosts.":
        "Teto de %d capturas atingido: estreite o per\u00edodo ou filtre os hosts.",
    "Teto de %d eventos atingido: o periodo foi lido a partir do mais recente. Estreite o periodo para ver o inicio.":
        "Teto de %d eventos atingido: o per\u00edodo foi lido a partir do mais recente. Estreite o per\u00edodo para ver o in\u00edcio.",
    "Teto de %d linhas do indice atingido: estreite o periodo.":
        "Teto de %d linhas do \u00edndice atingido: estreite o per\u00edodo.",
    "Teto de %d rodadas do OpenSCAP atingido: estreite o periodo.":
        "Teto de %d rodadas do OpenSCAP atingido: estreite o per\u00edodo.",
    "Filtro(s) sem efeito neste relatorio: %s.":
        "Filtro(s) sem efeito neste relat\u00f3rio: %s.",
    "A assinatura de cada registro e conferida com a chave publica cadastrada do agente; o carimbo RFC 3161, quando houver, e conferido contra o proprio registro, sem rede, e a assinatura da TSA vem da conferencia feita na gravacao contra o ca_cert.":
        'A assinatura de cada registro \xe9 conferida com a chave p\xfablica cadastrada do agente; o carimbo RFC '
        '3161, quando houver, \xe9 conferido contra o pr\xf3prio registro, sem rede, e a assinatura da TSA vem da '
        'confer\xeancia feita na grava\xe7\xe3o contra o ca_cert.',
    "Oculta enderecos do kernel em /proc de usuarios sem privilegio.":
        "Oculta enderecos do kernel em /proc de usu\u00e1rios sem privilegio.",
    "Impede usuario comum de ler o log do kernel (enderecos e detalhes).":
        "Impede usu\u00e1rio comum de ler o log do kernel (enderecos e detalhes).",
    "Usuario sem privilegio nao carrega programas eBPF.":
        "Usu\u00e1rio sem privilegio n\u00e3o carrega programas eBPF.",
    "Sem modulo de seguranca ativo, so as permissoes Unix protegem o host.":
        "Sem m\u00f3dulo de seguran\u00e7a ativo, s\u00f3 as permissoes Unix protegem o host.",
    "comunicar a autoridade nacional e ao titular a ocorrencia de incidente de seguranca que possa acarretar risco ou dano relevante":
        "comunicar a autoridade nacional e ao titular a ocorrencia de incidente de seguran\u00e7a que possa acarretar risco ou dano relevante",
    "sistemas usados no tratamento de dados pessoais estruturados para atender aos requisitos de seguranca":
        "sistemas usados no tratamento de dados pessoais estruturados para atender aos requisitos de seguran\u00e7a",
    "seguranca do tratamento: medidas tecnicas e organizativas adequadas ao risco":
        "seguran\u00e7a do tratamento: medidas t\u00e9cnicas e organizativas adequadas ao risco",
    "notificacao de violacao de dados pessoais a autoridade de controle, em ate 72 horas apos o conhecimento":
        "notificacao de violacao de dados pessoais a autoridade de controle, em at\u00e9 72 horas ap\u00f3s o conhecimento",
    "seguranca":
        "seguran\u00e7a",
    "baixou o relatorio":
        "baixou o relat\u00f3rio",
    "abriu o relatorio":
        "abriu o relat\u00f3rio",
    "nao conferida":
        "n\u00e3o conferida",
    "invalida: o registro nao corresponde a assinatura":
        'inv\xe1lida: o registro n\xe3o corresponde \xe0 assinatura',
    "nao conferida: agente sem chave publica cadastrada":
        'n\xe3o conferida: agente sem chave p\xfablica cadastrada',
    "CENARIO DE TESTE: so em host de laboratorio descartavel.\n\nO cenario planta artefatos de ataque no host (processos, arquivos, trafego) e carrega um modulo de kernel de demonstracao, que marca o kernel como tainted ate o proximo boot. Em host com EDR/antivirus ativo ele dispara os alertas desse produto.\n\nConfirmar o cenario neste host?":
        "CEN\u00c1RIO DE TESTE: s\u00f3 em host de laborat\u00f3rio descartavel.\n\nO cen\u00e1rio planta artefatos de ataque no host (processos, arquivos, tr\u00e1fego) e carrega um m\u00f3dulo de kernel de demonstra\u00e7\u00e3o, que marca o kernel como tainted at\u00e9 o pr\u00f3ximo boot. Em host com EDR/antivirus ativo ele dispara os alertas desse produto.\n\nConfirmar o cen\u00e1rio neste host?",
    "Cancelar todos os pedidos que aguardam, em todos os agentes? Um pedido ja entregue ao agente nao e afetado.":
        'Cancelar todos os pedidos que aguardam, em todos os agentes? Um pedido j\xe1 entregue ao agente n\xe3o \xe9 afetado.',
    "(arvore: ramos recolhidos nao contam)":
        "(arvore: ramos recolhidos n\u00e3o contam)",
    "Isto e uma resposta, e nao uma falha: o sinal":
        'Isto \xe9 uma resposta, e n\xe3o uma falha: o sinal',
    "procurado nao esta presente nesta captura. Use LIMPAR para voltar a":
        'procurado n\xe3o est\xe1 presente nesta captura. Use LIMPAR para voltar a',
    "nao esta nesta captura. Ele":
        'n\xe3o est\xe1 nesta captura. Ele',
    "pode ter terminado antes dela: procure-o no historico":
        "pode ter terminado antes dela: procure-o no hist\u00f3rico",
    "a tecnica":
        "a t\u00e9cnica",
    "nesta captura. Isto e resposta, e nao falha.":
        "nesta captura. Isto e resposta, e n\u00e3o falha.",
    "A tecnica":
        "A t\u00e9cnica",
    "nao esta listada nesta captura.":
        'n\xe3o est\xe1 listada nesta captura.',
    "Mostrando so os achados da tecnica":
        "Mostrando s\u00f3 os achados da t\u00e9cnica",
    "nao tem linha na aba Vulnerabilidades desta captura.":
        "n\u00e3o tem linha na aba Vulnerabilidades desta captura.",
    "esta na lista \"A conferir\" (pacote vulneravel":
        "est\u00e1 na lista \"A conferir\" (pacote vulner\u00e1vel",
    "nao tem linha na aba Controles e Resposta":
        "n\u00e3o tem linha na aba Controles e Resposta",
    # [AUD-225, AUD-228] Accented forms of the age and importance texts.
    "ha %s": "h\u00e1 %s",
    "falou ha %s": "falou h\u00e1 %s",
    "conteudo SCAP": "conte\u00fado SCAP",
    "media": "m\u00e9dia",
    "critica": "cr\u00edtica",
    # Capabilities, OpenSCAP request and the /conformidade screen.
    # [AUD-224] Keys that were left without the accented form.
    "Avaliacoes": "Avalia\u00e7\u00f5es",
    "Coletas que dependem de instalacao": "Coletas que dependem de instala\u00e7\u00e3o",
    "Muda como conteiner e limite de recurso sao identificados":
        "Muda como cont\u00eainer e limite de recurso s\u00e3o identificados",
    "no lugar de %s, ausente no conteudo do host":
        "no lugar de %s, ausente no conte\u00fado do host",
    '%d agente(s). O que cada host consegue medir (BTF verde: motor CO-RE, sem compilador) e exercitar. Cenario de teste limitado so diz que faltam ferramentas para as simulacoes; a captura normal nao muda. Verde = disponivel; vermelho = ausente.':
        "%d agente(s). O que cada host consegue medir (BTF verde: motor CO-RE, sem compilador) e exercitar. Cen\u00e1rio de teste limitado s\u00f3 diz que faltam ferramentas para as simula\u00e7\u00f5es; a captura normal n\u00e3o muda. Verde = dispon\u00edvel; vermelho = ausente.",
    '%d host(s) com avaliacao, %d sem avaliacao, %d com o ultimo pedido falhado.':
        "%d host(s) com avalia\u00e7\u00e3o, %d sem avalia\u00e7\u00e3o, %d com o \u00faltimo pedido falhado.",
    'A avaliacao nao rodou.':
        "A avalia\u00e7\u00e3o n\u00e3o rodou.",
    'As duas colunas existem porque as situacoes opostas (a deteccao falhou, ou nao havia o que detectar) produzem o mesmo resultado visivel: a ausencia. Sem esta tela, o analista deduz, e deduzir errado aqui leva a tratar host saudavel como comprometido, ou o contrario.':
        "As duas colunas existem porque as situa\u00e7\u00f5es opostas (a detec\u00e7\u00e3o falhou, ou n\u00e3o havia o que detectar) produzem o mesmo resultado vis\u00edvel: a aus\u00eancia. Sem esta tela, o analista deduz, e deduzir errado aqui leva a tratar host saud\u00e1vel como comprometido, ou o contr\u00e1rio.",
    'Avaliacoes do OpenSCAP de todos os hosts: quantas cada um tem, a ultima e o ultimo pedido. Pedido que falhou (sem oscap, sem conteudo SCAP, perfil inexistente) aparece com o motivo; a avaliacao se pede na pagina do host.':
        "Avalia\u00e7\u00f5es do OpenSCAP de todos os hosts: quantas cada um tem, a \u00faltima e o \u00faltimo pedido. Pedido que falhou (sem oscap, sem conte\u00fado SCAP, perfil inexistente) aparece com o motivo; a avalia\u00e7\u00e3o se pede na p\u00e1gina do host.",
    'Cenario de teste':
        "Cen\u00e1rio de teste",
    'Requisitos atendidos neste host: oscap e conteudo SCAP':
        "Requisitos atendidos neste host: oscap e conte\u00fado SCAP",
    'Sem privilegio o relatorio sai incompleto sem erro aparente':
        "Sem privil\u00e9gio o relat\u00f3rio sai incompleto sem erro aparente",
    'Ultima (Local)':
        "\u00daltima (Local)",
    'Ultima (UTC)':
        "\u00daltima (UTC)",
    'Ultimo pedido':
        "\u00daltimo pedido",
    'Ultimo pedido de avaliacao:':
        "\u00daltimo pedido de avalia\u00e7\u00e3o:",
    'agente ainda nao identificado':
        "agente ainda n\u00e3o identificado",
    'ainda nao reportou (agente anterior a esta versao)':
        "ainda n\u00e3o reportou (agente anterior a esta vers\u00e3o)",
    'capacidades nao informadas pelo agente':
        "capacidades n\u00e3o informadas pelo agente",
    'cenario limitado: falta %s':
        "cen\u00e1rio limitado: falta %s",
    'kernel nao reportado':
        "kernel n\u00e3o reportado",
    'nao informado pelo agente (versao anterior)':
        "n\u00e3o informado pelo agente (vers\u00e3o anterior)",
    'o agente nao informou o motivo':
        "o agente n\u00e3o informou o motivo",
    'o que a afericao pode cobrar deste host. Um agente com cenario limitado nao acusa menos por falha da ferramenta: ele nao tem como gerar o que falta.':
        "o que a aferi\u00e7\u00e3o pode cobrar deste host. Um agente com cen\u00e1rio limitado n\u00e3o acusa menos por falha da ferramenta: ele n\u00e3o tem como gerar o que falta.",
    'quanto vale um relatorio produzido neste host. Sem eBPF a captura se reduz ao que /proc mostra; sem privilegio ela sai incompleta SEM erro aparente, que e o pior caso, porque o relatorio parece integro.':
        "quanto vale um relat\u00f3rio produzido neste host. Sem eBPF a captura se reduz ao que /proc mostra; sem privil\u00e9gio ela sai incompleta SEM erro aparente, que \u00e9 o pior caso, porque o relat\u00f3rio parece \u00edntegro.",
    # [F-480] Agent templates with accents on the pt-BR screen.
    "oscap ausente no host (comando nao encontrado no PATH)":
        "oscap ausente no host (comando n\u00e3o encontrado no PATH)",
    "conteudo SCAP ausente: nenhum de %s em %s; presentes, de outras versoes ou distribuicoes: %s":
        "conte\u00fado SCAP ausente: nenhum de %s em %s; presentes, de outras vers\u00f5es ou "
        "distribui\u00e7\u00f5es: %s",
    "conteudo SCAP ausente: nenhum de %s em %s; a pasta nao tem nenhum conteudo SCAP":
        "conte\u00fado SCAP ausente: nenhum de %s em %s; a pasta n\u00e3o tem nenhum conte\u00fado SCAP",
    "perfil '%s' nao existe neste conteudo; disponiveis: %s":
        "perfil '%s' n\u00e3o existe neste conte\u00fado; dispon\u00edveis: %s",
    "perfil '%s' nao existe neste conteudo; disponiveis: nenhum":
        "perfil '%s' n\u00e3o existe neste conte\u00fado; dispon\u00edveis: nenhum",
    "%s abriu %s durante a captura. So ferramentas de autenticacao e de contas tem motivo "
    "para ler hashes de senha; qualquer outro programa fazendo isso e candidato a extracao "
    "de credenciais.":
        "%s abriu %s durante a captura. S\u00f3 ferramentas de autentica\u00e7\u00e3o e de contas "
        "t\u00eam motivo para ler hashes de senha; qualquer outro programa fazendo isso \u00e9 "
        "candidato a extra\u00e7\u00e3o de credenciais.",
    "avaliacao falhou": "avalia\u00e7\u00e3o falhou",
    "avaliacao nao executada": "avalia\u00e7\u00e3o n\u00e3o executada",
    "avaliacao concluida": "avalia\u00e7\u00e3o conclu\u00edda",
    # [AUD-234] Agent column of the main screen.
    "desde ha %s": "desde h\u00e1 %s",
    # REV-055: descriptions of the collectors and detections, stored in Portuguese.
    "O kernel confirma que este PID existe, mas ele nao aparece na listagem de /proc, que e a fonte usada por "
    "ps e top. Nao ha configuracao legitima que produza essa divergencia; ocultacao deliberada e a explicacao "
    "esperada. A divergencia foi confirmada em leituras sucessivas, o que descarta um processo de vida curta.":
        "O kernel confirma que este PID existe, mas ele n\u00e3o aparece na listagem de /proc, que \u00e9 a "
        "fonte usada por ps e top. N\u00e3o h\u00e1 configura\u00e7\u00e3o leg\u00edtima que produza essa "
        "diverg\u00eancia; oculta\u00e7\u00e3o deliberada \u00e9 a explica\u00e7\u00e3o esperada. A "
        "diverg\u00eancia foi confirmada em leituras sucessivas, o que descarta um processo de vida curta.",
    "O processo declara %d threads mas %d aparecem em task/. Esconder uma thread custa menos ao atacante do "
    "que esconder o processo inteiro e escapa de qualquer ferramenta que so conte processos. Uma leitura feita "
    "durante criacao ou termino de thread tambem produz essa diferenca, entao o achado pede confirmacao antes "
    "de conclusao.":
        "O processo declara %d threads mas %d aparecem em task/. Esconder uma thread custa menos ao atacante "
        "do que esconder o processo inteiro e escapa de qualquer ferramenta que s\u00f3 conte processos. Uma "
        "leitura feita durante cria\u00e7\u00e3o ou t\u00e9rmino de thread tamb\u00e9m produz essa "
        "diferen\u00e7a, ent\u00e3o o achado pede confirma\u00e7\u00e3o antes de conclus\u00e3o.",
    "O processo carregou codigo de fora dos diretorios do sistema, a partir de arquivo gravavel por qualquer "
    "usuario ou que ja nao existe. Quem pode escrever nesse arquivo executa codigo dentro deste processo, com "
    "os privilegios dele.":
        "O processo carregou c\u00f3digo de fora dos diret\u00f3rios do sistema, a partir de arquivo "
        "grav\u00e1vel por qualquer usu\u00e1rio ou que j\u00e1 n\u00e3o existe. Quem pode escrever nesse "
        "arquivo executa c\u00f3digo dentro deste processo, com os privil\u00e9gios dele.",
    "O modulo aparece em %s e NAO aparece em %s. Estas fontes descrevem o mesmo fato e deveriam concordar. Um "
    "modulo que se remove da lista que o administrador consulta, mantendo o codigo carregado, e a definicao "
    "operacional de um rootkit de kernel: nao ha uso legitimo conhecido para essa combinacao.":
        "O m\u00f3dulo aparece em %s e N\u00c3O aparece em %s. Estas fontes descrevem o mesmo fato e deveriam "
        "concordar. Um m\u00f3dulo que se remove da lista que o administrador consulta, mantendo o c\u00f3digo "
        "carregado, \u00e9 a defini\u00e7\u00e3o operacional de um rootkit de kernel: n\u00e3o h\u00e1 uso "
        "leg\u00edtimo conhecido para essa combina\u00e7\u00e3o.",
    "O modulo consta da lista de modulos mas nao tem entrada correspondente na arvore de objetos do kernel. O "
    "caso benigno existe (leitura feita no exato instante de uma carga ou descarga), e por isso este achado "
    "nasce como indicio e nao como fato: se ele persistir entre capturas, deixa de ser corrida e passa a ser "
    "divergencia.":
        "O m\u00f3dulo consta da lista de m\u00f3dulos mas n\u00e3o tem entrada correspondente na \u00e1rvore "
        "de objetos do kernel. O caso benigno existe (leitura feita no exato instante de uma carga ou "
        "descarga), e por isso este achado nasce como ind\u00edcio e n\u00e3o como fato: se ele persistir "
        "entre capturas, deixa de ser corrida e passa a ser diverg\u00eancia.",
    "%d regiao(oes), %d KB no total, aceitam escrita e execucao ao mesmo tempo. Um programa compilado nao "
    "precisa disso: seu codigo fica em regiao apenas de leitura. Este processo gera codigo em tempo de "
    "execucao por natureza (JIT), o que explica o achado sem inocenta-lo.":
        "%d regi\u00e3o(\u00f5es), %d KB no total, aceitam escrita e execu\u00e7\u00e3o ao mesmo tempo. Um "
        "programa compilado n\u00e3o precisa disso: seu c\u00f3digo fica em regi\u00e3o apenas de leitura. "
        "Este processo gera c\u00f3digo em tempo de execu\u00e7\u00e3o por natureza (JIT), o que explica o "
        "achado sem inocent\u00e1-lo.",
    "%d regiao(oes), %d KB no total, aceitam escrita e execucao ao mesmo tempo. Um programa compilado nao "
    "precisa disso: seu codigo fica em regiao apenas de leitura. Nao ha explicacao legitima aparente: e a "
    "assinatura de codigo escrito e executado em tempo de execucao, como faz shellcode injetado.":
        "%d regi\u00e3o(\u00f5es), %d KB no total, aceitam escrita e execu\u00e7\u00e3o ao mesmo tempo. Um "
        "programa compilado n\u00e3o precisa disso: seu c\u00f3digo fica em regi\u00e3o apenas de leitura. "
        "N\u00e3o h\u00e1 explica\u00e7\u00e3o leg\u00edtima aparente: \u00e9 a assinatura de c\u00f3digo "
        "escrito e executado em tempo de execu\u00e7\u00e3o, como faz shellcode injetado.",
    "O processo executa o arquivo de inode %s, mas o caminho aponta hoje para o inode %s: o binario foi "
    "trocado com o processo ainda rodando. Uma verificacao feita apenas no disco nao perceberia, porque o "
    "disco ja mostra o arquivo novo, coerente consigo mesmo.":
        "O processo executa o arquivo de inode %s, mas o caminho aponta hoje para o inode %s: o bin\u00e1rio "
        "foi trocado com o processo ainda rodando. Uma verifica\u00e7\u00e3o feita apenas no disco n\u00e3o "
        "perceberia, porque o disco j\u00e1 mostra o arquivo novo, coerente consigo mesmo.",
    "O processo executa o arquivo de inode %s, mas o caminho aponta hoje para o inode %s: o binario foi "
    "trocado com o processo ainda rodando. Uma verificacao feita apenas no disco nao perceberia, porque o "
    "disco ja mostra o arquivo novo, coerente consigo mesmo. O arquivo atual pertence ao pacote %s e confere "
    "com ele: o mais provavel e uma atualizacao de pacote com o processo ainda rodando a versao anterior, que "
    "precisa ser reiniciado.":
        "O processo executa o arquivo de inode %s, mas o caminho aponta hoje para o inode %s: o bin\u00e1rio "
        "foi trocado com o processo ainda rodando. Uma verifica\u00e7\u00e3o feita apenas no disco n\u00e3o "
        "perceberia, porque o disco j\u00e1 mostra o arquivo novo, coerente consigo mesmo. O arquivo atual "
        "pertence ao pacote %s e confere com ele: o mais prov\u00e1vel \u00e9 uma atualiza\u00e7\u00e3o de "
        "pacote com o processo ainda rodando a vers\u00e3o anterior, que precisa ser reiniciado.",
    "O modulo entrou no kernel %d segundos apos o boot. Carga fora do boot e rotina em muitos casos "
    "(automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS), e por isso sozinha nao acusa "
    "nada. Ela importa por ser o PRIMEIRO passo obrigatorio de todo rootkit de modulo: nao existe rootkit de "
    "kernel que nao tenha sido carregado em algum momento.":
        "O m\u00f3dulo entrou no kernel %d segundos ap\u00f3s o boot. Carga fora do boot \u00e9 rotina em "
        "muitos casos (automontagem de m\u00eddia, sistema de arquivos usado pela primeira vez, DKMS), e por "
        "isso sozinha n\u00e3o acusa nada. Ela importa por ser o PRIMEIRO passo obrigat\u00f3rio de todo "
        "rootkit de m\u00f3dulo: n\u00e3o existe rootkit de kernel que n\u00e3o tenha sido carregado em algum "
        "momento.",
    "O modulo entrou no kernel %d segundos apos o boot. Carga fora do boot e rotina em muitos casos "
    "(automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS), e por isso sozinha nao acusa "
    "nada. Ela importa por ser o PRIMEIRO passo obrigatorio de todo rootkit de modulo: nao existe rootkit de "
    "kernel que nao tenha sido carregado em algum momento. Este nao pertence a pacote nenhum instalado, o que "
    "estreita bastante o conjunto de explicacoes legitimas.":
        "O m\u00f3dulo entrou no kernel %d segundos ap\u00f3s o boot. Carga fora do boot \u00e9 rotina em "
        "muitos casos (automontagem de m\u00eddia, sistema de arquivos usado pela primeira vez, DKMS), e por "
        "isso sozinha n\u00e3o acusa nada. Ela importa por ser o PRIMEIRO passo obrigat\u00f3rio de todo "
        "rootkit de m\u00f3dulo: n\u00e3o existe rootkit de kernel que n\u00e3o tenha sido carregado em algum "
        "momento. Este n\u00e3o pertence a pacote nenhum instalado, o que estreita bastante o conjunto de "
        "explica\u00e7\u00f5es leg\u00edtimas.",
    "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, antes "
    "de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: e assim que "
    "um rootkit de espaco de usuario esconde arquivo, processo e conexao sem precisar entrar no kernel. Uso "
    "legitimo existe e e raro (instrumentacao, malloc alternativo).":
        "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, "
        "antes de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: "
        "\u00e9 assim que um rootkit de espa\u00e7o de usu\u00e1rio esconde arquivo, processo e conex\u00e3o "
        "sem precisar entrar no kernel. Uso leg\u00edtimo existe e \u00e9 raro (instrumenta\u00e7\u00e3o, "
        "malloc alternativo).",
    "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, antes "
    "de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: e assim que "
    "um rootkit de espaco de usuario esconde arquivo, processo e conexao sem precisar entrar no kernel. Uso "
    "legitimo existe e e raro (instrumentacao, malloc alternativo). O arquivo listado nem sequer existe, o que "
    "costuma ser resto de uma tentativa mal feita ou de uma limpeza parcial.":
        "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada em TODO processo iniciado no host, "
        "antes de qualquer outra. Quem controla esse arquivo controla o que cada programa do host enxerga: "
        "\u00e9 assim que um rootkit de espa\u00e7o de usu\u00e1rio esconde arquivo, processo e conex\u00e3o "
        "sem precisar entrar no kernel. Uso leg\u00edtimo existe e \u00e9 raro (instrumenta\u00e7\u00e3o, "
        "malloc alternativo). O arquivo listado nem sequer existe, o que costuma ser resto de uma tentativa "
        "mal feita ou de uma limpeza parcial.",
    "O kernel registra, desde o boot, que aceitou codigo nestas condicoes: %s. Este registro e CUMULATIVO e "
    "nao volta atras: ele vale mesmo que o modulo responsavel ja tenha sido descarregado e nao apareca em "
    "nenhuma lista de modulos. E, por isso, a unica fonte que enxerga um modulo que passou por aqui e saiu. "
    "Modulos carregados agora com essa marca: %s. A lista na evidencia diz de que arquivo cada um veio, se "
    "pertence a algum pacote e quem o assinou.":
        "O kernel registra, desde o boot, que aceitou c\u00f3digo nestas condi\u00e7\u00f5es: %s. Este "
        "registro \u00e9 CUMULATIVO e n\u00e3o volta atr\u00e1s: ele vale mesmo que o m\u00f3dulo "
        "respons\u00e1vel j\u00e1 tenha sido descarregado e n\u00e3o apare\u00e7a em nenhuma lista de "
        "m\u00f3dulos. \u00c9, por isso, a \u00fanica fonte que enxerga um m\u00f3dulo que passou por aqui e "
        "saiu. M\u00f3dulos carregados agora com essa marca: %s. A lista na evid\u00eancia diz de que arquivo "
        "cada um veio, se pertence a algum pacote e quem o assinou.",
    "O kernel registra, desde o boot, que aceitou codigo nestas condicoes: %s. Este registro e CUMULATIVO e "
    "nao volta atras: ele vale mesmo que o modulo responsavel ja tenha sido descarregado e nao apareca em "
    "nenhuma lista de modulos. E, por isso, a unica fonte que enxerga um modulo que passou por aqui e saiu. "
    "NENHUM modulo carregado agora leva essa marca: o modulo responsavel entrou no kernel e ja foi "
    "descarregado.":
        "O kernel registra, desde o boot, que aceitou c\u00f3digo nestas condi\u00e7\u00f5es: %s. Este "
        "registro \u00e9 CUMULATIVO e n\u00e3o volta atr\u00e1s: ele vale mesmo que o m\u00f3dulo "
        "respons\u00e1vel j\u00e1 tenha sido descarregado e n\u00e3o apare\u00e7a em nenhuma lista de "
        "m\u00f3dulos. \u00c9, por isso, a \u00fanica fonte que enxerga um m\u00f3dulo que passou por aqui e "
        "saiu. NENHUM m\u00f3dulo carregado agora leva essa marca: o m\u00f3dulo respons\u00e1vel entrou no "
        "kernel e j\u00e1 foi descarregado.",
    # REV-045: recommendations of the collectors, stored in Portuguese.
    "Preservar a memoria do host ANTES de qualquer intervencao: matar o processo destroi a evidencia. Comparar "
    "com uma listagem obtida por outro caminho e verificar a integridade dos binarios de ps, top e do proprio "
    "modulo de /proc.":
        "Preservar a mem\u00f3ria do host ANTES de qualquer interven\u00e7\u00e3o: matar o processo "
        "destr\u00f3i a evid\u00eancia. Comparar com uma listagem obtida por outro caminho e verificar a "
        "integridade dos bin\u00e1rios de ps, top e do pr\u00f3prio m\u00f3dulo de /proc.",
    "Repetir a leitura: se a diferenca persistir em capturas sucessivas, deixa de ser explicavel por corrida "
    "de leitura.":
        "Repetir a leitura: se a diferen\u00e7a persistir em capturas sucessivas, deixa de ser explic\u00e1vel "
        "por corrida de leitura.",
    "Capturar a memoria do processo ANTES de qualquer acao: encerra-lo apaga exatamente o conteudo que "
    "provaria a injecao. Comparar as regioes com as de um processo equivalente sabidamente integro.":
        "Capturar a mem\u00f3ria do processo ANTES de qualquer a\u00e7\u00e3o: encerr\u00e1-lo apaga "
        "exatamente o conte\u00fado que provaria a inje\u00e7\u00e3o. Comparar as regi\u00f5es com as de um "
        "processo equivalente sabidamente \u00edntegro.",
    "Preservar o arquivo atual e, se possivel, extrair o original ainda mapeado em memoria. Comparar com a "
    "versao do pacote e conferir o horario da troca contra o log.":
        "Preservar o arquivo atual e, se poss\u00edvel, extrair o original ainda mapeado em mem\u00f3ria. "
        "Comparar com a vers\u00e3o do pacote e conferir o hor\u00e1rio da troca contra o log.",
    "Conferir a procedencia do arquivo e quem pode escrever nele. Verificar LD_PRELOAD e /etc/ld.so.preload no "
    "ambiente do processo.":
        "Conferir a proced\u00eancia do arquivo e quem pode escrever nele. Verificar LD_PRELOAD e "
        "/etc/ld.so.preload no ambiente do processo.",
    "Confirmar a procedencia de %s: um modulo fora da arvore, sem pacote dono ou sem assinatura so e legitimo "
    "se o host usa aquele driver (DKMS, adicionais de virtualizacao, driver de terceiro). O que nao tiver "
    "explicacao e o ponto de partida.":
        "Confirmar a proced\u00eancia de %s: um m\u00f3dulo fora da \u00e1rvore, sem pacote dono ou sem "
        "assinatura s\u00f3 \u00e9 leg\u00edtimo se o host usa aquele driver (DKMS, adicionais de "
        "virtualiza\u00e7\u00e3o, driver de terceiro). O que n\u00e3o tiver explica\u00e7\u00e3o \u00e9 o "
        "ponto de partida.",
    "O modulo que marcou o kernel nao esta mais carregado. O kernel registra o nome dele no momento da carga: "
    "procurar no log do kernel desde o boot (journalctl -k, mensagens 'tainting kernel' e 'module verification "
    "failed') e cruzar com quem tinha privilegio para carregar modulos nesse instante.":
        "O m\u00f3dulo que marcou o kernel n\u00e3o est\u00e1 mais carregado. O kernel registra o nome dele no "
        "momento da carga: procurar no log do kernel desde o boot (journalctl -k, mensagens 'tainting kernel' "
        "e 'module verification failed') e cruzar com quem tinha privil\u00e9gio para carregar m\u00f3dulos "
        "nesse instante.",
    "Nao descarregar o modulo nem reiniciar o host antes de preservar evidencia: os dois apagam o estado que "
    "sustenta este achado. Isolar o host na rede e tratar como comprometido no nivel do kernel, o que "
    "significa que NENHUMA resposta deste host e confiavel, inclusive as desta ferramenta.":
        "N\u00e3o descarregar o m\u00f3dulo nem reiniciar o host antes de preservar evid\u00eancia: os dois "
        "apagam o estado que sustenta este achado. Isolar o host na rede e tratar como comprometido no "
        "n\u00edvel do kernel, o que significa que NENHUMA resposta deste host \u00e9 confi\u00e1vel, "
        "inclusive as desta ferramenta.",
    "Conferir se o achado se repete na proxima captura. Divergencia persistente entre as duas fontes pede o "
    "mesmo tratamento de um modulo escondido.":
        "Conferir se o achado se repete na pr\u00f3xima captura. Diverg\u00eancia persistente entre as duas "
        "fontes pede o mesmo tratamento de um m\u00f3dulo escondido.",
    "Preservar memoria e o binario ANTES de encerrar. Localizar o mecanismo que o traz de volta (unit, cron, "
    "ld.so.preload) em vez de matar o processo. Bloquear os destinos observados e verificar se outros hosts "
    "falam com os mesmos.":
        "Preservar mem\u00f3ria e o bin\u00e1rio ANTES de encerrar. Localizar o mecanismo que o traz de volta "
        "(unit, cron, ld.so.preload) em vez de matar o processo. Bloquear os destinos observados e verificar "
        "se outros hosts falam com os mesmos.",
    "Reconstituir a janela completa em torno do intervalo. Conferir se o processo gatilho criou o arquivo, "
    "comparando horario de modificacao com o inicio dele.":
        "Reconstituir a janela completa em torno do intervalo. Conferir se o processo gatilho criou o arquivo, "
        "comparando hor\u00e1rio de modifica\u00e7\u00e3o com o in\u00edcio dele.",
    "Procurar o que os hosts afetados tem em comum: imagem de origem, credencial compartilhada, rede, janela "
    "de manutencao. Verificar todos os hosts antes de limpar qualquer um.":
        "Procurar o que os hosts afetados t\u00eam em comum: imagem de origem, credencial compartilhada, rede, "
        "janela de manuten\u00e7\u00e3o. Verificar todos os hosts antes de limpar qualquer um.",
    "Tratar como um incidente unico, e nao como achados avulsos. Reconstituir a ordem dos estagios na linha do "
    "tempo deste host e conter a etapa mais avancada primeiro (canal de comando ou exfiltracao, se presentes).":
        "Tratar como um incidente \u00fanico, e n\u00e3o como achados avulsos. Reconstituir a ordem dos "
        "est\u00e1gios na linha do tempo deste host e conter a etapa mais avan\u00e7ada primeiro (canal de "
        "comando ou exfiltra\u00e7\u00e3o, se presentes).",
    "Conferir o destino em listas de ameaca e o dono do programa; se nao for software conhecido, preservar a "
    "memoria do processo e bloquear o destino.":
        "Conferir o destino em listas de amea\u00e7a e o dono do programa; se n\u00e3o for software conhecido, "
        "preservar a mem\u00f3ria do processo e bloquear o destino.",
    "O script de correcao gerado pelo OpenSCAP para esta avaliacao esta na tela de conformidade do host; a "
    "ferramenta nao o executa.":
        "O script de corre\u00e7\u00e3o gerado pelo OpenSCAP para esta avalia\u00e7\u00e3o est\u00e1 na tela "
        "de conformidade do host; a ferramenta n\u00e3o o executa.",
    "Cenarios":
        "Cen\u00e1rios",
    "Retencao":
        "Reten\u00e7\u00e3o",
    "Ajustes da escalada gravados: o agente aplica no proximo check-in.":
        "Ajustes da escalada gravados: o agente aplica no pr\u00f3ximo check-in.",
    "Sugestoes dispensadas.":
        "Sugest\u00f5es dispensadas.",
    "Retencao: pedido aplicado; ver o resultado no log do servidor e os numeros abaixo.":
        "Reten\u00e7\u00e3o: pedido aplicado; ver o resultado no log do servidor e os n\u00fameros "
        "abaixo.",
    "Vitais do host e saude do agente":
        "Vitais do host e sa\u00fade do agente",
    "Sugestoes de captura":
        "Sugest\u00f5es de captura",
    "Dispensar sugestoes":
        "Dispensar sugest\u00f5es",
    "Relogio nao medido (sem chrony) em:":
        "Rel\u00f3gio n\u00e3o medido (sem chrony) em:",
    "sugestao(oes) de captura":
        "sugest\u00e3o(\u00f5es) de captura",
    "heartbeat ha %s":
        "heartbeat h\u00e1 %s",
    "nao informado":
        "n\u00e3o informado",
    "Para que serve: controlar quanto do banco do servidor cada tipo de captura ocupa, e quando o "
    "conteudo antigo sai.":
        "Para que serve: controlar quanto do banco do servidor cada tipo de captura ocupa, e quando o "
        "conte\u00fado antigo sai.",
    "Quando usar: o banco cresce mais que o disco aguenta, ou uma investigacao terminou e o conteudo "
    "dela nao precisa mais ficar.":
        "Quando usar: o banco cresce mais que o disco aguenta, ou uma investiga\u00e7\u00e3o terminou e o "
        "conte\u00fado dela n\u00e3o precisa mais ficar.",
    "Lapide: o conteudo pesado da captura sai; o digest, a assinatura e o carimbo ficam, e a cadeia "
    "de custodia continua conferivel.":
        "L\u00e1pide: o conte\u00fado pesado da captura sai; o digest, a assinatura e o carimbo ficam, e "
        "a cadeia de cust\u00f3dia continua confer\u00edvel.",
    "Capturas de cenario de teste":
        "Capturas de cen\u00e1rio de teste",
    "automatico ligado":
        "autom\u00e1tico ligado",
    "automatico desligado":
        "autom\u00e1tico desligado",
    "ligar o automatico":
        "ligar o autom\u00e1tico",
    "desligar o automatico":
        "desligar o autom\u00e1tico",
    "Pedido enfileirado: o agente executa no proximo check-in.":
        "Pedido enfileirado: o agente executa no pr\u00f3ximo check-in.",
    "Pedido recusado: ja existe um igual em andamento para este agente, ou o comando nao e permitido.":
        "Pedido recusado: j\u00e1 existe um igual em andamento para este agente, ou o comando n\u00e3o "
        "\u00e9 permitido.",
    "A acao falhou no servidor: ver o log do servidor.":
        "A a\u00e7\u00e3o falhou no servidor: ver o log do servidor.",
    "Nova cadencia enfileirada: o agente aplica no proximo check-in e grava no config.yaml dele.":
        "Nova cad\u00eancia enfileirada: o agente aplica no pr\u00f3ximo check-in e grava no config.yaml "
        "dele.",
    "Cadencia recusada: capture_every precisa ser 0 ou de 60 a 604800 segundos.":
        "Cad\u00eancia recusada: capture_every precisa ser 0 ou de 60 a 604800 segundos.",
    "Codigo HTTP":
        "C\u00f3digo HTTP",
    "Esta acao so e aceita pelos botoes do painel (POST). Abrir o endereco dela numa aba nao "
    "enfileira nada.":
        "Esta a\u00e7\u00e3o s\u00f3 \u00e9 aceita pelos bot\u00f5es do painel (POST). Abrir o "
        "endere\u00e7o dela numa aba n\u00e3o enfileira nada.",
    "Acao recusada: o pedido nao saiu deste painel.":
        "A\u00e7\u00e3o recusada: o pedido n\u00e3o saiu deste painel.",
    "Identificador invalido.":
        "Identificador inv\u00e1lido.",
    "Agente nao encontrado, ou nenhuma captura recebida dele ainda.":
        "Agente n\u00e3o encontrado, ou nenhuma captura recebida dele ainda.",
    "A captura pedida nao existe para este host.":
        "A captura pedida n\u00e3o existe para este host.",
    "A captura foi expurgada: o conteudo saiu do banco, e a linha e o resumo continuam na "
    "cadeia de custodia.":
        "A captura foi expurgada: o conte\u00fado saiu do banco, e a linha e o resumo continuam "
        "na cadeia de cust\u00f3dia.",
    "A captura existe, mas nao pode ser decifrada com a chave deste servidor. O motivo esta "
    "no log do servidor.":
        "A captura existe, mas n\u00e3o p\u00f4de ser decifrada com a chave deste servidor. O "
        "motivo est\u00e1 no log do servidor.",
    "A captura existe, mas o relatorio dela nao pode ser gerado. O motivo esta no log do "
    "servidor.":
        "A captura existe, mas o relat\u00f3rio dela n\u00e3o p\u00f4de ser gerado. O motivo "
        "est\u00e1 no log do servidor.",
    "A sessao continua aberta: a saida e pelo botao abaixo, ou pelo botao Sair da tela Conta.":
        "A sess\u00e3o continua aberta: a sa\u00edda \u00e9 pelo bot\u00e3o abaixo, ou pelo "
        "bot\u00e3o Sair da tela Conta.",
    "A sessao tinha vencido e o pedido nao foi executado: repita a acao.":
        "A sess\u00e3o tinha vencido e o pedido n\u00e3o foi executado: repita a a\u00e7\u00e3o.",
    "Etiquetas recusadas: um campo preenchido tem caracteres nao aceitos. Nada foi gravado; "
    "os valores anteriores continuam.":
        "Etiquetas recusadas: um campo preenchido tem caracteres n\u00e3o aceitos. Nada foi "
        "gravado; os valores anteriores continuam.",
    "Ajustes recusados: um campo preenchido esta fora da faixa aceita. Nada foi gravado; os "
    "valores anteriores continuam.":
        "Ajustes recusados: um campo preenchido est\u00e1 fora da faixa aceita. Nada foi gravado; "
        "os valores anteriores continuam.",
    "Token sem agente serve so para registrar agente novo. Para reinstalar um agente que ja "
    "tem certificado ativo, informe o uuid dele.":
        "Token sem agente serve s\u00f3 para registrar agente novo. Para reinstalar um agente que "
        "j\u00e1 tem certificado ativo, informe o uuid dele.",
    "Cenario de teste desligado neste agente (daemon.allow_scenarios: false no config.yaml do "
    "agente)":
        "Cen\u00e1rio de teste desligado neste agente (daemon.allow_scenarios: false no "
        "config.yaml do agente)",
    "Regra de sudo/doas sem senha e sem restricao de comando":
        "Regra de sudo/doas sem senha e sem restri\u00e7\u00e3o de comando",
    "Arquivo de regra de privilegio com atributos suspeitos":
        "Arquivo de regra de privil\u00e9gio com atributos suspeitos",
    "Regras de privilegio inventariadas":
        "Regras de privil\u00e9gio inventariadas",
    "Arquivos de inicializacao do shell inventariados":
        "Arquivos de inicializa\u00e7\u00e3o do shell inventariados",
    "Arquivo imutavel em diretorio gravavel":
        "Arquivo imut\u00e1vel em diret\u00f3rio grav\u00e1vel",
    "Script de inicializacao referencia caminho inseguro":
        "Script de inicializa\u00e7\u00e3o referencia caminho inseguro",
    "Script de inicializacao modificado recentemente":
        "Script de inicializa\u00e7\u00e3o modificado recentemente",
    "Configuracao de carga automatica de modulo do kernel alterada":
        "Configura\u00e7\u00e3o de carga autom\u00e1tica de m\u00f3dulo do kernel alterada",
    "Configuracao do PAM referencia caminho inseguro":
        "Configura\u00e7\u00e3o do PAM referencia caminho inseguro",
    "Configuracao do PAM modificada recentemente":
        "Configura\u00e7\u00e3o do PAM modificada recentemente",
    "Arquivo de inicializacao do shell de %s referencia caminho inseguro":
        "Arquivo de inicializa\u00e7\u00e3o do shell de %s referencia caminho inseguro",
    "Arquivo de inicializacao do shell referencia caminho inseguro":
        "Arquivo de inicializa\u00e7\u00e3o do shell referencia caminho inseguro",
    "Arquivo de inicializacao do shell de %s modificado recentemente":
        "Arquivo de inicializa\u00e7\u00e3o do shell de %s modificado recentemente",
    "Arquivo de inicializacao do shell modificado recentemente":
        "Arquivo de inicializa\u00e7\u00e3o do shell modificado recentemente",
    "Arquivo de %s e um link simbolico (nao seguido)":
        "Arquivo de %s \u00e9 um link simb\u00f3lico (n\u00e3o seguido)",
    "a serie comeca antes deste banco: o primeiro registro aponta para a captura %s, que nao "
    "esta no servidor":
        "a s\u00e9rie come\u00e7a antes deste banco: o primeiro registro aponta para a captura "
        "%s, que n\u00e3o est\u00e1 no servidor",
    "O sys-inspector-feeds.timer nao esta ligado neste servidor (estado: %s): as bases nao se "
    "atualizam sozinhas. Para ligar: sudo systemctl enable --now sys-inspector-feeds.timer":
        "O sys-inspector-feeds.timer n\u00e3o est\u00e1 ligado neste servidor (estado: %s): as "
        "bases n\u00e3o se atualizam sozinhas. Para ligar: sudo systemctl enable --now "
        "sys-inspector-feeds.timer",
    "Nao foi possivel consultar o sys-inspector-feeds.timer; confira com: systemctl "
    "is-enabled sys-inspector-feeds.timer":
        "N\u00e3o foi poss\u00edvel consultar o sys-inspector-feeds.timer; confira com: systemctl "
        "is-enabled sys-inspector-feeds.timer",
    "O perfil administrador permite: tudo, inclusive usuarios, certificados e acoes de risco.":
        "O perfil administrador permite: tudo, inclusive usu\u00e1rios, certificados e "
        "a\u00e7\u00f5es de risco.",
    "O perfil analista permite: telas, relatorios e pedidos aos agentes.":
        "O perfil analista permite: telas, relat\u00f3rios e pedidos aos agentes.",
    "desligar 2o fator":
        "desligar 2\u00ba fator",
    "encerrar sessoes":
        "encerrar sess\u00f5es",
    "Codigo errado.":
        "C\u00f3digo errado.",
    "O segundo fator ja esta ligado; desligue-o antes de gerar outro.":
        "O segundo fator j\u00e1 est\u00e1 ligado; desligue-o antes de gerar outro.",
    "A tela estava desatualizada: o perfil de %s ja tinha mudado; nada foi alterado.":
        "A tela estava desatualizada: o perfil de %s j\u00e1 tinha mudado; nada foi alterado.",
    "O usuario %s ja tem esse perfil; nada foi alterado.":
        "O usu\u00e1rio %s j\u00e1 tem esse perfil; nada foi alterado.",
    "Perfil de %s: %s -> %s; as sessoes abertas do usuario foram encerradas.":
        "Perfil de %s: %s -> %s; as sess\u00f5es abertas do usu\u00e1rio foram encerradas.",
    "cadencia gravada em %s: capture_every=%ss, idle_mode=%s":
        "cad\u00eancia gravada em %s: capture_every=%ss, idle_mode=%s",
    "Pede uma captura agora; o agente executa no proximo check-in":
        "Pede uma captura agora; o agente executa no pr\u00f3ximo check-in",
    "cadencia":
        "cad\u00eancia",
    "Pagina nao encontrada.":
        "P\u00e1gina n\u00e3o encontrada.",
    "Agente nao encontrado.":
        "Agente n\u00e3o encontrado.",
    "Captura nao encontrada para este agente.":
        "Captura n\u00e3o encontrada para este agente.",
    "Captura nao encontrada, ou nao foi possivel decifra-la.":
        "Captura n\u00e3o encontrada, ou n\u00e3o foi poss\u00edvel decifr\u00e1-la.",
    "Processo nao encontrado nesta captura.":
        "Processo n\u00e3o encontrado nesta captura.",
    "PID ou captura invalidos.":
        "PID ou captura inv\u00e1lidos.",
    "Este painel exige usuario e senha.":
        "Este painel exige usu\u00e1rio e senha.",
    "Cadencia de captura":
        "Cad\u00eancia de captura",
    "cadencia nao informada pelo agente":
        "cad\u00eancia n\u00e3o informada pelo agente",
    "so por pedido (cadencia desligada)":
        "s\u00f3 por pedido (cad\u00eancia desligada)",
    "manter como esta":
        "manter como est\u00e1",
    "Com o modo ocioso ligado, o agente so conversa com o servidor a cada ciclo e faz a captura "
    "pesada na cadencia abaixo (0 desliga: so por pedido). Com ele desligado, captura a cada ciclo e "
    "a cadencia nao se aplica. O agente valida o pedido, grava daemon.capture_every e "
    "daemon.idle_mode no proprio config.yaml e rele a configuracao; o desfecho aparece no Registro de "
    "comandos.":
        "Com o modo ocioso ligado, o agente s\u00f3 conversa com o servidor a cada ciclo e faz a captura "
        "pesada na cad\u00eancia abaixo (0 desliga: s\u00f3 por pedido). Com ele desligado, captura a "
        "cada ciclo e a cad\u00eancia n\u00e3o se aplica. O agente valida o pedido, grava "
        "daemon.capture_every e daemon.idle_mode no pr\u00f3prio config.yaml e rel\u00ea a "
        "configura\u00e7\u00e3o; o desfecho aparece no Registro de comandos.",
    "Ver e mudar a cadencia de captura deste agente":
        "Ver e mudar a cad\u00eancia de captura deste agente",
    "Relatorio executivo":
        "Relat\u00f3rio executivo",
    "Relatorio executivo desta captura":
        "Relat\u00f3rio executivo desta captura",
    "Situacao do host nesta captura":
        "Situa\u00e7\u00e3o do host nesta captura",
    "Acao imediata: ha achado critico.":
        "A\u00e7\u00e3o imediata: h\u00e1 achado cr\u00edtico.",
    "Investigar hoje: ha achado de severidade alta.":
        "Investigar hoje: h\u00e1 achado de severidade alta.",
    "Acompanhar: ha achados de severidade media.":
        "Acompanhar: h\u00e1 achados de severidade m\u00e9dia.",
    "Sem achado que peca acao nesta captura.":
        "Sem achado que pe\u00e7a a\u00e7\u00e3o nesta captura.",
    "O que pede acao":
        "O que pede a\u00e7\u00e3o",
    "O que a acao destroi":
        "O que a a\u00e7\u00e3o destr\u00f3i",
    "sem recomendacao registrada no achado":
        "sem recomenda\u00e7\u00e3o registrada no achado",
    "e mais %d achado(s) no relatorio tecnico.":
        "e mais %d achado(s) no relat\u00f3rio t\u00e9cnico.",
    "O host pede aquisicao de memoria antes de qualquer acao de contencao.":
        "O host pede aquisi\u00e7\u00e3o de mem\u00f3ria antes de qualquer a\u00e7\u00e3o de "
        "conten\u00e7\u00e3o.",
    "Assinatura e encadeamento conferidos na gravacao.":
        "Assinatura e encadeamento conferidos na grava\u00e7\u00e3o.",
    "A conferencia da custodia apontou problema: ver o relatorio tecnico.":
        "A confer\u00eancia da cust\u00f3dia apontou problema: ver o relat\u00f3rio t\u00e9cnico.",
    "Captura gravada sem registro de custodia.":
        "Captura gravada sem registro de cust\u00f3dia.",
    "Custodia nao conferida na gravacao desta captura.":
        "Cust\u00f3dia n\u00e3o conferida na grava\u00e7\u00e3o desta captura.",
    "O que nao foi medido":
        "O que n\u00e3o foi medido",
    "Todos os coletores concluiram.":
        "Todos os coletores conclu\u00edram.",
    "Desfecho dos coletores nao registrado nesta captura.":
        "Desfecho dos coletores n\u00e3o registrado nesta captura.",
    "coletor(es) nao concluiram; a ausencia de achado deles nao significa nada encontrado:":
        "coletor(es) n\u00e3o conclu\u00edram; a aus\u00eancia de achado deles n\u00e3o significa nada "
        "encontrado:",
    "Captura feita com o cenario de teste em execucao: os achados misturam artefatos plantados pelo "
    "teste com o que mais acontecia no host.":
        "Captura feita com o cen\u00e1rio de teste em execu\u00e7\u00e3o: os achados misturam artefatos "
        "plantados pelo teste com o que mais acontecia no host.",
    "Relatorio tecnico":
        "Relat\u00f3rio t\u00e9cnico",
    "Letras, numeros, espaco e . _ @ -, ate 40 caracteres. Campo vazio remove a etiqueta.":
        "Letras, n\u00fameros, espa\u00e7o e . _ @ -, at\u00e9 40 caracteres. Campo vazio remove a "
        "etiqueta.",
    "Saude":
        "Sa\u00fade",
    "Saude do servidor":
        "Sa\u00fade do servidor",
    "As mesmas metricas saem em /metrics, no formato do Prometheus (lido tambem pelo OpenTelemetry "
    "Collector), com um token da tela Conta no cabecalho Authorization: Bearer.":
        "As mesmas m\u00e9tricas saem em /metrics, no formato do Prometheus (lido tamb\u00e9m pelo "
        "OpenTelemetry Collector), com um token da tela Conta no cabe\u00e7alho Authorization: Bearer.",
    "Metrica":
        "M\u00e9trica",
    "Rotulos":
        "R\u00f3tulos",
    "Descricao":
        "Descri\u00e7\u00e3o",
    "Critica":
        "Cr\u00edtica",
    "Media":
        "M\u00e9dia",
    "Nenhum host tem etiquetas ainda: cadastre pelo icone de etiqueta na linha do host (coluna "
    "Hostname / UUID).":
        "Nenhum host tem etiquetas ainda: cadastre pelo \u00edcone de etiqueta na linha do host (coluna "
        "Hostname / UUID).",
    "nao identificado":
        "n\u00e3o identificado",
    "comando, caminho, usuario":
        "comando, caminho, usu\u00e1rio",
    "Pagina":
        "P\u00e1gina",
    "ultima captura":
        "\u00faltima captura",
    "calendario deste host":
        "calend\u00e1rio deste host",
    "Hosts neste mes":
        "Hosts neste m\u00eas",
    "Hosts no mes":
        "Hosts no m\u00eas",
    "Calendario do mes":
        "Calend\u00e1rio do m\u00eas",
    "Importancia":
        "Import\u00e2ncia",
    "Media+":
        "M\u00e9dia+",
    "Ultimo contato (hora local)":
        "\u00daltimo contato (hora local)",
    "Ha quanto tempo":
        "H\u00e1 quanto tempo",
    "nao informada":
        "n\u00e3o informada",
    "nao medido":
        "n\u00e3o medido",
    "Ultimo contato por host":
        "\u00daltimo contato por host",
    "Ultimo contato":
        "\u00daltimo contato",
    "Metricas tecnicas (/metrics)":
        "M\u00e9tricas t\u00e9cnicas (/metrics)",
    "no ar ha":
        "no ar h\u00e1",
    "Achados (ultima captura de cada host)":
        "Achados (\u00faltima captura de cada host)",
    "fila de ingestao":
        "fila de ingest\u00e3o",
    "Automatico":
        "Autom\u00e1tico",
    "Exercitada pelo cenario":
        "Exercitada pelo cen\u00e1rio",
    "Fila local nao entregue":
        "Fila local n\u00e3o entregue",
    "Heartbeats nao entram na cadeia e saem por linha. A limpeza automatica das capturas vem "
    "desligada: apagar evidencia sozinho nao e decisao de software.":
        "Heartbeats n\u00e3o entram na cadeia e saem por linha. A limpeza autom\u00e1tica das capturas "
        "vem desligada: apagar evid\u00eancia sozinho n\u00e3o \u00e9 decis\u00e3o de software.",
    "Limpar agora? Capturas viram lapide (o conteudo sai, digest e assinatura ficam); heartbeats saem "
    "de vez.":
        "Limpar agora? Capturas viram l\u00e1pide (o conte\u00fado sai, digest e assinatura ficam); "
        "heartbeats saem de vez.",
    "Memoria disponivel":
        "Mem\u00f3ria dispon\u00edvel",
    "Memoria do agente (RSS)":
        "Mem\u00f3ria do agente (RSS)",
    "Modo da retencao:":
        "Modo da reten\u00e7\u00e3o:",
    "Nenhuma sugestao pendente.":
        "Nenhuma sugest\u00e3o pendente.",
    "No modo forensic nada e apagado, nem pela limpeza manual.":
        "No modo forensic nada \u00e9 apagado, nem pela limpeza manual.",
    "Nome e tatica":
        "Nome e t\u00e1tica",
    "O valor em vigor aparece em negrito, com a origem. O global e o config.yaml do agente "
    "(daemon.escalation), informado no heartbeat. Campo vazio volta ao global. O agente recebe os "
    "ajustes no proximo check-in. O intervalo minimo e obrigatorio no modo auto: sem ele, um host em "
    "carga sustentada pediria captura a cada heartbeat.":
        "O valor em vigor aparece em negrito, com a origem. O global \u00e9 o config.yaml do agente "
        "(daemon.escalation), informado no heartbeat. Campo vazio volta ao global. O agente recebe os "
        "ajustes no pr\u00f3ximo check-in. O intervalo m\u00ednimo \u00e9 obrigat\u00f3rio no modo auto: "
        "sem ele, um host em carga sustentada pediria captura a cada heartbeat.",
    "Sessoes abertas":
        "Sess\u00f5es abertas",
    "Situacao":
        "Situa\u00e7\u00e3o",
    "Sockets TCP em uso: ultimo %s, maior %s no periodo; TIME_WAIT %s; orfaos %s; %d heartbeats.":
        "Sockets TCP em uso: \u00faltimo %s, maior %s no per\u00edodo; TIME_WAIT %s; \u00f3rf\u00e3os %s; "
        "%d heartbeats.",
    "Tecnica":
        "T\u00e9cnica",
    "Ultima captura pesada ha":
        "\u00daltima captura pesada h\u00e1",
    "Ultimo boot":
        "\u00daltimo boot",
    "Verde: inalterado desde a base. Ambar: o arquivo mudou nas ultimas 24 h. Vermelho: apareceu ou "
    "sumiu nas ultimas 24 h. Cinza: nao existe neste host. So o que muda vai ao servidor.":
        "Verde: inalterado desde a base. \u00c2mbar: o arquivo mudou nas \u00faltimas 24 h. Vermelho: "
        "apareceu ou sumiu nas \u00faltimas 24 h. Cinza: n\u00e3o existe neste host. S\u00f3 o que muda "
        "vai ao servidor.",
    "conteudo:":
        "conte\u00fado:",
    "lapides":
        "l\u00e1pides",
    "reinicio com parada limpa":
        "rein\u00edcio com parada limpa",
    "ultima mudanca:":
        "\u00faltima mudan\u00e7a:",
    "Este relatorio decifra a ultima captura completa de cada host; cada abertura fica no registro de "
    "acessos a evidencia.":
        "Este relat\u00f3rio decifra a \u00faltima captura completa de cada host; cada abertura fica no "
        "registro de acessos \u00e0 evid\u00eancia.",
    "Achados criticos":
        "Achados cr\u00edticos",
    "Hosts com mais achados graves (ultima captura)":
        "Hosts com mais achados graves (\u00faltima captura)",
    "Criticos":
        "Cr\u00edticos",
    "Nivel de alerta":
        "N\u00edvel de alerta",
    "Vulnerabilidades por host ficam no relatorio de priorizacao e no de evolucao no tempo.":
        "Vulnerabilidades por host ficam no relat\u00f3rio de prioriza\u00e7\u00e3o e no de "
        "evolu\u00e7\u00e3o no tempo.",
    "Conformidade OpenSCAP de varios hosts e deriva":
        "Conformidade OpenSCAP de v\u00e1rios hosts e deriva",
    "Ultima rodada por host e perfil":
        "\u00daltima rodada por host e perfil",
    "Pontuacao":
        "Pontua\u00e7\u00e3o",
    "Deriva entre as duas ultimas rodadas":
        "Deriva entre as duas \u00faltimas rodadas",
    "Regras que passaram a falhar (ate 20)":
        "Regras que passaram a falhar (at\u00e9 20)",
    "Tecnicas observadas":
        "T\u00e9cnicas observadas",
    "Tecnicas e controles":
        "T\u00e9cnicas e controles",
    "Tatica":
        "T\u00e1tica",
    "Auditoria de acesso a evidencia":
        "Auditoria de acesso \u00e0 evid\u00eancia",
    "Acessos por usuario":
        "Acessos por usu\u00e1rio",
    "Usuario":
        "Usu\u00e1rio",
    "Acao":
        "A\u00e7\u00e3o",
    "Inventario de software e SBOM de varios hosts":
        "Invent\u00e1rio de software e SBOM de v\u00e1rios hosts",
    "Pacotes e versoes distintos":
        "Pacotes e vers\u00f5es distintos",
    "Distribuicao":
        "Distribui\u00e7\u00e3o",
    "Pacotes com versoes diferentes":
        "Pacotes com vers\u00f5es diferentes",
    "Pacotes com versoes diferentes entre hosts da mesma distribuicao":
        "Pacotes com vers\u00f5es diferentes entre hosts da mesma distribui\u00e7\u00e3o",
    "Versoes":
        "Vers\u00f5es",
    "Versao (hosts)":
        "Vers\u00e3o (hosts)",
    "A comparacao de versoes e feita so entre hosts da mesma distribuicao: distribuicoes diferentes "
    "tem versoes diferentes por natureza.":
        'A compara\xe7\xe3o de vers\xf5es \xe9 feita s\xf3 entre hosts da mesma distribui\xe7\xe3o: distribui\xe7\xf5es diferentes t\xeam vers\xf5es diferentes por natureza.',
    "O SBOM completo de cada host (CycloneDX 1.5 e SPDX 2.3) sai na pagina Pacotes do host.":
        "O SBOM completo de cada host (CycloneDX 1.5 e SPDX 2.3) sai na p\u00e1gina Pacotes do host.",
    "Parametros do kernel fora do recomendado":
        "Par\u00e2metros do kernel fora do recomendado",
    "Kernel: parametros fora do recomendado":
        "Kernel: par\u00e2metros fora do recomendado",
    "Parametro":
        "Par\u00e2metro",
    "Contas (ate 20)":
        "Contas (at\u00e9 20)",
    "Recomendacoes conforme o CIS Benchmark para Linux e a documentacao do kernel "
    "(admin-guide/sysctl); confira o perfil adotado pela sua organizacao.":
        "Recomenda\u00e7\u00f5es conforme o CIS Benchmark para Linux e a documenta\u00e7\u00e3o do kernel "
        "(admin-guide/sysctl); confira o perfil adotado pela sua organiza\u00e7\u00e3o.",
    "Insumos para comunicacao de incidente":
        "Insumos para comunica\u00e7\u00e3o de incidente",
    "Ultimo registro grave":
        "\u00daltimo registro grave",
    "Tecnicas ATT&CK":
        "T\u00e9cnicas ATT&CK",
    "Quais dados pessoais o host trata nao e medido pela ferramenta: a categoria dos dados e o numero "
    "de titulares vem do responsavel pelo sistema.":
        "Quais dados pessoais o host trata n\u00e3o \u00e9 medido pela ferramenta: a categoria dos dados "
        "e o n\u00famero de titulares vem do respons\u00e1vel pelo sistema.",
    "Referencias proprias: LGPD art. 48 e Resolucao CD/ANPD n. 15/2024; GDPR arts. 33 e 34. O texto "
    "da comunicacao nao e gerado por este relatorio.":
        "Refer\u00eancias pr\u00f3prias: LGPD art. 48 e Resolu\u00e7\u00e3o CD/ANPD n. 15/2024; GDPR "
        "arts. 33 e 34. O texto da comunica\u00e7\u00e3o n\u00e3o \u00e9 gerado por este relat\u00f3rio.",
    "Correlacao e campanhas entre hosts":
        "Correla\u00e7\u00e3o e campanhas entre hosts",
    "Conclusoes":
        "Conclus\u00f5es",
    "Conclusoes da correlacao":
        "Conclus\u00f5es da correla\u00e7\u00e3o",
    "Conclusao":
        "Conclus\u00e3o",
    "Tecnicas":
        "T\u00e9cnicas",
    "Por tatica":
        "Por t\u00e1tica",
    "Ocorrencias":
        "Ocorr\u00eancias",
    "Por tecnica":
        "Por t\u00e9cnica",
    "Persistencia, rootkit, privilegios e memoria em varios hosts":
        "Persist\u00eancia, rootkit, privil\u00e9gios e mem\u00f3ria em v\u00e1rios hosts",
    "O detalhe de cada achado (evidencia, alvo completo) fica na captura cifrada; abra pela coluna "
    "Captura na pagina do host.":
        "O detalhe de cada achado (evid\u00eancia, alvo completo) fica na captura cifrada; abra pela "
        "coluna Captura na p\u00e1gina do host.",
    "STIX de varios hosts":
        "STIX de v\u00e1rios hosts",
    "Priorizacao de vulnerabilidades por execucao":
        "Prioriza\u00e7\u00e3o de vulnerabilidades por execu\u00e7\u00e3o",
    "Quais hosts (ate 10)":
        "Quais hosts (at\u00e9 10)",
    "SSVC aproximado: Act, Attend e Track pela exploracao (KEV ou EPSS >= 0,1) e pela exposicao "
    "(pacote em uso, endereco em escuta); sem impacto na missao, que a ferramenta nao mede. Track* = "
    "exploracao ou exposicao, nao as duas.":
        "SSVC aproximado: Act, Attend e Track pela explora\u00e7\u00e3o (KEV ou EPSS >= 0,1) e pela "
        "exposi\u00e7\u00e3o (pacote em uso, endere\u00e7o em escuta); sem impacto na miss\u00e3o, que a "
        "ferramenta n\u00e3o mede. Track* = explora\u00e7\u00e3o ou exposi\u00e7\u00e3o, n\u00e3o as "
        "duas.",
    "A lista por host traz so as prioridades imediata e alta, tambem no CSV e no JSON; planejar e "
    "conferir aparecem na tabela por CVE e na contagem por host.":
        "A lista por host traz s\u00f3 as prioridades imediata e alta, tamb\u00e9m no CSV e no JSON; "
        "planejar e conferir aparecem na tabela por CVE e na contagem por host.",
    "Servicos que precisam reiniciar apos atualizacao":
        "Servi\u00e7os que precisam reiniciar ap\u00f3s atualiza\u00e7\u00e3o",
    "Pacotes com copia apagada em uso":
        "Pacotes com c\u00f3pia apagada em uso",
    "Processos usando a versao antiga (apagada do disco)":
        "Processos usando a vers\u00e3o antiga (apagada do disco)",
    "Processo (PID), ate 20":
        "Processo (PID), at\u00e9 20",
    "Copias apagadas em uso":
        "C\u00f3pias apagadas em uso",
    "Definicoes OVAL que nao avaliam a risca (outra chave de assinatura)":
        "Defini\u00e7\u00f5es OVAL que n\u00e3o avaliam \u00e0 risca (outra chave de assinatura)",
    "Evolucao das vulnerabilidades no tempo":
        "Evolu\u00e7\u00e3o das vulnerabilidades no tempo",
    "Por dia (UTC, ultima captura de cada host no dia)":
        "Por dia (UTC, \u00faltima captura de cada host no dia)",
    "Situacao mais recente por host":
        "Situa\u00e7\u00e3o mais recente por host",
    "Contagens guardadas em claro para este relatorio; o detalhe de cada CVE fica cifrado com a chave "
    "do analista.":
        "Contagens guardadas em claro para este relat\u00f3rio; o detalhe de cada CVE fica cifrado com a "
        "chave do analista.",
    "Saude e cobertura dos agentes":
        "Sa\u00fade e cobertura dos agentes",
    "Ultima captura":
        "\u00daltima captura",
    "Ultimo heartbeat":
        "\u00daltimo heartbeat",
    "Desvio de relogio (s)":
        "Desvio de rel\u00f3gio (s)",
    "Tendencia de recursos dos hosts":
        "Tend\u00eancia de recursos dos hosts",
    "CPU media (%)":
        "CPU m\u00e9dia (%)",
    "CPU maxima (%)":
        "CPU m\u00e1xima (%)",
    "Memoria media (MB)":
        "Mem\u00f3ria m\u00e9dia (MB)",
    "Memoria maxima (MB)":
        "Mem\u00f3ria m\u00e1xima (MB)",
    "Operacao do servidor e retencao":
        "Opera\u00e7\u00e3o do servidor e reten\u00e7\u00e3o",
    "Metricas (as mesmas do /metrics)":
        "M\u00e9tricas (as mesmas do /metrics)",
    "Configuracao de retencao e armazenamento":
        "Configura\u00e7\u00e3o de reten\u00e7\u00e3o e armazenamento",
    "Comandos remotos e afericao dos cenarios":
        "Comandos remotos e aferi\u00e7\u00e3o dos cen\u00e1rios",
    "Concluidos":
        "Conclu\u00eddos",
    "Concluido em":
        "Conclu\u00eddo em",
    "Certidao da cadeia de custodia da serie":
        "Certid\u00e3o da cadeia de cust\u00f3dia da s\u00e9rie",
    "Series que conferem":
        "S\u00e9ries que conferem",
    "Serie por host":
        "S\u00e9rie por host",
    "Com registro de custodia":
        "Com registro de cust\u00f3dia",
    "Ultima":
        "\u00daltima",
    "Resumo da ultima":
        "Resumo da \u00faltima",
    "Problemas encontrados na conferencia":
        "Problemas encontrados na confer\u00eancia",
    "A conferencia usa os registros de custodia guardados (elos, resumos e continuidade da chave do "
    "agente), sem decifrar as capturas.":
        "A confer\u00eancia usa os registros de cust\u00f3dia guardados (elos, resumos e continuidade da "
        "chave do agente), sem decifrar as capturas.",
    "Eventos (instante corrigido pelo desvio de relogio de cada host)":
        "Eventos (instante corrigido pelo desvio de rel\u00f3gio de cada host)",
    "Eventos que nao sao achado saem como Base Event; o tipo original fica em "
    "unmapped.sys_inspector_type.":
        "Eventos que n\u00e3o s\u00e3o achado saem como Base Event; o tipo original fica em "
        "unmapped.sys_inspector_type.",
    "Proveniencia em CASE/UCO":
        "Proveni\u00eancia em CASE/UCO",
    "Hosts em alerta, achados graves e conformidade em uma pagina.":
        "Hosts em alerta, achados graves e conformidade em uma p\u00e1gina.",
    "Qual e a situacao de risco agora e quais hosts pedem atencao primeiro? Para a reuniao de gestao "
    "e o acompanhamento semanal.":
        "Qual \u00e9 a situa\u00e7\u00e3o de risco agora e quais hosts pedem aten\u00e7\u00e3o primeiro? "
        "Para a reuni\u00e3o de gest\u00e3o e o acompanhamento semanal.",
    "Qual area, dono ou ambiente concentra os problemas? Para cobrar cada responsavel pelo que e "
    "dele.":
        "Qual \u00e1rea, dono ou ambiente concentra os problemas? Para cobrar cada respons\u00e1vel pelo "
        "que \u00e9 dele.",
    "Resumo para gestao de um host, na pagina do host.":
        "Resumo para gest\u00e3o de um host, na p\u00e1gina do host.",
    "O que aconteceu neste host, em linguagem de gestao, para decidir a resposta.":
        "O que aconteceu neste host, em linguagem de gest\u00e3o, para decidir a resposta.",
    "Ultima rodada por perfil, regras violadas em mais hosts e deriva.":
        "\u00daltima rodada por perfil, regras violadas em mais hosts e deriva.",
    "Os hosts seguem o perfil de seguranca adotado e o que piorou desde a rodada anterior? Para "
    "auditoria e para a fila de correcao.":
        "Os hosts seguem o perfil de seguran\u00e7a adotado e o que piorou desde a rodada anterior? Para "
        "auditoria e para a fila de corre\u00e7\u00e3o.",
    "Tecnicas observadas ligadas a NIST SP 800-53, CIS v8, CSF 2.0 e D3FEND.":
        "T\u00e9cnicas observadas ligadas a NIST SP 800-53, CIS v8, CSF 2.0 e D3FEND.",
    "Quais controles das normas foram postos a prova pelo que foi observado? Para a auditoria ligar "
    "cada achado ao controle.":
        "Quais controles das normas foram postos \u00e0 prova pelo que foi observado? Para a auditoria "
        "ligar cada achado ao controle.",
    "Quem viu a evidencia e quando? Para provar que o acesso a capturas foi controlado e registrado.":
        "Quem viu a evid\u00eancia e quando? Para provar que o acesso a capturas foi controlado e "
        "registrado.",
    "Pacotes por host e versoes divergentes entre hosts da mesma distribuicao.":
        "Pacotes por host e vers\u00f5es divergentes entre hosts da mesma distribui\u00e7\u00e3o.",
    "O que esta instalado e onde ha versoes diferentes do mesmo pacote? Para inventario, licencas e "
    "padronizacao.":
        "O que est\u00e1 instalado e onde h\u00e1 vers\u00f5es diferentes do mesmo pacote? Para "
        "invent\u00e1rio, licen\u00e7as e padroniza\u00e7\u00e3o.",
    "Parametros do kernel fora do recomendado e problemas em contas locais.":
        "Par\u00e2metros do kernel fora do recomendado e problemas em contas locais.",
    "Quais parametros de protecao do kernel e quais contas estao fora do recomendado, e o que ajustar "
    "em cada host.":
        "Quais par\u00e2metros de prote\u00e7\u00e3o do kernel e quais contas est\u00e3o fora do "
        "recomendado, e o que ajustar em cada host.",
    "Hosts afetados, periodo, achados graves e tecnicas, para a comunicacao.":
        "Hosts afetados, per\u00edodo, achados graves e t\u00e9cnicas, para a comunica\u00e7\u00e3o.",
    "Quais fatos tecnicos a comunicacao do incidente precisa (hosts, periodo, o que foi visto)? Para "
    "o DPO e o juridico redigirem.":
        "Quais fatos t\u00e9cnicos a comunica\u00e7\u00e3o do incidente precisa (hosts, per\u00edodo, o "
        "que foi visto)? Para o DPO e o jur\u00eddico redigirem.",
    "Conclusoes das regras de correlacao sobre os eventos do periodo.":
        "Conclus\u00f5es das regras de correla\u00e7\u00e3o sobre os eventos do per\u00edodo.",
    "Ocorrencias por tatica e tecnica, com as contramedidas.":
        "Ocorr\u00eancias por t\u00e1tica e t\u00e9cnica, com as contramedidas.",
    "Que tipo de comportamento de ataque foi mais visto e que defesa cobre cada tecnica? Para "
    "priorizar deteccao e protecao.":
        "Que tipo de comportamento de ataque foi mais visto e que defesa cobre cada t\u00e9cnica? Para "
        "priorizar detec\u00e7\u00e3o e prote\u00e7\u00e3o.",
    "Comparacao de duas capturas":
        "Compara\u00e7\u00e3o de duas capturas",
    "O que mudou entre as duas ultimas capturas completas de um host.":
        "O que mudou entre as duas \u00faltimas capturas completas de um host.",
    "Visao em 3 camadas":
        "Vis\u00e3o em 3 camadas",
    "Comportamento, vulnerabilidade e conformidade de um host, na pagina do host.":
        "Comportamento, vulnerabilidade e conformidade de um host, na p\u00e1gina do host.",
    "Uma visao unica do host para entregar a quem corrige.":
        "Uma vis\u00e3o \u00fanica do host para entregar a quem corrige.",
    "Alguem se instalou para ficar, escondeu-se ou ganhou privilegio? Para a caca a ameacas.":
        "Algu\u00e9m se instalou para ficar, escondeu-se ou ganhou privil\u00e9gio? Para a ca\u00e7a a "
        "amea\u00e7as.",
    "Bundle STIX 2.1 com os achados da ultima captura de cada host.":
        "Bundle STIX 2.1 com os achados da \u00faltima captura de cada host.",
    "Pacote de intercambio para plataformas de inteligencia (MISP, OpenCTI). A pagina so resume; o "
    "arquivo STIX e o que se importa.":
        "Pacote de interc\u00e2mbio para plataformas de intelig\u00eancia (MISP, OpenCTI). A p\u00e1gina "
        "s\u00f3 resume; o arquivo STIX \u00e9 o que se importa.",
    "Quais vulnerabilidades corrigir primeiro, considerando o que esta de fato em execucao e exposto?":
        "Quais vulnerabilidades corrigir primeiro, considerando o que est\u00e1 de fato em "
        "execu\u00e7\u00e3o e exposto?",
    "Processos que ainda usam a versao antiga de um pacote atualizado.":
        "Processos que ainda usam a vers\u00e3o antiga de um pacote atualizado.",
    "O pacote foi atualizado, mas o processo antigo continua rodando? Para planejar os reinicios que "
    "completam a correcao.":
        "O pacote foi atualizado, mas o processo antigo continua rodando? Para planejar os rein\u00edcios "
        "que completam a corre\u00e7\u00e3o.",
    "Pacotes sem assinatura, chaves por host e definicoes de outra chave.":
        "Pacotes sem assinatura, chaves por host e defini\u00e7\u00f5es de outra chave.",
    "Ha software instalado sem assinatura ou de fornecedor inesperado?":
        "H\u00e1 software instalado sem assinatura ou de fornecedor inesperado?",
    "Contagens por dia e por host, pelo indice em claro.":
        "Contagens por dia e por host, pelo \u00edndice em claro.",
    "O backlog de vulnerabilidades esta diminuindo? Para acompanhar a gestao de correcoes ao longo do "
    "tempo.":
        "O backlog de vulnerabilidades est\u00e1 diminuindo? Para acompanhar a gest\u00e3o de "
        "corre\u00e7\u00f5es ao longo do tempo.",
    "Contato, ultima captura, heartbeat, desvio de relogio e alarmes.":
        "Contato, \u00faltima captura, heartbeat, desvio de rel\u00f3gio e alarmes.",
    "Todos os hosts estao sendo observados e com relogio confiavel?":
        "Todos os hosts est\u00e3o sendo observados e com rel\u00f3gio confi\u00e1vel?",
    "CPU e memoria por host e dia.":
        "CPU e mem\u00f3ria por host e dia.",
    "Algum host esta perto do limite de CPU ou memoria? Para capacidade.":
        "Algum host est\u00e1 perto do limite de CPU ou mem\u00f3ria? Para capacidade.",
    "Metricas do servidor e a configuracao de retencao.":
        "M\u00e9tricas do servidor e a configura\u00e7\u00e3o de reten\u00e7\u00e3o.",
    "O servidor esta saudavel e guardando as capturas pelo tempo definido?":
        "O servidor est\u00e1 saud\u00e1vel e guardando as capturas pelo tempo definido?",
    "Quais comandos foram pedidos aos agentes, por quem, e se concluiram.":
        "Quais comandos foram pedidos aos agentes, por quem, e se conclu\u00edram.",
    "Relatorio pericial de uma captura":
        "Relat\u00f3rio pericial de uma captura",
    "Relatorio tecnico pericial completo de uma captura, na pagina do host.":
        "Relat\u00f3rio t\u00e9cnico pericial completo de uma captura, na p\u00e1gina do host.",
    "O documento tecnico de uma captura para pericia e processo.":
        "O documento t\u00e9cnico de uma captura para per\u00edcia e processo.",
    "Conferencia da serie de capturas de cada host, sem decifrar.":
        "Confer\u00eancia da s\u00e9rie de capturas de cada host, sem decifrar.",
    "A serie de capturas esta integra, sem lacuna nem adulteracao?":
        "A s\u00e9rie de capturas est\u00e1 \u00edntegra, sem lacuna nem adultera\u00e7\u00e3o?",
    "Eventos dos hosts no instante corrigido pelo desvio de relogio.":
        "Eventos dos hosts no instante corrigido pelo desvio de rel\u00f3gio.",
    "Em que ordem as coisas aconteceram entre hosts, com o relogio corrigido?":
        "Em que ordem as coisas aconteceram entre hosts, com o rel\u00f3gio corrigido?",
    "Eventos do periodo em OCSF 1.1 (JSON Lines), para SIEM e data lake.":
        "Eventos do per\u00edodo em OCSF 1.1 (JSON Lines), para SIEM e data lake.",
    "Pacote de intercambio para SIEM e data lake. A pagina so resume; o arquivo OCSF (JSON Lines) e o "
    "que se importa.":
        "Pacote de interc\u00e2mbio para SIEM e data lake. A p\u00e1gina s\u00f3 resume; o arquivo OCSF "
        "(JSON Lines) \u00e9 o que se importa.",
    "Pacote de intercambio para ferramentas forenses. A pagina so resume; o arquivo CASE/UCO "
    "(JSON-LD) e o que se importa.":
        "Pacote de interc\u00e2mbio para ferramentas forenses. A p\u00e1gina s\u00f3 resume; o arquivo "
        "CASE/UCO (JSON-LD) \u00e9 o que se importa.",
    "Banco do servidor indisponivel: nenhum host listado.":
        "Banco do servidor indispon\u00edvel: nenhum host listado.",
    "Linha do tempo de eventos indisponivel.":
        "Linha do tempo de eventos indispon\u00edvel.",
    "O filtro de periodo nao se aplica: vale a ultima captura de cada host.":
        "O filtro de per\u00edodo n\u00e3o se aplica: vale a \u00faltima captura de cada host.",
    "Conformidade OpenSCAP (ultima rodada por perfil)":
        "Conformidade OpenSCAP (\u00faltima rodada por perfil)",
    "Rodadas do OpenSCAP indisponiveis.":
        "Rodadas do OpenSCAP indispon\u00edveis.",
    "Medios":
        "M\u00e9dios",
    "Bases de controles indisponiveis neste servidor.":
        "Bases de controles indispon\u00edveis neste servidor.",
    "LGPD (referencia propria, quando o host trata dados pessoais)":
        "LGPD (refer\u00eancia pr\u00f3pria, quando o host trata dados pessoais)",
    "GDPR (referencia propria, quando o host trata dados pessoais de titulares na Uniao Europeia)":
        "GDPR (refer\u00eancia pr\u00f3pria, quando o host trata dados pessoais de titulares na "
        "Uni\u00e3o Europeia)",
    "Registro de acessos indisponivel.":
        "Registro de acessos indispon\u00edvel.",
    "Cadeia conferida ate a linha":
        "Cadeia conferida at\u00e9 a linha",
    "A cadeia de hashes ainda nao foi conferida neste servidor.":
        "A cadeia de hashes ainda n\u00e3o foi conferida neste servidor.",
    "Base D3FEND nao guardada no servidor: contramedidas nao avaliadas.":
        "Base D3FEND n\u00e3o guardada no servidor: contramedidas n\u00e3o avaliadas.",
    "Indice de vulnerabilidades indisponivel: rode --report-index no servidor.":
        "\u00cdndice de vulnerabilidades indispon\u00edvel: rode --report-index no servidor.",
    "Banco do servidor indisponivel.":
        "Banco do servidor indispon\u00edvel.",
    "Sem periodo informado: ultimos 30 dias.":
        "Sem per\u00edodo informado: \u00faltimos 30 dias.",
    "Metricas do servidor indisponiveis.":
        "M\u00e9tricas do servidor indispon\u00edveis.",
    "Fila de comandos indisponivel.":
        "Fila de comandos indispon\u00edvel.",
    "A cadeia e conferida sempre inteira, desde a primeira captura; o periodo recorta so as contagens "
    "e as datas exibidas.":
        "A cadeia \u00e9 conferida sempre inteira, desde a primeira captura; o per\u00edodo recorta "
        "s\u00f3 as contagens e as datas exibidas.",
    "Fontes de vulnerabilidade indisponiveis neste servidor: CVEs nao avaliados; o que vem do "
    "inventario da captura continua no relatorio.":
        "Fontes de vulnerabilidade indispon\u00edveis neste servidor: CVEs n\u00e3o avaliados; o que vem "
        "do invent\u00e1rio da captura continua no relat\u00f3rio.",
    "Diretoria e gestao":
        "Diretoria e gest\u00e3o",
    "Auditoria, GRC e protecao de dados":
        "Auditoria, GRC e prote\u00e7\u00e3o de dados",
    "Gestao de vulnerabilidades":
        "Gest\u00e3o de vulnerabilidades",
    "Operacoes e infraestrutura":
        "Opera\u00e7\u00f5es e infraestrutura",
    "Pericia":
        "Per\u00edcia",
    "Intercambio com outras ferramentas":
        "Interc\u00e2mbio com outras ferramentas",
    "Ate (UTC)":
        "At\u00e9 (UTC)",
    "Os filtros acima valem para o relatorio do botao clicado; o relatorio diz quais filtros usou e "
    "quais nao se aplicam. O PDF sai do botao Imprimir da pagina HTML. Datas e horarios em UTC.":
        "Os filtros acima valem para o relat\u00f3rio do bot\u00e3o clicado; o relat\u00f3rio diz quais "
        "filtros usou e quais n\u00e3o se aplicam. O PDF sai do bot\u00e3o Imprimir da p\u00e1gina HTML. "
        "Datas e hor\u00e1rios em UTC.",
    "o host escolhido (a captura se escolhe na pagina do host)":
        "o host escolhido (a captura se escolhe na p\u00e1gina do host)",
    "Relatorios":
        "Relat\u00f3rios",
    "ate":
        "at\u00e9",
    "Escolha o relatorio e o host.":
        "Escolha o relat\u00f3rio e o host.",
    "Relatorio desconhecido.":
        "Relat\u00f3rio desconhecido.",
    "Sem permissao para este relatorio.":
        "Sem permiss\u00e3o para este relat\u00f3rio.",
    "O que este relatorio nao mede ou mediu em parte":
        "O que este relat\u00f3rio n\u00e3o mede ou mediu em parte",
    "Versao do servidor":
        "Vers\u00e3o do servidor",
    "Relatorio":
        "Relat\u00f3rio",
    "Normas e referencias":
        "Normas e refer\u00eancias",
    "Mostrando %d de %d linhas. A tabela completa esta no CSV e no JSON.":
        "Mostrando %d de %d linhas. A tabela completa est\u00e1 no CSV e no JSON.",
    "Codigo do segundo fator":
        "C\u00f3digo do segundo fator",
    "(opcional: so se estiver ligado na conta)":
        "(opcional: s\u00f3 se estiver ligado na conta)",
    "Ultimo login":
        "\u00daltimo login",
    "Sessoes":
        "Sess\u00f5es",
    "Acoes":
        "A\u00e7\u00f5es",
    "Novo usuario local":
        "Novo usu\u00e1rio local",
    "A senha inicial aparece uma vez e a troca e exigida no primeiro login. Usuarios do provedor "
    "corporativo (OIDC) entram sem cadastro, com o perfil dos grupos dele.":
        "A senha inicial aparece uma vez e a troca \u00e9 exigida no primeiro login. Usu\u00e1rios do "
        "provedor corporativo (OIDC) entram sem cadastro, com o perfil dos grupos dele.",
    "Busca (acao, detalhe, origem)":
        "Busca (a\u00e7\u00e3o, detalhe, origem)",
    "A identidade por certificado esta desligada: os agentes usam o token compartilhado "
    "(server.agent_auth_mode = token). Para ligar, defina server.agent_port e server.agent_auth_mode "
    "(hibrido ou mtls).":
        "A identidade por certificado est\u00e1 desligada: os agentes usam o token compartilhado "
        "(server.agent_auth_mode = token). Para ligar, defina server.agent_port e server.agent_auth_mode "
        "(hibrido ou mtls).",
    "Serie":
        "S\u00e9rie",
    "Rotulo":
        "R\u00f3tulo",
    "So para o agente (uuid, opcional)":
        "S\u00f3 para o agente (uuid, opcional)",
    "Usuarios":
        "Usu\u00e1rios",
    "Sessao":
        "Sess\u00e3o",
    "Ultimo uso":
        "\u00daltimo uso",
    "Token criado. Copie agora: ele nao aparece de novo.":
        "Token criado. Copie agora: ele n\u00e3o aparece de novo.",
    "Administracao":
        "Administra\u00e7\u00e3o",
    "O endereco deste segredo nao cabe num QR code; use a entrada manual abaixo.":
        "O endere\u00e7o deste segredo n\u00e3o cabe num QR code; use a entrada manual abaixo.",
    "Leia o QR code no aplicativo autenticador (Ente Auth, por exemplo) e confirme com o primeiro "
    "codigo. O QR e o segredo aparecem so agora.":
        "Leia o QR code no aplicativo autenticador (Ente Auth, por exemplo) e confirme com o primeiro "
        "c\u00f3digo. O QR e o segredo aparecem s\u00f3 agora.",
    ", TOTP, SHA1, 6 digitos, 30 segundos.":
        ", TOTP, SHA1, 6 d\u00edgitos, 30 segundos.",
    "Codigo":
        "C\u00f3digo",
    "Desligado. Codigo de 6 digitos de um aplicativo autenticador, pedido a cada login.":
        "Desligado. C\u00f3digo de 6 d\u00edgitos de um aplicativo autenticador, pedido a cada login.",
    ": a captura tem achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": a captura tem achados M\u00e9dio ou acima diferentes da captura anterior do mesmo host.",
    "fora do padrao":
        "fora do padr\u00e3o",
    ": o total de achados Medio ou acima difere do valor mais comum nas ultimas capturas daquele host "
    "(ate doze, nas 24 horas anteriores, sem as do cenario de teste, e com pelo menos tres para "
    "comparar).":
        ": o total de achados M\u00e9dio ou acima difere do valor mais comum nas \u00faltimas capturas "
        "daquele host (at\u00e9 doze, nas 24 horas anteriores, sem as do cen\u00e1rio de teste, e com "
        "pelo menos tr\u00eas para comparar).",
    "critico,":
        "cr\u00edtico,",
    "medio,":
        "m\u00e9dio,",
    "baixo; A15 sao 15 achados altos).":
        "baixo; A15 s\u00e3o 15 achados altos).",
    "marca captura do cenario de teste.":
        "marca captura do cen\u00e1rio de teste.",
    ": achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": achados M\u00e9dio ou acima diferentes da captura anterior do mesmo host.",
    ": intervalo bem maior que o tipico.":
        ": intervalo bem maior que o t\u00edpico.",
    "e o instante no agente;":
        "\u00e9 o instante no agente;",
    "relatorio":
        "relat\u00f3rio",
    "Capturas com achados Medio ou acima diferentes da anterior do mesmo host":
        "Capturas com achados M\u00e9dio ou acima diferentes da anterior do mesmo host",
    "Capturas cujo total de achados Medio ou acima difere do mais comum do host":
        "Capturas cujo total de achados M\u00e9dio ou acima difere do mais comum do host",
    "Intervalos sem captura bem maiores que o tipico do host":
        "Intervalos sem captura bem maiores que o t\u00edpico do host",
    "Clique para listar so esta hora":
        "Clique para listar s\u00f3 esta hora",
    "Captura sem data na custodia: usada a data de coleta":
        "Captura sem data na cust\u00f3dia: usada a data de coleta",
    "Demais eventos: processos, conexoes, arquivos, persistencia, sessoes, comandos":
        "Demais eventos: processos, conex\u00f5es, arquivos, persist\u00eancia, sess\u00f5es, comandos",
    "varios":
        "v\u00e1rios",
    "ultima":
        "\u00faltima",
    "O que e":
        "O que \u00e9",
    "abrir o relatorio do cenario":
        "abrir o relat\u00f3rio do cen\u00e1rio",
    "Modulos que NAO rodaram nesta rodada:":
        "M\u00f3dulos que N\u00c3O rodaram nesta rodada:",
    "Versao":
        "Vers\u00e3o",
    "Licenca":
        "Licen\u00e7a",
    "Buscar por nome, versao, fornecedor ou CVE":
        "Buscar por nome, vers\u00e3o, fornecedor ou CVE",
    "Chave GPG que assinou o pacote, lida da assinatura do cabecalho RPM (Key ID); o numero entre "
    "parenteses e de pacotes":
        "Chave GPG que assinou o pacote, lida da assinatura do cabe\u00e7alho RPM (Key ID); o n\u00famero "
        "entre par\u00eanteses \u00e9 de pacotes",
    "nao":
        "n\u00e3o",
    "Vulnerabilidades com acao":
        "Vulnerabilidades com a\u00e7\u00e3o",
    "Resposta por tecnica (MITRE D3FEND)":
        "Resposta por t\u00e9cnica (MITRE D3FEND)",
    "Acao forense dos achados":
        "A\u00e7\u00e3o forense dos achados",
    "Correcao das vulnerabilidades":
        "Corre\u00e7\u00e3o das vulnerabilidades",
    "Mostra so os itens ligados ao selecionado; liga sozinho ao clicar num item":
        "Mostra s\u00f3 os itens ligados ao selecionado; liga sozinho ao clicar num item",
    "So ligados":
        "S\u00f3 ligados",
    "1. Fato tecnico":
        "1. Fato t\u00e9cnico",
    "3. Custodia e governanca":
        "3. Cust\u00f3dia e governan\u00e7a",
    "Mostrar ou ocultar System, Storage e Network, para dar espaco a arvore":
        "Mostrar ou ocultar System, Storage e Network, para dar espa\u00e7o \u00e0 \u00e1rvore",
    "Ordem sugerida para ler este relatorio":
        "Ordem sugerida para ler este relat\u00f3rio",
    "Ocultar inventario":
        "Ocultar invent\u00e1rio",
    "o que esta errado":
        "o que est\u00e1 errado",
    "o que esta exposto":
        "o que est\u00e1 exposto",
    "que tecnica e":
        "que t\u00e9cnica \u00e9",
    "Badges da arvore de processos":
        "Badges da \u00e1rvore de processos",
    "Validade em dias (ate %d)":
        "Validade em dias (at\u00e9 %d)",
    "Usuario %s criado. Senha inicial (aparece so agora): %s":
        "Usu\u00e1rio %s criado. Senha inicial (aparece s\u00f3 agora): %s",
    "%d fora do padrao":
        "%d fora do padr\u00e3o",
    "%d achado(s) Medio ou acima; o comum nas %d capturas anteriores deste host e %d":
        "%d achado(s) M\u00e9dio ou acima; o comum nas %d capturas anteriores deste host \u00e9 %d",
    "%sCenario%s: entregue ao agente, hora de entrega nao registrada":
        "%sCen\u00e1rio%s: entregue ao agente, hora de entrega n\u00e3o registrada",
    "%sCenario pedido%s: aguardando o agente buscar o pedido (pedido ha":
        "%sCen\u00e1rio pedido%s: aguardando o agente buscar o pedido (pedido h\u00e1",
    "%sCenario%s MONTANDO e capturando: ha":
        "%sCen\u00e1rio%s MONTANDO e capturando: h\u00e1",
    "%sCENARIO ATIVO%s: rodando ha":
        "%sCEN\u00c1RIO ATIVO%s: rodando h\u00e1",
    "(termina as %s)":
        "(termina \u00e0s %s)",
    "%scaptura ja feita as %s (unica da rodada)":
        "%scaptura j\u00e1 feita \u00e0s %s (\u00fanica da rodada)",
    "%sUltimo cenario%s: %s a %s (%s), encerrado":
        "%s\u00daltimo cen\u00e1rio%s: %s a %s (%s), encerrado",
    "%sCenario%s FALHOU: ver o registro de comandos":
        "%sCen\u00e1rio%s FALHOU: ver o registro de comandos",
    "%sCenario%s cancelado":
        "%sCen\u00e1rio%s cancelado",
    "%d artefato(s) gerado(s) e NAO detectado(s)":
        "%d artefato(s) gerado(s) e N\u00c3O detectado(s)",
    "tudo o que foi gerado foi detectado (%d de %d), mas o cenario NAO rodou completo":
        "tudo o que foi gerado foi detectado (%d de %d), mas o cen\u00e1rio N\u00c3O rodou completo",
    "cenario completo: %d de %d detectados":
        "cen\u00e1rio completo: %d de %d detectados",
    "%sAfericao do cenario de teste: %s":
        "%sAferi\u00e7\u00e3o do cen\u00e1rio de teste: %s",
    "(%s): %d em uso por algum processo, %d com CVE de acao ou a conferir, %d com endereco em escuta. "
    "Assinatura: %s.":
        "(%s): %d em uso por algum processo, %d com CVE de a\u00e7\u00e3o ou a conferir, %d com "
        "endere\u00e7o em escuta. Assinatura: %s.",
    "Vulnerabilidades nao avaliadas nesta captura (%s): a coluna CVE fica vazia por isso, nao por "
    "ausencia de CVE.":
        "Vulnerabilidades n\u00e3o avaliadas nesta captura (%s): a coluna CVE fica vazia por isso, "
        "n\u00e3o por aus\u00eancia de CVE.",
    "Sys-Inspector | Visao em 3 camadas | %s":
        "Sys-Inspector | Vis\u00e3o em 3 camadas | %s",
    "LGPD: referencia da ferramenta, %s":
        "LGPD: refer\u00eancia da ferramenta, %s",
    "Coleta e custodia desta captura (%s)":
        "Coleta e cust\u00f3dia desta captura (%s)",
    "Nenhuma vulnerabilidade com prioridade de acao (%s).":
        "Nenhuma vulnerabilidade com prioridade de a\u00e7\u00e3o (%s).",
    "e mais %d na aba Vulnerabilidades do relatorio.":
        "e mais %d na aba Vulnerabilidades do relat\u00f3rio.",
    "%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem":
        "%d achado(s) acima de Info; %d registro(s) Info n\u00e3o entram nesta contagem",
    "Criterio":
        "Crit\u00e9rio",
    "Mostra os achados que citam esta tecnica":
        "Mostra os achados que citam esta t\u00e9cnica",
    "O processo terminou antes da captura e nao esta na arvore":
        "O processo terminou antes da captura e n\u00e3o est\u00e1 na \u00e1rvore",
    "Referencia da ferramenta, no topo da aba":
        "Refer\u00eancia da ferramenta, no topo da aba",
    "Sem acao do D3FEND ligada a esta tecnica":
        "Sem a\u00e7\u00e3o do D3FEND ligada a esta t\u00e9cnica",
    "abra o cartao da tecnica; o bloco O que fazer traz as acoes do D3FEND (detectar, isolar, "
    "endurecer, remover) e o botao Ver achados volta aos achados que a citam. As normas ficam "
    "recolhidas no fim do cartao.":
        "abra o cart\u00e3o da t\u00e9cnica; o bloco O que fazer traz as a\u00e7\u00f5es do D3FEND "
        "(detectar, isolar, endurecer, remover) e o bot\u00e3o Ver achados volta aos achados que a citam. "
        "As normas ficam recolhidas no fim do cart\u00e3o.",
    "erro no modulo: %s":
        "erro no m\u00f3dulo: %s",
    "modulo pulado nesta rodada":
        "m\u00f3dulo pulado nesta rodada",
    "modulo pulado: %s":
        "m\u00f3dulo pulado: %s",
    'captura %s: assinatura do agente invalida ou com chave divergente':
        "captura %s: assinatura do agente inv\u00e1lida ou com chave divergente",
    'captura %s: o carimbo de tempo nao cobre o registro':
        "captura %s: o carimbo de tempo n\u00e3o cobre o registro",
    'invalida':
        "inv\u00e1lida",
    'valido':
        "v\u00e1lido",
    'invalido':
        "inv\u00e1lido",
    'nao conferido':
        "n\u00e3o conferido",
    'Nenhuma chave de assinatura cadastrada para este agente: as assinaturas nao sao conferidas.':
        "Nenhuma chave de assinatura cadastrada para este agente: as assinaturas n\u00e3o s\u00e3o conferidas.",
    'Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com carimbo valido.':
        "Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com carimbo v\u00e1lido.",
    "nao estava em execucao na janela da captura":
        "n\u00e3o estava em execu\u00e7\u00e3o na janela da captura",
    "atencao":
        "aten\u00e7\u00e3o",
    "Agendar na proxima manutencao":
        "Agendar na pr\u00f3xima manuten\u00e7\u00e3o",
    "Verificar se o mantenedor ou o repositorio aplicou o patch":
        "Verificar se o mantenedor ou o reposit\u00f3rio aplicou o patch",
    "modulo %s ausente no chaos_maker deste agente (versao %s)":
        "m\u00f3dulo %s ausente no chaos_maker deste agente (vers\u00e3o %s)",
    "chaos_maker deste agente anterior a 2.0.0: o modulo %s pode nao existir nele":
        "chaos_maker deste agente anterior a 2.0.0: o m\u00f3dulo %s pode n\u00e3o existir nele",
    "Agente na versao %s e servidor na %s: atualize o agente antes do cenario":
        "Agente na vers\u00e3o %s e servidor na %s: atualize o agente antes do cen\u00e1rio",
    "Clique no host para abrir o resumo; o atalho leva a captura mais recente dele.":
        "Clique no host para abrir o resumo; o atalho leva \u00e0 captura mais recente dele.",
    # /fontes screen.
    "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece so no servidor: os agentes nao precisam de instalacao nem de download para estas bases. Esta tela so mostra o que esta guardado; baixar e importar sao feitos no servidor, pelo comando, e a data do conteudo e a do arquivo publicado, nao a do download.":
        "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece s\u00f3 no servidor: os agentes n\u00e3o precisam de instala\u00e7\u00e3o nem de download para estas bases. Esta tela s\u00f3 mostra o que est\u00e1 guardado; baixar e importar s\u00e3o feitos no servidor, pelo comando, e a data do conte\u00fado \u00e9 a do arquivo publicado, n\u00e3o a do download.",
    "Nenhuma base guardada: as abas do relatorio mostram \"nao avaliado\".":
        "Nenhuma base guardada: as abas do relat\u00f3rio mostram \"n\u00e3o avaliado\".",
    "Nao guardada(s):":
        "N\u00e3o guardada(s):",
    "Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"nao avaliado\"):":
        "Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"n\u00e3o avaliado\"):",
    "Agente sem os_id no registro (versao anterior):":
        "Agente sem os_id no registro (vers\u00e3o anterior):",
    # [AUD-215] Texts marked with t() on the screens and in the report.
    "%d acesso(s) a esta captura registrados no servidor, com usuario, origem e rota; cadeia de %d registro(s) conferida. Ultimos: %s":
        "%d acesso(s) a esta captura registrados no servidor, com usu\u00e1rio, origem e rota; cadeia de %d registro(s) conferida. \u00daltimos: %s",
    "%s em execucao no agente":
        "%s em execu\u00e7\u00e3o no agente",
    "Nada em execucao agora.":
        "Nada em execu\u00e7\u00e3o agora.",
    "Ultimo pedido:":
        "\u00daltimo pedido:",
    "assinatura nao conferida na gravacao desta captura":
        "assinatura n\u00e3o conferida na grava\u00e7\u00e3o desta captura",
    "digest %s, chave %s; conferencia nao feita na gravacao":
        "digest %s, chave %s; confer\u00eancia n\u00e3o feita na grava\u00e7\u00e3o",
    "digest %s; conteudo: %s; elo com a anterior: %s; chave %s; assinatura: %s":
        "digest %s; conte\u00fado: %s; elo com a anterior: %s; chave %s; assinatura: %s",
    "hora de entrega nao registrada":
        "hora de entrega n\u00e3o registrada",
    "hora do desfecho nao registrada":
        "hora do desfecho n\u00e3o registrada",
    "o registro de acessos nao pode ser lido: %s":
        "o registro de acessos n\u00e3o pode ser lido: %s",
    "origem nao informada":
        "origem n\u00e3o informada",
    "sem impressao digital da chave":
        "sem impress\u00e3o digital da chave",
    "sem impressao digital":
        "sem impress\u00e3o digital",
    "impressao no registro %s":
        "impress\u00e3o no registro %s",
    "%s (ha %s)":
        "%s (h\u00e1 %s)",
    "pedido as %s":
        "pedido \u00e0s %s",
    "as %s":
        "\u00e0s %s",
    "ha":
        "h\u00e1",
    "%s foi concluido":
        "%s foi conclu\u00eddo",
    "concluido":
        "conclu\u00eddo",
    "cenario de teste":
        "cen\u00e1rio de teste",
    "reinicio do agente":
        "rein\u00edcio do agente",
    "troca de cadencia":
        "troca de cad\u00eancia",
    "no agente: cenario + captura":
        "no agente: cen\u00e1rio + captura",
    "desvio do relogio do host nao medido nesta captura":
        "desvio do rel\u00f3gio do host n\u00e3o medido nesta captura",
    "pacotes .deb nao trazem chave por pacote: a confianca vem da assinatura do repositorio":
        "pacotes .deb n\u00e3o trazem chave por pacote: a confian\u00e7a vem da assinatura do reposit\u00f3rio",
    "(%d tecnica)": "(%d t\u00e9cnica)",
    "(%d tecnicas)": "(%d t\u00e9cnicas)",
    "LGPD: referencia da ferramenta, quando o host trata dados pessoais":
        "LGPD: refer\u00eancia da ferramenta, quando o host trata dados pessoais",
    "Coleta e custodia desta captura (%d atencao, %d atendido, %d nao medido)":
        "Coleta e cust\u00f3dia desta captura (%d aten\u00e7\u00e3o, %d atendido, %d n\u00e3o medido)",
    "O servidor ja tem atualizacao diaria agendada pelo sys-inspector-feeds.timer "
    "(instalado e ligado pelo pacote do servidor).":
        "O servidor j\u00e1 tem atualiza\u00e7\u00e3o di\u00e1ria agendada pelo "
        "sys-inspector-feeds.timer (instalado e ligado pelo pacote do servidor).",
    "Para atualizar ja, vulnerabilidades e controles:":
        "Para atualizar j\u00e1, vulnerabilidades e controles:",
    "(nao avaliado)":
        "(n\u00e3o avaliado)",
    "+%d de bit(s) que esta versao ainda nao sabe nomear":
        "+%d de bit(s) que esta vers\u00e3o ainda n\u00e3o sabe nomear",
    "Coleta e Custodia":
        "Coleta e Cust\u00f3dia",
    "Severidade %s. O numero e um campo de bits, nao uma magnitude: cada bit e um sinal observado.\nSinais presentes (score %d):\n%s":
        "Severidade %s. O n\u00famero \u00e9 um campo de bits, n\u00e3o uma magnitude: cada bit \u00e9 um sinal observado.\nSinais presentes (score %d):\n%s",
    "Severidade %s (score %d), o pior da subarvore.\nEste processo soma %d.\nSinais no maximo da subarvore:\n%s":
        "Severidade %s (score %d), o pior da sub\u00e1rvore.\nEste processo soma %d.\nSinais no m\u00e1ximo da sub\u00e1rvore:\n%s",
    ' &middot; relatorio assim que a captura chegar':
        ' &middot; relat\xf3rio assim que a captura chegar',
    '%s; %d %s, em %d linha(s): o evento repetido aparece uma vez, com a contagem. Ordem cronologica corrigida pelo desvio de relogio de cada host. A correlacao acima analisa exatamente esta janela. O simbolo &#8631; leva do evento ao processo na arvore do relatorio.':
        '%s; %d %s, em %d linha(s): o evento repetido aparece uma vez, com a contagem. Ordem cronol\xf3gica corrigida pelo desvio de rel\xf3gio de cada host. A correla\xe7\xe3o acima analisa exatamente esta janela. O s\xedmbolo &#8631; leva do evento ao processo na \xe1rvore do relat\xf3rio.',
    "&#9760; CENARIO ATIVO%s: rodando ha <span data-cen-desde='%d'>%s</span> de %s, faltam <b><span data-cen-ate='%d'>%s</span></b> (termina as %s)":
        "&#9760; CEN\xc1RIO ATIVO%s: rodando h\xe1 <span data-cen-desde='%d'>%s</span> de %s, faltam <b><span data-cen-ate='%d'>%s</span></b> (termina \xe0s %s)",
    "&#9760; Cenario pedido%s: aguardando o agente buscar o pedido (pedido ha <span data-cen-desde='%d'>%s</span>)":
        "&#9760; Cen\xe1rio pedido%s: aguardando o agente buscar o pedido (pedido h\xe1 <span data-cen-desde='%d'>%s</span>)",
    '&#9760; Cenario%s FALHOU: ver o registro de comandos':
        '&#9760; Cen\xe1rio%s FALHOU: ver o registro de comandos',
    "&#9760; Cenario%s MONTANDO e capturando: ha <span data-cen-desde='%d'>%s</span>":
        "&#9760; Cen\xe1rio%s MONTANDO e capturando: h\xe1 <span data-cen-desde='%d'>%s</span>",
    '&#9760; Cenario%s cancelado':
        '&#9760; Cen\xe1rio%s cancelado',
    '&#9760; Cenario%s: entregue ao agente, hora de entrega nao registrada':
        '&#9760; Cen\xe1rio%s: entregue ao agente, hora de entrega n\xe3o registrada',
    '&#9760; Ultimo cenario%s: %s a %s (%s), encerrado':
        '&#9760; \xdaltimo cen\xe1rio%s: %s a %s (%s), encerrado',
    ' &middot; captura ja feita as %s (unica da rodada)':
        ' &middot; captura j\xe1 feita \xe0s %s (\xfanica da rodada)',
    'Exibindo so os %d eventos mais recentes %s; ha mais. Escolha uma hora na faixa acima, restrinja por tipo de evento, ou abra o dia pelo calendario de Capturas / Coletas e escolha uma captura.':
        'Exibindo s\xf3 os %d eventos mais recentes %s; h\xe1 mais. Escolha uma hora na faixa acima, restrinja por tipo de evento, ou abra o dia pelo calend\xe1rio de Capturas / Coletas e escolha uma captura.',
    'Usuario <b>%s</b>, perfil <b>%s</b>, entrada %s%s.':
        'Usu\xe1rio <b>%s</b>, perfil <b>%s</b>, entrada %s%s.',
    ', conta de emergencia':
        ', conta de emerg\xeancia',
    'desde o ultimo ponto conferido':
        'desde o \xfaltimo ponto conferido',
    'distribuicao nao informada':
        'distribui\xe7\xe3o n\xe3o informada',
    'total de eventos nao pode ser lido (ver o log do servidor)':
        'total de eventos n\xe3o pode ser lido (ver o log do servidor)',
    'Proxima captura, mais recente que esta':
        'Pr\xf3xima captura, mais recente que esta',
    'clique para ver so este tipo':
        'clique para ver s\xf3 este tipo',
    'marco':
        'mar\xe7o',
    'sab':
        's\xe1b',
    'tecnica MITRE ATT&CK':
        't\xe9cnica MITRE ATT&CK',
    'Controles e resposta: nao avaliados nesta captura.':
        'Controles e resposta: n\xe3o avaliados nesta captura.',
    'controles nao avaliados nesta captura':
        'controles n\xe3o avaliados nesta captura',
    'Atribuicao':
        'Atribui\xe7\xe3o',
    'Conteudo de':
        'Conte\xfado de',
    'Componentes remotos do conteudo nao avaliados (o agente nao busca na rede): %s. As correcoes de pacote que eles conferem sao cruzadas pelo servidor na aba Vulnerabilidades.':
        'Componentes remotos do conte\xfado n\xe3o avaliados (o agente n\xe3o busca na rede): %s. As corre\xe7\xf5es de pacote que eles conferem s\xe3o cruzadas pelo servidor na aba Vulnerabilidades.',
    'Aquisicao de memoria do host e analise do que oculta o processo':
        'Aquisi\xe7\xe3o de mem\xf3ria do host e an\xe1lise do que oculta o processo',
    'a ocultacao acontece no kernel ou na biblioteca, fora do alcance da captura':
        'a oculta\xe7\xe3o acontece no kernel ou na biblioteca, fora do alcance da captura',
    'Exame do arquivo fora do host: conteudo, quem o criou, quando, e o que ele executa':
        'Exame do arquivo fora do host: conte\xfado, quem o criou, quando, e o que ele executa',
    'arquivo de pacote que nao confere com o pacote':
        'arquivo de pacote que n\xe3o confere com o pacote',
    'mecanismo de persistencia colocado fora do gerenciador de pacotes':
        'mecanismo de persist\xeancia colocado fora do gerenciador de pacotes',
    'revisao da configuracao do host contra o perfil %s':
        'revis\xe3o da configura\xe7\xe3o do host contra o perfil %s',
    'Exame do conteiner e do host a partir da imagem e das montagens':
        'Exame do cont\xeainer e do host a partir da imagem e das montagens',
    'a captura mostra o movimento, nao o que foi alcancado no host':
        'a captura mostra o movimento, n\xe3o o que foi alcan\xe7ado no host',
    'Copia do programa da pasta temporaria e da linha do tempo da pasta':
        'C\xf3pia do programa da pasta tempor\xe1ria e da linha do tempo da pasta',
    'o conteudo do programa e quem o gravou dizem se e carga baixada ou instalador':
        'o conte\xfado do programa e quem o gravou dizem se \xe9 carga baixada ou instalador',
    'Copia do executavel renomeado e da linha do tempo do diretorio':
        'C\xf3pia do execut\xe1vel renomeado e da linha do tempo do diret\xf3rio',
    'o nome e o diretorio da copia dizem a intencao de quem a criou':
        'o nome e o diret\xf3rio da c\xf3pia dizem a inten\xe7\xe3o de quem a criou',
    'Analise do binario fora do host (engenharia reversa)':
        'An\xe1lise do bin\xe1rio fora do host (engenharia reversa)',
    'a regra diz que o padrao existe, nao o que ele faz':
        'a regra diz que o padr\xe3o existe, n\xe3o o que ele faz',
    'Falha explorada no kernel ou num programa privilegiado para virar root sem passar por um mecanismo legitimo de elevacao, como sudo ou su.':
        'Falha explorada no kernel ou num programa privilegiado para virar root sem passar por um mecanismo leg\xedtimo de eleva\xe7\xe3o, como sudo ou su.',
    'Aquisicao de memoria do host e linha do tempo da sessao do usuario':
        'Aquisi\xe7\xe3o de mem\xf3ria do host e linha do tempo da sess\xe3o do usu\xe1rio',
    'a escalada pode ter vindo de uma falha do kernel, que a captura nao mostra':
        'a escalada pode ter vindo de uma falha do kernel, que a captura n\xe3o mostra',
    'Configuracao do conteiner no runtime (inspect) e das montagens do host':
        'Configura\xe7\xe3o do cont\xeainer no runtime (inspect) e das montagens do host',
    'a captura mostra o privilegio, nao a imagem nem quem iniciou o conteiner':
        'a captura mostra o privil\xe9gio, n\xe3o a imagem nem quem iniciou o cont\xeainer',
    'inferido da serie de capturas':
        'inferido da s\xe9rie de capturas',
    'Inferido pela comparacao das duas capturas, nao medido.':
        'Inferido pela compara\xe7\xe3o das duas capturas, n\xe3o medido.',
    'Conferencia com os registros do kernel: %d processo(s) iniciado(s) entre as capturas, %d sem registro de execucao.':
        'Confer\xeancia com os registros do kernel: %d processo(s) iniciado(s) entre as capturas, %d sem registro de execu\xe7\xe3o.',
    'O kernel descartou eventos no intervalo; a conferencia nao conclui.':
        'O kernel descartou eventos no intervalo; a confer\xeancia n\xe3o conclui.',
    'Maquina de referencia gravada.':
        'M\xe1quina de refer\xeancia gravada.',
    'Referencia recusada: a captura informada nao existe para o host escolhido. Nada foi gravado.':
        'Refer\xeancia recusada: a captura informada n\xe3o existe para o host escolhido. Nada foi gravado.',
    'Maquina de referencia':
        'M\xe1quina de refer\xeancia',
    'o resumo da captura de referencia mudou desde a escolha: confira a cadeia de custodia':
        'o resumo da captura de refer\xeancia mudou desde a escolha: confira a cadeia de cust\xf3dia',
    'a captura de referencia tem problema na conferencia de custodia':
        'a captura de refer\xeancia tem problema na confer\xeancia de cust\xf3dia',
    'resumo e custodia da captura de referencia conferidos':
        'resumo e cust\xf3dia da captura de refer\xeancia conferidos',
    'Referencia: %s, captura #%s, escolhida por %s em %s; %s.':
        'Refer\xeancia: %s, captura #%s, escolhida por %s em %s; %s.',
    'Host de referencia':
        'Host de refer\xeancia',
    'Remover referencia':
        'Remover refer\xeancia',
    'Sem numero de captura, vale a mais recente do host escolhido no momento de gravar. Uma referencia ja invadida ensina o errado: escolha uma captura conferida.':
        'Sem n\xfamero de captura, vale a mais recente do host escolhido no momento de gravar. Uma refer\xeancia j\xe1 invadida ensina o errado: escolha uma captura conferida.',
    'Nao foi possivel decifrar uma das duas capturas.':
        'N\xe3o foi poss\xedvel decifrar uma das duas capturas.',
    'Servicos habilitados':
        'Servi\xe7os habilitados',
    'nao capturado na %s':
        'n\xe3o capturado na %s',
    'referencia':
        'refer\xeancia',
    '%d diferenca(s)':
        '%d diferen\xe7a(s)',
    'so nesta captura':
        's\xf3 nesta captura',
    'so na referencia':
        's\xf3 na refer\xeancia',
    'Ultima captura deste host (#%s) contra a referencia':
        '\xdaltima captura deste host (#%s) contra a refer\xeancia',
    ' maquina de referencia':
        ' m\xe1quina de refer\xeancia',
    'Comparar a ultima captura com a de uma maquina de referencia':
        'Comparar a \xfaltima captura com a de uma m\xe1quina de refer\xeancia',
    'no dia %s, das %02d:%02d as %02d:%02d':
        'no dia %s, das %02d:%02d \xe0s %02d:%02d',
    'Exibindo so os %d eventos mais recentes %s, a partir de %s; ha mais antes. Escolha uma hora e um trecho de 10 minutos na faixa de horas, ou restrinja por tipo de evento.':
        'Exibindo s\xf3 os %d eventos mais recentes %s, a partir de %s; h\xe1 mais antes. Escolha uma hora e um trecho de 10 minutos na faixa de horas, ou restrinja por tipo de evento.',
    'Calendario':
        'Calend\xe1rio',
    'Comparar com a ultima captura antes do cenario de teste':
        'Comparar com a \xfaltima captura antes do cen\xe1rio de teste',
    'Antes do cenario':
        'Antes do cen\xe1rio',
    'Todas as capturas deste agente e a comparacao entre quaisquer duas':
        'Todas as capturas deste agente e a compara\xe7\xe3o entre quaisquer duas',
    'Calendario deste host: capturas e eventos, nas duas abas':
        'Calend\xe1rio deste host: capturas e eventos, nas duas abas',
    'Calendario deste host':
        'Calend\xe1rio deste host',
    'Onde voce esta':
        'Onde voc\xea est\xe1',
    'abrir a captura mais proxima':
        'abrir a captura mais pr\xf3xima',
    'Exibindo as %d capturas mais recentes de %d guardadas. Para as mais antigas, escolha o dia no calendario ou compare por data e hora no quadro abaixo.':
        'Exibindo as %d capturas mais recentes de %d guardadas. Para as mais antigas, escolha o dia no calend\xe1rio ou compare por data e hora no quadro abaixo.',
    'comparar com antes do cenario':
        'comparar com antes do cen\xe1rio',
    'Cenario de teste neste dia:':
        'Cen\xe1rio de teste neste dia:',
    'relatorio do cenario':
        'relat\xf3rio do cen\xe1rio',
    'Sys-Inspector v%d.%d.%d | Calendario: todos os hosts':
        'Sys-Inspector v%d.%d.%d | Calend\xe1rio: todos os hosts',
    'Calendario: todos os hosts':
        'Calend\xe1rio: todos os hosts',
    'Calendario: %s':
        'Calend\xe1rio: %s',
    'sem versao corrigida':
        'sem vers\xe3o corrigida',
    '<b>%d vulnerabilidade(s)</b> no produto <code>%s</code>: %d imediata(s), %d alta(s), %d a planejar. Sem correcao publicada: %d. Definicoes nao avaliadas: %d.':
        '<b>%d vulnerabilidade(s)</b> no produto <code>%s</code>: %d imediata(s), %d alta(s), %d a planejar. Sem corre\xe7\xe3o publicada: %d. Defini\xe7\xf5es n\xe3o avaliadas: %d.',
    'Esta fonte so lista o que ja tem correcao: vulnerabilidade sem correcao publicada nao aparece aqui.':
        'Esta fonte s\xf3 lista o que j\xe1 tem corre\xe7\xe3o: vulnerabilidade sem corre\xe7\xe3o publicada n\xe3o aparece aqui.',
    'A conferir: pacote vulneravel assinado por outra chave (%d)':
        'A conferir: pacote vulner\xe1vel assinado por outra chave (%d)',
    'em uso e com exploracao registrada (KEV) ou provavel (EPSS)':
        'em uso e com explora\xe7\xe3o registrada (KEV) ou prov\xe1vel (EPSS)',
    'em uso com CVSS alto, ou com exploracao registrada no KEV':
        'em uso com CVSS alto, ou com explora\xe7\xe3o registrada no KEV',
    'demais casos: sem uso observado ou sem sinal de exploracao':
        'demais casos: sem uso observado ou sem sinal de explora\xe7\xe3o',
    'pacote com o mesmo nome e versao de um vulneravel, assinado por outra chave, que a fonte do produto nao avalia':
        'pacote com o mesmo nome e vers\xe3o de um vulner\xe1vel, assinado por outra chave, que a fonte do produto n\xe3o avalia',
    'Mais %d vulnerabilidade(s) sem correcao publicada e fora do KEV nao aparecem nesta pagina. A lista completa esta no menu Relatorios, em Priorizacao de vulnerabilidades por execucao, com exportacao em CSV.':
        'Mais %d vulnerabilidade(s) sem corre\xe7\xe3o publicada e fora do KEV n\xe3o aparecem nesta p\xe1gina. A lista completa est\xe1 no menu Relat\xf3rios, em Prioriza\xe7\xe3o de vulnerabilidades por execu\xe7\xe3o, com exporta\xe7\xe3o em CSV.',
    'ignora as permissoes de leitura, gravacao e execucao dos arquivos':
        'ignora as permiss\xf5es de leitura, grava\xe7\xe3o e execu\xe7\xe3o dos arquivos',
    'le qualquer arquivo e percorre qualquer pasta, sem olhar as permissoes':
        'l\xea qualquer arquivo e percorre qualquer pasta, sem olhar as permiss\xf5es',
    'troca de usuario, inclusive para root':
        'troca de usu\xe1rio, inclusive para root',
    'abre sockets brutos: le e forja pacotes de rede':
        'abre sockets brutos: l\xea e forja pacotes de rede',
    'carrega e remove modulos do kernel':
        'carrega e remove m\xf3dulos do kernel',
    'le e altera a memoria de outros processos':
        'l\xea e altera a mem\xf3ria de outros processos',
    'administracao ampla do sistema (montagens, namespaces e outras); quase equivale a root':
        'administra\xe7\xe3o ampla do sistema (montagens, namespaces e outras); quase equivale a root',
    'desligado: um programa executado por este processo pode ganhar privilegio, por setuid por exemplo':
        'desligado: um programa executado por este processo pode ganhar privil\xe9gio, por setuid por exemplo',
    'ligado: nenhum programa executado por este processo ganha privilegio':
        'ligado: nenhum programa executado por este processo ganha privil\xe9gio',
    'modo estrito: so read, write, exit e sigreturn':
        'modo estrito: s\xf3 read, write, exit e sigreturn',
    'mascara das capabilities efetivas: nenhuma ativa':
        'm\xe1scara das capabilities efetivas: nenhuma ativa',
    'mascara das capabilities efetivas: todas ativas, o normal de um processo de root sem restricao':
        'm\xe1scara das capabilities efetivas: todas ativas, o normal de um processo de root sem restri\xe7\xe3o',
    'mascara das capabilities efetivas: parte delas ativa':
        'm\xe1scara das capabilities efetivas: parte delas ativa',
    'nao obtida':
        'n\xe3o obtida',
    '%s; conteudo de %s; obtido %s; SHA-256 %s':
        '%s; conte\xfado de %s; obtido %s; SHA-256 %s',
    'executa o binario':
        'executa o bin\xe1rio',
    'usa copia apagada':
        'usa c\xf3pia apagada',
    'Leva ao processo na arvore (PID %s)':
        'Leva ao processo na \xe1rvore (PID %s)',
    'Fontes e criterio':
        'Fontes e crit\xe9rio',
    'Mostrar so:':
        'Mostrar s\xf3:',
    'Processos que ainda usam a copia apagada de um arquivo do pacote, a versao antiga em memoria (%d)':
        'Processos que ainda usam a c\xf3pia apagada de um arquivo do pacote, a vers\xe3o antiga em mem\xf3ria (%d)',
    'Vulnerabilidades nao avaliadas':
        'Vulnerabilidades n\xe3o avaliadas',
    'Abrir este processo na arvore da captura #%s':
        'Abrir este processo na \xe1rvore da captura #%s',
    'Abrir o relatorio desta captura':
        'Abrir o relat\xf3rio desta captura',
    'A captura escolhida como depois e mais antiga que a de antes: o que aparece aqui como novo, na verdade, deixou de existir. Use inverter para ler na ordem do tempo.':
        'A captura escolhida como depois \xe9 mais antiga que a de antes: o que aparece aqui como novo, na verdade, deixou de existir. Use inverter para ler na ordem do tempo.',
    'pai [%s] nao esta nesta captura: a origem se perdeu':
        'pai [%s] n\xe3o est\xe1 nesta captura: a origem se perdeu',
    'mostrar so o que tem risco ou achado':
        'mostrar s\xf3 o que tem risco ou achado',
    'metrica':
        'm\xe9trica',
    'rede: conexao ativa':
        'rede: conex\xe3o ativa',
    'caminho gravavel por qualquer usuario':
        'caminho grav\xe1vel por qualquer usu\xe1rio',
    'pai e o init: servico, ou processo que perdeu quem o criou':
        'pai \xe9 o init: servi\xe7o, ou processo que perdeu quem o criou',
    'executavel':
        'execut\xe1vel',
    'Criada pelo proprio kernel: roda como root por natureza':
        'Criada pelo pr\xf3prio kernel: roda como root por natureza',
    'Duracao':
        'Dura\xe7\xe3o',
    'Executa a partir de diretorio gravavel por qualquer um':
        'Executa a partir de diret\xf3rio grav\xe1vel por qualquer um',
    'Pai e o init: perdeu o processo que o criou, o que apaga a origem':
        'Pai \xe9 o init: perdeu o processo que o criou, o que apaga a origem',
    'Tinha conexao de rede ativa no momento da captura':
        'Tinha conex\xe3o de rede ativa no momento da captura',
    'Rodava como root: o alcance de um comprometimento e total':
        'Rodava como root: o alcance de um comprometimento \xe9 total',
    'Apareceram na captura mais recente e nao existiam antes.':
        'Apareceram na captura mais recente e n\xe3o existiam antes.',
    'Nao existiam na captura anterior. Um processo novo com risco alto e o ponto de partida usual da investigacao.':
        'N\xe3o existiam na captura anterior. Um processo novo com risco alto \xe9 o ponto de partida usual da investiga\xe7\xe3o.',
    'Continuaram vivos, mas algo mudou neles: executavel, dono, processo pai ou linha de comando. Uso de CPU e memoria sao ignorados de proposito, porque oscilam a cada ciclo e esconderiam o que importa.':
        'Continuaram vivos, mas algo mudou neles: execut\xe1vel, dono, processo pai ou linha de comando. Uso de CPU e mem\xf3ria s\xe3o ignorados de prop\xf3sito, porque oscilam a cada ciclo e esconderiam o que importa.',
    'Existiam antes e nao existem mais. Importa tanto quanto o que surgiu: pode ser o artefato que se apagou depois de agir. Cada um abre na captura de antes, onde ainda existia.':
        'Existiam antes e n\xe3o existem mais. Importa tanto quanto o que surgiu: pode ser o artefato que se apagou depois de agir. Cada um abre na captura de antes, onde ainda existia.',
    'Sumir nao significa resolvido: o artefato pode ter sido removido para encobrir rastro. O fato e relatado; a conclusao cabe ao analista.':
        'Sumir n\xe3o significa resolvido: o artefato pode ter sido removido para encobrir rastro. O fato \xe9 relatado; a conclus\xe3o cabe ao analista.',
    'Este achado nao esta nesta captura.':
        'Este achado n\xe3o est\xe1 nesta captura.',
    'nao registrado':
        'n\xe3o registrado',
    'Eventos com o relogio de cada host corrigido.':
        'Eventos com o rel\xf3gio de cada host corrigido.',
    'Proveniencia das capturas, para ferramentas de pericia.':
        'Proveni\xeancia das capturas, para ferramentas de per\xedcia.',
    'Todos os relatorios saem em HTML, CSV e JSON.':
        'Todos os relat\xf3rios saem em HTML, CSV e JSON.',
    'Uma pagina para imprimir ou guardar em PDF.':
        'Uma p\xe1gina para imprimir ou guardar em PDF.',
    'Os alertas por Telegram e webhook simples estao ligados.':
        'Os alertas por Telegram e webhook simples est\xe3o ligados.',
    'Saidas automaticas':
        'Sa\xeddas autom\xe1ticas',
    'Enderecos para outros programas':
        'Endere\xe7os para outros programas',
    'Estes enderecos pedem um token, criado em':
        'Estes endere\xe7os pedem um token, criado em',
    'Destino recusado na configuracao:':
        'Destino recusado na configura\xe7\xe3o:',
    'Nenhuma saida automatica ligada. Elas ficam nas secoes exports e siem do arquivo de configuracao.':
        'Nenhuma sa\xedda autom\xe1tica ligada. Elas ficam nas se\xe7\xf5es exports e siem do arquivo de configura\xe7\xe3o.',
    'Endereco':
        'Endere\xe7o',
    'Capturas a espera':
        'Capturas \xe0 espera',
    'Ultima entrega':
        '\xdaltima entrega',
    'Exportacao':
        'Exporta\xe7\xe3o',
    'Metricas do servidor.':
        'M\xe9tricas do servidor.',
    'Escolha um host para baixar STIX e SBOM da ultima captura.':
        'Escolha um host para baixar STIX e SBOM da \xfaltima captura.',
    'Colecao STIX que o outro programa vem buscar.':
        'Cole\xe7\xe3o STIX que o outro programa vem buscar.',
    'Inicio e fim':
        'In\xedcio e fim',
    'Espaco estimado':
        'Espa\xe7o estimado',
    'uma vez por dia as':
        'uma vez por dia \xe0s',
    'duracao em minutos':
        'dura\xe7\xe3o em minutos',
    'Mostra o espaco e a carga antes de criar.':
        'Mostra o espa\xe7o e a carga antes de criar.',
    'Espaco usado':
        'Espa\xe7o usado',
    'Observacao':
        'Observa\xe7\xe3o',
    'A captura que nao saiu na hora fica como perdida e nao e refeita depois.':
        'A captura que n\xe3o saiu na hora fica como perdida e n\xe3o \xe9 refeita depois.',
    'e tambem os hosts com a etiqueta':
        'e tamb\xe9m os hosts com a etiqueta',
    'Buscam pedidos mais devagar e podem perder o comeco:':
        'Buscam pedidos mais devagar e podem perder o come\xe7o:',
    'com espaco livre de':
        'com espa\xe7o livre de',
    'teto de espaco do plano atingido: %d MB':
        'teto de espa\xe7o do plano atingido: %d MB',
    'o agente nao buscou o pedido a tempo':
        'o agente n\xe3o buscou o pedido a tempo',
    'o agente recebeu o pedido e nao respondeu':
        'o agente recebeu o pedido e n\xe3o respondeu',
    'o agente desta versao nao conhece o plano de coleta':
        'o agente desta vers\xe3o n\xe3o conhece o plano de coleta',
    'Campo sem numero inteiro: %s':
        'Campo sem n\xfamero inteiro: %s',
    'Hora invalida: use HH:MM.':
        'Hora inv\xe1lida: use HH:MM.',
    'A duracao e menor que o intervalo.':
        'A dura\xe7\xe3o \xe9 menor que o intervalo.',
    'Espaco estimado de %.0f MB, com teto de %.0f MB por plano.':
        'Espa\xe7o estimado de %.0f MB, com teto de %.0f MB por plano.',
    'duracao':
        'dura\xe7\xe3o',
    'Plano de coleta cancelado. A rajada em curso termina sozinha em ate 3 minutos.':
        'Plano de coleta cancelado. A rajada em curso termina sozinha em at\xe9 3 minutos.',
    'Plano de coleta recusado: confira de novo os tetos e a situacao dele.':
        'Plano de coleta recusado: confira de novo os tetos e a situa\xe7\xe3o dele.',
    'Ate':
        'At\xe9',
    'Chave anterior: %s (%s), de %s a %s; motivo da saida: %s':
        'Chave anterior: %s (%s), de %s a %s; motivo da sa\xedda: %s',
    'A troca pendente esta assinada pela chave atual, que fica no TPM. Mesmo assim depende de aprovacao, porque o root do host pode pedir assinaturas ao TPM.':
        'A troca pendente est\xe1 assinada pela chave atual, que fica no TPM. Mesmo assim depende de aprova\xe7\xe3o, porque o root do host pode pedir assinaturas ao TPM.',
    'Nada foi aprovado: a chave pendente nao e mais a que estava na tela. Confira a impressao digital abaixo.':
        'Nada foi aprovado: a chave pendente n\xe3o \xe9 mais a que estava na tela. Confira a impress\xe3o digital abaixo.',
    'Nada foi aprovado: marque a confirmacao antes de aprovar.':
        'Nada foi aprovado: marque a confirma\xe7\xe3o antes de aprovar.',
    'A troca nao esta assinada pela chave atual. Isso acontece quando o agente e reinstalado, e tambem quando outra maquina se passa por ele.':
        'A troca n\xe3o est\xe1 assinada pela chave atual. Isso acontece quando o agente \xe9 reinstalado, e tamb\xe9m quando outra m\xe1quina se passa por ele.',
    'Confirmei com o responsavel pelo host que esta troca foi feita de proposito.':
        'Confirmei com o respons\xe1vel pelo host que esta troca foi feita de prop\xf3sito.',
    'So um administrador do painel pode aprovar a chave nova.':
        'S\xf3 um administrador do painel pode aprovar a chave nova.',
    'Troca de chave esperando aprovacao':
        'Troca de chave esperando aprova\xe7\xe3o',
    'Troca de chave recusada. A chave recusada nao volta a ficar pendente, e as capturas assinadas com ela continuam marcadas.':
        'Troca de chave recusada. A chave recusada n\xe3o volta a ficar pendente, e as capturas assinadas com ela continuam marcadas.',
    'Nada foi recusado: a chave pendente nao e mais a que estava na tela. Confira a impressao digital abaixo.':
        'Nada foi recusado: a chave pendente n\xe3o \xe9 mais a que estava na tela. Confira a impress\xe3o digital abaixo.',
    'Nada foi recusado: marque a confirmacao antes de recusar.':
        'Nada foi recusado: marque a confirma\xe7\xe3o antes de recusar.',
    'Confirmei com o responsavel pelo host que esta troca nao foi feita por ele. A chave recusada nao podera ser aprovada depois.':
        'Confirmei com o respons\xe1vel pelo host que esta troca n\xe3o foi feita por ele. A chave recusada n\xe3o poder\xe1 ser aprovada depois.',
    'Leitura da sequencia':
        'Leitura da sequ\xeancia',
    'Sinais que isolados nao justificariam acao e que, juntos, descrevem uma so coisa. Nenhuma destas afirmacoes conclui comprometimento: dizem o que foi observado e o que verificar.':
        'Sinais que isolados n\xe3o justificariam a\xe7\xe3o e que, juntos, descrevem uma s\xf3 coisa. Nenhuma destas afirma\xe7\xf3es conclui comprometimento: dizem o que foi observado e o que verificar.',
    'usuario':
        'usu\xe1rio',
    'O processo roda sem controle de acesso obrigatorio (MAC) aplicado.':
        'O processo roda sem controle de acesso obrigat\xf3rio (MAC) aplicado.',
    'Contexto SELinux:\nUsuario : Papel : Tipo : Nivel':
        'Contexto SELinux:\nUsu\xe1rio : Papel : Tipo : N\xedvel',
    # [F-510] [F-511] Custody of all hosts and the refused key enrolled later.
    'troca de chave esperando aprovacao':
        'troca de chave esperando aprova\xe7\xe3o',
    'com problema na gravacao':
        'com problema na grava\xe7\xe3o',
    'nao lido':
        'n\xe3o lido',
    'Confira cada chave nova com o responsavel pelo host. Ela aparece no log do agente como "Agent signing key".':
        'Confira cada chave nova com o respons\xe1vel pelo host. Ela aparece no log do agente como "Agent signing key".',
    'Decisao':
        'Decis\xe3o',
    '%d host(s): %d com troca de chave esperando, %d com problema na gravacao, %d sem captura conferida, %d sem nada pendente.':
        '%d host(s): %d com troca de chave esperando, %d com problema na grava\xe7\xe3o, %d sem captura conferida, %d sem nada pendente.',
    'Os numeros vem da conferencia feita quando cada captura foi gravada. A serie inteira e as assinaturas sao conferidas de novo ao abrir a cadeia do host.':
        'Os n\xfameros v\xeam da confer\xeancia feita quando cada captura foi gravada. A s\xe9rie inteira e as assinaturas s\xe3o conferidas de novo ao abrir a cadeia do host.',
    'Ultimo problema':
        '\xdaltimo problema',
    'Nao conferidas':
        'N\xe3o conferidas',
    'Hosts com troca de chave esperando aprovacao':
        'Hosts com troca de chave esperando aprova\xe7\xe3o',
    'Troca de chave pendente de aprovacao: %s':
        'Troca de chave pendente de aprova\xe7\xe3o: %s',
    'Abrir a cadeia de custodia deste host':
        'Abrir a cadeia de cust\xf3dia deste host',
    # [F-509] Accents of the finding titles.
    'Memoria gravavel e executavel em %s (PID %d)':
        'Mem\xf3ria grav\xe1vel e execut\xe1vel em %s (PID %d)',
    'Binario em execucao foi substituido no disco (PID %d)':
        'Bin\xe1rio em execu\xe7\xe3o foi substitu\xeddo no disco (PID %d)',
    'Biblioteca carregada de local nao confiavel (PID %d)':
        'Biblioteca carregada de local n\xe3o confi\xe1vel (PID %d)',
    'Modulo de kernel ausente da lista de modulos: %s':
        'M\xf3dulo de kernel ausente da lista de m\xf3dulos: %s',
    'Kernel tainted por modulo de procedencia irregular':
        'Kernel tainted por m\xf3dulo de proced\xeancia irregular',
    'Modulo de kernel carregado fora do boot: %s':
        'M\xf3dulo de kernel carregado fora do boot: %s',
    'Biblioteca pre-carregada em todo processo do host: %s':
        'Biblioteca pr\xe9-carregada em todo processo do host: %s',
    'Modulo em /proc/modules sem objeto em /sys/module: %s':
        'M\xf3dulo em /proc/modules sem objeto em /sys/module: %s',
    'Persistencia com canal de saida ativo':
        'Persist\xeancia com canal de sa\xedda ativo',
    'Persistencia criada logo apos atividade suspeita':
        'Persist\xeancia criada logo ap\xf3s atividade suspeita',
    'Cadeia ATT&CK: %d taticas no mesmo host':
        'Cadeia ATT&CK: %d t\xe1ticas no mesmo host',
    'Conexao de saida periodica (possivel beacon)':
        'Conex\xe3o de sa\xedda peri\xf3dica (poss\xedvel beacon)',
    'Regra de conformidade violada e observada em execucao: %s':
        'Regra de conformidade violada e observada em execu\xe7\xe3o: %s',
    # [F-513] Settings screen.
    '%s: %d captura(s) perderiam o conteudo na primeira limpeza, contra %d hoje.':
        '%s: %d captura(s) perderiam o conte\xfado na primeira limpeza, contra %d hoje.',
    'A alteracao nao subiu e foi desfeita:':
        'A altera\xe7\xe3o n\xe3o subiu e foi desfeita:',
    'A alteracao pela tela esta desligada no arquivo do servidor (settings_screen.enabled). O que tinha sido mudado por aqui esta ignorado, e vale so o arquivo.':
        'A altera\xe7\xe3o pela tela est\xe1 desligada no arquivo do servidor (settings_screen.enabled). O que tinha sido mudado por aqui est\xe1 ignorado, e vale s\xf3 o arquivo.',
    'A configuracao em vigor, em YAML, sem credenciais nem caminhos.':
        'A configura\xe7\xe3o em vigor, em YAML, sem credenciais nem caminhos.',
    'Saem os que passam de %d dias. O prazo muda em Configuracoes.':
        'Saem os que passam de %d dias. O prazo muda em Configura\xe7\xf5es.',
    'Nenhum evento sai. O prazo muda em Configuracoes.':
        'Nenhum evento sai. O prazo muda em Configura\xe7\xf5es.',
    'Os eventos sao as linhas da Linha do tempo: programas iniciados, conexoes e achados, tirados das capturas. Os mais antigos que este prazo saem sozinhos, aos poucos, e nao voltam. O valor 0 guarda todos, e no modo Forense nenhum sai.':
        'Os eventos s\xe3o as linhas da Linha do tempo: programas iniciados, conex\xf5es e achados, tirados das capturas. Os mais antigos que este prazo saem sozinhos, aos poucos, e n\xe3o voltam. O valor 0 guarda todos, e no modo Forense nenhum sai.',
    'Os eventos ocupam boa parte do banco. A captura de onde vieram segue os limites acima, por isso um prazo menor aqui nao apaga evidencia assinada: apaga a linha do tempo pronta para consulta.':
        'Os eventos ocupam boa parte do banco. A captura de onde vieram segue os limites acima, por isso um prazo menor aqui n\xe3o apaga evid\xeancia assinada: apaga a linha do tempo pronta para consulta.',
    'trafego TCP/UDP/DNS':
        'tr\xe1fego TCP/UDP/DNS',
    'conexoes bloqueadas por firewall':
        'conex\xf5es bloqueadas por firewall',
    'biblioteca carregada de caminho gravavel':
        'biblioteca carregada de caminho grav\xe1vel',
    'simulacao de fanotify':
        'simula\xe7\xe3o de fanotify',
    'binario executado de caminho gravavel':
        'bin\xe1rio executado de caminho grav\xe1vel',
    'binario apagado com o processo vivo':
        'bin\xe1rio apagado com o processo vivo',
    'assinatura de mineracao':
        'assinatura de minera\xe7\xe3o',
    'processo que se apresenta como seguranca':
        'processo que se apresenta como seguran\xe7a',
    'execucao por descritor (memfd)':
        'execu\xe7\xe3o por descritor (memfd)',
    'kexec_file_load de kernel do cenario':
        'kexec_file_load de kernel do cen\xe1rio',
    'bit setuid em arquivo do cenario':
        'bit setuid em arquivo do cen\xe1rio',
    'escrita na memoria de outro processo':
        'escrita na mem\xf3ria de outro processo',
    'setuid numa copia propria':
        'setuid numa c\xf3pia pr\xf3pria',
    'utilitario renomeado (cp de /bin/sleep)':
        'utilit\xe1rio renomeado (cp de /bin/sleep)',
    'historico do shell apagado':
        'hist\xf3rico do shell apagado',
    'pagina de memoria gravavel e executavel':
        'p\xe1gina de mem\xf3ria grav\xe1vel e execut\xe1vel',
    'socket de pacotes em namespace de usuario proprio':
        'socket de pacotes em namespace de usu\xe1rio pr\xf3prio',
    'arquivo imutavel em pasta temporaria':
        'arquivo imut\xe1vel em pasta tempor\xe1ria',
    'processo com cara de conteiner que monta e troca de namespace':
        'processo com cara de cont\xeainer que monta e troca de namespace',
    'programa executado so da memoria':
        'programa executado s\xf3 da mem\xf3ria',
    'detectada, provada so nos testes automaticos':
        'detectada, provada s\xf3 nos testes autom\xe1ticos',
    'detectada, provada so nos testes automaticos: %d':
        'detectada, provada s\xf3 nos testes autom\xe1ticos: %d',
    'sem etapa: mudaria contas, servicos ou configuracao do host':
        'sem etapa: mudaria contas, servi\xe7os ou configura\xe7\xe3o do host',
    'sem etapa: o servidor compara varias capturas ou varios hosts':
        'sem etapa: o servidor compara v\xe1rias capturas ou v\xe1rios hosts',
    'sem etapa: exige carregar modulo no kernel':
        'sem etapa: exige carregar m\xf3dulo no kernel',
    'O que o cenario de teste exercita contra o que a ferramenta detecta. Tecnica exercitada e nao detectada e lacuna medida. O cenario so mexe no que ele mesmo cria: a tecnica que exigiria mudar o host e provada com dados simulados, nos testes automaticos. A afericao de cada rodada, na captura do cenario, diz se a deteccao de fato aconteceu.':
        'O que o cen\xe1rio de teste exercita contra o que a ferramenta detecta. T\xe9cnica exercitada e n\xe3o detectada \xe9 lacuna medida. O cen\xe1rio s\xf3 mexe no que ele mesmo cria: a t\xe9cnica que exigiria mudar o host \xe9 provada com dados simulados, nos testes autom\xe1ticos. A aferi\xe7\xe3o de cada rodada, na captura do cen\xe1rio, diz se a detec\xe7\xe3o de fato aconteceu.',
    'A limpeza automatica de cada tipo se liga e desliga na tela':
        'A limpeza autom\xe1tica de cada tipo se liga e desliga na tela',
    'A tela esta desligada no arquivo do servidor (settings_screen.enabled).':
        'A tela est\xe1 desligada no arquivo do servidor (settings_screen.enabled).',
    'Alteracao':
        'Altera\xe7\xe3o',
    'Alteracao aplicada, sem reiniciar o servidor.':
        'Altera\xe7\xe3o aplicada, sem reiniciar o servidor.',
    'Alteracao cancelada antes de valer.':
        'Altera\xe7\xe3o cancelada antes de valer.',
    'Alteracao guardada. Ela so comeca a valer no horario mostrado na secao.':
        'Altera\xe7\xe3o guardada. Ela s\xf3 come\xe7a a valer no hor\xe1rio mostrado na se\xe7\xe3o.',
    'Alteracao nao encontrada.':
        'Altera\xe7\xe3o n\xe3o encontrada.',
    'Alteracoes feitas por esta tela':
        'Altera\xe7\xf5es feitas por esta tela',
    'Baixar copia sanitizada':
        'Baixar c\xf3pia sanitizada',
    'Cabecalho que leva o segredo':
        'Cabe\xe7alho que leva o segredo',
    'Cada alteracao e conferida antes, pede a sua senha de novo, fica no registro de acessos e pode ser desfeita. O arquivo do servidor nunca e alterado: o que muda aqui fica no banco e vale por cima dele.':
        'Cada altera\xe7\xe3o \xe9 conferida antes, pede a sua senha de novo, fica no registro de acessos e pode ser desfeita. O arquivo do servidor nunca \xe9 alterado: o que muda aqui fica no banco e vale por cima dele.',
    'Cancelar a alteracao que espera':
        'Cancelar a altera\xe7\xe3o que espera',
    'Codigo errado: nada foi alterado.':
        'C\xf3digo errado: nada foi alterado.',
    'Como o prazo ou o limite diminui, a alteracao so comeca a valer em %s. Ate la ela pode ser cancelada; depois, o conteudo apagado nao volta.':
        'Como o prazo ou o limite diminui, a altera\xe7\xe3o s\xf3 come\xe7a a valer em %s. At\xe9 l\xe1 ela pode ser cancelada; depois, o conte\xfado apagado n\xe3o volta.',
    'Conferencia do certificado dos destinos':
        'Confer\xeancia do certificado dos destinos',
    'Configuracoes':
        'Configura\xe7\xf5es',
    'Credencial nao entra no endereco: ela fica num arquivo no servidor.':
        'Credencial n\xe3o entra no endere\xe7o: ela fica num arquivo no servidor.',
    'Descartar o que nao foi entregue em, em horas':
        'Descartar o que n\xe3o foi entregue em, em horas',
    'Desligar a conferencia permite que alguem no meio da rede se passe pelo destino.':
        'Desligar a confer\xeancia permite que algu\xe9m no meio da rede se passe pelo destino.',
    'Destinatarios':
        'Destinat\xe1rios',
    'Destino nao encontrado.':
        'Destino n\xe3o encontrado.',
    'Destinos de exportacao':
        'Destinos de exporta\xe7\xe3o',
    'Dias guardados na colecao':
        'Dias guardados na cole\xe7\xe3o',
    'E o que decide quem pode entregar evidencia ao servidor.':
        '\xc9 o que decide quem pode entregar evid\xeancia ao servidor.',
    'Edite network e server no arquivo, confira o certificado e reinicie o servico.':
        'Edite network e server no arquivo, confira o certificado e reinicie o servi\xe7o.',
    'Edite network.auth no arquivo do servidor e reinicie o servico. Usuarios e senhas ficam na tela Conta.':
        'Edite network.auth no arquivo do servidor e reinicie o servi\xe7o. Usu\xe1rios e senhas ficam na tela Conta.',
    'Edite notify e siem no arquivo e reinicie. Para uma saida nova, prefira um destino de exportacao desta tela.':
        'Edite notify e siem no arquivo e reinicie. Para uma sa\xedda nova, prefira um destino de exporta\xe7\xe3o desta tela.',
    'Edite security no arquivo, com a copia de seguranca feita, e reinicie o servico.':
        'Edite security no arquivo, com a c\xf3pia de seguran\xe7a feita, e reinicie o servi\xe7o.',
    'Edite server no arquivo e reinicie. A troca do token tem um periodo em que o antigo ainda vale.':
        'Edite server no arquivo e reinicie. A troca do token tem um per\xedodo em que o antigo ainda vale.',
    'Elas decidem quem abre as capturas. Uma pasta errada faria o servidor ler ou gravar onde nao deve.':
        'Elas decidem quem abre as capturas. Uma pasta errada faria o servidor ler ou gravar onde n\xe3o deve.',
    'Endereco (https)':
        'Endere\xe7o (https)',
    'Endereco da TSA':
        'Endere\xe7o da TSA',
    'Endereco desta propria maquina ou de rede local de enlace: so pelo arquivo do servidor.':
        'Endere\xe7o desta pr\xf3pria m\xe1quina ou de rede local de enlace: s\xf3 pelo arquivo do servidor.',
    'Endereco fora da lista settings_screen.allowed_hosts do arquivo do servidor.':
        'Endere\xe7o fora da lista settings_screen.allowed_hosts do arquivo do servidor.',
    'Endereco invalido.':
        'Endere\xe7o inv\xe1lido.',
    'Espaco maximo, em MB':
        'Espa\xe7o m\xe1ximo, em MB',
    'Esta alteracao ja estava valendo ou ja tinha sido cancelada.':
        'Esta altera\xe7\xe3o j\xe1 estava valendo ou j\xe1 tinha sido cancelada.',
    'Esta conta entra pelo provedor de identidade e nao tem senha aqui para confirmar. Entre com um administrador local para aplicar.':
        'Esta conta entra pelo provedor de identidade e n\xe3o tem senha aqui para confirmar. Entre com um administrador local para aplicar.',
    'Esta secao mudou depois que a tela foi aberta. Abra de novo e confira.':
        'Esta se\xe7\xe3o mudou depois que a tela foi aberta. Abra de novo e confira.',
    'Este arquivo de segredo ja foi usado com outro endereco e nao e enviado a um novo. Crie no servidor um arquivo export-... para este destino.':
        'Este arquivo de segredo j\xe1 foi usado com outro endere\xe7o e n\xe3o \xe9 enviado a um novo. Crie no servidor um arquivo export-... para este destino.',
    'Forense (nao apaga nada)':
        'Forense (n\xe3o apaga nada)',
    'Formulario invalido.':
        'Formul\xe1rio inv\xe1lido.',
    'Idade maxima, em dias':
        'Idade m\xe1xima, em dias',
    'Indice':
        '\xcdndice',
    'Informe um endereco completo que comece por %s.':
        'Informe um endere\xe7o completo que comece por %s.',
    'Ja existe um destino com esse nome.':
        'J\xe1 existe um destino com esse nome.',
    'Manual de instalacao e configuracao':
        'Manual de instala\xe7\xe3o e configura\xe7\xe3o',
    'Maximo por agente':
        'M\xe1ximo por agente',
    'Modo de retencao desconhecido.':
        'Modo de reten\xe7\xe3o desconhecido.',
    'Nada mudaria: os valores sao os mesmos que ja estao valendo.':
        'Nada mudaria: os valores s\xe3o os mesmos que j\xe1 est\xe3o valendo.',
    'Nao repetir o mesmo achado por, em segundos':
        'N\xe3o repetir o mesmo achado por, em segundos',
    'Nenhum Telegram nem webhook esta configurado no arquivo do servidor: ligar aqui ainda nao entrega nada.':
        'Nenhum Telegram nem webhook est\xe1 configurado no arquivo do servidor: ligar aqui ainda n\xe3o entrega nada.',
    'Nenhuma alteracao feita por esta tela.':
        'Nenhuma altera\xe7\xe3o feita por esta tela.',
    'O arquivo do servidor nao tem esta secao: vale o padrao da ferramenta.':
        'O arquivo do servidor n\xe3o tem esta se\xe7\xe3o: vale o padr\xe3o da ferramenta.',
    'O endereco do webhook simples e o token do Telegram sao a propria credencial.':
        'O endere\xe7o do webhook simples e o token do Telegram s\xe3o a pr\xf3pria credencial.',
    'O pedido a TSA vai sem TLS. Ele leva so o resumo da captura.':
        'O pedido \xe0 TSA vai sem TLS. Ele leva s\xf3 o resumo da captura.',
    'O que so muda no servidor':
        'O que s\xf3 muda no servidor',
    'O valor anterior e o novo de cada opcao estao no':
        'O valor anterior e o novo de cada op\xe7\xe3o est\xe3o no',
    'Opcao':
        'Op\xe7\xe3o',
    'Opcao fora da lista desta tela.':
        'Op\xe7\xe3o fora da lista desta tela.',
    'Pare o servico, copie os dados com a ferramenta de copia, edite storage e inicie de novo.':
        'Pare o servi\xe7o, copie os dados com a ferramenta de c\xf3pia, edite storage e inicie de novo.',
    'Porta, endereco e certificado TLS':
        'Porta, endere\xe7o e certificado TLS',
    'Protecao (TLS)':
        'Prote\xe7\xe3o (TLS)',
    'Quem controlasse uma sessao do painel poderia trocar quem entra nele.':
        'Quem controlasse uma sess\xe3o do painel poderia trocar quem entra nele.',
    'Referencia de configuracao e CLI':
        'Refer\xeancia de configura\xe7\xe3o e CLI',
    'Retencao das capturas':
        'Reten\xe7\xe3o das capturas',
    'Secao':
        'Se\xe7\xe3o',
    'Seguranca (apaga pelos limites)':
        'Seguran\xe7a (apaga pelos limites)',
    'Sem o certificado da CA, a assinatura da TSA nao sera conferida.':
        'Sem o certificado da CA, a assinatura da TSA n\xe3o ser\xe1 conferida.',
    'So no arquivo do servidor, e so para laboratorio.':
        'S\xf3 no arquivo do servidor, e s\xf3 para laborat\xf3rio.',
    'So uma colecao TAXII por servidor.':
        'S\xf3 uma cole\xe7\xe3o TAXII por servidor.',
    'Telegram, webhook simples e saida CEF antiga':
        'Telegram, webhook simples e sa\xedda CEF antiga',
    'Titulo da colecao':
        'T\xedtulo da cole\xe7\xe3o',
    'Um erro aqui derruba o proprio painel e corta os agentes, que confiam neste certificado.':
        'Um erro aqui derruba o pr\xf3prio painel e corta os agentes, que confiam neste certificado.',
    'Uma alteracao de %s espera ate %s para valer.':
        'Uma altera\xe7\xe3o de %s espera at\xe9 %s para valer.',
    'Uma alteracao guardada nao subiu neste servidor e os valores anteriores continuam:':
        'Uma altera\xe7\xe3o guardada n\xe3o subiu neste servidor e os valores anteriores continuam:',
    'Usuario do e-mail':
        'Usu\xe1rio do e-mail',
    'Volta a uma alteracao anterior':
        'Volta a uma altera\xe7\xe3o anterior',
    'espera ate %s':
        'espera at\xe9 %s',
    'o arquivo escolhido nao existe mais no servidor, ou virou um link.':
        'o arquivo escolhido n\xe3o existe mais no servidor, ou virou um link.',
    'use um numero inteiro de %d a %d.':
        'use um n\xfamero inteiro de %d a %d.',
    'name: use de 1 a 64 letras, numeros, ponto, hifen ou sublinhado':
        'name: use de 1 a 64 letras, n\xfameros, ponto, h\xedfen ou sublinhado',
    'secret_file e obrigatorio neste tipo':
        'secret_file \xe9 obrigat\xf3rio neste tipo',
    'url: informe um endereco https completo':
        'url: informe um endere\xe7o https completo',
    'url: a credencial vai em secret_file, nunca no endereco':
        'url: a credencial vai em secret_file, nunca no endere\xe7o',
    'secret_header invalido':
        'secret_header inv\xe1lido',
    'security deve ser starttls ou tls: e-mail sem TLS nao e aceito':
        'security deve ser starttls ou tls: e-mail sem TLS n\xe3o \xe9 aceito',
    'secret_file e obrigatorio com username':
        'secret_file \xe9 obrigat\xf3rio com username',
    'Uma TSA (autoridade de carimbo do tempo) e um servico, em geral de outra organizacao, que assina a data e a hora. O servidor manda a ela o resumo SHA-256 do registro de custodia de cada captura nova e guarda a resposta assinada. Isso prova que a captura ja existia naquele instante, sem depender do relogio dos hosts nem do servidor. O conteudo da captura nao sai daqui. O protocolo e o da RFC 3161.':
        'Uma TSA (autoridade de carimbo do tempo) \xe9 um servi\xe7o, em geral de outra organiza\xe7\xe3o, que assina a data e a hora. O servidor manda a ela o resumo SHA-256 do registro de cust\xf3dia de cada captura nova e guarda a resposta assinada. Isso prova que a captura j\xe1 existia naquele instante, sem depender do rel\xf3gio dos hosts nem do servidor. O conte\xfado da captura n\xe3o sai daqui. O protocolo \xe9 o da RFC 3161.',
    'O Sys-Inspector pede e confere o carimbo, mas nao traz uma TSA nem da suporte ao servico dela, que e de terceiros. Para uso continuo, a sua organizacao deve contratar uma TSA ou manter a propria. So para testar, ha servicos publicos que nao pedem cadastro, como a FreeTSA (`https://freetsa.org/tsr`) e a DigiCert (`http://timestamp.digicert.com`). Para evidencia que vai a um processo, confirme antes que a TSA escolhida e aceita ali, porque o valor da prova depende de quem opera o servico.':
        'O Sys-Inspector pede e confere o carimbo, mas n\xe3o traz uma TSA nem d\xe1 suporte ao servi\xe7o dela, que \xe9 de terceiros. Para uso cont\xednuo, a sua organiza\xe7\xe3o deve contratar uma TSA ou manter a pr\xf3pria. S\xf3 para testar, h\xe1 servi\xe7os p\xfablicos que n\xe3o pedem cadastro, como a FreeTSA (`https://freetsa.org/tsr`) e a DigiCert (`http://timestamp.digicert.com`). Para evid\xeancia que vai a um processo, confirme antes que a TSA escolhida \xe9 aceita ali, porque o valor da prova depende de quem opera o servi\xe7o.',
    'Para ligar sao necessarias tres coisas: o endereco da TSA, o certificado da autoridade dela copiado para este servidor e a saida de rede deste servidor ate ela. Vale para todos os hosts, e so para as capturas novas. Para confirmar que funcionou, espere a proxima captura e abra o menu Custodia, o nome do host e a coluna do carimbo.':
        'Para ligar s\xe3o necess\xe1rias tr\xeas coisas: o endere\xe7o da TSA, o certificado da autoridade dela copiado para este servidor e a sa\xedda de rede deste servidor at\xe9 ela. Vale para todos os hosts, e s\xf3 para as capturas novas. Para confirmar que funcionou, espere a pr\xf3xima captura e abra o menu Cust\xf3dia, o nome do host e a coluna do carimbo.',
    'Aqui se decide por quanto tempo o conteudo das capturas fica no banco deste servidor. Quando uma captura sai, o conteudo e apagado e nao volta, nem desfazendo a alteracao. Ficam o resumo, a assinatura e o carimbo, e por isso a cadeia de custodia continua conferivel.':
        'Aqui se decide por quanto tempo o conte\xfado das capturas fica no banco deste servidor. Quando uma captura sai, o conte\xfado \xe9 apagado e n\xe3o volta, nem desfazendo a altera\xe7\xe3o. Ficam o resumo, a assinatura e o carimbo, e por isso a cadeia de cust\xf3dia continua confer\xedvel.',
    'Os limites so apagam nos tipos com a limpeza automatica ligada, o que se faz na tela Retencao. De fabrica ela esta ligada so para o sinal de vida dos agentes: mudar os numeros dos outros tipos sem ligar a limpeza nao apaga nada.':
        'Os limites s\xf3 apagam nos tipos com a limpeza autom\xe1tica ligada, o que se faz na tela Reten\xe7\xe3o. De f\xe1brica ela est\xe1 ligada s\xf3 para o sinal de vida dos agentes: mudar os n\xfameros dos outros tipos sem ligar a limpeza n\xe3o apaga nada.',
    'O servidor pode mandar os achados novos a outros sistemas, como um SIEM, um coletor de registros ou uma caixa de e-mail. Cada destino recebe a partir da severidade escolhida para ele e tem o proprio lugar na fila: se um parar, os outros continuam, e ele recebe o atraso quando voltar.':
        'O servidor pode mandar os achados novos a outros sistemas, como um SIEM, um coletor de registros ou uma caixa de e-mail. Cada destino recebe a partir da severidade escolhida para ele e tem o pr\xf3prio lugar na fila: se um parar, os outros continuam, e ele recebe o atraso quando voltar.',
    'Se o destino usa token ou senha, grave esse segredo num arquivo deste servidor antes de criar o destino; o formulario de cada tipo diz o que o arquivo deve ter. Depois escolha o tipo em Novo destino, preencha e confira. O estado de cada entrega, com o motivo quando o destino recusa, aparece na tela Exportacao.':
        'Se o destino usa token ou senha, grave esse segredo num arquivo deste servidor antes de criar o destino; o formul\xe1rio de cada tipo diz o que o arquivo deve ter. Depois escolha o tipo em Novo destino, preencha e confira. O estado de cada entrega, com o motivo quando o destino recusa, aparece na tela Exporta\xe7\xe3o.',
    'O alerta e uma mensagem curta para uma pessoa, pelo Telegram ou por um webhook, quando uma captura traz um achado novo. Ela leva o host, o titulo, a severidade e o link da captura, nunca o conteudo. Para mandar os achados a um SIEM, use os destinos de exportacao.':
        'O alerta \xe9 uma mensagem curta para uma pessoa, pelo Telegram ou por um webhook, quando uma captura traz um achado novo. Ela leva o host, o t\xedtulo, a severidade e o link da captura, nunca o conte\xfado. Para mandar os achados a um SIEM, use os destinos de exporta\xe7\xe3o.',
    'Para onde a mensagem vai e definido no arquivo do servidor, porque o token do Telegram e o endereco do webhook sao a propria credencial: `notify.telegram_token_file` e `notify.telegram_chat_file` para o Telegram, `notify.webhook_url` para o webhook. Com isso pronto, esta tela liga, desliga e ajusta os avisos.':
        'Para onde a mensagem vai \xe9 definido no arquivo do servidor, porque o token do Telegram e o endere\xe7o do webhook s\xe3o a pr\xf3pria credencial: `notify.telegram_token_file` e `notify.telegram_chat_file` para o Telegram, `notify.webhook_url` para o webhook. Com isso pronto, esta tela liga, desliga e ajusta os avisos.',
    'Estas opcoes ficam so no arquivo do servidor, porque um erro nelas derruba o painel ou abre o acesso a evidencia. Para mudar uma delas, entre no servidor como root, faca uma copia do `/etc/sys-inspector/config-server.yaml`, edite o arquivo e reinicie com `systemctl restart sys-inspector-server`. No conteiner, edite o arquivo montado e reinicie o conteiner.':
        'Estas op\xe7\xf5es ficam s\xf3 no arquivo do servidor, porque um erro nelas derruba o painel ou abre o acesso \xe0 evid\xeancia. Para mudar uma delas, entre no servidor como root, fa\xe7a uma c\xf3pia do `/etc/sys-inspector/config-server.yaml`, edite o arquivo e reinicie com `systemctl restart sys-inspector-server`. No cont\xeainer, edite o arquivo montado e reinicie o cont\xeainer.',
    'Marcada, cada captura nova faz um pedido a TSA. O pedido corre numa fila propria: se a TSA demorar ou cair, a captura e gravada do mesmo jeito, e o erro fica registrado. Desmarcar interrompe os pedidos novos; os carimbos ja guardados continuam valendo.':
        'Marcada, cada captura nova faz um pedido \xe0 TSA. O pedido corre numa fila pr\xf3pria: se a TSA demorar ou cair, a captura \xe9 gravada do mesmo jeito, e o erro fica registrado. Desmarcar interrompe os pedidos novos; os carimbos j\xe1 guardados continuam valendo.',
    'Copie o endereco completo da documentacao da TSA, por exemplo `https://freetsa.org/tsr`. Com `https` o pedido vai cifrado. Com `http` ele vai aberto, mas leva so o resumo, e a assinatura da resposta e conferida do mesmo jeito.':
        'Copie o endere\xe7o completo da documenta\xe7\xe3o da TSA, por exemplo `https://freetsa.org/tsr`. Com `https` o pedido vai cifrado. Com `http` ele vai aberto, mas leva s\xf3 o resumo, e a assinatura da resposta \xe9 conferida do mesmo jeito.',
    'Se houver firewall, libere a saida deste servidor para esse endereco. Como e um pedido por captura, confira antes o limite de uso do servico. A FreeTSA aceita um pedido por segundo de cada endereco IP.':
        'Se houver firewall, libere a sa\xedda deste servidor para esse endere\xe7o. Como \xe9 um pedido por captura, confira antes o limite de uso do servi\xe7o. A FreeTSA aceita um pedido por segundo de cada endere\xe7o IP.',
    'Com este certificado o servidor confere se a resposta foi assinada mesmo por essa TSA. Escolha o da autoridade (CA) da TSA, marcado na lista como autoridade, e nao o da propria TSA. Sem nenhum, o carimbo e guardado, mas aparece como assinatura nao conferida; com o de outra TSA, aparece como invalido.':
        'Com este certificado o servidor confere se a resposta foi assinada mesmo por essa TSA. Escolha o da autoridade (CA) da TSA, marcado na lista como autoridade, e n\xe3o o da pr\xf3pria TSA. Sem nenhum, o carimbo \xe9 guardado, mas aparece como assinatura n\xe3o conferida; com o de outra TSA, aparece como inv\xe1lido.',
    'Se ele nao esta na lista, copie o arquivo para `{pasta}` neste servidor e abra esta tela de novo. O da FreeTSA esta em `https://freetsa.org/files/cacert.pem`. O da DigiCert e o DigiCert Trusted Root G4, que no openSUSE e no SLES ja existe em `/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem`. Antes de usar um arquivo baixado, compare a impressao digital dele com a publicada pela TSA: `openssl x509 -in cacert.pem -noout -fingerprint -sha256`.':
        'Se ele n\xe3o est\xe1 na lista, copie o arquivo para `{pasta}` neste servidor e abra esta tela de novo. O da FreeTSA est\xe1 em `https://freetsa.org/files/cacert.pem`. O da DigiCert \xe9 o DigiCert Trusted Root G4, que no openSUSE e no SLES j\xe1 existe em `/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem`. Antes de usar um arquivo baixado, compare a impress\xe3o digital dele com a publicada pela TSA: `openssl x509 -in cacert.pem -noout -fingerprint -sha256`.',
    'Quanto o servidor espera por cada resposta, de 1 a 60 segundos. Comece com 5 e aumente so se houver capturas sem carimbo por tempo esgotado. Um valor alto com uma TSA fora do ar atrasa a fila dos carimbos, nunca a gravacao das capturas.':
        'Quanto o servidor espera por cada resposta, de 1 a 60 segundos. Comece com 5 e aumente s\xf3 se houver capturas sem carimbo por tempo esgotado. Um valor alto com uma TSA fora do ar atrasa a fila dos carimbos, nunca a grava\xe7\xe3o das capturas.',
    'O modo Seguranca apaga pelos limites abaixo. E o indicado para o monitoramento do dia a dia: controla o disco e ajuda a nao guardar dados pessoais alem do necessario (LGPD, arts. 15 e 16).':
        'O modo Seguran\xe7a apaga pelos limites abaixo. \xc9 o indicado para o monitoramento do dia a dia: controla o disco e ajuda a n\xe3o guardar dados pessoais al\xe9m do necess\xe1rio (LGPD, arts. 15 e 16).',
    'O modo Forense nao apaga nada, nem pela limpeza manual. Use quando as capturas sao evidencia e tem de ser preservadas (ISO/IEC 27037). O banco cresce sem limite, entao acompanhe o espaco em disco.':
        'O modo Forense n\xe3o apaga nada, nem pela limpeza manual. Use quando as capturas s\xe3o evid\xeancia e t\xeam de ser preservadas (ISO/IEC 27037). O banco cresce sem limite, ent\xe3o acompanhe o espa\xe7o em disco.',
    'Basta passar de um dos limites para sair, e saem primeiro as capturas mais antigas. O valor 0 desliga aquele limite. Completa e a captura normal; Escalada e a que o agente faz ao achar algo grave; Cenario de teste e a feita durante o `chaos_maker.sh`; Ociosa e o sinal de vida do agente.':
        'Basta passar de um dos limites para sair, e saem primeiro as capturas mais antigas. O valor 0 desliga aquele limite. Completa \xe9 a captura normal; Escalada \xe9 a que o agente faz ao achar algo grave; Cen\xe1rio de teste \xe9 a feita durante o `chaos_maker.sh`; Ociosa \xe9 o sinal de vida do agente.',
    'Antes de reduzir, confira o prazo exigido pela sua organizacao ou por ordem judicial, porque um prazo menor perde evidencia. Por isso uma reducao so comeca a valer 24 horas depois de aplicada e pode ser cancelada ate la. Um aumento vale na hora.':
        'Antes de reduzir, confira o prazo exigido pela sua organiza\xe7\xe3o ou por ordem judicial, porque um prazo menor perde evid\xeancia. Por isso uma redu\xe7\xe3o s\xf3 come\xe7a a valer 24 horas depois de aplicada e pode ser cancelada at\xe9 l\xe1. Um aumento vale na hora.',
    'Um problema que continua aberto aparece em toda captura. O mesmo achado do mesmo host e enviado uma vez e so volta a ser enviado depois deste intervalo. 86400 e um dia e 3600 e uma hora. Vale para todos os destinos: um intervalo curto enche o SIEM de repeticoes, e um longo demora a lembrar o que ficou sem tratamento.':
        'Um problema que continua aberto aparece em toda captura. O mesmo achado do mesmo host \xe9 enviado uma vez e s\xf3 volta a ser enviado depois deste intervalo. 86400 \xe9 um dia e 3600 \xe9 uma hora. Vale para todos os destinos: um intervalo curto enche o SIEM de repeti\xe7\xf5es, e um longo demora a lembrar o que ficou sem tratamento.',
    'Se um destino ficar fora do ar por mais tempo que isto, os achados mais velhos deixam de ser enviados a ele e entram na contagem de descartados. Eles continuam neste servidor. O padrao, 72, sao tres dias.':
        'Se um destino ficar fora do ar por mais tempo que isto, os achados mais velhos deixam de ser enviados a ele e entram na contagem de descartados. Eles continuam neste servidor. O padr\xe3o, 72, s\xe3o tr\xeas dias.',
    'Marcada, cada captura com achado novo, a partir da severidade abaixo, gera uma mensagem. O nome do host e o titulo do achado passam pelo servico que entrega a mensagem, que e de outra organizacao: confira se isso e permitido na sua.':
        'Marcada, cada captura com achado novo, a partir da severidade abaixo, gera uma mensagem. O nome do host e o t\xedtulo do achado passam pelo servi\xe7o que entrega a mensagem, que \xe9 de outra organiza\xe7\xe3o: confira se isso \xe9 permitido na sua.',
    'Escolha Alta ou Critica para avisar so do que precisa de acao logo. Com Media ou menos chegam muitas mensagens, e as importantes se perdem entre elas. O que fica abaixo continua no painel.':
        'Escolha Alta ou Cr\xedtica para avisar s\xf3 do que precisa de a\xe7\xe3o logo. Com M\xe9dia ou menos chegam muitas mensagens, e as importantes se perdem entre elas. O que fica abaixo continua no painel.',
    'O mesmo achado do mesmo host so gera outra mensagem depois deste intervalo. 3600 e uma hora e 86400 e um dia. Aumente se o mesmo aviso chega repetido enquanto alguem ja trata o problema.':
        'O mesmo achado do mesmo host s\xf3 gera outra mensagem depois deste intervalo. 3600 \xe9 uma hora e 86400 \xe9 um dia. Aumente se o mesmo aviso chega repetido enquanto algu\xe9m j\xe1 trata o problema.',
    'Quantos achados a mensagem descreve quando uma captura traz varios. Os outros entram como um numero no fim da mensagem, e todos estao no relatorio da captura.':
        'Quantos achados a mensagem descreve quando uma captura traz v\xe1rios. Os outros entram como um n\xfamero no fim da mensagem, e todos est\xe3o no relat\xf3rio da captura.',
    'So para o Telegram: a mensagem chega sem tocar o aparelho. Serve para um grupo acompanhado em horario de trabalho. Nao marque se alguem precisa ser acordado por um achado critico.':
        'S\xf3 para o Telegram: a mensagem chega sem tocar o aparelho. Serve para um grupo acompanhado em hor\xe1rio de trabalho. N\xe3o marque se algu\xe9m precisa ser acordado por um achado cr\xedtico.',
    'Um nome curto para reconhecer o destino, como `splunk-soc`: de 1 a 64 letras, numeros, ponto, hifen ou sublinhado. Ele nao muda depois, porque marca o lugar do destino na fila.':
        'Um nome curto para reconhecer o destino, como `splunk-soc`: de 1 a 64 letras, n\xfameros, ponto, h\xedfen ou sublinhado. Ele n\xe3o muda depois, porque marca o lugar do destino na fila.',
    'O destino recebe os achados desta severidade para cima. Alta e um bom comeco; escolha Media ou Baixa se o SIEM vai correlacionar com outras fontes e suporta o volume.':
        'O destino recebe os achados desta severidade para cima. Alta \xe9 um bom come\xe7o; escolha M\xe9dia ou Baixa se o SIEM vai correlacionar com outras fontes e suporta o volume.',
    'So `https` e aceito, e nunca esta propria maquina. Se houver firewall, libere a saida deste servidor para esse endereco e porta.':
        'S\xf3 `https` \xe9 aceito, e nunca esta pr\xf3pria m\xe1quina. Se houver firewall, libere a sa\xedda deste servidor para esse endere\xe7o e porta.',
    'Os achados levam o nome do host e podem levar nomes de processos e caminhos de arquivos. Quem opera o destino passa a ve-los: confira se ele pode receber esses dados, inclusive pela LGPD quando houver dado pessoal.':
        'Os achados levam o nome do host e podem levar nomes de processos e caminhos de arquivos. Quem opera o destino passa a v\xea-los: confira se ele pode receber esses dados, inclusive pela LGPD quando houver dado pessoal.',
    'O nome ou o endereco IP do servidor que recebe, sem `https://`. Nunca esta propria maquina. Se houver firewall, libere a saida deste servidor para ele.':
        'O nome ou o endere\xe7o IP do servidor que recebe, sem `https://`. Nunca esta pr\xf3pria m\xe1quina. Se houver firewall, libere a sa\xedda deste servidor para ele.',
    'O valor nao e digitado aqui. Crie o arquivo neste servidor com nome comecado por `export-`, por exemplo `install -m 600 /dev/null {pasta}/export-soc`, cole o valor nele com um editor e abra esta tela de novo: ele aparece na lista. O dono tem de ser o usuario que roda o servidor.':
        'O valor n\xe3o \xe9 digitado aqui. Crie o arquivo neste servidor com nome come\xe7ado por `export-`, por exemplo `install -m 600 /dev/null {pasta}/export-soc`, cole o valor nele com um editor e abra esta tela de novo: ele aparece na lista. O dono tem de ser o usu\xe1rio que roda o servidor.',
    'O arquivo e lido a cada envio, entao trocar o valor nao pede reinicio. Um arquivo ja usado com um endereco nao e enviado a outro: para um destino novo, crie outro arquivo.':
        'O arquivo \xe9 lido a cada envio, ent\xe3o trocar o valor n\xe3o pede rein\xedcio. Um arquivo j\xe1 usado com um endere\xe7o n\xe3o \xe9 enviado a outro: para um destino novo, crie outro arquivo.',
    'Escolha so se o certificado do destino foi emitido por uma autoridade interna da sua organizacao. Nesse caso, copie o certificado dessa autoridade para `{pasta}`. Com nenhum, valem as autoridades publicas ja instaladas no sistema. Com o certificado errado, nada e entregue, e o erro aparece na tela Exportacao.':
        'Escolha s\xf3 se o certificado do destino foi emitido por uma autoridade interna da sua organiza\xe7\xe3o. Nesse caso, copie o certificado dessa autoridade para `{pasta}`. Com nenhum, valem as autoridades p\xfablicas j\xe1 instaladas no sistema. Com o certificado errado, nada \xe9 entregue, e o erro aparece na tela Exporta\xe7\xe3o.',
    '`starttls` comeca a conexao e passa a cifrar em seguida; `tls` cifra desde o inicio. Use o que o servidor de e-mail pedir. Envio sem cifra nao e aceito.':
        '`starttls` come\xe7a a conex\xe3o e passa a cifrar em seguida; `tls` cifra desde o in\xedcio. Use o que o servidor de e-mail pedir. Envio sem cifra n\xe3o \xe9 aceito.',
    'A conta que envia, se o servidor de e-mail pedir login. Com ela, o arquivo do segredo passa a ser obrigatorio. Deixe vazio se o servidor aceita o envio sem login.':
        'A conta que envia, se o servidor de e-mail pedir login. Com ela, o arquivo do segredo passa a ser obrigat\xf3rio. Deixe vazio se o servidor aceita o envio sem login.',
    'O endereco que aparece como remetente, por exemplo `sys-inspector@example.org`. O servidor de e-mail precisa aceitar esse remetente.':
        'O endere\xe7o que aparece como remetente, por exemplo `sys-inspector@example.org`. O servidor de e-mail precisa aceitar esse remetente.',
    'Um ou mais enderecos, separados por virgula.':
        'Um ou mais endere\xe7os, separados por v\xedrgula.',
    'O indice que recebe os eventos, que precisa existir e estar liberado para o token. Vazio, vale o indice padrao do token.':
        'O \xedndice que recebe os eventos, que precisa existir e estar liberado para o token. Vazio, vale o \xedndice padr\xe3o do token.',
    'O indice ou fluxo de dados que recebe os eventos. Vazio, usa `logs-sys_inspector-default`.':
        'O \xedndice ou fluxo de dados que recebe os eventos. Vazio, usa `logs-sys_inspector-default`.',
    'O nome com que o Splunk classifica os eventos. Vazio, usa `sys_inspector:ocsf`. Mude so se ja existe uma regra sua para outro nome.':
        'O nome com que o Splunk classifica os eventos. Vazio, usa `sys_inspector:ocsf`. Mude s\xf3 se j\xe1 existe uma regra sua para outro nome.',
    'O cabecalho HTTP em que o conteudo do arquivo do segredo e enviado. Vazio, usa `Authorization`. Mude so se o coletor pedir outro, como `X-API-Key`.':
        'O cabe\xe7alho HTTP em que o conte\xfado do arquivo do segredo \xe9 enviado. Vazio, usa `Authorization`. Mude s\xf3 se o coletor pedir outro, como `X-API-Key`.',
    'Prefira `tls`, que cifra e confere o destino. `tcp` e `udp` seguem abertos na rede, e com `udp` nao ha como saber se o achado chegou.':
        'Prefira `tls`, que cifra e confere o destino. `tcp` e `udp` seguem abertos na rede, e com `udp` n\xe3o h\xe1 como saber se o achado chegou.',
    '`leef` e o formato do IBM QRadar. `cef` e lido por ArcSight e por varios outros SIEMs.':
        '`leef` \xe9 o formato do IBM QRadar. `cef` \xe9 lido por ArcSight e por v\xe1rios outros SIEMs.',
    'O nome com que a colecao aparece para quem a le. Vazio, usa `Sys-Inspector findings`.':
        'O nome com que a cole\xe7\xe3o aparece para quem a l\xea. Vazio, usa `Sys-Inspector findings`.',
    'Por quantos dias um achado fica na colecao depois de visto pela ultima vez. Vazio, usa 90. As capturas nao sao afetadas.':
        'Por quantos dias um achado fica na cole\xe7\xe3o depois de visto pela \xfaltima vez. Vazio, usa 90. As capturas n\xe3o s\xe3o afetadas.',
    'Manda um JSON assinado a um programa seu ou a uma ferramenta de automacao, um envio por captura. Quem recebe confere a assinatura com o mesmo segredo; o formato e um exemplo pronto estao no manual de API e integracoes, secao 2.2.':
        'Manda um JSON assinado a um programa seu ou a uma ferramenta de automa\xe7\xe3o, um envio por captura. Quem recebe confere a assinatura com o mesmo segredo; o formato e um exemplo pronto est\xe3o no manual de API e integra\xe7\xf5es, se\xe7\xe3o 2.2.',
    'O arquivo do segredo guarda uma frase secreta criada por voce e igual a configurada em quem recebe. Ela assina cada envio e nunca e enviada.':
        'O arquivo do segredo guarda uma frase secreta criada por voc\xea e igual \xe0 configurada em quem recebe. Ela assina cada envio e nunca \xe9 enviada.',
    'Manda os achados ao HTTP Event Collector (HEC) do Splunk. No Splunk, crie um token em Settings, Data inputs, HTTP Event Collector. O endereco e o do servidor com a porta do HEC, como `https://splunk.example.org:8088`; o resto do caminho e acrescentado sozinho.':
        'Manda os achados ao HTTP Event Collector (HEC) do Splunk. No Splunk, crie um token em Settings, Data inputs, HTTP Event Collector. O endere\xe7o \xe9 o do servidor com a porta do HEC, como `https://splunk.example.org:8088`; o resto do caminho \xe9 acrescentado sozinho.',
    'O arquivo do segredo guarda so o token do HEC.':
        'O arquivo do segredo guarda s\xf3 o token do HEC.',
    'Grava os achados num indice do Elasticsearch. O endereco e o do servidor com a porta, como `https://elastic.example.org:9200`; o resto do caminho e acrescentado sozinho.':
        'Grava os achados num \xedndice do Elasticsearch. O endere\xe7o \xe9 o do servidor com a porta, como `https://elastic.example.org:9200`; o resto do caminho \xe9 acrescentado sozinho.',
    'O arquivo do segredo guarda a chave de API no formato `encoded`, mostrado quando ela e criada. A chave precisa de `monitor` no cluster e de `auto_configure`, `create_doc` e `view_index_metadata` no indice.':
        'O arquivo do segredo guarda a chave de API no formato `encoded`, mostrado quando ela \xe9 criada. A chave precisa de `monitor` no cluster e de `auto_configure`, `create_doc` e `view_index_metadata` no \xedndice.',
    'Manda os achados como registros a um OpenTelemetry Collector, que os repassa a outros sistemas. O endereco e o do receptor OTLP por HTTP, como `https://otel.example.org:4318`; o resto do caminho e acrescentado sozinho.':
        'Manda os achados como registros a um OpenTelemetry Collector, que os repassa a outros sistemas. O endere\xe7o \xe9 o do receptor OTLP por HTTP, como `https://otel.example.org:4318`; o resto do caminho \xe9 acrescentado sozinho.',
    'O arquivo do segredo so e necessario se o coletor pedir autenticacao, e guarda o valor inteiro do cabecalho, por exemplo `Bearer` seguido do token.':
        'O arquivo do segredo s\xf3 \xe9 necess\xe1rio se o coletor pedir autentica\xe7\xe3o, e guarda o valor inteiro do cabe\xe7alho, por exemplo `Bearer` seguido do token.',
    'Manda os achados ao Graylog. No Graylog, crie uma entrada GELF HTTP com TLS e use o endereco dela, como `https://graylog.example.org:12201`; o resto do caminho e acrescentado sozinho. Nao usa segredo.':
        'Manda os achados ao Graylog. No Graylog, crie uma entrada GELF HTTP com TLS e use o endere\xe7o dela, como `https://graylog.example.org:12201`; o resto do caminho \xe9 acrescentado sozinho. N\xe3o usa segredo.',
    'Manda um resumo por captura, com o link para o relatorio. Peca a quem cuida do e-mail o servidor de envio, a protecao usada e uma conta para isso.':
        'Manda um resumo por captura, com o link para o relat\xf3rio. Pe\xe7a a quem cuida do e-mail o servidor de envio, a prote\xe7\xe3o usada e uma conta para isso.',
    'O arquivo do segredo guarda a senha dessa conta. Alguns servicos pedem uma senha de aplicativo no lugar da senha comum.':
        'O arquivo do segredo guarda a senha dessa conta. Alguns servi\xe7os pedem uma senha de aplicativo no lugar da senha comum.',
    'Manda os achados a um SIEM que recebe syslog, como o IBM QRadar. No SIEM, cadastre este servidor como origem e veja em que porta e protocolo ele escuta. Nao usa segredo.':
        'Manda os achados a um SIEM que recebe syslog, como o IBM QRadar. No SIEM, cadastre este servidor como origem e veja em que porta e protocolo ele escuta. N\xe3o usa segredo.',
    'Aqui nada e enviado: outro programa vem buscar os achados, em STIX 2.1, no endereco `/taxii2/` deste servidor. Ele entra com um token de API, criado no menu Conta. So uma colecao por servidor.':
        'Aqui nada \xe9 enviado: outro programa vem buscar os achados, em STIX 2.1, no endere\xe7o `/taxii2/` deste servidor. Ele entra com um token de API, criado no menu Conta. S\xf3 uma cole\xe7\xe3o por servidor.',
    'nao e autoridade':
        'n\xe3o \xe9 autoridade',
    'Falta o endereco da TSA, o servico que assina a hora. Para testar, use um servico publico, como https://freetsa.org/tsr. A explicacao completa esta no quadro do carimbo.':
        'Falta o endere\xe7o da TSA, o servi\xe7o que assina a hora. Para testar, use um servi\xe7o p\xfablico, como https://freetsa.org/tsr. A explica\xe7\xe3o completa est\xe1 no quadro do carimbo.',
    'API e integracoes':
        'API e integra\xe7\xf5es',
    'A ferramenta observa a PERMISSAO da regiao (escrita e execucao ao mesmo tempo) e preserva hash e '
    'recorte dela, o que identifica o objeto e sustenta a leitura do padrao. O que ela nao faz, por escopo '
    'declarado (D-032), e concluir O QUE aquele codigo executa: isso exige analise aprofundada do conteudo '
    'integral, fora do host.':
        'A ferramenta observa a PERMISS\xc3O da regi\xe3o (escrita e execu\xe7\xe3o ao mesmo tempo) e preserva '
        'hash e recorte dela, o que identifica o objeto e sustenta a leitura do padr\xe3o. O que ela n\xe3o '
        'faz, por escopo declarado (D-032), e concluir O QUE aquele c\xf3digo executa: isso exige an\xe1lise '
        'aprofundada do conte\xfado integral, fora do host.',
    'A ferramenta prova a DIVERGENCIA entre fontes, que e o indicio. Ela nao consegue ler o codigo do '
    'modulo escondido: no nivel do kernel, quem esconde o modulo tambem controla as respostas que este '
    'agente recebe.':
        'A ferramenta prova a DIVERG\xcaNCIA entre fontes, que \xe9 o ind\xedcio. Ela n\xe3o consegue ler o '
        'c\xf3digo do m\xf3dulo escondido: no n\xedvel do kernel, quem esconde o m\xf3dulo tamb\xe9m controla '
        'as respostas que este agente recebe.',
    'A ferramenta prova a TROCA (o inode mapeado difere do inode em disco) e preserva a identidade do '
    'arquivo atual. Ela nao recupera o binario original nem determina o que a versao nova faz: o primeiro '
    'exige reconstrucao a partir da memoria, o segundo exige analise do conteudo integral.':
        'A ferramenta prova a TROCA (o inode mapeado difere do inode em disco) e preserva a identidade do '
        'arquivo atual. Ela n\xe3o recupera o bin\xe1rio original nem determina o que a vers\xe3o nova faz: o '
        'primeiro exige reconstru\xe7\xe3o a partir da mem\xf3ria, o segundo exige an\xe1lise do conte\xfado '
        'integral.',
    'A ferramenta prova que a biblioteca e carregada em todo processo e diz de onde ela veio. O que ela '
    'esconde so se descobre lendo o codigo dela.':
        'A ferramenta prova que a biblioteca \xe9 carregada em todo processo e diz de onde ela veio. O que ela '
        'esconde s\xf3 se descobre lendo o c\xf3digo dela.',
    'A ferramenta ve DE ONDE a biblioteca veio e quem pode escrever nela, e preserva hash e recorte. Dizer '
    'se ela sequestra o processo depende do conteudo dela, que e analise aprofundada, fora do host.':
        'A ferramenta v\xea DE ONDE a biblioteca veio e quem pode escrever nela, e preserva hash e recorte. '
        'Dizer se ela sequestra o processo depende do conte\xfado dela, que \xe9 an\xe1lise aprofundada, fora '
        'do host.',
    'A mesma conexao se repetiu %d vezes, a cada %s s em media, com variacao de %s entre os intervalos. '
    'Programa legitimo que consulta um servidor faz isso (atualizador, monitor); um canal de comando '
    'tambem, e e o padrao classico do beacon.':
        'A mesma conex\xe3o se repetiu %d vezes, a cada %s s em m\xe9dia, com varia\xe7\xe3o de %s entre os '
        'intervalos. Programa leg\xedtimo que consulta um servidor faz isso (atualizador, monitor); um canal '
        'de comando tamb\xe9m, e \xe9 o padr\xe3o cl\xe1ssico do beacon.',
    'Adicionar uma chave publica ao authorized_keys da acesso remoto silencioso e sem senha, que sobrevive '
    'a troca de senha.':
        'Adicionar uma chave p\xfablica ao authorized_keys d\xe1 acesso remoto silencioso e sem senha, que '
        'sobrevive a troca de senha.',
    'Analise da amostra substituta (desmontagem, execucao em ambiente controlado, comparacao com a versao '
    'legitima do pacote) e extracao do binario ORIGINAL, que so existe hoje mapeado na memoria do processo.':
        'An\xe1lise da amostra substituta (desmontagem, execu\xe7\xe3o em ambiente controlado, '
        'compara\xe7\xe3o com a vers\xe3o leg\xedtima do pacote) e extra\xe7\xe3o do bin\xe1rio ORIGINAL, que '
        's\xf3 existe hoje mapeado na mem\xf3ria do processo.',
    'Analise da biblioteca carregada: quais simbolos ela substitui, e se ela intercepta chamadas do '
    'processo hospedeiro (rootkit de espaco de usuario).':
        'An\xe1lise da biblioteca carregada: quais s\xedmbolos ela substitui, e se ela intercepta chamadas do '
        'processo hospedeiro (rootkit de espa\xe7o de usu\xe1rio).',
    'Analise da biblioteca: quais simbolos da libc ela substitui (readdir, open, stat, e as funcoes de '
    'listagem de rede sao as classicas), e o que ela filtra.':
        'An\xe1lise da biblioteca: quais s\xedmbolos da libc ela substitui (readdir, open, stat, e as '
        'fun\xe7\xf5es de listagem de rede s\xe3o as cl\xe1ssicas), e o que ela filtra.',
    'Apagar o proprio binario ou os artefatos depois de executar impede a analise do arquivo e e tecnica '
    'corrente de anti-forense.':
        'Apagar o pr\xf3prio bin\xe1rio ou os artefatos depois de executar impede a an\xe1lise do arquivo e '
        '\xe9 t\xe9cnica corrente de anti-forense.',
    'Aquisicao de memoria do kernel e analise do modulo carregado (extracao do codigo a partir da imagem, '
    'comparacao com o .ko em disco se ele existir). Analise feita em outro host, nunca no proprio host '
    'suspeito.':
        'Aquisi\xe7\xe3o de mem\xf3ria do kernel e an\xe1lise do m\xf3dulo carregado (extra\xe7\xe3o do '
        'c\xf3digo a partir da imagem, compara\xe7\xe3o com o .ko em disco se ele existir). Analise feita em '
        'outro host, nunca no pr\xf3prio host suspeito.',
    'Arquivo marcado como imutavel, o que impede remocao pelos meios comuns e e usado tanto por '
    'endurecimento legitimo quanto por persistencia.':
        'Arquivo marcado como imut\xe1vel, o que impede remo\xe7\xe3o pelos meios comuns e \xe9 usado tanto '
        'por endurecimento leg\xedtimo quanto por persist\xeancia.',
    'Cada cor e uma severidade, com a letra e a quantidade':
        'Cada cor \xe9 uma severidade, com a letra e a quantidade',
    'Cada linha e um':
        'Cada linha \xe9 um',
    'Como esta captura foi colhida e conferida, frente as normas':
        'Como esta captura foi colhida e conferida, frente \xe0s normas',
    'Copia e hash de cada arquivo com o bit, antes de qualquer correcao':
        'C\xf3pia e hash de cada arquivo com o bit, antes de qualquer corre\xe7\xe3o',
    'Desligar uma protecao do sistema, como a aleatorizacao de enderecos, torna a exploracao confiavel e e '
    'passo comum antes de um exploit.':
        'Desligar uma prote\xe7\xe3o do sistema, como a aleatoriza\xe7\xe3o de endere\xe7os, torna a '
        'explora\xe7\xe3o confi\xe1vel e \xe9 passo comum antes de um exploit.',
    'Desmontagem e analise do conteudo da regiao de memoria (engenharia reversa, ou comparacao contra '
    'amostra conhecida). Se o processo ainda estiver vivo, dump completo do processo antes de encerra-lo.':
        'Desmontagem e an\xe1lise do conte\xfado da regi\xe3o de mem\xf3ria (engenharia reversa, ou compara\xe7\xe3o contra amostra conhecida). Se o processo ainda estiver vivo, dump completo do processo antes de encerr\xe1-lo.',
    'E (modulo NAO ASSINADO): Modulo sem assinatura valida entrou no kernel. Num host com Secure Boot isso '
    'nao deveria ser possivel; nos demais, e o rastro mais direto de codigo de kernel de procedencia '
    'desconhecida.':
        'E (m\xf3dulo N\xc3O ASSINADO): M\xf3dulo sem assinatura v\xe1lida entrou no kernel. Num host com '
        'Secure Boot isso n\xe3o deveria ser poss\xedvel; nos demais, \xe9 o rastro mais direto de c\xf3digo '
        'de kernel de proced\xeancia desconhecida.',
    'Encaminhamento para analise':
        'Encaminhamento para an\xe1lise',
    'Encerrar o processo apaga a memoria dele, que pode ser a unica copia do codigo injetado ou do binario '
    'ja apagado do disco. Adquirir a memoria (e o /proc/<pid>/exe) antes de encerrar.':
        'Encerrar o processo apaga a mem\xf3ria dele, que pode ser a \xfanica c\xf3pia do c\xf3digo injetado '
        'ou do bin\xe1rio j\xe1 apagado do disco. Adquirir a mem\xf3ria (e o /proc/<pid>/exe) antes de '
        'encerrar.',
    'Este processo mais TODOS os descendentes. E este o numero que o badge da arvore exibe, somado.':
        'Este processo mais TODOS os descendentes. \xc9 este o n\xfamero que o badge da \xe1rvore exibe, '
        'somado.',
    'F (modulo carregado a forca): Alguem usou insmod --force para carregar um modulo que o kernel '
    'recusaria. E o contorno explicito de uma verificacao de seguranca.':
        'F (m\xf3dulo carregado a for\xe7a): Algu\xe9m usou insmod --force para carregar um m\xf3dulo que o '
        'kernel recusaria. \xc9 o contorno expl\xedcito de uma verifica\xe7\xe3o de seguran\xe7a.',
    'Ha quanto tempo o AGENTE esta capturando (desde que subiu)':
        'H\xe1 quanto tempo o AGENTE est\xe1 capturando (desde que subiu)',
    'Ha quanto tempo o HOST esta ligado (desde o boot)':
        'H\xe1 quanto tempo o HOST est\xe1 ligado (desde o boot)',
    'Inode do binario que o processo esta executando em memoria.':
        'Inode do bin\xe1rio que o processo est\xe1 executando em mem\xf3ria.',
    'Ligar o bit setuid ou setgid num executavel faz ele rodar com o dono do arquivo, normalmente root: e '
    'uma porta de volta ao privilegio que sobrevive a troca de senha.':
        'Ligar o bit setuid ou setgid num execut\xe1vel faz ele rodar com o dono do arquivo, normalmente root: '
        '\xe9 uma porta de volta ao privil\xe9gio que sobrevive a troca de senha.',
    'MITRE ATT&CK e um catalogo publico de':
        'MITRE ATT&CK \xe9 um cat\xe1logo p\xfablico de',
    'Medida pelo OpenSCAP (oscap) no agente, quando o pacote esta instalado e uma rodada foi pedida: '
    'resultado, regras violadas e deriva na tela Conformidade do host (F-%d).':
        'Medida pelo OpenSCAP (oscap) no agente, quando o pacote est\xe1 instalado e uma rodada foi pedida: '
        'resultado, regras violadas e deriva na tela Conformidade do host (F-%d).',
    'Nenhuma vulnerabilidade desta captura esta ligada aos processos':
        'Nenhuma vulnerabilidade desta captura est\xe1 ligada aos processos',
    'Nivel de risco e, ao lado, o numero cru do anomaly score. O numero e um campo de bits: cada bit e um '
    'sinal observado, nao uma magnitude. Veja o ? acima.':
        'N\xedvel de risco e, ao lado, o n\xfamero cru do anomaly score. O n\xfamero \xe9 um campo de bits: '
        'cada bit \xe9 um sinal observado, n\xe3o uma magnitude. Veja o ? acima.',
    'O (modulo fora da arvore do kernel): Modulo que nao veio com o kernel da distribuicao. Legitimo em '
    'host com DKMS ou driver de terceiro; e tambem o estado que TODO rootkit de modulo deixa para tras.':
        'O (m\xf3dulo fora da \xe1rvore do kernel): M\xf3dulo que n\xe3o veio com o kernel da '
        'distribui\xe7\xe3o. Leg\xedtimo em host com DKMS ou driver de terceiro; \xe9 tamb\xe9m o estado que '
        'TODO rootkit de m\xf3dulo deixa para tras.',
    'O AGENTE passou de dois ciclos sem falar com o servidor. O host pode estar de pe: isto e o estado do '
    'AGENTE':
        'O AGENTE passou de dois ciclos sem falar com o servidor. O host pode estar de p\xe9: isto \xe9 o estado do AGENTE',
    'O mecanismo de persistencia foi criado %d segundo(s) depois de um processo suspeito iniciar. A '
    'proximidade nao prova causa, mas a ordem inverte o onus: nesse intervalo, coincidencia e explicacao '
    'menos economica que a sequencia. Nenhuma captura isolada mostraria isso, porque ordem nao e '
    'propriedade de um retrato.':
        'O mecanismo de persist\xeancia foi criado %d segundo(s) depois de um processo suspeito iniciar. A '
        'proximidade n\xe3o prova causa, mas a ordem inverte o onus: nesse intervalo, coincid\xeancia \xe9 '
        'explica\xe7\xe3o menos econ\xf4mica que a sequ\xeancia. Nenhuma captura isolada mostraria isso, '
        'porque ordem n\xe3o \xe9 propriedade de um retrato.',
    'O mesmo artefato aparece em maquinas diferentes. Um host comprometido e um incidente; varios com o '
    'mesmo artefato sao uma campanha, e a resposta e outra: limpar as maquinas nao encerra nada enquanto o '
    'vetor comum continuar de pe.':
        'O mesmo artefato aparece em m\xe1quinas diferentes. Um host comprometido \xe9 um incidente; v\xe1rios com o mesmo artefato s\xe3o uma campanha, e a resposta \xe9 outra: limpar as m\xe1quinas n\xe3o encerra nada enquanto o vetor comum continuar de p\xe9.',
    'O que e a matriz ATT&CK':
        'O que \xe9 a matriz ATT&CK',
    'Outros nomes pelos quais este host e conhecido (aliases e DNS reverso)':
        'Outros nomes pelos quais este host \xe9 conhecido (aliases e DNS reverso)',
    'P (modulo proprietario carregado): Sobe com qualquer driver de codigo fechado (nvidia, VirtualBox). '
    'Sozinho nao e indicio de nada.':
        'P (m\xf3dulo propriet\xe1rio carregado): Sobe com qualquer driver de c\xf3digo fechado (nvidia, '
        'VirtualBox). Sozinho n\xe3o \xe9 ind\xedcio de nada.',
    'R (modulo descarregado a forca): Descarga forcada de modulo. Fora de desenvolvimento de driver, e '
    'manobra de quem esta mexendo no kernel em execucao.':
        'R (m\xf3dulo descarregado a for\xe7a): Descarga forcada de m\xf3dulo. Fora de desenvolvimento de '
        'driver, \xe9 manobra de quem est\xe1 mexendo no kernel em execu\xe7\xe3o.',
    'Reiniciar o agente? Uma captura em andamento e interrompida.':
        'Reiniciar o agente? Uma captura em andamento \xe9 interrompida.',
    'Sinais de %d taticas distintas do ATT&CK aparecem no mesmo host, na ordem do kill chain: %s. Cada '
    'achado, isolado, e uma observacao; atravessando varios estagios, eles descrevem uma progressao. '
    'Quanto mais estagios cobertos, menos economica fica a hipotese de que sao achados independentes.':
        'Sinais de %d t\xe1ticas distintas do ATT&CK aparecem no mesmo host, na ordem do kill chain: %s. Cada '
        'achado, isolado, \xe9 uma observa\xe7\xe3o; atravessando v\xe1rios est\xe1gios, eles descrevem uma '
        'progress\xe3o. Quanto mais est\xe1gios cobertos, menos econ\xf4mica fica a hip\xf3tese de que s\xe3o '
        'achados independentes.',
    'Sozinho e neutro (todo host cria processos o tempo todo). O valor forense esta em CRUZAR com o resto '
    'da arvore: processo novo com caminho gravavel, ou novo direto sob PID %d sem passar por um '
    'gerenciador de servico conhecido, pesa mais que o badge isolado.':
        'Sozinho \xe9 neutro (todo host cria processos o tempo todo). O valor forense est\xe1 em CRUZAR com o '
        'resto da \xe1rvore: processo novo com caminho grav\xe1vel, ou novo direto sob PID %d sem passar por '
        'um gerenciador de servi\xe7o conhecido, pesa mais que o badge isolado.',
    'Tecnica ainda sem verbete no catalogo local desta versao. O identificador e valido; o que falta e a '
    'legenda.':
        'T\xe9cnica ainda sem verbete no cat\xe1logo local desta vers\xe3o. O identificador \xe9 v\xe1lido; o que falta \xe9 a legenda.',
    'Terminou e aguarda o pai recolher o status. E rotina de sistema; so informa quando acumula ou quando '
    'o pai desapareceu.':
        'Terminou e aguarda o pai recolher o status. \xc9 rotina de sistema; s\xf3 informa quando acumula ou '
        'quando o pai desapareceu.',
    'Troca do kernel em execucao por outro, sem reboot completo. Uso legitimo existe (kdump, atualizacao '
    'ao vivo), mas e raro fora de boot e e o unico ponto que da a um atacante controle total do kernel sem '
    'derrubar a maquina.':
        'Troca do kernel em execu\xe7\xe3o por outro, sem reboot completo. Uso leg\xedtimo existe (kdump, '
        'atualiza\xe7\xe3o ao vivo), mas \xe9 raro fora de boot e \xe9 o \xfanico ponto que d\xe1 a um '
        'atacante controle total do kernel sem derrubar a m\xe1quina.',
    'Um utilitario do sistema e copiado com outro nome e executado assim, para escapar de regras que '
    'procuram o nome original do programa.':
        'Um utilit\xe1rio do sistema \xe9 copiado com outro nome e executado assim, para escapar de regras que '
        'procuram o nome original do programa.',
    'Uma conta local utilizavel (sem senha, ou de servico com shell) e uma porta de entrada que nao '
    'depende de malware.':
        'Uma conta local utiliz\xe1vel (sem senha, ou de servi\xe7o com shell) \xe9 uma porta de entrada que '
        'n\xe3o depende de malware.',
    'Utilitario de transferencia ou tunel (netcat e similares). Comum em administracao, e tambem o '
    'primeiro passo de exfiltracao.':
        'Utilit\xe1rio de transfer\xeancia ou tunel (netcat e similares). Comum em administra\xe7\xe3o, \xe9 '
        'tamb\xe9m o primeiro passo de exfiltra\xe7\xe3o.',
    'a rodada falhou: o motivo esta no registro de comandos':
        'a rodada falhou: o motivo est\xe1 no registro de comandos',
    'ao lado dela modula tudo: uma heuristica critica pede confirmacao antes de conclusao.':
        'ao lado dela modula tudo: uma heur\xedstica cr\xedtica pede confirma\xe7\xe3o antes de conclus\xe3o.',
    'baixo. Info fica de fora: e inventario e aparece em toda captura. A borda do dia (ou da hora) tem a '
    'cor da severidade mais alta presente.':
        'baixo. Info fica de fora: \xe9 invent\xe1rio e aparece em toda captura. A borda do dia (ou da hora) '
        'tem a cor da severidade mais alta presente.',
    'bind() passou o socket a escutar. Rotina de qualquer servico, e tambem o primeiro passo de um shell '
    'reverso ou backdoor com porta propria.':
        'bind() passou o socket a escutar. Rotina de qualquer servi\xe7o, \xe9 tamb\xe9m o primeiro passo de '
        'um shell reverso ou backdoor com porta pr\xf3pria.',
    'chmod ou fchmodat com setuid ou setgid. O instalador de pacotes faz isso nos binarios dele; fora '
    'dele, e o jeito de deixar uma porta de volta a root (T%d.%d).':
        'chmod ou fchmodat com setuid ou setgid. O instalador de pacotes faz isso nos bin\xe1rios dele; fora '
        'dele, \xe9 o jeito de deixar uma porta de volta a root (T%d.%d).',
    'chmod ou fchmodat com setuid ou setgid. O instalador de pacotes faz isso nos binarios dele; fora '
    'dele, e o jeito de deixar uma porta de volta a root (T1548.001).':
        'chmod ou fchmodat com setuid ou setgid. O instalador de pacotes faz isso nos bin\xe1rios dele; fora '
        'dele, \xe9 o jeito de deixar uma porta de volta a root (T1548.001).',
    'conferida com a chave publica cadastrada do agente':
        'conferida com a chave p\xfablica cadastrada do agente',
    'execveat roda um programa a partir de um descritor aberto. Com um descritor de memfd_create e '
    'AT_EMPTY_PATH, e a execucao que nunca toca o disco (fileless, T1620); fora disso, uso raro em '
    'software comum.':
        'execveat roda um programa a partir de um descritor aberto. Com um descritor de memfd_create e '
        'AT_EMPTY_PATH, \xe9 a execu\xe7\xe3o que nunca toca o disco (fileless, T1620); fora disso, uso raro '
        'em software comum.',
    'io_uring_setup ou userfaultfd. Bancos de dados, QEMU e CRIU usam; o io_uring tambem faz E/S sem '
    'passar pelas chamadas de sistema que as outras sondas veem, e o userfaultfd e primitiva conhecida de '
    'exploracao de corrida no kernel.':
        'io_uring_setup ou userfaultfd. Bancos de dados, QEMU e CRIU usam; o io_uring tamb\xe9m faz E/S sem '
        'passar pelas chamadas de sistema que as outras sondas veem, e o userfaultfd \xe9 primitiva conhecida '
        'de explora\xe7\xe3o de corrida no kernel.',
    'memfd_create monta a base da execucao fileless, mas tambem e uso corrente de software legitimo '
    '(systemd, navegadores, IPC via shared-memory). So vira execucao de fato quando o processo roda a '
    'partir dai; esse caso mais forte ja tem sinal proprio (binario apagado/memfd em execucao).':
        'memfd_create monta a base da execu\xe7\xe3o fileless, mas tamb\xe9m \xe9 uso corrente de software '
        'leg\xedtimo (systemd, navegadores, IPC via shared-memory). S\xf3 vira execu\xe7\xe3o de fato quando o '
        'processo roda a partir dai; esse caso mais forte j\xe1 tem sinal pr\xf3prio (bin\xe1rio apagado/memfd '
        'em execu\xe7\xe3o).',
    'metadado + hash + copia':
        'metadado + hash + c\xf3pia',
    'nao conferida (captura anterior a conferencia)':
        'n\xe3o conferida (captura anterior \xe0 confer\xeancia)',
    'numero MENOR e atendido primeiro':
        'n\xfamero MENOR \xe9 atendido primeiro',
    'o arquivo e a prova; remover o bit ou apagar perde o estado encontrado':
        'o arquivo \xe9 a prova; remover o bit ou apagar perde o estado encontrado',
    'o pedido esta na fila; o servidor NUNCA inicia conexao com o host inspecionado, quem busca e o agente.':
        'o pedido est\xe1 na fila; o servidor NUNCA inicia conex\xe3o com o host inspecionado, quem busca \xe9 '
        'o agente.',
    'utimensat ou utimes: a data de acesso ou de modificacao de um arquivo foi trocada. E o que o touch -d e o cp -p '
    'fazem, e tambem o que se faz para esconder quando um arquivo foi plantado (timestomp, T%d.%d).':
        'utimensat ou utimes: a data de acesso ou de modifica\xe7\xe3o de um arquivo foi trocada. \xc9 o que o touch -d '
        'e o cp -p fazem, e tamb\xe9m o que se faz para esconder quando um arquivo foi plantado (timestomp, '
        'T%d.%d).',
    'utimensat ou utimes: a data de acesso ou de modificacao de um arquivo foi trocada. E o que o touch -d e o cp -p '
    'fazem, e tambem o que se faz para esconder quando um arquivo foi plantado (timestomp, T1070.006).':
        'utimensat ou utimes: a data de acesso ou de modifica\xe7\xe3o de um arquivo foi trocada. \xc9 o que o touch -d '
        'e o cp -p fazem, e tamb\xe9m o que se faz para esconder quando um arquivo foi plantado (timestomp, '
        'T1070.006).',
    # [F-532]
    'confianca no primeiro contato': 'confian\xe7a no primeiro contato',
    'atualizado as': 'atualizado \xe0s',
    'login da conta de emergencia': 'login da conta de emerg\xeancia',
    "Rajada do plano de coleta: varias capturas seguidas no intervalo do plano.":
        "Rajada do plano de coleta: v\xe1rias capturas seguidas no intervalo do plano.",
    "Avaliacao do OpenSCAP no host, com o perfil pedido.":
        "Avalia\xe7\xe3o do OpenSCAP no host, com o perfil pedido.",
    'Processo de dentro de um conteiner que alcanca o host: troca de namespace, montagem do sistema de arquivos do host, nova raiz ou carga de modulo de kernel.':
        'Processo de dentro de um cont\xeainer que alcan\xe7a o host: troca de namespace, montagem do sistema de arquivos do host, nova raiz ou carga de m\xf3dulo de kernel.',
    'Comentario/identidade de cada chave, para reconhecer o dono.':
        'Coment\xe1rio/identidade de cada chave, para reconhecer o dono.',
    'Um mecanismo de agendamento relanca o payload sozinho, o que transforma uma execucao pontual em algo que volta.':
        'Um mecanismo de agendamento relan\xe7a o payload sozinho, o que transforma uma execu\xe7\xe3o pontual em algo que volta.',
    'Uma entrada de cron relanca o payload do atacante em horario marcado, restaurando o acesso mesmo depois de o processo ser morto.':
        'Uma entrada de cron relan\xe7a o payload do atacante em hor\xe1rio marcado, restaurando o acesso mesmo depois de o processo ser morto.',
    'integra nos registros existentes, com captura(s) sem registro de custodia':
        '\xedntegra nos registros existentes, com captura(s) sem registro de cust\xf3dia',
    'integra': '\xedntegra',
    'Proxima / cadencia': 'Pr\xf3xima / cad\xeancia',
    'Captura de trafego e da memoria do processo antes de encerra-lo':
        'Captura de tr\xe1fego e da mem\xf3ria do processo antes de encerr\xe1-lo',
    'integra, com perda declarada pelo agente':
        '\xedntegra, com perda declarada pelo agente',
    'captura de %ss concluida e entregue':
        'captura de %ss conclu\xedda e entregue',
    'sha256 indisponivel':
        'sha256 indispon\xedvel',
    'Interface em modo promiscuo recebe trafego destinado a outras maquinas: captura de rede (ATT&CK T1040), ou ponte e conteiner que precisam disso.':
        'Interface em modo prom\xedscuo recebe tr\xe1fego destinado a outras m\xe1quinas: captura de rede (ATT&CK T1040), ou ponte e cont\xeainer que precisam disso.',
    'Promiscuas virtuais (bridge/conteiner): %s':
        'Prom\xedscuas virtuais (bridge/cont\xeainer): %s',
    'Se o processo gera codigo por natureza (JIT), o que explica o W+X sem inocenta-lo.':
        'Se o processo gera c\xf3digo por natureza (JIT), o que explica o W+X sem inocent\xe1-lo.',
    'Fonte do catalogo':
        'Fonte do cat\xe1logo',
    'Uma interface em modo promiscuo recebe trafego destinado a outras maquinas, o que permite capturar credenciais e mapear a rede.':
        'Uma interface em modo prom\xedscuo recebe tr\xe1fego destinado a outras m\xe1quinas, o que permite capturar credenciais e mapear a rede.',
    'O trafego de comando e controle se esconde dentro de um protocolo comum, entao a conexao parece uso normal de aplicacao.':
        'O tr\xe1fego de comando e controle se esconde dentro de um protocolo comum, ent\xe3o a conex\xe3o parece uso normal de aplica\xe7\xe3o.',
    'Cada coluna e uma hora: quantas capturas houve, a faixa da pior delas e as marcas (':
        'Cada coluna \xe9 uma hora: quantas capturas houve, a faixa da pior delas e as marcas (',
    'fora do padrao, cen cenario de teste). Clique numa hora para listar so ela.':
        'fora do padr\xe3o, cen cen\xe1rio de teste). Clique numa hora para listar s\xf3 ela.',
    'Critico': 'Cr\xedtico',
    'Medio': 'M\xe9dio',
    'Critico: %d achado(s) no maximo do grupo':
        'Cr\xedtico: %d achado(s) no m\xe1ximo do grupo',
    'Alto: %d achado(s) no maximo do grupo':
        'Alto: %d achado(s) no m\xe1ximo do grupo',
    'Medio: %d achado(s) no maximo do grupo':
        'M\xe9dio: %d achado(s) no m\xe1ximo do grupo',
    'Baixo: %d achado(s) no maximo do grupo':
        'Baixo: %d achado(s) no m\xe1ximo do grupo',
    'Critico: %d achado(s) na pior captura desta hora':
        'Cr\xedtico: %d achado(s) na pior captura desta hora',
    'Medio: %d achado(s) na pior captura desta hora':
        'M\xe9dio: %d achado(s) na pior captura desta hora',
    '%d captura(s) com achados Medio ou acima diferentes da anterior':
        '%d captura(s) com achados M\xe9dio ou acima diferentes da anterior',
    '%d captura(s) fora do padrao do host':
        '%d captura(s) fora do padr\xe3o do host',
    '%d captura(s) de cenario de teste':
        '%d captura(s) de cen\xe1rio de teste',
    "%s, %d registro(s) de custodia, %d captura(s) so com lapide (conteudo removido, elo preservado; %d delas em arquivo frio: %s), %d sem registro de custodia.":
        "%s, %d registro(s) de cust\u00f3dia, %d captura(s) s\u00f3 com l\u00e1pide (conte\u00fado removido, elo preservado; %d delas em arquivo frio: %s), %d sem registro de cust\u00f3dia.",
    "a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de aprovacao do administrador.":
        "a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de aprova\u00e7\u00e3o do administrador.",
    "CWE nao informado":
        "CWE n\u00e3o informado",
    "Novas no conteudo: nenhuma":
        "Novas no conte\u00fado: nenhuma",
    "Removidas do conteudo: nenhuma":
        "Removidas do conte\u00fado: nenhuma",
    'Cada coluna e uma hora: quantos eventos houve, a faixa dos achados distintos daquela hora (o mesmo achado do mesmo host conta uma vez) e quantos achados apareceram pela primeira vez no dia. Clique numa hora para ver so ela.':
        'Cada coluna \xe9 uma hora: quantos eventos houve, a faixa dos achados distintos daquela hora (o mesmo achado do mesmo host conta uma vez) e quantos achados apareceram pela primeira vez no dia. Clique numa hora para ver s\xf3 ela.',
    'Critico: %d achado(s) distintos nesta hora':
        'Cr\xedtico: %d achado(s) distintos nesta hora',
    'Medio: %d achado(s) distintos nesta hora':
        'M\xe9dio: %d achado(s) distintos nesta hora',
    'Conformidade da ultima rodada':
        'Conformidade da \xfaltima rodada',
    'nao aplicaveis':
        'n\xe3o aplic\xe1veis',
    'Regras do conteudo SCAP que nao fazem parte do perfil avaliado':
        'Regras do conte\xfado SCAP que n\xe3o fazem parte do perfil avaliado',
    'Novas no conteudo: %s':
        'Novas no conte\xfado: %s',
    'Novas no conteudo':
        'Novas no conte\xfado',
    'Removidas do conteudo: %s':
        'Removidas do conte\xfado: %s',
    'Removidas do conteudo':
        'Removidas do conte\xfado',
    'Deriva: so ha uma rodada do perfil %s; a comparacao comeca na segunda.':
        'Deriva: s\xf3 h\xe1 uma rodada do perfil %s; a compara\xe7\xe3o come\xe7a na segunda.',
    'Regras violadas na ultima rodada (%d)':
        'Regras violadas na \xfaltima rodada (%d)',
    'Nao informada':
        'N\xe3o informada',
    'titulo nao guardado nesta rodada':
        't\xedtulo n\xe3o guardado nesta rodada',
    'Buscar regra ou titulo':
        'Buscar regra ou t\xedtulo',
    'Todos os dominios':
        'Todos os dom\xednios',
    'Dominio':
        'Dom\xednio',
    'Vista em execucao':
        'Vista em execu\xe7\xe3o',
    'Conteudo':
        'Conte\xfado',
    'Violadas e vistas em execucao':
        'Violadas e vistas em execu\xe7\xe3o',
    'Script de correcao do OpenSCAP':
        'Script de corre\xe7\xe3o do OpenSCAP',
    'Nenhuma regra violada (sem correcao necessaria)':
        'Nenhuma regra violada (sem corre\xe7\xe3o necess\xe1ria)',
    'a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de aprovacao do administrador':
        'a captura foi assinada com chave diferente da cadastrada para o agente; a troca depende de aprova\xe7\xe3o do administrador',
    'detectada, sem cenario que a prove: %d':
        'detectada, sem cen\xe1rio que a prove: %d',
    'detectada, sem cenario que a prove':
        'detectada, sem cen\xe1rio que a prove',
    'exercitada, sem deteccao (lacuna medida): %d':
        'exercitada, sem detec\xe7\xe3o (lacuna medida): %d',
    'exercitada, sem deteccao (lacuna medida)':
        'exercitada, sem detec\xe7\xe3o (lacuna medida)',
    'suggest: so sugere, o operador decide':
        'suggest: s\xf3 sugere, o operador decide',
    'Limiar de carga (media de 5 min por CPU)':
        'Limiar de carga (m\xe9dia de 5 min por CPU)',
    'sessao/autenticacao':
        'sess\xe3o/autentica\xe7\xe3o',
    'deteccao espera_por_inspetor v%d.%d: nao executado (falta: inspecao)':
        'detec\xe7\xe3o espera_por_inspetor v%d.%d: n\xe3o executado (falta: inspe\xe7\xe3o)',
    'deteccao disco_lento v%d.%d: nao executado (falta: discos)':
        'detec\xe7\xe3o disco_lento v%d.%d: n\xe3o executado (falta: discos)',
    'deteccao %s v%d.%d':
        'detec\xe7\xe3o %s v%d.%d',
    'coletor(es) nao executado(s): %s':
        'coletor(es) n\xe3o executado(s): %s',
    'mais de %s pastas nao lidas, entre elas: %s':
        'mais de %s pastas n\xe3o lidas, entre elas: %s',
    '%s arquivos fora de pacote, guardados so os primeiros %s':
        '%s arquivos fora de pacote, guardados s\xf3 os primeiros %s',
    '%s achados, no relatorio so os primeiros %s':
        '%s achados, no relat\xf3rio s\xf3 os primeiros %s',
    'arquivo(s) nao analisado(s) por inteiro: %s':
        'arquivo(s) n\xe3o analisado(s) por inteiro: %s',
    'contas de /etc/passwd lidas so ate %s bytes':
        'contas de /etc/passwd lidas s\xf3 at\xe9 %s bytes',
    'a busca de arquivos imutaveis parou no limite de %s segundos':
        'a busca de arquivos imut\xe1veis parou no limite de %s segundos',
    'a busca de arquivos imutaveis parou no limite de %s arquivos':
        'a busca de arquivos imut\xe1veis parou no limite de %s arquivos',
    'a busca de arquivos imutaveis parou no limite de %s achados':
        'a busca de arquivos imut\xe1veis parou no limite de %s achados',
    'arquivos imutaveis nao conferidos: o host nao tem o %s':
        'arquivos imut\xe1veis n\xe3o conferidos: o host n\xe3o tem o %s',
    'Tamanho do texto analisado, em caracteres; o trecho mostrado e o comeco dele.':
        'Tamanho do texto analisado, em caracteres; o trecho mostrado \xe9 o come\xe7o dele.',
    'A linha do achado, com o numero dela, quando ela vem depois do trecho mostrado.':
        'A linha do achado, com o n\xfamero dela, quando ela vem depois do trecho mostrado.',
    'Quantas regras do arquivo tem esse efeito; a lista mostra as primeiras.':
        'Quantas regras do arquivo t\xeam esse efeito; a lista mostra as primeiras.',
    'a captura anterior nao leu todas as contas: as criadas depois dela nao foram conferidas':
        'a captura anterior n\xe3o leu todas as contas: as criadas depois dela n\xe3o foram conferidas',
    'a listagem de /proc falhou: processos ocultos nao conferidos':
        'a listagem de /proc falhou: processos ocultos n\xe3o conferidos',
    '%s lido so ate %s bytes':
        '%s lido s\xf3 at\xe9 %s bytes',
    'regras YARA conferidas nos primeiros %s executaveis de %s':
        'regras YARA conferidas nos primeiros %s execut\xe1veis de %s',
    'a conferencia das regras YARA parou no limite de %s segundos: %s executavel(is) sem conferir':
        'a confer\xeancia das regras YARA parou no limite de %s segundos: %s execut\xe1vel(is) sem conferir',
    'a procura de utilitarios renomeados parou no limite de %s segundos':
        'a procura de utilit\xe1rios renomeados parou no limite de %s segundos',
    'namespace de usuario do host (%s) nao lido':
        'namespace de usu\xe1rio do host (%s) n\xe3o lido',
    'conexoes abertas lidas so nas primeiras %s redes':
        'conex\xf5es abertas lidas s\xf3 nas primeiras %s redes',
    'tabela de conexoes %s lida so ate %s linhas':
        'tabela de conex\xf5es %s lida s\xf3 at\xe9 %s linhas',
    'memoria acompanhada em %s programas de %s':
        'mem\xf3ria acompanhada em %s programas de %s',
    '%s arquivos com o bit sem conferir o pacote: ja havia %s fora de pacote':
        '%s arquivos com o bit sem conferir o pacote: j\xe1 havia %s fora de pacote',
    '%s pastas de usuario comum sem ler: a fila de pastas chegou ao limite':
        '%s pastas de usu\xe1rio comum sem ler: a fila de pastas chegou ao limite',
    'Mesmo processo: mesmo PID e mesmo inicio registrado pelo kernel, no mesmo boot.':
        'Mesmo processo: mesmo PID e mesmo in\xedcio registrado pelo kernel, no mesmo boot.',
    '%d processo(s) comparado(s) so pelo PID e pelo programa, porque uma das capturas nao tem o inicio registrado pelo kernel (captura anterior a 2.1.0, ou processo que terminou antes da leitura): um PID reutilizado pelo mesmo programa nao aparece como processo novo.':
        '%d processo(s) comparado(s) s\xf3 pelo PID e pelo programa, porque uma das capturas n\xe3o tem o in\xedcio registrado pelo kernel (captura anterior \xe0 2.1.0, ou processo que terminou antes da leitura): um PID reutilizado pelo mesmo programa n\xe3o aparece como processo novo.',
    'inicio nao conhecido: a data e a de quando o processo foi visto':
        'in\xedcio n\xe3o conhecido: a data \xe9 a de quando o processo foi visto',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda nao registrou quem carregou modulo nesse intervalo.':
        'O m\xf3dulo n\xe3o estava carregado na captura de %s e est\xe1 na de %s, no mesmo boot. Carga depois do boot \xe9 rotina em muitos casos (automontagem de m\xeddia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha n\xe3o acusa nada. Ela importa por ser o primeiro passo de todo rootkit de m\xf3dulo. A sonda n\xe3o registrou quem carregou m\xf3dulo nesse intervalo.',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda registrou carga de modulo por %s, sem informar o nome do modulo: a ligacao com este e provavel, nao confirmada.':
        'O m\xf3dulo n\xe3o estava carregado na captura de %s e est\xe1 na de %s, no mesmo boot. Carga depois do boot \xe9 rotina em muitos casos (automontagem de m\xeddia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha n\xe3o acusa nada. Ela importa por ser o primeiro passo de todo rootkit de m\xf3dulo. A sonda registrou carga de m\xf3dulo por %s, sem informar o nome do m\xf3dulo: a liga\xe7\xe3o com este \xe9 prov\xe1vel, n\xe3o confirmada.',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda registrou carga de modulo por %s, sem informar o nome do modulo. Candidatos, os modulos novos do intervalo: %s.':
        'O m\xf3dulo n\xe3o estava carregado na captura de %s e est\xe1 na de %s, no mesmo boot. Carga depois do boot \xe9 rotina em muitos casos (automontagem de m\xeddia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha n\xe3o acusa nada. Ela importa por ser o primeiro passo de todo rootkit de m\xf3dulo. A sonda registrou carga de m\xf3dulo por %s, sem informar o nome do m\xf3dulo. Candidatos, os m\xf3dulos novos do intervalo: %s.',
    'Cruzar o intervalo entre as duas capturas com o log de autenticacao e com o historico de comandos: quem estava no host nesse periodo.':
        'Cruzar o intervalo entre as duas capturas com o log de autentica\xe7\xe3o e com o hist\xf3rico de comandos: quem estava no host nesse per\xedodo.',
    'Modulo de kernel fora de pacote: %s':
        'M\xf3dulo de kernel fora de pacote: %s',
    'Modulos de kernel fora de pacote: %d':
        'M\xf3dulos de kernel fora de pacote: %d',
    'O modulo esta carregado e nao ha arquivo com o nome dele em /lib/modules: foi carregado de outro lugar, ou o arquivo foi apagado depois. Modulo fora de pacote e legitimo quando o host usa aquele driver (DKMS, adicionais do VirtualBox, driver de terceiro). Sem essa explicacao, e codigo de origem desconhecida dentro do kernel.':
        'O m\xf3dulo est\xe1 carregado e n\xe3o h\xe1 arquivo com o nome dele em /lib/modules: foi carregado de outro lugar, ou o arquivo foi apagado depois. M\xf3dulo fora de pacote \xe9 leg\xedtimo quando o host usa aquele driver (DKMS, adicionais do VirtualBox, driver de terceiro). Sem essa explica\xe7\xe3o, \xe9 c\xf3digo de origem desconhecida dentro do kernel.',
    'O arquivo do modulo, %s, nao pertence a pacote nenhum instalado. Modulo fora de pacote e legitimo quando o host usa aquele driver (DKMS, adicionais do VirtualBox, driver de terceiro). Sem essa explicacao, e codigo de origem desconhecida dentro do kernel.':
        'O arquivo do m\xf3dulo, %s, n\xe3o pertence a pacote nenhum instalado. M\xf3dulo fora de pacote \xe9 leg\xedtimo quando o host usa aquele driver (DKMS, adicionais do VirtualBox, driver de terceiro). Sem essa explica\xe7\xe3o, \xe9 c\xf3digo de origem desconhecida dentro do kernel.',
    'O modulo na memoria nao e o do arquivo %s: o srcversion dos dois difere. Acontece quando o pacote do modulo foi atualizado e o host ainda nao reiniciou. Sem essa explicacao, e codigo de origem desconhecida dentro do kernel.':
        'O m\xf3dulo na mem\xf3ria n\xe3o \xe9 o do arquivo %s: o srcversion dos dois difere. Acontece quando o pacote do m\xf3dulo foi atualizado e o host ainda n\xe3o reiniciou. Sem essa explica\xe7\xe3o, \xe9 c\xf3digo de origem desconhecida dentro do kernel.',
    'Confirmar a procedencia do modulo com quem administra o host. Se nao houver explicacao, preservar o arquivo e a memoria do kernel antes de descarregar o modulo ou reiniciar.':
        'Confirmar a proced\xeancia do m\xf3dulo com quem administra o host. Se n\xe3o houver explica\xe7\xe3o, preservar o arquivo e a mem\xf3ria do kernel antes de descarregar o m\xf3dulo ou reiniciar.',
    '%s [%s]; data compativel com o boot (%s, +%ds)':
        '%s [%s]; data compat\xedvel com o boot (%s, +%ds)',
    '%s [%s]; hora de carga nao conhecida':
        '%s [%s]; hora de carga n\xe3o conhecida',
    '%d dos %d modulos carregados nao conferem com arquivo de um pacote instalado. Sem arquivo em /lib/modules: %d; causa provavel, o pacote do kernel em uso foi removido e o host ainda nao reiniciou. Diferentes do arquivo em disco: %d; causa provavel, o pacote foi atualizado e o host ainda nao reiniciou. Com arquivo que nenhum pacote possui: %d; causa provavel, um kernel compilado neste host.':
        '%d dos %d m\xf3dulos carregados n\xe3o conferem com arquivo de um pacote instalado. Sem arquivo em /lib/modules: %d; causa prov\xe1vel, o pacote do kernel em uso foi removido e o host ainda n\xe3o reiniciou. Diferentes do arquivo em disco: %d; causa prov\xe1vel, o pacote foi atualizado e o host ainda n\xe3o reiniciou. Com arquivo que nenhum pacote possui: %d; causa prov\xe1vel, um kernel compilado neste host.',
    'Conferir no historico do gerenciador de pacotes se o kernel foi removido ou atualizado depois do boot, ou se foi compilado neste host. Se nada disso aconteceu, tratar os modulos da lista como de origem desconhecida.':
        'Conferir no hist\xf3rico do gerenciador de pacotes se o kernel foi removido ou atualizado depois do boot, ou se foi compilado neste host. Se nada disso aconteceu, tratar os m\xf3dulos da lista como de origem desconhecida.',
    'Nao calculado: arquivo de %s, acima do limite de %s por arquivo.':
        'N\xe3o calculado: arquivo de %s, acima do limite de %s por arquivo.',
    'Nao calculado: arquivo de %s; o limite de leitura desta captura para este usuario ja tinha sido usado. Se o programa continuar em execucao, a proxima captura tenta de novo.':
        'N\xe3o calculado: arquivo de %s; o limite de leitura desta captura para este usu\xe1rio j\xe1 tinha sido usado. Se o programa continuar em execu\xe7\xe3o, a pr\xf3xima captura tenta de novo.',
    'Nao calculado: o arquivo (%s) mudou durante a leitura.':
        'N\xe3o calculado: o arquivo (%s) mudou durante a leitura.',
    'Nao calculado: a montagem remota %s nao respondeu.':
        'N\xe3o calculado: a montagem remota %s n\xe3o respondeu.',
    'outros usuarios':
        'outros usu\xe1rios',
    'Capturas por regra em cada cadeia (o total da cadeia e o dobro)':
        'Capturas por regra em cada cadeia (o total da cadeia \xe9 o dobro)',
    'Nao calculado: a espera desta captura por montagens remotas para este usuario ja tinha sido usada (montagem %s).':
        'N\xe3o calculado: a espera desta captura por montagens remotas para este usu\xe1rio j\xe1 tinha sido usada (montagem %s).',
    '%s processos nao guardados, acima do limite por usuario (usuarios: %s)':
        '%s processos n\xe3o guardados, acima do limite por usu\xe1rio (usu\xe1rios: %s)',
    '%s registros nao guardados, acima do limite por processo ou por usuario (usuarios: %s)':
        '%s registros n\xe3o guardados, acima do limite por processo ou por usu\xe1rio (usu\xe1rios: %s)',
    '%s linhas de comando guardadas so no comeco (usuarios: %s)':
        '%s linhas de comando guardadas s\xf3 no come\xe7o (usu\xe1rios: %s)',
    'linhas de comando examinadas so em parte em %s processos, acima do limite por usuario (usuarios: %s)':
        'linhas de comando examinadas s\xf3 em parte em %s processos, acima do limite por usu\xe1rio (usu\xe1rios: %s)',
    'descritores nao lidos em %s processos, acima do limite (usuarios: %s)':
        'descritores n\xe3o lidos em %s processos, acima do limite (usu\xe1rios: %s)',
    '%s: %s registros nao guardados, acima do limite':
        '%s: %s registros n\xe3o guardados, acima do limite',
    'tentativa de carga de modulo por usuario comum, nao confirmada':
        'tentativa de carga de m\xf3dulo por usu\xe1rio comum, n\xe3o confirmada',
    'tentativa de troca do kernel (kexec) por usuario comum, nao confirmada':
        'tentativa de troca do kernel (kexec) por usu\xe1rio comum, n\xe3o confirmada',
    'modulo de kernel carregado, confirmado pela lista de modulos: %s':
        'm\xf3dulo de kernel carregado, confirmado pela lista de m\xf3dulos: %s',
    'usuario nao identificado':
        'usu\xe1rio n\xe3o identificado',
    '%d abertura(s) de arquivo acima do limite por processo, contadas e nao listadas':
        '%d abertura(s) de arquivo acima do limite por processo, contadas e n\xe3o listadas',
    '%d medida(s) de processos acima do limite de processos somados, nao guardadas':
        '%d medida(s) de processos acima do limite de processos somados, n\xe3o guardadas',
    '(nome ilegivel)':
        '(nome ileg\xedvel)',
    '(parametros ilegiveis)':
        '(par\xe2metros ileg\xedveis)',
    '(linha de comando ilegivel)':
        '(linha de comando ileg\xedvel)',
    '(endereco ilegivel)':
        '(endere\xe7o ileg\xedvel)',
    'processo filho com opcoes ilegiveis':
        'processo filho com op\xe7\xf5es ileg\xedveis',
    'argumentos: [?] esta no lugar do que nao pode ser lido da memoria do processo':
        'argumentos: [?] est\xe1 no lugar do que n\xe3o p\xf4de ser lido da mem\xf3ria do processo',
    '%d execucao(oes) sem os argumentos, que nao chegaram ao agente':
        '%d execu\xe7\xe3o(\xf5es) sem os argumentos, que n\xe3o chegaram ao agente',
    'Numero invalido no campo %s.':
        'N\xfamero inv\xe1lido no campo %s.',
    'argumentos de %d execucao(oes) sem o registro correspondente, descartados':
        'argumentos de %d execu\xe7\xe3o(\xf5es) sem o registro correspondente, descartados',
    '%d vezes, a ultima em':
        '%d vezes, a \xfaltima em',
    'agente parado de %s a %s: nada foi observado nesse periodo':
        'agente parado de %s a %s: nada foi observado nesse per\xedodo',
    'O agente deixou registros de execucao de fora; a conferencia nao conclui para: %s.':
        'O agente deixou registros de execu\xe7\xe3o de fora; a confer\xeancia n\xe3o conclui para: %s.',
    '%s achados de processos de usuarios comuns fora do relatorio, acima do limite por usuario: %s':
        '%s achados de processos de usu\xe1rios comuns fora do relat\xf3rio, acima do limite por usu\xe1rio: %s',
    '%s programas em memoria sem o SHA-256: a leitura passou de %s MiB por usuario':
        '%s programas em mem\xf3ria sem o SHA-256: a leitura passou de %s MiB por usu\xe1rio',
    '%s programas sem comparar com os utilitarios do sistema: limite de %s segundos por usuario':
        '%s programas sem comparar com os utilit\xe1rios do sistema: limite de %s segundos por usu\xe1rio',
    '%s processos sem a leitura dos descritores: limite de %s segundos por usuario':
        '%s processos sem a leitura dos descritores: limite de %s segundos por usu\xe1rio',
    'mensagens do journald acima do limite de %s: ficam as mais recentes, metade para root e o resto dividido entre os usuarios':
        'mensagens do journald acima do limite de %s: ficam as mais recentes, metade para root e o resto dividido entre os usu\xe1rios',
    'eventos do auditd acima do limite de %s: ficam os mais recentes, metade para root e o resto dividido entre os usuarios':
        'eventos do auditd acima do limite de %s: ficam os mais recentes, metade para root e o resto dividido entre os usu\xe1rios',
    'auditd lido so nos ultimos %s MiB do arquivo, que nao alcancam o inicio do intervalo':
        'auditd lido s\xf3 nos \xfaltimos %s MiB do arquivo, que n\xe3o alcan\xe7am o in\xedcio do intervalo',
    'unidades do systemd de %s lidas so ate %s':
        'unidades do systemd de %s lidas s\xf3 at\xe9 %s',
    'conexoes abertas sem ler em %s processos: limite de %s segundos por usuario':
        'conex\xf5es abertas sem ler em %s processos: limite de %s segundos por usu\xe1rio',
    'arquivos em uso: %d processos de usuarios comuns nao lidos, acima do limite por usuario':
        'arquivos em uso: %d processos de usu\xe1rios comuns n\xe3o lidos, acima do limite por usu\xe1rio',
    'modulos escondidos nao conferidos, lista ilegivel: %s':
        'm\xf3dulos escondidos n\xe3o conferidos, lista ileg\xedvel: %s',
    'mapa de memoria de %s processo(s) nao conferido: limite de linhas por usuario':
        'mapa de mem\xf3ria de %s processo(s) n\xe3o conferido: limite de linhas por usu\xe1rio',
    'Tecnica sem verbete no catalogo local desta versao: o formato e o do ATT&CK, e a existencia dela nao foi conferida.':
        'T\xe9cnica sem verbete no cat\xe1logo local desta vers\xe3o: o formato \xe9 o do ATT&CK, e a exist\xeancia dela n\xe3o foi conferida.',
    'Este identificador ainda nao esta no catalogo local desta versao. O formato e o do ATT&CK; a existencia dele nao foi conferida.':
        'Este identificador ainda n\xe3o est\xe1 no cat\xe1logo local desta vers\xe3o. O formato \xe9 o do ATT&CK; a exist\xeancia dele n\xe3o foi conferida.',
    '%d dado(s) desta captura vieram em tipo ou tamanho invalido e ficaram fora das telas. A ausencia deles nao significa nada encontrado. A captura guardada nao mudou. Dados:':
        '%d dado(s) desta captura vieram em tipo ou tamanho inv\xe1lido e ficaram fora das telas. A aus\xeancia deles n\xe3o significa nada encontrado. A captura guardada n\xe3o mudou. Dados:',
    '%d conexao(oes) fora da linha do tempo, alem das 10 primeiras de cada processo':
        '%d conex\xe3o(\xf5es) fora da linha do tempo, al\xe9m das 10 primeiras de cada processo',
    '%d diferenca(s) entre as duas capturas fora da linha do tempo, acima do teto do servidor; a comparacao das duas mostra todas':
        '%d diferen\xe7a(s) entre as duas capturas fora da linha do tempo, acima do teto do servidor; a compara\xe7\xe3o das duas mostra todas',
    'diferencas fora da linha do tempo':
        'diferen\xe7as fora da linha do tempo',
    'Ha outros processos acima deste na cadeia.':
        'H\xe1 outros processos acima deste na cadeia.',
    'Nenhum achado foi produzido nesta captura, e ela nao comprova que todos os coletores terminaram: a ausencia aqui pode ser falta de leitura.':
        'Nenhum achado foi produzido nesta captura, e ela n\xe3o comprova que todos os coletores terminaram: a aus\xeancia aqui pode ser falta de leitura.',
    'Ultima vez em que o agente falou com o servidor, com ou sem captura, hora local e UTC':
        '\xdaltima vez em que o agente falou com o servidor, com ou sem captura, hora local e UTC',
    'Baixar este relatorio como arquivo, para anexar. Vem sempre completo, com o detalhe de todos os processos, inclusive os que esta tela mostra sem detalhe.':
        'Baixar este relat\xf3rio como arquivo, para anexar. Vem sempre completo, com o detalhe de todos os processos, inclusive os que esta tela mostra sem detalhe.',
    'Exibindo as %d rodadas mais recentes; ha outras mais antigas.':
        'Exibindo as %d rodadas mais recentes; h\xe1 outras mais antigas.',
    'As %d capturas mais recentes, da mais antiga (esquerda) para a mais nova (direita). Cada marca e uma captura em que o comando estava presente. Estar em todas pode ser um processo que nunca parou ou um que volta depois de encerrado (persistencia ativa): compare o PID e o inicio dele entre duas capturas. Aparecer uma vez so sugere acao pontual.':
        'As %d capturas mais recentes, da mais antiga (esquerda) para a mais nova (direita). Cada marca \xe9 uma captura em que o comando estava presente. Estar em todas pode ser um processo que nunca parou ou um que volta depois de encerrado (persist\xeancia ativa): compare o PID e o in\xedcio dele entre duas capturas. Aparecer uma vez s\xf3 sugere a\xe7\xe3o pontual.',
    'nao da para dizer: a lista do outro lado foi cortada na captura':
        'n\xe3o d\xe1 para dizer: a lista do outro lado foi cortada na captura',
    'O filtro de periodo vale para os eventos; os achados sao os da ultima captura de cada host.':
        'O filtro de per\xedodo vale para os eventos; os achados s\xe3o os da \xfaltima captura de cada host.',
    'Lidas as %d rodadas mais recentes do OpenSCAP: um host com rodada so mais antiga que elas nao aparece.':
        'Lidas as %d rodadas mais recentes do OpenSCAP: um host com rodada s\xf3 mais antiga que elas n\xe3o aparece.',
    '%d host(s) nao foram lidos por causa do teto.':
        '%d host(s) n\xe3o foram lidos por causa do teto.',
    'Achados que nao tinham aparecido antes no mes exibido':
        'Achados que n\xe3o tinham aparecido antes no m\xeas exibido',
    'achados que nao tinham aparecido antes no mes exibido. Clique no dia para a lista completa de eventos.':
        'achados que n\xe3o tinham aparecido antes no m\xeas exibido. Clique no dia para a lista completa de eventos.',
    'Outra conferencia da cadeia inteira esta em andamento. Tente de novo em instantes.':
        'Outra confer\xeancia da cadeia inteira est\xe1 em andamento. Tente de novo em instantes.',
    'O filtro de usuario mostra as contas e os 500 primeiros nomes do registro. Para outro nome, use a busca.':
        'O filtro de usu\xe1rio mostra as contas e os 500 primeiros nomes do registro. Para outro nome, use a busca.',
    'Exibindo as 30 alteracoes mais recentes.':
        'Exibindo as 30 altera\xe7\xf5es mais recentes.',
    'Dos hosts com troca de chave esperando, %d com problema tambem na gravacao.':
        'Dos hosts com troca de chave esperando, %d com problema tamb\xe9m na grava\xe7\xe3o.',
    'Limite de %d tokens validos por usuario: revogue um que nao usa mais.':
        'Limite de %d tokens v\xe1lidos por usu\xe1rio: revogue um que n\xe3o usa mais.',
    'versao do coletor %s; nao registrado: caso e operador':
        'vers\xe3o do coletor %s; n\xe3o registrado: caso e operador',
    'versao do coletor %s; caso %s; nao registrado: operador':
        'vers\xe3o do coletor %s; caso %s; n\xe3o registrado: operador',
    'versao do coletor %s; operador %s; nao registrado: caso':
        'vers\xe3o do coletor %s; operador %s; n\xe3o registrado: caso',
    'versao do coletor %s; caso %s; operador %s':
        'vers\xe3o do coletor %s; caso %s; operador %s',
    'O horario ou o desvio de relogio informado pelo host nao era possivel e foi recusado: o evento mostra a hora escrita pelo host, sem o desvio, ou a hora do recebimento.':
        'O hor\xe1rio ou o desvio de rel\xf3gio informado pelo host n\xe3o era poss\xedvel e foi recusado: o evento mostra a hora escrita pelo host, sem o desvio, ou a hora do recebimento.',
    'modulo de kernel sem assinatura valida ou fora da arvore do kernel':
        'm\xf3dulo de kernel sem assinatura v\xe1lida ou fora da \xe1rvore do kernel',
    'modulo de kernel sem assinatura valida ou fora da arvore do kernel: %s':
        'm\xf3dulo de kernel sem assinatura v\xe1lida ou fora da \xe1rvore do kernel: %s',
    'modulo de kernel carregado a pedido do proprio kernel':
        'm\xf3dulo de kernel carregado a pedido do pr\xf3prio kernel',
    'modulo de kernel carregado, sem assinatura valida ou fora da arvore do kernel':
        'm\xf3dulo de kernel carregado, sem assinatura v\xe1lida ou fora da \xe1rvore do kernel',
    'chamada de carga de modulo sem permissao, recusada pelo kernel':
        'chamada de carga de m\xf3dulo sem permiss\xe3o, recusada pelo kernel',
    'chamada de kexec sem permissao, recusada pelo kernel':
        'chamada de kexec sem permiss\xe3o, recusada pelo kernel',
    'carga automatica de modulo, pedida pelo kernel':
        'carga autom\xe1tica de m\xf3dulo, pedida pelo kernel',
    'pedido de carga de modulo de kernel':
        'pedido de carga de m\xf3dulo de kernel',
    'O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo. A sonda registrou a carga deste modulo por %s.':
        'O m\xf3dulo n\xe3o estava carregado na captura de %s e est\xe1 na de %s, no mesmo boot. Carga depois do boot \xe9 rotina em muitos casos (automontagem de m\xeddia, sistema de arquivos usado pela primeira vez, DKMS) e sozinha n\xe3o acusa nada. Ela importa por ser o primeiro passo de todo rootkit de m\xf3dulo. A sonda registrou a carga deste m\xf3dulo por %s.',
    'Parametros da carga: o texto entregue ao kernel no pedido de carga de um modulo. O pedido pode ter sido recusado; os modulos aceitos ficam em Kernel Modules Loaded.':
        'Par\xe2metros da carga: o texto entregue ao kernel no pedido de carga de um m\xf3dulo. O pedido pode ter sido recusado; os m\xf3dulos aceitos ficam em Kernel Modules Loaded.',
    'Chamada recusada: o processo pediu para carregar modulo ou trocar o kernel sem a permissao que o kernel exige. Nada foi carregado. Serve para mostrar a tentativa, nunca como prova de que houve carga.':
        'Chamada recusada: o processo pediu para carregar m\xf3dulo ou trocar o kernel sem a permiss\xe3o que o kernel exige. Nada foi carregado. Serve para mostrar a tentativa, nunca como prova de que houve carga.',
    '%d linha(s) de comando examinada(s) so em parte entre as capturas, acima do limite por usuario':
        '%d linha(s) de comando examinada(s) s\xf3 em parte entre as capturas, acima do limite por usu\xe1rio',
    'linha de comando: %s caracteres; o resto nao foi lido, acima do limite por usuario':
        'linha de comando: %s caracteres; o resto n\xe3o foi lido, acima do limite por usu\xe1rio',
    '%d pedido(s) de execucao de programa sem execucao confirmada pelo kernel, contados e nao listados':
        '%d pedido(s) de execu\xe7\xe3o de programa sem execu\xe7\xe3o confirmada pelo kernel, contados e n\xe3o listados',
    'Programa pedido e nao executado: o processo pediu a execucao e o kernel nao a confirmou (arquivo inexistente, sem permissao ou formato invalido). O processo continuou com o programa que tinha. A procura de um comando nas pastas do PATH nao entra aqui.':
        'Programa pedido e n\xe3o executado: o processo pediu a execu\xe7\xe3o e o kernel n\xe3o a confirmou (arquivo inexistente, sem permiss\xe3o ou formato inv\xe1lido). O processo continuou com o programa que tinha. A procura de um comando nas pastas do PATH n\xe3o entra aqui.',
    '%d evento(s) acima da cota por segundo, contados e nao listados':
        '%d evento(s) acima da cota por segundo, contados e n\xe3o listados',
    'uid de arquivos (fsuid) passou a root sem programa setuid: le e grava como root':
        'uid de arquivos (fsuid) passou a root sem programa setuid: l\xea e grava como root',
    '%d pedido(s) de execucao sem resposta, com perda de eventos no intervalo: nao se sabe se foram executados':
        '%d pedido(s) de execu\xe7\xe3o sem resposta, com perda de eventos no intervalo: n\xe3o se sabe se foram executados',
    'pedidos de execucao':
        'pedidos de execu\xe7\xe3o',
    'arquivos, conexoes e outras chamadas':
        'arquivos, conex\xf5es e outras chamadas',
    'ptrace e memoria de outro processo':
        'ptrace e mem\xf3ria de outro processo',
    'trocas para root por programa setuid acima da cota do usuario, nao examinadas':
        'trocas para root por programa setuid acima da cota do usu\xe1rio, n\xe3o examinadas',
    'Este kernel nao conta as passagens por sondas que ele pula: nao se sabe se houve alguma.':
        'Este kernel n\xe3o conta as passagens por sondas que ele pula: n\xe3o se sabe se houve alguma.',
    '%d passagem(ns) por sondas pulada(s) pelo kernel, com outro programa eBPF ou uma leitura de mapa na mesma CPU: o que passou ali nesse instante nao consta':
        '%d passagem(ns) por sondas pulada(s) pelo kernel, com outro programa eBPF ou uma leitura de mapa na mesma CPU: o que passou ali nesse instante n\xe3o consta',
    '%d medida(s) de leitura, gravacao, rede ou conexao aceita nao contada(s)':
        '%d medida(s) de leitura, grava\xe7\xe3o, rede ou conex\xe3o aceita n\xe3o contada(s)',
    'Funcoes com o limite de chamadas simultaneas do kernel: %s':
        'Fun\xe7\xf5es com o limite de chamadas simult\xe2neas do kernel: %s',
    'chamadas raras (memfd, bpf, namespaces, montagem, modulo recusado, acesso a outro processo)':
        'chamadas raras (memfd, bpf, namespaces, montagem, m\xf3dulo recusado, acesso a outro processo)',
    '%s -> pid %d (pid %d no espaco de PID de quem chamou)':
        '%s -> pid %d (pid %d no espa\xe7o de PID de quem chamou)',
    '%s -> pid %d no espaco de PID de quem chamou, sem o numero do host':
        '%s -> pid %d no espa\xe7o de PID de quem chamou, sem o n\xfamero do host',
    'pid %d (pid %d no espaco de PID de quem chamou)':
        'pid %d (pid %d no espa\xe7o de PID de quem chamou)',
    'pid %d no espaco de PID de quem chamou, sem o numero do host':
        'pid %d no espa\xe7o de PID de quem chamou, sem o n\xfamero do host',
    'troca ou criacao de namespace':
        'troca ou cria\xe7\xe3o de namespace',
    'clone ou clone3 com CLONE_NEW*. Quem chama continua onde estava; quem nasce no namespace novo e o processo filho. O systemd, os runtimes de conteiner, o bwrap e os navegadores fazem isso na rotina. O que importa e o que o filho faz depois: montagem, troca de raiz e modulo tem sinal proprio nele.':
        'clone ou clone3 com CLONE_NEW*. Quem chama continua onde estava; quem nasce no namespace novo \xe9 o processo filho. O systemd, os runtimes de cont\xeainer, o bwrap e os navegadores fazem isso na rotina. O que importa \xe9 o que o filho faz depois: montagem, troca de raiz e m\xf3dulo t\xeam sinal pr\xf3prio nele.',
    'mudou de namespace (tipo nao informado na chamada)':
        'mudou de namespace (tipo n\xe3o informado na chamada)',
    '(destino ilegivel)':
        '(destino ileg\xedvel)',
    '(destino ilegivel) (remontagem, fsconfig)':
        '(destino ileg\xedvel) (remontagem, fsconfig)',
    '(destino ilegivel) (%s)':
        '(destino ileg\xedvel) (%s)',
    '(destino nao informado na chamada, ou ilegivel) (%s)':
        '(destino n\xe3o informado na chamada, ou ileg\xedvel) (%s)',
    'pasta(s) nao lida(s): %s':
        'pasta(s) n\xe3o lida(s): %s',
    '%s: incompleto (pasta(s) nao lida(s): %s)':
        '%s: incompleto (pasta(s) n\xe3o lida(s): %s)',
    'achado nao conferido':
        'achado n\xe3o conferido',
    'achados nao conferidos':
        'achados n\xe3o conferidos',
    'Achados que nao puderam ser conferidos':
        'Achados que n\xe3o puderam ser conferidos',
    'O coletor nao terminou a leitura: %s':
        'O coletor n\xe3o terminou a leitura: %s',
    'Nao conferido na captura #%s: %s':
        'N\xe3o conferido na captura #%s: %s',
    'O coletor destes achados nao terminou a leitura em uma das duas capturas: nao da para dizer se '
    'deixaram de aparecer nem se sao novos.':
        'O coletor destes achados n\xe3o terminou a leitura em uma das duas capturas: n\xe3o d\xe1 para dizer se '
        'deixaram de aparecer nem se s\xe3o novos.',
    'coletor(es) sem conclusao: %s':
        'coletor(es) sem conclus\xe3o: %s',
    'Leva aos processos (PID %s) apontados pelos achados desta tecnica':
        'Leva aos processos (PID %s) apontados pelos achados desta t\xe9cnica',
    'cadencia gravada em %s: capture_every=%ss, idle_mode=ligado':
        'cad\xeancia gravada em %s: capture_every=%ss, idle_mode=ligado',
    'cadencia gravada em %s: capture_every=%ss, idle_mode=desligado':
        'cad\xeancia gravada em %s: capture_every=%ss, idle_mode=desligado',
    'usuario %s: %d': 'usu\xe1rio %s: %d',
    'agente ja registrado; token sem vinculo ao uuid': 'agente j\xe1 registrado; token sem v\xednculo ao uuid',
    'token invalido, vencido ou esgotado': 'token inv\xe1lido, vencido ou esgotado',
    'baixou a configuracao sanitizada': 'baixou a configura\xe7\xe3o sanitizada',
    'baixou correcao do OpenSCAP': 'baixou corre\xe7\xe3o do OpenSCAP',
    'leu a colecao TAXII': 'leu a cole\xe7\xe3o TAXII',
    'configuracao alterada': 'configura\xe7\xe3o alterada',
    'configuracao nao aplicada': 'configura\xe7\xe3o n\xe3o aplicada',
    'configuracao recusada na conferencia': 'configura\xe7\xe3o recusada na confer\xeancia',
    'configuracao: alteracao em espera cancelada': 'configura\xe7\xe3o: altera\xe7\xe3o em espera cancelada',
    'codigo errado': 'c\xf3digo errado',
    'segundo fator ja ligado': 'segundo fator j\xe1 ligado',
    'segundo fator ligado ou troca de senha pendente: so pela tela de login':
        'segundo fator ligado ou troca de senha pendente: s\xf3 pela tela de login',
    'usuario desativado': 'usu\xe1rio desativado',
    'usuario reativado': 'usu\xe1rio reativado',
    'serie %s': 's\xe9rie %s',
}


# [F-852] Errors of the timestamp token. Inside "carimbo nao obtido: %s" a value that is a whole key
# would stay as data of the host, so each pair is a sentence of its own.
_ERROS_DO_CARIMBO = (
    "DER truncado",
    "comprimento DER invalido",
    "token sem SignedData",
    "SignedData incompleto",
    "o token nao traz TSTInfo",
    "eContent fora do formato DER esperado",
    "TSTInfo incompleto",
    "messageImprint fora do formato DER esperado",
    "messageImprint incompleto",
    "algoritmo do messageImprint ausente",
    "genTime fora do formato DER esperado",
    "resposta nao e um TimeStampResp",
    "resposta vazia",
    "PKIStatusInfo sem status",
    "o token da TSA nao cobre o digest pedido",
    "o token da TSA nao traz o nonce do pedido",
    "URL da TSA recusada",
)
for _inicio in ("carimbo nao obtido: ", "token ilegivel: "):
    for _erro in _ERROS_DO_CARIMBO:
        INGLES[_inicio + _erro] = INGLES[_inicio + "%s"] % INGLES[_erro]
        if _erro in PORTUGUES:
            PORTUGUES[_inicio + _erro] = acentuar(_inicio + "%s", PT) % PORTUGUES[_erro]
