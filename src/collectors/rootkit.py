# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/rootkit.py
# DESCRIPTION: Rootkit indications, in the kernel and in user space (C-037).
#
# WHY:         The existing hidden process detector compares /proc with the
#              kernel answer to a signal. That catches the rootkit that hides a
#              PROCESS, and by design does not catch the one that hides ITSELF
#              inside the kernel: when the hostile code is a module, it does not
#              show as a process anywhere.
#
# METHOD:      There is no attempt here to "detect a rootkit" by signature,
#              which is a lost race. The method is another, and it is the same this
#              project already uses as a principle: CROSS INDEPENDENT SOURCES OF THE
#              SAME FACT and report the divergence. A kernel rootkit has to
#              lie to someone; it rarely lies to everyone at the same time,
#              and the lie shows as a disagreement between lists that should
#              agree.
#
# FIVE LAYERS: Not five signatures, but five independent questions:
#              S1. Was any module loaded OUTSIDE boot?
#              S2. Does any loaded module belong to no package at all?
#              S3. Is there library hijacking in user space
#                  (/etc/ld.so.preload)?
#              S4. Is the kernel TAINTED by an out-of-tree or unsigned
#                  module?
#              S5. Do the three module lists DIVERGE from each other?
#
# THE LIMIT:   S5 is the only layer that points to an ACTIVELY HIDDEN module, and
#              it is also the only one that cannot be proved with a user space
#              artifact: hiding a module from the list requires code running inside
#              the kernel. See tools/rootkit_demo/ for the teaching module the
#              test scenario uses, and the caveat it carries.
#
# FALSE POS:   Stated up front, because each layer has its own:
#              - S1: a module loaded by automount (usb, a new
#                    filesystem) is routine, not an attack. That is why it is LOW and carries the name.
#              - S2: DKMS, VirtualBox, nvidia and drivers built on the host do not
#                    belong to a package and are legitimate.
#              - S4: the "proprietary" bit rises with any closed driver.
#              - S5-a: /proc/kallsyms annotates ftrace trampolines and eBPF programs
#                    with the SAME "[name]" notation as modules. Without filtering, the
#                    agent of this tool itself would make the detector flag a
#                    rootkit in every capture (measured on a host, 2026-08-19).
#              - S5-c: a race between load and read can produce a
#                    momentary divergence.
#
# TESTABLE:    Every function receives `raiz`, a path prefix. In use it is
#              empty (reads the actual /proc and /sys); in tests it points to a
#              synthetic tree. That is how the POSITIVE path of each layer is
#              proved without needing a rootkit installed on the machine of whoever runs the
#              tests (D-025, synthetic path).
#
# NOTES:       Compatible with Python 3.6. Read-only, nothing is modified.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import time
import logging
import shutil
import subprocess

from src.core.findings import (Finding, SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM,
                               SEV_LOW, SEV_INFO, SRC_HEURISTIC,
                               CONF_CONFIRMED, CONF_PROBABLE, CONF_HEURISTIC,
                               CUSTODY_NONE, CUSTODY_METADATA, make_referral)

LOG = logging.getLogger("Rootkit")

# Margin after the boot instant within which a module load still counts
# as "from boot". A host startup does not end at second zero: udev,
# systemd and automount keep loading modules for a good while after.
FOLGA_DE_BOOT_S = 300

# Kernel taint bits that matter to this analysis, with what each one
# means here. Reference: Documentation/admin-guide/tainted-kernels.rst.
TAINT_BITS = {
    0: ("P", "modulo proprietario carregado", SEV_INFO,
        "Sobe com qualquer driver de codigo fechado (nvidia, VirtualBox). "
        "Sozinho nao e indicio de nada."),
    1: ("F", "modulo carregado a forca", SEV_HIGH,
        "Alguem usou insmod --force para carregar um modulo que o kernel "
        "recusaria. E o contorno explicito de uma verificacao de seguranca."),
    3: ("R", "modulo descarregado a forca", SEV_HIGH,
        "Descarga forcada de modulo. Fora de desenvolvimento de driver, e "
        "manobra de quem esta mexendo no kernel em execucao."),
    12: ("O", "modulo fora da arvore do kernel", SEV_MEDIUM,
         "Modulo que nao veio com o kernel da distribuicao. Legitimo em host "
         "com DKMS ou driver de terceiro; e tambem o estado que TODO rootkit "
         "de modulo deixa para tras."),
    13: ("E", "modulo NAO ASSINADO", SEV_HIGH,
         "Modulo sem assinatura valida entrou no kernel. Num host com Secure "
         "Boot isso nao deveria ser possivel; nos demais, e o rastro mais "
         "direto de codigo de kernel de procedencia desconhecida."),
}


def _ler(caminho):
    """Content of a file, or None. Absence is not an error in this analysis."""
    try:
        with open(caminho, "r") as fh:
            return fh.read()
    except (IOError, OSError):
        return None


# ------------------------------------------------------------------------------
# THE THREE SOURCES OF THE SAME LIST
# ------------------------------------------------------------------------------
def modulos_em_proc(raiz=""):
    """
    Modules according to /proc/modules: the list lsmod shows.

    It is the FIRST list a module rootkit erases, because it is the one the
    administrator checks.
    """
    texto = _ler(os.path.join(raiz, "proc/modules") if raiz else "/proc/modules")
    if not texto:
        return {}
    achados = {}
    for linha in texto.splitlines():
        partes = linha.split()
        if len(partes) >= 3:
            try:
                achados[partes[0]] = {"size": int(partes[1]),
                                      "refcount": int(partes[2])}
            except ValueError:
                achados[partes[0]] = {"size": 0, "refcount": 0}
    return achados


def modulos_em_sysfs(raiz=""):
    """
    Modules according to /sys/module: the kernel object tree.

    Only counts what has `initstate`. Without that filter the list would include the modules
    BUILT INTO the kernel (which show here only to expose parameters) and
    every comparison with /proc/modules would flag dozens of divergences on
    any healthy host: the classic detector that always shouts and therefore
    stops being read.
    """
    base = os.path.join(raiz, "sys/module") if raiz else "/sys/module"
    achados = {}
    try:
        nomes = os.listdir(base)
    except (IOError, OSError):
        return {}
    for nome in nomes:
        caminho = os.path.join(base, nome)
        estado = _ler(os.path.join(caminho, "initstate"))
        if estado is None:
            continue                      # built into the kernel, not loaded
        try:
            carga = int(os.stat(caminho).st_mtime)
        except OSError:
            carga = 0
        achados[nome] = {"initstate": estado.strip(), "loaded_at": carga}
    return achados


# Names that show between brackets in /proc/kallsyms and are NOT modules.
#
# Found by measuring on a host (2026-08-19), and the most important finding of this
# collector: the kernel uses the same "[name]" notation to annotate symbols that
# belong to no module, ftrace trampolines and eBPF programs compiled
# at run time. Without this list, both became a CRITICAL finding of
# "hidden module" on any host with active eBPF, which includes **the agent of
# this tool itself**: it would flag a rootkit because of itself, in every
# capture, on every host.
#
# A detector that always flags is not a sensitive detector, it is a dead one:
# after the third false alarm nobody reads the fourth, and the true
# finding goes by with the rest.
PSEUDO_MODULOS_KALLSYMS = frozenset(("bpf", "ftrace", "kprobes", "ftrace_mod"))
PREFIXO_PSEUDO = "__builtin__"


def modulos_em_kallsyms(raiz=""):
    """
    Modules cited in /proc/kallsyms, by the "[name]" suffix of the symbols.

    It is the third source, and the most interesting one: a rootkit that removes itself
    from the module list often LEAVES its symbols in the table, because erasing them
    would break its own code. A divergence here is the strongest indication this
    collector produces.
    """
    caminho = os.path.join(raiz, "proc/kallsyms") if raiz else "/proc/kallsyms"
    texto = _ler(caminho)
    if not texto:
        return set()
    achados = set(re.findall(r"\[([\w\-]+)\]\s*$", texto, re.MULTILINE))
    return {nome for nome in achados
            if nome not in PSEUDO_MODULOS_KALLSYMS
            and not nome.startswith(PREFIXO_PSEUDO)}


def _boot_time(raiz=""):
    """Boot instant, from /proc/stat (btime). Zero when unavailable."""
    texto = _ler(os.path.join(raiz, "proc/stat") if raiz else "/proc/stat")
    if not texto:
        return 0
    for linha in texto.splitlines():
        if linha.startswith("btime "):
            try:
                return int(linha.split()[1])
            except (IndexError, ValueError):
                return 0
    return 0


def taint_flags(raiz=""):
    """Taint bits set in the kernel, among those this analysis can interpret."""
    caminho = (os.path.join(raiz, "proc/sys/kernel/tainted") if raiz
               else "/proc/sys/kernel/tainted")
    texto = _ler(caminho)
    if not texto:
        return []
    try:
        valor = int(texto.strip())
    except ValueError:
        return []
    return [(bit,) + TAINT_BITS[bit] for bit in sorted(TAINT_BITS)
            if valor & (1 << bit)]


def modulos_tingidos(raiz=""):
    """
    [F-267] LOADED modules that carry a taint mark, with the letters.

    The kernel says, module by module, in /sys/module/<name>/taint, which mark
    each one left (the same letters as /proc/sys/kernel/tainted). Until
    2026-10-10 the finding read only the global number and told the analyst to "find
    out which modules" by hand; measured on .161 and on gwlocal, the answer was there:
    vboxguest and vboxsf, "OE". Returns [(name, letters)] only with the letters
    this analysis interprets, in name order.
    """
    base = os.path.join(raiz, "sys/module") if raiz else "/sys/module"
    letras_validas = {v[0] for v in TAINT_BITS.values()}
    saida = []
    try:
        nomes = sorted(os.listdir(base))
    except (IOError, OSError):
        return []
    for nome in nomes:
        texto = _ler(os.path.join(base, nome, "taint")) or ""
        letras = "".join(c for c in texto.strip() if c in letras_validas)
        if letras:
            saida.append((nome, letras))
    return saida


def _pacote_dono(caminho):
    """
    Name of the package that owns the file; False if no package owns it; None if
    it could not be asked (no rpm, no file). The three answers are
    different in a report, as in _tem_pacote.
    """
    if not caminho or not os.path.exists(caminho):
        return None
    perguntou = False
    if shutil.which("rpm"):
        try:
            r = subprocess.run(["rpm", "-qf", "--qf", "%{NAME}-%{VERSION}\\n",
                                caminho], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True,
                               timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        if r.returncode == 0:
            return (r.stdout.strip().splitlines() or [None])[0]
        perguntou = True
    dono = _dono_dpkg(caminho)
    if dono:
        return dono
    return False if (perguntou or dono is False) else None


def _dono_dpkg(caminho):
    """
    dpkg package that owns the file; False if dpkg answers that none does; None
    without dpkg. rpm alone left Debian and Ubuntu hosts without an answer, and
    answered "no package" on a host with an empty rpm database (AUD-020).
    """
    if not shutil.which("dpkg"):
        return None
    from src.collectors.integrity import _dpkg_owner, sem_resposta
    antes = sem_resposta()
    dono = _dpkg_owner(caminho)
    # [F-541] dpkg that did not answer is "could not be asked", not "no package".
    return dono or (False if sem_resposta() == antes else None)


def _modinfo(campo, alvo):
    """A modinfo field; "" when empty; None when it could not be
    asked (no modinfo, timeout, unknown module)."""
    try:
        r = subprocess.run(["modinfo", "-F", campo, alvo],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def arquivo_do_modulo(nome, raiz=""):
    """
    [F-267] The .ko file of the LOADED module, checked against memory.

    Measured on 2026-10-10 on gwlocal: _caminho_do_ko returned the FIRST
    file with the name in /lib/modules, the distribution vboxguest
    (kernel/drivers/virt/..., package kernel-default-extra), when the loaded one
    was misc/vboxguest.ko, with no package and no signature. The finding attributed the
    module to the kernel package, the opposite of the truth.

    The file comes from modinfo, which follows the modprobe search order, and is
    CHECKED by srcversion: that of /sys/module/<name>/srcversion (what is
    in memory) against that of the file. Returns (path, matches), with matches
    True, False (the file on disk differs from the loaded one, and that is an indication) or
    None (no srcversion to compare).
    """
    caminho = _modinfo("filename", nome)
    if not caminho or caminho.startswith("("):
        return None, None
    base = os.path.join(raiz, "sys/module") if raiz else "/sys/module"
    na_memoria = (_ler(os.path.join(base, nome, "srcversion")) or "").strip()
    no_disco = _modinfo("srcversion", caminho)
    if not na_memoria or not no_disco:
        return caminho, None
    return caminho, na_memoria == no_disco


def _sha256(caminho):
    """sha256 of the file, to compare with another host or a reference base."""
    import hashlib
    try:
        h = hashlib.sha256()
        with open(caminho, "rb") as fh:
            for bloco in iter(lambda: fh.read(65536), b""):
                h.update(bloco)
        return h.hexdigest()
    except (IOError, OSError):
        return None


def _quando_carregou(nome, raiz=""):
    """Load instant (date of the folder in /sys/module) and distance from
    boot. A documented approximation: it is the same source as the detector of a module
    loaded outside boot."""
    info = modulos_em_sysfs(raiz).get(nome) or {}
    carga = info.get("loaded_at") or 0
    if not carga:
        return "instante de carga nao disponivel"
    boot = _boot_time(raiz)
    quando = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(carga))
    if boot and carga - boot <= FOLGA_DE_BOOT_S:
        return "carregado no boot (%s, +%ds)" % (quando, max(0, carga - boot))
    if boot:
        return ("carregado DEPOIS do boot (%s, %.1fh apos o boot)"
                % (quando, (carga - boot) / 3600.0))
    return "carregado em %s" % quando


def _descreve_modulo(nome, letras, raiz=""):
    """
    One row per module, with what post-analysis needs: mark, when it
    loaded, from which file (checked against memory), hash, owning package and
    signature. Added because the earlier rows added information but still did
    not help post-analysis.

    With raiz (synthetic test tree) only mark and load: there is no file on disk
    to ask modinfo or rpm about.
    """
    partes = ["%s [%s]" % (nome, ", ".join(letras)),
              _quando_carregou(nome, raiz)]
    if raiz:
        return "; ".join(partes)
    caminho, confere = arquivo_do_modulo(nome)
    if not caminho:
        partes.append("arquivo .ko nao localizado")
        return "; ".join(partes)
    partes.append("arquivo %s" % caminho)
    partes.append({True: "confere com o modulo na memoria (srcversion)",
                   False: "DIFERE do modulo na memoria (srcversion): o arquivo "
                          "em disco nao e o que esta carregado",
                   None: "sem srcversion para conferir com a memoria"}[confere])
    digest = _sha256(caminho)
    partes.append("sha256 %s" % digest if digest else "sha256 indisponivel")
    dono = _pacote_dono(caminho)
    partes.append("pacote: " + (dono if dono else
                                "nenhum pacote o possui" if dono is False
                                else "nao foi possivel consultar"))
    signer = _modinfo("signer", caminho)
    partes.append("assinatura: " + (signer if signer else
                                    "sem assinatura" if signer == ""
                                    else "nao foi possivel consultar"))
    return "; ".join(partes)


def _tem_pacote(caminho):
    """
    Whether a file belongs to some installed package.

    Returns None when it cannot be known (host without rpm, timeout). None is
    different from False, and the report needs that difference: "does not belong to a
    package" is an indication, "could not ask" is not.
    """
    if not caminho or not os.path.exists(caminho):
        return None
    perguntou = False
    if shutil.which("rpm"):
        try:
            # With a timeout, like the other rpm queries of this module: a hung rpm
            # database held up the whole capture (AUD-020).
            r = subprocess.call(["rpm", "-qf", caminho],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        if r == 0:
            return True
        perguntou = True
    dono = _dono_dpkg(caminho)
    if dono:
        return True
    return False if (perguntou or dono is False) else None


# ------------------------------------------------------------------------------
# COMPOSICAO
# ------------------------------------------------------------------------------
def _finding_modulo_escondido(nome, onde_aparece, onde_falta, confianca):
    """Divergence finding between the module lists (layer S5)."""
    return Finding(
        title="Modulo de kernel ausente da lista de modulos: %s" % nome,
        severity=SEV_CRITICAL,
        source=SRC_HEURISTIC,
        category="rootkit",
        target="kmod:%s" % nome,
        description=(
            "O modulo aparece em %s e NAO aparece em %s. Estas fontes descrevem "
            "o mesmo fato e deveriam concordar. Um modulo que se remove da lista "
            "que o administrador consulta, mantendo o codigo carregado, e a "
            "definicao operacional de um rootkit de kernel: nao ha uso legitimo "
            "conhecido para essa combinacao."
            % (onde_aparece, onde_falta)),
        evidence={"module": nome, "seen_in": onde_aparece,
                  "missing_from": onde_falta},
        technique="T1014",
        confidence=confianca,
        custody={"level": CUSTODY_NONE},
        recommendation=(
            "Nao descarregar o modulo nem reiniciar o host antes de preservar "
            "evidencia: os dois apagam o estado que sustenta este achado. "
            "Isolar o host na rede e tratar como comprometido no nivel do "
            "kernel, o que significa que NENHUMA resposta deste host e "
            "confiavel, inclusive as desta ferramenta."),
        referral=make_referral(
            analysis=(
                "Aquisicao de memoria do kernel e analise do modulo carregado "
                "(extracao do codigo a partir da imagem, comparacao com o .ko "
                "em disco se ele existir). Analise feita em outro host, nunca "
                "no proprio host suspeito."),
            reason=(
                "A ferramenta prova a DIVERGENCIA entre fontes, que e o "
                "indicio. Ela nao consegue ler o codigo do modulo escondido: "
                "no nivel do kernel, quem esconde o modulo tambem controla as "
                "respostas que este agente recebe."),
            obj="modulo de kernel '%s' no host inspecionado" % nome))


def collect_rootkit(raiz="", agora=None, acquirer=None):
    """
    Runs the five layers and returns the Findings.

    PARAMETER raiz: path prefix, empty in use. It exists so the tests can
              build a synthetic /proc + /sys tree and exercise the
              POSITIVE path of each layer without a rootkit installed on the machine.
    PARAMETER agora: reference instant, so the test does not depend on the clock.
    PARAMETER acquirer: core.acquisition.Acquirer (C-043), or None. It serves
              layer S3: the preloaded library IS the sample, and until then the
              finding said to preserve it without preserving anything.
    """
    # .ko index rebuilt at each capture: kept for the agent lifetime, an
    # updated kernel or a module installed later did not get in (AUD-061).
    _INDICE_KO.clear()
    achados = []
    agora = int(agora if agora is not None else time.time())

    proc = modulos_em_proc(raiz)
    sysfs = modulos_em_sysfs(raiz)
    kallsyms = modulos_em_kallsyms(raiz)
    btime = _boot_time(raiz)

    # --- S5: divergence between the sources (the strongest indicator) ---------------
    if proc or sysfs:
        for nome in sorted(kallsyms - set(proc)):
            # Symbols of a module the module list does not know. Filters
            # against sysfs so as not to flag a module that was just unloaded
            # and still has a residual symbol.
            if nome in sysfs or not kallsyms:
                continue
            achados.append(_finding_modulo_escondido(
                nome, "/proc/kallsyms (simbolos do modulo)",
                "/proc/modules e /sys/module", CONF_PROBABLE))

        for nome in sorted(set(sysfs) - set(proc)):
            achados.append(_finding_modulo_escondido(
                nome, "/sys/module (com initstate=%s)"
                      % sysfs[nome].get("initstate", "?"),
                "/proc/modules", CONF_CONFIRMED))

        for nome in sorted(set(proc) - set(sysfs)):
            achados.append(Finding(
                title="Modulo em /proc/modules sem objeto em /sys/module: %s" % nome,
                severity=SEV_HIGH,
                source=SRC_HEURISTIC,
                category="rootkit",
                target="kmod:%s" % nome,
                description=(
                    "O modulo consta da lista de modulos mas nao tem entrada "
                    "correspondente na arvore de objetos do kernel. O caso "
                    "benigno existe (leitura feita no exato instante de uma "
                    "carga ou descarga), e por isso este achado nasce como "
                    "indicio e nao como fato: se ele persistir entre capturas, "
                    "deixa de ser corrida e passa a ser divergencia."),
                evidence={"module": nome, "proc_modules": proc.get(nome, {})},
                technique="T1014",
                confidence=CONF_HEURISTIC,
                custody={"level": CUSTODY_NONE},
                recommendation=(
                    "Conferir se o achado se repete na proxima captura. "
                    "Divergencia persistente entre as duas fontes pede o mesmo "
                    "tratamento de um modulo escondido.")))

    # --- S1 and S2: load outside boot, and package provenance -----------------
    for nome, dados in sorted(sysfs.items()):
        carga = dados.get("loaded_at") or 0
        if not (btime and carga and carga > btime + FOLGA_DE_BOOT_S):
            continue
        pertence = None
        if not raiz:
            # Only queries the package manager when running outside tests: inside a
            # synthetic test tree the question makes no sense.
            caminho_ko = _caminho_do_ko(nome)
            pertence = _tem_pacote(caminho_ko) if caminho_ko else None

        grave = SEV_MEDIUM if pertence is False else SEV_LOW
        achados.append(Finding(
            title="Modulo de kernel carregado fora do boot: %s" % nome,
            severity=grave,
            source=SRC_HEURISTIC,
            category="rootkit",
            target="kmod:%s" % nome,
            description=(
                "O modulo entrou no kernel %d segundos apos o boot. Carga fora "
                "do boot e rotina em muitos casos (automontagem de midia, "
                "sistema de arquivos usado pela primeira vez, DKMS), e por isso "
                "sozinha nao acusa nada. Ela importa por ser o PRIMEIRO passo "
                "obrigatorio de todo rootkit de modulo: nao existe rootkit de "
                "kernel que nao tenha sido carregado em algum momento.%s"
                % (carga - btime,
                   " Este nao pertence a pacote nenhum instalado, o que estreita "
                   "bastante o conjunto de explicacoes legitimas."
                   if pertence is False else
                   "" if pertence is None else
                   " Pertence a um pacote instalado, o que e a explicacao "
                   "legitima mais comum.")),
            evidence={"module": nome, "loaded_at": carga, "boot_time": btime,
                      "seconds_after_boot": carga - btime,
                      "owned_by_package": pertence,
                      "initstate": dados.get("initstate")},
            technique="T1547.006",
            confidence=CONF_CONFIRMED,
            custody={"level": CUSTODY_METADATA},
            recommendation=(
                "Cruzar o horario da carga com o log de autenticacao e com o "
                "historico de comandos: quem estava no host naquele minuto.")))

    # --- S3: library hijacking in user space ----------------------------------
    achados.extend(_camada_preload(raiz, acquirer))

    # --- S4: taint do kernel --------------------------------------------------
    achados.extend(_camada_taint(raiz))

    return achados


_INDICE_KO = {}


def _nome_de_modulo(texto):
    """Normalized module name: the kernel replaces "-" with "_" in the name."""
    return texto.split(".")[0].replace("-", "_")


def indice_de_modulos(base):
    """
    Normalized name -> path of the .ko, built ONCE per base folder.

    PARAMETER base: /lib/modules/<release>.
    """
    if base not in _INDICE_KO:
        indice = {}
        for raiz_dir, _dirs, arquivos in os.walk(base):
            for arq in arquivos:
                if ".ko" in arq:
                    indice.setdefault(_nome_de_modulo(arq),
                                      os.path.join(raiz_dir, arq))
        _INDICE_KO[base] = indice
    return _INDICE_KO[base]


def _caminho_do_ko(nome, base=None):
    """
    Path of the .ko file of a loaded module, when discoverable.

    Until 2026-11-23 each module walked the whole /lib/modules tree (quadratic
    cost in S2) and the file name was compared without normalizing: the
    snd_hda_intel module lives in snd-hda-intel.ko and was never found
    (AUD-020).
    """
    if base is None:
        try:
            base = "/lib/modules/%s" % os.uname()[2]
        except AttributeError:
            return None
    return indice_de_modulos(base).get(_nome_de_modulo(nome))


def _camada_preload(raiz="", acquirer=None):
    """
    S3: user space rootkit through /etc/ld.so.preload.

    This file makes EVERY process started afterwards load the listed library,
    before any other. It is the mechanism of a whole family of user space
    rootkits, which intercept the listing functions to hide files,
    processes and connections without touching the kernel.

    The persistence enumeration already records the EXISTENCE of the file (T1574.006).
    What is done here is different and complementary: judging its CONTENT, item by
    item, by the package provenance of each listed library.
    """
    caminho = (os.path.join(raiz, "etc/ld.so.preload") if raiz
               else "/etc/ld.so.preload")
    texto = _ler(caminho)
    if not texto or not texto.strip():
        return []

    # ld.so reads the file as a whitespace-separated list (ld.so(8)):
    # two libraries on the same line are two libraries, and reading per
    # line treated "a.so b.so" as a single, nonexistent path (AUD-020).
    bibliotecas = [lib for linha in texto.splitlines()
                   if not linha.strip().startswith("#")
                   for lib in linha.split()]
    achados = []
    for lib in bibliotecas:
        pertence = _tem_pacote(lib) if not raiz else None
        existe = os.path.exists(lib if not raiz
                                else os.path.join(raiz, lib.lstrip("/")))
        # [C-043] The library IS the sample: it is what the examiner needs to read to
        # say what the rootkit hides. The recommendation below already said to
        # preserve it; without this, it said so and did not do it.
        custodia = {"level": CUSTODY_METADATA}
        if acquirer is not None and existe and not raiz:
            try:
                custodia = acquirer.acquire_file(lib)
            except Exception as exc:
                LOG.error("[RK] Aquisicao de %s falhou: %s", lib, exc)

        achados.append(Finding(
            title="Biblioteca pre-carregada em todo processo do host: %s" % lib,
            severity=SEV_HIGH if pertence is False else SEV_MEDIUM,
            source=SRC_HEURISTIC,
            category="rootkit",
            target=lib,
            description=(
                "O arquivo /etc/ld.so.preload faz esta biblioteca ser carregada "
                "em TODO processo iniciado no host, antes de qualquer outra. "
                "Quem controla esse arquivo controla o que cada programa do host "
                "enxerga: e assim que um rootkit de espaco de usuario esconde "
                "arquivo, processo e conexao sem precisar entrar no kernel. Uso "
                "legitimo existe e e raro (instrumentacao, malloc alternativo).%s"
                % (" A biblioteca listada nao pertence a pacote nenhum."
                   if pertence is False else
                   " O arquivo listado nem sequer existe, o que costuma ser "
                   "resto de uma tentativa mal feita ou de uma limpeza parcial."
                   if not existe else "")),
            evidence={"preload_file": caminho, "library": lib,
                      "library_exists": existe, "owned_by_package": pertence},
            technique="T1574.006",
            confidence=CONF_CONFIRMED if not existe else CONF_PROBABLE,
            custody=custodia,
            recommendation=(
                "Nao remover o arquivo antes de preservar a biblioteca: ela e a "
                "amostra. Remover /etc/ld.so.preload tambem NAO desmapeia a "
                "biblioteca dos processos que ja estao rodando, que continuam "
                "com ela em memoria ate reiniciarem."),
            referral=make_referral(
                analysis=(
                    "Analise da biblioteca: quais simbolos da libc ela "
                    "substitui (readdir, open, stat, e as funcoes de listagem "
                    "de rede sao as classicas), e o que ela filtra."),
                reason=(
                    "A ferramenta prova que a biblioteca e carregada em todo "
                    "processo e diz de onde ela veio. O que ela esconde so se "
                    "descobre lendo o codigo dela."),
                obj="arquivo %s, listado em %s" % (lib, caminho))))
    return achados


def _camada_taint(raiz=""):
    """
    S4: the kernel itself declaring that it accepted outside code.

    A zero-cost read that is often forgotten. A taint bit accuses
    nobody, but it answers a question no other source answers: whether any
    UNSIGNED or out-of-tree module has entered this kernel since boot,
    including one already unloaded that shows in no list.
    """
    bits = taint_flags(raiz)
    if not bits:
        return []

    relevantes = [b for b in bits if b[3] != SEV_INFO]
    if not relevantes:
        return []

    pior = max(relevantes, key=lambda b: {"Critical": 4, "High": 3, "Medium": 2,
                                          "Low": 1, "Info": 0}.get(b[3], 0))
    detalhe = "; ".join("%s (%s): %s" % (b[1], b[2], b[4]) for b in relevantes)

    # [F-267] Which loaded modules carry the mark now. It is what turns
    # the finding from "the kernel is tainted" into "these modules marked it, coming
    # from here". When the mark exists and NO loaded module carries it, the
    # culprit came and went: it is the most serious case, and the finding says so.
    letras_marca = {b[1] for b in relevantes}
    culpados = [(n, l) for n, l in modulos_tingidos(raiz)
                if letras_marca & set(l)]
    if culpados:
        nomes = ", ".join(n for n, _l in culpados)
        quem = (" Modulos carregados agora com essa marca: %s. A lista na "
                "evidencia diz de que arquivo cada um veio, se pertence a "
                "algum pacote e quem o assinou." % nomes)
        recomendacao = (
            "Confirmar a procedencia de %s: um modulo fora da arvore, sem "
            "pacote dono ou sem assinatura so e legitimo se o host usa "
            "aquele driver (DKMS, adicionais de virtualizacao, driver de "
            "terceiro). O que nao tiver explicacao e o ponto de partida." % nomes)
    else:
        quem = (" NENHUM modulo carregado agora leva essa marca: o modulo "
                "responsavel entrou no kernel e ja foi descarregado.")
        recomendacao = (
            "O modulo que marcou o kernel nao esta mais carregado. O kernel "
            "registra o nome dele no momento da carga: procurar no log do "
            "kernel desde o boot (journalctl -k, mensagens 'tainting kernel' e "
            "'module verification failed') e cruzar com quem tinha privilegio "
            "para carregar modulos nesse instante.")
    evidencia = {"taint_bits": [{"bit": b[0], "flag": b[1], "meaning": b[2]}
                                for b in bits],
                 "modulos_com_a_marca": ([_descreve_modulo(n, l, raiz)
                                          for n, l in culpados]
                                         or ["nenhum modulo carregado agora "
                                             "leva a marca"])}
    return [Finding(
        title="Kernel tainted por modulo de procedencia irregular",
        severity=pior[3],
        source=SRC_HEURISTIC,
        category="rootkit",
        target="kernel",
        description=(
            "O kernel registra, desde o boot, que aceitou codigo nestas "
            "condicoes: %s. Este registro e CUMULATIVO e nao volta atras: ele "
            "vale mesmo que o modulo responsavel ja tenha sido descarregado e "
            "nao apareca em nenhuma lista de modulos. E, por isso, a unica "
            "fonte que enxerga um modulo que passou por aqui e saiu.%s"
            % (detalhe, quem)),
        evidence=evidencia,
        technique="T1014",
        confidence=CONF_CONFIRMED,
        custody={"level": CUSTODY_METADATA},
        recommendation=recomendacao)]
