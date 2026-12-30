# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/memory_forensics.py
# DESCRIPTION: What the process loads into memory, and what that gives away.
#
# WHY:         The process tree answers "what is running". The investigation
#              needs another answer: "is this process still what it claimed
#              to be?". An attacker who already executed needs no new process:
#              they inject code into a legitimate one, swap the binary on disk, or
#              execute from memory without touching any file. In all three
#              cases the process list keeps looking normal.
#
# METHOD:      Everything here comes from /proc, read-only, without stopping or
#              changing the observed process. A forensic tool that interferes with the
#              object under analysis destroys its own evidence.
#
# THREE SIGNALS:
#              1. A memory region writable AND executable at the same time. A
#                 normally compiled program does not need that: code lives
#                 in a read-only region. W+X is the signature of code written
#                 at run time, which is what shellcode and injection do.
#              2. A mapped executable that no longer exists on disk, or that became
#                 another file. It gives away a binary replacement and execution
#                 from a deleted file.
#              3. A library loaded from outside the system folders, with the
#                 owner and permission of the file, to separate the legitimate case from
#                 LD_PRELOAD hijacking.
#
# LIMITS:      None of this is proof of compromise. Interpreters (JIT of
#              Java, Python, browsers) use W+X legitimately, and the module says
#              so instead of accusing. Proof requires a memory capture with a
#              dedicated tool; what is produced here is the INDICATION that justifies
#              going after that proof.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import stat
import logging

from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SEV_LOW,
                               SRC_HEURISTIC, CONF_PROBABLE, CONF_HEURISTIC,
                               CUSTODY_NONE, CUSTODY_METADATA, make_referral)

LOG = logging.getLogger("MemForensics")

PROC = "/proc"

# Folders from which the system legitimately loads code. Outside them, a
# library deserves an explanation.
# Folders of installed programs. [F-659] In them a library counts only when anyone can write in it.
DIRETORIOS_DO_SISTEMA = ("/lib", "/lib64", "/usr/lib", "/usr/lib64",
                         "/usr/local/lib", "/opt")

# Programs that generate code at run time by nature. They are not
# exempted: the severity drops and the reason shows, for the analyst to decide.
GERADORES_DE_CODIGO = ("java", "python", "node", "chrome", "firefox", "mono",
                       "dotnet", "ruby", "perl", "php", "wine", "qemu")

LINHA_MAPA = re.compile(
    r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+(\S+)\s+(\d+)\s*(.*)$")


# [F-675] Lines of /proc/<pid>/maps read of the processes of one common user in a capture. A
# process may have 65 thousand of them, and each reading of those took 0.15 second.
MAX_LINHAS_POR_USUARIO = 500000
MOTIVO_MAPAS = "mapa de memoria de %s processo(s) nao conferido: limite de linhas por usuario"
_LIDOS = {"pid": None, "mapas": [], "linhas": {}, "fora": 0}


def _mapas_do_processo(pid, uid):
    """The memory regions of the process, read once for the three checks, inside the limit of its user."""
    from src.collectors.process_tree import tetos
    dono = tetos().dono(uid)
    _LIDOS["pid"] = None
    if dono != 0 and _LIDOS["linhas"].get(dono, 0) >= MAX_LINHAS_POR_USUARIO:
        _LIDOS["fora"] += 1
        mapas = []
    else:
        mapas = _ler_mapas(pid)
        _LIDOS["linhas"][dono] = _LIDOS["linhas"].get(dono, 0) + len(mapas)
    _LIDOS.update(pid=pid, mapas=mapas)


def _ler_mapas(pid):
    """
    Memory regions of a process.

    Failing here is common and expected: processes end during the scan and
    processes of another user may be unreadable. Neither case is
    evidence of anything.
    """
    if _LIDOS["pid"] == pid:
        return _LIDOS["mapas"]
    regioes = []
    try:
        with open("%s/%d/maps" % (PROC, pid), "r", errors="replace", newline="\n") as fh:
            for linha in fh:
                m = LINHA_MAPA.match(linha.strip())
                if not m:
                    continue
                inicio, fim, perms, dev, inode, caminho = m.groups()
                regioes.append({
                    "start": inicio, "end": fim, "perms": perms,
                    "inode": int(inode), "path": (caminho or "").strip(),
                    "size": int(fim, 16) - int(inicio, 16),
                })
    except (IOError, OSError):
        return []
    return regioes


def _gerador_de_codigo(pid, exe=""):
    """
    Whether the process runs a program that generates code at run time.

    [F-615] Only the executable the kernel reports counts, and only when it is installed:
    of a package, or of root with nobody else writing in it. The name in the command line
    lowered the finding from High to Low, and the process chooses it.
    """
    link = "%s/%d/exe" % (PROC, int(pid))
    try:
        exe = os.readlink(link)
    except (OSError, ValueError):
        link = exe
    exe = (exe or "").replace(" (deleted)", "")
    if not exe.startswith("/") or not any(n in os.path.basename(exe).lower() for n in GERADORES_DE_CODIGO):
        return False
    try:
        st = os.stat(link)
        if st.st_uid == 0 and not st.st_mode & 0o022:
            return True
    except OSError:
        return False
    from src.collectors.integrity import package_owner
    return bool(package_owner(exe))


# ------------------------------------------------------------------------------
# 1. MEMORIA GRAVAVEL E EXECUTAVEL
# ------------------------------------------------------------------------------
def find_wx_regions(pid):
    """
    Regions that accept writing AND execution at the same time.

    A compiled binary does not need that: code lives in a read and
    execute only region. W+X means something can be written and immediately
    executed, which is exactly what injected shellcode needs.
    """
    achadas = []
    for r in _ler_mapas(pid):
        if "w" in r["perms"] and "x" in r["perms"]:
            achadas.append(r)
    return achadas


# ------------------------------------------------------------------------------
# 2. EXECUTABLE THAT CHANGED OR VANISHED
# ------------------------------------------------------------------------------
def check_executable_backing(pid):
    """
    Checks whether the mapped executable still matches the file on disk.

    Compares the inode of the mapping with that of the current path. A divergence
    means the path now points to ANOTHER file: the binary was replaced
    while the process kept running with the original in memory. It is a
    swap no disk-only check would notice, because the disk
    already shows the new file, consistent with itself.
    """
    try:
        alvo = os.readlink("%s/%d/exe" % (PROC, pid))
    except (IOError, OSError):
        return None

    apagado = alvo.endswith(" (deleted)")
    caminho = alvo[:-10] if apagado else alvo

    resultado = {"path": caminho, "deleted": apagado,
                 "replaced": False, "mapped_inode": None, "disk_inode": None}

    if apagado:
        # Deleted AND with a new file at the same path is a replacement (mv on
        # top, or unlink and a new write), not just a removal. Until 2026-11-20 this
        # branch returned replaced=False before comparing, and the most common swap
        # was never reported here.
        try:
            resultado["disk_inode"] = os.stat(caminho).st_ino
        except OSError:
            return resultado
        for r in _ler_mapas(pid):
            if r["path"] == alvo and "x" in r["perms"]:
                resultado["mapped_inode"] = r["inode"]
                break
        resultado["replaced"] = True
        return resultado

    inode_mapeado = None
    for r in _ler_mapas(pid):
        if r["path"] == caminho and "x" in r["perms"]:
            inode_mapeado = r["inode"]
            break
    if not inode_mapeado:
        return resultado

    try:
        inode_disco = os.stat(caminho).st_ino
    except OSError:
        return resultado

    resultado["mapped_inode"] = inode_mapeado
    resultado["disk_inode"] = inode_disco
    resultado["replaced"] = inode_mapeado != inode_disco
    return resultado


# ------------------------------------------------------------------------------
# 3. LIBRARY FROM OUTSIDE THE SYSTEM
# ------------------------------------------------------------------------------
def find_foreign_libraries(pid):
    """
    Libraries loaded from folders that are not the system ones.

    Brings the file owner and permission because that is what separates the
    legitimate case (software installed in its own /opt) from hijacking: a library
    writable by any user, loaded from /tmp, is another story.
    """
    vistos = set()
    achadas = []
    regioes = _ler_mapas(pid)
    # [F-501] A library always has an executable part. A file mapped only for
    # reading is data: /etc/ld.so.cache, replaced by ldconfig, marked every
    # process of the host.
    # [F-659] Any file mapped with code counts, whatever its name; the program itself does not.
    try:
        programa = os.readlink("%s/%d/exe" % (PROC, pid))
    except OSError:
        programa = None
    for r in regioes:
        caminho = r["path"]
        if (not caminho or not caminho.startswith("/")
                or caminho in vistos or "x" not in r["perms"]
                or caminho == programa):
            continue
        instalado = caminho.startswith(DIRETORIOS_DO_SISTEMA)
        vistos.add(caminho)

        # [REV-009] The mapped object itself, reached through map_files: the
        # name on disk may already point somewhere else.
        item = {"path": caminho, "world_writable": False, "uid": None,
                "map_file": "%s/%d/map_files/%s-%s" % (PROC, pid, r["start"], r["end"])}
        try:
            try:
                st = os.stat(item["map_file"])      # also right for a process in a container
            except OSError:
                st = os.stat(caminho)
            item["uid"] = st.st_uid
            item["world_writable"] = bool(st.st_mode & 0o002) and stat.S_ISREG(st.st_mode)
            if st.st_nlink == 0:
                item["missing"] = True
        except OSError:
            item["missing"] = True
        if caminho.startswith("/memfd:"):
            item["memfd"] = True                    # its mode is always 0777, and nobody opens it by name
            item["world_writable"] = False
        if instalado and not item["world_writable"]:
            continue        # a package update leaves the previous library mapped and without a name
        achadas.append(item)
    return achadas


# ------------------------------------------------------------------------------
# COMPOSICAO
# ------------------------------------------------------------------------------
def collect_memory_forensics(processos, acquirer=None, limites=None):
    """
    The findings of the memory of the processes (see _conferir).

    PARAMETER limites: list that receives (template, parts) of what was left out.
    """
    _LIDOS.update(pid=None, mapas=[], linhas={}, fora=0)
    try:
        return _conferir(processos, acquirer)
    finally:
        if _LIDOS["fora"] and limites is not None:
            limites.append((MOTIVO_MAPAS, [_LIDOS["fora"]]))
        _LIDOS.update(pid=None, mapas=[], linhas={})


def _conferir(processos, acquirer=None):
    """
    Turns the three signals into Findings.

    PARAMETER processos: dict pid -> data, as the tree already produced. Reusing
                         the tree avoids a second /proc scan and keeps the
                         cost on the inspected host close to zero.
    PARAMETER acquirer: instance of core.acquisition.Acquirer (C-043), or None.
                        When present, the finding no longer just RECOMMENDS
                        preserving the evidence and preserves it: hash of the
                        region/file, metadata and excerpt, within the ceilings of
                        D-032. None keeps the earlier behavior, and the custody
                        field still tells the truth about it.
    """
    achados = []

    for pid, dados in (processos or {}).items():
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            continue
        cmd = (dados or {}).get("cmd") or ""
        _mapas_do_processo(pid, (dados or {}).get("uid"))

        # --- 1. W+X ---
        try:
            regioes = find_wx_regions(pid)
        except Exception:
            regioes = []
        if regioes:
            interpretador = _gerador_de_codigo(pid, (dados or {}).get("exe_path"))
            total = sum(r["size"] for r in regioes)

            # [C-043] The LARGEST region is the one acquired. It is not an arbitrary
            # choice: an unpacked shellcode takes the region that grew,
            # and acquiring all of them would multiply the cost without multiplying the
            # information. If acquisition is off, the dict comes back saying
            # so, and the report stays honest about what it has in hand.
            maior = max(regioes, key=lambda r: r["size"])
            custodia = {"level": CUSTODY_NONE}
            if acquirer is not None:
                try:
                    custodia = acquirer.acquire_memory_region(
                        pid, maior["start"], maior["end"])
                except Exception as exc:
                    LOG.error("[MEM] Aquisicao da regiao %s-%s do PID %d "
                              "falhou: %s", maior["start"], maior["end"],
                              pid, exc)

            achados.append(Finding(
                title="Memoria gravavel e executavel em %s (PID %d)"
                      % (os.path.basename((cmd.split() or ["?"])[0]), pid),
                severity=SEV_LOW if interpretador else SEV_HIGH,
                source=SRC_HEURISTIC,
                category="memory",
                target="pid:%d" % pid,
                description=(
                    "%d regiao(oes), %d KB no total, aceitam escrita e execucao "
                    "ao mesmo tempo. Um programa compilado nao precisa disso: "
                    "seu codigo fica em regiao apenas de leitura. %s"
                    % (len(regioes), total // 1024,
                       "Este processo gera codigo em tempo de execucao por "
                       "natureza (JIT), o que explica o achado sem inocenta-lo."
                       if interpretador else
                       "Nao ha explicacao legitima aparente: e a assinatura de "
                       "codigo escrito e executado em tempo de execucao, como "
                       "faz shellcode injetado.")),
                evidence={"pid": pid, "cmd": cmd[:300],
                          "regions": regioes[:10], "total_regions": len(regioes),
                          "total_kb": total // 1024,
                          "jit_capable": interpretador},
                technique="T1055",
                confidence=CONF_HEURISTIC if interpretador else CONF_PROBABLE,
                custody=custodia,
                recommendation=(
                    "Capturar a memoria do processo ANTES de qualquer acao: "
                    "encerra-lo apaga exatamente o conteudo que provaria a "
                    "injecao. Comparar as regioes com as de um processo "
                    "equivalente sabidamente integro."),
                referral=make_referral(
                    analysis=(
                        "Desmontagem e analise do conteudo da regiao de memoria "
                        "(engenharia reversa, ou comparacao contra amostra "
                        "conhecida). Se o processo ainda estiver vivo, dump "
                        "completo do processo antes de encerra-lo."),
                    reason=(
                        "A ferramenta observa a PERMISSAO da regiao (escrita e "
                        "execucao ao mesmo tempo) e preserva hash e recorte "
                        "dela, o que identifica o objeto e sustenta a leitura "
                        "do padrao. O que ela nao faz, por escopo declarado "
                        "(D-032), e concluir O QUE aquele codigo executa: isso "
                        "exige analise aprofundada do conteudo integral, fora do "
                        "host."),
                    obj=("pid:%d regiao %s-%s (%d KB) em %s"
                         % (pid, maior["start"], maior["end"],
                            maior["size"] // 1024, cmd[:120] or "?")))))

        # --- 2. executavel trocado ---
        try:
            lastro = check_executable_backing(pid)
        except Exception:
            lastro = None
        if lastro and lastro.get("replaced"):
            # [C-043] Here acquisition is worth even more than for memory: the
            # file on disk TODAY is the attacker's, and it can be
            # removed at any moment. Hash plus excerpt identify the
            # sample even after it vanishes from the host.
            custodia_arq = {"level": CUSTODY_METADATA}
            if acquirer is not None:
                try:
                    custodia_arq = acquirer.acquire_file(
                        lastro["path"], inode=lastro.get("disk_inode"))
                except Exception as exc:
                    LOG.error("[MEM] Aquisicao de %s falhou: %s",
                              lastro["path"], exc)
            # A package update also swaps the file with the service running:
            # the new file matches the package, and the process only needs a
            # restart. That case drops to Low and says so; a new file
            # outside a package, or diverging from it, stays High.
            prov = {}
            try:
                from src.collectors.integrity import describe_provenance
                prov = describe_provenance(lastro["path"]) or {}
            except Exception:
                prov = {}
            lastro["provenance"] = prov
            de_pacote = bool(prov.get("packaged")) and prov.get("verified") is True
            nota_pacote = (
                " O arquivo atual pertence ao pacote %s e confere com ele: o "
                "mais provavel e uma atualizacao de pacote com o processo ainda "
                "rodando a versao anterior, que precisa ser reiniciado."
                % prov.get("package")) if de_pacote else ""
            achados.append(Finding(
                title="Binario em execucao foi substituido no disco (PID %d)" % pid,
                severity=SEV_LOW if de_pacote else SEV_HIGH,
                source=SRC_HEURISTIC,
                category="memory",
                target=lastro["path"],
                description=(
                    "O processo executa o arquivo de inode %s, mas o caminho "
                    "aponta hoje para o inode %s: o binario foi trocado com o "
                    "processo ainda rodando. Uma verificacao feita apenas no "
                    "disco nao perceberia, porque o disco ja mostra o arquivo "
                    "novo, coerente consigo mesmo.%s"
                    % (lastro["mapped_inode"], lastro["disk_inode"],
                       nota_pacote)),
                evidence=lastro,
                technique="T1036",
                confidence=CONF_PROBABLE,
                custody=custodia_arq,
                recommendation=(
                    "Preservar o arquivo atual e, se possivel, extrair o "
                    "original ainda mapeado em memoria. Comparar com a versao "
                    "do pacote e conferir o horario da troca contra o log."),
                referral=make_referral(
                    analysis=(
                        "Analise da amostra substituta (desmontagem, execucao "
                        "em ambiente controlado, comparacao com a versao "
                        "legitima do pacote) e extracao do binario ORIGINAL, "
                        "que so existe hoje mapeado na memoria do processo."),
                    reason=(
                        "A ferramenta prova a TROCA (o inode mapeado difere do "
                        "inode em disco) e preserva a identidade do arquivo "
                        "atual. Ela nao recupera o binario original nem "
                        "determina o que a versao nova faz: o primeiro exige "
                        "reconstrucao a partir da memoria, o segundo exige "
                        "analise do conteudo integral."),
                    obj="pid:%d arquivo %s (inode mapeado %s, em disco %s)"
                        % (pid, lastro["path"], lastro.get("mapped_inode"),
                           lastro.get("disk_inode")))))

        # --- 3. biblioteca estranha ---
        try:
            libs = find_foreign_libraries(pid)
        except Exception:
            libs = []
        arriscadas = [l for l in libs
                      if l.get("world_writable") or l.get("missing")]
        if arriscadas:
            # Interpreters keep in a file in memory the code they write for callbacks (libffi).
            explicado = (all(l.get("memfd") for l in arriscadas)
                         and _gerador_de_codigo(pid, (dados or {}).get("exe_path")))
            custodia_lib = {"level": CUSTODY_NONE}
            alvo_lib = arriscadas[0].get("path")
            if acquirer is not None and alvo_lib:
                try:
                    custodia_lib = acquirer.acquire_file(
                        alvo_lib, abrir=arriscadas[0].get("map_file"))
                except Exception as exc:
                    LOG.error("[MEM] Aquisicao de %s falhou: %s", alvo_lib, exc)
            achados.append(Finding(
                title="Biblioteca carregada de local nao confiavel (PID %d)" % pid,
                severity=SEV_LOW if explicado else SEV_MEDIUM,
                source=SRC_HEURISTIC,
                category="memory",
                target="pid:%d" % pid,
                description=(
                    "O processo carregou codigo de fora dos diretorios do "
                    "sistema, a partir de arquivo gravavel por qualquer usuario "
                    "ou que ja nao existe. Quem pode escrever nesse arquivo "
                    "executa codigo dentro deste processo, com os privilegios "
                    "dele."),
                evidence={"pid": pid, "cmd": cmd[:300], "libraries": arriscadas[:10],
                          "total_libraries": len(arriscadas), "jit_capable": explicado},
                technique="T1574.006",
                confidence=CONF_HEURISTIC,
                custody=custodia_lib,
                recommendation=(
                    "Conferir a procedencia do arquivo e quem pode escrever "
                    "nele. Verificar LD_PRELOAD e /etc/ld.so.preload no "
                    "ambiente do processo."),
                referral=make_referral(
                    analysis=(
                        "Analise da biblioteca carregada: quais simbolos ela "
                        "substitui, e se ela intercepta chamadas do processo "
                        "hospedeiro (rootkit de espaco de usuario)."),
                    reason=(
                        "A ferramenta ve DE ONDE a biblioteca veio e quem pode "
                        "escrever nela, e preserva hash e recorte. Dizer se ela "
                        "sequestra o processo depende do conteudo dela, que e "
                        "analise aprofundada, fora do host."),
                    obj="pid:%d biblioteca %s"
                        % (pid, arriscadas[0].get("path", "?")))))

    return achados
