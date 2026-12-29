# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/setid_fora_de_pacote.py
# DESCRIPTION: Files with the setuid or setgid bit already present on the host that
#              belong to no package (rule AM-001-L3, C-203).
#
# WHY: bit_setid only sees the bit being turned on during a capture. A setuid copy
#      of a shell planted before the agent came up, or between two windows, stays
#      invisible. Measured on 2026-12-22 on .161: the whole disk took 62 seconds
#      right after boot and gave 308 files, most of them in container layers
#      (/var/lib/containers), which are not the host programs and stay out.
#
# COST AND FREQUENCY (decided here, the open point of the design): the scan walks
#      only the folders where programs live or can be planted, never other file
#      systems, stops at TETO_S seconds (the result says it is partial, and a
#      partial scan is retried after NOVA_TENTATIVA_S), and runs at most once every
#      INTERVALO_S per host; measured on .161 on 2026-12-22: 25 seconds with a cold
#      disk cache and 2.6 seconds after, 90 files with the bit; the files found are kept in the
#      module state and reported again in every capture until the next scan, with
#      the date of the scan, so a finding does not vanish between scans.
#
# NO ANSWER FROM THE PACKAGE MANAGER [F-541]: measured on 2026-12-24 on an Ubuntu
#      host, one query without an answer during the installation of a package turned
#      ssh-keysign into a finding for a whole day. A file whose owner could not be
#      asked waits for the next capture; still without an answer, it is reported
#      saying so. A file with no owner is asked a second time in the next capture.
#
# WHAT THE SCAN DID NOT REACH [F-570]: a scan that stopped at the time limit, or that
#      could not list a folder, says nothing about the rest. A file already known there
#      stays, with the date of the scan that last saw it, while it exists with the bit.
#      The outcome of the collector is incomplete, in every capture that uses that state,
#      until a scan ends; the same when a ceiling of quantity leaves a file out.
#      What has the powers of root, and the folders where only root writes, come first.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import itertools
import os
import stat
import time

from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SRC_INTEGRITY, CONF_CONFIRMED, CONF_HEURISTIC, TETO_NAO_LIDAS,
                               make_referral)
from src.detections._comum import caminho, ler_estado, gravar_estado

META = {
    "nome": "setid_fora_de_pacote",
    "versao": "1.2",
    "descricao": "Arquivo com setuid ou setgid ja presente no host e fora de qualquer pacote",
    "custo": "captura",
    "precisa": ["estado"],
    "motor_minimo": "2.0.0",
    "emite": ["T1548.001"],
}

PASTAS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/etc", "/srv", "/home", "/root", "/tmp", "/var/tmp",
          "/dev/shm", "/var/lib", "/var/local", "/var/opt", "/var/spool", "/var/www")
# Container images and layers: not programs of the host.
FORA = ("/var/lib/containers", "/var/lib/docker", "/var/lib/containerd", "/var/lib/lxc", "/var/lib/lxd",
        "/var/lib/snapd/snaps", "/var/lib/machines", "/var/lib/kubelet", "/home/.snapshots", "/.snapshots")
FORA_COM_BARRA = tuple(p + "/" for p in FORA)
INSEGURAS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/")
# Measured on 2026-12-29 with a cold disk cache on nine hosts: 3 to 46 seconds, the longest one
# with 283 thousand files. 45 seconds cut that common host.
TETO_S = 120.0
LOTE = 50000              # entries of a folder read at a time: one with millions does not fill the memory
INTERVALO_S = 24 * 3600
NOVA_TENTATIVA_S = 600    # a partial scan (cold disk cache) is retried sooner
MAX_ACHADOS = 50
MAX_GUARDADOS = 500       # files kept in the state between scans

MOTIVO_TEMPO = "a varredura parou no limite de %s segundos"
MOTIVO_GUARDADOS = "%s arquivos fora de pacote, guardados so os primeiros %s"
MOTIVO_SEM_CONSULTA = "%s arquivos com o bit sem conferir o pacote: ja havia %s fora de pacote"
MOTIVO_ACHADOS = "%s achados, no relatorio so os primeiros %s"


SEM_DONO, SEM_RESPOSTA = "sem_dono", "sem_resposta"


def _dono_de_pacote(caminho_no_host):
    """Package that owns the file, None when none does, SEM_RESPOSTA when nobody answered."""
    from src.collectors.integrity import package_owner, sem_resposta
    antes = sem_resposta()
    return package_owner(caminho_no_host) or (None if sem_resposta() == antes else SEM_RESPOSTA)


def _perguntar_de_novo(fora):
    """
    Second question about each file of the scan. Returns (files that stay, changed).

    Runs until each one has two answers, or two questions without any.
    """
    ficam, mudou = [], False
    for item in fora:
        if item.get("consultas", 1) < 2:
            mudou = True
            dono = _dono_de_pacote(item["arquivo"])
            if dono and dono != SEM_RESPOSTA:
                continue
            item = dict(item, consultas=2, consulta=SEM_RESPOSTA if dono else SEM_DONO)
        ficam.append(item)
    return ficam, mudou


def _estado_do_arquivo(contexto, arquivo):
    """
    Mode, owner and date of a file that still has the bit; {} when nobody can tell, None
    when it is gone, lost the bit or is no longer a regular file.
    """
    try:
        st = os.lstat(caminho(contexto, arquivo))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        return {}
    return _dados(st) if _tem_bit(st) else None


def _tem_bit(st):
    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & (stat.S_ISUID | stat.S_ISGID))


def _dados(st):
    return {"modo": oct(st.st_mode & 0o7777), "uid": st.st_uid, "gid": st.st_gid,
            "setuid": bool(st.st_mode & stat.S_ISUID), "mtime": st.st_mtime}


def _nao_alcancados(contexto, estado, arquivos, completa):
    """
    [F-570] Files of the previous state that this scan did not reach and still have the bit.

    A complete scan reached everything but the folders it could not list.
    """
    vistos = set(a["arquivo"] for a in arquivos)
    pastas = tuple(p.rstrip("/") + "/" for p in contexto.pastas_nao_lidas)
    ficam = []
    for item in estado.get("fora") or []:
        if item["arquivo"] in vistos or (completa and not item["arquivo"].startswith(pastas)):
            continue
        dados = _estado_do_arquivo(contexto, item["arquivo"])
        if dados is None:
            continue
        item = dict(item, **dados)
        item.setdefault("visto_em", estado.get("visto_em"))
        if item.get("consulta") != SEM_RESPOSTA:
            item["consultas"] = 1       # asked again in the next capture: a package may own it now
        ficam.append(item)
    return ficam


def _limites(estado, total):
    """Limits that cut the scan or the findings of this capture, for the outcome."""
    limites = []
    if estado.get("completa") is False:
        limites.append((MOTIVO_TEMPO, ["%g" % float(estado.get("teto_s") or TETO_S)]))
    if (estado.get("total_fora") or 0) > MAX_GUARDADOS:
        limites.append((MOTIVO_GUARDADOS, [estado["total_fora"], MAX_GUARDADOS]))
    if estado.get("sem_consulta"):
        limites.append((MOTIVO_SEM_CONSULTA, [estado["sem_consulta"], MAX_GUARDADOS]))
    if total > MAX_ACHADOS:
        limites.append((MOTIVO_ACHADOS, [total, MAX_ACHADOS]))
    return limites


def _so_do_root(st):
    """Only root writes in this folder: nobody else fills it with files."""
    return st.st_uid == 0 and not st.st_mode & stat.S_IWOTH


def _ordem(item):
    """[F-571] What a ceiling keeps: the files with the powers of root first, those in unsafe folders before."""
    return (0 not in (item.get("uid"), item.get("gid")), not item["arquivo"].startswith(INSEGURAS))


def _lotes(pasta):
    """Entries of a folder, in batches sorted by inode: on a cold disk cache it saves one fifth of the time."""
    with os.scandir(pasta) as entradas:
        while True:
            lote = list(itertools.islice(entradas, LOTE))
            if not lote:
                return
            yield sorted(lote, key=lambda e: e.inode())


def varrer(contexto, teto=TETO_S, relogio=time.time):
    """
    (files with setuid or setgid, complete) under PASTAS, without crossing file systems.
    A folder that cannot be listed goes to contexto.pastas_nao_lidas (F-565).

    [F-571] The folders where only root writes are read before all the others: a common user
    with many files in /home or /tmp uses the time that is left, not that of the system.
    """
    inicio, raiz = relogio(), caminho(contexto)
    achados, primeiras, depois = [], [], collections.deque()

    def _nao_lida(exc, pasta):
        if isinstance(exc, FileNotFoundError):
            return      # removed during the scan
        rel = "/" + os.path.relpath(pasta, raiz).replace(os.sep, "/")
        if rel not in contexto.pastas_nao_lidas:
            contexto.pastas_nao_lidas.append(rel)

    def _ler(pilha, adiar):
        """Reads the folders of the stack; False when the time ended."""
        while pilha:
            atual, rel_atual, dispositivo = pilha.pop()
            if relogio() - inicio > teto:
                return False
            subpastas = []
            try:
                for n, lote in enumerate(_lotes(atual)):
                    if n and relogio() - inicio > teto:
                        return False
                    for entrada in lote:
                        rel = rel_atual.rstrip("/") + "/" + entrada.name
                        try:
                            st = entrada.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if _tem_bit(st):
                            achados.append(dict(_dados(st), arquivo=rel))
                        elif (stat.S_ISDIR(st.st_mode) and st.st_dev == dispositivo and rel not in FORA
                              and not rel.startswith(FORA_COM_BARRA)):
                            item = (entrada.path, rel, dispositivo)
                            if adiar and not _so_do_root(st):
                                depois.append(item)
                            else:
                                subpastas.append(item)
            except OSError as exc:
                _nao_lida(exc, atual)
            pilha.extend(reversed(subpastas))
        return True

    for pasta in PASTAS:
        base = caminho(contexto, pasta)
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        try:
            st = os.lstat(base)
        except OSError:
            continue
        (primeiras if _so_do_root(st) else depois).append((base, pasta, st.st_dev))
    for item in primeiras:
        if not _ler([item], True):
            return achados, False
    while depois:
        if not _ler([depois.popleft()], False):
            return achados, False
    return achados, True


def detectar(contexto):
    agora = contexto.agora or time.time()
    estado = ler_estado(contexto, "setid_fora_de_pacote", {})
    cfg = ((contexto.config or {}).get("detections") or {})
    intervalo = float(cfg.get("setid_scan_interval_s") or INTERVALO_S)
    if "quando" not in estado or agora - float(estado.get("quando") or 0) >= intervalo:
        teto, inicio = float(cfg.get("setid_scan_timeout_s") or TETO_S), time.time()
        arquivos, completa = varrer(contexto, teto)
        durou = round(time.time() - inicio, 1)
        fora, sem_consulta = [], 0
        for arq in sorted(arquivos, key=_ordem):
            if len(fora) >= MAX_GUARDADOS:
                # A question costs a run of the package manager: no more of them than what is kept.
                sem_consulta += 1
                continue
            dono = _dono_de_pacote(arq["arquivo"])
            if not dono or dono == SEM_RESPOSTA:
                fora.append(dict(arq, consultas=1, consulta=SEM_RESPOSTA if dono else SEM_DONO, visto_em=agora))
        fora = sorted(fora + _nao_alcancados(contexto, estado, arquivos, completa), key=_ordem)
        quando = agora if completa else agora - intervalo + NOVA_TENTATIVA_S
        estado = {"quando": quando, "visto_em": agora, "completa": completa, "teto_s": teto, "durou_s": durou,
                  "total_com_bit": len(arquivos), "total_fora": len(fora), "fora": fora[:MAX_GUARDADOS],
                  "sem_consulta": sem_consulta,
                  "nao_lidas": contexto.pastas_nao_lidas[:TETO_NAO_LIDAS + 1]}
        gravar_estado(contexto, "setid_fora_de_pacote", estado)
    else:
        fora, mudou = _perguntar_de_novo(estado.get("fora") or [])
        if mudou:
            estado["fora"] = fora
            gravar_estado(contexto, "setid_fora_de_pacote", estado)
    contexto.pastas_nao_lidas = list(estado.get("nao_lidas") or [])
    # Out: no answer about the package yet (asked again in the next capture), and what
    # was removed or lost the bit since the scan.
    itens = [i for i in sorted(estado.get("fora") or [], key=_ordem)
             if (i.get("consulta") != SEM_RESPOSTA or i.get("consultas", 1) >= 2)
             and _estado_do_arquivo(contexto, i["arquivo"]) is not None]
    contexto.limites = _limites(estado, len(itens))
    achados = []
    for item in itens[:MAX_ACHADOS]:
        calado = item.get("consulta") == SEM_RESPOSTA
        descricao = DESCRICAO_CALADO if calado else DESCRICAO
        evidencia = dict((k, v) for k, v in item.items() if k != "visto_em")
        if (item.get("visto_em") or 0) < (estado.get("visto_em") or 0) and item.get("visto_em"):
            evidencia["visto_em"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(item["visto_em"]))
            descricao += MANTIDO % evidencia["visto_em"]
        grave = item["arquivo"].startswith(INSEGURAS)
        tipo = "Setuid" if item.get("setuid") else "Setgid"
        achados.append(Finding(
            title=("%s file whose package could not be checked: %s" if calado
                   else "%s file outside any package: %s") % (tipo, item["arquivo"]),
            severity=SEV_HIGH if grave else SEV_MEDIUM, source=SRC_INTEGRITY, category="file",
            target=item["arquivo"], description=descricao,
            evidence=dict(evidencia, varredura=estado.get("visto_em"), varredura_completa=estado.get("completa"),
                          total_com_bit=estado.get("total_com_bit")),
            technique="T1548.001", confidence=CONF_HEURISTIC if calado else CONF_CONFIRMED, recommendation=RECOMENDACAO,
            referral=make_referral("Copia e hash de cada arquivo com o bit, antes de qualquer correcao",
                                   "o arquivo e a prova; remover o bit ou apagar perde o estado encontrado",
                                   item["arquivo"]) if grave else None))
    return achados


DESCRICAO_CALADO = (
    "This file carries the setuid or setgid bit, and the package manager of the host did not answer in two "
    "captures, so it is not known whether a package owns it. Whoever runs it gets the identity of its owner or "
    "group: ask the package manager by hand, and find out why it does not answer.")
DESCRICAO = (
    "This file carries the setuid or setgid bit and belongs to no installed package. Whoever runs it gets the "
    "identity of its owner or group, so a setuid copy of a shell or of an interpreter outside the packages is "
    "a ready way back to root. Software installed by hand (in /opt, for example) may need it; then it is "
    "known to the administrator.")
MANTIDO = (
    " The last scan did not reach this file: the scan that last saw it was on %s.")
RECOMENDACAO = (
    "Confirm who installed the file and why it needs the bit (ls -l, the file hash, the package manager); "
    "without a reason, remove the bit with chmod u-s,g-s.")
