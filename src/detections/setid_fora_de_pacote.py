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
# MEMORY [F-576]: the files and the folders waiting have a ceiling while the disk is read. A
#      common user with millions of hard links to a setuid file of their own filled the memory
#      of the service. What is left out is counted, and never takes the place of a file of root.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import itertools
import os
import stat
import sys
import time

from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SRC_INTEGRITY, CONF_CONFIRMED, CONF_HEURISTIC, TETO_NAO_LIDAS,
                               make_referral)
from src.detections._comum import caminho, em_turnos, ler_estado, gravar_estado

META = {
    "nome": "setid_fora_de_pacote",
    "versao": "1.3",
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
# [F-576] Ceilings of memory while the disk is read; the agent has MemoryMax=768M. The common host
# with most files with the bit had 1,317 of them on 2026-12-29.
LOTE = 10000                    # entries of a folder read at a time
MAX_LIDOS = 5000                # files with the bit kept
MAX_NOMES = 10                  # names (hard links) of one file of root kept
MAX_FILA = 64 * 1024 * 1024     # bytes of folders waiting to be read
MAX_FILA_DONO = MAX_FILA // 4   # of one owner
PESO_DA_PASTA = 100             # bytes of a waiting folder besides its name
MAX_ABERTAS = 64                # folders open between turns
INTERVALO_S = 24 * 3600
NOVA_TENTATIVA_S = 600    # a partial scan (cold disk cache) is retried sooner
MAX_ACHADOS = 50
TETO_CONSULTA_S = 60.0    # [F-637] questions to the package manager, those about files of root first
MAX_GUARDADOS = 500       # files kept in the state between scans
LOTE_DE_PERGUNTAS = 500   # files asked to the package manager at a time

MOTIVO_TEMPO = "a varredura parou no limite de %s segundos"
MOTIVO_GUARDADOS = "%s arquivos fora de pacote, guardados so os primeiros %s"
MOTIVO_SEM_CONSULTA = "%s arquivos com o bit sem conferir o pacote: ja havia %s fora de pacote"
MOTIVO_TEMPO_DE_CONSULTA = "%s arquivos com o bit sem conferir o pacote: a consulta passou de %s segundos"
MOTIVO_LIDOS = "%s arquivos com o bit no host, analisados so %s, os do root primeiro"
MOTIVO_PASTAS = "%s pastas de usuario comum sem ler: a fila de pastas chegou ao limite"
MOTIVO_ACHADOS = "%s achados, no relatorio so os primeiros %s"


SEM_DONO, SEM_RESPOSTA = "sem_dono", "sem_resposta"


def _dono_de_pacote(caminho_no_host):
    """Package that owns the file, None when none does, SEM_RESPOSTA when nobody answered."""
    from src.collectors.integrity import package_owner, sem_resposta
    antes = sem_resposta()
    return package_owner(caminho_no_host) or (None if sem_resposta() == antes else SEM_RESPOSTA)


def _preparar(arquivos):
    """[F-580] One question to the package manager for many files; the doubtful ones are still asked alone."""
    from src.collectors.integrity import preparar_donos
    preparar_donos(arquivos)


def _perguntar_de_novo(fora):
    """
    Second question about each file of the scan. Returns (files that stay, changed).

    Runs until each one has two answers, or two questions without any.
    """
    ficam, mudou = [], False
    _preparar([i["arquivo"] for i in fora if i.get("consultas", 1) < 2])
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


def _nao_alcancados(contexto, estado, perguntados, alcancou_tudo, sem_pergunta=()):
    """
    [F-570] Files of the previous state that this scan did not reach and still have the bit.

    A scan with no cut reached everything but the folders it could not list. [F-576] A file
    seen but not asked about, because of a ceiling, stays too: it is seen now.
    """
    vistos = set(perguntados)
    pastas = tuple(p.rstrip("/") + "/" for p in contexto.pastas_nao_lidas)
    ficam = []
    for item in estado.get("fora") or []:
        if item["arquivo"] in vistos or (alcancou_tudo and not item["arquivo"].startswith(pastas)):
            continue
        dados = _estado_do_arquivo(contexto, item["arquivo"])
        if dados is None:
            continue
        item = dict(item, **dados)
        item.setdefault("visto_em", estado.get("visto_em"))
        if item["arquivo"] in sem_pergunta:
            item["visto_em"] = contexto.agora or time.time()
        if item.get("consulta") != SEM_RESPOSTA:
            item["consultas"] = 1       # asked again in the next capture: a package may own it now
        ficam.append(item)
    return ficam


def _limites(estado, total):
    """Limits that cut the scan or the findings of this capture, for the outcome."""
    limites = []
    if estado.get("completa") is False:
        limites.append((MOTIVO_TEMPO, ["%g" % float(estado.get("teto_s") or TETO_S)]))
    if estado.get("lidos") is not None and estado["total_com_bit"] > estado["lidos"]:
        limites.append((MOTIVO_LIDOS, [estado["total_com_bit"], estado["lidos"]]))
    if estado.get("pastas_fora"):
        limites.append((MOTIVO_PASTAS, [estado["pastas_fora"]]))
    if (estado.get("total_fora") or 0) > MAX_GUARDADOS:
        limites.append((MOTIVO_GUARDADOS, [estado["total_fora"], MAX_GUARDADOS]))
    if estado.get("sem_consulta"):
        limites.append((MOTIVO_SEM_CONSULTA, [estado["sem_consulta"], MAX_GUARDADOS]))
    if estado.get("sem_tempo"):
        limites.append((MOTIVO_TEMPO_DE_CONSULTA, [estado["sem_tempo"], "%g" % TETO_CONSULTA_S]))
    if total > MAX_ACHADOS:
        limites.append((MOTIVO_ACHADOS, [total, MAX_ACHADOS]))
    return limites


def _so_do_root(st):
    """Only root writes in this folder: nobody else fills it with files. A group other than root counts (F-636)."""
    return st.st_uid == 0 and not st.st_mode & stat.S_IWOTH and (st.st_gid == 0 or not st.st_mode & stat.S_IWGRP)


def _do_root(item):
    """
    [F-576] The file is of root, or gives the group root. A setuid file of a common user in a
    folder of group root also has gid 0, with no power of root: it does not count.
    """
    return item.get("uid") == 0 or (item.get("gid") == 0 and bool(int(item.get("modo") or "0", 8) & stat.S_ISGID))


def _ordem(item):
    """
    [F-571] What a ceiling keeps: the files with the powers of root first, then the other names
    of one of them (hard links), then the rest; those in unsafe folders before in each group.
    """
    return (2 if not _do_root(item) else 1 if item.get("outro_nome") else 0,
            not item["arquivo"].startswith(INSEGURAS))


def _em_ordem(itens):
    """[F-571] The items in the order of _ordem, those of no power of root one of each owner at a time."""
    itens = sorted(itens, key=_ordem)
    corte = next((n for n, i in enumerate(itens) if _ordem(i)[0] == 2), len(itens))
    return itens[:corte] + em_turnos(itens[corte:], lambda i: i.get("uid"))


class _Achados(object):
    """
    [F-576] Files with the bit, with a ceiling while the disk is read: a common user reaches
    millions with hard links to one setuid file. What is left out is only counted.
    """

    def __init__(self):
        self.itens, self.total, self._nomes = [], 0, {}

    def junta(self, st, rel):
        """Counts the file and keeps it while there is room for its group."""
        self.total += 1
        item = dict(_dados(st), arquivo=rel)
        if st.st_nlink > 1 and _do_root(item):
            chave = (st.st_dev, st.st_ino)
            nomes = self._nomes.get(chave, 0)
            if nomes >= MAX_NOMES:
                return
            self._nomes[chave] = nomes + 1
            if nomes:
                item["outro_nome"] = True
        self.itens.append(item)
        if len(self.itens) >= 2 * MAX_LIDOS:
            self.primeiros()

    def primeiros(self):
        """The files kept, in the order of _ordem."""
        self.itens = _em_ordem(self.itens)[:MAX_LIDOS]
        return self.itens


class _Fila(object):
    """
    [F-576] Folders to read where somebody besides root writes, one stack for each owner, read in
    turns: the folders of one user do not delay those of the others, nor fill the memory.
    """

    def __init__(self):
        self.pilhas, self.bytes, self.total, self.fora = collections.OrderedDict(), {}, 0, 0

    @staticmethod
    def _peso(item):
        return sys.getsizeof(item[0]) + PESO_DA_PASTA

    def junta(self, dono, item, no_fim=False):
        """Adds a folder, (path on the host, device, batches being read or None); those of root always enter."""
        peso = self._peso(item)
        if dono != 0 and item[2] is None and (self.bytes.get(dono, 0) + peso > MAX_FILA_DONO
                                              or self.total + peso > MAX_FILA):
            self.fora += 1
            return
        self.bytes[dono] = self.bytes.get(dono, 0) + peso
        self.total += peso
        pilha = self.pilhas.setdefault(dono, collections.deque())
        (pilha.appendleft if no_fim else pilha.append)(item)

    def proxima(self):
        """(owner, folder) of the owner whose turn it is, or None."""
        if not self.pilhas:
            return None
        dono, pilha = next(iter(self.pilhas.items()))
        item = pilha.pop()
        self.bytes[dono] -= self._peso(item)
        self.total -= self._peso(item)
        if pilha:
            self.pilhas.move_to_end(dono)
        else:
            del self.pilhas[dono], self.bytes[dono]
        return dono, item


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
    A folder that cannot be listed goes to contexto.pastas_nao_lidas (F-565). What the ceilings
    left out goes to contexto.setid_total (files with the bit) and contexto.setid_pastas_fora.

    [F-571] The folders where only root writes are read before all the others: a common user
    with many files in /home or /tmp uses the time that is left, not that of the system.
    """
    inicio, raiz = relogio(), caminho(contexto)
    achados, fila, primeiras, abertas = _Achados(), _Fila(), [], [0]

    def _nao_lida(exc, rel):
        if not isinstance(exc, FileNotFoundError) and rel not in contexto.pastas_nao_lidas:     # removed during the scan
            contexto.pastas_nao_lidas.append(rel)

    def _acabou():
        return relogio() - inicio > teto

    def _um_lote(rel, dispositivo, lotes, pilha):
        """Reads one batch; False at the end of the folder. Folders of root go to pilha when there is one."""
        lote = next(lotes, ())
        subpastas = []
        for entrada in lote:
            try:
                st = entrada.stat(follow_symlinks=False)
            except OSError:
                continue
            nome = rel.rstrip("/") + "/" + entrada.name
            if _tem_bit(st):
                achados.junta(st, nome)
            elif (stat.S_ISDIR(st.st_mode) and st.st_dev == dispositivo and nome not in FORA
                  and not nome.startswith(FORA_COM_BARRA)):
                if pilha is not None and _so_do_root(st):
                    subpastas.append((nome, dispositivo))
                else:
                    fila.junta(st.st_uid, (nome, dispositivo, None))
        if pilha is not None:
            pilha.extend(reversed(subpastas))
        return len(lote) >= LOTE

    def _do_sistema(pilha):
        """The folders where only root writes; False when the time ended."""
        while pilha:
            rel, dispositivo = pilha.pop()
            if _acabou():
                return False
            lotes = _lotes(caminho(contexto, rel))
            try:
                while _um_lote(rel, dispositivo, lotes, pilha):
                    if _acabou():
                        return False
            except OSError as exc:
                _nao_lida(exc, rel)
        return True

    def _das_filas():
        """The other folders, one batch for each owner in turn; False when the time ended."""
        while True:
            vez = fila.proxima()
            if vez is None:
                return True
            if _acabou():
                return False
            dono, (rel, dispositivo, lotes) = vez
            if lotes is None:
                lotes = _lotes(caminho(contexto, rel))
                abertas[0] += 1
            try:
                segue = _um_lote(rel, dispositivo, lotes, None)
                # Each folder left for the next turn is an open descriptor.
                while segue and abertas[0] > MAX_ABERTAS:
                    if _acabou():
                        return False
                    segue = _um_lote(rel, dispositivo, lotes, None)
            except OSError as exc:
                _nao_lida(exc, rel)
                segue = False
            if segue:
                fila.junta(dono, (rel, dispositivo, lotes), no_fim=True)
            else:
                abertas[0] -= 1

    for pasta in PASTAS:
        base = caminho(contexto, pasta)
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        try:
            st = os.lstat(base)
        except OSError:
            continue
        if _so_do_root(st):
            primeiras.append((pasta, st.st_dev))
        else:
            # At the end of the stack: those of one owner are read in the order of PASTAS.
            fila.junta(st.st_uid, (pasta, st.st_dev, None), no_fim=True)
    completa = all(_do_sistema([item]) for item in primeiras) and _das_filas()
    contexto.setid_total, contexto.setid_pastas_fora = achados.total, fila.fora
    return achados.primeiros(), completa


def detectar(contexto):
    agora = contexto.agora or time.time()
    estado = ler_estado(contexto, "setid_fora_de_pacote", {})
    cfg = ((contexto.config or {}).get("detections") or {})
    intervalo = float(cfg.get("setid_scan_interval_s") or INTERVALO_S)
    if "quando" not in estado or agora - float(estado.get("quando") or 0) >= intervalo:
        teto, inicio = float(cfg.get("setid_scan_timeout_s") or TETO_S), time.time()
        arquivos, completa = varrer(contexto, teto)
        durou = round(time.time() - inicio, 1)
        total = getattr(contexto, "setid_total", len(arquivos))
        pastas_fora = getattr(contexto, "setid_pastas_fora", 0)
        fora, perguntados, sem_pergunta = [], set(), set()
        em_ordem, prazo, sem_tempo = _em_ordem(arquivos), time.time() + TETO_CONSULTA_S, 0
        for posicao, arq in enumerate(em_ordem):
            if len(fora) >= MAX_GUARDADOS:
                # The package of these does not change the report: no more questions than what is kept.
                sem_pergunta.add(arq["arquivo"])
                continue
            if time.time() > prazo:
                sem_pergunta.add(arq["arquivo"])
                sem_tempo += 1
                continue
            if posicao % LOTE_DE_PERGUNTAS == 0:
                _preparar([a["arquivo"] for a in em_ordem[posicao:posicao + LOTE_DE_PERGUNTAS]])
            perguntados.add(arq["arquivo"])
            dono = _dono_de_pacote(arq["arquivo"])
            if not dono or dono == SEM_RESPOSTA:
                fora.append(dict(arq, consultas=1, consulta=SEM_RESPOSTA if dono else SEM_DONO, visto_em=agora))
        alcancou_tudo = completa and total <= len(arquivos) and not pastas_fora and not sem_pergunta
        # The files already in the report come first in their group: new ones do not take their place.
        conhecidos = set(i["arquivo"] for i in estado.get("fora") or [])
        fora = sorted(_nao_alcancados(contexto, estado, perguntados, alcancou_tudo, sem_pergunta) + fora,
                      key=lambda i: (_ordem(i)[0], i["arquivo"] not in conhecidos, _ordem(i)[1]))
        quando = agora if completa else agora - intervalo + NOVA_TENTATIVA_S
        estado = {"quando": quando, "visto_em": agora, "completa": completa, "teto_s": teto, "durou_s": durou,
                  "total_com_bit": total, "lidos": len(arquivos), "pastas_fora": pastas_fora, "total_fora": len(fora), "fora": fora[:MAX_GUARDADOS],
                  "sem_consulta": len(sem_pergunta) - sem_tempo, "sem_tempo": sem_tempo,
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
    itens = [i for i in estado.get("fora") or []
             if (i.get("consulta") != SEM_RESPOSTA or i.get("consultas", 1) >= 2)
             and _estado_do_arquivo(contexto, i["arquivo"]) is not None]
    contexto.limites = _limites(estado, len(itens))
    achados = []
    for item in itens[:MAX_ACHADOS]:
        calado = item.get("consulta") == SEM_RESPOSTA
        descricao = DESCRICAO_CALADO if calado else DESCRICAO
        evidencia = dict((k, v) for k, v in item.items() if k not in ("visto_em", "outro_nome"))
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
