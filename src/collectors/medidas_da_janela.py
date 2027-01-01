# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/medidas_da_janela.py
# DESCRIPTION: Measures that need the whole capture window, not one instant:
#                - response time of each disk (C-212): difference between two
#                  readings of /proc/diskstats;
#                - threads held by a program that inspects the files opened by
#                  the others (C-211): one reading of /proc/<pid>/task/*/wchan
#                  per second, only when such a program is running.
#
#              Read only. Without an inspector the second measure reads nothing.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import time

# Kernel functions where a thread waits for the answer of an inspector.
ESPERAS_DE_INSPECAO = ("fanotify", "fsnotify", "av_scan", "sophos", "falcon")
# [AUD-306] Where the inspector itself sleeps waiting for the next event: not a process held by it.
ESPERAS_DO_PROPRIO_INSPETOR = ("fanotify_read",)

# Ceiling of one reading of the threads: the agent does not weigh on a busy host.
MAX_SEGUNDOS_POR_LEITURA = 0.2
MAX_DISCOS = 2000
# [F-646] Of one process with thousands of threads, this many are read each time, in turns.
MAX_FIOS_POR_PROCESSO = 200

IGNORADOS = re.compile(r"^(loop|ram|zram|sr|fd)\d+$")


def espera_por_inspecao(wchan):
    """True when the kernel function of a thread is a wait for the answer of an inspector."""
    return wchan not in ESPERAS_DO_PROPRIO_INSPETOR and any(e in wchan for e in ESPERAS_DE_INSPECAO)


def _ler(caminho, teto=4096):
    try:
        with open(caminho, "r", errors="replace") as arq:
            return arq.read(teto).strip()
    except (IOError, OSError):
        return ""


def ler_diskstats(raiz="/"):
    """{disk: (reads, ms reading, writes, ms writing)} of the whole disks in use."""
    saida = {}
    for linha in _ler(os.path.join(raiz, "proc/diskstats"), 4 * 1024 * 1024).splitlines():
        p = linha.split()
        if len(p) < 11 or IGNORADOS.match(p[2]):
            continue
        # A partition repeats the numbers of its disk.
        if os.path.exists(os.path.join(raiz, "sys/class/block", p[2], "partition")):
            continue
        try:
            saida[p[2]] = (int(p[3]), int(p[6]), int(p[7]), int(p[10]))
        except ValueError:
            continue
        if len(saida) >= MAX_DISCOS:
            break
    return saida


def identidade(disco, raiz="/"):
    """What identifies the disk for whoever looks after the storage, and its group."""
    base = os.path.join(raiz, "sys/class/block", disco)
    nome, uuid = _ler(os.path.join(base, "dm/name")), _ler(os.path.join(base, "dm/uuid"))
    modelo = " ".join((_ler(os.path.join(base, "device/vendor")) + " "
                       + _ler(os.path.join(base, "device/model"))).split())
    try:
        lun = os.path.basename(os.readlink(os.path.join(base, "device")))
    except OSError:
        lun = ""
    try:
        abaixo = sorted(os.listdir(os.path.join(base, "slaves")))
    except OSError:
        abaixo = []
    if nome or uuid:
        # mpath, LVM, CRYPT: the prefix of the device mapper uuid.
        grupo = "dm-" + (uuid.split("-")[0].lower() if "-" in uuid else "outros")
    else:
        grupo = modelo or re.sub(r"\d.*", "", disco) or "disco"
    wwid = _ler(os.path.join(base, "device/wwid")) or _ler(os.path.join(base, "wwid"))
    if uuid.startswith("mpath-"):
        wwid = uuid[len("mpath-"):]
    try:
        tamanho = int(_ler(os.path.join(base, "size")) or 0) * 512
    except ValueError:
        tamanho = 0
    return {"nome": nome, "grupo": grupo, "modelo": modelo, "wwid": wwid,
            "lun": lun if re.match(r"^\d+:\d+:\d+:\d+$", lun) else "",
            "abaixo": abaixo[:16], "tamanho": tamanho}


def tempos(antes, depois, raiz="/"):
    """List with the disks used between the two readings and their average times, in ms."""
    saida = []
    for disco, d in sorted(depois.items()):
        a = antes.get(disco)
        if a is None:
            continue
        leituras, ms_l, gravacoes, ms_g = [max(0, n - v) for n, v in zip(d, a)]
        if not leituras and not gravacoes:
            continue
        item = {"disco": disco, "leituras": leituras, "gravacoes": gravacoes,
                "ms_leitura": round(ms_l / float(leituras), 1) if leituras else None,
                "ms_gravacao": round(ms_g / float(gravacoes), 1) if gravacoes else None}
        item.update(identidade(disco, raiz))
        saida.append(item)
    return saida


class MedidasDaJanela(object):
    """iniciar() with the window opening, amostrar() each second, encerrar() at the end."""

    def __init__(self, raiz="/", relogio=time.monotonic):
        self.raiz = raiz
        self._relogio = relogio
        self._discos = {}
        self._inspetores = []
        self._esperas = {}
        self._proximo = 0           # PID where the next reading starts, after one that did not end
        self._volta = {}
        self.leituras = 0
        self.incompletas = 0

    def iniciar(self, nos=None):
        """nos: {pid: ProcessNode} of the process reading made when the window opened."""
        self._discos = ler_diskstats(self.raiz)
        for pid, no in (nos or {}).items():
            dados = getattr(no, "inspector_data", None) or {}
            if str(dados.get("mode") or "").startswith("SYNC"):
                self._inspetores.append(int(pid))

    def amostrar(self):
        """One reading of the threads that wait for an inspector, if there is one."""
        if not self._inspetores:
            return
        inicio = self._relogio()
        self.leituras += 1
        proc = os.path.join(self.raiz, "proc")
        try:
            pids = sorted((p for p in os.listdir(proc) if p.isdigit()), key=int)
        except OSError:
            return
        # [F-646] The reading that ran out of time goes on, in the next one, from where it stopped.
        pids = [p for p in pids if int(p) >= self._proximo] + [p for p in pids if int(p) < self._proximo]
        self._proximo = 0
        for pid in pids:
            if self._relogio() - inicio > MAX_SEGUNDOS_POR_LEITURA:
                self.incompletas += 1
                self._proximo = int(pid)
                break
            if int(pid) in self._inspetores:
                continue
            try:
                fios = os.listdir(os.path.join(proc, pid, "task"))
            except OSError:
                continue
            if len(fios) > MAX_FIOS_POR_PROCESSO:
                partida = self._volta.get(pid, 0) % len(fios)
                self._volta[pid] = partida + MAX_FIOS_POR_PROCESSO
                fios = (fios[partida:] + fios[:partida])[:MAX_FIOS_POR_PROCESSO]
            # [AUD-309] One read of wchan per thread (it was read once per pattern).
            presos = sum(1 for f in fios
                         if espera_por_inspecao(_ler(os.path.join(proc, pid, "task", f, "wchan"), 128)))
            if not presos:
                continue
            e = self._esperas.setdefault(int(pid), {
                "pid": int(pid), "programa": _ler(os.path.join(proc, pid, "comm"), 64),
                "leituras": 0, "seguidas": 0, "fios": 0, "_ultima": 0, "_agora": 0})
            e["leituras"] += 1
            e["fios"] = max(e["fios"], presos)
            e["_agora"] = e["_agora"] + 1 if e["_ultima"] == self.leituras - 1 else 1
            e["seguidas"] = max(e["seguidas"], e["_agora"])
            e["_ultima"] = self.leituras
            e.setdefault("_vistas", []).append(self.leituras)

    def encerrar(self):
        """{"discos": [...], "inspecao": {...} or None} of the window."""
        com_espera = set()
        esperas = []
        for e in self._esperas.values():
            com_espera.update(e.get("_vistas") or [])
            esperas.append(dict((k, v) for k, v in e.items() if not k.startswith("_")))
        esperas.sort(key=lambda e: (-e["leituras"], e["pid"]))
        inspecao = None
        if self._inspetores:
            inspecao = {"inspetores": self._inspetores[:20], "leituras": self.leituras,
                        "leituras_com_espera": len(com_espera),
                        "leituras_incompletas": self.incompletas,
                        "esperando": esperas[:200], "total_esperando": len(esperas)}
        return {"discos": tempos(self._discos, ler_diskstats(self.raiz), self.raiz),
                "inspecao": inspecao}
