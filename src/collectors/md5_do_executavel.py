# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/md5_do_executavel.py
# DESCRIPTION: [F-583] MD5 of the running executable, without reading the same file again
#              for each process and with a limit of bytes per capture.
#
#              Until 2.0.3 each process, and each execve in the window, read the whole
#              executable in the thread that receives the events of the probes: ten
#              processes of a 300 MB file opened the window 5 s later.
#
# LIMITS:      Per file, and per capture for each user and range of size, so a large file
#              never takes the room of a small one, nor a user the room of another. What
#              is deleted, in memory or in an unsafe folder has a part of its own. Without
#              the MD5, the reason and the size go in the report.
#
# NOTES:       Compatible with Python 3.6. Read-only on the host.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import hashlib
import os
import stat
import threading
import time

NAO_CALCULADO = "NOT CALCULATED"
MIB = 1024 * 1024
# (size of the file up to, bytes read per capture for one user). The last one is the limit per file.
FAIXAS = ((1 * MIB, 32 * MIB), (16 * MIB, 64 * MIB), (256 * MIB, 256 * MIB))
MAX_POR_ARQUIVO = FAIXAS[-1][0]
# All the common users together: this many times the limit of one.
FATOR_DE_TODOS = 2
MAX_ENTRADAS = 4096
PRAZO_REMOTO_S = 2.0
# Time a capture waits for remote mounts, per user; all the common users together,
# FATOR_DE_TODOS times this. A mount that answers just inside the deadline would cost
# almost the whole deadline for each process.
ESPERA_REMOTA_S = 4.0
# A change made in the same tick of the clock leaves the same ctime: a file changed this
# recently is not kept. Without nanoseconds in the filesystem, the tick may be up to 2 s.
TICK_NS = 50 * 1000 * 1000
TICK_GROSSO_NS = 2 * 10 ** 9


def _marca(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _assentado(st):
    """The ctime is old enough for the next change to get another one."""
    folga = TICK_GROSSO_NS if st.st_ctime_ns % 10 ** 9 == 0 else TICK_NS
    return time.time() * 1e9 - st.st_ctime_ns > folga


class MD5DosExecutaveis(object):
    """What was already calculated, kept between captures, and what this capture has already read."""

    def __init__(self):
        self._memoria = collections.OrderedDict()
        self._gasto = {}
        self._espera = {}
        self._presas = {}
        self._trava = threading.Lock()

    def nova_captura(self):
        with self._trava:
            self._gasto = {}
            self._espera = {}

    def _prazo_remoto(self, uid):
        """Seconds this read may wait: the deadline, or what is left of the capture for the user."""
        with self._trava:
            resta = ESPERA_REMOTA_S - self._espera.get(uid, 0.0)
            if uid != 0:
                resta = min(resta, ESPERA_REMOTA_S * FATOR_DE_TODOS - self._espera.get("comuns", 0.0))
        return max(0.0, min(PRAZO_REMOTO_S, resta))

    def _somar_espera(self, uid, segundos):
        with self._trava:
            for chave in (uid,) if uid == 0 else (uid, "comuns"):
                self._espera[chave] = self._espera.get(chave, 0.0) + segundos

    def _reservar(self, tamanho, uid, reservado):
        """True when the read fits in the limit of this capture; it is then already counted."""
        faixa = [i for i, (ate, _limite) in enumerate(FAIXAS) if tamanho <= ate][0]
        limite = FAIXAS[faixa][1]
        partes = [((faixa, bool(reservado), uid), limite)]
        if uid != 0:
            partes.append(((faixa, bool(reservado), "comuns"), limite * FATOR_DE_TODOS))
        with self._trava:
            if any(self._gasto.get(chave, 0) + tamanho > teto for chave, teto in partes):
                return False
            for chave, _teto in partes:
                self._gasto[chave] = self._gasto.get(chave, 0) + tamanho
        return True

    def calcular(self, caminho, uid=0, reservado=False, ponto_remoto=None):
        """
        (md5, stat, reason) of the file. The reason is {} unless the MD5 was not calculated.

        reservado: deleted, in memory or in an unsafe folder.
        ponto_remoto: network or FUSE mount of the file. It is read in a thread with a
        deadline, because a server that does not answer holds the call for as long as it
        wants; while that thread is held, no other is started for the same mount.
        """
        if ponto_remoto is None:
            return self._calcular(caminho, uid, reservado, True)
        prazo = self._prazo_remoto(uid)
        if prazo <= 0:
            return None, None, {"motivo": "espera", "montagem": ponto_remoto}
        presa = self._presas.get(ponto_remoto)
        if presa is None or not presa.is_alive():
            resposta = []
            # Not kept: the inode and the dates of a remote file are what its server says.
            presa = threading.Thread(target=lambda: resposta.append(self._calcular(caminho, uid, reservado, False)))
            presa.daemon = True
            inicio = time.monotonic()
            presa.start()
            presa.join(prazo)
            self._somar_espera(uid, time.monotonic() - inicio)
            if resposta:
                return resposta[0]
            self._presas[ponto_remoto] = presa
            if prazo < PRAZO_REMOTO_S:
                return None, None, {"motivo": "espera", "montagem": ponto_remoto}
        return None, None, {"motivo": "montagem", "montagem": ponto_remoto}

    def _calcular(self, caminho, uid, reservado, guardar):
        # [REV-020] O_NONBLOCK and the type checked on the opened descriptor: a FIFO at the
        # path does not hang the capture, and size and dates are of the object that was read.
        try:
            fd = os.open(caminho, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        except OSError:
            return None, None, {}
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, None, {}
            marca = _marca(st)
            if guardar:
                with self._trava:
                    if marca in self._memoria:
                        self._memoria.move_to_end(marca)
                        return self._memoria[marca], st, {}
            if st.st_size > MAX_POR_ARQUIVO:
                return None, st, {"motivo": "arquivo", "tamanho": st.st_size, "limite": MAX_POR_ARQUIVO}
            if not self._reservar(st.st_size, uid, reservado):
                return None, st, {"motivo": "captura", "tamanho": st.st_size}
            md5, lidos = self._somar(fd, st.st_size)
            depois = os.fstat(fd)
        except OSError:
            return None, None, {}
        finally:
            os.close(fd)
        if lidos != st.st_size or _marca(depois)[:4] != marca[:4]:
            return None, st, {"motivo": "mudou", "tamanho": st.st_size}
        # Only the ctime changed: a link removed, as in a program that deletes itself. The
        # hash is of what was read, but the next process asks again.
        if guardar and _marca(depois) == marca and _assentado(st):
            with self._trava:
                self._memoria[marca] = md5
                while len(self._memoria) > MAX_ENTRADAS:
                    self._memoria.popitem(last=False)
        return md5, st, {}

    @staticmethod
    def _somar(fd, tamanho):
        """(md5, bytes read): never more than the size seen when the file was opened."""
        # MD5 identifies the file (forensic convention), it protects nothing.
        soma, lidos = hashlib.md5(), 0  # nosec B324
        while lidos < tamanho:
            bloco = os.read(fd, min(MIB, tamanho - lidos))
            if not bloco:
                break
            soma.update(bloco)
            lidos += len(bloco)
        return soma.hexdigest(), lidos
