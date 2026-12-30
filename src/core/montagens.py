# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE:        src/core/montagens.py
# DESCRIPTION: Where in the host a path inside a file system is, from the device the
#              kernel gives (F-700). The probes on removal and rename see the file, not
#              the mount point through which it was reached.
# AUTHOR:      Mario Luz
# NOTES:       Compatible with Python 3.6. Reference: proc(5), mountinfo.
# ==============================================================================
"""Path in the host of a file known by its device and its path in the file system."""
import re
import time

MINORBITS = 20              # include/linux/kdev_t.h: dev_t of the kernel
VALIDADE_S = 2.0            # the mounts are read again after this time
REPETICAO_S = 0.2           # and, for a device not found, no more than once in this time
LOCAL_DESCONHECIDO = "..."  # beginning of a path whose first folders are not known


def _sem_escape(texto):
    """Field of mountinfo: space, tab, line feed and backslash come in octal."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), texto)


class Montagens(object):
    """Mount points of the host, by device."""

    def __init__(self, caminhos=("/proc/1/mountinfo", "/proc/self/mountinfo")):
        self._caminhos, self._lidas, self._quando = caminhos, {}, None

    def _ler(self):
        for caminho in self._caminhos:
            lidas = {}
            try:
                with open(caminho, encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
                    for linha in fh:
                        campos = linha.split(" ")
                        lidas.setdefault(campos[2], []).append((_sem_escape(campos[3]), _sem_escape(campos[4])))
            except (IOError, OSError, IndexError):
                continue
            return lidas
        return {}

    def _do_dispositivo(self, dev):
        chave = "%d:%d" % (int(dev) >> MINORBITS, int(dev) & ((1 << MINORBITS) - 1))
        idade = None if self._quando is None else time.time() - self._quando
        velha = idade is None or not 0 <= idade < VALIDADE_S
        if velha or (chave not in self._lidas and idade > REPETICAO_S):
            self._lidas, self._quando = self._ler(), time.time()
        return self._lidas.get(chave, ())

    def no_host(self, dev, caminho):
        """
        The path in the host of caminho, that begins at the root of the file system of dev.

        A file system can be mounted in parts (subvolumes, bind mounts): the mount whose root is
        the longest beginning of the path is the one. A device without a mount in the host (of a
        container, or already unmounted) gives the path with "..." at the beginning.
        """
        melhor = None
        for raiz, ponto in self._do_dispositivo(dev):
            base = raiz.rstrip("/")
            if caminho != base and not caminho.startswith(base + "/"):
                continue
            ordem = (len(base), -len(ponto))
            if melhor is None or ordem > melhor[0]:
                melhor = ordem, ponto.rstrip("/") + caminho[len(base):]
        return melhor[1] if melhor else LOCAL_DESCONHECIDO + caminho
