# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/textos_ilegiveis.py
# DESCRIPTION: Calls whose text was not in memory when the probe looked at it (F-890).
#
#              A probe cannot wait for a page, and a program chooses when the text of a call is
#              in one that is out of memory. The event of the entry then says "not read", and the
#              copy the kernel makes in the same call comes as a second event, with the text. The
#              first one waits for the second a moment: with it, the call is one ordinary event;
#              without it, the call is recorded with a text that says it was not read.
#
# NOTES:       Compatible with Python 3.6. Pure Python: no bcc import here.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import copy
import time

ESPERA_S = 1.0                  # the copy comes in the same call, a disk read later
MAX_ESPERANDO = 4096
M_NAO_LIDO, M_COPIADO = 1024, 2048      # SI_M_* of src/probes/core/common.h
VALOR_NAO_LIDO = 2 ** 64 - 1    # SI_VALOR_NAO_LIDO: the attributes of mount_setattr

CAMINHO = "(caminho ilegivel)"
# What is written in place of the text, by class of the event.
TEXTOS = {"G": "(nome ilegivel)", "M": "(parametros ilegiveis)", "K": "(linha de comando ilegivel)",
          "L": "(endereco ilegivel)", "T": "(destino ilegivel)", "C": "processo filho com opcoes ilegiveis"}


def nao_lido(evento):
    """True when the probe could not read the text of this call."""
    return bool(int(getattr(evento, "marcas", 0) or 0) & M_NAO_LIDO)


def texto_no_lugar(classe):
    """What the record says in place of the text of a call of this class."""
    return TEXTOS.get(classe, CAMINHO)


def _guarda(evento):
    """A copy: the event is memory of the channel, used again after the handler returns."""
    try:
        return type(evento).from_buffer_copy(evento)
    except (AttributeError, TypeError, ValueError):
        return copy.copy(evento)


def _chave(evento):
    classe = evento.type_id[:1]
    if classe == b"C":              # the flags are what was not read
        return int(evento.pid), classe, 0, 0
    return int(evento.pid), classe, int(evento.prio), int(evento.valor)


class Ilegiveis(object):
    """Events waiting for the text the kernel copied. Used under the lock of the engine."""

    def __init__(self, relogio=time.monotonic):
        self._relogio = relogio
        self._esperando = collections.deque()       # (instant, key, event), oldest first
        self._adiantados = collections.OrderedDict()    # {key: (instant, how many)}: the copy came first

    def chega(self, evento):
        """[event] to be recorded now, given the one that arrived."""
        marcas = int(getattr(evento, "marcas", 0) or 0)
        if marcas & M_COPIADO:
            return self._com_a_copia(evento)
        if not marcas & M_NAO_LIDO:
            return [evento]
        chave = _chave(evento)
        if chave in self._adiantados:
            quando, n = self._adiantados.pop(chave)
            if n > 1:
                self._adiantados[chave] = (quando, n - 1)
            return []
        self._esperando.append((self._relogio(), chave, _guarda(evento)))
        return [self._esperando.popleft()[2]] if len(self._esperando) > MAX_ESPERANDO else []

    def _com_a_copia(self, evento):
        chave = _chave(evento)
        for i, (_quando, dele, _evento) in enumerate(self._esperando):
            if dele == chave:
                del self._esperando[i]
                break
        else:                       # another CPU, whose channel was read first
            self._adiantados[chave] = (self._relogio(), self._adiantados.pop(chave, (0, 0))[1] + 1)
            while len(self._adiantados) > MAX_ESPERANDO:
                self._adiantados.popitem(last=False)
        if evento.type_id[:1] == b"C" and not int(evento.valor):
            return []               # a child with no new namespace: nothing to record
        return [evento]

    def soltar(self, tudo=False):
        """[event] whose copy did not come: the kernel refused the call, or the text could not be tied to it."""
        limite = self._relogio() - ESPERA_S
        while self._adiantados and (tudo or next(iter(self._adiantados.values()))[0] < limite):
            self._adiantados.popitem(last=False)
        saida = []
        while self._esperando and (tudo or self._esperando[0][0] < limite):
            saida.append(self._esperando.popleft()[2])
        return saida
