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
import itertools
import time

from src.core.execucoes import Fila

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


def _uid(evento):
    return int(getattr(evento, "uid", 0) or 0)


def _chave(evento):
    classe = evento.type_id[:1]
    if classe == b"C":              # the flags are what was not read
        return int(evento.pid), classe, 0, 0
    return int(evento.pid), classe, int(evento.prio), int(evento.valor)


class Ilegiveis(object):
    """
    Events waiting for the text the kernel copied. Used under the lock of the engine.

    [F-898] Each common user has a quarter of the room, and root one of its own: above it, the
    oldest one of the same user is recorded without the text.
    PARAMETER dono: function that gives the account of a uid.
    """

    def __init__(self, relogio=time.monotonic, dono=None):
        self._relogio = relogio
        self._numero = itertools.count()
        self._esperando = Fila(dono or (lambda uid: uid))       # {number: (instant, key, event)}
        self._da_chave = {}                                     # {key: [number], oldest first}
        self._adiantados = Fila(dono or (lambda uid: uid))      # {key: (instant, how many)}: the copy came first

    @staticmethod
    def _demais(fila, conta):
        """Key of the entry that leaves after one more of this account, or None."""
        if fila.quantas(conta) > (max(1, MAX_ESPERANDO // 4) if conta else MAX_ESPERANDO):
            return fila.a_mais_antiga(conta)
        if len(fila) - fila.quantas(0) > MAX_ESPERANDO:
            return fila.de_quem_tem_mais()
        return None

    def _tira(self, numero):
        """(instant, key, event) of an event that no longer waits."""
        item = self._esperando.tira(numero)
        dela = self._da_chave[item[1]]
        dela.remove(numero)
        if not dela:
            del self._da_chave[item[1]]
        return item

    def chega(self, evento):
        """[event] to be recorded now, given the one that arrived."""
        marcas = int(getattr(evento, "marcas", 0) or 0)
        if marcas & M_COPIADO:
            return self._com_a_copia(evento)
        if not marcas & M_NAO_LIDO:
            return [evento]
        chave = _chave(evento)
        if chave in self._adiantados:
            quando, n = self._adiantados.tira(chave)
            if n > 1:
                self._adiantados.poe(chave, _uid(evento), (quando, n - 1))
            return []
        numero = next(self._numero)
        conta = self._esperando.poe(numero, _uid(evento), (self._relogio(), chave, _guarda(evento)))
        self._da_chave.setdefault(chave, collections.deque()).append(numero)
        demais = self._demais(self._esperando, conta)
        return [] if demais is None else [self._tira(demais)[2]]

    def _com_a_copia(self, evento):
        chave = _chave(evento)
        if chave in self._da_chave:
            self._tira(self._da_chave[chave][0])
        else:                       # another CPU, whose channel was read first
            n = self._adiantados[chave][1] if chave in self._adiantados else 0
            demais = self._demais(self._adiantados,
                                  self._adiantados.poe(chave, _uid(evento), (self._relogio(), n + 1)))
            if demais is not None:
                self._adiantados.tira(demais)
        if evento.type_id[:1] == b"C" and not int(evento.valor):
            return []               # a child with no new namespace: nothing to record
        return [evento]

    def soltar(self, tudo=False):
        """[event] whose copy did not come: the kernel refused the call, or the text could not be tied to it."""
        limite = self._relogio() - ESPERA_S
        for chave in self._adiantados.vencidas(lambda _c, x: tudo or x[0] < limite):
            self._adiantados.tira(chave)
        return [self._tira(numero)[2] for numero in sorted(
            self._esperando.vencidas(lambda _n, x: tudo or x[0] < limite))]
