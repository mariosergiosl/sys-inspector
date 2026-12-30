# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE:        src/core/nome_tls.py
# DESCRIPTION: Joins the pieces of a TLS ClientHello, by connection, until the name of
#              the server can be read (F-701). A program that sends it in two writes, or
#              with a large key before the name, had no name in the capture.
# AUTHOR:      Mario Luz
# NOTES:       Compatible with Python 3.6. The probe sends the pieces with their place in
#              the connection, up to TRECHO_TLS bytes in all.
# ==============================================================================
"""Pieces of the ClientHello of each connection, joined up to the name."""
import time
from collections import OrderedDict

from src.core.eventfmt import nome_sni, TRECHO_TLS

ESPERA_S = 10.0             # a connection without the rest of the pieces is forgotten
POR_USUARIO = 64            # connections waiting for a piece, of one common user
DE_COMUNS = 768             # of all of them together
DE_ROOT = 256
MAX_FEITAS = 4096           # connections whose name was read: their other pieces are not kept
_HANDSHAKE = 0x16


class NomesTls(object):
    """
    One entry for each connection that still has no name.

    A user above the limit loses its own oldest connection, never the one of another. What is
    left out for that is counted in deixados, by user.
    """

    def __init__(self, relogio=time.time):
        self._relogio = relogio
        self._pendentes = OrderedDict()      # connection -> [uid, when, {place: bytes}]
        self._feitas = OrderedDict()
        self._por_usuario = {}
        self.deixados = {}

    def _tira(self, chave):
        uid = self._pendentes.pop(chave)[0]
        self._por_usuario[uid] -= 1
        if not self._por_usuario[uid]:
            del self._por_usuario[uid]

    def _abre_lugar(self, uid):
        """Takes out the oldest connection of who is above the limit."""
        meus = self._por_usuario.get(uid, 0)
        if uid == 0:
            quem = 0 if meus >= DE_ROOT else None
        elif meus >= POR_USUARIO:
            quem = uid
        elif len(self._pendentes) - self._por_usuario.get(0, 0) >= DE_COMUNS:
            quem = max((n, u) for u, n in self._por_usuario.items() if u)[1]
        else:
            return
        if quem is not None:
            self._tira(next(c for c, item in self._pendentes.items() if item[0] == quem))
            self.deixados[quem] = self.deixados.get(quem, 0) + 1

    def receber(self, chave, uid, posicao, trecho):
        """The name of the server, when this piece completes it; None otherwise."""
        agora = self._relogio()
        while self._pendentes:
            antiga = next(iter(self._pendentes))
            if 0 <= agora - self._pendentes[antiga][1] < ESPERA_S:
                break
            self._tira(antiga)
        if posicao == 0:
            self._feitas.pop(chave, None)
            if not trecho or bytearray(trecho)[0] != _HANDSHAKE:
                return None
            if chave in self._pendentes and 0 in self._pendentes[chave][2]:
                self._tira(chave)            # the address was used again, by another connection
        elif chave in self._feitas:
            return None
        if chave not in self._pendentes:
            self._abre_lugar(uid)
            self._pendentes[chave] = [uid, agora, {}]
            self._por_usuario[uid] = self._por_usuario.get(uid, 0) + 1
        pedacos = self._pendentes[chave][2]
        pedacos[posicao] = trecho
        junto = b""
        while len(junto) in pedacos and pedacos[len(junto)]:
            junto += pedacos[len(junto)]
        nome = nome_sni(junto[:TRECHO_TLS])
        if nome or len(junto) >= TRECHO_TLS:
            self._tira(chave)
            self._feitas[chave] = True
            while len(self._feitas) > MAX_FEITAS:
                self._feitas.popitem(last=False)
        return nome
