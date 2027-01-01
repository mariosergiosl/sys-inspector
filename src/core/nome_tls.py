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
from collections import namedtuple, OrderedDict

from src.core.eventfmt import nome_sni, TRECHO_TLS

ESPERA_S = 10.0             # a connection without the rest of the pieces is forgotten
POR_USUARIO = 64            # connections waiting for a piece, of one common user
DE_COMUNS = 768             # of all of them together
DE_ROOT = 256
MAX_FEITAS = 4096           # connections already looked at: their other pieces are not kept
_HANDSHAKE = 0x16
Quem = namedtuple("Quem", "pid inicio uid comm")   # process of a connection, for a name read later


class _Juntada(object):
    """
    Pieces of one connection, each byte looked at once (F-808).

    The name is looked for when the message is complete, at the limit of bytes, or when the
    connection is forgotten: a program that sends one byte at a time costs the same for each.
    """

    def __init__(self, uid, quando, quem=None):
        self.uid, self.quando, self.quem = uid, quando, quem
        self.junto = bytearray()        # from the beginning of the connection, without gaps
        self._soltos = {}               # place -> bytes that arrived before the ones in front
        self._bytes_soltos = 0
        self._cabecalho = 0             # place of the header of the next TLS record
        self._mensagem = bytearray()    # type and size of the handshake message
        self._lidos = 0                 # bytes of the message in the records already seen

    def por(self, posicao, trecho):
        """Puts the piece in its place; one that would go over the limit is left out."""
        if posicao > len(self.junto):
            if posicao not in self._soltos and self._bytes_soltos + len(trecho) <= TRECHO_TLS:
                self._soltos[posicao] = trecho
                self._bytes_soltos += len(trecho)
            return
        while trecho is not None:
            self.junto += trecho[len(self.junto) - posicao:]
            posicao = len(self.junto)
            trecho = self._soltos.pop(posicao, None)
            self._bytes_soltos -= len(trecho or b"")

    def acabou(self):
        """True when no other piece can change the answer."""
        if len(self.junto) >= TRECHO_TLS:
            return True
        while len(self.junto) >= self._cabecalho + 5:
            i = self._cabecalho
            if self.junto[i] != _HANDSHAKE:
                return True
            tamanho = (self.junto[i + 3] << 8) | self.junto[i + 4]
            falta = min(tamanho, 4 - len(self._mensagem))
            if len(self.junto) < i + 5 + falta:
                return False            # the header of the message is still to come
            self._mensagem += self.junto[i + 5:i + 5 + falta]
            if len(self._mensagem) == 4:
                total = 4 + (self._mensagem[1] << 16 | self._mensagem[2] << 8 | self._mensagem[3])
                if self._lidos + tamanho >= total:
                    return len(self.junto) >= i + 5 + total - self._lidos
            self._lidos += tamanho
            self._cabecalho = i + 5 + tamanho
        return False


class NomesTls(object):
    """
    One entry for each connection that still has no name.

    A user above the limit loses its own oldest connection, never the one of another. A connection
    forgotten before its message was complete (a piece was lost, or cut by the quota) is read
    once with what arrived: the name goes to colher(), and the one without a name is counted in
    deixados, by user. Pieces without the beginning of the connection are counted only above the
    limit: they are also what a program that does not speak TLS on port 443 gives.
    """

    def __init__(self, relogio=time.time, dono=None):
        self._relogio = relogio
        # [F-873] Account that answers for a uid: the ids of a range of /etc/subuid count for its user.
        self._dono = dono or (lambda uid: uid)
        self._pendentes = OrderedDict()      # connection -> _Juntada
        self._feitas = OrderedDict()
        self._por_usuario = {}
        self.deixados = {}
        self._achados = []                   # (Quem, name) of the connections forgotten

    def _tira(self, chave):
        uid = self._pendentes.pop(chave).uid
        self._por_usuario[uid] -= 1
        if not self._por_usuario[uid]:
            del self._por_usuario[uid]

    def _feita(self, chave):
        self._tira(chave)
        self._feitas[chave] = True
        while len(self._feitas) > MAX_FEITAS:
            self._feitas.popitem(last=False)

    def _esquece(self, chave, conta_sem_comeco=False):
        """The connection leaves without its last pieces: what arrived is read once."""
        juntada = self._pendentes[chave]
        self._feita(chave)
        nome = nome_sni(bytes(juntada.junto))
        if nome:
            self._achados.append((juntada.quem, nome))
        elif juntada.junto or conta_sem_comeco:
            self.deixados[juntada.uid] = self.deixados.get(juntada.uid, 0) + 1

    def sem_memoria(self, chave, uid):
        """[F-890] A piece the probe could not read: a connection without a name because of it is counted."""
        if chave not in self._feitas and chave not in self._pendentes:
            self.deixados[uid] = self.deixados.get(uid, 0) + 1

    def _esquece_antigas(self):
        agora = self._relogio()
        while self._pendentes:
            antiga = next(iter(self._pendentes))
            if 0 <= agora - self._pendentes[antiga].quando < ESPERA_S:
                break
            self._esquece(antiga)
        return agora

    def colher(self, fim=False, continua=True):
        """
        [(Quem, name)] of the connections that ended without their last pieces.

        PARAMETER fim: end of a window; a name that already arrived is not left for the next one.
        PARAMETER continua: False when no other piece will be read: the rest is forgotten too.
        """
        self._esquece_antigas()
        for chave in list(self._pendentes) if fim else ():
            if not continua or nome_sni(bytes(self._pendentes[chave].junto)):
                self._esquece(chave)
        achados, self._achados = self._achados, []
        return achados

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
            self._esquece(next(c for c, item in self._pendentes.items() if item.uid == quem), True)

    def receber(self, chave, uid, posicao, trecho, quem=None):
        """The name of the server, when this piece completes it; None otherwise."""
        agora = self._esquece_antigas()
        uid = self._dono(uid)
        if posicao == 0:
            if chave in self._pendentes and self._pendentes[chave].junto:
                self._esquece(chave)         # the address was used again, by another connection
            self._feitas.pop(chave, None)
            if not trecho or bytearray(trecho)[0] != _HANDSHAKE:
                return None
        elif chave in self._feitas:
            return None
        if chave not in self._pendentes:
            self._abre_lugar(uid)
            self._pendentes[chave] = _Juntada(uid, agora, quem)
            self._por_usuario[uid] = self._por_usuario.get(uid, 0) + 1
        juntada = self._pendentes[chave]
        juntada.por(posicao, trecho)
        if not juntada.acabou():
            return None
        self._feita(chave)
        return nome_sni(bytes(juntada.junto[:TRECHO_TLS]))
