# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/limites_de_conexao.py
# DESCRIPTION: How long a connection may take to send what it said it would send,
#              and how many connections the server keeps at the same time.
#
# WHY:         Until 2026-12-29 only the headers had a time limit, and only between
#              two reads. 1,020 connections with an incomplete body, with no password
#              and no token, used every file descriptor of the process, and no agent
#              could deliver.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import logging
import socket
import threading
import time

LOG = logging.getLogger("ServerCtrl")

# Seconds a body may take besides the time its own bytes pay for, at the minimum
# rate: a large capture on a narrow link goes on for as long as it keeps coming,
# and a body that stopped is dropped.
FOLGA_DO_FORMULARIO = 10
FOLGA_DA_CAPTURA = 30
TAXA_MINIMA = 1024              # bytes per second
# Seconds an answer may stay without the client taking anything of it.
LIMITE_SEM_PROGRESSO = 60

# Simultaneous connections of each port, and of each address on it. 0: no limit.
MAXIMO_DE_CONEXOES = 512
MAXIMO_POR_ENDERECO = 64
# [F-589] Places above these two, only for a connection that leaves from a port below 1024,
# which on the host of an agent only root can use: a common user holding the 64 of the
# address no longer keeps the captures of that host from arriving.
RESERVA_DE_CONEXOES = 128
RESERVA_POR_ENDERECO = 16
PRIMEIRA_PORTA_COMUM = 1024
# The refusals go to the log once per this number of seconds, with their count.
INTERVALO_DO_AVISO = 60


class LeituraComPrazo(io.RawIOBase):
    """
    Reading side of a connection with a deadline for the whole phase, not for each
    read: a client that sends one byte at a time does not extend it.
    """

    def __init__(self, conexao, limite):
        super(LeituraComPrazo, self).__init__()
        self._conexao = conexao
        self._lidos = 0
        self._taxa = 0
        self.esgotado = False
        self._limite = limite
        self._inicio = time.monotonic()

    def fase(self, limite, taxa=0):
        """
        Starts a phase of the request.

        PARAMETER limite: seconds for the whole phase; None for no limit.
        PARAMETER taxa: bytes per second; each byte received extends the deadline by
            1/taxa second.
        """
        self._inicio, self._lidos, self._limite, self._taxa = time.monotonic(), 0, limite, taxa

    def _resta(self):
        prazo = self._inicio + self._limite + (float(self._lidos) / self._taxa if self._taxa else 0)
        return prazo - time.monotonic()

    def readable(self):
        return True

    def readinto(self, destino):
        if self._limite is None:
            n = self._conexao.recv_into(destino)
        else:
            resta = self._resta()
            if resta <= 0:
                self.esgotado = True
                raise socket.timeout("the request took too long to arrive")
            anterior = self._conexao.gettimeout()
            self._conexao.settimeout(resta)
            try:
                n = self._conexao.recv_into(destino)
            except socket.timeout:
                self.esgotado = True
                raise
            finally:
                self._conexao.settimeout(anterior)
        self._lidos += n
        return n


class Vagas(object):
    """Count of the open connections, in total and by address."""

    def __init__(self, total=MAXIMO_DE_CONEXOES, por_endereco=MAXIMO_POR_ENDERECO):
        self.total = total
        self.por_endereco = por_endereco
        self._trava = threading.Lock()
        self._abertas = {}
        self._n = 0
        self._recusadas = 0
        self._avisado_em = None

    def ocupar(self, endereco, porta=PRIMEIRA_PORTA_COMUM):
        """
        True when the connection fits; the caller frees it with liberar.

        PARAMETER porta: the port the connection comes from.
        """
        de_root = 0 < porta < PRIMEIRA_PORTA_COMUM
        total = self.total and self.total + (RESERVA_DE_CONEXOES if de_root else 0)
        por_endereco = self.por_endereco and self.por_endereco + (RESERVA_POR_ENDERECO if de_root else 0)
        with self._trava:
            deste = self._abertas.get(endereco, 0)
            if (total and self._n >= total) or (por_endereco and deste >= por_endereco):
                self._recusadas += 1
                agora = time.monotonic()
                if self._avisado_em is None or agora - self._avisado_em >= INTERVALO_DO_AVISO:
                    LOG.warning("[HTTPS] %d connection(s) refused since the last notice; %d open, "
                                "%d of them from %s (limits: %d in total, %d per address)",
                                self._recusadas, self._n, deste, endereco, self.total,
                                self.por_endereco)
                    self._recusadas, self._avisado_em = 0, agora
                return False
            self._abertas[endereco] = deste + 1
            self._n += 1
            return True

    def liberar(self, endereco):
        with self._trava:
            self._n -= 1
            resta = self._abertas.get(endereco, 0) - 1
            if resta > 0:
                self._abertas[endereco] = resta
            else:
                self._abertas.pop(endereco, None)


def vagas_da_config(rede):
    """Limits of the network section; an unusable value keeps the default, with a line in the log."""
    def _numero(chave, padrao):
        valor = (rede or {}).get(chave)
        if valor is None or valor == "":
            return padrao
        try:
            numero = int(valor)
            if numero < 0:
                raise ValueError(valor)
            return numero
        except (TypeError, ValueError):
            LOG.warning("[CONFIG] network.%s invalid (%r): using %d", chave, valor, padrao)
            return padrao
    return Vagas(_numero("max_connections", MAXIMO_DE_CONEXOES),
                 _numero("max_connections_per_address", MAXIMO_POR_ENDERECO))
