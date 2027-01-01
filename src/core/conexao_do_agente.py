# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/conexao_do_agente.py
# DESCRIPTION: [F-589] Opens the connection of the agent to the server, with a second way in
#              when the places of this address are taken.
#
# WHY:         The server accepts 64 connections from one address. A common user of the
#              host can hold the 64, and then the captures of the same host do not go out.
#              The server keeps places apart for connections that leave from a port below
#              1024, which only root can use: refused at the start of the connection, the
#              agent tries once more from one of these ports.
#
# NOTES:       Standard library only. Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import errno
import http.client
import logging
import random
import ssl
import urllib.error
import urllib.request

LOG = logging.getLogger("Outbox")

# Range that rresvport(3) and bindresvport(3) use: no well-known service listens below it.
PORTAS_DE_ROOT = (600, 1023)
TENTATIVAS = 12

_RECUSADA = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLEOFError,
             ssl.SSLZeroReturnError, http.client.RemoteDisconnected)


def portas_com_dono(servicos="/etc/services", reservadas="/etc/bindresvport.blacklist"):
    """Ports of the range that belong to a service, listed on this host."""
    donas = set()
    for caminho, coluna in ((servicos, 1), (reservadas, 0)):
        try:
            with open(caminho, "r", errors="replace") as arq:
                for linha in arq:
                    partes = linha.split("#")[0].split()
                    if len(partes) > coluna and partes[coluna].split("/")[0].isdigit():
                        donas.add(int(partes[coluna].split("/")[0]))
        except OSError:
            continue
    return donas


class _ConexaoDeRoot(http.client.HTTPSConnection):
    """HTTPS connection that leaves from a port below 1024."""

    def connect(self):
        donas = portas_com_dono()
        livres = [p for p in range(PORTAS_DE_ROOT[0], PORTAS_DE_ROOT[1] + 1) if p not in donas]
        erro = OSError("no free port below 1024")
        for porta in random.sample(livres, min(TENTATIVAS, len(livres))):
            self.source_address = ("", porta)
            try:
                return http.client.HTTPSConnection.connect(self)
            except OSError as exc:
                erro = exc
                if exc.errno not in (errno.EADDRINUSE, errno.EADDRNOTAVAIL):
                    raise
        raise erro


class _PelaPortaDeRoot(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_ConexaoDeRoot, req, context=self._context)


def _recusada_na_porta(exc):
    """Whether the server closed the connection at its start."""
    causa = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    # OSError(0, "Error"): what Python with OpenSSL 1.1 says when the other side leaves in the handshake.
    return isinstance(causa, _RECUSADA) or (type(causa) is OSError and causa.errno == 0)


def abrir(pedido, contexto, espera):
    """
    urlopen, with the second attempt described above. The error is always that of the
    first one: without the privilege for the port, nothing changes.
    """
    try:
        return urllib.request.urlopen(pedido, context=contexto, timeout=espera)
    except urllib.error.HTTPError:
        raise
    except (urllib.error.URLError, OSError) as exc:
        if not _recusada_na_porta(exc):
            raise
        try:
            resposta = urllib.request.build_opener(_PelaPortaDeRoot(context=contexto)).open(pedido, timeout=espera)
        except urllib.error.HTTPError:
            raise
        except (urllib.error.URLError, OSError) as outro:
            LOG.debug("[OUTBOX] Second attempt, from a port below 1024, also failed: %s", outro)
            raise exc
        LOG.warning("[OUTBOX] The server refused the connection (%s) and accepted it from a port below 1024: "
                    "the places of this address on the server are taken", exc)
        return resposta
