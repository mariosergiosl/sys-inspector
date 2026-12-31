# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/execucoes.py
# DESCRIPTION: Joins each program the kernel executed with the request that asked for it (F-612).
#
#              Two probes see an execution. The one at the entry of execve has the arguments, and
#              does not know whether the kernel will accept the request. The one at the
#              sched_process_exec tracepoint fires only when the program was replaced, and has no
#              arguments. Until 2026-12-29 the entry alone became "program executed": the request
#              for a file that does not exist replaced the command line of the process and gave a
#              finding about a program that never ran.
#
#              The two come through different channels, in any order. What ties them is the
#              process, the clock of the kernel and the path. A request that no execution
#              answers is an attempt: counted and listed as such, and nothing else.
#
# NOTES:       Compatible with Python 3.6. Pure Python: no bcc import here.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import os

ESPERA_NS = 10 * 10 ** 9        # a request older than this without an execution was refused
MAX_PEDIDOS = 4096              # waiting, of every user together
MAX_POR_PROCESSO = 32           # waiting, of one process (a shell looks for a program in each folder of PATH)
TAMANHO_DO_CAMINHO = 255        # text the probe copies

Pedido = collections.namedtuple("Pedido", "pid uid quando arquivo args via_descritor descritor")


def _mesmo_programa(pedido, arquivo):
    """
    True when the request may be the one of this execution.

    The kernel copies the path of the request, so the two texts are equal. They differ only for
    execveat ("/dev/fd/N" or "/dev/fd/N/path") and when the probe could not read the memory of
    the process or cut the text.
    """
    if pedido.via_descritor and arquivo.startswith("/dev/fd/"):
        return not pedido.arquivo or arquivo.endswith("/" + pedido.arquivo[:200].lstrip("/")) \
            or len(pedido.arquivo) >= 200
    return pedido.arquivo == arquivo or not pedido.arquivo \
        or (len(arquivo) >= TAMANHO_DO_CAMINHO and pedido.arquivo[:200] == arquivo[:200])


class Execucoes(object):
    """
    Requests and executions waiting for each other. Used under the lock of the engine.

    PARAMETER dono: function that gives the account of a uid, so the uids of a user namespace
              count for who created it.
    """

    def __init__(self, maximo=MAX_PEDIDOS, dono=None):
        self.maximo = int(maximo)
        self._dono = dono or (lambda uid: uid)
        self._pedidos = collections.OrderedDict()       # {pid: [Pedido, oldest first]}
        self._feitas = collections.OrderedDict()        # {pid: (instant, path, function, uid)}
        self._por_dono = {}                             # {account: requests waiting}
        self._feitas_por = {}                           # {account: executions waiting}
        self._recusados = []
        self.perdidos = 0                               # requests dropped above the ceiling
        self.sem_pedido = 0                             # executions whose request did not arrive: no arguments
        self.sem_resposta = 0                           # it is not known whether they were executed
        self._duvida = -1

    def duvida(self, agora):
        """An execution may have been lost until now: the requests that wait are not attempts."""
        self._duvida = agora

    def pedido(self, pedido):
        """A request arrived: completes the execution that waits for it, or waits."""
        feita = self._feitas.get(pedido.pid)
        if feita is not None and pedido.quando <= feita[0] and _mesmo_programa(pedido, feita[1]):
            self._tira_feita(pedido.pid)
            feita[2](pedido)
            return
        fila = self._pedidos.setdefault(pedido.pid, [])
        fila.append(pedido)
        self._conta(self._por_dono, pedido.uid, 1)
        if len(fila) > MAX_POR_PROCESSO:
            self._recusa(fila.pop(0))
        if sum(self._por_dono.values()) > self.maximo:
            self._descarta_um()

    def _tira_feita(self, pid, sem_pedido=False):
        """The execution stops waiting; sem_pedido: without its request, and counted (F-870)."""
        self._conta(self._feitas_por, self._feitas.pop(pid)[3], -1)
        self.sem_pedido += 1 if sem_pedido else 0

    def executou(self, pid, quando, arquivo, ao_completar, uid=0):
        """
        The kernel executed the program: ao_completar(Pedido) is called when its request is
        known, now or later. The earlier requests of the process were refused.
        """
        if pid in self._feitas:
            self._tira_feita(pid, True)
        fila = self._pedidos.pop(pid, [])
        certo = None
        for i, pedido in enumerate(fila):
            if pedido.quando <= quando and _mesmo_programa(pedido, arquivo):
                certo = i
        nome = os.path.basename(arquivo)
        depois = []
        for i, pedido in enumerate(fila):
            if i == certo:
                self._conta(self._por_dono, pedido.uid, -1)
            elif pedido.quando > quando:
                depois.append(pedido)
            elif certo is not None and os.path.basename(pedido.arquivo) == nome:
                self._conta(self._por_dono, pedido.uid, -1)     # the search in PATH that ended in this program
            else:
                self._recusa(pedido)
        if depois:
            self._pedidos[pid] = depois
        if certo is not None:
            ao_completar(fila[certo])
            return
        self._feitas[pid] = (quando, arquivo, ao_completar, uid)
        self._conta(self._feitas_por, uid, 1)
        if len(self._feitas) > self.maximo:
            dono = self._quem_tem_mais(self._feitas_por)
            antiga = next(p for p, f in self._feitas.items() if self._dono(f[3]) == dono)
            # Its request may still arrive, and would look like a refused one.
            self._duvida = max(self._duvida, self._feitas[antiga][0])
            self._tira_feita(antiga, True)

    def recusados(self, agora):
        """[Pedido] refused since the last call. PARAMETER agora: clock of the kernel, in nanoseconds."""
        for pid in list(self._pedidos):
            fila = self._pedidos[pid]
            while fila and agora - fila[0].quando > ESPERA_NS:
                self._recusa(fila.pop(0))
            if not fila:
                del self._pedidos[pid]
        for pid in [p for p, feita in self._feitas.items() if agora - feita[0] > ESPERA_NS]:
            self._tira_feita(pid, True)
        saida, self._recusados = self._recusados, []
        return saida

    def _conta(self, conta, uid, quanto):
        dono = self._dono(uid)
        conta[dono] = conta.get(dono, 0) + quanto
        if not conta[dono]:
            del conta[dono]

    @staticmethod
    def _quem_tem_mais(conta):
        """The user that holds the most; root only when it is alone."""
        return max((d for d in conta if d != 0), key=conta.get, default=0)

    def _recusa(self, pedido):
        self._conta(self._por_dono, pedido.uid, -1)
        if pedido.quando <= self._duvida:
            self.sem_resposta += 1
        else:
            self._recusados.append(pedido)

    def _descarta_um(self):
        """Above the ceiling, the oldest one of the user that holds the most; root only when it is alone."""
        dono = self._quem_tem_mais(self._por_dono)
        for pid, fila in self._pedidos.items():
            if fila and self._dono(fila[0].uid) == dono:
                self._conta(self._por_dono, fila.pop(0).uid, -1)
                if not fila:
                    del self._pedidos[pid]
                self.perdidos += 1
                return
