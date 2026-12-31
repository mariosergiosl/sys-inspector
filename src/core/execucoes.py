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
#              The arguments of a program executed are read from its own memory, where the kernel
#              has just written them (F-889): the entry of execve cannot read a text whose page is
#              not in memory, and any program can put it there. The ones of the request serve when
#              the first did not come.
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

Pedido = collections.namedtuple("Pedido", "pid uid quando arquivo args via_descritor descritor falhas")
Pedido.__new__.__defaults__ = (0,)
# Arguments of an execution: args is a list of bytes; via and falhas as in eventfmt.
Leitura = collections.namedtuple("Leitura", "pid uid quando args mais falhas via")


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
        self._feitas = collections.OrderedDict()        # {pid: [(instant, path, function, uid), oldest first]}
        self._sem_leitura = collections.OrderedDict()   # {(pid, instant): [function, uid, request arrived]}
        self._leituras = collections.OrderedDict()      # {(pid, instant): Leitura}: arrived before the execution
        self._por_dono = {}                             # {account: requests waiting}
        self._feitas_por = {}                           # {account: executions waiting}
        self._recusados = []
        self.perdidos = 0                               # requests dropped above the ceiling
        self.sem_pedido = 0                             # executions with no arguments: neither source arrived
        self.sem_resposta = 0                           # it is not known whether they were executed
        self._duvida = -1

    def duvida(self, agora):
        """An execution may have been lost until now: the requests that wait are not attempts."""
        self._duvida = agora

    def pedido(self, pedido):
        """A request arrived: completes the execution that waits for it, or waits."""
        for feita in self._feitas.get(pedido.pid, ()):
            if pedido.quando <= feita[0] and _mesmo_programa(pedido, feita[1]):
                self._tira_feita(pedido.pid, feita)
                self._chegou_o_pedido(pedido.pid, feita[0])
                feita[2](pedido)
                return
        fila = self._pedidos.setdefault(pedido.pid, [])
        fila.append(pedido)
        self._conta(self._por_dono, pedido.uid, 1)
        if len(fila) > MAX_POR_PROCESSO:
            self._recusa(fila.pop(0))
        if sum(self._por_dono.values()) > self.maximo:
            self._descarta_um()

    def _tira_feita(self, pid, feita):
        """The execution stops waiting for its request."""
        self._feitas[pid].remove(feita)
        if not self._feitas[pid]:
            del self._feitas[pid]
        self._conta(self._feitas_por, feita[3], -1)

    def _chegou_o_pedido(self, pid, quando):
        if (pid, quando) in self._sem_leitura:
            self._sem_leitura[(pid, quando)][2] = True

    def _tira_sem_leitura(self, chave):
        """The arguments of this execution will not come; without its request either, it is counted (F-870)."""
        self.sem_pedido += 0 if self._sem_leitura.pop(chave)[2] else 1

    def leitura(self, leitura):
        """[F-889] The arguments read from the memory of the program: exactly the ones of one execution."""
        chave = (leitura.pid, leitura.quando)
        if chave in self._sem_leitura:
            self._sem_leitura.pop(chave)[0](leitura)
            return
        self._leituras[chave] = leitura
        if len(self._leituras) > self.maximo:
            del self._leituras[self._o_mais_antigo_de_quem_tem_mais(self._leituras, lambda x: x.uid)]

    def _o_mais_antigo_de_quem_tem_mais(self, fila, uid_de):
        por_dono = {}
        for item in fila.values():
            dono = self._dono(uid_de(item))
            por_dono[dono] = por_dono.get(dono, 0) + 1
        dono = self._quem_tem_mais(por_dono)
        return next(chave for chave, item in fila.items() if self._dono(uid_de(item)) == dono)

    def _espera_leitura(self, pid, quando, uid, ao_ler):
        chave = (pid, quando)
        ler = ao_ler or (lambda _leitura: None)
        if chave in self._leituras:
            ler(self._leituras.pop(chave))
            return
        self._sem_leitura[chave] = [ler, uid, False]
        if len(self._sem_leitura) > self.maximo:
            self._tira_sem_leitura(self._o_mais_antigo_de_quem_tem_mais(self._sem_leitura, lambda x: x[1]))

    def executou(self, pid, quando, arquivo, ao_completar, uid=0, ao_ler=None):
        """
        The kernel executed the program: ao_completar(Pedido) is called when its request is
        known, and ao_ler(Leitura) when its arguments are, now or later. The earlier requests of
        the process were refused.
        """
        self._espera_leitura(pid, quando, uid, ao_ler)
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
            self._chegou_o_pedido(pid, quando)
            ao_completar(fila[certo])
            return
        # A script and its interpreter are two executions in a row, read before the two requests.
        self._feitas.setdefault(pid, []).append((quando, arquivo, ao_completar, uid))
        self._conta(self._feitas_por, uid, 1)
        if len(self._feitas[pid]) > MAX_POR_PROCESSO:
            self._desiste(pid, self._feitas[pid][0])
        if sum(self._feitas_por.values()) > self.maximo:
            dono = self._quem_tem_mais(self._feitas_por)
            self._desiste(*next((p, f) for p, feitas in self._feitas.items() for f in feitas
                                if self._dono(f[3]) == dono))

    def _desiste(self, pid, feita):
        """The request of this execution may still arrive, and would look like a refused one."""
        self._duvida = max(self._duvida, feita[0])
        self._tira_feita(pid, feita)

    def recusados(self, agora):
        """[Pedido] refused since the last call. PARAMETER agora: clock of the kernel, in nanoseconds."""
        for pid in list(self._pedidos):
            fila = self._pedidos[pid]
            while fila and agora - fila[0].quando > ESPERA_NS:
                self._recusa(fila.pop(0))
            if not fila:
                del self._pedidos[pid]
        for pid, feita in [(p, f) for p, feitas in self._feitas.items() for f in feitas if agora - f[0] > ESPERA_NS]:
            self._tira_feita(pid, feita)
        for chave in [c for c in self._sem_leitura if agora - c[1] > ESPERA_NS]:
            self._tira_sem_leitura(chave)
        for chave in [c for c in self._leituras if agora - c[1] > ESPERA_NS]:
            del self._leituras[chave]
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
