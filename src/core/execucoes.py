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
import itertools
import os

ESPERA_NS = 10 * 10 ** 9        # a request older than this without an execution was refused
ESPERA_LEITURA_NS = 3 * 10 ** 9     # the arguments leave the kernel together with the execution
MAX_PEDIDOS = 4096              # waiting, of every user together
MAX_POR_PROCESSO = 32           # waiting, of one process (a shell looks for a program in each folder of PATH)
TAMANHO_DO_CAMINHO = 255        # text the probe copies

Pedido = collections.namedtuple("Pedido", "pid uid quando arquivo args via_descritor descritor falhas inicio")
Pedido.__new__.__defaults__ = (0, 0)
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


class Fila(object):
    """
    [F-896] Entries in order of arrival, apart for each account.

    The oldest entry of the account that holds the most is at hand: finding it does not go
    through the others, whatever their number.
    PARAMETER dono: function that gives the account of a uid.
    """

    def __init__(self, dono):
        self._dono = dono
        self._conta_de = {}         # {key: account}, as it was when the entry came in
        self._por_conta = {}        # {account: {key: entry}, oldest first}

    def __len__(self):
        return len(self._conta_de)

    def __contains__(self, chave):
        return chave in self._conta_de

    def __getitem__(self, chave):
        return self._por_conta[self._conta_de[chave]][chave]

    def poe(self, chave, uid, item):
        """A new entry; returns its account. The one that had the same key leaves."""
        if chave in self._conta_de:
            self.tira(chave)
        conta = self._conta_de[chave] = self._dono(uid)
        # OrderedDict, and not dict: the first of a dict whose beginning was removed takes a walk to find.
        self._por_conta.setdefault(conta, collections.OrderedDict())[chave] = item
        return conta

    def tira(self, chave):
        """The entry, which leaves."""
        conta = self._conta_de.pop(chave)
        dela = self._por_conta[conta]
        item = dela.pop(chave)
        if not dela:
            del self._por_conta[conta]
        return item

    def quantas(self, conta):
        """Entries of this account."""
        return len(self._por_conta.get(conta, ()))

    def a_mais_antiga(self, conta):
        """Key of the oldest entry of this account."""
        return next(iter(self._por_conta[conta]))

    def de_quem_tem_mais(self):
        """Key of the oldest entry of the common account that holds the most; of root only when it is alone."""
        return self.a_mais_antiga(max((c for c in self._por_conta if c != 0),
                                      key=lambda c: len(self._por_conta[c]), default=0))

    def vencidas(self, vencida):
        """[key] of the oldest entries of each account for which vencida(key, entry) is true."""
        saida = []
        for dela in self._por_conta.values():
            saida += [chave for chave, _item in itertools.takewhile(lambda x: vencida(*x), dela.items())]
        return saida


class Execucoes(object):
    """
    Requests and executions waiting for each other. Used under the lock of the engine.

    PARAMETER dono: function that gives the account of a uid, so the uids of a user namespace
              count for who created it.
    """

    def __init__(self, maximo=MAX_PEDIDOS, dono=None):
        self.maximo = int(maximo)
        self._dono = dono or (lambda uid: uid)
        self._numero = itertools.count()
        self._pedidos = {}                              # {pid: [(number, Pedido), oldest first]}
        self._feitas = {}                               # {pid: [(instant, path, function, uid, number), oldest first]}
        self._por_dono = Fila(self._dono)               # {number: (pid, Pedido)}: the same requests
        self._feitas_por = Fila(self._dono)             # {number: (pid, execution)}: the same executions
        self._sem_leitura = Fila(self._dono)            # {(pid, instant): [function, request arrived]}
        self._leituras = Fila(self._dono)               # {(pid, instant): Leitura}: arrived before the execution
        self._recusados = []
        self.perdidos = 0                               # requests dropped above the ceiling
        self.sem_pedido = 0                             # executions with no arguments: neither source arrived
        self.sem_resposta = 0                           # it is not known whether they were executed
        self._duvida_geral = self._duvida_dos_comuns = -1
        self._duvida_da_conta = {}
        self._duvida_do_processo = collections.OrderedDict()    # {pid: (instant, accounts)}, latest last

    def duvida(self, agora, uid=None, comuns=False):
        """
        An execution may have been lost until now: the requests that wait are not attempts.

        PARAMETER uid: the user whose executions were lost; None when it is not known.
        PARAMETER comuns: only executions of common users: the ones of root have a channel of their own.
        """
        if uid is not None:
            conta = self._dono(uid)
            self._duvida_da_conta[conta] = max(self._duvida_da_conta.get(conta, -1), agora)
        elif comuns:
            self._duvida_dos_comuns = max(self._duvida_dos_comuns, agora)
        else:
            self._duvida_geral = max(self._duvida_geral, agora)

    def _em_duvida(self, pedido):
        """[F-897] Whether an execution that would answer this request may have been lost."""
        conta = self._dono(pedido.uid)
        return pedido.quando <= max(self._duvida_geral, self._duvida_dos_comuns if conta else -1,
                                    self._duvida_da_conta.get(conta, -1),
                                    self._duvida_do_processo.get(pedido.pid, (-1,))[0])

    def pedido(self, pedido):
        """A request arrived: completes the execution that waits for it, or waits."""
        for feita in self._feitas.get(pedido.pid, ()):
            if pedido.quando <= feita[0] and _mesmo_programa(pedido, feita[1]):
                self._tira_feita(pedido.pid, feita)
                self._chegou_o_pedido(pedido.pid, feita[0])
                feita[2](pedido)
                return
        numero = next(self._numero)
        fila = self._pedidos.setdefault(pedido.pid, [])
        fila.append((numero, pedido))
        self._por_dono.poe(numero, pedido.uid, (pedido.pid, pedido))
        if len(fila) > MAX_POR_PROCESSO:
            self._recusa(self._tira_pedido(fila[0][0]))
        if len(self._por_dono) > self.maximo:
            self._tira_pedido(self._por_dono.de_quem_tem_mais())
            self.perdidos += 1

    def _tira_pedido(self, numero):
        """The request stops waiting; returns it."""
        pid, pedido = self._por_dono.tira(numero)
        fila = self._pedidos[pid]
        fila.remove((numero, pedido))
        if not fila:
            del self._pedidos[pid]
        return pedido

    def _tira_feita(self, pid, feita):
        """The execution stops waiting for its request."""
        self._feitas[pid].remove(feita)
        if not self._feitas[pid]:
            del self._feitas[pid]
        self._feitas_por.tira(feita[4])

    def _chegou_o_pedido(self, pid, quando):
        if (pid, quando) in self._sem_leitura:
            self._sem_leitura[(pid, quando)][1] = True

    def _tira_sem_leitura(self, chave):
        """The arguments of this execution will not come; without its request either, it is counted (F-870)."""
        self.sem_pedido += 0 if self._sem_leitura.tira(chave)[1] else 1

    def leitura(self, leitura):
        """[F-889] The arguments read from the memory of the program: exactly the ones of one execution."""
        chave = (leitura.pid, leitura.quando)
        if chave in self._sem_leitura:
            self._sem_leitura.tira(chave)[0](leitura)
            return
        self._leituras.poe(chave, leitura.uid, leitura)
        if len(self._leituras) > self.maximo:
            self._leituras.tira(self._leituras.de_quem_tem_mais())

    def _espera_leitura(self, pid, quando, uid, ao_ler):
        chave = (pid, quando)
        ler = ao_ler or (lambda _leitura: None)
        if chave in self._leituras:
            ler(self._leituras.tira(chave))
            return
        self._sem_leitura.poe(chave, uid, [ler, False])
        if len(self._sem_leitura) > self.maximo:
            self._tira_sem_leitura(self._sem_leitura.de_quem_tem_mais())

    def executou(self, pid, quando, arquivo, ao_completar, uid=0, ao_ler=None):
        """
        The kernel executed the program: ao_completar(Pedido) is called when its request is
        known, and ao_ler(Leitura) when its arguments are, now or later. The earlier requests of
        the process were refused.
        """
        self._espera_leitura(pid, quando, uid, ao_ler)
        fila = [x for x in self._pedidos.get(pid, ()) if x[1].quando <= quando]
        certo = None
        for numero, pedido in fila:
            if _mesmo_programa(pedido, arquivo):
                certo = numero
        nome, completo = os.path.basename(arquivo), None
        for numero, pedido in fila:
            self._tira_pedido(numero)
            if numero == certo:
                completo = pedido
            # Of the same name: the search in PATH that ended in this program.
            elif certo is None or os.path.basename(pedido.arquivo) != nome:
                self._recusa(pedido)
        if completo is not None:
            self._chegou_o_pedido(pid, quando)
            ao_completar(completo)
            return
        # A script and its interpreter are two executions in a row, read before the two requests.
        feita = (quando, arquivo, ao_completar, uid, next(self._numero))
        self._feitas.setdefault(pid, []).append(feita)
        self._feitas_por.poe(feita[4], uid, (pid, feita))
        if len(self._feitas[pid]) > MAX_POR_PROCESSO:
            self._desiste(pid, self._feitas[pid][0])
        if len(self._feitas_por) > self.maximo:
            self._desiste(*self._feitas_por[self._feitas_por.de_quem_tem_mais()])

    def _desiste(self, pid, feita):
        """[F-897] The request of this execution may still arrive, and would look like a refused one of this process."""
        quando, contas = self._duvida_do_processo.pop(pid, (-1, frozenset()))
        self._duvida_do_processo[pid] = (max(quando, feita[0]), contas | frozenset((self._dono(feita[3]),)))
        if len(self._duvida_do_processo) > self.maximo:
            _pid, (quando, contas) = self._duvida_do_processo.popitem(last=False)
            for conta in contas:                        # [F-906] the ones of the process that leaves
                self._duvida_da_conta[conta] = max(self._duvida_da_conta.get(conta, -1), quando)
        self._tira_feita(pid, feita)

    def recusados(self, agora):
        """[Pedido] refused since the last call. PARAMETER agora: clock of the kernel, in nanoseconds."""
        for numero in self._por_dono.vencidas(lambda _n, x: agora - x[1].quando > ESPERA_NS):
            self._recusa(self._tira_pedido(numero))
        for numero in self._feitas_por.vencidas(lambda _n, x: agora - x[1][0] > ESPERA_NS):
            self._tira_feita(*self._feitas_por[numero])
        for chave in self._sem_leitura.vencidas(lambda chave, _x: agora - chave[1] > ESPERA_LEITURA_NS):
            self._tira_sem_leitura(chave)
        for chave in self._leituras.vencidas(lambda chave, _x: agora - chave[1] > ESPERA_LEITURA_NS):
            self._leituras.tira(chave)
        while self._duvida_do_processo and agora - next(iter(self._duvida_do_processo.values()))[0] > 2 * ESPERA_NS:
            self._duvida_do_processo.popitem(last=False)
        for conta in [c for c, quando in self._duvida_da_conta.items() if agora - quando > 2 * ESPERA_NS]:
            del self._duvida_da_conta[conta]
        saida, self._recusados = self._recusados, []
        return saida

    def _recusa(self, pedido):
        if self._em_duvida(pedido):
            self.sem_resposta += 1
        else:
            self._recusados.append(pedido)
