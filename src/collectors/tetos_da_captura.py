# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/tetos_da_captura.py
# DESCRIPTION: [F-587] How much of each user one capture keeps in memory: processes, names
#              of files, addresses, names asked to the DNS and text of the command lines.
#
#              Until 2026-12-29 nothing limited it. One process opening different names
#              took the capture from 0.5 MB to 45 MB, and above the memory limit of the
#              service the kernel slows the agent down until the capture does not end.
#
# LIMITS:      Always per user, so nobody takes the room of another one: root has a part
#              of its own, twice the size, and all the common users together have
#              FATOR_DE_TODOS times the part of one, with a minimum for each. An address
#              of a user namespace (/etc/subuid) counts for the account that owns it.
#              A process or a name that matters for a detection has its own room, which
#              what is ordinary does not use up. What did not fit is counted: on the
#              process, and in the outcome of the capture.
#
# NOTES:       Compatible with Python 3.6. Read-only on the host.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import re

from src.core.temp_exec import argumentos_separados

KIB, MIB = 1024, 1024 * 1024
# Values of each list of one process.
MAX_POR_PROCESSO = 1000
MAX_POR_PROCESSO_DE_ROOT = 5000     # a backup or an indexer opens many files
# (entries, characters) of one common user in the whole capture, per kind of list.
POR_USUARIO = {"arquivos": (20000, 2 * MIB), "bibliotecas": (100000, 8 * MIB),
               "rede": (20000, 2 * MIB), "outros": (20000, 2 * MIB),
               "importantes": (2000, MIB), "descritores": (200000, None),
               "comandos": (None, 4 * MIB),
               # [F-895] Read in /proc/<pid>/cmdline and examined, which costs processor and not memory.
               "linhas": (16 * MIB, None), "argumentos": (60000, None)}
MAX_PROCESSOS = 4000
MAX_PROCESSOS_COM_SINAL = 1000
MAX_BIBLIOTECAS = 4096
MAX_DESCRITORES = 20000             # links of /proc/<pid>/fd read in one process
MAX_COMANDO = 32 * KIB
COMANDO_CURTO = KIB                 # when the user has already used the part of the command lines
LINHA_LIVRE = 4 * KIB               # read of every command line, without counting
PEDACO_DA_LINHA = 256 * KIB
ARGUMENTOS_LIVRES = 64              # examined of every command line, without counting
FATOR_DO_ROOT = 2
FATOR_DE_TODOS = 2
FRACAO_GARANTIDA = 20               # a common user always has 1/20 of the part of one user
MAX_IMPORTANTES = 200               # of one process, for names found by their ending

ESPECIE = {"open_files": "arquivos", "libs": "bibliotecas", "connections": "rede",
           "listening": "rede", "accepted": "rede", "dns_queries": "rede", "tls_sni": "rede",
           "network_drops_details": "rede"}

# Read by a detection or by the comparison with the credential files: these names are kept
# even when the process has already filled its list with other ones.
_NOME_IMPORTANTE = re.compile(
    r"/\.ssh/id_|^/etc/ssh/ssh_host_|/\.gnupg/|/\.local/share/keyrings/"
    r"|/(Login Data|logins\.json|key[34]\.db)$")

MOTIVO_PROCESSOS = "%s processos nao guardados, acima do limite por usuario (usuarios: %s)"
MOTIVO_NOMES = "%s registros nao guardados, acima do limite por processo ou por usuario (usuarios: %s)"
MOTIVO_COMANDOS = "%s linhas de comando guardadas so no comeco (usuarios: %s)"
MOTIVO_LINHAS = "linhas de comando examinadas so em parte em %s processos, acima do limite por usuario (usuarios: %s)"
MOTIVO_DESCRITORES = "descritores nao lidos em %s processos, acima do limite (usuarios: %s)"


def ler_faixas_de_usuario(caminhos=("/etc/subuid",), contas="/etc/passwd"):
    """[(first uid, last uid, owner uid)] of the ranges given to user namespaces."""
    uids, faixas = {}, []
    try:
        with open(contas, "r", errors="replace") as arq:
            for linha in arq:
                partes = linha.split(":")
                if len(partes) > 2 and partes[2].isdigit():
                    uids[partes[0]] = int(partes[2])
    except OSError:
        pass
    for caminho in caminhos:
        try:
            with open(caminho, "r", errors="replace") as arq:
                for linha in arq:
                    partes = linha.strip().split(":")
                    if len(partes) != 3 or not (partes[1].isdigit() and partes[2].isdigit()):
                        continue
                    dono = int(partes[0]) if partes[0].isdigit() else uids.get(partes[0])
                    if dono is not None and int(partes[2]) > 0:
                        faixas.append((int(partes[1]), int(partes[1]) + int(partes[2]) - 1, dono))
        except OSError:
            continue
    return faixas


class Tetos(object):
    """What this capture already keeps of each user. Used with the lock of the engine."""

    def __init__(self, faixas=None):
        self._faixas = ler_faixas_de_usuario() if faixas is None else faixas
        self._donos = {}
        self._usado = {}
        self._fora = {}
        self.linhas_em_parte = 0

    def dono(self, uid):
        """Account that answers for the uid; -1 when the process has none."""
        uid = -1 if uid is None else uid
        if uid not in self._donos:
            self._donos[uid] = next((d for a, b, d in self._faixas if a <= uid <= b), uid)
        return self._donos[uid]

    def _cabe(self, especie, uid, tamanho, limites):
        """Counts one entry of this size and returns True, or returns False without counting."""
        dono = self.dono(uid)
        partes = [((especie, dono), FATOR_DO_ROOT if dono == 0 else 1, 1)]
        if dono != 0:
            partes.append(((especie, "comuns"), FATOR_DE_TODOS, 1))
        gastos = [self._usado.setdefault(chave, [0, 0]) for chave, _f, _d in partes]

        def dentro(gasto, fator, divisor=1):
            return all(teto is None or g + mais <= teto * fator // divisor
                       for g, mais, teto in zip(gasto, (1, tamanho), limites))
        if not dentro(gastos[0], partes[0][1]):
            return False
        if dono != 0 and not dentro(gastos[1], FATOR_DE_TODOS) and not dentro(gastos[0], 1, FRACAO_GARANTIDA):
            return False
        for gasto in gastos:
            gasto[0] += 1
            gasto[1] += tamanho
        return True

    def cabe(self, especie, uid, tamanho=0, quantos=None, total=None):
        """Same rule for a limit of a detection module: entries and bytes of one user, None for no limit."""
        return self._cabe(especie, uid, tamanho, (quantos, total))

    def _contar_fora(self, motivo, uid, quantos=1):
        self._fora.setdefault(motivo, {}).setdefault(self.dono(uid), [0])[0] += quantos

    def processo(self, pid, uid, com_sinal=False):
        """
        Whether a new process enters the tree.

        com_sinal: the event, or the command, matters for a detection. It has a room of its
        own when the ordinary one is over. A function is called only then.
        """
        if self._cabe("processos", uid, 0, (MAX_PROCESSOS, None)):
            return True
        if (com_sinal() if callable(com_sinal) else com_sinal) and self._cabe("processos com sinal", uid, 0, (MAX_PROCESSOS_COM_SINAL, None)):
            return True
        vistos = self._fora.setdefault(MOTIVO_PROCESSOS, {}).setdefault(self.dono(uid), set())
        vistos.add(pid)
        return False

    def guardar(self, node, campo, valor, repetir=False):
        """
        Adds the value to the list, or set, of the process when it is new and fits.

        The values that did not fit are counted in node.cut_counts, by list. They are not
        kept, so the same value seen again is counted again.

        repetir: the list keeps equal values, because the report counts them.
        """
        lista = getattr(node, campo)
        if not repetir and valor in lista:
            return True
        teto = (MAX_BIBLIOTECAS if campo == "libs" else
                MAX_POR_PROCESSO_DE_ROOT if self.dono(node.uid) == 0 else MAX_POR_PROCESSO)
        especie = ESPECIE.get(campo, "outros")
        cabe = len(lista) < teto and self._cabe(especie, node.uid, len(valor), POR_USUARIO[especie])
        if not cabe and campo == "open_files":
            cabe = self._importante(node, valor)
        if not cabe:
            node.cut_counts[campo] = node.cut_counts.get(campo, 0) + 1
            self._contar_fora(MOTIVO_NOMES, node.uid)
            return False
        if isinstance(lista, set):
            lista.add(valor)
        else:
            lista.append(valor)
        return True

    def _importante(self, node, nome):
        """Room for a name of a credential file, after the ordinary room is over."""
        from src.collectors.process_security import ARQUIVOS_DE_CREDENCIAL
        if nome in ARQUIVOS_DE_CREDENCIAL:
            return True
        if not _NOME_IMPORTANTE.search(nome) or node._importantes >= MAX_IMPORTANTES:
            return False
        if not self._cabe("importantes", node.uid, len(nome), POR_USUARIO["importantes"]):
            return False
        node._importantes += 1
        return True

    def _parte(self, especie, uid, quantos):
        """How many of these entries fit in what is left to the user, already counted."""
        dono = self.dono(uid)
        teto = POR_USUARIO[especie][0]
        proprio = self._usado.setdefault((especie, dono), [0, 0])
        resta = teto * (FATOR_DO_ROOT if dono == 0 else 1) - proprio[0]
        if dono != 0:
            todos = self._usado.setdefault((especie, "comuns"), [0, 0])
            resta = min(resta, max(teto * FATOR_DE_TODOS - todos[0], teto // FRACAO_GARANTIDA - proprio[0]))
        lidos = max(0, min(quantos, resta))
        proprio[0] += lidos
        if dono != 0:
            todos[0] += lidos
        return lidos

    def _devolver(self, especie, uid, quantos):
        dono = self.dono(uid)
        for chave in [(especie, dono)] + ([(especie, "comuns")] if dono != 0 else []):
            self._usado[chave][0] -= quantos

    def descritores(self, uid, quantos):
        """How many of these descriptors of a process may be read."""
        lidos = self._parte("descritores", uid, min(quantos, MAX_DESCRITORES))
        if lidos < quantos:
            self._contar_fora(MOTIVO_DESCRITORES, uid)
        return lidos

    def linha_de_comando(self, pid, uid, arq):
        """
        [F-895] (bytes read of /proc/<pid>/cmdline, [program, argument, ...], read to the end, all examined).

        The line of a process may have 2 MB and hundreds of thousands of arguments, and any user
        starts as many as it wants: above the part of the user, only the beginning is examined.
        """
        bruto = arq.read(LINHA_LIVRE)
        pedacos, lida = [bruto], len(bruto) < LINHA_LIVRE
        while not lida:
            cabe = self._parte("linhas", uid, PEDACO_DA_LINHA)
            if not cabe:
                break
            pedacos.append(arq.read(cabe))
            self._devolver("linhas", uid, cabe - len(pedacos[-1]))
            lida = len(pedacos[-1]) < cabe
        bruto = b"".join(pedacos)
        quantos = bruto.count(b"\0") + (0 if bruto.endswith(b"\0") else 1)     # each one ends with it (F-907)
        cabe = max(ARGUMENTOS_LIVRES, self._parte("argumentos", uid, quantos)) if quantos > ARGUMENTOS_LIVRES else quantos
        if not lida or cabe < quantos:
            self.linhas_em_parte += 1
            self._fora.setdefault(MOTIVO_LINHAS, {}).setdefault(self.dono(uid), set()).add(pid)
        return bruto, argumentos_separados(bruto, cabe), lida, lida and cabe >= quantos

    def comando(self, uid, texto, lida=True):
        """
        (text to keep, {} or {"tamanho", "sha256"} of the whole text when it was cut).

        The argument of a program may have 2 MB, and each process carries its own.
        lida: False when the text is only the beginning of the line, whose size is not known: 0 and "".
        """
        curto = texto[:MAX_COMANDO]
        if len(curto) > COMANDO_CURTO and not self._cabe("comandos", uid, len(curto), POR_USUARIO["comandos"]):
            curto = texto[:COMANDO_CURTO]
        if lida and len(curto) == len(texto):
            return texto, {}
        self._contar_fora(MOTIVO_COMANDOS, uid)
        if not lida:
            return curto, {"tamanho": 0, "sha256": ""}
        return curto, {"tamanho": len(texto),
                       "sha256": hashlib.sha256(texto.encode("utf-8", "surrogateescape")).hexdigest()}

    def limites(self):
        """[(template, parts)] of what was left out, for the outcome of the capture."""
        saida = []
        for motivo in (MOTIVO_PROCESSOS, MOTIVO_NOMES, MOTIVO_COMANDOS, MOTIVO_LINHAS, MOTIVO_DESCRITORES):
            por_dono = dict((d, len(v) if isinstance(v, set) else v[0])
                            for d, v in self._fora.get(motivo, {}).items())
            if por_dono:
                maiores = sorted(por_dono, key=lambda d: (-por_dono[d], d))
                nomes = ", ".join("uid %d: %d" % (d, por_dono[d]) for d in maiores[:5])
                saida.append((motivo, [sum(por_dono.values()), nomes + (", ..." if len(maiores) > 5 else "")]))
        return saida
