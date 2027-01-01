# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/engine.py
# USAGE: python3 -m src.core.engine [OPTIONS]
# DESCRIPTION: Core collector engine for Sys-Inspector.
#              Handles eBPF lifecycle, event processing (Exec, I/O, Net, Drops),
#              and data aggregation.
#
#              NOTES:
#              - Non-blocking threading (start/stop) for the Manager.
#              - Event handling for the E, O, N, R, W and D channels.
#              - The probe engine (CO-RE or BCC) comes from src/probes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
# import sys
import time
import re
import socket
import struct
import traceback
import threading

# Internal Modules
from src.utils.config_loader import load_config
# [C-025, D-051] The probe engine (CO-RE or BCC) sits behind an
# interface; the engine never calls BCC directly and does not import it (AUD-109).
from src.probes.backend import bytes_do_campo, MAPAS_EM_ANDAMENTO
from src.probes.selecao import criar_motor, CAPTURAS_COMPARADAS_PADRAO
from src.core.execucoes import Execucoes, Leitura, Pedido
from src.core.vigilancia import (Vigilancia, CLASSES_DA_COTA, ORDEM_DOS_CORTES, COTA_DO_HOST, COTA_EXECUTA, COTA_SETUID,
                                 registro_do_evento, temporario_do_servidor, modo_da_config,
                                 MODO_CAPTURA, MODO_CONTINUO, NIVEL_NADA,
                                 NIVEL_TUDO, NIVEL_FORA_DA_JANELA, REGRAS,
                                 TIPOS_SEGURANCA, TIPOS_REGISTRO_CONTINUO, M_ACEITO, M_PERMITIDO, M_PID_DE_FORA, M_NA_ABERTURA,
                                 M_ARQUIVOS_ROOT, M_SALVO_ROOT,
                                 fatos_do_evento, letras_sem_procedencia, programa_do_evento, setuid_do_evento,
                                 troca_sem_oficio, ISENCAO_PADRAO)
from src.probes.retornos import conta_as_puladas
from src.core.eventfmt import (junta_argumentos, argumentos_executados, FALHA_CAMINHO, VIA_EXECVEAT, VIA_EXECUTADO,
                               VIA_TALVEZ_SCRIPT, caminho_da_remocao, descreve_mknod,
                               descreve_truncate,
                               TAMANHO_DO_ARGUMENTO, caminho_do_descritor, MARCA_CAMINHO_DO_FD)
from src.core.eventfmt import (formata_conexao, formata_escuta,
                               decodifica_saida, nomes_dns)
from src.core.nome_tls import NomesTls, Quem
from src.core.textos_ilegiveis import Ilegiveis, VALOR_NAO_LIDO, CAMINHO as CAMINHO_ILEGIVEL, nao_lido, texto_no_lugar
from src.core.montagens import LOCAL_DESCONHECIDO, Montagens
from src.core.temp_exec import linha_cortada
from src.collectors.process_tree import ProcessTree, unsafe_path_in_cmdline, encerrar_captura, tetos
# from src.collectors.system_inventory import collect_full_inventory


MAX_CORTES = 200                # users and kinds listed; the total has all of them
MONTAGENS = Montagens()
# include/uapi/linux/sched.h: CLONE_NEW*, by the name of each file of /proc/<pid>/ns.
NAMESPACES_DO_CLONE = ((0x10000000, "user"), (0x00020000, "mnt"), (0x20000000, "pid"), (0x40000000, "net"),
                       (0x08000000, "ipc"), (0x04000000, "uts"), (0x02000000, "cgroup"), (0x00000080, "time"))
_PROC_MEM = re.compile(r"^/proc/(\d+)/mem$")


def _escolhe_os_argumentos(caminho, poe):
    """
    [F-889] (function for Pedido, function for Leitura) of one execution; poe(text, all of them read)
    is called with the best that arrived: first what the kernel put in the memory of the program,
    then the request, and each of them with something not read only when nothing else came.
    """
    melhor = [-1]

    def usa(ordem, texto, lidos):
        if ordem > melhor[0]:
            melhor[0] = ordem
            poe(texto, lidos)

    def do_pedido(pedido):
        lidos = not pedido.falhas & ~FALHA_CAMINHO
        usa(3 if lidos else 0, pedido.args, lidos)

    def da_leitura(leitura):
        texto, lidos = argumentos_executados(leitura.args, leitura.mais, leitura.falhas, leitura.via, caminho)
        # It may be of a script, with what the kernel puts before: the request is clearer.
        usa((2 if leitura.via == VIA_TALVEZ_SCRIPT else 4) if lidos else 1, texto, lidos)
    return do_pedido, da_leitura


def _unshare_sem_namespace(event):
    """[F-822] unshare of what threads share (CLONE_FS, CLONE_FILES, CLONE_SYSVSEM), with no namespace."""
    prio = int(event.prio)
    return (event.type_id[:1] == b'C' and prio != 0 and not int(getattr(event, "valor", 0))
            and not any(prio & bit for bit, _nome in NAMESPACES_DO_CLONE))


def _ordem_do_corte(item):
    """[F-807] By kind first, then by quantity: a small cut of a rare call stays in the list."""
    (classe, _uid), quantos = item
    return ORDEM_DOS_CORTES.get(CLASSES_DA_COTA.get(classe), 2), -quantos


class SysInspectorEngine:
    """
    The central controller for the Sys-Inspector agent.
    Manages the lifecycle of BPF probes and data collection loops.
    """

    def __init__(self, config_or_path="/etc/sys-inspector/config.yaml"):
        # Check if config is already a dictionary (from main.py)
        if isinstance(config_or_path, dict):
            self.config = config_or_path
        else:
            # Fallback for local development environment
            if not os.path.exists(config_or_path) and os.path.exists("conf/config.yaml"):
                config_or_path = "conf/config.yaml"
            self.config = load_config(config_or_path)

        # Engine Components
        self.tree = ProcessTree()  # Engine owns the tree
        # The perf buffer is opened only once per process; see _poll_loop.
        self.backend = None
        # Reason the probes failed to load, or None. Until 2026-11-23 the failure
        # only went to the console and the capture went on without events, indistinguishable from
        # a quiet host; the agent now records it in the collectors outcome.
        self.falha_bpf = None
        # [F-241] Mode of the probes between captures (src/core/vigilancia.py) and
        # what they record outside the window. em_janela separates what goes to the
        # capture tree from what becomes a durable record.
        self.modo = modo_da_config(self.config)
        self.vigilancia = Vigilancia()
        self.ao_gatilho = None
        self.em_janela = False
        self._poll_ativo = False
        self.poll_thread = None
        self.nivel = None
        # [C-026] Events the kernel dropped because of a full buffer, counted
        # by the BCC warning; they go to the next capture.
        self.eventos_perdidos = 0
        # [C-168, F-612] The request (path and arguments) and the execution come through
        # different channels, in any order.
        self._execucoes = Execucoes(dono=lambda uid: tetos().dono(uid))
        # Start of the window in progress, so CPU is computed over the measured
        # duration (it was a fixed 30 s, with capture_duration of 15 by default).
        self._inicio_janela = None
        self.clk_tck = os.sysconf(os.sysconf_names['SC_CLK_TCK'])

        # [v0.70] Threading Control
        self.running = False
        self.poll_thread = None
        # RLock (AUD-115): _fora_da_janela notifies the trigger with the lock held.
        self.lock = threading.RLock()
        # [D-051] Engine used and why; [F-454] second engine only counting.
        self.motor_info = None
        self.secundario = None
        self._contagem = {"principal": {}, "secundario": {}}
        self._capturas_comparadas = 0
        self.comparacao = None
        self.falha_leitura = None

    def _init_bpf(self):
        """Loads and attaches the probes through the probe engine (C-025)."""
        if self.backend is not None:
            return  # Already initialized
        print("[*] Loading eBPF probes...")
        # [D-051] CO-RE first, BCC as fallback; the choice never raises
        # (AUD-055): with no engine, the failure is recorded and the capture goes on.
        backend, info, secundario = criar_motor(self.config, log=print)
        self.motor_info = info
        if backend is None:
            print("[ERROR] Failed to load eBPF: %s" % info.get("motivo"))
            self.falha_bpf = (info.get("motivo") or "")[:300]
            # [AUD-115] With no engine, no optional probe is attached.
            self._probes_opcionais = {}
            return
        try:
            backend.definir_filtro(os.getpid())
        except Exception as exc:
            print("[!] eBPF: falha ao filtrar o proprio agente: %s" % exc)
        self.backend = backend
        self.secundario = secundario
        if secundario is not None:
            secundario.definir_filtro(os.getpid())
        self._probes_opcionais = dict(backend.opcionais)
        print("[+] eBPF Probes attached successfully (%s)." % info.get("motor"))
        # A load that worked clears the failure of an earlier attempt.
        self.falha_bpf = None
        # Outside the window since loading: the level of the chosen mode.
        self._define_nivel(NIVEL_FORA_DA_JANELA[self.modo])

    def _define_nivel(self, nivel):
        """[F-241] Sets the kernel si_nivel map (0 nothing, 1 security, 2 everything)."""
        if self.backend is None:
            return
        try:
            self.backend.ajustar(0, nivel)
            self.nivel = int(nivel)
            # [F-454] The second engine follows the same level, otherwise it sees nothing.
            if getattr(self, "secundario", None) is not None:
                self.secundario.ajustar(0, nivel)
        except Exception as exc:
            print("[!] eBPF: falha ao ajustar o nivel das sondas: %s" % exc)

    @staticmethod
    def _filename_bruto(event):
        """The 256 bytes of filename, without the ctypes cut at the first zero."""
        return bytes_do_campo(event, "filename", 256)

    def _texto_do_evento(self, event, ev_type, filename):
        """Readable target of the new events (F-202, C-170); the others, filename."""
        if ev_type == 'C' and nao_lido(event):
            return texto_no_lugar('C')
        if ev_type == 'J' and int(getattr(event, "marcas", 0) or 0) & M_NA_ABERTURA:
            caminho = caminho_da_remocao(self._filename_bruto(event), getattr(event, "proto", 0),
                                         lambda c: MONTAGENS.no_host(int(event.valor), c))
            return "%s (zerado na abertura, tinha %d bytes)" % (caminho, int(event.net_len))
        if ev_type in ('H', 'J') and int(getattr(event, "proto", 0) or 0) & MARCA_CAMINHO_DO_FD:
            # [F-402] futimens and ftruncate: the probe read the path from the descriptor.
            caminho = caminho_do_descritor(self._filename_bruto(event), getattr(event, "proto", 0))
            fd = int(event.prio)
            if ev_type == 'J':
                return descreve_truncate(caminho, int(getattr(event, "valor", 0)), None if caminho else fd)
            return caminho or "descritor %d" % fd
        if ev_type == 'U':
            return caminho_da_remocao(self._filename_bruto(event), getattr(event, "proto", 0),
                                      lambda c: MONTAGENS.no_host(int(getattr(event, "valor", 0)), c))
        if ev_type == 'J':
            fd = int(event.prio) if not filename else None
            return descreve_truncate(filename, int(getattr(event, "valor", 0)), fd)
        if ev_type == 'V':
            return descreve_mknod(filename, int(getattr(event, "valor", 0)))
        if ev_type == 'H':
            return filename or "descritor %d" % int(event.prio)
        if ev_type == 'F':
            if int(getattr(event, "proto", 0) or 0) & MARCA_CAMINHO_DO_FD:   # [F-520] fchmod
                filename = (caminho_do_descritor(self._filename_bruto(event), event.proto)
                            or "descritor %d" % int(event.prio))
            return "%s (modo %o)" % (filename or "(caminho ilegivel)",
                                     int(getattr(event, "valor", 0)) & 0o7777)
        if ev_type == 'T' and int(event.prio) > 1:
            return self._texto_da_montagem(event, filename)
        if ev_type == 'C':
            valor = int(getattr(event, "valor", 0))
            tipos = ", ".join(n for bit, n in NAMESPACES_DO_CLONE if (valor or int(event.prio)) & bit)
            if valor:
                return "processo filho em namespace novo: %s" % tipos
            # setns accepts 0, any type: the kernel takes the one of the descriptor.
            return "mudou de namespace: %s" % tipos if tipos else "mudou de namespace (tipo nao informado na chamada)"
        if ev_type == 'P' and int(getattr(event, "valor", 0)):
            # [F-815] The caller is in a PID namespace of its own: both numbers, or whose number it is.
            pedido = int(event.valor)
            if int(getattr(event, "marcas", 0)) & M_PID_DE_FORA:
                return "pid %d no espaco de PID de quem chamou, sem o numero do host" % pedido
            return "pid %d (pid %d no espaco de PID de quem chamou)" % (int(event.inspector_pid), pedido)
        if ev_type == 'P':
            return "pid %d" % int(event.inspector_pid)
        if ev_type == 'I':
            valor = int(getattr(event, "valor", 0))
            return ("userfaultfd (flags 0x%x)" % valor if int(event.prio) == 1
                    else "io_uring_setup (%d entradas)" % valor)
        return filename

    def _texto_da_montagem(self, event, filename):
        """[F-813] The calls that came after mount(2): move_mount (2), mount_setattr (3), fsconfig (4)."""
        prio, valor = int(event.prio), int(getattr(event, "valor", 0))
        if prio == 4:
            ponto = MONTAGENS.no_host(valor, "/") if valor else ""
            if ponto.startswith(LOCAL_DESCONHECIDO):
                ponto = ""
            return "%s (remontagem, fsconfig)" % (ponto.rstrip("/") or ponto or "(destino ilegivel)")
        if int(getattr(event, "proto", 0) or 0) & MARCA_CAMINHO_DO_FD:
            filename = caminho_do_descritor(self._filename_bruto(event), event.proto)
        if prio == 3:
            # [F-824] mount(8) mounts again with a descriptor and no path; the probe sends the same for a
            # path it could not read, so the text says both.
            alvo = filename or "(destino nao informado na chamada, ou ilegivel)"
            if valor == VALOR_NAO_LIDO:
                return "%s (mount_setattr, flags [?])" % alvo
            return "%s (mount_setattr, flags 0x%x)" % (alvo, valor)
        return "%s (move_mount, flags 0x%x)" % (filename or "(destino ilegivel)", valor)

    def _handle_args_event(self, ev):
        """
        [C-168, F-612] Request to execute a program, with its path and argv[1..4]. It is joined
        with the execution the kernel confirms; until then it says nothing about the process.
        [F-889] Or the arguments of a program executed, up to eight, read from its memory.
        """
        def quatro(campo):
            bruto = bytes_do_campo(ev, campo, 4 * TAMANHO_DO_ARGUMENTO)
            return [bruto[i:i + TAMANHO_DO_ARGUMENTO] for i in range(0, 4 * TAMANHO_DO_ARGUMENTO, TAMANHO_DO_ARGUMENTO)]
        try:
            via, falhas = int(ev.via_fd), int(getattr(ev, "falhas", 0))
            if via >= VIA_EXECUTADO:
                leitura = Leitura(int(ev.pid), int(ev.uid), int(ev.quando), quatro("args") + quatro("filename"),
                                  int(ev.mais), falhas, via)
                with self.lock:
                    self._contar("principal", "args")
                    self._execucoes.leitura(leitura)
                return
            texto = junta_argumentos(quatro("args"), int(ev.mais), falhas)
            with self.lock:
                self._contar("principal", "args")
                self._execucoes.pedido(Pedido(
                    pid=int(ev.pid), uid=int(ev.uid), quando=int(ev.quando),
                    arquivo=ev.filename.decode("utf-8", "replace"), args=texto,
                    via_descritor=via == VIA_EXECVEAT, descritor=int(ev.dirfd), falhas=falhas,
                    inicio=int(getattr(ev, "inicio", 0) or 0)))
        except Exception as exc:
            print("[!] eBPF: falha ao tratar argumentos do execve: %s" % exc)

    def _completa_processo(self, node, caminho, quando):
        """(function for the request, function for the reading) that give a process its arguments, and execveat."""
        def poe(texto, lidos):
            if node._exec_em != quando or node._exec_caminho != caminho:
                return                  # another program already took its place
            node.args_unread = not lidos
            if texto == node.exec_args:
                return
            node.cmd = "%s %s" % (caminho, texto) if texto else caminho
            node.exec_args = texto
            node._separados = [caminho] + list(getattr(texto, "lista", None) or texto.split())
            node._cmd_inteiro = not linha_cortada(texto)
            node._linha_cortada = () if node._cmd_inteiro else node._separados
            node._lida = False
            # [AUD-077] With the arguments, the command line heuristics
            # apply again (curl, nc, /tmp in the argument).
            self._check_heuristics(node)
        do_pedido, da_leitura = _escolhe_os_argumentos(caminho, poe)

        def completa(pedido):
            if pedido.via_descritor:
                self._guardar(node, "execveat_calls", caminho if pedido.falhas & FALHA_CAMINHO
                              else pedido.arquivo or "(descritor %d)" % pedido.descritor)
            do_pedido(pedido)
        return completa, da_leitura

    def _recolher_recusadas(self):
        """[F-612] Requests no execution answered: an attempt, listed in the process and counted outside."""
        recusados = self._execucoes.recusados(self._agora_ns())
        for pedido in recusados:
            if not self.em_janela:
                self.vigilancia.contar_recusada()
                continue
            node = self._mesmo_processo(pedido.pid, pedido.inicio, em_ns=True)
            if node is None:            # [F-899] gone, or another process has its number now
                self.vigilancia.contar_recusada()
                continue
            self._guardar(node, "refused_execs", ("%s %s" % (
                CAMINHO_ILEGIVEL if pedido.falhas & FALHA_CAMINHO
                else pedido.arquivo or "(descritor %d)" % pedido.descritor, pedido.args)).strip())

    def _define_janela(self, aberta):
        """si_nivel index 1: capture window open (1) or closed (0)."""
        if self.backend is None:
            return
        try:
            self.backend.ajustar(1, 1 if aberta else 0)
            if getattr(self, "secundario", None) is not None:
                self.secundario.ajustar(1, 1 if aberta else 0)
        except Exception as exc:
            print("[!] eBPF: falha ao marcar a janela: %s" % exc)

    def _agora_ns(self):
        """Clock of the kernel, the one of the events."""
        return int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e9)

    def _evento_perdido(self, quantos, canal="events"):
        """[C-026] Called by the probe engine when one of the channels overflowed."""
        try:
            quantos = int(quantos)
        except (TypeError, ValueError):
            quantos = 1
        # [AUD-076] With the lock: recolher_vigilancia reads and zeroes the counter.
        with self.lock:
            self.eventos_perdidos += quantos
            por_canal = self.__dict__.setdefault("_perdidos_por_canal", {})
            por_canal[canal] = por_canal.get(canal, 0) + quantos
            if canal in ("events", "events_de_root") and hasattr(self, "_execucoes"):
                # [F-897] The two channels do not mix: a burst of a common user says nothing of root.
                self._execucoes.duvida(self._agora_ns(), uid=0 if canal == "events_de_root" else None, comuns=True)

    def _ler_cortes(self):
        """[F-702] What the quota per second cut of each user since the last read."""
        ler = getattr(getattr(self, "backend", None), "cortes", None)
        if ler is None:
            return
        try:
            getattr(self.backend, "ler_perdas", lambda: None)()     # before the count is closed
            totais = ler()
        except Exception as exc:
            print("[!] eBPF: falha ao ler a cota por usuario: %s" % exc)
            return
        with self.lock:
            vistos, somas = self.__dict__.setdefault("_cortes_vistos", {}), self.__dict__.setdefault("_cortes", {})
            for chave, total in totais.items():
                # Below the last one: the kernel forgot this user, and the count began again.
                novos = total - vistos.get(chave, 0) if total >= vistos.get(chave, 0) else total
                vistos[chave] = total
                if novos:
                    somas[chave] = somas.get(chave, 0) + novos
                    if chave[0] == COTA_EXECUTA:
                        self._execucoes.duvida(self._agora_ns(), uid=None if chave[1] == COTA_DO_HOST else chave[1],
                                               comuns=True)
                    elif chave[0] == COTA_SETUID and not self.em_janela:
                        self._avisar_gatilho(registro_do_evento(
                            "S", 0, 0, chave[1], "", descricao=REGRAS["setuid_acima_da_cota"], cortados=novos))

    def _medidas_perdidas(self):
        """[F-697] {function or map: measures not counted} since the last capture."""
        ler = getattr(getattr(self, "backend", None), "medidas_perdidas", None)
        try:
            totais = dict(ler()) if ler is not None else {}
            for sem_nome in (self._nomes_tls().deixados, self.__dict__.get("_consultas_sem_nome") or {}):
                for uid, n in sem_nome.items():
                    nome = "UID %d" % uid
                    totais[nome] = totais.get(nome, 0) + n
        except Exception as exc:
            print("[!] eBPF: falha ao ler as medidas nao contadas: %s" % exc)
            return {}
        return self._desde_a_ultima("_medidas_vistas", totais)

    def _desde_a_ultima(self, guarda, totais):
        """What each count grew since the last capture; below the last one, it began again."""
        vistos = self.__dict__.get(guarda) or {}
        setattr(self, guarda, dict(totais))
        novas = dict((nome, n - vistos.get(nome, 0) if n >= vistos.get(nome, 0) else n) for nome, n in totais.items())
        return dict((nome, n) for nome, n in novas.items() if n)

    def _passagens_puladas(self):
        """[F-883] {probe: runs the kernel skipped} since the last capture, and whether that was not measured."""
        ler = getattr(getattr(self, "backend", None), "passagens_puladas", None)
        if ler is None:
            return {}, False
        try:
            totais = ler()
        except Exception as exc:
            print("[!] eBPF: falha ao ler as passagens puladas pelo kernel: %s" % exc)
            return {}, True
        return self._desde_a_ultima("_puladas_vistas", totais), not conta_as_puladas(totais)

    def _fora_da_janela(self, event, ev_type, filename):
        """
        [F-241, C-155] Event observed outside the capture window: it becomes a
        durable record, goes through the trigger rules and, in continuous mode,
        what is high frequency is summed per process.
        """
        # Children of the agent itself: the kernel already silences them outside the window; here
        # the same rule stays for the event that arrived at the window turn.
        if int(event.ppid) == os.getpid() or int(event.pid) == os.getpid():
            return
        comm = event.comm.decode('utf-8', 'backslashreplace')
        tipos = TIPOS_REGISTRO_CONTINUO if self.modo == MODO_CONTINUO else TIPOS_SEGURANCA
        if ev_type == 'O':
            if self.modo == MODO_CONTINUO:
                # The ticks of the start, in the 32 bits the maps of the kernel have for them.
                self.vigilancia.somar(event.pid, comm, 'O', arquivo=filename,
                                      inicio=int(event.inicio) // 10000000 & 0xffffffff, uid=int(event.uid))
            return
        if ev_type not in tipos or _unshare_sem_namespace(event):
            return
        extra = {}
        if ev_type in ('U', 'H', 'J', 'V', 'F', 'I', 'T', 'C'):
            filename = self._texto_do_evento(event, ev_type, filename)
        if ev_type == 'U' and temporario_do_servidor(event.pid, filename, uid=int(event.uid)):
            self.vigilancia.contar_temporario()
            return
        if ev_type in ('S', 'M', 'K'):
            extra.update(fatos_do_evento(ev_type, event))
        elif ev_type == 'P':
            # The number of a PID namespace is never given as one of the host.
            if not int(getattr(event, "marcas", 0)) & M_PID_DE_FORA:
                extra["pid_alvo"] = int(getattr(event, "inspector_pid", 0))
            if int(getattr(event, "valor", 0)):
                filename = self._texto_do_evento(event, ev_type, filename)
        elif ev_type in ('N', 'A', 'L'):
            try:
                if ev_type == 'L' and nao_lido(event):
                    pass                # filename already says that the address was not read
                elif ev_type == 'L':
                    filename = formata_escuta(getattr(event, "ip_ver", 0), event.daddr,
                                              getattr(event, "daddr6", b""), event.dport)
                else:
                    filename = formata_conexao(getattr(event, "ip_ver", 4), event.daddr,
                                               getattr(event, "daddr6", b""), event.dport)
            except Exception:
                filename = ""
        registro = registro_do_evento(ev_type, event.pid, event.ppid, event.uid,
                                      comm, filename, **extra)
        self._avisar_gatilho(registro)
        if ev_type == 'E':
            ticks = int(getattr(event, "inicio", 0) or 0) // 10000000

            def poe(texto, _lidos):
                registro.pop("args", None)
                if texto:
                    registro["args"] = texto
                    regra = self.vigilancia.script_de_pasta_insegura(registro, ticks)
                    if regra:
                        self._pede_captura(regra, registro)
            do_pedido, da_leitura = _escolhe_os_argumentos(filename, poe)
            self._execucoes.executou(int(event.pid), int(event.quando), filename, do_pedido, uid=int(event.uid),
                                     ao_ler=da_leitura)

    def _avisar_gatilho(self, registro):
        """Keeps the record, and says to the daemon the rule it fires."""
        regra = self.vigilancia.registrar(registro)
        if regra:
            self._pede_captura(regra, registro)

    def _pede_captura(self, regra, registro):
        if self.ao_gatilho is not None:
            try:
                self.ao_gatilho({"regra": regra, "descricao": REGRAS.get(regra, regra),
                                 "registro": registro})
            except Exception as exc:
                print("[!] Escalada: falha ao avisar o gatilho: %s" % exc)

    def recolher_vigilancia(self):
        """Records since the previous capture and the lost events; zeroes both."""
        self._ler_cortes()
        with self.lock:
            self._soltar_ilegiveis(tudo=True)
            self._guardar_nomes_tls(self._nomes_tls().colher(), self.em_janela)
            bloco = self.vigilancia.recolher(self.modo)
            bloco["eventos_perdidos"] = self.eventos_perdidos
            self.eventos_perdidos = 0
            perdidos, self._perdidos_por_canal = self.__dict__.get("_perdidos_por_canal"), {}
            if perdidos:
                bloco["perdidos_por_canal"] = perdidos
            cortes, self._cortes = self.__dict__.get("_cortes"), {}
            if cortes:
                bloco["cortados_por_usuario"] = [
                    {"tipo": CLASSES_DA_COTA.get(classe, "outros"), "uid": None if uid == COTA_DO_HOST else uid,
                     "quantos": n} for (classe, uid), n in sorted(cortes.items(), key=_ordem_do_corte)[:MAX_CORTES]]
                bloco["cortados"] = sum(cortes.values())
            medidas = self._medidas_perdidas()
            if medidas:
                bloco["medidas_perdidas"] = medidas
            puladas, sem_medida = self._passagens_puladas()
            if puladas:
                bloco["passagens_puladas"] = puladas
            if sem_medida:
                bloco["puladas_sem_contagem"] = 1
            no_limite = getattr(getattr(self, "backend", None), "retornos_no_limite", None)
            if no_limite:
                bloco["retornos_no_limite"] = sorted(set(no_limite))
            if self._execucoes.sem_resposta:
                bloco["execucoes_sem_resposta"], self._execucoes.sem_resposta = self._execucoes.sem_resposta, 0
            if self._execucoes.perdidos:
                bloco["argumentos_perdidos"], self._execucoes.perdidos = self._execucoes.perdidos, 0
            if self._execucoes.sem_pedido:
                bloco["execucoes_sem_argumentos"], self._execucoes.sem_pedido = self._execucoes.sem_pedido, 0
            return bloco

    def _mesmo_processo(self, pid, inicio, em_ns=False):
        """
        [F-704] The node of the PID, when it is of the process that began at that instant (ticks
        of the kernel, or nanoseconds). What is of another one that had the PID is not joined.
        """
        no = self.tree.nodes.get(pid)
        if em_ns:
            inicio = int(inicio) // 10000000
        dele = getattr(no, "start_ticks", None)
        if no is None or not inicio or dele is None or (dele ^ inicio) & 0xffffffff == 0:
            return no
        return None

    def _collect_io_counters(self):
        """[C-174] Reads and writes summed in the kernel, per process."""
        if not getattr(self, "backend", None):
            return
        try:
            for pid, lidos, gravados, latencia, operacoes, inicio in self.backend.somas_de_io():
                node = self._mesmo_processo(pid, inicio)
                if node:
                    node.read_bytes_delta = lidos
                    node.write_bytes_delta = gravados
                    node.io_latency_tot = latencia
                    node.io_ops_count = operacoes
        except Exception as exc:
            print("[!] eBPF: falha ao ler a soma de I/O: %s" % exc)

    def _zera_io(self):
        """
        Before opening the window: in continuous mode, the I/O from outside the window goes
        to the summed records; in the other modes the map is empty (the
        I/O probes stay silent outside the window). Then zeroes the map.
        """
        if not self.backend:
            return
        try:
            if self.modo == MODO_CONTINUO:
                for pid, lidos, gravados, _lat, _ops, inicio in self.backend.somas_de_io():
                    self.vigilancia.somar(pid, "", 'R', lidos, inicio=inicio)
                    self.vigilancia.somar(pid, "", 'W', gravados, inicio=inicio)
            self.backend.zerar("io_soma")
            # [AUD-076] Network counters of the window: until 2026-11-24 they were never
            # zeroed and added up since the agent came up, and the map filled with
            # processes already ended. In continuous mode, the outside part goes to the summed one.
            # A read start with no return (thread that died midway) stayed
            # forever in io_start; zeroed here, the read in progress at the
            # opening loses only the latency, not the bytes.
            for mapa, tipo in (("net_bytes_sent", "TX"), ("net_bytes_recv", "RX"),
                               ("tcp_retrans_map", None), ("tcp_drop_map", None)):
                if self.modo == MODO_CONTINUO and tipo:
                    for pid, valor, inicio in self.backend.por_pid(mapa):
                        self.vigilancia.somar(pid, "", tipo, valor, inicio=inicio)
                self.backend.zerar(mapa)
            # The places last: a map emptied after them would have entries without a place.
            self.backend.zerar(*MAPAS_EM_ANDAMENTO)
        except Exception as exc:
            print("[!] eBPF: falha ao zerar a soma de I/O: %s" % exc)

    def cleanup(self):
        """
        [C-130] Tears the engine down when the agent ends: stops reading, silences the
        probes and detaches them. Until 2026-11-24 shutdown relied on the end
        of the process (the call was commented as "on future").
        """
        with self.lock:
            self.running = False
            self.em_janela = False
            self._poll_ativo = False
            thread = self.poll_thread
        if thread:
            # 10 s: detaching the BCC probes (second engine of compare
            # mode, released by its own thread) takes a few seconds.
            thread.join(timeout=10.0)
        if thread is not None and thread.is_alive():
            # [AUD-110] The read still runs inside the engine: releasing the object
            # now would free memory in use. The process end releases it.
            print("[!] eBPF: leitura das sondas nao parou em 10 s; o objeto fica "
                  "para o fim do processo")
            return
        with self.lock:
            backend, self.backend = self.backend, None
            secundario, self.secundario = self.secundario, None
            if backend is not None:
                try:
                    backend.ajustar(0, NIVEL_NADA)
                except Exception:
                    pass
        for motor in (secundario, backend):
            if motor is not None:
                motor.descarregar()
        self.poll_thread = None

    def _fecha_comparacao(self):
        """
        [F-454] End of the window in compare mode: keeps both counts and,
        after the requested captures, releases the second engine.
        """
        if getattr(self, "secundario", None) is None:
            self.comparacao = None
            return
        p, s = self._contagem["principal"], self._contagem["secundario"]
        tipos = sorted(set(p) | set(s))
        self.comparacao = {
            "principal": (self.motor_info or {}).get("motor"), "secundario": "bcc",
            "por_tipo": dict((t, {"principal": p.get(t, 0), "secundario": s.get(t, 0)})
                             for t in tipos),
            "diferencas": [t for t in tipos if p.get(t, 0) != s.get(t, 0)]}
        self._capturas_comparadas += 1
        limite = int(((self.config or {}).get("daemon") or {}).get(
            "probe_compare_captures") or CAPTURAS_COMPARADAS_PADRAO)
        if self._capturas_comparadas >= limite:
            secundario, self.secundario = self.secundario, None
            self._motor_a_soltar = secundario
            print("[*] Comparacao de motores encerrada depois de %d captura(s)" % limite)

    def probes_opcionais(self):
        """What attached and what did not, so the capabilities screen does not assume."""
        return dict(getattr(self, "_probes_opcionais", {}))

    def _get_cpu_ticks(self, pid):
        try:
            with open(f"/proc/{pid}/stat", "r", errors="replace") as f:
                # [F-651] The name may have spaces and parentheses: the fields come after the last one.
                parts = f.read().rpartition(")")[2].split()
                return int(parts[11]) + int(parts[12])
        # A process that ended between listing and reading is the COMMON case, not
        # an error: /proc/<pid> vanishes with it. The class is declared (instead
        # of a bare except) so that an error of ANOTHER nature here shows up
        # again, instead of being read as "process died".
        except (IOError, OSError, IndexError, ValueError):
            return 0

    def _update_cpu_stats(self, duration):
        """Calculates CPU usage percentage for all nodes."""
        for pid, node in self.tree.nodes.items():
            end_ticks = self._get_cpu_ticks(pid)
            if end_ticks > 0 and node.cpu_start_ticks > 0:
                delta = end_ticks - node.cpu_start_ticks
                try:
                    node.cpu_usage_pct = (delta / float(self.clk_tck)) / duration * 100.0
                # Zero-duration window: the computation does not exist, and the percentage stays
                # at the initial value. Class declared for the same reason as above.
                except ZeroDivisionError:
                    pass

    def _check_heuristics(self, node):
        """
        Applies static anomaly detection rules.

        Idempotent since 2026-11-24 (AUD-077): it can be called again when the
        execve arguments arrive later, and each mark adds its weight once.
        """
        ja_tinha = set(node.context_tags)
        score = 0
        # Inspects the whole line: the payload may be in an argument,
        # run by a legitimate interpreter.
        node.guarda_programa_temporario()
        if node.temp_program:
            if "UNSAFE" not in ja_tinha: score += 10
            if "UNSAFE" not in node.context_tags: node.context_tags.append("UNSAFE")

        if node.exe_deleted:        # [F-652] what the kernel says, never the text of the command
            if "DELETED" not in ja_tinha: score += 5
            if "DELETED" not in node.context_tags: node.context_tags.append("DELETED")

        if any(x in node.cmd for x in ["nc ", "ncat", "socat", "curl ", "wget ", "nmap "]):
            if "NET_TOOL" not in ja_tinha: score += 5
            if "NET_TOOL" not in node.context_tags: node.context_tags.append("NET_TOOL")

        node.anomaly_score += score

    def _handle_bpf_event(self, event):
        """
        Event of the main channel, already decoded by the probe engine.

        Under the same lock as the DNS and SNI channels: until 2026-11-23 this callback
        changed the tree without a lock, at the same time as them (AUD-029).
        """
        with self.lock:
            self._contar("principal", event.type_id.decode('utf-8', 'replace'))
            for pronto in self._textos_ilegiveis().chega(event):
                self._trata_evento_bpf(pronto)

    def _textos_ilegiveis(self):
        fila = self.__dict__.get("_ilegiveis")
        if fila is None:                # [F-896] made once, and not at each event
            fila = self._ilegiveis = Ilegiveis(dono=lambda uid: tetos().dono(uid))
        return fila

    def _soltar_ilegiveis(self, tudo=False):
        """[F-890] Calls whose text the kernel did not give either: recorded, and said to be not read. With the lock."""
        for event in self._textos_ilegiveis().soltar(tudo):
            self._trata_evento_bpf(event)

    def _contar(self, motor, tipo):
        """
        [F-454] Counts events by type while the two engines are compared.
        Called with the lock; only counts with the window open, like the second engine
        (AUD-126).
        """
        if getattr(self, "secundario", None) is not None and self.em_janela:
            conta = self._contagem[motor]
            conta[tipo] = conta.get(tipo, 0) + 1

    def _contar_secundario(self, canal):
        """Handler of the second engine in compare mode: only counts, never touches the tree."""
        def trata(ev):
            tipo = (ev.type_id.decode('utf-8', 'replace') if canal == "events"
                    else {"args_events": "args", "dns_events": "dns",
                          "tls_events": "tls"}[canal])
            with self.lock:
                if self.em_janela:
                    self._contar("secundario", tipo)
        return trata

    @staticmethod
    def _tem_sinal(event):
        """Whether the event matters for a detection by itself, or by the program it starts."""
        tipo = event.type_id[:1]
        if tipo == b'E':
            return bool(unsafe_path_in_cmdline(event.filename.decode('utf-8', 'replace')))
        return tipo not in (b'O', b'N', b'R', b'W', b'X', b'D', b'')

    @staticmethod
    def _guardar(node, campo, valor, repetir=False):
        """Adds to a list of the process, inside the limits per process and per user."""
        return tetos().guardar(node, campo, valor, repetir)

    def _trata_evento_bpf(self, event):
        """Processes an event of the main channel (called with the lock)."""
        pid = event.pid
        filename = (texto_no_lugar(event.type_id.decode('utf-8', 'replace')) if nao_lido(event)
                    else event.filename.decode('utf-8', 'replace'))

        if not self.em_janela:
            # [F-241] Outside the window the tree is not touched: the next capture
            # starts from a clean tree, and the event becomes a durable record.
            self._fora_da_janela(event, event.type_id.decode('utf-8', 'replace'), filename)
            return

        # Pass loginuid to process tree
        # [REV-047] Only an execve (type E) changes what the process is. Any other
        # event carries the comm of the THREAD that produced it (a named thread:
        # Java, browsers, Python 3.14 and later), and it used to replace the
        # command line of the process and zero its parent.
        node = self.tree.add_or_update(
            pid,
            event.ppid,
            event.comm.decode('utf-8', 'backslashreplace'),
            event.uid,
            event.prio,
            event.loginuid,
            troca_identidade=(event.type_id[:1] == b'E'),
            com_sinal=self._tem_sinal(event),
            quando=int(getattr(event, "quando", 0) or 0)
        )

        if node is None: return

        node.rss = max(node.rss, event.mem_peak_rss)

        ev_type = event.type_id.decode('utf-8', 'replace')

        if ev_type == 'E':  # program the kernel executed (F-612)
            node.cmd, node.cmd_cut = filename, {}
            node._exec_caminho = filename
            # [F-620] What was read of the previous program says nothing about this one.
            node.exe_path, node.exe_deleted, node.exe_memfd = "", False, False
            node.exec_args, node.args_unread = "", False
            node._linha_cortada, node._separados, node._cmd_inteiro, node._lida = (), None, True, False
            node.is_new = True
            node._exec_em = int(getattr(event, "quando", 0) or 0)
            node._abertos.executou(filename, node._exec_em)
            if node._provado_em <= node._exec_em:       # the change of the new program may be read first
                node.programa_provado = ""
            node.update_static_info()
            self._check_heuristics(node)
            completa, le = self._completa_processo(node, filename, node._exec_em)
            self._execucoes.executou(int(pid), int(event.quando), filename, completa, uid=int(event.uid), ao_ler=le)

        elif ev_type == 'O':  # OpenAt
            if not nao_lido(event):
                node._abertos.abriu(filename, int(getattr(event, "quando", 0) or 0))
            if not filename.startswith(("/proc", "/sys", "/dev", "/run")):
                self._guardar(node, "open_files", filename)
            else:
                # [C-040] Reading /proc/<pid>/mem of another process is access to someone
                # else's memory, the same signal as ptrace and process_vm_readv.
                m = _PROC_MEM.match(filename)
                if m and int(m.group(1)) != int(pid):
                    marca = "leitura de /proc/%s/mem" % m.group(1)
                    self._guardar(node, "mem_access", marca)

        elif ev_type == 'N':  # Network Connect
            # It used to be "except: pass": it was THIS block that swallowed for months
            # the AttributeError of node.connections being set() instead of a list
            # (fixed in process_tree.py). A silent except here again
            # would silently discard any future formatting failure,
            # leaving the connection list empty without any trace: the
            # same class of silent loss, only hidden behind the
            # NEXT change. Print (not logging: the rest of the file uses
            # print for diagnosis, see _attach_opcional) keeps the trace
            # visible without proposing a new mechanism just for this point.
            try:
                conn_str = formata_conexao(
                    getattr(event, "ip_ver", 4), event.daddr,
                    getattr(event, "daddr6", b""), event.dport)
                self._guardar(node, "connections", conn_str)
            except Exception as exc:
                print("[!] eBPF: falha ao registrar conexao do PID %s: %s"
                      % (pid, exc))

        elif ev_type == 'X':  # Process end
            # Kept in the node itself: the diff between captures now has the
            # measured instant of the end, instead of deducing "gone" by absence.
            node.exited = True
            node._fim_em = int(getattr(event, "quando", 0) or 0)
            node.exit_code = decodifica_saida(getattr(event, "exit_code", 0))

        elif ev_type == 'S':  # Credential change (commit_creds)
            # COLLECTION only. Judging escalation needs the loginuid and the
            # ancestor tree so as not to flag every legitimate sudo, and that is
            # the rule's job, with the process already built.
            try:
                anterior = int(event.uid)
                novo, efetivo = int(event.new_uid), int(event.new_euid)
                marca = "%d->%d" % (anterior, novo) if anterior != novo else ""
                self.tree.troca_uid(node, novo, int(getattr(event, "quando", 0) or 0))
                isencao = getattr(getattr(getattr(self, "vigilancia", None), "escalada", None),
                                  "isencao_systemd", ISENCAO_PADRAO)
                sem_oficio = troca_sem_oficio(event, isencao)       # [F-874] the same exemption of the trigger
                quando = int(getattr(event, "quando", 0) or 0)
                provado = setuid_do_evento(event)
                if provado and quando >= node._exec_em:
                    node.programa_provado, node._provado_em = provado, quando
                if quando >= node._root_por_em and (anterior != 0 or novo != 0):
                    node.root_por = provado if novo == 0 and not sem_oficio else ""
                    node._root_por_em = quando
                # Said by the kernel, whatever was seen before; [F-869] a service born root that
                # changes to its user and back did not come from a common user.
                if anterior != 0 and novo == 0 and (sem_oficio or not getattr(node, "foi_root", False)):
                    node.virou_root = True
                if sem_oficio:      # judged now: the process may run another program later
                    node.root_sem_oficio = anterior
                    node.programa_da_troca = programa_do_evento(event) or getattr(node, "programa_da_troca", "")
                if not marca and efetivo == 0 and sem_oficio:
                    marca = "%d->%d (euid 0)" % (anterior, novo)       # [F-594]
                if int(getattr(event, "marcas", 0) or 0) & M_SALVO_ROOT and sem_oficio:
                    marca = "%d->%d (suid 0)" % (anterior, novo)       # [F-861]
                if int(getattr(event, "marcas", 0) or 0) & M_ARQUIVOS_ROOT and sem_oficio:
                    marca = "%d->%d (fsuid 0)" % (anterior, novo)      # [F-882]
                if marca:
                    if marca not in node.cred_changes and self._guardar(node, "cred_changes", marca):
                        node.loginuid_at_change = int(event.loginuid)
            except Exception as exc:
                print("[!] eBPF: falha ao registrar troca de credencial do "
                      "PID %s: %s" % (pid, exc))

        elif ev_type == 'M':  # Kernel module load
            # [F-797] The call is one event and the module the kernel accepted is another. With
            # the second probe attached, only what was accepted counts as a load.
            marcas = int(getattr(event, "marcas", 0))
            if marcas & M_ACEITO:
                node.kernel_module_loads += 1
                letras = letras_sem_procedencia(getattr(event, "valor", 0))
                self._guardar(node, "modules_loaded", filename + (" (%s)" % letras if letras else ""))
            elif not marcas & M_PERMITIDO:
                self._guardar(node, "refused_calls", "init_module / finit_module")
            else:
                if not getattr(self, "_probes_opcionais", {}).get("module_load"):
                    node.kernel_module_loads += 1
                if filename:
                    self._guardar(node, "module_args", filename)

        elif ev_type == 'L':  # bind(): socket passando a escutar
            try:
                escuta = filename if nao_lido(event) else formata_escuta(
                    getattr(event, "ip_ver", 0), event.daddr,
                    getattr(event, "daddr6", b""), event.dport)
                self._guardar(node, "listening", escuta)
            except Exception as exc:
                print("[!] eBPF: falha ao registrar escuta do PID %s: %s"
                      % (pid, exc))

        elif ev_type == 'A':  # Conexao ACEITA (alguem entrou)
            try:
                from src.core.eventfmt import formata_aceita
                marca = formata_aceita(getattr(event, "ip_ver", 4),
                                       event.daddr, event.daddr6, event.sport)
                self._guardar(node, "accepted", marca)
            except Exception as exc:
                print("[!] eBPF: falha ao registrar conexao aceita do "
                      "PID %s: %s" % (pid, exc))

        elif ev_type == 'P':  # ptrace / process_vm_readv
            # prio -1 read, -2 write (F-436), 0 ptrace.
            via = {-1: "process_vm_readv", -2: "process_vm_writev"}.get(
                int(event.prio), "ptrace")
            marca = "%s -> %s" % (via, self._texto_do_evento(event, ev_type, filename))
            self._guardar(node, "mem_access", marca)

        elif ev_type == 'G':  # memfd_create (fileless)
            node.memfd_created += 1
            if filename:
                self._guardar(node, "memfd_names", filename)

        elif ev_type == 'Z':  # memoria virando executavel
            node.exec_mem_grants += 1

        elif ev_type == 'B':  # uso de bpf() por terceiros
            node.bpf_calls += 1

        elif ev_type == 'U':  # deleted / renamed (anti-forensics)
            # [F-202] folder/name of the file, besides the count.
            alvo = self._texto_do_evento(event, ev_type, filename)
            if int(event.prio) == 1:
                node.files_renamed += 1
                lista = "renamed_names"
            else:
                node.files_deleted += 1
                lista = "deleted_names"
            if alvo:
                self._guardar(node, lista, alvo)

        elif ev_type in ('H', 'J', 'V'):  # [C-170] file anti-forensics
            alvo = self._texto_do_evento(event, ev_type, filename)
            if alvo:
                self._guardar(node, {'H': "time_changes", 'J': "truncations", 'V': "special_files"}[ev_type], alvo)

        elif ev_type == 'C':  # namespace (fuga de conteiner)
            if int(getattr(event, "valor", 0)) or nao_lido(event):
                # [F-820] clone and clone3: the namespace is of the child, the caller did not move.
                self._guardar(node, "ns_children", self._texto_do_evento(event, ev_type, filename))
            elif not _unshare_sem_namespace(event):
                node.ns_changes += 1

        elif ev_type == 'T':  # mount / pivot_root (C-023), and the newer calls (F-813)
            # COLLECTION only, as in the credential case: mounting and switching root
            # are legitimate routine operations (systemd, autofs, container
            # runtime). What separates routine from escape is the CONTEXT: the process
            # having already changed namespace, being inside a container, or the
            # destination being the host root; and that is the rule's job, with the
            # tree already built.
            alvo = filename or "(destino ilegivel)"
            if int(event.prio) == 1:
                self._guardar(node, "pivot_roots", alvo)
            elif int(event.prio) > 1:
                self._guardar(node, "mount_ops", self._texto_do_evento(event, ev_type, filename))
            else:
                # The flags say A LOT about intent: MS_BIND (0x1000) is the
                # common way to bring a host path into a
                # container, and it is what a routine mount rarely uses.
                # [F-211] The flags come in the valor field; prio separates mount (0)
                # from pivot_root (1), as commented in base_trace.c.
                marca = "%s (flags 0x%x)" % (alvo, int(getattr(event, "valor", 0)))
                self._guardar(node, "mount_ops", marca)

        elif ev_type == 'K':  # kexec_load (prio 1: kexec_file_load, F-436)
            if int(getattr(event, "marcas", 0)) & M_PERMITIDO:
                node.kexec_calls += 1
            else:
                self._guardar(node, "refused_calls", "kexec_load / kexec_file_load")

        elif ev_type == 'F':  # [F-436] setuid ou setgid ligado
            marca = self._texto_do_evento(event, ev_type, filename)
            self._guardar(node, "setid_changes", marca)

        elif ev_type == 'I':  # [F-436] io_uring ou userfaultfd
            valor = int(getattr(event, "valor", 0))
            marca = ("userfaultfd (flags 0x%x)" % valor if int(event.prio) == 1
                     else "io_uring_setup (%d entradas)" % valor)
            self._guardar(node, "kernel_primitives", marca)

        elif ev_type == 'R':  # Read
            node.read_bytes_delta += event.io_bytes
            if event.io_latency_ns > 0:
                node.io_latency_tot += event.io_latency_ns
                node.io_ops_count += 1

        elif ev_type == 'W':  # Write
            node.write_bytes_delta += event.io_bytes
            if event.io_latency_ns > 0:
                node.io_latency_tot += event.io_latency_ns
                node.io_ops_count += 1

        elif ev_type == 'D':  # Packet Drop
            try:
                src = socket.inet_ntop(socket.AF_INET, struct.pack("I", event.saddr))
                dst = socket.inet_ntop(socket.AF_INET, struct.pack("I", event.daddr))
                proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
                proto_name = proto_map.get(event.proto, f"IP({event.proto})")
                sport = socket.ntohs(event.sport)
                dport = socket.ntohs(event.dport)

                drop_msg = f"DROP: {src}:{sport} -> {dst}:{dport} ({proto_name})"

                if hasattr(node, 'network_drops_details'):
                    self._guardar(node, "network_drops_details", drop_msg, repetir=True)

                node.tcp_drops += 1
                node.anomaly_score += 5
                if "NET ERR" not in node.context_tags: node.context_tags.append("NET ERR")

            except Exception as exc:
                print("[!] eBPF: falha ao registrar descarte do PID %s: %s"
                      % (pid, exc))

    def _collect_network_counters(self):
        """Reads BPF Maps for high-volume metrics."""
        if not self.backend: return
        try:
            self._le_contadores_de_rede()
        except Exception as exc:
            # [AUD-115] A map failure does not abort stop() and the capture.
            print("[!] eBPF: falha ao ler os contadores de rede: %s" % exc)

    def _le_contadores_de_rede(self):
        """Read of the network maps (protected call in _collect_network_counters)."""

        def get_map_val(mapa):
            for pid, val, inicio in self.backend.por_pid(mapa):
                node = self._mesmo_processo(pid, inicio)
                if node: yield node, val

        for node, val in get_map_val("net_bytes_sent"): node.net_tx_bytes = val
        for node, val in get_map_val("net_bytes_recv"): node.net_rx_bytes = val
        for node, val in get_map_val("tcp_retrans_map"):
            node.tcp_retrans = val
            if val > 0:
                node.anomaly_score += 2
                if "NET ERR" not in node.context_tags: node.context_tags.append("NET ERR")
        for node, val in get_map_val("tcp_drop_map"):
            node.tcp_drops = max(node.tcp_drops, val)
            if val > 0:
                node.anomaly_score += 5
                if "NET ERR" not in node.context_tags: node.context_tags.append("NET ERR")

    # --------------------------------------------------------------------------
    # [v0.70] NEW THREADING MODEL (Non-Blocking)
    # --------------------------------------------------------------------------

    def _handle_dns_event(self, evento):
        """
        DNS query: the kernel delivered raw bytes, the name comes out here.

        Parsing stays in user space on purpose (D-030): decoding
        DNS labels inside the eBPF verifier is expensive and limited, and here a
        truncated datagram simply returns None instead of becoming a problem in the kernel.
        """
        try:
            with self.lock:
                self._contar("principal", "dns")
            nomes, sem_leitura = nomes_dns(evento.payload, evento.payload_len, int(getattr(evento, "segmento", 0)),
                                           int(getattr(evento, "total", 0)))
            if not sem_leitura and not nomes and int(getattr(evento, "incompleto", 0)):
                sem_leitura = 1
            if sem_leitura:
                # [F-814] Part of the query was not read: counted by user, never guessed.
                with self.lock:
                    sem_nome = self.__dict__.setdefault("_consultas_sem_nome", {})
                    sem_nome[int(evento.uid)] = sem_nome.get(int(evento.uid), 0) + sem_leitura
            if not nomes:
                return
            with self.lock:
                # [AUD-074] Outside the window the tree is not touched (the agent
                # zeroes and serializes it without the lock): it becomes a record, in continuous mode.
                if not self.em_janela:
                    for nome in nomes:
                        self._registro_de_nome('Q', evento, nome)
                    return
                no = self._mesmo_processo(evento.pid, evento.inicio, em_ns=True)
                for nome in nomes if no is not None else ():
                    self._guardar(no, "dns_queries", nome)
        except Exception as exc:
            # A strange datagram cannot interrupt the collection loop, but
            # it cannot vanish without a trace either: that was exactly how this
            # probe stayed "attached and delivering zero" without anyone noticing.
            print("[!] eBPF: falha ao tratar evento DNS: %s" % exc)

    def _nomes_tls(self):
        return self.__dict__.setdefault("_nomes_de_tls", NomesTls(dono=lambda uid: tetos().dono(uid)))

    def _handle_tls_event(self, evento):
        """
        TLS ClientHello: the kernel delivered raw bytes, the name (SNI) comes out here.

        Same division of work as DNS (D-030). A send on port 443 that is not TLS, or a
        ClientHello with pieces still to come, gives no name: it is not an error.
        """
        try:
            with self.lock:
                self._contar("principal", "tls")
                if not int(evento.payload_len):     # [F-890] the page of the message was not in memory
                    self._nomes_tls().sem_memoria(int(evento.conexao), int(evento.uid))
                    return
                trecho = bytes(bytearray(evento.payload))[:int(evento.payload_len)]
                # A copy: the event is memory of the channel, and the name may be read later.
                quem = Quem(int(evento.pid), int(evento.inicio), int(evento.uid), bytes(bytearray(evento.comm)))
                nomes = self._nomes_tls()
                nome = nomes.receber(int(evento.conexao), quem.uid, int(evento.posicao), trecho, quem)
                self._guardar_nomes_tls(nomes.colher() + ([(quem, nome)] if nome else []), self.em_janela)
        except Exception as exc:
            print("[!] eBPF: falha ao tratar evento TLS/SNI: %s" % exc)

    def _guardar_nomes_tls(self, achados, em_janela):
        """Each (Quem, name) goes to its process, in the window, or to the records outside it."""
        for quem, nome in achados:
            if not em_janela:
                self._registro_de_nome('Y', quem, nome)
                continue
            no = self._mesmo_processo(quem.pid, quem.inicio, em_ns=True)
            if no is not None:
                self._guardar(no, "tls_sni", nome)

    def _registro_de_nome(self, tipo, evento, nome):
        """DNS ('Q') or SNI ('Y') outside the window: a record, in continuous mode."""
        if self.modo != MODO_CONTINUO or int(evento.pid) == os.getpid():
            return
        comm = bytes(bytearray(evento.comm)).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
        self.vigilancia.registrar(registro_do_evento(tipo, evento.pid, 0, int(evento.uid), comm, nome))

    def _poll_loop(self):
        """Background thread loop to drain perf buffers."""
        print("[DEBUG] BPF Polling Thread Started.")
        try:
            # Opens the perf buffer ONCE in the process lifetime, and not on every
            # cycle.
            #
            # The original comment said "only once", but this function runs in
            # a NEW thread on every capture, so the call repeated on
            # every cycle. BCC opens one descriptor per CPU on each call and does not
            # close the previous ones, so the agent accumulated 4 descriptors per
            # cycle until it exhausted the process limit.
            #
            # The effect observed in use is the worst possible: around cycle
            # 285, about two hours, the agent could no longer
            # open the key or the database, and captures stopped being stored
            # WITHOUT it stopping. It kept looking like it worked while it no longer
            # produced any evidence, and the hosts list only flagged "offline"
            # much later. An agent that dies is visible; one that goes silent is not.
            #
            # The BPF object survives between cycles (_init_bpf has a guard), so the
            # buffer stays valid and a single opening is enough.
            # The channels open once in the process lifetime (the probe engine
            # keeps track of it; see BackendBcc.abrir_canais).
            backend = self.backend
            backend.abrir_canais({"events": self._handle_bpf_event,
                                  "dns_events": self._handle_dns_event,
                                  "tls_events": self._handle_tls_event,
                                  "args_events": self._handle_args_event},
                                 self._evento_perdido)
            secundario = self.secundario
            if secundario is not None:
                secundario.abrir_canais(dict((c, self._contar_secundario(c)) for c in
                                             ("events", "dns_events", "tls_events",
                                              "args_events")), lambda _n: None)
            self.falha_leitura = None
            conferido = time.monotonic()
            while self._poll_ativo:
                # Poll with short timeout to check '_poll_ativo'
                backend.sondar(200 if secundario is None else 100)
                with self.lock:
                    self._soltar_ilegiveis()
                if time.monotonic() - conferido > 1.0:
                    conferido = time.monotonic()
                    self._ler_cortes()
                    with self.lock:
                        self._recolher_recusadas()
                secundario = self.secundario
                if secundario is not None:
                    secundario.sondar(100)
                # [F-454] End of the comparison: the second engine is released here, in the
                # same thread that reads it, with no race against the read.
                soltar = getattr(self, "_motor_a_soltar", None)
                if soltar is not None:
                    self._motor_a_soltar = None
                    soltar.descarregar()

        except KeyboardInterrupt:
            pass
        except Exception as e:
            # [AUD-115] A read that stops has to show: it goes to the log and to the
            # outcome of the next capture, and the next window tries again.
            self.falha_leitura = "%s: %s" % (type(e).__name__, str(e)[:200])
            print(f"[ERROR] BPF Poll Loop Error: {e}")
            traceback.print_exc()
        finally:
            print("[DEBUG] BPF Polling Thread Stopped.")

    def start(self):
        """Starts the engine in background mode."""
        with self.lock:
            if self.running: return

            # 1. Init Static Data
            self.tree.scan_proc_fs()
            for pid, node in self.tree.nodes.items():
                node.cpu_start_ticks = self._get_cpu_ticks(pid)

            # 2. Load Probes
            self._init_bpf()

            # 3. Start Thread
            print("[*] Starting BPF Engine (Threaded)...")
            self.running = True
            # Monotonic clock: NTP may move the host clock back during the
            # window and CPU would come out negative (AUD-055).
            self._inicio_janela = time.monotonic()
            if self.backend is None:
                # With no probes loaded there is no buffer to drain; the window goes on
                # with the /proc read and the failure goes to the outcome (AUD-055).
                self.poll_thread = None
                return
            # [F-454] The comparison count restarts on every window.
            self._contagem = {"principal": {}, "secundario": {}}
            # [F-241] Window open: everything comes out of the kernel and goes to the tree.
            self._zera_io()
            self._soltar_ilegiveis(tudo=True)       # they are of before the window
            self.em_janela = True
            self._define_janela(True)
            self._define_nivel(NIVEL_TUDO)
            # In hybrid and continuous modes the read thread stays alive between
            # windows; it is only born again if it is not running.
            if self.poll_thread is None or not self.poll_thread.is_alive():
                self._poll_ativo = True
                self.poll_thread = threading.Thread(target=self._poll_loop)
                self.poll_thread.daemon = True
                self.poll_thread.start()
            # [F-541] What was born between the /proc read and the open window.
            for pid in self.tree.completar_proc_fs():
                self.tree.nodes[pid].cpu_start_ticks = self._get_cpu_ticks(pid)

    def stop(self):
        """
        Stops the engine and aggregates stats.

        Waiting for the thread happens OUTSIDE the lock: its callbacks take the
        same lock, and with the wait inside it a callback stopped on the lock made the
        join exhaust the 2 s and the thread stay alive after stop (AUD-029).
        """
        with self.lock:
            if not self.running: return
            print("[*] Stopping BPF Engine...")
            self.running = False
            self._soltar_ilegiveis(tudo=True)
            if hasattr(self, "_execucoes"):
                self._recolher_recusadas()
            self.em_janela = False
            thread = None
            # getattr: an engine built without __init__ (test) follows the path
            # of capture mode, the earlier behavior.
            bpf = getattr(self, "backend", None)
            modo = getattr(self, "modo", MODO_CAPTURA)
            if bpf is not None:
                # [F-241] Outside the window, the level of the mode. Only in capture mode
                # does the read stop; in the others it goes on to the records.
                self._define_janela(False)
                self._define_nivel(NIVEL_FORA_DA_JANELA[modo])
            if modo == MODO_CAPTURA or bpf is None:
                self._poll_ativo = False
                thread = self.poll_thread

        if thread:
            thread.join(timeout=2.0)

        with self.lock:
            duracao = (time.monotonic() - self._inicio_janela
                       if self._inicio_janela else 0.0)
            self._fecha_comparacao()
            self._guardar_nomes_tls(self._nomes_tls().colher(fim=True, continua=modo != MODO_CAPTURA), True)
            self._update_cpu_stats(duration=duracao)
            self._collect_network_counters()
            self._collect_io_counters()
            for node in self.tree.completa_linhas_cortadas():
                self._check_heuristics(node)
            self.tree.aggregate_stats()
            encerrar_captura()
