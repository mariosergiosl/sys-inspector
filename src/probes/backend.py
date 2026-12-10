# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/probes/backend.py
# DESCRIPTION: Interface between the engine (src/core/engine.py) and whatever loads
#              the eBPF probes (C-025, D-010, D-047). The engine talks about probes,
#              event channels, per-process maps and the observation level;
#              it never calls BCC directly. Two engines meet the contract:
#              BCC (compiles base_trace.c on the fly, this file) and CO-RE
#              (prebuilt object, src/probes/backend_core.py, C-024). The choice
#              is made by src/probes/selecao.py (D-051).
#
#              Contract (what the engine uses):
#                nome                          "bcc" or "core"
#                carregar()                    compiles and attaches; raises on failure
#                opcionais                     {symbol: attached (bool)}
#                ajustar(indice, valor)        si_nivel map (0 level, 1 window)
#                definir_filtro(pid)           the agent is excluded from the probes
#                abrir_canais(tratadores, ao_perder)   once in the object's lifetime;
#                                              tratador(evento) receives the event
#                                              ALREADY decoded (AUD-110)
#                sondar(ms)                    drains the channels, calls the handlers
#                bytes_do_campo(ev, campo, n)  n raw bytes of an event field
#                somas_de_io()                 (pid, read, written, latency, ops)
#                por_pid(mapa)                 (pid, value) from a count map
#                zerar(*mapas)                 empties maps
#                descarregar()                 detaches and releases the object
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes

from src.probes.loader import load_probe_source

# Optional syscall probes: a symbol missing in one kernel must not take
# down the others, and the absence is recorded (opcionais), never silently.
SYSCALLS_OPCIONAIS = (
    ("init_module", "syscall__init_module", "carga de modulo de kernel"),
    ("finit_module", "syscall__finit_module", "carga de modulo por descritor"),
    ("bind", "syscall__bind", "socket passando a escutar"),
    ("ptrace", "syscall__ptrace", "leitura/injecao em processo alheio"),
    ("process_vm_readv", "syscall__process_vm_readv", "leitura de memoria alheia"),
    ("memfd_create", "syscall__memfd_create", "arquivo so em memoria (fileless)"),
    ("mprotect", "syscall__mprotect", "memoria virando executavel"),
    ("bpf", "syscall__bpf", "uso de eBPF por terceiros"),
    ("setns", "syscall__setns", "entrada em namespace alheio"),
    ("unshare", "syscall__unshare", "criacao de namespace"),
    ("kexec_load", "syscall__kexec_load", "troca de kernel"),
    # [C-023] Complete setns/unshare in a container escape: the process switches
    # namespace (already covered) and THEN mounts the host filesystem, or
    # switches its own root.
    ("mount", "syscall__mount", "montagem de sistema de arquivos"),
    ("pivot_root", "syscall__pivot_root", "troca da raiz do sistema de arquivos"),
    # [C-170] File anti-forensics.
    ("utimensat", "syscall__utimensat", "data de arquivo alterada"),
    ("truncate", "syscall__truncate", "arquivo zerado ou cortado"),
    ("ftruncate", "syscall__ftruncate", "arquivo zerado ou cortado por descritor"),
    ("mknodat", "syscall__mknodat", "arquivo especial criado"),
    ("mknod", "syscall__mknod", "arquivo especial criado"),
    # [F-436] Seven low-frequency probes, identical in both engines.
    ("execveat", "syscall__execveat", "execucao por descritor (sem arquivo)"),
    ("process_vm_writev", "syscall__process_vm_writev", "escrita em memoria alheia"),
    ("kexec_file_load", "syscall__kexec_file_load", "troca de kernel por arquivo"),
    ("chmod", "syscall__chmod", "bit setuid ou setgid ligado"),
    ("fchmodat", "syscall__fchmodat", "bit setuid ou setgid ligado"),
    ("io_uring_setup", "syscall__io_uring_setup", "io_uring criado"),
    ("userfaultfd", "syscall__userfaultfd", "userfaultfd criado"),
)

# Probes on internal kernel functions (no syscall prefix), optional.
FUNCOES_OPCIONAIS = (
    ("commit_creds", "si_kp_commit_creds", "mudanca de credencial"),
    ("vfs_unlink", "si_kp_vfs_unlink", "arquivo apagado"),
    ("vfs_rename", "si_kp_vfs_rename", "arquivo renomeado"),
    ("udp_sendmsg", "si_kp_udp_sendmsg", "consulta DNS (nome do destino)"),
    # [C-022] SNI: the name stated BY the TLS connection, which covers the case
    # with no DNS query at all (cache, fixed IP, DoH).
    ("tcp_sendmsg", "si_kp_tcp_sendmsg", "SNI do ClientHello TLS (nome do destino)"),
)

# Event channels: the main one is mandatory; the others depend on optional
# probes, and their absence does not take down the collection.
CANAL_PRINCIPAL = "events"
CANAIS_OPCIONAIS = (("dns_events", "DNS"), ("tls_events", "TLS/SNI"),
                    ("args_events", "argumentos do execve"))


def bytes_do_campo(evento, campo, tamanho):
    """
    tamanho raw bytes of an event field, without the cut at the first zero
    that ctypes makes when reading a char array. Used by both engines.
    """
    try:
        deslocamento = getattr(type(evento), campo).offset
        return ctypes.string_at(ctypes.addressof(evento) + deslocamento, tamanho)
    except Exception:
        return bytes(getattr(evento, campo, b"") or b"")[:tamanho]


def bcc_importa():
    """The imported bcc module, or raises ImportError (only when BCC is used)."""
    from bcc import BPF   # [AUD-109] Import only in the BCC engine.
    return BPF


class BackendBcc(object):
    """Probes compiled on the fly by BCC, from src/probes/base_trace.c."""

    nome = "bcc"

    def __init__(self, log=print):
        self.bpf = None
        self.opcionais = {}
        self._log = log
        # The channels (perf buffers) are opened ONCE in the process lifetime:
        # BCC opens one descriptor per CPU on every open and does not close the
        # previous ones, and reopening every cycle exhausted the agent
        # descriptors in about two hours (see the history in engine._poll_loop).
        self._canais_abertos = False

    # ------------------------------------------------------------------
    # CARGA
    # ------------------------------------------------------------------
    def carregar(self):
        """
        Compiles base_trace.c and attaches the probes. Raises the failure
        exception after releasing the partial object (with it set, the next
        cycle would not retry and the read would run on it).
        """
        try:
            BPF = bcc_importa()
            self.bpf = BPF(text=load_probe_source("base_trace.c"))
            b = self.bpf
            b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="syscall__execve")
            b.attach_kprobe(event=b.get_syscall_fnname("openat"), fn_name="syscall__openat")
            b.attach_kprobe(event="tcp_v4_connect", fn_name="si_kp_tcp_v4_connect")
            # IPv6 is OPTIONAL: a kernel without the function (IPv6 compiled out)
            # would make the attach raise and take down ALL probes with it.
            self.opcionais = {}
            self._anexar_opcional("tcp_v6_connect", "si_kp_tcp_v6_connect", "conexao IPv6")
            for chamada, funcao, desc in SYSCALLS_OPCIONAIS:
                self._anexar_opcional(b.get_syscall_fnname(chamada), funcao, desc)
            for evento, funcao, desc in FUNCOES_OPCIONAIS:
                self._anexar_opcional(evento, funcao, desc)
            # Accepted connection: it is a kretprobe, the socket only exists on return.
            try:
                b.attach_kretprobe(event="inet_csk_accept", fn_name="si_kr_inet_csk_accept")
                self.opcionais["inet_csk_accept"] = True
                self._log("[+] eBPF: inet_csk_accept (conexao aceita) anexada.")
            except Exception as exc:
                self.opcionais["inet_csk_accept"] = False
                self._log("[!] eBPF: inet_csk_accept INDISPONIVEL: %s" % exc)
            # Process exit is a tracepoint: BCC attaches it by name on its own.
            # Disk latency.
            b.attach_kprobe(event="vfs_read", fn_name="si_kp_vfs_read")
            b.attach_kretprobe(event="vfs_read", fn_name="si_kr_vfs_read")
            b.attach_kprobe(event="vfs_write", fn_name="si_kp_vfs_write")
            b.attach_kretprobe(event="vfs_write", fn_name="si_kr_vfs_write")
        except Exception:
            self.descarregar(silencioso=True)
            raise

    def _anexar_opcional(self, evento, funcao, descricao):
        """Attaches a probe whose absence is acceptable and RECORDS the outcome."""
        try:
            self.bpf.attach_kprobe(event=evento, fn_name=funcao)
            self.opcionais[evento] = True
            self._log("[+] eBPF: %s (%s) anexada." % (evento, descricao))
            return True
        except Exception as exc:
            self.opcionais[evento] = False
            self._log("[!] eBPF: %s (%s) INDISPONIVEL neste kernel: %s"
                      % (evento, descricao, exc))
            return False

    # ------------------------------------------------------------------
    # NIVEL E JANELA
    # ------------------------------------------------------------------
    def ajustar(self, indice, valor):
        """si_nivel map: index 0 is the level (0 none, 1 security, 2 all), 1 the window."""
        tabela = self.bpf["si_nivel"]
        tabela[tabela.Key(int(indice))] = tabela.Leaf(int(valor))

    def definir_filtro(self, pid):
        """In BCC the agent PID is compiled into the source (loader.py)."""
        return None

    # ------------------------------------------------------------------
    # CANAIS DE EVENTOS
    # ------------------------------------------------------------------
    def _decodifica(self, canal, tratador):
        """[AUD-110] The handler receives the decoded event, never (cpu, data, size)."""
        tabela = self.bpf[canal]
        return lambda _cpu, dados, _tam: tratador(tabela.event(dados))

    def abrir_canais(self, tratadores, ao_perder):
        """
        Opens the channels once in the process lifetime. tratadores: {channel:
        function(event)}; ao_perder(count) receives the buffer-full warning
        (C-026).
        """
        if self._canais_abertos:
            return
        self.bpf[CANAL_PRINCIPAL].open_perf_buffer(
            self._decodifica(CANAL_PRINCIPAL, tratadores[CANAL_PRINCIPAL]),
            lost_cb=ao_perder)
        for canal, desc in CANAIS_OPCIONAIS:
            if canal not in tratadores:
                continue
            try:
                self.bpf[canal].open_perf_buffer(self._decodifica(canal, tratadores[canal]),
                                                 lost_cb=ao_perder)
            except Exception as exc:
                self._log("[!] eBPF: canal %s indisponivel: %s" % (desc, exc))
        self._canais_abertos = True

    def sondar(self, ms=200):
        """Drains the channels for up to ms milliseconds."""
        self.bpf.perf_buffer_poll(timeout=int(ms))

    def evento(self, canal, dados):
        """Decoded event (structure with the fields of base_trace.c)."""
        return self.bpf[canal].event(dados)

    bytes_do_campo = staticmethod(bytes_do_campo)

    # ------------------------------------------------------------------
    # PER-PROCESS MAPS
    # ------------------------------------------------------------------
    def somas_de_io(self):
        """[C-174] (pid, lidos, gravados, latencia_ns, operacoes) do mapa io_soma."""
        for k, v in self.bpf["io_soma"].items():
            yield (k.value, int(v.lidos), int(v.gravados), int(v.latencia_ns),
                   int(v.operacoes))

    def por_pid(self, mapa):
        """(pid, value) from a per-process count map."""
        for k, v in self.bpf[mapa].items():
            yield k.value, int(v.value)

    def zerar(self, *mapas):
        """Esvazia os mapas dados."""
        for mapa in mapas:
            self.bpf[mapa].clear()

    # ------------------------------------------------------------------
    # FIM
    # ------------------------------------------------------------------
    def descarregar(self, silencioso=False):
        """Detaches the probes and releases the object (C-130)."""
        if self.bpf is None:
            return
        try:
            import atexit
            atexit.unregister(self.bpf.cleanup)
        except Exception:
            pass
        try:
            self.bpf.cleanup()
        except Exception as exc:
            if not silencioso:
                self._log("[!] eBPF: falha ao desanexar as sondas: %s" % exc)
        self.bpf = None
        self._canais_abertos = False
