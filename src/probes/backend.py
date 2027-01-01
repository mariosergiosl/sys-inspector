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
#                somas_de_io()                 (pid, read, written, latency, ops, start)
#                por_pid(mapa)                 (pid, value, start) from a count map
#                zerar(*mapas)                 empties maps
#                descarregar()                 detaches and releases the object
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes
import os
import re

from src.probes import retornos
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
    # [F-813] The newer calls: mount(8) uses only these since util-linux 2.40.
    ("move_mount", "syscall__move_mount", "montagem de sistema de arquivos"),
    ("mount_setattr", "syscall__mount_setattr", "opcoes de montagem alteradas"),
    ("fsconfig", "syscall__fsconfig", "remontagem de sistema de arquivos"),
    # [C-170] File anti-forensics.
    ("utimensat", "syscall__utimensat", "data de arquivo alterada"),
    # [F-816] Other calls with the effect of one that is observed.
    ("utime", "syscall__utime", "data de arquivo alterada"),
    ("utimes", "syscall__utimes", "data de arquivo alterada"),
    ("futimesat", "syscall__futimesat", "data de arquivo alterada"),
    ("pkey_mprotect", "syscall__pkey_mprotect", "memoria virando executavel"),
    ("clone", "syscall__clone", "processo criado em namespace novo"),
    ("clone3", "syscall__clone3", "processo criado em namespace novo"),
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
    # [F-520] Other ways to open a file and to set setuid.
    ("open", "syscall__open", "abertura de arquivo"),
    ("creat", "syscall__creat", "abertura de arquivo"),
    ("openat2", "syscall__openat2", "abertura de arquivo"),
    ("fchmod", "syscall__fchmod", "bit setuid ou setgid ligado"),
    ("fchmodat2", "syscall__fchmodat2", "bit setuid ou setgid ligado"),
)

# The same calls made by 32-bit programs: (program si_32_*, kernel names). Each name may
# exist as __ia32_compat_sys_ and as __ia32_sys_; which one the kernel uses changed with
# the version, so the program goes on all that exist (one call enters through only one).
# kexec_file_load is out: it has no 32-bit number.
ENTRADAS_DE_32_BITS = tuple((c, (c,)) for c in (
    "execve", "execveat", "openat", "open", "creat", "openat2", "chmod", "fchmod", "fchmodat",
    "fchmodat2", "memfd_create", "truncate", "ftruncate", "mknod", "mknodat", "mount",
    "pivot_root", "bind", "socketcall", "ptrace", "process_vm_readv", "process_vm_writev",
    "mprotect", "bpf", "setns", "unshare", "init_module", "finit_module", "kexec_load",
    "io_uring_setup", "userfaultfd", "move_mount", "mount_setattr", "fsconfig", "pkey_mprotect", "clone3")) + (
    ("utimensat", ("utimensat", "utimensat_time32")),
    ("utime", ("utime", "utime32")),
    ("utimes", ("utimes", "utimes_time32")),
    ("futimesat", ("futimesat", "futimesat_time32")),
    ("clone", ("clone", "ia32_clone", "x86_clone")),
    ("truncate64", ("ia32_truncate64", "x86_truncate64")),
    ("ftruncate64", ("ia32_ftruncate64", "x86_ftruncate64")))


def entradas_de_32_bits(ler=None):
    """
    [(program, kernel function)] of the 32-bit entries of this kernel; empty when it runs
    no 32-bit program or has another architecture.
    """
    def do_kernel():
        with open("/proc/kallsyms") as arq:
            return [ln for ln in arq if " __ia32_" in ln]
    try:
        presentes = set(ln.split()[2] for ln in (ler or do_kernel)() if len(ln.split()) >= 3)
    except (IOError, OSError):
        return []
    return [("si_32_" + programa, prefixo + nome) for programa, nomes in ENTRADAS_DE_32_BITS
            for nome in nomes for prefixo in ("__ia32_compat_sys_", "__ia32_sys_")
            if prefixo + nome in presentes]


# Probes on internal kernel functions (no syscall prefix), optional.
FUNCOES_OPCIONAIS = (
    ("commit_creds", "si_kp_commit_creds", "mudanca de credencial"),
    ("vfs_unlink", "si_kp_vfs_unlink", "arquivo apagado"),
    ("vfs_rename", "si_kp_vfs_rename", "arquivo renomeado"),
    ("do_truncate", "si_kp_do_truncate", "arquivo zerado na abertura"),
    ("udp_sendmsg", "si_kp_udp_sendmsg", "consulta DNS (nome do destino)"),
    ("udpv6_sendmsg", "si_kp_udpv6_sendmsg", "consulta DNS a servidor IPv6"),
    # [C-022] SNI: the name stated BY the TLS connection, which covers the case
    # with no DNS query at all (cache, fixed IP, DoH).
    ("tcp_sendmsg", "si_kp_tcp_sendmsg", "SNI do ClientHello TLS (nome do destino)"),
    # [F-518] Reads and writes outside vfs_read and vfs_write.
    ("vfs_readv", "si_kp_vfs_readv", "leitura em disco por vetor"),
    ("vfs_writev", "si_kp_vfs_writev", "gravacao em disco por vetor"),
    ("aio_read", "si_kp_aio_read", "leitura assincrona (AIO)"),
    ("aio_write", "si_kp_aio_write", "gravacao assincrona (AIO)"),
    ("aio_complete_rw", "si_kp_aio_complete_rw", "fim de operacao AIO"),
    ("io_read", "si_kp_io_read", "leitura por io_uring"),
    ("io_write", "si_kp_io_write", "gravacao por io_uring"),
    ("io_complete_rw", "si_kp_io_complete_rw", "fim de operacao io_uring"),
    # [F-833] A file opened without a system call to open it.
    ("__io_openat_prep", "si_kp_io_openat", "abertura de arquivo por io_uring"),
    # [F-890] The copy the kernel makes of a text that was not in memory at the entry of the call.
    ("filename_lookup", "si_kp_nome_copiado", "caminho copiado pelo kernel"),
    ("shmem_file_setup", "si_kp_memfd_copiado", "nome de memfd copiado pelo kernel"),
    ("security_socket_bind", "si_kp_bind_copiado", "endereco copiado pelo kernel"),
    ("kernel_clone", "si_kp_clone_copiado", "opcoes do clone3 copiadas pelo kernel"),
)

# [F-890] Other functions that receive the copy of a path, each where the kernel has it: the openings
# (the first name until 6.x, the second after it) and the creation of a special file.
NOMES_COPIADOS = ("do_filp_open", "do_file_open", "filename_create", "__filename_create")


def nomes_copiados(ler=None):
    """The functions of NOMES_COPIADOS this kernel has; one of filename_create, that calls the other."""
    def do_kernel():
        with open("/proc/kallsyms") as arq:
            return [ln for ln in arq if "_open" in ln or "filename_create" in ln]
    try:
        presentes = set(ln.split()[2] for ln in (ler or do_kernel)() if len(ln.split()) == 3)
    except (IOError, OSError):
        return []
    achados = [nome for nome in NOMES_COPIADOS if nome in presentes]
    return [nome for nome in achados if nome != "__filename_create" or "filename_create" not in achados]


# [F-519] Simultaneous calls a return probe follows. The kernel default (10, or twice
# the CPUs) lost 84% of the reads of 64 threads on a slow disk (kernel 6.4).
RETORNOS_SIMULTANEOS = retornos.SIMULTANEOS

# [F-705] Maps of operations in progress and the places in use, emptied with the sums. In continuous
# mode an asynchronous operation in progress when the window opens is not measured.
MAPAS_EM_ANDAMENTO = ("io_start", "io_start_root", "io_async", "io_uring_nome", "si_lugares")
SEM_LUGAR = "mapas"             # name of the measures not counted because a map was full for everyone
COMUNS = 0xfffffffe             # SI_COMUNS


MOSTRA_RAIZ = 0x53490001        # SI_MOSTRA_RAIZ of common.h


def mostrar_raiz(caminho="/proc/1/root"):
    """
    Shows the probes the folder at the root of the host, where the path of a removed file ends.

    The size is refused by the kernel (the descriptor is of a folder, open for reading): the
    call changes nothing, and the probe on ftruncate() only keeps the folder. Without it, a
    root inside the file system (btrfs with snapshots) gives cut paths.
    """
    try:
        fd = os.open(caminho, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as exc:
        print("[!] eBPF: raiz do host sem leitura, caminhos removidos podem sair cortados: %s" % exc)
        return
    try:
        os.ftruncate(fd, MOSTRA_RAIZ)
    except OSError:
        pass
    finally:
        os.close(fd)


def separa_chave(chave):
    """(PID, start in ticks) of the key of a process (si_chave_do_processo)."""
    return chave & 0xffffffff, chave >> 32


class Recusas(object):
    """[F-705] Measures not counted for lack of a place, kept when the map of places is emptied."""

    def __init__(self):
        self.guardadas = {}

    @staticmethod
    def _por_usuario(lugares):
        saida = {}
        for chave, recusados in lugares:
            dono = chave & 0xffffffff
            if recusados and dono != COMUNS:
                nome = "UID %d" % dono
                saida[nome] = saida.get(nome, 0) + int(recusados)
        return saida

    def guardar(self, lugares):
        for nome, n in self._por_usuario(lugares).items():
            self.guardadas[nome] = self.guardadas.get(nome, 0) + n

    def total(self, lugares, cheios, base):
        """base plus, by user, everything refused since the probes were loaded."""
        saida = dict(base)
        for origem in (self.guardadas, self._por_usuario(lugares)):
            for nome, n in origem.items():
                saida[nome] = saida.get(nome, 0) + n
        if cheios:
            saida[SEM_LUGAR] = int(cheios)
        return saida


FORMATO_DO_FIM_URING = "/sys/kernel/%s/events/io_uring/io_uring_complete/format"


def formato_uring_conhecido(ler=None):
    """True when io_uring_complete has req at 16 and res at 32, as base_trace.c reads it."""
    def do_sistema():
        for pasta in ("tracing", "debug/tracing"):
            try:
                with open(FORMATO_DO_FIM_URING % pasta) as arq:
                    return arq.read()
            except (IOError, OSError):
                continue
        return ""
    texto = (ler or do_sistema)()
    return (re.search(r"\*\s*req;\s*offset:16;\s*size:8;", texto) is not None
            and re.search(r"\bres;\s*offset:32;\s*size:4;", texto) is not None)


# Event channels: the main one is mandatory; the others depend on optional
# probes, and their absence does not take down the collection.
CANAL_PRINCIPAL = "events"
CANAL_RARO = "events_raros"     # [F-695] same structure and same handler as the main one
# [F-865] Channel -> the one with the same structure and the same handler. Root has its own, that
# the events of a common user cannot fill.
CANAIS_A_PARTE = ((CANAL_RARO, CANAL_PRINCIPAL), ("events_de_root", CANAL_PRINCIPAL),
                  ("args_de_root", "args_events"))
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


def paginas_por_cpu(cpus):
    """
    Pages of the event channel of each CPU. With 64 pages, 64 connections accepted at
    once on a host with 2 CPUs filled the channel; with many CPUs the total memory
    is what limits.
    """
    return 512 if (cpus or 1) <= 4 else 256 if cpus <= 16 else 64


class BackendBcc(object):
    """Probes compiled on the fly by BCC, from src/probes/base_trace.c."""

    nome = "bcc"

    def __init__(self, log=print):
        self.bpf = None
        self.opcionais = {}
        self._recusas = Recusas()
        self.retornos_no_limite = []     # functions left with the kernel limit of simultaneous returns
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
            retornos.limpar_abandonados()
            self.bpf = BPF(text=load_probe_source("base_trace.c"))
            b = self.bpf
            b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="syscall__execve")
            b.attach_kprobe(event=b.get_syscall_fnname("openat"), fn_name="syscall__openat")
            b.attach_kprobe(event="tcp_v4_connect", fn_name="si_kp_tcp_v4_connect")
            # IPv6 is OPTIONAL: a kernel without the function (IPv6 compiled out)
            # would make the attach raise and take down ALL probes with it.
            self.opcionais, self.retornos_no_limite = {}, []
            self._anexar_opcional("tcp_v6_connect", "si_kp_tcp_v6_connect", "conexao IPv6")
            for chamada, funcao, desc in SYSCALLS_OPCIONAIS:
                self._anexar_opcional(b.get_syscall_fnname(chamada), funcao, desc)
            for programa, entrada in entradas_de_32_bits():
                self._anexar_opcional(entrada, programa, "programa de 32 bits")
            for entrada in nomes_copiados():
                self._anexar_opcional(entrada, "si_kp_nome_copiado", "caminho copiado pelo kernel")
            for evento, funcao, desc in FUNCOES_OPCIONAIS:
                self._anexar_opcional(evento, funcao, desc)
            # Accepted connection: it is a kretprobe, the socket only exists on return.
            try:
                self._anexar_retorno("inet_csk_accept", "si_kr_inet_csk_accept")
                self.opcionais["inet_csk_accept"] = True
                self._log("[+] eBPF: inet_csk_accept (conexao aceita) anexada.")
            except Exception as exc:
                self.opcionais["inet_csk_accept"] = False
                self._log("[!] eBPF: inet_csk_accept INDISPONIVEL: %s" % exc)
            # Process exit is a tracepoint: BCC attaches it by name on its own.
            # Disk latency.
            b.attach_kprobe(event="vfs_read", fn_name="si_kp_vfs_read")
            self._anexar_retorno("vfs_read", "si_kr_vfs_read")
            b.attach_kprobe(event="vfs_write", fn_name="si_kp_vfs_write")
            self._anexar_retorno("vfs_write", "si_kr_vfs_write")
            self._anexar_io_fora_do_vfs()
            # Tracepoints attached by BCC as it loads the program: without them it does not load.
            self.opcionais["module_load"] = True
        except Exception:
            self.descarregar(silencioso=True)
            raise

    def _anexar_retorno(self, evento, funcao):
        """Return probe with room for many simultaneous calls; the default where refused."""
        try:
            self.bpf.attach_kretprobe(event=evento, fn_name=funcao,
                                      maxactive=RETORNOS_SIMULTANEOS)
        except Exception:
            # Older BCC without the argument, or kernel that refuses it.
            self.bpf.attach_kretprobe(event=evento, fn_name=funcao)
            self.retornos_no_limite.append(evento)

    def medidas_perdidas(self):
        """[F-697, F-705] {function or user: measures not counted} since the probes were loaded."""
        return self._recusas.total(self._lugares(), self.bpf["si_sem_lugar"][0].value, retornos.perdidos())

    def passagens_puladas(self):
        """[F-883] {program: runs the kernel skipped} since the probes were loaded."""
        return retornos.puladas(dict((n.decode() if isinstance(n, bytes) else n, f.fd)
                                     for n, f in self.bpf.funcs.items()))

    def _lugares(self):
        return [(k.value, v.recusados) for k, v in self.bpf["si_lugares"].items()]

    def lugares_em_uso(self):
        """{(map, user): places in use}."""
        return dict(((k.value >> 32, k.value & 0xffffffff), int(v.usados))
                    for k, v in self.bpf["si_lugares"].items())

    def _anexar_io_fora_do_vfs(self):
        """[F-518] Return of the vector calls and end of the io_uring operations."""
        for evento, retorno in (("vfs_readv", "si_kr_vfs_readv"), ("vfs_writev", "si_kr_vfs_writev")):
            nome = "%s (retorno)" % evento
            self.opcionais[nome] = False
            if not self.opcionais.get(evento):
                continue
            try:
                self._anexar_retorno(evento, retorno)
                self.opcionais[nome] = True
            except Exception as exc:
                self._log("[!] eBPF: %s INDISPONIVEL neste kernel: %s" % (nome, exc))
        # Before kernel 4.18 the end of an AIO operation has another name.
        if not self.opcionais.get("aio_complete_rw"):
            if self._anexar_opcional("aio_complete", "si_kp_aio_complete_rw",
                                     "fim de operacao AIO"):
                self.opcionais["aio_complete_rw"] = True
        self.opcionais["io_uring_complete"] = False
        if formato_uring_conhecido():
            try:
                self.bpf.attach_tracepoint(tp="io_uring:io_uring_complete",
                                           fn_name="si_tp_io_uring_complete")
                self.opcionais["io_uring_complete"] = True
            except Exception as exc:
                self._log("[!] eBPF: io_uring_complete INDISPONIVEL: %s" % exc)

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
        mostrar_raiz()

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
        function(event)}; ao_perder(count, channel) receives the buffer-full warning
        (C-026).
        """
        if self._canais_abertos:
            return
        self.bpf[CANAL_PRINCIPAL].open_perf_buffer(
            self._decodifica(CANAL_PRINCIPAL, tratadores[CANAL_PRINCIPAL]),
            page_cnt=paginas_por_cpu(os.cpu_count()), lost_cb=lambda n: ao_perder(n, CANAL_PRINCIPAL))
        # [F-696] Without page_cnt BCC gives 8 pages, 32 KiB, to each CPU.
        paginas = max(paginas_por_cpu(os.cpu_count()) // 4, 8)
        for canal, igual in CANAIS_A_PARTE:
            if igual in tratadores:
                self.bpf[canal].open_perf_buffer(self._decodifica(canal, tratadores[igual]),
                                                 page_cnt=paginas_por_cpu(os.cpu_count()) if canal == CANAL_RARO
                                                 else paginas,
                                                 lost_cb=lambda n, canal=canal: ao_perder(n, canal))
        for canal, desc in CANAIS_OPCIONAIS:
            if canal not in tratadores:
                continue
            try:
                self.bpf[canal].open_perf_buffer(self._decodifica(canal, tratadores[canal]), page_cnt=paginas,
                                                 lost_cb=lambda n, canal=canal: ao_perder(n, canal))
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
        """[C-174] (pid, lidos, gravados, latencia_ns, operacoes, inicio) do mapa io_soma."""
        for k, v in self.bpf["io_soma"].items():
            pid, inicio = separa_chave(k.value)
            yield (pid, int(v.lidos), int(v.gravados), int(v.latencia_ns), int(v.operacoes), inicio)

    def cortes(self):
        """[F-702] {(class, user): events cut by the quota per second, since the probes were loaded}."""
        return dict(((k.value >> 32, k.value & 0xffffffff), int(v.cortados))
                    for k, v in self.bpf["si_cota"].items() if v.cortados)

    def por_pid(self, mapa):
        """(pid, value, start in ticks) from a per-process count map."""
        for k, v in self.bpf[mapa].items():
            pid, inicio = separa_chave(k.value)
            yield pid, int(v.value), inicio

    def zerar(self, *mapas):
        """Esvazia os mapas dados."""
        for mapa in mapas:
            if mapa == "si_lugares":
                self._recusas.guardar(self._lugares())
            if mapa == "io_uring_nome":
                continue        # only in the CO-RE object
            tabela = self.bpf[mapa]
            try:
                tabela.items_delete_batch()
            except Exception:
                # Kernel before 5.6, or a BCC without it.
                tabela.clear()

    # ------------------------------------------------------------------
    # FIM
    # ------------------------------------------------------------------
    def _fechar_canais(self):
        """
        [F-819] Closes the channels while the numbers of their descriptors are still of this engine. BCC
        leaves that to the garbage collector, in a cycle of references: it came later, by the same numbers,
        and erased the channels of the next engine of the process, which stopped receiving without a loss.
        """
        for tabela in list(getattr(self.bpf, "tables", {}).values()):
            for cpu in list(getattr(tabela, "_open_key_fds", ())):
                try:
                    del tabela[cpu]
                except Exception as exc:
                    tabela._open_key_fds.pop(cpu, None)
                    self._log("[!] eBPF: canal nao fechado na CPU %s: %s" % (cpu, exc))

    def descarregar(self, silencioso=False):
        """Detaches the probes and releases the object (C-130)."""
        if self.bpf is None:
            return
        try:
            import atexit
            atexit.unregister(self.bpf.cleanup)
        except Exception:
            pass
        self._fechar_canais()
        try:
            self.bpf.cleanup()
        except Exception as exc:
            if not silencioso:
                self._log("[!] eBPF: falha ao desanexar as sondas: %s" % exc)
        self.bpf = None
        self._canais_abertos = False
