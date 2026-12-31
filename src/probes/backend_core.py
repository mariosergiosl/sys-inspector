# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/probes/backend_core.py
# DESCRIPTION: CO-RE probe engine (C-024, D-051): loads the prebuilt object
#              src/probes/core/base_trace.bpf.o through libbpf, called
#              directly through ctypes, as BCC does with its own library. Same
#              contract as BackendBcc (src/probes/backend.py): the engine does not
#              know which of the two is loaded.
#
#              Why ctypes and not a loader in a separate process (the one from
#              the audit study): the separate process sent text and lost
#              data (DNS and SNI only with their length, file name cut at the
#              first zero) and could not reach the maps (level, counters). Here
#              the handler receives the structure with the raw bytes, and the maps
#              are read and cleared through their descriptor.
#
#              Host requirements: kernel with BTF (/sys/kernel/btf/vmlinux),
#              ring buffer (kernel 5.8 or newer) and libbpf 1.x (the ksyscall/
#              sections of the object need libbpf 1.0 or newer). If one is missing,
#              disponivel() says which, and the engine choice falls back to BCC.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes
import ctypes.util
import errno
import os
import platform
import re
import threading
import time

from src.probes import retornos
from src.probes.backend import (bytes_do_campo, CANAL_PRINCIPAL, CANAIS_A_PARTE, CANAIS_OPCIONAIS,
                                RETORNOS_SIMULTANEOS, Recusas,
                                separa_chave, mostrar_raiz, entradas_de_32_bits, nomes_copiados)

# Compiled object: next to the code (development copy) or where the
# agent package installs it.
CANDIDATOS_DO_OBJETO = (
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "core", "base_trace.bpf.o"),
    "/usr/lib/sys-inspector/base_trace.bpf.o",
)


def objeto_padrao(existe=os.path.exists):
    """First CO-RE object present, or the first candidate (for the message)."""
    return next((c for c in CANDIDATOS_DO_OBJETO if existe(c)), CANDIDATOS_DO_OBJETO[0])


OBJETO_PADRAO = objeto_padrao()
BTF = "/sys/kernel/btf/vmlinux"
KERNEL_MINIMO = (5, 8)            # BPF_MAP_TYPE_RINGBUF
LIBBPF_MINIMA = (1, 0)
TASK_COMM_LEN = 16
SI_ARG = 48


# ------------------------------------------------------------------------------
# STRUCTURES (mirror of src/probes/core/common.h and of base_trace.c)
# ------------------------------------------------------------------------------
class EventoT(ctypes.Structure):
    """struct event_data_t."""
    _fields_ = [("pid", ctypes.c_uint32), ("ppid", ctypes.c_uint32),
                ("uid", ctypes.c_uint32), ("loginuid", ctypes.c_uint32),
                ("comm", ctypes.c_char * TASK_COMM_LEN), ("filename", ctypes.c_char * 256),
                ("type_id", ctypes.c_char), ("saddr", ctypes.c_uint32),
                ("daddr", ctypes.c_uint32), ("sport", ctypes.c_uint16),
                ("dport", ctypes.c_uint16), ("ip_ver", ctypes.c_uint8),
                ("daddr6", ctypes.c_uint8 * 16), ("new_uid", ctypes.c_uint32),
                ("new_euid", ctypes.c_uint32), ("exit_code", ctypes.c_uint32),
                ("proto", ctypes.c_uint32), ("net_len", ctypes.c_uint64),
                ("mem_vsz", ctypes.c_uint64), ("mem_peak_rss", ctypes.c_uint64),
                ("io_bytes", ctypes.c_uint64), ("io_latency_ns", ctypes.c_uint64),
                ("inspector_pid", ctypes.c_uint32), ("prio", ctypes.c_int32),
                ("valor", ctypes.c_uint64), ("inicio", ctypes.c_uint64),
                ("quando", ctypes.c_uint64), ("exe_ino", ctypes.c_uint64),
                ("marcas", ctypes.c_uint32), ("exe_dev", ctypes.c_uint32),
                ("exe_ger", ctypes.c_uint32)]


class ArgsT(ctypes.Structure):
    """struct args_event_t."""
    _fields_ = [("pid", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("inicio", ctypes.c_uint64),
                ("quando", ctypes.c_uint64), ("dirfd", ctypes.c_int32), ("via_fd", ctypes.c_uint8),
                ("mais", ctypes.c_uint8), ("falhas", ctypes.c_uint16), ("args", ctypes.c_char * (4 * SI_ARG)),
                ("filename", ctypes.c_char * 256)]


class DnsT(ctypes.Structure):
    """struct dns_event_t."""
    _fields_ = [("pid", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("inicio", ctypes.c_uint64),
                ("comm", ctypes.c_char * TASK_COMM_LEN),
                ("payload", ctypes.c_uint8 * 128), ("payload_len", ctypes.c_uint16), ("incompleto", ctypes.c_uint16),
                ("segmento", ctypes.c_uint16), ("total", ctypes.c_uint16)]


class TlsT(ctypes.Structure):
    """struct tls_event_t."""
    _fields_ = [("pid", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("inicio", ctypes.c_uint64),
                ("conexao", ctypes.c_uint64), ("posicao", ctypes.c_uint32),
                ("comm", ctypes.c_char * TASK_COMM_LEN),
                ("payload_len", ctypes.c_uint16), ("payload", ctypes.c_uint8 * 512)]


class IoSomaT(ctypes.Structure):
    """struct io_soma_t."""
    _fields_ = [("lidos", ctypes.c_uint64), ("gravados", ctypes.c_uint64),
                ("latencia_ns", ctypes.c_uint64), ("operacoes", ctypes.c_uint64)]


class LugarT(ctypes.Structure):
    """struct si_lugar_t."""
    _fields_ = [("recusados", ctypes.c_uint64), ("usados", ctypes.c_int32), ("reservado", ctypes.c_uint32)]


class CotaT(ctypes.Structure):
    """struct si_cota_t."""
    _fields_ = [("inicio", ctypes.c_uint64), ("cortados", ctypes.c_uint64),
                ("usados", ctypes.c_uint32), ("reservado", ctypes.c_uint32)]


# [F-883] The kernel runs no kprobe in a CPU while a map is read there, and a preemptible kernel may
# give that CPU to another process in the middle of the read. Read at every poll, thousands of times
# a second under load, the counts of the losses made whole turns of other processes be missed.
ENTRE_LEITURAS_DAS_PERDAS = 0.25
# Order of the SI_CANAL_* indexes of si_perdidos.
CANAIS_DAS_PERDAS = ("events", "events_raros", "args_events", "dns_events", "tls_events",
                     "events_de_root", "args_de_root")
ESTRUTURA_DO_CANAL = {"events": EventoT, "events_raros": EventoT, "args_events": ArgsT,
                      "events_de_root": EventoT, "args_de_root": ArgsT,
                      "dns_events": DnsT, "tls_events": TlsT}

# Object programs: (name in the .bpf.c, symbol recorded in opcionais, description,
# mandatory). The syscall symbol follows the BCC one (architecture
# prefix), so the two opcionais lists can be compared.
PROGRAMAS = (
    ("si_sys_execve", "sys:execve", "execucao de programa", True),
    ("si_sys_openat", "sys:openat", "abertura de arquivo", True),
    ("si_kp_vfs_read", "vfs_read", "leitura em disco", True),
    ("si_kr_vfs_read", "vfs_read (retorno)", "leitura em disco", True),
    ("si_kp_vfs_write", "vfs_write", "gravacao em disco", True),
    ("si_kr_vfs_write", "vfs_write (retorno)", "gravacao em disco", True),
    ("si_kp_tcp_v4_connect", "tcp_v4_connect", "conexao IPv4", True),
    # [F-612] The program was replaced: only here an execution is a fact.
    ("si_tp_sched_process_exec", "sched_process_exec", "programa executado", True),
    ("si_tp_sched_process_exit", "sched_process_exit", "fim de processo", True),
    ("si_kp_tcp_v6_connect", "tcp_v6_connect", "conexao IPv6", False),
    ("si_kp_commit_creds", "commit_creds", "mudanca de credencial", False),
    ("si_sys_init_module", "sys:init_module", "carga de modulo de kernel", False),
    ("si_sys_finit_module", "sys:finit_module", "carga de modulo por descritor", False),
    # [F-797] After the signature check and before the code of the module runs.
    ("si_tp_module_load", "module_load", "modulo aceito pelo kernel", False),
    ("si_sys_bind", "sys:bind", "socket passando a escutar", False),
    ("si_kr_inet_csk_accept", "inet_csk_accept", "conexao aceita", False),
    ("si_sys_ptrace", "sys:ptrace", "leitura/injecao em processo alheio", False),
    ("si_sys_process_vm_readv", "sys:process_vm_readv", "leitura de memoria alheia", False),
    ("si_sys_memfd_create", "sys:memfd_create", "arquivo so em memoria (fileless)", False),
    ("si_sys_mprotect", "sys:mprotect", "memoria virando executavel", False),
    ("si_sys_bpf", "sys:bpf", "uso de eBPF por terceiros", False),
    ("si_kp_vfs_unlink", "vfs_unlink", "arquivo apagado", False),
    ("si_kp_vfs_rename", "vfs_rename", "arquivo renomeado", False),
    ("si_kp_do_truncate", "do_truncate", "arquivo zerado na abertura", False),
    ("si_sys_setns", "sys:setns", "entrada em namespace alheio", False),
    ("si_sys_unshare", "sys:unshare", "criacao de namespace", False),
    ("si_sys_kexec_load", "sys:kexec_load", "troca de kernel", False),
    ("si_kp_udp_sendmsg", "udp_sendmsg", "consulta DNS (nome do destino)", False),
    ("si_kp_udpv6_sendmsg", "udpv6_sendmsg", "consulta DNS a servidor IPv6", False),
    ("si_kp_tcp_sendmsg", "tcp_sendmsg", "SNI do ClientHello TLS (nome do destino)", False),
    ("si_sys_mount", "sys:mount", "montagem de sistema de arquivos", False),
    # [F-813] The newer calls: mount(8) uses only these since util-linux 2.40.
    ("si_sys_move_mount", "sys:move_mount", "montagem de sistema de arquivos", False),
    ("si_sys_mount_setattr", "sys:mount_setattr", "opcoes de montagem alteradas", False),
    ("si_sys_fsconfig", "sys:fsconfig", "remontagem de sistema de arquivos", False),
    # [F-816] Other calls with the effect of one that is observed.
    ("si_sys_utime", "sys:utime", "data de arquivo alterada", False),
    ("si_sys_utimes", "sys:utimes", "data de arquivo alterada", False),
    ("si_sys_futimesat", "sys:futimesat", "data de arquivo alterada", False),
    ("si_sys_pkey_mprotect", "sys:pkey_mprotect", "memoria virando executavel", False),
    ("si_sys_clone", "sys:clone", "processo criado em namespace novo", False),
    ("si_sys_clone3", "sys:clone3", "processo criado em namespace novo", False),
    ("si_sys_utimensat", "sys:utimensat", "data de arquivo alterada", False),
    ("si_sys_truncate", "sys:truncate", "arquivo zerado ou cortado", False),
    ("si_sys_ftruncate", "sys:ftruncate", "arquivo zerado ou cortado por descritor", False),
    ("si_sys_mknodat", "sys:mknodat", "arquivo especial criado", False),
    ("si_sys_mknod", "sys:mknod", "arquivo especial criado", False),
    ("si_sys_pivot_root", "sys:pivot_root", "troca da raiz do sistema de arquivos", False),
    ("si_tp_net_dev_xmit", "net_dev_xmit", "bytes enviados por processo", False),
    ("si_tp_netif_receive_skb", "netif_receive_skb", "bytes recebidos por processo", False),
    ("si_tp_tcp_retransmit_skb", "tcp_retransmit_skb", "retransmissao TCP", False),
    ("si_tp_kfree_skb", "kfree_skb", "pacote descartado", False),
    ("si_sys_execveat", "sys:execveat", "execucao por descritor (sem arquivo)", False),
    ("si_sys_process_vm_writev", "sys:process_vm_writev", "escrita em memoria alheia", False),
    ("si_sys_kexec_file_load", "sys:kexec_file_load", "troca de kernel por arquivo", False),
    ("si_sys_chmod", "sys:chmod", "bit setuid ou setgid ligado", False),
    ("si_sys_fchmodat", "sys:fchmodat", "bit setuid ou setgid ligado", False),
    ("si_sys_io_uring_setup", "sys:io_uring_setup", "io_uring criado", False),
    ("si_sys_userfaultfd", "sys:userfaultfd", "userfaultfd criado", False),
    # [F-518] Reads and writes outside vfs_read and vfs_write.
    ("si_kp_vfs_readv", "vfs_readv", "leitura em disco por vetor", False),
    ("si_kr_vfs_readv", "vfs_readv (retorno)", "leitura em disco por vetor", False),
    ("si_kp_vfs_writev", "vfs_writev", "gravacao em disco por vetor", False),
    ("si_kr_vfs_writev", "vfs_writev (retorno)", "gravacao em disco por vetor", False),
    ("si_kp_aio_read", "aio_read", "leitura assincrona (AIO)", False),
    ("si_kp_aio_write", "aio_write", "gravacao assincrona (AIO)", False),
    ("si_kp_aio_complete_rw", "aio_complete_rw", "fim de operacao AIO", False),
    ("si_kp_io_read", "io_read", "leitura por io_uring", False),
    ("si_kp_io_write", "io_write", "gravacao por io_uring", False),
    ("si_kp_io_openat", "__io_openat_prep", "abertura de arquivo por io_uring", False),
    ("si_kp_io_complete_rw", "io_complete_rw", "fim de operacao io_uring", False),
    ("si_tp_io_uring_complete", "io_uring_complete", "fim de operacao io_uring", False),
    # [F-520] Other ways to open a file and to set setuid.
    ("si_sys_open", "sys:open", "abertura de arquivo", False),
    ("si_sys_creat", "sys:creat", "abertura de arquivo", False),
    ("si_sys_openat2", "sys:openat2", "abertura de arquivo", False),
    ("si_sys_fchmod", "sys:fchmod", "bit setuid ou setgid ligado", False),
    ("si_sys_fchmodat2", "sys:fchmodat2", "bit setuid ou setgid ligado", False),
    # [F-890] The copy the kernel makes of a text that was not in memory at the entry of the call.
    ("si_kp_nome_copiado", "filename_lookup", "caminho copiado pelo kernel", False),
    ("si_kp_memfd_copiado", "shmem_file_setup", "nome de memfd copiado pelo kernel", False),
    ("si_kp_bind_copiado", "security_socket_bind", "endereco copiado pelo kernel", False),
    ("si_kp_clone_copiado", "kernel_clone", "opcoes do clone3 copiadas pelo kernel", False),
)

# [F-519] The kretprobe follows few simultaneous calls (10, or twice the CPUs) and
# loses the others: 84% of the reads of 64 threads on a slow disk (kernel 6.4). The
# fexit of the same function has no limit. {kretprobe: (fexit, kernel function)}.
SEM_LIMITE = {
    "si_kr_vfs_read": ("si_fx_vfs_read", "vfs_read"),
    "si_kr_vfs_write": ("si_fx_vfs_write", "vfs_write"),
    "si_kr_vfs_readv": ("si_fx_vfs_readv", "vfs_readv"),
    "si_kr_vfs_writev": ("si_fx_vfs_writev", "vfs_writev"),
    "si_kr_inet_csk_accept": ("si_fx_inet_csk_accept", "inet_csk_accept"),
    # End of an asynchronous operation: runs in an interrupt, where a kprobe may be skipped.
    "si_kp_aio_complete_rw": ("si_fx_aio_complete_rw", "aio_complete_rw"),
    "si_kp_io_complete_rw": ("si_fx_io_complete_rw", "io_complete_rw"),
}
BPF_TRACE_FEXIT = 25                 # enum bpf_attach_type (linux/bpf.h)


class FexitRecusado(RuntimeError):
    """The fexit of one kernel function loaded but did not attach; that function goes back to its kprobe."""

    def __init__(self, funcao):
        RuntimeError.__init__(self, "fexit de %s nao anexou" % funcao)
        self.funcao = funcao


PREFIXO_DE_SYSCALL = {"x86_64": "__x64_sys_", "aarch64": "__arm64_sys_",
                      "s390x": "__s390x_sys_", "ppc64le": "sys_"}

# Ring buffer callback signature: int (*)(void *ctx, void *data, size_t size).
_CALLBACK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)


def _versao_do_kernel(release=None):
    m = re.match(r"^(\d+)\.(\d+)", release or platform.release())
    return (int(m.group(1)), int(m.group(2))) if m else None


def carregar_libbpf():
    """The system libbpf.so.1 (ctypes.CDLL), or None."""
    for nome in ("libbpf.so.1", ctypes.util.find_library("bpf")):
        if not nome:
            continue
        try:
            return ctypes.CDLL(nome, use_errno=True)
        except OSError:
            continue
    return None


def versao_da_libbpf(lib):
    """(major, minor) from the library itself; None when it does not report it."""
    try:
        lib.libbpf_major_version.restype = ctypes.c_uint32
        lib.libbpf_minor_version.restype = ctypes.c_uint32
        return (int(lib.libbpf_major_version()), int(lib.libbpf_minor_version()))
    except AttributeError:
        return None


def disponivel(objeto=None, release=None, existe=os.path.exists,
               carregar=carregar_libbpf):
    """
    (True, "") when CO-RE can load on this host; (False, reason) when it
    cannot. The reason goes to the log and to the report (D-051).
    """
    objeto = objeto or objeto_padrao(existe)
    if not existe(BTF):
        return False, "kernel sem BTF (%s ausente)" % BTF
    versao = _versao_do_kernel(release)
    if versao is not None and versao < KERNEL_MINIMO:
        return False, "kernel %d.%d sem ring buffer (CO-RE pede 5.8 ou mais novo)" % versao
    if not existe(objeto):
        return False, "objeto CO-RE ausente (%s)" % objeto
    lib = carregar()
    if lib is None:
        return False, "libbpf.so.1 nao encontrada (pacote libbpf1)"
    versao_lib = versao_da_libbpf(lib)
    if versao_lib is None or versao_lib < LIBBPF_MINIMA:
        return False, "libbpf %s anterior a 1.0" % (
            "%d.%d" % versao_lib if versao_lib else "sem versao")
    return True, ""


class BackendCore(object):
    """Prebuilt CO-RE probes, loaded by the system libbpf."""

    nome = "core"

    def __init__(self, log=print, objeto=None, lib=None):
        self._log = log
        self.objeto = objeto or objeto_padrao()
        self.lib = lib
        self._obj = None
        self._links = []
        self._rings = []
        self._callbacks = []
        self._canais_abertos = False
        self._fds = {}
        self._perdidos_vistos = {}
        self._ao_perder = None
        self._perdas_lidas, self._lendo_perdas = 0.0, threading.Lock()
        self.opcionais = {}
        self.sem_limite = {}         # kretprobe replaced by its fexit
        self._fexit_recusados = set()  # functions whose fexit did not attach (AUD-310)
        self.tamanho_errado = 0
        self._recusas = Recusas()
        self.retornos_no_limite = []     # functions left with the kernel limit of simultaneous returns
        self._retornos = []              # events of retornos.criar in use
        self._programas = {}             # {attached program: descriptor}

    # ------------------------------------------------------------------
    # CARGA
    # ------------------------------------------------------------------
    def _prototipos(self):
        L = self.lib
        vp, cp, ci = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
        for nome, res, args in (
                ("bpf_object__open_file", vp, [cp, vp]),
                ("bpf_object__load", ci, [vp]),
                ("bpf_object__close", None, [vp]),
                ("bpf_object__find_program_by_name", vp, [vp, cp]),
                ("bpf_object__find_map_by_name", vp, [vp, cp]),
                ("bpf_program__attach", vp, [vp]),
                ("bpf_program__fd", ci, [vp]),
                ("bpf_program__attach_kprobe", vp, [vp, ctypes.c_bool, cp]),
                ("bpf_program__attach_tracepoint", vp, [vp, cp, cp]),
                ("bpf_program__set_autoload", ci, [vp, ctypes.c_bool]),
                ("libbpf_find_vmlinux_btf_id", ci, [cp, ci]),
                ("bpf_link__destroy", ci, [vp]),
                ("bpf_map__fd", ci, [vp]),
                ("bpf_map_update_elem", ci, [ci, vp, vp, ctypes.c_uint64]),
                ("bpf_map_lookup_elem", ci, [ci, vp, vp]),
                ("bpf_map_get_next_key", ci, [ci, vp, vp]),
                ("bpf_map_delete_elem", ci, [ci, vp]),
                ("ring_buffer__new", vp, [ci, _CALLBACK, vp, vp]),
                ("ring_buffer__add", ci, [vp, ci, _CALLBACK, vp]),
                ("ring_buffer__poll", ci, [vp, ci]),
                ("ring_buffer__free", None, [vp]),
                ("libbpf_get_error", ctypes.c_long, [vp])):
            f = getattr(L, nome)
            f.restype = res
            f.argtypes = args

    def _erro(self, ponteiro):
        """Error of a libbpf pointer: NULL (1.x) or ERR_PTR (compatibility)."""
        if not ponteiro:
            return -(ctypes.get_errno() or 1)
        return int(self.lib.libbpf_get_error(ponteiro))

    def _simbolo(self, simbolo):
        if simbolo.startswith("sys:"):
            return PREFIXO_DE_SYSCALL.get(platform.machine(), "sys_") + simbolo[4:]
        return simbolo

    def carregar(self):
        """Opens, loads and attaches the object. Raises on failure, leaving nothing held."""
        if self.lib is None:
            self.lib = carregar_libbpf()
        if self.lib is None:
            raise RuntimeError("libbpf.so.1 nao encontrada")
        self._prototipos()
        self._fexit_recusados = set()
        retornos.limpar_abandonados()
        try:
            # [AUD-310] An fexit that loads and does not attach sends only its function back to the kprobe; before,
            # an optional probe stayed off and a mandatory one took every fexit away.
            while True:
                try:
                    self._carregar(com_fexit=True)
                    break
                except FexitRecusado as exc:
                    if exc.funcao in self._fexit_recusados:
                        raise
                    self._fexit_recusados.add(exc.funcao)
                    self._log("[!] CO-RE: %s; usando kretprobe nessa funcao" % exc)
        except Exception as exc:
            if not self.sem_limite:
                raise
            # fexit depends on the architecture and on the kernel build.
            self._log("[!] CO-RE: fexit recusado (%s); usando kretprobe" % exc)
            self._carregar(com_fexit=False)

    def _escolher_retornos(self, com_fexit):
        """Loads the fexit where the kernel has the function in its BTF, else the kprobe."""
        self.sem_limite = {}
        for kret, (fexit, funcao) in SEM_LIMITE.items():
            usa = (com_fexit and funcao not in getattr(self, "_fexit_recusados", ())
                   and self.lib.libbpf_find_vmlinux_btf_id(funcao.encode(), BPF_TRACE_FEXIT) > 0)
            for prog, carrega in ((kret, not usa), (fexit, usa)):
                p = self.lib.bpf_object__find_program_by_name(self._obj, prog.encode())
                if p:
                    self.lib.bpf_program__set_autoload(p, carrega)
            if usa:
                self.sem_limite[kret] = fexit

    def _carregar(self, com_fexit):
        """One loading attempt, with or without the fexit programs."""
        try:
            obj = self.lib.bpf_object__open_file(self.objeto.encode(), None)
            erro = self._erro(obj)
            if erro:
                raise RuntimeError("bpf_object__open_file(%s) falhou: %s"
                                   % (self.objeto, os.strerror(-erro or 1)))
            self._obj = obj
            self._escolher_retornos(com_fexit)
            rc = self.lib.bpf_object__load(obj)
            if rc:
                raise RuntimeError("bpf_object__load falhou: %s" % os.strerror(-rc or 1))
            for nome in ("si_nivel", "si_perdidos", "io_start", "io_soma", "net_bytes_sent",
                         "net_bytes_recv", "tcp_retrans_map", "tcp_drop_map",
                         "io_start_root", "io_async", "io_uring_nome", "si_lugares", "si_sem_lugar",
                         "si_cota", CANAL_PRINCIPAL) + tuple(c for c, _d in CANAIS_A_PARTE + CANAIS_OPCIONAIS):
                mapa = self.lib.bpf_object__find_map_by_name(obj, nome.encode())
                if not mapa:
                    raise RuntimeError("mapa %s ausente no objeto" % nome)
                fd = self.lib.bpf_map__fd(mapa)
                if fd < 0:
                    raise RuntimeError("mapa %s sem descritor: %s" % (nome, os.strerror(-fd)))
                self._fds[nome] = fd
            self.opcionais = {}
            for prog, simbolo, desc, obrigatorio in PROGRAMAS:
                ok = self._anexar(self.sem_limite.get(prog, prog), desc)
                if not ok and prog in self.sem_limite:
                    raise FexitRecusado(SEM_LIMITE[prog][1])
                if obrigatorio and not ok:
                    raise RuntimeError("sonda obrigatoria %s nao anexou" % prog)
                if not obrigatorio:
                    self.opcionais[self._simbolo(simbolo)] = ok
            for prog, entrada in entradas_de_32_bits():
                self.opcionais[entrada] = self._anexar(prog, "programa de 32 bits", entrada)
            for entrada in nomes_copiados():
                self.opcionais[entrada] = self._anexar("si_kp_nome_copiado", "caminho copiado pelo kernel", entrada)
        except Exception:
            self.descarregar(silencioso=True)
            raise

    def _anexar(self, prog, desc, entrada=None):
        """Attaches one program: where its section says, or to the kernel function in entrada."""
        p = self.lib.bpf_object__find_program_by_name(self._obj, prog.encode())
        if not p:
            self._log("[!] CO-RE: programa %s ausente no objeto" % prog)
            return False
        self._programas[prog] = self.lib.bpf_program__fd(p)
        funcao = SEM_LIMITE[prog][1] if prog.startswith("si_kr_") and prog in SEM_LIMITE else None
        if funcao and self._anexar_retorno(p, funcao):
            return True
        link = (self.lib.bpf_program__attach_kprobe(p, False, entrada.encode()) if entrada
                else self.lib.bpf_program__attach(p))
        erro = self._erro(link)
        if erro:
            self._programas.pop(prog, None)
            self._log("[!] CO-RE: %s (%s) INDISPONIVEL neste kernel: %s"
                      % (entrada or prog, desc, os.strerror(-erro)))
            return False
        self._links.append(link)
        if funcao:
            self.retornos_no_limite.append(funcao)
        return True

    def _anexar_retorno(self, programa, funcao):
        """[F-697] Return probe with room for many simultaneous calls; False where the kernel refuses it."""
        try:
            nome = retornos.criar(funcao, RETORNOS_SIMULTANEOS)
        except (IOError, OSError) as exc:
            self._log("[!] CO-RE: %s fica com o limite de retornos do kernel: %s" % (funcao, exc))
            return False
        self._retornos.append(nome)
        link = self.lib.bpf_program__attach_tracepoint(programa, retornos.GRUPO.encode(), nome.encode())
        erro = self._erro(link)
        if erro:
            self._log("[!] CO-RE: %s fica com o limite de retornos do kernel: %s" % (funcao, os.strerror(-erro)))
            return False
        self._links.append(link)
        return True

    def medidas_perdidas(self):
        """[F-697, F-705] {function or user: measures not counted} since the probes were loaded."""
        return self._recusas.total(self._lugares(), self._ler_u64("si_sem_lugar", 0),
                                   retornos.perdidos() if self._retornos else {})

    def passagens_puladas(self):
        """[F-883] {program: runs the kernel skipped} since the probes were loaded."""
        return retornos.puladas(self._programas)

    def _lugares(self):
        return [(chave, int(v.recusados)) for chave, v in self._ler_lugares()]

    def lugares_em_uso(self):
        """{(map, user): places in use}."""
        return dict(((chave >> 32, chave & 0xffffffff), int(v.usados)) for chave, v in self._ler_lugares())

    def _ler_lugares(self):
        fd = self._fds["si_lugares"]
        for k in self._chaves(fd):
            v = LugarT()
            if not self.lib.bpf_map_lookup_elem(fd, ctypes.byref(k), ctypes.byref(v)):
                yield k.value, v

    # ------------------------------------------------------------------
    # NIVEL, JANELA E FILTRO
    # ------------------------------------------------------------------
    def ajustar(self, indice, valor):
        """si_nivel: 0 level, 1 window, 2 agent PID (filtered)."""
        chave = ctypes.c_uint32(int(indice))
        v = ctypes.c_uint32(int(valor))
        rc = self.lib.bpf_map_update_elem(self._fds["si_nivel"], ctypes.byref(chave),
                                          ctypes.byref(v), 0)
        if rc:
            raise OSError(-rc, "si_nivel[%d]" % indice)

    def definir_filtro(self, pid):
        """The agent PID is excluded from the probes (in BCC it is compiled into the source)."""
        self.ajustar(2, pid)
        if pid == os.getpid():
            mostrar_raiz()

    # ------------------------------------------------------------------
    # CANAIS
    # ------------------------------------------------------------------
    def abrir_canais(self, tratadores, ao_perder):
        """
        A single ring buffer, with the requested channels; each record reaches
        the handler already decoded (structure with the copied bytes). Once in
        the object's lifetime.
        """
        if self._canais_abertos:
            return
        self._ao_perder = ao_perder
        rb = None
        tratadores = dict(tratadores)
        tratadores.update((canal, tratadores[igual]) for canal, igual in CANAIS_A_PARTE if igual in tratadores)
        # The ones apart first: they are read before what a common user can fill.
        for canal in tuple(c for c, _i in CANAIS_A_PARTE) + (CANAL_PRINCIPAL,) + tuple(c for c, _d in CANAIS_OPCIONAIS):
            if canal not in tratadores:
                continue
            cb = _CALLBACK(self._fazer_callback(canal, tratadores[canal]))
            self._callbacks.append(cb)            # ctypes keeps no reference
            if rb is None:
                rb = self.lib.ring_buffer__new(self._fds[canal], cb, None, None)
                if self._erro(rb):
                    raise RuntimeError("ring_buffer__new(%s) falhou" % canal)
                self._rings.append(rb)
            elif self.lib.ring_buffer__add(rb, self._fds[canal], cb, None):
                self._log("[!] CO-RE: canal %s indisponivel" % canal)
        self._canais_abertos = True

    def _fazer_callback(self, canal, tratador):
        estrutura = ESTRUTURA_DO_CANAL[canal]
        tamanho = ctypes.sizeof(estrutura)

        def recebe(_ctx, dados, tam):
            # A record smaller than the structure would mean object and code from
            # different versions: counted, never read out of bounds.
            if tam < tamanho:
                self.tamanho_errado += 1
                return 0
            try:
                tratador(estrutura.from_buffer_copy(ctypes.string_at(dados, tamanho)))
            except Exception as exc:
                self._log("[!] CO-RE: falha no tratador de %s: %s" % (canal, exc))
            return 0
        return recebe

    def sondar(self, ms=200):
        """Drains the channels; a new loss in the kernel goes to ao_perder."""
        for rb in self._rings:
            rc = self.lib.ring_buffer__poll(rb, int(ms))
            # [AUD-125] An error that is not a signal interruption is raised: the
            # engine records the stalled read (falha_leitura) instead of spinning silently.
            if rc < 0 and rc != -errno.EINTR:
                raise OSError(-rc, "ring_buffer__poll: %s" % os.strerror(-rc))
        if time.monotonic() - self._perdas_lidas >= ENTRE_LEITURAS_DAS_PERDAS:
            self.ler_perdas()

    def ler_perdas(self):
        """New losses of the channels go to ao_perder."""
        novas = []
        with self._lendo_perdas:        # the reader thread and the one that closes the capture
            self._perdas_lidas = time.monotonic()
            for i, canal in enumerate(CANAIS_DAS_PERDAS):
                perdidos, vistos = self._ler_u64("si_perdidos", i), self._perdidos_vistos.get(canal, 0)
                if perdidos > vistos:
                    novas.append((perdidos - vistos, canal))
                self._perdidos_vistos[canal] = max(vistos, perdidos)
        for quantos, canal in novas if self._ao_perder is not None else ():     # it takes the lock of the engine
            self._ao_perder(quantos, canal)

    def evento(self, canal, dados):
        """Compatibility: decodes raw bytes of a channel."""
        estrutura = ESTRUTURA_DO_CANAL[canal]
        return estrutura.from_buffer_copy(bytes(dados)[:ctypes.sizeof(estrutura)])

    bytes_do_campo = staticmethod(bytes_do_campo)

    # ------------------------------------------------------------------
    # MAPAS
    # ------------------------------------------------------------------
    def _ler_u64(self, mapa, indice):
        chave = ctypes.c_uint32(indice)
        v = ctypes.c_uint64(0)
        if self.lib.bpf_map_lookup_elem(self._fds[mapa], ctypes.byref(chave), ctypes.byref(v)):
            return 0
        return int(v.value)

    def _chaves(self, fd, tipo_chave=ctypes.c_uint64):
        chaves = []
        atual, proxima = None, tipo_chave()
        while len(chaves) < 1000000:
            rc = self.lib.bpf_map_get_next_key(
                fd, ctypes.byref(atual) if atual is not None else None, ctypes.byref(proxima))
            if rc:
                break
            atual = tipo_chave.from_buffer_copy(proxima)
            chaves.append(atual)
        return chaves

    def somas_de_io(self):
        """(pid, lidos, gravados, latencia_ns, operacoes, inicio) do mapa io_soma."""
        fd = self._fds["io_soma"]
        for k in self._chaves(fd):
            v = IoSomaT()
            if not self.lib.bpf_map_lookup_elem(fd, ctypes.byref(k), ctypes.byref(v)):
                pid, inicio = separa_chave(k.value)
                yield (pid, int(v.lidos), int(v.gravados), int(v.latencia_ns), int(v.operacoes), inicio)

    def cortes(self):
        """[F-702] {(class, user): events cut by the quota per second, since the probes were loaded}."""
        fd, saida = self._fds["si_cota"], {}
        for k in self._chaves(fd):
            v = CotaT()
            if not self.lib.bpf_map_lookup_elem(fd, ctypes.byref(k), ctypes.byref(v)) and v.cortados:
                saida[(k.value >> 32, k.value & 0xffffffff)] = int(v.cortados)
        return saida

    def por_pid(self, mapa):
        """(pid, value, start in ticks) from a per-process count map."""
        fd = self._fds[mapa]
        for k in self._chaves(fd):
            v = ctypes.c_uint64(0)
            if not self.lib.bpf_map_lookup_elem(fd, ctypes.byref(k), ctypes.byref(v)):
                pid, inicio = separa_chave(k.value)
                yield pid, int(v.value), inicio

    def zerar(self, *mapas):
        """Empties the given maps."""
        for mapa in mapas:
            if mapa == "si_lugares":
                self._recusas.guardar(self._lugares())
            tipo = ctypes.c_uint64 * 2 if mapa == "io_uring_nome" else ctypes.c_uint64
            fd = self._fds[mapa]
            for k in self._chaves(fd, tipo):
                self.lib.bpf_map_delete_elem(fd, ctypes.byref(k))

    # ------------------------------------------------------------------
    # FIM
    # ------------------------------------------------------------------
    def descarregar(self, silencioso=False):
        """Releases the ring buffers, detaches the probes and closes the object."""
        if self.lib is None:
            return
        for rb in self._rings:
            try:
                self.lib.ring_buffer__free(rb)
            except Exception as exc:
                if not silencioso:
                    self._log("[!] CO-RE: falha ao soltar ring buffer: %s" % exc)
        self._rings = []
        for link in self._links:
            try:
                self.lib.bpf_link__destroy(link)
            except Exception as exc:
                if not silencioso:
                    self._log("[!] CO-RE: falha ao desanexar: %s" % exc)
        self._links = []
        for nome in self._retornos:
            try:
                retornos.remover(nome)
            except (IOError, OSError) as exc:
                if not silencioso:
                    self._log("[!] CO-RE: falha ao remover %s: %s" % (nome, exc))
        self._retornos, self.retornos_no_limite, self._programas = [], [], {}
        if self._obj:
            self.lib.bpf_object__close(self._obj)
        self._obj = None
        self._fds = {}
        self._callbacks = []
        self._canais_abertos = False
