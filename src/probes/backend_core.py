# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/probes/backend_core.py
# DESCRIPTION: Motor de sondas CO-RE (C-024, D-051): carrega o objeto ja
#              compilado src/probes/core/base_trace.bpf.o pela libbpf, chamada
#              direto pelo ctypes, como o BCC faz com a biblioteca dele. Mesmo
#              contrato do BackendBcc (src/probes/backend.py): o motor nao sabe
#              qual dos dois esta carregado.
#
#              Por que ctypes e nao um carregador em processo separado (o do
#              estudo da auditoria): o processo separado mandava texto e perdia
#              dado (DNS e SNI so com o tamanho, nome de arquivo cortado no
#              primeiro zero) e nao alcancava os mapas (nivel, contadores). Aqui
#              o tratador recebe a estrutura com os bytes crus, e os mapas sao
#              lidos e zerados pelo descritor.
#
#              Requisitos no host: kernel com BTF (/sys/kernel/btf/vmlinux),
#              ring buffer (kernel 5.8 ou mais novo) e libbpf 1.x (as secoes
#              ksyscall/ do objeto sao da libbpf 1.0 em diante). Faltando um,
#              disponivel() diz qual, e a escolha do motor cai no BCC.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes
import ctypes.util
import errno
import os
import platform
import re

from src.probes.backend import (bytes_do_campo, CANAL_PRINCIPAL, CANAIS_OPCIONAIS)

# Objeto compilado: ao lado do codigo (copia de desenvolvimento) ou onde o
# pacote agent o instala.
CANDIDATOS_DO_OBJETO = (
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "core", "base_trace.bpf.o"),
    "/usr/lib/sys-inspector/base_trace.bpf.o",
)


def objeto_padrao(existe=os.path.exists):
    """Primeiro objeto CO-RE presente, ou o primeiro candidato (para a mensagem)."""
    return next((c for c in CANDIDATOS_DO_OBJETO if existe(c)), CANDIDATOS_DO_OBJETO[0])


OBJETO_PADRAO = objeto_padrao()
BTF = "/sys/kernel/btf/vmlinux"
KERNEL_MINIMO = (5, 8)            # BPF_MAP_TYPE_RINGBUF
LIBBPF_MINIMA = (1, 0)
TASK_COMM_LEN = 16
SI_ARG = 48


# ------------------------------------------------------------------------------
# ESTRUTURAS (espelho de src/probes/core/common.h e de base_trace.c)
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
                ("valor", ctypes.c_uint64)]


class ArgsT(ctypes.Structure):
    """struct args_event_t."""
    _fields_ = [("pid", ctypes.c_uint32), ("mais", ctypes.c_uint8),
                ("args", ctypes.c_char * (4 * SI_ARG))]


class DnsT(ctypes.Structure):
    """struct dns_event_t."""
    _fields_ = [("pid", ctypes.c_uint32), ("comm", ctypes.c_char * TASK_COMM_LEN),
                ("payload", ctypes.c_uint8 * 128), ("payload_len", ctypes.c_uint16)]


class TlsT(ctypes.Structure):
    """struct tls_event_t."""
    _fields_ = [("pid", ctypes.c_uint32), ("comm", ctypes.c_char * TASK_COMM_LEN),
                ("payload_len", ctypes.c_uint16), ("payload", ctypes.c_uint8 * 512)]


class IoSomaT(ctypes.Structure):
    """struct io_soma_t."""
    _fields_ = [("lidos", ctypes.c_uint64), ("gravados", ctypes.c_uint64),
                ("latencia_ns", ctypes.c_uint64), ("operacoes", ctypes.c_uint64)]


ESTRUTURA_DO_CANAL = {"events": EventoT, "args_events": ArgsT,
                      "dns_events": DnsT, "tls_events": TlsT}

# Programas do objeto: (nome no .bpf.c, simbolo registrado em opcionais, descricao,
# obrigatorio). O simbolo das chamadas de sistema segue o do BCC (prefixo da
# arquitetura), para as duas listas de opcionais serem comparaveis.
PROGRAMAS = (
    ("si_sys_execve", "sys:execve", "execucao de programa", True),
    ("si_sys_openat", "sys:openat", "abertura de arquivo", True),
    ("si_kp_vfs_read", "vfs_read", "leitura em disco", True),
    ("si_kr_vfs_read", "vfs_read (retorno)", "leitura em disco", True),
    ("si_kp_vfs_write", "vfs_write", "gravacao em disco", True),
    ("si_kr_vfs_write", "vfs_write (retorno)", "gravacao em disco", True),
    ("si_kp_tcp_v4_connect", "tcp_v4_connect", "conexao IPv4", True),
    ("si_tp_sched_process_exit", "sched_process_exit", "fim de processo", True),
    ("si_kp_tcp_v6_connect", "tcp_v6_connect", "conexao IPv6", False),
    ("si_kp_commit_creds", "commit_creds", "mudanca de credencial", False),
    ("si_sys_init_module", "sys:init_module", "carga de modulo de kernel", False),
    ("si_sys_finit_module", "sys:finit_module", "carga de modulo por descritor", False),
    ("si_sys_bind", "sys:bind", "socket passando a escutar", False),
    ("si_kr_inet_csk_accept", "inet_csk_accept", "conexao aceita", False),
    ("si_sys_ptrace", "sys:ptrace", "leitura/injecao em processo alheio", False),
    ("si_sys_process_vm_readv", "sys:process_vm_readv", "leitura de memoria alheia", False),
    ("si_sys_memfd_create", "sys:memfd_create", "arquivo so em memoria (fileless)", False),
    ("si_sys_mprotect", "sys:mprotect", "memoria virando executavel", False),
    ("si_sys_bpf", "sys:bpf", "uso de eBPF por terceiros", False),
    ("si_kp_vfs_unlink", "vfs_unlink", "arquivo apagado", False),
    ("si_kp_vfs_rename", "vfs_rename", "arquivo renomeado", False),
    ("si_sys_setns", "sys:setns", "entrada em namespace alheio", False),
    ("si_sys_unshare", "sys:unshare", "criacao de namespace", False),
    ("si_sys_kexec_load", "sys:kexec_load", "troca de kernel", False),
    ("si_kp_udp_sendmsg", "udp_sendmsg", "consulta DNS (nome do destino)", False),
    ("si_kp_tcp_sendmsg", "tcp_sendmsg", "SNI do ClientHello TLS (nome do destino)", False),
    ("si_sys_mount", "sys:mount", "montagem de sistema de arquivos", False),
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
)

PREFIXO_DE_SYSCALL = {"x86_64": "__x64_sys_", "aarch64": "__arm64_sys_",
                      "s390x": "__s390x_sys_", "ppc64le": "sys_"}

# Assinatura do callback do ring buffer: int (*)(void *ctx, void *data, size_t size).
_CALLBACK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)


def _versao_do_kernel(release=None):
    m = re.match(r"^(\d+)\.(\d+)", release or platform.release())
    return (int(m.group(1)), int(m.group(2))) if m else None


def carregar_libbpf():
    """A libbpf.so.1 do sistema (ctypes.CDLL), ou None."""
    for nome in ("libbpf.so.1", ctypes.util.find_library("bpf")):
        if not nome:
            continue
        try:
            return ctypes.CDLL(nome, use_errno=True)
        except OSError:
            continue
    return None


def versao_da_libbpf(lib):
    """(maior, menor) pela propria biblioteca; None quando ela nao informa."""
    try:
        lib.libbpf_major_version.restype = ctypes.c_uint32
        lib.libbpf_minor_version.restype = ctypes.c_uint32
        return (int(lib.libbpf_major_version()), int(lib.libbpf_minor_version()))
    except AttributeError:
        return None


def disponivel(objeto=None, release=None, existe=os.path.exists,
               carregar=carregar_libbpf):
    """
    (True, "") quando o CO-RE pode carregar neste host; (False, motivo) quando
    nao. O motivo vai para o log e para o relatorio (D-051).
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
    """Sondas CO-RE ja compiladas, carregadas pela libbpf do sistema."""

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
        self._perdidos_vistos = 0
        self._ao_perder = None
        self.opcionais = {}
        self.tamanho_errado = 0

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
        """Erro de um ponteiro da libbpf: NULL (1.x) ou ERR_PTR (compatibilidade)."""
        if not ponteiro:
            return -(ctypes.get_errno() or 1)
        return int(self.lib.libbpf_get_error(ponteiro))

    def _simbolo(self, simbolo):
        if simbolo.startswith("sys:"):
            return PREFIXO_DE_SYSCALL.get(platform.machine(), "sys_") + simbolo[4:]
        return simbolo

    def carregar(self):
        """Abre, carrega e anexa o objeto. Levanta com a falha, sem deixar nada preso."""
        if self.lib is None:
            self.lib = carregar_libbpf()
        if self.lib is None:
            raise RuntimeError("libbpf.so.1 nao encontrada")
        self._prototipos()
        try:
            obj = self.lib.bpf_object__open_file(self.objeto.encode(), None)
            erro = self._erro(obj)
            if erro:
                raise RuntimeError("bpf_object__open_file(%s) falhou: %s"
                                   % (self.objeto, os.strerror(-erro or 1)))
            self._obj = obj
            rc = self.lib.bpf_object__load(obj)
            if rc:
                raise RuntimeError("bpf_object__load falhou: %s" % os.strerror(-rc or 1))
            for nome in ("si_nivel", "si_perdidos", "io_start", "io_soma", "net_bytes_sent",
                         "net_bytes_recv", "tcp_retrans_map", "tcp_drop_map",
                         CANAL_PRINCIPAL) + tuple(c for c, _d in CANAIS_OPCIONAIS):
                mapa = self.lib.bpf_object__find_map_by_name(obj, nome.encode())
                if not mapa:
                    raise RuntimeError("mapa %s ausente no objeto" % nome)
                fd = self.lib.bpf_map__fd(mapa)
                if fd < 0:
                    raise RuntimeError("mapa %s sem descritor: %s" % (nome, os.strerror(-fd)))
                self._fds[nome] = fd
            self.opcionais = {}
            for prog, simbolo, desc, obrigatorio in PROGRAMAS:
                ok = self._anexar(prog, desc)
                if obrigatorio and not ok:
                    raise RuntimeError("sonda obrigatoria %s nao anexou" % prog)
                if not obrigatorio:
                    self.opcionais[self._simbolo(simbolo)] = ok
        except Exception:
            self.descarregar(silencioso=True)
            raise

    def _anexar(self, prog, desc):
        p = self.lib.bpf_object__find_program_by_name(self._obj, prog.encode())
        if not p:
            self._log("[!] CO-RE: programa %s ausente no objeto" % prog)
            return False
        link = self.lib.bpf_program__attach(p)
        erro = self._erro(link)
        if erro:
            self._log("[!] CO-RE: %s (%s) INDISPONIVEL neste kernel: %s"
                      % (prog, desc, os.strerror(-erro)))
            return False
        self._links.append(link)
        return True

    # ------------------------------------------------------------------
    # NIVEL, JANELA E FILTRO
    # ------------------------------------------------------------------
    def ajustar(self, indice, valor):
        """si_nivel: 0 nivel, 1 janela, 2 PID do agente (filtrado)."""
        chave = ctypes.c_uint32(int(indice))
        v = ctypes.c_uint32(int(valor))
        rc = self.lib.bpf_map_update_elem(self._fds["si_nivel"], ctypes.byref(chave),
                                          ctypes.byref(v), 0)
        if rc:
            raise OSError(-rc, "si_nivel[%d]" % indice)

    def definir_filtro(self, pid):
        """O PID do agente sai das sondas (no BCC isso vai compilado no fonte)."""
        self.ajustar(2, pid)

    # ------------------------------------------------------------------
    # CANAIS
    # ------------------------------------------------------------------
    def abrir_canais(self, tratadores, ao_perder):
        """
        Um ring buffer so, com os canais pedidos; cada registro chega ao
        tratador ja decodificado (estrutura com os bytes copiados). Uma vez na
        vida do objeto.
        """
        if self._canais_abertos:
            return
        self._ao_perder = ao_perder
        rb = None
        for canal in (CANAL_PRINCIPAL,) + tuple(c for c, _d in CANAIS_OPCIONAIS):
            if canal not in tratadores:
                continue
            cb = _CALLBACK(self._fazer_callback(canal, tratadores[canal]))
            self._callbacks.append(cb)            # o ctypes nao guarda referencia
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
            # Registro menor que a estrutura indicaria objeto e codigo de
            # versoes diferentes: contado, nunca lido fora dos limites.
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
        """Drena os canais; perda nova no kernel vai para ao_perder."""
        for rb in self._rings:
            rc = self.lib.ring_buffer__poll(rb, int(ms))
            # [AUD-125] Erro que nao e interrupcao por sinal sobe: o motor
            # registra a leitura parada (falha_leitura) em vez de girar mudo.
            if rc < 0 and rc != -errno.EINTR:
                raise OSError(-rc, "ring_buffer__poll: %s" % os.strerror(-rc))
        perdidos = self._ler_u64("si_perdidos", 0)
        if perdidos > self._perdidos_vistos and self._ao_perder is not None:
            self._ao_perder(perdidos - self._perdidos_vistos)
        self._perdidos_vistos = max(self._perdidos_vistos, perdidos)

    def evento(self, canal, dados):
        """Compatibilidade: decodifica bytes crus de um canal."""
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

    def _chaves(self, fd, tipo_chave):
        chaves = []
        atual, proxima = None, tipo_chave()
        while len(chaves) < 1000000:
            rc = self.lib.bpf_map_get_next_key(
                fd, ctypes.byref(atual) if atual is not None else None, ctypes.byref(proxima))
            if rc:
                break
            chaves.append(tipo_chave(proxima.value))
            atual = tipo_chave(proxima.value)
        return chaves

    def somas_de_io(self):
        """(pid, lidos, gravados, latencia_ns, operacoes) do mapa io_soma."""
        fd = self._fds["io_soma"]
        for k in self._chaves(fd, ctypes.c_uint32):
            v = IoSomaT()
            if not self.lib.bpf_map_lookup_elem(fd, ctypes.byref(k), ctypes.byref(v)):
                yield (int(k.value), int(v.lidos), int(v.gravados), int(v.latencia_ns),
                       int(v.operacoes))

    def por_pid(self, mapa):
        """(pid, valor) de um mapa de contagem por processo."""
        fd = self._fds[mapa]
        for k in self._chaves(fd, ctypes.c_uint32):
            v = ctypes.c_uint64(0)
            if not self.lib.bpf_map_lookup_elem(fd, ctypes.byref(k), ctypes.byref(v)):
                yield int(k.value), int(v.value)

    def zerar(self, *mapas):
        """Esvazia os mapas dados (io_start tem chave de 64 bits)."""
        for mapa in mapas:
            tipo = ctypes.c_uint64 if mapa == "io_start" else ctypes.c_uint32
            fd = self._fds[mapa]
            for k in self._chaves(fd, tipo):
                self.lib.bpf_map_delete_elem(fd, ctypes.byref(k))

    # ------------------------------------------------------------------
    # FIM
    # ------------------------------------------------------------------
    def descarregar(self, silencioso=False):
        """Solta ring buffers, desanexa as sondas e fecha o objeto."""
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
        if self._obj:
            self.lib.bpf_object__close(self._obj)
        self._obj = None
        self._fds = {}
        self._callbacks = []
        self._canais_abertos = False
