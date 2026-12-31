/* SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-only */
/*
 * ==============================================================================
 * FILE: src/probes/core/base_trace.bpf.c
 * DESCRIPTION: Complete libbpf/CO-RE eBPF probe suite for Sys-Inspector (C-024).
 *              Provides 100% parity with src/probes/base_trace.c (37 probes,
 *              15 BPF maps) plus 40 later probes, kept in both engines
 *              (85 probes total; 7 are fexit alternatives, so up to 78 run at once):
 *                - 41 syscall probes (ksyscall)
 *                - 28 kernel function probes (kprobe and kretprobe; 7 of
 *                  them also exist as fexit, used when the kernel allows)
 *                - 9 kernel tracepoints (tp and raw_tp)
 *              and, for the same syscalls made by 32-bit programs, 43 more
 *              programs (si_32_*) at the end of this file.
 *
 *              Zero compile-time LINUX_VERSION_CODE conditionals: all kernel
 *              struct/enum/type differences are resolved at load time via
 *              libbpf CO-RE BTF relocations (bpf_core_field_exists,
 *              bpf_core_type_exists, bpf_core_enum_value_exists).
 *
 * SECURITY CONTRACT:
 *   Trust boundary: Kernel-side observer running on a potentially compromised
 *                   host. Reads user pointers exclusively via
 *                   bpf_probe_read_user* and kernel pointers via BPF_CORE_READ
 *                   or bpf_probe_read_kernel*. Never parses complex protocol
 *                   structures in kernel space (D-030: raw bounded slices only).
 *   Host effects:   Read-only observation. No file writes, no packet drops,
 *                   no process termination, no mutation of kernel state.
 *   Privilege:      Requires CAP_BPF + CAP_PERFMON (or root) at load/attach.
 *   Failure mode:   Per-probe isolation. Optional syscalls absent on a given
 *                   kernel fail only their own attach without blocking the
 *                   remaining probes. Scratch buffers live in per-CPU maps to
 *                   stay safely under the 512-byte BPF stack limit.
 *
 * CHANGES FOR THE AGENT (D-051, 2026-12-01), from the audit study:
 *   - events travel in BPF ring buffers (one ordered stream for every CPU);
 *     a full ring increments the si_perdidos counter instead of failing quietly;
 *   - the agent PID comes from si_nivel[2], written by the agent before the
 *     window opens, instead of a .rodata constant patched before load;
 *   - the loader is the agent itself, through libbpf (src/probes/backend_core.py).
 *
 * AUTHOR: Mario Luz
 * ==============================================================================
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#include "common.h"

/* include/linux/sched/signal.h; macros are not in the BTF. */
#define SI_SIGNAL_GROUP_EXIT 0x00000004

#ifndef AF_INET
#define AF_INET    2
#endif
#ifndef AF_INET6
#define AF_INET6   10
#endif
#ifndef PROT_EXEC
#define PROT_EXEC  0x4
#endif
#ifndef PROT_WRITE
#define PROT_WRITE 0x2
#endif

/** Dual-compatible GPL license required by the kernel BPF verifier for kprobes. */
char LICENSE[] SEC("license") = "GPL";


/**
 * struct iov_iter___old - CO-RE compatibility flavor for kernels older than 6.4.
 *
 * Linux 6.4 renamed struct iov_iter.iov to struct iov_iter.__iov. Declaring a
 * local ___old flavor allows bpf_core_field_exists() to select the right member
 * at load time without #if LINUX_VERSION_CODE.
 */
struct iov_iter___old {
    const struct iovec *iov;
} __attribute__((preserve_access_index));

/*
 * struct iov_iter___new - flavor with the >= 6.4 member name. The vmlinux.h of
 * an older kernel (Amazon Linux 2023 6.1, Oracle Linux UEK7 5.15) has no __iov,
 * so the code must not name the __iov member of msg_iter directly.
 */
struct iov_iter___new {
    void *__iov;
} __attribute__((preserve_access_index));

/*
 * enum iter_type___ubuf - ITER_UBUF exists since Linux 6.0. Naming it through a
 * local flavor keeps the code compiling against an older vmlinux.h; libbpf
 * matches the enumerator by name (suffix dropped) in the running kernel.
 */
enum iter_type___ubuf {
    ITER_UBUF___ubuf = 1,
};

/* ============================================================================
 * BPF MAPS (13 ABI-compatible maps + 1 per-CPU event scratch map)
 *
 * Note: Map names 'si_nivel' and 'io_soma' preserve exact parity with
 * src/core/engine.py and src/core/vigilancia.py for Stage-1 integration.
 * ============================================================================ */

/** Primary ring buffer for structured event_data_t security/telemetry events. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

/** Rare events that matter to a detection: a burst of the frequent ones does not reach it (F-695). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21);
} events_raros SEC(".maps");

/** Executions and ends of the processes of root: the events a common user repeats do not reach it (F-865). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21);
} events_de_root SEC(".maps");

/** The requests of execve/execveat of root, apart for the same reason. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21);
} args_de_root SEC(".maps");

/** Dedicated ring buffer for the requests of execve/execveat, with argv[1..4] (C-168, F-612). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} args_events SEC(".maps");

/** Dedicated ring buffer for raw UDP/53 DNS query prefixes (D-030). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} dns_events SEC(".maps");

/** Dedicated ring buffer for raw TLS ClientHello prefixes for SNI parsing (C-022). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21);
} tls_events SEC(".maps");

/** Per-CPU scratch buffer for args_event_t (off-stack, lock-free). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct args_event_t);
} args_scratch SEC(".maps");

/** Per-CPU scratch buffer for tls_event_t (536 bytes, exceeds 512-byte stack cap). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tls_event_t);
} tls_scratch SEC(".maps");

/** Per-CPU scratch buffer for event_data_t to keep every probe well below 512 B stack. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event_data_t);
} event_scratch SEC(".maps");

/**
 * The one of the accepted connection. Its fexit does not have what keeps two kprobes or
 * tracepoints from running on one CPU at once: it could fill the area of another event (F-818).
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event_data_t);
} accept_scratch SEC(".maps");

/** Text of the program, read again, to compare with the copy of the kernel. In words of 8 bytes: with
 *  char, clang 23 zeroes it by calling memset, which no kernel has for a probe, and nothing loads. */
struct si_comparado_t {
    __u64 texto[32];
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct si_comparado_t);
} compara_scratch SEC(".maps");

/** The one of the program executed: a raw tracepoint does not have it either. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event_data_t);
} exec_scratch SEC(".maps");

/**
 * Calls whose text was not in memory at the entry, by thread (F-890). The entry lives from there to
 * the copy the kernel makes in the same call. A call refused before the copy leaves its entry: a
 * copy is only accepted when it came from the same address, or has the text that is there now.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct si_texto_t);
} si_sem_texto SEC(".maps");

/** Per-CPU scratch buffer for a DNS query; the room after it is for the bound the verifier sees. */
struct si_dns_area_t {
    struct dns_event_t ev;
    __u8 folga[128];
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct si_dns_area_t);
} dns_scratch SEC(".maps");

/** Per-thread VFS entry timestamps (key: pid_tgid, value: ktime_ns) for latency (C-175). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, __u64);
    __type(value, __u64);
} io_start SEC(".maps");

/** The same for the threads of root: thousands of blocked threads of a user do not reach it. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, __u64);
} io_start_root SEC(".maps");

/** Asynchronous operations in progress (AIO, io_uring), by request address (F-518). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, __u64);
    __type(value, struct io_async_t);
} io_async SEC(".maps");

/** io_uring before kernel 5.19: ring and user_data of an operation -> request address. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, struct io_uring_nome_t);
    __type(value, __u64);
} io_uring_nome SEC(".maps");

/** Per-PID transmitted network bytes aggregated in kernel space (net_dev_xmit). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, __u64);
    __type(value, __u64);
} net_bytes_sent SEC(".maps");

/** Per-PID received network bytes aggregated in kernel space (netif_receive_skb). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, __u64);
    __type(value, __u64);
} net_bytes_recv SEC(".maps");

/** Per-PID TCP retransmission counter (tcp_retransmit_skb). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, __u64);
    __type(value, __u64);
} tcp_retrans_map SEC(".maps");

/** Per-PID packet drop counter (kfree_skb). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, __u64);
    __type(value, __u64);
} tcp_drop_map SEC(".maps");

/** Per-PID VFS read/write bytes and latency totals (C-174; name kept for ABI parity). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SI_POSICOES);
    __type(key, __u64);
    __type(value, struct io_soma_t);
} io_soma SEC(".maps");

/**
 * si_nivel - Runtime observation gate controlled by the agent (F-241).
 *
 * Index 0: observation level (0 = silent, 1 = low-frequency security events only,
 *          2 = full capture including high-frequency I/O, openat, DNS, SNI).
 * Index 1: capture window state (1 = capture window open, 0 = outside window).
 * Index 2: agent PID, excluded from observation (written by the agent).
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u32);
} si_nivel SEC(".maps");

/** Events that did not fit in a ring buffer, by channel (reported by the agent as lost, C-026). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SI_CANAIS);
    __type(key, __u32);
    __type(value, __u64);
} si_perdidos SEC(".maps");

/** Events of each user in the second in progress; key: class << 32 | user that answers for it. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, struct si_cota_t);
} si_cota SEC(".maps");

/** Events of root in the rare channel in the second in progress; index: type_id & 31. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, struct si_cota_t);
} si_raros_de_root SEC(".maps");

/** Places in use in the maps per process; key: SI_MAPA_* << 32 | user, or SI_COMUNS. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct si_lugar_t);
} si_lugares SEC(".maps");

/** Measures not counted because a map was full for everyone. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} si_sem_lugar SEC(".maps");

/** Folder at the root of the host, shown by the agent (si_mostra_raiz); 0 before that. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} si_raiz SEC(".maps");

/**
 * si_filtro() - PID of the agent, excluded from observation (si_nivel index 2).
 *
 * Return: the agent PID, or 0 before the agent writes it (nothing filtered).
 */
static __always_inline __u32 si_filtro(void) {
    __u32 idx = 2;
    __u32 *pid = bpf_map_lookup_elem(&si_nivel, &idx);
    return pid ? *pid : 0;
}

/**
 * si_do_agente() - True for the agent PID (never for PID 0 or before it is set).
 */
static __always_inline int si_do_agente(__u32 pid) {
    __u32 f = si_filtro();
    return f && pid == f;
}

/**
 * si_descende_do_agente() - True when the agent is among the closest ancestors.
 *
 * rpm -Vf runs the verify script of the package (rpm, /bin/sh, chkstat), so the
 * direct parent is not enough (F-399). Five levels, written out: clang did not
 * unroll the loop, and kernels before 5.3 refuse a program with a loop.
 */
#define SI_SOBE_UM_NIVEL(tarefa)                    \
    if (!(tarefa))                                  \
        return 0;                                   \
    if (si_do_agente(BPF_CORE_READ(tarefa, tgid)))  \
        return 1;                                   \
    tarefa = BPF_CORE_READ(tarefa, real_parent);

static __always_inline int si_descende_do_agente(struct task_struct *task) {
    struct task_struct *pai = BPF_CORE_READ(task, real_parent);
    SI_SOBE_UM_NIVEL(pai)
    SI_SOBE_UM_NIVEL(pai)
    SI_SOBE_UM_NIVEL(pai)
    SI_SOBE_UM_NIVEL(pai)
    SI_SOBE_UM_NIVEL(pai)
    return 0;
}

/**
 * si_saida() - Copy a record into a ring buffer; a full ring is counted.
 */
static __always_inline void si_saida(void *ring, __u32 canal, void *dado, __u64 tamanho) {
    if (bpf_ringbuf_output(ring, dado, tamanho, 0) != 0) {
        __u64 *n = bpf_map_lookup_elem(&si_perdidos, &canal);
        if (n)
            __sync_fetch_and_add(n, 1);
    }
}

/**
 * si_dono() - User of the host that answers for the current process.
 *
 * The uids of a user namespace count for who created it: any user can have thousands of them.
 * One created by root (a container with its own range) counts for each uid. The kernel accepts
 * 33 levels, and an inner one may belong to any id of /etc/subuid: the walk goes to the first.
 *
 * Not static on purpose: the kernel checks a global function once, and a static one again in each
 * path that calls it. With the loop, kernel 7 refused the object for being too complex.
 */
__noinline __u32 si_dono(void) {
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (!uid)
        return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct user_namespace *ns = BPF_CORE_READ(task, cred, user_ns), *pai;
    int nivel = BPF_CORE_READ(ns, level);
    if (nivel <= 0)
        return uid;
    /* A loop: this engine needs kernel 5.8, and since 5.3 a loop with an end is accepted. */
    for (int i = 0; i < SI_NIVEIS; i++) {
        if (nivel <= 1)
            break;
        pai = BPF_CORE_READ(ns, parent);
        if (!pai)
            break;
        ns = pai;
        nivel--;
    }
    if (nivel > 1)
        return SI_DONO_NO_FUNDO;
    __u32 dono = BPF_CORE_READ(ns, owner.val);
    return dono ? dono : uid;
}

static __always_inline __u32 si_limite_por_segundo(int classe) {
    switch (classe) {
    case SI_COTA_PEDIDO: case SI_COTA_NOME: return 500;
    case SI_COTA_EXECUTA: case SI_COTA_FIM: case SI_COTA_LIDO: return 1000;
    case SI_COTA_TROCA: case SI_COTA_DESCARTE: case SI_COTA_SETUID: return 200;
    case SI_COTA_RARA: case SI_COTA_ESCUTA: return 500;
    }
    return 2000;
}

/**
 * si_cabe_ate() - One more event of this class and user in this second; above the limit, it is counted.
 * @corte: Key that counts what was cut: the same, or the user of the event when the limit is of the host.
 */
static __noinline int si_cabe_ate(__u64 chave, __u32 limite, __u64 corte) {
    __u64 agora = bpf_ktime_get_ns();
    struct si_cota_t *c = bpf_map_lookup_elem(&si_cota, &chave);
    if (!c) {
        struct si_cota_t nova = { .inicio = agora, .usados = 1 };
        bpf_map_update_elem(&si_cota, &chave, &nova, BPF_NOEXIST);
        return 1;
    }
    if (agora - c->inicio >= 1000000000ULL) {
        c->inicio = agora;
        c->usados = 0;
    }
    if (c->usados >= limite) {
        if (corte != chave) {
            c = bpf_map_lookup_elem(&si_cota, &corte);
            if (!c) {
                struct si_cota_t dele = { .inicio = agora, .cortados = 1 };
                bpf_map_update_elem(&si_cota, &corte, &dele, BPF_NOEXIST);
                return 0;
            }
        }
        __sync_fetch_and_add(&c->cortados, 1);
        return 0;
    }
    __sync_fetch_and_add(&c->usados, 1);
    return 1;
}

/** si_cabe() - The same with the limit of the class; root of the host has none. */
static __always_inline int si_cabe_do(int classe, __u32 dono) {
    __u64 chave = ((__u64)classe << 32) | dono;
    return !dono || si_cabe_ate(chave, si_limite_por_segundo(classe), chave);
}

static __noinline int si_cabe(int classe) {
    return si_cabe_do(classe, si_dono());
}

/**
 * si_raro() - The event goes to the channel of its own, that the frequent ones cannot fill.
 *
 * What a user cannot repeat at will: a module or a kernel accepted or asked for with
 * permission, a process that becomes root, and the infrequent events of root.
 */
static __always_inline int si_raro(struct event_data_t *data) {
    switch (data->type_id) {
    case 'M': case 'K':
        return (data->marcas & (SI_M_PERMITIDO | SI_M_ACEITO)) != 0;
    case 'S':
        return data->uid == 0 || data->new_uid == 0 || data->new_euid == 0 || (data->marcas & SI_M_ROOT_PARCIAL);
    case 'P': case 'G': case 'B': case 'C': case 'T': case 'L':
    case 'H': case 'J': case 'V': case 'F': case 'I':
        return data->uid == 0;
    }
    return 0;
}

/* include/uapi/linux/ptrace.h; and the prio of the process_vm_writev event. */
#define SI_PTRACE_ATTACH 16
#define SI_PTRACE_SEIZE  0x4206
#define SI_VM_WRITEV     -2

/** si_classe() - Quota an event counts in, or SI_SEM_COTA. */
static __always_inline int si_classe(struct event_data_t *data) {
    switch (data->type_id) {
    case 'E': return SI_COTA_EXECUTA;
    case 'X': return SI_COTA_FIM;
    case 'D': return SI_COTA_DESCARTE;
    case 'S':
        /* Root without privilege before and without a setuid program is what an exploit leaves:
         * no quota can hide it (F-800). */
        if ((data->new_uid && data->new_euid && !(data->marcas & SI_M_ROOT_PARCIAL)) ||
            (data->marcas & SI_M_PRIVILEGIADO)) return SI_COTA_TROCA;
        return (data->marcas & SI_M_PROG_SETUID) ? SI_COTA_SETUID : SI_SEM_COTA;
    case 'M': case 'K':
        return (data->marcas & SI_M_ACEITO) ? SI_SEM_COTA : SI_COTA_RARA;
    case 'P':
        /* The request that takes another process, or writes in it, apart from the ones that a
         * debugger repeats afterwards: a loop of those does not hide it (F-805). */
        return (data->prio == SI_PTRACE_ATTACH || data->prio == SI_PTRACE_SEIZE || data->prio == SI_VM_WRITEV)
            ? SI_COTA_RARA : SI_COTA_PTRACE;
    case 'L': return SI_COTA_ESCUTA;
    case 'H': case 'J': return SI_COTA_DATA;
    case 'G': case 'B': case 'C': case 'T': case 'V': case 'F': case 'I':
        return SI_COTA_RARA;
    }
    return SI_COTA_OUTROS;
}

/**
 * si_conta_de_root() - Which count of si_raros_de_root a rare event of root is in, or -1.
 *
 * Decided by the privilege, not by the uid: root that changes its uid and keeps the
 * capabilities had a new quota with each uid (F-830). The changes made by a setuid program
 * have a count of their own, because a common user makes them too, with sudo.
 */
static __always_inline int si_conta_de_root(struct event_data_t *data, int raro) {
    if (data->type_id == 'S') {
        if (data->marcas & SI_M_PROG_SETUID)
            return SI_CONTA_PROG_SETUID;
        return (data->marcas & SI_M_PRIVILEGIADO) ? 'S' & 31 : -1;
    }
    if ((data->type_id == 'M' || data->type_id == 'K') && (data->marcas & SI_M_PERMITIDO))
        return data->type_id & 31;
    return raro && !data->uid ? data->type_id & 31 : -1;
}

/**
 * si_cabe_no_raro() - One more event of this count in the rare channel in this second.
 *
 * Root repeats a call at will too, even one the kernel refuses (F-830): without a limit, a
 * loop of any of them took the place of the others. Above it the event goes to the common
 * channel, up to SI_ROOT_NO_COMUM: without that one, a loop took there the place of the
 * executions of everybody. One count for each type, so one does not take the place of another.
 */
static __always_inline int si_cabe_no_raro(int conta) {
    __u32 tipo = conta & 31;
    __u64 agora = bpf_ktime_get_ns();
    struct si_cota_t *c = bpf_map_lookup_elem(&si_raros_de_root, &tipo);
    if (!c)
        return 1;
    if (agora - c->inicio >= 1000000000ULL) {
        c->inicio = agora;
        c->usados = 0;
    }
    if (c->usados >= (tipo == SI_CONTA_PROG_SETUID ? 500 : SI_RAROS_DE_ROOT)) {
        __sync_fetch_and_add(&c->cortados, 1);
        return 0;
    }
    __sync_fetch_and_add(&c->usados, 1);
    return 1;
}

/**
 * si_envia() - The only way out of an event: quota of the user, and the channel.
 *
 * A function of its own, not repeated inside each probe: the object is a third smaller.
 */
static __noinline void si_envia(struct event_data_t *data) {
    int classe = si_classe(data);
    int raro = si_raro(data);
    if (classe != SI_SEM_COTA) {
        int conta = si_conta_de_root(data, raro);
        __u32 dono = 0;
        /* The user pays first for what is not root by itself. */
        if (conta < 0 || conta == SI_CONTA_PROG_SETUID) {
            dono = classe == SI_COTA_DESCARTE ? SI_COTA_DO_HOST : si_dono();
            if (!si_cabe_do(classe, dono))
                return;
        }
        if (conta >= 0 && (!raro || !si_cabe_no_raro(conta))) {
            /* The users share a limit apart from the one of root, and each one answers for its cuts. */
            __u64 corte = ((__u64)classe << 32) | dono;
            if (!si_cabe_ate(dono ? ((__u64)classe << 32) | SI_COTA_DO_HOST : corte, SI_ROOT_NO_COMUM, corte))
                return;
            raro = 0;
        }
    } else if (data->type_id == 'S' && (data->marcas & SI_M_CAP_SETUID) && !si_cabe_no_raro(SI_CONTA_CAPACIDADE)) {
        raro = 0;       /* repeated at will by who holds CAP_SETUID: changes channel, and is never cut */
    }
    if (raro)
        si_saida(&events_raros, SI_CANAL_RAROS, data, sizeof(*data));
    else if (!data->uid && (data->type_id == 'E' || data->type_id == 'X'))
        si_saida(&events_de_root, SI_CANAL_ROOT, data, sizeof(*data));
    else
        si_saida(&events, SI_CANAL_EVENTOS, data, sizeof(*data));
}

/* ============================================================================
 * INTERNAL HELPERS
 * ============================================================================ */

/**
 * si_should_emit() - Decide whether an event of @event_type passes the current gate.
 * @event_type: Single-character event discriminator.
 *
 * Return: 1 if the event should be emitted, 0 if suppressed by si_nivel.
 */
static __always_inline int si_should_emit(char event_type) {
    __u32 idx = 0;
    __u32 *level = bpf_map_lookup_elem(&si_nivel, &idx);
    if (!level)
        return 1;
    if (*level >= 2)
        return 1;
    if (*level == 0)
        return 0;
    switch (event_type) {
    case 'E': case 'S': case 'M': case 'P': case 'G': case 'Z':
    case 'B': case 'C': case 'T': case 'K': case 'L': case 'U':
    case 'H': case 'J': case 'V': case 'F': case 'I':
        return 1;
    }
    return 0;
}

/** Start of the process: the thread group leader, on the clock that counts suspended time. */
static __always_inline __u64 si_inicio_do_processo(struct task_struct *task) {
    return BPF_CORE_READ(task, group_leader, start_boottime);
}

/**
 * alloc_and_populate_event() - Obtain per-CPU scratch record and fill common fields.
 *
 * Filters out events generated by the agent itself (si_filtro()) and, outside an
 * open capture window, suppresses events from the programs started by the agent,
 * followed by the chain of parents (F-241, F-399).
 *
 * @area: per-CPU map that holds the record.
 *
 * Return: Pointer to initialized event_data_t in per-CPU map, or NULL if filtered.
 */
static __always_inline struct event_data_t *si_evento_em(void *area) {
    __u32 idx = 0;
    struct event_data_t *data = bpf_map_lookup_elem(area, &idx);
    if (!data)
        return NULL;

    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(id >> 32);
    if (si_do_agente(pid))
        return NULL;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
    __u32 win_idx = 1;
    __u32 *win_open = bpf_map_lookup_elem(&si_nivel, &win_idx);
    if ((!win_open || *win_open == 0) && si_descende_do_agente(task))
        return NULL;

    __builtin_memset(data, 0, sizeof(*data));
    data->pid = pid;
    data->ppid = ppid;
    data->uid = (__u32)bpf_get_current_uid_gid();
    data->prio = BPF_CORE_READ(task, prio);
    data->inicio = si_inicio_do_processo(task);
    data->quando = bpf_ktime_get_ns();

    /* Guard against kernels built without CONFIG_AUDITSYSCALL. */
    if (bpf_core_field_exists(task->loginuid)) {
        data->loginuid = BPF_CORE_READ(task, loginuid.val);
    } else {
        data->loginuid = 0xffffffff;
    }

    bpf_get_current_comm(&data->comm, sizeof(data->comm));

    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (mm) {
        data->mem_vsz = BPF_CORE_READ(mm, total_vm) << 12;
        data->mem_peak_rss = BPF_CORE_READ(mm, hiwater_rss) << 12;
    }
    return data;
}

static __always_inline struct event_data_t *alloc_and_populate_event(void) {
    return si_evento_em(&event_scratch);
}

/* include/uapi/linux/capability.h and include/linux/sched.h; macros are not in the BTF. */
#define SI_CAP_SETUID 7
#define SI_CAP_SYS_MODULE 16
#define SI_CAP_SYS_BOOT 22
#define SI_PF_KTHREAD 0x00200000

/**
 * si_tem_permissao() - The credential holds @cap in the user namespace of the host.
 *
 * The capabilities asked for are all below 32. kernel_cap_t is two 32-bit words, the low one
 * first, until 6.2, and one 64-bit number after it: only on big endian do the two differ.
 */
static __always_inline int si_tem_permissao(const struct cred *cred, int cap) {
    __u32 palavras[2] = {};
    bpf_core_read(&palavras, sizeof(palavras), &cred->cap_effective);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    palavras[0] |= palavras[1];
#endif
    return ((palavras[0] >> cap) & 1) && BPF_CORE_READ(cred, user_ns, level) == 0;
}

/** Program in execution: its inode, and whether it is a setuid program of root. */
static __always_inline void si_marca_programa(struct event_data_t *data, struct task_struct *task) {
    struct inode *ino = BPF_CORE_READ(task, mm, exe_file, f_inode);
    if (!ino)
        return;
    data->exe_ino = BPF_CORE_READ(ino, i_ino);
    data->exe_dev = BPF_CORE_READ(ino, i_sb, s_dev);
    data->exe_ger = BPF_CORE_READ(ino, i_generation);
    if ((BPF_CORE_READ(ino, i_mode) & 04000) && BPF_CORE_READ(ino, i_uid.val) == 0)
        data->marcas |= SI_M_PROG_SETUID;
}

/* PID 1 is a child of the idle task, which is a kernel thread too: the walk ends before it. */
#define SI_ANCESTRAL_DO_KERNEL(tarefa)                          \
    if (!(tarefa) || BPF_CORE_READ(tarefa, tgid) <= 1)          \
        return 0;                                               \
    if (BPF_CORE_READ(tarefa, flags) & SI_PF_KTHREAD)           \
        return 1;                                               \
    tarefa = BPF_CORE_READ(tarefa, real_parent);

/** True when a kernel thread started this process: modprobe, asked for by request_module(). */
static __always_inline int si_veio_do_kernel(struct task_struct *task) {
    struct task_struct *pai = BPF_CORE_READ(task, real_parent);
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    return 0;
}

/** Who asks for a module or for another kernel ('M', 'K'), as the kernel sees it. */
static __always_inline void si_marca_carga(struct event_data_t *data, int cap) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    if (cred && si_tem_permissao(cred, cap))
        data->marcas |= SI_M_PERMITIDO;
    if (si_veio_do_kernel(task))
        data->marcas |= SI_M_DO_KERNEL;
    si_marca_programa(data, task);
}

/**
 * msg_iter_ptr() - Extract the iov/ubuf base pointer from struct msghdr.
 * @msg: Kernel msghdr pointer passed to udp_sendmsg/tcp_sendmsg.
 *
 * Uses CO-RE field existence to support both __iov (Linux >= 6.4) and iov (< 6.4).
 *
 * Return: Raw union pointer (user buffer for ITER_UBUF or struct iovec* for ITER_IOVEC).
 */
static __always_inline void *msg_iter_ptr(struct msghdr *msg) {
    struct iov_iter___new *new_iter = (struct iov_iter___new *)&msg->msg_iter;
    if (bpf_core_field_exists(new_iter->__iov))
        return (void *)BPF_CORE_READ(new_iter, __iov);
    struct iov_iter___old *old_iter = (struct iov_iter___old *)&msg->msg_iter;
    return (void *)BPF_CORE_READ(old_iter, iov);
}

/**
 * read_dentry_name() - Name, folders and device of a VFS dentry (F-202, F-700).
 * @de:   Target struct dentry pointer.
 * @data: Destination event_data_t; see SI_NOME in common.h.
 *
 * The walk ends at the root of the host, which can be a folder inside the file system: on a
 * btrfs with snapshots it is four folders down, and they took the room of the ones of the file.
 */
static __always_inline void read_dentry_name(struct dentry *de,
                                             struct event_data_t *data) {
    if (!de)
        return;
    const unsigned char *name_ptr = BPF_CORE_READ(de, d_name.name);
    if (name_ptr)
        bpf_probe_read_kernel_str(&data->filename[0], SI_NOME, name_ptr);
    data->valor = BPF_CORE_READ(de, d_sb, s_dev);
    __u32 zero = 0;
    __u64 *raiz = bpf_map_lookup_elem(&si_raiz, &zero);
    int completo = 0;
#pragma unroll
    for (int i = 0; i <= SI_PAIS; i++) {
        struct dentry *acima = BPF_CORE_READ(de, d_parent);
        if (!acima || acima == de)
            break;
        de = acima;
        if (raiz && *raiz == (__u64)de) {
            data->proto = SI_FD_PATH | SI_FD_PATH_HOST;
            return;
        }
        /* The root of the file system is its own parent, and has no name to show. */
        if (BPF_CORE_READ(de, d_parent) == de) {
            completo = 1;
            break;
        }
        if (i == SI_PAIS)
            break;
        const unsigned char *nome = BPF_CORE_READ(de, d_name.name);
        if (nome)
            bpf_probe_read_kernel_str(&data->filename[SI_NOME + i * SI_FD_SEG_LEN], SI_FD_SEG_LEN, nome);
    }
    data->proto = SI_FD_PATH | (completo ? 0 : SI_FD_PATH_CUT);
}

/**
 * read_fd_path() - Path of the file behind a descriptor of the current task (F-402).
 * @fd:   File descriptor of the syscall.
 * @data: Destination; filename gets SI_FD_SEGS segments, the name first, and proto
 *        gets SI_FD_PATH, plus SI_FD_PATH_CUT when the root was not reached.
 *
 * bpf_d_path is not allowed for kprobes on kernel 6.4, so the walk follows
 * d_parent and, at the root of a mounted file system, mnt_mountpoint of the
 * parent mount (a separate /home keeps its /home). Measured on 2026-12-22 on
 * kernel 6.4: 3,000 of 3,000 names right, 2 to 2.6 microseconds per event.
 * A function of its own, not repeated inside each probe, for the size of the object.
 */
static __noinline void read_fd_path(int fd, struct event_data_t *data) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files)
        return;
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    if (fd < 0 || (unsigned int)fd >= max_fds)
        return;
    struct file **vetor = BPF_CORE_READ(fdt, fd);
    struct file *file = NULL;
    bpf_probe_read_kernel(&file, sizeof(file), &vetor[fd]);
    if (!file)
        return;
    struct dentry *de = BPF_CORE_READ(file, f_path.dentry);
    struct vfsmount *vfs = BPF_CORE_READ(file, f_path.mnt);
    if (!de || !vfs)
        return;
    struct mount *mnt = container_of(vfs, struct mount, mnt);
    int completo = 0;
#pragma unroll
    for (int i = 0; i < SI_FD_SEGS; i++) {
        struct dentry *raiz = BPF_CORE_READ(vfs, mnt_root);
        if (de == raiz) {
            struct mount *pai = BPF_CORE_READ(mnt, mnt_parent);
            if (!pai || pai == mnt) {
                completo = 1;
                break;
            }
            de = BPF_CORE_READ(mnt, mnt_mountpoint);
            mnt = pai;
            vfs = &pai->mnt;
            continue;
        }
        const unsigned char *nome = BPF_CORE_READ(de, d_name.name);
        if (nome)
            bpf_probe_read_kernel_str(&data->filename[i * SI_FD_SEG_LEN], SI_FD_SEG_LEN, nome);
        struct dentry *acima = BPF_CORE_READ(de, d_parent);
        if (!acima || acima == de) {
            completo = 1;
            break;
        }
        de = acima;
    }
    if (!completo) {
        struct dentry *raiz = BPF_CORE_READ(vfs, mnt_root);
        struct mount *pai = BPF_CORE_READ(mnt, mnt_parent);
        completo = (de == raiz) && (!pai || pai == mnt);
    }
    data->proto = SI_FD_PATH | (completo ? 0 : SI_FD_PATH_CUT);
}

/** si_arquivo_do_fd() - File behind a descriptor of the current task, or NULL. */
static __always_inline struct file *si_arquivo_do_fd(int fd) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
    struct file *file = NULL;
    if (!fdt || fd < 0 || (unsigned int)fd >= BPF_CORE_READ(fdt, max_fds))
        return NULL;
    struct file **vetor = BPF_CORE_READ(fdt, fd);
    bpf_probe_read_kernel(&file, sizeof(file), &vetor[fd]);
    return file;
}

/** si_chave_do_processo() - PID and start of the current process, the key of its measures. */
static __always_inline __u64 si_chave_do_processo(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    return ((si_inicio_do_processo(task) / 10000000ULL) << 32) | pid;
}

static __always_inline struct si_lugar_t *si_lugar(__u32 mapa, __u32 dono) {
    __u64 chave = ((__u64)mapa << 32) | dono;
    struct si_lugar_t *l = bpf_map_lookup_elem(&si_lugares, &chave);
    if (!l) {
        struct si_lugar_t novo = {};
        bpf_map_update_elem(&si_lugares, &chave, &novo, BPF_NOEXIST);
        l = bpf_map_lookup_elem(&si_lugares, &chave);
    }
    return l;
}

static __always_inline void si_conta_cheio(void) {
    __u32 zero = 0;
    __u64 *n = bpf_map_lookup_elem(&si_sem_lugar, &zero);
    if (n)
        __sync_fetch_and_add(n, 1);
}

/** si_tem_lugar() - Takes a place of the map for the user; without one, the measure is counted as lost. */
static __noinline int si_tem_lugar(__u32 mapa, __u32 dono) {
    if (!dono)
        return 1;
    struct si_lugar_t *dele = si_lugar(mapa, dono), *comuns = si_lugar(mapa, SI_COMUNS);
    if (!dele || !comuns) {
        si_conta_cheio();
        return 0;
    }
    if (dele->usados >= SI_POR_USUARIO || comuns->usados >= SI_POR_COMUNS) {
        __sync_fetch_and_add(&dele->recusados, 1);
        return 0;
    }
    __sync_fetch_and_add(&dele->usados, 1);
    __sync_fetch_and_add(&comuns->usados, 1);
    return 1;
}

/** si_solta_lugar() - Gives back a place taken with si_tem_lugar(). */
static __noinline int si_solta_lugar(__u32 mapa, __u32 dono) {
    if (!dono)
        return 0;
    __u64 chave = ((__u64)mapa << 32) | dono;
    struct si_lugar_t *l = bpf_map_lookup_elem(&si_lugares, &chave);
    if (l && l->usados > 0)
        __sync_fetch_and_add(&l->usados, -1);
    chave = ((__u64)mapa << 32) | SI_COMUNS;
    l = bpf_map_lookup_elem(&si_lugares, &chave);
    if (l && l->usados > 0)
        __sync_fetch_and_add(&l->usados, -1);
    return 0;
}

#define SI_JA_EXISTE -17        /* -EEXIST: another CPU put it there first */

/** si_ocupou() - Outcome of an insertion after si_tem_lugar(): the place goes back when it was not used. */
static __always_inline void si_ocupou(long rc, __u32 mapa, __u32 dono) {
    if (!rc)
        return;
    si_solta_lugar(mapa, dono);
    if (rc != SI_JA_EXISTE)
        si_conta_cheio();
}

/**
 * si_soma() - Adds to the counter of the current process in one of the network maps.
 * @map:   Target map, with the process as the key.
 * @mapa:  SI_MAPA_* of it.
 */
static __always_inline void si_soma(void *map, __u32 mapa, __u64 delta) {
    __u64 chave = si_chave_do_processo();
    __u64 *val = bpf_map_lookup_elem(map, &chave);
    if (!val) {
        __u32 dono = si_dono();
        __u64 zero = 0;
        if (!si_tem_lugar(mapa, dono))
            return;
        si_ocupou(bpf_map_update_elem(map, &chave, &zero, BPF_NOEXIST), mapa, dono);
        val = bpf_map_lookup_elem(map, &chave);
    }
    if (val)
        __sync_fetch_and_add(val, delta);
}

/** si_nao_lido() - The text of this call was not in memory: says so, and waits for the copy of the kernel. */
static __always_inline void si_nao_lido(struct event_data_t *data, __u64 onde) {
    __u64 id = bpf_get_current_pid_tgid();
    struct si_texto_t t = { .onde = onde, .valor = data->valor, .prio = data->prio, .tipo = data->type_id };
    data->marcas |= SI_M_NAO_LIDO;
    if (data->type_id == 'M' || data->type_id == 'K')
        return;                 /* arguments of a module and of a kernel: no copy to wait for */
    bpf_map_update_elem(&si_sem_texto, &id, &t, BPF_ANY);
}

/**
 * si_le_texto() - Text of the call, in filename; the other fields of the event come before it.
 *
 * A probe cannot wait for a page: the text in one that is not in memory is not read, and a
 * program chooses when that happens (F-890).
 */
static __always_inline long si_le_texto(struct event_data_t *data, const void *onde) {
    long rc = bpf_probe_read_user_str(&data->filename, sizeof(data->filename), onde);
    if (rc < 0 && onde)
        si_nao_lido(data, (__u64)onde);
    return rc;
}

/** One pointer of argv, of a 64-bit or of a 32-bit program (curto). */
static __always_inline int si_ponteiro_do_argv(const char *const *argv, int i, int curto,
                                               const char **saida) {
    __u32 p32 = 0;
    if (!curto)
        return bpf_probe_read_user(saida, sizeof(*saida), &argv[i]);
    int rc = bpf_probe_read_user(&p32, sizeof(p32), (const __u32 *)argv + i);
    *saida = (const char *)(unsigned long)p32;
    return rc;
}

/** si_esperava() - True when the current call waits for a copy of this type. */
static __always_inline int si_esperava(__u32 tipo, struct si_texto_t *t) {
    __u64 id = bpf_get_current_pid_tgid();
    struct si_texto_t *p = bpf_map_lookup_elem(&si_sem_texto, &id);
    if (!p || p->tipo != tipo)
        return 0;
    *t = *p;
    return 1;
}

/** si_mesmo_texto() - The text at @onde, now in memory, is the one of @copia (256 bytes, zeros after the end). */
static __always_inline int si_mesmo_texto(const char *copia, __u64 onde) {
    __u32 idx = 0;
    struct si_comparado_t *c = bpf_map_lookup_elem(&compara_scratch, &idx);
    if (!c)
        return 0;
    __builtin_memset(c, 0, sizeof(*c));
    if (bpf_probe_read_user_str(&c->texto, sizeof(c->texto), (void *)onde) < 0)
        return 0;
#pragma unroll
    for (int i = 0; i < 32; i++)
        if (c->texto[i] != ((const __u64 *)copia)[i])
            return 0;
    return 1;
}

/** si_repete() - The event of the entry again, for the text the kernel copied. */
static __always_inline struct event_data_t *si_repete(struct si_texto_t *t) {
    __u64 id = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&si_sem_texto, &id);
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return NULL;
    data->type_id = t->tipo;
    data->prio = t->prio;
    data->valor = t->valor;
    data->marcas = SI_M_COPIADO;
    return data;
}

/*
 * struct filename___si - What is used of struct filename. uptr, the address in the program, is gone
 * from the newest kernels; in them name is inside a struct without a name.
 */
struct filename___si {
    const char *name;
    const char *uptr;
} __attribute__((preserve_access_index));

/**
 * Path of a call, in the copy of the kernel, when it was not in memory at the entry (F-890).
 *
 * The same program goes on the functions that receive that copy, all with it in the second
 * argument: filename_lookup (chmod, truncate, utimes, mount, pivot_root), do_filp_open or
 * do_file_open (the openings) and filename_create (mknod); see NOMES_COPIADOS in backend.py.
 */
SEC("kprobe/filename_lookup")
int BPF_KPROBE(si_kp_nome_copiado, int dfd, struct filename___si *nome) {
    (void)dfd;
    __u64 id = bpf_get_current_pid_tgid();
    struct si_texto_t *p = bpf_map_lookup_elem(&si_sem_texto, &id);
    if (!p || p->tipo == 'G' || p->tipo == 'L' || p->tipo == 'C')
        return 0;
    struct si_texto_t t = *p;
    __u64 uptr = 0;
    if (bpf_core_field_exists(nome->uptr)) {
        uptr = (__u64)BPF_CORE_READ(nome, uptr);
        if (uptr != t.onde)
            return 0;           /* another path: the source of a mount, or of another call */
    }
    struct event_data_t *data = si_repete(&t);
    if (!data)
        return 0;
    if (bpf_probe_read_kernel_str(&data->filename, sizeof(data->filename), BPF_CORE_READ(nome, name)) <= 0)
        return 0;
    if (uptr || si_mesmo_texto(data->filename, t.onde))
        si_envia(data);
    else
        bpf_map_update_elem(&si_sem_texto, &id, &t, BPF_ANY);
    return 0;
}

/* ============================================================================
 * PROBES 1..2: PROCESS EXECUTION & FILE ACCESS
 * ============================================================================ */

/**
 * si_pede_execucao() - A program was asked for: path and argv[1..4], in args_events.
 * @dirfd:  Descriptor of execveat.
 * @via_fd: 1 for execveat.
 * @curto:  The vector holds 32-bit pointers (program of 32 bits).
 */
static __always_inline int si_pede_execucao(struct pt_regs *ctx, int dirfd, int via_fd, const char *filename,
                                            const char *const *argv, int curto) {
    (void)ctx;
    if (!si_should_emit('E'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    __u32 idx = 0;
    struct args_event_t *ae = bpf_map_lookup_elem(&args_scratch, &idx);
    if (!ae)
        return 0;

    ae->pid = data->pid;
    ae->uid = data->uid;
    ae->inicio = data->inicio;
    ae->quando = data->quando;
    ae->dirfd = dirfd;
    ae->via_fd = via_fd;
    ae->mais = 0;
    ae->falhas = 0;
    ae->filename[0] = 0;
#pragma unroll
    for (int i = 0; i < 4; i++)
        ae->args[i * SI_ARG_SLOT_LEN] = 0;
    if (filename && bpf_probe_read_user_str(&ae->filename, sizeof(ae->filename), filename) < 0)
        ae->falhas |= SI_FALHA_CAMINHO;

    const char *arg = NULL;
#pragma unroll
    for (int i = 0; argv && i < 4; i++) {
        arg = NULL;
        if (si_ponteiro_do_argv(argv, i + 1, curto, &arg) != 0) {
            arg = NULL;
            ae->falhas |= SI_FALHA_VETOR;
            break;
        }
        if (!arg)
            break;
        if (bpf_probe_read_user_str(&ae->args[i * SI_ARG_SLOT_LEN], SI_ARG_SLOT_LEN, arg) < 0)
            ae->falhas |= 1 << i;
    }
    if (arg) {
        const char *next_arg = NULL;
        if (si_ponteiro_do_argv(argv, 5, curto, &next_arg) != 0)
            ae->falhas |= SI_FALHA_VETOR;
        else if (next_arg)
            ae->mais = 1;
    }
    if (!data->uid)
        si_saida(&args_de_root, SI_CANAL_ARGS_ROOT, ae, sizeof(*ae));
    else if (si_cabe(SI_COTA_PEDIDO))
        si_saida(&args_events, SI_CANAL_ARGS, ae, sizeof(*ae));
    return 0;
}

/** Probe 1: execve() syscall -> the request, in args_events; the kernel may refuse it. */
static __always_inline int si_execve(struct pt_regs *ctx, const char *filename,
                                     const char *const *argv, int curto) {
    return si_pede_execucao(ctx, 0, 0, filename, argv, curto);
}

/**
 * si_args_executados() - argv[1..8] of the program the kernel has just put in memory (F-889).
 *
 * The kernel leaves, at start_stack, the number of arguments and then their pointers; the first
 * one is arg_start, which also tells a program of 32 bits. The size of argv[0] does not matter:
 * each argument is read by its own pointer.
 */
static __always_inline void si_args_executados(struct event_data_t *data, int via) {
    __u32 idx = 0;
    struct args_event_t *ae = bpf_map_lookup_elem(&args_scratch, &idx);
    if (!ae)
        return;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 pilha = BPF_CORE_READ(task, mm, start_stack), primeiro = BPF_CORE_READ(task, mm, arg_start);
    __u64 p = 0;
    __u32 p32 = 0, quantos = 0;
    int curto = 0;

    ae->pid = data->pid;
    ae->uid = data->uid;
    ae->inicio = data->inicio;
    ae->quando = data->quando;
    ae->dirfd = 0;
    ae->via_fd = via;
    ae->mais = 0;
    ae->falhas = 0;
#pragma unroll
    for (int i = 0; i < 4; i++)
        ae->args[i * SI_ARG_SLOT_LEN] = 0;
#pragma unroll
    for (int i = 0; i < 4; i++)
        ae->filename[i * SI_ARG_SLOT_LEN] = 0;

    const char *const *argv = NULL;
    if (bpf_probe_read_user(&quantos, sizeof(quantos), (void *)pilha) != 0) {
        ae->falhas = SI_FALHA_VETOR;
    } else if (bpf_probe_read_user(&p, sizeof(p), (void *)(pilha + 8)) == 0 && p == primeiro) {
        argv = (const char *const *)(pilha + 8);
    } else if (bpf_probe_read_user(&p32, sizeof(p32), (void *)(pilha + 4)) == 0 && p32 == primeiro) {
        argv = (const char *const *)(pilha + 4);
        curto = 1;
    } else if (quantos) {           /* 0: executed with no argument at all, not even the first */
        ae->falhas = SI_FALHA_VETOR;
    }
    const char *arg = NULL;
#pragma unroll
    for (int i = 0; argv && i < SI_ARGS_EXECUTADOS; i++) {
        arg = NULL;
        if (si_ponteiro_do_argv(argv, i + 1, curto, &arg) != 0) {
            arg = NULL;
            ae->falhas |= SI_FALHA_VETOR;
            break;
        }
        if (!arg)
            break;
        char *para = i < 4 ? &ae->args[i * SI_ARG_SLOT_LEN] : &ae->filename[(i - 4) * SI_ARG_SLOT_LEN];
        if (bpf_probe_read_user_str(para, SI_ARG_SLOT_LEN, arg) < 0)
            ae->falhas |= 1 << i;
    }
    if (arg) {
        const char *next_arg = NULL;
        if (si_ponteiro_do_argv(argv, SI_ARGS_EXECUTADOS + 1, curto, &next_arg) != 0)
            ae->falhas |= SI_FALHA_VETOR;
        else if (next_arg)
            ae->mais = 1;
    }
    if (!data->uid)
        si_saida(&args_de_root, SI_CANAL_ARGS_ROOT, ae, sizeof(*ae));
    else if (si_cabe(SI_COTA_LIDO))
        si_saida(&args_events, SI_CANAL_ARGS, ae, sizeof(*ae));
}

/**
 * Probe 63: sched_process_exec tracepoint -> emits 'E', the program the kernel executed.
 *
 * Raw, for the record of the execution (bprm): it says when an interpreter runs the file.
 * It fires after the point of no return, with the path the kernel copied: a refused request,
 * or one whose text another thread changed after the entry, does not become an execution.
 */
SEC("raw_tp/sched_process_exec")
int BPF_PROG(si_tp_sched_process_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm) {
    (void)p;
    (void)old_pid;
    if (!si_should_emit('E'))
        return 0;

    struct event_data_t *data = si_evento_em(&exec_scratch);
    if (!data)
        return 0;

    data->type_id = 'E';
    const char *arquivo = BPF_CORE_READ(bprm, filename);
    bpf_probe_read_kernel_str(&data->filename, sizeof(data->filename), arquivo);
    si_envia(data);
    si_args_executados(data, BPF_CORE_READ(bprm, interp) != arquivo ? SI_VIA_SCRIPT : SI_VIA_EXECUTADO);
    return 0;
}

SEC("ksyscall/execve")
int BPF_KPROBE_SYSCALL(si_sys_execve, const char *filename,
                       const char *const *argv) {
    return si_execve(ctx, filename, argv, 0);
}

/** Probe 2: openat() syscall -> emits 'O' file access event (active window only). */
SEC("ksyscall/openat")
int BPF_KPROBE_SYSCALL(si_sys_openat, int dfd, const char *filename) {
    (void)dfd;
    if (!si_should_emit('O'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'O';
    si_le_texto(data, filename);
    si_envia(data);
    return 0;
}

/* ============================================================================
 * PROBES 3..6: VFS DISK I/O LATENCY & AGGREGATION (C-174, C-175)
 * ============================================================================ */

/** Adds one finished operation of a process to io_soma. */
static __always_inline void si_soma_io(__u64 chave, __u32 dono, long bytes, __u64 latencia, int escrita) {
    if (bytes <= 0)
        return;
    struct io_soma_t *agg = bpf_map_lookup_elem(&io_soma, &chave);
    if (!agg) {
        struct io_soma_t zero = {};
        if (!si_tem_lugar(SI_MAPA_IO, dono))
            return;
        si_ocupou(bpf_map_update_elem(&io_soma, &chave, &zero, BPF_NOEXIST), SI_MAPA_IO, dono);
        agg = bpf_map_lookup_elem(&io_soma, &chave);
        if (!agg)
            return;
    }
    if (escrita)
        __sync_fetch_and_add(&agg->gravados, (__u64)bytes);
    else
        __sync_fetch_and_add(&agg->lidos, (__u64)bytes);
    if (latencia > 0) {
        __sync_fetch_and_add(&agg->latencia_ns, latencia);
        __sync_fetch_and_add(&agg->operacoes, 1);
    }
}

/** Start of a synchronous operation, per thread. Without a place only the latency is lost. */
static __always_inline int si_inicio_de_io(char tipo) {
    __u64 id = bpf_get_current_pid_tgid();
    if (si_do_agente((__u32)(id >> 32)) || !si_should_emit(tipo))
        return 0;
    __u64 ts = bpf_ktime_get_ns();
    long rc = (__u32)bpf_get_current_uid_gid() ? bpf_map_update_elem(&io_start, &id, &ts, BPF_ANY)
                                              : bpf_map_update_elem(&io_start_root, &id, &ts, BPF_ANY);
    if (rc)
        si_conta_cheio();
    return 0;
}

/** End of a synchronous operation, per thread. */
static __always_inline int si_fim_de_io(long ret, char tipo) {
    __u64 id = bpf_get_current_pid_tgid();
    if (si_do_agente((__u32)(id >> 32)))
        return 0;
    __u64 latencia = 0;
    __u64 *ts = bpf_map_lookup_elem(&io_start, &id);
    if (ts) {
        latencia = bpf_ktime_get_ns() - *ts;
        bpf_map_delete_elem(&io_start, &id);
    } else if ((ts = bpf_map_lookup_elem(&io_start_root, &id))) {
        latencia = bpf_ktime_get_ns() - *ts;
        bpf_map_delete_elem(&io_start_root, &id);
    }
    if (si_should_emit(tipo))
        si_soma_io(si_chave_do_processo(), si_dono(), ret, latencia, tipo == 'W');
    return 0;
}

/** Probe 3: vfs_read() entry -> records per-thread start timestamp in io_start. */
SEC("kprobe/vfs_read")
int BPF_KPROBE(si_kp_vfs_read) {
    (void)ctx;
    return si_inicio_de_io('R');
}

/** Probe 4: vfs_read() return -> aggregates bytes read and latency into io_soma. */
SEC("kretprobe/vfs_read")
int BPF_KRETPROBE(si_kr_vfs_read, long ret) {
    (void)ctx;
    return si_fim_de_io(ret, 'R');
}

/** Probe 5: vfs_write() entry -> records per-thread start timestamp in io_start. */
SEC("kprobe/vfs_write")
int BPF_KPROBE(si_kp_vfs_write) {
    (void)ctx;
    return si_inicio_de_io('W');
}

/** Probe 6: vfs_write() return -> aggregates bytes written and latency into io_soma. */
SEC("kretprobe/vfs_write")
int BPF_KRETPROBE(si_kr_vfs_write, long ret) {
    (void)ctx;
    return si_fim_de_io(ret, 'W');
}

/* ----------------------------------------------------------------------------
 * PROBES 45..55: READS AND WRITES OUTSIDE vfs_read AND vfs_write (F-518, F-519)
 *   - vfs_readv, vfs_writev: readv, preadv, writev, pwritev
 *   - aio_read, aio_write, aio_complete_rw: Linux AIO (io_submit), used by databases
 *   - io_read, io_write, io_complete_rw, io_uring_complete: io_uring
 *
 * A kretprobe follows a limited number of simultaneous calls (10, or twice the
 * CPUs): with 64 threads reading a slow disk, 679 of 4,352 reads came back to
 * the probe (kernel 6.4). fexit has no such limit; the agent loads one or the
 * other (src/probes/backend_core.py).
 * ------------------------------------------------------------------------- */

/** fexit variant of probe 4. */
SEC("fexit/vfs_read")
int BPF_PROG(si_fx_vfs_read, struct file *f, char *b, size_t n, loff_t *p, long ret) {
    return si_fim_de_io(ret, 'R');
}

/** fexit variant of probe 6. */
SEC("fexit/vfs_write")
int BPF_PROG(si_fx_vfs_write, struct file *f, const char *b, size_t n, loff_t *p, long ret) {
    return si_fim_de_io(ret, 'W');
}

/** Probe 45: vfs_readv() entry. */
SEC("kprobe/vfs_readv")
int BPF_KPROBE(si_kp_vfs_readv) {
    (void)ctx;
    return si_inicio_de_io('R');
}

/** Probe 46: vfs_readv() return. */
SEC("kretprobe/vfs_readv")
int BPF_KRETPROBE(si_kr_vfs_readv, long ret) {
    (void)ctx;
    return si_fim_de_io(ret, 'R');
}

/** fexit variant of probe 46. */
SEC("fexit/vfs_readv")
int BPF_PROG(si_fx_vfs_readv, struct file *f, const struct iovec *v, unsigned long n,
             loff_t *p, int fl, long ret) {
    return si_fim_de_io(ret, 'R');
}

/** Probe 47: vfs_writev() entry. */
SEC("kprobe/vfs_writev")
int BPF_KPROBE(si_kp_vfs_writev) {
    (void)ctx;
    return si_inicio_de_io('W');
}

/** Probe 48: vfs_writev() return. */
SEC("kretprobe/vfs_writev")
int BPF_KRETPROBE(si_kr_vfs_writev, long ret) {
    (void)ctx;
    return si_fim_de_io(ret, 'W');
}

/** fexit variant of probe 48. */
SEC("fexit/vfs_writev")
int BPF_PROG(si_fx_vfs_writev, struct file *f, const struct iovec *v, unsigned long n,
             loff_t *p, int fl, long ret) {
    return si_fim_de_io(ret, 'W');
}

/**
 * Start of an asynchronous operation, by the request address: it ends in another
 * context, where the current process is not the one that asked.
 */
static __always_inline int si_inicio_async(void *pedido, int escrita, __u64 modo) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (si_do_agente(pid) || !si_should_emit(escrita ? 'W' : 'R'))
        return 0;
    __u64 chave = (__u64)pedido;
    struct io_async_t *antes = bpf_map_lookup_elem(&io_async, &chave);
    if (antes) {
        if (modo == BPF_NOEXIST)
            return 1;
        /* The address was used again: the end of the operation before it was not seen. */
        __u32 dele = antes->dono;
        if (!bpf_map_delete_elem(&io_async, &chave))
            si_solta_lugar(SI_MAPA_ASYNC, dele);
    }
    struct io_async_t v = {.ts = bpf_ktime_get_ns(), .chave = si_chave_do_processo(), .dono = si_dono(),
                           .escrita = escrita};
    if (!si_tem_lugar(SI_MAPA_ASYNC, v.dono))
        return 0;
    long rc = bpf_map_update_elem(&io_async, &chave, &v, BPF_NOEXIST);
    si_ocupou(rc, SI_MAPA_ASYNC, v.dono);
    return !rc;
}

static __always_inline int si_fim_async(void *pedido, long res) {
    __u64 chave = (__u64)pedido;
    struct io_async_t *v = bpf_map_lookup_elem(&io_async, &chave);
    if (!v)
        return 0;
    struct io_async_t c = *v;
    if (!bpf_map_delete_elem(&io_async, &chave))
        si_solta_lugar(SI_MAPA_ASYNC, c.dono);
    if (si_should_emit(c.escrita ? 'W' : 'R'))
        si_soma_io(c.chave, c.dono, res, bpf_ktime_get_ns() - c.ts, c.escrita);
    return 0;
}

/** Probe 49: aio_read() entry. */
SEC("kprobe/aio_read")
int BPF_KPROBE(si_kp_aio_read, void *pedido) {
    si_inicio_async(pedido, 0, BPF_ANY);
    return 0;
}

/** Probe 50: aio_write() entry. */
SEC("kprobe/aio_write")
int BPF_KPROBE(si_kp_aio_write, void *pedido) {
    si_inicio_async(pedido, 1, BPF_ANY);
    return 0;
}

/** Probe 51: aio_complete_rw() entry: the AIO operation ended. */
SEC("kprobe/aio_complete_rw")
int BPF_KPROBE(si_kp_aio_complete_rw, void *pedido, long res) {
    return si_fim_async(pedido, res);
}

/* The first call comes with IO_URING_F_NONBLOCK (sign bit, kernel 5.19 and newer);
 * the retry in a kernel thread comes without it and keeps the first timestamp. */
#define SI_MODO_URING(sinais) ((int)(sinais) < 0 ? BPF_ANY : BPF_NOEXIST)

/*
 * fexit variants of the two probes that run in an interrupt (AIO and io_uring end).
 * The kernel skips a kprobe program while another one runs on the same CPU, and an
 * interrupt may arrive in the middle of one: up to 4 per cent of the operations were
 * not measured on kernel 5.15. fexit has no such exclusion.
 */
SEC("fexit/aio_complete_rw")
int si_fx_aio_complete_rw(unsigned long long *ctx) {
    return si_fim_async((void *)ctx[0], (long)ctx[1]);
}

SEC("fexit/io_complete_rw")
int si_fx_io_complete_rw(unsigned long long *ctx) {
    return si_fim_async((void *)ctx[0], (long)ctx[1]);
}

/* Only the fields used; "req" does not exist before kernel 5.19. */
struct trace_event_raw_io_uring_complete___si {
    void *ctx;
    void *req;
    __u64 user_data;
    int res;
} __attribute__((preserve_access_index));

/* io_kiocb before kernel 5.19. */
struct io_kiocb___antes {
    void *ctx;
    __u64 user_data;
} __attribute__((preserve_access_index));

#define SI_FIM_TRAZ_O_PEDIDO \
    bpf_core_field_exists(((struct trace_event_raw_io_uring_complete___si *)0)->req)

/** Before 5.19 the end only brings ring and user_data: they are tied to the request here. */
static __always_inline void si_nomeia_uring(void *pedido) {
    struct io_kiocb___antes *r = pedido;
    if (SI_FIM_TRAZ_O_PEDIDO || !bpf_core_field_exists(r->user_data))
        return;
    struct io_uring_nome_t nome = {};
    nome.anel = (__u64)BPF_CORE_READ(r, ctx);
    nome.user_data = BPF_CORE_READ(r, user_data);
    __u64 chave = (__u64)pedido;
    if (bpf_map_update_elem(&io_uring_nome, &nome, &chave, BPF_ANY))
        si_conta_cheio();
}

/** Probe 52: io_read() entry (io_uring). */
SEC("kprobe/io_read")
int BPF_KPROBE(si_kp_io_read, void *pedido, unsigned int sinais) {
    /* [AUD-313] The name map is written only for requests that pass the agent filter and the level. */
    if (si_do_agente((__u32)(bpf_get_current_pid_tgid() >> 32)) || !si_should_emit('R'))
        return 0;
    if (si_inicio_async(pedido, 0, SI_MODO_URING(sinais)))
        si_nomeia_uring(pedido);
    return 0;
}

/** Probe 53: io_write() entry (io_uring). */
SEC("kprobe/io_write")
int BPF_KPROBE(si_kp_io_write, void *pedido, unsigned int sinais) {
    /* [AUD-313] The name map is written only for requests that pass the agent filter and the level. */
    if (si_do_agente((__u32)(bpf_get_current_pid_tgid() >> 32)) || !si_should_emit('W'))
        return 0;
    if (si_inicio_async(pedido, 1, SI_MODO_URING(sinais)))
        si_nomeia_uring(pedido);
    return 0;
}

/**
 * Probe 54: io_complete_rw() entry: a direct io_uring read or write ended. The kiocb
 * is the first member of the request, so the address is the one seen at the start.
 */
SEC("kprobe/io_complete_rw")
int BPF_KPROBE(si_kp_io_complete_rw, void *pedido, long res) {
    return si_fim_async(pedido, res);
}

/** Probe 55: io_uring_complete tracepoint: end of the operations not seen by probe 54. */
SEC("tp/io_uring/io_uring_complete")
int si_tp_io_uring_complete(struct trace_event_raw_io_uring_complete___si *ctx) {
    if (!bpf_core_field_exists(ctx->res))
        return 0;
    if (SI_FIM_TRAZ_O_PEDIDO)
        return si_fim_async(BPF_CORE_READ(ctx, req), BPF_CORE_READ(ctx, res));
    struct io_uring_nome_t nome = {};
    nome.anel = (__u64)BPF_CORE_READ(ctx, ctx);
    nome.user_data = BPF_CORE_READ(ctx, user_data);
    __u64 *pedido = bpf_map_lookup_elem(&io_uring_nome, &nome);
    if (!pedido)
        return 0;
    __u64 chave = *pedido;
    bpf_map_delete_elem(&io_uring_nome, &nome);
    return si_fim_async((void *)chave, BPF_CORE_READ(ctx, res));
}

/* ============================================================================
 * PROBES 7..8: OUTBOUND TCP CONNECTIONS (IPv4 & IPv6)
 * ============================================================================ */

/** Probe 7: tcp_v4_connect() -> emits 'N' event with IPv4 destination and port. */
SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(si_kp_tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr) {
    if (!si_should_emit('N'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'N';
    data->ip_ver = 4;
    struct sockaddr_in *dst = (struct sockaddr_in *)uaddr;
    bpf_probe_read_kernel(&data->daddr, sizeof(data->daddr), &dst->sin_addr.s_addr);
    bpf_probe_read_kernel(&data->dport, sizeof(data->dport), &dst->sin_port);
    data->saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    data->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    si_envia(data);
    return 0;
}

/** Probe 8: tcp_v6_connect() -> emits 'N' event with IPv6 destination and port. */
SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(si_kp_tcp_v6_connect, struct sock *sk, struct sockaddr *uaddr) {
    if (!si_should_emit('N'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'N';
    data->ip_ver = 6;
    struct sockaddr_in6 *dst = (struct sockaddr_in6 *)uaddr;
    bpf_probe_read_kernel(&data->daddr6, sizeof(data->daddr6),
                          &dst->sin6_addr.in6_u.u6_addr8);
    bpf_probe_read_kernel(&data->dport, sizeof(data->dport), &dst->sin6_port);
    data->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    si_envia(data);
    return 0;
}

/* ============================================================================
 * PROBES 9..24: LIFECYCLE, CREDENTIALS, MODULES, LISTEN/ACCEPT, MEMORY, VFS
 * ============================================================================ */

/**
 * Probe 9: sched_process_exit tracepoint -> emits 'X' process termination event.
 *
 * It fires at the end of every thread; only the last one of the group ends the
 * process. The kernel decrements signal->live before this point.
 */
SEC("tp/sched/sched_process_exit")
int si_tp_sched_process_exit(void *ctx) {
    if (!si_should_emit('X'))
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    /* The main thread may have ended before: the code of the process is then the
     * one it left, as wait() returns, unless the whole group was asked to end. */
    if (!(BPF_CORE_READ(task, signal, flags) & SI_SIGNAL_GROUP_EXIT))
        task = BPF_CORE_READ(task, group_leader);
    data->type_id = 'X';
    data->exit_code = BPF_CORE_READ(task, exit_code);
    si_envia(data);
    return 0;
}

/**
 * Probe 10: commit_creds() -> emits 'S' credential transition (covers exploits too).
 *
 * Only when the uid or the effective uid changes, or when the saved uid or the uid of the files
 * (setfsuid) of a common user becomes 0: the kernel also comes here for groups, capabilities and keyrings. What the
 * process could do before the change goes in marcas; for a setuid program, the program in
 * execution is already the new one at this point.
 */
SEC("kprobe/commit_creds")
int BPF_KPROBE(si_kp_commit_creds, struct cred *new_cred) {
    if (!si_should_emit('S'))
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *antes = BPF_CORE_READ(task, cred);
    __u32 uid = BPF_CORE_READ(new_cred, uid.val), euid = BPF_CORE_READ(new_cred, euid.val);
    __u32 uid_antes = BPF_CORE_READ(antes, uid.val), euid_antes = BPF_CORE_READ(antes, euid.val);
    __u32 suid_antes = BPF_CORE_READ(antes, suid.val);
    int privilegiado = !uid_antes || !euid_antes || !suid_antes;
    int salvo_root = !privilegiado && uid && euid && !BPF_CORE_READ(new_cred, suid.val);
    int arquivos_root = !privilegiado && uid && euid && BPF_CORE_READ(new_cred, suid.val) &&
                        !BPF_CORE_READ(new_cred, fsuid.val) && BPF_CORE_READ(antes, fsuid.val);
    if (uid == uid_antes && euid == euid_antes && !salvo_root && !arquivos_root)
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'S';
    data->new_uid = uid;
    data->new_euid = euid;
    if (privilegiado)
        data->marcas |= SI_M_PRIVILEGIADO;
    if (salvo_root)
        data->marcas |= SI_M_SALVO_ROOT;
    if (arquivos_root)
        data->marcas |= SI_M_ARQUIVOS_ROOT;
    if (si_tem_permissao(antes, SI_CAP_SETUID))
        data->marcas |= SI_M_CAP_SETUID;
    si_marca_programa(data, task);
    si_envia(data);
    return 0;
}

/** Probe 11: init_module() syscall -> emits 'M' kernel module load event. */
SEC("ksyscall/init_module")
int BPF_KPROBE(si_sys_init_module) {
    if (!si_should_emit('M'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'M';
    si_marca_carga(data, SI_CAP_SYS_MODULE);
    si_envia(data);
    return 0;
}

/** Probe 12: finit_module() syscall -> emits 'M' kernel module load with args string. */
SEC("ksyscall/finit_module")
int BPF_KPROBE_SYSCALL(si_sys_finit_module, int fd, const char *mod_args) {
    (void)fd;
    if (!si_should_emit('M'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'M';
    si_marca_carga(data, SI_CAP_SYS_MODULE);
    si_le_texto(data, mod_args);
    si_envia(data);
    return 0;
}

struct trace_event_raw_module_load___si {
    unsigned int taints;
    __u32 __data_loc_name;
} __attribute__((preserve_access_index));

/**
 * Probe 62: module_load tracepoint -> emits 'M' for a module the kernel accepted.
 *
 * It fires after the signature check and before the code of the module runs: a module that
 * takes itself out of /proc/modules as it starts has already been seen here, with its name
 * and with what the kernel says of its origin (taints).
 */
SEC("tp/module/module_load")
int si_tp_module_load(struct trace_event_raw_module_load___si *ctx) {
    if (!si_should_emit('M') || !bpf_core_type_exists(struct trace_event_raw_module_load___si))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'M';
    si_marca_carga(data, SI_CAP_SYS_MODULE);
    data->marcas |= SI_M_ACEITO;
    data->valor = BPF_CORE_READ(ctx, taints);
    __u32 onde = BPF_CORE_READ(ctx, __data_loc_name) & 0xffff;
    bpf_probe_read_kernel_str(&data->filename, 64, (void *)ctx + onde);
    si_envia(data);
    return 0;
}

static __always_inline long si_le(void *para, __u32 n, const void *de, int do_kernel) {
    return do_kernel ? bpf_probe_read_kernel(para, n, de) : bpf_probe_read_user(para, n, de);
}

/** si_endereco() - Family, port and address given to bind(); not 0 when some part was not read. */
static __always_inline long si_endereco(struct event_data_t *data, struct sockaddr *addr, int do_kernel) {
    __u16 family = 0;
    long rc = si_le(&family, sizeof(family), &addr->sa_family, do_kernel);
    data->ip_ver = 0;
    if (family == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)addr;
        data->ip_ver = 4;
        rc |= si_le(&data->dport, sizeof(data->dport), &v4->sin_port, do_kernel);
        rc |= si_le(&data->daddr, sizeof(data->daddr), &v4->sin_addr.s_addr, do_kernel);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)addr;
        data->ip_ver = 6;
        rc |= si_le(&data->dport, sizeof(data->dport), &v6->sin6_port, do_kernel);
        rc |= si_le(&data->daddr6, sizeof(data->daddr6), &v6->sin6_addr.in6_u.u6_addr8, do_kernel);
    }
    return rc;
}

/** Probe 13: bind() syscall -> emits 'L' socket bind/listen event (IPv4, IPv6, other). */
SEC("ksyscall/bind")
int BPF_KPROBE_SYSCALL(si_sys_bind, int fd, struct sockaddr *addr) {
    (void)fd;
    if (!si_should_emit('L'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'L';
    if (si_endereco(data, addr, 0) != 0 && addr)
        si_nao_lido(data, (__u64)addr);
    si_envia(data);
    return 0;
}

/** security_socket_bind() -> the 'L' of a bind whose address was not in memory, from the copy of the kernel. */
SEC("kprobe/security_socket_bind")
int BPF_KPROBE(si_kp_bind_copiado, void *socket, struct sockaddr *addr) {
    (void)socket;
    struct si_texto_t t;
    if (!si_esperava('L', &t))
        return 0;
    struct event_data_t *data = si_repete(&t);
    if (!data)
        return 0;
    __u64 copia = 0, agora = 0;
    bpf_probe_read_kernel(&copia, sizeof(copia), addr);
    if (bpf_probe_read_user(&agora, sizeof(agora), (void *)t.onde) == 0 && agora == copia &&
        si_endereco(data, addr, 1) == 0)
        si_envia(data);
    return 0;
}

/** Probe 14: inet_csk_accept() return -> emits 'A' accepted inbound connection (C-176). */
static __always_inline int si_conexao_aceita(struct sock *sk) {
    if (!sk || !si_should_emit('A'))
        return 0;

    struct event_data_t *data = si_evento_em(&accept_scratch);
    if (!data)
        return 0;

    data->type_id = 'A';
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (bpf_core_field_exists(sk->__sk_common.skc_v6_daddr) && family == AF_INET6) {
        data->ip_ver = 6;
        BPF_CORE_READ_INTO(&data->daddr6, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
    } else {
        data->ip_ver = 4;
        data->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        data->saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    }
    data->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    /* The client can give up before the server
     * accepts: the kernel has cleared skc_num by then, and inet_sport stays (F-804). */
    if (!data->sport)
        data->sport = bpf_ntohs(BPF_CORE_READ((struct inet_sock *)sk, inet_sport));
    si_envia(data);
    return 0;
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(si_kr_inet_csk_accept, struct sock *sk) {
    (void)ctx;
    return si_conexao_aceita(sk);
}

/**
 * fexit variant of probe 14: a server with many threads waiting in accept went
 * over the kretprobe limit (F-519). The return value comes after the arguments:
 * two since struct proto_accept_arg exists (kernel 6.10), four before.
 */
struct proto_accept_arg___si {
    int flags;
} __attribute__((preserve_access_index));

SEC("fexit/inet_csk_accept")
int si_fx_inet_csk_accept(unsigned long long *ctx) {
    if (bpf_core_type_exists(struct proto_accept_arg___si))
        return si_conexao_aceita((struct sock *)ctx[2]);
    return si_conexao_aceita((struct sock *)ctx[4]);
}

/**
 * si_alvo() - Target of ptrace() and process_vm_*(), by its number in the host (F-815).
 *
 * The caller names it by the number of its own PID namespace: PID 2 of a container is another
 * process in the host. The kernel finds it in the tree of numbers of that namespace, and so
 * does this walk: four levels of 64 cover every PID. The result is only used when the target
 * says that it has, in that namespace, the number asked for.
 */
static __noinline int si_alvo(struct event_data_t *data, __u32 numero) {
    if (!data)
        return 0;
    data->inspector_pid = numero;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct pid *meu = BPF_CORE_READ(task, thread_pid);
    __u32 nivel = BPF_CORE_READ(meu, level);
    if (!numero || !nivel || nivel > 32)
        return 0;
    data->valor = numero;
    data->marcas |= SI_M_PID_DE_FORA;

    __u64 lugar = bpf_core_field_offset(struct pid, numbers) + (__u64)nivel * bpf_core_type_size(struct upid);
    struct pid_namespace *ns = NULL;
    bpf_probe_read_kernel(&ns, sizeof(ns), (void *)meu + lugar + bpf_core_field_offset(struct upid, ns));
    void *item = BPF_CORE_READ(ns, idr.idr_rt.xa_head);
#pragma unroll
    for (int i = 0; i < 4; i++) {
        if (((__u64)item & 3) != 2 || (__u64)item <= 4096)      /* xa_is_node() */
            break;
        struct xa_node *no = item - 2;
        __u32 desloca = BPF_CORE_READ(no, shift);
        if (desloca > 24 || (!i && (numero >> desloca) > 63))
            return 0;
        __u64 posicao = bpf_core_field_offset(struct xa_node, slots) + ((numero >> desloca) & 63) * sizeof(void *);
        item = NULL;
        bpf_probe_read_kernel(&item, sizeof(item), (void *)no + posicao);
    }
    if (!item || ((__u64)item & 3))
        return 0;
    __s32 la = 0, aqui = BPF_CORE_READ((struct pid *)item, numbers[0].nr);
    bpf_probe_read_kernel(&la, sizeof(la), item + lugar + bpf_core_field_offset(struct upid, nr));
    if (la == (__s32)numero && aqui > 0) {
        data->inspector_pid = aqui;
        data->marcas &= ~SI_M_PID_DE_FORA;
    }
    return 0;
}

/** Probe 15: ptrace() syscall -> emits 'P' cross-process inspection/injection event. */
SEC("ksyscall/ptrace")
int BPF_KPROBE_SYSCALL(si_sys_ptrace, long request, long target_pid) {
    if (!si_should_emit('P'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'P';
    si_alvo(data, (__u32)target_pid);
    data->prio = (__s32)request;
    si_envia(data);
    return 0;
}

/** Probe 16: process_vm_readv() syscall -> emits 'P' (prio=-1) remote memory read. */
SEC("ksyscall/process_vm_readv")
int BPF_KPROBE_SYSCALL(si_sys_process_vm_readv, long target_pid) {
    if (!si_should_emit('P'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'P';
    si_alvo(data, (__u32)target_pid);
    data->prio = -1;
    si_envia(data);
    return 0;
}

/** Probe 17: memfd_create() syscall -> emits 'G' anonymous in-memory file creation. */
SEC("ksyscall/memfd_create")
int BPF_KPROBE_SYSCALL(si_sys_memfd_create, const char *name) {
    if (!si_should_emit('G'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'G';
    si_le_texto(data, name);
    si_envia(data);
    return 0;
}

/** shmem_file_setup() -> the 'G' of a memfd whose name was not in memory; the kernel puts "memfd:" before it. */
SEC("kprobe/shmem_file_setup")
int BPF_KPROBE(si_kp_memfd_copiado, const char *nome) {
    struct si_texto_t t;
    char comeco[8] = {};
    if (!si_esperava('G', &t))
        return 0;
    bpf_probe_read_kernel(&comeco, 6, nome);
    if (comeco[0] != 'm' || comeco[4] != 'd' || comeco[5] != ':')
        return 0;
    struct event_data_t *data = si_repete(&t);
    if (!data)
        return 0;
    if (bpf_probe_read_kernel_str(&data->filename, sizeof(data->filename), nome + 6) > 0 &&
        si_mesmo_texto(data->filename, t.onde))
        si_envia(data);
    return 0;
}

/** Body of mprotect() and pkey_mprotect(): 'Z' only when PROT_EXEC is requested (F-211). */
static __always_inline int si_memoria_executavel(size_t len, unsigned long prot) {
    if (!(prot & PROT_EXEC) || !si_should_emit('Z'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'Z';
    data->valor = (__u64)len;
    data->prio = (__s32)prot;
    si_envia(data);
    return 0;
}

/** Probe 18: mprotect() syscall -> emits 'Z'. */
SEC("ksyscall/mprotect")
int BPF_KPROBE_SYSCALL(si_sys_mprotect, unsigned long addr, size_t len, unsigned long prot) {
    (void)addr;
    return si_memoria_executavel(len, prot);
}

/** pkey_mprotect() syscall -> emits 'Z': the same effect, with a protection key or without one (F-816). */
SEC("ksyscall/pkey_mprotect")
int BPF_KPROBE_SYSCALL(si_sys_pkey_mprotect, unsigned long addr, size_t len, unsigned long prot) {
    (void)addr;
    return si_memoria_executavel(len, prot);
}

/** Probe 19: bpf() syscall -> emits 'B' third-party eBPF activity event. */
SEC("ksyscall/bpf")
int BPF_KPROBE_SYSCALL(si_sys_bpf, int cmd) {
    if (!si_should_emit('B'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'B';
    data->prio = cmd;
    si_envia(data);
    return 0;
}

/** Probe 20: vfs_unlink() -> emits 'U' (prio=0) file deletion with parent/name (F-202). */
SEC("kprobe/vfs_unlink")
int BPF_KPROBE(si_kp_vfs_unlink) {
    if (!si_should_emit('U'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'U';
    data->prio = 0;
    /* Linux >= 5.12 added idmap/mnt_userns as arg1 (same release as struct renamedata). */
    if (bpf_core_type_exists(struct renamedata)) {
        read_dentry_name((struct dentry *)PT_REGS_PARM3(ctx), data);
    } else {
        read_dentry_name((struct dentry *)PT_REGS_PARM2(ctx), data);
    }
    si_envia(data);
    return 0;
}

/** Probe 21: vfs_rename() -> emits 'U' (prio=1) file rename with origin parent/name. */
SEC("kprobe/vfs_rename")
int BPF_KPROBE(si_kp_vfs_rename) {
    if (!si_should_emit('U'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'U';
    data->prio = 1;
    if (bpf_core_type_exists(struct renamedata)) {
        struct renamedata *rd = (struct renamedata *)PT_REGS_PARM1(ctx);
        struct dentry *src_dentry = BPF_CORE_READ(rd, old_dentry);
        read_dentry_name(src_dentry, data);
    } else {
        read_dentry_name((struct dentry *)PT_REGS_PARM2(ctx), data);
    }
    si_envia(data);
    return 0;
}

/** Probe 22: setns() syscall -> emits 'C' namespace join event (container escape). */
SEC("ksyscall/setns")
int BPF_KPROBE_SYSCALL(si_sys_setns, int fd, int nstype) {
    (void)fd;
    if (!si_should_emit('C'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'C';
    data->prio = nstype;
    si_envia(data);
    return 0;
}

/** Probe 23: unshare() syscall -> emits 'C' namespace creation event. */
SEC("ksyscall/unshare")
int BPF_KPROBE_SYSCALL(si_sys_unshare, unsigned long flags) {
    if (!si_should_emit('C'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'C';
    data->prio = (__s32)flags;
    si_envia(data);
    return 0;
}

/* include/uapi/linux/sched.h: CLONE_NEWNS, CGROUP, UTS, IPC, USER, PID and NET. CLONE_NEWTIME is only of
 * clone3(): in clone(), its bit is of the signal sent at the end of the child. */
#define SI_CLONE_NOVOS   0x7e020000ULL
#define SI_CLONE_NEWTIME 0x00000080ULL

/** A child created in new namespaces (F-816); every other process and thread creation stops at the flags. */
static __always_inline int si_filho_isolado(__u64 flags) {
    if (!si_should_emit('C'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'C';
    data->prio = (__s32)flags;
    data->valor = flags;
    si_envia(data);
    return 0;
}

/** clone() syscall -> emits 'C' only with CLONE_NEW*. */
SEC("ksyscall/clone")
int BPF_KPROBE_SYSCALL(si_sys_clone, unsigned long primeiro, unsigned long segundo) {
#if defined(__TARGET_ARCH_s390)
    __u64 flags = segundo;          /* CONFIG_CLONE_BACKWARDS2 */
#else
    __u64 flags = primeiro;
    (void)segundo;
#endif
    return flags & SI_CLONE_NOVOS ? si_filho_isolado(flags) : 0;
}

/** clone3() syscall -> emits 'C' only with CLONE_NEW* (kernel 5.3 and newer). */
SEC("ksyscall/clone3")
int BPF_KPROBE_SYSCALL(si_sys_clone3, const void *args) {
    __u64 flags = 0;
    if (bpf_probe_read_user(&flags, sizeof(flags), args) == 0)
        return flags & (SI_CLONE_NOVOS | SI_CLONE_NEWTIME) ? si_filho_isolado(flags) : 0;
    if (!args || !si_should_emit('C'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'C';
    data->prio = 0;
    si_nao_lido(data, (__u64)args);
    si_envia(data);
    return 0;
}

/** kernel_clone() -> the 'C' of a clone3 whose flags were not in memory; valor=0 when it asks for no namespace. */
SEC("kprobe/kernel_clone")
int BPF_KPROBE(si_kp_clone_copiado, struct kernel_clone_args *args) {
    struct si_texto_t t;
    if (!si_esperava('C', &t))
        return 0;
    struct event_data_t *data = si_repete(&t);
    if (!data)
        return 0;
    __u64 agora = 0, flags = BPF_CORE_READ(args, flags);
    if (bpf_probe_read_user(&agora, sizeof(agora), (void *)t.onde) != 0 || agora != flags)
        return 0;
    data->valor = flags & (SI_CLONE_NOVOS | SI_CLONE_NEWTIME);
    data->prio = (__s32)data->valor;
    si_envia(data);
    return 0;
}

/** Probe 24: kexec_load() syscall -> emits 'K' (prio=0) kernel replacement attempt. */
SEC("ksyscall/kexec_load")
int BPF_KPROBE(si_sys_kexec_load) {
    if (!si_should_emit('K'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'K';
    data->prio = 0;
    si_marca_carga(data, SI_CAP_SYS_BOOT);
    si_envia(data);
    return 0;
}

/* ============================================================================
 * PROBES 25..26: DNS & TLS/SNI METADATA CAPTURE (C-022, D-030)
 * ============================================================================ */

/**
 * si_segmento_udp() - Size of each datagram when one call sends several (UDP_SEGMENT), or 0.
 *
 * It comes from the socket or from a control message of the call, already copied by the kernel.
 * 0xffff: more control messages than the ones read here, so there may be one.
 */
static __always_inline __u16 si_segmento_udp(struct sock *sk, struct msghdr *msg) {
    __u16 tamanho = 0;
    struct udp_sock *us = (struct udp_sock *)sk;
    if (bpf_core_field_exists(us->gso_size))
        tamanho = BPF_CORE_READ(us, gso_size);
    const char *c = (const char *)BPF_CORE_READ(msg, msg_control);
    __u64 sobra = BPF_CORE_READ(msg, msg_controllen);
#pragma unroll
    for (int i = 0; i < 8; i++) {
        struct { __u64 len; int nivel; int tipo; } h = {};
        if (!c || sobra < sizeof(h) || bpf_probe_read_kernel(&h, sizeof(h), c) != 0 || h.len < sizeof(h))
            return tamanho;
        if (h.nivel == IPPROTO_UDP && h.tipo == SI_UDP_SEGMENT) {
            bpf_probe_read_kernel(&tamanho, sizeof(tamanho), c + sizeof(h));
            return tamanho;
        }
        __u64 passo = (h.len + 7) & ~7ULL;
        if (passo >= sobra)
            return tamanho;
        c += passo;
        sobra -= passo;
    }
    return 0xffff;
}

/**
 * Body of the two DNS probes; the port has the same offset in sockaddr_in and sockaddr_in6.
 *
 * The program chooses in how many buffers it sends: each one is read only up to its own size.
 * With the size of the whole send, what came after the first buffer in memory was recorded as
 * the name asked for (F-814).
 */
static __always_inline int si_dns_query(struct sock *sk, struct msghdr *msg, size_t size) {
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (dport != 53) {
        struct sockaddr_in *dst = (struct sockaddr_in *)BPF_CORE_READ(msg, msg_name);
        if (!dst)
            return 0;
        __u16 msg_port = 0;
        bpf_probe_read_kernel(&msg_port, sizeof(msg_port), &dst->sin_port);
        if (bpf_ntohs(msg_port) != 53)
            return 0;
    }

    __u32 idx = 0;
    struct si_dns_area_t *area = bpf_map_lookup_elem(&dns_scratch, &idx);
    if (!area)
        return 0;
    struct dns_event_t *dns = &area->ev;
    __builtin_memset(dns, 0, sizeof(*dns));
    dns->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (si_do_agente(dns->pid))
        return 0;
    dns->uid = (__u32)bpf_get_current_uid_gid();
    dns->inicio = si_inicio_do_processo((struct task_struct *)bpf_get_current_task());
    bpf_get_current_comm(&dns->comm, sizeof(dns->comm));

    void *base = msg_iter_ptr(msg);
    __u64 quer = size, no_buffer = size, pos = 0;
    if (quer > sizeof(dns->payload) - 1)
        quer = sizeof(dns->payload) - 1;
    /* MSG_MORE and UDP_CORK: these bytes go after the ones of another call, and are not a header. */
    if (BPF_CORE_READ((struct udp_sock *)sk, pending))
        base = NULL;
    const struct iovec *proximo = (const struct iovec *)base;
    __u8 primeiro = 0;
    int vetor = 0;
    if (!bpf_core_enum_value_exists(enum iter_type___ubuf, ITER_UBUF___ubuf)
        || bpf_probe_read_user(&primeiro, sizeof(primeiro), base) != 0) {
        vetor = 1;
        no_buffer = 0;
    }
#pragma unroll
    for (int i = 0; i < SI_TLS_VOLTAS; i++) {
        if (!proximo || pos >= quer)
            break;
        if (vetor) {
            struct iovec v = {};
            if (bpf_probe_read_kernel(&v, sizeof(v), proximo) != 0)
                break;
            proximo++;
            base = v.iov_base;
            no_buffer = v.iov_len;
        }
        __u64 n = quer - pos < no_buffer ? quer - pos : no_buffer;
        if (!n)
            continue;
        barrier_var(pos);
        barrier_var(n);
        pos &= sizeof(dns->payload) - 1;
        n &= sizeof(dns->payload) - 1;
        if (bpf_probe_read_user((__u8 *)dns->payload + pos, n, base) != 0)
            break;
        pos += n;
    }
    dns->payload_len = (__u16)pos;
    dns->incompleto = pos < quer;
    dns->segmento = si_segmento_udp(sk, msg);
    dns->total = size > 0xffff ? 0xffff : (__u16)size;

    if (si_cabe(SI_COTA_NOME))
        si_saida(&dns_events, SI_CANAL_DNS, dns, sizeof(*dns));
    return 0;
}

/** Probe 25: udp_sendmsg() -> captures raw UDP/53 query prefix into dns_events. */
SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(si_kp_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
    if (!si_should_emit('Q'))
        return 0;
    return si_dns_query(sk, msg, size);
}

/**
 * Query sent to an IPv6 server, which does not go through udp_sendmsg. An IPv4
 * destination on an IPv6 socket (::ffff:a.b.c.d) is handed over by the kernel to
 * udp_sendmsg, whose probe records it.
 */
SEC("kprobe/udpv6_sendmsg")
int BPF_KPROBE(si_kp_udpv6_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
    if (!si_should_emit('Q'))
        return 0;

    __u32 head[3] = {};
    struct sockaddr_in6 *dst = (struct sockaddr_in6 *)BPF_CORE_READ(msg, msg_name);
    if (dst) {
        __u16 family = 0;
        bpf_probe_read_kernel(&family, sizeof(family), &dst->sin6_family);
        if (family == AF_INET)
            return 0;
        bpf_probe_read_kernel(&head, sizeof(head), &dst->sin6_addr);
    } else if (bpf_core_field_exists(sk->__sk_common.skc_v6_daddr)) {
        bpf_core_read(&head, sizeof(head), &sk->__sk_common.skc_v6_daddr);
    }
    if (!head[0] && !head[1] && head[2] == bpf_htonl(0xffff))
        return 0;
    return si_dns_query(sk, msg, size);
}

/**
 * Probe 26: tcp_sendmsg() -> captures the pieces of a TLS ClientHello on port 443 into tls_events.
 *
 * The program chooses in how many writes and buffers it sends, and a large key can come before
 * the name: the first SI_TLS_MAX bytes of the connection are copied, each piece with its place
 * (F-701). The place comes from the sequence numbers of the socket: what was acknowledged, less
 * the SYN, plus what is in flight. Each buffer is read only up to its own size.
 */
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(si_kp_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
    if (!si_should_emit('Y') || !size)
        return 0;
    if (bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport)) != 443)
        return 0;
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    __u32 pos = BPF_CORE_READ(tp, write_seq) - BPF_CORE_READ(tp, snd_una)
                + (__u32)BPF_CORE_READ(tp, bytes_acked) - 1;
    if (pos >= SI_TLS_MAX)
        return 0;

    void *iter_ptr = msg_iter_ptr(msg);
    if (!iter_ptr)
        return 0;
    __u32 idx = 0;
    struct tls_event_t *ev = bpf_map_lookup_elem(&tls_scratch, &idx);
    if (!ev)
        return 0;
    /*
     * Clears the whole structure (8-byte aligned): clang 23 turns the memset of
     * 512 bytes into payload (2-byte alignment) into an external memset call,
     * which no kernel resolves, and the object no longer loads (Fedora 45).
     */
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (si_do_agente(ev->pid))
        return 0;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->inicio = si_inicio_do_processo((struct task_struct *)bpf_get_current_task());
    ev->conexao = (__u64)sk;

    /* One buffer, or an array of them: a read of the pointer as user memory tells which. */
    void *base = iter_ptr;
    __u64 no_buffer = size, resta = size;
    __u8 primeiro = 0;
    int vetor = 0;
    if (!bpf_core_enum_value_exists(enum iter_type___ubuf, ITER_UBUF___ubuf)
        || bpf_probe_read_user(&primeiro, sizeof(primeiro), base) != 0) {
        vetor = 1;
        no_buffer = 0;
    }
    const struct iovec *proximo = (const struct iovec *)iter_ptr;
    int falhou = 0;
#pragma unroll
    for (int i = 0; i < SI_TLS_VOLTAS; i++) {
        if (!resta || pos >= SI_TLS_MAX)
            break;
        if (!no_buffer) {
            struct iovec v = {};
            if (!vetor || bpf_probe_read_kernel(&v, sizeof(v), proximo) != 0) {
                falhou = vetor;
                break;
            }
            proximo++;
            base = v.iov_base;
            no_buffer = v.iov_len;
            if (!no_buffer)
                continue;
        }
        __u64 n = resta < no_buffer ? resta : no_buffer;
        if (n > SI_TLS_TRECHO)
            n = SI_TLS_TRECHO;
        if (n > SI_TLS_MAX - pos)
            n = SI_TLS_MAX - pos;
        /* 0x16 = TLS handshake record: what a connection of another protocol begins with is left out. */
        if (!pos) {
            falhou = bpf_probe_read_user(&primeiro, sizeof(primeiro), base) != 0;
            if (falhou || primeiro != 0x16)
                break;
        }
        ev->posicao = pos;
        ev->payload_len = (__u16)n;
        barrier_var(n);
        if (bpf_probe_read_user(&ev->payload, n & (sizeof(ev->payload) - 1), base) != 0) {
            falhou = 1;
            break;
        }
        /* By piece: each one is work for the agent. */
        if (!si_cabe(SI_COTA_NOME))
            break;
        si_saida(&tls_events, SI_CANAL_TLS, ev, sizeof(*ev));
        pos += n;
        resta -= n;
        no_buffer -= n;
        base += n;
    }
    /* The page was not in memory: a piece with no bytes, that the agent counts as a name not read (F-890). */
    if (falhou && si_cabe(SI_COTA_NOME)) {
        ev->posicao = pos;
        ev->payload_len = 0;
        si_saida(&tls_events, SI_CANAL_TLS, ev, sizeof(*ev));
    }
    return 0;
}

/* ============================================================================
 * PROBES 27..33: CONTAINER ESCAPE & ANTI-FORENSICS SYSCALLS (C-023, C-170)
 * ============================================================================ */

/** Probe 27: mount() syscall -> emits 'T' (prio=0) with target path and mount flags. */
SEC("ksyscall/mount")
int BPF_KPROBE_SYSCALL(si_sys_mount, const char *source, const char *target,
                       const char *fstype, unsigned long flags) {
    (void)source;
    (void)fstype;
    if (!si_should_emit('T'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'T';
    data->prio = 0;
    data->valor = (__u64)flags;
    si_le_texto(data, target);
    si_envia(data);
    return 0;
}

/* include/uapi/linux/{mount,magic}.h */
#define SI_MOVE_MOUNT_T_EMPTY_PATH 0x40
#define SI_FSCONFIG_CMD_RECONFIGURE 7
#define SI_ANON_INODE_FS_MAGIC     0x09041934

/**
 * move_mount() syscall -> emits 'T' (prio=2) with the target path, valor=flags (kernel 5.2 and newer).
 *
 * With fsopen(), or with open_tree() for a bind, it is where a file system made by the newer
 * calls comes to have a place; mount(8) uses only these since util-linux 2.40 (F-813).
 */
SEC("ksyscall/move_mount")
int BPF_KPROBE_SYSCALL(si_sys_move_mount, int from_dfd, const char *from, int to_dfd, const char *to,
                       unsigned int flags) {
    (void)from_dfd;
    (void)from;
    if (!si_should_emit('T'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'T';
    data->prio = 2;
    data->valor = (__u64)flags;
    long lido = to ? si_le_texto(data, to) : 0;
    if ((lido == 0 || lido == 1) && (flags & SI_MOVE_MOUNT_T_EMPTY_PATH))
        read_fd_path(to_dfd, data);
    si_envia(data);
    return 0;
}

/** mount_setattr() syscall -> emits 'T' (prio=3), valor=what is turned on (kernel 5.12 and newer). */
SEC("ksyscall/mount_setattr")
int BPF_KPROBE_SYSCALL(si_sys_mount_setattr, int dfd, const char *path, unsigned int flags, const void *attr) {
    (void)dfd;              /* without a path, the mount may still have no place: nothing to name */
    (void)flags;
    if (!si_should_emit('T'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'T';
    data->prio = 3;
    if (bpf_probe_read_user(&data->valor, sizeof(data->valor), attr) != 0)
        data->valor = SI_VALOR_NAO_LIDO;
    if (path)
        si_le_texto(data, path);
    si_envia(data);
    return 0;
}

/**
 * fsconfig(FSCONFIG_CMD_RECONFIGURE) -> emits 'T' (prio=4): a file system mounted again with other
 * options; valor=device, whose mount point the agent looks up (kernel 5.2 and newer).
 *
 * The descriptor is only followed when it is of a context of fsopen() or fspick(): with another
 * one the kernel refuses the call, and what is behind it is not a file system.
 */
SEC("ksyscall/fsconfig")
int BPF_KPROBE_SYSCALL(si_sys_fsconfig, int fd, unsigned int cmd) {
    if (cmd != SI_FSCONFIG_CMD_RECONFIGURE || !si_should_emit('T'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'T';
    data->prio = 4;
    struct file *file = si_arquivo_do_fd(fd);
    struct dentry *de = BPF_CORE_READ(file, f_path.dentry);
    char nome[12] = {};
    const char certo[12] = "[fscontext]";
    bpf_probe_read_kernel_str(&nome, sizeof(nome), BPF_CORE_READ(de, d_name.name));
    int igual = BPF_CORE_READ(de, d_sb, s_magic) == SI_ANON_INODE_FS_MAGIC;
#pragma unroll
    for (int i = 0; i < 12; i++)
        igual &= nome[i] == certo[i];
    if (igual) {
        struct fs_context *fc = (struct fs_context *)BPF_CORE_READ(file, private_data);
        data->valor = BPF_CORE_READ(fc, root, d_sb, s_dev);
    }
    si_envia(data);
    return 0;
}

/** Date of a file changed, by utimensat() or by the older calls of the same effect (F-816): emits 'H'. */
static __always_inline int si_data_alterada(int dfd, const char *pathname) {
    if (!si_should_emit('H'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'H';
    data->prio = dfd;
    if (pathname)
        si_le_texto(data, pathname);
    else
        read_fd_path(dfd, data);    /* futimens: only the descriptor (F-402) */
    si_envia(data);
    return 0;
}

/** utime() syscall -> emits 'H'. */
SEC("ksyscall/utime")
int BPF_KPROBE_SYSCALL(si_sys_utime, const char *pathname) {
    return si_data_alterada(-100, pathname);
}

/** utimes() syscall -> emits 'H'. */
SEC("ksyscall/utimes")
int BPF_KPROBE_SYSCALL(si_sys_utimes, const char *pathname) {
    return si_data_alterada(-100, pathname);
}

/** futimesat() syscall -> emits 'H'. */
SEC("ksyscall/futimesat")
int BPF_KPROBE_SYSCALL(si_sys_futimesat, int dfd, const char *pathname) {
    return si_data_alterada(dfd, pathname);
}

/** Probe 28: utimensat() syscall -> emits 'H' timestomping event. */
SEC("ksyscall/utimensat")
int BPF_KPROBE_SYSCALL(si_sys_utimensat, int dfd, const char *pathname) {
    return si_data_alterada(dfd, pathname);
}

/** Probe 29: truncate() syscall -> emits 'J' log/file truncation event by path. */
SEC("ksyscall/truncate")
int BPF_KPROBE_SYSCALL(si_sys_truncate, const char *path, long length) {
    if (!si_should_emit('J'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'J';
    data->valor = (__u64)length;
    si_le_texto(data, path);
    si_envia(data);
    return 0;
}

/** si_mostra_raiz() - Keeps the folder behind the descriptor as the root of the host. */
static __always_inline void si_mostra_raiz(unsigned int fd) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
    if (!fdt || fd >= BPF_CORE_READ(fdt, max_fds))
        return;
    struct file **vetor = BPF_CORE_READ(fdt, fd);
    struct file *file = NULL;
    bpf_probe_read_kernel(&file, sizeof(file), &vetor[fd]);
    if (!file)
        return;
    __u32 zero = 0;
    __u64 raiz = (__u64)BPF_CORE_READ(file, f_path.dentry);
    bpf_map_update_elem(&si_raiz, &zero, &raiz, BPF_ANY);
}

#define SI_ATTR_OPEN   (1 << 15)        /* include/linux/fs.h */
#define SI_SYSFS_MAGIC 0x62656572

/**
 * do_truncate() -> emits 'J' for a file with content emptied by open(O_TRUNC) (F-817).
 *
 * It is how "> file" and cp empty a log, and it appeared only as an opening. truncate() and
 * ftruncate() also come here, without ATTR_OPEN: they have probes of their own. The size of a
 * file of sysfs is always of one page, and nothing of it is lost.
 */
SEC("kprobe/do_truncate")
int BPF_KPROBE(si_kp_do_truncate) {
    /* Linux >= 5.12 added idmap/mnt_userns as arg1 (same release as struct renamedata). */
    /* All read before the choice: the verifier refuses a context with an offset that varies. */
    __u64 p1 = PT_REGS_PARM1(ctx), p2 = PT_REGS_PARM2(ctx), p3 = PT_REGS_PARM3(ctx), p4 = PT_REGS_PARM4(ctx);
    barrier_var(p1);
    barrier_var(p2);
    barrier_var(p3);
    barrier_var(p4);
    int novo = bpf_core_type_exists(struct renamedata);
    struct dentry *de = (struct dentry *)(novo ? p2 : p1);
    __u32 atributos = (__u32)(novo ? p4 : p3);
    if (!(atributos & SI_ATTR_OPEN))
        return 0;
    __s64 tinha = BPF_CORE_READ(de, d_inode, i_size);
    if (tinha <= 0 || BPF_CORE_READ(de, d_sb, s_magic) == SI_SYSFS_MAGIC || !si_should_emit('J'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'J';
    data->marcas |= SI_M_NA_ABERTURA;
    data->net_len = (__u64)tinha;
    read_dentry_name(de, data);
    si_envia(data);
    return 0;
}

/** Probe 30: ftruncate() syscall -> emits 'J' log/file truncation event by fd. */
SEC("ksyscall/ftruncate")
int BPF_KPROBE_SYSCALL(si_sys_ftruncate, unsigned int fd, long length) {
    if (length == SI_MOSTRA_RAIZ && si_do_agente((__u32)(bpf_get_current_pid_tgid() >> 32))) {
        si_mostra_raiz(fd);
        return 0;
    }
    if (!si_should_emit('J'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'J';
    data->valor = (__u64)length;
    data->prio = (__s32)fd;
    read_fd_path((int)fd, data);    /* F-402 */
    si_envia(data);
    return 0;
}

/** Probe 31: mknodat() syscall -> emits 'V' special device/FIFO creation event. */
SEC("ksyscall/mknodat")
int BPF_KPROBE_SYSCALL(si_sys_mknodat, int dfd, const char *pathname, unsigned int mode) {
    (void)dfd;
    if (!si_should_emit('V'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'V';
    data->valor = (__u64)mode;
    si_le_texto(data, pathname);
    si_envia(data);
    return 0;
}

/** Probe 32: mknod() syscall -> emits 'V' special device/FIFO creation event. */
SEC("ksyscall/mknod")
int BPF_KPROBE_SYSCALL(si_sys_mknod, const char *pathname, unsigned int mode) {
    if (!si_should_emit('V'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'V';
    data->valor = (__u64)mode;
    si_le_texto(data, pathname);
    si_envia(data);
    return 0;
}

/** Probe 33: pivot_root() syscall -> emits 'T' (prio=1) root filesystem swap event. */
SEC("ksyscall/pivot_root")
int BPF_KPROBE_SYSCALL(si_sys_pivot_root, const char *new_root, const char *put_old) {
    (void)put_old;
    if (!si_should_emit('T'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'T';
    data->prio = 1;
    si_le_texto(data, new_root);
    si_envia(data);
    return 0;
}

/* ============================================================================
 * PROBES 34..37: NETWORK TRACEPOINTS (TX, RX, TCP RETRANSMIT, SKB DROP)
 * ============================================================================ */

/** Probe 34: net_dev_xmit tracepoint -> aggregates TX bytes per PID. */
SEC("tp/net/net_dev_xmit")
int si_tp_net_dev_xmit(struct trace_event_raw_net_dev_xmit *args) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (si_do_agente(pid) || !si_should_emit('R'))
        return 0;

    __u64 len = BPF_CORE_READ(args, len);
    si_soma(&net_bytes_sent, SI_MAPA_ENVIADOS, len);
    return 0;
}

/** Probe 35: netif_receive_skb tracepoint -> aggregates RX bytes per PID. */
SEC("tp/net/netif_receive_skb")
int si_tp_netif_receive_skb(struct trace_event_raw_net_dev_template *args) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (si_do_agente(pid) || !si_should_emit('R'))
        return 0;

    __u64 len = BPF_CORE_READ(args, len);
    si_soma(&net_bytes_recv, SI_MAPA_RECEBIDOS, len);
    return 0;
}

/** Probe 36: tcp_retransmit_skb tracepoint -> counts TCP retransmissions per PID. */
SEC("tp/tcp/tcp_retransmit_skb")
int si_tp_tcp_retransmit_skb(void *args) {
    (void)args;
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (si_do_agente(pid) || !si_should_emit('R'))
        return 0;

    si_soma(&tcp_retrans_map, SI_MAPA_RETRANS, 1);
    return 0;
}

/** Probe 37: kfree_skb tracepoint -> counts drops and emits IPv4 TCP/UDP 'D' details. */
SEC("tp/skb/kfree_skb")
int si_tp_kfree_skb(struct trace_event_raw_kfree_skb *args) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (si_do_agente(pid))
        return 0;
    if (si_should_emit('R'))
        si_soma(&tcp_drop_map, SI_MAPA_DESCARTES, 1);
    if (!si_should_emit('D'))
        return 0;

    struct sk_buff *skb = (struct sk_buff *)BPF_CORE_READ(args, skbaddr);
    if (!skb)
        return 0;

    unsigned char *head = BPF_CORE_READ(skb, head);
    __u16 network_header = BPF_CORE_READ(skb, network_header);
    if (!head || network_header == (__u16)~0U)
        return 0;

    struct iphdr iph = {};
    if (bpf_probe_read_kernel(&iph, sizeof(iph), head + network_header) != 0)
        return 0;
    if (iph.version != 4 || iph.ihl < 5)
        return 0;

    if (iph.protocol == 6 || iph.protocol == 17) {
        __u32 idx = 0;
        struct event_data_t *data = bpf_map_lookup_elem(&event_scratch, &idx);
        if (!data)
            return 0;

        __builtin_memset(data, 0, sizeof(*data));
        data->pid = pid;
        data->uid = (__u32)bpf_get_current_uid_gid();
        bpf_get_current_comm(&data->comm, sizeof(data->comm));

        data->type_id = 'D';
        data->ip_ver = 4;
        data->saddr = iph.saddr;
        data->daddr = iph.daddr;
        data->proto = iph.protocol;
        data->net_len = BPF_CORE_READ(skb, len);

        __u8 ihl_bytes = iph.ihl * 4;
        __u16 ports[2] = {};
        if (bpf_probe_read_kernel(&ports, sizeof(ports),
                                  head + network_header + ihl_bytes) != 0)
            return 0;

        data->sport = ports[0];
        data->dport = ports[1];
        si_envia(data);
    }
    return 0;
}

/* ============================================================================
 * PROBES 38..44: EXTENDED CO-RE SECURITY PROBES (ROUND K)
 *   - execveat:          fileless execution via memfd_create + execveat ('E', proto=1)
 *   - process_vm_writev: cross-process memory write injection ('P', prio=-2)
 *   - kexec_file_load:   UEFI/Secure Boot kernel replacement ('K', prio=1)
 *   - chmod / fchmodat:  SUID/SGID bit assignment (mode & 06000) ('F')
 *   - io_uring_setup:    potential syscall-monitoring bypass primitive ('I', prio=0)
 *   - userfaultfd:       kernel race-condition exploit primitive ('I', prio=1)
 * ============================================================================ */

/** Probe 38: execveat() syscall -> emits 'E' (proto=1, valor=dirfd) + argv[1..4]. */
static __always_inline int si_execveat(struct pt_regs *ctx, int dirfd, const char *pathname,
                                       const char *const *argv, int curto) {
    return si_pede_execucao(ctx, dirfd, 1, pathname, argv, curto);
}

SEC("ksyscall/execveat")
int BPF_KPROBE_SYSCALL(si_sys_execveat, int dirfd, const char *pathname,
                       const char *const *argv) {
    return si_execveat(ctx, dirfd, pathname, argv, 0);
}

/** Probe 39: process_vm_writev() syscall -> emits 'P' (prio=-2) remote memory write. */
SEC("ksyscall/process_vm_writev")
int BPF_KPROBE_SYSCALL(si_sys_process_vm_writev, long target_pid) {
    if (!si_should_emit('P'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'P';
    si_alvo(data, (__u32)target_pid);
    data->prio = -2;
    si_envia(data);
    return 0;
}

/** Probe 40: kexec_file_load() syscall -> emits 'K' (prio=1) UEFI/Secure Boot kexec. */
SEC("ksyscall/kexec_file_load")
int BPF_KPROBE_SYSCALL(si_sys_kexec_file_load, int kernel_fd, int initrd_fd,
                       unsigned long cmdline_len, const char *cmdline) {
    (void)kernel_fd;
    (void)initrd_fd;
    if (!si_should_emit('K'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'K';
    data->prio = 1;
    si_marca_carga(data, SI_CAP_SYS_BOOT);
    data->valor = (__u64)cmdline_len;
    if (cmdline)
        si_le_texto(data, cmdline);
    si_envia(data);
    return 0;
}

/** Probe 41: chmod() syscall -> emits 'F' only when SUID (04000) or SGID (02000) is set. */
SEC("ksyscall/chmod")
int BPF_KPROBE_SYSCALL(si_sys_chmod, const char *filename, unsigned int mode) {
    if (!(mode & 06000) || !si_should_emit('F'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'F';
    data->prio = 0;
    data->valor = (__u64)mode;
    if (filename)
        si_le_texto(data, filename);
    si_envia(data);
    return 0;
}

/** Probe 42: fchmodat() syscall -> emits 'F' only when SUID (04000) or SGID (02000) is set. */
SEC("ksyscall/fchmodat")
int BPF_KPROBE_SYSCALL(si_sys_fchmodat, int dfd, const char *filename, unsigned int mode) {
    if (!(mode & 06000) || !si_should_emit('F'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'F';
    data->prio = dfd;
    data->valor = (__u64)mode;
    if (filename)
        si_le_texto(data, filename);
    si_envia(data);
    return 0;
}

/** Probe 43: io_uring_setup() syscall -> emits 'I' (prio=0, valor=entries). */
SEC("ksyscall/io_uring_setup")
int BPF_KPROBE_SYSCALL(si_sys_io_uring_setup, __u32 entries) {
    if (!si_should_emit('I'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'I';
    data->prio = 0;
    data->valor = (__u64)entries;
    si_envia(data);
    return 0;
}

/** Probe 44: userfaultfd() syscall -> emits 'I' (prio=1, valor=flags). */
SEC("ksyscall/userfaultfd")
int BPF_KPROBE_SYSCALL(si_sys_userfaultfd, int flags) {
    if (!si_should_emit('I'))
        return 0;

    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;

    data->type_id = 'I';
    data->prio = 1;
    data->valor = (__u64)flags;
    si_envia(data);
    return 0;
}

/* ============================================================================
 * PROBES 56..60: OTHER WAYS TO OPEN A FILE AND TO SET SETUID (F-520)
 * ============================================================================ */

static __always_inline int si_abertura(const char *filename) {
    if (!si_should_emit('O'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'O';
    si_le_texto(data, filename);
    si_envia(data);
    return 0;
}

/** Probe 56: open() syscall -> emits 'O'. */
SEC("ksyscall/open")
int BPF_KPROBE_SYSCALL(si_sys_open, const char *filename) {
    return si_abertura(filename);
}

/** Probe 57: creat() syscall -> emits 'O'. */
SEC("ksyscall/creat")
int BPF_KPROBE_SYSCALL(si_sys_creat, const char *filename) {
    return si_abertura(filename);
}

/** Probe 58: openat2() syscall -> emits 'O' (kernel 5.6 and newer). */
SEC("ksyscall/openat2")
int BPF_KPROBE_SYSCALL(si_sys_openat2, int dfd, const char *filename) {
    return si_abertura(filename);
}

/**
 * Files opened through io_uring, which makes no system call to open them -> emits 'O' (F-833).
 * Called once for each request, openat or openat2, while its name is still in the entry.
 */
SEC("kprobe/__io_openat_prep")
int BPF_KPROBE(si_kp_io_openat, void *pedido, const struct io_uring_sqe *entrada) {
    (void)pedido;
    return si_abertura((const char *)BPF_CORE_READ(entrada, addr));
}

/** Probe 59: fchmod() syscall -> emits 'F' with the path behind the descriptor. */
SEC("ksyscall/fchmod")
int BPF_KPROBE_SYSCALL(si_sys_fchmod, unsigned int fd, unsigned int mode) {
    if (!(mode & 06000) || !si_should_emit('F'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'F';
    data->prio = (int)fd;
    data->valor = (__u64)mode;
    read_fd_path((int)fd, data);
    si_envia(data);
    return 0;
}

/** Probe 60: fchmodat2() syscall -> emits 'F' (kernel 6.6 and newer). */
SEC("ksyscall/fchmodat2")
int BPF_KPROBE_SYSCALL(si_sys_fchmodat2, int dfd, const char *filename, unsigned int mode) {
    if (!(mode & 06000) || !si_should_emit('F'))
        return 0;
    struct event_data_t *data = alloc_and_populate_event();
    if (!data)
        return 0;
    data->type_id = 'F';
    data->prio = dfd;
    data->valor = (__u64)mode;
    si_le_texto(data, filename);
    si_envia(data);
    return 0;
}

#if defined(__TARGET_ARCH_x86)
/* ============================================================================
 * 32-bit programs, and 64-bit ones that use int $0x80, enter the kernel through the
 * __ia32_sys_* and __ia32_compat_sys_* functions, which the probes above do not see: until
 * 2026-12-29 a 32-bit program could create a memfd, set setuid or truncate a log unrecorded.
 * One program per call, attached to every entry this kernel has for it (ENTRADAS_DE_32_BITS
 * in src/probes/backend.py). The six arguments come in bx, cx, dx, si, di and bp.
 * ============================================================================ */
static __always_inline __u32 si_a32(struct pt_regs *ctx, int n) {
    struct pt_regs *regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
    switch (n) {
    case 1: return (__u32)BPF_CORE_READ(regs, bx);
    case 2: return (__u32)BPF_CORE_READ(regs, cx);
    case 3: return (__u32)BPF_CORE_READ(regs, dx);
    case 5: return (__u32)BPF_CORE_READ(regs, di);
    }
    return (__u32)BPF_CORE_READ(regs, si);
}

SEC("kprobe")
int si_32_openat(struct pt_regs *ctx) {
    return ____si_sys_openat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_open(struct pt_regs *ctx) {
    return ____si_sys_open(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_creat(struct pt_regs *ctx) {
    return ____si_sys_creat(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_openat2(struct pt_regs *ctx) {
    return ____si_sys_openat2(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_chmod(struct pt_regs *ctx) {
    return ____si_sys_chmod(ctx, (void *)(unsigned long)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_fchmod(struct pt_regs *ctx) {
    return ____si_sys_fchmod(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_fchmodat(struct pt_regs *ctx) {
    return ____si_sys_fchmodat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        (int)si_a32(ctx, 3));
}

SEC("kprobe")
int si_32_fchmodat2(struct pt_regs *ctx) {
    return ____si_sys_fchmodat2(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        (int)si_a32(ctx, 3));
}

SEC("kprobe")
int si_32_memfd_create(struct pt_regs *ctx) {
    return ____si_sys_memfd_create(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_truncate(struct pt_regs *ctx) {
    return ____si_sys_truncate(ctx, (void *)(unsigned long)si_a32(ctx, 1), (long)(int)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_ftruncate(struct pt_regs *ctx) {
    return ____si_sys_ftruncate(ctx, (int)si_a32(ctx, 1), (long)(int)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_mknod(struct pt_regs *ctx) {
    return ____si_sys_mknod(ctx, (void *)(unsigned long)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_mknodat(struct pt_regs *ctx) {
    return ____si_sys_mknodat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        (int)si_a32(ctx, 3));
}

SEC("kprobe")
int si_32_mount(struct pt_regs *ctx) {
    return ____si_sys_mount(ctx, (void *)(unsigned long)si_a32(ctx, 1),
        (void *)(unsigned long)si_a32(ctx, 2), (void *)(unsigned long)si_a32(ctx, 3), (int)si_a32(ctx, 4));
}

SEC("kprobe")
int si_32_move_mount(struct pt_regs *ctx) {
    return ____si_sys_move_mount(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        (int)si_a32(ctx, 3), (void *)(unsigned long)si_a32(ctx, 4), si_a32(ctx, 5));
}

SEC("kprobe")
int si_32_mount_setattr(struct pt_regs *ctx) {
    return ____si_sys_mount_setattr(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        si_a32(ctx, 3), (void *)(unsigned long)si_a32(ctx, 4));
}

SEC("kprobe")
int si_32_fsconfig(struct pt_regs *ctx) {
    return ____si_sys_fsconfig(ctx, (int)si_a32(ctx, 1), si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_utime(struct pt_regs *ctx) {
    return si_data_alterada(-100, (void *)(unsigned long)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_utimes(struct pt_regs *ctx) {
    return si_data_alterada(-100, (void *)(unsigned long)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_futimesat(struct pt_regs *ctx) {
    return si_data_alterada((int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_pkey_mprotect(struct pt_regs *ctx) {
    return si_memoria_executavel(si_a32(ctx, 2), si_a32(ctx, 3));
}

SEC("kprobe")
int si_32_clone(struct pt_regs *ctx) {
    __u64 flags = si_a32(ctx, 1);
    return flags & SI_CLONE_NOVOS ? si_filho_isolado(flags) : 0;
}

SEC("kprobe")
int si_32_clone3(struct pt_regs *ctx) {
    return ____si_sys_clone3(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_pivot_root(struct pt_regs *ctx) {
    return ____si_sys_pivot_root(ctx, (void *)(unsigned long)si_a32(ctx, 1),
        (void *)(unsigned long)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_utimensat(struct pt_regs *ctx) {
    return ____si_sys_utimensat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_bind(struct pt_regs *ctx) {
    return ____si_sys_bind(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_ptrace(struct pt_regs *ctx) {
    return ____si_sys_ptrace(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_process_vm_readv(struct pt_regs *ctx) {
    return ____si_sys_process_vm_readv(ctx, (int)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_process_vm_writev(struct pt_regs *ctx) {
    return ____si_sys_process_vm_writev(ctx, (int)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_mprotect(struct pt_regs *ctx) {
    return ____si_sys_mprotect(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2), (int)si_a32(ctx, 3));
}

SEC("kprobe")
int si_32_bpf(struct pt_regs *ctx) {
    return ____si_sys_bpf(ctx, (int)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_setns(struct pt_regs *ctx) {
    return ____si_sys_setns(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_unshare(struct pt_regs *ctx) {
    return ____si_sys_unshare(ctx, (int)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_init_module(struct pt_regs *ctx) {
    return ____si_sys_init_module(ctx);
}

SEC("kprobe")
int si_32_finit_module(struct pt_regs *ctx) {
    return ____si_sys_finit_module(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

SEC("kprobe")
int si_32_kexec_load(struct pt_regs *ctx) {
    return ____si_sys_kexec_load(ctx);
}

SEC("kprobe")
int si_32_io_uring_setup(struct pt_regs *ctx) {
    return ____si_sys_io_uring_setup(ctx, (int)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_userfaultfd(struct pt_regs *ctx) {
    return ____si_sys_userfaultfd(ctx, (int)si_a32(ctx, 1));
}

SEC("kprobe")
int si_32_execve(struct pt_regs *ctx) {
    return si_execve(ctx, (void *)(unsigned long)si_a32(ctx, 1),
                     (void *)(unsigned long)si_a32(ctx, 2), 1);
}

SEC("kprobe")
int si_32_execveat(struct pt_regs *ctx) {
    return si_execveat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
                       (void *)(unsigned long)si_a32(ctx, 3), 1);
}

/** truncate64 and ftruncate64: the length comes in two registers. */
SEC("kprobe")
int si_32_truncate64(struct pt_regs *ctx) {
    return ____si_sys_truncate(ctx, (void *)(unsigned long)si_a32(ctx, 1),
                               (long)(((__u64)si_a32(ctx, 3) << 32) | si_a32(ctx, 2)));
}

SEC("kprobe")
int si_32_ftruncate64(struct pt_regs *ctx) {
    return ____si_sys_ftruncate(ctx, si_a32(ctx, 1), (long)(((__u64)si_a32(ctx, 3) << 32) | si_a32(ctx, 2)));
}

/** socketcall(2, args): the bind of an older 32-bit C library. */
SEC("kprobe")
int si_32_socketcall(struct pt_regs *ctx) {
    __u32 endereco = 0;
    if (si_a32(ctx, 1) != 2)
        return 0;
    if (bpf_probe_read_user(&endereco, sizeof(endereco), (const __u32 *)(unsigned long)si_a32(ctx, 2) + 1) != 0)
        endereco = 1;           /* not a valid address: the bind is said to be not read */
    return ____si_sys_bind(ctx, 0, (struct sockaddr *)(unsigned long)endereco);
}
#endif
