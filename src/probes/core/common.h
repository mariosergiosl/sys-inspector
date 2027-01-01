/* SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-only */
/*
 * ==============================================================================
 * FILE: src/probes/core/common.h
 * DESCRIPTION: Shared kernel/userspace ABI between base_trace.bpf.c and
 *              loader_core.c for the Sys-Inspector libbpf/CO-RE backend (C-024).
 *
 *              Struct layouts intentionally mirror src/probes/base_trace.c so
 *              userspace parsers and tests can consume events identically from
 *              either the BCC or the libbpf/CO-RE backend.
 *
 * SECURITY CONTRACT:
 *   Trust boundary: Kernel-populated records carrying untrusted process strings
 *                   (comm, filename, argv, DNS/TLS payloads). Userspace MUST
 *                   treat every string and payload buffer as hostile input.
 *   Host effects:   Header-only definitions; no runtime side effects.
 *   Privilege:      None at compile time.
 *   Failure mode:   Fixed-size buffers prevent unbounded allocations; truncation
 *                   is signaled explicitly (e.g., args_event_t.mais).
 *
 * AUTHOR: Mario Luz
 * ==============================================================================
 */

#ifndef SI_CORE_COMMON_H
#define SI_CORE_COMMON_H

/** Maximum task command name length matching Linux TASK_COMM_LEN. */
#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

/*
 * Event 'U' (deleted or renamed, F-700): filename holds the name in the first SI_NOME bytes and
 * then SI_PAIS folders of SI_FD_SEG_LEN bytes, the nearest first; valor is the device of the file
 * system, whose mount point the agent looks up. proto as in the path of a descriptor, below.
 */
#define SI_NOME 128
#define SI_PAIS 4

/* [F-402] Path read from a file descriptor (futimens, ftruncate): filename holds
 * SI_FD_SEGS segments of SI_FD_SEG_LEN bytes, the file name first and each parent
 * after it; an empty segment is a mount point crossed. proto carries the marks. */
#define SI_FD_SEGS 8
#define SI_FD_SEG_LEN 32
#define SI_FD_PATH 2        /* proto: filename holds the segments */
#define SI_FD_PATH_CUT 4    /* proto: the walk ended before the root */
#define SI_FD_PATH_HOST 8   /* proto: the walk ended at the root of the host; valor is not needed */

/* Size with which the agent calls ftruncate() on /proc/1/root, to show the probes the root of the host. */
#define SI_MOSTRA_RAIZ 0x53490001L

/* event_data_t.marcas: facts about the caller, as the kernel has them at that instant. */
#define SI_M_PRIVILEGIADO 1     /* uid, euid or suid was already 0 */
#define SI_M_CAP_SETUID   2     /* held CAP_SETUID in the user namespace of the host */
#define SI_M_DO_KERNEL    4     /* started by a kernel thread (modprobe asked for by the kernel) */
#define SI_M_PERMITIDO    8     /* 'M', 'K': has the capability the call requires, in the host */
#define SI_M_PROG_SETUID 16     /* the program in execution is owned by root and setuid */
#define SI_M_ACEITO      32     /* 'M': the kernel accepted the module (filename name, valor taints) */
#define SI_M_PID_DE_FORA 64     /* 'P': inspector_pid is of the PID namespace of the caller, not of the host */
#define SI_M_NA_ABERTURA 128    /* 'J': emptied by open(O_TRUNC); name as in 'U', net_len the size it had */
#define SI_M_SALVO_ROOT 256     /* 'S': only the saved uid became 0, which lets the process be root when it wants */
#define SI_M_ARQUIVOS_ROOT 512  /* 'S': only the uid of the files became 0: opens and writes files as root */
#define SI_M_ROOT_PARCIAL (SI_M_SALVO_ROOT | SI_M_ARQUIVOS_ROOT)
#define SI_M_NAO_LIDO  1024     /* the text of the call was in a page out of memory: filename is not it */
#define SI_M_COPIADO   2048     /* the same call again, with the text the kernel copied */
#define SI_VALOR_NAO_LIDO 0xffffffffffffffffULL  /* valor of a mount_setattr whose attributes were not read */

/** Fixed per-argument slot size (bytes) in args_event_t.args for execve/execveat argv[1..4]. */
#define SI_ARG_SLOT_LEN   48

/**
 * struct event_data_t - Unified kernel-to-userspace security and telemetry event.
 * @pid:           Process ID (TGID in kernel terminology).
 * @ppid:          Parent process ID (real_parent->tgid).
 * @uid:           Effective/real UID from bpf_get_current_uid_gid().
 * @loginuid:      Audit login UID (AUID, persists across sudo/su); 0xffffffff if unavailable.
 * @comm:          Process short name (up to 15 chars + NUL).
 * @filename:      Path, command target, or split dir[0..63]+name[64..255] for 'U' events.
 * @type_id:       Single-character event discriminator:
 *                 'E'=execve/execveat, 'O'=openat, 'N'=tcp_connect, 'X'=exit,
 *                 'S'=commit_creds, 'M'=module load, 'L'=bind, 'A'=accept,
 *                 'P'=ptrace/vm_readv/vm_writev, 'G'=memfd_create, 'Z'=mprotect/pkey_mprotect(EXEC),
 *                 'B'=bpf(), 'U'=unlink/rename, 'C'=setns/unshare/clone(CLONE_NEW*), 'K'=kexec,
 *                 'T'=mount/pivot_root/move_mount/mount_setattr/fsconfig (prio 0 to 4),
 *                 'H'=utimensat/utimes/utime/futimesat, 'J'=truncate/ftruncate,
 *                 'V'=mknod/mknodat, 'D'=IPv4 skb drop, 'F'=SUID/SGID chmod,
 *                 'I'=io_uring_setup/userfaultfd.
 * @saddr:         IPv4 source address (network byte order).
 * @daddr:         IPv4 destination address (network byte order).
 * @sport:         Source TCP/UDP port (host byte order on sockets, network order on drops).
 * @dport:         Destination TCP/UDP port (network byte order).
 * @ip_ver:        Address family marker: 4 (IPv4), 6 (IPv6), or 0 (non-network event).
 * @daddr6:        IPv6 destination address (16 bytes, network byte order).
 * @new_uid:       Resulting real UID on commit_creds ('S').
 * @new_euid:      Resulting effective UID on commit_creds ('S').
 * @exit_code:     Process exit status on sched_process_exit ('X').
 * @proto:         IP protocol number (6=TCP, 17=UDP) on drop events ('D').
 * @net_len:       Packet length (bytes) on drop events ('D').
 * @mem_vsz:       Virtual memory size in bytes (mm->total_vm << 12).
 * @mem_peak_rss:  Peak resident set size in bytes (mm->hiwater_rss << 12).
 * @io_bytes:      Reserved for ABI parity with base_trace.c.
 * @io_latency_ns: Reserved for ABI parity with base_trace.c.
 * @inspector_pid: Target PID for cross-process inspection/injection ('P'), in the host; see
 *                 SI_M_PID_DE_FORA. valor has the number the caller used, in a PID namespace.
 * @prio:          Task priority or event-specific sub-discriminator (e.g., ptrace request,
 *                 rename vs unlink, execveat vs execve, userfaultfd vs io_uring_setup).
 * @valor:         Event-specific numeric payload (mount flags, mprotect size, truncate size,
 *                 mknod/chmod mode, dirfd, io_uring entries). Kept as 'valor' for ABI parity.
 * @inicio:        Start of the process (group leader), nanoseconds since boot; the same value as
 *                 field 22 of /proc/<pid>/stat, which tells apart two processes with one PID.
 * @quando:        Instant of the event on the monotonic clock (bpf_ktime_get_ns).
 * @exe_ino:       Inode of the program in execution ('S', 'M' and 'K'). The number repeats between
 *                 file systems: it identifies the program with the two below.
 * @exe_dev:       Device of its superblock (major << 20 | minor), the one of /proc/<pid>/mountinfo.
 * @exe_ger:       Generation of the inode: tells apart two subvolumes of btrfs, which have the
 *                 same device and can have the same inode number.
 * @marcas:        SI_M_* bits, read from the kernel, never from what the process says of itself.
 */
struct event_data_t {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 loginuid;
    char  comm[TASK_COMM_LEN];
    char  filename[256];
    char  type_id;

    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8  ip_ver;
    __u8  daddr6[16];

    __u32 new_uid;
    __u32 new_euid;
    __u32 exit_code;

    __u32 proto;
    __u64 net_len;

    __u64 mem_vsz;
    __u64 mem_peak_rss;
    __u64 io_bytes;
    __u64 io_latency_ns;

    __u32 inspector_pid;
    __s32 prio;
    __u64 valor;

    __u64 inicio;
    __u64 quando;
    __u64 exe_ino;
    __u32 marcas;
    __u32 exe_dev;
    __u32 exe_ger;
};

/**
 * struct args_event_t - Request to execute a program, at the entry of execve/execveat (C-168, F-612).
 *
 * The kernel has not accepted it yet: only the 'E' event, of the sched_process_exec
 * tracepoint, says that a program was executed. User space joins the two.
 *
 * @pid:      Process ID that asks.
 * @uid:      Its real uid.
 * @inicio:   Start of the process, as in event_data_t.
 * @quando:   Instant of the request, as in event_data_t.
 * @dirfd:    Folder or file descriptor of execveat.
 * @via_fd:   SI_VIA_*: a request by execve or execveat, or the arguments of a program executed.
 * @mais:     Non-zero if there was another argument after the last one copied.
 * @falhas:   What could not be read: bit i for the i-th argument copied, and SI_FALHA_*.
 * @args:     argv[1..4], four fixed 48-byte NUL-terminated slots laid out contiguously.
 * @filename: Path asked for, as the process wrote it; of a program executed, argv[5..8].
 *
 * The arguments of a program executed (F-889) come from the memory of the new program, where the
 * kernel has just written them: at the entry of execve the page of an argument may not be in
 * memory, and a probe cannot wait for it. quando is the one of its 'E' event. Of a script, they
 * begin with the options of its first line and its path.
 */
#define SI_VIA_EXECVE    0
#define SI_VIA_EXECVEAT  1
#define SI_VIA_EXECUTADO 2
#define SI_VIA_SCRIPT    3      /* executed by an interpreter */
#define SI_VIA_TALVEZ_SCRIPT 4  /* executed, on a kernel that does not say which (BCC before 4.17) */
#define SI_ARGS_EXECUTADOS 8
#define SI_FALHA_CAMINHO 0x100
#define SI_FALHA_VETOR   0x200  /* the pointers: how many arguments there are is not known either */
struct args_event_t {
    __u32 pid;
    __u32 uid;
    __u64 inicio;
    __u64 quando;
    __s32 dirfd;
    __u8  via_fd;
    __u8  mais;
    __u16 falhas;
    char  args[4 * SI_ARG_SLOT_LEN];
    char  filename[256];
};

/**
 * struct si_texto_t - Call whose text was not in memory, until the kernel copies it (F-890).
 * @onde: Address of the text in the program.
 * @valor, @prio, @tipo: Fields of its event.
 */
struct si_texto_t {
    __u64 onde;
    __u64 valor;
    __s32 prio;
    __u32 tipo;
};

/**
 * struct dns_event_t - Raw UDP port 53 datagram prefix for userspace DNS parsing (D-030).
 * @pid:         Originating process ID.
 * @comm:        Originating process short name.
 * @payload:     First up to 127 bytes of the DNS query (128 is a power of two for verifier mask).
 * @payload_len: Actual number of bytes copied into @payload.
 * @incompleto:  Non-zero when part of what was sent could not be read, or when it continues a
 *               datagram begun by another call: without a name, the query is counted as not read.
 * @segmento:    Size of each datagram when the call sends several (UDP_SEGMENT), 0 without it.
 * @total:       Bytes of the call.
 */
struct dns_event_t {
    __u32 pid;
    __u32 uid;
    __u64 inicio;
    char  comm[TASK_COMM_LEN];
    __u8  payload[128];
    __u16 payload_len;
    __u16 incompleto;
    __u16 segmento;
    __u16 total;
};

/* [F-701] Pieces of a ClientHello: the first SI_TLS_MAX bytes of the connection, SI_TLS_TRECHO in each. */
#define SI_TLS_TRECHO 511
#define SI_TLS_MAX    (SI_TLS_TRECHO * 4)
#define SI_TLS_VOLTAS 6     /* buffers of one call that are read, also of a DNS query */

/**
 * struct tls_event_t - Raw piece of a TLS ClientHello for userspace SNI extraction (C-022, D-030).
 * @pid:         Originating process ID.
 * @uid:         User of the process.
 * @inicio:      Start of the process.
 * @conexao:     Address of the socket, that joins the pieces of a connection.
 * @posicao:     Place of the piece in what the connection has sent.
 * @comm:        Originating process short name.
 * @payload_len: Actual number of bytes copied into @payload.
 * @payload:     Up to SI_TLS_TRECHO bytes (512 is a power of two).
 */
struct tls_event_t {
    __u32 pid;
    __u32 uid;
    __u64 inicio;
    __u64 conexao;
    __u32 posicao;
    char  comm[TASK_COMM_LEN];
    __u16 payload_len;
    __u8  payload[512];
};

/**
 * struct io_soma_t - Per-PID aggregated VFS read/write counters (C-174).
 * @lidos:       Total bytes read during the active capture window (ABI parity name).
 * @gravados:    Total bytes written during the active capture window (ABI parity name).
 * @latencia_ns: Cumulative VFS read/write latency in nanoseconds (ABI parity name).
 * @operacoes:   Number of timed VFS operations (ABI parity name).
 */
struct io_soma_t {
    __u64 lidos;
    __u64 gravados;
    __u64 latencia_ns;
    __u64 operacoes;
};

/**
 * struct io_async_t - Asynchronous operation in progress (F-518).
 * @ts:      Start time in nanoseconds.
 * @chave:   Process that asked for it (si_chave_do_processo).
 * @dono:    User that answers for it, whose place it takes.
 * @escrita: 1 for a write, 0 for a read.
 */
struct io_async_t {
    __u64 ts;
    __u64 chave;
    __u32 dono;
    __u32 escrita;
};

/**
 * struct io_uring_nome_t - How the end of an io_uring operation names it before 5.19.
 * @anel:      Address of the ring.
 * @user_data: Value chosen by the program.
 */
struct io_uring_nome_t {
    __u64 anel;
    __u64 user_data;
};

/*
 * Events per second of each user, counted before the event leaves the kernel (F-695, F-702,
 * F-706). One user that repeats a call is cut alone, and what is cut is counted and reported.
 * Root of the host has no quota, only a limit in the rare channel, above which its events go
 * to the common one (F-830). Packets dropped have one for the whole host, because the
 * process that is running when a packet is dropped is not the one that caused it.
 */
#define SI_COTA_OUTROS   0
#define SI_COTA_PEDIDO   1      /* request to execute a program */
#define SI_COTA_EXECUTA  2      /* program executed: above the requests, so an execution is not cut alone */
#define SI_COTA_FIM      3      /* end of a process */
#define SI_COTA_TROCA    4      /* change of credentials: apart, so other events do not take its place */
#define SI_COTA_NOME     5      /* DNS query, TLS name */
#define SI_COTA_DESCARTE 6      /* packet dropped */
#define SI_COTA_SETUID   7      /* change to root by a setuid program */
#define SI_COTA_RARA     8      /* calls that come before an exploit, apart from the opening of files */
#define SI_COTA_PTRACE   9      /* a debugger repeats it: apart, so it does not take the place of the rare ones */
#define SI_COTA_ESCUTA  10      /* port bound: a DNS resolver binds one for each query */
#define SI_COTA_LIDO    12      /* arguments of a program executed: as many as the executions */
#define SI_COTA_DATA    11      /* date of a file changed, file cut: unpacking an archive repeats the first */
#define SI_SEM_COTA     -1
#define SI_COTA_DO_HOST  0xffffffff
#define SI_NIVEIS        32      /* steps from the deepest user namespace the kernel accepts (33) to the first */
#define SI_DONO_NO_FUNDO 0xfffffffe      /* one account for whoever is deeper than that */
#define SI_UDP_SEGMENT   103     /* include/uapi/linux/udp.h */
#define SI_RAROS_DE_ROOT 100     /* events of root per second, of each type, in the rare channel */
#define SI_ROOT_NO_COMUM 2000    /* the ones above it, per second and class, in the common channel */
/* Counts of si_raros_de_root apart from the letters of the types, which are 1 to 26. */
#define SI_CONTA_CAPACIDADE  0   /* becomes root holding only CAP_SETUID: never cut */
#define SI_CONTA_PROG_SETUID 31  /* change made by a setuid program, up to 500 per second */

struct si_cota_t {
    __u64 inicio;                /* start of the second in progress */
    __u64 cortados;              /* total, never cleared: the agent takes the difference */
    __u32 usados;
    __u32 reservado;
};

/*
 * Places in the maps with one entry per process (F-698, F-705). A common user has up to a
 * quarter of each map, and all of them together three quarters: no user takes the place of
 * another or of root. A process without a place is not measured, and that is counted for its
 * user. The key joins the PID and the start of the process, in the ticks of field 22 of
 * /proc/<pid>/stat: a PID used again does not add to the process that had it before (F-704).
 */
#define SI_POSICOES     32768
#define SI_POR_USUARIO  (SI_POSICOES / 4)
#define SI_POR_COMUNS   (SI_POSICOES / 4 * 3)
#define SI_COMUNS       0xfffffffe      /* the common users together */
#define SI_MAPA_IO        0
#define SI_MAPA_ENVIADOS  1
#define SI_MAPA_RECEBIDOS 2
#define SI_MAPA_RETRANS   3
#define SI_MAPA_DESCARTES 4
#define SI_MAPA_ASYNC     5

struct si_lugar_t {
    __u64 recusados;             /* measures not counted for lack of a place */
    __s32 usados;                /* signed: two CPUs can give back the last place at once */
    __u32 reservado;
};

/* Losses, by channel: indexes of si_perdidos. */
#define SI_CANAL_EVENTOS 0
#define SI_CANAL_RAROS   1
#define SI_CANAL_ARGS    2
#define SI_CANAL_DNS     3
#define SI_CANAL_TLS     4
#define SI_CANAL_ROOT    5
#define SI_CANAL_ARGS_ROOT 6
#define SI_CANAIS        7

#endif /* SI_CORE_COMMON_H */
