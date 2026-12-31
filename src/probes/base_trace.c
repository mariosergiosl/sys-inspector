/*
 * ========================================================================================
 * FILE: src/probes/base_trace.c
 * DESCRIPTION: eBPF C source code for Deep System Observability.
 * Monitors Syscalls, I/O Latency, Network Buffers, and Security Inspection.
 *
 * FEATURES:
 * - Process Execution (execve) & File Access (openat)
 * - Disk I/O Latency Calculation (vfs_read/write entry vs return)
 * - Network Interface Buffer Analysis (net_dev_xmit/netif_receive_skb)
 * - TCP Health (Retransmits & Drops via kfree_skb)
 * - Horizontal Inspection Detection (fanotify hooks)
 * - [NEW v0.50.41] Detailed Packet Drop Analysis (L3/L4 extraction)
 * - [NEW v0.50.41] User Provenance Tracking (loginuid/AUID for sudo/ssh tracking)
 *
 * OPTIONS:
 *
 * PARAMETERS:
 *
 * AUTHOR: Mario Luz (Refactoring Sys-Inspector Project)
 * CHANGELOG:
 * VERSION: see src/version.py (single product version)
# ==============================================================================
 */

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/fdtable.h>
#include <linux/fs_struct.h>
#include <linux/binfmts.h>
#include <linux/mount.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <linux/mm_types.h>
#include <bcc/proto.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
// [PATCH] Include Version to handle Kernel 6.x logic
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,2,0)
#include <linux/xarray.h>
#include <linux/fs_context.h>
#endif
// Credentials: needed to read the new set in commit_creds.
#include <linux/cred.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
    #include <linux/sched/signal.h>
#endif
#include <linux/in6.h>

// [PATCH] Compatibility Macro for Memory Reads (SLES 12/15 vs SLES 16)
// Kernel 5.8+ enforces strict separation between user/kernel memory reads.
// [FIXED] The size comes from the POINTED-TO DESTINATION, not from the pointer.
//
// The previous version was `sizeof(dst)`, and since every caller passes `&campo`,
// what it measured was the size of the POINTER: eight bytes, always, whatever
// the destination. The consequences were not cosmetic:
//
//   - `struct iphdr` (20 bytes) got 8. The protocol, saddr and daddr fields
//     sit in bytes 9 to 19, so they were NEVER read from the packet: the drop
//     event reported source and destination addresses taken from stack garbage,
//     and the filter `iph.protocol == 6 || == 17` decided on garbage.
//   - 2-byte fields got 8, writing 6 past the destination.
//   - 4-byte fields happened to work by accident, because the next field
//     was rewritten right after. An accident is not a contract.
//
// `sizeof(*(dst))` solves both cases without touching any caller: for
// `&escalar` it gives the size of the scalar, and for `&vetor` the size of the array.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,8,0)
    #define SAFE_KREAD(dst, src) bpf_probe_read_kernel(dst, sizeof(*(dst)), src)
#else
    #define SAFE_KREAD(dst, src) bpf_probe_read(dst, sizeof(*(dst)), src)
#endif

// Variant with an EXPLICIT size, for when the destination does not carry its own
// size in its type, or when reading deliberately less than the field holds is
// wanted. Still available; with the macro above fixed it is no longer
// required for the common case.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,8,0)
    #define SAFE_KREAD_N(dst, n, src) bpf_probe_read_kernel(dst, n, src)
#else
    #define SAFE_KREAD_N(dst, n, src) bpf_probe_read(dst, n, src)
#endif

// Read of USER memory (a syscall argument that is a pointer of the
// process). With bpf_probe_read_kernel on a user pointer the read fails on
// kernels that separate the spaces (x86 with SMAP, and every kernel >= 5.8 here):
// bind always arrived with family 0, with no port or address.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,5,0)
    #define SAFE_KREAD_STR(dst, n, src) bpf_probe_read_kernel_str(dst, n, src)
#else
    #define SAFE_KREAD_STR(dst, n, src) bpf_probe_read_str(dst, n, src)
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,5,0)
    #define SAFE_UREAD_N(dst, n, src) bpf_probe_read_user(dst, n, src)
#else
    #define SAFE_UREAD_N(dst, n, src) bpf_probe_read(dst, n, src)
#endif

// [AUD-075] Strings from user memory. bpf_probe_read_user_str only exists
// from 5.5 on; before that, bpf_probe_read_str. Until 2026-11-24 the probes
// called the new version directly and the whole program did not load on kernels
// older than 5.5 (SLE 15 SP1 to SP3).
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,5,0)
    #define SAFE_UREAD_STR(dst, n, src) bpf_probe_read_user_str(dst, n, src)
#else
    #define SAFE_UREAD_STR(dst, n, src) bpf_probe_read_str(dst, n, src)
#endif

// Placeholder for the Python Agent PID (replaced at runtime by loader.py)
#define FILTER_PID 00000

// ============================================================================
// DATA STRUCTURES
// ============================================================================

// Structure sent to Python User Space via perf_submit
struct event_data_t {
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 loginuid;      // [NEW] Audit UID (The original user before sudo/su)
    char comm[TASK_COMM_LEN];
    char filename[256];
    char type_id;      // 'E'=Exec, 'O'=Open, 'N'=Net, 'R'=Read, 'W'=Write, 'D'=Drop
    
    // Network Details (Connect & Drops)
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    // Address family: 4 or 6. Zero means "event that is not a network event".
    // Without this field an IPv4 destination cannot be told apart from an IPv6 one
    // cut to its first 4 bytes, and the IPv6 connection would show as a made-up IPv4.
    u8  ip_ver;
    u8  daddr6[16];    // IPv6 destination, in network order

    // Resulting credentials (type_id 'S'). Kept next to the loginuid that
    // populate_basic_info already collects: the pair (who came in, what it became) is
    // what tells whether there was an escalation, and not just that the process is root.
    u32 new_uid;
    u32 new_euid;
    u32 exit_code;     // type_id 'X'

    u32 proto;         // [NEW] Protocol (TCP=6/UDP=17) for drops
    u64 net_len;       // Packet length
    
    // Memory & I/O Details
    u64 mem_vsz;
    u64 mem_peak_rss;
    u64 io_bytes;
    u64 io_latency_ns; // Time spent waiting for disk (Delta)
    
    // Security / Inspection Details
    u32 inspector_pid; // Who is inspecting this process?
    int prio;

    // [F-211] Numeric value of the event, with a meaning per type, instead
    // of reusing mem_vsz: 'T' mount = mount flags; 'Z' mprotect =
    // region size; 'J' truncate = final size; 'V' mknod = mode.
    u64 valor;

    // Start of the process (nanoseconds since boot, the same as field 22 of
    // /proc/<pid>/stat), instant of the event (monotonic clock), inode of the program in
    // execution ('S', 'M', 'K') and the SI_M_* facts about the caller.
    u64 inicio;
    u64 quando;
    u64 exe_ino;
    u32 marcas;
    u32 exe_dev;        // device of the superblock and generation of the inode: the inode
    u32 exe_ger;        // number alone repeats between file systems and subvolumes
};

// [F-700] Event 'U' (deleted or renamed): filename holds the name in the first SI_NOME bytes and
// then SI_PAIS folders of SI_FD_SEG_LEN bytes, the nearest first; valor is the device of the file
// system, whose mount point the agent looks up. proto as in the path of a descriptor.
#define SI_NOME 128
#define SI_PAIS 4
#define SI_FD_SEGS 8
#define SI_FD_SEG_LEN 32
#define SI_FD_PATH 2
#define SI_FD_PATH_CUT 4
#define SI_FD_PATH_HOST 8          // the walk ended at the root of the host
// Size with which the agent calls ftruncate() on /proc/1/root, to show the root of the host.
#define SI_MOSTRA_RAIZ 0x53490001L

// [C-168] execve arguments, in a channel of their own: argv[1] to argv[4], 48
// bytes each, at fixed positions of a single array (BCC does not convert
// char[4][48] to Python). Built in a per-CPU scratch area, off the stack,
// like the SNI. mais = 1 when there were arguments beyond the four copied.
#define SI_ARG 48
//
// [F-612] It is the REQUEST, at the entry of execve and execveat, before the kernel accepts
// it: only event 'E', of the sched_process_exec tracepoint, says a program was executed. The
// path is the one the process wrote; quando and inicio join the two (src/core/execucoes.py).
//
// [F-889] And the arguments of a program executed, read from the memory of the new program, where
// the kernel has just written them: at the entry of execve the page of an argument may not be in
// memory, and a probe cannot wait for it. quando is the one of its 'E' event; filename holds
// argv[5..8]. Of a script, they begin with the options of its first line and its path. falhas is
// what could not be read: bit i for the i-th argument copied, and SI_FALHA_*. As in common.h.
#define SI_VIA_EXECVE    0
#define SI_VIA_EXECVEAT  1
#define SI_VIA_EXECUTADO 2
#define SI_VIA_SCRIPT    3
#define SI_VIA_TALVEZ_SCRIPT 4
// Below 5.2 a program has at most 4096 instructions.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,2,0)
    #define SI_ARGS_EXECUTADOS 8
#else
    #define SI_ARGS_EXECUTADOS 4
#endif
#define SI_FALHA_CAMINHO 0x100
#define SI_FALHA_VETOR   0x200
struct args_event_t {
    u32 pid;
    u32 uid;
    u64 inicio;
    u64 quando;
    int dirfd;
    u8 via_fd;                  // SI_VIA_*
    u8 mais;
    u16 falhas;
    char args[4 * SI_ARG];
    char filename[256];
};
BPF_PERCPU_ARRAY(args_rascunho, struct args_event_t, 1);
BPF_PERF_OUTPUT(args_events);

// ============================================================================
// BPF MAPS (Storage)
// ============================================================================

// Event Buffer (High bandwidth events)
BPF_PERF_OUTPUT(events);
// [F-695] Rare events that matter to a detection: a burst of the frequent ones does not reach it.
BPF_PERF_OUTPUT(events_raros);
// [F-865] Executions and ends of the processes of root: with the reader late, what a common user
// repeats within its quota filled the channel, and took the place of them.
BPF_PERF_OUTPUT(events_de_root);
BPF_PERF_OUTPUT(args_de_root);

// DNS query event, in a channel OF ITS OWN.
//
// It does not fit in the common event: a BPF program stack has 512 bytes in total,
// the common event already takes almost all of it, and adding a payload buffer to it
// made the packet drop probe stop loading. A small dedicated event solves it
// without squeezing what exists, and makes it clear that this channel carries raw
// bytes to be interpreted in user space (D-030).
struct dns_event_t {
    u32 pid;
    u32 uid;
    u64 inicio;
    char comm[TASK_COMM_LEN];
    // [2026-08-19] It was 96. It became 128 for a reason that is NOT capacity: the
    // mask "n & (tamanho - 1)", which the verifier requires to accept a
    // variable-size read, only works when the size is a POWER OF TWO.
    // With 96, the mask becomes "n & 95", which is not contiguous in bits: a send of
    // 40 bytes read 40 & 95 = 8 bytes, and the parser built a name from
    // zeros. Measured: names came out as "te" followed by null bytes.
    //
    // This is the SAME family as the original defect of this probe and of SAFE_KREAD:
    // a wrong size computation that raises no error at all, it just delivers
    // made-up data. With 128 the mask is "n & 127", contiguous, and the read
    // is worth what was asked.
    u8  payload[128];
    u16 payload_len;
    u16 incompleto;     // part of what was sent was not read, or it continues another call
    u16 segmento;       // size of each datagram when the call sends several (UDP_SEGMENT), or 0
    u16 total;          // bytes of the call
};
BPF_PERF_OUTPUT(dns_events);
// Off the stack; the room after the event is for the bound the verifier sees.
struct si_dns_area_t {
    struct dns_event_t ev;
    u8 folga[128];
};
BPF_PERCPU_ARRAY(dns_rascunho, struct si_dns_area_t, 1);

// TLS ClientHello event, to extract the SNI (C-022).
//
// Same mold as DNS, and for the same reason: raw bytes in a channel of its own,
// parsed in Python (D-030). Two differences, both deliberate.
//
// 1. THE BUFFER IS NOT ON THE STACK. A BPF program has 512 bytes of stack in
//    TOTAL, and the SNI may be past byte 200 of the ClientHello (the server_name
//    extension comes after random, session_id and the cipher list). A useful
//    buffer here overflows the stack on its own. The way out is a one-element
//    PERCPU map used as a scratch area: it lives in the map, not on the stack,
//    and being per-CPU it needs no lock.
// 2. The read is CLAMPED by the send size, never fixed. Reading a fixed
//    size larger than the process buffer is the same defect family as the
//    SAFE_KREAD that measured the pointer: the whole read fails (there is no
//    partial read) and the probe delivers nothing, indistinguishable from "there
//    was no ClientHello". The mask "& (tamanho - 1)" exists because the kernel
//    verifier only accepts a variable size when it can prove the bound.
// [F-701] Pieces of a ClientHello: the first SI_TLS_MAX bytes of the connection.
#define SI_TLS_TRECHO 511
#define SI_TLS_MAX    (SI_TLS_TRECHO * 4)
#define SI_TLS_VOLTAS 6      // buffers of one call that are read, also of a DNS query
struct tls_event_t {
    u32 pid;
    u32 uid;
    u64 inicio;
    u64 conexao;             // address of the socket: joins the pieces of a connection
    u32 posicao;             // place of the piece in what the connection has sent
    char comm[TASK_COMM_LEN];
    u16 payload_len;
    u8  payload[512];
};
BPF_PERCPU_ARRAY(tls_rascunho, struct tls_event_t, 1);
BPF_PERF_OUTPUT(tls_events);

// 1. Latency Tracking Maps (Temporary storage for start times)
// Key: pid_tgid (thread), Value: Timestamp (ns). It was the PROCESS key: two
// threads reading at the same time overwrote each other's start and the measured
// latency came out wrong (C-175).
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
    u64 recusados;             /* measures not counted for lack of a place */
    s32 usados;                /* signed: two CPUs can give back the last place at once */
    u32 reservado;
};

BPF_HASH(io_start, u64, u64, SI_POSICOES);
// The same for the threads of root: thousands of blocked threads of a user do not reach it.
BPF_HASH(io_start_root, u64, u64, 8192);
// Places in use; key: SI_MAPA_* << 32 | user, or SI_COMUNS.
BPF_HASH(si_lugares, u64, struct si_lugar_t, 16384);
// Measures not counted because a map was full for everyone.
BPF_ARRAY(si_sem_lugar, u64, 1);
// Folder at the root of the host, shown by the agent (si_mostra_raiz); 0 before that.
BPF_ARRAY(si_raiz, u64, 1);

// 2. Traffic Aggregation Maps (To avoid spamming perf buffer for every byte)
// Key: process (si_chave_do_processo), Value: Bytes
BPF_HASH(net_bytes_sent, u64, u64, SI_POSICOES);
BPF_HASH(net_bytes_recv, u64, u64, SI_POSICOES);

// 3. Health Counters
// Key: process, Value: Count
BPF_HASH(tcp_retrans_map, u64, u64, SI_POSICOES);
BPF_HASH(tcp_drop_map, u64, u64, SI_POSICOES);

// 4. [C-174] Disk reads and writes SUMMED per process, inside the
// kernel. Until 2026-11-24 each vfs_read and vfs_write sent its own event,
// thousands per second on a busy host, competing for the channel with the
// security events and causing "Possibly lost N samples". The agent reads the
// map when the window closes, as it already does with the network counters.
struct io_soma_t {
    u64 lidos;
    u64 gravados;
    u64 latencia_ns;
    u64 operacoes;
};
BPF_HASH(io_soma, u64, struct io_soma_t, SI_POSICOES);

// 5. [F-241] Observation level, set by the agent (src/core/vigilancia.py):
//    0 = nothing goes out; 1 = only the low-frequency security events;
//    2 = everything. Inside the capture window the agent sets 2; outside it, the
//    level of the chosen mode (capture 0, hybrid 1, continuous 2).
//    Index 1: 1 with the capture window open, 0 outside it.
BPF_ARRAY(si_nivel, u32, 2);

// Decides whether an event of type `tipo` goes out to user space. The security
// types are the same as TIPOS_SEGURANCA in vigilancia.py. Without the map
// (it should never happen), everything goes out: the earlier behavior.
static __always_inline int si_pode_enviar(char tipo) {
    int zero = 0;
    u32 *nivel = si_nivel.lookup(&zero);
    if (!nivel) return 1;
    if (*nivel >= 2) return 1;
    if (*nivel == 0) return 0;
    switch (tipo) {
    case 'E': case 'S': case 'M': case 'P': case 'G': case 'Z':
    case 'B': case 'C': case 'T': case 'K': case 'L': case 'U':
    case 'H': case 'J': case 'V': case 'F': case 'I':
        return 1;
    }
    return 0;
}

// [2026-11-24] No function uses the kprobe__ and kretprobe__ prefixes: BCC
// attaches every function with those names on its own when loading the program,
// and the engine (engine.py) attaches them again, explicitly. Both attachments
// stayed active in the kernel and every event came out DOUBLED. Measured on .161
// (kernel 6.4): one rm counted two deleted files and a 4 MB cat added up to
// 8.4 MB read; a minimal probe outside the project counted 1 and 4.2 MB. With
// our own prefix (si_kp_, si_kr_) only the explicit attachment counts, and the
// optional probe guard actually works: before, one missing symbol took down
// the whole automatic load.
// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

// [F-399] One level up in the chain of parents; leaves the probe at the agent.
// Written out five times below: kernels before 5.3 refuse a program with a loop.
#define SI_SOBE_UM_NIVEL(tarefa) \
    if (tarefa) { \
        u32 tgid_do_pai = 0; \
        SAFE_KREAD(&tgid_do_pai, &tarefa->tgid); \
        if (tgid_do_pai == FILTER_PID) return 1; \
        SAFE_KREAD(&tarefa, &tarefa->real_parent); \
    }

// [F-411] The event lives in a per-CPU area, not on the 512-byte stack of the
// probe: event_data_t takes about 400 bytes, and kfree_skb and vfs_unlink were
// at about 450. The CO-RE engine already does it (event_scratch). The kernel
// does not run a second kprobe or tracepoint program on the same CPU while one
// is running (bpf_prog_active), so the area is not shared by two events.
BPF_PERCPU_ARRAY(evento_rascunho, struct event_data_t, 1);

static __always_inline struct event_data_t *si_evento_zerado(void) {
    int zero = 0;
    struct event_data_t *data = evento_rascunho.lookup(&zero);
    // Aligned to 8 bytes: about 50 stores, below the limit of the inline memset.
    if (data) __builtin_memset(data, 0, sizeof(*data));
    return data;
}

// The one of the program executed: a raw tracepoint can begin while an interrupt fills the other.
BPF_PERCPU_ARRAY(exec_rascunho, struct event_data_t, 1);

// [F-593, F-594, F-797] Facts about the caller at the instant of the event, as the kernel has
// them. The name of a process and what /proc shows of it later prove nothing: any process
// chooses its name, and in 5% of the changes measured on 2026-12-29 the process had already
// gone on to another program. The same code as in base_trace.bpf.c.
#define SI_M_PRIVILEGIADO 1     // uid, euid or suid was already 0
#define SI_M_CAP_SETUID   2     // held CAP_SETUID in the user namespace of the host
#define SI_M_DO_KERNEL    4     // started by a kernel thread
#define SI_M_PERMITIDO    8     // 'M', 'K': has the capability the call requires, in the host
#define SI_M_NAO_LIDO  1024     // the text of the call was in a page out of memory: filename is not it
#define SI_M_COPIADO   2048     // the same call again, with the text the kernel copied
#define SI_VALOR_NAO_LIDO 0xffffffffffffffffULL  // valor of a mount_setattr whose attributes were not read
#define SI_M_PROG_SETUID 16     // the program in execution is owned by root and setuid
#define SI_M_ACEITO      32     // 'M': the kernel accepted the module
#define SI_M_PID_DE_FORA 64     // 'P': inspector_pid is of the PID namespace of the caller
#define SI_M_NA_ABERTURA 128    // 'J': emptied by open(O_TRUNC); name as in 'U', net_len the size it had
#define SI_M_SALVO_ROOT 256     // 'S': only the saved uid became 0, which lets the process be root when it wants
#define SI_M_ARQUIVOS_ROOT 512  // 'S': only the uid of the files became 0: opens and writes files as root
#define SI_M_ROOT_PARCIAL (SI_M_SALVO_ROOT | SI_M_ARQUIVOS_ROOT)
#define SI_CAP_SETUID 7
#define SI_CAP_SYS_MODULE 16
#define SI_CAP_SYS_BOOT 22

// The start of a process counts suspended time; the field has this name since 5.5, and
// loader.py looks at the types of the running kernel.
#ifndef SI_INICIO_NOVO
    #define SI_INICIO_NOVO (LINUX_VERSION_CODE >= KERNEL_VERSION(5,5,0))
#endif
static __always_inline u64 si_inicio_do_processo(struct task_struct *task) {
    struct task_struct *lider = NULL;
    u64 inicio = 0;
    SAFE_KREAD(&lider, &task->group_leader);
    if (!lider) return 0;
#if SI_INICIO_NOVO
    SAFE_KREAD(&inicio, &lider->start_boottime);
#else
    SAFE_KREAD(&inicio, &lider->real_start_time);
#endif
    return inicio;
}

// The capabilities asked for are all below 32; only on big endian do the two formats of
// kernel_cap_t (two words until 6.2, one number after it) put them in different halves.
static __always_inline int si_tem_permissao(const struct cred *cred, int cap) {
    u32 palavras[2] = {};
    struct user_namespace *ns = NULL;
    int nivel = -1;
    SAFE_KREAD(&palavras, &cred->cap_effective);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    palavras[0] |= palavras[1];
#endif
    if (!((palavras[0] >> cap) & 1)) return 0;
    SAFE_KREAD(&ns, &cred->user_ns);
    if (ns) SAFE_KREAD(&nivel, &ns->level);
    return nivel == 0;
}

static __always_inline void si_marca_programa(struct event_data_t *data, struct task_struct *task) {
    struct mm_struct *mm = NULL;
    struct file *arquivo = NULL;
    struct inode *ino = NULL;
    umode_t modo = 0;
    u32 dono = 1;
    SAFE_KREAD(&mm, &task->mm);
    if (mm) SAFE_KREAD(&arquivo, &mm->exe_file);
    if (arquivo) SAFE_KREAD(&ino, &arquivo->f_inode);
    if (!ino) return;
    struct super_block *sb = NULL;
    SAFE_KREAD(&data->exe_ino, &ino->i_ino);
    SAFE_KREAD(&data->exe_ger, &ino->i_generation);
    SAFE_KREAD(&sb, &ino->i_sb);
    if (sb) SAFE_KREAD(&data->exe_dev, &sb->s_dev);
    SAFE_KREAD(&modo, &ino->i_mode);
    SAFE_KREAD(&dono, &ino->i_uid.val);
    if ((modo & 04000) && dono == 0) data->marcas |= SI_M_PROG_SETUID;
}

// PID 1 is a child of the idle task, which is a kernel thread too: the walk ends before it.
#define SI_ANCESTRAL_DO_KERNEL(tarefa) \
    if (tarefa) { \
        u32 tgid_dele = 0, sinais_dele = 0; \
        SAFE_KREAD(&tgid_dele, &tarefa->tgid); \
        if (tgid_dele <= 1) return 0; \
        SAFE_KREAD(&sinais_dele, &tarefa->flags); \
        if (sinais_dele & PF_KTHREAD) return 1; \
        SAFE_KREAD(&tarefa, &tarefa->real_parent); \
    }

static __always_inline int si_veio_do_kernel(struct task_struct *task) {
    struct task_struct *pai = NULL;
    SAFE_KREAD(&pai, &task->real_parent);
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    SI_ANCESTRAL_DO_KERNEL(pai)
    return 0;
}

static __always_inline void si_marca_carga(struct event_data_t *data, int cap) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *cred = NULL;
    SAFE_KREAD(&cred, &task->cred);
    if (cred && si_tem_permissao(cred, cap)) data->marcas |= SI_M_PERMITIDO;
    if (si_veio_do_kernel(task)) data->marcas |= SI_M_DO_KERNEL;
    si_marca_programa(data, task);
}

static int populate_basic_info(struct event_data_t *data) {
    u64 id = bpf_get_current_pid_tgid();
    data->pid = id >> 32;

    // Ignore the agent's own traffic/actions to avoid feedback loops
    if (data->pid == FILTER_PID) return 1;

    data->uid = bpf_get_current_uid_gid();
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    data->ppid = task->real_parent->tgid;
    // [F-241] Outside the window, the programs started by the agent are silenced too.
    // Measured on .161 on 2026-11-24: the agent collectors run one lsattr per
    // file right after the window closes, and those execve and commit_creds
    // filled the 5000-record ceiling and made the kernel lose ~9 thousand
    // events in 73 s.
    // [F-399] By the chain of parents, not only the direct one: rpm -Vf runs the
    // verify script of the package (rpm, /bin/sh, chkstat), two levels below.
    int um = 1;
    u32 *janela = si_nivel.lookup(&um);
    if (!janela || *janela == 0) {
        struct task_struct *pai = NULL;
        SAFE_KREAD(&pai, &task->real_parent);
        SI_SOBE_UM_NIVEL(pai)
        SI_SOBE_UM_NIVEL(pai)
        SI_SOBE_UM_NIVEL(pai)
        SI_SOBE_UM_NIVEL(pai)
        SI_SOBE_UM_NIVEL(pai)
    }
    data->prio = task->prio;
    data->inicio = si_inicio_do_processo(task);
    data->quando = bpf_ktime_get_ns();
    
    // [NEW] Capture LoginUID (Audit ID) - Tracks original user across sudo/screen
    // Logic for newer kernels (OpenSUSE 15.6 uses kernel 6.4+)
    // If this fails on older kernels, BCC usually zeros it out or we can add #ifdefs later.
    data->loginuid = task->loginuid.val;
    
    bpf_get_current_comm(&data->comm, sizeof(data->comm));
    
    if (task->mm) {
        data->mem_vsz = task->mm->total_vm << 12; // Pages to Bytes
        data->mem_peak_rss = task->mm->hiwater_rss << 12;
    }
    return 0;
}

// Where the msghdr keeps the bytes the process asked to send.
//
// Extracted from the DNS probe, where the problem showed up and was solved, and
// now shared with the TLS/SNI probe. It exists as a function because this
// knowledge has a VERSION: the `iov` field became `__iov` in kernel 6.4, and
// keeping the version guard copied in two probes is the recipe for silent
// divergence: one of them would be fixed one day and the other would not.
//
// CAUTION when using it: the returned pointer is NOT necessarily the buffer. The
// member is a UNION whose content depends on the iterator type:
//
//   ITER_UBUF  -> the pointer ALREADY IS the user buffer (single-segment send)
//   ITER_IOVEC -> the pointer is an ARRAY; the buffer is in the first element
//
// The caller resolves this by TRYING to read it as a direct buffer and falling
// back to the array if that fails, not by reading `iter_type`: the enum value
// changes between kernel versions.
//
// [2026-11-24] Fix: the discriminant does NOT hold in every version. Before
// 5.5 the user read is bpf_probe_read, which reads kernel memory too: the
// attempt on the array (kernel memory) "succeeded", the array was read as if it
// were the packet, and DNS and SNI never came out. Measured on Leap 15.3 (kernel
// 5.3.18): the SNI handler received no event. ITER_UBUF only exists from
// 6.0 on; before it the user send is always an array, and SI_SO_VETOR
// says to go straight to the first element.
//
// [2026-12-29] The version number alone does not hold on Enterprise Linux 9: its
// 5.14 has the rename of 6.4 and the ITER_UBUF of 6.0, and this file did not
// compile there. loader.py looks at the types of the running kernel and defines
// SI_IOV_NOVO and SI_SO_VETOR; the version decides only on a kernel without BTF.
#ifndef SI_SO_VETOR
    #if LINUX_VERSION_CODE < KERNEL_VERSION(6,0,0)
        #define SI_SO_VETOR 1
    #else
        #define SI_SO_VETOR 0
    #endif
#endif
#ifndef SI_IOV_NOVO
    #if LINUX_VERSION_CODE >= KERNEL_VERSION(6,4,0)
        #define SI_IOV_NOVO 1
    #else
        #define SI_IOV_NOVO 0
    #endif
#endif
static void *ponteiro_do_msg_iter(struct msghdr *msg) {
    void *ponteiro = NULL;
#if SI_IOV_NOVO
    SAFE_KREAD_N(&ponteiro, sizeof(ponteiro), &msg->msg_iter.__iov);
#else
    SAFE_KREAD_N(&ponteiro, sizeof(ponteiro), &msg->msg_iter.iov);
#endif
    return ponteiro;
}

// ============================================================================
// PROBES: PROCESS & FILE SYSTEM
// ============================================================================

/*
 * Events per second of each user, counted before the event leaves the kernel (F-695, F-702,
 * F-706). One user that repeats a call is cut alone, and what is cut is counted and reported.
 * Root of the host has no quota. Packets dropped have one for the whole host, because the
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
#define SI_DONO_NO_FUNDO 0xfffffffe      /* one account for whoever is deeper than that */
#define SI_RAROS_DE_ROOT 100     /* events of root per second, of each type, in the rare channel */
#define SI_ROOT_NO_COMUM 2000    /* the ones above it, per second and class, in the common channel */
/* Counts of si_raros_de_root apart from the letters of the types, which are 1 to 26. */
#define SI_CONTA_CAPACIDADE  0   /* becomes root holding only CAP_SETUID: never cut */
#define SI_CONTA_PROG_SETUID 31  /* change made by a setuid program, up to 500 per second */
#define SI_UDP_SEGMENT   103     /* include/uapi/linux/udp.h */

struct si_cota_t {
    u64 inicio;                /* start of the second in progress */
    u64 cortados;              /* total, never cleared: the agent takes the difference */
    u32 usados;
    u32 reservado;
};

BPF_TABLE("lru_hash", u64, struct si_cota_t, si_cota, 10240);
BPF_ARRAY(si_raros_de_root, struct si_cota_t, 32);  // the ones of root in the rare channel; index: type_id & 31

/**
 * si_dono() - User of the host that answers for the current process.
 *
 * The uids of a user namespace count for who created it: any user can have thousands of them.
 * One created by root (a container with its own range) counts for each uid. The kernel accepts
 * 33 levels, and an inner one may belong to any id of /etc/subuid: the walk goes to the first,
 * and whoever is deeper than it reaches shares one account.
 */
// Written out: clang did not unroll it, and kernels before 5.3 refuse a program with a loop. More
// levels would take the largest probe above the 4096 instructions that the ones before 5.2 accept.
#define SI_SOBE_1_ESPACO                    \
    if (nivel > 1) {                        \
        pai = NULL;                         \
        SAFE_KREAD(&pai, &ns->parent);      \
        if (pai) {                          \
            ns = pai;                       \
            nivel--;                        \
        }                                   \
    }
#define SI_SOBE_4_ESPACOS SI_SOBE_1_ESPACO SI_SOBE_1_ESPACO SI_SOBE_1_ESPACO SI_SOBE_1_ESPACO
static __always_inline u32 si_dono(void) {
    u32 uid = bpf_get_current_uid_gid();
    if (!uid) return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *cred = NULL;
    struct user_namespace *ns = NULL, *pai = NULL;
    int nivel = 0;
    u32 dono = 0;
    SAFE_KREAD(&cred, &task->cred);
    if (cred) SAFE_KREAD(&ns, &cred->user_ns);
    if (ns) SAFE_KREAD(&nivel, &ns->level);
    if (nivel <= 0) return uid;
    SI_SOBE_4_ESPACOS SI_SOBE_4_ESPACOS
    if (nivel > 1) return SI_DONO_NO_FUNDO;
    SAFE_KREAD(&dono, &ns->owner.val);
    return dono ? dono : uid;
}

static __always_inline u32 si_limite_por_segundo(int classe) {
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
static __always_inline int si_cabe_ate(u64 chave, u32 limite, u64 corte) {
    u64 agora = bpf_ktime_get_ns();
    struct si_cota_t *c = si_cota.lookup(&chave);
    if (!c) {
        struct si_cota_t nova = {};
        nova.inicio = agora;
        nova.usados = 1;
        si_cota.insert(&chave, &nova);
        return 1;
    }
    if (agora - c->inicio >= 1000000000ULL) {
        c->inicio = agora;
        c->usados = 0;
    }
    if (c->usados >= limite) {
        if (corte != chave) {
            c = si_cota.lookup(&corte);
            if (!c) {
                struct si_cota_t dele = {};
                dele.inicio = agora;
                dele.cortados = 1;
                si_cota.insert(&corte, &dele);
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
static __always_inline int si_cabe_do(int classe, u32 dono) {
    u64 chave = ((u64)classe << 32) | dono;
    return !dono || si_cabe_ate(chave, si_limite_por_segundo(classe), chave);
}

static __always_inline int si_cabe(int classe) {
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

// include/uapi/linux/ptrace.h; and the prio of the process_vm_writev event.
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
        // Root without privilege before and without a setuid program is what an exploit leaves:
        // no quota can hide it (F-800).
        if ((data->new_uid && data->new_euid && !(data->marcas & SI_M_ROOT_PARCIAL)) ||
            (data->marcas & SI_M_PRIVILEGIADO)) return SI_COTA_TROCA;
        return (data->marcas & SI_M_PROG_SETUID) ? SI_COTA_SETUID : SI_SEM_COTA;
    case 'M': case 'K':
        return (data->marcas & SI_M_ACEITO) ? SI_SEM_COTA : SI_COTA_RARA;
    case 'P':
        // The request that takes another process, or writes in it, apart from the ones that a
        // debugger repeats afterwards: a loop of those does not hide it (F-805).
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
    int tipo = conta & 31;
    u64 agora = bpf_ktime_get_ns();
    struct si_cota_t *c = si_raros_de_root.lookup(&tipo);
    if (!c) return 1;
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

/** si_envia() - The only way out of an event: quota of the user, and the channel. */
static __always_inline void si_envia(void *ctx, struct event_data_t *data) {
    int classe = si_classe(data);
    int raro = si_raro(data);
    if (classe != SI_SEM_COTA) {
        int conta = si_conta_de_root(data, raro);
        u32 dono = 0;
        // The user pays first for what is not root by itself.
        if (conta < 0 || conta == SI_CONTA_PROG_SETUID) {
            dono = classe == SI_COTA_DESCARTE ? SI_COTA_DO_HOST : si_dono();
            if (!si_cabe_do(classe, dono)) return;
        }
        if (conta >= 0 && (!raro || !si_cabe_no_raro(conta))) {
            // The users share a limit apart from the one of root, and each one answers for its cuts.
            u64 corte = ((u64)classe << 32) | dono;
            if (!si_cabe_ate(dono ? ((u64)classe << 32) | SI_COTA_DO_HOST : corte, SI_ROOT_NO_COMUM, corte)) return;
            raro = 0;
        }
    } else if (data->type_id == 'S' && (data->marcas & SI_M_CAP_SETUID) && !si_cabe_no_raro(SI_CONTA_CAPACIDADE)) {
        raro = 0;       // repeated at will by who holds CAP_SETUID: changes channel, and is never cut
    }
    if (raro) events_raros.perf_submit(ctx, data, sizeof(*data));
    else if (!data->uid && (data->type_id == 'E' || data->type_id == 'X'))
        events_de_root.perf_submit(ctx, data, sizeof(*data));
    else events.perf_submit(ctx, data, sizeof(*data));
}

// PID and start of the current process, the key of its measures.
static __always_inline u64 si_chave_do_processo(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    return ((si_inicio_do_processo(task) / 10000000ULL) << 32) | pid;
}

static __always_inline struct si_lugar_t *si_lugar(u32 mapa, u32 dono) {
    u64 chave = ((u64)mapa << 32) | dono;
    struct si_lugar_t *l = si_lugares.lookup(&chave);
    if (!l) {
        struct si_lugar_t novo = {};
        si_lugares.insert(&chave, &novo);
        l = si_lugares.lookup(&chave);
    }
    return l;
}

static __always_inline void si_conta_cheio(void) {
    int zero = 0;
    u64 *n = si_sem_lugar.lookup(&zero);
    if (n) __sync_fetch_and_add(n, 1);
}

// Takes a place of the map for the user; without one, the measure is counted as lost.
static __always_inline int si_tem_lugar(u32 mapa, u32 dono) {
    if (!dono) return 1;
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

static __always_inline void si_solta_lugar(u32 mapa, u32 dono) {
    if (!dono) return;
    u64 chave = ((u64)mapa << 32) | dono;
    struct si_lugar_t *l = si_lugares.lookup(&chave);
    if (l && l->usados > 0) __sync_fetch_and_add(&l->usados, -1);
    chave = ((u64)mapa << 32) | SI_COMUNS;
    l = si_lugares.lookup(&chave);
    if (l && l->usados > 0) __sync_fetch_and_add(&l->usados, -1);
}

#define SI_JA_EXISTE -17        // -EEXIST: another CPU put it there first

// Outcome of an insertion after si_tem_lugar(): the place goes back when it was not used.
static __always_inline void si_ocupou(int rc, u32 mapa, u32 dono) {
    if (!rc) return;
    si_solta_lugar(mapa, dono);
    if (rc != SI_JA_EXISTE) si_conta_cheio();
}

// Add to the counter of the current process in each network map. One function for each: BCC
// refuses the access to a map inside a macro or through a pointer.
static __always_inline void si_soma_enviados(u64 delta) {
    u64 chave = si_chave_do_processo(), zero = 0;
    u64 *val = net_bytes_sent.lookup(&chave);
    if (!val) {
        u32 dono = si_dono();
        if (!si_tem_lugar(SI_MAPA_ENVIADOS, dono)) return;
        si_ocupou(net_bytes_sent.insert(&chave, &zero), SI_MAPA_ENVIADOS, dono);
        val = net_bytes_sent.lookup(&chave);
    }
    if (val) __sync_fetch_and_add(val, delta);
}

static __always_inline void si_soma_recebidos(u64 delta) {
    u64 chave = si_chave_do_processo(), zero = 0;
    u64 *val = net_bytes_recv.lookup(&chave);
    if (!val) {
        u32 dono = si_dono();
        if (!si_tem_lugar(SI_MAPA_RECEBIDOS, dono)) return;
        si_ocupou(net_bytes_recv.insert(&chave, &zero), SI_MAPA_RECEBIDOS, dono);
        val = net_bytes_recv.lookup(&chave);
    }
    if (val) __sync_fetch_and_add(val, delta);
}

static __always_inline void si_soma_retrans(u64 delta) {
    u64 chave = si_chave_do_processo(), zero = 0;
    u64 *val = tcp_retrans_map.lookup(&chave);
    if (!val) {
        u32 dono = si_dono();
        if (!si_tem_lugar(SI_MAPA_RETRANS, dono)) return;
        si_ocupou(tcp_retrans_map.insert(&chave, &zero), SI_MAPA_RETRANS, dono);
        val = tcp_retrans_map.lookup(&chave);
    }
    if (val) __sync_fetch_and_add(val, delta);
}

static __always_inline void si_soma_descartes(u64 delta) {
    u64 chave = si_chave_do_processo(), zero = 0;
    u64 *val = tcp_drop_map.lookup(&chave);
    if (!val) {
        u32 dono = si_dono();
        if (!si_tem_lugar(SI_MAPA_DESCARTES, dono)) return;
        si_ocupou(tcp_drop_map.insert(&chave, &zero), SI_MAPA_DESCARTES, dono);
        val = tcp_drop_map.lookup(&chave);
    }
    if (val) __sync_fetch_and_add(val, delta);
}

/*
 * [F-890] Calls whose text was not in memory at the entry, by thread. A probe cannot wait for a
 * page, and a program chooses when its text is in one that is out of memory: the event of the entry
 * says that the text was not read, and the copy the kernel makes in the same call gives it. A call
 * refused before the copy leaves its entry here: a copy is only accepted when it came from the same
 * address, or has the text that is there now. The same code as in base_trace.bpf.c.
 */
struct si_texto_t {
    u64 onde;
    u64 valor;
    s32 prio;
    u32 tipo;
};
BPF_TABLE("lru_hash", u64, struct si_texto_t, si_sem_texto, 8192);
struct si_comparado_t {
    char texto[256];
};
BPF_PERCPU_ARRAY(compara_rascunho, struct si_comparado_t, 1);

static __always_inline void si_nao_lido(struct event_data_t *data, u64 onde) {
    u64 id = bpf_get_current_pid_tgid();
    struct si_texto_t t = {};
    t.onde = onde;
    t.valor = data->valor;
    t.prio = data->prio;
    t.tipo = data->type_id;
    data->marcas |= SI_M_NAO_LIDO;
    // Arguments of a module and of a kernel: no copy to wait for.
    if (data->type_id != 'M' && data->type_id != 'K') si_sem_texto.update(&id, &t);
}

// Text of the call, in filename; the other fields of the event come before it.
static __always_inline long si_le_texto(struct event_data_t *data, const void *onde) {
    long rc = SAFE_UREAD_STR(&data->filename, sizeof(data->filename), (void *)onde);
    if (rc < 0 && onde) si_nao_lido(data, (u64)onde);
    return rc;
}

static __always_inline int si_esperava(u32 tipo, struct si_texto_t *t) {
    u64 id = bpf_get_current_pid_tgid();
    struct si_texto_t *p = si_sem_texto.lookup(&id);
    if (!p || p->tipo != tipo) return 0;
    *t = *p;
    return 1;
}

// The text at onde, now in memory, is the one of copia (256 bytes, zeros after the end).
static __always_inline int si_mesmo_texto(const char *copia, u64 onde) {
    int zero = 0;
    struct si_comparado_t *c = compara_rascunho.lookup(&zero);
    if (!c) return 0;
    __builtin_memset(c, 0, sizeof(*c));
    if (SAFE_UREAD_STR(&c->texto, sizeof(c->texto), (void *)onde) < 0) return 0;
#pragma unroll
    for (int i = 0; i < 32; i++)
        if (((u64 *)c->texto)[i] != ((const u64 *)copia)[i]) return 0;
    return 1;
}

// The event of the entry again, for the text the kernel copied.
static __always_inline struct event_data_t *si_repete(struct si_texto_t *t) {
    u64 id = bpf_get_current_pid_tgid();
    si_sem_texto.delete(&id);
    struct event_data_t *data = si_evento_zerado();
    if (!data || populate_basic_info(data)) return NULL;
    data->type_id = t->tipo;
    data->prio = t->prio;
    data->valor = t->valor;
    data->marcas = SI_M_COPIADO;
    return data;
}

// Path of a call, in the copy of the kernel. The same program goes on the functions that receive it,
// all with it in the second argument: see NOMES_COPIADOS in backend.py. Newer kernels do not keep
// the address of the text in struct filename.
int si_kp_nome_copiado(struct pt_regs *ctx, int dfd, struct filename *nome) {
    u64 id = bpf_get_current_pid_tgid();
    struct si_texto_t *p = si_sem_texto.lookup(&id);
    if (!p || p->tipo == 'G' || p->tipo == 'L' || p->tipo == 'C') return 0;
    struct si_texto_t t = *p;
    u64 uptr = 0;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6,13,0)
    SAFE_KREAD_N(&uptr, sizeof(uptr), &nome->uptr);
    if (uptr != t.onde) return 0;           // another path: the source of a mount, or of another call
#endif
    const char *texto = NULL;
    SAFE_KREAD_N(&texto, sizeof(texto), &nome->name);
    struct event_data_t *data = si_repete(&t);
    if (!data) return 0;
    if (SAFE_KREAD_STR(&data->filename, sizeof(data->filename), texto) <= 0) return 0;
    if (uptr || si_mesmo_texto(data->filename, t.onde)) si_envia(ctx, data);
    else si_sem_texto.update(&id, &t);
    return 0;
}

// Name of a memfd: the kernel puts "memfd:" before it.
int si_kp_memfd_copiado(struct pt_regs *ctx, const char *nome) {
    struct si_texto_t t;
    char comeco[8] = {};
    if (!si_esperava('G', &t)) return 0;
    SAFE_KREAD_N(&comeco, 6, nome);
    if (comeco[0] != 'm' || comeco[4] != 'd' || comeco[5] != ':') return 0;
    struct event_data_t *data = si_repete(&t);
    if (!data) return 0;
    if (SAFE_KREAD_STR(&data->filename, sizeof(data->filename), nome + 6) > 0 &&
        si_mesmo_texto(data->filename, t.onde)) si_envia(ctx, data);
    return 0;
}

// One pointer of the argv: a 32-bit program keeps them with 4 bytes each.
static __always_inline int si_ponteiro_do_argv(const char __user *const __user *argv, int i,
                                               int curto, const char **saida) {
    u32 p32 = 0;
    if (!curto)
        return SAFE_UREAD_N(saida, sizeof(*saida), &argv[i]);
    int rc = SAFE_UREAD_N(&p32, sizeof(p32), (const u32 *)argv + i);
    *saida = (const char *)(unsigned long)p32;
    return rc;
}

// 1. EXECVE: a program is asked for. The kernel may refuse it: see si_pede_execucao.
static __always_inline int si_pede_execucao(struct pt_regs *ctx, int dirfd, int via_fd,
        const char __user *filename, const char __user *const __user *argv, int curto) {
    if (!si_pode_enviar('E')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;

    // [C-168] argv[1..4]: a short-lived command (base64 -d | sh, useradd)
    // arrived with only the binary name. Fixed, unrolled loop, for the
    // verifier; the join happens in user space (D-030).
    int zero = 0;
    struct args_event_t *ae = args_rascunho.lookup(&zero);
    if (!ae) return 0;
    ae->pid = data->pid;
    ae->uid = data->uid;
    ae->inicio = data->inicio;
    ae->quando = data->quando;
    ae->dirfd = dirfd;
    ae->via_fd = via_fd;
    ae->mais = 0;
    ae->falhas = 0;
    // [AUD-075] No large memset (__builtin_memset of this size needs
    // kernel 5.2 or newer): clearing the first byte of each slot is enough, because
    // Python reads each one up to the first zero.
    ae->filename[0] = 0;
#pragma unroll
    for (int i = 0; i < 4; i++)
        ae->args[i * SI_ARG] = 0;
    if (filename && SAFE_UREAD_STR(&ae->filename, sizeof(ae->filename), (void *)filename) < 0)
        ae->falhas |= SI_FALHA_CAMINHO;
    const char *arg = NULL;
#pragma unroll
    for (int i = 0; i < 4; i++) {
        arg = NULL;
        if (!argv) break;
        if (si_ponteiro_do_argv(argv, i + 1, curto, &arg)) {
            arg = NULL;
            ae->falhas |= SI_FALHA_VETOR;
            break;
        }
        if (!arg) break;
        if (SAFE_UREAD_STR(&ae->args[i * SI_ARG], SI_ARG, arg) < 0) ae->falhas |= 1 << i;
    }
    if (arg) {
        const char *seguinte = NULL;
        if (si_ponteiro_do_argv(argv, 5, curto, &seguinte)) ae->falhas |= SI_FALHA_VETOR;
        else ae->mais = seguinte ? 1 : 0;
    }
    if (!data->uid) args_de_root.perf_submit(ctx, ae, sizeof(*ae));
    else if (si_cabe(SI_COTA_PEDIDO)) args_events.perf_submit(ctx, ae, sizeof(*ae));
    return 0;
}

static __always_inline int si_c_execve(struct pt_regs *ctx, const char __user *filename,
        const char __user *const __user *argv, int curto) {
    return si_pede_execucao(ctx, 0, 0, filename, argv, curto);
}

// [F-889] argv[1..8] of the program the kernel has just put in memory. The kernel leaves, at
// start_stack, the number of arguments and then their pointers; the first one is arg_start, which
// also tells a program of 32 bits. The size of argv[0] does not matter.
static __always_inline void si_args_executados(void *ctx, struct event_data_t *data, int via) {
    int zero = 0;
    struct args_event_t *ae = args_rascunho.lookup(&zero);
    if (!ae) return;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct mm_struct *mm = NULL;
    u64 pilha = 0, primeiro = 0, p = 0;
    u32 p32 = 0, quantos = 0;
    int curto = 0;
    SAFE_KREAD(&mm, &task->mm);
    if (!mm) return;
    SAFE_KREAD_N(&pilha, sizeof(pilha), &mm->start_stack);
    SAFE_KREAD_N(&primeiro, sizeof(primeiro), &mm->arg_start);
    ae->pid = data->pid;
    ae->uid = data->uid;
    ae->inicio = data->inicio;
    ae->quando = data->quando;
    ae->dirfd = 0;
    ae->via_fd = via;
    ae->mais = 0;
    ae->falhas = 0;
#pragma unroll
    for (int i = 0; i < 4; i++) {
        ae->args[i * SI_ARG] = 0;
        ae->filename[i * SI_ARG] = 0;
    }
    const char __user *const __user *argv = NULL;
    if (SAFE_UREAD_N(&quantos, sizeof(quantos), (void *)pilha)) {
        ae->falhas = SI_FALHA_VETOR;
    } else if (!SAFE_UREAD_N(&p, sizeof(p), (void *)(pilha + 8)) && p == primeiro) {
        argv = (void *)(pilha + 8);
    } else if (!SAFE_UREAD_N(&p32, sizeof(p32), (void *)(pilha + 4)) && p32 == primeiro) {
        argv = (void *)(pilha + 4);
        curto = 1;
    } else if (quantos) {                   // 0: executed with no argument at all, not even the first
        ae->falhas = SI_FALHA_VETOR;
    }
    const char *arg = NULL;
#pragma unroll
    for (int i = 0; i < SI_ARGS_EXECUTADOS; i++) {
        arg = NULL;
        if (!argv) break;
        if (si_ponteiro_do_argv(argv, i + 1, curto, &arg)) {
            arg = NULL;
            ae->falhas |= SI_FALHA_VETOR;
            break;
        }
        if (!arg) break;
        char *para = i < 4 ? &ae->args[i * SI_ARG] : &ae->filename[(i - 4) * SI_ARG];
        if (SAFE_UREAD_STR(para, SI_ARG, arg) < 0) ae->falhas |= 1 << i;
    }
    if (arg) {
        const char *seguinte = NULL;
        if (si_ponteiro_do_argv(argv, SI_ARGS_EXECUTADOS + 1, curto, &seguinte)) ae->falhas |= SI_FALHA_VETOR;
        else ae->mais = seguinte ? 1 : 0;
    }
    if (!data->uid) args_de_root.perf_submit(ctx, ae, sizeof(*ae));
    else if (si_cabe(SI_COTA_LIDO)) args_events.perf_submit(ctx, ae, sizeof(*ae));
}

// [F-612] The program the kernel executed, with the path the kernel copied. It fires after
// the point of no return: a refused request, or one whose text another thread changed after
// the entry, does not become an execution. Raw, for the record of the execution (bprm), which
// says when an interpreter runs the file; the kernels before 4.17 do not have it.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
RAW_TRACEPOINT_PROBE(sched_process_exec) {
    if (!si_pode_enviar('E')) return 0;
    int zero = 0;
    struct event_data_t *data = exec_rascunho.lookup(&zero);
    if (!data) return 0;
    __builtin_memset(data, 0, sizeof(*data));
    if (populate_basic_info(data)) return 0;
    data->type_id = 'E';
    struct linux_binprm *bprm = (struct linux_binprm *)ctx->args[2];
    const char *arquivo = NULL, *interprete = NULL;
    SAFE_KREAD_N(&arquivo, sizeof(arquivo), &bprm->filename);
    SAFE_KREAD_N(&interprete, sizeof(interprete), &bprm->interp);
    SAFE_KREAD_STR(&data->filename, sizeof(data->filename), arquivo);
    si_envia(ctx, data);
    si_args_executados(ctx, data, interprete != arquivo ? SI_VIA_SCRIPT : SI_VIA_EXECUTADO);
    return 0;
}
#else
TRACEPOINT_PROBE(sched, sched_process_exec) {
    if (!si_pode_enviar('E')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'E';
    SAFE_KREAD_STR(&data->filename, sizeof(data->filename), (char *)args + (args->data_loc_filename & 0xffff));
    si_envia(args, data);
    si_args_executados(args, data, SI_VIA_TALVEZ_SCRIPT);
    return 0;
}
#endif

int syscall__execve(struct pt_regs *ctx, const char __user *filename,
        const char __user *const __user *argv) {
    return si_c_execve(ctx, filename, argv, 0);
}

// 2. OPENAT: File Opening
static __always_inline int si_c_openat(struct pt_regs *ctx, int dfd, const char __user *filename) {
    if (!si_pode_enviar('O')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;

    data->type_id = 'O';
    si_le_texto(data, filename);
    
    si_envia(ctx, data);
    return 0;
}

int syscall__openat(struct pt_regs *ctx, int dfd, const char __user *filename) {
    return si_c_openat(ctx, dfd, filename);
}

// ============================================================================
// PROBES: DISK I/O LATENCY (The "Hot" Metric)
// ============================================================================

static __always_inline void si_soma_io(u64 chave, u32 dono, long bytes, u64 latencia, int escrita) {
    if (bytes <= 0) return;
    struct io_soma_t *soma = io_soma.lookup(&chave);
    if (!soma) {
        struct io_soma_t zero = {};
        if (!si_tem_lugar(SI_MAPA_IO, dono)) return;
        si_ocupou(io_soma.insert(&chave, &zero), SI_MAPA_IO, dono);
        soma = io_soma.lookup(&chave);
        if (!soma) return;
    }
    if (escrita) __sync_fetch_and_add(&soma->gravados, (u64)bytes);
    else __sync_fetch_and_add(&soma->lidos, (u64)bytes);
    if (latencia > 0) {
        __sync_fetch_and_add(&soma->latencia_ns, latencia);
        __sync_fetch_and_add(&soma->operacoes, 1);
    }
}

// Start of an operation, per thread. Without a place only the latency is lost.
static __always_inline int si_inicio_de_io(char tipo) {
    u64 id = bpf_get_current_pid_tgid();
    if ((id >> 32) == FILTER_PID || !si_pode_enviar(tipo)) return 0;
    u64 ts = bpf_ktime_get_ns();
    int rc;
    if ((u32)bpf_get_current_uid_gid()) rc = io_start.update(&id, &ts);
    else rc = io_start_root.update(&id, &ts);
    if (rc) si_conta_cheio();
    return 0;
}

static __always_inline int si_fim_de_io(long ret, char tipo) {
    u64 id = bpf_get_current_pid_tgid();
    if ((id >> 32) == FILTER_PID) return 0;
    u64 latencia = 0;
    u64 *ts = io_start.lookup(&id);
    if (ts) {
        latencia = bpf_ktime_get_ns() - *ts;
        io_start.delete(&id);
    } else {
        ts = io_start_root.lookup(&id);
        if (ts) {
            latencia = bpf_ktime_get_ns() - *ts;
            io_start_root.delete(&id);
        }
    }
    // [AUD-073] Outside the window nothing is added. The start is deleted first, so no entry
    // is left from an operation that began in the window. [C-174] Sum in the map, no event.
    if (si_pode_enviar(tipo)) si_soma_io(si_chave_do_processo(), si_dono(), ret, latencia, tipo == 'W');
    return 0;
}

int si_kp_vfs_read(struct pt_regs *ctx) { return si_inicio_de_io('R'); }
int si_kr_vfs_read(struct pt_regs *ctx) { return si_fim_de_io(PT_REGS_RC(ctx), 'R'); }
int si_kp_vfs_write(struct pt_regs *ctx) { return si_inicio_de_io('W'); }
int si_kr_vfs_write(struct pt_regs *ctx) { return si_fim_de_io(PT_REGS_RC(ctx), 'W'); }

// ----------------------------------------------------------------------------
// [F-518] Reads and writes that do not go through vfs_read and vfs_write: vectors
// (readv, preadv, writev, pwritev), Linux AIO (io_submit) and io_uring. Same
// logic as the CO-RE object; see the comments there.
// ----------------------------------------------------------------------------
struct io_async_t {
    u64 ts;
    u64 chave;               // process that asked for it
    u32 dono;                // user whose place it takes
    u32 escrita;
};
BPF_HASH(io_async, u64, struct io_async_t, SI_POSICOES);

int si_kp_vfs_readv(struct pt_regs *ctx) { return si_inicio_de_io('R'); }
int si_kr_vfs_readv(struct pt_regs *ctx) { return si_fim_de_io(PT_REGS_RC(ctx), 'R'); }
int si_kp_vfs_writev(struct pt_regs *ctx) { return si_inicio_de_io('W'); }
int si_kr_vfs_writev(struct pt_regs *ctx) { return si_fim_de_io(PT_REGS_RC(ctx), 'W'); }

static __always_inline int si_inicio_async(u64 pedido, int escrita, int repeticao) {
    if ((bpf_get_current_pid_tgid() >> 32) == FILTER_PID || !si_pode_enviar(escrita ? 'W' : 'R')) return 0;
    struct io_async_t *antes = io_async.lookup(&pedido);
    if (antes) {
        if (repeticao) return 0;                     // keeps the first timestamp
        // The address was used again: the end of the operation before it was not seen.
        u32 dele = antes->dono;
        if (!io_async.delete(&pedido)) si_solta_lugar(SI_MAPA_ASYNC, dele);
    }
    struct io_async_t v = {};
    v.ts = bpf_ktime_get_ns();
    v.chave = si_chave_do_processo();
    v.dono = si_dono();
    v.escrita = escrita;
    if (!si_tem_lugar(SI_MAPA_ASYNC, v.dono)) return 0;
    si_ocupou(io_async.insert(&pedido, &v), SI_MAPA_ASYNC, v.dono);
    return 0;
}

static __always_inline int si_fim_async(u64 pedido, long res) {
    struct io_async_t *v = io_async.lookup(&pedido);
    if (!v) return 0;
    struct io_async_t c = *v;
    if (!io_async.delete(&pedido)) si_solta_lugar(SI_MAPA_ASYNC, c.dono);
    if (si_pode_enviar(c.escrita ? 'W' : 'R'))
        si_soma_io(c.chave, c.dono, res, bpf_ktime_get_ns() - c.ts, c.escrita);
    return 0;
}

int si_kp_aio_read(struct pt_regs *ctx) { return si_inicio_async(PT_REGS_PARM1(ctx), 0, 0); }
int si_kp_aio_write(struct pt_regs *ctx) { return si_inicio_async(PT_REGS_PARM1(ctx), 1, 0); }
int si_kp_aio_complete_rw(struct pt_regs *ctx) {
    return si_fim_async(PT_REGS_PARM1(ctx), (long)PT_REGS_PARM2(ctx));
}
// The kiocb is the first member of the io_uring request: same address as the start.
int si_kp_io_complete_rw(struct pt_regs *ctx) {
    return si_fim_async(PT_REGS_PARM1(ctx), (long)PT_REGS_PARM2(ctx));
}
int si_kp_io_read(struct pt_regs *ctx) {
    return si_inicio_async(PT_REGS_PARM1(ctx), 0, (int)PT_REGS_PARM2(ctx) >= 0);
}
int si_kp_io_write(struct pt_regs *ctx) {
    return si_inicio_async(PT_REGS_PARM1(ctx), 1, (int)PT_REGS_PARM2(ctx) >= 0);
}

// Layout of io_uring:io_uring_complete since kernel 5.19. The agent confers it in
// the format file before attaching (src/probes/backend.py).
struct si_uring_fim {
    u64 comum;
    void *anel;
    void *req;
    u64 user_data;
    int res;
};
int si_tp_io_uring_complete(struct si_uring_fim *ctx) {
    return si_fim_async((u64)ctx->req, ctx->res);
}

// ============================================================================
// PROBES: NETWORK BUFFER & TRAFFIC (Driver Level)
// ============================================================================

// 1. TCP Connect (New Connections)
int si_kp_tcp_v4_connect(struct pt_regs *ctx, struct sock *sk) {
    if (!si_pode_enviar('N')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;

    data->type_id = 'N';
    data->ip_ver = 4;
    struct sockaddr_in *daddr = (struct sockaddr_in *)PT_REGS_PARM2(ctx);

    // [PATCH] Using SAFE_KREAD for Kernel 6.x compatibility
    SAFE_KREAD_N(&data->daddr, sizeof(data->daddr), &daddr->sin_addr.s_addr);
    SAFE_KREAD_N(&data->dport, sizeof(data->dport), &daddr->sin_port);

    // Get Source Info from Socket
    data->saddr = sk->__sk_common.skc_rcv_saddr;
    data->sport = sk->__sk_common.skc_num;

    si_envia(ctx, data);
    return 0;
}

// 1b. TCP Connect over IPv6.
//
// Without this probe, EVERY IPv6 connection is invisible to the tool: the host could
// talk to any v6 destination and the process tree recorded no connection
// at all. It is not a coverage detail, it is a whole blind spot, and on a modern
// network v6 is usually the preferred path when it exists.
//
// The mirror of v4: the destination comes from the sockaddr passed to the call, and
// the source port from the socket itself.
int si_kp_tcp_v6_connect(struct pt_regs *ctx, struct sock *sk) {
    if (!si_pode_enviar('N')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;

    data->type_id = 'N';
    data->ip_ver = 6;

    struct sockaddr_in6 *daddr = (struct sockaddr_in6 *)PT_REGS_PARM2(ctx);

    // 16 bytes with an explicit size: here the macro that infers sizeof from the pointer
    // would read 8 and the address would arrive halved, silently.
    SAFE_KREAD_N(&data->daddr6, sizeof(data->daddr6),
                 &daddr->sin6_addr.in6_u.u6_addr8);
    SAFE_KREAD_N(&data->dport, sizeof(data->dport), &daddr->sin6_port);

    data->sport = sk->__sk_common.skc_num;

    si_envia(ctx, data);
    return 0;
}

// ============================================================================
// PROBES: LIFECYCLE, CREDENTIALS, KERNEL MODULE AND LISTENING
// ============================================================================

// Process exit.
//
// Without this the agent only finds out a process vanished by comparing two captures,
// and never knows WHEN it ended. It is what was missing for the process.end
// event to exist and, with it, for the timeline to have more than births.
//
// The tracepoint fires at the end of EVERY thread, and the event speaks for the
// process: until 2026-12-29 a live process whose secondary thread ended was
// reported as ended. The kernel takes the thread out of signal->live before this
// point, so zero here is the last one of the group.
TRACEPOINT_PROBE(sched, sched_process_exit) {
    struct task_struct *tarefa = (struct task_struct *)bpf_get_current_task();
    struct task_struct *lider = NULL;
    struct signal_struct *grupo = NULL;
    int vivas = 0;
    u32 marcas = 0;
    SAFE_KREAD_N(&grupo, sizeof(grupo), &tarefa->signal);
    if (!grupo) return 0;
    SAFE_KREAD_N(&vivas, sizeof(vivas), &grupo->live.counter);
    if (vivas != 0) return 0;

    if (!si_pode_enviar('X')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;

    data->type_id = 'X';

    // The main thread may have ended before: the code of the process is then the
    // one it left, as wait() returns, unless the whole group was asked to end.
    SAFE_KREAD_N(&lider, sizeof(lider), &tarefa->group_leader);
    SAFE_KREAD_N(&marcas, sizeof(marcas), &grupo->flags);
    if (!lider || (marcas & SIGNAL_GROUP_EXIT)) lider = tarefa;
    SAFE_KREAD_N(&data->exit_code, sizeof(data->exit_code), &lider->exit_code);

    si_envia(args, data);
    return 0;
}

// Credential change.
//
// ONE probe on commit_creds covers the whole CLASS, because every credential
// change in the kernel goes through here: setuid, setresuid, capset, and also the
// credential forged by a kernel exploit. Three syscall probes would cover
// only the changes requested through the normal paths, which are exactly the ones an
// exploit does NOT use; record AM-001 describes a path whose final step is
// exactly a call to commit_creds with a fabricated credential.
//
// Here only the pair is COLLECTED (credential that came in, credential that came out).
// Judging whether there was an escalation is the rule's job, which needs the loginuid
// and the tree so it does not flag every legitimate sudo.
//
// Only when the uid or the effective uid changes, or when the saved uid or the uid of the files (setfsuid) of a
// common user becomes 0: the kernel also comes here for groups, capabilities and keyrings. For a setuid program, the
// program in execution is already the new one at this point.
int si_kp_commit_creds(struct pt_regs *ctx, struct cred *new_cred) {
    if (!si_pode_enviar('S')) return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    const struct cred *antes = NULL;
    u32 uid = 0, euid = 0, uid_antes = 0, euid_antes = 0, suid = 0, suid_antes = 0, fsuid = 0, fsuid_antes = 0;
    SAFE_KREAD(&antes, &task->cred);
    if (!antes) return 0;
    SAFE_KREAD(&uid, &new_cred->uid.val);
    SAFE_KREAD(&euid, &new_cred->euid.val);
    SAFE_KREAD(&uid_antes, &antes->uid.val);
    SAFE_KREAD(&euid_antes, &antes->euid.val);
    SAFE_KREAD(&suid_antes, &antes->suid.val);
    SAFE_KREAD(&suid, &new_cred->suid.val);
    SAFE_KREAD(&fsuid, &new_cred->fsuid.val);
    SAFE_KREAD(&fsuid_antes, &antes->fsuid.val);
    int privilegiado = !uid_antes || !euid_antes || !suid_antes;
    int salvo_root = !privilegiado && uid && euid && !suid;
    int arquivos_root = !privilegiado && uid && euid && suid && !fsuid && fsuid_antes;
    if (uid == uid_antes && euid == euid_antes && !salvo_root && !arquivos_root) return 0;

    if (!si_pode_enviar('S')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;

    data->type_id = 'S';
    data->new_uid = uid;
    data->new_euid = euid;
    if (privilegiado) data->marcas |= SI_M_PRIVILEGIADO;
    if (salvo_root) data->marcas |= SI_M_SALVO_ROOT;
    if (arquivos_root) data->marcas |= SI_M_ARQUIVOS_ROOT;
    if (si_tem_permissao(antes, SI_CAP_SETUID)) data->marcas |= SI_M_CAP_SETUID;
    si_marca_programa(data, task);

    si_envia(ctx, data);
    return 0;
}

// Kernel module load: the classic rootkit path.
//
// Before this probe the tool saw none. The persistence collector reads the autoload
// configuration on disk, which shows what was CONFIGURED to load, never what
// is being loaded now. A module inserted by hand leaves no trace
// on that path.
static __always_inline int si_c_init_module(struct pt_regs *ctx) {
    if (!si_pode_enviar('M')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'M';
    si_marca_carga(data, SI_CAP_SYS_MODULE);
    si_envia(ctx, data);
    return 0;
}

int syscall__init_module(struct pt_regs *ctx) {
    return si_c_init_module(ctx);
}

static __always_inline int si_c_finit_module(struct pt_regs *ctx, int fd,
        const char __user *args_u) {
    if (!si_pode_enviar('M')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'M';
    si_marca_carga(data, SI_CAP_SYS_MODULE);
    // The module name is not in the argument; what exists is the file
    // descriptor. The parameters are kept, since they usually identify the load.
    si_le_texto(data, args_u);
    si_envia(ctx, data);
    return 0;
}

int syscall__finit_module(struct pt_regs *ctx, int fd, const char __user *args_u) {
    return si_c_finit_module(ctx, fd, args_u);
}

// [F-797] A module the kernel ACCEPTED, after the signature check and before its code runs:
// a module that takes itself out of /proc/modules as it starts has already been seen here,
// with its name and with what the kernel says of its origin (taints).
TRACEPOINT_PROBE(module, module_load) {
    if (!si_pode_enviar('M')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'M';
    si_marca_carga(data, SI_CAP_SYS_MODULE);
    data->marcas |= SI_M_ACEITO;
    data->valor = args->taints;
    SAFE_KREAD_STR(&data->filename, 64, (char *)args + (args->data_loc_name & 0xffff));
    si_envia(args, data);
    return 0;
}

// bind(): the moment a socket starts listening.
//
// A backdoor that opens a port was completely invisible: there is an OUTGOING
// connection probe (tcp_connect) and no INCOMING one. The family and the port
// are kept; judging "should this port exist?" belongs to the rule, not here.
static __always_inline long si_le(void *para, u32 n, const void *de, int do_kernel) {
    return do_kernel ? SAFE_KREAD_N(para, n, de) : SAFE_UREAD_N(para, n, de);
}

// Family, port and address given to bind(); not 0 when some part was not read.
static __always_inline long si_endereco(struct event_data_t *data, struct sockaddr *endereco, int do_kernel) {
    u16 familia = 0;
    long rc = si_le(&familia, sizeof(familia), &endereco->sa_family, do_kernel);
    data->ip_ver = 0;                     // unix socket and others: no port
    if (familia == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)endereco;
        data->ip_ver = 4;
        rc |= si_le(&data->dport, sizeof(data->dport), &v4->sin_port, do_kernel);
        rc |= si_le(&data->daddr, sizeof(data->daddr), &v4->sin_addr.s_addr, do_kernel);
    } else if (familia == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)endereco;
        data->ip_ver = 6;
        rc |= si_le(&data->dport, sizeof(data->dport), &v6->sin6_port, do_kernel);
        rc |= si_le(&data->daddr6, sizeof(data->daddr6), &v6->sin6_addr.in6_u.u6_addr8, do_kernel);
    }
    return rc;
}

static __always_inline int si_c_bind(struct pt_regs *ctx, int fd, struct sockaddr *endereco) {
    if (!si_pode_enviar('L')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'L';
    if (si_endereco(data, endereco, 0) && endereco) si_nao_lido(data, (u64)endereco);
    si_envia(ctx, data);
    return 0;
}

// Address of a bind that was not in memory, from the copy of the kernel.
int si_kp_bind_copiado(struct pt_regs *ctx, void *socket, struct sockaddr *endereco) {
    struct si_texto_t t;
    u64 copia = 0, agora = 0;
    if (!si_esperava('L', &t)) return 0;
    struct event_data_t *data = si_repete(&t);
    if (!data) return 0;
    SAFE_KREAD_N(&copia, sizeof(copia), endereco);
    if (SAFE_UREAD_N(&agora, sizeof(agora), (void *)t.onde) || agora != copia) return 0;
    if (!si_endereco(data, endereco, 1)) si_envia(ctx, data);
    return 0;
}

int syscall__bind(struct pt_regs *ctx, int fd, struct sockaddr *endereco) {
    return si_c_bind(ctx, fd, endereco);
}

// ACCEPTED connection. The pair of bind: bind says a port was opened, accept says
// someone came in. Without this a malicious listener looks harmless until used.
int si_kr_inet_csk_accept(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_RC(ctx);
    if (!sk) return 0;
    if (!si_pode_enviar('A')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'A';
    // The family decides the address: until 2026-11-23 every accept came out as IPv4,
    // and an accepted v6 connection arrived with address 0.0.0.0 (C-176).
    u16 familia = sk->__sk_common.skc_family;
#if IS_ENABLED(CONFIG_IPV6)
    // skc_v6_daddr only exists with IPv6 in the kernel; without the guard the probe
    // did not compile on a kernel without IPv6 (AUD-056).
    if (familia == AF_INET6) {
        data->ip_ver = 6;
        SAFE_KREAD_N(&data->daddr6, sizeof(data->daddr6),
                     &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr8);
    } else
#endif
    {
        data->ip_ver = 4;
        data->daddr = sk->__sk_common.skc_daddr;
        data->saddr = sk->__sk_common.skc_rcv_saddr;
    }
    data->sport = sk->__sk_common.skc_num;
    // The client can give up before the server
    // accepts: the kernel has cleared skc_num by then, and inet_sport stays (F-804).
    if (!data->sport) {
        u16 porta = 0;
        SAFE_KREAD_N(&porta, sizeof(porta), &((struct inet_sock *)sk)->inet_sport);
        data->sport = ntohs(porta);
    }
    si_envia(ctx, data);
    return 0;
}

// [F-815] Target of ptrace() and process_vm_*(), by its number in the host. The caller names it by
// the number of its own PID namespace: PID 2 of a container is another process in the host. The
// kernel finds it in the tree of numbers of that namespace, and so does this walk: four levels of
// 64 cover every PID. The result is only used when the target says that it has, in that namespace,
// the number asked for; without it, the mark says of which namespace the number is.
static __always_inline void si_alvo(struct event_data_t *data, u32 numero) {
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct pid *meu = NULL;
    u32 nivel = 0;
    data->inspector_pid = numero;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,19,0)
    SAFE_KREAD(&meu, &t->thread_pid);
#else
    SAFE_KREAD(&meu, &t->pids[PIDTYPE_PID].pid);
#endif
    if (!meu) return;
    SAFE_KREAD(&nivel, &meu->level);
    if (!numero || !nivel || nivel > 32) return;
    data->valor = numero;
    data->marcas |= SI_M_PID_DE_FORA;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,2,0)
    u64 lugar = offsetof(struct pid, numbers) + (u64)nivel * sizeof(struct upid);
    struct pid_namespace *ns = NULL;
    void *item = NULL;
    SAFE_KREAD_N(&ns, sizeof(ns), (void *)meu + lugar + offsetof(struct upid, ns));
    if (!ns) return;
    SAFE_KREAD_N(&item, sizeof(item), &ns->idr.idr_rt.xa_head);
    #pragma unroll
    for (int i = 0; i < 4; i++) {
        if (((u64)item & 3) != 2 || (u64)item <= 4096) break;       // xa_is_node()
        void *no = item - 2;
        u8 desloca = 0;
        SAFE_KREAD_N(&desloca, sizeof(desloca), no + offsetof(struct xa_node, shift));
        if (desloca > 24 || (!i && (numero >> desloca) > 63)) return;
        u64 posicao = offsetof(struct xa_node, slots) + ((numero >> desloca) & 63) * sizeof(void *);
        item = NULL;
        SAFE_KREAD_N(&item, sizeof(item), no + posicao);
    }
    if (!item || ((u64)item & 3)) return;
    int la = 0, aqui = 0;
    SAFE_KREAD_N(&la, sizeof(la), item + lugar + offsetof(struct upid, nr));
    SAFE_KREAD_N(&aqui, sizeof(aqui), item + offsetof(struct pid, numbers) + offsetof(struct upid, nr));
    if (la == (int)numero && aqui > 0) {
        data->inspector_pid = aqui;
        data->marcas &= ~SI_M_PID_DE_FORA;
    }
#endif
}

// ptrace: injection into and reading of another process's memory. A process reading
// another one's memory is legitimate in a debugger and hardly anything else; on a
// server it is one of the most direct signs of credential theft and code injection.
static __always_inline int si_c_ptrace(struct pt_regs *ctx, long request, long pid_alvo) {
    if (!si_pode_enviar('P')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'P';
    si_alvo(data, (u32)pid_alvo);          // whoever is being read
    data->prio = (int)request;             // operacao pedida
    si_envia(ctx, data);
    return 0;
}

int syscall__ptrace(struct pt_regs *ctx, long request, long pid_alvo) {
    return si_c_ptrace(ctx, request, pid_alvo);
}

static __always_inline int si_c_process_vm_readv(struct pt_regs *ctx, long pid_alvo) {
    if (!si_pode_enviar('P')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'P';
    si_alvo(data, (u32)pid_alvo);
    data->prio = -1;                       // marks the alternative ptrace path
    si_envia(ctx, data);
    return 0;
}

int syscall__process_vm_readv(struct pt_regs *ctx, long pid_alvo) {
    return si_c_process_vm_readv(ctx, pid_alvo);
}

// memfd_create: a file that exists only in memory, never touching disk. It is the
// basis of fileless execution, and the disk collector by definition cannot reach it.
static __always_inline int si_c_memfd_create(struct pt_regs *ctx, const char __user *nome) {
    if (!si_pode_enviar('G')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'G';
    si_le_texto(data, nome);
    si_envia(ctx, data);
    return 0;
}

int syscall__memfd_create(struct pt_regs *ctx, const char __user *nome) {
    return si_c_memfd_create(ctx, nome);
}

// mprotect granting execution to writable memory. It is the exact moment a
// shellcode becomes executable; the /proc collector only sees the RESULT, and later.
#ifndef PROT_EXEC
#define PROT_EXEC 0x4
#endif
#ifndef PROT_WRITE
#define PROT_WRITE 0x2
#endif
static __always_inline int si_c_mprotect(struct pt_regs *ctx, unsigned long inicio,
        size_t tamanho, unsigned long prot) {
    if (!(prot & PROT_EXEC)) return 0;     // only matters when it becomes executable
    if (!si_pode_enviar('Z')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'Z';
    data->valor = (u64)tamanho;             // [F-211] tamanho da regiao
    data->prio = (int)prot;
    si_envia(ctx, data);
    return 0;
}

int syscall__mprotect(struct pt_regs *ctx, unsigned long inicio, size_t tamanho,
        unsigned long prot) {
    return si_c_mprotect(ctx, inicio, tamanho, prot);
}

// [F-816] pkey_mprotect: the same effect, with a protection key or without one.
int syscall__pkey_mprotect(struct pt_regs *ctx, unsigned long inicio, size_t tamanho,
        unsigned long prot) {
    return si_c_mprotect(ctx, inicio, tamanho, prot);
}

// bpf(): eBPF-based rootkit. The tool uses eBPF; an attacker can too.
// Not recording this would blind exactly the mechanism the tool stands on.
static __always_inline int si_c_bpf(struct pt_regs *ctx, int cmd) {
    if (!si_pode_enviar('B')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'B';
    data->prio = cmd;
    si_envia(ctx, data);
    return 0;
}

int syscall__bpf(struct pt_regs *ctx, int cmd) {
    return si_c_bpf(ctx, cmd);
}

// Delete and rename: anti-forensics. A log removed in the middle of an incident is
// the incident itself. The diff between captures sees the file vanish, but not WHO.
// [F-202, F-700] Name, folders and device of the dentry; see SI_NOME. The walk ends at the
// root of the host, which can be a folder inside the file system: on a btrfs with snapshots
// it is four folders down, and they took the room of the ones of the file.
static __always_inline void si_nome_do_dentry(struct dentry *de,
                                              struct event_data_t *data) {
    if (!de) return;
    struct qstr nome = {};
    SAFE_KREAD(&nome, &de->d_name);
    if (nome.name) SAFE_KREAD_STR(&data->filename[0], SI_NOME, nome.name);
    struct super_block *sb = NULL;
    SAFE_KREAD(&sb, &de->d_sb);
    dev_t dev = 0;
    if (sb) SAFE_KREAD(&dev, &sb->s_dev);
    data->valor = dev;
    int zero = 0;
    u64 *raiz = si_raiz.lookup(&zero);
    int completo = 0;
#pragma unroll
    for (int i = 0; i <= SI_PAIS; i++) {
        struct dentry *acima = NULL, *mais = NULL;
        SAFE_KREAD(&acima, &de->d_parent);
        if (!acima || acima == de) break;
        de = acima;
        if (raiz && *raiz == (u64)de) {
            data->proto = SI_FD_PATH | SI_FD_PATH_HOST;
            return;
        }
        // The root of the file system is its own parent, and has no name to show.
        SAFE_KREAD(&mais, &de->d_parent);
        if (mais == de) {
            completo = 1;
            break;
        }
        if (i == SI_PAIS) break;
        SAFE_KREAD(&nome, &de->d_name);
        if (nome.name)
            SAFE_KREAD_STR(&data->filename[SI_NOME + i * SI_FD_SEG_LEN], SI_FD_SEG_LEN, nome.name);
    }
    data->proto = SI_FD_PATH | (completo ? 0 : SI_FD_PATH_CUT);
}

int si_kp_vfs_unlink(struct pt_regs *ctx) {
    if (!si_pode_enviar('U')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'U';
    data->prio = 0;                         // 0 = deleted
    // [F-207] Position of the dentry: before 5.12 vfs_unlink(dir, dentry, ...);
    // from 5.12 on the mount namespace/idmap became the 1st argument.
    // Measured on 6.4 of .161; the layout before 5.12 was not measured.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,12,0)
    si_nome_do_dentry((struct dentry *)PT_REGS_PARM3(ctx), data);
#else
    si_nome_do_dentry((struct dentry *)PT_REGS_PARM2(ctx), data);
#endif
    si_envia(ctx, data);
    return 0;
}

int si_kp_vfs_rename(struct pt_regs *ctx) {
    if (!si_pode_enviar('U')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'U';
    data->prio = 1;                         // 1 = renamed
    // From 5.12 on vfs_rename(struct renamedata *); before, the source dentry
    // was the 2nd argument (F-207, old layout not measured).
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,12,0)
    struct renamedata *rd = (struct renamedata *)PT_REGS_PARM1(ctx);
    struct dentry *origem = NULL;
    SAFE_KREAD(&origem, &rd->old_dentry);
    si_nome_do_dentry(origem, data);
#else
    si_nome_do_dentry((struct dentry *)PT_REGS_PARM2(ctx), data);
#endif
    si_envia(ctx, data);
    return 0;
}

// Namespace switch: container escape. setns joins another namespace, unshare
// creates a new one. Both show up in escapes and in userns exploits, like the
// one in record AM-001.
static __always_inline int si_c_setns(struct pt_regs *ctx, int fd, int tipo_ns) {
    if (!si_pode_enviar('C')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'C';
    data->prio = tipo_ns;
    si_envia(ctx, data);
    return 0;
}

int syscall__setns(struct pt_regs *ctx, int fd, int tipo_ns) {
    return si_c_setns(ctx, fd, tipo_ns);
}

static __always_inline int si_c_unshare(struct pt_regs *ctx, unsigned long flags) {
    if (!si_pode_enviar('C')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'C';
    data->prio = (int)flags;
    si_envia(ctx, data);
    return 0;
}

int syscall__unshare(struct pt_regs *ctx, unsigned long flags) {
    return si_c_unshare(ctx, flags);
}

// [F-816] A child created in new namespaces, by clone and clone3. CLONE_NEWNS, CGROUP, UTS, IPC,
// USER, PID and NET; CLONE_NEWTIME is only of clone3: in clone, its bit is of the signal sent at
// the end of the child. Every other process and thread creation stops at the flags.
#define SI_CLONE_NOVOS   0x7e020000ULL
#define SI_CLONE_NEWTIME 0x00000080ULL
static __always_inline int si_filho_isolado(struct pt_regs *ctx, u64 flags) {
    if (!si_pode_enviar('C')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'C';
    data->prio = (int)flags;
    data->valor = flags;
    si_envia(ctx, data);
    return 0;
}

static __always_inline int si_c_clone(struct pt_regs *ctx, u64 flags) {
    if (!(flags & SI_CLONE_NOVOS)) return 0;
    return si_filho_isolado(ctx, flags);
}

static __always_inline int si_c_clone3(struct pt_regs *ctx, const void __user *args) {
    u64 flags = 0;
    if (SAFE_UREAD_N(&flags, sizeof(flags), args)) {
        if (!args || !si_pode_enviar('C')) return 0;
        struct event_data_t *data = si_evento_zerado();
        if (!data || populate_basic_info(data)) return 0;
        data->type_id = 'C';
        data->prio = 0;
        si_nao_lido(data, (u64)args);
        si_envia(ctx, data);
        return 0;
    }
    if (!(flags & (SI_CLONE_NOVOS | SI_CLONE_NEWTIME))) return 0;
    return si_filho_isolado(ctx, flags);
}

// Flags of a clone3 that were not in memory, first field of the copy of the kernel; valor=0 when it
// asks for no namespace.
int si_kp_clone_copiado(struct pt_regs *ctx, void *args) {
    struct si_texto_t t;
    u64 flags = 0, agora = 0;
    if (!si_esperava('C', &t)) return 0;
    struct event_data_t *data = si_repete(&t);
    if (!data) return 0;
    SAFE_KREAD_N(&flags, sizeof(flags), args);
    if (SAFE_UREAD_N(&agora, sizeof(agora), (void *)t.onde) || agora != flags) return 0;
    data->valor = flags & (SI_CLONE_NOVOS | SI_CLONE_NEWTIME);
    data->prio = (int)data->valor;
    si_envia(ctx, data);
    return 0;
}

int syscall__clone(struct pt_regs *ctx, unsigned long primeiro, unsigned long segundo) {
#ifdef CONFIG_CLONE_BACKWARDS2
    return si_c_clone(ctx, segundo);
#else
    return si_c_clone(ctx, primeiro);
#endif
}

int syscall__clone3(struct pt_regs *ctx, const void __user *args) {
    return si_c_clone3(ctx, args);
}

// kexec_load: replaces the kernel that will be loaded. It is persistence below
// everything the tool observes, and it survives the reboot the operator would use as a cure.
static __always_inline int si_c_kexec_load(struct pt_regs *ctx) {
    if (!si_pode_enviar('K')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'K';
    si_marca_carga(data, SI_CAP_SYS_BOOT);
    si_envia(ctx, data);
    return 0;
}

int syscall__kexec_load(struct pt_regs *ctx) {
    return si_c_kexec_load(ctx);
}

// DNS query: the NAME of the destination, which is missing today.
//
// The tool sees the IP of every connection, and not the domain. Threat
// intelligence works by NAME: C2 lists match domains, not addresses. Without
// this, "connected to 185.x.x.x" matches nothing.
//
// A domain name is METADATA, the "with whom", not "what" was said: that is why
// it stays in scope even after D-029, which removed content capture.
//
// The program does NOT decode DNS. It copies a fixed-size piece of the datagram
// and hands it over; Python decodes the name. That is the D-030 rule: eBPF delivers
// bounded bytes, user space interprets them. Decoding here would require a loop
// over labels with compression inside the verifier, which is what made this item
// look like the hardest one on the list.
//
// The port sits at the same offset in sockaddr_in and sockaddr_in6.

// si_segmento_udp: size of each datagram when one call sends several (UDP_SEGMENT), or 0. It
// comes from the socket or from a control message of the call, already copied by the kernel.
// 0xffff: more control messages than the ones read here, so there may be one.
struct si_controle_t {
    u64 len;
    int nivel;
    int tipo;
};

static __always_inline u16 si_segmento_udp(struct sock *sk, struct msghdr *msg) {
    u16 parte = 0;
    #if LINUX_VERSION_CODE >= KERNEL_VERSION(4,18,0)
    SAFE_KREAD_N(&parte, sizeof(parte), &((struct udp_sock *)sk)->gso_size);
    #endif
    const char *c = NULL;
    u64 sobra = 0;
    SAFE_KREAD_N(&c, sizeof(c), &msg->msg_control);
    SAFE_KREAD_N(&sobra, sizeof(sobra), &msg->msg_controllen);
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        struct si_controle_t h = {};
        if (!c || sobra < sizeof(h) || SAFE_KREAD_N(&h, sizeof(h), c) || h.len < sizeof(h)) return parte;
        if (h.nivel == 17 && h.tipo == SI_UDP_SEGMENT) {
            SAFE_KREAD_N(&parte, sizeof(parte), c + sizeof(h));
            return parte;
        }
        u64 passo = (h.len + 7) & ~7ULL;
        if (passo >= sobra) return parte;
        c += passo;
        sobra -= passo;
    }
    return 0xffff;
}

static __always_inline int si_consulta_dns(struct pt_regs *ctx, struct sock *sk,
                                           struct msghdr *msg, size_t tamanho) {
    // Only name resolution traffic matters. The destination port lives in the socket
    // when it is connected, and in the msghdr address when it is not.
    u16 dport = 0;
    SAFE_KREAD_N(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    dport = ((dport >> 8) | (dport << 8));   // network order -> host order

    if (dport != 53) {
        struct sockaddr_in *destino = NULL;
        SAFE_KREAD_N(&destino, sizeof(destino), &msg->msg_name);
        if (!destino) return 0;
        u16 porta_msg = 0;
        SAFE_KREAD_N(&porta_msg, sizeof(porta_msg), &destino->sin_port);
        porta_msg = ((porta_msg >> 8) | (porta_msg << 8));
        if (porta_msg != 53) return 0;
    }

    int zero = 0;
    struct si_dns_area_t *area = dns_rascunho.lookup(&zero);
    if (!area) return 0;
    struct dns_event_t *dns = &area->ev;
    __builtin_memset(dns, 0, sizeof(*dns));
    dns->pid = bpf_get_current_pid_tgid() >> 32;
    if (dns->pid == FILTER_PID) return 0;
    dns->uid = bpf_get_current_uid_gid();
    dns->inicio = si_inicio_do_processo((struct task_struct *)bpf_get_current_task());
    bpf_get_current_comm(&dns->comm, sizeof(dns->comm));

    // Where the datagram bytes are.
    //
    // The field was renamed in the kernel (`iov` became `__iov` in 6.4), and what
    // is there depends on the TYPE of the iterator, which is a UNION:
    //
    //   ITER_UBUF  -> the pointer ALREADY IS the user buffer (single-segment send,
    //                 which is the case of every DNS query through sendto)
    //   ITER_IOVEC -> the pointer is an ARRAY, and the buffer is in the first element
    //
    // This is exactly where the first version failed silently: it always assumed
    // the array and dereferenced once more, reading garbage. The probe attached,
    // fired, and never delivered any name, which is indistinguishable from "no
    // query happened".
    //
    // The type could be read from `iter_type`, but the enum value CHANGES between
    // kernel versions (in this one, ITER_UBUF is 5). Instead of pinning a number that
    // ages, the result of the read itself is used as the discriminant: if reading
    // from the pointer as a user buffer works, it was ITER_UBUF. That holds in
    // any version, with no table to maintain.
    void *base = ponteiro_do_msg_iter(msg);

    // [2026-08-19] The read size now comes from the SEND, no longer fixed
    // at sizeof(payload). The previous version always read 96 bytes; a short
    // query ("a.com" is about 28 bytes) was only read by luck, because the rest of
    // the 96 fell in the same already-mapped page. When it does not, bpf_probe_read_user
    // fails the WHOLE read (there is no partial read) and the probe stops
    // delivering, which is indistinguishable from "no query happened", the same
    // outcome as the original defect of this probe. The mask exists because the
    // verifier only accepts a variable size with a proven bound.
    //
    // [F-814] The program chooses in how many buffers it sends: each one is read only up to its
    // own size. With the size of the whole send, what came after the first buffer in memory was
    // recorded as the name asked for.
    u64 quer = tamanho, no_buffer = tamanho, pos = 0;
    if (quer > sizeof(dns->payload) - 1) quer = sizeof(dns->payload) - 1;
    // MSG_MORE and UDP_CORK: these bytes go after the ones of another call, and are not a header.
    int pendente = 0;
    SAFE_KREAD_N(&pendente, sizeof(pendente), &((struct udp_sock *)sk)->pending);
    if (pendente) base = NULL;
    const struct iovec *proximo = (const struct iovec *)base;
    // USER read: the buffer belongs to the process, not to the kernel. Before
    // 6.0 there is only the array (SI_SO_VETOR), already copied by the kernel.
    u8 primeiro = 0;
    int vetor = 0;
    if (SI_SO_VETOR || SAFE_UREAD_N(&primeiro, sizeof(primeiro), base)) {
        vetor = 1;
        no_buffer = 0;
    }
    #pragma unroll
    for (int i = 0; i < SI_TLS_VOLTAS; i++) {
        if (!proximo || pos >= quer) break;
        if (vetor) {
            struct iovec v = {};
            if (SAFE_KREAD_N(&v, sizeof(v), proximo)) break;
            proximo++;
            base = v.iov_base;
            no_buffer = v.iov_len;
        }
        u64 n = quer - pos < no_buffer ? quer - pos : no_buffer;
        if (!n) continue;
        asm volatile("" : "+r"(pos));
        asm volatile("" : "+r"(n));
        pos &= sizeof(dns->payload) - 1;
        n &= sizeof(dns->payload) - 1;
        if (SAFE_UREAD_N((u8 *)dns->payload + pos, n, base)) break;
        pos += n;
    }
    dns->payload_len = (u16)pos;
    dns->incompleto = pos < quer;
    dns->segmento = si_segmento_udp(sk, msg);
    dns->total = tamanho > 0xffff ? 0xffff : (u16)tamanho;

    if (si_cabe(SI_COTA_NOME)) dns_events.perf_submit(ctx, dns, sizeof(*dns));
    return 0;
}

int si_kp_udp_sendmsg(struct pt_regs *ctx, struct sock *sk,
                        struct msghdr *msg, size_t tamanho) {
    // [AUD-076] The level first: before, the packet was copied and only at the end
    // did it turn out nothing would go out. DNS only at level 2.
    if (!si_pode_enviar('Q')) return 0;
    return si_consulta_dns(ctx, sk, msg, tamanho);
}

// Query sent to an IPv6 server, which does not go through udp_sendmsg.
int si_kp_udpv6_sendmsg(struct pt_regs *ctx, struct sock *sk,
                          struct msghdr *msg, size_t tamanho) {
    if (!si_pode_enviar('Q')) return 0;
#if IS_ENABLED(CONFIG_IPV6)
    // An IPv4 destination on an IPv6 socket (::ffff:a.b.c.d) is handed over by the
    // kernel to udp_sendmsg, whose probe records it.
    struct sockaddr_in6 *destino = NULL;
    u16 familia = 0;
    u32 inicio[3] = {};
    SAFE_KREAD_N(&destino, sizeof(destino), &msg->msg_name);
    if (destino) {
        SAFE_KREAD_N(&familia, sizeof(familia), &destino->sin6_family);
        if (familia == AF_INET) return 0;
        SAFE_KREAD_N(&inicio, sizeof(inicio), &destino->sin6_addr);
    } else {
        SAFE_KREAD_N(&inicio, sizeof(inicio), &sk->__sk_common.skc_v6_daddr);
    }
    if (!inicio[0] && !inicio[1] && inicio[2] == bpf_htonl(0xffff)) return 0;
    return si_consulta_dns(ctx, sk, msg, tamanho);
#else
    return 0;
#endif
}

// SNI: the NAME of the destination when the connection is TLS (C-022).
//
// DNS delivers the name when the process resolves it. That leaves two holes the
// investigation feels: whoever resolves through a cache (or a fixed IP, or DoH) never
// generates a DNS query, and on a host with several services there is no way to tie
// the resolution that happened before to the flow that happened after. SNI closes
// both: it travels IN CLEAR inside the ClientHello itself, on the same socket as the
// connection, and so it is the name stated BY the connection, not next to it.
//
// It is still METADATA, the "with whom", not the "what": D-029 removed content
// from scope and its note already records that DNS and SNI do not fall under that rule.
//
// Nothing is decoded here, it only delivers bytes (D-030). Parsing the ClientHello,
// which is a chain of variable-size fields, stays in Python.
//
// tcp_sendmsg is one of the hottest functions in the kernel, so the filter goes from the
// cheapest step to the most expensive: destination port 443, read from the socket; place in the
// connection, which leaves out everything after its first SI_TLS_MAX bytes; and the first byte
// of the connection, 0x16 in a TLS handshake record.
//
// [F-701] The program chooses in how many writes and buffers it sends, and a large key can come
// before the name: each piece goes with its place, and the agent joins them. The place comes from
// the sequence numbers of the socket: what was acknowledged, less the SYN, plus what is in
// flight. Each buffer is read only up to its own size.
int si_kp_tcp_sendmsg(struct pt_regs *ctx, struct sock *sk,
                        struct msghdr *msg, size_t tamanho) {
    if (!si_pode_enviar('Y')) return 0;   // SNI: only at level 2 (AUD-076)
    if (!tamanho) return 0;
    u16 dport = sk->__sk_common.skc_dport;
    dport = ((dport >> 8) | (dport << 8));   // network order -> host order
    if (dport != 443) return 0;
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    u32 escrito = 0, sem_resposta = 0;
    u64 confirmados = 0;
    SAFE_KREAD_N(&escrito, sizeof(escrito), &tp->write_seq);
    SAFE_KREAD_N(&sem_resposta, sizeof(sem_resposta), &tp->snd_una);
    SAFE_KREAD_N(&confirmados, sizeof(confirmados), &tp->bytes_acked);
    u32 pos = escrito - sem_resposta + (u32)confirmados - 1;
    if (pos >= SI_TLS_MAX) return 0;

    void *ponteiro = ponteiro_do_msg_iter(msg);
    if (!ponteiro) return 0;
    int zero = 0;
    struct tls_event_t *ev = tls_rascunho.lookup(&zero);
    if (!ev) return 0;
    ev->pid = bpf_get_current_pid_tgid() >> 32;
    if (ev->pid == FILTER_PID) return 0;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    ev->uid = bpf_get_current_uid_gid();
    ev->inicio = si_inicio_do_processo((struct task_struct *)bpf_get_current_task());
    ev->conexao = (u64)sk;
    // Without the clearing, what is past payload_len is the end of another connection (C-178).
    // Only from 5.2 on (1 million instruction limit in the verifier): on old kernels and LLVM
    // the 512 bytes could turn into a memset call and take down the load of ALL probes
    // (AUD-056). There the agent cuts at payload_len.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,2,0)
    __builtin_memset(ev->payload, 0, sizeof(ev->payload));
#endif

    // One buffer, or an array of them: a read of the pointer as user memory tells which, as in
    // the DNS probe.
    void *base = ponteiro;
    u64 no_buffer = tamanho, resta = tamanho;
    u8 primeiro = 0;
    int vetor = 0, falhou = 0;
    if (SI_SO_VETOR || SAFE_UREAD_N(&primeiro, sizeof(primeiro), base)) {
        vetor = 1;
        no_buffer = 0;
    }
    const struct iovec *proximo = (const struct iovec *)ponteiro;
#pragma unroll
    for (int i = 0; i < SI_TLS_VOLTAS; i++) {
        if (!resta || pos >= SI_TLS_MAX) break;
        if (!no_buffer) {
            struct iovec v = {};
            if (!vetor || SAFE_KREAD_N(&v, sizeof(v), proximo)) {
                falhou = vetor;
                break;
            }
            proximo++;
            base = (void *)v.iov_base;
            no_buffer = v.iov_len;
            if (!no_buffer) continue;
        }
        u64 n = resta < no_buffer ? resta : no_buffer;
        if (n > SI_TLS_TRECHO) n = SI_TLS_TRECHO;
        if (n > SI_TLS_MAX - pos) n = SI_TLS_MAX - pos;
        if (!pos) {
            falhou = SAFE_UREAD_N(&primeiro, sizeof(primeiro), base) != 0;
            if (falhou || primeiro != 0x16) break;
        }
        ev->posicao = pos;
        ev->payload_len = (u16)n;
        // Keeps the compiler from dropping the mask below, that the verifier needs.
        asm volatile("" : "=r"(n) : "0"(n));
        if (SAFE_UREAD_N(&ev->payload, n & (sizeof(ev->payload) - 1), base)) {
            falhou = 1;
            break;
        }
        // By piece: each one is work for the agent.
        if (!si_cabe(SI_COTA_NOME)) break;
        tls_events.perf_submit(ctx, ev, sizeof(*ev));
        pos += n;
        resta -= n;
        no_buffer -= n;
        base += n;
    }
    // The page was not in memory: a piece with no bytes, that the agent counts as a name not read (F-890).
    if (falhou && si_cabe(SI_COTA_NOME)) {
        ev->posicao = pos;
        ev->payload_len = 0;
        tls_events.perf_submit(ctx, ev, sizeof(*ev));
    }
    return 0;
}

// mount and pivot_root: what was missing from the container escape (C-023).
//
// setns and unshare, which already exist, tell half the story: they show the
// process SWITCHING namespace. The other half is what it does after switching,
// and that is where the escape lives: mounting the host filesystem inside the
// container (mount), or switching its own root (pivot_root). Without these two, the
// tree records "changed namespace" and stops right before the step that
// turns broken isolation into access to the host.
//
// The two events share the type_id because they answer the same question ("what
// did this process do to the mount tree"); prio tells which one it was.
static __always_inline int si_c_mount(struct pt_regs *ctx, const char __user *origem,
        const char __user *destino, const char __user *tipo, unsigned long flags) {
    if (!si_pode_enviar('T')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'T';
    data->prio = 0;                          // 0 = mount
    data->valor = (u64)flags;                // [F-211] MS_BIND, MS_RDONLY, etc.
    // The DESTINATION is what matters to the investigation: it is where the content
    // started to show. The source without the destination does not say where the data became accessible.
    si_le_texto(data, destino);
    si_envia(ctx, data);
    return 0;
}

int syscall__mount(struct pt_regs *ctx, const char __user *origem, const char __user *destino,
        const char __user *tipo, unsigned long flags) {
    return si_c_mount(ctx, origem, destino, tipo, flags);
}

// [F-402] Path behind a descriptor (futimens, ftruncate): SI_FD_SEGS segments of
// SI_FD_SEG_LEN bytes in filename, the name first, as in the CO-RE probe. This
// backend has no struct mount (internal to the kernel), so the walk stops at the
// root of the mounted file system; when that is not the root of the process,
// proto carries SI_FD_PATH_CUT and the agent shows the path as cut.
static __always_inline void si_caminho_do_fd(int fd, struct event_data_t *data) {
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct files_struct *files = NULL;
    struct fdtable *fdt = NULL;
    struct file **vetor = NULL;
    struct file *f = NULL;
    unsigned int max_fds = 0;
    SAFE_KREAD(&files, &t->files);
    if (!files) return;
    SAFE_KREAD(&fdt, &files->fdt);
    if (!fdt) return;
    SAFE_KREAD(&max_fds, &fdt->max_fds);
    if (fd < 0 || (unsigned int)fd >= max_fds) return;
    SAFE_KREAD(&vetor, &fdt->fd);
    SAFE_KREAD(&f, &vetor[fd]);
    if (!f) return;
    struct dentry *de = NULL, *raiz_mnt = NULL, *raiz_proc = NULL;
    struct vfsmount *vfs = NULL;
    struct fs_struct *fs = NULL;
    SAFE_KREAD(&de, &f->f_path.dentry);
    SAFE_KREAD(&vfs, &f->f_path.mnt);
    if (vfs) SAFE_KREAD(&raiz_mnt, &vfs->mnt_root);
    SAFE_KREAD(&fs, &t->fs);
    if (fs) SAFE_KREAD(&raiz_proc, &fs->root.dentry);
    int completo = 0;
    #pragma unroll
    for (int i = 0; i < SI_FD_SEGS; i++) {
        if (!de) break;
        if (de == raiz_mnt) { completo = (de == raiz_proc); break; }
        struct qstr nome = {};
        SAFE_KREAD(&nome, &de->d_name);
        if (nome.name)
            SAFE_KREAD_STR(&data->filename[i * SI_FD_SEG_LEN], SI_FD_SEG_LEN, nome.name);
        struct dentry *acima = NULL;
        SAFE_KREAD(&acima, &de->d_parent);
        if (!acima || acima == de) { completo = 1; break; }
        de = acima;
    }
    if (!completo && de && de == raiz_mnt && de == raiz_proc) completo = 1;
    data->proto = SI_FD_PATH | (completo ? 0 : SI_FD_PATH_CUT);
}

// [F-813] move_mount: where a file system made by the newer calls, fsopen, or open_tree for a bind,
// comes to have a place (kernel 5.2 and newer). mount(8) uses only these since util-linux 2.40.
#define SI_MOVE_MOUNT_T_EMPTY_PATH 0x40
#define SI_FSCONFIG_CMD_RECONFIGURE 7
#define SI_ANON_INODE_FS_MAGIC     0x09041934
static __always_inline int si_c_move_mount(struct pt_regs *ctx, int dfd, const char __user *destino,
        unsigned int flags) {
    if (!si_pode_enviar('T')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'T';
    data->prio = 2;
    data->valor = (u64)flags;
    long lido = 0;
    if (destino) lido = si_le_texto(data, destino);
    if ((lido == 0 || lido == 1) && (flags & SI_MOVE_MOUNT_T_EMPTY_PATH)) si_caminho_do_fd(dfd, data);
    si_envia(ctx, data);
    return 0;
}

int syscall__move_mount(struct pt_regs *ctx, int de_dfd, const char __user *de, int para_dfd,
        const char __user *para, unsigned int flags) {
    return si_c_move_mount(ctx, para_dfd, para, flags);
}

// mount_setattr: valor holds what is turned on (kernel 5.12 and newer). Without a path, the mount
// may still have no place: nothing to name.
static __always_inline int si_c_mount_setattr(struct pt_regs *ctx, const char __user *caminho,
        const void __user *atributos) {
    if (!si_pode_enviar('T')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'T';
    data->prio = 3;
    if (SAFE_UREAD_N(&data->valor, sizeof(data->valor), atributos)) data->valor = SI_VALOR_NAO_LIDO;
    if (caminho) si_le_texto(data, caminho);
    si_envia(ctx, data);
    return 0;
}

int syscall__mount_setattr(struct pt_regs *ctx, int dfd, const char __user *caminho, unsigned int flags,
        const void __user *atributos) {
    return si_c_mount_setattr(ctx, caminho, atributos);
}

// fsconfig(FSCONFIG_CMD_RECONFIGURE): a file system mounted again with other options; valor holds
// its device, whose mount point the agent looks up. The descriptor is only followed when it is of a
// context of fsopen or fspick: with another one the kernel refuses the call.
static __always_inline int si_c_fsconfig(struct pt_regs *ctx, int fd, unsigned int comando) {
    if (comando != SI_FSCONFIG_CMD_RECONFIGURE) return 0;
    if (!si_pode_enviar('T')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'T';
    data->prio = 4;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,2,0)
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct files_struct *arquivos = NULL;
    struct fdtable *fdt = NULL;
    struct file **vetor = NULL, *f = NULL;
    struct dentry *de = NULL;
    struct super_block *sb = NULL;
    struct qstr nome = {};
    unsigned int max_fds = 0;
    unsigned long magico = 0;
    char lido[12] = {};
    SAFE_KREAD(&arquivos, &t->files);
    if (arquivos) SAFE_KREAD(&fdt, &arquivos->fdt);
    if (fdt) SAFE_KREAD(&max_fds, &fdt->max_fds);
    if (fd >= 0 && (unsigned int)fd < max_fds) {
        SAFE_KREAD(&vetor, &fdt->fd);
        SAFE_KREAD(&f, &vetor[fd]);
    }
    if (f) SAFE_KREAD(&de, &f->f_path.dentry);
    if (de) {
        SAFE_KREAD(&nome, &de->d_name);
        SAFE_KREAD(&sb, &de->d_sb);
        SAFE_KREAD_STR(&lido, sizeof(lido), nome.name);
        if (sb) SAFE_KREAD(&magico, &sb->s_magic);
    }
    if (magico == SI_ANON_INODE_FS_MAGIC && lido[0] == '[' && lido[1] == 'f' && lido[2] == 's'
        && lido[3] == 'c' && lido[4] == 'o' && lido[5] == 'n' && lido[6] == 't' && lido[7] == 'e'
        && lido[8] == 'x' && lido[9] == 't' && lido[10] == ']' && !lido[11]) {
        struct fs_context *fc = NULL;
        struct dentry *raiz = NULL;
        dev_t dev = 0;
        SAFE_KREAD_N(&fc, sizeof(fc), &f->private_data);
        if (fc) SAFE_KREAD(&raiz, &fc->root);
        sb = NULL;
        if (raiz) SAFE_KREAD(&sb, &raiz->d_sb);
        if (sb) SAFE_KREAD(&dev, &sb->s_dev);
        data->valor = dev;
    }
#endif
    si_envia(ctx, data);
    return 0;
}

int syscall__fsconfig(struct pt_regs *ctx, int fd, unsigned int comando) {
    return si_c_fsconfig(ctx, fd, comando);
}

// [C-170] File anti-forensics: changing the date (utimensat: touch -d, cp -p),
// emptying a file (truncate, ftruncate: wiping a log without deleting the file) and
// creating a special file (mknod, mknodat: device or fifo out of place). Collection
// only; judging stays in the rule, with the process context.
static __always_inline int si_c_utimensat(struct pt_regs *ctx, int dfd, const char __user *nome) {
    if (!si_pode_enviar('H')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'H';
    data->prio = dfd;                        // no name (futimens): the descriptor
    if (nome) si_le_texto(data, nome);
    else si_caminho_do_fd(dfd, data);        // [F-402]
    si_envia(ctx, data);
    return 0;
}

int syscall__utimensat(struct pt_regs *ctx, int dfd, const char __user *nome) {
    return si_c_utimensat(ctx, dfd, nome);
}

// [F-816] The older calls of the same effect.
int syscall__utime(struct pt_regs *ctx, const char __user *nome) {
    return si_c_utimensat(ctx, -100, nome);
}

int syscall__utimes(struct pt_regs *ctx, const char __user *nome) {
    return si_c_utimensat(ctx, -100, nome);
}

int syscall__futimesat(struct pt_regs *ctx, int dfd, const char __user *nome) {
    return si_c_utimensat(ctx, dfd, nome);
}

static __always_inline int si_c_truncate(struct pt_regs *ctx, const char __user *caminho,
        long tamanho) {
    if (!si_pode_enviar('J')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'J';
    data->valor = (u64)tamanho;
    si_le_texto(data, caminho);
    si_envia(ctx, data);
    return 0;
}

int syscall__truncate(struct pt_regs *ctx, const char __user *caminho, long tamanho) {
    return si_c_truncate(ctx, caminho, tamanho);
}

// [F-817] A file with content emptied by open(O_TRUNC), as in "> file" and in cp: it appeared only
// as an opening. truncate and ftruncate also come here, without ATTR_OPEN: they have probes of
// their own. The size of a file of sysfs is always of one page, and nothing of it is lost.
#define SI_SYSFS_MAGIC 0x62656572
int si_kp_do_truncate(struct pt_regs *ctx) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,12,0)
    struct dentry *de = (struct dentry *)PT_REGS_PARM2(ctx);
    u32 atributos = (u32)PT_REGS_PARM4(ctx);
#else
    struct dentry *de = (struct dentry *)PT_REGS_PARM1(ctx);
    u32 atributos = (u32)PT_REGS_PARM3(ctx);
#endif
    if (!(atributos & ATTR_OPEN) || !de) return 0;
    struct inode *no = NULL;
    struct super_block *sb = NULL;
    loff_t tinha = 0;
    unsigned long magico = 0;
    SAFE_KREAD(&no, &de->d_inode);
    if (no) SAFE_KREAD(&tinha, &no->i_size);
    SAFE_KREAD(&sb, &de->d_sb);
    if (sb) SAFE_KREAD(&magico, &sb->s_magic);
    if (tinha <= 0 || magico == SI_SYSFS_MAGIC) return 0;
    if (!si_pode_enviar('J')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'J';
    data->marcas |= SI_M_NA_ABERTURA;
    data->net_len = (u64)tinha;
    si_nome_do_dentry(de, data);
    si_envia(ctx, data);
    return 0;
}

// Keeps the folder behind the descriptor as the root of the host.
static __always_inline void si_mostra_raiz(unsigned int fd) {
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct files_struct *arquivos = NULL;
    struct fdtable *fdt = NULL;
    struct file **vetor = NULL, *f = NULL;
    struct dentry *de = NULL;
    unsigned int max_fds = 0;
    SAFE_KREAD(&arquivos, &t->files);
    if (!arquivos) return;
    SAFE_KREAD(&fdt, &arquivos->fdt);
    if (!fdt) return;
    SAFE_KREAD(&max_fds, &fdt->max_fds);
    if (fd >= max_fds) return;
    SAFE_KREAD(&vetor, &fdt->fd);
    SAFE_KREAD(&f, &vetor[fd]);
    if (!f) return;
    SAFE_KREAD(&de, &f->f_path.dentry);
    int zero = 0;
    u64 raiz = (u64)de;
    si_raiz.update(&zero, &raiz);
}

static __always_inline int si_c_ftruncate(struct pt_regs *ctx, unsigned int fd, long tamanho) {
    if (tamanho == SI_MOSTRA_RAIZ && (bpf_get_current_pid_tgid() >> 32) == FILTER_PID) {
        si_mostra_raiz(fd);
        return 0;
    }
    if (!si_pode_enviar('J')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'J';
    data->valor = (u64)tamanho;
    data->prio = (int)fd;                    // no path: the descriptor
    si_caminho_do_fd((int)fd, data);         // [F-402]
    si_envia(ctx, data);
    return 0;
}

int syscall__ftruncate(struct pt_regs *ctx, unsigned int fd, long tamanho) {
    return si_c_ftruncate(ctx, fd, tamanho);
}

static __always_inline int si_c_mknodat(struct pt_regs *ctx, int dfd, const char __user *nome,
        unsigned int modo) {
    if (!si_pode_enviar('V')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'V';
    data->valor = (u64)modo;
    si_le_texto(data, nome);
    si_envia(ctx, data);
    return 0;
}

int syscall__mknodat(struct pt_regs *ctx, int dfd, const char __user *nome, unsigned int modo) {
    return si_c_mknodat(ctx, dfd, nome, modo);
}

static __always_inline int si_c_mknod(struct pt_regs *ctx, const char __user *nome,
        unsigned int modo) {
    if (!si_pode_enviar('V')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'V';
    data->valor = (u64)modo;
    si_le_texto(data, nome);
    si_envia(ctx, data);
    return 0;
}

int syscall__mknod(struct pt_regs *ctx, const char __user *nome, unsigned int modo) {
    return si_c_mknod(ctx, nome, modo);
}

static __always_inline int si_c_pivot_root(struct pt_regs *ctx, const char __user *nova_raiz,
        const char __user *raiz_antiga) {
    if (!si_pode_enviar('T')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'T';
    data->prio = 1;                          // 1 = pivot_root
    si_le_texto(data, nova_raiz);
    si_envia(ctx, data);
    return 0;
}

int syscall__pivot_root(struct pt_regs *ctx, const char __user *nova_raiz,
        const char __user *raiz_antiga) {
    return si_c_pivot_root(ctx, nova_raiz, raiz_antiga);
}

// ============================================================================
// [F-436] SEVEN LOW-FREQUENCY PROBES (2026-12-01), IDENTICAL IN BOTH ENGINES
// (base_trace.bpf.c in CO-RE, D-047). Same types and same prio meaning:
//   execveat          request with via_fd 1 and dirfd = folder descriptor (fileless
//                     execution: memfd_create followed by execveat with AT_EMPTY_PATH)
//   process_vm_writev 'P' prio -2 (write into another process's memory)
//   kexec_file_load   'K' prio 1, valor = command line length
//   chmod, fchmodat   'F' only when the mode sets setuid or setgid (mode & 06000)
//   io_uring_setup    'I' prio 0, valor = entries (a path that does not go
//                     through the syscalls the other probes see)
//   userfaultfd       'I' prio 1, valor = flags (race primitive in the kernel)
// ============================================================================
static __always_inline int si_c_execveat(struct pt_regs *ctx, int dirfd, const char __user *nome,
        const char __user *const __user *argv, int curto) {
    return si_pede_execucao(ctx, dirfd, 1, nome, argv, curto);
}

int syscall__execveat(struct pt_regs *ctx, int dirfd, const char __user *nome,
        const char __user *const __user *argv) {
    return si_c_execveat(ctx, dirfd, nome, argv, 0);
}

static __always_inline int si_c_process_vm_writev(struct pt_regs *ctx, long pid_alvo) {
    if (!si_pode_enviar('P')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'P';
    si_alvo(data, (u32)pid_alvo);
    data->prio = -2;                         // -2 = escrita (writev)
    si_envia(ctx, data);
    return 0;
}

int syscall__process_vm_writev(struct pt_regs *ctx, long pid_alvo) {
    return si_c_process_vm_writev(ctx, pid_alvo);
}

int syscall__kexec_file_load(struct pt_regs *ctx, int kernel_fd, int initrd_fd,
                             unsigned long tamanho, const char __user *linha) {
    if (!si_pode_enviar('K')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'K';
    data->prio = 1;                          // 1 = kexec_file_load
    si_marca_carga(data, SI_CAP_SYS_BOOT);
    data->valor = (u64)tamanho;
    si_le_texto(data, linha);
    si_envia(ctx, data);
    return 0;
}

static __always_inline int si_c_chmod(struct pt_regs *ctx, const char __user *nome,
        unsigned int modo) {
    if (!(modo & 06000)) return 0;          // only setuid or setgid
    if (!si_pode_enviar('F')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'F';
    data->valor = (u64)modo;
    si_le_texto(data, nome);
    si_envia(ctx, data);
    return 0;
}

int syscall__chmod(struct pt_regs *ctx, const char __user *nome, unsigned int modo) {
    return si_c_chmod(ctx, nome, modo);
}

static __always_inline int si_c_fchmodat(struct pt_regs *ctx, int dfd, const char __user *nome,
        unsigned int modo) {
    if (!(modo & 06000)) return 0;
    if (!si_pode_enviar('F')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'F';
    data->prio = dfd;                        // directory the path is relative to
    data->valor = (u64)modo;
    si_le_texto(data, nome);
    si_envia(ctx, data);
    return 0;
}

int syscall__fchmodat(struct pt_regs *ctx, int dfd, const char __user *nome, unsigned int modo) {
    return si_c_fchmodat(ctx, dfd, nome, modo);
}

static __always_inline int si_c_io_uring_setup(struct pt_regs *ctx, u32 entradas) {
    if (!si_pode_enviar('I')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'I';
    data->prio = 0;                          // 0 = io_uring_setup
    data->valor = (u64)entradas;
    si_envia(ctx, data);
    return 0;
}

int syscall__io_uring_setup(struct pt_regs *ctx, u32 entradas) {
    return si_c_io_uring_setup(ctx, entradas);
}

static __always_inline int si_c_userfaultfd(struct pt_regs *ctx, int flags) {
    if (!si_pode_enviar('I')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'I';
    data->prio = 1;                          // 1 = userfaultfd
    data->valor = (u64)flags;
    si_envia(ctx, data);
    return 0;
}

int syscall__userfaultfd(struct pt_regs *ctx, int flags) {
    return si_c_userfaultfd(ctx, flags);
}

// 2. Interface Buffer TX (Queuing) - Replaces simple tcp_sendmsg for lower level view
TRACEPOINT_PROBE(net, net_dev_xmit) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == FILTER_PID) return 0;
    // [AUD-076] Window counter: outside it nothing is added, and the
    // agent clears the map when the next window opens.
    if (!si_pode_enviar('R')) return 0;

    u64 len = args->len;

    // Aggregate Total Bytes Sent
    si_soma_enviados(len);

    return 0;
}

// 3. Interface Buffer RX - Replaces tcp_cleanup_rbuf
TRACEPOINT_PROBE(net, netif_receive_skb) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == FILTER_PID) return 0;
    // [AUD-076] Window counter: outside it nothing is added, and the
    // agent clears the map when the next window opens.
    if (!si_pode_enviar('R')) return 0;

    u64 len = args->len;

    // Aggregate Total Bytes Received
    si_soma_recebidos(len);

    return 0;
}

// 4. TCP Retransmissions (Congestion/Packet Loss)
TRACEPOINT_PROBE(tcp, tcp_retransmit_skb) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == FILTER_PID) return 0;
    // [AUD-076] Window counter: outside it nothing is added, and the
    // agent clears the map when the next window opens.
    if (!si_pode_enviar('R')) return 0;

    si_soma_retrans(1);

    return 0;
}

// 5. Packet Drops (Detailed Analysis) [UPDATED v0.50.41]
// We now parse the SKB to see WHAT is being dropped (Source/Dest IP)
TRACEPOINT_PROBE(skb, kfree_skb) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;

    // Window drop counter (AUD-076: outside it nothing is added).
    // [F-703] The packets of the agent itself are not counted, as in the other counters.
    if (pid == FILTER_PID) return 0;
    if (si_pode_enviar('R')) si_soma_descartes(1);

    // [NEW] Deep Drop Analysis
    // We attempt to read the IP header from the sk_buff
    // Note: 'args->skbaddr' is the pointer to struct sk_buff
    struct sk_buff *skb = (struct sk_buff *)args->skbaddr;
    
    // Only proceed if we can read the network header
    unsigned char *head = 0;
    u16 network_header = 0;

    // Checked reads (AUD-009): until 2026-11-23 the return was ignored and a
    // failed read left stack garbage in the structures, which became addresses
    // and ports of a made-up drop event.
    if (SAFE_KREAD(&head, &skb->head) || !head) return 0;
    if (SAFE_KREAD(&network_header, &skb->network_header)) return 0;
    // Undefined network header (~0, the "unset" of sk_buff): reading from it
    // would give a made-up iphdr (AUD-056).
    if (network_header == (u16)~0U) return 0;

    struct iphdr iph = {};
    if (SAFE_KREAD(&iph, head + network_header)) return 0;
    // Only IPv4 is parsed; another header read as iphdr gave false fields.
    if (iph.version != 4) return 0;
    // IHL below 5 words is an invalid IP header (AUD-056).
    if (iph.ihl < 5) return 0;

    // If protocol is TCP (6) or UDP (17), capture it
    if (iph.protocol == 6 || iph.protocol == 17) {
        if (!si_pode_enviar('D')) return 0;
        struct event_data_t *data = si_evento_zerado();
        if (!data) return 0;
        
        // We use PID 0 if the drop happens in SoftIRQ context (Driver level)
        // But we still want to report the packet details.
        data->pid = pid;
        data->uid = bpf_get_current_uid_gid();
        bpf_get_current_comm(&data->comm, sizeof(data->comm));
        
        data->type_id = 'D'; // Drop Event
        data->ip_ver = 4;
        data->saddr = iph.saddr;
        data->daddr = iph.daddr;
        data->proto = iph.protocol;
        data->net_len = skb->len;
        
        // Extract Ports (Offset depends on IHL)
        // IP Header Length is in 32-bit words
        u8 ihl = iph.ihl * 4;
        
        // Read Transport Header (TCP/UDP ports are at the start)
        // Only the 4 bytes of the ports, which TCP and UDP keep in the same place:
        // reading a whole tcphdr (20 bytes) in a UDP packet (8 bytes) went past
        // the packet (AUD-056).
        u16 portas[2] = {};
        if (SAFE_KREAD(&portas, head + network_header + ihl)) return 0;

        data->sport = portas[0];
        data->dport = portas[1];
        
        // Submit individual Drop events to Perf Buffer.
        // The Python engine will filter or aggregate these to show "Process X had Y drops"
        si_envia(args, data);
    }

    return 0;
}

// ============================================================================
// PROBES: HORIZONTAL INSPECTION (Fanotify)
// ============================================================================

/* * NOTE: Since fanotify tracepoints vary by kernel version, we rely on 
 * the logic that if a process spends time in `fanotify_read` or `fsnotify`,
 * it is the Inspector. The Python side correlates this via /proc/fdinfo 
 * flags (Blocking vs Async). 
 * * However, we can track 'fsnotify' calls to see volume of inspection.
 */

// kprobe__fsnotify was removed on 2026-11-23 (C-177): it was an empty probe,
// just "return 0", attached to a very high-frequency path. It cost one
// interrupt per observed file event and delivered nothing. Horizontal
// inspection detection still goes through wchan (process_tree.py).

// [F-520] Other ways to open a file and to set setuid.
static __always_inline int si_abertura(struct pt_regs *ctx, const char __user *nome) {
    if (!si_pode_enviar('O')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'O';
    si_le_texto(data, nome);
    si_envia(ctx, data);
    return 0;
}

static __always_inline int si_c_open(struct pt_regs *ctx, const char __user *nome) {
    return si_abertura(ctx, nome);
}

int syscall__open(struct pt_regs *ctx, const char __user *nome) {
    return si_c_open(ctx, nome);
}

static __always_inline int si_c_creat(struct pt_regs *ctx, const char __user *nome) {
    return si_abertura(ctx, nome);
}

int syscall__creat(struct pt_regs *ctx, const char __user *nome) {
    return si_c_creat(ctx, nome);
}

static __always_inline int si_c_openat2(struct pt_regs *ctx, int dfd, const char __user *nome) {
    return si_abertura(ctx, nome);
}

int syscall__openat2(struct pt_regs *ctx, int dfd, const char __user *nome) {
    return si_c_openat2(ctx, dfd, nome);
}

// Files opened through io_uring, which makes no system call to open them (F-833). Called once
// for each request, openat or openat2. The name is in addr, 16 bytes after the start of
// struct io_uring_sqe (include/uapi/linux/io_uring.h).
int si_kp_io_openat(struct pt_regs *ctx, void *pedido, const void *entrada) {
    const char __user *nome = NULL;
    SAFE_KREAD_N(&nome, sizeof(nome), (const char *)entrada + 16);
    return si_abertura(ctx, nome);
}

static __always_inline int si_c_fchmod(struct pt_regs *ctx, unsigned int fd, unsigned int modo) {
    if (!(modo & 06000)) return 0;
    if (!si_pode_enviar('F')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'F';
    data->prio = (int)fd;
    data->valor = (u64)modo;
    si_caminho_do_fd((int)fd, data);
    si_envia(ctx, data);
    return 0;
}

int syscall__fchmod(struct pt_regs *ctx, unsigned int fd, unsigned int modo) {
    return si_c_fchmod(ctx, fd, modo);
}

static __always_inline int si_c_fchmodat2(struct pt_regs *ctx, int dfd, const char __user *nome,
        unsigned int modo) {
    if (!(modo & 06000)) return 0;
    if (!si_pode_enviar('F')) return 0;
    struct event_data_t *data = si_evento_zerado();
    if (!data) return 0;
    if (populate_basic_info(data)) return 0;
    data->type_id = 'F';
    data->prio = dfd;
    data->valor = (u64)modo;
    si_le_texto(data, nome);
    si_envia(ctx, data);
    return 0;
}

int syscall__fchmodat2(struct pt_regs *ctx, int dfd, const char __user *nome, unsigned int modo) {
    return si_c_fchmodat2(ctx, dfd, nome, modo);
}

#if defined(CONFIG_X86_64) && defined(CONFIG_IA32_EMULATION)
// 32-bit programs, and 64-bit ones that use int $0x80, enter the kernel through the
// __ia32_sys_* and __ia32_compat_sys_* functions, which the probes above do not see: until
// 2026-12-29 a 32-bit program could create a memfd, set setuid or truncate a log unrecorded.
// One program per call, attached to every entry this kernel has for it (ENTRADAS_DE_32_BITS
// in src/probes/backend.py). The six arguments come in bx, cx, dx, si, di and bp.
static __always_inline u32 si_a32(struct pt_regs *ctx, int n) {
    struct pt_regs *regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
    unsigned long v = 0;
    if (n == 1) SAFE_KREAD(&v, &regs->bx);
    else if (n == 2) SAFE_KREAD(&v, &regs->cx);
    else if (n == 3) SAFE_KREAD(&v, &regs->dx);
    else if (n == 5) SAFE_KREAD(&v, &regs->di);
    else SAFE_KREAD(&v, &regs->si);
    return (u32)v;
}

int si_32_openat(struct pt_regs *ctx) {
    return si_c_openat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

int si_32_open(struct pt_regs *ctx) {
    return si_c_open(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

int si_32_creat(struct pt_regs *ctx) {
    return si_c_creat(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

int si_32_openat2(struct pt_regs *ctx) {
    return si_c_openat2(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

int si_32_chmod(struct pt_regs *ctx) {
    return si_c_chmod(ctx, (void *)(unsigned long)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

int si_32_fchmod(struct pt_regs *ctx) {
    return si_c_fchmod(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

int si_32_fchmodat(struct pt_regs *ctx) {
    return si_c_fchmodat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        (int)si_a32(ctx, 3));
}

int si_32_fchmodat2(struct pt_regs *ctx) {
    return si_c_fchmodat2(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        (int)si_a32(ctx, 3));
}

int si_32_memfd_create(struct pt_regs *ctx) {
    return si_c_memfd_create(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

int si_32_truncate(struct pt_regs *ctx) {
    return si_c_truncate(ctx, (void *)(unsigned long)si_a32(ctx, 1), (long)(int)si_a32(ctx, 2));
}

int si_32_ftruncate(struct pt_regs *ctx) {
    return si_c_ftruncate(ctx, (int)si_a32(ctx, 1), (long)(int)si_a32(ctx, 2));
}

int si_32_mknod(struct pt_regs *ctx) {
    return si_c_mknod(ctx, (void *)(unsigned long)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

int si_32_mknodat(struct pt_regs *ctx) {
    return si_c_mknodat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
        (int)si_a32(ctx, 3));
}

int si_32_mount(struct pt_regs *ctx) {
    return si_c_mount(ctx, (void *)(unsigned long)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx,
        2), (void *)(unsigned long)si_a32(ctx, 3), (int)si_a32(ctx, 4));
}

int si_32_move_mount(struct pt_regs *ctx) {
    return si_c_move_mount(ctx, (int)si_a32(ctx, 3), (void *)(unsigned long)si_a32(ctx, 4), si_a32(ctx, 5));
}

int si_32_mount_setattr(struct pt_regs *ctx) {
    return si_c_mount_setattr(ctx, (void *)(unsigned long)si_a32(ctx, 2),
        (void *)(unsigned long)si_a32(ctx, 4));
}

int si_32_fsconfig(struct pt_regs *ctx) {
    return si_c_fsconfig(ctx, (int)si_a32(ctx, 1), si_a32(ctx, 2));
}

int si_32_utime(struct pt_regs *ctx) {
    return si_c_utimensat(ctx, -100, (void *)(unsigned long)si_a32(ctx, 1));
}

int si_32_utimes(struct pt_regs *ctx) {
    return si_c_utimensat(ctx, -100, (void *)(unsigned long)si_a32(ctx, 1));
}

int si_32_futimesat(struct pt_regs *ctx) {
    return si_c_utimensat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

int si_32_pkey_mprotect(struct pt_regs *ctx) {
    return si_c_mprotect(ctx, si_a32(ctx, 1), si_a32(ctx, 2), si_a32(ctx, 3));
}

int si_32_clone(struct pt_regs *ctx) {
    return si_c_clone(ctx, si_a32(ctx, 1));
}

int si_32_clone3(struct pt_regs *ctx) {
    return si_c_clone3(ctx, (void *)(unsigned long)si_a32(ctx, 1));
}

int si_32_pivot_root(struct pt_regs *ctx) {
    return si_c_pivot_root(ctx, (void *)(unsigned long)si_a32(ctx, 1),
        (void *)(unsigned long)si_a32(ctx, 2));
}

int si_32_utimensat(struct pt_regs *ctx) {
    return si_c_utimensat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

int si_32_bind(struct pt_regs *ctx) {
    return si_c_bind(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

int si_32_ptrace(struct pt_regs *ctx) {
    return si_c_ptrace(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

int si_32_process_vm_readv(struct pt_regs *ctx) {
    return si_c_process_vm_readv(ctx, (int)si_a32(ctx, 1));
}

int si_32_process_vm_writev(struct pt_regs *ctx) {
    return si_c_process_vm_writev(ctx, (int)si_a32(ctx, 1));
}

int si_32_mprotect(struct pt_regs *ctx) {
    return si_c_mprotect(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2), (int)si_a32(ctx, 3));
}

int si_32_bpf(struct pt_regs *ctx) {
    return si_c_bpf(ctx, (int)si_a32(ctx, 1));
}

int si_32_setns(struct pt_regs *ctx) {
    return si_c_setns(ctx, (int)si_a32(ctx, 1), (int)si_a32(ctx, 2));
}

int si_32_unshare(struct pt_regs *ctx) {
    return si_c_unshare(ctx, (int)si_a32(ctx, 1));
}

int si_32_init_module(struct pt_regs *ctx) {
    return si_c_init_module(ctx);
}

int si_32_finit_module(struct pt_regs *ctx) {
    return si_c_finit_module(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2));
}

int si_32_kexec_load(struct pt_regs *ctx) {
    return si_c_kexec_load(ctx);
}

int si_32_io_uring_setup(struct pt_regs *ctx) {
    return si_c_io_uring_setup(ctx, (int)si_a32(ctx, 1));
}

int si_32_userfaultfd(struct pt_regs *ctx) {
    return si_c_userfaultfd(ctx, (int)si_a32(ctx, 1));
}

int si_32_execve(struct pt_regs *ctx) {
    return si_c_execve(ctx, (void *)(unsigned long)si_a32(ctx, 1),
                     (void *)(unsigned long)si_a32(ctx, 2), 1);
}

int si_32_execveat(struct pt_regs *ctx) {
    return si_c_execveat(ctx, (int)si_a32(ctx, 1), (void *)(unsigned long)si_a32(ctx, 2),
                       (void *)(unsigned long)si_a32(ctx, 3), 1);
}

// truncate64 and ftruncate64: the length comes in two registers.
int si_32_truncate64(struct pt_regs *ctx) {
    return si_c_truncate(ctx, (void *)(unsigned long)si_a32(ctx, 1),
                               (long)(((u64)si_a32(ctx, 3) << 32) | si_a32(ctx, 2)));
}

int si_32_ftruncate64(struct pt_regs *ctx) {
    return si_c_ftruncate(ctx, si_a32(ctx, 1), (long)(((u64)si_a32(ctx, 3) << 32) | si_a32(ctx, 2)));
}

// socketcall(2, args): the bind of an older 32-bit C library.
int si_32_socketcall(struct pt_regs *ctx) {
    u32 endereco = 0;
    if (si_a32(ctx, 1) != 2)
        return 0;
    // 1 is not a valid address: the bind is said to be not read.
    if (SAFE_UREAD_N(&endereco, sizeof(endereco), (const u32 *)(unsigned long)si_a32(ctx, 2) + 1)) endereco = 1;
    return si_c_bind(ctx, 0, (struct sockaddr *)(unsigned long)endereco);
}
#endif
