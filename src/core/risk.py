# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/risk.py
# DESCRIPTION: Single reading of anomaly_score: which signals it carries, and what
#              that set is worth on the product severity scale.
#
# WHY:         `anomaly_score` was never a number. It is a BIT FIELD: each bit
#              declares a distinct signal the collector observed (see the SCORE_*
#              in src/collectors/process_tree.py). Adding bits produces an integer
#              whose VALUE has no meaning; only the set of bits does.
#
#              Three parts of the tool read that integer as if it were a
#              magnitude, each with its own threshold: the report cut at
#              128/32/8, the diff and the timeline cut at 70, and the history
#              screen showed the raw number. The three readings disagreed with each
#              other and all three were wrong for the same reason.
#
#              The effect is severity inversion, not imprecision. A defunct
#              process marks 128 (ZOMBIE) and was classified as the worst possible
#              case; a binary deleted from disk running from /dev/shm marks
#              8+2=10 and stayed below the threshold, shown as mild. The first
#              is system routine, the second is the signature that calls for incident
#              response. The screen said the opposite.
#
# READING:     A score becomes: (1) the list of present signals, each with name,
#              severity and explanation; (2) a single level, which is the HIGHEST among the
#              present signals, raised one step when two or more weighty signals
#              coincide. Coincidence matters: a writable path alone is
#              common, a writable path PLUS a deleted binary describes a single thing.
#
# NEVER HIDE:  The raw number is still available and is still shown next to the
#              label. It is the collected data; the label is its reading. Swapping one
#              for the other would hide evidence behind interpretation.
#
# NOTES:       No collector dependency (process_tree imports pwd/grp and only
#              loads on Linux). The bits are declared here and checked against
#              the source by a test, so the two lists do not silently diverge,
#              which is the most expensive class of failure in this project.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import (SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH,
                               SEV_CRITICAL, SEVERITY_ORDER)


# ------------------------------------------------------------------------------
# THE SIGNALS
# ------------------------------------------------------------------------------
# Mirror of the SCORE_* of src/collectors/process_tree.py. The severity of each one
# answers a single question: if this were the ONLY signal present on the host,
# how much attention would it justify?
#
# (bit, key, short label, severity, what was observed)
SINAIS = (
    (2, "unsafe_exec", "executa de diretorio gravavel", SEV_HIGH,
     "A linha de comando aponta para /tmp, /dev/shm ou /var/tmp. Software "
     "instalado nao roda de la; e o local escolhido justamente por ser "
     "gravavel por qualquer um."),
    (8, "deleted_exe", "binario apagado em execucao", SEV_HIGH,
     "O executavel sumiu do disco com o processo vivo. Apagar a amostra apos "
     "executar e tecnica corrente para impedir analise (ATT&CK T1070.004)."),
    (256, "immutable", "atributo imutavel", SEV_MEDIUM,
     "Arquivo marcado como imutavel, o que impede remocao pelos meios comuns e "
     "e usado tanto por endurecimento legitimo quanto por persistencia."),
    (32, "gpu_miner", "assinatura de mineracao / uso de GPU", SEV_MEDIUM,
     "Nome ou acesso a dispositivo compativel com mineracao. Legitimo em host "
     "de computacao grafica, anomalo em servidor."),
    (1, "unsafe_lib", "biblioteca de local nao confiavel", SEV_MEDIUM,
     "Carregou biblioteca fora dos diretorios do sistema, caminho usado para "
     "injetar codigo em processo legitimo."),
    (4, "net_tool", "ferramenta de rede", SEV_LOW,
     "Utilitario de transferencia ou tunel (netcat e similares). Comum em "
     "administracao, e tambem o primeiro passo de exfiltracao."),
    (64, "net_error", "falha de rede", SEV_LOW,
     "Retransmissoes ou descartes TCP no processo. Indica problema de rede ou "
     "destino que nao responde; sozinho nao e indicio de seguranca."),
    (16, "inspector", "EDR/AV", SEV_INFO,
     "A propria ferramenta de seguranca do host. Aparece para explicar o que "
     "esta observando o sistema, nao como suspeita."),
    (128, "zombie", "processo defunto", SEV_INFO,
     "Terminou e aguarda o pai recolher o status. E rotina de sistema; so "
     "informa quando acumula ou quando o pai desapareceu."),

    # [F-201] Signals of the 18 eBPF probes of 2026-08-17. tcp_v6_connect and
    # sched_process_exit stay out of this table on purpose: they are not an
    # indication of anything by themselves and already have their own place in the report (list of
    # connections, process exit status).
    (1048576, "kexec_load", "carregou kernel via kexec", SEV_CRITICAL,
     "Troca do kernel em execucao por outro, sem reboot completo. Uso "
     "legitimo existe (kdump, atualizacao ao vivo), mas e raro fora de boot "
     "e e o unico ponto que da a um atacante controle total do kernel sem "
     "derrubar a maquina."),
    (8192, "mem_access", "acessou memoria de outro processo", SEV_HIGH,
     "ptrace ou process_vm_readv contra outro PID. Tecnica corrente de dump "
     "de credencial em memoria e de injecao de codigo em processo alheio."),
    (32768, "exec_mem_grant", "concedeu execucao a regiao de memoria", SEV_HIGH,
     "mprotect trocou uma pagina de memoria para executavel. Assinatura "
     "classica de shellcode desempacotado em runtime ou de JIT abusado."),
    (65536, "bpf_use", "uso de eBPF por terceiro", SEV_HIGH,
     "Chamada a bpf() por um processo que nao e o proprio coletor. E a mesma "
     "capacidade usada por rootkits modernos de eBPF; raro em processo comum."),
    (524288, "ns_change", "mudou de namespace", SEV_HIGH,
     "setns ou unshare. E o movimento central de uma fuga de conteiner: sair "
     "do isolamento para o namespace do host ou de outro conteiner."),
    (1024, "kmod_load", "carregou modulo de kernel", SEV_HIGH,
     "init_module ou finit_module fora do boot. Vetor classico de rootkit de "
     "kernel; administracao legitima normalmente passa por modprobe no boot."),
    (512, "cred_change", "mudanca de credencial (uid)", SEV_INFO,
     # Info on purpose: at Medium it counted for escalation (NIVEL_MINIMO_PARA_ESCALAR)
     # and promoted any sudo plus another Medium signal of the host to High.
     "commit_creds trocou o uid do processo. Acontece em todo sudo, su, programa "
     "setuid e servico que larga privilegio ao subir, e e a rotina do host. Por "
     "isso o sinal e so informativo: a troca para root sem sudo, su ou PAM entre "
     "os processos pais tem achado proprio (processo root sem mediador)."),
    (16384, "memfd_create", "criou memoria de arquivo anonima", SEV_LOW,
     "memfd_create monta a base da execucao fileless, mas tambem e uso "
     "corrente de software legitimo (systemd, navegadores, IPC via "
     "shared-memory). So vira execucao de fato quando o processo roda a "
     "partir dai; esse caso mais forte ja tem sinal proprio (binario "
     "apagado/memfd em execucao)."),
    (2048, "new_listener", "abriu porta de escuta", SEV_LOW,
     "bind() passou o socket a escutar. Rotina de qualquer servico, e "
     "tambem o primeiro passo de um shell reverso ou backdoor com porta "
     "propria."),
    (4096, "accepted_conn", "aceitou conexao de entrada", SEV_LOW,
     "inet_csk_accept: alguem do lado de fora se conectou a este processo. "
     "Rotina de servidor; util para saber quem entrou em processo que nao "
     "deveria aceitar conexao nenhuma."),
    (131072, "file_deleted", "apagou arquivo", SEV_LOW,
     "vfs_unlink. Volume normal e alto (rm, gerenciador de pacote); o "
     "julgamento fino sobre padrao anti-forense fica para a regra que cruza "
     "com o restante do comportamento do processo."),
    (262144, "file_renamed", "renomeou arquivo", SEV_LOW,
     "vfs_rename. Tao comum quanto apagar (rotacao de log, mv); mesma "
     "ressalva do sinal anterior."),
    # [C-170, 2026-11-24] File anti-forensics. LOW like delete and
    # rename: touch, cp -p, tar, logrotate and mkfifo do the same; the weight
    # comes from the rule that crosses it with the rest of the process.
    (33554432, "time_change", "alterou data de arquivo", SEV_LOW,
     "utimensat ou utimes: a data de acesso ou de modificacao de um arquivo foi "
     "trocada. E o que o touch -d e o cp -p fazem, e tambem o que se faz para "
     "esconder quando um arquivo foi plantado (timestomp, T1070.006)."),
    (67108864, "file_truncated", "zerou ou cortou arquivo", SEV_LOW,
     "truncate ou ftruncate: o arquivo continua existindo e o conteudo some. "
     "Rotacao de log por copytruncate faz isso; zerar um log de autenticacao "
     "para apagar o rastro tambem (T1070.002)."),
    # [F-436, 2026-12-01] New probes, the same on both engines.
    (268435456, "execveat", "executou por descritor (execveat)", SEV_MEDIUM,
     "execveat roda um programa a partir de um descritor aberto. Com um "
     "descritor de memfd_create e AT_EMPTY_PATH, e a execucao que nunca toca "
     "o disco (fileless, T1620); fora disso, uso raro em software comum."),
    (536870912, "setid_bit", "ligou bit setuid ou setgid", SEV_MEDIUM,
     "chmod ou fchmodat com setuid ou setgid. O instalador de pacotes faz isso "
     "nos binarios dele; fora dele, e o jeito de deixar uma porta de volta a "
     "root (T1548.001)."),
    (1073741824, "kernel_primitive", "criou io_uring ou userfaultfd", SEV_LOW,
     "io_uring_setup ou userfaultfd. Bancos de dados, QEMU e CRIU usam; o "
     "io_uring tambem faz E/S sem passar pelas chamadas de sistema que as "
     "outras sondas veem, e o userfaultfd e primitiva conhecida de exploracao "
     "de corrida no kernel."),
    (134217728, "special_file", "criou arquivo especial", SEV_LOW,
     "mknod ou mknodat: dispositivo de bloco ou de caractere, fifo ou socket "
     "criado por este processo. Fora do udev e de scripts com mkfifo, um "
     "dispositivo criado a mao da acesso direto a disco ou memoria."),
    (2097152, "dns_query", "consulta DNS observada", SEV_INFO,
     "Dominio resolvido pelo processo, capturado no proprio pacote. Puro "
     "registro por enquanto; e o insumo da analise de periodicidade de "
     "beaconing (regra futura, ainda nao implementada)."),

    # [2026-08-19] Signals of the SNI (C-022) and mount tree (C-023)
    # probes. The order inside the table follows severity, like the
    # rest: pivot_root in HIGH goes up, mount and SNI go down.
    (16777216, "pivot_root", "trocou a raiz do sistema de arquivos", SEV_HIGH,
     "pivot_root substitui a raiz que o processo enxerga. Fora de um runtime "
     "de conteiner iniciando um conteiner, e o passo que transforma uma troca "
     "de namespace em acesso efetivo a outra arvore de arquivos, e e a segunda "
     "metade de uma fuga de conteiner: a primeira (setns/unshare) ja tem "
     "sinal proprio, e as duas no mesmo processo descrevem a fuga inteira."),
    (8388608, "mount_op", "montou sistema de arquivos", SEV_LOW,
     "mount() executado por este processo. Volume normal e alto (systemd, "
     "autofs, runtime de conteiner, automontagem de midia). O que muda a "
     "leitura e a companhia: montagem com MS_BIND logo depois de uma troca de "
     "namespace e a forma corrente de trazer um caminho do host para dentro "
     "de um conteiner."),
    (2147483648, "ns_child", "criou processo em namespace novo", SEV_LOW,
     # [F-820] Low, as mounting is: measured on four distributions, systemd does it at each daemon-reload,
     # and podman, bwrap and browsers each time they start something isolated.
     "clone ou clone3 com CLONE_NEW*. Quem chama continua onde estava; quem nasce no namespace novo e o "
     "processo filho. O systemd, os runtimes de conteiner, o bwrap e os navegadores fazem isso na rotina. O que "
     "importa e o que o filho faz depois: montagem, troca de raiz e modulo tem sinal proprio nele."),
    (4194304, "tls_sni", "nome do destino em conexao TLS (SNI)", SEV_INFO,
     "Nome do servidor declarado em claro pelo proprio ClientHello, no socket "
     "da conexao. Alcanca o que o DNS nao alcanca: destino resolvido por "
     "cache, endereco fixo sem consulta, ou resolucao por DoH. Puro registro, "
     "como o DNS: o valor esta em cruzar o nome com listas de ameaca e em "
     "amarrar o nome ao fluxo que de fato aconteceu, e nao a uma consulta "
     "feita ao lado dele."),
)

# Display order is already the tuple order: from the heaviest to the lightest.

# From this level on the process goes to the front of the analyst queue.
NIVEL_ATENCAO = SEV_HIGH

# Coincidence of weighty signals raises one step (see ESCALATION in the header).
NIVEL_MINIMO_PARA_ESCALAR = SEV_MEDIUM

CORES = {
    SEV_CRITICAL: "#ff4d4d",
    SEV_HIGH: "#ff8c42",
    SEV_MEDIUM: "#ffd166",
    SEV_LOW: "#6bcB77",
    SEV_INFO: "#7fb3d5",
}

_ESCALA = (SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL)


def _inteiro(score):
    """
    The score as a non-negative integer.

    Negative becomes zero on purpose: in two's complement, -5 has almost all
    bits set, and the naive reading would flag eight simultaneous signals
    from a value that can only have come from corrupted data.
    """
    try:
        valor = int(score or 0)
    except (TypeError, ValueError):
        return 0
    return valor if valor > 0 else 0


def decode(score):
    """
    The signals present in a score, from the heaviest to the lightest.

    Returns a list of dicts with bit, key, label, severity and explanation. An empty
    list means no signal was raised, not that nobody looked.
    """
    valor = _inteiro(score)
    presentes = []
    for bit, chave, rotulo, severidade, explicacao in SINAIS:
        if valor & bit:
            presentes.append({"bit": bit, "key": chave, "label": rotulo,
                              "severity": severidade,
                              "explanation": explicacao})
    return presentes


def level(score):
    """
    Single level of a score, on the product severity scale.

    It is the highest level among the present signals, raised one step when two or
    more signals of level Medium or above coincide in the same process: signals that
    are common in isolation stop describing coincidence together.

    Returns None when no signal is present, so the caller can tell
    "looked and there was nothing" from "did not look" (D-020).
    """
    sinais = decode(score)
    if not sinais:
        return None

    ranks = [SEVERITY_ORDER.get(s["severity"], 0) for s in sinais]
    maior = max(ranks)

    piso = SEVERITY_ORDER[NIVEL_MINIMO_PARA_ESCALAR]
    if len([r for r in ranks if r >= piso]) >= 2:
        maior = min(maior + 1, len(_ESCALA) - 1)

    return _ESCALA[maior]


def rank(score):
    """Numeric weight of the level, for sorting. With no signal at all it is -1."""
    nivel = level(score)
    return SEVERITY_ORDER[nivel] if nivel else -1


def color(score):
    """Level color, unique across the whole interface."""
    nivel = level(score)
    return CORES.get(nivel, "#6bcB77") if nivel else "#555"


def needs_attention(score):
    """
    Whether this score puts the process at the front of the queue.

    Replaces the comparison `score >= 70`, which measured the sum of the bits and therefore
    promoted a defunct process and demoted a deleted binary.
    """
    return rank(score) >= SEVERITY_ORDER[NIVEL_ATENCAO]


def summary(score):
    """
    Short sentence with the present signals, for a tooltip and a narrow column.

    E.g.: "executa de diretorio gravavel + binario apagado em execucao".
    """
    from src.core.i18n import t
    sinais = decode(score)
    if not sinais:
        return ""
    # [AUD-215] Signal name in the request language.
    return " + ".join(t(s["label"]) for s in sinais)


def base_summary(score):
    """[F-514] The same sentence in the base text of the catalogue: what goes to the database."""
    return " + ".join(s["label"] for s in decode(score))


def unknown_bits(score):
    """
    Set bits this table cannot name.

    It exists for the same purpose as the unknown label in the tree: a new signal in the
    collector shows as an unknown signal instead of being discarded without a trace.
    """
    valor = _inteiro(score)
    conhecidos = 0
    for bit, _chave, _rotulo, _sev, _exp in SINAIS:
        conhecidos |= bit
    return valor & ~conhecidos
