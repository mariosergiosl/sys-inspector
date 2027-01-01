# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/badges.py
# DESCRIPTION: SINGLE registry of the context_tags labels that become a badge in the
#              process tree: icon, CSS class, short label and the
#              forensic/security meaning of each one.
#
# WHY:         There was a copy of this map in src/exporters/html_report.py
#              (to draw the badge) and another, hand-written and incomplete, in
#              src/exporters/web_assets.py (the top filter bar, only 11
#              buttons). The two lists of the same fact had already diverged before
#              F-201 (IMMUTABLE and DELETED had a badge but no filter) and
#              F-201 was about to repeat the mistake, adding 13 new badges with no
#              matching filter. D-028 asks that each present indicator
#              come with a stated next step; a badge nobody can
#              isolate in a tree of hundreds of processes is present only
#              formally. The fix is to have ONE list: badge and filter are born
#              from it, and a new signal that enters here gets both for free.
#
# [2026-08-18] MEANING: in the test of the badge legend popup,
#              the question was what each one represents in security and
#              forensic terms, not only the technical label. For the 13 badges that have a matching
#              bit in risk.SINAIS, the text comes from THERE (the same source
#              that already explains the signal in the anomaly score popup, D-021):
#              writing a SECOND text here, in parallel, would be the same
#              class of silent divergence that made this file
#              exist. The badges without a bit (SSH, SUDO, CONTAINER, EDR-WAIT) have
#              their own text, written here, because there is nowhere to pull it from.
#
# NOTE:        "INSPECTOR" does not go here: it is a synonym of "EDR/AV" handled
#              by string replacement before the lookup (see
#              html_report._render_badges), never a key of its own.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core import risk

# risk.SINAIS key -> explanation (the SAME one that feeds the
# anomaly score popup). Single source for the badges that have a matching bit.
_EXPLICACAO_POR_CHAVE_DE_RISCO = {
    chave: explicacao for _bit, chave, _rotulo, _sev, explicacao in risk.SINAIS
}


def _sig(chave_risco):
    """Forensic meaning of a badge that has a bit in risk.SINAIS."""
    return _EXPLICACAO_POR_CHAVE_DE_RISCO[chave_risco]


# key (the value in context_tags) -> (icon, css class, short label,
# forensic/security meaning).
TAG_MAP = {
    "SSH": ("🔌", "t-ssh", "Active SSH Connection",
            "Sessao SSH ativa: de entrada (o processo sshd da sessao) ou "
            "de saida (o cliente ssh). O servico sshd que apenas escuta, o "
            "ssh-agent e o ssh-keygen nao acendem. Rotina de administracao "
            "remota; o valor "
            "forense esta em cruzar QUEM entrou (loginuid) e QUANDO com o "
            "log de autenticacao do host, nao no badge isolado."),
    "SUDO": ("🛡️", "t-sudo", "Running via Sudo",
             "Rodando via sudo. Rotina de elevacao administrativa por si "
             "so; o que pede atencao e a troca de uid sem sudo, su ou PAM "
             "entre os processos pais, que tem achado proprio (processo "
             "root sem mediador)."),
    "MINER": ("⛏️", "t-miner", "Crypto Mining Signature", _sig("gpu_miner")),
    "UNSAFE": ("☢️", "t-unsafe", "Unsafe Path (/tmp, /dev/shm)",
               _sig("unsafe_exec") + " Cobre tambem biblioteca carregada de "
               "diretorio nao confiavel (mesmo badge, dois caminhos de "
               "deteccao: linha de comando e mapas de memoria)."),
    "EDR/AV": ("💊", "t-edr", "Security Inspectors - EDR/AV", _sig("inspector")),
    "EDR-WAIT": ("🧊", "t-edr", "Process Frozen by EDR/AV (Wchan Wait)",
                 "Processo congelado aguardando decisao de um EDR/AV via "
                 "fanotify (o kernel PAUSA o processo ate o inspector "
                 "responder). Congelamento prolongado pode ser o proprio "
                 "EDR travado, ou um ataque de negacao de servico contra "
                 "ele: o incidente pode estar no inspector, nao no alvo."),
    "GPU": ("🕹️", "t-gpu", "Accessing GPU Resources", _sig("gpu_miner")),
    "CONTAINER": ("📦", "t-cont", "Containerized Process",
                  "Processo dentro de um cont\u00eainer (identificado pelo "
                  "cgroup). Isola do host, mas tambem e o ponto de partida "
                  "de toda fuga de cont\u00eainer: o proximo passo a checar e o "
                  "badge NS_CHANGE (setns/unshare) no mesmo processo ou "
                  "nos descendentes dele."),
    "ZOMBIE": ("🧟", "t-zombie", "Zombie Process", _sig("zombie")),
    "IMMUTABLE": ("🔒", "t-immutable", "Immutable File Attribute", _sig("immutable")),
    # The binary vanished from disk while the process keeps running. It is one of
    # the strongest signals the tree carries: deleting the executable after
    # execution is a common technique to leave no sample for analysis
    # (ATT&CK T1070.004).
    "DELETED": ("👻", "t-deleted",
                "Binario apagado do disco com o processo em execucao",
                _sig("deleted_exe")),
    # [F-201] Badges of the 18 eBPF probes of 2026-08-17. tcp_v6_connect and
    # sched_process_exit are left out of this map on purpose: they do not go into
    # anomaly_score/context_tags, they are plain data shown elsewhere in the
    # report (connection list, process exit status).
    "CRED_CHANGE": ("🔑", "t-cred", "Mudanca de credencial (uid) via commit_creds",
                    _sig("cred_change")),
    "KMOD_LOAD": ("🧩", "t-kmod", "Carregou modulo de kernel (init_module/finit_module)",
                  _sig("kmod_load")),
    "NEW_LISTENER": ("👂", "t-listen", "Abriu porta de escuta (bind)",
                     _sig("new_listener")),
    "ACCEPTED_CONN": ("📥", "t-accept", "Aceitou conexao de entrada (inet_csk_accept)",
                      _sig("accepted_conn")),
    "MEM_ACCESS": ("🧠", "t-memacc", "Acessou memoria de outro processo (ptrace/process_vm_readv)",
                   _sig("mem_access")),
    "MEMFD_CREATE": ("🫥", "t-memfd", "Criou memoria de arquivo anonima (memfd_create)",
                     _sig("memfd_create")),
    "EXEC_MEM_GRANT": ("💣", "t-execmem", "Concedeu execucao a regiao de memoria (mprotect)",
                       _sig("exec_mem_grant")),
    "BPF_USE": ("🐝", "t-bpfuse", "Uso de eBPF por terceiro (bpf syscall)",
                _sig("bpf_use")),
    "FILE_DELETED": ("🗑️", "t-filedel", "Apagou arquivo (vfs_unlink)",
                     _sig("file_deleted")),
    "FILE_RENAMED": ("✏️", "t-filerename", "Renomeou arquivo (vfs_rename)",
                     _sig("file_renamed")),
    "NS_CHANGE": ("🚪", "t-nschange", "Mudou de namespace (setns/unshare)",
                  _sig("ns_change")),
    # [2026-08-20] An icon of ITS OWN. Before, it shared the radioactive one with UNSAFE, and
    # the KEXEC_LOAD filter was reported as broken on seeing the same symbol
    # in a row that had no kexec at all. Two signals with the same drawing
    # are a single signal to the eyes of whoever reads the screen.
    "KEXEC_LOAD": ("🐧", "t-kexec", "Carregou kernel via kexec_load", _sig("kexec_load")),
    "DNS_QUERY": ("🌐", "t-dns", "Consulta DNS observada", _sig("dns_query")),
    # [Lote 2] Probes of 2026-08-19. SNI is the pair of DNS (the same "with whom",
    # by another path); MOUNT_OP and PIVOT_ROOT are the pair of NS_CHANGE (the
    # second half of a container escape). An icon close to its relative on
    # purpose: whoever has learned one recognizes the other.
    "TLS_SNI": ("🔐", "t-sni", "Nome do destino em conexao TLS (SNI)",
                _sig("tls_sni")),
    "MOUNT_OP": ("🗄️", "t-mount", "Montou sistema de arquivos (mount)",
                 _sig("mount_op")),
    "PIVOT_ROOT": ("🌀", "t-pivot", "Trocou a raiz do sistema de arquivos (pivot_root)",
                   _sig("pivot_root")),
    # [C-170] Icons built with chr(): the new code stays US-ASCII.
    "TIME_CHANGE": (chr(0x23F1) + chr(0xFE0F), "t-timechange",
                    "Alterou data de arquivo (utimensat/utimes)", _sig("time_change")),
    "FILE_TRUNCATED": (chr(0x2702) + chr(0xFE0F), "t-truncate",
                       "Zerou ou cortou arquivo (truncate)", _sig("file_truncated")),
    "SPECIAL_FILE": (chr(0x1F529), "t-specialfile",
                     "Criou arquivo especial (mknod)", _sig("special_file")),
    # [F-436] Probes of 2026-12-01.
    "EXECVEAT": (chr(0x1F3AD), "t-execveat",
                 "Executou por descritor (execveat)", _sig("execveat")),
    "SETID_BIT": (chr(0x1F5DD), "t-setid",
                  "Ligou bit setuid ou setgid (chmod)", _sig("setid_bit")),
    "KERNEL_PRIMITIVE": (chr(0x1F9F0), "t-kprim",
                         "Criou io_uring ou userfaultfd", _sig("kernel_primitive")),
    "NS_CHILD": (chr(0x1F95A), "t-nschild",
                 "Criou processo em namespace novo (clone)", _sig("ns_child")),
}

# Badges drawn by their own path in _render_badges (they do not come from a
# single key in context_tags: NEW looks at node.is_new, NET ERR adds
# tree_tcp_drops+tree_tcp_retrans). Even so they need a filter, so the
# bar includes them MANUALLY in web_assets.py; here we only document the
# exclusion so whoever touches both places does not duplicate the button.
TAGS_FORA_DO_MAPA = ("NEW", "NET ERR", "WARN", "ZOMBIE_PARENT")
