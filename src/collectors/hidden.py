# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/hidden.py
# DESCRIPTION: Looks for processes and ports the system hides from itself.
#
# WHY:         A user space rootkit does not delete the process: it deletes the
#              answer the tools give about it. `ps` reads /proc, and a
#              tampered /proc (or a replaced ps) leaves out what matters. The
#              detection here does not trust a single answer: it asks the same
#              thing through independent paths and treats the DIVERGENCE as the
#              finding.
#
# METHOD:      A process the kernel schedules but that does not show in the
#              /proc listing can only be explained by hiding. The same
#              reasoning holds for a port that is in use but is not in the
#              connection table.
#
# LIMITS:      This detects INCONSISTENCY, not a rootkit. A process born
#              or dying between the two reads produces a legitimate divergence, and
#              that is why confirmation requires the discrepancy to persist. A
#              kernel rootkit that lies to both paths at the same time
#              is not caught here, and saying so is more honest than suggesting a
#              guarantee the method does not give.
#
# NOTES:       Compatible with Python 3.6. Read-only, no external
#              dependency: runs on the host under investigation without changing state.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import ctypes
import errno
import logging

from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SRC_HEURISTIC,
                               CONF_PROBABLE, CONF_HEURISTIC, CUSTODY_NONE,
                               make_referral)

LOG = logging.getLogger("Hidden")

PROC = "/proc"

# Range scanned in the second read. Covers the usual PID space without turning
# the check into a noticeable cost on the inspected host.
PID_MAX_PADRAO = 65536

# How many times the divergence must repeat to become a finding. A process
# born or dying between the reads diverges once, legitimately; one that
# hides keeps diverging.
CONFIRMACOES = 2

# [F-571] What the scan now running could not read. Until 2026-12-29 a failure only went to
# the log, and the collector ended as complete: "no hidden process" without having looked.
_FALHAS = []
MOTIVO_SEM_LISTAGEM = "a listagem de %s falhou: processos ocultos nao conferidos" % PROC


def _pids_listados():
    """PIDs that /proc admits to having, which is what `ps` sees."""
    try:
        return set(int(nome) for nome in os.listdir(PROC) if nome.isdigit())
    except OSError as exc:
        # None, not an empty set: with an empty listing, every live PID of the
        # host looked absent from it and was flagged as hidden (2026-11-20).
        LOG.error("Listing %s failed: %s", PROC, exc)
        if MOTIVO_SEM_LISTAGEM not in _FALHAS:
            _FALHAS.append(MOTIVO_SEM_LISTAGEM)
        return None


def _le_inteiro(caminho):
    """Integer from a /proc/sys file, or None."""
    try:
        with open(caminho, errors="replace") as fh:
            return int(fh.read().strip())
    except (IOError, OSError, ValueError):
        return None


def limite_da_faixa(maior_visivel=0):
    """
    Highest PID to scan.

    It was fixed at 65536, and hosts with a larger pid_max (4194304 is common today)
    allocate PIDs above that: a process hidden there was never tested. Scanning
    up to the whole pid_max would cost millions of tests, so the range goes up to the
    last allocated PID (ns_last_pid) with a margin, never below 65536 and never
    above pid_max.

    PARAMETER maior_visivel: highest PID listed in /proc. After the allocation
    wraps around pid_max, ns_last_pid becomes low again while old processes
    are still alive with high PIDs; without this floor, the range shrank to
    65536 and left those PIDs out of the test.
    """
    pid_max = _le_inteiro("%s/sys/kernel/pid_max" % PROC) or PID_MAX_PADRAO
    ultimo = _le_inteiro("%s/sys/kernel/ns_last_pid" % PROC) or 0
    return min(pid_max, max(PID_MAX_PADRAO, ultimo + 4096,
                            (maior_visivel or 0) + 4096))


def _tarefas_conhecidas():
    """
    Every identifier the system admits: processes AND threads.

    The kernel answers a signal both for a process and for a thread, but
    /proc only lists the group leader at the top. Comparing with the top
    listing therefore marked as hidden every thread of every process with more
    than one, which on a common host means dozens of false accusations. A false
    positive here is expensive: it leads the analyst to treat a clean host as compromised.
    """
    conhecidos = _pids_listados()
    if conhecidos is None:
        return None
    for pid in list(conhecidos):
        try:
            for tid in os.listdir("%s/%d/task" % (PROC, pid)):
                if tid.isdigit():
                    conhecidos.add(int(tid))
        except OSError:
            # The process ended during the scan; nothing to conclude from it.
            continue
    return conhecidos


def _pid_existe(pid):
    """
    Asks the kernel whether the PID exists, without going through the /proc listing.

    Signal 0 delivers nothing to the process: it only makes the kernel answer whether
    it exists and whether there is permission. EPERM confirms existence as much as
    success does, and the distinction matters: a process of another user exists even
    if it cannot be signaled.
    """
    try:
        os.kill(pid, 0)
        return True
    except OSError as exc:
        if exc.errno == errno.EPERM:
            return True
        if exc.errno == errno.ESRCH:
            return False
        return False


def _existentes_acima(inicio, fim):
    """
    [F-668] PIDs above the usual range that exist for the kernel.

    getpgid(2) answers for any process or thread without asking for permission, and called
    straight from the C library it costs about a tenth of os.kill, which raises an exception
    for each free PID: 4 million of them took 12 seconds.
    """
    if fim < inicio:
        return []
    try:
        getpgid = ctypes.CDLL(None).getpgid
    except (OSError, AttributeError, TypeError):
        return [pid for pid in range(inicio, fim + 1) if _pid_existe(pid)]
    faixa = range(inicio, fim + 1)
    return [pid for pid, grupo in zip(faixa, map(getpgid, faixa)) if grupo >= 0]


def _detalhe(pid):
    """
    Everything that can still be learned about a PID hidden from the listing.

    A rootkit usually hides the directory from the listing without being able to
    remove direct access, so reading the exact path often returns exactly
    what was meant to be hidden.
    """
    dados = {"pid": pid}
    for campo, caminho in (("cmdline", "cmdline"), ("comm", "comm"),
                           ("status", "status")):
        try:
            with open("%s/%d/%s" % (PROC, pid, caminho), "rb") as fh:
                bruto = fh.read(4096).replace(b"\x00", b" ").strip()
                dados[campo] = bruto.decode("utf-8", "replace")[:400]
        except (IOError, OSError):
            continue
    try:
        dados["exe"] = os.readlink("%s/%d/exe" % (PROC, pid))
    except (IOError, OSError):
        pass
    return dados


def find_hidden_pids(pid_max=None, confirmacoes=CONFIRMACOES):
    """
    Scans the PID range and returns those that exist for the kernel but not for
    the /proc listing.

    PARAMETER pid_max: highest PID tested.
    PARAMETER confirmacoes: how many passes the divergence must repeat.

    Each pass re-tests only the suspects of the previous one, not the whole range:
    the confirmation cost stays close to zero, and what survives every pass
    cannot be explained by a short-lived process.
    """
    suspeitos = None
    for _ in range(max(1, confirmacoes)):
        listados = _tarefas_conhecidas()
        if listados is None:
            # Without the listing there is no comparison: not measured, never "all
            # hidden".
            LOG.error("Hidden process scan not performed: %s not readable",
                      PROC)
            return []
        if pid_max is None:
            pid_max = limite_da_faixa(max(listados) if listados else 0)
        if suspeitos is None:
            faixa = list(range(1, min(pid_max, PID_MAX_PADRAO) + 1)) + _existentes_acima(PID_MAX_PADRAO + 1, pid_max)
        else:
            faixa = sorted(suspeitos)
        rodada = set(pid for pid in faixa
                     if pid not in listados and _pid_existe(pid))
        suspeitos = rodada if suspeitos is None else (suspeitos & rodada)
        if not suspeitos:
            return []
    return sorted(suspeitos)


def _divergencia_de_threads(pid):
    """(declared, listed) when Threads: and task/ diverge; else None."""
    try:
        with open("%s/%d/status" % (PROC, pid), "r", errors="replace") as fh:
            declarado = 0
            for linha in fh:
                if linha.startswith("Threads:"):
                    declarado = int(linha.split()[1])
                    break
        reais = len(os.listdir("%s/%d/task" % (PROC, pid)))
    except (IOError, OSError, ValueError, IndexError):
        # A process that ended during the read: it is evidence of nothing.
        return None
    if declarado and reais and declarado != reais:
        return declarado, reais
    return None


def find_hidden_threads(confirmacoes=CONFIRMACOES):
    """
    Processes whose declared thread count does not match what is in task/.

    Hiding a thread is cheaper for the attacker than hiding the whole process,
    and it goes unnoticed by any tool that only counts processes.

    The divergence must repeat in every pass, as in the PID
    scan: a process that creates or ends a thread between reading status and
    reading task/ diverges once and is evidence of nothing (until 2026-11-20 one
    read was enough).
    """
    suspeitos = None
    for _ in range(max(1, confirmacoes)):
        faixa = ((_pids_listados() or ()) if suspeitos is None
                 else sorted(suspeitos))
        rodada = {}
        for pid in faixa:
            d = _divergencia_de_threads(pid)
            if d:
                rodada[pid] = d
        if suspeitos is None:
            suspeitos = rodada
        else:
            suspeitos = dict((pid, rodada[pid]) for pid in suspeitos
                             if pid in rodada)
        if not suspeitos:
            return []
    return [{"pid": pid, "declared": d[0], "listed": d[1]}
            for pid, d in sorted(suspeitos.items())]


def collect_hidden(falhas=None):
    """
    Turns the divergences found into Findings.

    PARAMETER falhas: list that receives the reason of each part that could not be done.
    What the other part found is still returned.

    Severity is high for a hidden PID because no legitimate configuration
    produces that state, and medium for a thread divergence, where a read
    race is still a plausible explanation.
    """
    achados = []
    del _FALHAS[:]

    try:
        for pid in find_hidden_pids():
            detalhe = _detalhe(pid)
            achados.append(Finding(
                title="Processo ativo ausente da listagem de /proc (PID %d)" % pid,
                severity=SEV_HIGH,
                source=SRC_HEURISTIC,
                category="hidden",
                target="pid:%d" % pid,
                description=(
                    "O kernel confirma que este PID existe, mas ele nao aparece "
                    "na listagem de /proc, que e a fonte usada por ps e top. "
                    "Nao ha configuracao legitima que produza essa divergencia; "
                    "ocultacao deliberada e a explicacao esperada. A divergencia "
                    "foi confirmada em leituras sucessivas, o que descarta um "
                    "processo de vida curta."),
                evidence=detalhe,
                technique="T1014",
                confidence=CONF_PROBABLE,
                custody={"level": CUSTODY_NONE},
                recommendation=(
                    "Preservar a memoria do host ANTES de qualquer intervencao: "
                    "matar o processo destroi a evidencia. Comparar com uma "
                    "listagem obtida por outro caminho e verificar a integridade "
                    "dos binarios de ps, top e do proprio modulo de /proc."),
                # [C-135] Hiding can only be explained with the host memory.
                referral=make_referral(
                    "Aquisicao de memoria do host e analise do que oculta o processo",
                    "a ocultacao acontece no kernel ou na biblioteca, fora do alcance da captura",
                    "pid:%d" % pid)))
    except Exception as exc:
        LOG.error("Hidden PID scan failed: %s", exc)
        _FALHAS.append("%s: %s" % (type(exc).__name__, exc))

    try:
        for item in find_hidden_threads():
            achados.append(Finding(
                title="Contagem de threads divergente no PID %d" % item["pid"],
                severity=SEV_MEDIUM,
                source=SRC_HEURISTIC,
                category="hidden",
                target="pid:%d" % item["pid"],
                description=(
                    "O processo declara %d threads mas %d aparecem em task/. "
                    "Esconder uma thread custa menos ao atacante do que esconder "
                    "o processo inteiro e escapa de qualquer ferramenta que so "
                    "conte processos. Uma leitura feita durante criacao ou "
                    "termino de thread tambem produz essa diferenca, entao o "
                    "achado pede confirmacao antes de conclusao."
                    % (item["declared"], item["listed"])),
                evidence=item,
                technique="T1014",
                confidence=CONF_HEURISTIC,
                custody={"level": CUSTODY_NONE},
                recommendation=(
                    "Repetir a leitura: se a diferenca persistir em capturas "
                    "sucessivas, deixa de ser explicavel por corrida de leitura.")))
    except Exception as exc:
        LOG.error("Hidden thread scan failed: %s", exc)
        _FALHAS.append("%s: %s" % (type(exc).__name__, exc))
    if falhas is not None:
        falhas.extend(_FALHAS)

    return achados
