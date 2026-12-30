# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/snapshot_diff.py
# DESCRIPTION: Comparison between two captures of the same host.
#
# WHY:         An isolated capture answers "what the host looks like". The investigation
#              almost always asks something else: "what CHANGED since yesterday?".
#              On a host with hundreds of processes, that difference is invisible to the
#              naked eye, and it is exactly where the compromise lives: the process
#              that appeared, the finding that came up, the persistence planted between
#              one capture and the next.
#
# IDENTITY:    A PID does not identify a process across captures: the kernel reuses
#              numbers, and a repeated PID may be another program. The identity
#              used here combines the PID, the start the kernel recorded (starttime
#              of /proc/<pid>/stat, in ticks) and the boot, so that reuse shows as a
#              process that left and another that came in, which is the correct
#              reading. A capture made before 2.1.0 has no ticks: against it the
#              PID and the program decide, and the result says so.
#
# COST:        Runs on the SERVER, over already decrypted data. The report goes past
#              10MB; computing the difference in the analyst browser is not feasible.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import posixpath
import re

from src.core.findings import INCOMPLETO
from src.core.risk import needs_attention, rank as risk_rank

LOG = logging.getLogger("Diff")

# Fields whose change in a process that stayed alive has value for the
# investigation. CPU or memory usage is not compared: they oscillate by nature and
# would drown what matters.
CAMPOS_VIGIADOS = ("exe_path", "uid", "ppid", "cmd")
KTHREADD = 2


def thread_do_kernel(proc):
    """
    True for kthreadd and its children, which have no executable. A process that only
    took the name of a kworker has another parent, or a path, and is not one.
    """
    return (proc.get("pid") == KTHREADD or proc.get("ppid") == KTHREADD) and not str(
        proc.get("exe_path") or "").startswith("/")


def boot_da_captura(payload):
    """boot_id of the host when the capture was made, or ""."""
    payload = payload or {}
    custodia = payload.get("custody")
    return str(payload.get("boot_id") or (custodia.get("boot_id") if isinstance(custodia, dict) else "") or "")


def _ticks(proc):
    """Start recorded by the kernel, in ticks since the boot, or None."""
    valor = proc.get("start_ticks")
    return valor if isinstance(valor, int) and not isinstance(valor, bool) else None


def _programa(proc):
    """Executable of the process or, without one, the name of its program."""
    exe = str(proc.get("exe_path") or "").replace(" (deleted)", "")
    if exe.startswith("/"):
        return exe
    return "[kernel]" if thread_do_kernel(proc) else (str(proc.get("cmd") or "").split() or [""])[0]


def _mesmo_processo(antes, depois):
    """
    Whether the same PID, in two captures of the same boot, is the same process.

    With the ticks of the kernel on both sides they decide. start_time and start_epoch
    never do: the first was the date of the folder /proc/<pid>, which changes when the
    kernel drops its cache, and the second is rounded and depends on the clock (F-578).
    The command line does not enter: a live process that rewrites its own (masquerading,
    ATT&CK T1036) is a change, and not one that vanished and another that appeared.
    """
    a, b = _ticks(antes), _ticks(depois)
    if a is not None and b is not None:
        return a == b
    return _programa(antes) == _programa(depois)


def _casar(antes, depois, boot_antes, boot_depois):
    """
    (PIDs that are the same process in both captures, criterion used).

    The criterion is {"boot": True when the host restarted between them, "pelo_programa":
    how many PIDs present in both were compared without the start of the kernel}.
    """
    if boot_antes and boot_depois and boot_antes != boot_depois:
        return set(), {"boot": True, "pelo_programa": 0}
    comuns = [k for k in depois if k in antes]
    sem_ticks = sum(1 for k in comuns if _ticks(antes[k]) is None or _ticks(depois[k]) is None)
    return (set(k for k in comuns if _mesmo_processo(antes[k], depois[k])),
            {"boot": False, "pelo_programa": sem_ticks})


CRITERIO_TICKS = ("Mesmo processo: mesmo PID e mesmo inicio registrado pelo kernel, no mesmo boot.")
CRITERIO_PROGRAMA = (
    "%d processo(s) comparado(s) so pelo PID e pelo programa, porque uma das capturas nao tem o inicio registrado "
    "pelo kernel (captura anterior a 2.1.0, ou processo que terminou antes da leitura): um PID reutilizado pelo "
    "mesmo programa nao aparece como processo novo.")
CRITERIO_BOOT = "O host reiniciou entre as duas capturas: nenhum processo de antes pode ser o mesmo de depois."


def texto_do_criterio(criterio):
    """How the processes of the two captures were matched, for whoever reads the comparison."""
    if criterio.get("boot"):
        return CRITERIO_BOOT
    if criterio.get("pelo_programa"):
        return CRITERIO_PROGRAMA % criterio["pelo_programa"]
    return CRITERIO_TICKS


def _resumo(proc):
    """
    Lean version of a process, enough for the differences panel.

    Field names follow ProcessNode: the command line is `cmd` and the risk
    is `anomaly_score`. Reading fields that do not exist silently returns empty, and
    that is exactly what happened in the first version of this screen: the comparison
    worked, but showed only PID numbers, without saying which process it
    was.
    """
    return {"pid": proc.get("pid"),
            "ppid": proc.get("ppid"),
            "cmd": proc.get("cmd") or "",
            "user": proc.get("username") or "",
            "uid": proc.get("uid"),
            "exe_path": proc.get("exe_path") or "",
            "duration": proc.get("duration_str") or "",
            "started": proc.get("start_ts_abs") or "",
            "reasons": (proc.get("detection_reasons") or [])[:6],
            "connections": list(proc.get("connections") or [])[:5],
            "alert_score": proc.get("anomaly_score") or 0}


def _mapear_processos(payload):
    processos = (payload or {}).get("processes") or {}
    mapa = {}
    for proc in processos.values():
        if isinstance(proc, dict):
            mapa[proc.get("pid")] = proc
    return mapa


def _mapear_findings(payload):
    """
    Indexes findings by fingerprint.

    It is the field designed to be stable across captures; using the description text
    would make any rewording look like a new finding.
    """
    mapa = {}
    for f in (payload or {}).get("findings") or []:
        if isinstance(f, dict):
            chave = f.get("fingerprint") or "%s|%s" % (f.get("source"),
                                                       f.get("title"))
            mapa[chave] = f
    return mapa


# Collector of a persistence finding in a capture whose findings do not name theirs (an
# agent before 2.1.0): each one of these collectors has a technique of its own.
_COLETOR_DA_TECNICA = {
    "T1574.006": "ld.so.preload", "T1222.002": "immutable files", "T1543.002": "systemd", "T1053.003": "cron",
    "T1037": "startup scripts", "T1547.006": "kernel modules", "T1547": "udev", "T1556.003": "pam",
    "T1098.004": "authorized_keys", "T1548.003": "sudoers", "T1546.004": "user shell init"}
_SONDAS = "eBPF probes"
_PROCESSOS = "processes"
# These say nothing about a finding that does not name its collector.
_SEM_ACHADO_PROPRIO = ("host state", "host logs", "OpenSCAP", _SONDAS)


def _sem_versao(coletor):
    """Name of the collector without the version of the detection module, which changes."""
    return re.sub(r" v[0-9.]+\Z", "", str(coletor or ""))


def _dentro(caminho, pasta):
    """Whether the path is the folder or is inside it, folder by folder: /home/ana does not cover /home/ana2."""
    caminho, pasta = posixpath.normpath(caminho), posixpath.normpath(pasta)
    return caminho == pasta or caminho.startswith(pasta.rstrip("/") + "/")


def _pode_estar_na_parte_nao_lida(achado, item):
    """
    Whether the finding can be in what the incomplete collector did not read.

    True when it is not possible to say no: an outcome without the list of folders (above
    the ceiling), or a finding whose target has no path. A target can also be a list of
    folders ("/etc/sudoers, /etc/sudoers.d"), which includes what was not read in them.
    """
    pastas = item.get("nao_lidas")
    if not isinstance(pastas, list) or not pastas or not all(isinstance(p, str) for p in pastas):
        return True
    alvo = str(achado.get("target") or "")
    if any(_dentro(alvo, p) for p in pastas if alvo.startswith("/")):
        return True
    partes = [p for p in alvo.split(", ") if p.startswith("/")]
    if not partes:
        return True
    return len(partes) > 1 and any(_dentro(a, p) or _dentro(p, a) for a in partes for p in pastas)


def nao_conferido(achado, payload):
    """
    [F-569] Why a capture without this finding does not say that it is gone, or None.

    A finding can be missing because its collector did not finish: it failed, or did not
    run, which holds for every finding of it; or a folder could not be listed, which holds
    only for what can be in that folder. The answer is the outcome of that collector,
    {"coletor", "situacao", "motivo"}. A capture without outcomes says nothing about it.
    """
    desfecho = [d for d in (payload or {}).get("collector_outcome") or [] if isinstance(d, dict)]
    if not desfecho:
        return None

    def _resposta(item):
        return dict((c, item[c]) for c in ("coletor", "situacao", "motivo", "motivo_molde", "motivo_partes")
                    if item.get(c))

    por_nome = dict((_sem_versao(d.get("coletor")), d) for d in desfecho)
    abertos = dict((n, d) for n, d in por_nome.items() if d.get("situacao") != "concluido" and (
        d.get("situacao") != INCOMPLETO or _pode_estar_na_parte_nao_lida(achado, d)))
    if achado.get("source") == "ebpf" and _SONDAS in abertos:
        return _resposta(abertos[_SONDAS])
    persistencia = achado.get("source") == "persistence"
    declarado = achado.get("coletor")
    nome = _sem_versao(declarado)
    if not nome and persistencia and achado.get("technique") in _COLETOR_DA_TECNICA:
        nome = "persistence: %s" % _COLETOR_DA_TECNICA[achado["technique"]]
    if nome:
        if nome in por_nome:
            if nome in abertos:
                return _resposta(abertos[nome])
            # [F-587] The module finished, over a list of processes that was cut.
            if _PROCESSOS in abertos and "pid:" in str(achado.get("target") or ""):
                return _resposta(abertos[_PROCESSOS])
            return None
        # The whole group failed before the outcome of each one.
        grupo = "persistence" if persistencia else "detection modules" if nome.startswith("deteccao ") else None
        if grupo in abertos:
            return _resposta(abertos[grupo])
        return {"coletor": declarado, "situacao": "nao executado"} if declarado else None
    for n in sorted(abertos):
        if (abertos[n].get("situacao") in ("falhou", INCOMPLETO) and n not in _SEM_ACHADO_PROPRIO
                and n.startswith("persistence") == persistencia):
            return _resposta(abertos[n])
    return None


def achados_pendentes(anterior, atual):
    """
    Findings already seen that the newer capture could not check, to go on with the
    series: the next complete capture says whether they are still there or gone.
    """
    vistos = dict(_mapear_findings({"findings": (anterior or {}).get("achados_pendentes")}))
    vistos.update(_mapear_findings(anterior))
    agora = _mapear_findings(atual)
    return [vistos[k] for k in vistos if k not in agora and nao_conferido(vistos[k], atual)]


def diff_snapshots(anterior, atual):
    """
    Compares two already decrypted captures and returns what changed.

    PARAMETER anterior: payload of the older capture.
    PARAMETER atual: payload of the more recent capture.

    Returns a dictionary with processes that appeared, vanished or were
    changed, new and resolved findings, and a countable summary. A finding whose
    collector did not finish in the capture that lacks it is neither new nor gone: it
    goes in findings["unchecked"], with "nao_conferido" (why, and in which capture).
    """
    antes = _mapear_processos(anterior)
    depois = _mapear_processos(atual)

    mesmos, criterio = _casar(antes, depois, boot_da_captura(anterior), boot_da_captura(atual))
    surgiram = [_resumo(depois[k]) for k in depois if k not in mesmos]
    sumiram = [_resumo(antes[k]) for k in antes if k not in mesmos]

    alterados = []
    for chave in depois:
        if chave not in mesmos:
            continue
        mudancas = {}
        # A kworker carries in its name the work of the moment ("kworker/u5:0-flush-8:0"):
        # the new name is not a change, and only a thread of the kernel in both captures counts.
        so_kernel = thread_do_kernel(antes[chave]) and thread_do_kernel(depois[chave])
        for campo in CAMPOS_VIGIADOS:
            if campo == "cmd" and so_kernel:
                continue
            velho = antes[chave].get(campo)
            novo = depois[chave].get(campo)
            if velho != novo:
                mudancas[campo] = {"antes": velho, "depois": novo}
        if mudancas:
            item = _resumo(depois[chave])
            item["changes"] = mudancas
            alterados.append(item)

    f_antes = _mapear_findings(anterior)
    f_depois = _mapear_findings(atual)

    # [F-569] In the series, a finding the older capture could not check but an earlier
    # one had is not new; it is gone only when the newer capture did check.
    pendentes = _mapear_findings({"findings": (anterior or {}).get("achados_pendentes")})
    novos, sumidos, sem_conferir = [], [], []
    for k in f_depois:
        if k not in f_antes and k not in pendentes:
            falta = nao_conferido(f_depois[k], anterior)
            if falta:
                sem_conferir.append(dict(f_depois[k], nao_conferido=dict(falta, em="antes")))
            else:
                novos.append(f_depois[k])
    # A finding that stopped showing is not necessarily a resolved
    # problem: it may have been deleted to cover tracks. That is why it is
    # reported as "vanished", not as "fixed".
    for k in list(f_antes) + [p for p in pendentes if p not in f_antes]:
        if k in f_depois:
            continue
        achado = f_antes.get(k) or pendentes[k]
        falta = nao_conferido(achado, atual)
        if not falta:
            sumidos.append(achado)
        elif k in f_antes:
            sem_conferir.append(dict(achado, nao_conferido=dict(falta, em="depois")))

    # Sorted by risk LEVEL, not by score value: sorting by the integer
    # put a defunct process above a deleted binary.
    def _ordem(proc):
        return (-risk_rank(proc.get("alert_score")), proc.get("pid") or 0)

    surgiram.sort(key=_ordem)
    sumiram.sort(key=_ordem)

    return {
        "processes": {"appeared": surgiram,
                      "disappeared": sumiram,
                      "changed": alterados},
        "findings": {"new": novos, "gone": sumidos, "unchecked": sem_conferir},
        "identity": criterio,
        "summary": {"appeared": len(surgiram),
                    "disappeared": len(sumiram),
                    "changed": len(alterados),
                    "findings_new": len(novos),
                    "findings_gone": len(sumidos),
                    "findings_unchecked": len(sem_conferir),
                    "total_before": len(antes),
                    "total_after": len(depois)},
    }


# ------------------------------------------------------------------------------
# READING OF WHAT CHANGED
# ------------------------------------------------------------------------------
# A list of PIDs is not analysis. The operator needs to know, without opening the report,
# whether something that changed deserves attention and WHY. The labels below answer
# concrete questions, and each one only shows when there is evidence that supports it.
ROTULO_CRITICO = ("critico", "&#128308;",
                  "Risco alto o bastante para ser examinado primeiro")
ROTULO_REDE = ("rede", "&#127760;",
               "Tinha conexao de rede ativa no momento da captura")
ROTULO_CAMINHO = ("caminho suspeito", "&#9888;",
                  "Executa a partir de diretorio gravavel por qualquer um")
ROTULO_ROOT = ("root", "&#128081;",
               "Rodava como root: o alcance de um comprometimento e total")
ROTULO_ORFAO = ("reparentado", "&#128128;",
                "Pai e o init: perdeu o processo que o criou, o que apaga a "
                "origem")

# Who deserves immediate examination is decided by src/core/risk.py, from the SIGNALS
# present in the score. The numeric threshold that existed here (>= 70) measured the sum of
# a bit field: it promoted a defunct process (128) and demoted a deleted
# binary running from a writable directory (8+2=10).


def classify(proc):
    """
    Returns the labels that apply to a process that appeared or vanished.

    They are verifiable statements about the collected evidence, not conclusions: each
    label says what was observed and leaves the judgement to the analyst.
    """
    rotulos = []

    if needs_attention(proc.get("alert_score")):
        rotulos.append(ROTULO_CRITICO)

    if proc.get("connections"):
        rotulos.append(ROTULO_REDE)

    motivos = " ".join(proc.get("reasons") or []).lower()
    if "unsafe" in motivos or "/tmp" in motivos or "/dev/shm" in motivos:
        rotulos.append(ROTULO_CAMINHO)

    if proc.get("uid") == 0:
        rotulos.append(ROTULO_ROOT)

    # A process whose parent is init was born from someone already dead. In an
    # investigation that matters: the chain that would explain the origin was lost.
    if proc.get("ppid") == 1 and proc.get("pid") != 1:
        rotulos.append(ROTULO_ORFAO)

    return rotulos


def summarize_risk(itens):
    """Counts how many of the listed processes deserve immediate attention."""
    return sum(1 for p in itens if needs_attention(p.get("alert_score")))


def build_timeline(capturas, minimo=2):
    """
    How many times each command line appeared across the captures.

    Answers the question an isolated capture cannot reach: "did this run once
    or does it run always?". An artifact that reappears every few minutes has
    active persistence; one that appeared a single time may have been a manual action.
    The difference changes the incident response.

    PARAMETER capturas: list of decrypted payloads, from the oldest to the newest.
    PARAMETER minimo: ignores what appeared fewer times than this, so the screen does not
                      become an inventory of the whole system.
    """
    ocorrencias = {}
    for indice, payload in enumerate(capturas):
        vistos = set()
        for proc in ((payload or {}).get("processes") or {}).values():
            if not isinstance(proc, dict):
                continue
            cmd = (proc.get("cmd") or "").strip()
            if not cmd or cmd in vistos:
                continue
            vistos.add(cmd)
            registro = ocorrencias.setdefault(
                cmd, {"cmd": cmd, "count": 0, "captures": [],
                      "max_score": 0, "pids": []})
            registro["count"] += 1
            registro["captures"].append(indice)
            # Keeps the score of the HIGHEST RISK occurrence, and not the largest
            # integer. They are different things in a bit field: 128 (defunct) is
            # numerically larger than 10 (deleted binary in /dev/shm) and
            # replaced precisely what mattered. Bits of distinct processes are not
            # combined, which would describe a process that never existed.
            score = proc.get("anomaly_score") or 0
            if risk_rank(score) > risk_rank(registro["max_score"]):
                registro["max_score"] = score
            if len(registro["pids"]) < 12:
                registro["pids"].append(proc.get("pid"))

    resultado = [r for r in ocorrencias.values() if r["count"] >= minimo]
    # What reappears a lot and with high risk comes first: it is the combination that
    # describes active persistence. The "high" criterion is the level of the present
    # signals, not the value of the bit field.
    resultado.sort(key=lambda r: (-risk_rank(r["max_score"]), -r["count"]))
    return resultado


def has_changes(resultado):
    """Says whether there was any difference, so the panel does not open an empty screen."""
    resumo = (resultado or {}).get("summary") or {}
    return any(resumo.get(k) for k in ("appeared", "disappeared", "changed",
                                       "findings_new", "findings_gone", "findings_unchecked"))
