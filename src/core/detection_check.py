# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/detection_check.py
# DESCRIPTION: Calibrates the gauge: compares what the scenario PRODUCED with what the
#              capture SAW.
#
# WHY:         The chaos_maker is the instrument that measures whether detection
#              works. An instrument that is never calibrated measures nothing: if an
#              artifact stops being detected, the result still looks
#              normal, and the wrong conclusion is indistinguishable from the right one.
#
#              The check must compare against the host REALITY, and not
#              against what the script says it did. A scenario module may
#              skip for lack of a tool (gcc, podman) and that is legitimate; what
#              cannot happen is an artifact existing on the host and the capture not seeing it.
#              They are different situations and the report separates them, because treating
#              both as failure would hide the only one that matters.
#
# NOTES:       Compatible with Python 3.6. Read-only.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging

LOG = logging.getLogger("DetectionCheck")

# Artifacts the scenario creates, with the label the capture should assign to
# each one. An empty label means it is enough for the process to be seen: not every
# artifact exists to trigger a specific signal, some exist to produce
# load or noise.
ARTEFATOS = (
    ("artifact_net.py", "", "trafego TCP/UDP/DNS"),
    ("artifact_fw.py", "", "conexoes bloqueadas por firewall"),
    ("artifact_io.py", "", "carga de disco"),
    ("artifact_unsafe.py", "UNSAFE", "biblioteca carregada de caminho gravavel"),
    ("artifact_zombie.py", "ZOMBIE", "processo zumbi"),
    ("artifact_fano.py", "", "simulacao de fanotify"),
    ("nice_test_low", "UNSAFE", "binario executado de caminho gravavel"),
    ("deleted_sleep", "DELETED", "binario apagado com o processo vivo"),
    ("kryptominer", "MINER", "assinatura de mineracao"),
    ("fake_edr", "EDR/AV", "processo que se apresenta como seguranca"),
    ("victim_loader", "", "processo congelado pelo falso EDR"),
    # [F-436] Seven low-frequency probes (MODULE 7.8 of the scenario).
    ("probe_f436_execveat", "EXECVEAT", "execucao por descritor (memfd)", ""),
    ("probe_f436_kexec_file", "KEXEC_LOAD", "kexec_file_load de kernel do cenario", ""),
    ("probe_f436_setuid", "SETID_BIT", "bit setuid em arquivo do cenario", ""),
    ("probe_f436_uring_uffd", "KERNEL_PRIMITIVE", "io_uring e userfaultfd", ""),
    ("probe_f436_vm_writev", "MEM_ACCESS", "escrita na memoria de outro processo", ""),
    # [F-279, F-071] Techniques of the Atomic Red Team catalogue (MODULE 7.9),
    # written into the scenario, without running the Atomic YAML (D-036). The expected
    # technique is checked in the capture FINDINGS, besides the mark.
    ("atomic_t1059_004_shell_reverso", "", "shell reverso para ouvinte local", "T1059.004"),
    ("atomic_t1548_001_setuid", "SETID_BIT", "setuid numa copia propria", "T1548.001"),
    ("si_chaos_renomeado", "", "utilitario renomeado (cp de /bin/sleep)", "T1036.003"),
    ("atomic_t1070_003_historico", "FILE_TRUNCATED", "historico do shell apagado", ""),
    ("atomic_t1070_006_data", "TIME_CHANGE", "data de arquivo alterada", ""),
    ("atomic_t1140_decodifica", "", "base64 decodificado para o shell", ""),
    ("atomic_t1552_004_chave", "", "chave privada falsa lida por programa alheio",
     "T1552.004"),
    # [F-539] The techniques the agent detects on a process, each one with a step that
    # touches only what the scenario itself creates.
    ("atomic_t1003_008_senhas", "", "arquivo de senhas falso lido por programa alheio", "T1003.008"),
    ("atomic_t1036_nome_de_thread", "", "programa com nome de thread do kernel", "T1036"),
    ("atomic_t1055_memoria", "", "pagina de memoria gravavel e executavel", "T1055"),
    ("atomic_t1068_namespace", "NS_CHANGE", "socket de pacotes em namespace de usuario proprio", "T1068"),
    ("atomic_t1222_002_imutavel", "", "arquivo imutavel em pasta temporaria", "T1222.002"),
    ("atomic_t1548_capacidade", "", "processo sem root com capacidade de rede", "T1548"),
    ("atomic_t1555_chaveiro", "", "chaveiro falso lido por programa alheio", "T1555"),
    ("atomic_t1555_003_navegador", "", "senhas falsas de navegador lidas por programa alheio", "T1555.003"),
    ("atomic_t1574_006_preload", "", "LD_PRELOAD no ambiente de um processo", "T1574.006"),
    ("atomic_t1611_conteiner", "NS_CHANGE", "processo com cara de conteiner que monta e troca de namespace",
     "T1611"),
    ("atomic_t1620_so_na_memoria", "", "programa executado so da memoria", "T1620"),
)

# Modules that depend on an external tool. With the tool missing, the scenario
# skips the module and the absence of the artifact is NOT a detection failure.
DEPENDENCIAS = {
    "artifact_unsafe.py": "gcc",
    "fake_edr": "gcc",
    "victim_loader": "gcc",
}

# Possible states of each artifact in the check.
OK = "ok"                    # exists on the host and the capture saw it
NAO_GERADO = "nao_gerado"    # not even the host has it: skipped module, not a failure
NAO_VISTO = "nao_visto"      # exists on the host and the capture did NOT see it: FAILURE
SEM_ROTULO = "sem_rotulo"    # the capture saw it, but did not assign the expected signal


def available_tools(candidatas=None):
    """
    Which tools required by the scenario exist on this host.

    It is what allows saying whether an artifact was missing because the module could not run
    or because it simply was not running. Without it the report assigns
    the absence to a cause that may not be the true one.
    """
    # shutil.which: the shell per tool had no timeout and interpolated the
    # name into the command line (AUD-024B).
    import shutil
    presentes = set()
    for ferramenta in (candidatas or set(DEPENDENCIAS.values())):
        if shutil.which(ferramenta):
            presentes.add(ferramenta)
    return presentes


def _artefato(item):
    """(name, mark, description, technique) of an ARTEFATOS row (3 or 4 fields)."""
    nome, rotulo, descricao = item[:3]
    return nome, rotulo, descricao, (item[3] if len(item) > 3 else "")


def _descendentes(pid, arvore):
    """
    [UX-043] PIDs of the children and grandchildren of pid in the captured tree.
    The scenario reverse shell is the /bin/sh opened by the script, not the script.
    """
    filhos = {}
    for p, dados in (arvore or {}).items():
        if isinstance(dados, dict) and dados.get("ppid") is not None:
            filhos.setdefault(str(dados.get("ppid")), []).append(str(p))
    # [F-792] No ceiling: the tree is finite and each process is visited once.
    saida, vistos = [str(pid)], {str(pid)}
    for atual in saida:
        for f in filhos.get(atual, []):
            if f not in vistos:
                vistos.add(f)
                saida.append(f)
    return saida[1:]


def _tecnica_vista(tecnica, pid, nome, achados, arvore=None):
    """
    [F-069] Some capture finding with the expected technique and tied to the
    artifact: by name, by pid or by the pid of a descendant (UX-043).
    """
    import json
    pids = [pid] if pid is not None else []
    if pid is not None and arvore:
        pids += _descendentes(pid, arvore)
    for f in achados or []:
        if not isinstance(f, dict) or f.get("technique") != tecnica:
            continue
        texto = json.dumps(f, default=str)
        if nome in texto or any(_pid_no_achado(f, p) for p in pids):
            return True
    return False


def _pid_no_achado(achado, pid):
    """
    [AUD-138] The pid shows in the finding as a value (evidence.pid, related_pids
    or "pid N" in the target), and not as a piece of another number: 12 does not match 1234.
    """
    import re
    alvo = str(pid)
    ev = achado.get("evidence") or {}
    if isinstance(ev, dict) and str(ev.get("pid")) == alvo:
        return True
    if alvo in [str(p) for p in (achado.get("related_pids") or [])]:
        return True
    return bool(re.search(r"\bpid %s\b" % re.escape(alvo), str(achado.get("target") or "")))


def check_detection(processos_do_host, arvore_capturada, ferramentas=None, achados=None):
    """
    Compares the host reality with what the capture recorded.

    PARAMETER processos_do_host: text with the system process listing
                                 (the output of `ps -eo pid,args`), used as the
                                 reference truth.
    PARAMETER arvore_capturada: dict pid -> process data, as the capture
                                produced it.
    PARAMETER ferramentas: set of tools present on the host. Without it, the
                           absence of a compiled artifact is assigned to the lack
                           of the tool even when it exists, which points to the
                           wrong cause.

    Returns the list of results per artifact and a summary. Failure is only
    NAO_VISTO and SEM_ROTULO: they are the cases where the host has the artifact and the
    tool does not represent it correctly.
    """
    resultados = []

    for item in ARTEFATOS:
        nome, rotulo_esperado, descricao, tecnica = _artefato(item)

        visto, pid_visto = None, None
        for pid, dados in (arvore_capturada or {}).items():
            if isinstance(dados, dict) and nome in (dados.get("cmd") or ""):
                visto, pid_visto = dados, pid
                break
        # [REV-048] An artifact in the captured tree was generated, even when it
        # had already ended when the process list was taken.
        no_host = nome in (processos_do_host or "") or visto is not None

        # [UX-043] faltou: what the capture did not bring ("marca", "tecnica" or
        # both), so the screen says what it expected instead of "(esperava )".
        faltou = []
        if not no_host:
            estado = NAO_GERADO
        elif visto is None:
            estado = NAO_VISTO
        else:
            if rotulo_esperado and rotulo_esperado not in (visto.get("context_tags") or []):
                faltou.append("marca")
            if tecnica and achados is not None and not _tecnica_vista(
                    tecnica, pid_visto, nome, achados, arvore_capturada):
                # [F-069] The mark exists, but the finding with the expected technique does not.
                faltou.append("tecnica")
            estado = SEM_ROTULO if faltou else OK

        resultados.append({
            "artifact": nome,
            "description": descricao,
            "expected_label": rotulo_esperado,
            "expected_technique": tecnica,
            "requires": DEPENDENCIAS.get(nome, ""),
            "tool_missing": bool(DEPENDENCIAS.get(nome)
                                 and ferramentas is not None
                                 and DEPENDENCIAS[nome] not in ferramentas),
            "state": estado,
            "faltou": faltou,
            "score": (visto or {}).get("anomaly_score", 0),
            "labels": list((visto or {}).get("context_tags") or []),
        })

    falhas = [r for r in resultados if r["state"] in (NAO_VISTO, SEM_ROTULO)]
    return {
        "results": resultados,
        "failures": falhas,
        "summary": {
            "ok": sum(1 for r in resultados if r["state"] == OK),
            "skipped": sum(1 for r in resultados if r["state"] == NAO_GERADO),
            "missed": sum(1 for r in resultados if r["state"] == NAO_VISTO),
            "unlabelled": sum(1 for r in resultados if r["state"] == SEM_ROTULO),
            "total": len(resultados),
        },
    }


def o_que_faltou(r, idioma=None):
    """
    [UX-043] Text of what the capture did not bring for a seen artifact: the
    mark on the process, the finding with the ATT&CK technique, or both.
    """
    from src.core.i18n import t
    faltou = r.get("faltou")
    if faltou is None:  # result stored before the field existed
        faltou = ["marca"] if r.get("expected_label") else ["tecnica"]
    partes = []
    if "marca" in faltou and r.get("expected_label"):
        partes.append(t("a marca %s no processo", idioma) % r["expected_label"])
    if "tecnica" in faltou and r.get("expected_technique"):
        partes.append(t("um achado %s ligado ao processo ou a um filho dele", idioma)
                      % r["expected_technique"])
    return t(" e ", idioma).join(partes) or "?"


def format_report(conferencia):
    """Text report, to run over ssh without depending on an interface."""
    linhas = ["%-22s %-12s %-10s %s" % ("ARTEFATO", "ESTADO", "SINAL", "OBSERVACAO")]
    simbolos = {OK: "ok", NAO_GERADO: "nao gerado", NAO_VISTO: "NAO VISTO",
                SEM_ROTULO: "SEM SINAL"}

    for r in conferencia["results"]:
        observacao = r["description"]
        if r["state"] == NAO_GERADO and r["tool_missing"]:
            observacao = "modulo pulado: este host nao tem %s" % r["requires"]
        elif r["state"] == NAO_GERADO and r["requires"]:
            observacao = ("nao estava em execucao na janela da captura "
                          "(%s existe neste host)" % r["requires"])
        elif r["state"] == NAO_GERADO:
            observacao = "nao estava em execucao na janela da captura"
        elif r["state"] == SEM_ROTULO:
            observacao = ("esperava %s, veio %s"
                          % (o_que_faltou(r), r["labels"] or "nada"))
        linhas.append("%-22s %-12s %-10s %s"
                      % (r["artifact"], simbolos[r["state"]],
                         r["expected_label"] or "-", observacao))

    s = conferencia["summary"]
    linhas.append("")
    # [F-793] Not running in the window is not a missing tool, and nothing seen proves nothing.
    sem_ferramenta = sum(1 for r in conferencia["results"] if r["state"] == NAO_GERADO and r["tool_missing"])
    linhas.append("%d detectados, %d pulados por falta de ferramenta, %d fora da janela da captura, "
                  "%d NAO VISTOS, %d sem o sinal esperado (de %d)"
                  % (s["ok"], sem_ferramenta, s["skipped"] - sem_ferramenta, s["missed"], s["unlabelled"],
                     s["total"]))
    if not s["ok"]:
        linhas.append("Nada foi detectado nesta captura: ela nao afere o termometro.")
    elif not conferencia["failures"]:
        linhas.append("Termometro aferido: nada que o host tem passou batido.")
    return "\n".join(linhas)
