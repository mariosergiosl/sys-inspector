# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/yara_arquivos.py
# DESCRIPTION: YARA rules over the executables of processes with signals (C-042).
#              Off by default: the rules belong to the operator (folder in
#              forensics.yara.rules_dir) and the yara-python module is optional. Only
#              executables of processes with signals or from writable folders are
#              read, with a ceiling on files and size per capture (D-032: enough
#              to identify and direct). Without the module or without
#              rules, the outcome says which of the two was missing.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import logging
import os
import stat
import time

from src.core.findings import Finding, SEV_HIGH, SRC_HEURISTIC, CONF_PROBABLE, make_referral
from src.detections._comum import NaoExecutado, PASTAS_INSEGURAS, caminho, descricao_do_processo, root_primeiro

LOG = logging.getLogger("Deteccao")


def ler_executavel(contexto, pid, exe, teto, apagado=False):
    """
    Bytes of the process executable: through /proc/<pid>/exe (what runs, even
    deleted from disk). [AUD-138] Without it, the path on disk only when it
    is neither a symbolic link nor anything other than a regular file, and never for
    an executable marked "(deleted)" (the name on disk may already be another file).
    None when there is nothing to read or it exceeds the ceiling, which goes in the outcome.
    """
    arquivo = caminho(contexto, "/proc", str(pid), "exe")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if not os.path.exists(arquivo):
        # [F-625] exe comes without the mark: the node says whether the file was deleted.
        if not exe or apagado or exe.endswith(" (deleted)") or exe.startswith("/memfd:"):
            return None
        arquivo = caminho(contexto, exe)
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(arquivo, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        if info.st_size > teto:
            contexto.cortados.append(exe)
            return None
        with os.fdopen(fd, "rb") as arq:
            fd = None
            return arq.read(teto)
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


META = {
    "nome": "yara_arquivos",
    "versao": "1.1",
    "descricao": "Regras YARA do operador sobre os executaveis dos processos com sinal",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "1.4.1",
    "emite": [],
}

# [F-571] Until 2026-12-29: 50 executables in text order of the PID, and the ones above
# 20 MB skipped, with the module ending as complete. Measured that day on nine hosts: 25 to
# 53 distinct programs running.
MAX_ARQUIVOS = 500
MAX_MB = 100
TETO_S = 120.0
MOTIVO_ARQUIVOS = "regras YARA conferidas nos primeiros %s executaveis de %s"
MOTIVO_TEMPO = "a conferencia das regras YARA parou no limite de %s segundos: %s executavel(is) sem conferir"


def _config(contexto):
    return (((contexto.config or {}).get("forensics") or {}).get("yara") or {})


def carregar_regras(pasta, yara_mod):
    arquivos = dict((nome, os.path.join(pasta, nome)) for nome in sorted(os.listdir(pasta))
                    if nome.endswith((".yar", ".yara")))
    if not arquivos:
        raise NaoExecutado("nenhuma regra .yar ou .yara em %s" % pasta)
    return yara_mod.compile(filepaths=arquivos), sorted(arquivos)


def _identidade(contexto, pid, no, exe):
    try:
        st = os.stat(caminho(contexto, "/proc", str(pid), "exe"))
        return st.st_dev, st.st_ino
    except OSError:
        return (exe, pid) if no.get("exe_deleted") or no.get("exe_memfd") else exe


def alvos(contexto, max_arquivos):
    """
    Executables to scan: of processes with signals or from writable folders, no repeats,
    those of root first. More than the ceiling goes in the outcome.
    """
    vistos, saida = set(), []
    for pid, no in root_primeiro(contexto.processos):
        exe = (no.get("exe_path") or "").replace(" (deleted)", "")
        if not exe:
            continue
        if (no.get("anomaly_score") or 0) > 0 or exe.startswith(PASTAS_INSEGURAS) or no.get("exe_memfd"):
            # [F-626] By the file and not by its name: two programs in memory may have the same.
            chave = _identidade(contexto, pid, no, exe)
            if chave not in vistos:
                vistos.add(chave)
                saida.append((pid, no, exe))
    if len(saida) > max_arquivos:
        contexto.limites.append((MOTIVO_ARQUIVOS, [max_arquivos, len(saida)]))
    return saida[:max_arquivos]


def detectar(contexto, yara_mod=None):
    cfg = _config(contexto)
    if not cfg.get("enabled"):
        raise NaoExecutado("desligado (forensics.yara.enabled: false)")
    pasta = cfg.get("rules_dir") or ""
    if not os.path.isdir(pasta):
        raise NaoExecutado("pasta de regras ausente: %s" % (pasta or "forensics.yara.rules_dir"))
    if yara_mod is None:
        try:
            import yara as yara_mod
        except ImportError:
            from src.core import pacotes_requisitos, scap
            rel = scap.ler_os_release()
            raise NaoExecutado("modulo yara-python nao instalado. Como resolver: %s" % (
                pacotes_requisitos.instrucao("yara", "%s %s" % (
                    rel.get("id") or "", rel.get("id_like") or ""))))
    regras, nomes = carregar_regras(pasta, yara_mod)
    teto = int(cfg.get("max_mb", MAX_MB)) * 1048576
    tempo = max(1, int(cfg.get("timeout_s", 10)))
    achados = []
    prazo = time.time() + TETO_S
    escolhidos = alvos(contexto, int(cfg.get("max_files", MAX_ARQUIVOS)))
    for n, (pid, no, exe) in enumerate(escolhidos):
        if time.time() > prazo:
            contexto.limites.append((MOTIVO_TEMPO, ["%g" % TETO_S, len(escolhidos) - n]))
            break
        dados = ler_executavel(contexto, pid, exe, teto, bool(no.get("exe_deleted")))
        if dados is None:
            continue
        try:
            # [AUD-132] A rule with expensive backtracking does not hold up the capture.
            casados = regras.match(data=dados, timeout=tempo)
        except Exception as exc:
            LOG.warning("[YARA] pid %s (%s): %s: %s", pid, exe, type(exc).__name__, exc)
            contexto.cortados.append(exe)
            continue
        for casou in casados:
            achados.append(Finding(
                title="YARA rule %s matched %s" % (casou.rule, exe),
                severity=SEV_HIGH, source=SRC_HEURISTIC, category="ioc", target=exe,
                description=("An operator YARA rule matched the executable of a running "
                             "process."),
                evidence={"regra": casou.rule, "tags": list(getattr(casou, "tags", []) or []),
                          "arquivo_de_regras": nomes, "sha256": hashlib.sha256(dados).hexdigest(),
                          "processo": descricao_do_processo(pid, no), "pid": pid, "uid": no.get("uid")},
                confidence=CONF_PROBABLE,
                referral=make_referral("Analise do binario fora do host (engenharia reversa)",
                                       "a regra diz que o padrao existe, nao o que ele faz",
                                       exe)))
    return achados
