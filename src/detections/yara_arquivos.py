# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/detections/yara_arquivos.py
# DESCRIPTION: Regras YARA sobre os executaveis dos processos com sinal (C-042).
#              Desligado por padrao: as regras sao do operador (pasta em
#              forensics.yara.rules_dir) e o modulo yara-python e opcional. So
#              os executaveis de processo com sinal ou de pasta gravavel sao
#              lidos, com teto de arquivos e de tamanho por captura (D-032: o
#              suficiente para identificar e direcionar). Sem o modulo ou sem
#              regras, o desfecho diz qual dos dois faltou.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import os

from src.core.findings import Finding, SEV_HIGH, SRC_HEURISTIC, CONF_PROBABLE, make_referral
from src.detections._comum import NaoExecutado, caminho, descricao_do_processo

META = {
    "nome": "yara_arquivos",
    "versao": "1.0",
    "descricao": "Regras YARA do operador sobre os executaveis dos processos com sinal",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "1.4.1",
    "emite": [],
}

PASTAS_GRAVAVEIS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")


def _config(contexto):
    return (((contexto.config or {}).get("forensics") or {}).get("yara") or {})


def carregar_regras(pasta, yara_mod):
    arquivos = dict((nome, os.path.join(pasta, nome)) for nome in sorted(os.listdir(pasta))
                    if nome.endswith((".yar", ".yara")))
    if not arquivos:
        raise NaoExecutado("nenhuma regra .yar ou .yara em %s" % pasta)
    return yara_mod.compile(filepaths=arquivos), sorted(arquivos)


def alvos(contexto, max_arquivos):
    """Executaveis a varrer: de processo com sinal ou de pasta gravavel, sem repetir."""
    vistos, saida = set(), []
    for pid, no in sorted((contexto.processos or {}).items(), key=lambda kv: str(kv[0])):
        if not isinstance(no, dict):
            continue
        exe = (no.get("exe_path") or "").replace(" (deleted)", "")
        if not exe or exe in vistos:
            continue
        if (no.get("anomaly_score") or 0) > 0 or exe.startswith(PASTAS_GRAVAVEIS):
            vistos.add(exe)
            saida.append((pid, no, exe))
        if len(saida) >= max_arquivos:
            break
    return saida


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
            raise NaoExecutado("modulo yara-python nao instalado")
    regras, nomes = carregar_regras(pasta, yara_mod)
    teto = int(cfg.get("max_mb", 20)) * 1048576
    achados = []
    for pid, no, exe in alvos(contexto, int(cfg.get("max_files", 50))):
        arquivo = caminho(contexto, "/proc", str(pid), "exe")
        if not os.path.exists(arquivo):
            arquivo = caminho(contexto, exe)
        try:
            if os.path.getsize(arquivo) > teto:
                continue
            with open(arquivo, "rb") as arq:
                dados = arq.read(teto)
        except OSError:
            continue
        for casou in regras.match(data=dados):
            achados.append(Finding(
                title="YARA rule %s matched %s" % (casou.rule, exe),
                severity=SEV_HIGH, source=SRC_HEURISTIC, category="ioc", target=exe,
                description=("An operator YARA rule matched the executable of a running "
                             "process."),
                evidence={"regra": casou.rule, "tags": list(getattr(casou, "tags", []) or []),
                          "arquivo_de_regras": nomes, "sha256": hashlib.sha256(dados).hexdigest(),
                          "processo": descricao_do_processo(pid, no)},
                confidence=CONF_PROBABLE,
                referral=make_referral("Analise do binario fora do host (engenharia reversa)",
                                       "a regra diz que o padrao existe, nao o que ele faz",
                                       exe)))
    return achados
