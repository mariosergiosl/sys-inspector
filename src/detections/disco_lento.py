# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/disco_lento.py
# DESCRIPTION: Disk slower than the others of the same kind (C-212). A program that
#              spreads its data over many disks goes at the pace of the slowest one,
#              and no single number of the host shows which. The average response
#              time of each disk in the capture window is compared with the median
#              of the other disks of its group. The failure inside the storage is
#              not visible from the host: the finding says which LUN to look at there.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED

META = {
    "nome": "disco_lento",
    "versao": "1.0",
    "descricao": "Disco com tempo de resposta muito acima dos outros do mesmo tipo",
    "custo": "captura",
    "precisa": ["discos"],
    "motor_minimo": "2.0.0",
    "emite": [],
}

MIN_OPERACOES = 20       # fewer than this says nothing about the disk
MIN_VIZINHOS = 2         # other disks of the group with enough operations
MS_MINIMO = 20.0         # below this the disk is not slow, only slower
VEZES = 5.0              # times the median of the others


def _mediana(valores):
    v = sorted(valores)
    m = len(v) // 2
    return v[m] if len(v) % 2 else (v[m - 1] + v[m]) / 2.0


def lentos(discos, contagem, tempo):
    """[(disk, median of the others, how many others)] for reads or for writes."""
    grupos = {}
    for d in discos:
        if (d.get(contagem) or 0) >= MIN_OPERACOES and d.get(tempo) is not None:
            grupos.setdefault(d.get("grupo"), []).append(d)
    saida = []
    for grupo in grupos.values():
        for d in grupo:
            outros = [o[tempo] for o in grupo if o is not d]
            if len(outros) < MIN_VIZINHOS:
                continue
            comum = _mediana(outros)
            if d[tempo] >= MS_MINIMO and d[tempo] >= VEZES * max(comum, 0.1):
                saida.append((d, comum, len(outros)))
    return saida


def detectar(contexto):
    achados = {}
    for contagem, tempo in (("leituras", "ms_leitura"), ("gravacoes", "ms_gravacao")):
        for d, comum, outros in lentos(contexto.discos or [], contagem, tempo):
            ev = achados.setdefault(d["disco"], {
                "disco": d["disco"], "nome": d.get("nome"), "wwid": d.get("wwid"),
                "lun": d.get("lun"), "modelo": d.get("modelo"), "discos_abaixo": d.get("abaixo"),
                "tamanho_bytes": d.get("tamanho"), "comparado_com": outros})
            ev[contagem] = d[contagem]
            ev[tempo] = d[tempo]
            ev[tempo + "_dos_outros"] = round(comum, 1)
    saida = []
    for disco, ev in sorted(achados.items()):
        saida.append(Finding(
            title="Disk slower than the others of its kind: %s" % (ev["nome"] or disco),
            severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="performance",
            target="/dev/%s" % disco,
            description=("The average response time of this disk in the capture is at least five times the "
                         "median of the other disks of the same kind. A program that spreads its data over "
                         "all of them, such as a database, waits for the slowest one."),
            evidence=dict((k, v) for k, v in ev.items() if v not in (None, "", [])),
            confidence=CONF_CONFIRMED,
            recommendation=("Give the WWID and the LUN of this disk to whoever looks after the storage and "
                            "ask for the state of its parity group and disks. On the host, check the "
                            "multipath paths and the kernel messages of the disk.")))
    return saida
