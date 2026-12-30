# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/memoria_crescente.py
# DESCRIPTION: Memory that grows until the program is restarted (C-214). Each capture
#              keeps the memory of the larger programs in the agent state folder; two
#              shapes become a finding:
#                - growth followed by a new process of the same program with little
#                  memory, twice or more in 24 hours: somebody, or the program
#                  itself, restarts it to get the memory back;
#                - growth in almost every capture for an hour or more, with the time
#                  left until the free memory of the host ends at the same pace.
#
#              Only programs with a single process: with several of the same command
#              a new process does not say which one it replaced.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import re
import time

from src.core.findings import Finding, SEV_LOW, SEV_MEDIUM, SRC_HEURISTIC, CONF_PROBABLE
from src.detections._comum import caminho, do_root, em_turnos, gravar_estado, ler_estado, nome_do_programa

META = {
    "nome": "memoria_crescente",
    "versao": "1.1",
    "descricao": "Memoria de um programa que cresce entre capturas ate ele ser reiniciado",
    "custo": "captura",
    "precisa": ["processos", "estado"],
    "motor_minimo": "2.0.0",
    "emite": [],
}

MB = 1024 * 1024
MIN_RSS = 50 * MB            # smaller programs are not followed
MAX_PROGRAMAS = 2000         # [F-571] it was 200, in silence; those of root are kept first
MOTIVO_PROGRAMAS = "memoria acompanhada em %s programas de %s"
MAX_AMOSTRAS = 40
DIA = 86400
MIN_CRESCIMENTO = 50 * MB    # and 1.5 times the start
MIN_REINICIOS = 2
MIN_AMOSTRAS_CONTINUA = 6
MIN_TEMPO_CONTINUA = 3600
MIN_CRESCIMENTO_CONTINUA = 200 * MB


def chave(no):
    """Identity of the program between captures: numbers of the command do not count."""
    comando = re.sub(r"\d+", "#", (no.get("cmd") or "")[:2000])
    return hashlib.sha256(("%s|%s|%s" % (no.get("uid"), no.get("exe_path"), comando))
                          .encode("utf-8", "replace")).hexdigest()[:24]


def _memoria_livre(contexto):
    try:
        with open(caminho(contexto, "/proc/meminfo"), "r", errors="replace") as arq:
            for linha in arq:
                if linha.startswith("MemAvailable:"):
                    return int(linha.split()[1]) * 1024
    except (IOError, OSError, ValueError, IndexError):
        pass
    return None


def cresceu(amostras):
    """True when the memory went up from the first to the last reading and never fell much."""
    if len(amostras) < 2:
        return False
    v = [a[1] for a in amostras]
    subidas = sum(1 for x, y in zip(v, v[1:]) if y >= x)
    return (v[-1] - v[0] >= MIN_CRESCIMENTO and v[-1] >= 1.5 * v[0]
            and subidas >= 0.8 * (len(v) - 1))


def atualizar(programas, processos, agora, limites=None):
    """
    Adds this capture to the state; returns {key: (pid, node)} of the followed programs.

    PARAMETER limites: list for the outcome (desfecho_da_leitura).
    """
    grupos = {}
    for pid, no in processos.items():
        if isinstance(no, dict) and no.get("exe_path") and not no.get("exited"):
            grupos.setdefault(chave(no), []).append((int(pid), no))
    vivos = {}
    for k, lista in grupos.items():
        if len(lista) != 1:
            programas.pop(k, None)
            continue
        pid, no = lista[0]
        rss = int(no.get("rss") or 0)
        p = programas.get(k)
        if p is None and rss < MIN_RSS:
            continue
        inicio = no.get("start_epoch")
        if p is None:
            p = programas[k] = {"pid": pid, "inicio": inicio, "amostras": [], "reinicios": []}
        if p["pid"] != pid or (inicio and p["inicio"] and abs(inicio - p["inicio"]) > 5):
            ultimo = p["amostras"][-1][1] if p["amostras"] else 0
            if cresceu(p["amostras"]) and rss <= 0.6 * ultimo:
                p["reinicios"].append({"quando": inicio or agora, "de": p["amostras"][0][1],
                                       "ate": ultimo, "depois": rss, "pid_antes": p["pid"],
                                       "pid_depois": pid, "ppid_depois": no.get("ppid")})
            p.update(pid=pid, inicio=inicio, amostras=[])
        p["amostras"].append([round(agora, 1), rss])
        if len(p["amostras"]) > MAX_AMOSTRAS:
            # Keeps the first and the last, and one of each two in the middle.
            p["amostras"] = p["amostras"][:1] + p["amostras"][1:-1:2] + p["amostras"][-1:]
        p["reinicios"] = [r for r in p["reinicios"] if agora - r["quando"] <= DIA][-20:]
        p["visto"], p["root"], p["uid"] = agora, do_root(no), no.get("uid")
        vivos[k] = (pid, no)
    for k in [k for k, p in programas.items() if agora - (p.get("visto") or 0) > DIA]:
        del programas[k]
    if len(programas) > MAX_PROGRAMAS:
        if limites is not None:
            limites.append((MOTIVO_PROGRAMAS, [MAX_PROGRAMAS, len(programas)]))
        ordem = sorted(programas, key=lambda k: (not programas[k].get("root"),
                                                 -(programas[k]["amostras"] or [[0, 0]])[-1][1]))
        # [F-627] After those of root, one program of each common user at a time.
        ordem = em_turnos(ordem, lambda k: 0 if programas[k].get("root") else programas[k].get("uid"))
        for k in ordem[MAX_PROGRAMAS:]:
            if not programas[k]["reinicios"]:
                del programas[k]
    return vivos


def _reiniciado(nome, pid, no, p):
    r = p["reinicios"]
    return Finding(
        title="Memory grows until the program is restarted: %s" % nome,
        severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="performance", target=nome,
        description=("The memory of this program grew between captures and fell each time a new process "
                     "took its place. That is the shape of memory that is never released and is only "
                     "recovered by a restart, planned or not."),
        evidence={"pid": pid, "comando": (no.get("cmd") or "")[:300],
                  "reinicios_em_24_horas": len(r),
                  "ultimos": ["%s: %d MB a %d MB, depois %d MB (pid %s, depois %s, pai %s)" % (
                      time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(x["quando"])), x["de"] // MB,
                      x["ate"] // MB, x["depois"] // MB, x["pid_antes"], x["pid_depois"],
                      x["ppid_depois"]) for x in r[-5:]]},
        confidence=CONF_PROBABLE,
        recommendation=("Compare the times of the restarts with the scheduled ones and with the log of "
                        "the program: a restart nobody planned may come from the program itself. Ask "
                        "the developer for the memory analysis of the component that grows."))


def _continua(nome, pid, no, p, livre):
    a = p["amostras"]
    tempo, ganho = a[-1][0] - a[0][0], a[-1][1] - a[0][1]
    if (len(a) < MIN_AMOSTRAS_CONTINUA or tempo < MIN_TEMPO_CONTINUA
            or ganho < MIN_CRESCIMENTO_CONTINUA or not cresceu(a)):
        return None
    ev = {"pid": pid, "comando": (no.get("cmd") or "")[:300], "de_mb": a[0][1] // MB,
          "ate_mb": a[-1][1] // MB, "horas_observadas": round(tempo / 3600.0, 1),
          "mb_por_hora": round(ganho / float(MB) / (tempo / 3600.0), 1)}
    horas = None
    if livre is not None:
        horas = livre / (ganho / float(tempo)) / 3600.0
        ev["horas_ate_acabar_a_memoria_livre"] = round(horas, 1)
    return Finding(
        title="Memory of the program keeps growing: %s" % nome,
        severity=SEV_MEDIUM if horas is not None and horas < 24 else SEV_LOW,
        source=SRC_HEURISTIC, category="performance", target=nome,
        description=("The memory of this program grew in almost every capture of the observed period. A "
                     "cache being filled grows and stops; memory that is never released does not stop."),
        evidence=ev, confidence=CONF_PROBABLE,
        recommendation=("Follow the next captures: if the growth does not stop, ask the developer for the "
                        "memory analysis before the host runs out of memory."))


def detectar(contexto):
    agora = float(contexto.agora or time.time())
    estado = ler_estado(contexto, "memoria_crescente", {})
    programas = estado.get("programas") if isinstance(estado.get("programas"), dict) else {}
    vivos = atualizar(programas, contexto.processos or {}, agora, contexto.limites)
    gravar_estado(contexto, "memoria_crescente", {"programas": programas})
    achados, livre = [], _memoria_livre(contexto)
    for k, (pid, no) in sorted(vivos.items(), key=lambda x: x[1][0]):
        p, nome = programas.get(k), nome_do_programa(no)
        if p is None:
            continue
        # The interpreter alone does not name the program.
        for parte in (no.get("cmd") or "").split()[1:]:
            if re.search(r"\.(py|jar|pl|rb|js|sh)$", parte):
                nome = "%s %s" % (nome, parte.rsplit("/", 1)[-1])
                break
        if len(p["reinicios"]) >= MIN_REINICIOS:
            achados.append(_reiniciado(nome, pid, no, p))
            continue
        f = _continua(nome, pid, no, p, livre)
        if f is not None:
            achados.append(f)
    return achados
