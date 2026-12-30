# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/correlation.py
# DESCRIPTION: Several weak signals become a conclusion none of them supports alone.
#
# WHY:         The tool already produces individual findings, and each one,
#              alone, is too weak to justify action. A process in
#              /tmp happens; an outgoing connection happens; a process that
#              reappears happens. None of the three, isolated, makes anyone act.
#
#              The three TOGETHER, in the same process, are not three observations: they are
#              one, and it has a name. That is the difference between a list of
#              alerts and a conclusion, and it is the only thing that turns ATT&CK
#              from a label into a chain.
#
# CONFIDENCE:  No rule asserts compromise. Each one says what was
#              observed, which signals support it and what to check next.
#              The decision stays with the analyst, and the rule exists to
#              bring them an assembled case, not a verdict.
#
# ORDER:       The rules that depend on SEQUENCE use the instant corrected
#              by the clock offset. Without it, "A happened before B" across
#              different hosts is a guess that looks like a fact.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import bisect
import re
import logging

from src.core.findings import (Finding, SEV_CRITICAL, SEV_HIGH,
                               SRC_HEURISTIC)
from src.core.events import (EV_PROCESS_START, EV_CONNECTION, EV_PERSISTENCE,
                             EV_FINDING, corrected_ts)
from src.core.attack import describe
from src.core import risk

LOG = logging.getLogger("Correlation")

# Canonical kill chain order, from the first tactics to the last. It serves to
# present the observed tactics in the sequence an attack goes through them, and
# not in the order the findings arrived. The source of the tactic of each technique is the
# local catalogue (src/core/attack.py); there is no second copy here, so the
# two do not diverge.
ORDEM_TATICAS = (
    "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
)

# From how many distinct tactics on the same host the reading stops being a
# set of findings and starts describing an attack progression.
MIN_TATICAS_CADEIA = 3

# Window in which two events are considered related. Short on purpose:
# the larger it is, the more coincidence enters as if it were cause, and a correlation
# that accepts anything stops informing.
JANELA_RELACAO = 300

# How many captures an artifact needs to cross to stop being a one-off
# action and start characterizing active persistence.
MIN_RECORRENCIA = 3


# Interpreters: when the executable is one of them, the risk is in the ARGUMENT,
# because that is what carries the code.
INTERPRETADORES = ("bash", "sh", "dash", "zsh", "python", "python3", "perl",
                   "ruby", "node", "php", "lua", "awk")

DIRETORIOS_GRAVAVEIS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")

# Executable name of an interpreter: the exact name, with an optional version
# suffix (python3.6, perl5.30). Until 2026-11-20 it was startswith, and "sh" matched
# shred and shutdown, "node" matched node_exporter.
_RE_INTERPRETADOR = re.compile(
    r"^(%s)(\d+(\.\d+)*)?$" % "|".join(re.escape(i) for i in INTERPRETADORES))

# Common command line length in both event types. events.py cuts
# the process start at 300 and the connection at 200; grouping by the whole text
# made a long command never match its own connection.
TAMANHO_CHAVE_CMD = 200


def e_interpretador(executavel):
    """Whether the executable (path or name) is one of the interpreters."""
    nome = (executavel or "").rsplit("/", 1)[-1].lower()
    return bool(_RE_INTERPRETADOR.match(nome))


def _sinal_grave(score):
    """
    Whether the signals field has any High or higher signal.

    anomaly_score is a BIT field: the numeric value is not a magnitude.
    "score >= 70" marked zombie (128), cred_change (512), dns_query and tls_sni
    as severe and left out deleted_exe (8), which is High.
    """
    try:
        return risk.rank(int(score or 0)) >= \
            risk.SEVERITY_ORDER[risk.SEV_HIGH]
    except (TypeError, ValueError):
        return False


def _em_diretorio_gravavel(token):
    return any((token or "").lower().startswith(d) for d in DIRETORIOS_GRAVAVEIS)


def _e_caminho_gravavel(texto):
    """
    Whether the command line EXECUTES something from a writable folder.

    The distinction here was learned in use, and in both directions.

    Looking for the folder anywhere in the text produces a false positive: the
    legitimate service `/usr/lib/gvfs/gvfsd-fuse /run/user/0/gvfs -f` was flagged
    on four hosts at once, because the writable path showed as a
    working FOLDER argument, not as code. A false positive in this
    rule is costly in a specific way: it asserts "campaign", and an invented
    campaign sends the analyst looking for a common vector that does not exist.

    Looking only at the executable produces a false NEGATIVE, and it already did: running through an
    interpreter (`/bin/bash /dev/shm/miner.sh`) is trivial evasion, because the
    binary is legitimate and the code is in the argument.

    The rule that covers both: the executable is in a writable folder, OR the
    executable is an interpreter and some argument is.
    """
    partes = (texto or "").split()
    if not partes:
        return False

    executavel = partes[0]
    if _em_diretorio_gravavel(executavel):
        return True

    if e_interpretador(executavel):
        return any(_em_diretorio_gravavel(a) for a in partes[1:])

    return False


# ------------------------------------------------------------------------------
# RULE 1: PERSISTENCE WITH AN ACTIVE CHANNEL
# ------------------------------------------------------------------------------
def rule_active_c2(eventos):
    """
    A process from a writable path, with an outgoing connection, that reappears.

    Alone the three signals are mundane. Together they describe an artifact that keeps
    itself alive on the host and talks to the outside, which is the common form of a command
    channel: killing the process does not solve it, because it comes back.
    """
    por_comando = {}
    for ev in eventos:
        if ev.get("type") not in (EV_PROCESS_START, EV_CONNECTION):
            continue
        cmd = (ev.get("detail") or {}).get("cmd") or ev.get("subject") or ""
        cmd = cmd[:TAMANHO_CHAVE_CMD]
        if not cmd:
            continue
        # Per HOST: "reappeared in N runs" is about the same process on the
        # same host. Adding starts from different hosts invented recurrence
        # (found on 2026-11-20); the same artifact on several hosts is rule 3.
        registro = por_comando.setdefault((ev.get("agent_uuid"), cmd), {
            "cmd": cmd, "inicios": [], "conexoes": [], "agentes": set()})
        registro["agentes"].add(ev.get("agent_uuid"))
        if ev.get("type") == EV_PROCESS_START:
            registro["inicios"].append(ev)
        else:
            registro["conexoes"].append(ev)

    achados = []
    for (_host, chave), r in por_comando.items():
        if not _e_caminho_gravavel(chave):
            continue
        if not r["conexoes"]:
            continue
        if len(r["inicios"]) < MIN_RECORRENCIA:
            continue

        destinos = sorted(set(c.get("subject") for c in r["conexoes"]))[:5]
        achados.append(Finding(
            title="Persistencia com canal de saida ativo",
            severity=SEV_CRITICAL,
            source=SRC_HEURISTIC,
            category="correlation",
            target=chave[:200],
            description=(
                "Tres sinais que isolados nao justificariam acao aparecem no "
                "MESMO processo: ele executa de diretorio gravavel por qualquer "
                "usuario, mantem conexao de saida, e reapareceu em %d execucoes. "
                "Juntos deixam de ser tres observacoes e passam a ser uma: um "
                "artefato que se mantem vivo e fala com fora. Encerrar o "
                "processo nao encerra o problema, porque ele retorna."
                % len(r["inicios"])),
            evidence={"cmd": chave[:300], "execucoes": len(r["inicios"]),
                      "destinos": destinos,
                      "hosts": sorted(a for a in r["agentes"] if a)},
            technique="T1071",
            recommendation=(
                "Preservar memoria e o binario ANTES de encerrar. Localizar o "
                "mecanismo que o traz de volta (unit, cron, ld.so.preload) em "
                "vez de matar o processo. Bloquear os destinos observados e "
                "verificar se outros hosts falam com os mesmos.")))
    return achados


# ------------------------------------------------------------------------------
# RULE 2: PERSISTENCE PLANTED RIGHT AFTER SUSPICIOUS ACTIVITY
# ------------------------------------------------------------------------------
def rule_persistence_after_activity(eventos):
    """
    Persistence mechanism created right after a suspicious process.

    It is the rule only the event model makes possible, because it depends on
    ORDER. "The cron showed up four seconds after the shell opened" is a sentence
    no isolated capture produces, and it is exactly the kind of chaining
    that supports the conclusion of a report.
    """
    suspeitos = sorted(
        (e for e in eventos
         if e.get("type") == EV_PROCESS_START
         and (_e_caminho_gravavel(e.get("subject"))
              or _sinal_grave((e.get("detail") or {}).get("score")))),
        key=corrected_ts)
    persistencias = sorted(
        (e for e in eventos if e.get("type") == EV_PERSISTENCE),
        key=corrected_ts)

    # [F-713] The last suspicious process before each file, by bisection in the ones of the same
    # host: comparing every pair took the square of the number of events.
    por_host = {}
    for s in suspeitos:
        instantes, lista = por_host.setdefault(s.get("agent_uuid"), ([], []))
        instantes.append(corrected_ts(s))
        lista.append(s)

    achados = []
    for p in persistencias:
        t_p = corrected_ts(p)
        instantes, lista = por_host.get(p.get("agent_uuid"), ([], []))
        i = bisect.bisect_right(instantes, t_p) - 1
        if i < 0 or t_p - instantes[i] > JANELA_RELACAO:
            continue
        gatilho = lista[i]
        intervalo = int(t_p - corrected_ts(gatilho))
        achados.append(Finding(
            title="Persistencia criada logo apos atividade suspeita",
            severity=SEV_CRITICAL,
            source=SRC_HEURISTIC,
            category="correlation",
            target=(p.get("subject") or "")[:200],
            description=(
                "O mecanismo de persistencia foi criado %d segundo(s) depois de "
                "um processo suspeito iniciar. A proximidade nao prova causa, "
                "mas a ordem inverte o onus: nesse intervalo, coincidencia e "
                "explicacao menos economica que a sequencia. Nenhuma captura "
                "isolada mostraria isso, porque ordem nao e propriedade de um "
                "retrato." % intervalo),
            evidence={"persistencia": (p.get("subject") or "")[:300],
                      "processo": (gatilho.get("subject") or "")[:300],
                      "intervalo_s": intervalo,
                      "host": p.get("agent_uuid")},
            technique="T1053",
            recommendation=(
                "Reconstituir a janela completa em torno do intervalo. Conferir "
                "se o processo gatilho criou o arquivo, comparando horario de "
                "modificacao com o inicio dele.")))
    return achados


# ------------------------------------------------------------------------------
# RULE 3: THE SAME ARTIFACT ON SEVERAL HOSTS
# ------------------------------------------------------------------------------
def rule_fleet_campaign(eventos):
    """
    The same artifact observed on different machines.

    One compromised host is an incident. The same artifact on several is a
    campaign, and the response changes entirely: it stops being cleaning a machine and
    becomes finding the common vector. It is the reading that only exists looking at the
    hosts together, and that is why no per-host analysis reaches it.
    """
    por_alvo = {}
    for ev in eventos:
        if ev.get("type") not in (EV_PROCESS_START, EV_FINDING):
            continue
        # In the finding event the subject is the TITLE; the path is in
        # detail["target"]. Reading the subject, the findings branch never matched.
        if ev.get("type") == EV_FINDING:
            alvo = ((ev.get("detail") or {}).get("target") or "").strip()
        else:
            alvo = (ev.get("subject") or "").strip()
        if not alvo or not _e_caminho_gravavel(alvo):
            continue
        por_alvo.setdefault(alvo, set()).add(ev.get("agent_uuid"))

    achados = []
    for alvo, hosts in por_alvo.items():
        hosts = set(h for h in hosts if h)
        if len(hosts) < 2:
            continue
        achados.append(Finding(
            title="Mesmo artefato observado em %d hosts" % len(hosts),
            severity=SEV_HIGH,
            source=SRC_HEURISTIC,
            category="correlation",
            target=alvo[:200],
            description=(
                "O mesmo artefato aparece em maquinas diferentes. Um host "
                "comprometido e um incidente; varios com o mesmo artefato sao "
                "uma campanha, e a resposta e outra: limpar as maquinas nao "
                "encerra nada enquanto o vetor comum continuar de pe."),
            evidence={"artefato": alvo[:300], "hosts": sorted(hosts),
                      "quantidade": len(hosts)},
            technique="T1078",
            recommendation=(
                "Procurar o que os hosts afetados tem em comum: imagem de "
                "origem, credencial compartilhada, rede, janela de manutencao. "
                "Verificar todos os hosts antes de limpar qualquer um.")))
    return achados


# ------------------------------------------------------------------------------
# REGRA 4: ENCADEAMENTO DE TECNICAS ATT&CK
# ------------------------------------------------------------------------------
def _taticas_de(tecnica):
    """
    Tactics of a technique, read from the local catalogue (single source).

    A technique can belong to more than one tactic; the catalogue keeps the list
    separated by commas. A technique without an entry returns empty: it does not invent a tactic.
    """
    dados = describe(tecnica)
    if not dados:
        return []
    _nome, taticas, _resumo = dados
    return [t.strip() for t in (taticas or "").split(",") if t.strip()]


def rule_attack_chain(eventos):
    """
    Several ATT&CK tactics observed on the SAME host.

    Eight findings, all of persistence, are eight observations of the same thing.
    Eight findings that cross execution, persistence, evasion and command
    channel are a progression: they describe an attack advancing through the kill chain, and
    the response to a progression is different from the response to an isolated alert.

    The rule does not assert compromise. It says which attack stages have a signal
    present on that host, presented in the canonical kill chain order, and leaves
    the reading of the breadth to the analyst: the more stages covered, the less
    likely they are independent and unrelated findings.

    The tactic of each technique comes from the local catalogue, so the rule inherits everything
    it knows without keeping a second list.
    """
    # Technique observed per host, with the most recent instant of each one.
    por_host = {}
    for ev in eventos:
        if ev.get("type") != EV_FINDING:
            continue
        tecnica = (ev.get("detail") or {}).get("technique")
        if not tecnica:
            continue
        host = ev.get("agent_uuid")
        registro = por_host.setdefault(host, {})
        # Keeps the most recent event of that technique, to date the stage.
        anterior = registro.get(tecnica)
        if anterior is None or corrected_ts(ev) > corrected_ts(anterior):
            registro[tecnica] = ev

    achados = []
    for host, tecnicas in por_host.items():
        # A chain is a PROGRESSION, so it requires more than one action. A single
        # technique that by itself belongs to several tactics (T1053.003 covers three)
        # is not a progression: it is a single artifact. Without this guard, a single finding
        # would become a "chain", which is the opposite of what the rule means.
        if len(tecnicas) < 2:
            continue

        # Maps tactic -> the observed techniques that exercise it.
        por_tatica = {}
        for tecnica in tecnicas:
            for tatica in _taticas_de(tecnica):
                por_tatica.setdefault(tatica, set()).add(tecnica)

        if len(por_tatica) < MIN_TATICAS_CADEIA:
            continue

        # Presents the tactics in kill chain order; those the catalogue brings
        # that are not in the canonical order go at the end, preserved.
        ordenadas = [t for t in ORDEM_TATICAS if t in por_tatica]
        ordenadas += [t for t in por_tatica if t not in ORDEM_TATICAS]

        etapas = []
        for t in ordenadas:
            tecs = sorted(por_tatica[t])
            etapas.append("%s (%s)" % (t, ", ".join(tecs)))
        sequencia = "  ->  ".join(etapas)

        # Severity follows breadth: the more stages, the stronger the
        # reading that there is a single attack behind it.
        severidade = SEV_CRITICAL if len(ordenadas) >= 4 else SEV_HIGH

        achados.append(Finding(
            title="Cadeia ATT&CK: %d taticas no mesmo host" % len(ordenadas),
            severity=severidade,
            source=SRC_HEURISTIC,
            category="correlation",
            target=(host or "")[:200],
            description=(
                "Sinais de %d taticas distintas do ATT&CK aparecem no mesmo "
                "host, na ordem do kill chain: %s. Cada achado, isolado, e uma "
                "observacao; atravessando varios estagios, eles descrevem uma "
                "progressao. Quanto mais estagios cobertos, menos economica fica "
                "a hipotese de que sao achados independentes."
                % (len(ordenadas), sequencia)),
            evidence={"host": host,
                      "taticas": ordenadas,
                      "tecnicas": sorted(tecnicas.keys())},
            # The technique of the finding is that of the most advanced stage observed, which is the
            # one that best sums up how far the progression got.
            technique=sorted(
                tecnicas.keys(),
                key=lambda tc: max(
                    [ORDEM_TATICAS.index(t) for t in _taticas_de(tc)
                     if t in ORDEM_TATICAS] or [-1]))[-1],
            recommendation=(
                "Tratar como um incidente unico, e nao como achados avulsos. "
                "Reconstituir a ordem dos estagios na linha do tempo deste host "
                "e conter a etapa mais avancada primeiro (canal de comando ou "
                "exfiltracao, se presentes).")))
    return achados


# ------------------------------------------------------------------------------
# COMPOSICAO
# ------------------------------------------------------------------------------
# ------------------------------------------------------------------------------
# REGRA 5: CONEXAO PERIODICA (C-038)
# ------------------------------------------------------------------------------
MIN_REPETICOES_BEACON = 5
INTERVALO_MINIMO_BEACON = 10.0     # seconds: below this it is a burst, not a beat
VARIACAO_MAXIMA_BEACON = 0.15      # standard deviation / mean of the intervals


def rule_beacon_periodicity(eventos):
    """
    The same outgoing connection, from the same program on the same host, repeated at
    regular intervals: the beat of a command channel (beacon).

    Only connections with the KERNEL instant count (kernel.observed, type N, of the
    continuous mode): connections seen in the capture carry the capture
    instant, and their regularity would be that of the agent cadence, not that of the
    program. The variation threshold follows the practice of beacon detection by
    dispersion of intervals; high jitter on purpose escapes, and the report
    says the rule is about regularity.
    """
    series = {}
    for ev in eventos or []:
        if ev.get("type") != "kernel.observed":
            continue
        detalhe = ev.get("detail") or {}
        if detalhe.get("tipo") != "N":
            continue
        chave = (ev.get("agent_uuid"), (ev.get("subject") or "")[:200])
        ts = ev.get("corrected_ts", ev.get("ts"))
        if ts:
            series.setdefault(chave, []).append(float(ts))
    achados = []
    for (agente, assunto), instantes in series.items():
        instantes = sorted(set(instantes))
        if len(instantes) < MIN_REPETICOES_BEACON:
            continue
        intervalos = [b - a for a, b in zip(instantes, instantes[1:])]
        media = sum(intervalos) / len(intervalos)
        if media < INTERVALO_MINIMO_BEACON:
            continue
        desvio = (sum((i - media) ** 2 for i in intervalos) / len(intervalos)) ** 0.5
        variacao = desvio / media
        if variacao > VARIACAO_MAXIMA_BEACON:
            continue
        achados.append(Finding(
            title="Conexao de saida periodica (possivel beacon)",
            severity=SEV_HIGH, source=SRC_HEURISTIC, category="correlation",
            target=assunto,
            description=(
                "A mesma conexao se repetiu %d vezes, a cada %.0f s em media, com "
                "variacao de %.0f%% entre os intervalos. Programa legitimo que "
                "consulta um servidor faz isso (atualizador, monitor); um canal de "
                "comando tambem, e e o padrao classico do beacon."
                % (len(instantes), media, variacao * 100)),
            evidence={"agente": agente, "repeticoes": len(instantes),
                      "intervalo_medio_s": round(media, 1),
                      "variacao": round(variacao, 3),
                      "primeira": instantes[0], "ultima": instantes[-1]},
            technique="T1071",
            recommendation=(
                "Conferir o destino em listas de ameaca e o dono do programa; se "
                "nao for software conhecido, preservar a memoria do processo e "
                "bloquear o destino.")))
    return achados


REGRAS = (rule_active_c2, rule_persistence_after_activity, rule_fleet_campaign,
          rule_attack_chain, rule_beacon_periodicity)


def correlate(eventos):
    """
    Applies all rules over the timeline.

    A rule that fails cannot silence the others: they are independent readings of the
    same material, and losing all of them because of one would trade partial analysis
    for none.
    """
    achados = []
    for regra in REGRAS:
        try:
            achados.extend(regra(eventos or []))
        except Exception as exc:
            LOG.error("Correlation rule %s failed: %s",
                      getattr(regra, "__name__", "?"), exc)
    return achados


def agrupar_conclusoes(conclusoes):
    """
    [F-260] Merges conclusions that say the same thing, with the count.

    Measured on the screenshot on 2026-10-09: the "Leitura da sequencia" showed
    eight cards of "Persistencia criada logo apos atividade suspeita", one per
    capture that saw the same process and file pair, changing only the seconds in the
    description. To the reader, it is one fact seen eight times. Same thing = same
    title, severity, technique and recommendation; the description is that of the first.

    Returns a list of (conclusion, count), in order of first appearance.
    """
    grupos = {}
    ordem = []
    for c in conclusoes or []:
        # Target and host go into the key: without them, identical conclusions from different hosts or
        # targets became a single card (found on 2026-11-20).
        evid = getattr(c, "evidence", None) or {}
        hosts = evid.get("host") or tuple(sorted(evid.get("hosts") or []))
        chave = (getattr(c, "title", ""), getattr(c, "severity", ""),
                 getattr(c, "technique", ""), getattr(c, "recommendation", ""),
                 getattr(c, "target", ""), hosts)
        if chave not in grupos:
            grupos[chave] = [c, 0]
            ordem.append(chave)
        grupos[chave][1] += 1
    return [(grupos[k][0], grupos[k][1]) for k in ordem]


def agrupar_eventos(eventos):
    """
    [F-266] Merges the same repeated event into one Timeline row.

    Measured on 2026-10-10 on .161: the 18h hour of 10/09 had 3140 events,
    1367 of them the same finding re-emitted by each of the 81 captures. To the
    reader, it is one fact seen 81 times. Same event = same type, host, subject,
    severity and PID: the PID goes in so two distinct processes with the same
    command line remain two rows.

    PARAMETER eventos: in chronological order, as returned by EventStore.
    Returns a list of lists of events, each group in the order it happened and the
    groups in the order of the FIRST occurrence, so the list stays chronological.
    """
    grupos = {}
    ordem = []
    for ev in eventos or []:
        detalhe = ev.get("detail") or {}
        chave = (ev.get("type"), ev.get("agent_uuid"), ev.get("subject"),
                 ev.get("severity"), detalhe.get("pid"))
        if chave not in grupos:
            grupos[chave] = []
            ordem.append(chave)
        grupos[chave].append(ev)
    return [grupos[k] for k in ordem]
