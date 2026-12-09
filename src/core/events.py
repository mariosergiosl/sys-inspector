# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/events.py
# DESCRIPTION: O evento como entidade de primeira classe.
#
# WHY:         Ate aqui a ferramenta guarda ESTADO: como o host estava no
#              instante da captura. Estado responde "o que existe". A pericia
#              precisa de outra resposta, que estado nenhum alcanca: "o que
#              aconteceu, e em que ordem".
#
#              A frase que so um evento produz e do tipo "o cron foi plantado
#              quatro segundos DEPOIS de o shell reverso abrir". Nenhuma captura
#              isolada contem isso, por mais completa que seja, porque ordem nao
#              e propriedade de um retrato. E dessa frase que sai a conclusao de
#              um laudo, e e por ela que este modulo existe.
#
# ADDITIVE:    Nao substitui nem migra o modelo de capturas. Uma tabela ao lado,
#              alimentada pelo que ja se coleta. Capturas continuam sendo a
#              evidencia assinada; eventos sao a leitura temporal dela. Trocar um
#              pelo outro exigiria reescrever a cadeia de custodia inteira para
#              ganhar o que se ganha somando.
#
# CLOCK:       Todo evento carrega o desvio de relogio conhecido do host que o
#              produziu. Ordenar eventos de maquinas diferentes sem isso gera uma
#              sequencia plausivel e ERRADA, o que e pior que nao ter sequencia:
#              parece resposta. O desvio viaja junto para que a ordenacao seja
#              verificavel e nao confiada.
#
# NOTES:       Compativel com Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import time
import hashlib
import logging
from contextlib import closing

from src.core import sqldb

from src.core.risk import level as risk_level, summary as risk_summary

LOG = logging.getLogger("Events")

# ------------------------------------------------------------------------------
# TIPOS DE EVENTO
#
# Vocabulario fechado, pelo mesmo motivo da escala unica de severidade: eventos
# de fontes diferentes so se comparam se falarem a mesma lingua. Um tipo novo
# entra aqui e passa a valer para correlacao, ordenacao e exibicao de uma vez.
# ------------------------------------------------------------------------------
EV_PROCESS_START = "process.start"
EV_PROCESS_END = "process.end"
EV_CONNECTION = "network.connect"
EV_FILE_WRITE = "file.write"
EV_FILE_DELETE = "file.delete"
EV_PERSISTENCE = "persistence.created"
EV_FINDING = "finding.raised"
EV_AUTH = "auth.session"
EV_CAPTURE = "capture.taken"
EV_COMMAND = "command.executed"
# [C-155] Evento de kernel visto pelas sondas FORA da janela de captura, com o
# instante proprio dele (nao o da captura).
EV_KERNEL = "kernel.observed"
# [F-452] Sinal do agente ocioso: alarme de arquivo, gatilho dos vitais, reboot
# sem parada limpa. Vem do heartbeat, nao de uma captura.
EV_HOST = "host.signal"
# Registros do journald e do auditd do host, com o instante deles.
EV_LOG_JOURNALD = "log.journald"
EV_LOG_AUDITD = "log.auditd"
TIPOS = (EV_PROCESS_START, EV_PROCESS_END, EV_CONNECTION, EV_FILE_WRITE,
         EV_FILE_DELETE, EV_PERSISTENCE, EV_FINDING, EV_AUTH, EV_CAPTURE,
         EV_COMMAND, EV_KERNEL, EV_HOST, EV_LOG_JOURNALD, EV_LOG_AUDITD)
# Tipos do auditd de anomalia, e os de autenticacao que contam quando falham.
_AUDIT_ANOMALIA = "ANOM_"
_AUDIT_AUTENTICACAO = ("USER_AUTH", "USER_LOGIN", "USER_ACCT", "USER_ERR")


def events_from_heartbeat(hb, agent_uuid, clock_offset=0.0, agora=None):
    """
    [F-452] Eventos da linha do tempo a partir de um heartbeat ja saneado
    (src/core/heartbeat.sanear_heartbeat): mudancas de alarme de arquivo,
    gatilhos dos vitais e reboot sem parada limpa. O preload aparecendo ou
    mudando e High; o resto, Medium.
    """
    if not isinstance(hb, dict):
        return []
    agora = time.time() if agora is None else agora
    observado = hb.get("momento") or agora
    eventos = []
    for m in hb.get("alarmes") or []:
        grave = m["caminho"] == "/etc/ld.so.preload" and m["mudanca"] != "sumiu"
        eventos.append(make_event(
            m.get("quando") or agora, EV_HOST, agent_uuid,
            subject="arquivo vigiado %s: %s" % (m["mudanca"], m["caminho"]),
            detail={"origem": "alarme de arquivo", "caminho": m["caminho"],
                    "mudanca": m["mudanca"]},
            severity="High" if grave else "Medium", clock_offset=clock_offset,
            observed_at=observado))
    for g in hb.get("gatilhos") or []:
        eventos.append(make_event(
            g.get("quando") or agora, EV_HOST, agent_uuid,
            subject="gatilho dos vitais: %s" % g.get("descricao"),
            detail={"origem": "vitais do host", "regra": g.get("regra")},
            severity="Medium", clock_offset=clock_offset, observed_at=observado))
    if hb.get("boot") == "reboot_inesperado":
        boot = ((hb.get("vitais") or {}).get("boot")) or agora
        eventos.append(make_event(
            boot, EV_HOST, agent_uuid,
            subject="host reiniciou sem parada limpa do agente",
            detail={"origem": "vitais do host", "regra": "reboot_inesperado"},
            severity="Medium", clock_offset=clock_offset, observed_at=observado))
    return eventos


def make_event(ts, tipo, agent_uuid, subject="", detail=None,
               severity=None, clock_offset=0.0, capture_id=None, observed_at=None):
    """
    Monta um evento normalizado.

    PARAMETER ts: quando aconteceu, segundo o relogio do HOST que observou.
    PARAMETER clock_offset: desvio conhecido desse relogio, em segundos. E o que
                            permite comparar com eventos de outra maquina.
    """
    return {"ts": float(ts or 0),
            "type": tipo,
            "agent_uuid": agent_uuid or "",
            "subject": str(subject or "")[:400],
            "detail": detail or {},
            "severity": severity or "",
            "clock_offset": float(clock_offset or 0.0),
            "capture_id": capture_id,
            # [C-157] Dois tempos por fato: ts e quando ocorreu (relogio do host
            # que viu); observed_at, quando a ferramenta o observou (a captura,
            # ou o heartbeat). Iguais quando o fato so existe na captura.
            "observed_at": float(observed_at) if observed_at is not None else float(ts or 0)}


def event_fingerprint(evento):
    """
    Identidade estavel do evento, para nao duplicar no reenvio.

    Inclui o instante porque duas execucoes do mesmo comando em momentos
    distintos sao eventos DIFERENTES; e justamente essa repeticao no tempo que a
    correlacao usa para distinguir acao pontual de persistencia ativa.
    """
    base = "|".join([str(evento.get("ts")), evento.get("type", ""),
                     evento.get("agent_uuid", ""), evento.get("subject", "")])
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:32]


def corrected_ts(evento):
    """
    Instante corrigido pelo desvio de relogio do host.

    E o unico valor que pode ser usado para ordenar eventos de maquinas
    diferentes. O instante bruto serve para o laudo daquele host; a ordem entre
    hosts exige a correcao, senao 12 segundos de defasagem invertem a relacao
    entre causa e efeito.
    """
    # "or 0": ts ou clock_offset None levantava TypeError (AUD-024B).
    return (float(evento.get("ts") or 0)
            - float(evento.get("clock_offset") or 0.0))


class EventStore(object):
    """Armazenamento dos eventos, ao lado das capturas."""

    def __init__(self, db_path):
        self.db_path = db_path
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.db_path)

    def _init_schema(self):
        try:
            with closing(self._conn()) as conn:
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS events (
                        id {ID_AUTO},
                        fingerprint TEXT UNIQUE,
                        ts REAL NOT NULL,
                        corrected_ts REAL NOT NULL,
                        type TEXT NOT NULL,
                        agent_uuid TEXT NOT NULL,
                        subject TEXT,
                        detail TEXT,
                        severity TEXT,
                        clock_offset REAL DEFAULT 0,
                        capture_id INTEGER
                    )
                """))
                # A consulta dominante e "o que aconteceu nesta janela, em
                # ordem", entre um ou varios hosts. O indice segue essa forma.
                # [C-157] Instante em que o fato foi observado.
                sqldb.adicionar_coluna(conn, "events", "observed_at", "REAL")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ev_tempo "
                             "ON events(corrected_ts)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ev_agente "
                             "ON events(agent_uuid, corrected_ts)")
                conn.commit()
        except Exception as exc:
            LOG.error("Event schema failed: %s", exc)

    # --------------------------------------------------------------------------
    def add(self, eventos):
        """
        Grava eventos, ignorando os que ja existem.

        A deduplicacao pela impressao digital permite reenvio sem cuidado
        especial: a mesma captura processada duas vezes nao duplica a linha do
        tempo, o que seria pior que perder um evento, porque inventaria
        repeticao onde nao houve.
        """
        if not eventos:
            return 0
        gravados = 0
        try:
            with closing(self._conn()) as conn:
                for ev in eventos:
                    try:
                        cur = conn.execute(
                            "INSERT INTO events (fingerprint, ts, "
                            "corrected_ts, type, agent_uuid, subject, detail, "
                            "severity, clock_offset, capture_id, observed_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                            # Forma comum ao SQLite e ao PostgreSQL; era
                            # INSERT OR IGNORE, que so o SQLite conhece.
                            "ON CONFLICT DO NOTHING",
                            (event_fingerprint(ev), ev.get("ts"),
                             corrected_ts(ev), ev.get("type"),
                             ev.get("agent_uuid"), ev.get("subject"),
                             json.dumps(ev.get("detail") or {}),
                             ev.get("severity") or "",
                             ev.get("clock_offset") or 0.0,
                             ev.get("capture_id"),
                             ev.get("observed_at", ev.get("ts"))))
                        # cursor.rowcount, nao conn.total_changes: o segundo e
                        # CUMULATIVO da conexao, entao depois do primeiro insert
                        # ficava sempre verdadeiro e contava tambem os eventos
                        # ignorados por duplicidade. O log vinha reportando
                        # numero inflado desde o inicio.
                        gravados += 1 if cur.rowcount else 0
                    except Exception:
                        continue
                conn.commit()
        except Exception as exc:
            LOG.error("Storing events failed: %s", exc)
        return gravados

    def timeline(self, inicio=None, fim=None, agent_uuid=None, limit=500,
                 capture_id=None):
        """
        A linha do tempo: tudo que aconteceu, em ordem, de um ou de todos.

        Ordenada pelo instante CORRIGIDO, porque e o unico comparavel entre
        maquinas. Sem filtro de agente, atravessa a lista de hosts, que e onde aparece o
        encadeamento que uma maquina sozinha nao mostra.
        """
        sql = "SELECT * FROM events WHERE 1=1"
        params = []
        if inicio is not None:
            sql += " AND corrected_ts >= ?"
            params.append(float(inicio))
        if fim is not None:
            sql += " AND corrected_ts <= ?"
            params.append(float(fim))
        if agent_uuid:
            sql += " AND agent_uuid = ?"
            params.append(agent_uuid)
        # [F-258] Os eventos de UMA captura: e o "explodir" do calendario de
        # capturas para a lista, a partir da captura escolhida.
        if capture_id is not None:
            sql += " AND capture_id = ?"
            params.append(int(capture_id))
        # Os mais RECENTES, apresentados em ordem crescente.
        #
        # A forma ingenua (ORDER BY ASC LIMIT n) devolve os mais ANTIGOS, e foi
        # o que aconteceu: a tela dizia "os N mais recentes" e mostrava os
        # processos do boot, de horas antes. O efeito para quem olhava era
        # concluir que a captura nao pegara nada do que acabara de acontecer,
        # quando os eventos estavam gravados o tempo todo. Pior ainda, a
        # correlacao analisava essa mesma janela errada e por isso nunca
        # encontrava nada.
        #
        # Seleciona-se descendente para pegar o fim da linha, e reordena-se
        # ascendente para exibir, porque sequencia so se le do passado para o
        # presente.
        sql += " ORDER BY corrected_ts DESC LIMIT ?"
        params.append(int(limit))

        try:
            with closing(self._conn()) as conn:
                saida = []
                for r in conn.execute(sql, params):
                    item = dict(r)
                    try:
                        item["detail"] = json.loads(item.get("detail") or "{}")
                    except Exception:
                        item["detail"] = {}
                    saida.append(item)
                # Volta a ordem cronologica para exibicao.
                saida.reverse()
                return saida
        except Exception as exc:
            LOG.error("Reading timeline failed: %s", exc)
            return []

    def daily_rows(self, inicio, fim, agent_uuid=None):
        """
        [F-258] Eventos do periodo, so com o que o calendario de achados usa.

        Sem limite de quantidade: o calendario agrega o mes inteiro, e cortar
        por contagem faria dias inteiros sumirem justamente nos de mais
        atividade. Por isso so as colunas leves, sem o detalhe.
        """
        sql = ("SELECT agent_uuid, type, severity, subject, corrected_ts, "
               "capture_id FROM events WHERE corrected_ts >= ? "
               "AND corrected_ts <= ?")
        params = [float(inicio), float(fim)]
        if agent_uuid:
            sql += " AND agent_uuid = ?"
            params.append(agent_uuid)
        sql += " ORDER BY corrected_ts ASC"
        try:
            with closing(self._conn()) as conn:
                return [dict(r) for r in conn.execute(sql, params)]
        except Exception as exc:
            LOG.error("Reading daily rows failed: %s", exc)
            return []

    def stats(self):
        """Quantos eventos, de que tipo, para o painel."""
        try:
            with closing(self._conn()) as conn:
                total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                por_tipo = dict(
                    (r[0], r[1]) for r in conn.execute(
                        "SELECT type, COUNT(*) FROM events GROUP BY type"))
                return {"total": total, "by_type": por_tipo}
        except Exception as exc:
            # None, e nao 0: a tela dizia "0 eventos no total" com 21 na
            # janela quando a consulta falhava (banco ilegivel em 2026-11-20).
            LOG.error("Counting events failed: %s", exc)
            return {"total": None, "by_type": {}}


# ------------------------------------------------------------------------------
# EXTRACAO A PARTIR DO QUE JA SE COLETA
# ------------------------------------------------------------------------------
# ------------------------------------------------------------------------------
# O QUE MERECE ESTAR NA LINHA DO TEMPO
#
# A captura guarda TUDO, e continua sendo a evidencia. A linha do tempo e uma
# LEITURA dela, e leitura que inclui tudo nao le nada.
#
# Medido em uso: derivar um evento para cada processo de cada captura produziu
# ~260 eventos por minuto num conjunto de quatro agentes, dominados por processos
# efemeros do sistema (`head`, `sleep`, `sh`, milhares de execucoes distintas e
# legitimas). Os artefatos do cenario de teste eram 0,2% do volume, e qualquer
# janela de tempo os enterrava. A linha existia, funcionava, e era inutil.
#
# O criterio abaixo NAO descarta informacao: o processo continua na captura,
# assinado e completo. Ele decide o que entra na leitura temporal.
# ------------------------------------------------------------------------------
CAMINHOS_NOTAVEIS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/")


def _merece_linha_do_tempo(proc):
    """
    Se este processo diz algo sobre a sequencia dos acontecimentos.

    Entra o que tem risco atribuido, o que carrega rotulo de contexto, o que
    fala com a rede, e o que executa de diretorio gravavel. Fica de fora o
    processo de sistema banal, que e a esmagadora maioria e nao informa nada
    sobre ORDEM: saber que `sleep` rodou pela milesima vez nao ajuda a
    reconstituir um incidente.
    """
    if (proc.get("anomaly_score") or 0) > 0:
        return True
    if proc.get("context_tags"):
        return True
    if proc.get("connections"):
        return True

    cmd = (proc.get("cmd") or "")
    executavel = cmd.split()[0] if cmd.split() else ""
    return any(executavel.startswith(d) for d in CAMINHOS_NOTAVEIS)


def _evento_de_log(entrada, agent_uuid, clock_offset, capture_id):
    """Uma entrada do bloco logs_do_host como evento da linha do tempo."""
    # Mascara de novo no servidor: agente antigo manda a mensagem sem mascara.
    from src.collectors.logs_do_host import mascarar
    if entrada.get("fonte") == "auditd":
        campos = dict((k, mascarar(v)) for k, v in (entrada.get("campos") or {}).items())
        tipos = [str(t) for t in entrada.get("tipos") or []]
        falhou = (campos.get("res") in ("failed", "0", "no")
                  or campos.get("success") == "no")
        grave = (any(t.startswith(_AUDIT_ANOMALIA) for t in tipos)
                 or (falhou and any(t in _AUDIT_AUTENTICACAO for t in tipos)))
        quem = " ".join("%s=%s" % (k, campos[k]) for k in ("comm", "exe", "acct", "key")
                        if campos.get(k))
        return make_event(
            entrada["ts"], EV_LOG_AUDITD, agent_uuid,
            subject=("%s %s" % ("/".join(tipos), quem)).strip()[:300],
            detail={"fonte": "auditd", "serie": entrada.get("serie"), "campos": campos,
                    "mensagem": mascarar(entrada.get("mensagem") or "")},
            severity="Medium" if grave else "", clock_offset=clock_offset,
            capture_id=capture_id)
    prioridade = int(entrada.get("prioridade") if entrada.get("prioridade") is not None else 6)
    origem = entrada.get("unidade") or entrada.get("ident") or "journald"
    return make_event(
        entrada["ts"], EV_LOG_JOURNALD, agent_uuid,
        subject=("%s%s: %s" % (origem, "[%s]" % entrada["pid"] if entrada.get("pid") else "",
                               mascarar(entrada.get("mensagem") or "")))[:300],
        detail={"fonte": "journald", "prioridade": prioridade,
                "unidade": entrada.get("unidade"), "ident": entrada.get("ident"),
                "pid": entrada.get("pid"), "uid": entrada.get("uid")},
        severity="Medium" if prioridade <= 3 else "", clock_offset=clock_offset,
        capture_id=capture_id)


def events_from_capture(payload, agent_uuid, capture_id=None, clock_offset=0.0):
    """
    Deriva eventos de uma captura ja existente.

    Nada de novo e coletado: o que se faz e LER como sequencia o que ja estava
    guardado como estado. Por isso o modelo pode ser introduzido sem tocar no
    agente, e por isso capturas antigas tambem alimentam a linha do tempo.

    O inicio de um processo tem instante proprio (start_time) e portanto vira
    evento com hora medida. Um achado nao tem instante proprio, entao herda o da
    captura: e o momento em que passou a ser observado, e nao quando o artefato
    surgiu, distincao que o painel precisa preservar para nao afirmar demais.
    """
    eventos = []
    if not payload:
        return eventos

    ts_captura = float(payload.get("timestamp") or time.time())

    for proc in (payload.get("processes") or {}).values():
        if not isinstance(proc, dict):
            continue
        inicio = proc.get("start_time") or 0
        if not inicio:
            continue
        if not _merece_linha_do_tempo(proc):
            continue
        eventos.append(make_event(
            inicio, EV_PROCESS_START, agent_uuid,
            subject=(proc.get("cmd") or "")[:300],
            detail={"pid": proc.get("pid"), "ppid": proc.get("ppid"),
                    "user": proc.get("username"),
                    "score": proc.get("anomaly_score") or 0,
                    # Os sinais por extenso viajam com o evento: a linha do tempo
                    # exibe o motivo sem precisar reabrir a captura.
                    "signals": risk_summary(proc.get("anomaly_score"))},
            # A severidade sai do NIVEL dos sinais presentes. O corte anterior
            # (score >= 70) lia um campo de bits como magnitude e marcava como
            # High todo processo defunto (128), enquanto um binario apagado
            # executando de /dev/shm (8+2=10) entrava sem severidade alguma.
            severity=(risk_level(proc.get("anomaly_score")) or ""),
            clock_offset=clock_offset, capture_id=capture_id))

        # Instante da CAPTURA, em que a conexao foi vista. Ate 2026-11-23 a
        # conexao entrava com o inicio do processo: a de um servico iniciado
        # ha dias aparecia dias antes na linha do tempo (AUD-024B). O instante
        # exato da conexao nao e coletado; o detalhe diz isso.
        for conexao in (proc.get("connections") or [])[:10]:
            eventos.append(make_event(
                ts_captura, EV_CONNECTION, agent_uuid, subject=str(conexao),
                detail={"pid": proc.get("pid"), "cmd": (proc.get("cmd") or "")[:200],
                        "observed_at_capture": True},
                clock_offset=clock_offset, capture_id=capture_id))

    # [C-155] Registros de fora da janela: cada um com o instante em que o
    # kernel o viu. O que disparou escalada sai como Medium.
    bloco = payload.get("eventos_entre_capturas") or {}
    for reg in (bloco.get("registros") or [])[:2000]:
        if not isinstance(reg, dict) or not reg.get("ts"):
            continue
        eventos.append(make_event(
            reg.get("ts"), EV_KERNEL, agent_uuid,
            subject=("%s: %s %s %s" % (reg.get("descricao") or reg.get("tipo"),
                                       reg.get("comm") or "", reg.get("arquivo") or "",
                                       reg.get("args") or "")).strip()[:300],
            detail={"pid": reg.get("pid"), "ppid": reg.get("ppid"), "uid": reg.get("uid"),
                    "tipo": reg.get("tipo"), "gatilho": reg.get("gatilho"),
                    "fora_da_janela": True},
            severity="Medium" if reg.get("gatilho") else "",
            clock_offset=clock_offset, capture_id=capture_id))

    # Registros do journald e do auditd do intervalo da captura, cada um com o
    # instante proprio.
    for entrada in ((payload.get("logs_do_host") or {}).get("entradas") or [])[:2000]:
        if isinstance(entrada, dict) and entrada.get("ts"):
            try:
                eventos.append(_evento_de_log(entrada, agent_uuid, clock_offset, capture_id))
            except (TypeError, ValueError):
                continue

    for f in (payload.get("findings") or []):
        if not isinstance(f, dict):
            continue
        eventos.append(make_event(
            ts_captura, EV_FINDING, agent_uuid,
            subject=(f.get("title") or "")[:300],
            detail={"source": f.get("source"), "technique": f.get("technique"),
                    "target": f.get("target"),
                    "observed_only": True},
            severity=f.get("severity") or "",
            clock_offset=clock_offset, capture_id=capture_id))

        # Um achado de PERSISTENCIA tambem e um evento de persistencia, e nao so
        # um achado generico. Sem esta linha, a deteccao de persistencia
        # (systemd, cron, ld.so.preload) so existia como finding.raised, e a
        # regra de correlacao temporal que depende de EV_PERSISTENCE
        # ("o cron surgiu logo depois do shell abrir") nunca tinha material para
        # rodar em uso: o tipo de evento que ela le nao era gerado.
        #
        # O instante do artefato, quando conhecido (mtime na evidencia), e mais
        # preciso que o da captura: e quando o artefato foi criado, nao quando
        # passou a ser observado. A regra de ordem se beneficia disso.
        if f.get("source") == "persistence":
            meta = (f.get("evidence") or {}).get("meta") or {}
            quando = meta.get("mtime") or ts_captura
            try:
                quando = float(quando)
            except (TypeError, ValueError):
                quando = ts_captura      # mtime ilegivel nao derruba a captura
            eventos.append(make_event(
                quando, EV_PERSISTENCE, agent_uuid,
                subject=(f.get("target") or f.get("title") or "")[:300],
                detail={"technique": f.get("technique"),
                        "title": f.get("title"),
                        "from_mtime": bool(meta.get("mtime"))},
                severity=f.get("severity") or "",
                clock_offset=clock_offset, capture_id=capture_id))

    eventos.append(make_event(
        ts_captura, EV_CAPTURE, agent_uuid,
        subject="captura #%s" % (capture_id or "?"),
        detail={"processes": len(payload.get("processes") or {}),
                "findings": len(payload.get("findings") or [])},
        clock_offset=clock_offset, capture_id=capture_id))

    # [C-157] Tudo o que veio desta captura foi OBSERVADO no instante dela,
    # mesmo o que ocorreu antes (os registros do kernel de fora da janela).
    for ev in eventos:
        ev["observed_at"] = ts_captura
    return eventos
