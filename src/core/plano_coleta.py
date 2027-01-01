# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/plano_coleta.py
# DESCRIPTION: [C-115] Collection plan: captures of some hosts for a limited time (every 20
#              seconds for 2 hours) or once a day for some days.
#
# HOW:         The plan lives in the server database. A task puts the requests in the command
#              queue the agents already read, in bursts of at most 3 minutes, a little before
#              the previous one ends. Nothing about the plan is kept on the agent, so a
#              restart of either side costs at most the burst in progress.
#
# LIMITS:      Always has an end. Ceiling of hosts, of captures per minute in all plans, of
#              space, and of free disk on the server. The agent skips a capture when the
#              host is overloaded.
#
# LOST WINDOW: A burst the agent did not pick up in time, or did not answer, is marked lost
#              and is not made later: what was to be seen has already passed.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import logging
import os
import re
import shutil
import threading
import time
from contextlib import closing

from src.core import sqldb
from src.core.commands import CMD_PLAN, ST_DONE, ST_FAILED, ST_PENDING, ST_SENT, CommandRefused

LOG = logging.getLogger("Plans")

JANELA, DIARIO = "janela", "diario"
ATIVO, CONCLUIDO, CANCELADO, INTERROMPIDO = "ACTIVE", "DONE", "CANCELLED", "STOPPED"
ABERTA, FEITA, PERDIDA, SEM_SUPORTE = "OPEN", "DONE", "LOST", "UNSUPPORTED"
RETIRADA = "WITHDRAWN"      # taken out of the queue with the plan, before its time: not a lost window

RAJADA = 180                # seconds of one burst
ANTECEDENCIA = 40           # the next burst enters the queue this much before its time
MARGEM = 120                # wait for the outcome after the end of the burst
INTERVALO_MINIMO, INTERVALO_MAXIMO = 20, 3600
DURACAO_MINIMA, DURACAO_MAXIMA = 60, 86400
DIAS_MAXIMO = 90
ESPERA_DO_DIARIO = 900      # an agent off at the hour has this long to come back
MAXIMO_DE_HOSTS = 20
MAXIMO_POR_MINUTO = 200     # captures per minute, all plans together
TETO_MB = 2048
LIVRE_MINIMO_MB = 2048
PESO_PADRAO = 100 * 1024    # size of a capture when the host has none stored
INTERVALO_DA_TAREFA = 2.0
RE_RESULTADO = re.compile(r"^(\d+) de (\d+) capturas")


class PlanoRecusado(ValueError):
    """The plan cannot be created. molde and valores let the screen translate the reason."""

    def __init__(self, molde, *valores):
        self.molde, self.valores = molde, valores
        ValueError.__init__(self, molde % valores if valores else molde)


def _motivo(molde, *valores):
    """Reason stored in the database in two parts, for the same purpose."""
    return json.dumps([molde] + list(valores))


def _inteiro(valor, nome, minimo, maximo):
    try:
        numero = int(valor)
    except (TypeError, ValueError):
        raise PlanoRecusado("Campo sem numero inteiro: %s", nome)
    if not minimo <= numero <= maximo:
        raise PlanoRecusado("Valor fora da faixa em %s: de %d a %d", nome, minimo, maximo)
    return numero


def rajadas(plano):
    """How many bursts the plan has, and captures of each one: (quantity, captures)."""
    if plano["kind"] == DIARIO:
        return int(plano["days"]), 1
    por_rajada = max(1, RAJADA // int(plano["every_s"]))
    total = capturas_por_host(plano)
    return -(-total // por_rajada), por_rajada


def capturas_por_host(plano):
    if plano["kind"] == DIARIO:
        return int(plano["days"])
    return max(1, int(plano["duration_s"]) // int(plano["every_s"]))


def da_rajada(plano, indice):
    """(start, captures, how long it may wait to be picked up) of a burst."""
    if plano["kind"] == DIARIO:
        # The same local hour every day, also across a daylight saving change.
        t = time.localtime(plano["start_at"])
        return (time.mktime((t.tm_year, t.tm_mon, t.tm_mday + indice, t.tm_hour, t.tm_min, 0, 0, 0, -1)), 1,
                ESPERA_DO_DIARIO)
    _quantas, por_rajada = rajadas(plano)
    passo = por_rajada * int(plano["every_s"])
    capturas = min(por_rajada, capturas_por_host(plano) - indice * por_rajada)
    return plano["start_at"] + indice * passo, capturas, passo


def proxima_hora(hora_minuto, agora):
    """Epoch of the next HH:MM in the server time."""
    m = re.match(r"^([01]?\d|2[0-3]):([0-5]\d)\Z", str(hora_minuto or ""))
    if not m:
        raise PlanoRecusado("Hora invalida: use HH:MM.")
    t = time.localtime(agora)
    for dia in (0, 1):
        instante = time.mktime((t.tm_year, t.tm_mon, t.tm_mday + dia, int(m.group(1)), int(m.group(2)), 0, 0, 0, -1))
        if instante > agora:
            return instante
    return instante


class PlanosDeColeta(object):
    """Plans stored on the server and the task that turns them into requests."""

    def __init__(self, destino_do_banco, comandos, config=None):
        cfg = (config or {}).get("collection_plan") or {}
        self.db_path = destino_do_banco
        self.comandos = comandos
        self.maximo_de_hosts = int(cfg.get("max_hosts", MAXIMO_DE_HOSTS))
        self.maximo_por_minuto = float(cfg.get("max_captures_per_minute", MAXIMO_POR_MINUTO))
        self.teto_mb = float(cfg.get("max_mb", TETO_MB))
        self.livre_minimo_mb = float(cfg.get("min_free_mb", LIVRE_MINIMO_MB))
        self._trava = threading.Lock()
        self._criar_tabelas()
        # Avoids reading the database every 2 seconds on a server that has no plan.
        self._ha_ativos = True

    def _conn(self):
        return sqldb.conectar(self.db_path)

    def _criar_tabelas(self):
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl(
                "CREATE TABLE IF NOT EXISTS collection_plans (id {ID_AUTO}, name TEXT NOT NULL, kind TEXT NOT NULL, "
                "hosts TEXT NOT NULL, every_s INTEGER, duration_s INTEGER, days INTEGER, start_at REAL NOT NULL, "
                "est_mb REAL, max_mb REAL, created_by TEXT, created_at REAL NOT NULL, status TEXT NOT NULL, "
                "finished_at REAL, reason TEXT)"))
            conn.execute(
                "CREATE TABLE IF NOT EXISTS collection_bursts (plan_id INTEGER NOT NULL, agent_uuid TEXT NOT NULL, "
                "slot INTEGER NOT NULL, start_at REAL NOT NULL, captures INTEGER NOT NULL, command_id INTEGER, "
                "state TEXT NOT NULL, done INTEGER, bytes REAL, note TEXT, PRIMARY KEY (plan_id, agent_uuid, slot))")
            conn.commit()

    # --------------------------------------------------------------------------
    # CREATION
    # --------------------------------------------------------------------------
    def pesos(self, hosts):
        """{host: average size in bytes of its last captures}."""
        saida = {}
        with closing(self._conn()) as conn:
            for u in hosts:
                linhas = conn.execute("SELECT LENGTH(json_blob) FROM snapshots WHERE agent_uuid = ? AND json_blob "
                                      "IS NOT NULL ORDER BY id DESC LIMIT 5", (u,)).fetchall()
                pesos = [x[0] for x in linhas if (x[0] or 0) > 2000]      # a tombstone is tiny
                saida[u] = sum(pesos) / float(len(pesos)) if pesos else PESO_PADRAO
        return saida

    def _por_minuto(self, plano):
        return 60.0 * len(plano["hosts"]) / plano["every_s"] if plano["kind"] == JANELA else 0.0

    def montar(self, pedido, agora=None):
        """
        Checks the form and returns the plan with the estimate, writing nothing.
        PARAMETER pedido: name, kind, hosts (list), every_s, duration_s or hour and days, max_mb.
        """
        agora = time.time() if agora is None else agora
        nome = " ".join(str(pedido.get("name") or "").split())[:80] or "Plano"
        hosts = sorted(set(str(h) for h in pedido.get("hosts") or []))
        if not hosts:
            raise PlanoRecusado("Escolha ao menos um host.")
        if len(hosts) > self.maximo_de_hosts:
            raise PlanoRecusado("Hosts demais: %d, com teto de %d por plano.", len(hosts), self.maximo_de_hosts)
        plano = {"name": nome, "kind": pedido.get("kind"), "hosts": hosts, "every_s": 0, "duration_s": 0, "days": 0}
        if plano["kind"] == JANELA:
            plano["every_s"] = _inteiro(pedido.get("every_s"), "intervalo", INTERVALO_MINIMO, INTERVALO_MAXIMO)
            plano["duration_s"] = _inteiro(pedido.get("duration_s"), "duracao", DURACAO_MINIMA, DURACAO_MAXIMA)
            if plano["duration_s"] < plano["every_s"]:
                raise PlanoRecusado("A duracao e menor que o intervalo.")
            plano["start_at"] = agora
        elif plano["kind"] == DIARIO:
            plano["days"] = _inteiro(pedido.get("days"), "dias", 1, DIAS_MAXIMO)
            plano["start_at"] = proxima_hora(pedido.get("hour"), agora)
        else:
            raise PlanoRecusado("Tipo de plano desconhecido.")
        em_curso = sum(self._por_minuto(p) for p in self.listar(so_ativos=True))
        plano["per_minute"] = self._por_minuto(plano)
        if em_curso + plano["per_minute"] > self.maximo_por_minuto:
            raise PlanoRecusado("Carga demais para o servidor: %.0f capturas por minuto com os planos em curso, "
                                "com teto de %.0f.", em_curso + plano["per_minute"], self.maximo_por_minuto)
        plano["captures"] = capturas_por_host(plano)
        plano["est_mb"] = sum(self.pesos(hosts).values()) * plano["captures"] / 1048576.0
        if plano["est_mb"] > self.teto_mb:
            raise PlanoRecusado("Espaco estimado de %.0f MB, com teto de %.0f MB por plano.",
                                plano["est_mb"], self.teto_mb)
        livre = self.livre_mb()
        if livre is not None and livre - plano["est_mb"] < self.livre_minimo_mb:
            raise PlanoRecusado("O disco do servidor ficaria com menos de %.0f MB livres.", self.livre_minimo_mb)
        # The plan stops by itself at twice the estimate: captures may grow while it runs.
        plano["max_mb"] = min(self.teto_mb, max(50.0, plano["est_mb"] * 2))
        return plano

    def livre_mb(self):
        """Free space next to the SQLite database; None when the database is elsewhere."""
        if sqldb.motor_do_destino(self.db_path) != sqldb.MOTOR_SQLITE or not os.path.isfile(self.db_path):
            return None
        return shutil.disk_usage(os.path.dirname(os.path.abspath(self.db_path))).free / 1048576.0

    def criar(self, pedido, quem="", agora=None):
        """Checks again and writes. Returns the id."""
        agora = time.time() if agora is None else agora
        with self._trava:
            p = self.montar(pedido, agora)
            with closing(self._conn()) as conn:
                novo = sqldb.inserir(
                    conn, "INSERT INTO collection_plans (name, kind, hosts, every_s, duration_s, days, start_at, "
                    "est_mb, max_mb, created_by, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (p["name"], p["kind"], json.dumps(p["hosts"]), p["every_s"], p["duration_s"], p["days"],
                     p["start_at"], p["est_mb"], p["max_mb"], quem, agora, ATIVO))
                conn.commit()
            self._ha_ativos = True
        LOG.info("[PLAN] #%s created by %s: %d host(s), %d capture(s) each", novo, quem, len(p["hosts"]), p["captures"])
        return novo

    def cancelar(self, plano_id, quem="", agora=None):
        """Ends a plan now. The burst in progress on an agent ends by itself, in up to 3 minutes."""
        return self._encerrar(plano_id, CANCELADO, _motivo("cancelado por %s", quem or "operador"), agora)

    def _encerrar(self, plano_id, estado, motivo, agora=None):
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            mudou = conn.execute("UPDATE collection_plans SET status = ?, finished_at = ?, reason = ? "
                                 "WHERE id = ? AND status = ?", (estado, agora, motivo, plano_id, ATIVO)).rowcount
            conn.commit()
            abertas = conn.execute("SELECT agent_uuid, slot, start_at, command_id FROM collection_bursts WHERE "
                                   "plan_id = ? AND state = ?", (plano_id, ABERTA)).fetchall() if mudou else []
        for r in abertas:
            # [AUD-282] Not cancelled: the agent has it, and the round closes it when the outcome comes.
            if self.comandos.cancel(r["command_id"], "plano de coleta"):
                self._gravar_rajada(plano_id, r, RETIRADA if r["start_at"] > agora else PERDIDA, 0, 0,
                                    "" if r["start_at"] > agora else "retirada com o plano")
        if mudou:
            LOG.info("[PLAN] #%s ended: %s", plano_id, motivo)
        return bool(mudou)

    def _gravar_rajada(self, plano_id, r, estado, feitas, peso, nota):
        with closing(self._conn()) as conn:
            conn.execute("UPDATE collection_bursts SET state = ?, done = ?, bytes = ?, note = ? "
                         "WHERE plan_id = ? AND agent_uuid = ? AND slot = ?",
                         (estado, feitas, peso, nota, plano_id, r["agent_uuid"], r["slot"]))
            conn.commit()

    # --------------------------------------------------------------------------
    # READING
    # --------------------------------------------------------------------------
    def listar(self, so_ativos=False, limite=50):
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT * FROM collection_plans %s ORDER BY id DESC LIMIT ?"
                                  % ("WHERE status = 'ACTIVE'" if so_ativos else ""), (limite,)).fetchall()
        return [dict(r, hosts=json.loads(r["hosts"])) for r in map(dict, linhas)]

    def andamento(self, plano, agora=None):
        """{host: {"done", "lost", "expected", "note"}} and the bytes stored so far."""
        agora = time.time() if agora is None else agora
        fim = plano.get("finished_at") or agora
        quantas, _por = rajadas(plano)
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT agent_uuid, slot, state, done, captures, bytes, note FROM collection_bursts "
                                  "WHERE plan_id = ? ORDER BY slot", (plano["id"],)).fetchall()
        feitas = dict(((r["agent_uuid"], r["slot"]), r) for r in linhas)
        saida, total_bytes = {}, 0.0
        for host in plano["hosts"]:
            h = {"done": 0, "lost": 0, "expected": capturas_por_host(plano), "note": ""}
            for i in range(quantas):
                r = feitas.get((host, i))
                inicio, capturas, espera = da_rajada(plano, i)
                if r is not None and r["state"] not in (ABERTA, RETIRADA):
                    h["done"] += r["done"] or 0
                    h["lost"] += max(0, capturas - (r["done"] or 0))
                    h["note"] = r["note"] or h["note"]
                    total_bytes += r["bytes"] or 0
                elif r is None and inicio + espera <= fim:
                    h["lost"] += capturas       # the server was off
            saida[host] = h
        return saida, total_bytes

    # --------------------------------------------------------------------------
    # TASK
    # --------------------------------------------------------------------------
    def passo(self, agora=None):
        """One round: closes the bursts that ended, puts the next ones in the queue, ends plans."""
        agora = time.time() if agora is None else agora
        if not self._ha_ativos:
            return
        with self._trava:
            ativos = self.listar(so_ativos=True, limite=1000)
            # [AUD-282] Ended plans whose last burst is still on the agent.
            with closing(self._conn()) as conn:
                sobras = [dict(r) for r in conn.execute(
                    "SELECT * FROM collection_plans WHERE status <> ? AND id IN (SELECT plan_id FROM "
                    "collection_bursts WHERE state = ?)", (ATIVO, ABERTA)).fetchall()]
            self._ha_ativos = bool(ativos or sobras)
        for p in sobras:
            self._fechar_rajadas(p, agora)
        livre = self.livre_mb() if ativos else None
        for p in ativos:
            self._fechar_rajadas(p, agora)
            if livre is not None and livre < self.livre_minimo_mb:
                self._encerrar(p["id"], INTERROMPIDO, _motivo("disco do servidor com %d MB livres", int(livre)), agora)
                continue
            with closing(self._conn()) as conn:
                gasto = (conn.execute("SELECT SUM(bytes) FROM collection_bursts WHERE plan_id = ?",
                                      (p["id"],)).fetchone()[0] or 0) / 1048576.0
                abertas = conn.execute("SELECT COUNT(*) FROM collection_bursts WHERE plan_id = ? AND state = ?",
                                       (p["id"], ABERTA)).fetchone()[0]
            if gasto > (p["max_mb"] or self.teto_mb):
                self._encerrar(p["id"], INTERROMPIDO, _motivo("teto de espaco do plano atingido: %d MB", int(gasto)), agora)
                continue
            quantas, _por = rajadas(p)
            ultima, _n, espera = da_rajada(p, quantas - 1)
            if agora >= ultima + espera and not abertas:
                self._encerrar(p["id"], CONCLUIDO, _motivo("fim do plano"), agora)
                continue
            self._abrir_rajadas(p, quantas, agora)

    def _indice(self, plano, quantas, agora):
        """The burst to have in the queue now, or None."""
        if plano["kind"] == JANELA:
            passo = da_rajada(plano, 0)[2]
            antes = ANTECEDENCIA if passo >= RAJADA // 2 else 0
            i = int((agora + antes - plano["start_at"]) // passo)
        else:
            i = int((agora - plano["start_at"] + 7200) // 86400)     # 2 hours of slack for daylight saving
            if 0 <= i < quantas and agora < da_rajada(plano, i)[0]:
                return None
        return i if 0 <= i < quantas else None

    def _abrir_rajadas(self, plano, quantas, agora):
        i = self._indice(plano, quantas, agora)
        if i is None:
            return
        inicio, capturas, espera = da_rajada(plano, i)
        if agora > inicio + espera:
            return
        if plano["kind"] == JANELA and agora > inicio:
            # The server came back in the middle of the burst: only what still fits in it.
            # Counts every capture that starts before the end of the burst: rounding down
            # took one from every plan made for "now", a few seconds after its start.
            capturas = min(capturas, max(1, int(-((agora - inicio - espera) // plano["every_s"]))))
        with closing(self._conn()) as conn:
            ja = set(r[0] for r in conn.execute(
                "SELECT agent_uuid FROM collection_bursts WHERE plan_id = ? AND (slot = ? OR state = ?)",
                (plano["id"], i, SEM_SUPORTE)).fetchall())
        for host in plano["hosts"]:
            if host in ja:
                continue
            try:
                comando = self.comandos.enqueue(
                    host, CMD_PLAN, params={"plan": plano["id"], "captures": capturas, "every": plano["every_s"]},
                    requested_by="%s (plano %d)" % (plano["created_by"] or "operador", plano["id"]))
            except CommandRefused:
                continue        # the previous burst is still waiting: tries again in the next round
            with closing(self._conn()) as conn:
                conn.execute("INSERT INTO collection_bursts (plan_id, agent_uuid, slot, start_at, captures, "
                             "command_id, state, done, bytes, note) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, '')",
                             (plano["id"], host, i, inicio, capturas, comando, ABERTA))
                conn.commit()

    def _fechar_rajadas(self, plano, agora):
        with closing(self._conn()) as conn:
            abertas = conn.execute(
                "SELECT b.agent_uuid, b.slot, b.start_at, b.captures, b.command_id, c.status, c.delivered_at, "
                "c.result FROM collection_bursts b LEFT JOIN agent_commands c ON c.id = b.command_id "
                "WHERE b.plan_id = ? AND b.state = ?", (plano["id"], ABERTA)).fetchall()
        for r in abertas:
            espera = da_rajada(plano, r["slot"])[2]
            estado, feitas, nota = None, 0, ""
            if r["status"] == ST_DONE:
                m = RE_RESULTADO.match(r["result"] or "")
                feitas = min(int(m.group(1)), r["captures"]) if m else 0
                estado = FEITA
                nota = (r["result"] or "")[:200] if feitas < r["captures"] else ""
            elif r["status"] == ST_FAILED and "unknown command" in (r["result"] or ""):
                estado, nota = SEM_SUPORTE, "o agente desta versao nao conhece o plano de coleta"
            elif r["status"] not in (ST_PENDING, ST_SENT):
                estado, nota = PERDIDA, (r["result"] or "pedido retirado da fila")[:200]
            elif r["status"] == ST_PENDING and agora > max(r["start_at"], plano["start_at"]) + espera:
                # [AUD-283] False: the agent took it a moment ago, and the outcome is still to come.
                if not self.comandos.cancel(r["command_id"], "plano de coleta, janela perdida"):
                    continue
                estado, nota = PERDIDA, "o agente nao buscou o pedido a tempo"
            elif r["status"] == ST_SENT and agora > r["delivered_at"] + MARGEM + 60 + (
                    r["captures"] - 1) * (plano["every_s"] or 0):
                # Closed before the queue hands it over again (RETRY_AFTER): the window has passed.
                self.comandos.report(r["command_id"], False, "janela do plano perdida, sem retorno do agente",
                                     r["agent_uuid"])
                estado, nota = PERDIDA, "o agente recebeu o pedido e nao respondeu"
            if estado is None:
                continue
            peso = self.pesos([r["agent_uuid"]])[r["agent_uuid"]] * feitas if feitas else 0
            self._gravar_rajada(plano["id"], r, estado, feitas, peso, nota)

    def iniciar(self, parar):
        threading.Thread(target=self._trabalhar, args=(parar,), name="plans", daemon=True).start()

    def _trabalhar(self, parar):
        while not parar.is_set():
            try:
                self.passo()
            except Exception as exc:
                LOG.error("[PLAN] round failed: %s", exc)
            parar.wait(INTERVALO_DA_TAREFA)
