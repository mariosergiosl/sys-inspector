# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/fila_de_saida.py
# DESCRIPTION: [C-098, C-101, C-207] One queue in the database for every output, with a
#              pointer per destination.
#
# HOW:         Ingestion writes ONE row per capture with something new, and each destination
#              has its own thread and remembers the last row it delivered. A slow or down
#              destination delays only itself, and a restart of the server loses nothing.
#
# WHAT IS KEPT: The row has the capture, and the fingerprint and severity of the new
#              findings. Title, path and description stay encrypted in the capture, which is
#              opened again when it is time to send.
#
# LIMITS:      A destination that fails waits 5 seconds, doubling up to 5 minutes, or what it
#              asked for in Retry-After. After max_age_hours the row is dropped and counted.
#              A new destination starts from now: what came before is not sent.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import logging
import threading
import time
from collections import OrderedDict
from contextlib import closing

from src.core import sqldb, taxii
from src.core.destinos import Adiado, Recusado, criar

LOG = logging.getLogger("Exports")

JANELA_REPETICAO = 86400
IDADE_MAXIMA_HORAS = 72
PAUSA_INICIAL = 5.0
PAUSA_MAXIMA = 300.0
PAUSA_PEDIDA_MAXIMA = 3600.0
INTERVALO = 5.0
ENTRE_LIMPEZAS = 600.0
# Captures whose findings stay in memory, so that several destinations, or a delivery
# right after ingestion, do not decrypt the same capture again.
CAPTURAS_LEMBRADAS = 200
_CAMPOS = ("last_id", "sent", "errors", "dropped", "refused", "attempts", "next_try", "last_error", "last_ok")


class FilaDeSaida(object):
    """
    PARAMETER abrir: function(capture_id) that returns the decrypted capture, or None.
    PARAMETER url_da_captura: function(agent_uuid, capture_id) with the address in the panel.
    """

    def __init__(self, destino_do_banco, config, versao="", abrir=None, url_da_captura=None):
        cfg = (config or {}).get("exports") or {}
        self.db_path = destino_do_banco
        self.versao = versao
        # [F-513] Stop of this object alone, besides the one of the server.
        self._fim = threading.Event()
        self._parar = None
        self._trabalhos = {}
        self.janela = float(cfg.get("repeat_window", JANELA_REPETICAO))
        self.idade_maxima = float(cfg.get("max_age_hours", IDADE_MAXIMA_HORAS)) * 3600
        self.abrir = abrir or (lambda captura: None)
        self.url_da_captura = url_da_captura or (lambda agente, captura: "")
        self.destinos = []
        # A wrong entry does not keep a forensic server down: it stays off, with the reason
        # in the log and on the Exports screen.
        self.recusados = []
        nomes = set()
        for i, item in enumerate(cfg.get("destinations") or [], 1):
            if isinstance(item, dict) and item.get("enabled") is False:
                continue
            nome = str((item.get("name") if isinstance(item, dict) else "") or "destino %d" % i)
            try:
                destino = criar(item, versao)
                if destino.nome in nomes:
                    raise ValueError("name repetido")
                if isinstance(destino, taxii.Colecao) and self.colecao_taxii:
                    raise ValueError("so uma colecao taxii por servidor")
            except ValueError as exc:
                LOG.error("[EXPORTS] destination %s refused: %s", nome, exc)
                self.recusados.append((nome, str(exc)))
                continue
            nomes.add(destino.nome)
            self.destinos.append(destino)
        self._acordar = threading.Condition()
        self._geracao = 0
        self._vistos = {}
        self._recentes = OrderedDict()
        self._trava = threading.Lock()
        self._limpeza = 0.0
        if self.destinos:
            self._criar_tabelas()
        for d in self.destinos:
            if isinstance(d, taxii.Colecao):
                d.abrir_banco(self.db_path)

    @property
    def ligada(self):
        return bool(self.destinos)

    @property
    def colecao_taxii(self):
        return next((d for d in self.destinos if isinstance(d, taxii.Colecao)), None)

    def _conn(self):
        return sqldb.conectar(self.db_path)

    def _criar_tabelas(self):
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("CREATE TABLE IF NOT EXISTS export_events (id {ID_AUTO}, created_at REAL NOT NULL, "
                                   "agent_uuid TEXT NOT NULL, host TEXT, capture_id INTEGER NOT NULL, "
                                   "findings TEXT NOT NULL)"))
            conn.execute("CREATE TABLE IF NOT EXISTS export_seen (agent_uuid TEXT NOT NULL, fingerprint TEXT NOT NULL, "
                         "ts REAL NOT NULL, PRIMARY KEY (agent_uuid, fingerprint))")
            conn.execute("CREATE TABLE IF NOT EXISTS export_cursor (destination TEXT PRIMARY KEY, last_id INTEGER, "
                         "sent INTEGER, errors INTEGER, dropped INTEGER, refused INTEGER, attempts INTEGER, "
                         "next_try REAL, last_error TEXT, last_ok REAL)")
            ultimo = conn.execute("SELECT MAX(id) FROM export_events").fetchone()[0] or 0
            for d in self.destinos:
                if not conn.execute("SELECT 1 FROM export_cursor WHERE destination = ?", (d.nome,)).fetchone():
                    conn.execute("INSERT INTO export_cursor (destination, last_id, sent, errors, dropped, refused, "
                                 "attempts, next_try, last_error, last_ok) VALUES (?, ?, 0, 0, 0, 0, 0, 0, '', 0)",
                                 (d.nome, ultimo))
            conn.commit()

    # --------------------------------------------------------------------------
    # INGESTION SIDE
    # --------------------------------------------------------------------------
    def _ja_vistos(self, conn, agent_uuid):
        if agent_uuid not in self._vistos:
            self._vistos[agent_uuid] = dict(
                (r[0], r[1]) for r in conn.execute("SELECT fingerprint, ts FROM export_seen WHERE agent_uuid = ?",
                                                   (agent_uuid,)).fetchall())
        return self._vistos[agent_uuid]

    def acrescentar(self, agent_uuid, host, capture_id, achados, agora=None):
        """
        Writes the row of a capture. Returns how many findings are new; with none, nothing is
        written, which is the case of almost every capture.
        """
        if not self.ligada:
            return 0
        agora = time.time() if agora is None else agora
        aceitos = dict((a["fingerprint"], a.get("severity") or "Info") for a in achados or []
                       if a.get("fingerprint") and any(d.quer(a.get("severity")) for d in self.destinos))
        if not aceitos:
            return 0
        with self._trava, closing(self._conn()) as conn:
            vistos = self._ja_vistos(conn, agent_uuid)
            novos = dict((m, s) for m, s in aceitos.items() if agora - vistos.get(m, float("-inf")) >= self.janela)
            if not novos:
                return 0
            for marca in novos:
                if not conn.execute("UPDATE export_seen SET ts = ? WHERE agent_uuid = ? AND fingerprint = ?",
                                    (agora, agent_uuid, marca)).rowcount:
                    conn.execute("INSERT INTO export_seen (agent_uuid, fingerprint, ts) VALUES (?, ?, ?)",
                                 (agent_uuid, marca, agora))
            conn.execute("INSERT INTO export_events (created_at, agent_uuid, host, capture_id, findings) "
                         "VALUES (?, ?, ?, ?, ?)", (agora, agent_uuid, host, capture_id, json.dumps(novos)))
            conn.commit()
            vistos.update((m, agora) for m in novos)
            self._lembrar(capture_id, achados)
        with self._acordar:
            self._geracao += 1
            self._acordar.notify_all()
        return len(novos)

    # --------------------------------------------------------------------------
    # SENDING SIDE
    # --------------------------------------------------------------------------
    def estado(self, nome):
        with closing(self._conn()) as conn:
            linha = conn.execute("SELECT %s FROM export_cursor WHERE destination = ?" % ", ".join(_CAMPOS),
                                 (nome,)).fetchone()
        return dict(zip(_CAMPOS, linha)) if linha else None

    def _gravar(self, nome, estado):
        with closing(self._conn()) as conn:
            conn.execute("UPDATE export_cursor SET %s WHERE destination = ?" % ", ".join("%s = ?" % c for c in _CAMPOS),
                         [estado[c] for c in _CAMPOS] + [nome])
            conn.commit()

    def _lembrar(self, capture_id, achados):
        """Keeps the findings of a capture. The caller holds the lock."""
        self._recentes[capture_id] = [a for a in achados or [] if isinstance(a, dict)]
        while len(self._recentes) > CAPTURAS_LEMBRADAS:
            self._recentes.popitem(last=False)

    def _achados(self, capture_id):
        """Findings of a capture, from memory or opening it; None when it no longer opens."""
        with self._trava:
            if capture_id in self._recentes:
                return self._recentes[capture_id]
        dados = self.abrir(capture_id)
        if not dados:
            return None
        with self._trava:
            self._lembrar(capture_id, dados.get("findings"))
            return self._recentes[capture_id]

    def _montar(self, destino, linha):
        """The event of a row for this destination; None when the capture no longer opens."""
        pedidos = dict((m, s) for m, s in json.loads(linha["findings"]).items() if destino.quer(s))
        evento = {"id": linha["id"], "ts": linha["created_at"], "agent_uuid": linha["agent_uuid"],
                  "host": linha["host"] or linha["agent_uuid"], "capture_id": linha["capture_id"],
                  "url": self.url_da_captura(linha["agent_uuid"], linha["capture_id"]), "achados": []}
        if pedidos:
            achados = self._achados(linha["capture_id"])
            if achados is None:
                return None
            evento["achados"] = [a for a in achados if a.get("fingerprint") in pedidos]
        return evento

    def rodada(self, destino, agora=None):
        """
        One attempt for one destination. Returns True when there may be more to send now.
        """
        agora = time.time() if agora is None else agora
        e = self.estado(destino.nome)
        if e is None or agora < (e["next_try"] or 0):
            return False
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT id, created_at, agent_uuid, host, capture_id, findings FROM export_events "
                                  "WHERE id > ? ORDER BY id LIMIT ?", (e["last_id"], destino.lote)).fetchall()
        if not linhas:
            return False
        eventos = []
        for linha in linhas:
            quantos = sum(1 for s in json.loads(linha["findings"]).values() if destino.quer(s))
            if agora - linha["created_at"] > self.idade_maxima:
                e["dropped"] += quantos
                continue
            evento = self._montar(destino, linha)
            if evento is None:
                # The capture left by retention, or this server has no key to open it.
                e["dropped"] += quantos
                e["last_error"] = "captura que nao pode mais ser aberta: %s" % linha["capture_id"]
            elif evento["achados"]:
                eventos.append(evento)
        try:
            if eventos:
                self._entregar(destino, eventos, e)
                e["last_ok"], e["attempts"] = agora, 0
        except Adiado as exc:
            anterior = self.estado(destino.nome)
            e = dict(anterior, errors=anterior["errors"] + 1, attempts=anterior["attempts"] + 1,
                     last_error=str(exc)[:300])
            pausa = min(PAUSA_MAXIMA, PAUSA_INICIAL * 2 ** min(anterior["attempts"], 10))
            if exc.espera:
                pausa = max(pausa, min(PAUSA_PEDIDA_MAXIMA, exc.espera))
            e["next_try"] = agora + pausa
            self._gravar(destino.nome, e)
            LOG.error("[EXPORTS] %s: %s; next attempt in %d s", destino.nome, exc, pausa)
            return False
        e["last_id"], e["next_try"] = linhas[-1]["id"], 0
        self._gravar(destino.nome, e)
        return len(linhas) == destino.lote

    @staticmethod
    def _entregar(destino, eventos, e):
        """Sends the batch; a refused batch goes one by one, so one bad event does not lose the others."""
        total = sum(len(x["achados"]) for x in eventos)
        try:
            recusados = destino.enviar(eventos)
        except Recusado as exc:
            e["last_error"] = str(exc)[:300]
            if len(eventos) == 1:
                e["refused"] += total
                LOG.error("[EXPORTS] %s refused capture %s: %s", destino.nome, eventos[0]["capture_id"], exc)
                return
            for evento in eventos:
                FilaDeSaida._entregar(destino, [evento], e)
            return
        e["refused"] += recusados
        e["sent"] += max(0, total - recusados)
        if not recusados:
            e["last_error"] = ""

    def limpar(self, agora=None):
        """Removes the rows every destination has delivered, or that passed the age limit."""
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            menor = min(self.estado(d.nome)["last_id"] for d in self.destinos)
            conn.execute("DELETE FROM export_events WHERE id <= ? OR created_at < ?",
                         (menor, agora - self.idade_maxima - 3600))
            conn.execute("DELETE FROM export_seen WHERE ts < ?", (agora - self.janela,))
            conn.commit()
        with self._trava:
            self._vistos.clear()

    def iniciar(self, parar, depois_de=None):
        """
        One thread per destination, until the event is set.
        PARAMETER depois_de: {name: thread} of the object this one replaces; the destination of the
                             same name only starts when the previous thread ends, so that a delivery
                             in progress is not repeated.
        """
        self._parar = parar
        for d in self.destinos:
            self._trabalhos[d.nome] = threading.Thread(
                target=self._trabalhar, args=(d, parar, (depois_de or {}).get(d.nome)), name="export-" + d.nome,
                daemon=True)
            self._trabalhos[d.nome].start()

    def outra(self, config):
        """[F-513] The queue of another configuration, on the same database, not started yet."""
        return FilaDeSaida(self.db_path, config, self.versao, abrir=self.abrir, url_da_captura=self.url_da_captura)

    def suceder(self, antiga):
        """
        [F-513] Takes the place of the previous queue: each destination goes on from where it was.
        When something fails here, the previous queue goes back to work before the error is raised.
        """
        nomes = set(d.nome for d in self.destinos)
        fora = [d.nome for d in antiga.destinos if d.nome not in nomes]
        antiga.encerrar()
        try:
            if antiga._parar is not None:
                self.iniciar(antiga._parar, antiga._trabalhos)
            if fora:
                # Created again later, a destination starts from that moment, like any new one. Last,
                # so that a failure before it loses no position.
                with closing(self._conn()) as conn:
                    for nome in fora:
                        conn.execute("DELETE FROM export_cursor WHERE destination = ?", (nome,))
                    conn.commit()
        except Exception:
            self.encerrar()
            antiga.retomar(self._trabalhos)
            raise

    def retomar(self, da_substituta=None):
        """
        Works again after encerrar(). Each thread waits for the one of the replacement, when it
        started, or for its own previous one, so that a delivery in progress is not repeated.
        """
        self._fim = threading.Event()
        if self._parar is not None:
            espera = dict(self._trabalhos)
            espera.update((k, v) for k, v in (da_substituta or {}).items() if v.is_alive())
            self.iniciar(self._parar, espera)

    def encerrar(self):
        """Ends the threads after the delivery in progress; what waits stays in the database."""
        self._fim.set()
        with self._acordar:
            self._acordar.notify_all()

    def _trabalhar(self, destino, parar, anterior=None):
        # The stop of now: retomar() creates another one, for the threads that come after.
        fim = self._fim
        # Also when this queue was already replaced: whoever comes next waits for this thread.
        while anterior is not None and anterior.is_alive() and not parar.is_set():
            anterior.join(0.5)
        while not (parar.is_set() or fim.is_set()):
            with self._acordar:
                geracao = self._geracao
            try:
                mais = self.rodada(destino)
                if destino is self.destinos[0] and time.time() - self._limpeza > ENTRE_LIMPEZAS:
                    self._limpeza = time.time()
                    self.limpar()
            except Exception as exc:
                LOG.error("[EXPORTS] %s: %s", destino.nome, exc)
                mais = False
                parar.wait(INTERVALO)       # an error here must not become a loop
            if not mais:
                with self._acordar:
                    if geracao == self._geracao and not fim.is_set():
                        self._acordar.wait(INTERVALO)

    def situacao(self):
        """What the Exports screen and /metrics show of each destination."""
        saida = []
        with closing(self._conn()) as conn:
            for d in self.destinos:
                e = self.estado(d.nome) or dict.fromkeys(_CAMPOS, 0)
                e["waiting"] = conn.execute("SELECT COUNT(*) FROM export_events WHERE id > ?",
                                            (e["last_id"],)).fetchone()[0]
                e.update({"name": d.nome, "type": d.tipo, "address": d.endereco(), "min_severity": d.min_severity})
                saida.append(e)
        return saida
