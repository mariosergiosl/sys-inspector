# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/daemon_controller.py
# DESCRIPTION: Continuous Data Collector (Daemon Mode) for Sys-Inspector v0.80.
#              Operates in a Loop: Capture -> Encrypt -> Persist -> Sleep.
#              Acts as the Universal Local Collector.
#
# FEATURES:
#   - Persistent Engine Handling (Reuses eBPF probes).
#   - Secure Storage (Async Encryption).
#   - Configurable Duty Cycle.
#   - Network Aware (Captures IPs/Hostname for Agent ID).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import os
import stat
import time
import logging
import threading
# import json

# Imports from Core
from src.core.engine import SysInspectorEngine
# [FIXED] Importing the function directly, not a non-existent class
from src.collectors.system_inventory import collect_full_inventory
from src.collectors.packages import collect_packages
from src.collectors import conexoes_abertas
from src.collectors.process_tree import MOTIVO_PID_REUTILIZADO, tetos
from src.collectors.medidas_da_janela import MedidasDaJanela
from src.collectors.manager import (summarize_metrics, collect_findings,
                                    correlate_findings_with_processes)
from src.core.findings import summarize_by_severity, desfecho_da_leitura, do_coletor
from src.core.database import CAPTURE_FULL, CAPTURE_CHAOS, CAPTURE_ESCALATION
from src.version import __version__
from src.core.crypto import load_public_key, encrypt_data
from src.core.database import DEFAULT_MAX_PENDING_MB, DEFAULT_MIN_FREE_MB
from src.core.outbox import Outbox
from src.core.custody import build_for_capture
from src.core.commands import (CMD_COLLECT, CMD_CHAOS_COLLECT, CMD_RESTART,
                               CMD_CADENCE, CMD_SCAP, CMD_PLAN)
from src.utils.cadencia import validar_cadencia, gravar_cadencia
from src.core.vigilancia import SEGUE_A_REGRA, CargaNoKernel, Escalada, achados_novos, chave_do_achado
from src.core import heartbeat as hb
from src.detections._comum import do_root

# [F-491] Seconds the shutdown waits for the delivery thread.
ESPERA_DA_ENTREGA_NA_PARADA = 5

# Ceiling of the set of known findings (what defines a "new finding").
MAX_ACHADOS_CONHECIDOS = 5000
MAX_GATILHOS_IGUAIS = 5         # vitals triggers of one rule kept apart while the server does not answer
from src.core.executed import ExecutionLedger


# [C-154] Name of the test scenario script. Only the NAME: D-034 forbids mapping
# more than that, so the detection proof does not become circular.
SCRIPT_DO_CENARIO = "chaos_maker.sh"
from src.core.capabilities import cenario_permitido  # noqa: E402 (REV-005)
_SHELLS = ("bash", "sh", "dash", "zsh", "ksh")


def cenario_observado(processos):
    """
    [C-154] Whether the test scenario process is alive in this capture.

    Until 2026-10-09 a capture was only marked as scenario when the COMMAND came
    from the screen, and only the dedicated capture: measured on .161, of the 7 captures made with
    the scenario alive (17:36:33 to 17:41:39) only 1 came out marked, and the other 6
    were the same as the normal cycle ones. Decision of 2026-08-20: the scenario
    identifies itself whenever it is running, wherever it came from.

    The script runs as "/bin/bash <path>/chaos_maker.sh --all ...", so
    the name shows in argv[0] (run directly) or in argv[1] when
    argv[0] is a shell. Only with a shell: "vim tools/chaos_maker.sh" is not the
    scenario running.

    [F-610] Only a process of root counts: the scenario needs it, and a common user who
    gave a script this name took the captures of the host out of the usual pattern and
    into the retention of test captures.

    PARAMETER processos: serialized tree, {pid: {"cmd": ..., "uid": ...}}.
    """
    for no in (processos or {}).values():
        if not do_root(no if isinstance(no, dict) else {"uid": getattr(no, "uid", None)}):
            continue
        cmd = no.get("cmd") if isinstance(no, dict) else getattr(no, "cmd", "")
        partes = [os.path.basename(p) for p in (cmd or "").split()[:2]]
        if not partes:
            continue
        if partes[0] == SCRIPT_DO_CENARIO:
            return True
        if (len(partes) > 1 and partes[0] in _SHELLS
                and partes[1] == SCRIPT_DO_CENARIO):
            return True
        # A process BORN during the capture window arrives through the execution
        # event with cmd only "/bin/bash", without arguments: measured on .161 on
        # 2026-10-09, the capture that caught the scenario setup (394 processes)
        # came out "full" because of that. The script name was in the open files
        # of the same shell. A shell with the script open is the script running; an
        # editor with the file open is not a shell and does not count.
        if partes[0] in _SHELLS:
            abertos = (no.get("open_files") if isinstance(no, dict)
                       else getattr(no, "open_files", None)) or []
            for item in abertos:
                caminho = str(item).split()[0] if str(item).split() else ""
                if os.path.basename(caminho) == SCRIPT_DO_CENARIO:
                    return True
    return False


# Accepted range for the test scenario duration, in seconds. The value comes from the
# panel request; without a limit, "duration=999999" left test artifacts
# planted on the host for days, and a non-numeric value brought down the command.
DURACAO_CENARIO_MIN = 30
DURACAO_CENARIO_MAX = 3600
# 90 s since 2026-11-23 (project decision); the server sends the duration in the
# request (server.chaos_duration), and this value only applies without it.
DURACAO_CENARIO_PADRAO = 90


def duracao_do_cenario(valor):
    """Duration requested for the scenario, limited to the accepted range."""
    try:
        segundos = int(valor) if valor not in (None, "") else DURACAO_CENARIO_PADRAO
    except (TypeError, ValueError):
        segundos = DURACAO_CENARIO_PADRAO
    return max(DURACAO_CENARIO_MIN, min(DURACAO_CENARIO_MAX, segundos))


class DaemonController:
    def __init__(self, config, db_manager, shutdown_event, run_once=False):
        """
        Initialize the Daemon Controller.

        Args:
            config (dict): Configuration dictionary.
            db_manager (DatabaseManager): Initialized DB handler.
            shutdown_event (threading.Event): Signal for graceful shutdown.
            run_once (bool): runs ONE cycle and exits, instead of the continuous loop.

        [2026-08-19, C-134] run_once keeps the first use in one line, which
        was what the snapshot mode offered before it was removed. It is not a new
        mode: it is the SAME agent collection path, stopping after one cycle.
        The path already worked alone, without a server, because Outbox.enabled already
        returns False when there is no server_ip nor token: so the capture stays
        stored locally and nothing is sent.
        """
        self.run_once = bool(run_once)
        self.config = config
        self.db = db_manager
        self.shutdown_event = shutdown_event
        self.logger = logging.getLogger("DaemonCtrl")

        # Identity (unified: the same agent_id as DatabaseManager, used by
        # all modes, persisted next to the database).
        self.agent_uuid = db_manager.agent_id

        # Load Security Keys
        try:
            self.pub_key = load_public_key(config['security']['public_key_path'])
            self.logger.info("Public Key loaded successfully.")
        except Exception as e:
            self.logger.critical(f"Failed to load Public Key: {e}")
            raise

        # Configuration - Duty Cycle
        # Default: Capture for 15s, Sleep for 15s (50% Duty Cycle)
        self.interval = config['daemon'].get('interval', 15)
        self.capture_duration = config['daemon'].get('capture_duration', 15)

        # [C-105] IDLE MODE.
        #
        # Until here the daemon was not idle at all: it ran the heavy
        # capture (eBPF, inventory, findings, encryption) on EVERY cycle and only then
        # talked to the server. Across many hosts that means paying the
        # cost of the examination all the time on machines where nothing happened.
        #
        # With the mode on, the cycle only does the conversation with the server,
        # and the heavy capture happens when there is a REASON:
        #   - declared cadence (capture_every), so the historical series does not
        #     die;
        #   - an analyst command, which is the "something happened" case;
        #   - always the first one, so the agent does not stay invisible until the
        #     first cadence expires.
        #
        # OFF BY DEFAULT, on purpose. Turning it on changes what an agent in
        # use does, and that is a decision of whoever operates it, not a side effect of
        # updating the tool. The same criterion used in directed acquisition.
        #
        # HONEST LIMIT: this does NOT make the cycle cheap by itself. The current
        # check-in still forks `chronyc` and probes the host on every round, and that is
        # C-106. What is solved here is the heavy capture no longer being
        # mandatory on every cycle; the cost of the heartbeat itself is another item.
        self.idle_mode = bool(config['daemon'].get('idle_mode', False))
        self.capture_every = int(config['daemon'].get('capture_every', 3600) or 0)
        # Instant of the last heavy capture. None means "none yet", which
        # is different from "a long time ago": the first capture comes out on the first
        # cycle, and not after waiting for the whole cadence.
        self._ultima_captura = None

        # Store-and-forward: collect locally first, deliver to the server when
        # possible. It stays inactive while no destination and token are
        # configured, keeping the purely local behavior.
        self.outbox = Outbox(db_manager, config)
        self._proteger_fila()
        if self.outbox.enabled:
            self.logger.info("[OUTBOX] Forwarding captures to %s",
                             self.outbox._base_url())

        # Record of what was already run. Lets the server redeliver a
        # command without it running twice on the inspected host.
        self.ledger = ExecutionLedger(getattr(db_manager, "db_path", ":memory:"))

        # Origin of the configuration and the file timestamp, to reread what
        # the operator changes without requiring a restart.
        self.config_path = config.get('_source_path')
        self._config_mtime = self._mtime_config()

        # [C-107 to C-111] Idle agent heartbeat: vitals, health, file
        # alarms and network counters, of fixed cost, on every check-in.
        hcfg = (config['daemon'].get('heartbeat') or {})
        self.heartbeat_ligado = bool(hcfg.get('enabled', True))
        self.tripwires = hb.Tripwires(hcfg.get('tripwires'))
        ecfg = (config['daemon'].get('escalation') or {})
        self.gatilhos_vitais = hb.GatilhosDosVitais(
            ecfg.get('load_per_cpu', hb.CARGA_POR_CPU_PADRAO),
            ecfg.get('disk_percent', hb.DISCO_PERCENTUAL_PADRAO))
        banco = getattr(db_manager, "db_path", "") or ""
        pasta = (os.path.dirname(os.path.abspath(banco))
                 if banco and banco != ":memory:" else None)
        self.estado = hb.EstadoDoAgente(pasta)
        self._boot_avaliado = False
        self._mudancas_nao_entregues = []
        self._ajustes_aplicados = None
        self._base_nao_entregue = None
        self._boot_nao_entregue = None

    # --------------------------------------------------------------------------
    # RUNTIME CONFIGURATION
    # --------------------------------------------------------------------------
    def _mtime_config(self):
        try:
            return os.path.getmtime(self.config_path) if self.config_path else 0
        except OSError:
            return 0

    def reload_config_if_changed(self):
        """
        Rereads the configuration file when it changes on disk.

        Without this, adjusting the destination or the interval required restarting the agent, and
        restarting discards the capture window in progress. Worse: a transport
        change started failing silently, with the agent trying the
        old address in backoff while the file already said something else.

        Not everything can change live. The cryptographic keys and the operating
        mode stay tied to the process: swapping them halfway
        would leave captures of the same session with different identities, and a report
        must be coherent from start to end.
        """
        atual = self._mtime_config()
        if not atual or atual == self._config_mtime:
            return False

        try:
            from src.utils.config_loader import load_config
            novo = load_config(self.config_path)
        except (Exception, SystemExit) as exc:
            # An invalid file cannot bring the collection down: it goes on with what was already
            # in force and warns.
            #
            # SystemExit is in the list on purpose: load_config ends the
            # process when the YAML does not parse, which is correct at startup,
            # but fatal in a running agent. An operator typo
            # would kill the collection of a host under investigation.
            self.logger.error("[CONFIG] Reload failed, keeping previous: %s", exc)
            self._config_mtime = atual
            return False

        self._config_mtime = atual
        self.config = novo

        antes = self.outbox._base_url() if self.outbox.enabled else "local only"
        self.interval = novo['daemon'].get('interval', self.interval)
        self.capture_duration = novo['daemon'].get('capture_duration',
                                                   self.capture_duration)
        # Idle mode and cadence are reread too: until 2026-11-23 only a
        # restart applied the change, and the log said "Reloaded" without applying it.
        self.idle_mode = bool(novo['daemon'].get('idle_mode', self.idle_mode))
        try:
            self.capture_every = int(novo['daemon'].get(
                'capture_every', self.capture_every) or 0)
        except (TypeError, ValueError):
            self.logger.error("[CONFIG] capture_every invalido; mantido %s",
                              self.capture_every)
        # Replaces the whole transmitter instead of patching field by field:
        # a backoff state inherited from the old destination would delay the first
        # attempt against the new destination.
        self.outbox = Outbox(self.db, novo)
        self._proteger_fila()
        depois = self.outbox._base_url() if self.outbox.enabled else "local only"

        self.logger.info("[CONFIG] Reloaded: capture=%ss sleep=%ss idle=%s "
                         "capture_every=%ss transport=%s",
                         self.capture_duration, self.interval, self.idle_mode,
                         self.capture_every, depois)
        if antes != depois:
            self.logger.warning("[CONFIG] Transport changed: %s -> %s",
                                antes, depois)
        return True

    def _proteger_fila(self):
        """
        [F-484] With a server configured, captures not delivered yet are only
        dropped at the limit of storage.max_pending_mb. Without a server, the
        count ceiling covers everything, as always.
        """
        proteger = getattr(self.db, "proteger_fila", None)
        if proteger is None:
            return
        guarda = (self.config.get("storage") or {}) if isinstance(self.config, dict) else {}

        def _mb(chave, padrao):
            try:
                valor = float(guarda.get(chave, padrao))
                return valor if valor > 0 else padrao
            except (TypeError, ValueError):
                self.logger.error("[CONFIG] storage.%s is not a number; using %s", chave, padrao)
                return padrao
        if self.outbox.enabled:
            proteger(_mb("max_pending_mb", DEFAULT_MAX_PENDING_MB),
                     _mb("min_free_mb", DEFAULT_MIN_FREE_MB))
        else:
            proteger(0)

    def run(self):
        """
        Main Execution Loop.
        Initializes the Engine ONCE and toggles collection cyclically.
        """
        # [F-251] Version read from the single source. Until 2026-10-09 this line said
        # "(v0.80)" on a 1.3.1 agent, and the log is the first place where one checks
        # WHICH code is running on a host.
        self.logger.info(f"[DAEMON] Starting Universal Collector (v{__version__}). Agent ID: {self.agent_uuid}")
        if self.run_once:
            self.logger.info(f"[DAEMON] Ciclo UNICO: Capture={self.capture_duration}s")
        else:
            self.logger.info(f"[DAEMON] Cycle Config: Capture={self.capture_duration}s | Sleep={self.interval}s")

        # 1. Initialize Engine ONCE to avoid recompilation overhead
        try:
            # Instantiating the correct class name
            engine = SysInspectorEngine(self.config)
            self.logger.info("[CORE] eBPF Engine initialized/compiled.")
            # [F-241] Surveillance triggers and escalation limits.
            self.escalada = Escalada(self.config)
            self._acorda = threading.Event()
            self._carga_no_kernel = CargaNoKernel()
            self._achados_conhecidos = collections.OrderedDict()
            self._iniciar_entrega()
            # Engine without surveillance (previous version, or test engine): the
            # loop goes on without a trigger, instead of the agent not coming up.
            if getattr(engine, "vigilancia", None) is not None:
                engine.vigilancia.regras = self.escalada.regras
                engine.vigilancia.escalada = self.escalada
                engine.ao_gatilho = self._gatilho
                self._retomar_registros(engine)
            self.logger.info("[PROBES] Modo das sondas: %s; escalada %s (intervalo "
                             "minimo %ss, cadeia ate %d, duracao %ss)",
                             getattr(engine, "modo", "?"),
                             "ligada" if self.escalada.ligada else "desligada",
                             self.escalada.intervalo_minimo, self.escalada.max_cadeia,
                             self.escalada.duracao)
            self._avisar_isencao_frouxa()
        except Exception as e:
            self.logger.critical(f"eBPF Engine Init Failed: {e}")
            return

        cycle_count = 0

        # 2. Main Loop
        while not self.shutdown_event.is_set():
            cycle_count += 1
            self._avisar_da_escalada()

            # Before capturing: if the operator adjusted the file, this cycle already
            # runs with the new value.
            self.reload_config_if_changed()

            # [C-105] The heavy capture is no longer mandatory on every
            # cycle. When the idle mode is on, it happens for a REASON,
            # and the reason is recorded in the log: an agent that does not capture
            # needs to say why, otherwise "idle" and "broken" become the same
            # thing seen from outside, which is the same defect as the filter without
            # result on the screen (F-244).
            motivo = self._motivo_para_capturar()
            if motivo:
                try:
                    # Delegate collection logic, passing the persistent engine.
                    # A single collection path: escalation changes the label and the
                    # duration, never the routine (--once and the tests depend
                    # on it being the same).
                    info = None
                    if motivo == "escalation":
                        info = self.escalada.iniciar()
                        self.logger.warning("[ESCALATION] Captura de escalada %d/%d: %s",
                                            info["cadeia"], info["max_cadeia"],
                                            "; ".join(str(g.get("descricao")) for g in
                                                      [info.get("gatilho") or {}] + info["outros_gatilhos"]))
                    # The escalation in progress goes through an attribute: the call stays the
                    # same as always.
                    self._escalada_em_curso = info
                    try:
                        # [C-115] The recipe says how many captures: "agora" is
                        # one; "rajada" is several short ones in sequence.
                        vezes = int((info or {}).get("capturas") or 1)
                        for _vez in range(max(1, min(vezes, 10))):
                            if self.shutdown_event.is_set():
                                break
                            self.collect_and_store(engine, "escalation" if info else cycle_count)
                    finally:
                        self._escalada_em_curso = None
                    self._ultima_captura = time.time()
                except Exception as e:
                    self.logger.error(f"[CYCLE #{cycle_count}] Critical Failure: {e}", exc_info=True)
                    time.sleep(5)  # Backoff on error
            else:
                self.logger.info("[IDLE] Ciclo #%s sem captura pesada: %s",
                                 cycle_count, self._porque_nao_capturou())

            # 3. Delivers whatever is pending. A failure here never interrupts the
            # collection: the capture is already saved and will be resent on the next cycle.
            # The same conversation with the server delivers what there is and collects what
            # was requested, instead of two routines with different clocks.
            #
            # [F-491] The conversation runs in a thread of its own: with a server that
            # accepts the connection and does not answer, each capture waited up to
            # 15 seconds per call. --once keeps it here, because the process ends next.
            try:
                self._medir_heartbeat()
                if self.run_once:
                    self._conversar_com_o_servidor(self.outbox)
                else:
                    self._ha_entrega.set()
                self._atender_comandos(engine)
            except Exception as e:
                self.logger.error(f"[SYNC] Unexpected sync error: {e}")

            # 4. Single cycle: exits before sleeping. The exit comes AFTER the
            # delivery above, and not at the end of the capture, so that a
            # one-off run with a configured server still delivers what it collected
            # instead of leaving the capture stuck in the local database.
            if self.run_once:
                self.logger.info("[DAEMON] Ciclo unico concluido (--once).")
                break

            # 5. Sleep Interval (Idle Time)
            if not self.shutdown_event.is_set():
                self.logger.info(f"[WAIT] Sleeping for {self.interval}s...")
                self._dormir(self.interval, engine)

        self._avisar_da_escalada(parando=True)
        # The delivery thread leaves at its next wait; a request in progress is not
        # waited to the end, because the server recognizes a repeated capture.
        entrega = getattr(self, "_thread_da_entrega", None)
        if entrega is not None:
            self._ha_entrega.set()
            entrega.join(ESPERA_DA_ENTREGA_NA_PARADA)

        # [C-130] Tears down the engine: stops reading, silences and detaches the probes.
        try:
            if hasattr(engine, "cleanup"):
                engine.cleanup()
        except Exception as exc:
            self.logger.error("[CORE] Engine cleanup failed: %s", exc)
        self._guardar_registros(engine)
        # [C-111] Clean shutdown recorded: the next boot without this mark is an
        # unexpected reboot (power loss, hang).
        estado = getattr(self, "estado", None)
        if estado is not None:
            estado.marcar_parada_limpa()
        self.logger.info("[DAEMON] Shutdown complete.")

    # --------------------------------------------------------------------------
    # [C-107 to C-113] HEARTBEAT AND PER-AGENT ADJUSTMENTS
    # --------------------------------------------------------------------------
    # [F-491] DELIVERY IN A THREAD OF ITS OWN
    # --------------------------------------------------------------------------
    @property
    def _trava_da_entrega(self):
        """Lock of what the main loop and the delivery thread share."""
        return self.__dict__.setdefault("_trava_guardada", threading.RLock())

    def _iniciar_entrega(self):
        """Creates the events and, outside --once, starts the delivery thread."""
        self._ha_entrega = threading.Event()
        self._comandos_recebidos = []
        self._thread_da_entrega = None
        self._trava_da_entrega  # created here, before there are two threads
        if not self.run_once:
            self._thread_da_entrega = threading.Thread(
                target=self._laco_da_entrega, name="entrega", daemon=True)
            self._thread_da_entrega.start()

    def _laco_da_entrega(self):
        """
        Talks to the server once per cycle and also when the wait after a failure
        ends, so a backlog does not depend on the capture cadence to leave.
        """
        while not self.shutdown_event.is_set():
            proxima = getattr(self.outbox, "_next_attempt", 0.0) or 0.0
            self._ha_entrega.wait(max(0.5, proxima - time.time()) if proxima else None)
            self._ha_entrega.clear()
            if self.shutdown_event.is_set():
                break
            try:
                self._conversar_com_o_servidor(self.outbox)
            except Exception as exc:
                self.logger.error("[SYNC] Unexpected sync error: %s", exc)

    def _conversar_com_o_servidor(self, outbox):
        """
        One conversation: heartbeat, captures until the queue is empty and commands.

        Batches go one after the other while the server confirms them; each batch
        asks for its slot, so the server still decides the pace. Commands are
        handed over after each batch, without waiting for the backlog to end.
        """
        self._montar_heartbeat(outbox)
        primeira = True
        while primeira or not self.shutdown_event.is_set():
            entregues = outbox.deliver_once()
            if entregues or primeira:
                comandos = outbox.check_in()
                self._depois_do_checkin(outbox)
                if comandos:
                    with self._trava_da_entrega:
                        self._comandos_recebidos.extend(comandos)
                    self._acordou_por_comando = True
                    self._acorda.set()
            primeira = False
            if not entregues:
                break

    def _atender_comandos(self, engine):
        """Runs, in the main loop, what the delivery thread received."""
        with self._trava_da_entrega:
            comandos = self._comandos_recebidos
            self._comandos_recebidos = []
        if comandos:
            self._handle_commands(engine, comandos)

    def _preparar_heartbeat(self):
        """Measures and builds the heartbeat in one step."""
        self._medir_heartbeat()
        self._montar_heartbeat(self.outbox)

    def _medir_heartbeat(self):
        """
        Reads the vitals and alarms of this cycle. Vitals that cross a threshold and
        alarms that escalate become an escalation trigger (which, in suggest mode,
        becomes a suggestion). Runs in the main loop: a trigger does not wait for the
        server.
        """
        if not getattr(self, "heartbeat_ligado", False):
            return
        with self._trava_da_entrega:
            self._medir_vitais_e_alarmes()

    def _medir_vitais_e_alarmes(self):
        vitais = hb.ler_vitais()
        boot = None
        if not self._boot_avaliado:
            boot = self.estado.avaliar_boot(vitais.get("boot"))
            self._boot_avaliado = True
            # [AUD-116] The reboot notice and the alarm baseline stay kept
            # until the server receives them: the first check-in after boot may fail.
            self._boot_nao_entregue = boot
        base, mudancas = self.tripwires.medir()
        if base:
            self._base_nao_entregue = mudancas
        # An undelivered change (server down) stays for the next check-in:
        # the alarm only reports the delta, and losing a delta is losing the fact.
        if not base:
            for mudanca in mudancas:
                self._juntar_ao_nao_entregue(self._mudancas_nao_entregues, dict(mudanca, quando=time.time()),
                                             ("caminho", "mudanca"), "alarmes", 0)
        escalada = getattr(self, "escalada", None)
        for gatilho in self.gatilhos_vitais.avaliar(vitais, mudancas, boot):
            self.logger.warning("[HEARTBEAT] Gatilho dos vitais: %s", gatilho["descricao"])
            # [F-452] Goes to the server as a timeline event.
            self._gatilhos_nao_entregues = getattr(self, "_gatilhos_nao_entregues", None) or []
            self._juntar_ao_nao_entregue(self._gatilhos_nao_entregues, dict(gatilho, quando=time.time()),
                                         ("regra",), "gatilhos", MAX_GATILHOS_IGUAIS)
            if escalada is not None and escalada.pedir(gatilho):
                acorda = getattr(self, "_acorda", None)
                if acorda is not None:
                    acorda.set()
        self._medida = {"momento": time.time(), "vitais": vitais}

    def _juntar_ao_nao_entregue(self, guardados, novo, campos, parte, iguais):
        """
        [F-601] Keeps a change for the next heartbeat. Above `iguais` of the same kind, the last
        one is replaced by the new one, which counts how many it stands for (vezes): with the
        server down, the oldest ones used to leave without a word. What is in a heartbeat on its
        way is not touched, because it leaves the list by identity when it arrives.
        """
        em_voo = set(id(x) for x in (getattr(self, "_bloco", None) or {}).get(parte) or [])
        mesmos = [x for x in guardados if id(x) not in em_voo and all(x.get(c) == novo.get(c) for c in campos)]
        if len(mesmos) > iguais:
            guardados[:] = [x for x in guardados if x is not mesmos[-1]]
            novo["vezes"] = mesmos[-1].get("vezes", 1) + 1
        guardados.append(novo)

    def _montar_heartbeat(self, outbox):
        """
        Puts in the outbox the last measure and everything not delivered yet. After a
        delivery there is nothing to repeat until the next measure.
        """
        if not getattr(self, "heartbeat_ligado", False):
            return
        with self._trava_da_entrega:
            if getattr(self, "_medida", None) is not None:
                self._bloco = self._bloco_do_heartbeat()
                outbox.heartbeat = self._bloco

    def _bloco_do_heartbeat(self):
        try:
            fila = self.db.resumo_da_fila()
        except Exception:
            fila = {}
        escalada = getattr(self, "escalada", None)
        bloco = {
            "momento": self._medida["momento"],
            "vitais": self._medida["vitais"],
            "saude": hb.saude_do_agente(
                pendentes=fila.get("pendentes"), perdidas=fila.get("perdidas"),
                atraso=fila.get("atraso_s"), banco=getattr(self.db, "db_path", None),
                ultima_captura=self._ultima_captura,
                falhas=getattr(self.outbox, "_failures", None)),
            "rede": hb.ler_sockstat(),
            "alarmes": list(self._mudancas_nao_entregues),
            "boot": getattr(self, "_boot_nao_entregue", None),
            "gatilhos": list(getattr(self, "_gatilhos_nao_entregues", [])),
        }
        if getattr(self, "_base_nao_entregue", None) is not None:
            bloco["alarmes_base"] = self._base_nao_entregue
        if escalada is not None:
            bloco["sugestoes"] = escalada.recolher_sugestoes()
            bloco["escalada"] = {"ligada": escalada.ligada, "modo": escalada.modo,
                                 "receita": escalada.receita,
                                 "intervalo_minimo": escalada.intervalo_minimo,
                                 "max_cadeia": escalada.max_cadeia,
                                 "duracao": escalada.duracao,
                                 "isencao_systemd": escalada.isencao_systemd}
        # The global one (config.yaml) goes along, so the screen shows where each
        # value in force comes from (C-112).
        bloco["escalada_global"] = hb.validar_ajustes(
            self.config['daemon'].get('escalation') or {})
        return bloco

    def _depois_do_checkin(self, outbox=None):
        """
        Heartbeat delivered: takes out of the kept deltas what went in it, and only
        that, because the main loop may have measured more meanwhile. Not delivered:
        the suggestions go back to the queue. Applies the received adjustments.
        """
        outbox = outbox or self.outbox
        with self._trava_da_entrega:
            bloco, self._bloco = getattr(self, "_bloco", None), None
            pendente = getattr(outbox, "heartbeat", None)
            if pendente is not None:
                if pendente.get("sugestoes") and getattr(self, "escalada", None) is not None:
                    self.escalada.devolver_sugestoes(pendente["sugestoes"])
                outbox.heartbeat = None
            elif bloco is not None:
                self._esquecer_o_entregue(bloco)
        ajustes = getattr(outbox, "ajustes_recebidos", None)
        if ajustes is not None and ajustes != getattr(self, "_ajustes_aplicados", None):
            self._aplicar_ajustes(ajustes)

    def _esquecer_o_entregue(self, bloco):
        """Drops the deltas that were inside the delivered heartbeat, by identity."""
        def _resto(guardados, enviados):
            ids = set(id(x) for x in enviados or [])
            return [x for x in guardados or [] if id(x) not in ids]
        self._mudancas_nao_entregues = _resto(self._mudancas_nao_entregues, bloco["alarmes"])
        self._gatilhos_nao_entregues = _resto(getattr(self, "_gatilhos_nao_entregues", []),
                                              bloco["gatilhos"])
        if getattr(self, "_base_nao_entregue", None) is bloco.get("alarmes_base"):
            self._base_nao_entregue = None
        if getattr(self, "_boot_nao_entregue", None) is bloco["boot"]:
            self._boot_nao_entregue = None
        medida = getattr(self, "_medida", None)
        if medida is not None and medida["vitais"] is bloco["vitais"]:
            self._medida = None

    def _aplicar_ajustes(self, recebidos):
        """
        [C-112] Per agent over global: what the server sent applies; a missing
        key goes back to the config.yaml value.
        """
        global_cfg = dict(self.config['daemon'].get('escalation') or {})
        efetivo = dict((k, v["valor"]) for k, v in
                       hb.efetivos(global_cfg, recebidos).items())
        escalada = getattr(self, "escalada", None)
        if escalada is not None:
            escalada.aplicar(efetivo)
        self.gatilhos_vitais.carga_por_cpu = float(efetivo["load_per_cpu"])
        self.gatilhos_vitais.disco_pct = int(efetivo["disk_percent"])
        self._ajustes_aplicados = recebidos
        self.logger.info("[ESCALATION] Ajustes em vigor: %s",
                         ", ".join("%s=%s" % (k, efetivo[k]) for k in sorted(efetivo)))
        self._avisar_isencao_frouxa()

    def _avisar_isencao_frouxa(self):
        """[F-528] The exemption by name alone lets a service account imitate a systemd child (D-071)."""
        escalada = getattr(self, "escalada", None)
        if escalada is not None and escalada.isencao_systemd == "name":
            self.logger.warning("[ESCALATION] systemd_exemption=name: um processo de conta de servico "
                                "que imite o nome de um filho do systemd vira root sem pedir escalada")

    def _dormir(self, segundos, engine=None):
        """
        A command from the analyst that arrives meanwhile runs right away, and the pause
        goes on.

        Pause between cycles that ends early when a shutdown request
        or an escalation trigger arrives (F-241): the escalation capture does not wait for the
        whole interval.
        """
        acorda = getattr(self, "_acorda", None)
        limite = time.time() + float(segundos or 0)
        while not self.shutdown_event.is_set() and time.time() < limite:
            self._conferir_carga_no_kernel()
            if acorda is not None and acorda.is_set():
                acorda.clear()
                if not getattr(self, "_acordou_por_comando", False):
                    return
                # Woken by a command, and not by a trigger: no capture out of cadence.
                self._acordou_por_comando = False
                try:
                    self._atender_comandos(engine)
                except Exception as exc:
                    self.logger.error("[SYNC] Unexpected sync error: %s", exc)
                escalada = getattr(self, "escalada", None)
                if escalada is not None and escalada.tem_pendente():
                    return
            self.shutdown_event.wait(min(1.0, max(0.0, limite - time.time())))

    def _arquivo_de_registros(self):
        """[F-605] Next to the local database; None when the database is not a file."""
        banco = getattr(self.db, "db_path", "") or ""
        return os.path.join(os.path.dirname(banco), "registros-entre-capturas.json") if os.path.isabs(banco) else None

    def _guardar_registros(self, engine):
        """What the probes saw after the last capture waits on disk for the next run of the agent."""
        caminho = self._arquivo_de_registros()
        if self.run_once or not caminho or getattr(engine, "vigilancia", None) is None:
            return
        try:
            with engine.lock:
                if engine.vigilancia.guardar_em(caminho, engine.modo):
                    self.logger.info("[PROBES] Registros posteriores a ultima captura guardados em %s", caminho)
        except Exception as exc:
            self.logger.error("[PROBES] Registros posteriores a ultima captura nao guardados: %s", exc)

    def _retomar_registros(self, engine):
        caminho = self._arquivo_de_registros()
        try:
            quantos = engine.vigilancia.retomar(caminho) if caminho else 0
        except Exception as exc:
            self.logger.error("[PROBES] Registros da execucao anterior nao lidos: %s", exc)
            return
        if quantos:
            self.logger.info("[PROBES] %d registro(s) da execucao anterior vao na proxima captura", quantos)

    def _conferir_carga_no_kernel(self):
        """[F-585] An attempt to load a module, or a kexec, that did change the kernel becomes a trigger of root."""
        carga = getattr(self, "_carga_no_kernel", None)
        for gatilho in carga.conferir() if carga is not None else ():
            if SEGUE_A_REGRA.get(gatilho["regra"], gatilho["regra"]) in self.escalada.regras:
                self._gatilho(gatilho)

    def _gatilho(self, gatilho):
        """
        [F-241] Called by the engine when a record from outside the window hits
        a rule. Fast: only records the request and wakes the main loop.
        During the test scenario the trigger is noted and ignored, because the
        scenario plants exactly what the rules look for (F-367).
        """
        carga = getattr(self, "_carga_no_kernel", None)
        if carga is not None and gatilho.get("registro"):
            carga.anotar(gatilho["registro"])
        ate = getattr(self, "_cenario_ate", 0) or 0
        if ate and time.time() < ate:
            self.escalada.ignorar_no_cenario(gatilho)
            self._avisar_da_escalada()
            return
        ja_pendente = self.escalada.tem_pendente(str(gatilho.get("regra") or "?"))
        if self.escalada.pedir(gatilho):
            # One warning per requested escalation; triggers that arrive with one already
            # pending only go to the debug level (seen on .161: a
            # burst of executions from /tmp repeated the warning on every event).
            if ja_pendente:
                self.logger.debug("[ESCALATION] Gatilho com escalada ja pendente: %s",
                                  gatilho.get("descricao"))
            else:
                self.logger.warning("[ESCALATION] Gatilho: %s", gatilho.get("descricao"))
            self._acorda.set()
        # [F-582] One line when the ceiling is hit; the others are counted.
        self._avisar_da_escalada()

    def _avisar_da_escalada(self, parando=False):
        """[F-582] Writes what the escalation has to say: start and totals, never one line per trigger."""
        escalada = getattr(self, "escalada", None)
        if escalada is None:
            return
        ate = getattr(self, "_cenario_ate", 0) or 0
        for aviso in escalada.recolher_avisos(cenario_de_pe=time.time() < ate, parando=parando):
            if aviso["aviso"] == "teto":
                self.logger.warning("[ESCALATION] Teto da cadeia atingido para a regra %s (%d por regra, %d no total); "
                                    "gatilhos registrados sem nova captura ate o fim da cadeia, com o total no fim. "
                                    "Primeiro: %s", aviso["regra"], aviso["max_cadeia"], aviso["max_geral"],
                                    aviso["descricao"])
            elif aviso["aviso"] == "cenario":
                self.logger.info("[ESCALATION] Gatilhos ignorados durante o cenario de teste, com o total no fim. "
                                 "Primeiro: %s", aviso["descricao"])
            else:
                por_regra = aviso["por_regra"]
                self.logger.warning("[ESCALATION] %s: %d gatilho(s) sem captura propria (%s)",
                                    "Fim do cenario de teste" if aviso["aviso"] == "fim_do_cenario"
                                    else "Fim do teto da cadeia", sum(por_regra.values()),
                                    ", ".join("%s: %d" % item for item in sorted(por_regra.items())))

    # --------------------------------------------------------------------------
    # [C-105] WHEN THE HEAVY CAPTURE HAPPENS
    # --------------------------------------------------------------------------
    def _motivo_para_capturar(self):
        """
        Returns the reason for the heavy capture of this cycle, or None to skip.

        Three reasons, and the order between them matters less than the fact that all
        are written down:

        - `mode-off`: the idle mode is off, which is the default. The
          behavior is exactly the one before this item, a capture on every
          cycle. Nothing changes for whoever did not ask for a change.
        - `first`: there has been no capture at all yet. It comes out on the first cycle, and
          not after waiting for the whole cadence, otherwise a freshly
          installed agent would stay invisible on the panel for an hour and whoever installed it
          would conclude the installation failed.
        - `schedule`: the declared cadence expired. It is what keeps the historical
          series alive on a host where nothing happens.

        The analyst command does NOT go through here: it calls collect_and_store
        directly in _handle_commands, which is the "on demand" path and
        still applies with the idle mode on.
        """
        # [F-367] Test scenario up: the capture of the run was already taken, and
        # a cadence capture now would measure the planted artifacts as if they
        # were the host. Once the scenario ends, the cadence counts from its
        # end: a conventional capture does not come out right after (decision of
        # 2026-11-23).
        agora = time.time()
        ate = getattr(self, "_cenario_ate", 0) or 0
        if ate and agora < ate:
            return None
        if ate:
            if self._ultima_captura is None or self._ultima_captura < ate:
                self._ultima_captura = ate
            self._cenario_ate = 0
            # [C-152] The next capture waits a few minutes after the end
            # of the scenario: its cleanup finishes and the capture does not measure the
            # residue as if it were the host.
            self._nao_antes = ate + self._intervalo_depois_do_cenario()
        nao_antes = getattr(self, "_nao_antes", 0) or 0
        if nao_antes and agora < nao_antes:
            return None
        # [F-241] Pending trigger outside the minimum interval: escalation.
        escalada = getattr(self, "escalada", None)
        if escalada is not None and escalada.pronta():
            return "escalation"
        # [C-115] Between two bursts of a plan: a cadence capture here would delay the next one.
        if agora < (getattr(self, "_plano_ate", 0) or 0):
            return None
        if not self.idle_mode:
            return "mode-off"
        if self._ultima_captura is None:
            return "first"
        if self.capture_every > 0:
            if (time.time() - self._ultima_captura) >= self.capture_every:
                return "schedule"
        return None

    def _pasta_de_dados(self):
        """Folder of the agent local database, where the evaluation ARF is kept."""
        banco = getattr(self.db, "db_path", "") or ""
        pasta = os.path.dirname(os.path.abspath(banco)) if banco and banco != ":memory:" else ""
        return pasta if pasta and os.path.isdir(pasta) else None

    def _ajuste_do_daemon(self, chave, padrao):
        """Value of daemon.<key> in the configuration, or the default."""
        return ((getattr(self, 'config', None) or {}).get('daemon') or {}).get(chave, padrao)

    def _intervalo_depois_do_cenario(self):
        """[C-152] Seconds between the end of the scenario and the next capture (60 to 600)."""
        try:
            valor = int(self._ajuste_do_daemon('chaos_next_capture_after', 90))
        except (TypeError, ValueError):
            valor = 90
        return max(60, min(600, valor))

    def _duracao_da_captura_do_cenario(self):
        """[C-152] Scenario capture window: at least chaos_capture_min (20 s)."""
        try:
            minimo = int(self._ajuste_do_daemon('chaos_capture_min', 20))
        except (TypeError, ValueError):
            minimo = 20
        return max(int(self.capture_duration), max(5, min(600, minimo)))

    def _janela_do_cenario(self, observado, agora=None):
        """
        [C-153] First and last instant the agent saw the scenario, between
        captures: "the scenario ran" is an interval, not a point. Forgotten one
        hour after the last sighting.
        """
        agora = time.time() if agora is None else agora
        janela = getattr(self, "_cenario_visto", None) or {}
        if observado:
            janela = {"de": janela.get("de") or agora, "ate": agora}
        elif janela.get("ate") and agora - janela["ate"] > 3600:
            janela = {}
        self._cenario_visto = janela
        if not janela:
            return None
        return {"visto_de": janela["de"], "visto_ate": janela["ate"],
                "ativo_agora": bool(observado),
                "encerrado_ha": None if observado else int(agora - janela["ate"])}

    def _reescalar(self, full_data, achados, escalada):
        """
        [F-241] After each capture: in an escalation capture, a NEW
        finding (Medium or above, absent from the previous captures) asks for the
        next escalation; without a new finding, the chain ends. The set of
        known findings is updated on every capture.
        """
        conhecidos = getattr(self, "_achados_conhecidos", None)
        if conhecidos is None:
            return
        if escalada and getattr(self, "escalada", None) is not None:
            novos = achados_novos(achados, conhecidos)
            if novos:
                pedido = {"regra": "achado_novo",
                          "descricao": "achado novo na captura de escalada: %s"
                                       % (novos[0].get("title") or "")[:120],
                          "achado": {"title": novos[0].get("title"),
                                           "severity": novos[0].get("severity")},
                          "novos": len(novos)}
                if self.escalada.pedir(pedido):
                    self.logger.warning("[ESCALATION] %d achado(s) novo(s): nova "
                                        "escalada pedida", len(novos))
                    self._acorda.set()
                elif self.escalada.teto_atingido:
                    full_data['escalation']['teto_atingido'] = True
                    self.logger.warning("[ESCALATION] %d achado(s) novo(s), mas o teto "
                                        "da cadeia (%d) foi atingido", len(novos),
                                        self.escalada.max_cadeia)
            else:
                self.escalada.encerrar_cadeia()
            full_data['escalation']['achados_novos'] = len(novos)
            self._avisar_da_escalada()
        for achado in achados or []:
            chave = chave_do_achado(achado)
            conhecidos.pop(chave, None)
            conhecidos[chave] = True
        while len(conhecidos) > max(MAX_ACHADOS_CONHECIDOS, len(achados or [])):
            conhecidos.popitem(last=False)       # [F-606] the one not seen for the longest time

    def _porque_nao_capturou(self):
        """
        Sentence for the log explaining the ABSENCE of a capture in this cycle.

        Absence is an answer, and an answer is written down (D-020). An idle agent that
        simply records nothing cannot be told from a stuck agent,
        and whoever reads the log at three in the morning has no way to know the difference.
        """
        ate = getattr(self, "_cenario_ate", 0) or 0
        if ate and time.time() < ate:
            return ("cenario de teste de pe ate %s; a captura de cadencia "
                    "espera o fim dele"
                    % time.strftime("%H:%M:%S", time.localtime(ate)))
        nao_antes = getattr(self, "_nao_antes", 0) or 0
        if nao_antes and time.time() < nao_antes:
            return ("cenario de teste terminou; a proxima captura espera ate %s "
                    "(daemon.chaos_next_capture_after)"
                    % time.strftime("%H:%M:%S", time.localtime(nao_antes)))
        if self.capture_every <= 0:
            return ("cadencia desligada (capture_every=0); a proxima captura "
                    "sai por comando do analista")
        falta = self.capture_every - (time.time() - (self._ultima_captura or 0))
        return ("proxima captura agendada em ~%ds (cadencia de %ds)"
                % (max(0, int(falta)), self.capture_every))

    def _handle_commands(self, engine, comandos):
        """
        Fetches and runs the commands requested by the analyst.

        Each outcome goes back to the server, so the request has a trail: who asked,
        when it arrived and what happened. A failing command does not bring down the
        collection loop, which remains the main function of the agent.
        """
        # [REV-032] A restart in the batch runs after the other commands of the
        # same batch: exiting at once left them delivered and untreated, and the
        # server only handed them back 7 minutes later.
        comandos = list(comandos or [])
        reinicios = [c for c in comandos if c.get("command") == CMD_RESTART]
        comandos = [c for c in comandos if c.get("command") != CMD_RESTART] + reinicios[:1]
        for repetido in reinicios[1:]:
            self._concluir(repetido.get("id"), CMD_RESTART, "restart already in this batch")
        for cmd in comandos:
            nome = cmd.get("command")
            ident = cmd.get("id")

            # Redelivery is expected: the server insists while it does not know the
            # outcome, and that is how a request stops being lost when the
            # agent dies right after receiving it. The price is that the same
            # command may arrive twice, and this is where it is paid: an
            # already run request is confirmed again, NEVER repeated. Repeating
            # would mean planting the test scenario on top of itself or
            # restarting the agent in the middle of a capture.
            anterior = self.ledger.already_done(ident)
            if anterior is not None:
                self.logger.info("[CMD] '%s' (#%s) ja executado; reconfirmando "
                                 "sem repetir", nome, ident)
                self.outbox.report_command(ident, True, anterior)
                continue

            self.logger.info("[CMD] Executing '%s' requested by the analyst", nome)
            try:
                if nome == CMD_COLLECT:
                    self.collect_and_store(engine, "on-demand")
                    # [C-105] The on-demand capture also restarts the cadence.
                    # Without this, a capture requested by the analyst would be followed,
                    # seconds later, by another one from the schedule: two
                    # almost identical captures in the series, and the cost the idle mode
                    # exists to avoid paid twice precisely at the moment
                    # someone is looking.
                    self._ultima_captura = time.time()
                    self.outbox.deliver_once()
                    self._concluir(ident, nome,
                                   "captura de %ss concluida e entregue"
                                   % self.capture_duration)

                elif nome == CMD_CHAOS_COLLECT:
                    saida = self._run_chaos(cmd.get("params") or {})
                    self.collect_and_store(engine, "chaos")
                    self._ultima_captura = time.time()
                    self.outbox.deliver_once()
                    self._concluir(ident, nome,
                                   "%s; captura de %ss entregue"
                                   % (saida, self._duracao_da_captura_do_cenario()))

                elif nome == CMD_CADENCE:
                    self._concluir(ident, nome,
                                   self._aplicar_cadencia(cmd.get("params") or {}))

                elif nome == CMD_SCAP:
                    # [C-060] Evaluates, and the next capture carries the result.
                    from src.core import scap
                    self._resultado_scap = scap.avaliar(
                        self.config, cmd.get("params") or {}, self._pasta_de_dados())
                    self.collect_and_store(engine, "scap")
                    self._ultima_captura = time.time()
                    self.outbox.deliver_once()
                    bloco = self._resultado_scap or {}
                    self._resultado_scap = None
                    situacao = bloco.get("situacao")
                    resumo = ("avaliacao %s: %s" % (
                        {"nao_executado": "nao executada", "falhou": "falhou",
                         "concluido": "concluida"}.get(situacao, situacao),
                        bloco.get("motivo") or ", ".join(
                            "%s %d" % (k, v) for k, v in sorted(
                                (bloco.get("contagem") or {}).items()))))
                    if bloco.get("instrucao"):
                        resumo += ". Como resolver: %s" % bloco["instrucao"]
                    if bloco.get("situacao") == "concluido":
                        self._concluir(ident, nome, resumo)
                    else:
                        self.ledger.remember(ident, nome, resumo)
                        self.outbox.report_command(ident, False, resumo)

                elif nome == CMD_PLAN:
                    self._concluir(ident, nome, self._rajada_do_plano(engine, cmd.get("params") or {}))

                elif nome == CMD_RESTART:
                    # Notes and confirms BEFORE exiting: after exit there is nobody to
                    # report, and without the record the request would come back on the next
                    # check-in, leaving the agent in a restart loop.
                    self._concluir(ident, nome, "restarting")
                    self._reiniciar_processo()
                    self.logger.warning("[CMD] Restart requested; stopping agent")
                    self.shutdown_event.set()
                    return

                else:
                    self.outbox.report_command(ident, False, "unknown command")
            except Exception as exc:
                self.logger.error("[CMD] '%s' failed: %s", nome, exc)
                self.outbox.report_command(ident, False, str(exc))

    def _rajada_do_plano(self, engine, params):
        """
        [C-115] Captures of a collection plan, one every N seconds, for at most 3 minutes.

        Checks the limits again: the agent does not trust the server. A capture whose time has
        passed is not made later, and an overloaded host skips its turn. When a capture takes
        longer than the interval, the next ones observe for less time (never under 5 s).
        Returns the text the server reads ("8 de 9 capturas").
        """
        from src.core.plano_coleta import INTERVALO_MINIMO, RAJADA
        cada = max(INTERVALO_MINIMO, int(params.get("every") or RAJADA))
        pedidas = max(1, min(int(params.get("captures") or 1), max(1, RAJADA // cada)))
        teto = float((self.config.get("daemon") or {}).get("plan_max_load_per_cpu", 2.0))
        # The capture has to end, with its inventory, before the next one of the plan.
        self._plano_em_curso = {"id": int(params.get("plan") or 0),
                                "duracao": min(self.capture_duration, max(5, cada - 10))}
        feitas = puladas = 0
        gasto = 0.0
        inicio = time.monotonic()
        try:
            for vez in range(pedidas):
                if self.shutdown_event.wait(max(0.0, inicio + vez * cada - time.monotonic())):
                    break
                if time.monotonic() - inicio >= (vez + 1) * cada:
                    continue
                if teto > 0 and os.getloadavg()[0] / float(os.cpu_count() or 1) > teto:
                    puladas += 1
                    continue
                comeco = time.monotonic()
                self.collect_and_store(engine, "plan")
                feitas += 1
                levou = time.monotonic() - comeco
                gasto += levou
                if levou > cada:
                    self._plano_em_curso["duracao"] = max(5, int(self._plano_em_curso["duracao"] - (levou - cada)))
                # The delivery thread sends this one while the next is made.
                self._ha_entrega.set()
        finally:
            self._plano_em_curso = None
            self._ultima_captura = time.time()
            self._plano_ate = self._ultima_captura + 60 if params.get("every") else 0
        motivo = ""
        if puladas:
            motivo = "; %d puladas pela carga do host" % puladas
        elif 0 < feitas < pedidas:
            motivo = "; cada captura levou %d s" % round(gasto / feitas)
        return "%d de %d capturas%s" % (feitas, pedidas, motivo)

    def _aplicar_cadencia(self, params):
        """
        [F-217] Applies the cadence requested by the Manager screen and writes it to the
        agent config.yaml (decision of 2026-11-24), so the value applies
        after a restart. Validates again: the agent does not trust the server.
        Without a known configuration file, nothing is applied and the request fails,
        instead of applying only until the next restart without anyone knowing.
        """
        valores = validar_cadencia(params)
        if not self.config_path:
            raise RuntimeError("agente sem arquivo de configuracao conhecido; "
                               "nada foi gravado")
        gravar_cadencia(self.config_path, valores["capture_every"],
                        valores["idle_mode"])
        self.capture_every = valores["capture_every"]
        if valores["idle_mode"] is not None:
            self.idle_mode = valores["idle_mode"]
        # The reread rebuilds the transmitter, and the next check-in already reports the
        # new values to the server. [AUD-078] The stored mtime is discarded:
        # on a file system with 1 s resolution, writing in the same
        # second as the previous reread left the mtime the same and nothing was reread.
        self._config_mtime = -1
        self.reload_config_if_changed()
        self.logger.info("[CMD] Cadence written to %s: capture_every=%ss "
                         "idle_mode=%s", self.config_path, self.capture_every,
                         self.idle_mode)
        return ("cadencia gravada em %s: capture_every=%ss, idle_mode=%s"
                % (self.config_path, self.capture_every,
                   "ligado" if self.idle_mode else "desligado"))

    def _concluir(self, ident, nome, resultado):
        """
        Closes a command: notes it locally and only then reports to the server.

        The order matters. Noting first guarantees that, if the confirmation is lost
        on the network and the server redelivers, the agent already knows it ran it. The
        reverse order would leave precisely the window this mechanism exists to
        close.
        """
        self.ledger.remember(ident, nome, resultado)
        self.outbox.report_command(ident, True, resultado)

    def _reiniciar_processo(self):
        """
        Restarts the agent itself, without depending on a supervisor.

        Before, the command only exited, on the premise that systemd would bring the
        agent back. Outside systemd, and the whole lab runs like that, the
        agent simply STOPPED: a restart request brought down the collection of the
        host and nobody noticed until the hosts list flagged offline, minutes later.

        Replacing the process image itself works in both cases: under a
        supervisor, the service stays alive with new code; without a supervisor, the
        agent comes back on its own. There is no path in which the request ends
        with the host uncovered.
        """
        import os
        import sys
        try:
            self.logger.warning("[CMD] Re-executing agent to apply restart")
            os.execv(sys.executable, [sys.executable] + sys.argv)
        except Exception as exc:
            # If not even that works, the operator needs to know the host was left
            # without collection, and not find out later through the silence.
            self.logger.critical(
                "[CMD] Restart failed and the agent is stopping: %s. This host "
                "is no longer being collected.", exc)

    # Marker the chaos_maker prints when ALL artifacts are already
    # planted and alive. Capturing before that catches an empty scene: the scenario is still
    # compiling the C artifacts, planting files and starting processes.
    CHAOS_READY_MARK = "SYSTEM READY FOR COLLECTION"
    CHAOS_SETUP_TIMEOUT = 40

    def _run_chaos(self, params):
        """
        Fires the test scenario generator and WAITS for it to be ready.

        It is a lab tool: it validates detection end to end. If the
        script is not installed, the command fails explicitly instead
        of pretending it ran.

        Waiting for "SYSTEM READY" is the central point: chaos_maker runs in
        background and takes a few seconds to set everything up (compiles C
        artifacts, plants files, starts processes). Capturing at the instant it is
        LAUNCHED catches a scene that does not exist yet: that is what made the capture
        right after chaos look like "not detecting", while asking for the capture after
        READY caught everything. Here the capture that follows (collect_and_store)
        only starts when the scenario is up.
        """
        import os
        import subprocess

        if not cenario_permitido(getattr(self, "config", None)):
            # [REV-005] Refused with the reason in the command result.
            raise RuntimeError("test scenario disabled on this agent "
                               "(daemon.allow_scenarios: false)")
        duracao = str(duracao_do_cenario(params.get("duration")))
        # Besides the install paths, looks next to the code itself:
        # running from the source tree, which is the lab test flow,
        # the script lives in tools/ and not in /opt nor /usr/bin.
        raiz = os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))))
        candidatos = [os.path.join(raiz, "tools", "chaos_maker.sh"),
                      "/opt/sys-inspector/tools/chaos_maker.sh",
                      "/usr/bin/chaos_maker.sh"]
        script = next((c for c in candidatos if os.path.exists(c)), None)
        if not script:
            raise RuntimeError("chaos_maker.sh not installed on this host")

        # ONE LOG PER RUN. The single reused file was the cause of the
        # capture leaving too early: the ready marker of a PREVIOUS run
        # stayed in the file, the wait ended before the new scenario came up
        # and the whole scene was lost. Truncating does not solve it, because a run
        # still alive keeps writing to the same path after the truncation.
        # With one file per run there is no foreign marker to confuse.
        marca = "%d-%d-" % (int(time.time()), os.getpid())
        try:
            # mkstemp: a name with a random part, created with O_EXCL and 0600. The name
            # was only instant and pid: predictable in /tmp (a link planted there
            # took the agent write, as root, wherever it pointed) and
            # repeated by two runs in the same second and the same process.
            import tempfile
            fd, log_path = tempfile.mkstemp(prefix="si_chaos_%s" % marca,
                                            suffix=".log",
                                            dir=self.CHAOS_LOG_DIR)
            log_fh = os.fdopen(fd, "w")
        except OSError as exc:
            # Without a log there is no way to know when the scenario came up. Capturing
            # like that would measure a scene that may not even exist, and the report would say
            # "detected little" when the correct thing is to say the run does not count.
            raise RuntimeError(
                "sem log para acompanhar o cenario (%s); rodada abortada" % exc)

        self._limpar_logs_de_chaos_antigos()

        # The gateway lock is decided by the SCRIPT, which knows how to check whether this
        # host owns the lab routing IP. Here only the intention
        # is declared: whoever clicks the button on the screen has no way to know which host
        # they are clicking on, and bringing down the gateway network blinds all hosts,
        # precisely the hosts list one wanted to observe.
        ambiente = dict(os.environ)
        ambiente["SAFE_ON_GATEWAY"] = "1"

        # stdout to a file (not DEVNULL) to be able to wait for the ready
        # marker without blocking the chaos process, which keeps writing there.
        processo = subprocess.Popen(
            # --rootkit together with --all: decision of 2026-11-23, the test scenario
            # runs everything, to attest each detection works. The module taints the kernel until reboot (lab
            # only); without the compiled .ko, the script logs the error and the
            # assessment shows "not generated". [F-020] --verbose keeps the full
            # log: the server reads detail lines (rootkit loaded) from it.
            ["/bin/bash", script, "--all", "--rootkit", "--verbose", "--duration", duracao],
            stdout=log_fh, stderr=subprocess.STDOUT,
            start_new_session=True, env=ambiente)
        try:
            log_fh.close()
        except OSError:
            pass

        pronto = self._esperar_chaos_pronto(log_path, self.CHAOS_SETUP_TIMEOUT,
                                            processo)
        if pronto:
            # The capture that follows (collect_and_store "chaos") reads this
            # run to record the assessment.
            self._rodada_chaos = {"log_path": log_path,
                                  "duracao": int(duracao)}
            # [F-367] While the scenario is up there is no cadence
            # capture: it would come out with the planted artifacts and marked as a
            # common capture. See _motivo_para_capturar.
            self._cenario_ate = time.time() + int(duracao)
            return "chaos rodando por %ss; pronto para captura (log %s)" % (
                duracao, log_path)

        # The scenario did NOT come up. Until 2026-08-20 this path answered
        # "capturando mesmo assim", and that sentence cost dearly: chaos_maker
        # had CRLF and died at the first `{`, without running ONE line. The
        # command reported partial success, the capture came empty, and the obvious
        # reading was "the tool does not detect" when the truth was "the scene
        # never existed". Capturing nothing is worse than not capturing: it produces a
        # normal-looking capture that denies detection that works.
        rabo = self._final_do_log(log_path)
        if processo.poll() is not None:
            raise RuntimeError(
                "chaos_maker terminou com codigo %s antes de montar o cenario; "
                "nada foi plantado e a captura nao vale. Log %s: %s"
                % (processo.returncode, log_path, rabo))
        raise RuntimeError(
            "chaos_maker nao confirmou o cenario em %ss e segue rodando; "
            "a captura nao vale porque a cena pode estar pela metade. "
            "Log %s: %s" % (self.CHAOS_SETUP_TIMEOUT, log_path, rabo))

    def _ps_do_host(self):
        """Output of `ps -eo pid,args`, or empty text when it fails."""
        import subprocess
        try:
            return subprocess.check_output(["ps", "-eo", "pid,args"],
                                           universal_newlines=True, timeout=10)
        except Exception as exc:
            self.logger.error("[CHAOS] ps para a afericao falhou: %s", exc)
            return ""

    def _dados_da_afericao(self):
        """Host ps (start and end of the window) and summary of the scenario run log."""
        from src.core.cenario import modulos_do_log
        rodada = self._rodada_chaos or {}
        # [REV-048] Start and end of the window together: a process alive in
        # either instant was generated by the scenario.
        ps = (rodada.get("ps_inicio") or "") + self._ps_do_host()
        try:
            with open(rodada.get("log_path") or "", "r",
                      errors="replace") as fh:
                log = modulos_do_log(fh.read(256 * 1024))
        except (IOError, OSError):
            log = None
        return {"ps": ps[:512 * 1024], "log": log,
                "duracao": rodada.get("duracao")}

    @staticmethod
    def _final_do_log(log_path, limite=400):
        """
        Last lines of the run log, so the error SAYS what happened.

        Without this the operator receives "the scenario did not come up" and needs to log into the
        host to find out why. With the end of the log, the message on the screen already
        carries the syntax error, the missing package or the denied permission.
        """
        try:
            with open(log_path, "r", errors="replace") as fh:
                texto = fh.read().strip()
        except OSError as exc:
            return "log ilegivel (%s)" % exc
        if not texto:
            return "log vazio (o script nao chegou a escrever nada)"
        return texto[-limite:].replace("\n", " | ")

    # How many run logs to keep. They serve the operator to understand later
    # what happened; keeping all would fill /tmp on a host that runs scenarios
    # often.
    CHAOS_LOGS_MANTIDOS = 10

    # [F-254] Where the run logs live. In use it is the host /tmp; it is an
    # attribute, and not a literal, so the tests write to their own
    # directory. Until 2026-10-09 the suite left in /tmp of a lab VM
    # a "si_chaos_<ts>-<pid>.log" with the ready marker, in the same name
    # pattern as the run logs: test residue mixed with a run in use.
    CHAOS_LOG_DIR = "/tmp"

    def _limpar_logs_de_chaos_antigos(self):
        """Keeps only the most recent run logs."""
        import glob
        try:
            # [F-608] Only what the agent created: with files of its own in /tmp, dated in the
            # future, any user made it erase its own logs.
            logs = []
            for caminho in glob.glob(os.path.join(self.CHAOS_LOG_DIR, "si_chaos_*.log")):
                st = os.lstat(caminho)
                if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid():
                    logs.append((st.st_mtime, caminho))
            for _quando, velho in sorted(logs)[:-self.CHAOS_LOGS_MANTIDOS]:
                try:
                    os.unlink(velho)
                except OSError:
                    pass
        except Exception as exc:
            self.logger.debug("[CMD] Could not rotate chaos logs: %s", exc)

    def _esperar_chaos_pronto(self, log_path, timeout, processo=None):
        """
        Waits for chaos_maker to print the ready marker, with a time ceiling.

        Reads the log file instead of consuming the process stdout, so as not to
        risk a SIGPIPE that would interrupt the scenario.

        PARAMETER processo: the chaos Popen, when available. It serves to
                  GIVE UP EARLY: a script that dies in the first second (syntax
                  error, missing dependency, permission) will never print
                  the marker, and waiting the whole timeout for it only delays
                  the bad news. Even so the log is reread after the process
                  dies, because a scenario may set everything up, print the marker
                  and only then end: without that reread, a good short run
                  would be declared a failure.
        """
        import time

        fim = time.time() + timeout
        while time.time() < fim:
            if self.shutdown_event.is_set():
                return False
            if self._log_tem_marcador(log_path):
                return True
            if processo is not None and processo.poll() is not None:
                return self._log_tem_marcador(log_path)
            time.sleep(0.5)
        return self._log_tem_marcador(log_path)

    def _log_tem_marcador(self, log_path):
        """Whether the scenario ready marker already showed in the run log."""
        try:
            with open(log_path, "r", errors="replace") as fh:
                return self.CHAOS_READY_MARK in fh.read()
        except OSError:
            return False

    def collect_and_store(self, engine, cycle_id, escalada=None):
        """
        Performs a single capture cycle using the existing engine instance.

        PARAMETER escalada: escalation data (Escalada.iniciar) when the
                  capture was fired by a trigger; the duration is its own.
        """
        escalada = escalada or getattr(self, "_escalada_em_curso", None)
        duracao = int(escalada["duracao"]) if escalada else self.capture_duration
        if cycle_id == "chaos":
            duracao = self._duracao_da_captura_do_cenario()      # [C-152]
        elif cycle_id == "plan" and getattr(self, "_plano_em_curso", None):
            duracao = self._plano_em_curso["duracao"]            # [C-115]
        self.logger.info(f"[CYCLE #{cycle_id}] Starting Capture Phase ({duracao}s)...")

        # A. Each capture must describe its own window, and not the sum of everything
        # that already went through the agent. The engine is reused between cycles to
        # avoid recompiling the probes, but the tree it carries must
        # start clean: without that the report lists long-finished processes and the
        # comparison between captures never flags a disappearance.
        engine.tree.reset()

        # [REV-048] Process list of the scenario taken at the START of the window
        # too: an artifact that ends during the capture (victim_loader lives about
        # 30 s) was absent from the list taken at the end and was called "not generated".
        if cycle_id == "chaos" and getattr(self, "_rodada_chaos", None):
            self._rodada_chaos["ps_inicio"] = self._ps_do_host()

        # B. Start eBPF Polling
        engine.start()

        # Wait for capture duration (responsive sleep). [AUD-076] stop comes in the
        # finally: an exception during the wait left the window open, with level 2
        # in the kernel until the next capture.
        medidas = MedidasDaJanela()
        try:
            # [AUD-308] The polling thread already runs: copy the tree under the engine lock.
            with engine.lock:
                nos_no_inicio = dict(engine.tree.nodes)
            medidas.iniciar(nos_no_inicio)
            elapsed = 0
            while elapsed < duracao:
                if self.shutdown_event.is_set():
                    break
                time.sleep(1)
                medidas.amostrar()
                elapsed += 1
        finally:
            # B. Stop eBPF Polling
            engine.stop()

        if self.shutdown_event.is_set():
            return

        # Its own name: "janela" below is the scenario window, and the reuse left the
        # modules without the disks and the inspection waits.
        medidas_da_janela = medidas.encerrar()

        # C. Retrieve Data
        # Finalizes the tree aggregation (tags, scores).
        engine.tree.aggregate_stats()

        # Single capture model: the same shape as snapshot and live, with the
        # processes at the top in 'processes', so the renderer rehydrates without
        # needing to know different formats per mode.
        full_data = collect_full_inventory()
        # [F-515] The probes do not see a connection made before the capture.
        conexoes = {"coletor": "open connections"}
        try:
            limites = []
            conexoes_abertas.preencher(engine.tree.nodes, limites=limites, dono=tetos().dono)
            conexoes.update(desfecho_da_leitura([], limites))
        except Exception as exc:
            self.logger.error("[CAPTURE] Established connections not read: %s", exc)
            conexoes.update(situacao="falhou", motivo=str(exc)[:200])
        full_data['processes'] = engine.tree.to_json()
        limites_por_usuario = tetos().limites() + engine.tree.limites
        if engine.tree.pids_reutilizados:
            limites_por_usuario.append((MOTIVO_PID_REUTILIZADO, [engine.tree.pids_reutilizados]))
        full_data['capture_duration'] = duracao
        full_data['disk_times'] = medidas_da_janela["discos"]
        if medidas_da_janela["inspecao"]:
            full_data['inspection_waits'] = medidas_da_janela["inspecao"]
        # [C-067, C-069] Installed packages and those in use, for the
        # server to build the SBOM and cross with vulnerabilities. A failure stays
        # recorded in the block; it never brings the capture down.
        try:
            full_data['packages'] = collect_packages(self.config)
        except Exception as exc:
            full_data['packages'] = {"enabled": True, "error": str(exc)}
        # [F-241, C-155] What the probes saw since the previous capture, outside
        # the window, and how many events the kernel dropped (C-026).
        if hasattr(engine, "recolher_vigilancia"):
            bloco = engine.recolher_vigilancia()
            full_data['eventos_perdidos'] = bloco.pop("eventos_perdidos", 0)
            full_data['eventos_entre_capturas'] = bloco
        # journald and auditd records since the previous capture (ceiling in
        # forensics.host_logs.max_lookback), for the server timeline.
        # A failure stays in the block; it never brings the capture down.
        try:
            from src.collectors.logs_do_host import coletar as coletar_logs_do_host
            fim_logs = time.time()
            inicio_logs = (getattr(self, "_fim_dos_logs", None)
                           or fim_logs - float(duracao or 0) - 600)
            bloco_logs = coletar_logs_do_host(self.config, inicio_logs, fim_logs)
            if bloco_logs is not None:
                full_data['logs_do_host'] = bloco_logs
                self._fim_dos_logs = fim_logs
        except Exception as exc:
            full_data['logs_do_host'] = {"erro": str(exc)[:200]}
        if escalada:
            full_data['escalation'] = dict(escalada)
        full_data['mode'] = 'daemon'
        full_data['agent_uuid'] = self.agent_uuid
        full_data['cycle'] = cycle_id
        if getattr(self, "_plano_em_curso", None):
            full_data['collection_plan'] = self._plano_em_curso["id"]      # [C-115]
        # The capture TYPE comes from the reason that fired it, which the caller already
        # reports in cycle_id. It stays INSIDE the payload (so the report can say it)
        # and also in its own column, in clear, because cleanup needs to
        # tell the disposable from the probative without opening the capture.
        # A capture taken right after planting the scenario is born marked as such:
        # it measures the tool, not the host in use, and mixing both in the same
        # historical series distorts the comparison between captures.
        # [C-154] Also by OBSERVATION: a normal cycle capture taken with the
        # scenario alive measures the tool as much as the command capture. The
        # origin is recorded as information, never as a condition.
        observado = cenario_observado(full_data.get('processes'))
        tipo = (CAPTURE_CHAOS if cycle_id == "chaos" or observado
                else CAPTURE_ESCALATION if escalada else CAPTURE_FULL)
        full_data['capture_type'] = tipo
        full_data['scenario_observed'] = observado
        # [C-153] Scenario window seen by the agent between captures, and the
        # origin when known (information, never a condition: D-034).
        janela = self._janela_do_cenario(observado)
        if janela:
            janela["origem"] = "comando do painel" if cycle_id == "chaos" else "observado no host"
            full_data['scenario_window'] = janela

        # Static findings (persistence), the same set as the other modes.
        desfecho = [conexoes, dict({"coletor": "processes"}, **desfecho_da_leitura([], limites_por_usuario))]
        # Probes that did not load leave the capture without kernel events; that
        # has to show together with the other outcomes, and not only on the console.
        falha_bpf = getattr(engine, "falha_bpf", None)
        # [AUD-115] A read that stopped halfway is also an eBPF collection failure.
        falha_leitura = getattr(engine, "falha_leitura", None)
        motivo_bpf = falha_bpf or (falha_leitura and "leitura das sondas parou: %s"
                                   % falha_leitura)
        desfecho.append({"coletor": "eBPF probes",
                         "situacao": "falhou" if motivo_bpf else "concluido",
                         **({"motivo": motivo_bpf} if motivo_bpf else {})})
        # [D-051, F-454] Which engine made the capture, why, and the comparison.
        motor = getattr(engine, "motor_info", None)
        if isinstance(motor, dict):
            full_data['probe_engine'] = dict(motor)
        comparacao = getattr(engine, "comparacao", None)
        if comparacao:
            full_data['probe_engine_comparison'] = comparacao
        deteccao = {}
        findings = collect_findings(full_data['processes'], self.config,
                                    desfecho=desfecho, deteccao=deteccao,
                                    janela=medidas_da_janela,
                                    entre_capturas=full_data.get('eventos_entre_capturas'))
        full_data['collector_outcome'] = desfecho
        # [F-638] Log lines left out, said in the report as those of any collector.
        try:
            from src.collectors.logs_do_host import limites_do_bloco
            limites_dos_logs = limites_do_bloco(full_data.get('logs_do_host'))
        except Exception:
            limites_dos_logs = []
        if limites_dos_logs:
            desfecho.append(dict({"coletor": "host logs"}, **desfecho_da_leitura([], limites_dos_logs)))
        # [C-122] Version of the set of detection mechanisms and of each module:
        # whoever reproduces the analysis knows which engine AND which mechanisms made it.
        full_data['detections'] = deteccao
        # A scenario capture carries what the assessment needs (F-361): the list of
        # host processes at THIS instant (reference truth of what the
        # scenario generated) and the run log summary (modules skipped and with
        # errors). Without it the screen cannot separate "not generated" from "not detected".
        if cycle_id == "chaos" and getattr(self, "_rodada_chaos", None):
            full_data['chaos_check'] = self._dados_da_afericao()
            self._rodada_chaos = None
        # [C-060, C-066] Compliance evaluation requested by the panel: the
        # result goes in the capture, crossed with what this capture observed.
        bloco_scap = getattr(self, "_resultado_scap", None) if cycle_id == "scap" else None
        if bloco_scap:
            from src.core import scap
            bloco_scap["cruzamentos"] = scap.cruzar_com_execucao(
                bloco_scap, full_data['processes'])
            full_data['scap'] = bloco_scap
            findings.extend(do_coletor(scap.achados(bloco_scap), "OpenSCAP"))
            desfecho.append({"coletor": "OpenSCAP",
                             "situacao": ("concluido" if bloco_scap.get("situacao") ==
                                          "concluido" else "falhou"),
                             # [F-480] Template and parts of the reason go along.
                             **dict((k, bloco_scap[k]) for k in (
                                 "motivo", "motivo_molde", "motivo_partes")
                                 if bloco_scap.get(k))})
        # [C-049] Enabled units, accounts and scheduled tasks, for the comparison
        # with a reference machine. A failure stays in the block.
        try:
            from src.collectors.estado_do_host import coletar_estado
            limites, cortados = [], []
            full_data['estado_do_host'] = coletar_estado(limites=limites, cortados=cortados)
            nao_lidas = sorted(set(sum((full_data['estado_do_host'].get("nao_lidas") or {}).values(), [])))
            if nao_lidas or limites or cortados:
                desfecho.append(dict({"coletor": "host state"}, **desfecho_da_leitura(nao_lidas, limites, cortados)))
        except Exception as exc:
            full_data['estado_do_host'] = {"erro": str(exc)[:200]}
        # [C-155] The capture confronts the kernel records kept outside the window.
        try:
            from src.core.reconciliacao import reconciliar
            full_data['reconciliacao'], achados_rec = reconciliar(full_data)
            findings.extend(do_coletor(achados_rec, "eBPF probes"))
        except Exception as exc:
            full_data['reconciliacao'] = {"situacao": "falhou", "motivo": str(exc)[:200]}
        # [F-801] A user that went over the quota of the probes is a finding, not only a count.
        try:
            from src.core.cota_das_sondas import achados_da_cota
            findings.extend(do_coletor(achados_da_cota(full_data.get('eventos_entre_capturas')), "eBPF probes"))
        except Exception as exc:
            self.logger.warning("[PROBES] Achados da cota das sondas nao gerados: %s", exc)
        serialized = [f.to_dict() for f in findings]
        # Links the static finding to runtime, as in snapshot mode: without it the
        # agent capture never offers the shortcut from the finding to the process
        # that is running the reported path.
        correlate_findings_with_processes(serialized, full_data['processes'])
        full_data['findings'] = serialized
        full_data['findings_summary'] = summarize_by_severity(findings)
        self._reescalar(full_data, serialized, escalada)

        # D. Hot metrics (the same helper shared with snapshot).
        metrics = summarize_metrics(full_data['processes'])

        # E. Encrypt
        self.logger.debug(f"[CYCLE #{cycle_id}] Encrypting payload...")
        encrypted_bundle = encrypt_data(full_data, self.pub_key)

        # F. Persist (DatabaseManager): updates the agent status to ONLINE and
        # inserts the snapshot with the hot columns.
        # The same custody chain as one-off collection: an automatic capture
        # in use needs to be as defensible as one taken by hand.
        custody = build_for_capture(self.db, self.config, full_data)

        # The capture TYPE comes from the reason that fired it, which the caller already
        # reports in cycle_id. Recording it is what later separates what the
        # automatic cleanup may discard from what is evidence. A capture taken
        # right after planting the scenario is born marked as such: it measures the
        # tool, not the host in use, and mixing both in the same historical
        # series distorts any comparison between captures.
        success = self.db.insert_snapshot(
            encrypted_bundle,
            agent_uuid=self.agent_uuid,
            metrics=metrics,
            custody=custody,
            findings_summary=full_data.get('findings_summary'),
            capture_type=tipo
        )

        if success:
            self.logger.info(f"[CYCLE #{cycle_id}] Snapshot persisted successfully (PIDs: {metrics['pids']}).")
        else:
            self.logger.error(f"[CYCLE #{cycle_id}] Database Insert Failed.")
