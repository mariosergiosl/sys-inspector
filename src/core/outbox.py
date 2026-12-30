# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/outbox.py
# DESCRIPTION: Agent side of the store-and-forward transport: takes captures
#              from the local database and delivers them to the central server.
#
# WHY:         Collecting is worthless if the evidence stays on a host that may
#              be compromised, wiped or simply unreachable later. The agent
#              therefore stores locally first and forwards when it can, so a
#              server outage or a network cut delays delivery instead of losing
#              the capture.
#
# DESIGN:      The server decides how much it accepts: the agent asks for a
#              slot before sending, and honours the answer. That keeps many
#              agents from overwhelming a single server after a long outage,
#              when everyone has a backlog to flush at once.
#
#              Delivery is idempotent: each capture is identified by its custody
#              digest, so a retry after a lost acknowledgement does not create a
#              duplicate on the server.
#
# NOTES:       Uses only the standard library (urllib), deliberately: adding a
#              runtime dependency would have to be carried by the RPM into every
#              inspected host. Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import ssl
import json
import time
import socket
import logging
import platform
import threading
import urllib.request
import urllib.error

from src.core import database
from src.core.capabilities import cenario_permitido
from src.core.conexao_do_agente import abrir

LOG = logging.getLogger("Outbox")

# Protocol paths, versioned so the server can evolve without breaking
# old agents still in use.
PATH_SLOT = "/api/v1/queue/request"
PATH_INGEST = "/api/v1/ingest"
# The agent ASKS whether there is anything for it; the server never opens a connection.
PATH_COMMANDS = "/api/v1/commands"
PATH_COMMAND_RESULT = "/api/v1/commands/result"

# Bounded exponential backoff: a server that is down cannot become a
# storm of attempts coming from every host.
BACKOFF_BASE = 5
BACKOFF_MAX = 300


class CorpoGrandeDemais(Exception):
    """The document is above what the server reads; sending it again gives the same answer."""


def endereco_para_a_frota(pela_rota, enderecos):
    """
    Address the hosts list should show for this host.

    The address of the route to the server is preferred; when it is loopback
    (agent and server on the same machine), the first non-loopback IPv4 of an interface
    applies (C-147): 127.0.0.1 next to the other hosts is true
    and useless. With no other address, the route one stays.
    """
    # ::1 is the IPv6 loopback: same case as 127.0.0.1 (AUD-063).
    if pela_rota and not pela_rota.startswith("127.") and pela_rota != "::1":
        return pela_rota
    for addr in enderecos or []:
        if addr and ":" not in addr and not addr.startswith("127.") \
                and addr != "N/A":
            return addr
    return pela_rota


class Outbox(object):
    """
    Delivers the pending captures to the central server.

    Keeps the backoff state between cycles, so consecutive failures
    space out the attempts instead of repeating them at the same cadence.
    """

    def _chave_do_agente(self):
        """(PEM of the public signing key or "", signed change of key or None)."""
        from src.core.identidade_agente import para_a_entrega
        return para_a_entrega(self.db, self.config)

    def __init__(self, db, config):
        self.db = db
        self.config = config
        daemon_cfg = (config.get("daemon", {}) or {})

        self.server_ip = daemon_cfg.get("server_ip", "")
        self.server_port = daemon_cfg.get("server_port", 443)
        self.token = daemon_cfg.get("auth_token", "")
        # [F-043] Token in a file of its own (0600), which beats the one in config.yaml.
        arquivo_token = (daemon_cfg.get("auth_token_file") or "").strip()
        if arquivo_token:
            try:
                with open(arquivo_token, "r") as arq:
                    self.token = arq.readline().strip()
            except OSError as exc:
                LOG.error("[OUTBOX] daemon.auth_token_file ilegivel: %s", exc)
        # [F-035, F-036] Agent client certificate: pair on disk (the
        # key is born here and never leaves the host), registration with a single-use
        # token and renewal before it expires.
        self.client_cert = (daemon_cfg.get("client_cert") or "").strip()
        self.client_key = (daemon_cfg.get("client_key") or "").strip()
        self.enroll_token_file = (daemon_cfg.get("enroll_token_file") or "").strip()
        self.renew_days = float(daemon_cfg.get("cert_renew_days", 30) or 30)
        self._certificado_conferido_em = 0.0
        self.batch_size = int(daemon_cfg.get("batch_size", 10) or 10)
        self.timeout = int(daemon_cfg.get("timeout", 15) or 15)
        # HTTPS is the ONLY transport. There is no clear-text option: see D-033.
        #
        # Certificate verification is still a choice, because it
        # depends on infrastructure not every environment has (a CA that signs
        # the server certificate). Turning verification off protects against
        # passive eavesdropping and NOT against an active interceptor, and that difference
        # changes how much the report of that agent is worth: that is why it shows in the
        # log, always, instead of staying only in the configuration file.
        self.verify_tls = bool(daemon_cfg.get("verify_tls", True))
        # [6.7 of the audit] Server CA (or certificate) the agent accepts,
        # without touching the system CA store. Empty: the system one.
        self.ca_cert = (daemon_cfg.get("ca_cert") or "").strip() or None
        if self.server_ip and not self.verify_tls:
            LOG.warning("[OUTBOX] TLS sem verificacao de certificado: protege "
                        "contra escuta passiva, NAO contra um interceptador "
                        "ativo no caminho ate %s:%s",
                        self.server_ip, self.server_port)

        # [F-491] The delivery thread and a command that delivers its own capture
        # never talk to the server at the same time: one waits for one batch.
        self._vez = threading.RLock()
        self._failures = 0
        self._next_attempt = 0.0
        # Orders brought by the last check-in.
        self.pending_commands = []
        # Instant this agent came up, to report how long it has been collecting.
        # Distinct from the HOST uptime: an agent restarted on an old host, or a
        # freshly booted host with the usual agent, are different situations in
        # triage, and only both numbers together separate them.
        self._agent_started = time.time()
        # [C-106] Check-in stopped forking on every round: capabilities and
        # clock offset come from a cache, refreshed from time to time.
        dcfg = (config.get("daemon", {}) or {}) if isinstance(config, dict) else {}
        self._cache_capacidades = None
        self._capacidades_em = 0.0
        self._renovar_capacidades = int(dcfg.get("capabilities_refresh", 21600) or 21600)
        self._cache_relogio = None
        self._relogio_em = 0.0
        self._renovar_relogio = int(dcfg.get("clock_refresh", 600) or 600)
        # [C-107 to C-110] Cycle heartbeat, built by the daemon; it goes in the
        # check-in conversation and is emptied when the server answers.
        self.heartbeat = None
        self.ultimo_checkin_ok = False
        # [F-484] Whether the server accepts a declared loss (custody record of a
        # capture without content). An older server would store an empty capture.
        self.aceita_perda = False
        # [C-112] Per-agent adjustments the server sent in the last answer
        # (None: old server, or nothing received yet).
        self.ajustes_recebidos = None

    # --------------------------------------------------------------------------
    # ESTADO
    # --------------------------------------------------------------------------
    @property
    def enabled(self):
        """
        Sending only happens when the operator configured a destination and a token.
        The sample value of the configuration file does not count as configured.
        """
        tem_token = bool(self.token and self.token != "CHANGE_ME")
        return bool(self.server_ip and (tem_token or self._tem_certificado()
                                        or getattr(self, "enroll_token_file", "")))

    def _tem_certificado(self):
        cert = getattr(self, "client_cert", "")
        chave = getattr(self, "client_key", "")
        return bool(cert and chave and os.path.exists(cert) and os.path.exists(chave))

    def _base_url(self):
        # No branch: the scheme is not a choice (D-033).
        from src.core.provisionamento import host_na_url
        return "https://%s:%s" % (host_na_url(str(self.server_ip)), self.server_port)

    def _ssl_context(self):
        # TLS 1.2 at least on both sides (SEC-007).
        from src.core.tls import confia_no_fixado, tls_minimo_12
        if self.verify_tls:
            context = tls_minimo_12(ssl.create_default_context(
                cafile=getattr(self, "ca_cert", None)))
            if getattr(self, "ca_cert", None):
                confia_no_fixado(context)
        else:
            # Self-signed certificate in a lab: VERIFICATION is turned off
            # only when the operator explicitly asks. Encryption stays.
            context = tls_minimo_12(ssl.create_default_context())
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        # [F-035] Client certificate, when the agent already has the pair.
        if getattr(self, "client_cert", "") and self._tem_certificado():
            context.load_cert_chain(certfile=self.client_cert, keyfile=self.client_key)
        return context

    def _should_wait(self):
        return time.time() < self._next_attempt

    @staticmethod
    def _motivo_da_recusa(exc):
        """What to do, when the server refused the shared token of a host with a certificate."""
        try:
            if exc.code == 403 and b"certificate_required" in exc.read(200):
                return (". This host has a valid certificate on the server and did not present it: ask the "
                        "administrator to revoke it or to issue a registration token bound to this uuid. The "
                        "captures stay in the queue")
        except (AttributeError, OSError, ValueError):
            pass
        return ""

    def _register_failure(self, exc=None):
        """
        Counts the failure and schedules the next attempt.

        On the FIRST failure of the series it records the error class and message
        (C-165): refused certificate, closed port, wrong token and server
        down all gave the same "Delivery failed" line. The following ones keep only
        the count, so as not to flood the log of an agent without a server.
        """
        if exc is not None and self._failures == 0:
            LOG.warning("[OUTBOX] First delivery failure: %s: %s%s",
                        type(exc).__name__, str(exc)[:300], self._motivo_da_recusa(exc))
        self._failures += 1
        delay = min(BACKOFF_BASE * (2 ** (self._failures - 1)), BACKOFF_MAX)
        self._next_attempt = time.time() + delay
        LOG.warning("[OUTBOX] Delivery failed (%d in a row); next attempt in %ds",
                    self._failures, delay)

    def _register_success(self):
        self._failures = 0
        self._next_attempt = 0.0

    # --------------------------------------------------------------------------
    # TRANSPORTE
    # --------------------------------------------------------------------------
    def _post(self, path, payload):
        """
        Sends a JSON document and returns the decoded response.
        Raises on failure, so the caller applies the backoff.
        """
        data = json.dumps(payload).encode("utf-8")
        if len(data) > database.MAX_CORPO_BYTES:
            raise CorpoGrandeDemais("%d bytes, limit of %d" % (len(data), database.MAX_CORPO_BYTES))
        request = urllib.request.Request(
            self._base_url() + path, data=data, method="POST")
        request.add_header("Content-Type", "application/json")
        if self.token and self.token != "CHANGE_ME":
            request.add_header("Authorization", "Bearer " + self.token)
        request.add_header("X-Agent-Id", str(getattr(self.db, "agent_id", "")))

        with abrir(request, self._ssl_context(), self.timeout) as response:
            body = response.read().decode("utf-8", "replace")
            return json.loads(body) if body else {}

    def _host_identity(self):
        """
        Minimal host identity, in clear, for the server to list the hosts.

        They are inventory data (name, address, system), not collection
        content: what is sensitive stays encrypted.
        """
        hostname = platform.node()
        address = ""
        try:
            # Finds the address through the outgoing route, without depending on DNS.
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.settimeout(1)
            probe.connect((self.server_ip, int(self.server_port)))
            address = probe.getsockname()[0]
            probe.close()
        except Exception:
            address = ""
        # platform.linux_distribution was removed in Python 3.8; reading
        # /etc/os-release works on any current distribution.
        os_info = platform.system()
        # ID and VERSION_ID: the server derives from them the OVAL product of each host
        # (Sources screen), without decrypting any capture.
        os_id = os_version_id = None
        try:
            with open("/etc/os-release", "r", errors="replace") as handle:
                for line in handle:
                    chave, _, valor = line.strip().partition("=")
                    valor = valor.strip().strip('"')
                    if chave == "PRETTY_NAME":
                        os_info = valor
                    elif chave == "ID":
                        os_id = valor
                    elif chave == "VERSION_ID":
                        os_version_id = valor
        except Exception:
            pass
        # The FQDN identifies the host in the domain, and it is often the name that
        # shows in inventories and tickets; the short hostname alone may be
        # ambiguous across networks.
        try:
            fqdn = socket.getfqdn()
        except Exception:
            fqdn = ""

        # [F-227] ALL names and ALL addresses, and not only the main one.
        # A host shows with different names in different systems (alias in
        # /etc/hosts, reverse DNS, short name), and in a forensic piece it is
        # precisely that which ties the machine to the report: showing only one name
        # hides half the identity. The collector ALREADY gathered all of them
        # (collect_host_names); what was missing was carrying them.
        nomes = []
        enderecos = []
        try:
            from src.collectors.system_inventory import (collect_host_names,
                                                         get_net_info)
            _, nomes = collect_host_names()
            nomes = list(nomes or [])
            for iface in (get_net_info() or {}).get("interfaces", []) or []:
                addr = iface.get("ip") or iface.get("address")
                if addr and addr not in enderecos:
                    enderecos.append(addr)
        except Exception:
            # Extended identity is a PLUS: without it the hosts list still lists
            # the host by the main name and address, which never depended on this.
            pass
        # The outgoing route address comes FIRST: it is what the server actually
        # sees, and what the operator uses to reach the host.
        address = endereco_para_a_frota(address, enderecos)
        if address and address in enderecos:
            enderecos.remove(address)
        if address:
            enderecos.insert(0, address)
        # Capabilities: what THIS host can do, at both ends. Without
        # it, "agent X did not flag scenario Y" is ambiguous between a detection
        # failure and the host being unable, and that ambiguity delayed a whole
        # diagnosis in the lab.
        capacidades = self._capacidades()

        # The agent reports its own cycle so the server can predict
        # the next contact. Without it the hosts list can only use a fixed timeout, which
        # marks as offline a healthy agent with a long cycle and takes long to
        # notice the absence of an agent with a short cycle.
        daemon_cfg = (self.config.get("daemon", {}) or {})
        ciclo = (int(daemon_cfg.get("capture_duration", 15) or 15)
                 + int(daemon_cfg.get("interval", 15) or 15))

        # MEASURED clock offset of this host, so the timeline across hosts
        # is ordered by a comparable instant (D-019). The value is stored AND whether it
        # was measured: a measured 0.0 states sync, an assumed 0.0 states nothing.
        clock = self._relogio()

        # Uptime of the HOST (seconds since boot) and of the AGENT (since it came up).
        # Both separate cases that triage confuses: a freshly booted host with the
        # usual agent versus an agent restarted on an old host.
        host_uptime = None
        try:
            with open("/proc/uptime", "r", errors="replace") as handle:
                host_uptime = int(float(handle.readline().split()[0]))
        except Exception:
            host_uptime = None
        agent_uptime = int(time.time() - self._agent_started)

        return {"hostname": hostname, "ip_address": address,
                "os_info": os_info, "fqdn": fqdn, "cycle_seconds": ciclo,
                "os_id": os_id, "os_version_id": os_version_id,
                # [F-217] Cadence in force, for the Manager screen to show and
                # edit the value the agent actually uses.
                "capture_every": daemon_cfg.get("capture_every"),
                "idle_mode": bool(daemon_cfg.get("idle_mode", False)),
                "hostnames": nomes, "ip_addresses": enderecos,
                # [REV-005] The scenario switch goes with the capabilities, so the
                # panel turns its button off for this host.
                "capabilities": dict(capacidades or {},
                                     scenarios_allowed=cenario_permitido(self.config)),
                "host_uptime": host_uptime, "agent_uptime": agent_uptime,
                "clock_offset": clock.get("offset", 0.0),
                "clock_measured": clock.get("measured", False),
                "clock_source": clock.get("source", "unavailable")}

    def _capacidades(self):
        """[C-106] describe_host() forka varios comandos: cache de horas."""
        agora = time.time()
        if (self._cache_capacidades is None
                or agora - self._capacidades_em >= self._renovar_capacidades):
            try:
                from src.core.capabilities import describe_host
                self._cache_capacidades = describe_host(self.config)
            except Exception:
                self._cache_capacidades = self._cache_capacidades or {}
            self._capacidades_em = agora
        return self._cache_capacidades

    def _relogio(self):
        """[C-106] measure_offset() forks chronyc: cache of minutes."""
        agora = time.time()
        if (self._cache_relogio is None
                or agora - self._relogio_em >= self._renovar_relogio):
            clock = {"offset": 0.0, "measured": False, "source": "unavailable"}
            try:
                from src.core.clock import measure_offset
                clock = measure_offset()
            except Exception:
                pass
            self._cache_relogio = clock
            self._relogio_em = agora
        return self._cache_relogio

    def request_slot(self, pending):
        """
        Asks the server how many captures it accepts now.

        The server is what controls the queue: it knows every host and can
        prioritize a host under investigation. If the answer brings no number,
        the configured batch is assumed, so an old server keeps
        working with a new agent.
        """
        # It uses the SAME round trip to ask what is already stored
        # on the server. A separate routine just for that would create a second
        # clock and more traffic, when the conversation already happens every cycle.
        candidatos = []
        try:
            candidatos = self.db.get_confirmed_candidates()
        except Exception:
            pass

        pedido = {
            "agent_uuid": getattr(self.db, "agent_id", ""),
            "pending": pending,
            "host": self._host_identity(),
            "confirm_digests": [c["digest"] for c in candidatos],
        }
        if self.heartbeat:
            pedido["heartbeat"] = self.heartbeat
        answer = self._post(PATH_SLOT, pedido)
        # It answered: the heartbeat was delivered and does not go again this cycle.
        self.heartbeat = None
        self.ultimo_checkin_ok = True
        self.aceita_perda = bool(answer.get("accepts_declared_loss"))
        if isinstance(answer.get("settings"), dict):
            self.ajustes_recebidos = answer.get("settings")

        # Frees locally ONLY what the server states it has stored.
        # Delivered is not the same as stored: delivery ends in the ingestion
        # queue, and between the queue and the disk there is a step that can fail. Deleting
        # based on the delivery acknowledgement would lose the capture at both ends.
        guardados = set(answer.get("stored_digests") or [])
        if guardados:
            liberar = [c["id"] for c in candidatos if c["digest"] in guardados]
            if liberar:
                n = self.db.purge_confirmed(liberar)
                if n:
                    LOG.info("[OUTBOX] %d capture(s) released locally after the "
                             "server confirmed storage", n)
        # The SAME round trip already brings what the analyst requested. Asking for
        # commands in a separate request would double the traffic and create two
        # different clocks for the same conversation with the server.
        #
        # It ACCUMULATES, never replaces. The server delivers each command ONLY
        # ONCE: any response overwritten here means a request lost
        # silently, with the panel showing "delivered" for something that did not run.
        # Delivery and check-in make this same call in the same cycle, so the
        # list can only be emptied by whoever will actually run it.
        self.pending_commands.extend(answer.get("commands", []) or [])
        if not answer.get("granted", True):
            return 0, int(answer.get("retry_after", BACKOFF_BASE) or BACKOFF_BASE)
        return int(answer.get("slots", self.batch_size) or self.batch_size), 0

    def garantir_certificado(self, agora=None):
        """
        [F-035, F-036] Without a certificate and with daemon.enroll_token_file: registers
        (CSR with the single-use token, which is deleted from the file after
        acceptance). With a certificate less than cert_renew_days from expiring: renews,
        authenticated by the current one. Checks at most once per hour. Never raises.
        """
        agora = time.time() if agora is None else agora
        if (not getattr(self, "client_cert", "") or not getattr(self, "client_key", "")
                or not self.server_ip):
            return None
        from src.core import mtls
        renovando = False
        try:
            if mtls.terminar_troca_do_par(self.client_cert, self.client_key):
                LOG.info("[MTLS] Certificate replacement interrupted before, now finished")
        except OSError as exc:
            LOG.warning("[MTLS] Certificate replacement not finished: %s", exc)
        if agora - getattr(self, "_certificado_conferido_em", 0.0) < 3600:
            return None
        self._certificado_conferido_em = agora
        uuid = str(getattr(self.db, "agent_id", ""))
        try:
            if not self._tem_certificado():
                if not self.enroll_token_file or not os.path.exists(self.enroll_token_file):
                    return None
                with open(self.enroll_token_file, "r") as arq:
                    token = arq.readline().strip()
                csr, chave = mtls.gerar_pedido(uuid)
                pedido = urllib.request.Request(
                    self._base_url() + "/api/v1/enroll",
                    data=json.dumps({"agent_uuid": uuid, "csr_pem": csr.decode("ascii")}
                                    ).encode("utf-8"), method="POST")
                pedido.add_header("Content-Type", "application/json")
                pedido.add_header("Authorization", "Bearer " + token)
                with abrir(pedido, self._ssl_context(), self.timeout) as resp:
                    resposta = json.loads(resp.read().decode("utf-8"))
                mtls.trocar_par(self.client_cert, self.client_key,
                                resposta["cert_pem"].encode("ascii"), chave)
                # Single-use token: it does not stay on disk after being used.
                with open(self.enroll_token_file, "w") as arq:
                    arq.write("")
                LOG.info("[MTLS] Agent certificate enrolled (%s)", self.client_cert)
                return "registrado"
            with open(self.client_cert, "rb") as arq:
                atual = arq.read()
            if mtls.dias_restantes(atual) > self.renew_days:
                return None
            renovando = True
            csr, chave = mtls.gerar_pedido(uuid)
            resposta = self._post("/api/v1/cert/renew", {"csr_pem": csr.decode("ascii")})
            mtls.trocar_par(self.client_cert, self.client_key,
                            resposta["cert_pem"].encode("ascii"), chave)
            LOG.info("[MTLS] Agent certificate renewed")
            return "trocado"
        except urllib.error.HTTPError as exc:
            if renovando:
                LOG.error("[MTLS] Certificate renewal refused by the server: HTTP %s. The current "
                          "certificate stays in use while the server accepts it; it is tried again "
                          "in 10 minutes%s", exc.code,
                          ". It was already replaced by another one: this host needs a registration "
                          "token bound to its uuid" if exc.code == 409 else "")
            elif exc.code == 409:
                # [REV-003] The server refuses an unbound token for an agent that
                # already has a certificate: say so, the generic line said only "Conflict".
                LOG.error("[MTLS] Enrollment refused: this agent uuid already has an active "
                          "certificate on the server; reinstalling needs a registration token "
                          "bound to this uuid")
            else:
                LOG.warning("[MTLS] Certificate enrollment failed: HTTP %s", exc.code)
            self._certificado_conferido_em = agora - 3000
        except Exception as exc:
            LOG.warning("[MTLS] Certificate %s failed: %s: %s", "renewal" if renovando else "enrollment",
                        type(exc).__name__, str(exc)[:200])
            self._certificado_conferido_em = agora - 3000
            return None

    def _com_a_vez(self, funcao):
        """Runs one conversation at a time; without the lock in partial objects."""
        vez = getattr(self, "_vez", None)
        if vez is None:
            return funcao()
        with vez:
            return funcao()

    def check_in(self):
        """One check-in at a time; see _check_in."""
        return self._com_a_vez(self._check_in)

    def deliver_once(self):
        """One delivery at a time; see _deliver_once."""
        return self._com_a_vez(self._deliver_once)

    def _check_in(self):
        """
        Periodic conversation with the server: reports what there is to deliver and
        collects what the analyst requested, in the SAME request.

        The conversation always starts from the agent. The inspected host opens no port
        nor keeps a listening service, which avoids adding attack
        surface precisely on the machine under investigation and works with agents
        behind NAT or a restrictive firewall.

        It happens even with no pending capture: that is how an idle agent
        keeps showing alive in the hosts list and receives orders without waiting for the next
        data to send.
        """
        self.ultimo_checkin_ok = False
        self.garantir_certificado()
        if getattr(self, "_conversou_no_ciclo", False):
            # The delivery of this cycle already did the round trip (slot, heartbeat,
            # commands): repeating would read the queue and ask for the slot again,
            # for nothing (AUD-030).
            self._conversou_no_ciclo = False
            self.ultimo_checkin_ok = True
        elif not self.enabled or self._should_wait():
            return []
        else:
            # Only the number: reading the captures to count them loaded up to a whole
            # batch of encrypted content on every check-in.
            try:
                pendentes = self.db.resumo_da_fila()["pendentes"] or 0
            except Exception:
                pendentes = 0
            try:
                self.request_slot(pendentes)
                self._register_success()
            except Exception as exc:
                LOG.debug("[OUTBOX] Check-in failed: %s", exc)
                self._register_failure(exc)

        # Delivers to whoever will run it and empties: since the server does not repeat a
        # command already delivered, leaving it in the list would run it again every
        # cycle, and not removing it would lose the request.
        recolhidos = self.pending_commands
        self.pending_commands = []
        if recolhidos:
            LOG.info("[OUTBOX] %d command(s) received from the server",
                     len(recolhidos))
        return recolhidos

    def report_command(self, command_id, ok, result=""):
        """Returns to the server the outcome of a command that ran."""
        if not self.enabled:
            return
        try:
            self._post(PATH_COMMAND_RESULT, {
                "agent_uuid": getattr(self.db, "agent_id", ""),
                "id": command_id, "ok": bool(ok), "result": str(result)[:2000],
            })
        except Exception as exc:
            LOG.debug("[OUTBOX] Could not report command %s: %s", command_id, exc)

    def _pendentes_para_entrega(self):
        """Next captures to deliver; declared losses too, when the server accepts them."""
        if self.aceita_perda:
            return self.db.get_pending_snapshots(limit=self.batch_size, com_perdas=True)
        return self.db.get_pending_snapshots(limit=self.batch_size)

    def _declarar_grande_demais(self, snapshot_id, exc):
        """Declares the loss of a capture that no server would take. False when it was not possible."""
        try:
            feita = self.db.declarar_perda(snapshot_id, database.PERDA_POR_LIMITE_DO_SERVIDOR)
        except Exception as erro:
            LOG.error("[OUTBOX] Could not declare the loss of capture %s: %s", snapshot_id, erro)
            return False
        LOG.error("[OUTBOX] Capture %s is larger than the server accepts (%s): its content was dropped "
                  "and the loss is declared to the server", snapshot_id, exc)
        return feita

    def _deliver_once(self):
        """
        Runs one delivery cycle.

        Returns the number of captures confirmed by the server. Never raises:
        a network failure cannot bring down the agent collection loop, which is the
        main function.
        """
        # [F-035] Registration or certificate renewal before the first round trip: with
        # --once the delivery comes before any check-in.
        self.garantir_certificado()
        if not self.enabled or self._should_wait():
            return 0

        try:
            pending = self._pendentes_para_entrega()
        except Exception as exc:
            LOG.error("[OUTBOX] Could not read the local queue: %s", exc)
            return 0

        if not pending:
            return 0

        aceitava = self.aceita_perda
        try:
            slots, retry_after = self.request_slot(len(pending))
        except Exception as exc:
            LOG.debug("[OUTBOX] Slot request failed: %s", exc)
            self._register_failure(exc)
            return 0
        if self.aceita_perda and not aceitava:
            # First conversation with this server: read again, now with the declared
            # losses in their place, or later captures would arrive before them.
            pending = self._pendentes_para_entrega()
        # [AUD-030] The next check_in, in the same cycle, reuses this conversation.
        self._conversou_no_ciclo = True

        if slots <= 0:
            # The server asked to wait; it is not a failure, it is flow control.
            self._next_attempt = time.time() + retry_after
            LOG.info("[OUTBOX] Server asked to wait %ds before sending", retry_after)
            return 0

        delivered, perdas = [], 0
        # [F-694] The same for every capture of the cycle: it opens a socket and reads a file.
        identidade = self._host_identity()
        for item in pending[:slots]:
            if item.get("loss") and not self.aceita_perda:
                # Server replaced by an older one between two cycles: it waits.
                break
            try:
                publica, troca = self._chave_do_agente()
                corpo = {
                    "agent_uuid": getattr(self.db, "agent_id", ""),
                    # Host identity IN CLEAR: hostname, address and system
                    # are inside the encrypted payload, which the server only opens
                    # with the analyst key. Without sending them alongside, the hosts list
                    # lists every agent as "unknown" and triage goes blind.
                    "host": identidade,
                    "bundle": item.get("data"),
                    "metrics": item.get("metrics") or {},
                    "custody": item.get("custody") or {},
                    "findings_summary": item.get("findings_summary") or {},
                    # In clear, next to the encrypted payload: the server needs
                    # to know which TYPE of capture it received to apply the right
                    # cleanup, and it cannot open the content to find out.
                    "capture_type": item.get("capture_type") or "full",
                    # Agent PUBLIC signing key, for the server to
                    # check the signature of the custody record. The server
                    # only records it when it does not have a key for this agent yet.
                    "agent_public_key": publica,
                }
                if troca:
                    # Repeated on every delivery: the server may have missed the first.
                    corpo["agent_key_change"] = troca
                if item.get("loss"):
                    # [F-484] Only the signed custody record: the content no
                    # longer exists here, and the server says so on the screen.
                    corpo["loss"] = item["loss"]
                answer = self._post(PATH_INGEST, corpo)
            except CorpoGrandeDemais as exc:
                # [F-588] It would be refused forever, with every later capture behind it.
                # The next cycle sends its custody record, in its place in the series.
                if not self._declarar_grande_demais(item["id"], exc):
                    self._register_failure(exc)
                break
            except Exception as exc:
                LOG.debug("[OUTBOX] Delivery of snapshot %s failed: %s",
                          item.get("id"), exc)
                self._register_failure(exc)
                break

            # 'duplicate' also confirms: the server already has that capture, and
            # resending it forever would be worse than accepting the acknowledgement.
            if answer.get("status") in ("received", "duplicate"):
                delivered.append(item["id"])
                perdas += 1 if item.get("loss") else 0
            else:
                LOG.warning("[OUTBOX] Server rejected snapshot %s: %s",
                            item.get("id"), answer)
                break

        if delivered:
            # Only marks as sent what the server confirmed: a lost ack
            # makes it resend (the server deduplicates), the opposite would lose evidence.
            try:
                self.db.mark_as_synced(delivered)
                self._register_success()
                LOG.info("[OUTBOX] Delivered %d capture(s) to %s",
                         len(delivered) - perdas, self._base_url())
                if perdas:
                    LOG.warning("[OUTBOX] %d capture(s) declared to the server as lost "
                                "before delivery", perdas)
            except Exception as exc:
                LOG.error("[OUTBOX] Could not mark captures as delivered: %s", exc)

        return len(delivered)
