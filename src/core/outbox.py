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
#              slot before sending, and honours the answer. That keeps a fleet
#              of agents from overwhelming a single server after a long outage,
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
import urllib.request
import urllib.error

LOG = logging.getLogger("Outbox")

# Caminhos do protocolo, versionados para o servidor poder evoluir sem quebrar
# agentes antigos ainda em uso.
PATH_SLOT = "/api/v1/queue/request"
PATH_INGEST = "/api/v1/ingest"
# O agente PERGUNTA se ha algo para ele; o servidor nunca inicia conexao.
PATH_COMMANDS = "/api/v1/commands"
PATH_COMMAND_RESULT = "/api/v1/commands/result"

# Backoff exponencial limitado: um servidor fora do ar nao pode virar uma
# tempestade de tentativas vinda de todos os hosts.
BACKOFF_BASE = 5
BACKOFF_MAX = 300


def endereco_para_a_frota(pela_rota, enderecos):
    """
    Endereco que a lista de hosts deve mostrar para este host.

    O endereco da rota ate o servidor e o preferido; quando ele e loopback
    (agente e servidor na mesma maquina), vale o primeiro IPv4 de interface que
    nao seja loopback (C-147): 127.0.0.1 ao lado dos outros hosts e verdadeiro
    e inutil. Sem outro endereco, fica o da rota.
    """
    # ::1 e o loopback IPv6: mesmo caso do 127.0.0.1 (AUD-063).
    if pela_rota and not pela_rota.startswith("127.") and pela_rota != "::1":
        return pela_rota
    for addr in enderecos or []:
        if addr and ":" not in addr and not addr.startswith("127.") \
                and addr != "N/A":
            return addr
    return pela_rota


class Outbox(object):
    """
    Entrega as capturas pendentes ao servidor central.

    Mantem o estado de backoff entre ciclos, para que falhas consecutivas
    espacem as tentativas em vez de repeti-las na mesma cadencia.
    """

    def _chave_publica_do_agente(self):
        """PEM da chave publica de assinatura do agente, ou "" se ilegivel."""
        try:
            from src.core.custody import caminhos_da_identidade
            _priv, publica, _legado = caminhos_da_identidade(self.db, self.config)
            with open(publica, "r") as arq:
                return arq.read(16 * 1024)
        except Exception as exc:
            LOG.debug("[OUTBOX] Agent public key unavailable: %s", exc)
            return ""

    def __init__(self, db, config):
        self.db = db
        self.config = config
        daemon_cfg = (config.get("daemon", {}) or {})

        self.server_ip = daemon_cfg.get("server_ip", "")
        self.server_port = daemon_cfg.get("server_port", 443)
        self.token = daemon_cfg.get("auth_token", "")
        # [F-043] Token num arquivo proprio (0600), que vence o do config.yaml.
        arquivo_token = (daemon_cfg.get("auth_token_file") or "").strip()
        if arquivo_token:
            try:
                with open(arquivo_token, "r") as arq:
                    self.token = arq.readline().strip()
            except OSError as exc:
                LOG.error("[OUTBOX] daemon.auth_token_file ilegivel: %s", exc)
        # [F-035, F-036] Certificado de cliente do agente: par em disco (a
        # chave nasce aqui e nunca sai do host), registro com token de uso
        # unico e troca antes de vencer.
        self.client_cert = (daemon_cfg.get("client_cert") or "").strip()
        self.client_key = (daemon_cfg.get("client_key") or "").strip()
        self.enroll_token_file = (daemon_cfg.get("enroll_token_file") or "").strip()
        self.renew_days = float(daemon_cfg.get("cert_renew_days", 30) or 30)
        self._certificado_conferido_em = 0.0
        self.batch_size = int(daemon_cfg.get("batch_size", 10) or 10)
        self.timeout = int(daemon_cfg.get("timeout", 15) or 15)
        # HTTPS e o UNICO transporte. Nao ha opcao de texto claro: ver D-033.
        #
        # A verificacao do certificado continua sendo uma escolha, porque ela
        # depende de infraestrutura que nem todo ambiente tem (uma CA que assine
        # o certificado do servidor). Desligar a verificacao protege contra
        # escuta passiva e NAO contra um interceptador ativo, e essa diferenca
        # muda o quanto o laudo daquele agente vale -- por isso ela aparece no
        # log, sempre, em vez de ficar so no arquivo de configuracao.
        self.verify_tls = bool(daemon_cfg.get("verify_tls", True))
        # [6.7 da auditoria] CA (ou certificado) do servidor que o agente aceita,
        # sem mexer no repositorio de CAs do sistema. Vazio: o do sistema.
        self.ca_cert = (daemon_cfg.get("ca_cert") or "").strip() or None
        if self.server_ip and not self.verify_tls:
            LOG.warning("[OUTBOX] TLS sem verificacao de certificado: protege "
                        "contra escuta passiva, NAO contra um interceptador "
                        "ativo no caminho ate %s:%s",
                        self.server_ip, self.server_port)

        self._failures = 0
        self._next_attempt = 0.0
        # Ordens trazidas pelo ultimo check-in.
        self.pending_commands = []
        # Instante em que este agente subiu, para reportar ha quanto ele coleta.
        # Distinto do uptime do HOST: um agente reiniciado num host antigo, ou um
        # host recem-ligado com o agente de sempre, sao situacoes diferentes na
        # triagem, e so os dois numeros juntos as separam.
        self._agent_started = time.time()
        # [C-106] O check-in deixou de forkar a cada volta: capacidades e
        # desvio de relogio vem de cache, renovado de tempos em tempos.
        dcfg = (config.get("daemon", {}) or {}) if isinstance(config, dict) else {}
        self._cache_capacidades = None
        self._capacidades_em = 0.0
        self._renovar_capacidades = int(dcfg.get("capabilities_refresh", 21600) or 21600)
        self._cache_relogio = None
        self._relogio_em = 0.0
        self._renovar_relogio = int(dcfg.get("clock_refresh", 600) or 600)
        # [C-107 a C-110] Heartbeat do ciclo, montado pelo daemon; vai na
        # conversa de check-in e e esvaziado quando o servidor responde.
        self.heartbeat = None
        self.ultimo_checkin_ok = False
        # [C-112] Ajustes por agente que o servidor mandou na ultima resposta
        # (None: servidor antigo, ou nada recebido ainda).
        self.ajustes_recebidos = None

    # --------------------------------------------------------------------------
    # ESTADO
    # --------------------------------------------------------------------------
    @property
    def enabled(self):
        """
        O envio so acontece quando o operador configurou um destino e um token.
        O valor de exemplo do arquivo de configuracao nao conta como configurado.
        """
        tem_token = bool(self.token and self.token != "CHANGE_ME")
        return bool(self.server_ip and (tem_token or self._tem_certificado()
                                        or getattr(self, "enroll_token_file", "")))

    def _tem_certificado(self):
        cert = getattr(self, "client_cert", "")
        chave = getattr(self, "client_key", "")
        return bool(cert and chave and os.path.exists(cert) and os.path.exists(chave))

    def _base_url(self):
        # Sem ramo: o esquema nao e uma escolha (D-033).
        from src.core.provisionamento import host_na_url
        return "https://%s:%s" % (host_na_url(str(self.server_ip)), self.server_port)

    def _ssl_context(self):
        # TLS 1.2 no minimo dos dois lados (SEC-007).
        from src.core.tls import confia_no_fixado, tls_minimo_12
        if self.verify_tls:
            context = tls_minimo_12(ssl.create_default_context(
                cafile=getattr(self, "ca_cert", None)))
            if getattr(self, "ca_cert", None):
                confia_no_fixado(context)
        else:
            # Certificado autoassinado em laboratorio: a VERIFICACAO e desligada
            # apenas quando o operador pede explicitamente. A cifra permanece.
            context = tls_minimo_12(ssl.create_default_context())
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        # [F-035] Certificado de cliente, quando o agente ja tem o par.
        if getattr(self, "client_cert", "") and self._tem_certificado():
            context.load_cert_chain(certfile=self.client_cert, keyfile=self.client_key)
        return context

    def _should_wait(self):
        return time.time() < self._next_attempt

    def _register_failure(self, exc=None):
        """
        Conta a falha e agenda a proxima tentativa.

        Na PRIMEIRA falha da serie registra a classe e a mensagem do erro
        (C-165): certificado recusado, porta fechada, token errado e servidor
        fora do ar davam a mesma linha "Delivery failed". As seguintes ficam so
        com a contagem, para nao inundar o log de um agente sem servidor.
        """
        if exc is not None and self._failures == 0:
            LOG.warning("[OUTBOX] First delivery failure: %s: %s",
                        type(exc).__name__, str(exc)[:300])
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
        Envia um documento JSON e devolve a resposta decodificada.
        Levanta em caso de falha, para o chamador aplicar o backoff.
        """
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self._base_url() + path, data=data, method="POST")
        request.add_header("Content-Type", "application/json")
        if self.token and self.token != "CHANGE_ME":
            request.add_header("Authorization", "Bearer " + self.token)
        request.add_header("X-Agent-Id", str(getattr(self.db, "agent_id", "")))

        with urllib.request.urlopen(request, timeout=self.timeout,
                                    context=self._ssl_context()) as response:
            body = response.read().decode("utf-8", "replace")
            return json.loads(body) if body else {}

    def _host_identity(self):
        """
        Identidade minima do host, em claro, para o servidor listar a lista de hosts.

        Sao dados de inventario (nome, endereco, sistema), nao conteudo da
        coleta: o que e sensivel continua cifrado.
        """
        hostname = platform.node()
        address = ""
        try:
            # Descobre o endereco pela rota de saida, sem depender de DNS.
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.settimeout(1)
            probe.connect((self.server_ip, int(self.server_port)))
            address = probe.getsockname()[0]
            probe.close()
        except Exception:
            address = ""
        # platform.linux_distribution foi removido no Python 3.8; ler
        # /etc/os-release funciona em qualquer distribuicao atual.
        os_info = platform.system()
        # ID e VERSION_ID: o servidor deriva deles o produto OVAL de cada host
        # (tela Fontes), sem decifrar captura nenhuma.
        os_id = os_version_id = None
        try:
            with open("/etc/os-release", "r") as handle:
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
        # O FQDN identifica o host no dominio, e frequentemente e o nome que
        # aparece em inventarios e chamados; o hostname curto sozinho pode ser
        # ambiguo entre redes.
        try:
            fqdn = socket.getfqdn()
        except Exception:
            fqdn = ""

        # [F-227] TODOS os nomes e TODOS os enderecos, e nao apenas o principal.
        # Um host aparece com nomes diferentes em sistemas diferentes (alias de
        # /etc/hosts, reverso de DNS, nome curto), e numa peca forense e
        # justamente isso que amarra a maquina ao laudo: mostrar so um nome
        # esconde metade da identidade. O coletor JA reunia todos
        # (collect_host_names); o que faltava era transportar.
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
            # Identidade estendida e um PLUS: sem ela a lista de hosts continua listando
            # o host pelo nome e endereco principais, que nunca dependeram disto.
            pass
        # O endereco da rota de saida vem PRIMEIRO: e o que o servidor de fato
        # ve, e o que o operador usa para alcancar o host.
        address = endereco_para_a_frota(address, enderecos)
        if address and address in enderecos:
            enderecos.remove(address)
        if address:
            enderecos.insert(0, address)
        # Capacidades: o que ESTE host consegue fazer, nas duas pontas. Sem
        # isso, "o agente X nao acusou o cenario Y" fica ambiguo entre falha da
        # deteccao e incapacidade do host, e foi essa ambiguidade que atrasou um
        # diagnostico inteiro no laboratorio.
        capacidades = self._capacidades()

        # O agente informa seu proprio ciclo para o servidor conseguir prever
        # o proximo contato. Sem isso a lista de hosts so pode usar um timeout fixo, que
        # marca como offline um agente saudavel de ciclo longo e demora a
        # perceber a ausencia de um agente de ciclo curto.
        daemon_cfg = (self.config.get("daemon", {}) or {})
        ciclo = (int(daemon_cfg.get("capture_duration", 15) or 15)
                 + int(daemon_cfg.get("interval", 15) or 15))

        # Desvio de relogio MEDIDO deste host, para a linha do tempo entre hosts
        # ser ordenada por instante comparavel (D-019). Grava-se o valor E se ele
        # foi medido: 0.0 medido afirma sincronia, 0.0 assumido nao afirma nada.
        clock = self._relogio()

        # Uptime do HOST (segundos desde o boot) e do AGENTE (desde que subiu).
        # Os dois separam casos que a triagem confunde: host recem-ligado com o
        # agente de sempre versus agente reiniciado num host antigo.
        host_uptime = None
        try:
            with open("/proc/uptime", "r") as handle:
                host_uptime = int(float(handle.readline().split()[0]))
        except Exception:
            host_uptime = None
        agent_uptime = int(time.time() - self._agent_started)

        return {"hostname": hostname, "ip_address": address,
                "os_info": os_info, "fqdn": fqdn, "cycle_seconds": ciclo,
                "os_id": os_id, "os_version_id": os_version_id,
                # [F-217] Cadencia em vigor, para a tela Manager mostrar e
                # editar o valor que o agente de fato usa.
                "capture_every": daemon_cfg.get("capture_every"),
                "idle_mode": bool(daemon_cfg.get("idle_mode", False)),
                "hostnames": nomes, "ip_addresses": enderecos,
                "capabilities": capacidades,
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
        """[C-106] measure_offset() forka o chronyc: cache de minutos."""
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
        Pergunta ao servidor quantas capturas ele aceita agora.

        E o servidor quem controla a fila: ele conhece todos os hosts e pode
        priorizar um host sob investigacao. Se a resposta nao trouxer um numero,
        assume-se o lote configurado, para um servidor antigo continuar
        funcionando com um agente novo.
        """
        # Aproveita a MESMA ida e volta para perguntar o que ja esta guardado
        # no servidor. Uma rotina separada so para isso criaria um segundo
        # relogio e mais trafego, quando a conversa ja acontece a cada ciclo.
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
        # Respondeu: o heartbeat foi entregue e nao vai de novo neste ciclo.
        self.heartbeat = None
        self.ultimo_checkin_ok = True
        if isinstance(answer.get("settings"), dict):
            self.ajustes_recebidos = answer.get("settings")

        # Libera localmente SOMENTE o que o servidor afirma ter guardado.
        # Entregue nao e o mesmo que guardado: a entrega termina na fila de
        # ingestao, e entre a fila e o disco ha um passo que pode falhar. Apagar
        # com base no aceite da entrega perderia a captura nas duas pontas.
        guardados = set(answer.get("stored_digests") or [])
        if guardados:
            liberar = [c["id"] for c in candidatos if c["digest"] in guardados]
            if liberar:
                n = self.db.purge_confirmed(liberar)
                if n:
                    LOG.info("[OUTBOX] %d capture(s) released locally after the "
                             "server confirmed storage", n)
        # A MESMA ida e volta ja traz o que o analista pediu. Perguntar por
        # comandos numa requisicao separada dobraria o trafego e criaria dois
        # relogios diferentes para a mesma conversa com o servidor.
        #
        # ACUMULA, nunca substitui. O servidor entrega cada comando UMA UNICA
        # vez: qualquer resposta sobrescrita aqui significa um pedido perdido em
        # silencio, com o painel exibindo "entregue" para algo que nao rodou.
        # Entrega e check-in fazem esta mesma chamada no mesmo ciclo, entao a
        # lista so pode ser esvaziada por quem for de fato executa-la.
        self.pending_commands.extend(answer.get("commands", []) or [])
        if not answer.get("granted", True):
            return 0, int(answer.get("retry_after", BACKOFF_BASE) or BACKOFF_BASE)
        return int(answer.get("slots", self.batch_size) or self.batch_size), 0

    def garantir_certificado(self, agora=None):
        """
        [F-035, F-036] Sem certificado e com daemon.enroll_token_file: registra
        (CSR com o token de uso unico, que e apagado do arquivo depois do
        aceite). Com certificado a menos de cert_renew_days de vencer: troca,
        autenticado pelo atual. Confere no maximo uma vez por hora. Nunca levanta.
        """
        agora = time.time() if agora is None else agora
        if (not getattr(self, "client_cert", "") or not getattr(self, "client_key", "")
                or not self.server_ip):
            return None
        if agora - getattr(self, "_certificado_conferido_em", 0.0) < 3600:
            return None
        self._certificado_conferido_em = agora
        from src.core import mtls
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
                with urllib.request.urlopen(pedido, timeout=self.timeout,
                                            context=self._ssl_context()) as resp:
                    resposta = json.loads(resp.read().decode("utf-8"))
                mtls._gravar_privado(self.client_key, chave)
                mtls._gravar_publico(self.client_cert, resposta["cert_pem"].encode("ascii"))
                # Token de uso unico: nao fica no disco depois de usado.
                with open(self.enroll_token_file, "w") as arq:
                    arq.write("")
                LOG.info("[MTLS] Agent certificate enrolled (%s)", self.client_cert)
                return "registrado"
            with open(self.client_cert, "rb") as arq:
                atual = arq.read()
            if mtls.dias_restantes(atual) > self.renew_days:
                return None
            csr, chave = mtls.gerar_pedido(uuid)
            resposta = self._post("/api/v1/cert/renew", {"csr_pem": csr.decode("ascii")})
            mtls._gravar_privado(self.client_key + ".novo", chave)
            mtls._gravar_publico(self.client_cert + ".novo", resposta["cert_pem"].encode("ascii"))
            os.rename(self.client_key + ".novo", self.client_key)
            os.rename(self.client_cert + ".novo", self.client_cert)
            LOG.info("[MTLS] Agent certificate renewed")
            return "trocado"
        except Exception as exc:
            LOG.warning("[MTLS] Certificate enrollment or renewal failed: %s: %s",
                        type(exc).__name__, str(exc)[:200])
            self._certificado_conferido_em = agora - 3000
            return None

    def check_in(self):
        """
        Conversa periodica com o servidor: informa o que ha para entregar e
        recolhe o que o analista pediu, na MESMA requisicao.

        A conversa parte sempre do agente. O host inspecionado nao abre porta
        nem mantem servico escutando, o que evita acrescentar superficie de
        ataque justamente na maquina sob investigacao e funciona com agentes
        atras de NAT ou firewall restritivo.

        Acontece mesmo sem captura pendente: e assim que um agente ocioso
        continua aparecendo vivo na lista de hosts e recebe ordens sem esperar o proximo
        dado a enviar.
        """
        self.ultimo_checkin_ok = False
        self.garantir_certificado()
        if getattr(self, "_conversou_no_ciclo", False):
            # A entrega deste ciclo ja fez a ida e volta (vaga, heartbeat,
            # comandos): repetir leria a fila e perguntaria a vaga de novo, a
            # toa (AUD-030).
            self._conversou_no_ciclo = False
            self.ultimo_checkin_ok = True
        elif not self.enabled or self._should_wait():
            return []
        else:
            try:
                pendentes = len(self.db.get_pending_snapshots(limit=self.batch_size))
            except Exception:
                pendentes = 0
            try:
                self.request_slot(pendentes)
                self._register_success()
            except Exception as exc:
                LOG.debug("[OUTBOX] Check-in failed: %s", exc)
                self._register_failure(exc)

        # Entrega para quem vai executar e esvazia: como o servidor nao repete um
        # comando ja entregue, deixa-lo na lista o executaria de novo a cada
        # ciclo, e nao o remover perderia o pedido.
        recolhidos = self.pending_commands
        self.pending_commands = []
        if recolhidos:
            LOG.info("[OUTBOX] %d command(s) received from the server",
                     len(recolhidos))
        return recolhidos

    def report_command(self, command_id, ok, result=""):
        """Devolve ao servidor o desfecho de um comando executado."""
        if not self.enabled:
            return
        try:
            self._post(PATH_COMMAND_RESULT, {
                "agent_uuid": getattr(self.db, "agent_id", ""),
                "id": command_id, "ok": bool(ok), "result": str(result)[:2000],
            })
        except Exception as exc:
            LOG.debug("[OUTBOX] Could not report command %s: %s", command_id, exc)

    def deliver_once(self):
        """
        Executa um ciclo de entrega.

        Retorna o numero de capturas confirmadas pelo servidor. Nunca levanta:
        uma falha de rede nao pode derrubar o laco de coleta do agente, que e a
        funcao principal.
        """
        # [F-035] Registro ou troca do certificado antes da primeira ida: no
        # --once a entrega vem antes de qualquer check-in.
        self.garantir_certificado()
        if not self.enabled or self._should_wait():
            return 0

        try:
            pending = self.db.get_pending_snapshots(limit=self.batch_size)
        except Exception as exc:
            LOG.error("[OUTBOX] Could not read the local queue: %s", exc)
            return 0

        if not pending:
            return 0

        try:
            slots, retry_after = self.request_slot(len(pending))
        except Exception as exc:
            LOG.debug("[OUTBOX] Slot request failed: %s", exc)
            self._register_failure(exc)
            return 0
        # [AUD-030] O check_in seguinte, no mesmo ciclo, aproveita esta conversa.
        self._conversou_no_ciclo = True

        if slots <= 0:
            # O servidor pediu para esperar; nao e falha, e controle de fluxo.
            self._next_attempt = time.time() + retry_after
            LOG.info("[OUTBOX] Server asked to wait %ds before sending", retry_after)
            return 0

        delivered = []
        for item in pending[:slots]:
            try:
                answer = self._post(PATH_INGEST, {
                    "agent_uuid": getattr(self.db, "agent_id", ""),
                    # Identidade do host EM CLARO: hostname, endereco e sistema
                    # ficam dentro do payload cifrado, que o servidor so abre
                    # com a chave do analista. Sem envia-los ao lado, a lista de hosts
                    # lista todo agente como "unknown" e a triagem fica cega.
                    "host": self._host_identity(),
                    "bundle": item.get("data"),
                    "metrics": item.get("metrics") or {},
                    "custody": item.get("custody") or {},
                    "findings_summary": item.get("findings_summary") or {},
                    # Em claro, ao lado do payload cifrado: o servidor precisa
                    # saber que TIPO de captura recebeu para aplicar a limpeza
                    # certa, e nao pode abrir o conteudo para descobrir.
                    "capture_type": item.get("capture_type") or "full",
                    # Chave PUBLICA de assinatura do agente, para o servidor
                    # conferir a assinatura do registro de custodia. O servidor
                    # so a registra quando ainda nao tem chave para este agente.
                    "agent_public_key": self._chave_publica_do_agente(),
                })
            except Exception as exc:
                LOG.debug("[OUTBOX] Delivery of snapshot %s failed: %s",
                          item.get("id"), exc)
                self._register_failure(exc)
                break

            # 'duplicate' tambem confirma: o servidor ja tem essa captura, e
            # reenvia-la para sempre seria pior do que aceitar o reconhecimento.
            if answer.get("status") in ("received", "duplicate"):
                delivered.append(item["id"])
            else:
                LOG.warning("[OUTBOX] Server rejected snapshot %s: %s",
                            item.get("id"), answer)
                break

        if delivered:
            # So marca como enviado o que o servidor confirmou: um ack perdido
            # faz reenviar (o servidor deduplica), o contrario perderia prova.
            try:
                self.db.mark_as_synced(delivered)
                self._register_success()
                LOG.info("[OUTBOX] Delivered %d capture(s) to %s",
                         len(delivered), self._base_url())
            except Exception as exc:
                LOG.error("[OUTBOX] Could not mark captures as delivered: %s", exc)

        return len(delivered)
