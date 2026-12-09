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

import os
import time
import logging
import threading
# import json

# Imports from Core
from src.core.engine import SysInspectorEngine
# [FIXED] Importing the function directly, not a non-existent class
from src.collectors.system_inventory import collect_full_inventory
from src.collectors.packages import collect_packages
from src.collectors.manager import (summarize_metrics, collect_findings,
                                    correlate_findings_with_processes)
from src.core.findings import summarize_by_severity
from src.core.database import CAPTURE_FULL, CAPTURE_CHAOS, CAPTURE_ESCALATION
from src.version import __version__
from src.core.crypto import load_public_key, encrypt_data
from src.core.outbox import Outbox
from src.core.custody import build_for_capture
from src.core.commands import (CMD_COLLECT, CMD_CHAOS_COLLECT, CMD_RESTART,
                               CMD_CADENCE, CMD_SCAP)
from src.utils.cadencia import validar_cadencia, gravar_cadencia
from src.core.vigilancia import Escalada, achados_novos, chave_do_achado
from src.core import heartbeat as hb

# Teto do conjunto de achados conhecidos (o que define "achado novo").
MAX_ACHADOS_CONHECIDOS = 5000
from src.core.executed import ExecutionLedger


# [C-154] Nome do script do cenario de teste. So o NOME: a D-034 proibe mapear
# mais que isso, para a prova da deteccao nao virar circular.
SCRIPT_DO_CENARIO = "chaos_maker.sh"
_SHELLS = ("bash", "sh", "dash", "zsh", "ksh")


def cenario_observado(processos):
    """
    [C-154] Se o processo do cenario de teste esta vivo nesta captura.

    Ate 2026-10-09 a captura so era marcada como cenario quando o COMANDO vinha
    da tela, e so a captura dedicada: medido na .161, das 7 capturas feitas com
    o cenario vivo (17:36:33 a 17:41:39) so 1 saiu marcada, e as outras 6
    eram iguais as do ciclo normal. Decisao de 2026-08-20: o cenario
    se identifica sempre que estiver rodando, venha de onde vier.

    O script roda como "/bin/bash <caminho>/chaos_maker.sh --all ...", entao
    o nome aparece no argv[0] (executado direto) ou no argv[1] quando o
    argv[0] e um shell. So com shell: "vim tools/chaos_maker.sh" nao e o
    cenario rodando.

    PARAMETER processos: arvore serializada, {pid: {"cmd": ...}}.
    """
    for no in (processos or {}).values():
        cmd = no.get("cmd") if isinstance(no, dict) else getattr(no, "cmd", "")
        partes = [os.path.basename(p) for p in (cmd or "").split()[:2]]
        if not partes:
            continue
        if partes[0] == SCRIPT_DO_CENARIO:
            return True
        if (len(partes) > 1 and partes[0] in _SHELLS
                and partes[1] == SCRIPT_DO_CENARIO):
            return True
        # Processo que NASCEU durante a janela da captura chega pelo evento de
        # execucao com cmd so "/bin/bash", sem argumentos: medido na .161 em
        # 2026-10-09, a captura que pegou a montagem do cenario (394 processos)
        # saiu "completa" por isso. O nome do script estava nos arquivos abertos
        # do mesmo shell. Shell com o script aberto e o script rodando; um
        # editor com o arquivo aberto nao e shell e nao conta.
        if partes[0] in _SHELLS:
            abertos = (no.get("open_files") if isinstance(no, dict)
                       else getattr(no, "open_files", None)) or []
            for item in abertos:
                caminho = str(item).split()[0] if str(item).split() else ""
                if os.path.basename(caminho) == SCRIPT_DO_CENARIO:
                    return True
    return False


# Faixa aceita para a duracao do cenario de teste, em segundos. O valor vem do
# pedido do painel; sem limite, "duration=999999" deixava artefatos de teste
# plantados no host por dias, e um valor nao numerico derrubava o comando.
DURACAO_CENARIO_MIN = 30
DURACAO_CENARIO_MAX = 3600
# 90 s desde 2026-11-23 (decisao de projeto); o servidor manda a duracao no
# pedido (server.chaos_duration), e este valor so vale sem ela.
DURACAO_CENARIO_PADRAO = 90


def duracao_do_cenario(valor):
    """Duracao pedida para o cenario, limitada a faixa aceita."""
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
            run_once (bool): roda UM ciclo e sai, em vez do laco continuo.

        [2026-08-19, C-134] run_once preserva o primeiro uso em uma linha, que
        era o que o modo snapshot oferecia antes de ser removido. Nao e um modo
        novo: e o MESMO caminho de coleta do agente, parando depois de um ciclo.
        O caminho ja funcionava sozinho, sem servidor, porque Outbox.enabled ja
        devolve False quando nao ha server_ip nem token -- entao a captura fica
        guardada localmente e nada e enviado.
        """
        self.run_once = bool(run_once)
        self.config = config
        self.db = db_manager
        self.shutdown_event = shutdown_event
        self.logger = logging.getLogger("DaemonCtrl")

        # Identity (unificada: o mesmo agent_id do DatabaseManager, usado por
        # todos os modos, persistido ao lado do banco).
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

        # [C-105] MODO OCIOSO.
        #
        # Ate aqui o daemon nao era ocioso coisa nenhuma: rodava a captura
        # pesada (eBPF, inventario, achados, cifra) a TODO ciclo e so depois
        # conversava com o servidor. Num parque isso significa pagar o
        # custo da pericia o tempo inteiro em maquinas onde nada aconteceu.
        #
        # Com o modo ligado, o ciclo passa a fazer so a conversa com o servidor,
        # e a captura pesada acontece quando ha MOTIVO:
        #   - cadencia declarada (capture_every), para a serie historica nao
        #     morrer;
        #   - comando do analista, que e o caso "aconteceu alguma coisa";
        #   - sempre a primeira, para o agente nao ficar invisivel ate a
        #     primeira cadencia vencer.
        #
        # DESLIGADO POR PADRAO, e de proposito. Ligar muda o que um agente em
        # campo faz, e essa e decisao de quem opera, nao efeito colateral de
        # atualizar a ferramenta. O mesmo criterio usado na aquisicao dirigida.
        #
        # LIMITE HONESTO: isto NAO torna o ciclo barato sozinho. O check-in
        # atual ainda forka `chronyc` e sonda o host a cada volta, e isso e o
        # C-106. O que esta resolvido aqui e a captura pesada deixar de ser
        # obrigatoria em todo ciclo; o custo do proprio heartbeat e outro item.
        self.idle_mode = bool(config['daemon'].get('idle_mode', False))
        self.capture_every = int(config['daemon'].get('capture_every', 3600) or 0)
        # Instante da ultima captura pesada. None significa "nenhuma ainda", que
        # e diferente de "faz muito tempo": a primeira captura sai no primeiro
        # ciclo, e nao depois de esperar a cadencia inteira.
        self._ultima_captura = None

        # Store-and-forward: coleta local primeiro, entrega ao servidor quando
        # possivel. Fica inativo enquanto nao houver destino e token
        # configurados, preservando o comportamento puramente local.
        self.outbox = Outbox(db_manager, config)
        if self.outbox.enabled:
            self.logger.info("[OUTBOX] Forwarding captures to %s",
                             self.outbox._base_url())

        # Registro do que ja foi executado. Permite ao servidor reentregar um
        # comando sem que ele rode duas vezes no host inspecionado.
        self.ledger = ExecutionLedger(getattr(db_manager, "db_path", ":memory:"))

        # Origem da configuracao e a marca de tempo do arquivo, para reler o que
        # o operador mudar sem exigir restart.
        self.config_path = config.get('_source_path')
        self._config_mtime = self._mtime_config()

        # [C-107 a C-111] Heartbeat do agente ocioso: vitais, saude, alarmes de
        # arquivo e contadores de rede, de custo fixo, a cada check-in.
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
    # CONFIGURACAO EM TEMPO DE EXECUCAO
    # --------------------------------------------------------------------------
    def _mtime_config(self):
        try:
            return os.path.getmtime(self.config_path) if self.config_path else 0
        except OSError:
            return 0

    def reload_config_if_changed(self):
        """
        Rele o arquivo de configuracao quando ele muda no disco.

        Sem isso, ajustar o destino ou o intervalo exigia reiniciar o agente, e
        reiniciar descarta a janela de captura em andamento. Pior: uma troca de
        transporte passava a falhar em silencio, com o agente tentando o
        endereco antigo em backoff enquanto o arquivo ja dizia outra coisa.

        Nem tudo pode mudar a quente. As chaves criptograficas e o modo de
        operacao continuam presos ao processo: troca-los no meio do caminho
        deixaria capturas da mesma sessao com identidades diferentes, e um laudo
        precisa ser coerente do inicio ao fim.
        """
        atual = self._mtime_config()
        if not atual or atual == self._config_mtime:
            return False

        try:
            from src.utils.config_loader import load_config
            novo = load_config(self.config_path)
        except (Exception, SystemExit) as exc:
            # Arquivo invalido nao pode derrubar a coleta: segue com o que ja
            # estava valendo e avisa.
            #
            # SystemExit entra na lista de proposito: load_config encerra o
            # processo quando o YAML nao parseia, o que e correto na partida,
            # mas fatal num agente em operacao. Um erro de digitacao do operador
            # mataria a coleta de um host sob investigacao.
            self.logger.error("[CONFIG] Reload failed, keeping previous: %s", exc)
            self._config_mtime = atual
            return False

        self._config_mtime = atual
        self.config = novo

        antes = self.outbox._base_url() if self.outbox.enabled else "local only"
        self.interval = novo['daemon'].get('interval', self.interval)
        self.capture_duration = novo['daemon'].get('capture_duration',
                                                   self.capture_duration)
        # Modo ocioso e cadencia tambem sao relidos: ate 2026-11-23 so um
        # restart aplicava a troca, e o log dizia "Reloaded" sem aplica-la.
        self.idle_mode = bool(novo['daemon'].get('idle_mode', self.idle_mode))
        try:
            self.capture_every = int(novo['daemon'].get(
                'capture_every', self.capture_every) or 0)
        except (TypeError, ValueError):
            self.logger.error("[CONFIG] capture_every invalido; mantido %s",
                              self.capture_every)
        # Substitui o transmissor inteiro em vez de remendar campo por campo:
        # um estado de backoff herdado do destino antigo atrasaria a primeira
        # tentativa contra o destino novo.
        self.outbox = Outbox(self.db, novo)
        depois = self.outbox._base_url() if self.outbox.enabled else "local only"

        self.logger.info("[CONFIG] Reloaded: capture=%ss sleep=%ss idle=%s "
                         "capture_every=%ss transport=%s",
                         self.capture_duration, self.interval, self.idle_mode,
                         self.capture_every, depois)
        if antes != depois:
            self.logger.warning("[CONFIG] Transport changed: %s -> %s",
                                antes, depois)
        return True

    def run(self):
        """
        Main Execution Loop.
        Initializes the Engine ONCE and toggles collection cyclically.
        """
        # [F-251] Versao lida da fonte unica. Ate 2026-10-09 esta linha dizia
        # "(v0.80)" num agente 1.3.1, e o log e o primeiro lugar onde se confere
        # QUAL codigo esta rodando num host.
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
            # [F-241] Gatilhos da vigilancia e limites da escalada.
            self.escalada = Escalada(self.config)
            self._acorda = threading.Event()
            self._achados_conhecidos = set()
            # Motor sem vigilancia (versao anterior, ou motor de teste): o
            # laco segue sem gatilho, em vez de o agente nao subir.
            if getattr(engine, "vigilancia", None) is not None:
                engine.vigilancia.regras = self.escalada.regras
                engine.ao_gatilho = self._gatilho
            self.logger.info("[PROBES] Modo das sondas: %s; escalada %s (intervalo "
                             "minimo %ss, cadeia ate %d, duracao %ss)",
                             getattr(engine, "modo", "?"),
                             "ligada" if self.escalada.ligada else "desligada",
                             self.escalada.intervalo_minimo, self.escalada.max_cadeia,
                             self.escalada.duracao)
        except Exception as e:
            self.logger.critical(f"eBPF Engine Init Failed: {e}")
            return

        cycle_count = 0

        # 2. Main Loop
        while not self.shutdown_event.is_set():
            cycle_count += 1

            # Antes de capturar: se o operador ajustou o arquivo, este ciclo ja
            # roda com o valor novo.
            self.reload_config_if_changed()

            # [C-105] A captura pesada deixou de ser obrigatoria em todo
            # ciclo. Quando o modo ocioso esta ligado, ela acontece por MOTIVO,
            # e o motivo fica registrado no log: um agente que nao captura
            # precisa dizer por que, senao "ocioso" e "quebrado" viram a mesma
            # coisa vistos de fora, que e o mesmo defeito do filtro sem
            # resultado na tela (F-244).
            motivo = self._motivo_para_capturar()
            if motivo:
                try:
                    # Delegate collection logic, passing the persistent engine.
                    # Um caminho de coleta so: a escalada muda o rotulo e a
                    # duracao, nunca a rotina (o --once e os testes dependem
                    # de ser a mesma).
                    info = None
                    if motivo == "escalation":
                        info = self.escalada.iniciar()
                        self.logger.warning("[ESCALATION] Captura de escalada %d/%d: %s",
                                            info["cadeia"], info["max_cadeia"],
                                            (info.get("gatilho") or {}).get("descricao"))
                    # A escalada em curso vai por atributo: a chamada fica a
                    # mesma de sempre.
                    self._escalada_em_curso = info
                    try:
                        # [C-115] A receita diz quantas capturas: "agora" e
                        # uma; "rajada" sao varias curtas em sequencia.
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

            # 3. Entrega o que estiver pendente. Falha aqui nunca interrompe a
            # coleta: a captura ja esta salva e sera reenviada no proximo ciclo.
            # A mesma conversa com o servidor entrega o que ha e recolhe o que
            # foi pedido, em vez de duas rotinas com relogios diferentes.
            try:
                self._preparar_heartbeat()
                self.outbox.deliver_once()
                self._handle_commands(engine, self.outbox.check_in())
                self._depois_do_checkin()
            except Exception as e:
                self.logger.error(f"[SYNC] Unexpected sync error: {e}")

            # 4. Ciclo unico: sai antes de dormir. A saida vem DEPOIS da
            # entrega acima, e nao no fim da captura, para que uma execucao
            # pontual com servidor configurado ainda entregue o que coletou em
            # vez de deixar a captura presa no banco local.
            if self.run_once:
                self.logger.info("[DAEMON] Ciclo unico concluido (--once).")
                break

            # 5. Sleep Interval (Idle Time)
            if not self.shutdown_event.is_set():
                self.logger.info(f"[WAIT] Sleeping for {self.interval}s...")
                self._dormir(self.interval)

        # [C-130] Desmonta o motor: para a leitura, cala e desanexa as sondas.
        try:
            if hasattr(engine, "cleanup"):
                engine.cleanup()
        except Exception as exc:
            self.logger.error("[CORE] Engine cleanup failed: %s", exc)
        # [C-111] Parada limpa registrada: o proximo boot sem esta marca e um
        # reboot inesperado (queda de energia, travamento).
        estado = getattr(self, "estado", None)
        if estado is not None:
            estado.marcar_parada_limpa()
        self.logger.info("[DAEMON] Shutdown complete.")

    # --------------------------------------------------------------------------
    # [C-107 a C-113] HEARTBEAT E AJUSTES POR AGENTE
    # --------------------------------------------------------------------------
    def _preparar_heartbeat(self):
        """
        Monta o heartbeat deste ciclo e o entrega ao outbox. Vitais que cruzam
        limiar e alarmes que escalam viram gatilho da escalada (que, no modo
        suggest, vira sugestao).
        """
        if not getattr(self, "heartbeat_ligado", False):
            return
        vitais = hb.ler_vitais()
        boot = None
        if not self._boot_avaliado:
            boot = self.estado.avaliar_boot(vitais.get("boot"))
            self._boot_avaliado = True
            # [AUD-116] O aviso de reboot e a base dos alarmes ficam guardados
            # ate o servidor receber: o primeiro check-in apos o boot pode falhar.
            self._boot_nao_entregue = boot
        base, mudancas = self.tripwires.medir()
        if base:
            self._base_nao_entregue = mudancas
        # Mudanca nao entregue (servidor fora) fica para o proximo check-in:
        # o alarme so reporta o delta, e perder um delta e perder o fato.
        if not base:
            self._mudancas_nao_entregues.extend(dict(m, quando=time.time())
                                                for m in mudancas)
            del self._mudancas_nao_entregues[:-200]
        try:
            pendentes = len(self.db.get_pending_snapshots(limit=500))
        except Exception:
            pendentes = None
        escalada = getattr(self, "escalada", None)
        for gatilho in self.gatilhos_vitais.avaliar(vitais, mudancas, boot):
            self.logger.warning("[HEARTBEAT] Gatilho dos vitais: %s", gatilho["descricao"])
            # [F-452] Vai ao servidor como evento da linha do tempo.
            self._gatilhos_nao_entregues = (getattr(self, "_gatilhos_nao_entregues", [])
                                            + [dict(gatilho, quando=time.time())])[-50:]
            if escalada is not None and escalada.pedir(gatilho):
                acorda = getattr(self, "_acorda", None)
                if acorda is not None:
                    acorda.set()
        bloco = {
            "momento": time.time(),
            "vitais": vitais,
            "saude": hb.saude_do_agente(
                pendentes=pendentes, banco=getattr(self.db, "db_path", None),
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
                                 "duracao": escalada.duracao}
        # O global (config.yaml) vai junto, para a tela mostrar de onde vem
        # cada valor em vigor (C-112).
        bloco["escalada_global"] = hb.validar_ajustes(
            self.config['daemon'].get('escalation') or {})
        self.outbox.heartbeat = bloco

    def _depois_do_checkin(self):
        """
        Heartbeat entregue: esvazia os deltas guardados. Nao entregue: as
        sugestoes voltam para a fila. Aplica os ajustes recebidos.
        """
        pendente = getattr(self.outbox, "heartbeat", None)
        if not getattr(self, "heartbeat_ligado", False):
            pass
        elif pendente is None:
            self._mudancas_nao_entregues = []
            self._base_nao_entregue = None
            self._boot_nao_entregue = None
            self._gatilhos_nao_entregues = []
        else:
            if pendente.get("sugestoes") and getattr(self, "escalada", None) is not None:
                self.escalada.devolver_sugestoes(pendente["sugestoes"])
            self.outbox.heartbeat = None
        ajustes = getattr(self.outbox, "ajustes_recebidos", None)
        if ajustes is not None and ajustes != getattr(self, "_ajustes_aplicados", None):
            self._aplicar_ajustes(ajustes)

    def _aplicar_ajustes(self, recebidos):
        """
        [C-112] Por agente sobre global: o que o servidor mandou vale; chave
        ausente volta ao valor do config.yaml.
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

    def _dormir(self, segundos):
        """
        Pausa entre ciclos que acaba antes quando chega pedido de encerramento
        ou um gatilho de escalada (F-241): a captura de escalada nao espera o
        intervalo inteiro.
        """
        acorda = getattr(self, "_acorda", None)
        limite = time.time() + float(segundos or 0)
        while not self.shutdown_event.is_set() and time.time() < limite:
            if acorda is not None and acorda.is_set():
                acorda.clear()
                return
            self.shutdown_event.wait(min(1.0, max(0.0, limite - time.time())))

    def _gatilho(self, gatilho):
        """
        [F-241] Chamado pelo motor quando um registro de fora da janela bate
        numa regra. Rapido: so registra o pedido e acorda o laco principal.
        Durante o cenario de teste o gatilho e anotado e ignorado, porque o
        cenario planta exatamente o que as regras procuram (F-367).
        """
        ate = getattr(self, "_cenario_ate", 0) or 0
        if ate and time.time() < ate:
            self.logger.info("[ESCALATION] Gatilho ignorado (cenario de teste de pe): %s",
                             gatilho.get("descricao"))
            return
        ja_pendente = self.escalada.tem_pendente()
        if self.escalada.pedir(gatilho):
            # Um aviso por escalada pedida; gatilhos que chegam com uma ja
            # pendente so entram no nivel de depuracao (visto na .161: uma
            # rajada de execucoes de /tmp repetia o aviso a cada evento).
            if ja_pendente:
                self.logger.debug("[ESCALATION] Gatilho com escalada ja pendente: %s",
                                  gatilho.get("descricao"))
            else:
                self.logger.warning("[ESCALATION] Gatilho: %s", gatilho.get("descricao"))
            self._acorda.set()
        elif self.escalada.teto_atingido:
            self.logger.warning("[ESCALATION] Teto da cadeia atingido (%d); gatilho "
                                "registrado sem nova captura: %s",
                                self.escalada.max_cadeia, gatilho.get("descricao"))

    # --------------------------------------------------------------------------
    # [C-105] QUANDO A CAPTURA PESADA ACONTECE
    # --------------------------------------------------------------------------
    def _motivo_para_capturar(self):
        """
        Devolve o motivo da captura pesada deste ciclo, ou None para pular.

        Tres motivos, e a ordem entre eles importa menos que o fato de todos
        ficarem escritos:

        - `mode-off`: o modo ocioso esta desligado, que e o padrao. O
          comportamento e exatamente o de antes deste item, captura a todo
          ciclo. Nada muda para quem nao pediu para mudar.
        - `first`: ainda nao houve captura nenhuma. Sai no primeiro ciclo, e
          nao depois de esperar a cadencia inteira, senao um agente recem
          instalado ficaria invisivel no painel por uma hora e quem instalou
          concluiria que a instalacao falhou.
        - `schedule`: a cadencia declarada venceu. E o que mantem a serie
          historica viva num host onde nada acontece.

        O comando do analista NAO passa por aqui: ele chama collect_and_store
        diretamente em _handle_commands, que e o caminho "sob demanda" e
        continua valendo com o modo ocioso ligado.
        """
        # [F-367] Cenario de teste de pe: a captura da rodada ja foi feita, e
        # uma captura de cadencia agora mediria os artefatos plantados como se
        # fossem o host. Terminado o cenario, a cadencia conta a partir do fim
        # dele: nao sai uma captura convencional logo em seguida (decisao de
        # 2026-11-23).
        agora = time.time()
        ate = getattr(self, "_cenario_ate", 0) or 0
        if ate and agora < ate:
            return None
        if ate:
            if self._ultima_captura is None or self._ultima_captura < ate:
                self._ultima_captura = ate
            self._cenario_ate = 0
            # [C-152] A captura seguinte espera alguns minutos depois do fim
            # do cenario: a limpeza dele termina e a captura nao mede o
            # residuo como se fosse o host.
            self._nao_antes = ate + self._intervalo_depois_do_cenario()
        nao_antes = getattr(self, "_nao_antes", 0) or 0
        if nao_antes and agora < nao_antes:
            return None
        # [F-241] Gatilho pendente e fora do intervalo minimo: escalada.
        escalada = getattr(self, "escalada", None)
        if escalada is not None and escalada.pronta():
            return "escalation"
        if not self.idle_mode:
            return "mode-off"
        if self._ultima_captura is None:
            return "first"
        if self.capture_every > 0:
            if (time.time() - self._ultima_captura) >= self.capture_every:
                return "schedule"
        return None

    def _pasta_de_dados(self):
        """Pasta do banco local do agente, onde o ARF da avaliacao fica guardado."""
        banco = getattr(self.db, "db_path", "") or ""
        pasta = os.path.dirname(os.path.abspath(banco)) if banco and banco != ":memory:" else ""
        return pasta if pasta and os.path.isdir(pasta) else None

    def _ajuste_do_daemon(self, chave, padrao):
        """Valor de daemon.<chave> na configuracao, ou o padrao."""
        return ((getattr(self, 'config', None) or {}).get('daemon') or {}).get(chave, padrao)

    def _intervalo_depois_do_cenario(self):
        """[C-152] Segundos entre o fim do cenario e a captura seguinte (60 a 600)."""
        try:
            valor = int(self._ajuste_do_daemon('chaos_next_capture_after', 90))
        except (TypeError, ValueError):
            valor = 90
        return max(60, min(600, valor))

    def _duracao_da_captura_do_cenario(self):
        """[C-152] Janela da captura do cenario: no minimo chaos_capture_min (20 s)."""
        try:
            minimo = int(self._ajuste_do_daemon('chaos_capture_min', 20))
        except (TypeError, ValueError):
            minimo = 20
        return max(int(self.capture_duration), max(5, min(600, minimo)))

    def _janela_do_cenario(self, observado, agora=None):
        """
        [C-153] Primeiro e ultimo instante em que o agente viu o cenario, entre
        capturas: "o cenario rodou" e um intervalo, nao um ponto. Esquecida uma
        hora depois do ultimo avistamento.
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
        [F-241] Depois de cada captura: numa captura de escalada, um achado
        NOVO (Medium ou acima, ausente das capturas anteriores) pede a
        escalada seguinte; sem achado novo, a cadeia termina. O conjunto de
        achados conhecidos e atualizado em toda captura.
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
                else:
                    full_data['escalation']['teto_atingido'] = True
                    self.logger.warning("[ESCALATION] %d achado(s) novo(s), mas o teto "
                                        "da cadeia (%d) foi atingido", len(novos),
                                        self.escalada.max_cadeia)
            else:
                self.escalada.encerrar_cadeia()
            full_data['escalation']['achados_novos'] = len(novos)
        if len(conhecidos) > MAX_ACHADOS_CONHECIDOS:
            conhecidos.clear()
        conhecidos.update(chave_do_achado(a) for a in achados or [])

    def _porque_nao_capturou(self):
        """
        Frase para o log explicando a AUSENCIA de captura neste ciclo.

        Ausencia e resposta, e resposta se escreve (D-020). Um agente ocioso que
        simplesmente nao registra nada e indistinguivel de um agente travado,
        e quem olha o log as tres da manha nao tem como saber a diferenca.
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
        Busca e executa os comandos pedidos pelo analista.

        Cada desfecho volta ao servidor, para o pedido ter rastro: quem pediu,
        quando chegou e o que aconteceu. Um comando que falha nao derruba o
        laco de coleta, que continua sendo a funcao principal do agente.
        """
        for cmd in comandos or []:
            nome = cmd.get("command")
            ident = cmd.get("id")

            # Reentrega e esperada: o servidor insiste enquanto nao souber o
            # desfecho, e e assim que um pedido deixa de se perder quando o
            # agente morre logo depois de receber. O preco disso e o mesmo
            # comando poder chegar duas vezes, e e aqui que ele e cobrado: um
            # pedido ja executado e confirmado de novo, NUNCA repetido. Repetir
            # significaria plantar o cenario de teste em cima de si mesmo ou
            # reiniciar o agente no meio de uma captura.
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
                    # [C-105] A captura sob demanda tambem reinicia a cadencia.
                    # Sem isto, uma captura pedida pelo analista seria seguida,
                    # segundos depois, de outra por agendamento: duas capturas
                    # quase identicas na serie, e o custo que o modo ocioso
                    # existe para evitar pago em dobro justamente no momento em
                    # que alguem esta olhando.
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
                    # [C-060] Avalia, e a captura seguinte leva o resultado.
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

                elif nome == CMD_RESTART:
                    # Anota e confirma ANTES de sair: depois do exit nao ha quem
                    # relate, e sem o registro o pedido voltaria no proximo
                    # check-in, deixando o agente num ciclo de reinicios.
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

    def _aplicar_cadencia(self, params):
        """
        [F-217] Aplica a cadencia pedida pela tela Manager e grava no
        config.yaml do agente (decisao de 2026-11-24), para o valor valer
        depois de um reinicio. Valida de novo: o agente nao confia no servidor.
        Sem arquivo de configuracao conhecido, nada e aplicado e o pedido falha,
        em vez de valer so ate o proximo reinicio sem ninguem saber.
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
        # A releitura refaz o transmissor, e o proximo check-in ja informa os
        # valores novos ao servidor. [AUD-078] O mtime guardado e descartado:
        # num sistema de arquivos de resolucao de 1 s, a gravacao no mesmo
        # segundo da releitura anterior deixava o mtime igual e nada era relido.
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
        Fecha um comando: anota localmente e so entao reporta ao servidor.

        A ordem importa. Anotar primeiro garante que, se a confirmacao se perder
        na rede e o servidor reentregar, o agente ja sabe que executou. A ordem
        inversa deixaria justamente a janela que este mecanismo existe para
        fechar.
        """
        self.ledger.remember(ident, nome, resultado)
        self.outbox.report_command(ident, True, resultado)

    def _reiniciar_processo(self):
        """
        Reinicia o proprio agente, sem depender de supervisor.

        Antes o comando apenas encerrava, na premissa de que o systemd traria o
        agente de volta. Fora do systemd, e o laboratorio inteiro roda assim, o
        agente simplesmente PARAVA: um pedido de reinicio derrubava a coleta do
        host e ninguem percebia ate a lista de hosts acusar offline, minutos depois.

        Trocar a propria imagem do processo funciona nos dois casos: sob
        supervisor, o servico segue vivo com codigo novo; sem supervisor, o
        agente volta por conta propria. Nao ha caminho em que o pedido termine
        com o host descoberto.
        """
        import os
        import sys
        try:
            self.logger.warning("[CMD] Re-executing agent to apply restart")
            os.execv(sys.executable, [sys.executable] + sys.argv)
        except Exception as exc:
            # Se nem isso funcionar, o operador precisa saber que o host ficou
            # sem coleta, e nao descobrir depois pelo silencio.
            self.logger.critical(
                "[CMD] Restart failed and the agent is stopping: %s. This host "
                "is no longer being collected.", exc)

    # Marcador que o chaos_maker imprime quando TODOS os artefatos ja estao
    # plantados e vivos. Capturar antes disso pega a cena vazia: o cenario ainda
    # esta compilando os artefatos em C, plantando arquivos e subindo processos.
    CHAOS_READY_MARK = "SYSTEM READY FOR COLLECTION"
    CHAOS_SETUP_TIMEOUT = 40

    def _run_chaos(self, params):
        """
        Dispara o gerador de cenario de teste e ESPERA ele ficar pronto.

        E uma ferramenta de laboratorio: valida a deteccao ponta a ponta. Se o
        script nao estiver instalado, o comando falha de forma explicita em vez
        de fingir que rodou.

        A espera pelo "SYSTEM READY" e o ponto central: o chaos_maker roda em
        background e leva alguns segundos para montar tudo (compila artefatos em
        C, planta arquivos, sobe processos). Capturar no instante em que ele e
        LANCADO pega uma cena que ainda nao existe -- foi o que fazia a captura
        logo apos o chaos parecer "nao detectar", enquanto pedir a captura depois
        do READY pegava tudo. Aqui a captura que vem em seguida (collect_and_store)
        so comeca quando o cenario esta de pe.
        """
        import os
        import subprocess

        duracao = str(duracao_do_cenario(params.get("duration")))
        # Alem dos caminhos de instalacao, procura ao lado do proprio codigo:
        # rodando a partir da arvore de fontes, que e o fluxo de teste do
        # laboratorio, o script vive em tools/ e nao em /opt nem /usr/bin.
        raiz = os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))))
        candidatos = [os.path.join(raiz, "tools", "chaos_maker.sh"),
                      "/opt/sys-inspector/tools/chaos_maker.sh",
                      "/usr/bin/chaos_maker.sh"]
        script = next((c for c in candidatos if os.path.exists(c)), None)
        if not script:
            raise RuntimeError("chaos_maker.sh not installed on this host")

        # UM LOG POR RODADA. O arquivo unico reaproveitado era a causa de a
        # captura sair cedo demais: o marcador de pronto de uma rodada ANTERIOR
        # continuava no arquivo, a espera terminava antes de o cenario novo subir
        # e a cena inteira se perdia. Truncar nao resolve, porque uma rodada
        # ainda viva segue escrevendo no mesmo caminho depois do truncamento.
        # Com um arquivo por rodada nao existe marcador alheio para confundir.
        marca = "%d-%d-" % (int(time.time()), os.getpid())
        try:
            # mkstemp: nome com parte aleatoria, criado com O_EXCL e 0600. O nome
            # era so instante e pid: previsivel no /tmp (um link plantado ali
            # levava a gravacao do agente, como root, para onde apontasse) e
            # repetido por duas rodadas no mesmo segundo e no mesmo processo.
            import tempfile
            fd, log_path = tempfile.mkstemp(prefix="si_chaos_%s" % marca,
                                            suffix=".log",
                                            dir=self.CHAOS_LOG_DIR)
            log_fh = os.fdopen(fd, "w")
        except OSError as exc:
            # Sem log nao ha como saber quando o cenario ficou de pe. Capturar
            # assim mediria uma cena que talvez nem exista, e o laudo diria
            # "detectou pouco" quando o correto e dizer que a rodada nao vale.
            raise RuntimeError(
                "sem log para acompanhar o cenario (%s); rodada abortada" % exc)

        self._limpar_logs_de_chaos_antigos()

        # A trava do gateway e decidida pelo SCRIPT, que sabe conferir se este
        # host possui o IP de roteamento do laboratorio. Aqui so se declara a
        # intencao: quem clica o botao na tela nao tem como saber em qual host
        # esta clicando, e derrubar a rede do gateway cega todos os hosts,
        # justamente a lista de hosts que se queria observar.
        ambiente = dict(os.environ)
        ambiente["SAFE_ON_GATEWAY"] = "1"

        # stdout num arquivo (nao DEVNULL) para poder esperar o marcador de
        # pronto sem bloquear o processo do chaos, que segue escrevendo la.
        processo = subprocess.Popen(
            # --rootkit junto do --all: decisao de 2026-11-23, o cenario de
            # teste roda tudo, para atestar o funcionamento de cada deteccao. O modulo tinge o kernel ate o reboot (so
            # laboratorio); sem o .ko compilado, o script registra o erro e a
            # afericao mostra "nao gerado".
            ["/bin/bash", script, "--all", "--rootkit", "--duration", duracao],
            stdout=log_fh, stderr=subprocess.STDOUT,
            start_new_session=True, env=ambiente)
        try:
            log_fh.close()
        except OSError:
            pass

        pronto = self._esperar_chaos_pronto(log_path, self.CHAOS_SETUP_TIMEOUT,
                                            processo)
        if pronto:
            # A captura que vem em seguida (collect_and_store "chaos") le esta
            # rodada para gravar a afericao.
            self._rodada_chaos = {"log_path": log_path,
                                  "duracao": int(duracao)}
            # [F-367] Enquanto o cenario esta de pe nao ha captura de
            # cadencia: ela sairia com os artefatos plantados e marcada como
            # captura comum. Ver _motivo_para_capturar.
            self._cenario_ate = time.time() + int(duracao)
            return "chaos rodando por %ss; pronto para captura (log %s)" % (
                duracao, log_path)

        # O cenario NAO subiu. Ate 2026-08-20 este caminho respondia
        # "capturando mesmo assim", e essa frase custou caro: o chaos_maker
        # estava com CRLF e morria no primeiro `{`, sem rodar UMA linha. O
        # comando dizia sucesso parcial, a captura vinha vazia, e a leitura
        # obvia era "a ferramenta nao detecta" quando a verdade era "a cena
        # nunca existiu". Capturar o nada e pior que nao capturar: produz uma
        # captura de aparencia normal que nega deteccao que funciona.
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

    def _dados_da_afericao(self):
        """ps do host e resumo do log da rodada de cenario em andamento."""
        import subprocess
        from src.core.cenario import modulos_do_log
        rodada = self._rodada_chaos or {}
        try:
            ps = subprocess.check_output(["ps", "-eo", "pid,args"],
                                         universal_newlines=True, timeout=10)
        except Exception as exc:
            self.logger.error("[CHAOS] ps para a afericao falhou: %s", exc)
            ps = ""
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
        Ultimas linhas do log da rodada, para o erro DIZER o que aconteceu.

        Sem isto o operador recebe "o cenario nao subiu" e precisa entrar no
        host para descobrir por que. Com o final do log, a mensagem na tela ja
        traz o erro de sintaxe, o pacote que faltou ou a permissao negada.
        """
        try:
            with open(log_path, "r", errors="replace") as fh:
                texto = fh.read().strip()
        except OSError as exc:
            return "log ilegivel (%s)" % exc
        if not texto:
            return "log vazio (o script nao chegou a escrever nada)"
        return texto[-limite:].replace("\n", " | ")

    # Quantos logs de rodada guardar. Servem para o operador entender depois o
    # que aconteceu; guardar todos encheria /tmp num host que roda cenario com
    # frequencia.
    CHAOS_LOGS_MANTIDOS = 10

    # [F-254] Onde ficam os logs de rodada. Em uso e o /tmp do host; e
    # atributo, e nao literal, para que os testes escrevam num diretorio
    # proprio. Ate 2026-10-09 a suite deixava no /tmp de uma VM do laboratorio
    # um "si_chaos_<ts>-<pid>.log" com o marcador de pronto, no mesmo padrao
    # de nome dos logs das rodadas: residuo de teste misturado com rodada de uso.
    CHAOS_LOG_DIR = "/tmp"

    def _limpar_logs_de_chaos_antigos(self):
        """Mantem apenas os logs de rodada mais recentes."""
        import glob
        try:
            logs = sorted(glob.glob(os.path.join(self.CHAOS_LOG_DIR,
                                                 "si_chaos_*.log")),
                          key=os.path.getmtime)
            for velho in logs[:-self.CHAOS_LOGS_MANTIDOS]:
                try:
                    os.unlink(velho)
                except OSError:
                    pass
        except Exception as exc:
            self.logger.debug("[CMD] Could not rotate chaos logs: %s", exc)

    def _esperar_chaos_pronto(self, log_path, timeout, processo=None):
        """
        Espera o chaos_maker imprimir o marcador de pronto, com teto de tempo.

        Le o arquivo de log em vez de consumir o stdout do processo, para nao
        arriscar um SIGPIPE que interromperia o cenario.

        PARAMETER processo: o Popen do chaos, quando disponivel. Serve para
                  DESISTIR CEDO: um script que morre no primeiro segundo (erro
                  de sintaxe, dependencia ausente, permissao) nunca vai imprimir
                  o marcador, e esperar o timeout inteiro por ele apenas atrasa
                  a ma noticia. Ainda assim o log e relido depois que o processo
                  morre, porque um cenario pode montar tudo, imprimir o marcador
                  e so entao terminar: sem essa releitura, uma rodada boa e curta
                  seria declarada falha.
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
        """Se o marcador de cenario pronto ja apareceu no log da rodada."""
        try:
            with open(log_path, "r", errors="replace") as fh:
                return self.CHAOS_READY_MARK in fh.read()
        except OSError:
            return False

    def collect_and_store(self, engine, cycle_id, escalada=None):
        """
        Performs a single capture cycle using the existing engine instance.

        PARAMETER escalada: dados da escalada (Escalada.iniciar) quando a
                  captura foi disparada por gatilho; a duracao e a dela.
        """
        escalada = escalada or getattr(self, "_escalada_em_curso", None)
        duracao = int(escalada["duracao"]) if escalada else self.capture_duration
        if cycle_id == "chaos":
            duracao = self._duracao_da_captura_do_cenario()      # [C-152]
        self.logger.info(f"[CYCLE #{cycle_id}] Starting Capture Phase ({duracao}s)...")

        # A. Cada captura precisa descrever a janela dela, e nao a soma de tudo
        # que ja passou pelo agente. O motor e reaproveitado entre ciclos para
        # evitar recompilar os probes, mas a arvore que ele carrega tem que
        # comecar limpa: sem isso o laudo lista processos ha muito encerrados e a
        # comparacao entre capturas nunca acusa desaparecimento.
        engine.tree.reset()

        # B. Start eBPF Polling
        engine.start()

        # Wait for capture duration (responsive sleep). [AUD-076] O stop vem no
        # finally: uma excecao na espera deixava a janela aberta, com o nivel 2
        # no kernel ate a captura seguinte.
        try:
            elapsed = 0
            while elapsed < duracao:
                if self.shutdown_event.is_set():
                    break
                time.sleep(1)
                elapsed += 1
        finally:
            # B. Stop eBPF Polling
            engine.stop()

        if self.shutdown_event.is_set():
            return

        # C. Retrieve Data
        # Finaliza a agregacao da arvore (tags, scores).
        engine.tree.aggregate_stats()

        # Modelo unico de captura: mesmo shape do snapshot e do live, com os
        # processos no topo em 'processes', para o renderizador reidratar sem
        # precisar conhecer formatos diferentes por modo.
        full_data = collect_full_inventory()
        full_data['processes'] = engine.tree.to_json()
        full_data['capture_duration'] = duracao
        # [C-067, C-069] Pacotes instalados e os que estao em uso, para o
        # servidor montar o SBOM e cruzar com vulnerabilidades. Falha fica
        # registrada no bloco; nunca derruba a captura.
        try:
            full_data['packages'] = collect_packages(self.config)
        except Exception as exc:
            full_data['packages'] = {"enabled": True, "error": str(exc)}
        # [F-241, C-155] O que as sondas viram desde a captura anterior, fora
        # da janela, e quantos eventos o kernel descartou (C-026).
        if hasattr(engine, "recolher_vigilancia"):
            bloco = engine.recolher_vigilancia()
            full_data['eventos_perdidos'] = bloco.pop("eventos_perdidos", 0)
            full_data['eventos_entre_capturas'] = bloco
        # Registros do journald e do auditd desde a captura anterior (teto em
        # forensics.host_logs.max_lookback), para a linha do tempo do servidor.
        # Falha fica no bloco; nunca derruba a captura.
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
        # O TIPO da captura vem do motivo que a disparou, que o chamador ja
        # informa em cycle_id. Fica DENTRO do payload (para o laudo poder dize-lo)
        # e tambem em coluna propria, em claro, porque a limpeza precisa
        # distinguir o descartavel do probatorio sem abrir a captura.
        # Uma captura feita logo apos plantar o cenario nasce marcada como tal:
        # ela mede a ferramenta, nao o host em uso, e misturar as duas na mesma
        # serie historica distorce a comparacao entre capturas.
        # [C-154] Tambem pela OBSERVACAO: uma captura do ciclo normal feita com o
        # cenario vivo mede a ferramenta tanto quanto a captura do comando. A
        # origem fica registrada como informacao, nunca como condicao.
        observado = cenario_observado(full_data.get('processes'))
        tipo = (CAPTURE_CHAOS if cycle_id == "chaos" or observado
                else CAPTURE_ESCALATION if escalada else CAPTURE_FULL)
        full_data['capture_type'] = tipo
        full_data['scenario_observed'] = observado
        # [C-153] Janela do cenario vista pelo agente entre capturas, e a
        # origem quando conhecida (informacao, nunca condicao: D-034).
        janela = self._janela_do_cenario(observado)
        if janela:
            janela["origem"] = "comando do painel" if cycle_id == "chaos" else "observado no host"
            full_data['scenario_window'] = janela

        # Achados estaticos (persistencia), mesmo conjunto dos demais modos.
        desfecho = []
        # Sondas que nao carregaram tornam a captura sem eventos de kernel; isso
        # tem de aparecer junto dos demais desfechos, e nao so no console.
        falha_bpf = getattr(engine, "falha_bpf", None)
        # [AUD-115] Leitura que parou no meio tambem e falha da coleta eBPF.
        falha_leitura = getattr(engine, "falha_leitura", None)
        motivo_bpf = falha_bpf or (falha_leitura and "leitura das sondas parou: %s"
                                   % falha_leitura)
        desfecho.append({"coletor": "eBPF probes",
                         "situacao": "falhou" if motivo_bpf else "concluido",
                         **({"motivo": motivo_bpf} if motivo_bpf else {})})
        # [D-051, F-454] Qual motor fez a captura, por que, e a comparacao.
        motor = getattr(engine, "motor_info", None)
        if isinstance(motor, dict):
            full_data['probe_engine'] = dict(motor)
        comparacao = getattr(engine, "comparacao", None)
        if comparacao:
            full_data['probe_engine_comparison'] = comparacao
        deteccao = {}
        findings = collect_findings(full_data['processes'], self.config,
                                    desfecho=desfecho, deteccao=deteccao)
        full_data['collector_outcome'] = desfecho
        # [C-122] Versao do conjunto de mecanismos de deteccao e de cada modulo:
        # quem reproduzir a analise sabe qual motor E quais mecanismos a fizeram.
        full_data['detections'] = deteccao
        # Captura de cenario leva o que a afericao precisa (F-361): a lista de
        # processos do host NESTE instante (verdade de referencia do que o
        # cenario gerou) e o resumo do log da rodada (modulos pulados e com
        # erro). Sem isso a tela nao separa "nao gerado" de "nao detectado".
        if cycle_id == "chaos" and getattr(self, "_rodada_chaos", None):
            full_data['chaos_check'] = self._dados_da_afericao()
            self._rodada_chaos = None
        # [C-060, C-066] Avaliacao de conformidade pedida pelo painel: o
        # resultado vai na captura, cruzado com o que esta captura observou.
        bloco_scap = getattr(self, "_resultado_scap", None) if cycle_id == "scap" else None
        if bloco_scap:
            from src.core import scap
            bloco_scap["cruzamentos"] = scap.cruzar_com_execucao(
                bloco_scap, full_data['processes'])
            full_data['scap'] = bloco_scap
            findings.extend(scap.achados(bloco_scap))
            desfecho.append({"coletor": "OpenSCAP",
                             "situacao": ("concluido" if bloco_scap.get("situacao") ==
                                          "concluido" else "falhou"),
                             # [F-480] Molde e partes do motivo vao junto.
                             **dict((k, bloco_scap[k]) for k in (
                                 "motivo", "motivo_molde", "motivo_partes")
                                 if bloco_scap.get(k))})
        serialized = [f.to_dict() for f in findings]
        # Liga o achado estatico ao runtime, como no modo snapshot: sem isso a
        # captura do agente nunca oferece o atalho do achado para o processo
        # que esta executando o caminho denunciado.
        correlate_findings_with_processes(serialized, full_data['processes'])
        full_data['findings'] = serialized
        full_data['findings_summary'] = summarize_by_severity(findings)
        self._reescalar(full_data, serialized, escalada)

        # D. Metricas quentes (mesmo helper compartilhado do snapshot).
        metrics = summarize_metrics(full_data['processes'])

        # E. Encrypt
        self.logger.debug(f"[CYCLE #{cycle_id}] Encrypting payload...")
        encrypted_bundle = encrypt_data(full_data, self.pub_key)

        # F. Persist (DatabaseManager): atualiza status do agente para ONLINE e
        # insere o snapshot com as colunas quentes.
        # Mesma cadeia de custodia da coleta pontual: uma captura automatica
        # em uso precisa ser tao defensavel quanto uma feita a mao.
        custody = build_for_capture(self.db, self.config, full_data)

        # O TIPO da captura vem do motivo que a disparou, que o chamador ja
        # informa em cycle_id. Gravar isso e o que separa, mais tarde, o que a
        # limpeza automatica pode descartar do que e evidencia. Uma captura feita
        # logo apos plantar o cenario nasce marcada como tal: ela mede a
        # ferramenta, nao o host em uso, e misturar as duas na mesma serie
        # historica distorce qualquer comparacao entre capturas.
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
