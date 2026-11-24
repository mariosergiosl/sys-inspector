# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/core/engine.py
# USAGE: python3 -m src.core.engine [OPTIONS]
# DESCRIPTION: Core collector engine for Sys-Inspector.
#              Handles eBPF lifecycle, event processing (Exec, I/O, Net, Drops),
#              and data aggregation.
#
#              UPDATED v0.70.04:
#              - ARCH: Implements Non-Blocking Threading (start/stop) for Manager.
#              - LOGIC: PRESERVED 100% of v0.61 event handling (E, O, N, R, W, D).
#              - COMPAT: Fixed load_probe_source() call.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
# import sys
import time
import socket
import struct
import traceback
import threading
import ctypes
import itertools
from bcc import BPF

# Internal Modules
from src.utils.config_loader import load_config
from src.probes.loader import load_probe_source
from src.core.vigilancia import (Vigilancia, registro_do_evento, modo_da_config,
                                 MODO_CAPTURA, MODO_CONTINUO, NIVEL_NADA,
                                 NIVEL_TUDO, NIVEL_FORA_DA_JANELA, REGRAS,
                                 TIPOS_SEGURANCA, TIPOS_REGISTRO_CONTINUO)
from src.core.eventfmt import (junta_argumentos, pasta_e_nome, descreve_mknod,
                               descreve_truncate, MAX_NOMES_POR_PROCESSO,
                               TAMANHO_DO_ARGUMENTO)
from src.core.eventfmt import (formata_conexao, formata_escuta,
                               decodifica_saida, nome_dns, nome_sni)
from src.collectors.process_tree import ProcessTree, unsafe_path_in_cmdline
# from src.collectors.system_inventory import collect_full_inventory


class SysInspectorEngine:
    """
    The central controller for the Sys-Inspector agent.
    Manages the lifecycle of BPF probes and data collection loops.
    """

    def __init__(self, config_or_path="/etc/sys-inspector/config.yaml"):
        # Check if config is already a dictionary (from main.py)
        if isinstance(config_or_path, dict):
            self.config = config_or_path
        else:
            # Fallback for local development environment
            if not os.path.exists(config_or_path) and os.path.exists("conf/config.yaml"):
                config_or_path = "conf/config.yaml"
            self.config = load_config(config_or_path)

        # Engine Components
        self.tree = ProcessTree()  # Engine owns the tree
        # O buffer de perf e aberto uma unica vez por processo; ver _poll_loop.
        self._perf_buffer_aberto = False
        self.bpf = None
        # Motivo da falha ao carregar as sondas, ou None. Ate 2026-11-23 a falha
        # so ia para o console e a captura seguia sem eventos, indistinguivel de
        # um host quieto; o agente passa a registrar no desfecho dos coletores.
        self.falha_bpf = None
        # [F-241] Modo das sondas entre capturas (src/core/vigilancia.py) e o
        # que elas registram fora da janela. em_janela separa o que vai para a
        # arvore da captura do que vira registro duravel.
        self.modo = modo_da_config(self.config)
        self.vigilancia = Vigilancia()
        self.ao_gatilho = None
        self.em_janela = False
        self._poll_ativo = False
        self.poll_thread = None
        self.nivel = None
        # [C-026] Eventos que o kernel descartou por buffer cheio, contados
        # pelo aviso do BCC; vao para a captura seguinte.
        self.eventos_perdidos = 0
        # [C-168] Argumentos do execve que chegaram pelo canal proprio antes
        # do evento principal (canais diferentes nao garantem ordem).
        self._args_pendentes = {}
        # Inicio da janela em andamento, para a CPU ser calculada sobre a duracao
        # medida (era 30 s fixos, com capture_duration de 15 por padrao).
        self._inicio_janela = None
        self.clk_tck = os.sysconf(os.sysconf_names['SC_CLK_TCK'])

        # [v0.70] Threading Control
        self.running = False
        self.poll_thread = None
        self.lock = threading.Lock()

    def _init_bpf(self):
        """Compiles and loads the eBPF programs into the Kernel."""
        if self.bpf: return  # Already initialized

        print("[*] Compiling eBPF probes...")
        try:
            # Dentro do try (AUD-055): o carregador levanta quando o .c falta ou
            # o marcador do PID nao e encontrado, e isso tem de virar falha
            # registrada, nao excecao que derruba o start().
            source_code = load_probe_source("base_trace.c")
            self.bpf = BPF(text=source_code)

            # Attach Probes (Syscalls)
            self.bpf.attach_kprobe(event=self.bpf.get_syscall_fnname("execve"), fn_name="syscall__execve")
            self.bpf.attach_kprobe(event=self.bpf.get_syscall_fnname("openat"), fn_name="syscall__openat")

            # Attach Probes (Network Connection Tracking)
            self.bpf.attach_kprobe(event="tcp_v4_connect", fn_name="si_kp_tcp_v4_connect")
            # IPv6 e OPCIONAL de proposito: um kernel sem a funcao (IPv6 compilado
            # fora) faria o attach levantar e derrubaria TODAS as sondas junto,
            # trocando um ponto cego por uma cegueira total. Falha aqui vira
            # capacidade ausente, registrada, nunca silencio.
            self._probes_opcionais = {}
            self._attach_opcional("tcp_v6_connect", "si_kp_tcp_v6_connect",
                                  "conexao IPv6")

            # Credencial, modulo de kernel e escuta. Todas opcionais pelo mesmo
            # motivo: um simbolo ausente num kernel especifico nao pode derrubar
            # as demais sondas junto, e a ausencia precisa ficar REGISTRADA, nao
            # virar silencio indistinguivel de "nada aconteceu".
            self._attach_opcional("commit_creds", "si_kp_commit_creds",
                                  "mudanca de credencial")
            for chamada, funcao, desc in (
                    ("init_module", "syscall__init_module",
                     "carga de modulo de kernel"),
                    ("finit_module", "syscall__finit_module",
                     "carga de modulo por descritor"),
                    ("bind", "syscall__bind", "socket passando a escutar"),
                    ("ptrace", "syscall__ptrace",
                     "leitura/injecao em processo alheio"),
                    ("process_vm_readv", "syscall__process_vm_readv",
                     "leitura de memoria alheia"),
                    ("memfd_create", "syscall__memfd_create",
                     "arquivo so em memoria (fileless)"),
                    ("mprotect", "syscall__mprotect",
                     "memoria virando executavel"),
                    ("bpf", "syscall__bpf", "uso de eBPF por terceiros"),
                    ("setns", "syscall__setns", "entrada em namespace alheio"),
                    ("unshare", "syscall__unshare", "criacao de namespace"),
                    ("kexec_load", "syscall__kexec_load", "troca de kernel"),
                    # [C-023] Completam setns/unshare na fuga de conteiner: o
                    # processo troca de namespace (ja coberto) e ENTAO monta o
                    # sistema de arquivos do host, ou troca a propria raiz.
                    ("mount", "syscall__mount",
                     "montagem de sistema de arquivos"),
                    ("pivot_root", "syscall__pivot_root",
                     "troca da raiz do sistema de arquivos"),
                    # [C-170] Antiforense de arquivo.
                    ("utimensat", "syscall__utimensat", "data de arquivo alterada"),
                    ("truncate", "syscall__truncate", "arquivo zerado ou cortado"),
                    ("ftruncate", "syscall__ftruncate",
                     "arquivo zerado ou cortado por descritor"),
                    ("mknodat", "syscall__mknodat", "arquivo especial criado"),
                    ("mknod", "syscall__mknod", "arquivo especial criado")):
                self._attach_opcional(self.bpf.get_syscall_fnname(chamada),
                                      funcao, desc)

            # Sondas de funcao interna do kernel (sem prefixo de syscall).
            for evento, funcao, desc in (
                    ("vfs_unlink", "si_kp_vfs_unlink", "arquivo apagado"),
                    ("vfs_rename", "si_kp_vfs_rename", "arquivo renomeado"),
                    ("udp_sendmsg", "si_kp_udp_sendmsg",
                     "consulta DNS (nome do destino)"),
                    # [C-022] SNI: o nome dito PELA conexao TLS, que cobre o
                    # caso em que nao houve consulta DNS nenhuma (cache, IP
                    # fixo, DoH).
                    ("tcp_sendmsg", "si_kp_tcp_sendmsg",
                     "SNI do ClientHello TLS (nome do destino)")):
                self._attach_opcional(evento, funcao, desc)

            # Conexao aceita: e kretprobe, o socket so existe no retorno.
            try:
                self.bpf.attach_kretprobe(event="inet_csk_accept",
                                          fn_name="si_kr_inet_csk_accept")
                self._probes_opcionais["inet_csk_accept"] = True
                print("[+] eBPF: inet_csk_accept (conexao aceita) anexada.")
            except Exception as exc:
                self._probes_opcionais["inet_csk_accept"] = False
                print("[!] eBPF: inet_csk_accept INDISPONIVEL: %s" % exc)

            # Fim de processo e tracepoint, nao kprobe: o BCC anexa sozinho pelo
            # nome da funcao, entao nao entra na lista de attach explicito.

            # Attach Probes (Disk I/O Latency)
            self.bpf.attach_kprobe(event="vfs_read", fn_name="si_kp_vfs_read")
            self.bpf.attach_kretprobe(event="vfs_read", fn_name="si_kr_vfs_read")

            self.bpf.attach_kprobe(event="vfs_write", fn_name="si_kp_vfs_write")
            self.bpf.attach_kretprobe(event="vfs_write", fn_name="si_kr_vfs_write")

            print("[+] eBPF Probes attached successfully.")
            # Carga que deu certo apaga a falha de uma tentativa anterior.
            self.falha_bpf = None
            # Fora da janela desde o carregamento: o nivel do modo escolhido.
            self._define_nivel(NIVEL_FORA_DA_JANELA[self.modo])
        except Exception as e:
            print(f"[ERROR] Failed to load eBPF: {e}")
            traceback.print_exc()
            # Don't exit here, allow Manager to handle it
            self.falha_bpf = str(e)[:200]
            # Objeto parcial nao fica: com self.bpf preenchido o proximo ciclo
            # nao tentaria de novo e a thread de leitura rodaria sobre ele.
            if self.bpf is not None:
                try:
                    self.bpf.cleanup()
                except Exception:
                    pass
            self.bpf = None

    def _define_nivel(self, nivel):
        """[F-241] Ajusta o mapa si_nivel do kernel (0 nada, 1 seguranca, 2 tudo)."""
        if self.bpf is None:
            return
        try:
            tabela = self.bpf["si_nivel"]
            tabela[tabela.Key(0)] = tabela.Leaf(int(nivel))
            self.nivel = int(nivel)
        except Exception as exc:
            print("[!] eBPF: falha ao ajustar o nivel das sondas: %s" % exc)

    @staticmethod
    def _filename_bruto(event):
        """Os 256 bytes do filename, sem o corte no primeiro zero do ctypes."""
        try:
            deslocamento = type(event).filename.offset
            return ctypes.string_at(ctypes.addressof(event) + deslocamento, 256)
        except Exception:
            return bytes(event.filename or b"")

    def _texto_do_evento(self, event, ev_type, filename):
        """Alvo legivel dos eventos novos (F-202, C-170); os demais, o filename."""
        if ev_type == 'U':
            return pasta_e_nome(self._filename_bruto(event))
        if ev_type == 'J':
            fd = int(event.prio) if not filename else None
            return descreve_truncate(filename, int(getattr(event, "valor", 0)), fd)
        if ev_type == 'V':
            return descreve_mknod(filename, int(getattr(event, "valor", 0)))
        if ev_type == 'H':
            return filename or "descritor %d" % int(event.prio)
        return filename

    def _handle_args_event(self, cpu, data, size):
        """[C-168] argv[1..4] de um execve: vai para o processo ou o registro."""
        try:
            ev = self.bpf["args_events"].event(data)
            bruto = ctypes.string_at(ctypes.addressof(ev) + type(ev).args.offset,
                                     4 * TAMANHO_DO_ARGUMENTO)
            texto = junta_argumentos([bruto[i:i + TAMANHO_DO_ARGUMENTO] for i in
                                      range(0, 4 * TAMANHO_DO_ARGUMENTO,
                                            TAMANHO_DO_ARGUMENTO)], int(ev.mais))
            if not texto:
                return
            pid = int(ev.pid)
            with self.lock:
                if self.em_janela:
                    # So depois do evento principal do execve: antes dele, o
                    # no pode ainda ter o nome do processo pai (medido na .161:
                    # o touch saia como "python3 -d 2020-01-01 ...").
                    no = self.tree.nodes.get(pid)
                    caminho = getattr(no, "_exec_caminho", "") if no is not None else ""
                    if caminho and not no.exec_args:
                        no.cmd = "%s %s" % (caminho, texto)
                        no.exec_args = texto
                        # [AUD-077] Com os argumentos, as heuristicas da linha
                        # de comando valem de novo (curl, nc, /tmp no argumento).
                        self._check_heuristics(no)
                        return
                else:
                    for reg in itertools.islice(reversed(self.vigilancia._registros), 50):
                        if reg.get("pid") == pid and reg.get("tipo") == "E":
                            if not reg.get("args"):
                                reg["args"] = texto
                            return
                if len(self._args_pendentes) > 1024:
                    self._args_pendentes.clear()
                self._args_pendentes[pid] = texto
        except Exception as exc:
            print("[!] eBPF: falha ao tratar argumentos do execve: %s" % exc)

    def _define_janela(self, aberta):
        """Indice 1 do si_nivel: janela de captura aberta (1) ou fechada (0)."""
        if self.bpf is None:
            return
        try:
            tabela = self.bpf["si_nivel"]
            tabela[tabela.Key(1)] = tabela.Leaf(1 if aberta else 0)
        except Exception as exc:
            print("[!] eBPF: falha ao marcar a janela: %s" % exc)

    def _evento_perdido(self, quantos):
        """[C-026] Chamado pelo BCC quando um dos buffers transbordou."""
        try:
            quantos = int(quantos)
        except (TypeError, ValueError):
            quantos = 1
        # [AUD-076] Com a trava: recolher_vigilancia le e zera o contador.
        with self.lock:
            self.eventos_perdidos += quantos

    def _fora_da_janela(self, event, ev_type, filename):
        """
        [F-241, C-155] Evento observado fora da janela de captura: vira
        registro duravel, passa pelas regras de gatilho e, no modo continuo,
        o que e de alta frequencia e somado por processo.
        """
        # Filhos do proprio agente: o kernel ja os cala fora da janela; aqui
        # fica a mesma regra para o evento que chegou na virada da janela.
        if int(event.ppid) == os.getpid() or int(event.pid) == os.getpid():
            return
        comm = event.comm.decode('utf-8', 'replace')
        tipos = TIPOS_REGISTRO_CONTINUO if self.modo == MODO_CONTINUO else TIPOS_SEGURANCA
        if ev_type == 'O':
            if self.modo == MODO_CONTINUO:
                self.vigilancia.somar(event.pid, comm, 'O', arquivo=filename)
            return
        if ev_type not in tipos:
            return
        extra = {}
        if ev_type in ('U', 'H', 'J', 'V'):
            filename = self._texto_do_evento(event, ev_type, filename)
        elif ev_type == 'E':
            extra["args"] = self._args_pendentes.pop(int(event.pid), None)
        if ev_type == 'S':
            extra["uid_novo"] = int(getattr(event, "new_uid", -1))
        elif ev_type == 'P':
            extra["pid_alvo"] = int(getattr(event, "inspector_pid", 0))
        elif ev_type in ('N', 'A', 'L'):
            try:
                if ev_type == 'L':
                    filename = formata_escuta(getattr(event, "ip_ver", 0), event.daddr,
                                              getattr(event, "daddr6", b""), event.dport)
                else:
                    filename = formata_conexao(getattr(event, "ip_ver", 4), event.daddr,
                                               getattr(event, "daddr6", b""), event.dport)
            except Exception:
                filename = ""
        registro = registro_do_evento(ev_type, event.pid, event.ppid, event.uid,
                                      comm, filename, **extra)
        regra = self.vigilancia.registrar(registro)
        if regra:
            registro["gatilho"] = regra
            if self.ao_gatilho is not None:
                try:
                    self.ao_gatilho({"regra": regra, "descricao": REGRAS.get(regra, regra),
                                     "registro": registro})
                except Exception as exc:
                    print("[!] Escalada: falha ao avisar o gatilho: %s" % exc)

    def recolher_vigilancia(self):
        """Registros desde a captura anterior e os eventos perdidos; zera os dois."""
        with self.lock:
            bloco = self.vigilancia.recolher(self.modo)
            bloco["eventos_perdidos"] = self.eventos_perdidos
            self.eventos_perdidos = 0
            return bloco

    def _collect_io_counters(self):
        """[C-174] Leitura e gravacao somadas no kernel, por processo."""
        if not getattr(self, "bpf", None):
            return
        try:
            for k, v in self.bpf["io_soma"].items():
                node = self.tree.get(k.value)
                if node:
                    node.read_bytes_delta = int(v.lidos)
                    node.write_bytes_delta = int(v.gravados)
                    node.io_latency_tot = int(v.latencia_ns)
                    node.io_ops_count = int(v.operacoes)
        except Exception as exc:
            print("[!] eBPF: falha ao ler a soma de I/O: %s" % exc)

    def _zera_io(self):
        """
        Antes de abrir a janela: no modo continuo, o I/O de fora da janela vai
        para os registros somados; nos outros modos o mapa esta vazio (as
        sondas de I/O ficam caladas fora da janela). Depois zera o mapa.
        """
        if not self.bpf:
            return
        try:
            tabela = self.bpf["io_soma"]
            if self.modo == MODO_CONTINUO:
                for k, v in tabela.items():
                    self.vigilancia.somar(k.value, "", 'R', int(v.lidos))
                    self.vigilancia.somar(k.value, "", 'W', int(v.gravados))
            tabela.clear()
            # [AUD-076] Contadores de rede da janela: ate 2026-11-24 nunca eram
            # zerados e somavam desde que o agente subiu, e o mapa enchia de
            # processos ja encerrados. No continuo, o de fora vai para o somado.
            # Inicio de leitura sem retorno (thread que morreu no meio) ficava
            # para sempre na io_start; zerada aqui, a leitura em andamento na
            # abertura perde so a latencia, nao os bytes.
            self.bpf["io_start"].clear()
            for mapa, tipo in (("net_bytes_sent", "TX"), ("net_bytes_recv", "RX"),
                               ("tcp_retrans_map", None), ("tcp_drop_map", None)):
                rede = self.bpf[mapa]
                if self.modo == MODO_CONTINUO and tipo:
                    for k, v in rede.items():
                        self.vigilancia.somar(k.value, "", tipo, int(v.value))
                rede.clear()
        except Exception as exc:
            print("[!] eBPF: falha ao zerar a soma de I/O: %s" % exc)

    def cleanup(self):
        """
        [C-130] Desmonta o motor ao encerrar o agente: para a leitura, cala as
        sondas e as desanexa. Ate 2026-11-24 o encerramento se apoiava no fim
        do processo (a chamada estava comentada como "on future").
        """
        with self.lock:
            self.running = False
            self.em_janela = False
            self._poll_ativo = False
            thread = self.poll_thread
        if thread:
            thread.join(timeout=2.0)
        if self.bpf is not None:
            self._define_nivel(NIVEL_NADA)
            try:
                import atexit
                atexit.unregister(self.bpf.cleanup)
            except Exception:
                pass
            try:
                self.bpf.cleanup()
            except Exception as exc:
                print("[!] eBPF: falha ao desanexar as sondas: %s" % exc)
        self.bpf = None
        self.poll_thread = None
        self._perf_buffer_aberto = False

    def _attach_opcional(self, evento, funcao, descricao):
        """
        Anexa uma sonda cuja ausencia e aceitavel, e REGISTRA o desfecho.

        Nem todo kernel exporta todo simbolo. Anexar sem guarda faz uma unica
        funcao ausente derrubar o motor inteiro; anexar com um except mudo cria
        coisa pior, que e a ferramenta afirmar cobertura que nao tem. Uma sonda
        que nao anexou produz o mesmo sintoma de uma sonda que nunca dispara:
        nenhum evento. Sem este registro, nao ha como distinguir as duas.
        """
        try:
            self.bpf.attach_kprobe(event=evento, fn_name=funcao)
            self._probes_opcionais[evento] = True
            print("[+] eBPF: %s (%s) anexada." % (evento, descricao))
            return True
        except Exception as exc:
            self._probes_opcionais[evento] = False
            print("[!] eBPF: %s (%s) INDISPONIVEL neste kernel: %s"
                  % (evento, descricao, exc))
            return False

    def probes_opcionais(self):
        """O que anexou e o que nao, para a tela de capacidades nao supor."""
        return dict(getattr(self, "_probes_opcionais", {}))

    def _get_cpu_ticks(self, pid):
        try:
            with open(f"/proc/{pid}/stat", "r") as f:
                parts = f.read().split()
                return int(parts[13]) + int(parts[14])
        # Processo que terminou entre a listagem e a leitura e o caso COMUM, nao
        # um erro: /proc/<pid> some junto com ele. A classe fica declarada (em
        # vez de um except nu) para que um erro de OUTRA natureza aqui volte a
        # aparecer, em vez de ser lido como "processo morreu".
        except (IOError, OSError, IndexError, ValueError):
            return 0

    def _update_cpu_stats(self, duration):
        """Calculates CPU usage percentage for all nodes."""
        for pid, node in self.tree.nodes.items():
            end_ticks = self._get_cpu_ticks(pid)
            if end_ticks > 0 and node.cpu_start_ticks > 0:
                delta = end_ticks - node.cpu_start_ticks
                try:
                    node.cpu_usage_pct = (delta / float(self.clk_tck)) / duration * 100.0
                # Janela de duracao zero: a conta nao existe, e o percentual fica
                # no valor inicial. Classe declarada pelo mesmo motivo acima.
                except ZeroDivisionError:
                    pass

    def _check_heuristics(self, node):
        """
        Applies static anomaly detection rules.

        Idempotente desde 2026-11-24 (AUD-077): pode ser rechamada quando os
        argumentos do execve chegam depois, e cada marca soma o peso uma vez.
        """
        ja_tinha = set(node.context_tags)
        score = 0
        # Inspeciona a linha inteira: o payload pode estar num argumento,
        # executado por um interpretador legitimo.
        if unsafe_path_in_cmdline(node.cmd):
            if "UNSAFE" not in ja_tinha: score += 10
            if "UNSAFE" not in node.context_tags: node.context_tags.append("UNSAFE")

        if "(deleted)" in node.cmd:
            if "DELETED" not in ja_tinha: score += 5
            if "DELETED" not in node.context_tags: node.context_tags.append("DELETED")

        if any(x in node.cmd for x in ["nc ", "ncat", "socat", "curl ", "wget ", "nmap "]):
            if "NET_TOOL" not in ja_tinha: score += 5
            if "NET_TOOL" not in node.context_tags: node.context_tags.append("NET_TOOL")

        node.anomaly_score += score

    def _handle_bpf_event(self, cpu, data, size):
        """
        Callback for eBPF perf buffer events (User Space processing).

        Sob o mesmo lock dos canais DNS e SNI: ate 2026-11-23 este callback
        alterava a arvore sem lock, ao mesmo tempo que eles (AUD-029).
        """
        with self.lock:
            return self._trata_evento_bpf(cpu, data, size)

    def _trata_evento_bpf(self, cpu, data, size):
        """Processa um evento do canal principal (chamado com o lock)."""
        event = self.bpf["events"].event(data)
        pid = event.pid

        if not self.em_janela:
            # [F-241] Fora da janela a arvore nao e tocada: a proxima captura
            # comeca de arvore limpa, e o evento vira registro duravel.
            self._fora_da_janela(event, event.type_id.decode('utf-8', 'replace'),
                                 event.filename.decode('utf-8', 'replace'))
            return

        # Pass loginuid to process tree
        node = self.tree.add_or_update(
            pid,
            event.ppid,
            event.comm.decode('utf-8', 'replace'),
            event.uid,
            event.prio,
            event.loginuid
        )

        if node is None: return

        node.rss = max(node.rss, event.mem_peak_rss)

        ev_type = event.type_id.decode('utf-8', 'replace')
        filename = event.filename.decode('utf-8', 'replace')

        if ev_type == 'E':  # Execve
            node.cmd = filename
            node._exec_caminho = filename
            node.exec_args = ""
            pendente = self._args_pendentes.pop(pid, None)
            if pendente:
                node.cmd = "%s %s" % (filename, pendente)
                node.exec_args = pendente
            node.is_new = True
            node.update_static_info()
            self._check_heuristics(node)

        elif ev_type == 'O':  # OpenAt
            if not filename.startswith(("/proc", "/sys", "/dev", "/run")):
                node.open_files.add(filename)

        elif ev_type == 'N':  # Network Connect
            # [FIX] Era "except: pass": foi ESTE bloco que engoliu por meses
            # o AttributeError de node.connections ser set() em vez de lista
            # (corrigido em process_tree.py). Um except mudo aqui de novo
            # descartaria em silencio qualquer falha futura de formatacao,
            # deixando a lista de conexoes vazia sem nenhum rastro -- a
            # mesma classe de perda silenciosa, so que escondida atras da
            # PROXIMA mudanca. Print (nao logging: o resto do arquivo usa
            # print para diagnostico, ver _attach_opcional) mantem o rastro
            # visivel sem propor um mecanismo novo so para este ponto.
            try:
                conn_str = formata_conexao(
                    getattr(event, "ip_ver", 4), event.daddr,
                    getattr(event, "daddr6", b""), event.dport)
                if conn_str not in node.connections:  # Avoid duplicates
                    node.connections.append(conn_str)  # v0.70 uses List for JSON compat
            except Exception as exc:
                print("[!] eBPF: falha ao registrar conexao do PID %s: %s"
                      % (pid, exc))

        elif ev_type == 'X':  # Fim de processo
            # Guardado no proprio no: o diff entre capturas passa a ter o
            # instante real do fim, em vez de deduzir "sumiu" por ausencia.
            node.exited = True
            node.exit_code = decodifica_saida(getattr(event, "exit_code", 0))

        elif ev_type == 'S':  # Mudanca de credencial (commit_creds)
            # COLETA apenas. O julgamento de escalada precisa do loginuid e da
            # arvore de ancestrais para nao acusar todo sudo legitimo, e isso e
            # trabalho da regra, com o processo ja montado.
            try:
                anterior = int(event.uid)
                novo = int(event.new_uid)
                if anterior != novo:
                    marca = "%d->%d" % (anterior, novo)
                    if marca not in node.cred_changes:
                        node.cred_changes.append(marca)
                        node.loginuid_at_change = int(event.loginuid)
            except Exception as exc:
                print("[!] eBPF: falha ao registrar troca de credencial do "
                      "PID %s: %s" % (pid, exc))

        elif ev_type == 'M':  # Carga de modulo de kernel
            node.kernel_module_loads += 1
            if filename and filename not in node.module_args:
                node.module_args.append(filename)

        elif ev_type == 'L':  # bind(): socket passando a escutar
            try:
                escuta = formata_escuta(
                    getattr(event, "ip_ver", 0), event.daddr,
                    getattr(event, "daddr6", b""), event.dport)
                if escuta not in node.listening:
                    node.listening.append(escuta)
            except Exception as exc:
                print("[!] eBPF: falha ao registrar escuta do PID %s: %s"
                      % (pid, exc))

        elif ev_type == 'A':  # Conexao ACEITA (alguem entrou)
            try:
                from src.core.eventfmt import formata_aceita
                marca = formata_aceita(getattr(event, "ip_ver", 4),
                                       event.daddr, event.daddr6, event.sport)
                if marca not in node.accepted:
                    node.accepted.append(marca)
            except Exception as exc:
                print("[!] eBPF: falha ao registrar conexao aceita do "
                      "PID %s: %s" % (pid, exc))

        elif ev_type == 'P':  # ptrace / process_vm_readv
            alvo_pid = int(event.inspector_pid)
            via = "process_vm_readv" if int(event.prio) < 0 else "ptrace"
            marca = "%s -> pid %d" % (via, alvo_pid)
            if marca not in node.mem_access:
                node.mem_access.append(marca)

        elif ev_type == 'G':  # memfd_create (fileless)
            node.memfd_created += 1
            if filename and filename not in node.memfd_names:
                node.memfd_names.append(filename)

        elif ev_type == 'Z':  # memoria virando executavel
            node.exec_mem_grants += 1

        elif ev_type == 'B':  # uso de bpf() por terceiros
            node.bpf_calls += 1

        elif ev_type == 'U':  # apagou / renomeou (anti-forense)
            # [F-202] pasta/nome do arquivo, alem da contagem.
            alvo = self._texto_do_evento(event, ev_type, filename)
            if int(event.prio) == 1:
                node.files_renamed += 1
                lista = node.renamed_names
            else:
                node.files_deleted += 1
                lista = node.deleted_names
            if alvo and alvo not in lista and len(lista) < MAX_NOMES_POR_PROCESSO:
                lista.append(alvo)

        elif ev_type in ('H', 'J', 'V'):  # [C-170] antiforense de arquivo
            alvo = self._texto_do_evento(event, ev_type, filename)
            lista = {'H': node.time_changes, 'J': node.truncations,
                     'V': node.special_files}[ev_type]
            if alvo and alvo not in lista and len(lista) < MAX_NOMES_POR_PROCESSO:
                lista.append(alvo)

        elif ev_type == 'C':  # namespace (fuga de conteiner)
            node.ns_changes += 1

        elif ev_type == 'T':  # mount / pivot_root (C-023)
            # COLETA apenas, como no caso da credencial: montar e trocar raiz
            # sao operacoes legitimas de rotina (systemd, autofs, runtime de
            # conteiner). O que separa rotina de fuga e o CONTEXTO -- o processo
            # ja ter mudado de namespace, estar dentro de um conteiner, ou o
            # destino ser a raiz do host -- e isso e trabalho da regra, com a
            # arvore ja montada.
            alvo = filename or "(destino ilegivel)"
            if int(event.prio) == 1:
                if alvo not in node.pivot_roots:
                    node.pivot_roots.append(alvo)
            else:
                # As flags dizem MUITO sobre a intencao: MS_BIND (0x1000) e a
                # forma corrente de trazer um caminho do host para dentro de um
                # conteiner, e e o que uma montagem de rotina raramente usa.
                # [F-211] As flags vem no campo valor; prio separa mount (0)
                # de pivot_root (1), como comentado no base_trace.c.
                marca = "%s (flags 0x%x)" % (alvo, int(getattr(event, "valor", 0)))
                if marca not in node.mount_ops:
                    node.mount_ops.append(marca)

        elif ev_type == 'K':  # kexec_load
            node.kexec_calls += 1

        elif ev_type == 'R':  # Read
            node.read_bytes_delta += event.io_bytes
            if event.io_latency_ns > 0:
                node.io_latency_tot += event.io_latency_ns
                node.io_ops_count += 1

        elif ev_type == 'W':  # Write
            node.write_bytes_delta += event.io_bytes
            if event.io_latency_ns > 0:
                node.io_latency_tot += event.io_latency_ns
                node.io_ops_count += 1

        elif ev_type == 'D':  # Packet Drop
            try:
                src = socket.inet_ntop(socket.AF_INET, struct.pack("I", event.saddr))
                dst = socket.inet_ntop(socket.AF_INET, struct.pack("I", event.daddr))
                proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
                proto_name = proto_map.get(event.proto, f"IP({event.proto})")
                sport = socket.ntohs(event.sport)
                dport = socket.ntohs(event.dport)

                drop_msg = f"DROP: {src}:{sport} -> {dst}:{dport} ({proto_name})"

                if hasattr(node, 'network_drops_details'):
                    node.network_drops_details.append(drop_msg)

                node.tcp_drops += 1
                node.anomaly_score += 5
                if "NET ERR" not in node.context_tags: node.context_tags.append("NET ERR")

            except Exception as exc:
                print("[!] eBPF: falha ao registrar descarte do PID %s: %s"
                      % (pid, exc))

    def _collect_network_counters(self):
        """Reads BPF Maps for high-volume metrics."""
        if not self.bpf: return

        def get_map_val(bpf_map):
            for k, v in bpf_map.items():
                pid = k.value
                val = v.value
                node = self.tree.get(pid)
                if node: yield node, val

        for node, val in get_map_val(self.bpf["net_bytes_sent"]): node.net_tx_bytes = val
        for node, val in get_map_val(self.bpf["net_bytes_recv"]): node.net_rx_bytes = val
        for node, val in get_map_val(self.bpf["tcp_retrans_map"]):
            node.tcp_retrans = val
            if val > 0:
                node.anomaly_score += 2
                if "NET ERR" not in node.context_tags: node.context_tags.append("NET ERR")
        for node, val in get_map_val(self.bpf["tcp_drop_map"]):
            node.tcp_drops = max(node.tcp_drops, val)
            if val > 0:
                node.anomaly_score += 5
                if "NET ERR" not in node.context_tags: node.context_tags.append("NET ERR")

    # --------------------------------------------------------------------------
    # [v0.70] NEW THREADING MODEL (Non-Blocking)
    # --------------------------------------------------------------------------

    def _handle_dns_event(self, cpu, data, size):
        """
        Consulta DNS: o kernel entregou bytes crus, o nome sai aqui.

        O parse fica no espaco de usuario de proposito (D-030): decodificar
        rotulos DNS dentro do verificador do eBPF e caro e limitado, e aqui um
        datagrama truncado apenas devolve None em vez de virar problema no kernel.
        """
        try:
            evento = self.bpf["dns_events"].event(data)
            nome = nome_dns(evento.payload, evento.payload_len)
            if not nome:
                return
            with self.lock:
                # [AUD-074] Fora da janela a arvore nao e tocada (o agente a
                # zera e serializa sem a trava): vira registro, no modo continuo.
                if not self.em_janela:
                    self._registro_de_nome('Q', evento, nome)
                    return
                no = self.tree.nodes.get(evento.pid)
                if no is not None and nome not in no.dns_queries:
                    no.dns_queries.append(nome)
        except Exception as exc:
            # Um datagrama estranho nao pode interromper o laco de coleta, mas
            # tambem nao pode sumir sem rastro: era exatamente assim que esta
            # sonda ficava "anexada e entregando zero" sem ninguem perceber.
            print("[!] eBPF: falha ao tratar evento DNS: %s" % exc)

    def _handle_tls_event(self, cpu, data, size):
        """
        ClientHello TLS: o kernel entregou bytes crus, o nome (SNI) sai aqui.

        Mesma divisao de trabalho do DNS (D-030). Um ClientHello cortado, ou um
        envio na porta 443 que nao e TLS, apenas devolve None: nao e erro, e a
        resposta "isto nao carrega nome".
        """
        try:
            evento = self.bpf["tls_events"].event(data)
            nome = nome_sni(evento.payload, evento.payload_len)
            if not nome:
                return
            with self.lock:
                if not self.em_janela:
                    self._registro_de_nome('Y', evento, nome)
                    return
                no = self.tree.nodes.get(evento.pid)
                if no is not None and nome not in no.tls_sni:
                    no.tls_sni.append(nome)
        except Exception as exc:
            print("[!] eBPF: falha ao tratar evento TLS/SNI: %s" % exc)

    def _registro_de_nome(self, tipo, evento, nome):
        """DNS ('Q') ou SNI ('Y') fora da janela: registro, no modo continuo."""
        if self.modo != MODO_CONTINUO or int(evento.pid) == os.getpid():
            return
        comm = bytes(bytearray(evento.comm)).split(b"\0", 1)[0].decode("utf-8", "replace")
        self.vigilancia.registrar(registro_do_evento(tipo, evento.pid, 0, 0, comm, nome))

    def _poll_loop(self):
        """Background thread loop to drain perf buffers."""
        print("[DEBUG] BPF Polling Thread Started.")
        try:
            # Abre o buffer de perf UMA VEZ na vida do processo, e nao a cada
            # ciclo.
            #
            # O comentario original dizia "only once", mas esta funcao roda em
            # uma thread NOVA a cada captura, de modo que a chamada se repetia a
            # cada ciclo. O BCC abre um descritor por CPU em cada chamada e nao
            # fecha os anteriores, entao o agente acumulava 4 descritores por
            # ciclo ate esgotar o limite do processo.
            #
            # O efeito observado em campo e o pior possivel: por volta do ciclo
            # 285, cerca de duas horas, o agente passou a nao conseguir mais
            # abrir a chave nem o banco, e as capturas deixaram de ser gravadas
            # SEM que ele parasse. Continuava aparentando funcionar enquanto nao
            # produzia mais evidencia alguma, e a frota so acusou "offline"
            # muito depois. Um agente que morre e visivel; um que emudece, nao.
            #
            # O objeto BPF sobrevive entre ciclos (_init_bpf tem guarda), entao o
            # buffer continua valido e uma unica abertura basta.
            if not self._perf_buffer_aberto:
                self.bpf["events"].open_perf_buffer(self._handle_bpf_event,
                                                    lost_cb=self._evento_perdido)
                # Canal proprio das consultas DNS. Abre em try porque a sonda e
                # opcional: num kernel onde ela nao anexou, o mapa existe mas
                # nunca recebe nada, e a falta do canal nao pode derrubar a coleta.
                try:
                    self.bpf["dns_events"].open_perf_buffer(self._handle_dns_event,
                                                            lost_cb=self._evento_perdido)
                except Exception as exc:
                    print("[!] eBPF: canal DNS indisponivel: %s" % exc)
                # Canal proprio do SNI, pelo mesmo motivo do DNS: buffer grande
                # nao cabe no evento comum, e a sonda e opcional.
                try:
                    self.bpf["tls_events"].open_perf_buffer(self._handle_tls_event,
                                                            lost_cb=self._evento_perdido)
                except Exception as exc:
                    print("[!] eBPF: canal TLS/SNI indisponivel: %s" % exc)
                # [C-168] Argumentos do execve, canal proprio.
                try:
                    self.bpf["args_events"].open_perf_buffer(self._handle_args_event,
                                                             lost_cb=self._evento_perdido)
                except Exception as exc:
                    print("[!] eBPF: canal de argumentos indisponivel: %s" % exc)
                self._perf_buffer_aberto = True

            while self._poll_ativo:
                # Poll with short timeout to check '_poll_ativo'
                self.bpf.perf_buffer_poll(timeout=200)

        except KeyboardInterrupt:
            pass
        except Exception as e:
            print(f"[ERROR] BPF Poll Loop Error: {e}")
        finally:
            print("[DEBUG] BPF Polling Thread Stopped.")

    def start(self):
        """Starts the engine in background mode."""
        with self.lock:
            if self.running: return

            # 1. Init Static Data
            self.tree.scan_proc_fs()
            for pid, node in self.tree.nodes.items():
                node.cpu_start_ticks = self._get_cpu_ticks(pid)

            # 2. Load Probes
            self._init_bpf()

            # 3. Start Thread
            print("[*] Starting BPF Engine (Threaded)...")
            self.running = True
            # Relogio monotonico: o NTP pode recuar o relogio do host durante a
            # janela e a CPU sairia negativa (AUD-055).
            self._inicio_janela = time.monotonic()
            if self.bpf is None:
                # Sem sondas carregadas nao ha buffer a drenar; a janela segue
                # com a leitura de /proc e a falha vai ao desfecho (AUD-055).
                self.poll_thread = None
                return
            # [F-241] Janela aberta: tudo sai do kernel e vai para a arvore.
            self._zera_io()
            self.em_janela = True
            self._define_janela(True)
            self._define_nivel(NIVEL_TUDO)
            # Nos modos hibrido e continuo a thread de leitura segue viva entre
            # as janelas; so nasce de novo se nao estiver rodando.
            if self.poll_thread is None or not self.poll_thread.is_alive():
                self._poll_ativo = True
                self.poll_thread = threading.Thread(target=self._poll_loop)
                self.poll_thread.daemon = True
                self.poll_thread.start()

    def stop(self):
        """
        Stops the engine and aggregates stats.

        A espera pela thread acontece FORA do lock: os callbacks dela tomam o
        mesmo lock, e com a espera dentro dele um callback parado no lock fazia o
        join esgotar os 2 s e a thread seguir viva depois do stop (AUD-029).
        """
        with self.lock:
            if not self.running: return
            print("[*] Stopping BPF Engine...")
            self.running = False
            self.em_janela = False
            thread = None
            # getattr: um motor montado sem __init__ (teste) segue o caminho
            # do modo captura, o comportamento anterior.
            bpf = getattr(self, "bpf", None)
            modo = getattr(self, "modo", MODO_CAPTURA)
            if bpf is not None:
                # [F-241] Fora da janela, o nivel do modo. So no modo captura
                # a leitura para; nos outros ela segue para os registros.
                self._define_janela(False)
                self._define_nivel(NIVEL_FORA_DA_JANELA[modo])
            if modo == MODO_CAPTURA or bpf is None:
                self._poll_ativo = False
                thread = self.poll_thread

        if thread:
            thread.join(timeout=2.0)

        with self.lock:
            duracao = (time.monotonic() - self._inicio_janela
                       if self._inicio_janela else 0.0)
            self._update_cpu_stats(duration=duracao)
            self._collect_network_counters()
            self._collect_io_counters()
            self.tree.aggregate_stats()

    # --- Legacy Wrappers (Kept for compatibility) ---
    def run_snapshot(self, duration=30, output_file=None):
        """Blocking wrapper for old behavior."""
        self.start()
        time.sleep(duration)
        self.stop()

        # Legacy Reporting logic removed (moved to SnapshotController)
