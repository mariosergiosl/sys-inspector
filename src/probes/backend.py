# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/probes/backend.py
# DESCRIPTION: Interface entre o motor (src/core/engine.py) e quem carrega as
#              sondas eBPF (C-025, D-010, D-047). O motor fala em sondas,
#              canais de eventos, mapas por processo e no nivel de observacao;
#              nunca chama o BCC direto. Dois motores cumprem o contrato: o
#              BCC (compila base_trace.c na hora, este arquivo) e o CO-RE
#              (objeto ja compilado, src/probes/backend_core.py, C-024). Quem
#              escolhe e src/probes/selecao.py (D-051).
#
#              Contrato (o que o motor usa):
#                nome                          "bcc" ou "core"
#                carregar()                    compila e anexa; levanta se falhar
#                opcionais                     {simbolo: anexou (bool)}
#                ajustar(indice, valor)        mapa si_nivel (0 nivel, 1 janela)
#                definir_filtro(pid)           o agente sai das sondas
#                abrir_canais(tratadores, ao_perder)   uma vez na vida do objeto;
#                                              tratador(evento) recebe o evento
#                                              JA decodificado (AUD-110)
#                sondar(ms)                    drena os canais, chama os tratadores
#                bytes_do_campo(ev, campo, n)  n bytes crus de um campo do evento
#                somas_de_io()                 (pid, lidos, gravados, latencia, ops)
#                por_pid(mapa)                 (pid, valor) de um mapa de contagem
#                zerar(*mapas)                 esvazia mapas
#                descarregar()                 desanexa e solta o objeto
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ctypes

from src.probes.loader import load_probe_source

# Sondas de syscall opcionais: um simbolo ausente num kernel nao pode derrubar
# as outras, e a ausencia fica registrada (opcionais), nunca em silencio.
SYSCALLS_OPCIONAIS = (
    ("init_module", "syscall__init_module", "carga de modulo de kernel"),
    ("finit_module", "syscall__finit_module", "carga de modulo por descritor"),
    ("bind", "syscall__bind", "socket passando a escutar"),
    ("ptrace", "syscall__ptrace", "leitura/injecao em processo alheio"),
    ("process_vm_readv", "syscall__process_vm_readv", "leitura de memoria alheia"),
    ("memfd_create", "syscall__memfd_create", "arquivo so em memoria (fileless)"),
    ("mprotect", "syscall__mprotect", "memoria virando executavel"),
    ("bpf", "syscall__bpf", "uso de eBPF por terceiros"),
    ("setns", "syscall__setns", "entrada em namespace alheio"),
    ("unshare", "syscall__unshare", "criacao de namespace"),
    ("kexec_load", "syscall__kexec_load", "troca de kernel"),
    # [C-023] Completam setns/unshare na fuga de conteiner: o processo troca de
    # namespace (ja coberto) e ENTAO monta o sistema de arquivos do host, ou
    # troca a propria raiz.
    ("mount", "syscall__mount", "montagem de sistema de arquivos"),
    ("pivot_root", "syscall__pivot_root", "troca da raiz do sistema de arquivos"),
    # [C-170] Antiforense de arquivo.
    ("utimensat", "syscall__utimensat", "data de arquivo alterada"),
    ("truncate", "syscall__truncate", "arquivo zerado ou cortado"),
    ("ftruncate", "syscall__ftruncate", "arquivo zerado ou cortado por descritor"),
    ("mknodat", "syscall__mknodat", "arquivo especial criado"),
    ("mknod", "syscall__mknod", "arquivo especial criado"),
    # [F-436] Sete sondas de baixa frequencia, iguais nos dois motores.
    ("execveat", "syscall__execveat", "execucao por descritor (sem arquivo)"),
    ("process_vm_writev", "syscall__process_vm_writev", "escrita em memoria alheia"),
    ("kexec_file_load", "syscall__kexec_file_load", "troca de kernel por arquivo"),
    ("chmod", "syscall__chmod", "bit setuid ou setgid ligado"),
    ("fchmodat", "syscall__fchmodat", "bit setuid ou setgid ligado"),
    ("io_uring_setup", "syscall__io_uring_setup", "io_uring criado"),
    ("userfaultfd", "syscall__userfaultfd", "userfaultfd criado"),
)

# Sondas de funcao interna do kernel (sem prefixo de syscall), opcionais.
FUNCOES_OPCIONAIS = (
    ("commit_creds", "si_kp_commit_creds", "mudanca de credencial"),
    ("vfs_unlink", "si_kp_vfs_unlink", "arquivo apagado"),
    ("vfs_rename", "si_kp_vfs_rename", "arquivo renomeado"),
    ("udp_sendmsg", "si_kp_udp_sendmsg", "consulta DNS (nome do destino)"),
    # [C-022] SNI: o nome dito PELA conexao TLS, que cobre o caso em que nao
    # houve consulta DNS nenhuma (cache, IP fixo, DoH).
    ("tcp_sendmsg", "si_kp_tcp_sendmsg", "SNI do ClientHello TLS (nome do destino)"),
)

# Canais de eventos: o principal e obrigatorio; os outros dependem de sondas
# opcionais, e a falta deles nao derruba a coleta.
CANAL_PRINCIPAL = "events"
CANAIS_OPCIONAIS = (("dns_events", "DNS"), ("tls_events", "TLS/SNI"),
                    ("args_events", "argumentos do execve"))


def bytes_do_campo(evento, campo, tamanho):
    """
    tamanho bytes crus de um campo do evento, sem o corte no primeiro zero
    que o ctypes faz ao ler um vetor de char. Serve aos dois motores.
    """
    try:
        deslocamento = getattr(type(evento), campo).offset
        return ctypes.string_at(ctypes.addressof(evento) + deslocamento, tamanho)
    except Exception:
        return bytes(getattr(evento, campo, b"") or b"")[:tamanho]


def bcc_importa():
    """O modulo bcc importado, ou levanta ImportError (so quando o BCC for usado)."""
    from bcc import BPF   # [AUD-109] Importacao so no motor BCC.
    return BPF


class BackendBcc(object):
    """Sondas compiladas na hora pelo BCC, a partir de src/probes/base_trace.c."""

    nome = "bcc"

    def __init__(self, log=print):
        self.bpf = None
        self.opcionais = {}
        self._log = log
        # Os canais (perf buffers) sao abertos UMA VEZ na vida do processo:
        # o BCC abre um descritor por CPU a cada abertura e nao fecha os
        # anteriores, e reabrir a cada ciclo esgotava os descritores do agente
        # em cerca de duas horas (ver o historico em engine._poll_loop).
        self._canais_abertos = False

    # ------------------------------------------------------------------
    # CARGA
    # ------------------------------------------------------------------
    def carregar(self):
        """
        Compila base_trace.c e anexa as sondas. Levanta a excecao da falha,
        depois de soltar o objeto parcial (com ele preenchido, o proximo ciclo
        nao tentaria de novo e a leitura rodaria sobre ele).
        """
        try:
            BPF = bcc_importa()
            self.bpf = BPF(text=load_probe_source("base_trace.c"))
            b = self.bpf
            b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="syscall__execve")
            b.attach_kprobe(event=b.get_syscall_fnname("openat"), fn_name="syscall__openat")
            b.attach_kprobe(event="tcp_v4_connect", fn_name="si_kp_tcp_v4_connect")
            # IPv6 e OPCIONAL: um kernel sem a funcao (IPv6 compilado fora)
            # faria o attach levantar e derrubaria TODAS as sondas junto.
            self.opcionais = {}
            self._anexar_opcional("tcp_v6_connect", "si_kp_tcp_v6_connect", "conexao IPv6")
            for chamada, funcao, desc in SYSCALLS_OPCIONAIS:
                self._anexar_opcional(b.get_syscall_fnname(chamada), funcao, desc)
            for evento, funcao, desc in FUNCOES_OPCIONAIS:
                self._anexar_opcional(evento, funcao, desc)
            # Conexao aceita: e kretprobe, o socket so existe no retorno.
            try:
                b.attach_kretprobe(event="inet_csk_accept", fn_name="si_kr_inet_csk_accept")
                self.opcionais["inet_csk_accept"] = True
                self._log("[+] eBPF: inet_csk_accept (conexao aceita) anexada.")
            except Exception as exc:
                self.opcionais["inet_csk_accept"] = False
                self._log("[!] eBPF: inet_csk_accept INDISPONIVEL: %s" % exc)
            # Fim de processo e tracepoint: o BCC anexa sozinho pelo nome.
            # Latencia de disco.
            b.attach_kprobe(event="vfs_read", fn_name="si_kp_vfs_read")
            b.attach_kretprobe(event="vfs_read", fn_name="si_kr_vfs_read")
            b.attach_kprobe(event="vfs_write", fn_name="si_kp_vfs_write")
            b.attach_kretprobe(event="vfs_write", fn_name="si_kr_vfs_write")
        except Exception:
            self.descarregar(silencioso=True)
            raise

    def _anexar_opcional(self, evento, funcao, descricao):
        """Anexa uma sonda cuja ausencia e aceitavel e REGISTRA o desfecho."""
        try:
            self.bpf.attach_kprobe(event=evento, fn_name=funcao)
            self.opcionais[evento] = True
            self._log("[+] eBPF: %s (%s) anexada." % (evento, descricao))
            return True
        except Exception as exc:
            self.opcionais[evento] = False
            self._log("[!] eBPF: %s (%s) INDISPONIVEL neste kernel: %s"
                      % (evento, descricao, exc))
            return False

    # ------------------------------------------------------------------
    # NIVEL E JANELA
    # ------------------------------------------------------------------
    def ajustar(self, indice, valor):
        """Mapa si_nivel: indice 0 e o nivel (0 nada, 1 seguranca, 2 tudo), 1 a janela."""
        tabela = self.bpf["si_nivel"]
        tabela[tabela.Key(int(indice))] = tabela.Leaf(int(valor))

    def definir_filtro(self, pid):
        """No BCC o PID do agente vai compilado no fonte (loader.py)."""
        return None

    # ------------------------------------------------------------------
    # CANAIS DE EVENTOS
    # ------------------------------------------------------------------
    def _decodifica(self, canal, tratador):
        """[AUD-110] O tratador recebe o evento decodificado, nunca (cpu, dados, tamanho)."""
        tabela = self.bpf[canal]
        return lambda _cpu, dados, _tam: tratador(tabela.event(dados))

    def abrir_canais(self, tratadores, ao_perder):
        """
        Abre os canais uma vez na vida do processo. tratadores: {canal:
        funcao(evento)}; ao_perder(quantos) recebe o aviso de buffer cheio
        (C-026).
        """
        if self._canais_abertos:
            return
        self.bpf[CANAL_PRINCIPAL].open_perf_buffer(
            self._decodifica(CANAL_PRINCIPAL, tratadores[CANAL_PRINCIPAL]),
            lost_cb=ao_perder)
        for canal, desc in CANAIS_OPCIONAIS:
            if canal not in tratadores:
                continue
            try:
                self.bpf[canal].open_perf_buffer(self._decodifica(canal, tratadores[canal]),
                                                 lost_cb=ao_perder)
            except Exception as exc:
                self._log("[!] eBPF: canal %s indisponivel: %s" % (desc, exc))
        self._canais_abertos = True

    def sondar(self, ms=200):
        """Drena os canais por ate ms milissegundos."""
        self.bpf.perf_buffer_poll(timeout=int(ms))

    def evento(self, canal, dados):
        """Evento decodificado (estrutura com os campos de base_trace.c)."""
        return self.bpf[canal].event(dados)

    bytes_do_campo = staticmethod(bytes_do_campo)

    # ------------------------------------------------------------------
    # MAPAS POR PROCESSO
    # ------------------------------------------------------------------
    def somas_de_io(self):
        """[C-174] (pid, lidos, gravados, latencia_ns, operacoes) do mapa io_soma."""
        for k, v in self.bpf["io_soma"].items():
            yield (k.value, int(v.lidos), int(v.gravados), int(v.latencia_ns),
                   int(v.operacoes))

    def por_pid(self, mapa):
        """(pid, valor) de um mapa de contagem por processo."""
        for k, v in self.bpf[mapa].items():
            yield k.value, int(v.value)

    def zerar(self, *mapas):
        """Esvazia os mapas dados."""
        for mapa in mapas:
            self.bpf[mapa].clear()

    # ------------------------------------------------------------------
    # FIM
    # ------------------------------------------------------------------
    def descarregar(self, silencioso=False):
        """Desanexa as sondas e solta o objeto (C-130)."""
        if self.bpf is None:
            return
        try:
            import atexit
            atexit.unregister(self.bpf.cleanup)
        except Exception:
            pass
        try:
            self.bpf.cleanup()
        except Exception as exc:
            if not silencioso:
                self._log("[!] eBPF: falha ao desanexar as sondas: %s" % exc)
        self.bpf = None
        self._canais_abertos = False
