# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/vigilancia.py
# DESCRIPTION: What the eBPF probes do between captures (F-241, C-155) and the
#              escalation triggered by what they see.
#
#              Decision of 2026-11-24: three modes, chosen in the agent
#              configuration (daemon.probe_mode):
#                - "captura": probes report only during the capture window;
#                  outside it nothing is observed, and the report says so.
#                - "hibrido": outside the window only the low frequency
#                  security events are reported (program executed, kernel
#                  module, credential change, reading another process memory,
#                  fileless memory, executable memory, bpf, namespace, mount,
#                  kexec, listening socket, file removed). Each one becomes a
#                  stored record and goes through the trigger rules; a rule hit
#                  starts an escalation capture, and each NEW finding of an
#                  escalation capture triggers the next one, within limits.
#                - "continuo": every probe reports all the time; outside the
#                  window, the security events become records as in the hybrid
#                  mode, connections too, and disk I/O and opened files are
#                  summed per process instead of stored one by one.
#              The level is set inside the kernel (map si_nivel of
#              base_trace.c), so a gated probe costs a map lookup and no event.
#
# NOTES:       Compatible with Python 3.6. Pure Python: no bcc import here.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import os
import threading
import time

MODO_CAPTURA = "captura"
MODO_HIBRIDO = "hibrido"
MODO_CONTINUO = "continuo"
MODOS = (MODO_CAPTURA, MODO_HIBRIDO, MODO_CONTINUO)
MODO_PADRAO = MODO_HIBRIDO

# Niveis do mapa si_nivel no kernel.
NIVEL_NADA = 0
NIVEL_SEGURANCA = 1
NIVEL_TUDO = 2
NIVEL_FORA_DA_JANELA = {MODO_CAPTURA: NIVEL_NADA, MODO_HIBRIDO: NIVEL_SEGURANCA,
                        MODO_CONTINUO: NIVEL_TUDO}

# Tipos de evento de baixa frequencia (a mesma lista do si_pode_enviar do .c).
TIPOS_SEGURANCA = "ESMPGZBCTKLUHJVFI"
# No modo continuo, fora da janela, tambem viram registro.
TIPOS_REGISTRO_CONTINUO = TIPOS_SEGURANCA + "NAQY"
# Somados por processo, nunca guardados um a um.
TIPOS_SOMADOS = "RWO"

NOME_DO_TIPO = {
    "E": "programa executado", "S": "troca de credencial",
    "M": "modulo de kernel carregado", "P": "leitura de memoria de outro processo",
    "G": "arquivo so em memoria (memfd)", "Z": "memoria tornada executavel",
    "B": "uso de bpf()", "C": "troca de namespace", "T": "montagem ou troca de raiz",
    "K": "kexec_load", "L": "socket passando a escutar", "U": "arquivo apagado ou renomeado",
    "N": "conexao de saida", "A": "conexao aceita",
    "H": "data de arquivo alterada", "J": "arquivo zerado ou cortado",
    "V": "arquivo especial criado",
    "F": "bit setuid ou setgid ligado", "I": "io_uring ou userfaultfd criado",
    "Q": "consulta DNS", "Y": "nome do destino TLS (SNI)",
}

# Teto de registros guardados entre duas capturas. Acima disso, conta-se o
# que foi descartado: a perda fica dita, nunca silenciosa.
MAX_REGISTROS = 5000
MAX_ARQUIVOS_POR_PROCESSO = 50
# [AUD-076] Teto de processos na soma do modo continuo; acima dele, contado.
MAX_PROCESSOS_SOMADOS = 2000

# Programas que trocam para root por oficio (regra "root sem sudo").
TROCADORES_CONHECIDOS = frozenset((
    "sudo", "su", "pkexec", "sshd", "login", "systemd", "cron", "crond",
    "atd", "polkitd", "polkit-agent-he", "unix_chkpwd", "unix2_chkpwd", "doas",
    "run0", "systemd-logind", "gdm-session-wor", "lightdm", "sddm-helper",
    "newgrp", "sg", "chsh", "chfn", "passwd", "gpasswd", "dbus-daemon",
    "dbus-daemon-lau"))
FERRAMENTAS_DE_CONTA = frozenset((
    "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel",
    "chpasswd", "adduser", "deluser", "newusers", "vipw", "vigr"))
DIRS_INSEGUROS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")

REGRAS = {
    "modulo_de_kernel": "modulo de kernel carregado",
    "root_sem_trocador": "processo virou root sem sudo, su ou servico conhecido",
    "memoria_alheia": "leitura de memoria de outro processo",
    "executavel_inseguro": "programa executado de /tmp, /dev/shm ou /var/tmp",
    "conta_alterada": "ferramenta de conta executada (useradd, usermod, ...)",
    "kexec": "kexec_load (troca do kernel em execucao)",
}


def modo_da_config(config):
    """Modo das sondas na configuracao do agente; o padrao quando ausente ou invalido."""
    valor = str(((config or {}).get("daemon") or {}).get("probe_mode") or "").strip().lower()
    return valor if valor in MODOS else MODO_PADRAO


def regra_disparada(registro, ligadas=None):
    """
    Nome da regra de gatilho que o registro dispara, ou None.

    PARAMETER registro: dict de registro_do_evento.
    PARAMETER ligadas: conjunto de nomes de REGRAS ativas (None: todas).
    """
    tipo = registro.get("tipo")
    comm = str(registro.get("comm") or "")
    arquivo = str(registro.get("arquivo") or "")
    candidatos = []
    if tipo == "M":
        candidatos.append("modulo_de_kernel")
    elif tipo == "K":
        candidatos.append("kexec")
    elif tipo == "P":
        candidatos.append("memoria_alheia")
    elif tipo == "S":
        if registro.get("uid_novo") == 0 and registro.get("uid") not in (0, None) \
                and comm not in TROCADORES_CONHECIDOS:
            candidatos.append("root_sem_trocador")
    elif tipo == "E":
        if arquivo.startswith(DIRS_INSEGUROS):
            candidatos.append("executavel_inseguro")
        if os.path.basename(arquivo) in FERRAMENTAS_DE_CONTA:
            candidatos.append("conta_alterada")
    for nome in candidatos:
        if ligadas is None or nome in ligadas:
            return nome
    return None


class Vigilancia(object):
    """
    Registros guardados entre duas capturas, com teto e contagem do que passou
    do teto. Uma instancia por agente; recolher() entrega e zera.
    """

    def __init__(self, maximo=MAX_REGISTROS, regras=None, agora=time.time):
        self.maximo = int(maximo)
        self.regras = set(regras) if regras is not None else None
        self._agora = agora
        self._registros = collections.deque()
        self._descartados = 0
        self._somados = {}
        self._somados_descartados = 0
        self._desde = agora()

    def registrar(self, registro):
        """Guarda o registro e devolve a regra que ele dispara, ou None."""
        if len(self._registros) >= self.maximo:
            self._descartados += 1
        else:
            self._registros.append(registro)
        return regra_disparada(registro, self.regras)

    def somar(self, pid, comm, tipo, valor=0, arquivo=""):
        """Modo continuo: I/O, rede e arquivos abertos somados por processo."""
        if int(pid) not in self._somados and len(self._somados) >= MAX_PROCESSOS_SOMADOS:
            self._somados_descartados += 1
            return
        item = self._somados.setdefault(int(pid), {"comm": comm, "lidos": 0,
                                                   "gravados": 0, "arquivos": []})
        if tipo == "R":
            item["lidos"] += int(valor or 0)
        elif tipo == "W":
            item["gravados"] += int(valor or 0)
        elif tipo in ("TX", "RX"):
            chave = "enviados" if tipo == "TX" else "recebidos"
            item[chave] = item.get(chave, 0) + int(valor or 0)
        elif tipo == "O" and arquivo and arquivo not in item["arquivos"] \
                and len(item["arquivos"]) < MAX_ARQUIVOS_POR_PROCESSO:
            item["arquivos"].append(arquivo)

    def recolher(self, modo):
        """Bloco que vai na captura seguinte; zera o acumulado."""
        agora = self._agora()
        bloco = {"modo": modo, "desde": self._desde, "ate": agora,
                 "registros": list(self._registros),
                 "descartados": self._descartados}
        if self._somados:
            bloco["somados_por_processo"] = dict(
                (str(k), v) for k, v in self._somados.items())
        if self._somados_descartados:
            bloco["somados_descartados"] = self._somados_descartados
        self._registros.clear()
        self._descartados = 0
        self._somados = {}
        self._somados_descartados = 0
        self._desde = agora
        return bloco


def registro_do_evento(tipo, pid, ppid, uid, comm, arquivo="", agora=None, **extra):
    """Registro duravel de um evento de kernel observado fora da janela."""
    reg = {"ts": float(agora if agora is not None else time.time()), "tipo": tipo,
           "descricao": NOME_DO_TIPO.get(tipo, tipo), "pid": int(pid), "ppid": int(ppid),
           "uid": int(uid), "comm": str(comm or "")[:16], "arquivo": str(arquivo or "")[:256]}
    for chave, valor in extra.items():
        if valor not in (None, ""):
            reg[chave] = valor
    return reg


# ------------------------------------------------------------------------------
# ESCALADA
# ------------------------------------------------------------------------------
class Escalada(object):
    """
    Limites da escalada: cada gatilho pede uma captura completa; cada achado
    NOVO dela pede a seguinte. Travas: intervalo minimo entre capturas de
    escalada, numero maximo de escaladas na mesma cadeia e tempo maximo de uma
    cadeia. Bater no teto encerra a cadeia e fica registrado.
    """

    def __init__(self, config=None, agora=time.time):
        cfg = (((config or {}).get("daemon") or {}).get("escalation") or {})
        self.ligada = bool(cfg.get("enabled", True))
        self.intervalo_minimo = _inteiro(cfg.get("min_interval"), 120, 30, 86400)
        self.max_cadeia = _inteiro(cfg.get("max_chain"), 3, 1, 20)
        self.janela_da_cadeia = _inteiro(cfg.get("chain_window"), 3600, 60, 86400)
        self.duracao = _inteiro(cfg.get("capture_duration"), 30, 5, 600)
        regras = cfg.get("rules")
        self.regras = (set(r for r in regras if r in REGRAS)
                       if isinstance(regras, (list, tuple)) else set(REGRAS))
        # [C-113] auto: o gatilho vira captura; suggest: vira sugestao para o
        # operador decidir na tela. [C-115] receita: quantas capturas.
        self.modo = cfg.get("mode") if cfg.get("mode") in ("auto", "suggest") else "auto"
        self.receita = cfg.get("recipe") if cfg.get("recipe") in ("agora", "rajada") else "agora"
        self.sugestoes = []
        self._agora = agora
        # [AUD-074] O gatilho chega pela thread de leitura das sondas e o laco
        # principal consome: o estado da escalada so muda com a trava.
        self._trava = threading.RLock()
        self.pendente = None
        self._ultima = 0.0
        self._cadeia = 0
        self._inicio_cadeia = 0.0
        self.teto_atingido = None

    def pedir(self, gatilho):
        """
        Pede uma captura de escalada. Devolve True quando o pedido fica pendente.
        gatilho: dict com regra e descricao, e o registro ou o achado que o fez.
        """
        if not self.ligada:
            return False
        with self._trava:
            agora = self._agora()
            if self.modo == "suggest":
                # [C-113] Nada e capturado sozinho: o pedido fica como
                # sugestao, enviada no heartbeat, e o operador decide.
                self.sugestoes.append({"quando": agora, "gatilho": gatilho})
                del self.sugestoes[:-20]
                return False
            if self._inicio_cadeia and agora - self._inicio_cadeia > self.janela_da_cadeia:
                self._cadeia = 0
                self._inicio_cadeia = 0.0
            if self._cadeia >= self.max_cadeia:
                self.teto_atingido = {"quando": agora, "cadeia": self._cadeia,
                                      "gatilho_recusado": gatilho}
                return False
            if self.pendente is None:
                self.pendente = gatilho
            return True

    def aplicar(self, ajustes):
        """
        [C-112] Ajustes por agente vindos do servidor, ja validados (dict
        chave -> valor). Chave ausente mantem o valor atual.
        """
        with self._trava:
            if "enabled" in ajustes:
                self.ligada = bool(ajustes["enabled"])
            if ajustes.get("mode") in ("auto", "suggest"):
                self.modo = ajustes["mode"]
            if ajustes.get("recipe") in ("agora", "rajada"):
                self.receita = ajustes["recipe"]
            if "min_interval" in ajustes:
                self.intervalo_minimo = _inteiro(ajustes["min_interval"], 120, 30, 86400)
            if "max_chain" in ajustes:
                self.max_cadeia = _inteiro(ajustes["max_chain"], 3, 1, 20)
            if "capture_duration" in ajustes:
                self.duracao = _inteiro(ajustes["capture_duration"], 30, 5, 600)

    def recolher_sugestoes(self):
        """Sugestoes acumuladas desde o ultimo heartbeat (e as esvazia)."""
        with self._trava:
            saida, self.sugestoes = self.sugestoes, []
        return saida

    def devolver_sugestoes(self, sugestoes):
        """[AUD-116] Sugestoes nao entregues voltam a frente da fila, sob a trava."""
        with self._trava:
            self.sugestoes[:0] = list(sugestoes or [])
            del self.sugestoes[:-20]

    def tem_pendente(self):
        """Ha escalada esperando (lida com a trava)."""
        with self._trava:
            return self.pendente is not None

    def pronta(self):
        """Gatilho a atender agora, respeitando o intervalo minimo, ou None."""
        with self._trava:
            if self.pendente is None:
                return None
            if self._ultima and self._agora() - self._ultima < self.intervalo_minimo:
                return None
            return self.pendente

    def iniciar(self):
        """A captura de escalada comecou: consome o pendente, avanca a cadeia."""
        with self._trava:
            gatilho = self.pendente
            self.pendente = None
            agora = self._agora()
            if not self._cadeia:
                self._inicio_cadeia = agora
            self._cadeia += 1
            self._ultima = agora
            cadeia = self._cadeia
        from src.core.heartbeat import RECEITAS
        receita = RECEITAS.get(self.receita) or RECEITAS["agora"]
        return {"gatilho": gatilho, "cadeia": cadeia, "max_cadeia": self.max_cadeia,
                "intervalo_minimo": self.intervalo_minimo,
                "duracao": receita["duracao"] or self.duracao,
                "receita": self.receita, "capturas": receita["capturas"]}

    def encerrar_cadeia(self):
        """Sem achado novo: a cadeia termina e a proxima escalada recomeca do 1."""
        with self._trava:
            self._cadeia = 0
            self._inicio_cadeia = 0.0


def chave_do_achado(achado):
    """Identidade de um achado para dizer se ele e novo."""
    return (str(achado.get("title") or ""), str(achado.get("target") or ""))


def achados_novos(achados, conhecidos, severidades=("Critical", "High", "Medium")):
    """Achados de severidade Medium ou acima que nao estavam em `conhecidos`."""
    return [a for a in (achados or []) if a.get("severity") in severidades
            and chave_do_achado(a) not in conhecidos]


def _inteiro(valor, padrao, minimo, maximo):
    try:
        numero = int(valor)
    except (TypeError, ValueError):
        return padrao
    return max(minimo, min(maximo, numero))
