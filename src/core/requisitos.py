# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/requisitos.py
# DESCRIPTION: Conferencia do host antes de o agente subir (F-263). Num host
#              onde o agente nao consegue capturar (kernel sem eBPF com
#              kprobes, sem python3-bcc, sem os cabecalhos do kernel em uso,
#              sem root), ele recusa subir com uma mensagem que diz cada
#              requisito, o que foi encontrado e o que fazer, em vez de falhar
#              mais adiante sem explicar.
#
#              Cada requisito e medido por um fato do host (versao do kernel
#              lida do uname, pasta de cabecalhos, importacao do modulo bcc,
#              uid efetivo); as fontes podem ser trocadas nos testes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import platform
import re
import sys

# Saida do agente que recusa subir. 78 e EX_CONFIG (sysexits.h); a unit do
# systemd nao reinicia com ela (RestartPreventExitStatus=78), senao a recusa
# viraria um laco de partidas a cada 5 s.
SAIDA_HOST_SEM_SUPORTE = 78

# A documentacao do BCC (INSTALL.md, "Kernel Configuration") diz que, em geral,
# usar estes recursos exige Linux 4.1 ou mais novo. Abaixo disso nao ha eBPF
# ligado a kprobe, que e o que as sondas do agente usam.
KERNEL_MINIMO = (4, 1)
# Versoes de kernel em que o agente foi validado no laboratorio (a partir de
# qual o aviso de "nao validado" deixa de aparecer).
KERNEL_VALIDADO = (5, 3)
PYTHON_MINIMO = (3, 6)
KHEADERS = "/sys/kernel/kheaders.tar.xz"


def _versao_do_kernel(release):
    """(maior, menor) do uname -r, ou None quando o texto nao e reconhecido."""
    m = re.match(r"^(\d+)\.(\d+)", release or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def _bcc_importa():
    """Mensagem de erro da importacao do bcc, ou None quando importa."""
    try:
        __import__("bcc")
        return None
    except Exception as exc:          # ImportError e falhas da libbcc
        return "%s: %s" % (type(exc).__name__, exc)


def _core_disponivel():
    """(True, "") quando o motor CO-RE pode carregar; (False, motivo) quando nao."""
    try:
        from src.probes.backend_core import disponivel
        return disponivel()
    except Exception as exc:
        return False, "conferencia do CO-RE falhou: %s" % exc


def conferir_host(release=None, euid=None, python=None, sistema=None,
                  existe=os.path.isdir, importar_bcc=_bcc_importa,
                  existe_arquivo=os.path.isfile, core=_core_disponivel, motor="auto"):
    """
    Confere se o agente pode capturar neste host.

    Args:
        release (str): uname -r; o do host quando None.
        euid (int): uid efetivo; o do processo quando None.
        python (tuple): versao do Python; a do interpretador quando None.
        sistema (str): nome do sistema (platform.system()).
        existe (callable): teste de pasta (trocado nos testes).
        existe_arquivo (callable): teste de arquivo (trocado nos testes).
        importar_bcc (callable): devolve o erro da importacao do bcc ou None.
        core (callable): (pode, motivo) do motor CO-RE (trocado nos testes).
        motor (str): daemon.probe_engine; auto aceita o host que roda qualquer
                     um dos dois motores (D-051).

    Returns:
        tuple: (recusas, avisos). Cada item e um dict com "requisito",
        "encontrado" e "acao". Com recusa, o agente nao sobe.
    """
    release = platform.release() if release is None else release
    euid = os.geteuid() if euid is None and hasattr(os, "geteuid") else euid
    python = tuple(sys.version_info[:2]) if python is None else tuple(python)
    sistema = platform.system() if sistema is None else sistema
    recusas, avisos = [], []

    def recusa(requisito, encontrado, acao):
        recusas.append({"requisito": requisito, "encontrado": encontrado, "acao": acao})

    if sistema != "Linux":
        recusa("sistema Linux", sistema or "desconhecido",
               "o agente captura com eBPF, que so existe no kernel Linux")
        return recusas, avisos
    if python < PYTHON_MINIMO:
        recusa("Python 3.6 ou mais novo", "%d.%d" % python[:2],
               "instalar Python 3.6 ou mais novo")
    versao = _versao_do_kernel(release)
    if versao is None:
        avisos.append({"requisito": "kernel reconhecido", "encontrado": release,
                       "acao": "versao do kernel nao reconhecida; seguindo sem conferir"})
    elif versao < KERNEL_MINIMO:
        recusa("kernel Linux 4.1 ou mais novo (eBPF ligado a kprobe)", release,
               "o kernel em uso nao tem eBPF com kprobes; o agente nao captura neste host")
    elif versao < KERNEL_VALIDADO:
        avisos.append({"requisito": "kernel validado", "encontrado": release,
                       "acao": "kernel anterior a 5.3, nao validado no laboratorio "
                               "(validado em 5.3.18 e 6.4)"})
    if euid not in (None, 0):
        recusa("execucao como root", "uid efetivo %s" % euid,
               "carregar sondas eBPF exige root; rode o agente como root "
               "(a unit sys-inspector.service ja roda)")
    # [AUD-118] Kernel de versao nao reconhecida tambem passa pela conferencia
    # dos motores (antes pulava a do BCC).
    if versao is None or versao >= KERNEL_MINIMO:
        # [D-051] CO-RE primeiro; o BCC so e exigido quando o CO-RE nao pode.
        pode_core, motivo_core = (False, "motor BCC pedido na configuracao") \
            if motor == "bcc" else core()
        faltas_bcc = []
        # comparar (F-454) precisa dos dois: o BCC e conferido mesmo com o CO-RE.
        if motor == "comparar" or (motor != "core" and not pode_core):
            erro_bcc = importar_bcc()
            if erro_bcc:
                faltas_bcc.append(("modulo python3-bcc", erro_bcc,
                                   "instalar o pacote python3-bcc da distribuicao"))
            # O BCC compila as sondas contra os cabecalhos do kernel em uso: a
            # pasta build do kernel-devel, ou os embutidos no proprio kernel
            # (CONFIG_IKHEADERS, /sys/kernel/kheaders.tar.xz), segundo o
            # INSTALL.md do BCC (lido em 2026-11-30).
            cabecalhos = "/lib/modules/%s/build" % release
            if not existe(cabecalhos) and not existe_arquivo(KHEADERS):
                faltas_bcc.append((
                    "cabecalhos do kernel em uso",
                    "%s e %s ausentes" % (cabecalhos, KHEADERS),
                    "instalar os cabecalhos do kernel %s (kernel-devel no SLE e "
                    "no openSUSE), ou carregar o modulo kheaders quando o kernel "
                    "o traz" % release))
        if motor == "comparar":
            if not pode_core:
                recusa("motor CO-RE (daemon.probe_engine: comparar)", motivo_core,
                       "kernel com BTF (5.8 ou mais novo) e o pacote libbpf1")
            for requisito, encontrado, acao in faltas_bcc:
                recusa(requisito, encontrado, acao)
        elif pode_core:
            pass
        elif motor == "core":
            recusa("motor CO-RE (daemon.probe_engine: core)", motivo_core,
                   "kernel com BTF (5.8 ou mais novo) e o pacote libbpf1; ou "
                   "probe_engine: auto para usar o BCC")
        elif faltas_bcc:
            if motor != "bcc":
                recusa("motor CO-RE", motivo_core,
                       "kernel com BTF (5.8 ou mais novo) e o pacote libbpf1, ou "
                       "o motor BCC abaixo")
            for requisito, encontrado, acao in faltas_bcc:
                recusa(requisito, encontrado, acao)
        elif motor != "bcc":
            avisos.append({"requisito": "motor CO-RE", "encontrado": motivo_core,
                           "acao": "o agente usa o BCC neste host"})
    return recusas, avisos


def texto_da_recusa(recusas, avisos=()):
    """Texto mostrado no terminal e no log: um requisito por linha."""
    linhas = ["[RECUSA] O agente nao sobe neste host: %d requisito(s) nao atendido(s)."
              % len(recusas)]
    for r in recusas:
        linhas.append("  - %s: encontrado %s. O que fazer: %s."
                      % (r["requisito"], r["encontrado"], r["acao"]))
    for a in avisos:
        linhas.append("  (aviso) %s: %s, %s." % (a["requisito"], a["encontrado"], a["acao"]))
    return "\n".join(linhas)
