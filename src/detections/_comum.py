# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/_comum.py
# DESCRIPTION: Apoio dos modulos de deteccao (nao e modulo: comeca com "_" e a
#              descoberta o pula): estado guardado entre capturas, no diretorio
#              de estado do agente, e leitura de /proc com raiz alternativa.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import tempfile


class NaoExecutado(Exception):
    """O modulo nao tem como rodar nesta captura; a mensagem diz por que."""


def caminho(contexto, *partes):
    """Caminho dentro da raiz do contexto ('/' no host; outra pasta nos testes)."""
    raiz = getattr(contexto, "raiz", "/") or "/"
    return os.path.join(raiz, *[p.lstrip("/") for p in partes])


def ler_estado(contexto, nome, padrao):
    """Estado do modulo gravado na captura anterior, ou o padrao."""
    if not contexto.estado_dir:
        return padrao
    arquivo = os.path.join(contexto.estado_dir, "deteccao_%s.json" % nome)
    try:
        with open(arquivo, "r") as arq:
            valor = json.load(arq)
        return valor if isinstance(valor, type(padrao)) else padrao
    except Exception:
        return padrao


def gravar_estado(contexto, nome, valor):
    """Grava o estado por arquivo temporario e rename, 0600."""
    if not contexto.estado_dir:
        return
    arquivo = os.path.join(contexto.estado_dir, "deteccao_%s.json" % nome)
    fd, tmp = tempfile.mkstemp(prefix=".deteccao-", dir=contexto.estado_dir)
    try:
        with os.fdopen(fd, "w") as arq:
            json.dump(valor, arq)
        os.chmod(tmp, 0o600)
        os.replace(tmp, arquivo)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def nome_do_programa(no):
    """Nome do programa de um processo da captura: do executavel, senao do comando."""
    exe = (no.get("exe_path") or "").replace(" (deleted)", "")
    if exe:
        return os.path.basename(exe)
    cmd = (no.get("cmd") or "").split()
    return os.path.basename(cmd[0]) if cmd else ""


# [AUD-131] Diretorios onde fica o programa instalado pelo sistema: os do
# AUD-058 (src/collectors/process_security.py) mais /opt, onde navegadores
# empacotados pelo fabricante se instalam (so root escreve ali).
DIRS_DE_PROGRAMA_INSTALADO = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/",
                              "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/", "/opt/")


def programa_instalado(no):
    """
    [AUD-131] Nome do programa so quando o executavel prova quem ele e:
    instalado num diretorio do sistema, ainda no disco e fora de /memfd:.
    Senao "" (nenhum dono legitimo). Sem exe_path, o nome do comando (captura
    antiga), como antes.
    """
    exe = (no.get("exe_path") or "").strip()
    if exe:
        if (exe.startswith("/memfd:") or exe.endswith(" (deleted)")
                or not exe.startswith(DIRS_DE_PROGRAMA_INSTALADO)):
            return ""
        return os.path.basename(exe)
    cmd = (no.get("cmd") or "").split()
    return os.path.basename(cmd[0]) if cmd else ""


def descricao_do_processo(pid, no):
    return "pid %s (%s)" % (pid, (no.get("cmd") or nome_do_programa(no) or "?")[:120])
