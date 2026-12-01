# -*- coding: utf-8 -*-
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


def descricao_do_processo(pid, no):
    return "pid %s (%s)" % (pid, (no.get("cmd") or nome_do_programa(no) or "?")[:120])
