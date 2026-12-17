# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/utils/cadencia.py
# DESCRIPTION: Capture cadence requested from the Manager screen (F-217,
#              F-225): validation shared by server and agent, and the edit of
#              the agent's own config.yaml.
#
#              Decision of 2026-11-24: the server may change the cadence of an
#              agent through the command queue, and the agent applies it and
#              writes it to its config.yaml, so the value survives a restart.
#              Only two keys of the daemon block are touched (capture_every and
#              idle_mode); the rest of the file, comments included, stays byte
#              for byte. The file is replaced atomically and only after the
#              edited text parses back to the requested values.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import tempfile

# Accepted range for capture_every, in seconds. Zero turns the cadence off
# (capture on request only). Below one minute the heavy capture barely stops.
CADENCIA_MINIMA = 60
CADENCIA_MAXIMA = 7 * 24 * 3600

_VERDADEIRO = ("1", "true", "sim", "on", "ligar", "yes")
_FALSO = ("0", "false", "nao", "off", "desligar", "no")


def validar_cadencia(params):
    """
    Normalize the cadence request, or raise ValueError.

    PARAMETER params: dict with capture_every (integer, seconds) and,
              optionally, idle_mode (boolean or text). Without idle_mode, the
              current mode of the agent stays as it is.

    Returns {"capture_every": int, "idle_mode": True, False or None}.
    """
    if not isinstance(params, dict):
        raise ValueError("pedido de cadencia sem parametros")
    bruto = params.get("capture_every")
    if isinstance(bruto, bool):
        raise ValueError("capture_every invalido")
    try:
        valor = int(str(bruto).strip())
    except (TypeError, ValueError):
        raise ValueError("capture_every invalido: %r" % (bruto,))
    if valor != 0 and not CADENCIA_MINIMA <= valor <= CADENCIA_MAXIMA:
        raise ValueError("capture_every fora da faixa: 0 ou %d a %d segundos"
                         % (CADENCIA_MINIMA, CADENCIA_MAXIMA))
    modo = params.get("idle_mode")
    if modo is None or modo == "":
        ocioso = None
    elif isinstance(modo, bool):
        ocioso = modo
    elif str(modo).strip().lower() in _VERDADEIRO:
        ocioso = True
    elif str(modo).strip().lower() in _FALSO:
        ocioso = False
    else:
        raise ValueError("idle_mode invalido: %r" % (modo,))
    return {"capture_every": valor, "idle_mode": ocioso}


def _troca_chave(linhas, ini, fim, chave, valor):
    """
    Replace the value of `chave` inside the block [ini, fim) keeping the
    indentation and the comment of the line. Without the key in the block,
    insert it right after the header. Returns the new end of the block.
    """
    padrao = re.compile(r"^(\s+)" + re.escape(chave)
                        + r":(\s*)([^#\r\n]*?)(\s*#[^\r\n]*)?(\r?\n?)$")
    for i in range(ini + 1, fim):
        m = padrao.match(linhas[i])
        if m:
            linhas[i] = "%s%s: %s%s%s" % (m.group(1), chave, valor,
                                          m.group(4) or "", m.group(5) or "")
            return fim
    recuo = "  "
    for i in range(ini + 1, fim):
        m = re.match(r"^(\s+)\S", linhas[i])
        if m and not linhas[i].lstrip().startswith("#"):
            recuo = m.group(1)
            break
    fim_de_linha = "\r\n" if linhas[ini].endswith("\r\n") else "\n"
    linhas.insert(ini + 1, "%s%s: %s%s" % (recuo, chave, valor, fim_de_linha))
    return fim + 1


def editar_texto(texto, capture_every, idle_mode=None):
    """
    Text of config.yaml with the new cadence in the daemon block.

    Raises ValueError when there is no top-level daemon block.
    """
    linhas = texto.splitlines(True)
    ini = None
    for i, linha in enumerate(linhas):
        if re.match(r"^daemon:\s*(#.*)?$", linha.rstrip("\r\n")):
            ini = i
            break
    if ini is None:
        raise ValueError("config.yaml sem bloco daemon")
    fim = len(linhas)
    for i in range(ini + 1, len(linhas)):
        linha = linhas[i]
        if linha.strip() and not linha[0].isspace() and not linha.startswith("#"):
            fim = i
            break
    fim = _troca_chave(linhas, ini, fim, "capture_every", str(int(capture_every)))
    if idle_mode is not None:
        _troca_chave(linhas, ini, fim, "idle_mode",
                     "true" if idle_mode else "false")
    return "".join(linhas)


def gravar_cadencia(caminho, capture_every, idle_mode=None, carregar=None):
    """
    Write the cadence to the agent config.yaml, atomically.

    The edited text is parsed again before replacing the file: if it does not
    parse to the requested values, nothing is written. The new file keeps the
    permission mode of the old one.

    PARAMETER carregar: function text -> dict (default: yaml.safe_load), so
              the test can measure the check.
    """
    if carregar is None:
        import yaml
        carregar = yaml.safe_load
    with open(caminho, "r", encoding="utf-8", newline="") as arq:
        original = arq.read()
    novo = editar_texto(original, capture_every, idle_mode)
    dados = carregar(novo) or {}
    daemon = dados.get("daemon") or {}
    if int(daemon.get("capture_every", -1)) != int(capture_every):
        raise ValueError("conferencia falhou: capture_every nao ficou %s"
                         % capture_every)
    if idle_mode is not None and bool(daemon.get("idle_mode")) != bool(idle_mode):
        raise ValueError("conferencia falhou: idle_mode nao ficou %s" % idle_mode)
    modo = os.stat(caminho).st_mode & 0o7777
    pasta = os.path.dirname(os.path.abspath(caminho))
    fd, temporario = tempfile.mkstemp(prefix=".config-", suffix=".yaml", dir=pasta)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as arq:
            arq.write(novo)
            arq.flush()
            os.fsync(arq.fileno())
        os.chmod(temporario, modo)
        os.replace(temporario, caminho)
    except Exception:
        try:
            os.unlink(temporario)
        except OSError:
            pass
        raise
    return novo
