# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/logs_do_host.py
# DESCRIPTION: journald and auditd records of the capture interval (since
#              the previous capture, with a ceiling), so the server timeline can
#              show them next to the probe events. journald through
#              'journalctl -o json' (priority up to info, by default); auditd
#              through the end of /var/log/audit/audit.log, with the records of the same
#              event (same serial number) together in one entry. A missing or
#              unreadable source is recorded in the block and never takes down the
#              capture. Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import re
import shutil
import stat
import subprocess

MAXIMO_ENTRADAS = 500
JANELA_MAXIMA = 3600
PRIORIDADE_JOURNALD = 6
LEITURA_AUDIT = 8 * 1024 * 1024
ARQUIVO_AUDIT = "/var/log/audit/audit.log"
TEMPO_LIMITE = 20
CAMPOS_JOURNALD = ("__REALTIME_TIMESTAMP,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,"
                   "_PID,_COMM,_UID,MESSAGE")
RE_AUDIT = re.compile(r"type=(\S+) msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s?(.*)")
# [F-564] The name is tried only from its first character: from every character, a long
# word without "=" takes quadratic time.
RE_CAMPO = re.compile(r"(?<!\w)(\w+)=(\"[^\"]*\"|'[^']*'|\S+)")
# auditd fields that identify who did what.
CAMPOS_AUDIT = ("comm", "exe", "pid", "ppid", "uid", "auid", "ses", "key", "res",
                "success", "syscall", "acct", "op", "terminal", "addr", "name")
MENSAGEM_MAXIMA = 300
# Ceiling of the journalctl output read into memory (beyond -n).
SAIDA_MAXIMA_JOURNALD = 16 * 1024 * 1024
# Value of a sensitive key (password, token, secret, key) in free text: the
# server event table is not encrypted, so the value is masked.
RE_SEGREDO = re.compile(
    r"(?i)((?:pass(?:word|wd)?|senha|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|authorization|auth|credential|pwd)\s*[=:]\s*(?:bearer\s+|basic\s+)?)"
    r"(\"[^\"]*\"|'[^']*'|\S+)")
RE_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def mascarar(texto):
    """Replaces the value of sensitive keys with *** and cuts at the maximum size."""
    texto = RE_SEGREDO.sub(lambda m: m.group(1) + "***", str(texto or ""))
    return RE_BEARER.sub(lambda m: m.group(1) + " ***", texto)[:MENSAGEM_MAXIMA]


def _texto(valor):
    """journald MESSAGE: text, or a list of bytes when it is not UTF-8."""
    if isinstance(valor, list):
        try:
            return bytes(valor).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return str(valor or "")


def ler_journald(desde, ate, limite, prioridade=PRIORIDADE_JOURNALD, executar=None):
    """journald entries between desde and ate (epoch). Returns (entries, state)."""
    if executar is None:
        if not shutil.which("journalctl"):
            return [], {"estado": "ausente", "motivo": "journalctl nao encontrado"}
        executar = subprocess.run
    if limite <= 0:
        return [], {"estado": "ok", "lidas": 0, "cortado": False}
    comando = ["journalctl", "-o", "json", "--no-pager", "-q", "-n", str(int(limite)),
               "--since=@%d" % int(desde), "--until=@%d" % (int(ate) + 1),
               "-p", str(int(prioridade)), "--output-fields=" + CAMPOS_JOURNALD]
    try:
        r = executar(comando, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                     timeout=TEMPO_LIMITE)
    except (OSError, subprocess.SubprocessError) as exc:
        return [], {"estado": "erro", "motivo": str(exc)[:200]}
    saida, erro = _decodificar(r.stdout), _decodificar(r.stderr)
    if r.returncode != 0 and not saida:
        return [], {"estado": "erro", "motivo": erro.strip()[:200]
                    or "journalctl saiu com %d" % r.returncode}
    entradas = []
    for linha in saida[:SAIDA_MAXIMA_JOURNALD].splitlines():
        try:
            d = json.loads(linha)
            ts = int(d["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError):
            continue
        if not desde <= ts <= ate:
            continue
        entradas.append({
            "ts": ts, "fonte": "journald",
            "prioridade": int(d.get("PRIORITY") or 6),
            "unidade": str(d.get("_SYSTEMD_UNIT") or ""),
            "ident": str(d.get("SYSLOG_IDENTIFIER") or d.get("_COMM") or ""),
            "pid": d.get("_PID"), "uid": d.get("_UID"),
            "mensagem": mascarar(_texto(d.get("MESSAGE")))})
    cortado = len(entradas) > limite
    # The most recent ones are kept: they are the closest to the capture.
    entradas = entradas[-limite:] if cortado else entradas
    return entradas, {"estado": "ok", "lidas": len(entradas), "cortado": cortado}


def _decodificar(valor):
    """Process output as text, independent of LANG (invalid bytes become U+FFFD)."""
    if isinstance(valor, bytes):
        return valor.decode("utf-8", "replace")
    return str(valor or "")


def _abrir_audit(caminho):
    """Opens audit.log without following a symbolic link and only if it is a regular file."""
    fd = os.open(caminho, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("%s nao e arquivo regular" % caminho)
    return os.fdopen(fd, "rb")


def _campos(texto):
    saida = {}
    for k, v in RE_CAMPO.findall(texto):
        if k == "msg" and v[:1] == "'":
            # USER_* records carry the authentication fields (acct, exe, res)
            # inside msg='...'.
            for k2, v2 in _campos(v.strip("'")).items():
                saida.setdefault(k2, v2)
        elif k in CAMPOS_AUDIT and k not in saida:
            saida[k] = mascarar(v.strip("\"'"))
    return saida


def ler_auditd(desde, ate, limite, caminho=ARQUIVO_AUDIT):
    """auditd events (records grouped by serial). Returns (entries, state)."""
    if not os.path.lexists(caminho):
        return [], {"estado": "ausente", "motivo": "%s nao existe" % caminho}
    if limite <= 0:
        return [], {"estado": "ok", "lidas": 0, "cortado": False}
    try:
        with _abrir_audit(caminho) as arq:
            tamanho = os.fstat(arq.fileno()).st_size
            arq.seek(max(0, tamanho - LEITURA_AUDIT))
            dado = arq.read(LEITURA_AUDIT).decode("utf-8", "replace")
    except OSError as exc:
        return [], {"estado": "erro", "motivo": str(exc)[:200]}
    eventos, ordem, mais_antigo = {}, [], None
    for linha in dado.splitlines():
        m = RE_AUDIT.match(linha)
        if not m:
            continue
        tipo, ts, serie, resto = m.group(1), float(m.group(2)), m.group(3), m.group(4)
        mais_antigo = ts if mais_antigo is None else min(mais_antigo, ts)
        if not desde <= ts <= ate:
            continue
        chave = (m.group(2), serie)
        ev = eventos.get(chave)
        if ev is None:
            ev = {"ts": ts, "fonte": "auditd", "serie": int(serie), "tipos": [],
                  "campos": {}, "mensagem": ""}
            eventos[chave] = ev
            ordem.append(chave)
        if tipo not in ev["tipos"]:
            ev["tipos"].append(tipo)
        for k, v in _campos(resto).items():
            ev["campos"].setdefault(k, v)
        if not ev["mensagem"] or tipo == "SYSCALL" or tipo.startswith("USER_"):
            ev["mensagem"] = mascarar("%s %s" % (tipo, resto))
    entradas = [eventos[c] for c in ordem]
    cortado = len(entradas) > limite
    entradas = entradas[-limite:] if cortado else entradas
    estado = {"estado": "ok", "lidas": len(entradas), "cortado": cortado}
    # The part read does not reach the start of the interval (large or rotated file).
    if mais_antigo is not None and mais_antigo > desde and tamanho > LEITURA_AUDIT:
        estado["incompleto_desde"] = mais_antigo
    return entradas, estado


def coletar(config, desde, ate, executar=None, caminho_audit=ARQUIVO_AUDIT):
    """The 'logs_do_host' block of the capture, or None with the collection off."""
    cfg = ((config or {}).get("forensics") or {}).get("host_logs") or {}
    if cfg.get("enabled", True) is False:
        return None
    limite = int(cfg.get("max_entries", MAXIMO_ENTRADAS))
    janela = int(cfg.get("max_lookback", JANELA_MAXIMA))
    desde = max(float(desde), float(ate) - janela)
    jd, estado_jd = ler_journald(desde, ate, limite,
                                 int(cfg.get("journald_priority", PRIORIDADE_JOURNALD)),
                                 executar=executar)
    au, estado_au = ler_auditd(desde, ate, limite, caminho=caminho_audit)
    return {"desde": desde, "ate": float(ate),
            "fontes": {"journald": estado_jd, "auditd": estado_au},
            "entradas": sorted(jd + au, key=lambda e: e["ts"])}
