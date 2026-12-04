# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/collectors/logs_do_host.py
# DESCRIPTION: Registros do journald e do auditd do intervalo da captura (desde
#              a captura anterior, com teto), para a linha do tempo do servidor
#              mostra-los ao lado dos eventos das sondas. journald pelo
#              'journalctl -o json' (prioridade ate info, por padrao); auditd
#              pelo fim do /var/log/audit/audit.log, com os registros do mesmo
#              evento (mesmo numero de serie) juntos numa entrada. Fonte
#              ausente ou ilegivel fica registrada no bloco e nunca derruba a
#              captura. Compativel com Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import re
import shutil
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
RE_CAMPO = re.compile(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)")
# Campos do auditd que identificam quem fez o que.
CAMPOS_AUDIT = ("comm", "exe", "pid", "ppid", "uid", "auid", "ses", "key", "res",
                "success", "syscall", "acct", "op", "terminal", "addr", "name")
MENSAGEM_MAXIMA = 300


def _texto(valor):
    """MESSAGE do journald: texto, ou lista de bytes quando nao e UTF-8."""
    if isinstance(valor, list):
        try:
            return bytes(valor).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return str(valor or "")


def ler_journald(desde, ate, limite, prioridade=PRIORIDADE_JOURNALD, executar=None):
    """Entradas do journald entre desde e ate (epoch). Devolve (entradas, estado)."""
    if executar is None:
        if not shutil.which("journalctl"):
            return [], {"estado": "ausente", "motivo": "journalctl nao encontrado"}
        executar = subprocess.run
    comando = ["journalctl", "-o", "json", "--no-pager", "-q",
               "--since=@%d" % int(desde), "--until=@%d" % (int(ate) + 1),
               "-p", str(int(prioridade)), "--output-fields=" + CAMPOS_JOURNALD]
    try:
        r = executar(comando, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                     universal_newlines=True, timeout=TEMPO_LIMITE)
    except (OSError, subprocess.SubprocessError) as exc:
        return [], {"estado": "erro", "motivo": str(exc)[:200]}
    if r.returncode != 0 and not r.stdout:
        return [], {"estado": "erro", "motivo": (r.stderr or "").strip()[:200]
                    or "journalctl saiu com %d" % r.returncode}
    entradas = []
    for linha in r.stdout.splitlines():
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
            "mensagem": _texto(d.get("MESSAGE"))[:MENSAGEM_MAXIMA]})
    cortado = len(entradas) > limite
    # Os mais recentes ficam: sao os mais proximos da captura.
    entradas = entradas[-limite:] if cortado else entradas
    return entradas, {"estado": "ok", "lidas": len(entradas), "cortado": cortado}


def _campos(texto):
    saida = {}
    for k, v in RE_CAMPO.findall(texto):
        if k == "msg" and v[:1] == "'":
            # Registros USER_* levam os campos de autenticacao (acct, exe, res)
            # dentro de msg='...'.
            for k2, v2 in _campos(v.strip("'")).items():
                saida.setdefault(k2, v2)
        elif k in CAMPOS_AUDIT and k not in saida:
            saida[k] = v.strip("\"'")
    return saida


def ler_auditd(desde, ate, limite, caminho=ARQUIVO_AUDIT):
    """Eventos do auditd (registros agrupados pela serie). Devolve (entradas, estado)."""
    if not os.path.isfile(caminho):
        return [], {"estado": "ausente", "motivo": "%s nao existe" % caminho}
    try:
        with open(caminho, "rb") as arq:
            tamanho = os.fstat(arq.fileno()).st_size
            arq.seek(max(0, tamanho - LEITURA_AUDIT))
            dado = arq.read().decode("utf-8", "replace")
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
            ev["mensagem"] = ("%s %s" % (tipo, resto))[:MENSAGEM_MAXIMA]
    entradas = [eventos[c] for c in ordem]
    cortado = len(entradas) > limite
    entradas = entradas[-limite:] if cortado else entradas
    estado = {"estado": "ok", "lidas": len(entradas), "cortado": cortado}
    # O trecho lido nao chega ao inicio do intervalo (arquivo grande ou girado).
    if mais_antigo is not None and mais_antigo > desde and tamanho > LEITURA_AUDIT:
        estado["incompleto_desde"] = mais_antigo
    return entradas, estado


def coletar(config, desde, ate, executar=None, caminho_audit=ARQUIVO_AUDIT):
    """Bloco 'logs_do_host' da captura, ou None com a coleta desligada."""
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
