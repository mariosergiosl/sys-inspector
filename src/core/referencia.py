# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/referencia.py
# DESCRIPTION: Comparison of a capture with the capture of a reference machine
#              (C-049): packages, listening ports by program, enabled services,
#              local accounts and scheduled tasks. One notice per kind of data,
#              with the count and the list inside.
#
# WHY: diff_snapshots compares processes by PID and start time, which do not
#      carry from one host to another. Measured on 2026-12-22: two equal copies
#      of Leap 15.6 gave no difference in packages and ports, and the two
#      packages, the port, the service, the account and the task added to one of
#      them all appeared; the same host one or two weeks apart changed only in
#      packages. A port is compared by the program that listens and by the port,
#      not by the PID; an address bound to the host IP is compared as "IP", so two
#      machines with different addresses do not differ there.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

MAX_LISTADOS = 200
TIPOS = ("pacotes", "portas", "servicos_habilitados", "contas", "tarefas")
ENDERECOS_GERAIS = ("0.0.0.0", "::", "[::]", "127.0.0.1", "::1", "[::1]", "*")


def _bloco(payload, nome):
    """[F-577] A block of the capture, or {} when it is missing or is not a dictionary."""
    bloco = payload.get(nome) if isinstance(payload, dict) else None
    return bloco if isinstance(bloco, dict) else {}


def _pacotes(payload):
    bloco = _bloco(payload, "packages")
    itens = bloco.get("items")
    if not bloco.get("enabled", True) or not isinstance(itens, list) or not itens:
        return None
    saida = {}
    for item in itens:
        if not isinstance(item, (list, tuple)) or len(item) < 5:
            return None
        versao = "%s-%s" % (item[2] or "", item[3] or "")
        if item[1] not in (None, "", "0", 0):
            versao = "%s:%s" % (item[1], versao)
        saida["%s.%s" % (item[0], item[4] or "")] = versao.strip("-")
    return saida


def _endereco(texto):
    """'tcp 10.0.0.5:22' -> 'tcp IP:22'; the general addresses stay as they are."""
    proto, _, resto = str(texto).partition(" ")
    endereco, _, porta = resto.rpartition(":")
    if endereco not in ENDERECOS_GERAIS:
        endereco = "IP"
    return "%s %s:%s" % (proto, endereco, porta)


def _programa(proc):
    """Name of the program of a process, "?" without one."""
    partes = str(proc.get("exe_path") or proc.get("cmd") or "?").replace(" (deleted)", "").split()
    return (partes[0].rsplit("/", 1)[-1] if partes else "") or "?"


def _escuta(payload):
    """{PID: ports} of the capture, or None without it or when it is malformed."""
    escuta = _bloco(payload, "packages").get("listening")
    if not isinstance(escuta, dict) or not escuta or not all(isinstance(x or [], list) for x in escuta.values()):
        return None
    return escuta


def _programa_do_pid(payload, pid):
    proc = _bloco(payload, "processes").get(str(pid))
    return _programa(proc if isinstance(proc, dict) else {})


def _programas_cortados(payload):
    """[F-571] Programs whose list of ports was cut: 10 per process on the older agents."""
    teto = _bloco(payload, "packages").get("listening_max")
    # [F-789] The value comes from the agent: False, zero or a negative one is no ceiling.
    teto = teto if isinstance(teto, int) and not isinstance(teto, bool) and teto > 0 else 10
    return set(_programa_do_pid(payload, pid) for pid, lista in (_escuta(payload) or {}).items()
               if len(lista or []) >= teto)


def _portas(payload):
    escuta = _escuta(payload)
    if escuta is None:
        return None
    return dict(("%s %s" % (_programa_do_pid(payload, pid), _endereco(item)), "")
                for pid, lista in escuta.items() for item in lista or [])


def _estado(payload, parte, valido):
    """
    The part of the host state, or None when it was not read, was read only in part (F-565) or
    is malformed (F-577): not a list, or with an item that valido refuses.
    """
    bloco = _bloco(payload, "estado_do_host")
    nao_lidas, cortes, lista = bloco.get("nao_lidas") or {}, bloco.get("cortes") or [], bloco.get(parte)
    if not isinstance(nao_lidas, dict) or nao_lidas.get(parte) or not isinstance(cortes, list):
        return None
    return lista if isinstance(lista, list) and all(valido(i) for i in lista) else None


# [F-571] Captures of older agents: 2,000 items at most, with nothing saying it was a cut,
# and these folders of at not read.
_TETO_ANTIGO = 2000
_FONTES_NOVAS = ("/var/spool/atjobs/", "/var/spool/cron/atjobs/")


def _cortada(payload, parte):
    """True when the part of the host state has only the first items of the host."""
    bloco = _bloco(payload, "estado_do_host")
    if "fontes_de_tarefa" in bloco:
        return isinstance(bloco.get("cortes"), list) and parte in bloco["cortes"]
    return len(bloco.get(parte) or []) >= _TETO_ANTIGO


def _leu_as_pastas_do_at(payload):
    return "fontes_de_tarefa" in _bloco(payload, "estado_do_host")


def _servicos(payload):
    lista = _estado(payload, "servicos_habilitados", lambda n: isinstance(n, str))
    return None if lista is None else dict((n, "") for n in lista)


def _contas(payload):
    lista = _estado(payload, "contas", lambda c: isinstance(c, dict) and isinstance(c.get("nome") or "", str))
    if lista is None:
        return None
    return dict((c["nome"], "uid %s, shell %s" % (c.get("uid"), c.get("shell"))) for c in lista if c.get("nome"))


def _tarefas(payload):
    lista = _estado(payload, "tarefas", lambda t: isinstance(t, dict) and isinstance(t.get("arquivo") or "", str)
                    and isinstance(t.get("sha256") or "", str))
    return None if lista is None else dict((t["arquivo"], t.get("sha256") or "") for t in lista if t.get("arquivo"))


LEITORES = {"pacotes": _pacotes, "portas": _portas, "servicos_habilitados": _servicos, "contas": _contas,
            "tarefas": _tarefas}


def comparar(referencia, atual):
    """
    {kind: notice} for each kind of data. A notice is {"situacao": "igual" |
    "diferente" | "nao_coletado", "acrescentados", "retirados", "alterados",
    "contagem"}; nao_coletado when either capture lacks that kind of data.

    [F-571] What one side did not read is not a difference: the tasks of the folders of at
    that an older agent did not read, the items after a cut and a file with no SHA-256.
    """
    saida = {}
    for tipo in TIPOS:
        a, b = LEITORES[tipo](referencia), LEITORES[tipo](atual)
        if a is None or b is None:
            saida[tipo] = {"situacao": "nao_coletado", "contagem": 0,
                           "falta_na": "referencia" if a is None else "captura"}
            continue
        if tipo == "tarefas" and not (_leu_as_pastas_do_at(referencia) and _leu_as_pastas_do_at(atual)):
            a, b = (dict((k, v) for k, v in x.items() if not k.startswith(_FONTES_NOVAS)) for x in (a, b))
        if tipo == "portas":
            # The ports a cut list left out are not a difference; those of other programs are.
            em_a, em_b = _programas_cortados(referencia), _programas_cortados(atual)
            a, b = (dict((k, v) for k, v in x.items() if k in y or k.partition(" ")[0] not in cortados)
                    for x, y, cortados in ((a, b, em_b), (b, a, em_a)))
        corte_a, corte_b = _cortada(referencia, tipo), _cortada(atual, tipo)
        acrescentados = [] if corte_a else sorted(k for k in b if k not in a)
        retirados = [] if corte_b else sorted(k for k in a if k not in b)
        alterados = sorted(k for k in b if k in a and a[k] != b[k]
                           and not (tipo == "tarefas" and "" in (a[k], b[k])))
        contagem = len(acrescentados) + len(retirados) + len(alterados)
        if not contagem and (corte_a or corte_b):
            saida[tipo] = {"situacao": "nao_coletado", "contagem": 0,
                           "falta_na": "referencia" if corte_a else "captura"}
            continue
        saida[tipo] = {"situacao": "diferente" if contagem else "igual", "contagem": contagem,
                       # [F-787, F-788] What the lists below do not have, and why.
                       "total": {"acrescentados": len(acrescentados), "retirados": len(retirados),
                                 "alterados": len(alterados)},
                       "sem_conferir": [k for k, corte in (("acrescentados", corte_a), ("retirados", corte_b))
                                        if corte],
                       "acrescentados": acrescentados[:MAX_LISTADOS], "retirados": retirados[:MAX_LISTADOS],
                       "alterados": [{"item": k, "referencia": a[k], "captura": b[k]}
                                     for k in alterados[:MAX_LISTADOS]]}
    return saida
