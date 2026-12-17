# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/probes/selecao.py
# DESCRIPTION: Choice of the probe engine when the agent starts (D-051).
#
#              daemon.probe_engine:
#                auto     (default) CO-RE when the host allows it (BTF, ring
#                         buffer, libbpf 1.x, object present); BCC otherwise,
#                         or when loading CO-RE fails.
#                core     CO-RE only; without it, the agent runs with no probes and says so.
#                bcc      BCC only.
#                comparar CO-RE feeds the capture and BCC runs alongside only
#                         counting events, for the first daemon.probe_compare_captures
#                         captures (F-454); SLE and openSUSE only.
#
#              The engine used and the reason go to the log and to the report: the
#              capture states which engine produced it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

MOTORES = ("auto", "core", "bcc", "comparar")
CAPTURAS_COMPARADAS_PADRAO = 3


def modo_do_motor(config):
    """daemon.probe_engine validated; an unknown value becomes auto."""
    valor = str(((config or {}).get("daemon") or {}).get("probe_engine") or "auto").lower()
    return valor if valor in MOTORES else "auto"


def _carregar(backend):
    """carregar() that returns the error instead of raising it."""
    try:
        backend.carregar()
        return None
    except Exception as exc:
        return "%s: %s" % (type(exc).__name__, str(exc)[:200])


def _criar_core(log):
    from src.probes.backend_core import BackendCore
    return BackendCore(log=log)


def _criar_bcc(log):
    from src.probes.backend import BackendBcc
    return BackendBcc(log=log)


def criar_motor(config, log=print, disponivel=None, criar_core=_criar_core,
                criar_bcc=_criar_bcc):
    """
    Loads the engine per daemon.probe_engine. Returns (backend, info,
    secondary): the loaded backend or None; info with "modo", "motor", "motivo"
    and "tentativas"; secondary is the BCC loaded in comparar mode, or None.
    """
    if disponivel is None:
        from src.probes.backend_core import disponivel
    modo = modo_do_motor(config)
    info = {"modo": modo, "motor": None, "motivo": "", "tentativas": []}
    ordem = {"auto": ("core", "bcc"), "core": ("core",), "bcc": ("bcc",),
             "comparar": ("core",)}[modo]
    backend = None
    for motor in ordem:
        if motor == "core":
            pode, por_que = disponivel()
            if not pode:
                info["tentativas"].append({"motor": "core", "erro": por_que})
                log("[*] Motor de sondas: CO-RE indisponivel (%s)" % por_que)
                continue
            candidato = criar_core(log)
        else:
            candidato = criar_bcc(log)
        erro = _carregar(candidato)
        if erro:
            info["tentativas"].append({"motor": motor, "erro": erro})
            log("[!] Motor de sondas: %s falhou ao carregar: %s" % (motor, erro))
            continue
        backend = candidato
        info["motor"] = motor
        break
    if backend is None:
        info["motivo"] = "nenhum motor de sondas carregou: " + "; ".join(
            "%s (%s)" % (t["motor"], t["erro"]) for t in info["tentativas"])
        return None, info, None
    if info["tentativas"]:
        info["motivo"] = "%s depois de: %s" % (info["motor"], "; ".join(
            "%s (%s)" % (t["motor"], t["erro"]) for t in info["tentativas"]))
    else:
        info["motivo"] = {"core": "CO-RE disponivel neste host",
                          "bcc": "BCC pedido na configuracao" if modo == "bcc"
                          else "BCC"}[info["motor"]]
    secundario = None
    if modo == "comparar":
        candidato = criar_bcc(log)
        erro = _carregar(candidato)
        if erro:
            info["comparacao"] = "BCC nao carregou para comparar: %s" % erro
        else:
            secundario = candidato
            info["comparacao"] = "BCC carregado para comparar"
    log("[+] Motor de sondas: %s (%s)" % (info["motor"], info["motivo"]))
    return backend, info, secundario
