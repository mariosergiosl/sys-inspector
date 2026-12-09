# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/probes/selecao.py
# DESCRIPTION: Escolha do motor de sondas na subida do agente (D-051).
#
#              daemon.probe_engine:
#                auto     (padrao) CO-RE quando o host permite (BTF, ring
#                         buffer, libbpf 1.x, objeto presente); BCC quando nao,
#                         ou quando a carga do CO-RE falha.
#                core     so o CO-RE; sem ele, o agente fica sem sondas e diz.
#                bcc      so o BCC.
#                comparar CO-RE alimenta a captura e o BCC roda junto so
#                         contando eventos, nas daemon.probe_compare_captures
#                         primeiras capturas (F-454); so em SLE e openSUSE.
#
#              O motor usado e o motivo vao para o log e para o relatorio: a
#              captura diz com qual motor foi feita.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

MOTORES = ("auto", "core", "bcc", "comparar")
CAPTURAS_COMPARADAS_PADRAO = 3


def modo_do_motor(config):
    """daemon.probe_engine validado; valor desconhecido vira auto."""
    valor = str(((config or {}).get("daemon") or {}).get("probe_engine") or "auto").lower()
    return valor if valor in MOTORES else "auto"


def _carregar(backend):
    """carregar() que devolve o erro em vez de levantar."""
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
    Carrega o motor conforme daemon.probe_engine. Devolve (backend, info,
    secundario): backend carregado ou None; info com "modo", "motor", "motivo"
    e "tentativas"; secundario e o BCC carregado no modo comparar, ou None.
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
