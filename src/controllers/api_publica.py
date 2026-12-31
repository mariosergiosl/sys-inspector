# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/api_publica.py
# DESCRIPTION: Public read API of the server, in JSON, under /api/pub/v1/.
#              Access only by token (Authorization: Bearer si_...), created in
#              /conta; the profile is that of the token owner. Read only: hosts,
#              capture list, findings of a capture and recent findings.
#              Every opening of capture content goes to the access record,
#              as on the screens (C-184).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import threading
import time
import urllib.parse as urlparse

from src.core.entrada_do_agente import inteiro_do_texto

VERSAO_DA_API = "1"
PREFIXO = "/api/pub/v1"
LIMITE_PADRAO = 50
LIMITE_MAXIMO = 500
# Recent findings decrypt one capture per host: a ceiling so the query does not
# become a mass read (D-032).
HOSTS_POR_CONSULTA = 50
JANELA_PADRAO = 86400

SEVERIDADES = ("Info", "Low", "Medium", "High", "Critical")

ROTAS = {
    "/hosts": "hosts conhecidos e a situacao da ultima captura",
    "/captures": "capturas por periodo (?agent=, ?since=, ?until=, ?limit=)",
    "/captures/<id>": "metadados e achados de uma captura",
    "/findings": "achados da ultima captura de cada host (?agent=, ?min_severity=)",
}


def _responde(h, status, dados, cabecalhos=()):
    corpo = json.dumps(dados, ensure_ascii=False, default=str).encode("utf-8")
    h.send_response(status)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Content-Length", str(len(corpo)))
    for nome, valor in cabecalhos:
        h.send_header(nome, valor)
    h.end_headers()
    h.wfile.write(corpo)


def _erro(h, status, mensagem):
    _responde(h, status, {"erro": mensagem})


def _numero(valor, padrao, minimo=None, maximo=None, inteiro=True):
    """Reads a numeric parameter; ValueError with a message when invalid."""
    if valor is None or valor == "":
        return padrao
    try:
        n = int(valor) if inteiro else float(valor)
    except (TypeError, ValueError):
        raise ValueError("parametro numerico invalido: %r" % (valor,))
    if n != n or n in (float("inf"), float("-inf")):
        # NaN and infinity would come out in the JSON as invalid literals.
        raise ValueError("parametro numerico invalido: %r" % (valor,))
    if minimo is not None and n < minimo:
        n = minimo
    if maximo is not None and n > maximo:
        n = maximo
    return n


def _resumo_do_host(item):
    return {"uuid": item.get("uuid"), "hostname": item.get("hostname"),
            "fqdn": item.get("fqdn"), "ip_address": item.get("ip_address"),
            "os": item.get("os_info"), "status": item.get("status"),
            "last_seen": item.get("last_seen"), "last_capture": item.get("last_capture"),
            "alert_score": item.get("alert_score"), "is_alert": bool(item.get("is_alert")),
            "findings": item.get("findings") or {}}


def _achado(f):
    """Finding fields exposed by the API (the raw evidence stays on the screen)."""
    return {"fingerprint": f.get("fingerprint"), "title": f.get("title"),
            "severity": f.get("severity"), "source": f.get("source"),
            "category": f.get("category"), "target": f.get("target"),
            "description": f.get("description"), "technique": f.get("technique"),
            "confidence": f.get("confidence"), "recommendation": f.get("recommendation"),
            "references": f.get("references") or [], "referral": f.get("referral") or {}}


def _filtra(achados, minimo):
    if not minimo:
        return achados
    corte = SEVERIDADES.index(minimo)
    return [f for f in achados if f.get("severity") in SEVERIDADES[corte:]]


def _achados_da_captura(h, controller, meta):
    """Decrypts the capture, records the access and returns the list of findings."""
    bruto = controller.db.get_snapshot_details(meta["id"])
    dados = controller.decrypt(bruto) if bruto else None
    if not isinstance(dados, dict):
        return None
    h._registrar_acesso(controller, meta["agent_uuid"], meta["id"],
                        acao="leu os achados pela API")
    return [_achado(f) for f in (dados.get("findings") or []) if isinstance(f, dict)]


def atender(h, controller):
    """GET /api/pub/v1/...: the gatekeeper already checked the token and the profile."""
    if h.command != "GET":
        _erro(h, 405, "A API publica e so de leitura (GET).")
        return
    url = urlparse.urlparse(h.path)
    rota = url.path.rstrip("/")
    consulta = dict((k, v[0]) for k, v in urlparse.parse_qs(url.query).items())
    try:
        if not rota.startswith(PREFIXO):
            _erro(h, 404, "Versao da API desconhecida; use %s." % PREFIXO)
        elif rota == PREFIXO:
            _responde(h, 200, {"api": "sys-inspector", "version": VERSAO_DA_API,
                               "routes": dict((PREFIXO + r, d) for r, d in ROTAS.items())})
        elif rota == PREFIXO + "/hosts":
            _hosts(h, controller)
        elif rota == PREFIXO + "/captures":
            _capturas(h, controller, consulta)
        elif rota.startswith(PREFIXO + "/captures/"):
            _captura(h, controller, rota[len(PREFIXO + "/captures/"):])
        elif rota == PREFIXO + "/findings":
            _recentes(h, controller, consulta)
        else:
            _erro(h, 404, "Rota desconhecida; a lista esta em %s." % PREFIXO)
    except ValueError as exc:
        _erro(h, 400, str(exc))


def _hosts(h, controller):
    hosts = [_resumo_do_host(i) for i in controller.db.get_fleet_status()]
    _responde(h, 200, {"count": len(hosts), "hosts": hosts})


def _agente_da_consulta(consulta):
    from src.controllers.server_controller import id_valido
    agente = consulta.get("agent") or None
    if agente is not None and not id_valido(agente):
        raise ValueError("agent invalido.")
    return agente


def _capturas(h, controller, consulta):
    agora = time.time()
    agente = _agente_da_consulta(consulta)
    ate = _numero(consulta.get("until"), agora, inteiro=False)
    desde = _numero(consulta.get("since"), ate - JANELA_PADRAO, inteiro=False)
    limite = _numero(consulta.get("limit"), LIMITE_PADRAO, 1, LIMITE_MAXIMO)
    linhas = controller.db.get_history(desde, ate, agent_filter=agente, limit=limite + 1)
    itens = [{"id": r["id"], "timestamp": r["timestamp"], "agent_uuid": r["agent_uuid"],
              "capture_type": r.get("capture_type"), "alert_score": r.get("alert_score"),
              "is_alert": bool(r.get("is_alert"))} for r in linhas[:limite]]
    _responde(h, 200, {"since": desde, "until": ate, "count": len(itens),
                       "truncated": len(linhas) > limite, "captures": itens})


def _captura(h, controller, texto_id):
    ident = inteiro_do_texto(texto_id)
    if ident is None:
        raise ValueError("id da captura invalido.")
    meta = controller.db.get_capture_meta(ident)
    if not meta:
        _erro(h, 404, "Captura inexistente.")
        return
    saida = {"id": meta["id"], "timestamp": meta["timestamp"], "agent_uuid": meta["agent_uuid"],
             "capture_type": meta.get("capture_type"), "alert_score": meta.get("alert_score"),
             "is_alert": bool(meta.get("is_alert")), "digest": meta.get("digest"),
             "previous_digest": meta.get("previous_digest"),
             "findings_summary": meta.get("findings_summary") or {}}
    if meta.get("purged_at"):
        saida["purged"] = True
        saida["findings"] = None
        _responde(h, 200, saida)
        return
    achados = _achados_da_captura(h, controller, meta)
    if achados is None:
        _erro(h, 409, "Conteudo da captura ilegivel neste servidor (chave ou lapide).")
        return
    saida["findings"] = achados
    _responde(h, 200, saida)


# [F-732] Each request of this route opens up to HOSTS_POR_CONSULTA captures, and the opening of one
# holds the interpreter: more than two at a time of the same user only delays the others.
LEITURAS_POR_USUARIO = 2
_lendo, _trava_das_leituras = {}, threading.Lock()


def _recentes(h, controller, consulta):
    usuario = (getattr(h, "principal", None) or {}).get("id")
    with _trava_das_leituras:
        if _lendo.get(usuario, 0) >= LEITURAS_POR_USUARIO:
            _responde(h, 429, {"erro": "Ja ha %d leituras deste usuario em andamento; espere terminarem."
                               % LEITURAS_POR_USUARIO}, [("Retry-After", "2")])
            return
        _lendo[usuario] = _lendo.get(usuario, 0) + 1
    try:
        _ler_recentes(h, controller, consulta)
    finally:
        with _trava_das_leituras:
            _lendo[usuario] -= 1
            if not _lendo[usuario]:
                del _lendo[usuario]


def _ler_recentes(h, controller, consulta):
    agente = _agente_da_consulta(consulta)
    minimo = consulta.get("min_severity") or ""
    if minimo and minimo not in SEVERIDADES:
        raise ValueError("min_severity deve ser um de: %s." % ", ".join(SEVERIDADES))
    resultado = []
    hosts = [i for i in controller.db.get_fleet_status()
             if i.get("last_capture") and (agente is None or i.get("uuid") == agente)]
    for item in hosts[:HOSTS_POR_CONSULTA]:
        ultima = controller.db.get_history(item["last_capture"], item["last_capture"],
                                           agent_filter=item["uuid"])
        if not ultima:
            continue
        meta = controller.db.get_capture_meta(ultima[0]["id"])
        if not meta or meta.get("purged_at"):
            continue
        achados = _achados_da_captura(h, controller, meta)
        if achados is None:
            continue
        resultado.append({"agent_uuid": item["uuid"], "hostname": item.get("hostname"),
                          "capture_id": meta["id"], "timestamp": meta["timestamp"],
                          "findings": _filtra(achados, minimo)})
    _responde(h, 200, {"count": len(resultado), "truncated": len(hosts) > HOSTS_POR_CONSULTA,
                       "hosts": resultado})
