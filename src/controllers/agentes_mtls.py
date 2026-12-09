# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/agentes_mtls.py
# DESCRIPTION: Lado do servidor da identidade por agente (F-035, F-036):
#              conferencia do certificado de cliente apresentado na porta dos
#              agentes, registro (CSR com token de registro) e troca do
#              certificado (CSR autenticado pelo certificado atual).
#
#              Modos (server.agent_auth_mode):
#              - token: so o token compartilhado (o de antes);
#              - hibrido: certificado ou token, para migrar sem derrubar
#                ninguem;
#              - mtls: so certificado; o token deixa de valer.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import time

from src.core import mtls

PATH_ENROLL = "/api/v1/enroll"
PATH_RENEW = "/api/v1/cert/renew"
CORPO_MAXIMO = 16384


def _peer_der(h):
    try:
        return h.connection.getpeercert(binary_form=True)
    except Exception:
        return None


def autorizado_pelo_certificado(h, controller):
    """
    True quando o pedido veio com certificado de agente valido. Guarda o uuid
    do certificado em h.agente_do_certificado, para conferir contra o corpo.
    """
    h.agente_do_certificado = None
    h.certificado_recusado = False
    cert = getattr(controller, "certificados", None)
    if cert is None or getattr(h.server, "papel", "ambos") != "agentes":
        return False
    der = _peer_der(h)
    if not der:
        return False
    try:
        ident = mtls.identidade(der)
    except Exception:
        h.certificado_recusado = True
        return False
    ok, motivo = cert.autorizar(ident)
    if not ok:
        # [AUD-141] Certificado apresentado e recusado (revogado, vencido,
        # trocado fora da janela): o pedido nao cai no token compartilhado.
        h.certificado_recusado = True
        controller.logger.warning("[MTLS] Certificate of %s refused: %s",
                                  ident.get("agent_uuid"), motivo)
        return False
    h.agente_do_certificado = ident["agent_uuid"]
    return True


_RECUSAS = {}
JANELA_DAS_RECUSAS = 600


def _registrar_recusa(endereco, agora=None):
    """
    [AUD-147] Recusa de registro vai ao registro encadeado no maximo uma vez
    por endereco a cada JANELA_DAS_RECUSAS: o pedido e publico, e cada linha
    gravada fica para sempre. O log do servidor continua com todas.
    """
    agora = time.time() if agora is None else agora
    if len(_RECUSAS) > 5000:
        _RECUSAS.clear()
    if agora - _RECUSAS.get(endereco, 0) < JANELA_DAS_RECUSAS:
        return False
    _RECUSAS[endereco] = agora
    return True


def _corpo(h):
    try:
        tamanho = int(h.headers.get("Content-Length") or 0)
    except ValueError:
        return None
    if tamanho <= 0 or tamanho > CORPO_MAXIMO:
        return None
    try:
        return json.loads(h.rfile.read(tamanho).decode("utf-8"))
    except Exception:
        return None


def _emitir(controller, csr, agent_uuid, trocando):
    with open(controller.ca_dos_agentes[0], "rb") as arq:
        ca_pem = arq.read()
    with open(controller.ca_dos_agentes[1], "rb") as arq:
        chave = arq.read()
    pem, meta = mtls.assinar_pedido(csr, ca_pem, chave, agent_uuid,
                                    dias=controller.validade_do_certificado)
    controller.certificados.registrar(meta, trocando=trocando)
    return pem, meta


def registrar_agente(h, controller):
    """POST /api/v1/enroll: CSR com token de registro; devolve o certificado."""
    if getattr(controller, "certificados", None) is None or \
            getattr(h.server, "papel", "ambos") != "agentes":
        h._reply({"status": "mtls_disabled"}, status=404)
        return
    dados = _corpo(h) or {}
    agent_uuid = str(dados.get("agent_uuid") or "")
    cabecalho = h.headers.get("Authorization") or ""
    token = cabecalho[7:].strip() if cabecalho.startswith("Bearer ") else ""
    if not mtls.UUID_SEGURO.match(agent_uuid) or not dados.get("csr_pem"):
        h._reply({"status": "bad_request"}, status=400)
        return
    from src.controllers.server_controller import agente_permitido
    if not agente_permitido(controller.config, agent_uuid):
        # [AUD-149] O registro segue a mesma lista de agentes da ingestao.
        h._reply({"status": "agent_not_allowed"}, status=403)
        return
    if not controller.certificados.consumir_token(token, agent_uuid):
        controller.logger.warning("[MTLS] Enrollment refused for %s", agent_uuid)
        if _registrar_recusa(h.client_address[0]):
            controller.acessos.registrar("agente " + agent_uuid, h.client_address[0], "",
                                         "registro de agente", agent_uuid, None,
                                         tipo="administracao", resultado="recusado",
                                         detalhe="token invalido, vencido ou esgotado")
        h._reply({"status": "unauthorized"}, status=401)
        return
    try:
        pem, meta = _emitir(controller, dados["csr_pem"], agent_uuid, trocando=True)
    except Exception as exc:
        h._reply({"status": "bad_csr", "detail": str(exc)[:200]}, status=400)
        return
    controller.acessos.registrar("agente " + agent_uuid, h.client_address[0], "",
                                 "registro de agente", agent_uuid, None, tipo="administracao",
                                 resultado="ok", detalhe="serie %s" % meta["serial"][:16])
    with open(controller.ca_dos_agentes[0], "r") as arq:
        ca = arq.read()
    h._reply({"cert_pem": pem.decode("ascii"), "agent_ca_pem": ca, "expires": meta["ate"]},
             status=201)


def renovar_certificado(h, controller):
    """POST /api/v1/cert/renew: troca autenticada pelo certificado atual."""
    if not autorizado_pelo_certificado(h, controller):
        h._reply({"status": "unauthorized"}, status=401)
        return
    ident = mtls.identidade(_peer_der(h))
    if controller.certificados.situacao(ident["serial"]) != mtls.ATIVO:
        # [AUD-149] Certificado ja trocado so vale na janela de transicao; nao
        # pede outra troca.
        h._reply({"status": "certificate_not_active"}, status=409)
        return
    dados = _corpo(h) or {}
    try:
        pem, meta = _emitir(controller, dados.get("csr_pem") or "", h.agente_do_certificado,
                            trocando=True)
    except Exception as exc:
        h._reply({"status": "bad_csr", "detail": str(exc)[:200]}, status=400)
        return
    controller.acessos.registrar("agente " + h.agente_do_certificado, h.client_address[0], "",
                                 "troca de certificado", h.agente_do_certificado, None,
                                 tipo="administracao", resultado="ok",
                                 detalhe="serie %s" % meta["serial"][:16])
    h._reply({"cert_pem": pem.decode("ascii"), "expires": meta["ate"]})
