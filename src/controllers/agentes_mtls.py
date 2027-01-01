# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/agentes_mtls.py
# DESCRIPTION: Server side of the per-agent identity (F-035, F-036):
#              check of the client certificate presented on the agents
#              port, registration (CSR with a registration token) and certificate
#              renewal (CSR authenticated by the current certificate).
#
#              Modes (server.agent_auth_mode):
#              - token: only the shared token (the previous behavior);
#              - hibrido: certificate or token, to migrate without dropping
#                anyone;
#              - mtls: certificate only; the token stops being valid.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import time
from collections import OrderedDict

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
    True when the request came with a valid agent certificate. Keeps the
    certificate uuid in h.agente_do_certificado, to check against the body.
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
        # [AUD-141] Certificate presented and refused (revoked, expired,
        # renewed outside the window): the request does not fall back to the shared token.
        h.certificado_recusado = True
        controller.logger.warning("[MTLS] Certificate of %s refused: %s",
                                  ident.get("agent_uuid"), motivo)
        return False
    h.agente_do_certificado = ident["agent_uuid"]
    return True


def token_de_quem_tem_certificado(h, controller, agent_uuid):
    """
    True when the request came with the shared token in the name of an agent that has a
    valid certificate: until 2026-12-29 the hybrid mode accepted it, and whoever had the
    token could speak for an agent already migrated.
    """
    if getattr(h, "agente_do_certificado", None) or getattr(controller, "modo_dos_agentes", "token") == "token":
        return False
    certificados = getattr(controller, "certificados", None)
    if certificados is None or not certificados.tem_valido(agent_uuid):
        return False
    controller.logger.warning("[MTLS] Shared token refused for %s: the agent has a valid certificate. If the host "
                              "lost it, revoke it or issue a registration token bound to this uuid", agent_uuid)
    if _registrar_recusa("token " + agent_uuid):
        controller.acessos.registrar("agente " + agent_uuid, h.client_address[0], "", "token do agente",
                                     agent_uuid, None, tipo="administracao", resultado="recusado",
                                     detalhe="token compartilhado; o agente tem certificado valido")
    return True


_RECUSAS = OrderedDict()        # {address: instant}, oldest first
JANELA_DAS_RECUSAS = 600
MAX_RECUSAS = 5000

# [F-683] The agent asks for the renewal at most every 10 minutes. Each answer issues a
# certificate and writes a row that stays, so whoever holds one cannot ask without end.
RENOVACOES_POR_HORA = 8


def _registrar_recusa(endereco, agora=None):
    """
    [AUD-147] A registration refusal goes to the chained record at most once
    per address every JANELA_DAS_RECUSAS: the request is public, and each row
    written stays forever. The server log keeps all of them.
    """
    agora = time.time() if agora is None else agora
    # [F-689] Only what is past the window leaves, then the oldest one. The whole list used to
    # be emptied, and every address went back to the record.
    while _RECUSAS and agora - next(iter(_RECUSAS.values())) >= JANELA_DAS_RECUSAS:
        _RECUSAS.popitem(last=False)
    if endereco in _RECUSAS:
        return False
    while len(_RECUSAS) >= MAX_RECUSAS:
        _RECUSAS.popitem(last=False)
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


def _emitir(controller, csr, agent_uuid):
    with open(controller.ca_dos_agentes[0], "rb") as arq:
        ca_pem = arq.read()
    with open(controller.ca_dos_agentes[1], "rb") as arq:
        chave = arq.read()
    pem, meta = mtls.assinar_pedido(csr, ca_pem, chave, agent_uuid,
                                    dias=controller.validade_do_certificado)
    controller.certificados.registrar(meta)
    return pem, meta


def registrar_agente(h, controller):
    """POST /api/v1/enroll: CSR with a registration token; returns the certificate."""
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
        # [AUD-149] Registration follows the same agent list as ingestion.
        h._reply({"status": "agent_not_allowed"}, status=403)
        return
    ja_registrado = controller.certificados.tem_ativo(agent_uuid)
    if not controller.certificados.consumir_token(token, agent_uuid,
                                                  exigir_vinculo=ja_registrado):
        if ja_registrado:
            # [REV-003] A token without a bound uuid serves new agents only: it
            # used to issue a certificate for the uuid of an agent in use and
            # replace its certificate. Reinstalling needs a token bound to the uuid.
            controller.logger.warning("[MTLS] Enrollment refused for %s: the agent already has "
                                      "an active certificate and the token is not bound to it",
                                      agent_uuid)
            if _registrar_recusa("registrado " + h.client_address[0]):
                controller.acessos.registrar("agente " + agent_uuid, h.client_address[0], "",
                                             "registro de agente", agent_uuid, None,
                                             tipo="administracao", resultado="recusado",
                                             detalhe="agente ja registrado; token sem vinculo ao uuid")
            h._reply({"status": "agent_already_enrolled"}, status=409)
            return
        controller.logger.warning("[MTLS] Enrollment refused for %s", agent_uuid)
        if _registrar_recusa(h.client_address[0]):
            controller.acessos.registrar("agente " + agent_uuid, h.client_address[0], "",
                                         "registro de agente", agent_uuid, None,
                                         tipo="administracao", resultado="recusado",
                                         detalhe="token invalido, vencido ou esgotado")
        h._reply({"status": "unauthorized"}, status=401)
        return
    try:
        pem, meta = _emitir(controller, dados["csr_pem"], agent_uuid)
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
    """POST /api/v1/cert/renew: authenticated renewal with the current certificate."""
    if not autorizado_pelo_certificado(h, controller):
        h._reply({"status": "unauthorized"}, status=401)
        return
    ident = mtls.identidade(_peer_der(h))
    if controller.certificados.situacao(ident["serial"]) != mtls.ATIVO:
        # [AUD-149] A certificate whose replacement was already used is only valid in the
        # transition window; it does not ask for another renewal.
        h._reply({"status": "certificate_not_active"}, status=409)
        return
    if controller.certificados.emitidos_desde(h.agente_do_certificado, time.time() - 3600) >= RENOVACOES_POR_HORA:
        controller.logger.warning("[MTLS] Renewal refused for %s: %d certificates issued in the last hour",
                                  h.agente_do_certificado, RENOVACOES_POR_HORA)
        h._reply({"status": "too_many_renewals"}, status=429)
        return
    dados = _corpo(h) or {}
    try:
        controller.certificados.encerrar_pendentes(ident["serial"], time.time() - 3600)
        pem, meta = _emitir(controller, dados.get("csr_pem") or "", h.agente_do_certificado)
    except Exception as exc:
        h._reply({"status": "bad_csr", "detail": str(exc)[:200]}, status=400)
        return
    controller.acessos.registrar("agente " + h.agente_do_certificado, h.client_address[0], "",
                                 "troca de certificado", h.agente_do_certificado, None,
                                 tipo="administracao", resultado="ok",
                                 detalhe="serie %s" % meta["serial"][:16])
    h._reply({"cert_pem": pem.decode("ascii"), "expires": meta["ate"]})
