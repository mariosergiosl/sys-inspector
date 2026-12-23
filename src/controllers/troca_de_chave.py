# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/troca_de_chave.py
# DESCRIPTION: [F-506] Change of the signing key of an agent on the custody screen:
#              what changes, what to check before accepting it, and the approval
#              or the refusal, only for the administrator. Same effect as
#              --approve-agent-key and --refuse-agent-key.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import html
import urllib.parse as urlparse

from src.core import autenticacao as aut
from src.core.chaves_agentes import ORIGEM_APROVADA, TEXTO_DA_GUARDA, ErroDeChave
from src.core.custody import SIG_CHAVE_DIVERGENTE, SIG_VERIFICADA
from src.core.i18n import t

ROTA = "/admin/chaves-agentes"
ANCORA = "troca-de-chave"
RESULTADOS = {
    "aprovada": ("#4ec9b0", "Troca de chave aprovada. As capturas que esperavam por ela passam a "
                            "conferir."),
    "mudou": ("#ff8c42", "Nada foi aprovado: a chave pendente nao e mais a que estava na tela. "
                         "Confira a impressao digital abaixo."),
    "marcar": ("#ff8c42", "Nada foi aprovado: marque a confirmacao antes de aprovar."),
    "recusada": ("#4ec9b0", "Troca de chave recusada. A chave recusada nao volta a ficar pendente, e as "
                            "capturas assinadas com ela continuam marcadas."),
    "mudou-recusa": ("#ff8c42", "Nada foi recusado: a chave pendente nao e mais a que estava na tela. "
                                "Confira a impressao digital abaixo."),
    "marcar-recusa": ("#ff8c42", "Nada foi recusado: marque a confirmacao antes de recusar."),
}


def _esc(valor):
    return html.escape(str(valor if valor is not None else ""), quote=True)


def onde(guarda):
    """Where the agent says a key is kept, in the request language."""
    return t(TEXTO_DA_GUARDA.get(guarda or "", guarda))


def pode_aprovar(principal):
    """Whether who is asking may accept the new key of an agent."""
    return aut.pode((principal or {}).get("perfil"), aut.GERIR_USUARIOS)


def aviso_do_resultado(resultado):
    """Line with the result of the last approval or refusal, or ""."""
    if resultado not in RESULTADOS:
        return ""
    cor, texto = RESULTADOS[resultado]
    return "<p style='color:%s'>%s</p>" % (cor, _esc(t(texto)))


def formulario(agent_uuid, chave, recusar, lista=False):
    """
    Form that approves, or refuses, the key waiting. The fingerprint goes along: a key that
    changed since the screen was opened is not accepted.
    PARAMETER lista: True goes back to the screen of all hosts.
    """
    if recusar:
        confirma = t("Confirmei com o responsavel pelo host que esta troca nao foi feita por ele. "
                     "A chave recusada nao podera ser aprovada depois.")
        botao = "<button class='btn' type='submit' style='border-color:#ff4d4d;color:#ff4d4d'>&#10007; %s</button>"
        botao %= _esc(t("Recusar a chave nova"))
    else:
        confirma = t("Confirmei com o responsavel pelo host que esta troca foi feita de proposito.")
        botao = "<button class='btn' type='submit'>&#10003; %s</button>" % _esc(t("Aprovar a chave nova"))
    return ("<form method='post' action='%s' style='margin:10px 0 0'>%s%s"
            "<input type='hidden' name='agent_uuid' value='%s'>"
            "<input type='hidden' name='impressao' value='%s'>"
            "<label style='display:block;margin-bottom:8px'><input type='checkbox' "
            "name='conferi' value='1' required> %s</label>%s</form>"
            % (ROTA, "<input type='hidden' name='acao' value='recusar'>" if recusar else "",
               "<input type='hidden' name='volta' value='lista'>" if lista else "",
               _esc(agent_uuid), _esc(chave["pendente_impressao"]), _esc(confirma), botao))


def quadro(agent_uuid, chave, principal, momento, resultado=""):
    """
    HTML of the change of key: the result of the last action and, with a key waiting,
    both keys, what to check and the button.

    PARAMETER chave: ChavesDosAgentes.chave().
    PARAMETER momento: function that writes an instant (_fmt_ts of the panel).
    """
    saida = aviso_do_resultado(resultado)
    if not (chave or {}).get("pendente_impressao"):
        return saida
    if chave.get("pendente_assinada"):
        prova = t("A troca pendente esta assinada pela chave atual, que fica no TPM. Mesmo assim "
                  "depende de aprovacao, porque o root do host pode pedir assinaturas ao TPM.")
    else:
        prova = t("A troca nao esta assinada pela chave atual. Isso acontece quando o agente e "
                  "reinstalado, e tambem quando outra maquina se passa por ele.")
    linhas = "".join(
        "<tr><td style='padding:3px 14px 3px 0;color:#a0a0a0'>%s</td><td><code>%s</code></td>"
        "<td style='padding-left:14px'>%s</td><td style='padding-left:14px'>%s</td></tr>" % colunas
        for colunas in (
            (_esc(t("Chave cadastrada")), _esc(chave["impressao"]), _esc(onde(chave.get("guarda"))),
             _esc(t("desde")) + " " + momento(chave.get("registrada_em"))),
            (_esc(t("Chave nova")), _esc(chave["pendente_impressao"]),
             _esc(onde(chave.get("pendente_guarda"))),
             _esc(t("recebida em")) + " " + momento(chave.get("pendente_desde")))))
    if pode_aprovar(principal):
        acao = (formulario(agent_uuid, chave, False)
                + "<div style='margin:20px 0 0;border-top:1px solid #333'>%s</div>"
                % formulario(agent_uuid, chave, True))
    else:
        acao = "<p style='color:#ffd166;margin:8px 0 0'>%s</p>" % _esc(
            t("So um administrador do painel pode aprovar a chave nova."))
    return saida + (
        "<div id='%s' style='border:1px solid #ff8c42;border-radius:4px;padding:10px 14px;"
        "background:#1b1b1b;margin:10px 0;overflow-x:auto'><b style='color:#ff8c42'>%s</b>"
        "<table style='width:auto;margin:8px 0'>%s</table><div>%s</div>"
        "<div style='color:#bbb;margin-top:6px'>%s</div>%s</div>"
        % (ANCORA, _esc(t("Troca de chave esperando aprovacao")), linhas, _esc(prova),
           _esc(t("Para conferir no host: a chave nova aparece no log do agente como \"Agent signing "
                  "key\". Sem aprovar, as capturas continuam guardadas, marcadas como assinadas com "
                  "chave diferente da cadastrada.")), acao))


def problema_da_linha(registro, conferencia, viva, chave, momento):
    """
    What to add to the problem of a capture that arrived signed by a key that was not
    the enrolled one: (HTML, settled). None when this is not the case.
    """
    if (conferencia or {}).get("signature_status") != SIG_CHAVE_DIVERGENTE or not chave:
        return None
    impressao = (registro or {}).get("agent_key_fingerprint")
    recusa = (chave.get("recusadas") or {}).get(impressao) if impressao else None
    aceita = impressao == chave["impressao"] or impressao in (chave.get("anteriores") or {})
    # [F-510] Refused and later enrolled by the administrator: it counts as an enrolled one.
    if recusa and not aceita:
        return "%s %s" % (_esc(t("Assinada com uma chave recusada em")),
                          momento(recusa.get("recusada_em"))), False
    if impressao and impressao == chave.get("pendente_impressao"):
        return "<a href='#%s'>%s</a>" % (ANCORA, _esc(t("ver a troca e aprovar"))), False
    dona = (chave if impressao == chave["impressao"]
            else (chave.get("anteriores") or {}).get(impressao))
    if not dona or (viva or {}).get("assinatura") != SIG_VERIFICADA:
        return None
    if dona.get("origem") != ORIGEM_APROVADA:
        return None
    return "%s %s" % (_esc(t("Resolvido: a chave foi aprovada em")),
                      momento(dona.get("registrada_em"))), True


def aprovar(h, controller, principal):
    """POST /admin/chaves-agentes: accepts, or refuses with acao=recusar, the pending key shown."""
    from src.controllers.painel_acesso import _endereco, _redireciona, ler_formulario
    from src.controllers.server_controller import id_valido
    campos = ler_formulario(h) or {}
    alvo, impressao = campos.get("agent_uuid") or "", campos.get("impressao") or ""
    if not id_valido(alvo):
        h._responde_erro(400, "Agente invalido.")
        return
    recusar = campos.get("acao") == "recusar"
    if campos.get("conferi") != "1":
        resultado = "marcar-recusa" if recusar else "marcar"
    else:
        try:
            if recusar:
                controller.chaves.recusar_pendente(alvo, principal["nome"], impressao or "-")
                resultado = "recusada"
            else:
                controller.chaves.aprovar_pendente(alvo, principal["nome"], impressao or "-")
                resultado = "aprovada"
        except ErroDeChave:
            resultado = "mudou-recusa" if recusar else "mudou"
        controller.acessos.registrar(
            principal["nome"], _endereco(h), alvo,
            "troca de chave do agente recusada" if recusar else "troca de chave do agente aprovada",
            None, None, tipo="administracao",
            resultado="ok" if resultado in ("aprovada", "recusada") else "sem efeito",
            detalhe=impressao[:80], perfil=principal["perfil"])
    destino = "/custodia" if campos.get("volta") == "lista" else "/custodia/" + urlparse.quote(alvo, safe="")
    _redireciona(h, "%s?troca=%s" % (destino, resultado))
