# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/tela_custodia.py
# DESCRIPTION: [F-511] Custody screen of all hosts: which ones have a change of key
#              waiting for a decision, which ones have captures stored with a problem
#              and which ones have nothing pending.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import html
import threading
import time

from src.controllers import troca_de_chave
from src.core.custody import conferencia_viva_guardada, recebida_em
from src.core.i18n import t

# Captures stored after the last opening are read again, because the check is written
# after the row; older ones only when the cache expires.
JANELA_RELIDA = 500
VALIDADE = 3600
ESPERANDO, COM_PROBLEMA, SEM_CONFERENCIA, SEM_PENDENCIA = range(4)
SITUACOES = {
    ESPERANDO: ("troca de chave esperando aprovacao", "#ff8c42"),
    COM_PROBLEMA: ("com problema na gravacao", "#ff4d4d"),
    SEM_CONFERENCIA: ("sem captura conferida", "#a0a0a0"),
    SEM_PENDENCIA: ("nada pendente", "#6bcB77"),
}


def _esc(valor):
    return html.escape(str(valor if valor is not None else ""), quote=True)


class ProblemasDeCustodia(object):
    """
    Captures stored with a custody problem, or without the check, by host.

    Reading the custody of every capture takes seconds in a large database: it is read
    whole once per VALIDADE, and each opening reads only what arrived since the last one.
    """

    def __init__(self, relogio=time.time):
        self._trava = threading.Lock()
        self._relogio = relogio
        self._linhas, self._ultimo, self._lido_em = {}, 0, None

    def por_host(self, db):
        """{uuid: [row, ...]} with the rows of get_custody_problems."""
        with self._trava:
            agora = self._relogio()
            if self._lido_em is None or not 0 <= agora - self._lido_em < VALIDADE:
                self._linhas, self._ultimo, self._lido_em = {}, 0, agora
            desde = max(0, self._ultimo - JANELA_RELIDA)
            lido = db.get_custody_problems(desde)
            if lido is None:
                # Not measured is not "no problem": the next opening reads it all.
                self._lido_em = None
                return None
            self._linhas = dict((i, l) for i, l in self._linhas.items() if i <= desde)
            for linha in lido["linhas"]:
                self._linhas[linha["id"]] = linha
            self._ultimo = max(self._ultimo, lido["ultimo"])
            saida = {}
            for i in sorted(self._linhas):
                saida.setdefault(self._linhas[i]["agent_uuid"], []).append(self._linhas[i])
            return saida


def _em_aberto(linha, chave):
    """Whether the problem stands: one settled by the approval of the key does not count."""
    check = linha["check"] or {}
    problemas = check.get("problemas") or []
    if len(problemas) != 1:
        return bool(problemas)
    viva = conferencia_viva_guardada(linha["custody"], chave, check, recebida_em(linha)) if chave and linha["custody"] else None
    extra = troca_de_chave.problema_da_linha(linha["custody"], check, viva, chave, str)
    return not (extra and extra[1])


def resumo_dos_hosts(controller, cache):
    """
    One dictionary per host, the ones that need a decision first. "com_problema" and
    "sem_conferencia" are None when the database could not be read.
    """
    problemas = cache.por_host(controller.db)
    contagem = controller.db.contar_capturas_por_host() or {}
    agentes = dict((a.get("uuid"), a) for a in controller.db.get_fleet_status() or [])
    chaves = controller.chaves.todas()
    saida = []
    for uuid in sorted(set(agentes) | set(contagem)):
        chave = chaves.get(uuid)
        total = contagem.get(uuid) or 0
        com_problema = sem_conferencia = ultimo = None
        if problemas is not None:
            linhas = problemas.get(uuid) or []
            abertas = [l for l in linhas if l["check"] and _em_aberto(l, chave)]
            com_problema = len(abertas)
            sem_conferencia = sum(1 for l in linhas if not l["check"])
            ultimo = abertas[-1]["collected_at"] if abertas else None
        if (chave or {}).get("pendente_impressao"):
            situacao = ESPERANDO
        elif com_problema:
            situacao = COM_PROBLEMA
        elif com_problema is None or total <= sem_conferencia:
            situacao = SEM_CONFERENCIA
        else:
            situacao = SEM_PENDENCIA
        saida.append({"uuid": uuid, "info": agentes.get(uuid) or {}, "chave": chave, "total": total,
                      "com_problema": com_problema, "sem_conferencia": sem_conferencia,
                      "ultimo_problema": ultimo, "situacao": situacao})
    return sorted(saida, key=lambda h: (h["situacao"], str(h["info"].get("hostname") or h["uuid"]).lower()))


def _numero(valor):
    return "<span style='color:#a0a0a0'>%s</span>" % _esc(t("nao lido")) if valor is None else "%d" % valor


def _quadro_das_trocas(hosts, principal, celulas, momento):
    """Table of the changes waiting: both keys in full, and each decision in its own cell."""
    pode = troca_de_chave.pode_aprovar(principal)
    linhas = ""
    for h in hosts:
        chave = h["chave"]
        prova = (t("assinada pela chave atual") if chave.get("pendente_assinada")
                 else t("sem assinatura da chave atual"))
        if pode:
            decisao = "".join(
                "<td style='vertical-align:top'><details><summary style='cursor:pointer;white-space:nowrap;color:%s'>%s</summary>"
                "%s</details></td>" % (cor, _esc(t(rotulo)),
                                       troca_de_chave.formulario(h["uuid"], chave, recusar, lista=True))
                for cor, rotulo, recusar in (("#4ec9b0", "Aprovar", False), ("#ff4d4d", "Recusar", True)))
        else:
            decisao = "<td colspan='2'>%s</td>" % _esc(
                t("So um administrador do painel pode aprovar a chave nova."))
        linhas += (
            "<tr class='item'>%s<td><div>%s <code>%s</code></div><div>%s <code>%s</code></div></td>"
            "<td>%s<br><span style='color:%s'>%s</span></td><td>%s</td>%s</tr>"
            % (celulas(h["info"], h["uuid"]), _esc(t("Chave cadastrada")), _esc(chave["impressao"]),
               _esc(t("Chave nova")), _esc(chave["pendente_impressao"]),
               _esc(troca_de_chave.onde(chave.get("pendente_guarda"))),
               "#a0a0a0" if chave.get("pendente_assinada") else "#ffd166", _esc(prova),
               momento(chave.get("pendente_desde")), decisao))
    return (
        "<div id='trocas' style='border:1px solid #ff8c42;border-radius:4px;padding:10px 14px;"
        "background:#1b1b1b;margin:10px 0;overflow-x:auto'><b style='color:#ff8c42'>%s</b>"
        "<div style='color:#bbb;margin:6px 0'>%s</div>"
        "<table><thead><tr><th>Host</th><th>IP</th><th>ID</th><th>%s</th><th>%s</th><th>%s</th>"
        "<th colspan='2'>%s</th></tr></thead><tbody>%s</tbody></table></div>"
        % (_esc(t("Troca de chave esperando aprovacao")),
           _esc(t("Confira cada chave nova com o responsavel pelo host. Ela aparece no log do agente "
                  "como \"Agent signing key\".")),
           _esc(t("Chaves")), _esc(t("Onde fica a chave nova")), _esc(t("Recebida em")),
           _esc(t("Decisao")), linhas))


def corpo(hosts, principal, celulas, momento, resultado=""):
    """
    HTML of the screen.

    PARAMETER celulas: function (info, uuid) with the Host, IP and ID cells.
    PARAMETER momento: function that writes an instant.
    PARAMETER resultado: result of the last approval or refusal.
    """
    saida = troca_de_chave.aviso_do_resultado(resultado)
    contagem = [sum(1 for h in hosts if h["situacao"] == s) for s in sorted(SITUACOES)]
    saida += "<p>%s</p>" % _esc(
        t("%d host(s): %d com troca de chave esperando, %d com problema na gravacao, %d sem captura "
          "conferida, %d sem nada pendente.") % tuple([len(hosts)] + contagem))
    esperando = [h for h in hosts if h["situacao"] == ESPERANDO]
    tambem = sum(1 for h in esperando if h["com_problema"])
    if tambem:
        # [F-736] Each host is counted once above; the change that waits hid the problem of the write.
        saida += "<p style='color:#ff4d4d'>%s</p>" % _esc(
            t("Dos hosts com troca de chave esperando, %d tambem tem problema na gravacao.") % tambem)
    if esperando:
        saida += _quadro_das_trocas(esperando, principal, celulas, momento)
    linhas = ""
    for h in hosts:
        texto, cor = SITUACOES[h["situacao"]]
        linhas += (
            "<tr class='item'>%s<td data-sort='%d'><span style='color:%s'>%s</span></td><td>%d</td>"
            "<td data-sort='%d'>%s</td><td data-sort='%.0f'>%s</td><td data-sort='%d'>%s</td>"
            "<td><a class='btn' href='/custodia/%s'>&#128279; %s</a></td></tr>"
            % (celulas(h["info"], h["uuid"]), h["situacao"], cor, _esc(t(texto)), h["total"],
               -1 if h["com_problema"] is None else h["com_problema"], _numero(h["com_problema"]),
               h["ultimo_problema"] or 0,
               momento(h["ultimo_problema"]) if h["ultimo_problema"] else "&ndash;",
               -1 if h["sem_conferencia"] is None else h["sem_conferencia"], _numero(h["sem_conferencia"]),
               _esc(h["uuid"]), _esc(t("abrir a cadeia"))))
    return saida + (
        "<p style='color:#a0a0a0'>%s</p><div style='overflow-x:auto'><table class='si-ordenavel'><thead><tr><th>Host</th><th>IP</th>"
        "<th>ID</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead>"
        "<tbody>%s</tbody></table></div>"
        % (_esc(t("Os numeros vem da conferencia feita quando cada captura foi gravada. A serie inteira e "
                  "as assinaturas sao conferidas de novo ao abrir a cadeia do host.")),
           _esc(t("Situacao")), _esc(t("Capturas")), _esc(t("Com problema")), _esc(t("Ultimo problema")),
           _esc(t("Nao conferidas")), _esc(t("Cadeia")), linhas))
