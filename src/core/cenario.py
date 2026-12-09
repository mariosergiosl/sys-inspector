# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/cenario.py
# DESCRIPTION: Fluxo do cenario de teste na tela: em que estado a rodada esta
#              (aguardando, montando, ativo, encerrado), ha quanto tempo roda,
#              quanto falta, qual captura ela produziu, e a afericao do
#              termometro (o que o cenario gerou contra o que a captura viu).
#
# WHY:         Conferencia em 2026-11-23 (F-357 a F-363 do backlog):
#              depois de clicar no cenario nao dava para saber se ele estava
#              rodando, quando acabava, nem achar o relatorio dele; e o
#              resultado do termometro nao aparecia em lugar nenhum. Norma dele:
#              o cenario gera todos os cenarios e a ferramenta detecta todos.
#
# NOTES:       Compativel com Python 3.6. Nao toca no banco: recebe as linhas
#              ja lidas e devolve dados ou HTML.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import html
import json
import re
import time

from src.core.detection_check import (check_detection, OK, NAO_GERADO,
                                      NAO_VISTO, SEM_ROTULO)

# Pedido SEM duracao registrada: e rodada anterior a 2026-11-23, quando o
# servidor nao mandava a duracao e o agente usava 300 s. Pedido novo sempre
# traz a duracao (server.chaos_duration, padrao 90 s).
DURACAO_PADRAO = 300

# Estados da rodada na tela.
AGUARDANDO = "aguardando"      # pedido na fila, o agente ainda nao buscou
MONTANDO = "montando"          # entregue ao agente: cenario subindo e captura
ATIVO = "ativo"                # captura feita, cenario ainda de pe
ENCERRADO = "encerrado"        # passou do fim previsto
FALHOU = "falhou"
CANCELADO = "cancelado"

_COR = {AGUARDANDO: "#7fb3d5", MONTANDO: "#ffd166", ATIVO: "#ff8c42",
        ENCERRADO: "#6bcB77", FALHOU: "#ff4d4d", CANCELADO: "#9aa0a6"}

# [F-365] O que cada cor da faixa quer dizer, na ordem em que a rodada anda.
# A mesma tabela alimenta a dica da faixa e a legenda da tela Cenarios.
SIGNIFICADO_DA_COR = (
    (AGUARDANDO, "azul", "pedido na fila: o agente ainda nao buscou"),
    (MONTANDO, "amarelo", "entregue ao agente: cenario subindo e captura em curso"),
    (ATIVO, "laranja", "captura feita: o cenario segue de pe ate o fim previsto"),
    (ENCERRADO, "verde", "o cenario terminou"),
    (FALHOU, "vermelho", "a rodada falhou: o motivo esta no registro de comandos"),
    (CANCELADO, "cinza", "pedido cancelado antes de rodar"),
)


def dica_das_cores():
    """Texto da dica (title) da faixa, uma linha por cor."""
    return "Cores da faixa:\n" + "\n".join(
        "%s: %s" % (nome, texto) for _e, nome, texto in SIGNIFICADO_DA_COR)


def legenda_das_cores():
    """Legenda visivel das cores da faixa, para a tela Cenarios."""
    itens = "".join(
        "<span style='display:inline-flex;align-items:center;gap:4px;"
        "margin-right:12px'><span style='width:10px;height:10px;border-radius:2px;"
        "background:%s;display:inline-block'></span>%s</span>"
        % (_COR[e], _esc(texto)) for e, _nome, texto in SIGNIFICADO_DA_COR)
    return ("<div class='legenda-cores' style='font-size:11px;color:#aaa;"
            "margin:4px 0 10px'><b style='color:#ccc'>Cores da faixa:</b> %s</div>"
            % itens)


# Nome do modulo no log do chaos_maker -> o que ele planta, para dizer em
# portugues o que ficou de fora.
MODULOS = {
    "NET": "rede (trafego TCP/UDP/DNS)",
    "FW": "firewall (conexoes bloqueadas)",
    "DISK": "disco (carga de E/S)",
    "PROC": "processos (zumbi, binario apagado, caminho gravavel)",
    "FANO": "fanotify (falso EDR)",
    "CONT": "conteiner",
    "GPU": "mineracao",
    "ROOTKIT": "rootkit de kernel (modulo escondido)",
}


def _esc(valor):
    """Escapa para HTML."""
    return html.escape("" if valor is None else str(valor), quote=True)


def duracao_do_pedido(params):
    """Duracao pedida para o cenario, em segundos (padrao 300)."""
    if isinstance(params, str):
        try:
            params = json.loads(params or "{}")
        except ValueError:
            params = {}
    try:
        return int((params or {}).get("duration") or DURACAO_PADRAO)
    except (TypeError, ValueError):
        return DURACAO_PADRAO


def estado_da_rodada(cmd, agora=None):
    """
    Estado de uma rodada de cenario a partir da linha do comando.

    PARAMETER cmd: dict da tabela agent_commands (status, created_at,
              delivered_at, finished_at, params, result).
    Devolve dict com estado, inicio, fim_previsto, duracao, decorrido, restante.
    O inicio e a entrega ao agente: o script sobe em segundos depois dela.
    """
    agora = time.time() if agora is None else agora
    status = cmd.get("status")
    duracao = duracao_do_pedido(cmd.get("params"))
    inicio = cmd.get("delivered_at")
    fim = (float(inicio) + duracao) if inicio else None
    if status == "PENDING":
        estado = AGUARDANDO
    elif status == "CANCELLED":
        estado = CANCELADO
    elif status == "FAILED":
        estado = FALHOU
    elif status == "SENT":
        estado = MONTANDO
    elif fim and agora < fim:
        estado = ATIVO
    else:
        estado = ENCERRADO
    return {"estado": estado, "inicio": inicio, "fim_previsto": fim,
            "duracao": duracao,
            "decorrido": (agora - float(inicio)) if inicio else None,
            "restante": max(0.0, fim - agora) if fim else None,
            "pedido_em": cmd.get("created_at"), "id": cmd.get("id")}


def captura_da_rodada(cmd, capturas, ate=None):
    """
    Captura que a rodada produziu (dict com id e timestamp): a primeira de tipo
    "chaos" do mesmo agente gravada depois da entrega do comando e antes da
    rodada seguinte. None quando ainda nao chegou.

    Rodada falha ou cancelada nao produz captura: ate 2026-11-23 ela era ligada
    a captura da rodada seguinte (AUD-060).

    PARAMETER capturas: dicts com id, timestamp e capture_type do agente.
    PARAMETER ate: entrega da rodada seguinte do mesmo agente, ou None.
    """
    if cmd.get("status") in ("FAILED", "CANCELLED", "PENDING"):
        return None
    inicio = cmd.get("delivered_at")
    if not inicio:
        return None
    candidatas = [c for c in capturas or []
                  if c.get("capture_type") == "chaos"
                  and float(c.get("timestamp") or 0) >= float(inicio) - 5
                  and (ate is None
                       or float(c.get("timestamp") or 0) < float(ate) - 5)]
    if not candidatas:
        return None
    return min(candidatas, key=lambda c: float(c.get("timestamp") or 0))


def _hora(epoch):
    """
    Data e hora de um instante (AAAA-MM-DD HH:MM:SS); "?" quando o instante
    nao foi registrado. [UX-026] So a hora nao dizia o dia de um cenario
    antigo.
    """
    if epoch in (None, ""):
        return "?"
    return datetime.datetime.fromtimestamp(float(epoch)).strftime("%Y-%m-%d %H:%M:%S")


def _dur(segundos):
    """
    Duracao legivel. Ate uma hora em minutos e segundos; depois em horas e
    minutos, e a partir de um dia em dias e horas (em 2026-12-03 um pedido
    de 31 horas aparecia como "1902m27s").
    """
    s = int(max(0, segundos or 0))
    if s >= 86400:
        return "%dd %dh" % (s // 86400, (s % 86400) // 3600)
    if s >= 3600:
        return "%dh %02dm" % (s // 3600, (s % 3600) // 60)
    m, s = divmod(s, 60)
    return "%dm%02ds" % (m, s) if m else "%ds" % s


# Atualiza "ha quanto tempo" e "quanto falta" a cada segundo, sem recarregar.
# Autocontido: a pagina do relatorio nao carrega o JS do painel.
JS_CONTAGEM = (
    "<script>(function(){function d(s){s=Math.max(0,Math.floor(s));"
    "if(s>=86400)return Math.floor(s/86400)+'d '+Math.floor(s%86400/3600)+'h';"
    "if(s>=3600){var mm=Math.floor(s%3600/60);"
    "return Math.floor(s/3600)+'h '+(mm<10?'0':'')+mm+'m';}"
    "var m=Math.floor(s/60),x=s%60;return m?m+'m'+(x<10?'0':'')+x+'s':x+'s';}"
    "function t(){var n=Date.now()/1000;"
    "document.querySelectorAll('[data-cen-desde]').forEach(function(e){"
    "e.textContent=d(n-parseFloat(e.getAttribute('data-cen-desde')));});"
    "document.querySelectorAll('[data-cen-ate]').forEach(function(e){"
    "var r=parseFloat(e.getAttribute('data-cen-ate'))-n;"
    "e.textContent=r>0?d(r):'encerrando';});}"
    "if(!document.getElementById('cen-estilo')){var st=document.createElement"
    "('style');st.id='cen-estilo';st.textContent='@keyframes cenPulso{0%{box-"
    "shadow:0 0 0 0 rgba(255,140,66,.4)}70%{box-shadow:0 0 0 6px transparent}}'"
    ";document.head.appendChild(st);}"
    "if(!window.__cenTick){window.__cenTick=1;setInterval(t,1000);}t();})();"
    "</script>")


def render_faixa(est, agent_uuid, captura=None, host="", compacta=False):
    """
    Faixa do estado da rodada: o que acontece, ha quanto tempo, quanto falta e
    o link para o relatorio da captura do cenario.

    PARAMETER est: saida de estado_da_rodada.
    PARAMETER compacta: versao de uma linha, para a tabela do painel.
    """
    e = est["estado"]
    cor = _COR.get(e, "#888")
    quem = (" em <b>%s</b>" % _esc(host)) if host else ""
    # Aceita a captura como dict (id, timestamp) ou so o id.
    captura_id = captura.get("id") if isinstance(captura, dict) else captura
    captura_ts = captura.get("timestamp") if isinstance(captura, dict) else None
    # Rodada entregue sem hora de entrega registrada: diz isso em vez de
    # quebrar a pagina (AUD-053).
    if e in (MONTANDO, ATIVO, ENCERRADO) and not est.get("inicio"):
        texto = ("&#9760; Cenario%s: entregue ao agente, hora de entrega nao "
                 "registrada" % quem)
        e = "sem_hora"
    if e == AGUARDANDO:
        texto = ("&#9760; Cenario pedido%s: aguardando o agente buscar o "
                 "pedido (pedido ha <span data-cen-desde='%d'>%s</span>)"
                 % (quem, int(est["pedido_em"] or 0),
                    _dur(time.time() - float(est["pedido_em"] or 0))))
    elif e == "sem_hora":
        pass
    elif e == MONTANDO:
        texto = ("&#9760; Cenario%s MONTANDO e capturando: ha "
                 "<span data-cen-desde='%d'>%s</span>"
                 % (quem, int(est["inicio"]), _dur(est["decorrido"])))
    elif e == ATIVO:
        texto = ("&#9760; CENARIO ATIVO%s: rodando ha "
                 "<span data-cen-desde='%d'>%s</span> de %s, faltam "
                 "<b><span data-cen-ate='%d'>%s</span></b> (termina as %s)"
                 % (quem, int(est["inicio"]), _dur(est["decorrido"]),
                    _dur(est["duracao"]), int(est["fim_previsto"]),
                    _dur(est["restante"]), _hora(est["fim_previsto"])))
        # [F-366] A rodada tem UMA captura, feita logo depois de o cenario
        # subir; o cenario segue de pe ate o fim, sem outra captura. Sem esta
        # frase, "faltam 1m48s" ao lado de um relatorio pronto confundia.
        if captura_ts:
            texto += (" &middot; captura ja feita as %s (unica da rodada)"
                      % _hora(captura_ts))
    elif e == ENCERRADO:
        texto = ("&#9760; Ultimo cenario%s: %s a %s (%s), encerrado"
                 % (quem, _hora(est["inicio"]), _hora(est["fim_previsto"]),
                    _dur(est["duracao"])))
    elif e == FALHOU:
        texto = "&#9760; Cenario%s FALHOU: ver o registro de comandos" % quem
    else:
        texto = "&#9760; Cenario%s cancelado" % quem
    if captura_id and e != "sem_hora":
        texto += (" &middot; <a href='/agent/%s?capture=%s' style='color:%s;"
                  "font-weight:bold'>abrir o relatorio do cenario</a>"
                  % (_esc(agent_uuid), _esc(captura_id), cor))
    elif e in (MONTANDO, ATIVO):
        texto += " &middot; relatorio assim que a captura chegar"
    texto += (" &middot; <a href='/log?agent=%s' style='color:#888'>registro "
              "de comandos</a>" % _esc(agent_uuid))
    cor = _COR.get(e, cor)
    destaque = e in (AGUARDANDO, MONTANDO, ATIVO)
    # [UX-026] Moldura so com o cenario em andamento; encerrado vira uma linha
    # discreta com os links. O texto quebra linha: a tabela de Hosts nao ganha
    # rolagem lateral por causa dele.
    estilo = ("display:block;margin-top:4px;padding:%s;border-radius:4px;"
              "font-size:%s;border:1px solid %s;color:%s;white-space:normal;"
              "overflow-wrap:break-word;%s"
              % ("3px 6px" if compacta else "8px 14px",
                 "11px" if compacta else "13px",
                 cor if destaque else "transparent",
                 cor if destaque else "#a0a0a0",
                 ("background:rgba(255,140,66,0.12);"
                  "animation:cenPulso 2s infinite;") if destaque else ""))
    # A animacao vem do JS_CONTAGEM, uma vez por pagina: um <style> por faixa
    # repetia o mesmo @keyframes (AUD-060).
    return ("<span class='faixa-cenario' style='%s' title='%s'>%s</span>%s"
            % (estilo, _esc(dica_das_cores()), texto, JS_CONTAGEM))


# ------------------------------------------------------------------------------
# TERMOMETRO: o que o cenario gerou contra o que a captura viu
# ------------------------------------------------------------------------------
_RE_PULADO = re.compile(r"\[(?:TYPE)\]\s*\[(\w+)\]\s*SKIPPED\s*(.*)")
_RE_ERRO = re.compile(r"\[ERR\]\s*\[(\w+)\]\s*(.*)")
# [UX-043] Linha que o chaos_maker imprime com os modulos que ele tem e liga
# nesta rodada; script anterior a 2.0.0 nao a imprime.
_RE_MODULOS = re.compile(r"SI_MODULES:([A-Z0-9 ]*)(?:\(chaos_maker ([^)]*)\))?")


def modulos_do_log(texto):
    """
    Modulos pulados e com erro, lidos do log da rodada do chaos_maker.

    Devolve dict: pulados (modulo -> motivo), erros (modulo -> mensagem),
    gateway (bool: trava de gateway ativa), rootkit_carregado (bool),
    modulos (lista dos modulos da rodada, ou None quando o script nao a
    imprime) e versao_script.
    """
    limpo = re.sub(r"\x1b\[[0-9;]*m", "", texto or "")
    pulados, erros = {}, {}
    modulos, versao = None, None
    for linha in limpo.splitlines():
        m = _RE_MODULOS.search(linha)
        if m:
            modulos = m.group(1).split()
            versao = (m.group(2) or "").strip() or None
            continue
        m = _RE_PULADO.search(linha)
        if m:
            pulados[m.group(1)] = m.group(2).strip(" ()") or "pulado"
            continue
        m = _RE_ERRO.search(linha)
        if m:
            erros[m.group(1)] = m.group(2).strip()
    return {"pulados": pulados, "erros": erros,
            "gateway": "SAFE_ON_GATEWAY" in limpo,
            "rootkit_carregado": "sysinspector_demo_hide carregado" in limpo,
            "modulos": modulos, "versao_script": versao}


def aferir(chaos_check, processos, findings):
    """
    Afericao do termometro para a captura de um cenario.

    PARAMETER chaos_check: o que o agente gravou na captura (ps do host no
              instante da captura e o resumo do log da rodada).
    Devolve dict com as linhas por artefato, os modulos pulados ou com erro e
    o resumo; None quando a captura nao traz chaos_check (captura anterior).
    """
    if not isinstance(chaos_check, dict):
        return None
    conferencia = check_detection(chaos_check.get("ps") or "",
                                  processos or {}, achados=findings or [])
    log = chaos_check.get("log") or {}
    linhas = list(conferencia["results"])
    # Rootkit: o artefato nao e um processo, e o modulo escondido que a camada
    # S5 do coletor de rootkit tem de acusar.
    if log.get("rootkit_carregado"):
        visto = any("sysinspector_demo_hide" in json.dumps(f)
                    for f in findings or [])
        linhas.append({"artifact": "sysinspector_demo_hide",
                       "description": "modulo de kernel que se esconde da lista",
                       "expected_label": "rootkit", "state": OK if visto
                       else NAO_VISTO, "requires": "", "tool_missing": False,
                       "labels": []})
    falhas = [l for l in linhas if l["state"] in (NAO_VISTO, SEM_ROTULO)]
    return {"linhas": linhas, "falhas": falhas,
            "pulados": log.get("pulados") or {},
            "erros": log.get("erros") or {},
            "gateway": bool(log.get("gateway")),
            "modulos": log.get("modulos"), "versao_script": log.get("versao_script"),
            "log_lido": bool(log),
            "duracao": chaos_check.get("duracao")}


# [UX-043] Modulo do cenario (o codigo que o log do chaos_maker usa em
# "[NET] SKIPPED") que cria cada artefato, para o motivo de "nao gerado" sair
# na propria linha da tabela.
_MODULO_DO_ARTEFATO = (
    ("artifact_net.py", "NET"), ("artifact_fw.py", "FW"), ("artifact_io.py", "DISK"),
    ("artifact_unsafe.py", "PROC"), ("artifact_zombie.py", "PROC"), ("nice_test_low", "PROC"),
    ("deleted_sleep", "PROC"), ("artifact_fano.py", "EDR"), ("fake_edr", "EDR"),
    ("victim_loader", "EDR"), ("kryptominer", "GPU"), ("probe_f436_", "PROBES"),
    ("atomic_", "ATOMIC"), ("si_chaos_renomeado", "ATOMIC"), ("sysinspector_demo_hide", "ROOTKIT"),
)


def modulo_do_artefato(nome):
    """Codigo do modulo do cenario que cria o artefato, ou '' se desconhecido."""
    for prefixo, modulo in _MODULO_DO_ARTEFATO:
        if (nome or "").startswith(prefixo):
            return modulo
    return ""


def motivo_nao_gerado(linha, afericao, idioma=None):
    """
    [UX-043] Por que o artefato nao foi gerado, para a propria linha: falta de
    ferramenta, erro ou modulo pulado (do log da rodada), ou fora da janela.
    """
    from src.core.i18n import t
    if linha.get("tool_missing") and linha.get("requires"):
        return t("sem %s no host", idioma) % linha["requires"]
    modulo = modulo_do_artefato(linha.get("artifact"))
    erros = afericao.get("erros") or {}
    pulados = afericao.get("pulados") or {}
    if modulo and modulo in erros:
        return t("erro no modulo: %s", idioma) % erros[modulo]
    if modulo and modulo in pulados:
        motivo = pulados[modulo]
        if motivo and motivo != "pulado":
            return t("modulo pulado: %s", idioma) % motivo
        return t("modulo pulado nesta rodada", idioma)
    modulos = afericao.get("modulos")
    if modulo and modulos is not None and modulo not in modulos:
        return t("modulo %s ausente no chaos_maker deste agente (versao %s)", idioma) % (
            modulo, afericao.get("versao_script") or "?")
    if modulo and modulos is None and afericao.get("log_lido"):
        # Script anterior a lista de modulos: o modulo pode nem existir nele.
        return t("chaos_maker deste agente anterior a 2.0.0: o modulo %s pode nao existir nele",
                 idioma) % modulo
    return t("nao estava em execucao na janela da captura", idioma)


def render_aferimento(afericao):
    """Bloco do termometro no relatorio da captura de cenario."""
    if afericao is None:
        return ""
    simbolo = {OK: ("detectado", "#6bcB77"),
               NAO_GERADO: ("nao gerado", "#ababab"),
               NAO_VISTO: ("NAO DETECTADO", "#ff4d4d"),
               SEM_ROTULO: ("visto sem o sinal esperado", "#ffd166")}
    linhas = ""
    for l in afericao["linhas"]:
        rot, cor = simbolo.get(l["state"], (_esc(l["state"]), "#949494"))
        if l["state"] == NAO_GERADO:
            rot = "%s (%s)" % (rot, _esc(motivo_nao_gerado(l, afericao)))
        obs = l["description"]
        if l["state"] == SEM_ROTULO:
            # [UX-043] Diz o que faltou; antes, "(esperava )" quando a
            # expectativa era a tecnica e nao a marca.
            from src.core.detection_check import o_que_faltou
            from src.core.i18n import t
            obs += " (%s %s)" % (t("esperava"), o_que_faltou(l))
        linhas += ("<tr><td><code>%s</code></td><td style='color:%s;"
                   "font-weight:bold'>%s</td><td>%s</td></tr>"
                   % (_esc(l["artifact"]), cor, rot, _esc(obs)))
    fora = ""
    for mod, motivo in sorted(afericao["pulados"].items()):
        fora += ("<li><b>%s</b>: pulado (%s)</li>"
                 % (_esc(MODULOS.get(mod, mod)), _esc(motivo)))
    for mod, msg in sorted(afericao["erros"].items()):
        fora += ("<li><b>%s</b>: <span style='color:#ff4d4d'>erro</span> "
                 "(%s)</li>" % (_esc(MODULOS.get(mod, mod)), _esc(msg)))
    n_ok = sum(1 for l in afericao["linhas"] if l["state"] == OK)
    n_ger = sum(1 for l in afericao["linhas"] if l["state"] != NAO_GERADO)
    if afericao["falhas"]:
        veredito = ("<b style='color:#ff4d4d'>%d artefato(s) gerado(s) e NAO "
                    "detectado(s)</b>" % len(afericao["falhas"]))
    elif fora:
        veredito = ("<b style='color:#ffd166'>tudo o que foi gerado foi "
                    "detectado (%d de %d), mas o cenario NAO rodou completo"
                    "</b>" % (n_ok, n_ger))
    else:
        veredito = ("<b style='color:#6bcB77'>cenario completo: %d de %d "
                    "detectados</b>" % (n_ok, n_ger))
    # [UX-021] Recolhido, com o veredito no resumo, para a aba abrir nos
    # achados; abre sozinho so quando ha artefato gerado e nao detectado, a
    # mesma regra do bloco "Fora da janela" (D-044).
    return ("<details class='termometro'%s style='border:1px solid #ff8c42;"
            "border-radius:6px;padding:10px 14px;margin:8px 0;"
            "background:rgba(255,140,66,0.06)'>"
            "<summary style='font-size:14px;cursor:pointer'>&#9760; Afericao do "
            "cenario de teste: %s</summary><div style='margin-top:6px'>"
            "%s<table style='font-size:12px;width:100%%'><thead><tr>"
            "<th style='text-align:left'>Artefato</th><th style='text-align:"
            "left'>Resultado</th><th style='text-align:left'>O que e</th></tr>"
            "</thead><tbody>%s</tbody></table></div></details>"
            % (" open" if afericao["falhas"] else "", veredito,
               ("<div style='font-size:12px;margin-bottom:6px'>Modulos que NAO "
                "rodaram nesta rodada:<ul style='margin:4px 0'>%s</ul></div>"
                % fora) if fora else "", linhas))
