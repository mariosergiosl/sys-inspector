# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/server_controller.py
# DESCRIPTION: Controller logic for 'Server' mode.
#              Acts as the Central Manager for multiple agents.
#              - GET /: Dashboard of Agents
#              - POST /upload: Ingestion API for Agent Data
#              - GET /agent/<uuid>: View specific Agent Snapshot
#
# OPTIONS:
#
# PARAMETERS:
#   db_handler: Instance of DatabaseHandler
#   config: Configuration dictionary
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import ssl
import json
import time
import base64
import calendar
import hmac
import hashlib
import tempfile
import threading
import logging
import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import urllib.parse as urlparse

# Internal Modules
from src.exporters.html_report import generate_report
from src.exporters.web_assets import JS_COLUNAS_AJUSTAVEIS
from src.exporters import estilo_comum
from src.collectors.process_tree import ProcessTree, ProcessNode
from src.core.crypto import load_private_key, decrypt_data
from src.core.ingest import IngestQueue, process_batch
from src.core.custody import (conferir_na_ingestao, conferir_serie, conferir_assinatura,
                              conferencia_viva, ROTULO_DA_ASSINATURA, COR_DO_CARIMBO,
                              SIG_INVALIDA, SIG_CHAVE_DIVERGENTE, SIG_VERIFICADA)
from src.core.carimbo_tempo import C_DESLIGADO, C_PENDENTE
from src.core.retention import RetentionPolicy
from src.core.notify import Notifier
from src.core.capabilities import missing_for_scenarios
from src.core.events import EventStore, events_from_capture
from src.core import marca
from src.core import risk
from src.core import sqldb
from src.core import vulndb
from src.core.attack import describe, technique_url

# ------------------------------------------------------------------------------
# ALLOWLIST DE IDENTIFICADOR (C-140)
# ------------------------------------------------------------------------------
# Todo identificador que chega pela URL passa por aqui antes de virar consulta.
#
# Recuperado do web_controller removido em 2026-08-19 (commit 16d9d9d), onde
# vivia com os testes de travessia de caminho e injecao. Ao remover aquele
# controlador, a ferramenta ficou com o painel que NAO tinha a guarda: as rotas
# do servidor pegavam o uuid com `self.path.split('/')[-1]` e usavam direto.
#
# E allowlist, e nao lista de proibidos, de proposito: um uuid legitimo cabe
# inteiro em letras, digitos e hifen, entao qualquer coisa fora disso e recusada
# sem precisar prever a proxima forma de escapar.
# \Z e nao $: em Python o $ tambem casa antes de um fim de linha final, e
# "abc" seguido de quebra passava (a quebra chegava ao cabecalho Location de
# /cmdcancel).
SAFE_ID_PATTERN = re.compile(r'^[A-Za-z0-9\-]{1,64}\Z')


def id_valido(valor):
    """Se um identificador vindo da URL pode ser usado como chave de consulta."""
    return bool(valor) and bool(SAFE_ID_PATTERN.match(str(valor)))


# Teto do corpo de um pedido. Um lote de capturas cifradas e comprimidas fica
# na casa de poucos MB; o teto existe para que um Content-Length enorme nao
# faca o servidor tentar ler (e alocar) gigabytes por pedido.
MAX_CORPO_BYTES = 256 * 1024 * 1024


# Linhas exibidas na tabela da tela de custodia; a serie e conferida inteira.
LINHAS_CUSTODIA = 300


def estado_da_serie(ok, n_registros, sem_custodia, com_problema):
    """
    Cor e texto do resumo da tela de custodia.

    Verde so quando ha o que conferir e tudo conferiu. Ate 2026-11-20 a barra
    ficava verde com zero registros e com capturas sem custodia, dizendo
    "integra" sobre o que nao tinha sido medido (D-020).
    """
    if not ok:
        return "#ff4d4d", "<b>com ruptura</b>"
    if n_registros == 0:
        return "#ffd166", "nada a conferir (nenhum registro de custodia)"
    if com_problema:
        return "#ff4d4d", "elos integros, com problema na gravacao"
    if sem_custodia:
        return ("#ffd166", "integra nos registros existentes, com captura(s) "
                "sem registro de custodia")
    return "#6bcB77", "integra"


def tamanho_do_corpo(headers):
    """
    Tamanho declarado do corpo, validado.

    Devolve o inteiro (0 sem corpo), ou None quando o cabecalho nao e numero,
    e negativo ou passa de MAX_CORPO_BYTES. Ate 2026-11-20 o valor ia direto
    para rfile.read, sem teto.
    """
    try:
        tamanho = int(headers.get('Content-Length', 0) or 0)
    except (TypeError, ValueError):
        return None
    if tamanho < 0 or tamanho > MAX_CORPO_BYTES:
        return None
    return tamanho


def inteiro_da_consulta(consulta, nome, padrao, minimo=None, maximo=None):
    """
    Le um parametro inteiro da query string sem derrubar a rota.

    Valor ausente ou que nao e numero vira o padrao; fora da faixa, e limitado.
    Ate 2026-11-20 /timeline?min=abc respondia erro 500.
    """
    try:
        valor = int((consulta.get(nome) or [padrao])[0])
    except (TypeError, ValueError):
        valor = padrao
    if minimo is not None:
        valor = max(minimo, valor)
    if maximo is not None:
        valor = min(maximo, valor)
    return valor


from src.version import __version__
from src.core.correlation import (correlate, agrupar_conclusoes,
                                  agrupar_eventos)
from src.core.commands import CommandQueue, ALLOWED, STUCK_LIMIT
from src.core.tls import ensure_self_signed_cert, tls_minimo_12
from src.core.outbox import PATH_SLOT, PATH_INGEST, PATH_COMMAND_RESULT
from src.core.heartbeat import MAX_CORPO_DO_CHECKIN
from src.core.provisionamento import PATH_PUBKEY
from src.core.snapshot_diff import (diff_snapshots, classify,
                                    summarize_risk, build_timeline)
from src.exporters.html_report import _esc
# [F-062] Idioma da interface por pedido (ver src/core/i18n.py).
from src.core.i18n import (t, definir as definir_idioma, idioma_do_pedido,
                           seletor_de_idioma, traduzir_html,
                           traduzir_texto, traduzir_frase, lang_html)
from src.core import calendario
from src.controllers import painel_acesso
from src.controllers import agentes_mtls
from src.core.cenario import (estado_da_rodada, captura_da_rodada,
                              render_faixa, legenda_das_cores,
                              ATIVO, MONTANDO, AGUARDANDO)


def pedido_da_propria_origem(headers):
    """
    Se um pedido que MUDA estado veio do proprio painel.

    As acoes do operador (/cmd, /cmdcancel, /cmdclear, /priority) sao links
    GET, e com autenticacao Basic o navegador manda a credencial sozinho em
    qualquer pedido para o servidor, inclusive um disparado por outra pagina
    (uma imagem com src="https://servidor:8443/cmd/chaos/<uuid>"). Sem esta
    guarda, abrir uma pagina hostil com o painel logado enfileirava cenario
    de caos como root ou reinicio de agente (achado em 2026-11-20).

    Aceita: Sec-Fetch-Site same-origin ou none (endereco digitado,
    favorito), ou, sem esse cabecalho, Origin ou Referer com o mesmo host do
    pedido. Sem nenhum dos tres, recusa: script que queira usar a acao manda
    Referer explicito.

    PARAMETER headers: cabecalhos do pedido (mapeamento).
    """
    site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if site:
        return site in ("same-origin", "none")
    host = (headers.get("Host") or "").strip().lower()
    if not host:
        return False
    for nome in ("Origin", "Referer"):
        valor = (headers.get(nome) or "").strip()
        if valor:
            return urlparse.urlparse(valor).netloc.lower() == host
    return False


def destino_do_log(caminho):
    """
    Para onde voltar depois de cancelar um pedido: /log ou /log?agent=<uuid>.

    O uuid passa por id_valido. Ate 2026-11-20 o resto da URL depois de
    "agent=" ia direto para o cabecalho Location, sem validar.
    """
    consulta = urlparse.parse_qs(urlparse.urlparse(caminho).query)
    agente = (consulta.get("agent") or [""])[0]
    return "/log?agent=" + agente if id_valido(agente) else "/log"


def origem_da_escalada(dados):
    """[F-241] Frase curta da origem quando a captura veio de escalada."""
    esc = (dados or {}).get("escalation") or {}
    if not esc:
        return ""
    regra = ((esc.get("gatilho") or {}).get("regra")) or "?"
    return "captura de escalada (regra %s, %s de %s)" % (
        regra, esc.get("cadeia", "?"), esc.get("max_cadeia", "?"))


def itens_para_alerta(dados):
    """
    Achados de uma captura decifrada, no formato que o Notifier le.

    O Notifier escolhe por severidade e fingerprint e escreve o titulo; a
    captura decifrada traz os achados ja serializados (Finding.to_dict), com
    essas chaves. O resumo em claro que acompanha a captura so tem contagem por
    nivel e nao serve para isso.

    PARAMETER dados: captura decifrada (dict) ou None.
    Devolve a lista de achados (dicts), vazia quando nao ha.
    """
    achados = (dados or {}).get("findings") or []
    return [f for f in achados if isinstance(f, dict)]


def _so_texto(html):
    """
    [AUD-129] Texto sem marcacao, para onde HTML nao cabe (option de select):
    o formato de data das telas e HTML (local e UTC em linhas), e escapa-lo
    mostrava as tags literais.
    """
    import html as _html
    return " ".join(_html.unescape(re.sub(r"<[^>]+>", " ", html or "")).split())


def _fmt_ts(valor):
    """
    Momento da captura, data e hora completas, local e UTC.

    Delega ao formato unico da ferramenta (`_fmt_datahora`), para as telas nao
    divergirem no jeito de mostrar tempo, que num laudo forense e informacao
    sensivel: fuso omitido pode inverter a ordem de eventos entre maquinas.
    """
    return _fmt_datahora(valor, compacto=False)


def _selo_risco(score):
    """
    Risco de um processo como NIVEL nomeado, com o numero cru ao lado.

    O painel exibia o `anomaly_score` sozinho, e "130" nao diz o que pontuou nem
    quanto pesa; pior, o numero e um campo de bits e estava sendo comparado como
    magnitude, o que invertia a gravidade (ver src/core/risk.py). O rotulo passa
    a ser a leitura, e o numero continua visivel porque ele e o dado coletado: a
    interpretacao nao substitui a evidencia.

    Score sem sinal algum devolve um traco, e nao vazio: campo em branco nao
    distingue "nada foi levantado" de "nao foi avaliado" (D-020).
    """
    nivel = risk.level(score)
    if not nivel:
        return ("<span title='Avaliado: nenhum sinal de risco levantado neste "
                "processo' style='color:#949494;font-size:11px'>nada encontrado"
                "</span>")

    sinais = risk.summary(score)
    desconhecidos = risk.unknown_bits(score)
    if desconhecidos:
        sinais += (" + %d sinal(is) que esta versao ainda nao sabe nomear"
                   % bin(desconhecidos).count("1"))

    return ("<span title='%s (score %s): %s' style='background:%s;color:#000;"
            "border-radius:3px;padding:1px 7px;font-size:10px;font-weight:bold'>"
            "%s</span> <span style='color:#949494;font-size:10px'>%s</span>"
            % (_esc(nivel), _esc(score), _esc(sinais), risk.color(score),
               _esc(nivel), _esc(score)))


# ------------------------------------------------------------------------------
# IDENTIDADE VISUAL
# ------------------------------------------------------------------------------
# As telas do servidor nasceram cada uma com o seu proprio bloco de estilo, e por
# isso o painel do gerente, as telas auxiliares e o laudo pareciam tres produtos.
# Aqui ficam a paleta e o cabecalho, definidos UMA vez.
#
# Deliberadamente CSS puro e inline: sem fonte externa, sem folha adicional, sem
# framework. A pagina dos hosts recarrega a cada 30 segundos e o laudo passa de
# 10MB; identidade visual nao pode custar requisicao nem tempo de carga.
#
# As variaveis abaixo tambem consertam um defeito silencioso: o painel ja usava
# `var(--acc)` e `var(--red)` sem nunca declarar `:root`, entao a borda do botao
# no hover e o fundo do contador de comandos simplesmente nao pintavam.
_PALETA = (":root{--bg:#121212;--fg:#e0e0e0;--acc:#0078d4;--red:#ff6b6b;"
           "--grn:#51cf66;--yel:#fcc419;--gry:#949494;--acc-txt:#4da3ff;--drk:#252526;"
           "--border:#333;--cyn:#4ec9b0;}")

_CSS_IDENTIDADE = _PALETA + (
    "body{font-family:'Segoe UI','Roboto',sans-serif;background:var(--bg);"
    "color:var(--fg);font-size:13px;margin:0;padding:0}"
    ".hdr{display:flex;justify-content:space-between;align-items:center;"
    "background:#1a1a1a;border-bottom:2px solid var(--acc);padding:14px 30px}"
    ".title h1{margin:0;font-weight:300;font-size:26px;color:var(--acc-txt);"
    "letter-spacing:-0.5px}"
    ".title h1 span{font-size:0.6em;color:#949494;margin-left:10px}"
    ".subtitle{color:var(--gry);font-size:0.85em;text-transform:uppercase;"
    "letter-spacing:2px;margin-top:4px;font-weight:bold}"
    ".meta{text-align:right;color:#949494;font-size:0.9em}"
    # [F-221] Sem borda. Os botoes de navegacao seguem a mesma linguagem dos
    # icones de acao da tabela: sem caixa, o realce vem da cor no hover. A
    # borda desenhava cinco retangulos competindo com a tabela por atencao.
    ".navlink{color:var(--cyn);text-decoration:none;border:1px solid transparent;"
    "border-radius:4px;padding:4px 10px;margin-left:8px;font-size:11px;"
    "white-space:nowrap}"
    ".navlink:hover{background:#222;color:#fff}"
    ".conteudo{padding:24px 30px}"
    # Barra de controles no mesmo desenho da aba Processes do laudo: o analista
    # alterna entre as telas o tempo todo, e um controle que muda de forma a
    # cada tela obriga a reaprender onde clicar.
    ".controles{display:flex;align-items:center;flex-wrap:wrap;gap:6px;"
    "background:var(--drk);border:1px solid #444;border-radius:4px;"
    "padding:8px 12px;margin-bottom:10px}"
    ".controles .rotulo{color:#a0a0a0;font-size:10px;text-transform:uppercase;"
    "letter-spacing:1px;margin-right:4px}"
    ".sep{color:#444;margin:0 6px}"
    # Bolha de ajuda, igual a do "?" na arvore de processos.
    ".ajuda{position:relative;display:inline-block}"
    # [UX-011] Abre por clique (e Enter/Espaco), como as legendas do
    # relatorio desde AUD-032; o hover sozinho nao servia ao teclado nem ao
    # toque, e o balao sumia ao mover o mouse ate ele.
    ".ajuda>.icone{cursor:pointer;border:1px solid #555;border-radius:50%;"
    "width:18px;height:18px;display:inline-flex;align-items:center;"
    "justify-content:center;color:#aaa;font-size:11px;background:#222}"
    ".ajuda>.balao{display:none;position:absolute;right:0;top:24px;z-index:50;"
    "background:#1a1a1a;border:1px solid #555;border-radius:4px;padding:12px;"
    "width:520px;box-shadow:0 8px 24px rgba(0,0,0,.6);text-align:left}"
    ".ajuda.aberta>.balao{display:block}"
    ".ajuda>.icone:focus-visible{outline:2px solid #4ec9b0;outline-offset:2px}"
    ".ajuda .fechar-ajuda{float:right;cursor:pointer;color:#aaa;"
    "margin-left:8px;font-size:13px}"
    ".ajuda table{width:100%;border-spacing:0}"
    ".ajuda td{padding:2px 6px;font-size:11px}"
    # Selo de tecnica ATT&CK, com a mesma forma em toda tela.
    ".attck{font-family:monospace;font-size:10px;color:var(--yel);"
    "border:1px solid #555;padding:1px 6px;border-radius:3px;"
    "text-decoration:none;white-space:nowrap}"
    ".attck:hover{border-color:var(--yel);background:#222}")

# Barra de navegacao entre as telas do servidor, uma so definicao para todas.
_NAVEGACAO = (("&#127968;", "/", "Hosts"),
              ("&#128337;", "/timeline", "Linha do tempo"),
              ("&#128197;", "/calendario", "Capturas / Coletas"),
              ("&#128203;", "/queue", "Fila"),
              ("&#128220;", "/log", "Registro de comandos"),
              ("&#9760;", "/cenarios", "Cenarios"),
              # [Rodada 43] Avaliacoes do OpenSCAP de todos os hosts.
              ("&#9989;", "/conformidade", "Conformidade"),
              ("&#129513;", "/capacidades", "Capacidades"),
              ("&#128230;", "/fontes", "Fontes"),
              ("&#128465;", "/retencao", "Retencao"),
              ("&#128154;", "/saude", "Saude"),
              ("&#128202;", "/relatorios", "Relatorios"),
              # [F-037] Conta do usuario (senha, segundo fator, saida) e, por
              # perfil, usuarios, registro de acessos e certificados.
              ("&#128100;", "/conta", "Conta"))


# [F-255] Tipo de cada captura, como a barra de navegacao o diz. Os
# identificadores vem de src/core/database.py (CAPTURE_IDLE/FULL/CHAOS);
# um tipo que nao esteja aqui aparece pelo proprio nome, com aviso, e nao
# some (descarte silencioso e proibido neste projeto).
_TIPOS_DE_CAPTURA = {
    "full": ("completa", "#888",
             "Captura completa do ciclo do agente: eBPF, inventario e "
             "achados."),
    "chaos": ("cenario de teste", "#ffd166",
              "Captura feita logo depois de o chaos_maker montar o "
              "cenario de teste. Os achados desta captura foram "
              "PLANTADOS de proposito no laboratorio."),
    "escalation": ("escalada", "#ff9f43",
                   "Captura completa disparada por um gatilho (regra das sondas, "
                   "vital do host ou alarme de arquivo); fica separada das "
                   "periodicas na retencao."),
    "idle": ("ociosa", "#6a9fb5",
             "Heartbeat do modo ocioso: custo e tamanho fixos, sem a "
             "captura pesada."),
}


def _rotulo_tipo_captura(tipo):
    """
    (rotulo, cor, explicacao) do tipo de uma captura.

    PARAMETER tipo: valor de capture_type, ou None para captura gravada
              antes de a coluna existir.
    """
    if tipo is None or tipo == "":
        # D-020: "nao registrado" e um dos tres estados, e nao se presume
        # "completa" para o que nunca foi gravado.
        return ("tipo nao registrado", "#666",
                "Captura gravada antes de o tipo passar a ser registrado.")
    if tipo in _TIPOS_DE_CAPTURA:
        return _TIPOS_DE_CAPTURA[tipo]
    nome = re.sub(r"[^A-Za-z0-9_-]", "", str(tipo))[:20] or "?"
    return (nome, "#ff6b6b",
            "Tipo de captura desconhecido por esta versao do servidor.")


def _selo_tipo_captura(tipo):
    """Selo com o tipo da captura exibida, ao lado da contagem."""
    rotulo, cor, explicacao = _rotulo_tipo_captura(tipo)
    return ("<span class=\"tipo-captura\" style=\"margin:0 6px; "
            "padding:1px 7px; border:1px solid %s; border-radius:9px; "
            "font-size:10px; font-family:sans-serif; color:%s\" "
            "title=\"%s\">%s</span>" % (cor, cor, explicacao, rotulo))


# Botao da barra do relatorio no desenho dos botoes de navegacao da Manager
# (cor, borda e cantos), escrito inline porque a pagina do relatorio nao
# carrega o CSS das telas do servidor.
_ESTILO_BOTAO_BARRA = ("color:#4ec9b0;text-decoration:none;font-size:11px;"
                       "font-family:sans-serif;border:1px solid #2f4f4a;"
                       "border-radius:4px;padding:2px 7px;white-space:nowrap")


# [UX-008] Acoes do operador: caminhos que mudam estado. So por POST, vindo
# do proprio painel; o link continua no HTML e o JS_ACOES_POST o transforma
# em envio de formulario, com confirmacao nos que tem risco.
ACOES_DO_PAINEL = ('/cmd/', '/cmdcancel/', '/cmdclear/', '/priority/',
                   '/cmdcadencia/', '/cmdescalada/', '/cmdsugestoes/',
                   '/cmdretencao', '/cmdetiquetas/')

# Codigos do aviso de volta, e o texto de cada um. So estes chegam a tela: o
# valor vem da URL e nunca e repetido cru.
AVISOS_DA_ACAO = {
    "enfileirado": ("Pedido enfileirado: o agente executa no proximo check-in.",
                    "#6bcB77"),
    "recusado": ("Pedido recusado: ja existe um igual em andamento para este "
                 "agente, ou o comando nao e permitido.", "#ffd166"),
    "cancelado": ("Pedido cancelado.", "#6bcB77"),
    "etiquetas": ("Etiquetas gravadas.", "#6bcB77"),
    "fila_limpa": ("Pedidos que aguardavam foram cancelados.", "#6bcB77"),
    "prioridade": ("Prioridade alterada.", "#6bcB77"),
    "cadencia": ("Nova cadencia enfileirada: o agente aplica no proximo "
                 "check-in e grava no config.yaml dele.", "#6bcB77"),
    "cadencia_invalida": ("Cadencia recusada: capture_every precisa ser 0 ou "
                          "de 60 a 604800 segundos.", "#ff4d4d"),
    "erro": ("A acao falhou no servidor: ver o log do servidor.", "#ff4d4d"),
    "escalada": ("Ajustes da escalada gravados: o agente aplica no proximo "
                 "check-in.", "#6bcB77"),
    "sugestoes": ("Sugestoes dispensadas.", "#6bcB77"),
    "retencao": ("Retencao: pedido aplicado; ver o resultado no log do "
                 "servidor e os numeros abaixo.", "#6bcB77"),
}

# Faixa aceita e valor padrao da duracao do cenario de teste, em segundos.
# 90 s por decisao de 2026-11-23: o cenario leva ~20 s para montar, a
# captura sai em seguida, e o resto e folga para o rootkit ficar escondido
# durante a captura. Configuravel: server.chaos_duration (global) e
# server.chaos_duration_per_agent ({uuid: segundos}).
DURACAO_CENARIO_SERVIDOR = 90


def _selo_assinatura(status):
    """Assinatura de uma captura na tela de custodia (td nao se traduz: t() aqui)."""
    if not status:
        return "<span style='color:#a0a0a0'>-</span>"
    rotulo, cor = ROTULO_DA_ASSINATURA.get(status, (status, "#a0a0a0"))
    return "<span style='color:%s'>%s</span>" % (cor, _esc(t(rotulo)))


def _selo_carimbo(estado):
    """Carimbo RFC 3161 de uma captura na tela de custodia."""
    if not estado:
        return "<span style='color:#a0a0a0'>-</span>"
    return "<span style='color:%s'>%s</span>" % (COR_DO_CARIMBO.get(estado, "#a0a0a0"),
                                                 _esc(t(estado)))


def _resumo_valor_probatorio(chave, vivas, tsa):
    """Chave cadastrada, contagem das assinaturas e estado do carimbo externo."""
    if chave:
        texto = (t("Chave de assinatura cadastrada: %s (%s, %s)")
                 % (_esc(chave["impressao"]), _esc(t(chave["origem"])),
                    _fmt_ts(chave["registrada_em"])))
        if chave.get("pendente_impressao"):
            texto += ("<br><span style='color:#ff4d4d'>%s</span>"
                      % (t("Troca de chave pendente de aprovacao: %s (main.py "
                           "--approve-agent-key)") % _esc(chave["pendente_impressao"])))
    else:
        texto = t("Nenhuma chave de assinatura cadastrada para este agente: as "
                  "assinaturas nao sao conferidas.")
    conferidas = sum(1 for v in vivas.values() if v["assinatura"] == SIG_VERIFICADA)
    texto += "<br>" + t("Assinaturas conferidas agora: %d de %d.") % (conferidas, len(vivas))
    if tsa.get("enabled"):
        validos = sum(1 for v in vivas.values() if v["carimbo"] == "valido")
        texto += "<br>" + (t("Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com "
                             "carimbo valido.") % (_esc(tsa.get("url")), validos))
    else:
        texto += "<br>" + t("Carimbo de tempo RFC 3161 desligado (custody.tsa).")
    return "<span style='color:#c8c8c8'>%s</span>" % texto


def aviso_de_versao_do_agente(versao_do_agente):
    """
    [UX-043] Aviso ao lado do botao do cenario quando o agente roda versao
    diferente da do servidor: o chaos_maker vai com o agente, e um script
    antigo nao tem os modulos novos, que saem como "nao gerado".
    """
    if not versao_do_agente or str(versao_do_agente) == __version__:
        return ""
    texto = t("Agente na versao %s e servidor na %s: atualize o agente antes do cenario") % (
        versao_do_agente, __version__)
    return ("<span class='aviso-versao-agente' title='%s' style='margin-left:8px;color:#ffd166;"
            "font-size:12px'>&#9888; %s</span>" % (_esc(texto), _esc(texto)))


def duracao_do_cenario_para(config, agent_uuid):
    """
    Duracao do cenario pedida pelo painel para um agente: a do agente, se
    configurada, senao a global, senao 90 s; sempre dentro de 30 a 3600.
    """
    srv = (config or {}).get("server") or {}
    por_agente = srv.get("chaos_duration_per_agent") or {}
    valor = por_agente.get(agent_uuid) if isinstance(por_agente, dict) else None
    if valor in (None, ""):
        valor = srv.get("chaos_duration", DURACAO_CENARIO_SERVIDOR)
    try:
        valor = int(valor)
    except (TypeError, ValueError):
        valor = DURACAO_CENARIO_SERVIDOR
    return max(30, min(3600, valor))


def agente_permitido(config, agent_uuid):
    """
    [F-396] server.allowed_agents: lista de UUIDs aceitos na API do agente.

    Lista vazia ou ausente aceita todos (o comportamento de sempre). Ate
    2026-11-24 a chave existia no config.yaml e nenhum codigo a lia: quem a
    preenchia acreditava restringir os agentes e nada mudava. Lida a cada
    pedido, para a recarga de configuracao valer sem reiniciar.
    """
    lista = ((config or {}).get("server") or {}).get("allowed_agents") or []
    # [AUD-078] Escrito como texto ("uuid1, uuid2") por engano, valia como
    # "aceitar todos" sem aviso: o texto passa a ser lido como a lista.
    if isinstance(lista, str):
        lista = [p for p in re.split(r"[\s,;]+", lista) if p]
    if not isinstance(lista, (list, tuple)) or not lista:
        return True
    aceitos = set(str(x).strip().lower() for x in lista)
    return str(agent_uuid or "").strip().lower() in aceitos


SEVERIDADES_DO_PAINEL = (('Critical', '#ff4d4d'), ('High', '#ff8c42'),
                         ('Medium', '#ffd166'), ('Low', '#6bcB77'))


def celula_de_severidade(findings):
    """
    [F-224] UMA celula com as quatro severidades lado a lado. O zero continua
    VISIVEL, apenas apagado (D-020): um contador que some deixa o operador sem
    saber se e zero ou se parou de reportar.
    """
    findings = findings or {}
    sev_itens = ""
    for level, color in SEVERIDADES_DO_PAINEL:
        # Numero, e so o texto exibido e escapado: o "0" escapado e string nao
        # vazia e o teste abaixo pintava o zero (AUD-052).
        try:
            qty = int(findings.get(level, 0) or 0)
        except (TypeError, ValueError):
            qty = 0
        style = (f"background:{color}; color:#1e1e1e"
                 if qty else "background:#2a2a2a; color:#949494")
        sev_itens += (f"<span class='sev-cel' style='{style}' "
                      f"title='{_esc(t(NOME_DA_SEVERIDADE[level]))}: {qty} achado(s) na "
                      f"ultima captura'>{qty}</span>")
    return f"<td><div class='sev-bloco'>{sev_itens}</div></td>"


# [UX-034] Os mesmos nomes do filtro de criticidade (Critica, Alta, Media,
# Baixa; em ingles Critical, High, Medium, Low).
NOME_DA_SEVERIDADE = {"Critical": "Critica", "High": "Alta", "Medium": "Media", "Low": "Baixa"}


def rotulos_de_severidade():
    """Cabecalho da coluna Severidade: um rotulo sobre cada contador."""
    return ("<div class='sev-bloco sev-rotulos'>%s</div>"
            % "".join("<span class='sev-cel sev-rotulo'>%s</span>"
                      % _esc(t(NOME_DA_SEVERIDADE[nivel])) for nivel, _c in SEVERIDADES_DO_PAINEL))


def volta_da_acao(headers, padrao, aviso):
    """
    Para onde o navegador volta depois de uma acao: a pagina de onde ela foi
    disparada (Referer do MESMO host, so o caminho e a consulta), com o codigo
    do aviso. Qualquer outra origem cai no padrao. Nunca devolve URL absoluta,
    para o Location nao virar redirecionamento aberto.
    """
    destino = padrao
    ref = (headers.get("Referer") or "").strip()
    host = (headers.get("Host") or "").strip().lower()
    if ref and host:
        partes = urlparse.urlparse(ref)
        if partes.netloc.lower() == host and partes.path.startswith("/") \
                and not partes.path.startswith("//") \
                and not partes.path.startswith(ACOES_DO_PAINEL):
            destino = partes.path
            consulta = [(k, v) for k, v in urlparse.parse_qsl(partes.query)
                        if k != "aviso"]
            if consulta:
                destino += "?" + urlparse.urlencode(consulta)
    if not re.match(r"^/[A-Za-z0-9_./?=&%-]*$", destino):
        destino = padrao
    if aviso in AVISOS_DA_ACAO:
        destino += ("&" if "?" in destino else "?") + "aviso=" + aviso
    return destino


def aviso_da_acao(caminho):
    """Faixa do aviso de volta (codigo conhecido) ou texto vazio."""
    consulta = urlparse.parse_qs(urlparse.urlparse(caminho).query)
    codigo = (consulta.get("aviso") or [""])[0]
    if codigo not in AVISOS_DA_ACAO:
        return ""
    texto, cor = AVISOS_DA_ACAO[codigo]
    texto = t(texto)
    return ("<div class='aviso-acao' role='status' style='margin:8px 0;"
            "padding:7px 12px;border:1px solid %s;border-left:4px solid %s;"
            "color:%s;background:#1a1a1a;border-radius:3px;font-size:12px'>"
            "%s</div>" % (cor, cor, cor, texto))


# [UX-008, F-027] Transforma os links de acao em POST e pede confirmacao nos
# que tem risco. O aviso do cenario de teste aparece ANTES do clique valer, e
# nao num tooltip: o cenario planta artefatos e um modulo de kernel no host.
JS_ACOES_POST = (
    "<script>(function(){"
    "var PREF=['/cmd/','/cmdcancel/','/cmdclear/','/priority/'];"
    "function eAcao(a){try{var u=new URL(a.href,location.href);"
    "if(u.host!==location.host)return null;"
    "for(var i=0;i<PREF.length;i++){if(u.pathname.indexOf(PREF[i])===0)return u;}"
    "}catch(e){}return null;}"
    "var AVISO={"
    "'/cmd/chaos/':'CENARIO DE TESTE: so em host de laboratorio descartavel.\\n\\n"
    "O cenario planta artefatos de ataque no host (processos, arquivos, trafego) "
    "e carrega um modulo de kernel de demonstracao, que marca o kernel como "
    "tainted ate o proximo boot. Em host com EDR/antivirus ativo ele dispara "
    "os alertas desse produto.\\n\\nConfirmar o cenario neste host?',"
    "'/cmd/scap/':'Avaliar a conformidade com o OpenSCAP neste host?\\n\\n"
    "O agente roda o oscap no proximo check-in, com uso de CPU e disco por "
    "alguns minutos. O resultado sai na tela Conformidade.',"
    "'/cmd/restart/':'Reiniciar o agente? Uma captura em andamento e "
    "interrompida.',"
    "'/cmdclear/todos':'Cancelar todos os pedidos que aguardam, em todos os agentes? "
    "Um pedido ja entregue ao agente nao e afetado.',"
    "'/cmdclear/':'Cancelar todos os pedidos que aguardam este agente?'};"
    "document.addEventListener('click',function(ev){"
    "var a=ev.target.closest?ev.target.closest('a'):null;if(!a)return;"
    "var u=eAcao(a);if(!u)return;ev.preventDefault();"
    # [UX-032] Uma pergunta so: o aviso de agente mudo vem somado ao aviso da
    # acao, e so o primeiro aviso que casa com o caminho vale.
    "var msg=[],mudo=a.getAttribute('data-mudo');if(mudo)msg.push(mudo);"
    "for(var k in AVISO){if(u.pathname.indexOf(k)===0){msg.push(AVISO[k]);break;}}"
    "if(msg.length&&!confirm(msg.join('\\n\\n')))return;"
    "var f=document.createElement('form');f.method='POST';"
    "f.action=u.pathname+u.search;f.style.display='none';"
    # [AUD-222] Guarda a rolagem antes de enviar: a resposta recarrega a tela
    # e ela voltava ao topo a cada comando disparado num host da lista.
    "try{sessionStorage.setItem('si-rolagem',JSON.stringify({p:location.pathname,"
    "y:window.scrollY}));}catch(e){}"
    "document.body.appendChild(f);f.submit();},true);"
    # Na volta, restaura a rolagem. O retorno do comando (aviso de confirmacao)
    # e as faixas do que esta rodando ficam no topo da pagina: enquanto estao
    # fora da vista, uma copia delas fica numa caixa fixa abaixo do menu,
    # refeita a cada atualizacao da tela, com botao para recolher (estado
    # guardado na aba). Os originais continuam no lugar.
    "function siRecolhido(){try{return sessionStorage.getItem('si-topo-recolhido')==='1';}"
    "catch(e){return false;}}"
    "function siTopoOrig(){return document.querySelector('#faixas-topo')"
    "||document.querySelector('.aviso-acao');}"
    "function siTopoVer(){var c=document.getElementById('si-topo-fixo'),o=siTopoOrig();if(!c||!o)return;"
    "var mostra=!c.dataset.vazio&&o.getBoundingClientRect().bottom<40;"
    "c.style.display=mostra?'':'none';var h=mostra?c.offsetHeight:0;"
    "document.querySelectorAll('table.tab-manager thead').forEach(function(t){"
    "t.style.top=h?'calc(var(--si-menu-altura, 34px) + '+h+'px)':'';});}"
    "function siPedidos(){var g='0';try{g=sessionStorage.getItem('si-pedidos-recolhidos')||'0';}"
    "catch(e){}document.querySelectorAll('#faixas-topo details.faixas-pedidos').forEach(function(d){"
    "d.open=g!=='1';if(!d.dataset.liga){d.dataset.liga='1';d.addEventListener('toggle',function(){"
    "try{sessionStorage.setItem('si-pedidos-recolhidos',d.open?'0':'1');}catch(e){}siTopo();});}});}"
    "function siTopo(){if(!siTopoOrig())return;siPedidos();var c=document.getElementById('si-topo-fixo');"
    "if(!c){c=document.createElement('div');c.id='si-topo-fixo';c.setAttribute('role','status');"
    "c.style.cssText='position:fixed;top:var(--si-menu-altura, 34px);left:0;right:0;z-index:30;"
    "padding:2px 12px;background:#111;border-bottom:1px solid #444;max-height:40vh;overflow:auto;"
    "display:none';"
    # Seta de recolher no mesmo padrao da coluna Hostname da tabela (&#9662; aberto,
    # &#9656; recolhido), com teclado.
    "var b=document.createElement('span');b.id='si-topo-botao';b.setAttribute('role','button');"
    "b.tabIndex=0;b.style.cssText='float:left;margin:3px 8px 3px 0;cursor:pointer;color:#ffd166;"
    "font-size:13px;user-select:none;display:inline-block;width:12px';"
    "var alterna=function(ev){ev.preventDefault();try{sessionStorage.setItem('si-topo-recolhido',"
    "siRecolhido()?'0':'1');}catch(e){}siTopo();};b.addEventListener('click',alterna);"
    "b.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' ')alterna(ev);});"
    "var d=document.createElement('div');d.id='si-topo-conteudo';c.appendChild(b);c.appendChild(d);"
    "document.body.appendChild(c);window.addEventListener('scroll',siTopoVer,{passive:true});"
    "window.addEventListener('resize',siTopoVer);}"
    "var d=document.getElementById('si-topo-conteudo'),n=0;d.innerHTML='';"
    "['.aviso-acao','#faixas-topo'].forEach(function(sel){var o=document.querySelector(sel);"
    "if(o&&o.textContent.trim()){var k=o.cloneNode(true);k.removeAttribute('id');d.appendChild(k);n++;}});"
    "c.dataset.vazio=n?'':'1';var r=siRecolhido();d.style.display=r?'none':'';"
    "var b=document.getElementById('si-topo-botao');b.innerHTML=r?'&#9656;':'&#9662;';"
    "b.title=r?'Mostrar avisos':'Recolher avisos';b.setAttribute('aria-label',b.title);"
    "b.setAttribute('aria-expanded',r?'false':'true');"
    "siTopoVer();}"
    "window.siTopo=siTopo;"
    "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',siTopo);"
    "else siTopo();"
    "try{var rl=JSON.parse(sessionStorage.getItem('si-rolagem')||'null');"
    "sessionStorage.removeItem('si-rolagem');"
    "if(rl&&rl.p===location.pathname&&rl.y>0){var vai=function(){window.scrollTo(0,rl.y);siTopoVer();};"
    "if(document.readyState==='complete')vai();else window.addEventListener('load',vai);}"
    "}catch(e){}"
    # O aviso de volta aparece uma vez: tira o codigo da URL, para a recarga
    # automatica da tela nao repeti-lo.
    "try{var q=new URLSearchParams(location.search);if(q.has('aviso')){"
    "q.delete('aviso');var r=q.toString();history.replaceState(null,'',"
    "location.pathname+(r?'?'+r:'')+location.hash);}}catch(e){}"
    "})();</script>")


def js_acoes_post():
    """JS_ACOES_POST com os avisos de confirmacao no idioma do pedido (AUD-215)."""
    return traduzir_html(JS_ACOES_POST)


# [UX-011, F-214] Manager viva sem recarregar a pagina, e linhas que o
# operador fixa e reordena. A ordem fica no navegador (localStorage): e
# preferencia de quem olha, nao dado dos hosts. A atualizacao troca so o corpo
# da tabela e as faixas a cada 30 s, preservando rolagem, selecao e a ordem.
JS_MANAGER_VIVO = (
    "<script>(function(){"
    "var CH='si_ordem_manager';"
    "function ler(){try{return JSON.parse(localStorage.getItem(CH)||'{}')}catch(e){return {}}}"
    "function gravar(o){try{localStorage.setItem(CH,JSON.stringify(o))}catch(e){}}"
    "function aplicar(){var o=ler(),fix=o.fixos||[],ord=o.ordem||[];"
    "var tb=document.querySelector('table.tab-manager tbody');if(!tb)return;"
    "var ls=Array.from(tb.querySelectorAll('tr.linha-agente'));"
    "function pos(u){var i=ord.indexOf(u);return i<0?1e6:i;}"
    # [UX-037] Ordenacao pelo cabecalho: fixados continuam no topo; dentro de
    # cada grupo vale a coluna escolhida, e na falta dela a ordem manual.
    "var so=o.sort||null;"
    "function chave(r,c){var v=r.getAttribute('data-k-'+c);if(v===null)return '';"
    "if(c==='host'||c==='ip'||c==='fqdn')return v;var x=parseFloat(v);return isNaN(x)?0:x;}"
    "ls.sort(function(a,b){var ua=a.dataset.uuid,ub=b.dataset.uuid;"
    "var fa=fix.indexOf(ua)>=0?0:1,fb=fix.indexOf(ub)>=0?0:1;"
    "if(fa!==fb)return fa-fb;"
    "if(so&&so.col){var x=chave(a,so.col),y=chave(b,so.col),c=x<y?-1:(x>y?1:0);"
    "if(c!==0)return so.dir==='desc'?-c:c;}"
    "var d=pos(ua)-pos(ub);"
    "return d!==0?d:(a.dataset.nome||'').localeCompare(b.dataset.nome||'');});"
    "marcarCab(so);"
    # [UX-037] Filtros operacionais da lista.
    "var fl=o.filtro||{},lim={crit:4,alta:3,media:2,com:1}[fl.sev],vis=0;"
    "function passa(r){if(fl.st==='on'&&r.dataset.inativo==='1')return false;"
    "if(fl.st==='off'&&r.dataset.inativo!=='1')return false;"
    "if(lim&&parseInt(r.getAttribute('data-k-sevmax')||'0',10)<lim)return false;"
    "if(fl.q&&(r.getAttribute('data-busca')||'').indexOf(fl.q.toLowerCase())<0)return false;"
    "return true;}"
    "var ocu=o.ocultos||[],n=0;"
    "ls.forEach(function(r){tb.appendChild(r);var f=r.querySelector('.fixar');"
    "if(f){var on=fix.indexOf(r.dataset.uuid)>=0;f.classList.toggle('fixado',on);"
    "f.title=on?'Linha fixada no topo: clique para soltar':'Fixar esta linha no topo';}"
    # [UX-032] Host inativo oculto: some da lista; um aviso diz quantos e
    # deixa mostrar de novo. Agente que volta a falar reaparece sozinho.
    "var esc=r.dataset.inativo==='1'&&ocu.indexOf(r.dataset.uuid)>=0;if(esc)n++;"
    "var ok=passa(r);if(ok&&!(esc&&!mostrarOcultos))vis++;"
    "r.style.display=(esc&&!mostrarOcultos)||!ok?'none':'';r.classList.toggle('oculto-visivel',esc&&mostrarOcultos);"
    "var h=r.querySelector('.ocultar');if(h)h.title=esc?'Voltar a mostrar este host':"
    "'Ocultar este host inativo da lista';});"
    "var av=document.getElementById('ocultos-aviso');if(av){av.innerHTML=n?n+' host(s) inativo(s) "
    "oculto(s): <a href=\\'#\\' id=\\'mostra-ocultos\\' style=\\'color:#ffd166\\'>'+"
    "(mostrarOcultos?'esconder':'mostrar')+'</a>':'';}"
    "var fc=document.getElementById('filtro-contagem');if(fc)fc.textContent="
    "(fl.st||fl.sev||fl.q)?vis+' / '+ls.length:'';}"
    "function marcarCab(so){document.querySelectorAll('table.tab-manager th[data-ordem]')"
    ".forEach(function(th){var on=!!(so&&so.col===th.dataset.ordem);"
    "th.classList.toggle('ord-asc',on&&so.dir!=='desc');th.classList.toggle('ord-desc',on&&so.dir==='desc');"
    "th.setAttribute('aria-sort',on?(so.dir==='desc'?'descending':'ascending'):'none');});}"
    "function ordenarPor(th){var o=ler(),c=th.dataset.ordem;"
    "o.sort=(o.sort&&o.sort.col===c&&o.sort.dir!=='desc')?{col:c,dir:'desc'}:{col:c,dir:'asc'};"
    "gravar(o);aplicar();}"
    "document.addEventListener('click',function(ev){var th=ev.target.closest&&"
    "ev.target.closest('table.tab-manager th[data-ordem]');"
    "if(!th||ev.target.closest('.col-grip,#alterna-densidade'))return;ordenarPor(th);});"
    "document.addEventListener('keydown',function(ev){if(ev.key!=='Enter')return;"
    "var th=ev.target.closest&&ev.target.closest('table.tab-manager th[data-ordem]');"
    "if(th&&ev.target===th){ev.preventDefault();ordenarPor(th);}});"
    "function salvaFiltro(){var o=ler();o.filtro={st:(document.getElementById('f-status')||{}).value||'',"
    "sev:(document.getElementById('f-sev')||{}).value||'',q:(document.getElementById('f-busca')||{}).value||''};"
    "gravar(o);aplicar();}"
    "document.addEventListener('change',function(ev){if(ev.target.closest&&ev.target.closest('.filtros-lista'))salvaFiltro();});"
    "document.addEventListener('input',function(ev){if(ev.target.id==='f-busca')salvaFiltro();});"
    "function lerFiltros(){var f=ler().filtro||{},s=document.getElementById('f-status'),"
    "v=document.getElementById('f-sev'),q=document.getElementById('f-busca');"
    "if(s)s.value=f.st||'';if(v)v.value=f.sev||'';if(q)q.value=f.q||'';}"
    "var mostrarOcultos=false;"
    "document.addEventListener('click',function(ev){var m=ev.target.closest&&ev.target.closest('#mostra-ocultos');"
    "if(!m)return;ev.preventDefault();mostrarOcultos=!mostrarOcultos;aplicar();});"
    "function atual(){return Array.from(document.querySelectorAll('table.tab-manager tr.linha-agente'))"
    ".map(function(r){return r.dataset.uuid;});}"
    "function botao(ev){var t=ev.target;if(!t.closest)return null;return t.closest('.fixar,.mover,.ocultar');}"
    # [AUD-079] Enter e Espaco nos controles de fixar e mover; o Espaco num
    # <a href='#'> rolava a pagina.
    "document.addEventListener('keydown',function(ev){if(ev.key!=='Enter'&&ev.key!==' ')return;"
    "var b=botao(ev);if(!b)return;ev.preventDefault();acao(b);});"
    "document.addEventListener('click',function(ev){var b=botao(ev);if(!b)return;"
    "ev.preventDefault();acao(b);});"
    "function acao(b){"
    "var u=b.closest('tr').dataset.uuid,o=ler();o.fixos=o.fixos||[];o.ordem=atual();"
    "if(b.classList.contains('fixar')){var i=o.fixos.indexOf(u);"
    "if(i>=0)o.fixos.splice(i,1);else o.fixos.push(u);}"
    "else if(b.classList.contains('ocultar')){o.ocultos=o.ocultos||[];var x=o.ocultos.indexOf(u);"
    "if(x>=0)o.ocultos.splice(x,1);else o.ocultos.push(u);}"
    "else{o.sort=null;var k=o.ordem.indexOf(u),d=b.dataset.dir==='up'?-1:1,j=k+d;"
    "if(k>=0&&j>=0&&j<o.ordem.length){o.ordem[k]=o.ordem[j];o.ordem[j]=u;}}"
    "gravar(o);aplicar();}"
    # [AUD-080] Um pedido de cada vez, e 401 para a atualizacao: com a
    # sessao vencida, cada 30 s era mais um pedido recusado.
    "var falhas=0,emCurso=false,relogio=null;"
    "function atualizar(){if(emCurso)return;emCurso=true;"
    "fetch(location.pathname+location.search,{credentials:'same-origin'})"
    ".then(function(r){if(r.status===401){clearInterval(relogio);"
    "var e=document.getElementById('estado-atualizacao');"
    "if(e){e.textContent='sessao expirada: recarregue a pagina para entrar de novo';"
    "e.style.color='#ff8c42';}throw new Error('401');}"
    "if(!r.ok)throw new Error(r.status);return r.text();})"
    ".then(function(t){var d=new DOMParser().parseFromString(t,'text/html');"
    "['table.tab-manager tbody','#faixas-topo','#contagem-agentes'].forEach(function(sel){"
    "var novo=d.querySelector(sel),velho=document.querySelector(sel);"
    "if(novo&&velho)velho.innerHTML=novo.innerHTML;});"
    "falhas=0;var e=document.getElementById('estado-atualizacao');"
    "if(e){e.textContent='atualizado as '+new Date().toLocaleTimeString();e.style.color='#6a9955';}"
    "aplicar();if(window.siTick)siTick();if(window.siTopo)window.siTopo();emCurso=false;})"
    ".catch(function(err){emCurso=false;if(String(err&&err.message)==='401')return;"
    "falhas++;var e=document.getElementById('estado-atualizacao');"
    "if(e){e.textContent='falha ao atualizar ('+falhas+'), tentando de novo';e.style.color='#ff8c42';}});}"
    "relogio=setInterval(atualizar,30000);"
    "function inicio(){lerFiltros();aplicar();}"
    "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',inicio);else inicio();"
    "})();</script>")


# [F-313] Estilo dos links do menu unico, levado junto para a pagina do
# relatorio, que nao tem o CSS das telas do servidor. [UX-033] Vem do CSS
# comum (src/exporters/estilo_comum.py), o mesmo de todas as telas.
_CSS_MENU_UNICO = estilo_comum.estilo()


def menu_unico(atual=""):
    """
    [F-313] [UX-033] A barra superior de todas as telas: largura total, acima
    do cabecalho, alinhada a esquerda e com a mesma altura em toda rota.
    """
    return _CSS_MENU_UNICO + estilo_comum.barra_superior(_barra_navegacao(atual))


def seletor_de_comparacao(agent_uuid, capturas, id_a=None, id_b=None):
    """
    [UX-009] Comparacao entre QUAISQUER duas capturas: "de" e "ate", e nao so
    a imediatamente anterior. Formulario GET para /diff/<uuid>?a=..&b=..
    """
    def _opcoes(escolhido):
        return "".join(
            "<option value='%s'%s>#%s %s</option>"
            % (c["id"], " selected" if c["id"] == escolhido else "",
               c["id"], _esc(_so_texto(_fmt_ts(c["timestamp"]))))
            for c in capturas)
    if not capturas:
        return ""
    if id_b is None:
        id_b = capturas[0]["id"]
    if id_a is None:
        id_a = capturas[1]["id"] if len(capturas) > 1 else capturas[0]["id"]
    return ("<form class='seletor-comparacao' method='get' action='/diff/%s' "
            "style='display:flex;gap:8px;align-items:center;flex-wrap:wrap;"
            "margin:8px 0 12px;font-size:12px;color:#aaa'>"
            "<b style='color:#ccc'>Comparar capturas:</b>"
            "<label>de <select name='a'>%s</select></label>"
            "<label>ate <select name='b'>%s</select></label>"
            # [AUD-129] Mesmo desenho do a.btn: o botao herdava texto preto.
            "<button type='submit' class='btn' style='cursor:pointer;"
            "background:transparent;color:#4ec9b0;border:1px solid #4ec9b0;"
            "border-radius:4px;padding:5px 14px;font-size:12px'>&#8646; comparar"
            "</button></form>"
            % (_esc(agent_uuid), _opcoes(id_a), _opcoes(id_b)))


def controle_de_detalhe(agent_uuid, captura_id, todos):
    """[F-236] Caixa que alterna entre o detalhe so dos processos com sinal e o de todos."""
    destino = "/agent/%s?capture=%s%s" % (
        _esc(agent_uuid), _esc(captura_id), "" if todos else "&detalhe=todos")
    return ("<label title='Por padrao a tela traz so o detalhe dos processos "
            "com sinal, para o relatorio grande abrir rapido. O arquivo "
            "baixado e sempre completo.' style='margin-left:12px;font-size:11px;"
            "color:#aaa;font-family:sans-serif;cursor:pointer'>"
            "<input type='checkbox'%s onchange=\"location.href='%s'\"> "
            "%s</label>"
            % (" checked" if todos else "", destino,
               _esc(t("Detalhe de todos os processos"))))


def _barra_navegacao(atual=""):
    """Links entre as telas do servidor, com a atual marcada."""
    saida = ""
    for icone, destino, rotulo in _NAVEGACAO:
        # /capabilities e a rota; o rotulo e que e traduzido.
        destino = "/capabilities" if destino == "/capacidades" else destino
        marca = " atual" if destino == atual else ""
        saida += ("<a class='navlink%s' href='%s'>%s %s</a>"
                  % (marca, destino, icone, t(rotulo)))
    # [F-062] Troca de idioma em toda tela que tem o menu.
    return saida + seletor_de_idioma()


def _cabecalho_identidade(direita="", nome_tela=""):
    """
    Cabecalho unico das telas do servidor.

    O mesmo titulo, subtitulo e versao do laudo. A versao vem da fonte unica:
    quem le a tela precisa saber qual codigo a produziu, e o painel nao pode
    afirmar uma versao diferente da que o laudo afirma.
    """
    # Nome da tela junto do produto, para o cabecalho dizer ONDE o analista
    # esta: "Sys-Inspector Manager" no painel, "Linha do tempo" na timeline. O
    # laudo continua "Sys-Inspector" puro, porque ali o nome do produto e a
    # marca do documento. A versao vem sempre da fonte unica.
    nome = (" %s" % nome_tela) if nome_tela else ""
    # Simbolo da marca a esquerda das duas linhas do titulo, fora do menu.
    return ("<div class='hdr'><div class='title' style='display:flex;align-items:center'>%s<div>"
            "<h1>Sys-Inspector<b style='font-weight:600;color:#e0e0e0'>%s</b>"
            "<span>v%s</span></h1>"
            "<div class='subtitle'>OBSERVABILITY SUITE - Enterprise Forensic "
            "Report</div></div></div><div class='meta'>%s</div></div>"
            % (marca.simbolo(), nome, __version__, direita))


def _selo_attck(tecnica, texto=None):
    """
    Tecnica ATT&CK como selo clicavel, com nome e tatica no tooltip.

    Um identificador como "T1574.006" nao diz nada sozinho, e era exatamente
    assim que ele aparecia fora da aba ATT&CK do laudo. Aqui ele leva o nome da
    tecnica, a tatica a que pertence e uma frase do que ela significa, alem do
    link para o MITRE para quem tiver conectividade. O catalogo e local, entao a
    leitura funciona em rede isolada.
    """
    if not tecnica:
        return ""
    dados = describe(tecnica)
    if dados:
        nome, tatica, resumo = dados
        titulo = "%s\nTatica: %s\n\n%s" % (nome, tatica, resumo)
    else:
        # Tecnica sem verbete: aparece assim mesmo, e o tooltip diz por que.
        titulo = ("Tecnica ainda sem verbete no catalogo local desta versao. O "
                  "identificador e valido; o que falta e a legenda.")
    return ("<a class='attck' target='_blank' rel='noopener' href='%s' "
            "title='%s'>%s</a>"
            % (technique_url(tecnica), _esc(titulo), _esc(texto or tecnica)))


def _bolha_ajuda(titulo, conteudo):
    """Bolha de ajuda no mesmo desenho do "?" da arvore de processos."""
    return ("<span class='ajuda'><span class='icone' role='button' "
            "tabindex='0' aria-expanded='false' title='Ajuda' "
            "onclick=\"alternarAjuda(this)\" "
            "onkeydown=\"teclaAjuda(event, this)\">?</span>"
            "<span class='balao' role='dialog'>"
            "<span class='fechar-ajuda' role='button' tabindex='0' title='Fechar' "
            "onclick=\"alternarAjuda(this.closest('.ajuda').firstChild, false)\" "
            "onkeydown=\"if(event.key==='Enter'||event.key===' '){event.preventDefault();"
            "alternarAjuda(this.closest('.ajuda').firstChild, false);}\""
            ">&#10005;</span>"
            "<b style='color:#4ec9b0;font-size:11px'>%s</b>%s</span></span>"
            % (_esc(titulo), conteudo))


# [UX-011] Funcoes da bolha de ajuda, entregues junto com JS_ACOES_POST em
# todas as telas. Esc fecha a que estiver aberta.
JS_AJUDA = (
    "<script>"
    "function alternarAjuda(icone, abrir){"
    "var caixa = icone.parentNode;"
    "var abre = (abrir === undefined) ? !caixa.classList.contains('aberta') : abrir;"
    "document.querySelectorAll('.ajuda.aberta').forEach(function(a){"
    "a.classList.remove('aberta');a.firstChild.setAttribute('aria-expanded','false');});"
    "if (abre) { caixa.classList.add('aberta'); icone.setAttribute('aria-expanded','true');"
    # [AUD-129] Balao que sairia pela esquerda (icone perto da margem) abre
    # para a direita; nunca passa da largura da janela.
    "var b = caixa.querySelector('.balao'); if (b) { b.style.left = ''; b.style.right = '';"
    "b.style.maxWidth = (window.innerWidth - 24) + 'px';"
    "var r = b.getBoundingClientRect(); if (r.left < 8) { b.style.right = 'auto'; b.style.left = '0'; } } }"
    "}"
    "function teclaAjuda(e, icone){"
    "if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); alternarAjuda(icone); }"
    "else if (e.key === 'Escape') { alternarAjuda(icone, false); }"
    "}"
    "document.addEventListener('keydown', function(e){"
    "if (e.key === 'Escape') { document.querySelectorAll('.ajuda.aberta')"
    ".forEach(function(a){ alternarAjuda(a.firstChild, false); }); }"
    "});"
    "</script>")


def celulas_recortaveis(linha):
    """
    [UX-028, revisto em 2026-12-03] Envolve o conteudo de cada celula da linha
    de Hosts num bloco 'cel', que o modo recolhido corta na altura de uma
    linha: cada coluna mostra a primeira linha dela (nome, IP, severidade,
    ultimo contato, estado, botoes) e o resto volta ao expandir.
    """
    # [AUD-155] So as celulas da propria linha: uma tabela aninhada dentro de
    # uma celula fica intacta (a profundidade de <table> e contada).
    partes, nivel, pos = [], 0, 0
    for m in re.finditer(r"<(/?)(table|td)\b[^>]*>", linha, re.IGNORECASE):
        fecha, tag = m.group(1) == "/", m.group(2).lower()
        if tag == "table":
            nivel += -1 if fecha else 1
            continue
        if nivel:
            continue
        partes.append(linha[pos:m.start()])
        partes.append("</div></td>" if fecha else m.group(0) + "<div class='cel'>")
        pos = m.end()
    partes.append(linha[pos:])
    return "".join(partes)


# [UX-036] Linha do tempo: linhas por pagina, barra de filtros presa ao
# topo (abaixo da barra superior) e clique em linha ou cartao abrindo o destino.
POR_PAGINA_TIMELINE = 50
CSS_TIMELINE = (
    ".barra-filtros-timeline{position:sticky;top:var(--si-menu-altura,34px);z-index:20;"
    "display:flex;flex-wrap:wrap;gap:12px;align-items:center;background:#121212;"
    "padding:6px 0;margin-bottom:8px;border-bottom:1px solid #2a2a2a;font-size:12px;"
    "color:#aaa}"
    ".barra-filtros-timeline .btn{padding:3px 12px;cursor:pointer;background:transparent}"
    ".paginacao{margin:10px 0;font-size:12px;color:#aaa;display:flex;gap:10px;"
    "align-items:center}"
    "tr.linha-clicavel,.cartao-leitura[data-href]{cursor:pointer}"
    "tr.linha-clicavel:hover td{background:#2a2d2e}")
JS_LINHA_CLICAVEL = (
    "<script>document.addEventListener('click',function(ev){"
    "if(ev.target.closest('a,button,input,select,summary,details'))return;"
    "var el=ev.target.closest('[data-href]');if(!el)return;"
    "var d=el.getAttribute('data-href');if(d&&d.charAt(0)==='/'&&d.charAt(1)!=='/')"
    "location.href=d;});</script>")


def hosts_da_conclusao(conclusao):
    """UUIDs dos hosts citados na evidencia de uma conclusao da correlacao."""
    evid = getattr(conclusao, "evidence", None) or {}
    hosts = []
    for chave in ("hosts", "host", "agente"):
        valor = evid.get(chave)
        for h in (valor if isinstance(valor, (list, tuple)) else [valor]):
            if h and isinstance(h, str) and h not in hosts and id_valido(h):
                hosts.append(h)
    return hosts


def _celula_segundos(valor):
    """<td> de 60px: inteiro vira 'Ns' com data-sort; texto fica como veio."""
    if isinstance(valor, int):
        return "<td style='width:60px' data-sort='%d'>%ds</td>" % (valor, valor)
    return "<td style='width:60px' data-sort='-1'>%s</td>" % valor


def abas_do_calendario(mes_html, hosts_html):
    """
    [UX-042] Calendario do mes e Hosts no mes em abas, lado a lado; sem a
    lista de hosts (calendario de um host so), so o calendario.
    """
    if not hosts_html:
        return mes_html
    return ("<div class='si-abas' role='tablist' style='display:flex;gap:6px;margin:8px 0'>"
            "<button type='button' class='btn btn-ativo' role='tab' aria-selected='true' "
            "data-aba='cal-mes'>%s</button>"
            "<button type='button' class='btn' role='tab' aria-selected='false' "
            "data-aba='cal-hosts'>%s</button></div>"
            "<div id='cal-mes' class='si-aba'>%s</div>"
            "<div id='cal-hosts' class='si-aba' hidden>%s</div>"
            "<script>(function(){var bs=[].slice.call(document.querySelectorAll('.si-abas [data-aba]'));"
            "function abre(id){bs.forEach(function(b){var on=b.getAttribute('data-aba')===id;"
            "b.classList.toggle('btn-ativo',on);b.setAttribute('aria-selected',on?'true':'false');"
            "document.getElementById(b.getAttribute('data-aba')).hidden=!on;});"
            "try{sessionStorage.setItem('si-cal-aba',id)}catch(e){}}"
            "bs.forEach(function(b){b.addEventListener('click',function(){abre(b.getAttribute('data-aba'))})});"
            "var g=null;try{g=sessionStorage.getItem('si-cal-aba')}catch(e){}"
            "if(g&&document.getElementById(g))abre(g);})();</script>"
            % (_esc(t("Calendario do mes")), _esc(t("Hosts no mes")), mes_html, hosts_html))


def resumo_por_host(itens, minutos_do_mes=44640):
    """[UX-036] Calendario de todos os hosts: um bloco recolhido por host.

    O cabecalho traz a quantidade de capturas, a pior severidade vista e o
    atalho para a captura mais recente; o corpo leva ao calendario e a linha
    do tempo daquele host.
    """
    grupos = {}
    for it in itens or []:
        u = it.get("agent_uuid")
        if u and id_valido(u):
            grupos.setdefault(u, []).append(it)
    if not grupos:
        return ""
    ordem = ("Critical", "High", "Medium", "Low")
    blocos = []
    for u, lista in sorted(grupos.items(),
                           key=lambda kv: str(kv[1][0].get("host") or kv[0]).lower()):
        pior = ""
        for s_ in ordem:
            if any((i.get("sev") or {}).get(s_) for i in lista):
                pior = s_
                break
        ultima = max(lista, key=lambda i: i.get("captured_at") or 0)
        cor = risk.CORES.get(pior, "#6bcB77") if pior else "#555"
        blocos.append(
            "<details class='cal-host'><summary><b>%s</b> &middot; %d %s &middot; "
            "%s <span style='color:%s'>%s</span> &middot; "
            "<a href='/agent/%s?capture=%s'>%s #%s</a></summary>"
            "<div style='padding:4px 0 8px 16px;font-size:12px;color:#aaa'>"
            "<a href='/calendario?agent=%s'>%s</a> &middot; "
            "<a href='/timeline?agent=%s&amp;min=%d'>%s</a></div></details>"
            % (_esc(lista[0].get("host") or u), len(lista), _esc(t("capturas")),
               _esc(t("pior severidade:")), cor,
               _esc(t(NOME_DA_SEVERIDADE.get(pior, pior))) if pior else _esc(t("sem achados")),
               _esc(u), _esc(ultima.get("id")), _esc(t("ultima captura")),
               _esc(ultima.get("id")),
               _esc(u), _esc(t("calendario deste host")),
               _esc(u), minutos_do_mes, _esc(t("linha do tempo deste host"))))
    # [UX-042] Links na cor do tema, nao no azul padrao do navegador.
    return ("<style>.cal-host a{color:#4ec9b0;text-decoration:none}"
            ".cal-host a:hover{text-decoration:underline}</style>"
            "<h3 style='font-size:14px;margin:14px 0 4px'>%s</h3>"
            "<p style='color:#a0a0a0;font-size:12px;margin:0 0 6px'>%s</p>%s"
            % (_esc(t("Hosts neste mes")),
               _esc(t("Clique no host para abrir o resumo; o atalho leva a captura mais "
                      "recente dele.")), "".join(blocos)))


# [UX-037] Tela Saude: cartoes de resumo, tabela de contato e metricas.
CSS_SAUDE = (
    ".saude-cartoes{display:flex;flex-wrap:wrap;gap:10px;margin:4px 0 14px}"
    ".saude-cartao{background:#1e1e1e;border:1px solid #333;border-radius:6px;"
    "padding:8px 12px;min-width:170px;flex:1}"
    ".saude-cartao .rot{color:#949494;font-size:11px;text-transform:uppercase;letter-spacing:.4px}"
    ".saude-cartao .val{font-size:20px;color:#e0e0e0;margin-top:2px}"
    ".saude-cartao .det{color:#a0a0a0;font-size:11px;margin-top:2px}"
    ".saude-titulo{font-size:14px;font-weight:400;margin:10px 0 6px;color:#ccc}"
    ".saude-tabela{border-collapse:collapse;width:100%;font-size:12px}"
    ".saude-tabela th{text-align:left;color:#949494;font-weight:400;font-size:11px;"
    "border-bottom:1px solid #333;padding:4px 8px}"
    ".saude-tabela td{border-bottom:1px solid #2a2a2a;padding:4px 8px;color:#ccc}"
    ".saude-tabela a{color:#4ec9b0;text-decoration:none}"
    ".saude-estado.ok{color:#51cf66}.saude-estado.mudo{color:#ff6b6b}"
    ".saude-fraco{color:#949494;font-size:11px}"
    ".saude-mono{font-family:monospace}.saude-num{text-align:right;white-space:nowrap}"
    ".saude-tecnicas{margin-top:18px}.saude-tecnicas>summary{cursor:pointer;color:#aaa;"
    "font-size:12px}")


def cartoes_da_saude(metricas):
    """Cartoes de resumo da tela Saude, lidos da lista de metricas."""
    from src.core.metricas import PREFIXO

    def valor(nome, **rotulos):
        for m in metricas:
            if m.nome == PREFIXO + nome and all(m.rotulos.get(k) == v for k, v in rotulos.items()):
                return m.valor
        return None

    def cartao(rotulo, val, det=""):
        return ("<div class='saude-cartao'><div class='rot'>%s</div><div class='val'>%s</div>"
                "<div class='det'>%s</div></div>" % (_esc(rotulo), val, det))
    inicio = valor("start_time_seconds")
    versao = next((m.rotulos.get("version") for m in metricas if m.nome == PREFIXO + "build_info"), "")
    saida = cartao(t("Servidor"), _esc(versao or t("nao informada")),
                   _esc("%s %s" % (t("no ar ha"), _dur_humana(time.time() - inicio)))
                   if inicio else "")
    on, off = valor("agents", state="online"), valor("agents", state="offline")
    saida += cartao(t("Agentes"), "%d / %d" % (on or 0, (on or 0) + (off or 0)),
                    _esc("%d %s, %d %s" % (on or 0, t("ativos"), off or 0, t("mudos"))))
    partes = []
    for s_ in ("Critical", "High", "Medium", "Low"):
        n = valor("findings", severity=s_)
        partes.append("<span style='color:%s'>%s %d</span>"
                      % (risk.CORES.get(s_, "#888"), _esc(t(NOME_DA_SEVERIDADE[s_])), n or 0))
    saida += cartao(t("Achados (ultima captura de cada host)"), " ".join(partes[:2]),
                    " ".join(partes[2:]))
    cap = valor("captures")
    pend, falha = valor("ingest_queue", state="pending"), valor("ingest_queue", state="failed")
    saida += cartao(t("Capturas guardadas"), "%d" % (cap or 0),
                    _esc("%s: %d %s, %d %s" % (t("fila de ingestao"), pend or 0, t("pendentes"),
                                               falha or 0, t("com falha"))))
    enviados = valor("siem_events_sent_total")
    if enviados is None:
        saida += cartao(t("SIEM"), _esc(t("desligado")))
    else:
        saida += cartao(t("SIEM"), "%d" % enviados,
                        _esc("%s, %d %s, %d %s" % (t("eventos enviados"),
                                                   valor("siem_send_errors_total") or 0,
                                                   t("erros"),
                                                   valor("siem_events_dropped_total") or 0,
                                                   t("descartados"))))
    tam, livre = valor("database_size_bytes"), valor("disk_free_bytes")
    saida += cartao(t("Banco"), _esc("%.1f MB" % (tam / 1048576.0)) if tam is not None else _esc(t("nao medido")),
                    _esc("%s: %.1f GB" % (t("livre no disco"), livre / 1073741824.0))
                    if livre is not None else "")
    return "<div class='saude-cartoes'>%s</div>" % saida


def faixas_agrupadas(faixas, limite=2):
    """
    [UX-030] Faixas de cenario do topo de Hosts: ate 'limite' aparecem como
    estao; mais que isso viram uma barra recolhivel com a contagem.
    """
    if len(faixas) <= limite:
        return "".join(faixas)
    # [UX-032] O rotulo acompanha o estado: expandir fechado, recolher aberto.
    return ("<style>details.faixas-agrupadas .qd-aberto{display:none}"
            "details.faixas-agrupadas[open] .qd-aberto{display:inline}"
            "details.faixas-agrupadas[open] .qd-fechado{display:none}</style>"
            "<details class='faixas-agrupadas'><summary style='cursor:pointer;color:#ffd166;"
            "font-size:12px'>%d cenarios pendentes ou em andamento: "
            "<span class='qd-fechado'>expandir</span><span class='qd-aberto'>recolher</span>"
            "</summary>%s</details>" % (len(faixas), "".join(faixas)))


def _celulas_do_agente(info, uuid=""):
    """[UX-042] Host, IP e ID de um agente dos hosts (info pode ser None)."""
    info = info or {}
    uuid = info.get("uuid") or uuid or ""
    return estilo_comum.celulas_do_host(info.get("hostname"), info.get("ip_address"), uuid,
                                        fqdn=info.get("fqdn"), esc=_esc)


def _celulas_da_data(epoch):
    """[UX-042] Pedido (local) e Pedido (UTC) em duas celulas de 12px, ordenaveis."""
    try:
        valor = float(epoch)
    except (TypeError, ValueError):
        return ("<td class='si-data' data-sort='0' style='color:#949494'>sem data</td>"
                "<td class='si-data' data-sort='0'></td>")
    return ("<td class='si-data' data-sort='%.3f'>%s</td>"
            "<td class='si-data' data-sort='%.3f' style='color:#949494'>%s</td>"
            % (valor, datetime.datetime.fromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S"),
               valor, datetime.datetime.utcfromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S")))


def _identifica_agente(info, uuid="", compacto=False):
    """
    Um agente identificado por nome, e nao por oito digitos de UUID.

    O UUID e a identidade tecnica correta e continua na tela, mas ele nao
    responde a pergunta que se faz lendo um registro de comandos: em QUAL
    maquina isso aconteceu. Um pedaco de UUID obriga a ir procurar em outra
    tela, e num laudo obriga o leitor a fazer a correspondencia sozinho.

    Os tres nomes aparecem juntos de proposito: o mesmo host aparece com nomes
    diferentes em sistemas diferentes, e o endereco muda sem o host mudar.

    PARAMETER info: dict do agente vindo dos hosts (pode ser None se ainda nao
                    reportou; nesse caso so o UUID e conhecido, e a tela diz
                    isso em vez de deixar a celula vazia).
    """
    info = info or {}
    uuid = info.get("uuid") or uuid or ""
    host = info.get("hostname")
    fqdn = info.get("fqdn")
    ip = info.get("ip_address")

    if compacto:
        # [UX-030] Uma linha: nome, endereco e o UUID curto (o completo, e o
        # FQDN, no balao), para a tabela nao empilhar tres linhas por host.
        titulo = " | ".join(x for x in (fqdn, ip, uuid) if x)
        return ("<span title='%s'><b style='color:#4ec9b0'>%s</b>%s "
                "<code style='color:#949494;font-size:10px'>%s</code></span>"
                % (_esc(titulo), _esc(host or t("agente ainda nao identificado")),
                   (" <span style='color:#949494;font-size:11px'>&middot; %s</span>" % _esc(ip))
                   if ip else "", _esc(uuid[:8])))
    if not host:
        return ("<span style='color:#949494'>%s</span>"
                "<div style='color:#949494;font-family:monospace;font-size:10px'>"
                "%s</div>" % (_esc(t("agente ainda nao identificado")), _esc(uuid)))

    detalhe = []
    if fqdn and fqdn != host:
        detalhe.append(_esc(fqdn))
    if ip:
        detalhe.append(_esc(ip))

    return ("<b style='color:#4ec9b0'>%s</b>"
            "<div style='color:#949494;font-size:10px'>%s</div>"
            "<div style='color:#949494;font-family:monospace;font-size:10px'>%s"
            "</div>"
            % (_esc(host), " &middot; ".join(detalhe) or "sem FQDN e sem IP", _esc(uuid)))


def _legenda_risco():
    """
    O que a escala de risco significa, escrita a partir da propria tabela.

    Gerada de `risk.SINAIS` de proposito: uma legenda mantida a mao ao lado da
    tabela seria uma segunda fonte do mesmo fato, e as duas divergiriam na
    primeira vez que um sinal novo entrasse. E a mesma falha que ja apareceu no
    tag_map e na lista de artefatos do cenario.
    """
    itens = ""
    for _bit, _chave, rotulo, severidade, explicacao in risk.SINAIS:
        itens += ("<div style='margin:3px 0'>"
                  "<span style='display:inline-block;width:74px;color:%s;"
                  "font-size:10px;font-weight:bold'>%s</span>"
                  "<span style='color:#bbb;font-size:11px'>%s</span>"
                  "<span style='color:#949494;font-size:11px'>: %s</span>"
                  "</div>"
                  % (risk.CORES.get(severidade, "#888"), _esc(severidade),
                     _esc(rotulo), _esc(explicacao)))

    return ("<div style='background:#1a1a1a;border-left:3px solid #333;"
            "padding:12px 16px;margin-top:8px'>"
            "<p style='color:#a0a0a0;font-size:11px;margin:0 0 10px'>"
            "O numero ao lado do rotulo e um campo de bits: cada bit e um sinal "
            "observado, e o valor em si nao mede gravidade. O nivel exibido e o "
            "maior entre os sinais presentes, elevado um degrau quando dois ou "
            "mais sinais de peso coincidem no mesmo processo.</p>%s</div>"
            % itens)


def _ajuda_risco():
    """A legenda de risco na bolha "?", do mesmo jeito que a arvore explica."""
    return _bolha_ajuda("Sinais do anomaly score (campo de bits)",
                        _legenda_risco())


MAX_CRUZAMENTOS_GUARDADOS = 20
# [AUD-095] O servidor atende cada pedido numa thread: a criacao das fontes e
# o cache de cruzamentos passam por esta trava.
_TRAVA_DAS_FONTES = threading.RLock()


def fontes_de_vulnerabilidade(controller):
    """As fontes guardadas pelo servidor, em <estado_dir>/vuln, ou None."""
    estado = getattr(getattr(controller, "db", None), "estado_dir", None)
    if not estado:
        return None
    with _TRAVA_DAS_FONTES:
        fontes = getattr(controller, "_fontes_vuln", None)
        if fontes is None:
            fontes = vulndb.Fontes(os.path.join(estado, "vuln"))
            controller._fontes_vuln = fontes
    return fontes


def vulnerabilidades_da_captura(controller, snap_id, bloco_pacotes):
    """
    vulndb.cruzar da captura, guardado por captura e versao das fontes: a
    avaliacao do OVAL inteiro custa segundos, e a mesma captura e aberta
    varias vezes (tela, arquivo, executivo). Falha vira situacao escrita,
    nunca excecao no relatorio.
    """
    fontes = fontes_de_vulnerabilidade(controller)
    if fontes is None:
        return None
    try:
        manifesto = fontes.manifesto()
        chave = (snap_id, tuple(sorted((k, v.get("sha256")) for k, v in manifesto.items())))
        with _TRAVA_DAS_FONTES:
            guardados = getattr(controller, "_cruzamentos", None)
            if guardados is None:
                guardados = controller._cruzamentos = {}
            pronto = guardados.get(chave)
        if pronto is not None:
            return pronto
        # O cruzamento roda fora da trava (custa segundos); dois pedidos da
        # mesma captura ao mesmo tempo calculam duas vezes e guardam o mesmo.
        resultado = vulndb.cruzar(bloco_pacotes, fontes, getattr(controller, "config", None))
        with _TRAVA_DAS_FONTES:
            while len(guardados) >= MAX_CRUZAMENTOS_GUARDADOS:
                guardados.pop(next(iter(guardados)))
            guardados[chave] = resultado
        return resultado
    except Exception as exc:
        logging.getLogger("ServerCtrl").error("Cruzamento de vulnerabilidades falhou: %s", exc)
        return {"situacao": "falha ao avaliar: %s" % exc, "linhas": []}


def fontes_de_controles(controller):
    """[C-183] As bases de controles do servidor, em <estado_dir>/controles, ou None."""
    estado = getattr(getattr(controller, "db", None), "estado_dir", None)
    if not estado:
        return None
    from src.core import controls
    with _TRAVA_DAS_FONTES:
        fontes = getattr(controller, "_fontes_controles", None)
        if fontes is None:
            fontes = controls.FontesDeControles(os.path.join(estado, "controles"))
            controller._fontes_controles = fontes
    return fontes


def controles_da_captura(controller, findings):
    """
    [C-183] controls.cruzar das tecnicas ATT&CK da captura. E leitura de
    indice, sem custo que peca cache por captura; falha vira situacao escrita.
    """
    from src.core import controls
    from src.core.attack import used_techniques
    try:
        return controls.cruzar(used_techniques(findings), fontes_de_controles(controller))
    except Exception as exc:
        logging.getLogger("ServerCtrl").error("Cruzamento de controles falhou: %s", exc)
        return {"situacao": "falha ao avaliar: %s" % exc, "tecnicas": []}


# ------------------------------------------------------------------------------
# [D-040] SBOM da captura e [C-069, C-183] tela de situacao das fontes
# ------------------------------------------------------------------------------
FORMATOS_SBOM = ("cyclonedx", "spdx")


_PERFIL_SCAP = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")


def perfil_scap_pedido(caminho, config):
    """
    [C-061] Perfil do OpenSCAP: o da query (?perfil=), senao o da configuracao
    do servidor (scap.profile), senao 'standard'. Fora do formato, o padrao.
    """
    padrao = str(((config or {}).get("scap") or {}).get("profile") or "standard")
    if not _PERFIL_SCAP.match(padrao):
        padrao = "standard"
    consulta = urlparse.parse_qs(urlparse.urlparse(caminho or "").query)
    pedido = (consulta.get("perfil") or [padrao])[0]
    return pedido if _PERFIL_SCAP.match(pedido or "") else padrao


def _lista_de_regras(nomes, teto=60):
    """Regras em <code>, com o excedente declarado."""
    if not nomes:
        return "nenhuma"
    texto = ", ".join("<code>%s</code>" % _esc(n) for n in nomes[:teto])
    if len(nomes) > teto:
        texto += " (e mais %d)" % (len(nomes) - teto)
    return texto


def _falhas_da_rodada(rodada):
    """Regras violadas (fail e error) da contagem da rodada."""
    contagem = (rodada.get("resumo") or {}).get("contagem") or {}
    return sum(int(contagem.get(k) or 0) for k in ("fail", "error"))


_RESULTADO_SCAP = re.compile(r"^(avaliacao (?:falhou|nao executada|nao_executado|concluida)): (.*)$",
                             re.S)


def _resultado_scap_no_idioma(texto):
    """
    [F-480] Resultado do pedido 'scap' que o agente devolve em portugues
    ("avaliacao falhou: <motivo>"): rotulo e motivo pelo catalogo, cada um.
    """
    m = _RESULTADO_SCAP.match(texto or "")
    if not m:
        return traduzir_frase(texto)
    rotulo = m.group(1).replace("nao_executado", "nao executada")
    return "%s: %s" % (traduzir_frase(rotulo), traduzir_frase(m.group(2)))


def _detalhe_scap_no_idioma(detalhe):
    """[AUD-221] Resultado inteiro (motivo e, se houver, como resolver) no idioma."""
    motivo, sep, como = (detalhe or "").partition(". Como resolver: ")
    texto = _resultado_scap_no_idioma(motivo)
    if sep:
        texto += ". %s %s" % (t("Como resolver:"), traduzir_frase(como))
    return texto


def estado_do_ultimo_pedido_scap(pedidos):
    """
    [AUD-136, UX-029] Linha com o estado do ultimo pedido 'scap' do agente
    (aguardando, entregue, falhou), para o botao Avaliar agora ter retorno.
    """
    scap_pedidos = [p for p in (pedidos or []) if p.get("command") == "scap"]
    if not scap_pedidos:
        return ""
    p = max(scap_pedidos, key=lambda x: x.get("id") or 0)
    estado = str(p.get("status") or "")
    cor = {"PENDING": "#ffd166", "SENT": "#4ec9b0", "DONE": "#6bcb77",
           "FAILED": "#ff4d4d"}.get(estado, "#a0a0a0")
    detalhe = (p.get("result") or "")[:1500]
    # [AUD-221] Rotulos e o resultado do agente (em portugues) no idioma do pedido.
    linha = ("<p style='color:%s'>%s <b>%s</b>%s</p>"
             % (cor, _esc(t("Ultimo pedido de avaliacao:")), _esc(estado or t("sem estado")),
                (": %s" % _esc(_detalhe_scap_no_idioma(detalhe))) if detalhe else ""))
    if estado == "FAILED":
        motivo, _sep, como = detalhe.partition(". Como resolver: ")
        motivo, como = _resultado_scap_no_idioma(motivo), traduzir_frase(como)
        linha += ("<div class='scap-falha' style='border:1px solid #ff4d4d;background:#3a1d1d;"
                  "padding:8px 12px;margin:6px 0;border-radius:4px'><b style='color:#ff4d4d'>"
                  "%s</b><br>%s%s</div>"
                  % (_esc(t("A avaliacao nao rodou.")),
                     _esc(t("Motivo exato: %s") % (motivo or t("o agente nao informou o motivo"))),
                     ("<br>%s <code>%s</code>" % (_esc(t("Como resolver:")), _esc(como))) if como else ""))
    return linha


def _selo_de_capacidade(ok, texto, titulo):
    """Selo verde (tem) ou vermelho (falta) da coluna Deteccao."""
    cor = "#6bcB77" if ok else "#ff4d4d"
    return ("<span title='%s' style='border:1px solid %s;color:%s;"
            "border-radius:3px;padding:1px 6px;font-size:10px;"
            "margin-right:4px'>%s</span>" % (_esc(titulo), cor, cor, texto))


def corpo_da_conformidade_geral(agentes, rodadas, pedidos):
    """
    [Rodada 43] Tela /conformidade: todos os hosts, quantas avaliacoes OpenSCAP
    cada um tem, a ultima (data, perfil, regras com falha), o ultimo pedido e o
    motivo quando ele falhou. Rodada concluida vem do scap_runs; pedido que
    falhou (sem oscap, sem conteudo, perfil inexistente) so existe na fila.
    """
    por_agente = {}
    for r in rodadas or []:
        por_agente.setdefault(r.get("agent_uuid"), []).append(r)
    ultimo_pedido = {}
    for p in pedidos or []:
        if p.get("command") != "scap":
            continue
        atual = ultimo_pedido.get(p.get("agent_uuid"))
        if atual is None or (p.get("id") or 0) > (atual.get("id") or 0):
            ultimo_pedido[p.get("agent_uuid")] = p
    linhas, com, sem, falhou = "", 0, 0, 0
    for a in agentes or []:
        uuid = a.get("uuid") or ""
        dele = sorted(por_agente.get(uuid) or [], key=lambda r: (r.get("ts") or 0, r.get("id") or 0),
                      reverse=True)
        pedido = ultimo_pedido.get(uuid) or {}
        estado = str(pedido.get("status") or "")
        if dele:
            com += 1
            ultima = dele[0]
            resumo = ultima.get("resumo") or {}
            contagem = resumo.get("contagem") or {}
            falhas = sum(int(contagem.get(k) or 0) for k in ("fail", "error"))
            datas = _celulas_da_data(ultima.get("ts"))
            perfil = "<code>%s</code>" % _esc(ultima.get("perfil") or resumo.get("perfil") or "?")
            if resumo.get("perfil_pedido"):
                perfil += ("<div style='color:#949494;font-size:10px'>%s</div>"
                           % _esc(t("no lugar de %s, ausente no conteudo do host") % resumo["perfil_pedido"]))
            celula_falhas = str(falhas)
        else:
            sem += 1
            datas = ("<td colspan='4' style='color:#949494;font-size:11px'>%s</td>"
                     % _esc(t("nenhuma avaliacao")))
            perfil = celula_falhas = None
        if estado == "FAILED":
            falhou += 1
            motivo = _detalhe_scap_no_idioma((pedido.get("result") or "")[:600])
            situacao = ("<span style='color:#ff4d4d'>%s</span><div style='color:#c8d6e5;font-size:10px'>"
                        "%s</div>" % (_esc(t("falhou")), _esc(motivo)))
        elif estado:
            situacao = "<span style='color:#a0a0a0'>%s</span>" % _esc(estado)
        else:
            situacao = "<span style='color:#949494'>%s</span>" % _esc(t("nenhum pedido"))
        # Sem avaliacao, a celula "nenhuma avaliacao" cobre data, perfil e falhas (D-020).
        meio = datas if perfil is None else ("%s<td>%s</td><td style='text-align:right'>%s</td>"
                                             % (datas, perfil, celula_falhas))
        linhas += ("<tr class='item'>%s<td style='text-align:right'>%d</td>%s"
                   "<td class='si-quebra'>%s</td>"
                   "<td><a class='btn' href='/conformidade/%s'>%s</a></td></tr>"
                   % (_celulas_do_agente(a, uuid), len(dele), meio, situacao,
                      _esc(uuid), _esc(t("Abrir"))))
    if not linhas:
        linhas = ("<tr><td colspan='10' style='color:#a0a0a0;padding:20px'>%s</td></tr>"
                  % _esc(t("Nenhum agente registrado.")))
    return ("<p style='color:#999;font-size:12px'>%s</p>"
            "<p style='font-size:12px'>%s</p>"
            "<table class='si-ordenavel'><thead><tr><th>Host</th><th>IP</th><th>ID</th>"
            "<th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th></th></tr></thead>"
            "<tbody>%s</tbody></table>"
            % (_esc(t("Avaliacoes do OpenSCAP de todos os hosts: quantas cada um tem, a ultima e o "
                      "ultimo pedido. Pedido que falhou (sem oscap, sem conteudo SCAP, perfil "
                      "inexistente) aparece com o motivo; a avaliacao se pede na pagina do host.")),
               _esc(t("%d host(s) com avaliacao, %d sem avaliacao, %d com o ultimo pedido falhado.")
                    % (com, sem, falhou)),
               _esc(t("Avaliacoes")), _esc(t("Ultima (Local)")), _esc(t("Ultima (UTC)")),
               _esc(t("Perfil")), _esc(t("Regras com falha")), _esc(t("Ultimo pedido")), linhas))


def corpo_das_capacidades(agentes, capacidades):
    """
    Corpo da tela Capabilities: o que cada host consegue medir e exercitar.
    [AUD-221] Todo texto pelo catalogo, no idioma do pedido; dado do host
    (sistema, kernel, nome do pacote) fica como veio.
    """
    from src.core import pacotes_requisitos
    linhas = ""
    for a in agentes:
        uuid = a.get("uuid") or ""
        caps = capacidades.get(uuid) or {}
        detectar = caps.get("detect") or {}
        faltando = missing_for_scenarios(caps)
        if not caps:
            deteccao = ("<span style='color:#a0a0a0;font-size:11px'>%s</span>"
                        % _esc(t("ainda nao reportou (agente anterior a esta versao)")))
        else:
            deteccao = (
                _selo_de_capacidade(detectar.get("ebpf"), "eBPF",
                                    t("Sem eBPF a captura se reduz ao que /proc mostra"))
                + _selo_de_capacidade(detectar.get("btf"), "BTF",
                                      t("BTF no kernel permite o motor CO-RE"))
                + _selo_de_capacidade(detectar.get("root"), "root",
                                      t("Sem privilegio o relatorio sai incompleto sem erro aparente"))
                + _selo_de_capacidade(detectar.get("cgroup_v2"), "cgroup2",
                                      t("Muda como conteiner e limite de recurso sao identificados")))
        if not caps:
            # D-020: traco solto nao diz se e vazio ou nao medido (AUD-036B).
            cenario = ("<span style='color:#949494;font-size:11px'>%s</span>"
                       % _esc(t("capacidades nao informadas pelo agente")))
        elif faltando:
            cenario = ("<span style='color:#ffd166;font-size:11px'>%s</span><ul class='como-instalar' "
                       "style='font-size:10px;color:#c8d6e5;margin:2px 0 0 14px;padding:0'>%s</ul>"
                       % (_esc(t("limitado: falta %s") % ", ".join(faltando)), "".join(
                           "<li>%s</li>" % _esc(pacotes_requisitos.instrucao(f, a.get("os_info")))
                           for f in faltando)))
        else:
            cenario = "<span style='color:#6bcB77;font-size:11px'>%s</span>" % _esc(t("completo"))
        linhas += ("<tr class='item'>%s"
                   "<td style='color:#949494;font-size:11px'>%s"
                   "<div style='color:#949494;font-size:10px'>%s</div></td>"
                   "<td>%s</td><td>%s</td><td class='si-quebra'>%s</td></tr>"
                   % (_celulas_do_agente(a, uuid),
                      _esc(a.get("os_info") or t("nao informado")),
                      _esc(detectar.get("kernel") or t("kernel nao reportado")),
                      deteccao, cenario, coletas_com_instalacao(caps, a.get("os_info"))))
    ajuda = _bolha_ajuda(
        t("Duas perguntas diferentes"),
        "<div style='color:#bbb;font-size:11px;margin-top:8px;line-height:1.6'>"
        "<b style='color:#4ec9b0'>%s</b>: %s<br><br>"
        "<b style='color:#4ec9b0'>%s</b>: %s<br><br>%s</div>"
        % (_esc(t("Deteccao")),
           _esc(t("quanto vale um relatorio produzido neste host. Sem eBPF a captura se reduz ao que "
                  "/proc mostra; sem privilegio ela sai incompleta SEM erro aparente, que e o pior "
                  "caso, porque o relatorio parece integro.")),
           _esc(t("Cenario de teste")),
           _esc(t("o que a afericao pode cobrar deste host. Um agente com cenario limitado nao acusa "
                  "menos por falha da ferramenta: ele nao tem como gerar o que falta.")),
           _esc(t("As duas colunas existem porque as situacoes opostas (a deteccao falhou, ou nao "
                  "havia o que detectar) produzem o mesmo resultado visivel: a ausencia. Sem esta "
                  "tela, o analista deduz, e deduzir errado aqui leva a tratar host saudavel como "
                  "comprometido, ou o contrario."))))
    return ("<div class='controles'>"
            "<span class='rotulo'>%s</span>"
            "<span style='color:#a0a0a0;font-size:11px'>%s</span>"
            "<span style='margin-left:auto'>%s</span></div>"
            "<table class='si-ordenavel'><thead><tr>"
            "<th>Host</th><th>IP</th><th>ID</th><th>%s</th><th>%s</th><th>%s</th>"
            "<th title='%s'>%s</th></tr></thead><tbody>%s</tbody></table>"
            % (_esc(t("Capacidades dos hosts")),
               _esc(t("%d agente(s). O que cada host consegue medir (BTF verde: motor CO-RE, sem "
                      "compilador) e exercitar. Cenario de teste limitado so diz que faltam "
                      "ferramentas para as simulacoes; a captura normal nao muda. Verde = "
                      "disponivel; vermelho = ausente.") % len(agentes)),
               ajuda, _esc(t("Sistema")), _esc(t("Deteccao")), _esc(t("Cenario de teste")),
               _esc(t("Coletas pedidas sob demanda que dependem de pacote no host")),
               _esc(t("Coletas que dependem de instalacao")), linhas))


def coletas_com_instalacao(caps, distro):
    """
    Celula da tela Capabilities: cada coleta sob demanda que depende de pacote
    (OpenSCAP), se o host tem, e, faltando, o pacote e o comando de instalacao.
    """
    from src.core import pacotes_requisitos
    coletas = (caps or {}).get("coletas")
    if coletas is None:
        return ("<span style='color:#949494;font-size:11px'>%s</span>"
                % _esc(t("nao informado pelo agente (versao anterior)")))
    partes = []
    for nome in sorted(coletas):
        coleta = "YARA" if nome == "yara" else "OpenSCAP"
        # [AUD-221] "OpenSCAP: oscap instalado" e "YARA: falta yara" no idioma.
        if coletas[nome]:
            partes.append("<div style='color:#6bcB77;font-size:11px'>%s</div>"
                          % _esc(t("%s: %s instalado") % (coleta, nome)))
        else:
            partes.append("<div class='coleta-falta' style='color:#ffd166;font-size:11px'>"
                          "%s<div style='color:#c8d6e5;font-size:10px'>%s"
                          "</div></div>" % (_esc(t("%s: falta %s") % (coleta, nome)), _esc(
                              _falta_conteudo_scap((caps or {}).get("scap_conteudo"), distro)
                              if nome == "conteudo-scap" else
                              pacotes_requisitos.instrucao(nome, distro))))
    return "".join(partes)


def nome_do_script_scap(host, ts, agent_uuid, rodada, tipo):
    """
    Nome do arquivo do script de correcao: openscap-correcao_<host>_<data e hora
    UTC da rodada>_<uuid>_rodada-<n>.<sh|yml>. So caracteres seguros no nome.
    """
    host = re.sub(r"[^A-Za-z0-9.-]", "-", host or "") or "host-desconhecido"
    quando = (time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(ts)) if ts else "sem-data")
    uuid = re.sub(r"[^A-Za-z0-9-]", "", agent_uuid or "")
    rodada = re.sub(r"[^0-9]", "", str(rodada or ""))[:12] or "0"
    return "openscap-correcao_%s_%s_%s_rodada-%s.%s" % (
        host[:64], quando, uuid, rodada, "sh" if tipo == "bash" else "yml")


def uuid_do_caminho(caminho):
    """UUID do agente quando a tela e de um host so (/<tela>/<uuid>[/...])."""
    m = re.match(r"^/[A-Za-z0-9_-]+/([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})(?:[/?]|$)",
                 caminho or "")
    return m.group(1) if m else ""


def faixa_do_host(info, uuid):
    """Faixa com o host da tela: nome, IP, sistema e UUID."""
    sistema = (info or {}).get("os_info") or ""
    return ("<div class='faixa-host' style='border-left:3px solid #4ec9b0;background:#1e2a2a;"
            "padding:6px 12px;margin:16px 0 12px'>Host: %s%s <a href='/agent/%s' "
            "style='margin-left:10px;font-size:12px;color:#4ec9b0'>abrir o relatorio do host"
            "</a></div>"
            % (_identifica_agente(info, uuid, compacto=True),
               (" <span style='color:#a0a0a0;font-size:11px'>&middot; %s</span>" % _esc(sistema))
               if sistema else "", _esc(uuid)))


def _falta_conteudo_scap(caps_scap, distro):
    """Texto de 'conteudo-scap' ausente: reinstalar ou falta a versao no pacote."""
    from src.core import pacotes_requisitos, scap
    caps_scap = caps_scap or {}
    if caps_scap.get("presentes"):
        return scap.sem_conteudo_da_versao(caps_scap.get("esperados") or [],
                                           caps_scap["presentes"],
                                           caps_scap.get("pasta") or scap.DIR_SSG)
    return pacotes_requisitos.instrucao("conteudo-scap", distro)


def requisitos_scap_html(distro, coletas=None, caps_scap=None):
    """
    Caixa fixa da tela Conformidade: o que o host precisa ter instalado para o
    OpenSCAP rodar e, pelo que o agente reportou, se ja tem; faltando, o comando
    de instalacao para a distribuicao dele.
    """
    from src.core import pacotes_requisitos
    coletas = coletas or {}

    def _item(i):
        if coletas.get(i) is True:
            return ("<li style='color:#6bcB77'>%s: presente no host (reportado pelo agente)"
                    "</li>" % _esc(i))
        texto = _esc(pacotes_requisitos.instrucao(i, distro))
        if coletas.get(i) is False:
            if i == "conteudo-scap":
                texto = "conteudo-scap: %s" % _esc(_falta_conteudo_scap(caps_scap, distro))
            return "<li style='color:#ffd166'>Falta no host: %s</li>" % texto
        return "<li>%s</li>" % texto
    itens = "".join(_item(i) for i in ("oscap", "conteudo-scap"))
    return ("<div class='scap-requisitos' style='border:1px solid #555;padding:6px 12px;"
            "margin:6px 0;border-radius:4px;font-size:12px'><b>Requisitos neste host "
            "(%s)</b>: o agente so avalia se os dois estiverem instalados nele; sem "
            "eles o pedido volta com o motivo.<ul>%s</ul></div>"
            % (_esc(distro or "distribuicao nao informada"), itens))


def scap_em_andamento(pedidos):
    """Ha pedido 'scap' aguardando ou entregue ao agente sem desfecho."""
    return any(p.get("command") == "scap" and p.get("status") in ("PENDING", "SENT")
               for p in (pedidos or []))


def _botao_scap(agent_uuid, perfil, rotulo, em_andamento):
    """Link de pedido de avaliacao; desligado enquanto outro pedido esta em curso."""
    if em_andamento:
        return ("<span class='btn btn-desligado' aria-disabled='true' style='opacity:.45;"
                "cursor:not-allowed' title='Ja ha uma avaliacao aguardando ou em execucao "
                "neste agente; recarregue a tela para ver o desfecho'>%s</span>" % rotulo)
    return ("<a class='btn' href='/cmd/scap/%s?perfil=%s'>%s</a>"
            % (_esc(agent_uuid), _esc(perfil), rotulo))


# Prefixos de ID que agrupam as regras do OpenSCAP por dominio, do mais longo
# ao mais curto; sem prefixo conhecido, vale a primeira palavra do ID.
DOMINIOS_SCAP = ("audit_rules", "auditd", "sshd", "accounts", "grub2", "firewalld",
                 "aide", "rpm", "package", "service", "sysctl", "kernel_module",
                 "mount_option", "file", "selinux", "coredump", "dconf", "banner")

SEV_SCAP = {"high": ("Alta", "#ff8c42", 0), "medium": ("Media", "#ffd166", 1),
            "low": ("Baixa", "#6bcB77", 2), "info": ("Info", "#7fb3d5", 3),
            "unknown": ("Nao informada", "#a0a0a0", 4)}


def dominio_da_regra(regra):
    """Dominio de uma regra pelo prefixo do ID (audit_rules, sshd, accounts...)."""
    for d in DOMINIOS_SCAP:
        if regra == d or regra.startswith(d + "_"):
            return d
    return regra.split("_")[0] if regra else "outros"


def resumo_visual_da_rodada(contagem):
    """
    Taxa de conformidade (aprovadas sobre aprovadas mais violadas), barra e
    cartoes. 'notselected' sao regras fora do perfil e ficam so como nota.
    """
    c = dict((k, int(v or 0)) for k, v in (contagem or {}).items())
    aprov = c.get("pass", 0)
    viol = c.get("fail", 0) + c.get("error", 0)
    total = aprov + viol
    taxa = int(round(100.0 * aprov / total)) if total else 0
    cartoes = "".join(
        "<span class='scap-cartao' style='border:1px solid %s;color:%s;border-radius:4px;"
        "padding:3px 10px;margin-right:6px;font-size:12px'><b>%d</b> %s</span>"
        % (cor, cor, n, rot) for n, rot, cor in (
            (aprov, "aprovadas", "#6bcB77"), (viol, "violadas", "#ff4d4d"),
            (c.get("notapplicable", 0), "nao aplicaveis", "#a0a0a0")))
    return ("<div class='scap-resumo' style='margin:8px 0 12px'>"
            "<div style='font-size:13px;margin-bottom:4px'>Conformidade da ultima rodada: "
            "<b>%d%%</b> (%d de %d regras avaliadas aprovadas)</div>"
            "<div style='display:flex;height:10px;width:100%%;max-width:600px;border-radius:5px;"
            "overflow:hidden;background:#333;margin-bottom:6px'>"
            "<div style='width:%d%%;background:#6bcB77'></div>"
            "<div style='width:%d%%;background:#ff4d4d'></div></div>%s"
            "<span style='color:#949494;font-size:11px' title='Regras do conteudo SCAP que nao "
            "fazem parte do perfil avaliado'>%d fora do perfil</span></div>"
            % (taxa, aprov, total, taxa, 100 - taxa if total else 0, cartoes,
               c.get("notselected", 0)))


def _pilulas_da_contagem(contagem):
    c = dict((k, int(v or 0)) for k, v in (contagem or {}).items())
    aprov, viol = c.get("pass", 0), c.get("fail", 0) + c.get("error", 0)
    total = aprov + viol
    pil = ("<span style='border:1px solid %s;color:%s;border-radius:10px;padding:0 8px;"
           "margin-right:4px;font-size:11px' title='%s'>%s</span>")
    return (pil % ("#6bcB77", "#6bcB77", "aprovadas", "%d pass" % aprov)
            + pil % ("#ff4d4d", "#ff4d4d", "violadas", "%d fail" % viol)
            + pil % ("#c8d6e5", "#c8d6e5", "aprovadas sobre avaliadas",
                     "%d%%" % int(round(100.0 * aprov / total)) if total else "sem avaliadas"))


def tabela_de_regras_violadas(resumo, scap):
    """
    Regras violadas da rodada em tabela: severidade, dominio, titulo com o ID
    e se foi vista em execucao, com busca e filtros por severidade e dominio.
    Rodada gravada antes do titulo e da severidade serem guardados mostra so o ID.
    """
    regras = resumo.get("regras") or {}
    detalhes = resumo.get("detalhes") or {}
    vistas = set(resumo.get("vistas") or [])
    falhas = [r for r, v in regras.items() if v in scap.FALHAS]
    if not falhas:
        return "<h3>Regras violadas na ultima rodada (0)</h3><p>Nenhuma.</p>"

    def chave(r):
        sev = (detalhes.get(r) or {}).get("s") or "unknown"
        return (SEV_SCAP.get(sev, SEV_SCAP["unknown"])[2], dominio_da_regra(r), r)
    linhas = []
    dominios = set()
    for r in sorted(falhas, key=chave):
        d = detalhes.get(r) or {}
        sev = d.get("s") if d.get("s") in SEV_SCAP else "unknown"
        rot, cor, _o = SEV_SCAP[sev]
        dom = dominio_da_regra(r)
        dominios.add(dom)
        titulo = d.get("t") or ""
        linhas.append(
            "<tr class='item scap-regra' data-sev='%s' data-dom='%s' data-busca='%s'>"
            "<td><span style='border:1px solid %s;color:%s;border-radius:3px;padding:0 6px;"
            "font-size:11px'>%s</span></td><td>%s</td>"
            "<td>%s<div><code style='color:#949494'>%s</code></div></td><td>%s</td></tr>"
            % (sev, _esc(dom), _esc((r + " " + titulo).lower()), cor, cor, rot, _esc(dom),
               _esc(titulo) if titulo else "<span style='color:#949494'>titulo nao guardado "
               "nesta rodada</span>", _esc(r),
               "<span style='color:#ff4d4d'>sim</span>" if r in vistas else ""))
    opc_dom = "".join("<option value='%s'>%s</option>" % (_esc(x), _esc(x))
                      for x in sorted(dominios))
    opc_sev = "".join("<option value='%s'>%s</option>" % (k, v[0])
                      for k, v in sorted(SEV_SCAP.items(), key=lambda i: i[1][2]))
    filtro = ("<div class='scap-filtros' style='margin:4px 0 8px;font-size:12px'>"
              "<input id='scap-busca' class='si-campo' placeholder='Buscar regra ou titulo' "
              "oninput='scapFiltra()' style='width:240px'> "
              "<select id='scap-sev' class='si-campo' onchange='scapFiltra()'>"
              "<option value=''>Todas as severidades</option>%s</select> "
              "<select id='scap-dom' class='si-campo' onchange='scapFiltra()'>"
              "<option value=''>Todos os dominios</option>%s</select></div>"
              "<script>function scapFiltra(){var b=document.getElementById('scap-busca')"
              ".value.toLowerCase(),s=document.getElementById('scap-sev').value,"
              "d=document.getElementById('scap-dom').value;"
              "document.querySelectorAll('tr.scap-regra').forEach(function(t){"
              "var ok=(!b||t.getAttribute('data-busca').indexOf(b)>=0)&&"
              "(!s||t.getAttribute('data-sev')===s)&&(!d||t.getAttribute('data-dom')===d);"
              "t.style.display=ok?'':'none';});}</script>" % (opc_sev, opc_dom))
    return ("<h3>Regras violadas na ultima rodada (%d)</h3>%s<table><tr><th>Severidade</th>"
            "<th>Dominio</th><th>Regra</th><th>Vista em execucao</th></tr>%s</table>"
            % (len(falhas), filtro, "".join(linhas)))


def corpo_da_conformidade(agent_uuid, rodadas, perfil_padrao, scap, pedidos=None,
                          distro="", coletas=None, caps_scap=None, filtro_perfil=""):
    """HTML da tela /conformidade/<uuid>."""
    em_andamento = scap_em_andamento(pedidos)
    perfis = sorted(set(r["perfil"] for r in rodadas if r["perfil"]))
    opcoes = sorted(set([perfil_padrao] + perfis))
    seletor = ("<label style='font-size:12px'>Perfil: <select id='scap-perfil' class='si-campo' "
               "onchange=\"var a=document.getElementById('scap-avaliar');if(a)a.href="
               "'/cmd/scap/%s?perfil='+encodeURIComponent(this.value)\">%s</select></label> "
               % (_esc(agent_uuid), "".join("<option value='%s'%s>%s</option>" % (
                   _esc(p), " selected" if p == perfil_padrao else "", _esc(p))
                   for p in opcoes)))
    botao = _botao_scap(agent_uuid, perfil_padrao, _esc(t("Avaliar agora")), em_andamento).replace(
        "<a class='btn'", "<a id='scap-avaliar' class='btn'", 1)
    topo = ("<p style='color:#bbb;font-size:12px'>Avaliacao pelo OpenSCAP com o "
            "conteudo SCAP instalado no host (scap-security-guide). O agente roda a "
            "avaliacao so quando pedida aqui; o resultado chega na captura seguinte, "
            "cruzado com o que ela observou em execucao. O script de correcao e o que "
            "o proprio OpenSCAP gera: a ferramenta nao o executa. Um perfil que o conteudo "
            "do host nao traz volta recusado, com a lista dos perfis disponiveis.</p>"
            "<p>%s%s</p>" % (seletor, botao))
    atendidos = (coletas or {}).get("oscap") and (coletas or {}).get("conteudo-scap")
    if atendidos or (rodadas and not coletas):
        topo += ("<details class='scap-requisitos-ok' style='margin:6px 0'><summary "
                 "style='color:#6bcB77;font-size:12px'>%s</summary>%s</details>"
                 % (_esc(t("Requisitos atendidos neste host: oscap e conteudo SCAP")),
                    requisitos_scap_html(distro, coletas, caps_scap)))
    else:
        topo += requisitos_scap_html(distro, coletas, caps_scap)
    topo += estado_do_ultimo_pedido_scap(pedidos)
    if not rodadas:
        return topo + ("<p>Nenhuma avaliacao recebida deste agente. Se o pedido ja foi "
                       "feito, o desfecho aparece na fila de comandos: sem o oscap ou "
                       "sem o conteudo SCAP no host, o agente responde o motivo.</p>")
    ultima = rodadas[0]
    vistas = [r for r in rodadas if not filtro_perfil or r["perfil"] == filtro_perfil]
    filtro_links = " ".join(
        "<a class='btn' style='%s' href='/conformidade/%s%s'>%s</a>"
        % ("background:#1e3a3a" if (p or "") == (filtro_perfil or "") else "",
           _esc(agent_uuid), ("?perfil=%s" % _esc(p)) if p else "", _esc(p or "todos"))
        for p in [""] + perfis)
    linhas = "".join(
        "<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
        "</tr>"
        % (_fmt_ts(r["ts"]), _esc(r["perfil"]),
           _esc(r["resumo"].get("datastream", "")),
           _pilulas_da_contagem(r["resumo"].get("contagem")),
           int(r["resumo"].get("cruzamentos") or 0),
           (" ".join("<a class='btn' href='/scap-correcao/%s?rodada=%d&amp;tipo=%s'>%s</a>"
                     % (_esc(agent_uuid), int(r["id"]), t, t)
                     for t in scap.TIPOS_DE_CORRECAO)
            if _falhas_da_rodada(r) else
            "<span style='color:#6bcb77'>Nenhuma regra violada (sem correcao necessaria)"
            "</span>"))
        for r in vistas)
    tabela = ("<h3>Rodadas</h3><p style='font-size:12px'>Ver rodadas do perfil: %s</p>"
              "<table><tr><th>Quando</th><th>Perfil</th><th>Conteudo"
              "</th><th>Resultado</th><th>Violadas e vistas em execucao</th>"
              "<th>Script de correcao do OpenSCAP</th></tr>%s</table>" % (filtro_links, linhas))
    anterior = next((r for r in rodadas[1:] if r["perfil"] == ultima["perfil"]), None)
    if anterior:
        d = scap.deriva(anterior["resumo"], ultima["resumo"])
        if not any(d.values()):
            n_viol = _falhas_da_rodada(ultima)
            deriva_html = ("<p style='color:#999;font-size:12px'>Sem deriva desde a rodada de %s "
                           "(perfil %s): mesmos resultados, %d %s.</p>"
                           % (_fmt_ts(anterior["ts"]), _esc(ultima["perfil"]), n_viol,
                              "regra violada" if n_viol == 1 else "regras violadas"))
        else:
            deriva_html = ("<h3>Deriva desde a rodada de %s (perfil %s)</h3><ul>"
                           "<li style='color:#ff4d4d'>Passaram a falhar: %s</li>"
                           "<li style='color:#6bcb77'>Voltaram a passar: %s</li>"
                           "<li>Novas no conteudo: %s</li><li>Removidas do conteudo: %s</li>"
                           "</ul>" % (_fmt_ts(anterior["ts"]), _esc(ultima["perfil"]),
                                      _lista_de_regras(d["passou_a_falhar"]),
                                      _lista_de_regras(d["voltou_a_passar"]),
                                      _lista_de_regras(d["novas"]),
                                      _lista_de_regras(d["removidas"])))
    else:
        deriva_html = ("<p style='color:#999;font-size:12px'>Deriva: so ha uma rodada do perfil "
                       "%s; a comparacao comeca na segunda.</p>" % _esc(ultima["perfil"]))
    return (topo + resumo_visual_da_rodada(ultima["resumo"].get("contagem")) + deriva_html
            + tabela_de_regras_violadas(ultima["resumo"], scap) + tabela)


def sbom_da_captura(data, formato, host, agent_uuid, snap_id):
    """[D-040] SBOM da captura, montado por src/core/sbom.py (ou None)."""
    from src.core import sbom
    return sbom.documento_da_captura(data, formato, {
        "hostname": host, "agent_uuid": agent_uuid, "snap_id": snap_id})


def _momento_utc_do_arquivo(epoch):
    """
    [AUD-106] Instante da coleta no nome dos arquivos baixados (relatorio e
    SBOM), em UTC com o sufixo Z, como na custodia: o nome nao depende do fuso
    do servidor que entregou o arquivo.
    """
    return datetime.datetime.fromtimestamp(float(epoch or 0), datetime.timezone.utc
                                           ).strftime("%Y%m%d-%H%M%SZ")


def _linha_da_fonte(chave, e, agora, mostrar_caminho=False):
    """
    Uma linha da tela das fontes, a partir da entrada do manifesto.

    mostrar_caminho: [AUD-155] o caminho absoluto no servidor aparece so para
    o administrador; analista e auditor nao precisam da arvore de pastas.
    """
    obtido = e.get("obtido_em") or 0
    # [AUD-106] Relogio do servidor atrasado depois do download nao vira
    # idade negativa.
    dias = max(0, int((agora - obtido) // 86400)) if obtido else None
    itens = e.get("itens")
    # Data, itens e impressao sem quebra; a origem (URL longa) quebra nela.
    return ("<tr class='item'><td><b>%s</b></td><td style='white-space:nowrap'>%s</td>"
            "<td style='white-space:nowrap;font-size:12px'>%s</td>"
            "<td style='white-space:nowrap'>%s%s</td>"
            "<td style='white-space:nowrap'><code style='word-break:normal'>%s</code></td>"
            "<td style='font-size:11px;word-break:break-all'>%s%s</td>"
            "<td style='font-size:11px'>%s</td></tr>"
            % (_esc(chave), _esc("nao informado" if itens is None else itens),
               _esc(e.get("conteudo_de") or "nao informado"),
               _fmt_datahora(obtido) if obtido else "nao informada",
               (" <span style='color:#a0a0a0;font-size:11px'>(%d dia(s))</span>" % dias)
               if dias is not None else "",
               _esc((e.get("sha256") or "")[:16]), _esc(e.get("origem") or "nao informada"),
               # [UX-030] Onde a base esta guardada no servidor.
               ("<div style='color:#a0a0a0'>no servidor: <code>%s</code></div>"
                % _esc(e["caminho"])) if mostrar_caminho and e.get("caminho") else "",
               _esc(e.get("atribuicao") or "")))


# Comando do servidor instalado pelo pacote: cada papel le o proprio arquivo.
COMANDO_DO_SERVIDOR = ("sudo sys-inspector --mode server "
                       "--config /etc/sys-inspector/config-server.yaml")


TEXTO_DO_AGENDAMENTO = (
    "O servidor ja tem atualizacao diaria agendada pelo sys-inspector-feeds.timer "
    "(instalado e ligado pelo pacote do servidor)."
)


TEXTO_DA_TELA_DAS_FONTES = (
    "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece so no servidor: "
    "os agentes nao precisam de instalacao nem de download para estas bases. Esta tela so "
    "mostra o que esta guardado; baixar e importar sao feitos no servidor, pelo comando, e a "
    "data do conteudo e a do arquivo publicado, nao a do download."
)


def produtos_oval_dos_hosts(hosts):
    """Produto OVAL de cada host registrado (ver vulndb.produtos_dos_hosts)."""
    from src.core import vulndb
    return vulndb.produtos_dos_hosts(hosts)


def _produtos_da_tela(fontes_vuln, hosts):
    """Bloco da tela /fontes com o produto OVAL de cada host e o que falta baixar."""
    from src.core import vulndb
    por_produto, sem_fonte, sem_dado = produtos_oval_dos_hosts(hosts)
    if not (por_produto or sem_fonte or sem_dado):
        return ""
    manifesto = fontes_vuln.manifesto() if fontes_vuln is not None else {}
    linhas, faltam = [], []
    for produto in sorted(por_produto):
        guardado = vulndb.Fontes.chave("oval", produto) in manifesto
        if not guardado:
            faltam.append(produto)
        situacao = (_esc(t("guardado")) if guardado else
                    "<span style='color:#ffd166'>%s</span>" % _esc(t("falta baixar")))
        linhas.append("<tr class='item'><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            _esc(produto), _esc(", ".join(sorted(por_produto[produto]))), situacao))
    partes = ["<h4 style='font-weight:400;color:#4ec9b0'>%s</h4>" % _esc(t(
        "Produtos OVAL dos hosts registrados"))]
    if linhas:
        partes.append("<table class='si-ordenavel'><thead><tr><th>%s</th><th>%s</th><th>%s</th>"
                      "</tr></thead><tbody>%s</tbody></table>" % (
                          _esc(t("Produto")), _esc(t("Hosts")), _esc(t("Situacao")),
                          "".join(linhas)))
    if faltam:
        partes.append("<div style='font-size:12px;color:#ffd166;margin:6px 0 14px'>%s "
                      "<code>%s --vuln-baixar %s</code></div>" % (
                          _esc(t("Para baixar os que faltam, no servidor:")),
                          _esc(COMANDO_DO_SERVIDOR), _esc(" ".join(faltam))))
    if sem_fonte:
        partes.append("<div style='font-size:12px;color:#a0a0a0;margin:6px 0'>%s %s.</div>" % (
            _esc(t("Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"nao avaliado\"):")),
            _esc(", ".join("%s (%s)" % par for par in sorted(sem_fonte)))))
    if sem_dado:
        partes.append("<div style='font-size:12px;color:#a0a0a0;margin:6px 0'>%s %s.</div>" % (
            _esc(t("Agente sem os_id no registro (versao anterior):")),
            _esc(", ".join(sorted(sem_dado)))))
    return "".join(partes)


def corpo_da_tela_das_fontes(fontes_vuln, fontes_ctl, agora=None, mostrar_caminho=False,
                             hosts=None):
    """
    Corpo HTML da tela /fontes: cada base guardada no servidor (tipo, itens,
    data do conteudo, quando foi obtida e ha quantos dias, SHA-256, origem e
    atribuicao), cada tipo que falta, com o comando do pacote que o traz, e o
    produto OVAL de cada host registrado. A tela so le o manifesto; baixar e
    importar continuam no comando (D-041).
    """
    from src.core import controls, vulndb
    agora = time.time() if agora is None else agora
    cab = ("<thead><tr><th>Base</th><th>Itens</th><th>Conteudo de</th><th>Obtida em</th>"
           "<th>SHA-256</th><th>Origem</th><th>Atribuicao</th></tr></thead>")
    partes = ["<div style='color:#a0a0a0;font-size:12px;margin-bottom:12px'>%s</div>"
              % _esc(t(TEXTO_DA_TELA_DAS_FONTES)),
              # Atualizacao diaria pelo timer do pacote, e os comandos para ja.
              "<div style='color:#a0a0a0;font-size:12px;margin-bottom:12px'>%s<br>%s "
              "<code>%s --vuln-baixar hosts --controles-baixar</code><br>%s <code>%s "
              "--controles-baixar</code></div>"
              % (_esc(t(TEXTO_DO_AGENDAMENTO)),
                 _esc(t("Para atualizar ja, vulnerabilidades e controles:")),
                 _esc(COMANDO_DO_SERVIDOR), _esc(t("Somente controles:")),
                 _esc(COMANDO_DO_SERVIDOR))]
    grupos = (("Vulnerabilidades (OVAL, EPSS, KEV)", fontes_vuln, vulndb.TIPOS,
               "--vuln-baixar <produto>", "--vuln-importar <arquivo> --vuln-tipo <tipo>"),
              ("Controles e resposta (CTID, NIST OLIR, D3FEND)", fontes_ctl, controls.TIPOS,
               "--controles-baixar",
               "--controles-importar <arquivo> --controles-tipo <tipo>"))
    for titulo, fontes, tipos, baixar, importar in grupos:
        manifesto = fontes.manifesto() if fontes is not None else {}
        linhas = "".join(_linha_da_fonte(k, manifesto[k], agora, mostrar_caminho)
                         for k in sorted(manifesto))
        presentes = set((e or {}).get("tipo") for e in manifesto.values())
        faltam = [t_ for t_ in tipos if t_ not in presentes]
        partes.append("<h3 style='font-weight:400;color:#4ec9b0'>%s</h3>" % _esc(titulo))
        if linhas:
            partes.append("<table class='si-ordenavel'>%s<tbody>%s</tbody></table>" % (cab, linhas))
            # [UX-031] Como atualizar o que ja esta guardado.
            partes.append("<div style='font-size:12px;color:#a0a0a0;margin:4px 0 14px'>"
                          "%s <code>%s %s</code>.</div>" % (
                              _esc(t("Para atualizar, no servidor:")),
                              _esc(COMANDO_DO_SERVIDOR), _esc(baixar)))
        else:
            partes.append("<div class='aviso'>%s</div>" % _esc(t(
                "Nenhuma base guardada: as abas do relatorio mostram \"nao avaliado\".")))
        if faltam:
            partes.append("<div style='font-size:12px;color:#ffd166;margin:6px 0 14px'>"
                          "%s %s. %s <code>%s %s</code> %s <code>%s %s</code>.</div>" % (
                              _esc(t("Nao guardada(s):")), _esc(", ".join(faltam)),
                              _esc(t("Para trazer, no servidor:")),
                              _esc(COMANDO_DO_SERVIDOR), _esc(baixar), _esc(t("ou")),
                              _esc(COMANDO_DO_SERVIDOR), _esc(importar)))
        if fontes is fontes_vuln:
            partes.append(_produtos_da_tela(fontes_vuln, hosts))
    return "".join(partes)


def epoch_do_last_seen(texto):
    """
    Epoch (UTC) do last_seen gravado pelo CURRENT_TIMESTAMP, "AAAA-MM-DD HH:MM:SS"
    em UTC nos dois motores. Conta exata, sem ler o relogio (F-413).

    Levanta ValueError quando o texto nao esta nesse formato.
    """
    momento = datetime.datetime.strptime(texto, "%Y-%m-%d %H:%M:%S")
    return float(calendar.timegm(momento.timetuple()))


def url_publica(rede, logger=None, nome_da_maquina=None):
    """
    Endereco dos links que saem do servidor (Telegram, SIEM). Sem
    network.public_url, usa o bind_address; quando ele e curinga (0.0.0.0 ou
    ::), que nao e endereco de destino, usa o nome da maquina e avisa no log.
    """
    rede = rede or {}
    if rede.get('public_url'):
        return str(rede['public_url']).rstrip('/')
    endereco = str(rede.get('bind_address') or 'localhost')
    porta = rede.get('bind_port', 8080)
    if endereco in ('0.0.0.0', '::', '[::]', ''):
        import socket
        endereco = nome_da_maquina or socket.getfqdn() or 'localhost'
        if logger:
            logger.warning("[NOTIFY] network.public_url nao definido e bind_address e "
                           "curinga: os links dos alertas usam %s. Configure "
                           "network.public_url com o nome pelo qual o painel e acessado.",
                           endereco)
    if ':' in endereco and not endereco.startswith('['):
        endereco = '[%s]' % endereco
    return "https://%s:%s" % (endereco, porta)


def _fmt_datahora(epoch, compacto=True):
    """
    Data e hora completas em hora LOCAL, com o carimbo UTC ao lado.

    Um so formato para toda a ferramenta (hosts, linha do tempo, comandos,
    laudo): so a hora ("14:01:17") nao diz o dia e nao cruza com log de outro
    sistema, que quase sempre esta em UTC. A ausencia do fuso num laudo forense
    pode inverter a ordem de eventos entre maquinas.

    PARAMETER compacto: em duas linhas e letra pequena, para caber em coluna de
                        tabela sem roubar largura das demais.
    """
    try:
        valor = float(epoch)
    except (TypeError, ValueError):
        return "<span style='color:#949494'>sem data</span>"
    local = datetime.datetime.fromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S")
    utc = datetime.datetime.utcfromtimestamp(valor).strftime("%Y-%m-%d %H:%M:%S")
    if compacto:
        return ("<div>%s</div><div style='color:#949494;font-family:monospace;"
                "font-size:10px'>%s UTC</div>" % (local, utc))
    return ("%s <span style='color:#949494;font-size:10px'>%s UTC</span>"
            % (local, utc))


def _dur_humana(seconds):
    """
    Duracao legivel e compacta ("3d 4h", "2h 15m", "45m", "30s").

    Duas unidades no maximo: a maior que faz sentido mais a seguinte, que e o
    suficiente para ler "ha quanto tempo" sem virar um relogio de precisao.
    """
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return "?"
    if s < 0:
        return "?"
    d, r = divmod(s, 86400)
    h, r = divmod(r, 3600)
    m, sec = divmod(r, 60)
    if d:
        return "%dd %dh" % (d, h)
    if h:
        return "%dh %dm" % (h, m)
    if m:
        return "%dm" % m
    return "%ds" % sec


def _human_age(seconds):
    """Idade legivel ("12s atras"), para o analista nao precisar calcular."""
    seconds = int(seconds)
    if seconds < 60:
        return "%ds ago" % seconds
    if seconds < 3600:
        return "%dm ago" % (seconds // 60)
    if seconds < 86400:
        return "%dh ago" % (seconds // 3600)
    return "%dd ago" % (seconds // 86400)


def faixa_do_ultimo_cenario(db, db_commands, agent_uuid, host="",
                            compacta=False):
    """
    Faixa da rodada de cenario mais recente do agente (F-357, F-360), e o
    estado dela; ("", None) quando o agente nunca rodou cenario.

    A captura do cenario e procurada nas capturas gravadas a partir da entrega
    do comando, para o link levar direto ao relatorio dela.
    """
    if not db_commands:
        return "", None
    rodadas = [c for c in (db_commands.list_for(agent_uuid, limit=20) or [])
               if c.get("command") == "chaos"]
    if not rodadas:
        return "", None
    ultima = rodadas[0]
    est = estado_da_rodada(ultima)
    captura = None
    if ultima.get("delivered_at"):
        captura = captura_da_rodada(ultima, db.get_history(
            float(ultima["delivered_at"]) - 5, time.time(),
            agent_filter=agent_uuid))
    return (render_faixa(est, agent_uuid, captura, host=host,
                         compacta=compacta), est)


def _filtro_de_etiquetas(filtro, valores, ha_etiquetas=True):
    """
    Linha de filtro da tela Hosts por ambiente, criticidade e dono. [UX-034]
    Campos no tema escuro; sem nenhum host etiquetado, um aviso diz onde
    cadastrar, em vez de listas vazias que parecem nao filtrar.
    """
    from src.core.etiquetas import CAMPOS, CRITICIDADES
    # [UX-037] "Criticidade" se confundia com a coluna Severidade dos achados:
    # o bloco diz que sao etiquetas cadastradas do host, e o campo se chama
    # Importancia na tela (o nome interno continua 'criticidade').
    rotulos = {"ambiente": t("Ambiente"), "criticidade": t("Importancia"), "dono": t("Dono")}
    partes = []
    for campo in CAMPOS:
        opcoes = CRITICIDADES if campo == "criticidade" else valores.get(campo) or []
        partes.append("%s <select class='si-campo' name='%s' onchange='this.form.submit()'>"
                      "<option value=''>%s</option>%s</select>"
                      % (_esc(rotulos.get(campo, campo)), campo, _esc(t("todos")),
                         "".join("<option value='%s'%s>%s</option>"
                                 % (_esc(v), " selected" if filtro.get(campo) == v else "",
                                    _esc(v)) for v in opcoes)))
    limpar = (" <a href='/' style='color:#4ec9b0'>%s</a>" % _esc(t("limpar filtro"))
              if filtro else "")
    aviso = ("" if ha_etiquetas else
             "<div class='aviso-etiquetas' style='margin-top:4px;color:#ffd166;font-size:11px'>"
             "%s</div>" % _esc(t("Nenhum host tem etiquetas ainda: cadastre pelo icone de "
                                 "etiqueta na linha do host (coluna Hostname / UUID).")))
    return ("<form method='get' action='/' class='filtro-etiquetas' "
            "style='margin-top:6px;font-size:12px'><b style='color:#c8a2ff'>%s</b> %s%s%s</form>"
            % (_esc(t("Etiquetas do host:")), " | ".join(partes), limpar, aviso))


def _filtros_da_lista():
    """
    [UX-037] Filtros operacionais da lista de hosts: estado do agente, pior
    severidade dos achados e busca por nome, IP ou FQDN. Aplicados no
    navegador (sobrevivem a atualizacao de 30 s), sem ida ao servidor.
    """
    return ("<div class='filtros-lista' style='margin-top:6px;font-size:12px'>"
            "<label>%s <select class='si-campo' id='f-status'><option value=''>%s</option>"
            "<option value='on'>%s</option><option value='off'>%s</option></select></label> "
            "<label>%s <select class='si-campo' id='f-sev'><option value=''>%s</option>"
            "<option value='crit'>%s</option><option value='alta'>%s</option>"
            "<option value='media'>%s</option><option value='com'>%s</option></select></label> "
            "<label>%s <input class='si-campo' type='search' id='f-busca' placeholder='%s'></label>"
            " <span id='filtro-contagem' style='color:#949494;font-size:11px'></span></div>"
            % (_esc(t("Status")), _esc(t("Todos")), _esc(t("Ativos")), _esc(t("Mudos")),
               _esc(t("Severidade dos achados")), _esc(t("Todas")), _esc(t("Critica")),
               _esc(t("Alta+")), _esc(t("Media+")), _esc(t("Com achados")),
               _esc(t("Busca")), _esc(t("hostname, IP ou FQDN"))))


def _selo_comando(ultimo, compacta=False):
    """
    Stepper do ULTIMO comando pedido a um agente, com a etapa atual destacada.

    Resolve a confusao relatada: um comando disparado (chaos) se
    confundia com a cadencia automatica de captura, e nao ficava claro que
    "rodamos um comando e estamos esperando". Aqui o comando vira uma trilha de
    etapas com a atual em destaque, separada da coluna Next (que e a cadencia).

    O estado vive em tres paradas (enfileirado -> no agente -> desfecho); as
    sub-etapas do chaos (rodar cenario, esperar ficar pronto, capturar) acontecem
    DENTRO do agente durante a parada "no agente" e so voltam no resultado final.
    Nao sao inventadas aqui: o servidor nao as observa ao vivo, entao a parada "no
    agente" apenas declara, por comando, o que esta em curso. Nada e afirmado que
    o servidor nao saiba (D-020).

    compacta: so o nome do comando e a trilha, numa linha (faixa do topo).
    """
    if not ultimo:
        return ""
    status = ultimo.get("status", "")
    comando = ultimo.get("command", "")
    resultado = (ultimo.get("result") or "").strip()

    # O que a parada "no agente" significa, por comando.
    em_curso = {
        "chaos": "no agente: cenario + captura",
        "collect": "no agente: capturando",
        "restart": "no agente: reiniciando",
    }.get(comando, "no agente")

    # Qual das tres paradas esta ativa. 0 enfileirado, 1 no agente, 2 desfecho.
    # Cada estado diz qual parada esta ativa e como se chama o desfecho.
    # Cancelado e desfecho PROPRIO: nao e falha (nada deu errado) nem conclusao
    # (nada rodou). Tratado como "concluido" verde, mentia sobre o que aconteceu.
    if status == "PENDING":
        ativo, desfecho = 0, ("concluido", "#6bcB77")
    elif status == "SENT":
        ativo, desfecho = 1, ("concluido", "#6bcB77")
    elif status == "FAILED":
        ativo, desfecho = 2, ("falhou", "#ff4d4d")
    elif status == "CANCELLED":
        ativo, desfecho = 2, ("cancelado", "#9aa0a6")
    else:  # DONE (ou desconhecido) tratado como desfecho concluido
        ativo, desfecho = 2, ("concluido", "#6bcB77")

    # [AUD-215] Rotulos da trilha no idioma do pedido.
    paradas = [(t("enfileirado"), "#7fb3d5"), (t(em_curso), "#ffd166"), (t(desfecho[0]), desfecho[1])]

    # Carimbo de tempo da etapa ATIVA e "ha quanto tempo" (cronometro vivo). O
    # data-since deixa o JS atualizar a cada segundo entre os refreshes da pagina.
    carimbos = {0: ultimo.get("created_at"), 1: ultimo.get("delivered_at"),
                2: ultimo.get("finished_at")}
    quando = carimbos.get(ativo)
    tempo_html = ""
    if quando:
        try:
            epoch = float(quando)
            if ativo == 2:
                hora = datetime.datetime.fromtimestamp(epoch).strftime("%H:%M:%S")
                tempo_html = " <span style='color:#949494'>%s</span>" % (t("as %s") % hora)
            else:
                tempo_html = (" <span style='color:#949494'>%s "
                              "<span class='cmd-live' data-since='%d'>%s</span>"
                              "</span>" % (t("ha"), int(epoch), _dur_humana(time.time() - epoch)))
        except Exception:
            tempo_html = ""

    # Trilha: paradas passadas em verde apagado com check, a atual em cor cheia
    # com ponto, as futuras em cinza. E a proposta de "cor/icone por estado".
    #
    # O tempo acompanha a etapa ATIVA, dentro da trilha. Solto no fim, logo
    # depois da ultima parada, "ha 3m" era lido como "concluido ha 3m" enquanto
    # o comando ainda estava rodando no agente, e nao se sabia se o cenario tinha
    # terminado ou nao. O tempo pertence a etapa que esta acontecendo.
    pecas = []
    for i, (rotulo, cor) in enumerate(paradas):
        if i < ativo:
            pecas.append("<span style='color:#70b070'>&#10003; %s</span>" % rotulo)
        elif i == ativo:
            marca = "&#9679; " if i != 2 else ""
            pecas.append("<span style='color:%s; font-weight:bold'>%s%s</span>%s"
                         % (cor, marca, rotulo, tempo_html))
        else:
            pecas.append("<span style='color:#949494'>%s</span>" % rotulo)
    trilha = " <span style='color:#444'>&rarr;</span> ".join(pecas)

    # Resultado completo no tooltip ("ver detalhes"), resumo visivel na linha.
    # [AUD-215] O resultado vem do agente em portugues; traduzido antes do
    # corte, senao o molde ("... (log %s)") nao casa com o texto cortado.
    # O resultado do 'scap' ("avaliacao concluida: ...") tem traducao propria.
    if resultado and comando == "scap":
        resultado = _detalhe_scap_no_idioma(resultado)
    elif resultado:
        resultado = traduzir_frase(resultado)
    titulo = (" title='%s'" % _esc(resultado)) if resultado else ""
    linha_result = ""
    if resultado:
        linha_result = ("<div style='color:#949494; font-size:10px'>%s</div>"
                        % _esc(resultado[:70]))

    if compacta:
        return ("<span class='cmd-step'%s><span style='color:#949494'>%s</span> %s</span>"
                % (titulo, _esc(comando), trilha))
    return ("<div class='cmd-step'%s>%s<span style='color:#949494'>%s</span> %s%s</div>"
            % (titulo, frase_do_comando(ultimo), _esc(comando), trilha,
               linha_result))


# Faixa do topo de Hosts por pedido (alem das de cenario): fica enquanto o
# pedido esta na fila ou no agente e, depois do desfecho, mais este tempo,
# para o operador ver a mudanca de cor (concluido, falhou, cancelado).
JANELA_FAIXA_PEDIDO = 120

_COR_FAIXA_PEDIDO = {"PENDING": "#7fb3d5", "SENT": "#ffd166", "DONE": "#6bcB77",
                     "FAILED": "#ff4d4d", "CANCELLED": "#9aa0a6"}


def faixa_do_pedido(ultimo, host, agora=None):
    """
    Faixa do topo de Hosts para o ultimo pedido de um agente: nome do host e a
    trilha do pedido (a mesma da coluna Action), com a cor da etapa. O
    cenario de teste tem faixa propria (faixa_do_ultimo_cenario). Vazio quando
    o pedido terminou ha mais de JANELA_FAIXA_PEDIDO segundos.
    """
    if not ultimo or ultimo.get("command") == "chaos":
        return ""
    status = ultimo.get("status") or ""
    if status not in ("PENDING", "SENT"):
        try:
            fim = float(ultimo.get("finished_at") or 0)
        except (TypeError, ValueError):
            fim = 0
        if not fim or (agora or time.time()) - fim > JANELA_FAIXA_PEDIDO:
            return ""
    cor = _COR_FAIXA_PEDIDO.get(status, "#6bcB77")
    # Uma linha por pedido, no formato compacto das faixas de cenario.
    return ("<div class='faixa-pedido' data-status='%s' style='display:block;margin-top:3px;"
            "padding:2px 8px;border-radius:4px;font-size:11px;border:1px solid %s;"
            "border-left:4px solid %s;white-space:normal'><b style='color:%s'>%s</b> &middot; %s</div>"
            % (_esc(status), cor, cor, cor, _esc(host), _selo_comando(ultimo, compacta=True)))


def bloco_de_pedidos(faixas):
    """
    Faixas de pedido do topo de Hosts num bloco recolhivel. Aberto por padrao;
    o estado escolhido fica na aba (sessionStorage) e o script da tela o
    reaplica a cada atualizacao.
    """
    if not faixas:
        return ""
    # Seta no padrao da tabela (&#9662; aberto, &#9656; recolhido) no lugar do
    # marcador do navegador.
    return ("<style>details.faixas-pedidos>summary{list-style:none;cursor:pointer;color:#7fb3d5;"
            "font-size:12px}details.faixas-pedidos>summary::-webkit-details-marker{display:none}"
            "details.faixas-pedidos .seta-pedidos{color:#ffd166;font-size:13px;display:inline-block;"
            "width:12px}details.faixas-pedidos .seta-aberta{display:none}"
            "details.faixas-pedidos[open] .seta-aberta{display:inline-block}"
            "details.faixas-pedidos[open] .seta-fechada{display:none}</style>"
            "<details class='faixas-pedidos' open><summary>"
            "<span class='seta-pedidos seta-aberta'>&#9662;</span>"
            "<span class='seta-pedidos seta-fechada'>&#9656;</span> %s</summary>%s</details>"
            % (_esc(t("%d pedidos em andamento ou recentes") % len(faixas)), "".join(faixas)))


# [F-229] Nome de cada pedido em portugues, para a frase de estado.
_NOME_DO_PEDIDO = {"collect": "captura sob demanda",
                   "chaos": "cenario de teste",
                   "restart": "reinicio do agente",
                   "cadence": "troca de cadencia"}


_CABECALHOS_DA_MANAGER = ("Severidade", "Next / cadencia", "Status do agente")


def _traduz_cabecalhos_da_manager(html):
    """[F-062] Rotulos das colunas da Manager no idioma do pedido."""
    for rotulo in _CABECALHOS_DA_MANAGER:
        traducao = t(rotulo)
        if traducao != rotulo:
            html = html.replace(">%s<span class=\"col-grip\"" % rotulo,
                                ">%s<span class=\"col-grip\"" % traducao)
    return html


def texto_da_cadencia(capture_every, idle_mode):
    """
    [F-217] O que a cadencia em vigor significa, em palavras. None quando o
    agente ainda nao informou (versao anterior): nao medido, nao zero (D-020).
    """
    if capture_every is None or idle_mode is None:
        return t("cadencia nao informada pelo agente")
    if not idle_mode:
        return t("captura a cada ciclo (modo ocioso desligado)")
    try:
        segundos = int(capture_every)
    except (TypeError, ValueError):
        return t("cadencia nao informada pelo agente")
    if segundos <= 0:
        return t("so por pedido (cadencia desligada)")
    return "%s %s" % (t("captura a cada"), _dur_humana(segundos))


def frase_do_comando(ultimo, agora=None):
    """
    [F-229] A frase que responde "o que este agente esta fazendo agora, e o
    que aconteceu por ultimo". A trilha de etapas continua logo abaixo; sem
    esta frase, um "reiniciando" ao lado de um "concluido" de quarenta
    minutos atras nao dizia a qual pedido cada parte pertencia, nem que o
    desfecho era antigo.
    """
    if not ultimo:
        return ""
    agora = time.time() if agora is None else agora
    # [AUD-067] O nome vai para HTML: o que nao esta no mapa sai escapado.
    # [AUD-215] Cada parte da frase passa pelo catalogo: o molde da frase
    # inteira so cobria um formato de duracao ("ha 1h 2m", nao "ha 0s").
    nome = t(_NOME_DO_PEDIDO.get(ultimo.get("command"),
                                 _esc(ultimo.get("command") or "pedido")))
    status = ultimo.get("status", "")

    def _hora_e_idade(campo):
        try:
            epoch = float(ultimo.get(campo))
        except (TypeError, ValueError):
            return None
        return t("%s (ha %s)") % (
            # [UX-026] Com a data: "concluido as 14:02:11 (ha 7d)" nao dizia o dia.
            datetime.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S"),
            _dur_humana(max(0.0, agora - epoch)))

    if status == "PENDING":
        quando = _hora_e_idade("created_at")
        texto = ("<b>%s</b> %s%s"
                 % (t("Agora:"), t("%s aguardando o agente buscar o pedido") % nome,
                    (", " + t("pedido as %s") % quando) if quando else ""))
        cor = "#7fb3d5"
    elif status == "SENT":
        quando = _hora_e_idade("delivered_at")
        texto = ("<b>%s</b> %s%s"
                 % (t("Agora:"), t("%s em execucao no agente") % nome,
                    (", " + t("desde %s") % quando) if quando else
                    ", " + t("hora de entrega nao registrada")))
        cor = "#ffd166"
    else:
        desfecho = {"FAILED": "%s falhou", "CANCELLED": "%s foi cancelado"}.get(
            status, "%s foi concluido")
        quando = _hora_e_idade("finished_at")
        texto = ("<b>%s</b> %s%s. %s"
                 % (t("Ultimo pedido:"), t(desfecho) % nome,
                    (" " + t("as %s") % quando) if quando else
                    ", " + t("hora do desfecho nao registrada"),
                    t("Nada em execucao agora.")))
        cor = {"FAILED": "#ff4d4d", "CANCELLED": "#9aa0a6"}.get(status, "#8a8a8a")
    return ("<div class='cmd-frase' style='color:%s;font-size:11px;"
            "margin-bottom:2px'>%s</div>" % (cor, texto))


def selo_da_distribuicao(os_info):
    """
    [F-443] Selo com o nome e a versao da distribuicao do agente (PRETTY_NAME
    do /etc/os-release), so texto: logotipo de distribuicao nao e de uso livre.
    """
    texto = " ".join(str(os_info or "").split())[:48]
    if not texto or texto.lower() == "linux":
        return ("<div><span class='selo-distro' title='Distribuicao nao informada pelo "
                "agente' style='color:#949494;font-size:10px'>distribuicao nao informada"
                "</span></div>")
    return ("<div><span class='selo-distro' title='Distribuicao do host (/etc/os-release)' "
            "style='display:inline-block;margin-top:3px;padding:1px 6px;border:1px solid "
            "#3a5f7a;border-radius:8px;color:#9cdcfe;font-size:10px'>%s</span></div>"
            % _esc(texto))


def ler_segredo(arquivo, padrao=""):
    """
    [F-043] Segredo lido de arquivo (primeira linha), quando o caminho e dado;
    senao o valor direto. Arquivo legivel por outros usuarios gera aviso.
    """
    if not arquivo:
        return str(padrao or "")
    modo = os.stat(arquivo).st_mode
    if modo & 0o077:
        logging.getLogger("ServerCtrl").warning(
            "[SECRETS] %s legivel por outros usuarios (modo %o); use 0600", arquivo,
            modo & 0o777)
    with open(arquivo, "r") as arq:
        return arq.readline().strip()


def instante_iso(valor):
    """Data ISO 8601 (2026-12-31 ou 2026-12-31T12:00:00) em epoch UTC; 0 se vazia."""
    if not valor:
        return 0.0
    import calendar
    texto = str(valor).strip().rstrip("Z")
    for formato in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return float(calendar.timegm(time.strptime(texto, formato)))
        except ValueError:
            continue
    raise RuntimeError("data invalida: %s" % valor)


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """Multi-threaded HTTP Server."""
    daemon_threads = True


def nomes_extras_tls(config):
    """[AUD-102] server.tls_san: nomes e enderecos a mais no certificado autoassinado."""
    valor = ((config or {}).get('server') or {}).get('tls_san') or []
    if isinstance(valor, str):
        valor = [valor]
    return [str(v).strip() for v in valor if str(v).strip()]


def caminhos_tls(config):
    """
    Certificado e chave do servidor: server.ssl_cert/ssl_key, e na falta deles
    network.ssl_cert/ssl_key.

    O config.yaml de exemplo documenta o par nas duas secoes, e ate 2026-11-20
    so a server era lida: quem trocava o par em network continuava servindo o
    autoassinado sem aviso.
    """
    srv = (config or {}).get('server') or {}
    rede = (config or {}).get('network') or {}
    cert = (srv.get('ssl_cert') or rede.get('ssl_cert')
            or '/etc/sys-inspector/server_cert.pem')
    key = (srv.get('ssl_key') or rede.get('ssl_key')
           or '/etc/sys-inspector/server_key.pem')
    return cert, key


# Cabecalhos de seguranca em toda resposta. O relatorio usa script e estilo
# embutidos, entao o CSP permite 'unsafe-inline', mas proibe qualquer carga de
# outra origem, enquadramento por outra pagina e envio de formulario para fora.
CABECALHOS_SEGURANCA = (
    ("Content-Security-Policy",
     "default-src 'self'; script-src 'self' 'unsafe-inline'; "
     "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
     "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "same-origin"),
    ("Cache-Control", "no-store, no-cache, must-revalidate"),
    ("Pragma", "no-cache"),
    ("Strict-Transport-Security", "max-age=31536000"),
    # [F-461] Avisos do ZAP baseline de 2026-12-04: nenhuma pagina usa camera,
    # microfone, localizacao ou pagamento; e tudo vem da mesma origem, entao o
    # isolamento entre origens nao quebra nada.
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


class ServerHTTPHandler(BaseHTTPRequestHandler):
    """
    Handles API and Dashboard requests for the Server Mode.
    """

    def version_string(self):
        """[F-461] Cabecalho Server sem versao do produto nem do Python."""
        return "Sys-Inspector"

    def end_headers(self):
        """Acrescenta os cabecalhos de seguranca a toda resposta (SEC-007)."""
        cache_publico = getattr(self, "_cache_publico", False)
        for nome, valor in CABECALHOS_SEGURANCA:
            # O favicon e publico e igual para todos: pode ficar em cache.
            if cache_publico and nome in ("Cache-Control", "Pragma"):
                continue
            self.send_header(nome, valor)
        BaseHTTPRequestHandler.end_headers(self)

    def _serve_ativo_publico(self, nome):
        """GET /favicon.ico e /favicon-32.png: sem login, com cache de um dia."""
        tipo, dados = marca.conteudo(nome)
        self._cache_publico = True
        try:
            self.send_response(200)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(dados)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
        finally:
            self._cache_publico = False
        if self.command != "HEAD":
            self.wfile.write(dados)

    def _set_headers(self, content_type="text/html; charset=utf-8", status=200):
        self.send_response(status)
        self.send_header("Content-type", content_type)
        self.end_headers()

    def _rehydrate_tree(self, json_data):
        """
        Converts JSON 'processes' dict back into a ProcessTree object.
        Needed to view Agent reports on the Server.
        """
        tree = ProcessTree()
        raw_procs = json_data.get('processes', {})

        for pid, pdata in raw_procs.items():
            node = ProcessNode(
                int(pid),
                int(pdata.get('ppid', 0)),
                pdata.get('cmd', '?'),
                int(pdata.get('uid', 0)),
                pdata.get('prio', 120),
                pdata.get('loginuid', None)
            )
            for k, v in pdata.items():
                if k == 'open_files': v = set(v)
                if k == 'connections': v = set(v)
                if hasattr(node, k):
                    setattr(node, k, v)
            tree.nodes[int(pid)] = node
        return tree

    # [C-184] Nome do acesso pela rota que decifrou a captura.
    _ACAO_DA_ROTA = (("/download/", "baixou o relatorio"), ("/agent/", "abriu o relatorio"),
                     ("/executivo/", "abriu o executivo"),
                     ("/normas/", "abriu a visao em 3 camadas"),
                     ("/pacotes/", "abriu os pacotes"), ("/sbom/", "baixou o SBOM"),
                     ("/stix/", "baixou o STIX"),
                     ("/detalhe/", "abriu o detalhe de processo"),
                     ("/diff/", "comparou capturas"),
                     ("/timeline", "leu para a linha do tempo"))

    def _registrar_acesso(self, controller, agent_uuid, capture_id, acao=None):
        """
        [C-184] Grava quem decifrou a captura: o usuario do painel (com o
        login ligado, so chega aqui quem passou por ele), o endereco de origem
        e a rota. Sem login ligado, o registro diz isso no lugar do usuario.
        """
        registro = getattr(controller, "acessos", None)
        if registro is None:
            return
        rota = self.path.split("?")[0]
        if acao is None:
            acao = next((a for prefixo, a in self._ACAO_DA_ROTA if rota.startswith(prefixo)),
                        "decifrou a captura")
        usuario = self._usuario_do_pedido(controller)
        origem = (self.client_address or ("",))[0] if hasattr(self, "client_address") else ""
        principal = getattr(self, "principal", None) or {}
        registro.registrar(usuario, origem, self.path[:300], acao, agent_uuid, capture_id,
                           navegador=(self.headers.get("User-Agent") or "")[:200]
                           if getattr(self, "headers", None) is not None else "",
                           perfil=principal.get("perfil", ""))

    def _usuario_do_pedido(self, controller):
        """
        Quem fez a acao no painel, para o registro (C-184) e a fila de
        comandos (requested_by): o usuario da sessao (F-037).
        """
        principal = getattr(self, "principal", None)
        if principal and principal.get("nome"):
            return principal["nome"]
        return self._usuario_do_pedido_legado(controller)

    @staticmethod
    def _usuario_do_pedido_legado(controller):
        """Regra de antes do login por usuario (controladores sem o nucleo)."""
        return (getattr(controller, "auth_user", None)
                if getattr(controller, "auth_enabled", False)
                else "painel sem autenticacao") or "dashboard"

    def _acessos_da_captura(self, controller, capture_id):
        """Acessos a captura e a conferencia da cadeia, para a aba de custodia."""
        registro = getattr(controller, "acessos", None)
        if registro is None:
            return None
        try:
            return {"linhas": registro.da_captura(capture_id),
                    "cadeia": registro.conferir_cadeia(completa=False)}
        except Exception as exc:
            controller.logger.error("[C-184] Leitura do registro de acessos falhou: %s", exc)
            return {"erro": str(exc)}

    def _dados_da_captura(self, controller, agent_uuid, captura_pedida=None):
        """
        Dados decifrados de uma captura, prontos para qualquer relatorio:
        (data, arvore, captura, historico). FONTE UNICA do relatorio tecnico
        (tela e arquivo) e do executivo (F-061), para as duas leituras nunca
        partirem de preparacoes diferentes do mesmo dado.

        Devolve (None, None, None, []) sem captura e (None, None, None,
        historico) quando a decifragem falha.
        """
        historico = controller.db.get_history(0, time.time(),
                                              agent_filter=agent_uuid)
        if not historico:
            return None, None, None, []

        escolhido = None
        if captura_pedida:
            escolhido = next((s for s in historico
                              if str(s.get("id")) == str(captura_pedida)), None)
        escolhido = escolhido or historico[0]

        # get_snapshot_details devolve o bundle cifrado; descriptografa.
        data = controller.decrypt(
            controller.db.get_snapshot_details(escolhido["id"]))
        if not data:
            return None, None, None, historico
        # [C-184] Registra o acesso antes de montar a pagina, e leva a
        # conferencia para a aba Coleta e Custodia (o acesso atual entra).
        self._registrar_acesso(controller, agent_uuid, escolhido["id"])
        data = dict(data)
        # A conferencia percorre o registro inteiro: so nas paginas que a
        # mostram (aba Coleta e Custodia) ou a medem (/normas), nao no
        # executivo nem na de pacotes (AUD-114).
        if not getattr(self, "path", "").startswith(("/executivo/", "/pacotes/", "/sbom/")):
            data["acessos_registrados"] = self._acessos_da_captura(controller,
                                                                   escolhido["id"])

        tree = self._rehydrate_tree(data)
        # Arquivo temporario privado (mkstemp: nome imprevisivel, modo 0600).
        # Era /tmp/sys_server_<thread>.html: nome previsivel, legivel por
        # outros usuarios do servidor, com o relatorio decifrado dentro.
        # A versao do laudo e a do codigo que o produziu, lida da fonte unica.
        # Estava fixa em "0.61.00", entao todo laudo aberto pelo servidor se
        # declarava produzido por uma versao que nao existe mais: para quem for
        # reproduzir a analise depois, e informacao errada no lugar mais
        # sensivel.
        # [F-259] O canto do relatorio mostrava o instante em que o agente
        # COMECOU a montar o inventario, e a barra o da custodia, gravado ao
        # fechar a captura: dois horarios para a mesma captura (07:58:53 e
        # 07:58:55, apontado em 2026-10-10). Os dois passam a ser o
        # da captura, quando a custodia o traz.
        # [F-281] Ultimo desvio de relogio medido deste agente, para o canto
        # do relatorio dizer quando o horario do host nao e confiavel.
        agente_info = next((a for a in (controller.db.get_fleet_status() or [])
                            if a.get("uuid") == escolhido.get("agent_uuid")),
                           None)
        if agente_info is not None:
            data = dict(data)
            data["clock_offset"] = agente_info.get("clock_offset")
            data["clock_measured"] = bool(agente_info.get("clock_measured"))
        # [C-160] Custodia da captura inteira e a conferencia feita na
        # gravacao, para o relatorio mostrar (vivia so no banco).
        custodia, conferencia = controller.db.get_custody_of(escolhido["id"])
        data = dict(data)
        data["custody_capture"] = {"record": custodia, "check": conferencia,
                                   "capture_id": escolhido["id"]}
        capturado = controller.db.get_captured_at(escolhido["id"])
        if capturado:
            data = dict(data)
            data["generated"] = datetime.datetime.fromtimestamp(
                capturado).strftime("%Y-%m-%d %H:%M:%S")
        # [C-069] Vulnerabilidades da captura: o inventario que o agente
        # mandou, cruzado com as fontes guardadas no servidor.
        data = dict(data)
        data["vulnerabilidades"] = vulnerabilidades_da_captura(
            controller, escolhido["id"], data.get("packages"))
        # [C-183] Controles e resposta das tecnicas ATT&CK da captura.
        data["controles"] = controles_da_captura(controller, data.get("findings"))
        return data, tree, escolhido, historico

    def _laudo_de(self, controller, agent_uuid, captura_pedida=None,
                  detalhe_completo=True):
        """
        Monta o laudo de um agente e devolve (html, captura, historico).

        FONTE UNICA das duas rotas que entregam laudo: a tela (`/agent/`) e o
        arquivo (`/download/`). Manter duas montagens seria a mesma classe de
        defeito que este projeto ja pagou caro: duas representacoes do mesmo
        fato, mantidas em lugares distintos, que se afastam sem nada denunciar.
        Aqui o custo seria maior que o normal, porque a peca que se anexa ao
        processo deixaria de ser a peca que o perito leu na tela.

        PARAMETER controller: o ServerController, de onde saem o banco e a chave.
        PARAMETER agent_uuid: identificador do agente, ja validado pelo chamador.
        PARAMETER captura_pedida: id de uma captura especifica, ou None para a
                  mais recente.
        PARAMETER detalhe_completo: False so na tela, a pedido (F-236); a rota
                  de download usa sempre o padrao, completo.

        Devolve (None, None, []) quando nao ha captura ou a decifragem falha.
        """
        data, tree, escolhido, historico = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            return None, escolhido, historico
        # O arquivo nasce aqui e o finally cobre a geracao: ate 2026-11-20 ele
        # era criado antes das consultas ao banco e o finally so comecava depois
        # do generate_report, entao qualquer excecao no meio deixava o relatorio
        # decifrado no diretorio temporario.
        fd, tmp_filename = tempfile.mkstemp(prefix="si-relatorio-",
                                            suffix=".html")
        os.close(fd)
        try:
            generate_report(data, tree, tmp_filename, __version__,
                            detalhe_so_com_sinal=not detalhe_completo)
            with open(tmp_filename, "r", encoding="utf-8") as fh:
                html_content = fh.read()
        finally:
            try:
                os.remove(tmp_filename)
            except OSError:
                pass

        return html_content, escolhido, historico

    def _navegacao_de_capturas(self, agent_uuid, escolhido, historico):
        """
        [F-234] Barra de navegacao entre as capturas do mesmo agente.

        Responde quatro perguntas que a tela nao respondia: quantas capturas
        existem, qual esta sendo vista, como chegar a anterior e como voltar a
        mais recente. Sem isso, ler a captura de ontem exigia sair do laudo,
        entrar no historico e escolher na lista, e comparar duas exigia
        refazer o caminho inteiro a cada troca.

        O historico chega do banco em ordem decrescente, ou seja, a mais
        recente primeiro. "Anterior" e a mais VELHA (indice maior) e "proxima"
        e a mais NOVA (indice menor), que e a leitura cronologica e nao a
        leitura da lista.

        PARAMETER agent_uuid: identificador do agente.
        PARAMETER escolhido: a captura sendo exibida.
        PARAMETER historico: todas as capturas do agente, mais recente primeiro.
        """
        total = len(historico)
        if total <= 1:
            # Uma captura so nao tem navegacao, mas a contagem continua sendo
            # dita: "1 de 1" e resposta, e responde por que nao ha setas (D-020).
            return ("<span style=\"margin-left:12px; font-size:11px; "
                    "font-family:sans-serif; color:#949494\" title=\"Este agente "
                    "tem uma unica captura armazenada, entao nao ha o que "
                    "navegar.\">captura 1 de 1</span>"
                    + (_selo_tipo_captura(historico[0].get("capture_type"))
                       if historico else ""))

        ids = [str(s.get("id")) for s in historico]
        try:
            pos = ids.index(str(escolhido.get("id")))
        except ValueError:
            pos = 0

        def _seta(indice, simbolo, titulo, ativo):
            if not ativo:
                # Desabilitado continua VISIVEL, e nao some: o limite da
                # colecao e informacao. Uma seta que desaparece faz a barra
                # mudar de largura e deixa o leitor sem saber se chegou ao fim
                # ou se a tela quebrou.
                return ("<span style=\"color:#444; padding:4px 6px; "
                        "font-size:15px; cursor:default\" title=\"%s\">%s</span>"
                        % (titulo, simbolo))
            return ("<a href=\"/agent/%s?capture=%s\" title=\"%s\" "
                    "style=\"color:#4ec9b0; padding:4px 6px; font-size:15px; "
                    "text-decoration:none\">%s</a>"
                    % (agent_uuid, ids[indice], titulo, simbolo))

        mais_velha = pos + 1
        mais_nova = pos - 1
        # A posicao humana conta do mais ANTIGO para o mais recente, que e como
        # se le uma linha do tempo. A lista vem ao contrario.
        humana = total - pos

        def _tipo_de(indice):
            """Tipo da captura na posicao dada, ou None fora da lista."""
            if 0 <= indice < total:
                return historico[indice].get("capture_type")
            return None

        def _sufixo(indice):
            """Tipo da vizinha, para o titulo da seta: decidir antes de clicar."""
            if not 0 <= indice < total:
                return ""
            return " (%s)" % _rotulo_tipo_captura(_tipo_de(indice))[0]

        partes = [
            _seta(mais_velha, "&#9664;",
                  "Captura anterior, mais antiga que esta" + _sufixo(mais_velha),
                  mais_velha < total),
            ("<span style=\"font-size:11px; font-family:sans-serif; "
             "color:#949494\" title=\"Posicao desta captura na linha do tempo "
             "deste agente, da mais antiga para a mais recente.\">"
             "captura %d de %d</span>" % (humana, total)),
            _selo_tipo_captura(_tipo_de(pos)),
            _seta(mais_nova, "&#9654;",
                  "Proxima captura, mais recente que esta" + _sufixo(mais_nova),
                  mais_nova >= 0),
            _seta(0, "&#9193;",
                  "Ir para a captura mais recente deste agente",
                  pos != 0),
        ]
        return ("<span style=\"margin-left:12px; display:inline-flex; "
                "align-items:center; gap:2px\">" + "".join(partes) + "</span>")

    def do_GET(self):
        controller = self.server.controller
        definir_idioma(idioma_do_pedido(self.path, self.headers,
                                        getattr(controller, "config", None)))

        rota_pedida = self.path.split('?')[0]
        # [F-035] Porta so dos agentes: nenhuma tela.
        if getattr(self.server, "papel", "ambos") == "agentes":
            self._responde_erro(404, "Pagina nao encontrada.")
            return
        # Favicon: recurso estatico publico, sem sessao (o navegador o pede
        # tambem na tela de login).
        if rota_pedida in marca.ROTAS_PUBLICAS:
            self._serve_ativo_publico(marca.ROTAS_PUBLICAS[rota_pedida])
            return
        # [F-037] Entrada no painel: as unicas rotas sem sessao.
        if rota_pedida == '/login' and self.command == "GET":
            painel_acesso.tela_login(self, controller)
            return
        if rota_pedida == '/auth/oidc/login':
            painel_acesso.oidc_iniciar(self, controller)
            return
        if rota_pedida == '/auth/oidc/callback':
            painel_acesso.oidc_retorno(self, controller)
            return

        # [C-139, F-449] O painel inteiro exige login, sempre (inclusive em
        # 127.0.0.1). A guarda fica AQUI, antes do roteamento, e nao em cada
        # rota: uma rota nova nasce protegida por omissao. O porteiro tambem
        # confere a permissao do perfil para a rota (F-037).
        self.principal = painel_acesso.porteiro(self, controller)
        if self.principal is None:
            return

        # Acoes que mudam estado so vindas do proprio painel (ver
        # pedido_da_propria_origem).
        if (self.path.split('?')[0].startswith(ACOES_DO_PAINEL)
                and self.command != "POST"):
            # [UX-008] Acao que muda estado nao vai por GET: link aberto em
            # outra aba, pre-carregamento do navegador ou imagem em pagina de
            # terceiro nao enfileiram nada.
            self._responde_erro(
                405, "Esta acao so e aceita pelos botoes do painel (POST). "
                "Abrir o endereco dela numa aba nao enfileira nada.",
                cabecalhos=[("Allow", "POST")])
            return

        if (self.path.split('?')[0].startswith(ACOES_DO_PAINEL)
                and not pedido_da_propria_origem(self.headers)):
            controller.logger.warning(
                "[SECURITY] Action refused, not from this panel: %s",
                self.path.split('?')[0])
            self._responde_erro(
                403, "Acao recusada: o pedido nao saiu deste painel.")
            return

        # [AUD-064] Rota sem a consulta: a volta das acoes chega com
        # ?aviso=..., e a comparacao com self.path inteiro dava 404.
        rota = self.path.split('?')[0]

        if rota.startswith(painel_acesso.ROTA_DA_API):
            # API publica de leitura: o porteiro ja conferiu o token e o perfil.
            from src.controllers import api_publica
            api_publica.atender(self, controller)
            return

        if rota == '/metrics':
            # Metricas no formato do Prometheus; o porteiro ja conferiu o token.
            from src.core.metricas import TIPO_CONTEUDO, coletar, texto_prometheus
            corpo = texto_prometheus(coletar(controller, __version__,
                                             epoch_do_last_seen=epoch_do_last_seen)
                                     ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", TIPO_CONTEUDO)
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
            return

        if rota == '/saude':
            self._serve_saude(controller)
            return

        if rota == '/relatorios' or rota.startswith('/relatorios/'):
            # [F-464] Modulo de relatorios: catalogo e geracao.
            from src.controllers import tela_relatorios
            tela_relatorios.atender(self, controller, self.principal)
            return

        if rota == '/conta':
            painel_acesso.tela_conta(self, controller, self.principal)

        elif rota == '/admin/usuarios':
            painel_acesso.tela_usuarios(self, controller, self.principal)

        elif rota == '/admin/acessos':
            painel_acesso.tela_acessos(self, controller, self.principal)

        elif rota == '/admin/certificados':
            painel_acesso.tela_certificados(self, controller, self.principal)

        elif rota == '/':
            # --- DASHBOARD ---
            self._serve_dashboard(controller.db, controller.commands)

        elif self.path.startswith('/log'):
            # startswith, e nao igualdade, porque a tela aceita ?agent=<uuid>
            # vindo do badge da fila de comandos na Manager.
            self._serve_command_log(controller)

        elif self.path.startswith('/cmdcancel/'):
            # /cmdcancel/<id>[?agent=<uuid>]: cancela UM pedido que aguarda.
            alvo = self.path.split('?')[0].strip('/').split('/')
            volta = destino_do_log(self.path)
            aviso = "erro"
            try:
                if len(alvo) == 2:
                    ok = controller.commands.cancel(int(alvo[1]),
                                                    requested_by=self._usuario_do_pedido(controller))
                    controller.logger.info("[CMD] cancel #%s -> %s", alvo[1], ok)
                    aviso = "cancelado" if ok else "recusado"
            except Exception as e:
                controller.logger.error("[CMD] Could not cancel: %s", e)
            volta += ("&" if "?" in volta else "?") + "aviso=" + aviso
            self.send_response(302)
            self.send_header("Location", volta)
            self.end_headers()
            return

        elif self.path.startswith('/cmdclear/'):
            # /cmdclear/<uuid>: cancela TUDO que aguarda naquele agente. Nao
            # toca no que ja foi entregue; e o botao de recuperacao da fila.
            uuid_alvo = self.path.split('?')[0].strip('/').split('/')[-1]
            if uuid_alvo == "todos":
                # [UX-032] Cancelamento em lote, a partir de /log?estado=pendentes.
                aviso = "erro"
                try:
                    n = controller.commands.clear_all_pending(
                        requested_by=self._usuario_do_pedido(controller))
                    controller.logger.info("[CMD] every queue cleared (%d)", n)
                    aviso = "fila_limpa"
                except Exception as e:
                    controller.logger.error("[CMD] Could not clear every queue: %s", e)
                self.send_response(302)
                self.send_header("Location", "/log?estado=pendentes&aviso=" + aviso)
                self.end_headers()
                return
            if not id_valido(uuid_alvo):
                self._recusa_id(uuid_alvo)
                return
            aviso = "erro"
            try:
                n = controller.commands.clear_pending(uuid_alvo,
                                                      requested_by=self._usuario_do_pedido(controller))
                controller.logger.info("[CMD] queue of %s cleared (%d)",
                                       uuid_alvo, n)
                aviso = "fila_limpa"
            except Exception as e:
                controller.logger.error("[CMD] Could not clear queue: %s", e)
            self.send_response(302)
            self.send_header("Location", "/log?agent=" + uuid_alvo
                             + "&aviso=" + aviso)
            self.end_headers()
            return

        elif self.path.startswith('/timeline'):
            self._serve_timeline(controller)

        elif self.path.split('?')[0] == '/cenarios':
            self._serve_cenarios(controller)

        elif self.path.split('?')[0] == '/calendario':
            self._serve_calendario(controller)

        elif rota == '/capabilities':
            self._serve_capabilities(controller)

        elif rota == '/fontes':
            # [C-069, C-183] Situacao das bases guardadas no servidor.
            self._set_headers()
            self.wfile.write(self._pagina(
                t("Fontes"), corpo_da_tela_das_fontes(
                    fontes_de_vulnerabilidade(controller),
                    fontes_de_controles(controller),
                    mostrar_caminho=((getattr(self, "principal", None) or {}).get("perfil")
                                     == "admin"),
                    hosts=controller.db.get_fleet_status() or [])).encode("utf-8"))

        elif rota.startswith('/pacotes/'):
            # [UX-023] /pacotes/<uuid>?capture=<id>: inventario e SBOM.
            partes_pk = rota.strip('/').split('/')
            alvo_pk = partes_pk[1] if len(partes_pk) == 2 else ""
            if not id_valido(alvo_pk):
                self._recusa_id(alvo_pk)
                return
            self._serve_pacotes(controller, alvo_pk)

        elif rota == '/conformidade':
            self._serve_conformidade_geral(controller)

        elif rota.startswith('/conformidade/'):
            # [C-061, C-064, C-065] /conformidade/<uuid>
            alvo_cf = rota.strip('/').split('/')[-1]
            if not id_valido(alvo_cf):
                self._recusa_id(alvo_cf)
                return
            self._serve_conformidade(controller, alvo_cf)

        elif rota.startswith('/scap-correcao/'):
            # [C-064, D-050] /scap-correcao/<uuid>?rodada=<id>&tipo=bash|ansible
            partes_sc = rota.strip('/').split('/')
            alvo_sc = partes_sc[-1]
            # [AUD-140] Aridade fixa: /scap-correcao/<uuid> e nada mais.
            if len(partes_sc) != 2 or not id_valido(alvo_sc):
                self._recusa_id(alvo_sc)
                return
            self._serve_correcao_scap(controller, alvo_sc)

        elif rota.startswith('/sbom/'):
            # [D-040] /sbom/<uuid>?capture=<id>&formato=cyclonedx|spdx
            partes_sb = rota.strip('/').split('/')
            alvo_sb = partes_sb[1] if len(partes_sb) == 2 else ""
            if not id_valido(alvo_sb):
                self._recusa_id(alvo_sb)
                return
            self._serve_sbom(controller, alvo_sb)

        elif rota.startswith('/stix/'):
            # /stix/<uuid>?capture=<id>: bundle STIX 2.1 dos achados.
            partes_st = rota.strip('/').split('/')
            alvo_st = partes_st[1] if len(partes_st) == 2 else ""
            if not id_valido(alvo_st):
                self._recusa_id(alvo_st)
                return
            self._serve_stix(controller, alvo_st)

        elif rota == '/queue':
            self._serve_queue(controller)

        elif self.path.startswith('/priority/'):
            # /priority/<uuid>/<valor>: reposiciona um agente na fila.
            # A validacao vem ANTES do teste de aridade, e nao dentro dele.
            #
            # Medido em 2026-08-20: com a guarda dentro do `len == 3`, um valor
            # contendo barra (`/priority/<script>x</script>/5`) virava QUATRO
            # segmentos e escapava da validacao inteira. Nao era exploravel,
            # porque nada e usado quando a aridade nao bate, mas deixava a
            # protecao dependente do formato da URL: o proximo ramo que alguem
            # acrescentar aqui nasceria sem validacao nenhuma.
            partes = rota.strip('/').split('/')
            if len(partes) >= 2 and not id_valido(partes[1]):
                self._recusa_id(partes[1])
                return
            aviso = "erro"
            if len(partes) == 3:
                try:
                    controller.queue.set_priority(partes[1], int(partes[2]))
                    controller.logger.info("[QUEUE] Priority of %s set to %s",
                                           partes[1], partes[2])
                    aviso = "prioridade"
                except Exception as e:
                    controller.logger.error("[QUEUE] Could not set priority: %s", e)
            self.send_response(302)
            self.send_header("Location", "/queue?aviso=" + aviso)
            self.end_headers()
            return

        elif rota.startswith('/executivo/'):
            # [F-061] Relatorio executivo de uma captura. [AUD-080] Exatamente
            # /executivo/<uuid>: segmento a mais e recusado.
            partes_ex = rota.strip('/').split('/')
            alvo_ex = partes_ex[1] if len(partes_ex) == 2 else ""
            if not id_valido(alvo_ex):
                self._recusa_id(alvo_ex)
                return
            self._serve_executivo(controller, alvo_ex)

        elif rota.startswith('/normas/'):
            # [C-183] Visao em 3 camadas de uma captura. Exatamente
            # /normas/<uuid>, como /executivo/: segmento a mais e recusado.
            partes_tc = rota.strip('/').split('/')
            alvo_tc = partes_tc[1] if len(partes_tc) == 2 else ""
            if not id_valido(alvo_tc):
                self._recusa_id(alvo_tc)
                return
            self._serve_tres_camadas(controller, alvo_tc)

        elif rota.startswith('/detalhe/'):
            # [F-064] /detalhe/<uuid>/<pid>?capture=<id>: o detalhe de UM
            # processo da captura, para a tela reduzida.
            partes = rota.strip('/').split('/')
            if len(partes) != 3 or not id_valido(partes[1]):
                self._recusa_id(partes[1] if len(partes) > 1 else "")
                return
            self._serve_detalhe(controller, partes[1], partes[2])

        elif rota.startswith('/cadencia/'):
            partes_cad = rota.strip('/').split('/')
            alvo_cad = partes_cad[1] if len(partes_cad) == 2 else ""
            if not id_valido(alvo_cad):
                self._recusa_id(alvo_cad)
                return
            self._serve_cadencia(controller, alvo_cad)

        elif rota.startswith('/cmdcadencia/'):
            # [F-217] POST do formulario da tela de cadencia. Passou pelas
            # guardas de cima (credencial, POST, mesma origem).
            partes_cad = rota.strip('/').split('/')
            alvo_cad = partes_cad[1] if len(partes_cad) == 2 else ""
            if not id_valido(alvo_cad):
                self._recusa_id(alvo_cad)
                return
            self._enfileira_cadencia(controller, alvo_cad)
            return

        elif rota.startswith('/ocioso/'):
            # [C-107 a C-115] Painel do agente ocioso.
            partes_oc = rota.strip('/').split('/')
            alvo_oc = partes_oc[1] if len(partes_oc) == 2 else ""
            if not id_valido(alvo_oc):
                self._recusa_id(alvo_oc)
                return
            self._serve_ocioso(controller, alvo_oc)

        elif rota.startswith('/etiquetas/') or rota.startswith('/cmdetiquetas/'):
            # Etiquetas do agente: formulario (GET) e gravacao (POST, perfil COMANDAR).
            partes_et = rota.strip('/').split('/')
            alvo_et = partes_et[1] if len(partes_et) == 2 else ""
            if not id_valido(alvo_et):
                self._recusa_id(alvo_et)
                return
            if rota.startswith('/cmdetiquetas/'):
                self._grava_etiquetas(controller, alvo_et)
                return
            self._serve_etiquetas(controller, alvo_et)

        elif rota.startswith('/cmdescalada/') or rota.startswith('/cmdsugestoes/'):
            partes_oc = rota.strip('/').split('/')
            alvo_oc = partes_oc[1] if len(partes_oc) == 2 else ""
            if not id_valido(alvo_oc):
                self._recusa_id(alvo_oc)
                return
            self._grava_escalada(controller, alvo_oc,
                                 so_sugestoes=rota.startswith('/cmdsugestoes/'))
            return

        elif rota == '/cobertura':
            # [F-070] Matriz de cobertura ATT&CK: cenario x deteccao.
            from src.core import cobertura
            self._set_headers()
            self.wfile.write(self._pagina(
                t("Cobertura ATT&CK"),
                cobertura.corpo_da_tela(cobertura.matriz(), _esc, t)).encode("utf-8"))

        elif rota == '/retencao':
            # [C-116 a C-118] Retencao por tipo de captura.
            from src.exporters.tela_ocioso import corpo_da_retencao
            uso = RetentionPolicy(controller.db.db_path, controller.config).usage()
            self._set_headers()
            self.wfile.write(self._pagina(t("Retencao"), corpo_da_retencao(uso)
                                          ).encode("utf-8"))

        elif rota == '/cmdretencao':
            self._aplica_retencao(controller)
            return

        elif self.path.startswith('/custodia/'):
            alvo_cust = self.path.split('?')[0].split('/')[-1]
            if not id_valido(alvo_cust):
                self._recusa_id(alvo_cust)
                return
            self._serve_custodia(controller, alvo_cust)

        elif self.path.startswith('/history/'):
            alvo_hist = self.path.split('?')[0].split('/')[-1]
            if not id_valido(alvo_hist):
                self._recusa_id(alvo_hist)
                return
            self._serve_history(controller, alvo_hist)

        elif self.path.startswith('/diff/'):
            self._serve_diff(controller)

        elif self.path.startswith('/cmd/'):
            # /cmd/<acao>/<uuid>: o analista enfileira; nada e executado aqui.
            partes = rota.strip('/').split('/')
            if len(partes) == 3 and not id_valido(partes[2]):
                self._recusa_id(partes[2])
                return
            aviso = "recusado"
            if len(partes) == 3 and partes[1] in ALLOWED:
                # [2026-11-23] Duracao do cenario vem da configuracao do
                # servidor (global ou por agente), padrao 90 s.
                params = None
                if partes[1] == "chaos":
                    params = {"duration": duracao_do_cenario_para(
                        controller.config, partes[2])}
                elif partes[1] == "scap":
                    # [C-061] Perfil pedido na tela; o agente confere contra
                    # o conteudo instalado no host.
                    perfil = perfil_scap_pedido(self.path, controller.config)
                    # [Rodada 44] Marca o pedido do perfil padrao: o agente pode
                    # trocar por outro que exista no conteudo do host.
                    params = {"profile": perfil,
                              "profile_default": perfil == perfil_scap_pedido("", controller.config)}
                try:
                    controller.commands.enqueue(partes[2], partes[1],
                                                params=params,
                                                requested_by=self._usuario_do_pedido(controller))
                    controller.logger.info("[CMD] '%s' queued for %s",
                                           partes[1], partes[2])
                    aviso = "enfileirado"
                except Exception as e:
                    controller.logger.error("[CMD] Could not queue: %s", e)
            # [UX-008] Volta para a tela de onde a acao saiu, com o aviso.
            self.send_response(302)
            self.send_header("Location", volta_da_acao(self.headers, "/", aviso))
            self.end_headers()
            return

        elif self.path.startswith('/download/'):
            # --- [C-149] O LAUDO COMO ARQUIVO ---
            #
            # Fica no SERVIDOR, e nao no agente, por tres razoes que nao sao de
            # conveniencia:
            #   1. o agente escrever no host inspecionado contamina o alvo, que
            #      e a mesma regra ja fixada para o cenario de caos (D-025);
            #   2. o agente cifra com a chave publica e NAO consegue ler o que
            #      coletou, logo nao teria como montar o laudo;
            #   3. o agente nao tem servidor web, so chamadas de saida, e dar a
            #      ele um download significaria abrir porta no processo mais
            #      privilegiado dos hosts.
            #
            # O arquivo vem SEM a barra de navegacao: ela e ferramenta de tela,
            # e uma peca anexada a processo nao pode carregar controles que
            # apontam para um servidor que quem le o processo nao alcanca.
            caminho, _, consulta = self.path.partition("?")
            agent_uuid = caminho.split('/')[-1]
            if not id_valido(agent_uuid):
                self._recusa_id(agent_uuid)
                return
            args = urlparse.parse_qs(consulta or "")
            captura_pedida = (args.get("capture") or [None])[0]
            html_content, escolhido, _hist = self._laudo_de(
                controller, agent_uuid, captura_pedida)

            if not html_content or not escolhido:
                self._responde_erro(404, "Agente nao encontrado, ou nenhuma captura recebida dele ainda.")
                return

            # Nome do arquivo: host e instante da COLETA, nao do download. Quem
            # recebe a peca precisa saber a que momento ela se refere sem abrir.
            # get_history so devolve colunas quentes e NAO traz o hostname;
            # ele vive na tabela de agentes. Sem esta busca o arquivo sairia
            # nomeado pelo UUID, que nao diz a ninguem de que maquina e a peca.
            host = ""
            for agente in (controller.db.get_agents() or []):
                if str(agente.get("uuid")) == agent_uuid:
                    host = str(agente.get("hostname") or "")
                    break
            host = host or agent_uuid
            # O hostname vem do host analisado: so o que e seguro em nome de
            # arquivo sobrevive, para nao haver travessia de caminho nem quebra
            # do cabecalho Content-Disposition.
            host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:64] or "host"
            momento = _momento_utc_do_arquivo(escolhido.get("timestamp"))
            nome = "sys-inspector_%s_%s.html" % (host, momento)

            corpo = html_content.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % nome)
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
            return

        elif self.path.startswith('/agent/'):
            # --- VIEW AGENT SNAPSHOT ---
            caminho, _, consulta = self.path.partition("?")
            agent_uuid = caminho.split('/')[-1]
            if not id_valido(agent_uuid):
                self._recusa_id(agent_uuid)
                return
            args = urlparse.parse_qs(consulta or "")
            # Captura ESPECIFICA pedida (?capture=<id>), ou a mais recente.
            #
            # O pivo da linha do tempo chega aqui apontando a captura DE ONDE o
            # evento saiu, e nao a atual: um processo efemero (um shell, um
            # sleep) ja nao existe na captura mais recente, entao abrir sempre a
            # ultima fazia o pivo cair em "nao esta nesta captura" quase sempre.
            # Abrindo a captura de origem, o processo esta la.
            captura_pedida = (args.get("capture") or [None])[0]
            # Fonte unica com a rota de download (C-149): a peca que se anexa
            # ao processo tem que ser a mesma peca que o perito leu na tela.
            # [F-236] Na tela, por padrao, so o detalhe dos processos com
            # sinal; ?detalhe=todos traz o de todos. O download nao passa por
            # aqui: e sempre completo.
            detalhe_todos = (args.get("detalhe") or [""])[0] == "todos"
            html_content, escolhido, historico = self._laudo_de(
                controller, agent_uuid, captura_pedida,
                detalhe_completo=detalhe_todos)

            if html_content and escolhido:
                snaps = [escolhido]  # o carimbo e a idade usam este

                # Retorno para a lista de hosts: sem isso o analista entra no
                # relatorio de um host e fica sem caminho de volta.
                # Barra propria acima do relatorio, no fluxo do documento.
                # Com position:fixed o botao flutuava sobre o titulo e
                # cobria o nome da ferramenta; ocupando espaco ele
                # apenas empurra o conteudo para baixo.
                # Barra de acoes do host: as mesmas acoes do gerente,
                # ao alcance de quem ja esta lendo o laudo daquele agente.
                def _acao(caminho, icone, titulo, extra=""):
                    # [F-232] Sem borda: os icones seguem a mesma linguagem
                    # da barra de filtros da aba Processes e da tabela da
                    # Manager. A caixa em volta de cada emoji criava seis
                    # retangulos concorrendo com o laudo por atencao.
                    return ("<a href=\"/cmd/%s/%s\" title=\"%s\" "
                            "style=\"color:#4ec9b0; padding:2px 3px; "
                            "margin-left:3px; opacity:0.75; "
                            "text-decoration:none; font-size:17px;%s\">%s</a>"
                            % (caminho, agent_uuid, titulo, extra, icone))

                # IDADE DA CAPTURA, em destaque.
                #
                # O laudo aberto aqui e sempre o mais recente que chegou, e
                # nada na tela dizia de quando ele e. Um laudo de meia hora
                # atras e indistinguivel de um recem-coletado, e a leitura
                # que isso produziu em uso foi de que a captura pedida
                # falhara, quando o que estava na tela era simplesmente a
                # anterior. Amarelo a partir de 15 minutos, vermelho a partir
                # de uma hora: nao e alarme, e a informacao de que o que se
                # esta lendo pode nao descrever o estado atual do host.
                # [F-259] Capturado e coletado sao instantes diferentes:
                # snapshots.timestamp e quando o SERVIDOR gravou (coleta); a
                # captura feita pelo agente esta na custodia. Ate 2026-10-09 a
                # barra dizia "capturado em" mostrando a coleta. Sem a data do
                # agente, a barra diz honestamente "coletado em".
                coletado = float(snaps[0].get('timestamp') or 0)
                capturado = controller.db.get_captured_at(snaps[0].get('id'))
                referencia = capturado if capturado else coletado
                idade_seg = time.time() - referencia
                cor_idade = ("#ff4d4d" if idade_seg > 3600
                             else "#ffd166" if idade_seg > 900 else "#6a9955")
                fmt = "%Y-%m-%d %H:%M:%S"
                if capturado:
                    rotulo = "capturado em"
                    dica = ("Momento em que o agente capturou estes dados. O "
                            "relatorio descreve o host NAQUELE instante, e nao "
                            "agora. Coletado pelo servidor em %s (atraso de "
                            "%s)." % (datetime.datetime.fromtimestamp(
                                coletado).strftime(fmt),
                                calendario.fmt_atraso(max(0.0, coletado - capturado))))
                else:
                    rotulo = "coletado em"
                    dica = ("Momento em que o servidor recebeu estes dados. "
                            "Esta captura nao traz o instante em que o agente "
                            "a fez.")
                carimbo = (
                    "<span title=\"%s\" style=\"margin-left:16px; "
                    "font-size:11px; font-family:sans-serif; color:#949494\">"
                    "%s %s <b style=\"color:%s\">(%s)</b></span>"
                    % (dica, rotulo,
                       datetime.datetime.fromtimestamp(referencia).strftime(fmt),
                       cor_idade, _human_age(idade_seg)))

                back = (
                    # [F-231] Barra mais baixa: 8px em cima e embaixo eram
                    # altura tirada da arvore, que e onde se trabalha.
                    # [F-232] "Fleet" virou "Manager": o botao volta para a
                    # tela Manager, e e o nome do DESTINO que o operador
                    # procura, nao um sinonimo do conceito.
                    "<div style=\"background:#1a1a1a; border-bottom:1px solid #333; "
                    # [UX-011] Quebra de linha em tela estreita, em vez de
                    # empurrar os botoes para fora da janela.
                    "padding:4px 16px; display:flex; align-items:center; "
                    "flex-wrap:wrap; row-gap:4px\">"
                    # Mesmo desenho dos botoes Linha do tempo e Capturas /
                    # Coletas (pedido em 2026-10-10).
                    + ("<a href=\"/\" title=\"Voltar para a tela Manager\" "
                       "style=\"%s\">&larr; Manager</a>" % _ESTILO_BOTAO_BARRA)
                    + carimbo
                    # [F-234] Navegacao entre as capturas deste agente. A barra
                    # do laudo e o lugar dela: quem esta lendo uma captura quer
                    # ver a anterior sem sair para o historico e voltar.
                    + self._navegacao_de_capturas(agent_uuid, escolhido,
                                                  historico)
                    # [C-149] O laudo como ARQUIVO. Antes da remocao dos modos,
                    # a captura gravava report/sys-inspector_<host>_<ts>.html;
                    # depois dela so restou o "salvar como" do navegador, que
                    # produz artefato sem carimbo de origem. Numa ferramenta
                    # forense o laudo e a peca que se anexa ao processo.
                    + ("<a href=\"/download/%s?capture=%s\" "
                       "title=\"Baixar este relatorio como arquivo, para anexar. "
                       "Vem sempre completo e identico ao que esta na tela, "
                       "sem a barra de navegacao.\" "
                       "style=\"color:#4ec9b0; padding:4px 6px; "
                       "margin-left:12px; opacity:0.75; "
                       "text-decoration:none; font-size:17px\">&#128190;</a>"
                       % (agent_uuid, escolhido.get("id")))
                    + ("<a href=\"/history/%s\" title=\"Capturas anteriores "
                       "deste agente e comparacao entre duas\" "
                       "style=\"color:#4ec9b0; padding:4px 6px; "
                       "margin-left:12px; opacity:0.75; "
                       "text-decoration:none; font-size:17px\">&#128337;</a>"
                       % agent_uuid)
                    # [F-258/F-259] Os dois calendarios dentro do host, ja
                    # filtrados por ele: os mesmos botoes da barra geral.
                    # O estilo vai no proprio link: a classe navlink da
                    # Manager nao existe na pagina do relatorio, e os botoes
                    # apareciam como links sublinhados (visto em
                    # 2026-10-10).
                    + ("<a href=\"/timeline?agent=%s\" "
                       "title=\"Calendario de achados deste host\" "
                       "style=\"%s;margin-left:12px\">&#128337; Linha do tempo"
                       "</a><a href=\"/calendario?agent=%s\" "
                       "title=\"Calendario de capturas e coletas deste host\" "
                       "style=\"%s;margin-left:6px\">&#128197; Capturas / "
                       "Coletas</a>" % (agent_uuid, _ESTILO_BOTAO_BARRA,
                                        agent_uuid, _ESTILO_BOTAO_BARRA))
                    + controle_de_detalhe(agent_uuid, escolhido.get("id"),
                                          detalhe_todos)
                    + ("<a href=\"/executivo/%s?capture=%d\" title=\"%s\" "
                       "style=\"%s;margin-left:12px\">&#128196; %s</a>"
                       % (agent_uuid, int(escolhido.get("id")),
                          _esc(t("Relatorio executivo desta captura")),
                          _ESTILO_BOTAO_BARRA, _esc(t("Relatorio executivo"))))
                    # [C-183] Visao em 3 camadas, em nova aba.
                    + ("<a href=\"/normas/%s?capture=%d\" target=\"_blank\" "
                       "rel=\"noopener\" title=\"Fato tecnico, resposta e "
                       "custodia desta captura, ligados entre si (nova aba)\" "
                       "style=\"%s;margin-left:6px\">&#9776; Visao em 3 camadas</a>"
                       % (agent_uuid, int(escolhido.get("id")), _ESTILO_BOTAO_BARRA))
                    # [UX-023] Inventario de pacotes e os dois downloads do
                    # SBOM numa pagina so, em nova aba.
                    + ("<a href=\"/pacotes/%s?capture=%d\" target=\"_blank\" "
                       "rel=\"noopener\" title=\"Inventario de pacotes desta captura "
                       "e o SBOM (CycloneDX e SPDX) para baixar (nova aba)\" "
                       "style=\"%s;margin-left:6px\">&#128230; Pacotes / SBOM</a>"
                       % (agent_uuid, int(escolhido.get("id")), _ESTILO_BOTAO_BARRA))
                    # Achados desta captura em STIX 2.1 (MISP, OpenCTI).
                    + ("<a href=\"/stix/%s?capture=%d\" title=\"Achados desta captura "
                       "em STIX 2.1, para importar no MISP ou no OpenCTI\" "
                       "style=\"%s;margin-left:6px\">&#128279; STIX</a>"
                       % (agent_uuid, int(escolhido.get("id")), _ESTILO_BOTAO_BARRA))
                    + _acao("collect", "&#128248;",
                            "Solicitar captura agora: entra na fila, o agente "
                            "executa no proximo check-in (ate ~1 ciclo)")
                    + _acao("chaos", "&#9760;",
                            "APENAS LAB: cenario de teste por %ds, depois captura"
                            % duracao_do_cenario_para(controller.config,
                                                      agent_uuid))
                    + aviso_de_versao_do_agente(
                        controller.db.versao_do_coletor(escolhido.get("id")))
                    + _acao("restart", "&#128260;", "Restart the agent (queued)")
                    # [C-060] Conformidade pelo OpenSCAP: tela com as rodadas,
                    # a deriva e o pedido de avaliacao por perfil.
                    + ("<a href=\"/conformidade/%s\" title=\"Conformidade pelo "
                       "OpenSCAP: rodadas, deriva entre elas e pedido de avaliacao "
                       "por perfil\" style=\"%s;margin-left:6px\">&#9989; "
                       "Conformidade (OpenSCAP)</a>" % (agent_uuid, _ESTILO_BOTAO_BARRA))
                    + "</div>")
                # Ancora o link no primeiro elemento do corpo, e nao na
                # string "<body>": essa sequencia tambem aparece DENTRO do
                # JavaScript do relatorio (win.document.write('</head><body>')),
                # e injetar ali quebrava a sintaxe do script inteiro,
                # derrubando as abas e todos os controles da arvore.
                # [F-357, F-360] Rodada de cenario deste agente: em andamento
                # ou a ultima, com o link para a captura dela, logo abaixo da
                # barra; e a captura de cenario aberta ganha a marca.
                faixa_cen, _est = faixa_do_ultimo_cenario(
                    controller.db, controller.commands, agent_uuid)
                if faixa_cen:
                    back += ("<div style='padding:2px 16px;background:#1a1a1a'>"
                             "%s</div>" % faixa_cen)
                # [F-313] Menu unico: a barra das telas do servidor no topo,
                # e a barra de contexto da captura logo abaixo. O arquivo
                # baixado (C-149) nao leva nenhuma das duas.
                # [AUD-215] O laudo ja saiu traduzido; o que se injeta depois dele
                # (barra, faixa de cenario) passa pelo catalogo aqui.
                back = (menu_unico("") + aviso_da_acao(self.path) + traduzir_html(back)
                        + js_acoes_post() + JS_AJUDA)
                if not detalhe_todos:
                    # [F-064] De onde a tela reduzida busca o detalhe que
                    # deixou de vir junto. uuid validado, id inteiro.
                    back += ("<script>window.SI_DETALHE_URL='/detalhe/%s/{pid}"
                             "?capture=%d';</script>"
                             % (agent_uuid, int(escolhido.get("id"))))
                anchor = '<div class="sticky-wrapper">'
                html_content = html_content.replace(anchor, back + anchor, 1)
                # [UX-023] Na aba Vulnerabilidades, o link para o inventario.
                from src.exporters.html_report import MARCA_LINK_PACOTES
                html_content = html_content.replace(
                    MARCA_LINK_PACOTES,
                    "<a href='/pacotes/%s?capture=%d' target='_blank' rel='noopener'>"
                    "%s</a>"
                    % (agent_uuid, int(escolhido.get("id")),
                       _esc(t("Ver todos os pacotes e baixar o SBOM"))), 1)

                self._set_headers()
                self.wfile.write(html_content.encode('utf-8'))
                return

            self._responde_erro(404, "Agente nao encontrado, ou nenhuma captura recebida dele ainda.")

        else:
            self._responde_erro(404, "Pagina nao encontrada.")

    def _read_json(self, limite=None):
        """Le o corpo da requisicao como JSON; None se invalido ou acima do limite."""
        length = tamanho_do_corpo(self.headers)
        if length is None or (limite is not None and length > limite):
            return None
        try:
            return json.loads(self.rfile.read(length)) if length else {}
        except Exception:
            return None

    def _reply(self, payload, status=200):
        self._set_headers(status=status, content_type="application/json")
        self.wfile.write(json.dumps(payload).encode('utf-8'))

    def _painel_autorizado(self, controller):
        """
        Basic Auth do painel (C-139), recuperado do web_controller removido.

        Duas diferencas em relacao ao original, e as duas sao deliberadas:

        - O original era um hook do Flask (`request.authorization`). Aqui o
          servidor e BaseHTTPRequestHandler, entao o cabecalho e decodificado a
          mao. Nao foi copia: foi reimplementacao do mesmo contrato.
        - A comparacao do NOME de usuario usa hmac.compare_digest, e nao "==".
          A comparacao curta vaza, pelo tempo, quantos caracteres iniciais
          batem. Para a SENHA isso ja era tratado por check_password_hash; o
          nome ficava de fora.

        Devolve True quando pode seguir. Auth desligada devolve True (mantem o
        comportamento aberto de quem nao configurou nada), e auth ligada SEM
        hash devolve False: falha fechada, porque o operador pediu protecao.
        """
        if not controller.auth_enabled:
            return True
        if not controller.auth_hash:
            return False

        cabecalho = self.headers.get('Authorization', '') or ''
        if not cabecalho.startswith('Basic '):
            return False
        try:
            cru = base64.b64decode(cabecalho[6:].strip()).decode('utf-8', 'replace')
        except Exception:
            return False
        usuario, _, senha = cru.partition(':')

        if not hmac.compare_digest(str(usuario), str(controller.auth_user)):
            return False
        try:
            from werkzeug.security import check_password_hash
        except ImportError:
            # Sem a biblioteca nao ha como conferir a senha. Recusar e a unica
            # resposta honesta: seguir aberto entregaria todos os hosts.
            controller.logger.error(
                "[AUTH] werkzeug ausente: nao ha como conferir a senha, e o "
                "painel esta RECUSANDO acesso.")
            return False
        return bool(check_password_hash(controller.auth_hash, senha))

    def _pede_credencial(self):
        """Resposta 401 com o desafio Basic."""
        # Sem o menu: quem nao entrou ainda nao tem para onde ir.
        corpo = ("<html lang='" + lang_html() + "'><head><meta charset='UTF-8'>" + marca.LINK_ICONE_PAINEL
                 + "<title>Sys-Inspector | "
                 "Login</title></head><body style='background:#1e1e1e;"
                 "color:#ccc;font-family:sans-serif;padding:40px'>"
                 "<h2 style='font-weight:300'>Sys-Inspector</h2>"
                 "<p>%s</p></body></html>" % _esc(t("Este painel exige usuario e senha."))
                 ).encode("utf-8")
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="Sys-Inspector"')
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _recusa_id(self, valor):
        """
        Recusa um identificador que nao passou na allowlist (C-140).

        Devolve 400 e NAO ecoa o valor recebido: repetir na resposta uma
        entrada que ja se sabe hostil e como um XSS refletido nasce.
        """
        controller = self.server.controller
        controller.logger.warning(
            "[SEC] Identificador recusado em %s (%d caracteres)",
            self.path.split('/')[1] if '/' in self.path[1:] else self.path,
            len(str(valor or "")))
        # Texto fixo: o valor recusado NUNCA volta na resposta.
        self._responde_erro(400, "Identificador invalido.")

    def _responde_erro(self, status, texto, cabecalhos=None):
        """
        [F-063] Pagina de erro na moldura das telas (menu, identidade), em vez
        de uma linha de texto puro que deixava o operador sem caminho de volta.
        O texto e sempre uma frase fixa do servidor, escapada mesmo assim.
        """
        corpo = ("<p style='color:#ccc;font-size:14px'>%s</p>"
                 "<p style='color:#a0a0a0;font-size:12px'>%s %d.</p>"
                 % (_esc(t(texto)), _esc(t("Codigo HTTP")), status))
        try:
            pagina = self._pagina("%s %d" % (t("Erro"), status), corpo)
        except Exception:
            pagina = "<html><body><p>%s</p></body></html>" % _esc(texto)
        dados = pagina.encode("utf-8")
        self.send_response(status)
        for nome, valor in (cabecalhos or []):
            self.send_header(nome, valor)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _authorized(self, controller):
        """
        Confere o token compartilhado enviado pelo agente.

        Sem token configurado no servidor a ingestao fica ABERTA, o que so faz
        sentido em laboratorio; o log avisa para isso nao passar despercebido.
        """
        # [F-035] Certificado de cliente (modos hibrido e mtls, porta dos
        # agentes): vale quando conhecido, nao revogado e dentro da validade.
        if agentes_mtls.autorizado_pelo_certificado(self, controller):
            return True
        modo = getattr(controller, "modo_dos_agentes", "token")
        if modo == "mtls" or getattr(self, "certificado_recusado", False):
            # [AUD-141] Certificado recusado nao tem segunda chance pelo token.
            return False
        expected = controller.ingest_token
        if not expected:
            # [AUD-141] Fora do modo token, sem token configurado nao ha
            # ingestao aberta.
            return modo == "token"
        header = self.headers.get('Authorization', '')
        # Tempo constante: com == a comparacao para no primeiro caractere
        # diferente, e o tempo de resposta vaza o prefixo certo.
        if hmac.compare_digest(header.encode('utf-8'),
                               ('Bearer ' + expected).encode('utf-8')):
            return True
        # [F-036] Token anterior, aceito ate o fim da janela de troca.
        anterior, ate = getattr(controller, "token_anterior", ("", 0))
        return bool(anterior and time.time() < ate and hmac.compare_digest(
            header.encode('utf-8'), ('Bearer ' + anterior).encode('utf-8')))

    def do_POST(self):
        # --- API INGESTION ---
        controller = self.server.controller
        definir_idioma(idioma_do_pedido(self.path, self.headers,
                                        getattr(controller, "config", None)))

        rota_post = self.path.split('?')[0]
        papel = getattr(self.server, "papel", "ambos")
        if papel != "agentes":
            # [F-037] Login e saida; formularios da conta e da administracao
            # passam pelo porteiro (sessao e perfil) e pela origem.
            if rota_post == '/login':
                painel_acesso.entrar(self, controller)
                return
            if rota_post == '/logout':
                painel_acesso.sair(self, controller)
                return
            formularios = {'/conta': painel_acesso.acao_da_conta,
                           '/admin/usuarios': painel_acesso.acao_de_usuarios,
                           '/admin/certificados': painel_acesso.acao_de_certificados}
            if rota_post in formularios:
                if not pedido_da_propria_origem(self.headers):
                    self._responde_erro(403, "Acao recusada: o pedido nao saiu deste painel.")
                    return
                self.principal = painel_acesso.porteiro(self, controller)
                if self.principal is None:
                    return
                formularios[rota_post](self, controller, self.principal)
                return

            # [UX-008] Botoes do painel chegam aqui por POST e passam pela MESMA
            # guarda e roteamento do do_GET (credencial, origem, allowlist).
            if rota_post.startswith(ACOES_DO_PAINEL):
                self.do_GET()
                return

        # [F-035] Com porta propria dos agentes, a do painel nao recebe a API.
        if papel == "painel" and rota_post.startswith("/api/"):
            self._reply({"status": "use_agent_port"}, status=404)
            return
        if rota_post == agentes_mtls.PATH_ENROLL:
            agentes_mtls.registrar_agente(self, controller)
            return
        if rota_post == agentes_mtls.PATH_RENEW:
            agentes_mtls.renovar_certificado(self, controller)
            return

        # Rotas versionadas do transporte (Fase 2). O servidor controla a fila:
        # o agente pergunta quanto pode enviar antes de despejar o acumulo.
        if self.path == PATH_PUBKEY:
            # [6.7 da auditoria] init-agent busca a chave publica do analista
            # (nao e segredo) e prova endereco, certificado e token numa ida so.
            if not self._authorized(controller):
                self._reply({"status": "unauthorized"}, status=401)
                return
            caminho = ((controller.config.get("security") or {}).get("public_key_path") or "")
            try:
                with open(caminho, "r") as arq:
                    pem = arq.read()
            except Exception:
                self._reply({"status": "no_public_key"}, status=404)
                return
            self._reply({"public_key_pem": pem,
                         "sha256": hashlib.sha256(pem.encode("utf-8")).hexdigest()})
            return

        if self.path in (PATH_SLOT, PATH_INGEST, PATH_COMMAND_RESULT):
            if not self._authorized(controller):
                self._reply({"status": "unauthorized"}, status=401)
                return

            # [AUD-111] O check-in leva identidade e heartbeat: teto proprio,
            # muito menor que o da entrega de captura.
            data = self._read_json(limite=MAX_CORPO_DO_CHECKIN
                                   if self.path == PATH_SLOT else None)
            if data is None:
                self._reply({"status": "bad_request"}, status=400)
                return

            agent_uuid = data.get('agent_uuid') or self.headers.get('X-Agent-Id') or 'remote'
            # [SEC-002] O uuid vira chave no banco e aparece em links e textos
            # de todas as telas. Recusado na entrada quando foge da allowlist
            # (a mesma das rotas): ate 2026-11-23 qualquer texto do corpo era
            # gravado, e quem tinha o token plantava marcacao no painel.
            if not id_valido(agent_uuid):
                self._reply({"status": "bad_agent_id"}, status=400)
                return
            do_cert = getattr(self, "agente_do_certificado", None)
            if do_cert and do_cert != agent_uuid:
                # [F-035] Um agente nao fala em nome de outro.
                controller.logger.warning("[MTLS] Certificate of %s used for %s", do_cert,
                                          agent_uuid)
                self._reply({"status": "agent_mismatch"}, status=403)
                return
            if not agente_permitido(controller.config, agent_uuid):
                controller.logger.warning(
                    "[SECURITY] Agent not in server.allowed_agents: %s",
                    agent_uuid)
                self._reply({"status": "agent_not_allowed"}, status=403)
                return

            if self.path == PATH_SLOT:
                resposta = controller.queue.grant_slots(agent_uuid, data.get('pending', 0))
                # A mesma resposta leva o que o analista pediu, evitando uma
                # segunda ida e volta so para perguntar por ordens.
                resposta["commands"] = controller.commands.take_for(agent_uuid)
                # Confirma o que ESTA GUARDADO, nao o que foi recebido. E o que
                # autoriza o agente a liberar espaco sem risco de a captura se
                # perder dos dois lados.
                pedidos = data.get("confirm_digests") or []
                if pedidos:
                    resposta["stored_digests"] = controller.db.digests_present(
                        pedidos[:500])
                # Identidade do host chega tambem no check-in, para um agente
                # ocioso continuar aparecendo corretamente na lista de hosts.
                host = data.get('host') or {}
                if host:
                    controller.db.update_agent_status(
                        agent_uuid, "ONLINE", hostname=host.get("hostname"),
                        ip=host.get("ip_address"), os_info=host.get("os_info"),
                        fqdn=host.get("fqdn"),
                        os_id=host.get("os_id"), os_version_id=host.get("os_version_id"),
                        hostnames=host.get("hostnames"),
                        ip_addresses=host.get("ip_addresses"),
                        cycle_seconds=host.get("cycle_seconds"),
                        host_uptime=host.get("host_uptime"),
                        agent_uptime=host.get("agent_uptime"),
                        clock_offset=host.get("clock_offset"),
                        clock_measured=host.get("clock_measured"),
                        capture_every=host.get("capture_every"),
                        idle_mode=host.get("idle_mode"))
                    controller.db.set_capabilities(agent_uuid,
                                                   host.get("capabilities"))
                # [C-107 a C-113] Heartbeat do agente ocioso e, na volta, os
                # ajustes da escalada deste agente (vazio: vale o global).
                if isinstance(data.get("heartbeat"), dict):
                    controller.db.record_heartbeat(agent_uuid, data["heartbeat"])
                    # [F-452] Alarmes, gatilhos e reboot na linha do tempo.
                    eventos_hb = getattr(controller, "events", None)
                    if eventos_hb is not None:
                        from src.core.heartbeat import sanear_heartbeat
                        from src.core.events import events_from_heartbeat
                        eventos_hb.add(events_from_heartbeat(
                            sanear_heartbeat(data["heartbeat"]), agent_uuid,
                            clock_offset=float(host.get("clock_offset") or 0.0)
                            if isinstance(host.get("clock_offset"), (int, float)) else 0.0))
                    with controller.trava_da_limpeza:                     # [AUD-118]
                        controller.heartbeats_desde_limpeza += 1
                        limpar = controller.heartbeats_desde_limpeza >= 500
                        if limpar:
                            controller.heartbeats_desde_limpeza = 0
                    if limpar:
                        RetentionPolicy(controller.db.db_path, controller.config).apply()
                from src.core.heartbeat import validar_ajustes
                resposta["settings"] = validar_ajustes(
                    controller.db.get_agent_settings(agent_uuid))
                self._reply(resposta)
                return

            if self.path == PATH_COMMAND_RESULT:
                # So o agente a quem o comando foi entregue fecha o comando.
                # Recusa responde 409: ate 2026-11-20 era 200 "recorded" mesmo
                # quando nada foi gravado.
                gravado = controller.commands.report(
                    data.get('id'), data.get('ok'), data.get('result', ''),
                    agent_uuid=agent_uuid)
                if gravado:
                    self._reply({"status": "recorded"})
                else:
                    self._reply({"status": "refused"}, status=409)
                return

            result = controller.queue.enqueue(agent_uuid, data, origin="remote")
            if result == "error":
                self._reply({"status": "error"}, status=500)
                return
            controller.logger.info("[INGEST] %s from %s", result, agent_uuid)

            # O aviso (Telegram/webhook) NAO sai daqui. Ate 2026-11-20 saia, lendo
            # findings_summary["items"], mas o agente manda so a contagem por
            # nivel (summarize_by_severity) e a chave nunca existiu: o alerta
            # jamais disparou. Agora ele sai na gravacao da captura, com os
            # achados decifrados (ver _registrar_eventos em run), segundos
            # depois do recebimento.
            self._reply({"status": result}, status=201 if result == "received" else 200)
            return

        # [C-143] A rota legada /upload (v0.60) saiu em 2026-11-23: era um
        # segundo caminho de ingestao, paralelo ao /api/v1/ingest, sem
        # agente nenhum usando, e gravava fora da fila e da custodia.
        # Qualquer POST fora das rotas da API cai no 404.
        self._set_headers(status=404)

    # --------------------------------------------------------------------------
    # HISTORICO E COMPARACAO
    # --------------------------------------------------------------------------
    def _pagina(self, titulo, corpo, voltar="/", refresh=0):
        """
        Moldura comum das telas auxiliares, na identidade do laudo.

        Titulo, subtitulo, versao e paleta sao os mesmos que o relatorio exibe,
        porque sao o mesmo produto: o analista transita entre as telas o tempo
        todo e nao deveria precisar reconhecer onde esta pela cor do fundo.

        PARAMETER refresh: segundos para recarregar sozinha; 0 desliga. So as
                           telas que acompanham algo em andamento usam.
        """
        atualiza = ("<meta http-equiv='refresh' content='%d'>" % refresh
                    ) if refresh else ""
        # [AUD-215] O titulo (aba, <title> e cabecalho) tambem passa pelo catalogo.
        titulo = traduzir_texto(titulo)
        # Tela de um host so: o host fica dito abaixo do titulo e na aba.
        faixa = ""
        uuid_da_tela = uuid_do_caminho(self.path)
        if uuid_da_tela:
            try:
                info = next((a for a in self.server.controller.db.get_fleet_status() or []
                             if a.get("uuid") == uuid_da_tela), None)
            except Exception:
                info = None
            faixa = faixa_do_host(info, uuid_da_tela)
            if info and info.get("hostname"):
                # Chaves e o sinal de marcador saem do nome: o titulo passa pelos
                # replace() de {ATUALIZA}, {AVISO} e {VOLTAR} logo abaixo.
                titulo = "%s: %s" % (titulo, _esc(re.sub(r"[{}]", "", info["hostname"])))
        # [Rodada I] Rotulos do corpo pelo catalogo (idioma e acentos); dado
        # da coleta (td, code, pre) fica como veio.
        corpo = traduzir_html(faixa + corpo)
        # [F-464] O cabecalho de identidade ja diz "Sys-Inspector <tela>": o
        # titulo nao se repete logo abaixo do botao Voltar.
        cabeca = ""
        return ("<html lang='" + lang_html() + "'><head><meta charset='UTF-8'>" + marca.LINK_ICONE_PAINEL
                + "<title>"
                "Sys-Inspector v%s | %s</title>{ATUALIZA}"
                "<style>%s"
                "table{width:100%%;border-collapse:separate;border-spacing:0 3px}"
                "th{text-align:left;color:#a0a0a0;text-transform:uppercase;"
                "font-size:10px;padding:0 8px 6px}td{padding:5px 8px}"
                "tr.item{background:var(--drk)}"
                "code{color:#ce9178;font-size:11px;word-break:break-all}"
                "h2{font-weight:300;margin:0 0 16px}</style></head><body>%s%s"
                "<div class='conteudo'>"
                "<a class='btn' href='%s'>&larr; {VOLTAR}</a>"
                "%s{AVISO}%s</div>{ACOES}</body></html>"
                % (__version__, titulo, _CSS_IDENTIDADE,
                   menu_unico(self.path.split("?")[0]),
                   _cabecalho_identidade("", nome_tela=titulo),
                   # Tela de um host: o titulo ja esta no cabecalho e a faixa do
                   # host o substitui, sem repetir.
                   voltar, cabeca, corpo)).replace("{ATUALIZA}", atualiza, 1
                                                   ).replace("{AVISO}", aviso_da_acao(self.path), 1
                                                             # A ULTIMA ocorrencia: o corpo vem de dados do host e
                                                             # poderia conter o mesmo texto.
                                                             ).replace("{VOLTAR}", t("Voltar"), 1
                                                                       )[::-1].replace("{ACOES}"[::-1],
                                                                                       (js_acoes_post() + JS_AJUDA + estilo_comum.JS_ORDENAVEL)[::-1], 1)[::-1]

    # Quantas capturas a linha do tempo percorre. Cada uma exige decifrar um
    # laudo inteiro, entao a janela e curta de proposito: cobre o passado
    # recente, que e onde a investigacao olha, sem transformar a abertura da
    # pagina em trabalho pesado no servidor.
    JANELA_TIMELINE = 12

    def _render_timeline(self, controller, capturas):
        """
        Comportamento ao longo do tempo, e nao o retrato de um instante.

        Uma captura responde "isto estava rodando". A pergunta que decide a
        resposta a um incidente e outra: "isto rodou UMA vez ou roda SEMPRE?".
        Um artefato que reaparece a cada poucos minutos tem persistencia ativa e
        vai voltar depois de morto; um que apareceu uma unica vez pode ter sido
        acao manual. Sao incidentes diferentes, com respostas diferentes, e a
        diferenca so aparece olhando varias capturas juntas.
        """
        recentes = list(reversed(capturas[:self.JANELA_TIMELINE]))
        if len(recentes) < 2:
            return ""

        payloads = []
        for c in recentes:
            dados = controller.decrypt(controller.db.get_snapshot_details(c["id"]))
            if dados:
                payloads.append(dados)
                self._registrar_acesso(controller, c.get("agent_uuid"), c["id"],  # [C-184]
                                       acao="leu para a linha do tempo")

        linhas_tl = build_timeline(payloads)
        # So o que merece atencao: listar tudo que repete transformaria a tela
        # num inventario do sistema, e o ruido esconderia o sinal.
        linhas_tl = [r for r in linhas_tl if r["max_score"] > 0][:25]
        if not linhas_tl:
            return ""

        total = len(payloads)
        linhas = ""
        for r in linhas_tl:
            # Faixa visual: uma marca por captura em que o comando apareceu.
            faixa = ""
            presentes = set(r["captures"])
            for i in range(total):
                presente = i in presentes
                faixa += ("<span title='captura %d' style='display:inline-block;"
                          "width:11px;height:16px;margin-right:2px;background:%s;"
                          "border-radius:2px'></span>"
                          % (i + 1,
                             risk.color(r["max_score"]) if presente
                             else "#2a2a2a"))

            constante = r["count"] == total
            leitura = ("presente em TODAS as %d capturas" % total if constante
                       else "visto em %d de %d capturas" % (r["count"], total))

            linhas += ("<tr class='item'><td style='width:230px'>%s"
                       "<div style='color:#a0a0a0;font-size:10px;margin-top:3px'>%s"
                       "</div></td>"
                       "<td style='width:170px'>%s</td>"
                       "<td><code>%s</code></td></tr>"
                       % (faixa, leitura, _selo_risco(r["max_score"]),
                          _esc(r["cmd"][:150])))

        # Sem cabecalho, as tres colunas (presenca, risco, comando) so se
        # identificavam por deducao, e a do meio era um numero solto.
        cabecalho = ("<thead><tr><th>Presenca nas capturas</th>"
                     "<th>Risco (maior observado)</th><th>Comando</th></tr>"
                     "</thead>")

        return ("<h3 style='font-weight:300;color:#4ec9b0;margin-bottom:2px'>"
                "Comportamento ao longo do tempo</h3>"
                "<p style='color:#a0a0a0;font-size:11px;margin:0 0 10px'>"
                "As %d capturas mais recentes, da mais antiga (esquerda) para a "
                "mais nova (direita). Cada marca e uma captura em que o comando "
                "estava presente. Reaparecer sempre indica persistencia ativa: o "
                "artefato volta depois de morto. Aparecer uma vez so sugere acao "
                "pontual. Sao incidentes diferentes.</p>"
                "<table>%s<tbody>%s</tbody></table>"
                "<hr style='border:none;border-top:1px solid #2a2a2a;margin:26px 0'>"
                % (total, cabecalho, linhas))

    _RE_MES = re.compile(r"^(\d{4})-(\d{2})$")
    _RE_DIA = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")

    def _params_calendario(self, args):
        """
        Parametros comuns aos dois calendarios, validados antes do uso.

        Devolve (agente, ano, mes, dia, hora). agente vazio = todos os hosts;
        sem mes, o corrente; dia e hora opcionais. Um agente invalido devolve
        None no lugar da tupla, e o chamador recusa.
        """
        agente = (args.get("agent") or [""])[0]
        if agente and not id_valido(agente):
            return None
        hoje = datetime.date.today()
        ano, mes = hoje.year, hoje.month
        m = self._RE_MES.match((args.get("mes") or [""])[0])
        if m and 1 <= int(m.group(2)) <= 12:
            ano, mes = int(m.group(1)), int(m.group(2))
        dia = None
        m = self._RE_DIA.match((args.get("dia") or [""])[0])
        if m:
            try:
                dia = datetime.date(int(m.group(1)), int(m.group(2)),
                                    int(m.group(3)))
                ano, mes = dia.year, dia.month
            except ValueError:
                dia = None
        hora = None
        bruto = (args.get("hora") or [""])[0]
        if bruto.isdigit() and int(bruto) < 24:
            hora = int(bruto)
        return agente, ano, mes, dia, hora

    @staticmethod
    def _janela_do_mes(ano, mes):
        """Inicio e fim do mes, com um dia de margem de cada lado (epoch)."""
        inicio = datetime.datetime(ano, mes, 1) - datetime.timedelta(days=1)
        fim = (datetime.datetime(ano + (mes == 12), mes % 12 + 1, 1)
               + datetime.timedelta(days=1))
        return inicio.timestamp(), fim.timestamp()

    @staticmethod
    def _seletor_hosts(rota, nomes, agente, ano, mes):
        """
        [UX-042] Host em lista de escolha (Todos os hosts e cada host), mantendo
        o mes: com dezenas de hosts a lista de links tomava a tela.
        """
        mes_txt = "%04d-%02d" % (ano, mes)
        opcoes = ["<option value=''%s>%s</option>"
                  % ("" if agente else " selected", _esc(t("Todos os hosts")))]
        for uuid, nome in sorted(nomes.items(), key=lambda x: str(x[1]).lower()):
            opcoes.append("<option value='%s'%s>%s</option>"
                          % (_esc(uuid), " selected" if uuid == agente else "", _esc(nome)))
        return ("<form class='si-filtros' method='get' action='%s' style='margin:4px 0 8px'>"
                "<input type='hidden' name='mes' value='%s'>"
                "<label>%s<select name='agent' class='si-campo' onchange='this.form.submit()'>"
                "%s</select></label><noscript><button class='btn'>%s</button></noscript></form>"
                % (rota, mes_txt, _esc(t("Host")), "".join(opcoes), _esc(t("Abrir"))))

    def _serve_calendario(self, controller):
        """
        [F-259] Capturas / Coletas: calendario geral ou de um host.

        URL: agent (sem ele, todos os hosts), mes (AAAA-MM), dia (AAAA-MM-DD,
        lista as capturas do dia) e hora (0 a 23, so aquela hora do dia).
        """
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        params = self._params_calendario(args)
        if params is None:
            self._recusa_id((args.get("agent") or [""])[0])
            return
        agente, ano, mes, dia_sel, hora = params
        inicio, fim = self._janela_do_mes(ano, mes)
        linhas = controller.db.get_calendar_rows(inicio, fim,
                                                 agent_filter=agente or None)
        nomes = controller.db.get_agent_names()
        # [F-280] Contexto antes do mes, so para a lacuna e o usual: sem ele a
        # primeira captura do mes nao tinha anterior e um host parado por
        # semanas nao ganhava a marca. As linhas de contexto saem da exibicao.
        na_janela = set(l["id"] for l in linhas)
        contexto = controller.db.get_calendar_rows_before(
            inicio, n=calendario.JANELA_INTERVALOS + 1,
            agent_filter=agente or None)
        itens = [i for i in calendario.preparar(contexto + linhas, nomes)
                 if i["id"] in na_janela]
        dias = calendario.resumir_dias(itens)

        def _url(**kw):
            base = {"agent": agente} if agente else {}
            base.update({k: v for k, v in kw.items() if v is not None})
            return "/calendario" + ("?" + urlparse.urlencode(base)
                                    if base else "")

        hoje = datetime.date.today()
        atalhos = ("<div style='margin:4px 0 8px;font-size:12px'>"
                   "<a class='btn' href='%s'>Hoje</a> <a class='btn' href='%s'>Mes atual</a>"
                   "</div>" % (_url(dia=hoje.isoformat(), mes="%04d-%02d" % (hoje.year,
                                                                             hoje.month)),
                               _url(mes="%04d-%02d" % (hoje.year, hoje.month))))
        corpo = ("<style>%s</style>" % calendario.CSS
                 + self._seletor_hosts("/calendario", nomes, agente, ano, mes)
                 + atalhos + calendario.resumo_das_siglas())
        mes_html = calendario.render_mes(
            ano, mes, dias,
            link_dia=lambda d: _url(dia=d.isoformat()),
            link_mes=lambda a, m_: _url(mes="%04d-%02d" % (a, m_)),
            geral=not agente, dia_sel=dia_sel)
        hosts_html = resumo_por_host(itens, minutos_do_mes=60 * 24 * 31) if not agente else ""
        corpo += abas_do_calendario(mes_html, hosts_html)
        if dia_sel:
            corpo += calendario.render_lista_do_dia(
                dia_sel, itens, _selo_tipo_captura,
                lambda u, i: "/agent/%s?capture=%s" % (u, i),
                hora=hora,
                link_hora=lambda h: _url(dia=dia_sel.isoformat(), hora=h),
                link_eventos=lambda u, i: "/timeline?%s" % urlparse.urlencode(
                    {"agent": u, "capture": i}))
        titulo = ("Capturas / Coletas: %s" % nomes.get(agente, agente)
                  if agente else "Capturas / Coletas: todos os hosts")
        html_pag = self._pagina(_esc(titulo), corpo)
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html_pag.encode("utf-8"))

    def _serve_calendario_achados(self, controller, args):
        """
        [F-258] A Linha do tempo abre no calendario de ACHADOS E DESCOBERTAS.

        Pedido em 2026-10-09: a lista de eventos era longa, nao
        clicavel e nao levava ao detalhe. O calendario mostra, por dia, os
        achados distintos por severidade e o que e novo; clicar no dia abre a
        lista que ja existia, restrita aquele dia.
        """
        params = self._params_calendario(args)
        if params is None:
            self._recusa_id((args.get("agent") or [""])[0])
            return
        agente, ano, mes, _dia, _hora = params
        inicio, fim = self._janela_do_mes(ano, mes)
        eventos = controller.events.daily_rows(inicio, fim,
                                               agent_uuid=agente or None)
        nomes = controller.db.get_agent_names()
        dias = calendario.resumir_dias_achados(eventos)

        def _url(**kw):
            base = {"agent": agente} if agente else {}
            base.update({k: v for k, v in kw.items() if v is not None})
            return "/timeline" + ("?" + urlparse.urlencode(base)
                                  if base else "")

        corpo = ("<style>%s</style>" % calendario.CSS
                 + self._seletor_hosts("/timeline", nomes, agente, ano, mes)
                 + "<p style='color:#a0a0a0;font-size:12px'>Clique num dia para a "
                   "lista de eventos daquele dia. A lista por janela recente "
                   "continua em <a href='%s'>ultima hora</a>.</p>"
                 % _url(min=60))
        corpo += calendario.render_mes_achados(
            ano, mes, dias,
            link_dia=lambda d: _url(dia=d.isoformat()),
            link_mes=lambda a, m_: _url(mes="%04d-%02d" % (a, m_)),
            geral=not agente)
        titulo = ("Linha do tempo: %s" % nomes.get(agente, agente)
                  if agente else "Linha do tempo: todos os hosts")
        self._set_headers()
        self.wfile.write(self._pagina(_esc(titulo), corpo).encode("utf-8"))

    def _serve_history(self, controller, agent_uuid):
        """
        Capturas de um agente, para escolher duas e compara-las.

        Um laudo isolado responde como o host estava num instante. A pergunta
        que a investigacao faz e outra: o que mudou entre dois instantes.
        """
        todas = controller.db.get_history(0, time.time(),
                                          agent_filter=agent_uuid)
        capturas = todas[:100]
        if not capturas:
            self._responde_erro(404, "Nenhuma captura deste agente ainda.")
            return

        linhas = ""
        # [UX-018] Capturas consecutivas iguais (mesmo risco e mesmo tipo)
        # ficam agrupadas sob a primeira, no padrao do Calendario: a lista
        # longa de capturas identicas escondia a que mudou.
        grupo = 0
        chave_anterior = None
        for i, c in enumerate(capturas):
            chave = (c.get("alert_score"), c.get("capture_type"))
            repetida = (chave == chave_anterior)
            if not repetida:
                grupo += 1
            chave_anterior = chave
            # Compara com a captura imediatamente anterior, que e a comparacao
            # pedida na esmagadora maioria das vezes. As demais ficam a um
            # clique, escolhendo outra linha de partida.
            anterior = capturas[i + 1]["id"] if i + 1 < len(capturas) else None
            # Emoji no lugar da frase: o texto "comparar com a anterior" ocupava
            # uma coluna inteira para repetir em toda linha o que o cabecalho ja
            # diz uma vez. A explicacao continua acessivel no title.
            botao = ("<a class='btn' title='Comparar esta captura com a "
                     "imediatamente anterior (#%s)' "
                     "href='/diff/%s?a=%s&b=%s'>&#8646;</a>"
                     % (anterior, agent_uuid, anterior, c["id"])
                     ) if anterior else ("<span title='E a captura mais antiga "
                                         "guardada deste agente: nao ha anterior "
                                         "com que comparar' "
                                         "style='color:#949494'>nenhuma anterior</span>")

            idade = ("<span style='color:#949494;font-size:10px'>%s</span>"
                     % _human_age(time.time() - float(c["timestamp"] or 0)))

            # [C-149] O laudo como arquivo, por captura. E aqui que se escolhe
            # QUAL captura vira peca: a tela do laudo baixa a que esta aberta,
            # e esta lista baixa qualquer uma sem precisar abrir antes.
            baixar = ("<a class='btn' title='Baixar o relatorio desta captura como "
                      "arquivo, para anexar. Vem sempre completo.' "
                      "href='/download/%s?capture=%s'>&#128190;</a>"
                      % (agent_uuid, c["id"]))

            iguais = 0
            if not repetida:
                for prox in capturas[i + 1:]:
                    if (prox.get("alert_score"), prox.get("capture_type")) != chave:
                        break
                    iguais += 1
            abre = ("<br><a href='#' class='grp-abre' data-grupo='%d' "
                    "style='color:#7fb3d5;font-size:10px' "
                    "onclick=\"document.querySelectorAll('tr.grp-%d').forEach("
                    "function(t){t.classList.toggle('grp-oculta')});return false\">"
                    "+%d captura(s) seguinte(s) iguais</a>" % (grupo, grupo, iguais)
                    ) if iguais else ""
            classe = ("item grp-%d grp-oculta" % grupo) if repetida else "item"
            linhas += ("<tr class='" + classe + "'><td style='color:#a0a0a0;width:60px'>%s</td>"
                       "<td>%s<br>%s%s</td><td style='color:#949494;width:70px'>%s%%</td>"
                       "<td style='width:170px'>%s</td>"
                       "<td style='width:70px'>%s</td>"
                       "<td style='width:70px'>%s</td></tr>"
                       % (c["id"], _fmt_ts(c["timestamp"]), idade, abre,
                          round(c.get("cpu_avg") or 0, 1),
                          _selo_risco(c.get("alert_score")), botao, baixar))

        limite = ""
        if len(todas) > len(capturas):
            limite = ("<p class='aviso-limite' style='color:#ffd166;font-size:12px;"
                      "border:1px solid #ffd166;padding:6px 10px;border-radius:3px'>"
                      "Exibindo as %d capturas mais recentes de %d guardadas. As "
                      "mais antigas continuam no banco e entram na comparacao "
                      "pelo endereco /diff.</p>" % (len(capturas), len(todas)))
        tabela = (limite + seletor_de_comparacao(agent_uuid, capturas)
                  + "<p style='color:#a0a0a0;font-size:12px'>%d capturas. "
                  "A comparacao roda no servidor: o relatorio completo passa de "
                  "10MB e nao caberia no navegador.</p>"
                  "<style>.tab-historico thead th{position:sticky;top:0;"
                  "background:#121212;z-index:3}tr.grp-oculta{display:none}</style>"
                  "<table class='tab-historico'><thead><tr><th>Captura</th>"
                  "<th>Momento da captura</th><th>CPU media</th>"
                  "<th>Risco (pior processo)</th><th>Comparar</th>"
                  "<th>Baixar</th></tr></thead>"
                  "<tbody>%s</tbody></table>" % (len(capturas), linhas))

        barra = ("<div class='controles'>"
                 "<span class='rotulo'>Agente</span>%s"
                 "<span class='sep'>|</span>"
                 "<a class='btn' href='/timeline?min=360&agent=%s' "
                 "style='padding:3px 10px' title='Ver os eventos deste agente "
                 "em ordem, junto com os dos demais hosts'>&#128337; linha do "
                 "tempo deste agente</a>"
                 "<a class='btn' href='/agent/%s' style='padding:3px 10px;"
                 "margin-left:6px' title='Abrir o relatorio da captura mais "
                 "recente'>&#128269; relatorio atual</a>"
                 "<a class='btn' href='/custodia/%s' style='padding:3px 10px;"
                 "margin-left:6px' title='Conferir a cadeia de custodia das "
                 "capturas deste agente'>&#128279; conferir a cadeia</a>"
                 "<span style='margin-left:auto'>%s</span></div>"
                 % (_identifica_agente(
                     next((a for a in (controller.db.get_fleet_status() or [])
                           if a.get("uuid") == agent_uuid), None), agent_uuid),
                    agent_uuid, agent_uuid, agent_uuid, _ajuda_risco()))

        corpo = barra + self._render_timeline(controller, capturas) + tabela
        self._set_headers()
        self.wfile.write(self._pagina("Historico do agente", corpo).encode("utf-8"))

    def _serve_custodia(self, controller, agent_uuid):
        """
        [C-171] Conferencia sob demanda da cadeia de custodia de um agente.

        Mostra duas coisas: a serie inteira conferida agora (elos, digests e
        continuidade da chave, lapides incluidas, porque a lapide guarda o elo)
        e, por captura, o que o servidor conferiu na gravacao (conteudo contra o
        digest, elo, chave). Desde 2026-12-08 a assinatura de cada registro e
        conferida aqui com a chave publica cadastrada do agente, e o carimbo
        RFC 3161, quando houver, contra o proprio registro, sem rede.
        """
        linhas = controller.db.get_custody_rows(agent_uuid)
        registros = [l["custody"] for l in linhas if l["custody"]]
        ok, problemas = conferir_serie(registros)
        chave = controller.chaves.chave(agent_uuid)
        vivas = dict((l["id"], conferencia_viva(l["custody"], chave, l["check"]))
                     for l in linhas if l["custody"])
        assinaturas_ruins = [i for i, v in vivas.items()
                             if v["assinatura"] in (SIG_INVALIDA, SIG_CHAVE_DIVERGENTE)]
        carimbos_ruins = [i for i, v in vivas.items() if v["carimbo"] == "invalido"]
        for i in sorted(assinaturas_ruins):
            problemas.append(t("captura %s: assinatura do agente invalida ou com chave "
                               "divergente") % i)
        for i in sorted(carimbos_ruins):
            problemas.append(t("captura %s: o carimbo de tempo nao cobre o registro") % i)
        ok = ok and not assinaturas_ruins and not carimbos_ruins
        sem_custodia = sum(1 for l in linhas if not l["custody"])
        lapides = sum(1 for l in linhas if not l["has_payload"])
        arquivos_frios = sorted(set(l["archive_file"] for l in linhas
                                    if l.get("archive_file") and not l["has_payload"]))
        arquivadas = sum(1 for l in linhas if l.get("archive_file") and not l["has_payload"])
        conferidas = [l for l in linhas if l["check"]]
        com_problema = [l for l in conferidas if l["check"].get("problemas")]

        cor, estado = estado_da_serie(ok, len(registros), sem_custodia,
                                      len(com_problema))
        resumo = (
            "<div style='border-left:4px solid %s;padding:8px 12px;"
            "background:#1b1b1b;margin:10px 0'>"
            "<b>Serie conferida agora:</b> %s, %d registro(s) de custodia, "
            "%d captura(s) so com lapide (conteudo removido, elo preservado; %d delas "
            "em arquivo frio: %s), "
            "%d sem registro de custodia.<br>"
            "<b>Conferencia na gravacao:</b> %d captura(s) conferida(s), %d com "
            "problema. Capturas gravadas antes desta conferencia existir "
            "aparecem como nao conferidas.<br>"
            "%s</div>"
            % (cor, estado, len(registros),
               lapides, arquivadas, _esc(", ".join(arquivos_frios) or "nenhum"),
               sem_custodia, len(conferidas), len(com_problema),
               _resumo_valor_probatorio(chave, vivas, controller.tsa)))
        if problemas:
            resumo += ("<div style='color:#ff4d4d'>Rupturas na serie:<ul>%s"
                       "</ul></div>" % "".join("<li>%s</li>" % _esc(p)
                                               for p in problemas[:50]))

        if len(linhas) > LINHAS_CUSTODIA:
            resumo += ("<p style='color:#999'>Tabela com as %d capturas mais "
                       "recentes de %d; a serie acima foi conferida inteira.</p>"
                       % (LINHAS_CUSTODIA, len(linhas)))
        corpo_tab = ""
        for l in reversed(linhas[-LINHAS_CUSTODIA:]):
            c = l["check"] or {}
            probs = c.get("problemas") or []
            # Sem conferencia na gravacao, a coluna diz isso; "nada encontrado"
            # so quando houve conferencia e ela nao achou problema (D-020).
            texto_probs = ("; ".join(probs) if probs
                           else "nada encontrado" if l["check"]
                           else "nao conferida")
            corpo_tab += (
                "<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                "<td>%s</td><td>%s</td><td>%s</td><td style='color:%s'>%s</td></tr>"
                % (l["id"], _fmt_ts(l["collected_at"]),
                   "conteudo" if l["has_payload"] else "lapide",
                   _esc(c.get("conteudo", "nao conferida")),
                   _esc(c.get("elo", "nao conferida")),
                   _esc(c.get("chave", "nao conferida")),
                   _selo_assinatura((vivas.get(l["id"]) or {}).get("assinatura")),
                   _selo_carimbo((vivas.get(l["id"]) or {}).get("carimbo")),
                   "#ff4d4d" if probs else "#777",
                   _esc(texto_probs)))
        tabela = ("<table><thead><tr><th>Captura</th><th>Gravada em</th>"
                  "<th>Guarda</th><th>Conteudo x digest</th><th>Elo</th>"
                  "<th>Chave</th><th>Assinatura</th><th>Carimbo RFC 3161</th>"
                  "<th>Problemas</th></tr></thead><tbody>%s"
                  "</tbody></table>" % corpo_tab)
        corpo = ("<a class='btn' href='/history/%s'>&larr; historico</a>"
                 % agent_uuid) + resumo + tabela
        self._set_headers()
        self.wfile.write(self._pagina("Cadeia de custodia",
                                      corpo).encode("utf-8"))

    def _serve_conformidade_geral(self, controller):
        """[Rodada 43] Avaliacoes do OpenSCAP de todos os hosts, como a tela de cenarios."""
        try:
            rodadas = controller.scap.rodadas_de_todos_os_hosts()
        except Exception as exc:
            logging.getLogger("ServerCtrl").warning("[SCAP] Rodadas indisponiveis: %s", exc)
            rodadas = []
        try:
            pedidos = controller.commands.list_for(None, limit=1000)
        except Exception:
            pedidos = []
        corpo = corpo_da_conformidade_geral(controller.db.get_fleet_status() or [], rodadas, pedidos)
        self._set_headers()
        self.wfile.write(self._pagina(t("Conformidade (OpenSCAP)"), corpo, refresh=30).encode("utf-8"))

    def _serve_conformidade(self, controller, agent_uuid):
        """[C-061, C-064, C-065] Rodadas do OpenSCAP, deriva e pedido por perfil."""
        from src.core import scap
        rodadas = controller.scap.rodadas(agent_uuid)
        try:
            pedidos = controller.commands.list_for(agent_uuid, limit=50)
        except Exception:
            pedidos = []
        try:
            distro = next((a.get("os_info") or "" for a in controller.db.get_fleet_status() or []
                           if a.get("uuid") == agent_uuid), "")
        except Exception:
            distro = ""
        try:
            caps_host = (controller.db.get_capabilities() or {}).get(agent_uuid) or {}
        except Exception:
            caps_host = {}
        filtro = (urlparse.parse_qs(urlparse.urlparse(self.path).query).get("perfil")
                  or [""])[0]
        if filtro and not _PERFIL_SCAP.match(filtro):
            filtro = ""
        corpo = corpo_da_conformidade(agent_uuid, rodadas,
                                      perfil_scap_pedido("", controller.config), scap,
                                      pedidos, distro, caps_host.get("coletas"),
                                      caps_host.get("scap_conteudo"), filtro)
        self._set_headers()
        self.wfile.write(self._pagina("Conformidade (OpenSCAP)", corpo,
                                      voltar="/agent/%s" % agent_uuid).encode("utf-8"))

    def _serve_correcao_scap(self, controller, agent_uuid):
        """[C-064, D-050] Script de correcao gerado pelo OpenSCAP, para baixar."""
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        tipo = (args.get("tipo") or ["bash"])[0]
        rodada = (args.get("rodada") or [""])[0]
        # [AUD-140] So digitos ASCII: isdigit() aceita digitos de outros alfabetos.
        if not re.match(r"^[0-9]{1,12}$", rodada):
            self._responde_erro(400, "Rodada invalida.")
            return
        item = controller.scap.correcao(agent_uuid, int(rodada), tipo)
        if not item or "texto" not in item:
            self._responde_erro(404, "Esta rodada nao traz o script de correcao pedido.")
            return
        corpo = item["texto"].encode("utf-8")
        try:
            host = next((a.get("hostname") or "" for a in controller.db.get_fleet_status() or []
                         if a.get("uuid") == agent_uuid), "")
            ts = next((r["ts"] for r in controller.scap.rodadas(agent_uuid)
                       if int(r["id"]) == int(rodada)), None)
        except Exception:
            host, ts = "", None
        nome = nome_do_script_scap(host, ts, agent_uuid, rodada, tipo)
        # [AUD-140] O script sai da evidencia do host: o download vai ao registro.
        self._registrar_acesso(controller, agent_uuid, None,
                               acao="baixou correcao do OpenSCAP")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % nome)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _serve_executivo(self, controller, agent_uuid):
        """[F-061] Pagina executiva da captura pedida (ou da mais recente)."""
        from src.exporters.html_report import gerar_relatorio_executivo
        captura_pedida = (urlparse.parse_qs(urlparse.urlparse(self.path).query)
                          .get("capture") or [None])[0]
        data, tree, escolhido, _hist = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            self._responde_erro(404, "Agente nao encontrado, ou nenhuma "
                                "captura recebida dele ainda.")
            return
        link = "/agent/%s?capture=%d" % (agent_uuid, int(escolhido.get("id")))
        # [AUD-215] Recomendacoes e cautelas vem do catalogo de deteccoes:
        # a pagina inteira passa pelo catalogo, como as demais.
        dados = traduzir_html(gerar_relatorio_executivo(data, tree, __version__,
                                                        link_tecnico=link)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_pacotes(self, controller, agent_uuid):
        """[UX-023] Pagina do inventario de pacotes da captura (ou da mais recente)."""
        from src.exporters.pagina_pacotes import gerar_pagina_pacotes
        captura_pedida = (urlparse.parse_qs(urlparse.urlparse(self.path).query)
                          .get("capture") or [None])[0]
        data, _tree, escolhido, _hist = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            self._responde_erro(404, "Agente nao encontrado, ou nenhuma "
                                "captura recebida dele ainda.")
            return
        ident = int(escolhido.get("id"))
        html = gerar_pagina_pacotes(data, __version__, agent_uuid, ident,
                                    link_tecnico="/agent/%s?capture=%d" % (agent_uuid, ident))
        if html is None:
            self._responde_erro(404, "Esta captura nao traz o inventario de pacotes "
                                "(agente anterior ao coletor, ou coletor desligado).")
            return
        dados = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_sbom(self, controller, agent_uuid):
        """[D-040] SBOM (CycloneDX 1.5 ou SPDX 2.3, JSON) de uma captura."""
        import json as _json
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        formato = (args.get("formato") or ["cyclonedx"])[0]
        if formato not in FORMATOS_SBOM:
            self._responde_erro(400, "Formato de SBOM invalido: use cyclonedx ou spdx.")
            return
        historico = controller.db.get_history(0, time.time(), agent_filter=agent_uuid)
        if not historico:
            self._responde_erro(404, "Agente nao encontrado, ou nenhuma "
                                "captura recebida dele ainda.")
            return
        pedida = (args.get("capture") or [None])[0]
        escolhido = historico[0]
        if pedida is not None:
            escolhido = next((c for c in historico if str(c.get("id")) == str(pedida)), None)
            if escolhido is None:
                self._responde_erro(404, "Captura nao encontrada para este agente.")
                return
        data = controller.decrypt(controller.db.get_snapshot_details(escolhido["id"]))
        if not data:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi "
                                "possivel decifra-la.")
            return
        self._registrar_acesso(controller, agent_uuid, escolhido["id"])     # [C-184]
        host = ""
        for agente in (controller.db.get_agents() or []):
            if str(agente.get("uuid")) == agent_uuid:
                host = str(agente.get("hostname") or "")
                break
        documento = sbom_da_captura(data, formato, host or None, agent_uuid,
                                    escolhido.get("id"))
        if documento is None:
            self._responde_erro(404, "Esta captura nao traz o inventario de pacotes "
                                "(agente anterior ao coletor, ou coletor desligado).")
            return
        # Nome como o do relatorio: host e instante da coleta, so caracteres
        # seguros para nome de arquivo e para o cabecalho.
        host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:64] or "host"
        momento = _momento_utc_do_arquivo(escolhido.get("timestamp"))
        nome = "sys-inspector_%s_%s_%s.json" % (host, momento, formato)
        corpo = _json.dumps(documento, indent=1, sort_keys=True).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % nome)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _serve_stix(self, controller, agent_uuid):
        """Bundle STIX 2.1 dos achados de uma captura (pedida ou a mais recente)."""
        import json as _json
        from src.exporters.stix import bundle_da_captura
        args = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        historico = controller.db.get_history(0, time.time(), agent_filter=agent_uuid)
        if not historico:
            self._responde_erro(404, "Agente nao encontrado, ou nenhuma "
                                "captura recebida dele ainda.")
            return
        pedida = (args.get("capture") or [None])[0]
        escolhido = historico[0]
        if pedida is not None:
            escolhido = next((c for c in historico if str(c.get("id")) == str(pedida)), None)
            if escolhido is None:
                self._responde_erro(404, "Captura nao encontrada para este agente.")
                return
        data = controller.decrypt(controller.db.get_snapshot_details(escolhido["id"]))
        if not data:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi "
                                "possivel decifra-la.")
            return
        self._registrar_acesso(controller, agent_uuid, escolhido["id"])     # [C-184]
        host = ""
        for agente in (controller.db.get_agents() or []):
            if str(agente.get("uuid")) == agent_uuid:
                host = str(agente.get("hostname") or "")
                break
        documento = bundle_da_captura(data, host or None, agent_uuid, escolhido.get("id"),
                                      escolhido.get("timestamp") or time.time(), __version__)
        if documento is None:
            self._responde_erro(404, "Esta captura nao traz a lista de achados.")
            return
        host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:64] or "host"
        momento = _momento_utc_do_arquivo(escolhido.get("timestamp"))
        nome = "sys-inspector_%s_%s_stix.json" % (host, momento)
        corpo = _json.dumps(documento, indent=1, sort_keys=True).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % nome)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def _serve_tres_camadas(self, controller, agent_uuid):
        """[C-183] Visao em 3 camadas da captura pedida (ou da mais recente)."""
        from src.exporters.visao_tres_camadas import gerar_visao_tres_camadas
        captura_pedida = (urlparse.parse_qs(urlparse.urlparse(self.path).query)
                          .get("capture") or [None])[0]
        data, _tree, escolhido, _hist = self._dados_da_captura(
            controller, agent_uuid, captura_pedida)
        if data is None:
            self._responde_erro(404, "Agente nao encontrado, ou nenhuma "
                                "captura recebida dele ainda.")
            return
        link = "/agent/%s?capture=%d" % (agent_uuid, int(escolhido.get("id")))
        dados = gerar_visao_tres_camadas(data, __version__,
                                         link_tecnico=link).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_detalhe(self, controller, agent_uuid, pid_texto):
        """Detalhe de um processo de uma captura do agente (F-064)."""
        from src.exporters.html_report import detalhe_de_um_processo
        try:
            pid = int(pid_texto)
            captura = int((urlparse.parse_qs(urlparse.urlparse(self.path).query)
                           .get("capture") or [""])[0])
        except (TypeError, ValueError):
            self._responde_erro(400, "PID ou captura invalidos.")
            return
        # A captura tem de ser deste agente, como na comparacao.
        ids = set(c["id"] for c in controller.db.get_history(
            0, time.time(), agent_filter=agent_uuid))
        if captura not in ids:
            self._responde_erro(404, "Captura nao encontrada para este agente.")
            return
        data = controller.decrypt(controller.db.get_snapshot_details(captura))
        if data:
            self._registrar_acesso(controller, agent_uuid, captura)        # [C-184]
        if not data:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi "
                                "possivel decifra-la.")
            return
        html = detalhe_de_um_processo(data, self._rehydrate_tree(data), pid)
        if html is None:
            self._responde_erro(404, "Processo nao encontrado nesta captura.")
            return
        dados = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _serve_cadencia(self, controller, agent_uuid):
        """
        [F-217, F-225] Janela da cadencia de um agente: o valor em vigor, como
        o agente informou, e o formulario que enfileira a troca. A troca vale
        para este agente ou, marcada a caixa, para todos.
        """
        agente = next((a for a in (controller.db.get_fleet_status() or [])
                       if a.get("uuid") == agent_uuid), None)
        if agente is None:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        atual = agente.get("capture_every")
        ocioso = agente.get("idle_mode")
        ocioso = None if ocioso is None else bool(ocioso)
        valor = "" if atual is None else str(int(atual))

        def _opcao(v, rotulo):
            marcado = ((v == "1" and ocioso is True)
                       or (v == "0" and ocioso is False))
            return "<option value='%s'%s>%s</option>" % (
                v, " selected" if marcado else "", rotulo)

        corpo = (
            "<p style='color:#ccc'>Host <b>%s</b>: %s.</p>"
            "<p style='color:#999;font-size:12px'>%s</p>"
            "<form method='post' action='/cmdcadencia/%s' style='display:grid;"
            "gap:10px;max-width:420px;font-size:13px;color:#ccc'>"
            "<label>%s<br>"
            "<input name='capture_every' type='number' min='0' max='604800' "
            "required value='%s' style='width:160px'></label>"
            "<label>%s<br><select name='idle_mode'>"
            "<option value=''>%s</option>%s%s</select></label>"
            "<label><input type='checkbox' name='todos' value='1'> %s</label>"
            "<button type='submit' class='btn' style='cursor:pointer;"
            "background:transparent;width:max-content'>%s</button>"
            "</form>"
            % (_esc(agente.get("hostname") or agent_uuid),
               _esc(texto_da_cadencia(atual, ocioso)),
               _esc(t("Com o modo ocioso ligado, o agente so conversa com o "
                      "servidor a cada ciclo e faz a captura pesada na cadencia "
                      "abaixo (0 desliga: so por pedido). Com ele desligado, "
                      "captura a cada ciclo e a cadencia nao se aplica. O agente "
                      "valida o pedido, grava daemon.capture_every e "
                      "daemon.idle_mode no proprio config.yaml e rele a "
                      "configuracao; o desfecho aparece no Registro de "
                      "comandos.")),
               agent_uuid, _esc(t("Captura a cada (segundos, 0 ou 60 a 604800)")),
               _esc(valor), _esc(t("Modo ocioso")), _esc(t("manter como esta")),
               _opcao("1", t("ligado")), _opcao("0", t("desligado")),
               _esc(t("aplicar a todos os agentes")), _esc(t("enfileirar"))))
        self._set_headers()
        self.wfile.write(self._pagina(t("Cadencia de captura"), corpo
                                      ).encode("utf-8"))

    def _enfileira_cadencia(self, controller, agent_uuid):
        """Le o formulario, valida e enfileira a troca (um agente ou todos)."""
        from src.utils.cadencia import validar_cadencia
        tamanho = tamanho_do_corpo(self.headers)
        corpo = self.rfile.read(tamanho).decode("utf-8", "replace") if tamanho else ""
        campos = dict((k, v[0]) for k, v in urlparse.parse_qs(corpo).items())
        aviso = "erro"
        try:
            valores = validar_cadencia({"capture_every": campos.get("capture_every"),
                                        "idle_mode": campos.get("idle_mode")})
        except ValueError as exc:
            controller.logger.warning("[CMD] Cadence refused: %s", exc)
            valores = None
            aviso = "cadencia_invalida"
        if valores is not None:
            alvos = [agent_uuid]
            if campos.get("todos") == "1":
                alvos = [str(a.get("uuid")) for a in (controller.db.get_agents() or [])
                         if id_valido(str(a.get("uuid")))]
            postos = 0
            for alvo in alvos:
                try:
                    controller.commands.enqueue(alvo, "cadence", params=valores,
                                                requested_by=self._usuario_do_pedido(controller))
                    postos += 1
                except Exception as exc:
                    controller.logger.error("[CMD] Cadence not queued for %s: %s",
                                            alvo, exc)
            controller.logger.info("[CMD] cadence %s queued for %d of %d agent(s)",
                                   valores, postos, len(alvos))
            aviso = "cadencia" if postos else "recusado"
        self.send_response(302)
        self.send_header("Location", "/?aviso=" + aviso)
        self.end_headers()

    def _ler_formulario(self):
        """Campos do formulario do painel; corpo acima de 64 KB e ignorado (AUD-118)."""
        tamanho = tamanho_do_corpo(self.headers)
        if tamanho and tamanho > 65536:
            return {}
        corpo = self.rfile.read(tamanho).decode("utf-8", "replace") if tamanho else ""
        return dict((k, v[0]) for k, v in urlparse.parse_qs(corpo).items())

    def _serve_ocioso(self, controller, agent_uuid):
        """[C-107 a C-115] Vitais, alarmes, rede, sugestoes e ajustes de um agente."""
        from src.exporters.tela_ocioso import corpo_do_agente_ocioso
        agente = next((a for a in (controller.db.get_fleet_status() or [])
                       if a.get("uuid") == agent_uuid), None)
        if agente is None:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        estado = controller.db.get_idle_state(agent_uuid)
        serie = controller.db.get_heartbeats(agent_uuid, time.time() - 86400)
        global_cfg = ((estado.get("heartbeat") or {}).get("escalada_global") or {})
        corpo = corpo_do_agente_ocioso(agente, estado, serie, global_cfg,
                                       controller.db.get_agent_settings(agent_uuid))
        self._set_headers()
        self.wfile.write(self._pagina(t("Agente ocioso"), corpo, refresh=60
                                      ).encode("utf-8"))

    def _serve_saude(self, controller):
        """
        Tela Saude [UX-037]: cartoes de resumo em palavras, ultimo contato de
        cada host e, recolhidas no rodape, as mesmas metricas do /metrics.
        """
        from src.core.metricas import coletar, _agente_ativo
        metricas = coletar(controller, __version__, epoch_do_last_seen=epoch_do_last_seen)
        corpo = ("<style>%s</style>" % CSS_SAUDE) + cartoes_da_saude(metricas)
        # (b) Ultimo contato por host, com a mesma regra de ativo da tela Hosts.
        linhas = ""
        try:
            agora = time.time()
            frota = sorted(controller.db.get_fleet_status() or [],
                           key=lambda a: str(a.get("hostname") or "").lower())
            for a in frota:
                u = str(a.get("uuid") or "")
                if not id_valido(u):
                    continue
                idade, ativo = _agente_ativo(a, agora, epoch_do_last_seen)
                linhas += ("<tr><td><a href='/agent/%s'>%s</a></td>"
                           "<td><span class='saude-estado %s'>%s</span></td>"
                           "<td>%s</td><td class='saude-mono saude-fraco'>%s UTC</td>"
                           "<td class='saude-fraco' data-sort='%d'>%s</td></tr>"
                           % (_esc(u), _esc(a.get("hostname") or u[:8]),
                              "ok" if ativo else "mudo",
                              _esc(t("agente ativo") if ativo else t("agente mudo")),
                              datetime.datetime.fromtimestamp(agora - idade)
                              .strftime("%Y-%m-%d %H:%M:%S"),
                              datetime.datetime.utcfromtimestamp(agora - idade)
                              .strftime("%Y-%m-%d %H:%M:%S"),
                              int(max(0.0, idade)), _esc(_human_age(max(0.0, idade)))))
        except Exception as exc:
            controller.logger.warning("[SAUDE] lista de hosts indisponivel: %s", exc)
        corpo += ("<h3 class='saude-titulo'>%s</h3><table class='saude-tabela si-ordenavel'>"
                  "<thead><tr><th>%s</th><th>%s</th><th>%s</th><th>UTC</th><th>%s</th></tr>"
                  "</thead><tbody>%s</tbody></table>"
                  % (_esc(t("Ultimo contato por host")), _esc(t("Host")), _esc(t("Estado")),
                     _esc(t("Ultimo contato (hora local)")), _esc(t("Ha quanto tempo")),
                     linhas or "<tr><td colspan='5' class='saude-fraco'>%s</td></tr>"
                     % _esc(t("Nenhum agente registrado."))))
        # (c) Metricas tecnicas, recolhidas.
        tecnicas = ""
        for m in metricas:
            if m.nome.endswith("_start_time_seconds"):
                valor = "%s (%s)" % (_fmt_datahora(m.valor),
                                     _esc(_human_age(time.time() - m.valor)))
            elif m.nome.endswith("_bytes"):
                valor = _esc("%.1f MB" % (m.valor / 1048576.0))
            elif m.nome.endswith("_age_seconds"):
                valor = _esc(_human_age(m.valor))
            else:
                valor = _esc(str(m.valor))
            rot = ", ".join("%s=%s" % (k, v) for k, v in sorted(m.rotulos.items()))
            tecnicas += ("<tr><td class='saude-mono'>%s</td><td class='saude-fraco'>%s</td>"
                         "<td class='saude-num'>%s</td><td class='saude-fraco'>%s</td></tr>"
                         % (_esc(m.nome), _esc(rot), valor, _esc(m.ajuda)))
        corpo += ("<details class='saude-tecnicas'><summary>%s</summary>"
                  "<p class='saude-fraco'>%s</p><table class='saude-tabela si-ordenavel'><thead><tr>"
                  "<th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead>"
                  "<tbody>%s</tbody></table></details>"
                  % (_esc(t("Metricas tecnicas (/metrics)")),
                     _esc(t("As mesmas metricas saem em /metrics, no formato do Prometheus "
                            "(lido tambem pelo OpenTelemetry Collector), com um token da "
                            "tela Conta no cabecalho Authorization: Bearer.")),
                     _esc(t("Metrica")), _esc(t("Rotulos")), _esc(t("Valor")),
                     _esc(t("Descricao")), tecnicas))
        self._set_headers()
        self.wfile.write(self._pagina(t("Saude do servidor"), corpo, refresh=60).encode("utf-8"))

    def _serve_etiquetas(self, controller, agent_uuid):
        """Formulario das etiquetas de um agente (ambiente, criticidade, dono)."""
        from src.core.etiquetas import CRITICIDADES, TAMANHO_MAXIMO
        agente = next((a for a in (controller.db.get_agents() or [])
                       if a.get("uuid") == agent_uuid), None)
        if agente is None:
            self._responde_erro(404, "Agente nao encontrado.")
            return
        atuais = controller.db.get_agent_labels().get(agent_uuid) or {}
        opcoes = "".join("<option value='%s'%s>%s</option>"
                         % (c, " selected" if atuais.get("criticidade") == c else "", c)
                         for c in ("",) + CRITICIDADES)
        campo = ("<label style='display:block;margin:8px 0'>%s<br><input name='%s' "
                 "value='%s' maxlength='%d' pattern='[A-Za-z0-9 ._@-]*' style='width:280px'>"
                 "</label>")
        corpo = ("<h2>%s: %s</h2>"
                 "<form method='post' action='/cmdetiquetas/%s'>%s"
                 "<label style='display:block;margin:8px 0'>%s<br>"
                 "<select name='criticidade'>%s</select></label>%s"
                 "<p style='color:#949494;font-size:12px'>%s</p>"
                 "<button type='submit'>%s</button> <a href='/' style='color:#4ec9b0'>%s</a>"
                 "</form>"
                 % (_esc(t("Etiquetas")), _esc(agente.get("hostname") or agent_uuid),
                    _esc(agent_uuid),
                    campo % (_esc(t("Ambiente")), "ambiente", _esc(atuais.get("ambiente") or ""),
                             TAMANHO_MAXIMO),
                    _esc(t("Criticidade")), opcoes,
                    campo % (_esc(t("Dono")), "dono", _esc(atuais.get("dono") or ""),
                             TAMANHO_MAXIMO),
                    _esc(t("Letras, numeros, espaco e . _ @ -, ate 40 caracteres. "
                           "Campo vazio remove a etiqueta.")),
                    _esc(t("Gravar")), _esc(t("Voltar para Hosts"))))
        self._set_headers()
        self.wfile.write(self._pagina(t("Etiquetas"), corpo).encode("utf-8"))

    def _grava_etiquetas(self, controller, agent_uuid):
        """Grava as etiquetas do formulario e volta para a tela Hosts."""
        from src.core.etiquetas import validar
        etiquetas = validar(self._ler_formulario())
        if not any(a.get("uuid") == agent_uuid for a in (controller.db.get_agents() or [])):
            # [AUD-167] Nao grava etiqueta de agente inexistente.
            self._responde_erro(404, "Agente nao encontrado.")
            return
        ok = controller.db.set_agent_labels(agent_uuid, etiquetas,
                                            quem=self._usuario_do_pedido(controller))
        controller.logger.info("[LABELS] %s -> %s (%s)", agent_uuid, etiquetas, ok)
        self.send_response(302)
        self.send_header("Location", "/?aviso=%s" % ("etiquetas" if ok else "erro"))
        self.end_headers()

    def _grava_escalada(self, controller, agent_uuid, so_sugestoes=False):
        """Grava os ajustes do formulario (ou dispensa as sugestoes) e volta."""
        from src.core.heartbeat import validar_ajustes
        campos = self._ler_formulario()
        aviso = "erro"
        if so_sugestoes:
            if controller.db.clear_suggestions(agent_uuid):
                aviso = "sugestoes"
        else:
            ajustes = validar_ajustes(campos)
            if controller.db.set_agent_settings(agent_uuid, ajustes,
                                                quem=self._usuario_do_pedido(controller)):
                controller.logger.info("[ESCALATION] Ajustes de %s gravados: %s",
                                       agent_uuid, ajustes)
                aviso = "escalada"
        self.send_response(302)
        self.send_header("Location", "/ocioso/%s?aviso=%s" % (agent_uuid, aviso))
        self.end_headers()

    def _aplica_retencao(self, controller):
        """[C-116, C-118] Liga ou desliga o automatico, ou limpa agora."""
        campos = self._ler_formulario()
        tipo, acao = campos.get("tipo"), campos.get("acao")
        quem = self._usuario_do_pedido(controller)
        politica = RetentionPolicy(controller.db.db_path, controller.config)
        aviso = "erro"
        try:
            if acao in ("ligar", "desligar"):
                if politica.definir_automatico(tipo, acao == "ligar", quem=quem):
                    aviso = "retencao"
            elif acao == "limpar":
                dias = campos.get("dias")
                dias = int(dias) if dias not in (None, "") else None
                if dias is None or 1 <= dias <= 36500:
                    resultado = politica.limpar_agora(tipo, dias, quem=quem)
                    controller.logger.warning("[RETENTION] Limpeza manual de %s: %s",
                                              tipo, resultado)
                    if "error" not in resultado:
                        aviso = "retencao"
        except (TypeError, ValueError) as exc:
            controller.logger.warning("[RETENTION] Pedido recusado: %s", exc)
        self.send_response(302)
        self.send_header("Location", "/retencao?aviso=" + aviso)
        self.end_headers()

    def _serve_cenarios(self, controller):
        """
        [F-363] Todas as rodadas de cenario, de todos os hosts: quando, quanto
        durou, em que estado esta e o link para o relatorio da captura dela.
        """
        frota_cen = dict((a.get("uuid"), a) for a in (controller.db.get_fleet_status() or []))
        rodadas = [c for c in (controller.commands.list_for(None, limit=200)
                               or []) if c.get("command") == "chaos"]
        # Historico lido UMA vez por agente, desde a rodada mais antiga dele;
        # era uma consulta por linha (AUD-060).
        capturas_por_agente = {}
        for ag in set(c.get("agent_uuid") for c in rodadas):
            entregas = [float(c["delivered_at"]) for c in rodadas
                        if c.get("agent_uuid") == ag and c.get("delivered_at")]
            capturas_por_agente[ag] = (controller.db.get_history(
                min(entregas) - 5, time.time(), agent_filter=ag)
                if entregas else [])
        # Entrega da rodada SEGUINTE do mesmo agente, que limita a captura de
        # cada rodada (a lista vem da mais recente para a mais antiga).
        seguinte = {}
        ultima_por_agente = {}
        for c in rodadas:
            ag = c.get("agent_uuid")
            seguinte[c.get("id")] = ultima_por_agente.get(ag)
            if c.get("delivered_at"):
                ultima_por_agente[ag] = c["delivered_at"]
        linhas = ""
        for c in rodadas:
            est = estado_da_rodada(c)
            captura = captura_da_rodada(
                c, capturas_por_agente.get(c.get("agent_uuid")),
                ate=seguinte.get(c.get("id")))
            linhas += (
                "<tr class='item'>%s%s<td>%s</td><td>%s</td></tr>"
                % (_celulas_do_agente(frota_cen.get(c.get("agent_uuid")), c.get("agent_uuid")),
                   _celulas_da_data(c.get("created_at")),
                   _esc(est["estado"]),
                   render_faixa(est, c.get("agent_uuid"), captura,
                                compacta=True)))
        if not linhas:
            linhas = ("<tr><td colspan='7' style='color:#a0a0a0;padding:20px'>"
                      "Nenhuma rodada de cenario registrada.</td></tr>")
        corpo = ("<p style='color:#999;font-size:12px'>Cada linha e uma rodada do "
                 "gerador de cenarios de teste, usada para provar que as deteccoes "
                 "funcionam: o cenario sobe no agente, a captura e feita com ele de pe, e o "
                 "relatorio dessa captura traz a afericao (o que foi gerado contra o que foi "
                 "detectado).</p>"
                 # [F-070] A matriz junta todas as rodadas: o que o cenario
                 # exercita contra o que a ferramenta detecta.
                 "<p style='font-size:12px'><a class='btn' href='/cobertura'>"
                 "Cobertura ATT&amp;CK: cenario x deteccao</a></p>"
                 + legenda_das_cores() +
                 "<table class='si-ordenavel'><thead><tr>"
                 "<th>Host</th><th>IP</th><th>ID</th>"
                 "<th>Pedido (Local)</th><th>Pedido (UTC)</th>"
                 "<th>Estado</th><th>Rodada</th></tr></thead><tbody>%s"
                 "</tbody></table>" % linhas)
        self._set_headers()
        # Recarrega a cada 15 s: o estado da rodada (montando, ativo,
        # encerrado) muda sem o operador fazer nada.
        self.wfile.write(self._pagina("Cenarios de teste", corpo,
                                      refresh=15).encode("utf-8"))

    def _serve_diff(self, controller):
        """Mostra o que mudou entre duas capturas do mesmo agente."""
        caminho, _, consulta = self.path.partition("?")
        agent_uuid = caminho.strip("/").split("/")[-1]
        if not id_valido(agent_uuid):
            self._recusa_id(agent_uuid)
            return
        args = urlparse.parse_qs(consulta or "")

        try:
            id_a = int(args.get("a", [""])[0])
            id_b = int(args.get("b", [""])[0])
        except (ValueError, IndexError):
            self._responde_erro(400, "Informe as duas capturas a comparar.")
            return

        # Momento de cada captura: comparar "#467 com #469" nao diz nada sobre
        # o intervalo, e o intervalo e o que da sentido a diferenca.
        momentos = dict((c["id"], c["timestamp"]) for c in
                        controller.db.get_history(0, time.time(),
                                                  agent_filter=agent_uuid))
        # As duas capturas tem de ser do agente da URL. Ate 2026-11-20 a
        # comparacao abria qualquer par de ids, inclusive de outro host, sob o
        # nome do agente que estava no caminho.
        if id_a not in momentos or id_b not in momentos:
            self._responde_erro(404, "Captura nao encontrada para este agente.")
            return

        antes = controller.decrypt(controller.db.get_snapshot_details(id_a))
        depois = controller.decrypt(controller.db.get_snapshot_details(id_b))
        for ident, dados in ((id_a, antes), (id_b, depois)):               # [C-184]
            if dados:
                self._registrar_acesso(controller, agent_uuid, ident)
        if not antes or not depois:
            self._responde_erro(404, "Captura nao encontrada, ou nao foi possivel decifra-la.")
            return
        ts_a = momentos.get(id_a)
        ts_b = momentos.get(id_b)

        resultado = diff_snapshots(antes, depois)
        resumo = resultado["summary"]

        # Linha de comando do pai, para responder "nasceu de onde". Um processo
        # novo importa menos por si do que por quem o criou: um shell nascido de
        # um servidor web nao e o mesmo que um shell nascido de um login.
        def _mapa_pais(payload):
            return dict((pr.get("pid"), pr.get("cmd") or "")
                        for pr in ((payload or {}).get("processes") or {}).values()
                        if isinstance(pr, dict))

        pais_depois = _mapa_pais(depois)
        pais_antes = _mapa_pais(antes)

        def _linha_proc(p, cor, pais=None):
            """
            Uma linha de processo com o que basta para julgar sem abrir o laudo.

            A primeira versao mostrava so o PID. Um numero sozinho nao diz nada:
            o analista precisava voltar ao relatorio completo para descobrir de
            que processo se tratava, e uma lista desses numeros nao e analise.
            Agora cada linha responde tres perguntas de imediato: o que e, se
            merece atencao e de onde veio.
            """
            selos = ""
            for nome_r, icone, explicacao in classify(p):
                selos += ("<span title='%s' style='margin-right:5px;"
                          "font-size:13px'>%s</span>" % (explicacao, icone))

            pai = (pais or {}).get(p.get("ppid"))
            origem = ""
            if pai:
                origem = ("<div style='color:#6a9955;font-size:11px'>"
                          "&#8627; criado por [%s] <code>%s</code></div>"
                          % (p.get("ppid"), _esc(pai[:110])))
            elif p.get("ppid"):
                origem = ("<div style='color:#e070b0;font-size:11px'>"
                          "&#8627; pai [%s] nao esta nesta captura: a origem se "
                          "perdeu</div>" % p.get("ppid"))

            conexoes = ""
            for c in (p.get("connections") or []):
                conexoes += ("<div style='color:#4ec9b0;font-size:11px'>"
                             "&#127760; %s</div>" % _esc(c))

            motivos = origem + conexoes
            for r in (p.get("reasons") or []):
                motivos += ("<div style='color:#e070b0; font-size:11px'>&bull; %s</div>"
                            % _esc(r))
            for campo, val in (p.get("changes") or {}).items():
                motivos += ("<div style='color:#7fb3d5;font-size:11px'>%s: "
                            "<code>%s</code> &rarr; <code>%s</code></div>"
                            % (_esc(campo), _esc(val["antes"]), _esc(val["depois"])))

            selo = _selo_risco(p.get("alert_score"))

            return ("<tr class='item'>"
                    "<td style='color:%s;font-weight:bold;width:70px'>%s</td>"
                    "<td style='width:110px'>%s</td>"
                    "<td style='color:#949494;width:80px'>%s</td>"
                    "<td style='color:#949494;width:70px'>%s</td>"
                    "<td><code>%s</code>%s</td>"
                    "<td style='width:150px;text-align:right'>%s</td></tr>"
                    % (cor, p.get("pid"), selos,
                       _esc(p.get("user") or "nao registrado"),
                       _esc(p.get("duration") or "nao registrado"),
                       _esc(p.get("cmd") or "(sem linha de comando)"),
                       motivos, selo))

        # [UX-009] Cabecalho de cada tabela da comparacao.
        cab_proc = ("<thead><tr><th>PID</th><th>Sinais</th><th>Usuario</th>"
                    "<th>Duracao</th><th>Comando e origem</th>"
                    "<th style='text-align:right'>Risco</th></tr></thead>")
        cab_achado = ("<thead><tr><th>Severidade</th><th>Fonte</th>"
                      "<th>Achado</th></tr></thead>")

        def _secao(titulo, explicacao, itens, cor, render, pais=None):
            """
            Uma secao SEMPRE aparece, mesmo vazia.

            Omitir a secao sem itens deixava o analista sem saber se nada
            desapareceu ou se a tela nao trata desaparecimento. Numa ferramenta
            forense, "verifiquei e nao ha" e uma resposta diferente de silencio.
            """
            if itens:
                criticos = summarize_risk(itens)
                aviso = ("<p style='color:#ff4d4d;font-size:12px;margin:0 0 8px'>"
                         "&#128308; %d com risco alto.</p>" % criticos
                         ) if criticos else ""
                cab = cab_proc if render is _linha_proc else cab_achado
                corpo = aviso + ("<table>" + cab + "<tbody>%s</tbody></table>") % "".join(
                    render(i, cor, pais) if pais is not None else render(i, cor)
                    for i in itens[:300])
                if len(itens) > 300:
                    corpo += ("<p style='color:#949494;font-size:11px'>Exibindo 300 "
                              "de %d.</p>" % len(itens))
            else:
                corpo = ("<p style='color:#949494;font-size:12px;padding:6px 10px'>"
                         "Nenhum.</p>")
            return ("<h3 style='font-weight:300;color:%s;margin-bottom:2px'>%s "
                    "<span style='color:#949494'>(%d)</span></h3>"
                    "<p style='color:#a0a0a0;font-size:11px;margin:0 0 8px'>%s</p>%s"
                    % (cor, titulo, len(itens), explicacao, corpo))

        def _linha_finding(f, cor):
            return ("<tr class='item'><td style='color:%s;width:110px'>%s</td>"
                    "<td style='width:90px;color:#949494'>%s</td><td>%s</td></tr>"
                    % (cor, _esc(f.get("severity") or ""),
                       _esc(f.get("source") or ""),
                       _esc(f.get("title") or f.get("description") or "")))

        def _bloco(rotulo, valor, cor):
            return ("<div style='background:#252526;border-left:3px solid %s;"
                    "padding:10px 16px;min-width:120px'>"
                    "<div style='font-size:22px;color:%s'>%s</div>"
                    "<div style='color:#a0a0a0;font-size:10px;text-transform:uppercase'>"
                    "%s</div></div>" % (cor, cor, valor, rotulo))

        lista_cap = controller.db.get_history(0, time.time(),
                                              agent_filter=agent_uuid)[:100]
        cabecalho = seletor_de_comparacao(agent_uuid, lista_cap, id_a, id_b) + (
            "<p style='color:#a0a0a0;font-size:12px'>Captura #%s (%s) &rarr; #%s (%s)"
            "<br>%d processos antes, %d depois</p>"
            "<div style='display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 26px'>"
            "%s%s%s%s%s</div>"
            % (id_a, _fmt_ts(ts_a), id_b, _fmt_ts(ts_b),
               resumo["total_before"], resumo["total_after"],
               _bloco("achados novos", resumo["findings_new"], "#ff4d4d"),
               _bloco("apareceram", resumo["appeared"], "#ffd166"),
               _bloco("alterados", resumo["changed"], "#7fb3d5"),
               _bloco("sumiram", resumo["disappeared"], "#888"),
               _bloco("achados que sumiram", resumo["findings_gone"], "#666")))

        corpo = (cabecalho
                 + _secao("Achados novos",
                          "Apareceram na captura mais recente e nao existiam antes.",
                          resultado["findings"]["new"], "#ff4d4d", _linha_finding)
                 + _secao("Processos que apareceram",
                          "Nao existiam na captura anterior. Um processo novo com "
                          "risco alto e o ponto de partida usual da investigacao.",
                          resultado["processes"]["appeared"], "#ffd166",
                          _linha_proc, pais_depois)
                 + _secao("Processos alterados",
                          "Continuaram vivos, mas algo mudo neles: executavel, "
                          "dono, processo pai ou linha de comando. Uso de CPU e "
                          "memoria sao ignorados de proposito, porque oscilam a "
                          "cada ciclo e afogariam o que importa.",
                          resultado["processes"]["changed"], "#7fb3d5",
                          _linha_proc, pais_depois)
                 + _secao("Processos que sumiram",
                          "Existiam antes e nao existem mais. Importa tanto quanto "
                          "o que surgiu: pode ser o artefato que se apagou depois "
                          "de agir.",
                          resultado["processes"]["disappeared"], "#888",
                          _linha_proc, pais_antes)
                 + _secao("Achados que deixaram de aparecer",
                          "Sumir nao significa resolvido: o artefato pode ter sido "
                          "removido para encobrir rastro. O fato e relatado; a "
                          "conclusao cabe ao analista.",
                          resultado["findings"]["gone"], "#666", _linha_finding))

        self._set_headers()
        self.wfile.write(self._pagina("Comparacao de capturas", corpo,
                                      voltar="/history/%s" % agent_uuid
                                      ).encode("utf-8"))

    # Icone, cor e NOME de cada tipo de evento. Uma linha do tempo densa se le
    # por forma antes de se ler por texto; sem distincao visual ela vira
    # paragrafo. O nome existe para o filtro: um botao com so um icone obriga a
    # adivinhar o que ele filtra.
    ICONE_EVENTO = {
        "process.start": ("&#9679;", "#7fb3d5", "processo iniciou"),
        # circulo, nao "play": o triangulo sugeria botao clicavel e nao ha acao
        "process.end": ("&#9675;", "#666", "processo terminou"),
        "network.connect": ("&#127760;", "#4ec9b0", "conexao de rede"),
        "file.write": ("&#128221;", "#ffd166", "arquivo gravado"),
        "file.delete": ("&#128465;", "#ff8c42", "arquivo apagado"),
        "persistence.created": ("&#128204;", "#ffd166", "persistencia"),
        "finding.raised": ("&#9888;", "#ff4d4d", "achado"),
        "capture.taken": ("&#128248;", "#555", "captura"),
        "auth.session": ("&#128273;", "#c586c0", "sessao/autenticacao"),
        "command.executed": ("&#9881;", "#c586c0", "comando executado"),
        "kernel.observed": ("&#128065;", "#9cdcfe", "visto pelas sondas fora da janela"),
        "host.signal": ("&#128147;", "#ff9f43", "sinal do agente ocioso"),
        "log.journald": ("&#128196;", "#b5cea8", "registro do journald"),
        "log.auditd": ("&#128737;", "#d7ba7d", "registro do auditd"),
    }

    def _serve_timeline(self, controller):
        """
        Tudo que aconteceu, em ordem, atravessando a lista de hosts.

        E o artefato central de uma pericia distribuida, e o unico que responde
        a pergunta que decide um laudo: o que veio ANTES. Cada captura, por mais
        completa, e um retrato; ordem nao e propriedade de retrato.

        A ordenacao usa o instante corrigido pelo desvio de relogio de cada
        host. Sem isso a sequencia entre maquinas sai plausivel e errada, que e
        pior que nao ter sequencia, porque parece resposta.
        """
        _, _, consulta = self.path.partition("?")
        args = urlparse.parse_qs(consulta or "")
        agente = (args.get("agent") or [None])[0]
        # A janela e de TEMPO, nao de contagem. Uma linha do tempo forense
        # responde "o que aconteceu neste intervalo", e limitar por quantidade
        # faz a janela encolher justamente quando ha mais atividade: com quatro
        # agentes, 300 eventos cobriam pouco mais de um minuto, de modo que um
        # cenario executado treze minutos antes ficava de fora e parecia nao ter
        # sido capturado.
        minutos = inteiro_da_consulta(args, "min", 60, 1, 60 * 24 * 366)
        limite = inteiro_da_consulta(args, "limit", 1500, 1, 20000)
        desde = time.time() - (minutos * 60)
        # Tipos escolhidos pelo analista. Lista vazia significa "todos", e nao
        # "nenhum": a tela abre mostrando tudo.
        tipos = [t for t in (args.get("type") or []) if t]
        # [UX-036] Filtros da barra fixa (severidade e busca) e pagina.
        sev_filtro = (args.get("sev") or [""])[0]
        if sev_filtro not in ("Critical", "High", "Medium", "Low", "Info"):
            sev_filtro = ""
        busca = (args.get("q") or [""])[0].strip()[:120]
        pagina = inteiro_da_consulta(args, "pag", 1, 1, 100000)

        # [F-258] Sem recorte escolhido (janela, tipo, dia ou captura), a tela
        # abre no calendario de achados. Os botoes de janela continuam levando
        # a lista, porque mandam ?min=.
        dia_txt = (args.get("dia") or [""])[0]
        captura_txt = (args.get("capture") or [""])[0]
        if not (dia_txt or captura_txt or "min" in args or tipos):
            self._serve_calendario_achados(controller, args)
            return
        if agente and not id_valido(agente):
            self._recusa_id(agente)
            return
        fim_janela = None
        captura_id = None
        recorte = "na janela de %d minuto(s)" % minutos
        voltar_cal = ""
        faixa_horas = ""
        hora_txt = (args.get("hora") or [""])[0]
        hora_ev = (int(hora_txt) if hora_txt.isdigit() and int(hora_txt) < 24
                   else None)
        m = self._RE_DIA.match(dia_txt)
        if m:
            try:
                dia_ev = datetime.date(int(m.group(1)), int(m.group(2)),
                                       int(m.group(3)))
                inicio_dia = datetime.datetime.combine(
                    dia_ev, datetime.time.min).timestamp()
                desde, fim_janela = inicio_dia, inicio_dia + 86400 - 0.001
                recorte = "no dia %s" % dia_ev.strftime("%d/%m/%Y")
                # [F-258] Faixa de 24 horas, a mesma do calendario de capturas,
                # pedida em 2026-10-10. Usa o dia INTEIRO, mesmo
                # com uma hora escolhida, para a faixa nao mudar ao clicar.
                eventos_dia = controller.events.daily_rows(
                    inicio_dia, inicio_dia + 86400 - 0.001,
                    agent_uuid=agente)

                def _link_hora(h):
                    p = [("dia", dia_txt)]
                    if h is not None:
                        p.append(("hora", h))
                    if agente:
                        p.append(("agent", agente))
                    for tipo in tipos:
                        p.append(("type", tipo))
                    return "/timeline?" + urlparse.urlencode(p)
                faixa_horas = calendario.render_horas_achados(
                    eventos_dia, _link_hora, hora_ev)
                if hora_ev is not None:
                    desde = inicio_dia + hora_ev * 3600
                    fim_janela = desde + 3600 - 0.001
                    recorte = "no dia %s, das %02dh" % (
                        dia_ev.strftime("%d/%m/%Y"), hora_ev)
            except ValueError:
                pass
        if captura_txt.isdigit():
            captura_id = int(captura_txt)
            desde = None
            recorte = "na captura #%d" % captura_id
        if dia_txt or captura_txt:
            base_cal = {"agent": agente} if agente else {}
            voltar_cal = ("<p><a class='btn' href='/timeline%s'>&larr; "
                          "calendario de achados</a></p>"
                          % (("?" + urlparse.urlencode(base_cal))
                             if base_cal else ""))

        eventos = controller.events.timeline(inicio=desde, fim=fim_janela,
                                             agent_uuid=agente, limit=limite,
                                             capture_id=captura_id)
        stats = controller.events.stats()

        # Contagem por tipo ANTES de filtrar, para o botao de cada tipo mostrar
        # quantos eventos ele traria de volta. Filtrar e escolher o que olhar; a
        # tela nao pode esconder que o resto existe.
        na_janela = {}
        for ev in eventos:
            na_janela[ev["type"]] = na_janela.get(ev["type"], 0) + 1
        total_janela = len(eventos)

        # A correlacao roda sobre a janela INTEIRA, nunca sobre o recorte visivel.
        # Ela existe para juntar sinais de tipos diferentes; alimenta-la com o
        # filtro de tela faria as conclusoes aparecerem e sumirem conforme o
        # analista escolhe o que olhar, e uma conclusao que depende do filtro nao
        # e conclusao.
        conclusoes = correlate(eventos)

        if tipos:
            eventos = [ev for ev in eventos if ev["type"] in tipos]
        if sev_filtro:
            eventos = [ev for ev in eventos if (ev.get("severity") or "") == sev_filtro]
        if busca:
            b = busca.lower()
            eventos = [ev for ev in eventos
                       if b in (ev.get("subject") or "").lower()
                       or b in json.dumps(ev.get("detail") or {}, default=str).lower()]
        # [UX-036] Ultima captura de cada host na janela: destino dos cartoes
        # da leitura da sequencia.
        ultima_captura = {}
        for ev in eventos:
            if ev.get("capture_id") and ev.get("agent_uuid"):
                atual = ultima_captura.get(ev["agent_uuid"])
                if atual is None or ev["corrected_ts"] >= atual[0]:
                    ultima_captura[ev["agent_uuid"]] = (ev["corrected_ts"], ev["capture_id"])

        nomes = {}
        relogio_nao_medido = set()
        for a in (controller.db.get_fleet_status() or []):
            nomes[a.get("uuid")] = a.get("hostname") or (a.get("uuid") or "")[:8]
            if not a.get("clock_measured"):
                relogio_nao_medido.add(a.get("uuid"))

        topo = ""
        # [C-093] Host com relogio nao medido na janela: a ordem entre hosts
        # pode estar errada, e a tela diz em quais.
        sem_relogio = sorted(set(nomes.get(ev.get("agent_uuid"), (ev.get("agent_uuid") or "")[:8])
                                 for ev in eventos if ev.get("agent_uuid") in relogio_nao_medido))
        if sem_relogio:
            topo += ("<p class='aviso-relogio' style='color:#ffd166;font-size:12px'>%s %s</p>"
                     % (_esc(t("Relogio nao medido (sem chrony) em:")),
                        _esc(", ".join(sem_relogio) + ". " + t(
                            "A ordem entre eventos de hosts diferentes pode estar "
                            "errada por esse desvio."))))
        if conclusoes:
            itens = ""
            # [F-260] A mesma conclusao, repetida a cada captura, vira um cartao
            # com a contagem: oito cartoes iguais sao um fato visto oito vezes.
            for c, vezes in agrupar_conclusoes(conclusoes)[:10]:
                # A conclusao carrega severidade e tecnica; exibi-las aqui evita
                # que o analista precise abrir o laudo so para saber o peso e a
                # que tecnica a leitura corresponde.
                selos = ""
                if vezes > 1:
                    selos += ("<span style='color:#ffd166;font-size:11px;"
                              "margin-right:8px' title='A mesma leitura "
                              "apareceu %d vezes nesta janela'>visto %d vezes"
                              "</span>" % (vezes, vezes))
                selos += ("<span style='background:%s;color:#000;"
                          "border-radius:3px;padding:1px 7px;font-size:10px;"
                          "font-weight:bold;margin-right:6px'>%s</span>"
                          % (risk.CORES.get(c.severity, "#888"), _esc(c.severity)))
                selos += _selo_attck(c.technique)
                # [UX-036] Hosts da conclusao, cada um levando a linha do tempo
                # dele e a captura mais recente dele nesta janela.
                hosts_c = hosts_da_conclusao(c)
                links_h = []
                for h_uuid in hosts_c:
                    nome_h = nomes.get(h_uuid, h_uuid[:8])
                    cap = (ultima_captura.get(h_uuid) or (0, None))[1]
                    links_h.append(
                        "<a href='/timeline?agent=%s&amp;min=%d' style='color:#4ec9b0'>%s</a>%s"
                        % (_esc(h_uuid), minutos, _esc(nome_h),
                           (" <a href='/agent/%s?capture=%s' title='Abrir a captura #%s "
                            "deste host' style='color:#9cdcfe;font-size:11px'>&#128269; "
                            "#%s</a>" % (_esc(h_uuid), _esc(cap), _esc(cap), _esc(cap)))
                           if cap else ""))
                destino_c = ""
                if len(hosts_c) == 1:
                    cap = (ultima_captura.get(hosts_c[0]) or (0, None))[1]
                    destino_c = ("/agent/%s?capture=%s" % (hosts_c[0], cap) if cap
                                 else "/timeline?agent=%s&min=%d" % (hosts_c[0], minutos))
                itens += ("<div class='cartao-leitura'%s style='background:#2a1a1a;"
                          "border-left:3px solid #ff4d4d;padding:10px 14px;margin-bottom:8px'>"
                          "<div style='float:right'>%s</div>"
                          "<b style='color:#ff4d4d'>%s</b>"
                          "<div style='font-size:11px;margin-top:3px;color:#a0a0a0'>%s %s</div>"
                          "<div style='color:#bbb;font-size:12px;margin-top:4px'>%s</div>"
                          "<div style='color:#6a9955;font-size:11px;margin-top:6px'>"
                          "&#8627; %s</div></div>"
                          % ((" data-href='%s' title='Abrir a captura deste achado'"
                              % _esc(destino_c)) if destino_c else "",
                             selos, _esc(c.title), _esc(t("Host(s):")),
                             ", ".join(links_h) or _esc(t("nao identificado")),
                             _esc(c.description), _esc(c.recommendation)))
            topo += ("<h3 style='font-weight:300;color:#ff4d4d;margin-bottom:2px'>"
                     "Leitura da sequencia</h3>"
                     "<p style='color:#a0a0a0;font-size:11px;margin:0 0 10px'>"
                     "Sinais que isolados nao justificariam acao e que, juntos, "
                     "descrevem uma so coisa. Nenhuma destas afirmacoes conclui "
                     "comprometimento: dizem o que foi observado e o que "
                     "verificar.</p>%s<hr style='border:none;border-top:1px "
                     "solid #2a2a2a;margin:22px 0'>" % itens)

        linhas = ""
        anterior = None
        # [F-266] O mesmo evento repetido a cada captura vira uma linha so,
        # na primeira ocorrencia, com "visto N vezes" abrivel.
        grupos_ev = agrupar_eventos(eventos)
        total_linhas = len(grupos_ev)
        paginas = max(1, (total_linhas + POR_PAGINA_TIMELINE - 1) // POR_PAGINA_TIMELINE)
        pagina = min(pagina, paginas)
        grupos_ev = grupos_ev[(pagina - 1) * POR_PAGINA_TIMELINE:pagina * POR_PAGINA_TIMELINE]
        for grupo in grupos_ev:
            ev = grupo[0]
            icone, cor, nome_tipo = self.ICONE_EVENTO.get(
                ev["type"], ("&#8226;", "#888", ev["type"]))
            # Data e hora completas, local e UTC, como no restante da ferramenta:
            # so "14:01:17" nao diz o dia e nao cruza com log de outro sistema,
            # que quase sempre esta em UTC.
            momento = _fmt_datahora(ev["corrected_ts"])
            # [C-157] O segundo tempo do fato: quando a ferramenta o observou,
            # dito so quando difere do instante em que ocorreu.
            try:
                observado = float(ev.get("observed_at") or 0)
            except (TypeError, ValueError):
                observado = 0
            if observado and abs(observado - float(ev.get("ts") or 0)) > 60:
                # [AUD-138] Mesmo desvio de relogio do host aplicado ao fato.
                try:
                    observado -= float(ev.get("clock_offset") or 0)
                except (TypeError, ValueError):
                    pass
                momento += ("<div style='color:#949494;font-size:10px'>%s %s</div>"
                            % (_esc(t("observado em")), _so_texto(_fmt_datahora(observado))))

            # Intervalo desde o evento anterior: e o que transforma uma lista em
            # sequencia legivel. "4s depois" diz mais que dois horarios.
            delta = ""
            if anterior is not None:
                d = int(ev["corrected_ts"] - anterior)
                if d:
                    delta = ("<span style='color:#949494;font-size:10px'>"
                             "+%ds</span>" % d)
            anterior = ev["corrected_ts"]

            # Marca de relogio SO quando o desvio e significativo (>= 1s). Agora
            # que o desvio e MEDIDO, quase todo host sincronizado tem alguns
            # microssegundos, e mostrar o icone em todo evento viraria ruido. O
            # que importa e o desvio que muda a ORDEM entre hosts, e esse e da
            # ordem de segundos (12s medidos no lab quando um host dessincronizou).
            desvio = ""
            off = float(ev.get("clock_offset") or 0.0)
            if abs(off) >= 1.0:
                desvio = ("<span title='Relogio deste host desviava %.1fs; o "
                          "horario exibido JA esta corrigido por esse desvio' "
                          "style='color:#c586c0;font-size:10px'>&#9201; %+.0fs"
                          "</span>" % (off, off))

            # RISCO do evento, que faltava por completo.
            #
            # Sem ele a linha do tempo dizia o que aconteceu e em que ordem, mas
            # nao dizia o que PESA: as vinte linhas de um processo banal e a do
            # binario apagado tinham exatamente a mesma aparencia, e o analista
            # precisava abrir a captura para descobrir qual era qual.
            detalhe = ev.get("detail") or {}
            if ev["type"] == "finding.raised":
                sev = ev.get("severity") or ""
                risco = (("<span style='background:%s;color:#000;"
                          "border-radius:3px;padding:1px 7px;font-size:10px;"
                          "font-weight:bold'>%s</span>")
                         % (risk.CORES.get(sev, "#888"), _esc(sev))) if sev else ""
            else:
                risco = _selo_risco(detalhe.get("score"))

            # QUEM executou e A PARTIR DE ONDE, sob a linha de comando. A
            # sequencia so vira reconstituicao quando cada passo diz de quem
            # partiu; ate aqui a coluna trazia a linha de comando sozinha, que
            # nao distingue um processo de root de um de usuario comum.
            contexto = ""
            if detalhe.get("user") or detalhe.get("pid"):
                partes = []
                if detalhe.get("user"):
                    partes.append("usuario <b>%s</b>" % _esc(detalhe["user"]))
                if detalhe.get("pid"):
                    partes.append("PID %s" % _esc(detalhe["pid"]))
                if detalhe.get("ppid"):
                    partes.append("filho de %s" % _esc(detalhe["ppid"]))
                contexto = ("<div style='color:#6a9955;font-size:10px'>%s</div>"
                            % " &middot; ".join(partes))
            if detalhe.get("signals"):
                contexto += ("<div style='color:#e070b0;font-size:10px'>&bull; %s"
                             "</div>" % _esc(detalhe["signals"]))
            if detalhe.get("target"):
                contexto += ("<div style='color:#949494;font-size:10px'>"
                             "&#8627; <code>%s</code></div>"
                             % _esc(str(detalhe["target"])[:160]))

            # PIVO PARA A ARVORE. Um evento aponta um processo; a arvore mostra
            # de onde ele veio. O link abre a captura DE ONDE este evento saiu
            # (capture_id), e nao a mais recente: um processo efemero ja nao
            # existe na captura atual, e apontar a atual faria o pivo cair em
            # "nao esta nesta captura" quase sempre.
            pivo = ""
            if detalhe.get("pid") and ev.get("agent_uuid"):
                cap = ev.get("capture_id")
                # [SEC-002] uuid e pid vem da captura do agente: escapados.
                destino = ("/agent/%s%s#pid=%s"
                           % (_esc(ev["agent_uuid"]),
                              ("?capture=%s" % _esc(cap)) if cap else "",
                              _esc(detalhe["pid"])))
                pivo = ("<a href='%s' title='Abrir este processo na arvore da "
                        "captura de onde este evento saiu. Se ainda assim ele "
                        "nao aparecer, a propria tela avisa.' "
                        "style='color:#4ec9b0;text-decoration:none;"
                        "font-size:13px'>&#8631;</a>" % destino)

            attck = _selo_attck(detalhe.get("technique"))
            contexto += calendario.render_repeticao(
                grupo, lambda e: ("/agent/%s?capture=%s"
                                  % (e["agent_uuid"], e["capture_id"])
                                  if e.get("capture_id") else None))

            destino_linha = ("/agent/%s?capture=%s" % (ev["agent_uuid"], ev["capture_id"])
                             if ev.get("capture_id") and ev.get("agent_uuid") else "")
            linhas += ("<tr class='item'%%s>"
                       "<td style='width:90px;color:#949494'>%s %s</td>"
                       "<td style='width:30px;color:%s' title='%s'>%s</td>"
                       "<td style='width:130px;color:#4ec9b0;font-size:11px'>%s</td>"
                       "<td><code>%s</code>%s</td>"
                       "<td style='width:110px'>%s</td>"
                       "<td style='width:150px'>%s</td>"
                       "<td style='width:60px;text-align:right'>%s %s</td></tr>"
                       % (momento, delta, cor, _esc(nome_tipo), icone,
                          _esc(nomes.get(ev["agent_uuid"], ev["agent_uuid"][:8])),
                          _esc((ev.get("subject") or "")[:150]), contexto,
                          attck, risco, pivo, desvio))
            if destino_linha:
                linhas = linhas.replace(
                    "<tr class='item'%s>", "<tr class='item linha-clicavel' data-href='%s' "
                    "title='Abrir a captura de onde este evento saiu'>"
                    % _esc(destino_linha), 1)
            else:
                linhas = linhas.replace("<tr class='item'%s>", "<tr class='item'>", 1)

        if not linhas:
            if tipos or agente:
                linhas = ("<tr><td colspan='7' style='color:#949494;padding:30px;"
                          "text-align:center'>Nenhum evento com os filtros "
                          "ativos. Ha %d evento(s) nesta janela sem filtro "
                          "algum.</td></tr>" % total_janela)
            else:
                linhas = ("<tr><td colspan='7' style='color:#949494;padding:30px;"
                          "text-align:center'>Nenhum evento nesta janela. A "
                          "linha do tempo e derivada das capturas conforme elas "
                          "chegam.</td></tr>")

        # ----------------------------------------------------------------------
        # FILTROS
        #
        # Todo filtro precisa ter volta. Os botoes anteriores so acrescentavam
        # criterio a URL: escolher um agente ou uma janela deixava o analista
        # dentro de um recorte sem nada na tela que o desfizesse, e a unica saida
        # era editar o endereco a mao. Um filtro sem retorno se confunde com
        # ausencia de dado, que numa ferramenta forense e a leitura mais cara de
        # todas.
        # ----------------------------------------------------------------------
        def _url(min_=None, agent=None, types=None):
            # [F-258] Dentro do recorte de um dia ou de uma captura, os filtros
            # de tipo MANTEM o recorte. Ate 2026-10-10 todo link desta tela
            # montava "?min=", e um clique num tipo dentro do dia de um host
            # saia do dia e caia na ultima hora. So os botoes de janela, que
            # passam min_ explicitamente, trocam o dia pela janela recente.
            if min_ is None and captura_txt.isdigit():
                params = [("capture", captura_txt)]
            elif min_ is None and dia_txt:
                params = [("dia", dia_txt)]
                if hora_ev is not None:
                    params.append(("hora", hora_ev))
            else:
                params = [("min", min_ if min_ is not None else minutos)]
            if agent:
                params.append(("agent", agent))
            for tipo in (types or []):
                params.append(("type", tipo))
            if sev_filtro:
                params.append(("sev", sev_filtro))
            if busca:
                params.append(("q", busca))
            return "/timeline?" + urlparse.urlencode(params)

        # [UX-036] Barra fixa: host, severidade e busca, mantendo o recorte.
        ocultos = ""
        if captura_txt.isdigit():
            ocultos += "<input type='hidden' name='capture' value='%s'>" % _esc(captura_txt)
        elif dia_txt:
            ocultos += "<input type='hidden' name='dia' value='%s'>" % _esc(dia_txt)
            if hora_ev is not None:
                ocultos += "<input type='hidden' name='hora' value='%d'>" % hora_ev
        else:
            ocultos += "<input type='hidden' name='min' value='%d'>" % minutos
        ocultos += "".join("<input type='hidden' name='type' value='%s'>" % _esc(tp)
                           for tp in tipos)
        opcoes_host = "<option value=''>%s</option>" % _esc(t("todos os hosts"))
        opcoes_host += "".join("<option value='%s'%s>%s</option>"
                               % (_esc(u), " selected" if u == agente else "", _esc(n))
                               for u, n in sorted(nomes.items(), key=lambda kv: kv[1].lower()))
        opcoes_sev = "<option value=''>%s</option>" % _esc(t("todas"))
        opcoes_sev += "".join("<option value='%s'%s>%s</option>"
                              % (s, " selected" if s == sev_filtro else "",
                                 _esc(t(NOME_DA_SEVERIDADE.get(s, s))))
                              for s in ("Critical", "High", "Medium", "Low", "Info"))
        barra_fixa = ("<form method='get' action='/timeline' class='barra-filtros-timeline'>%s"
                      "<label>%s <select class='si-campo' name='agent' "
                      "onchange='this.form.submit()'>%s</select></label>"
                      "<label>%s <select class='si-campo' name='sev' "
                      "onchange='this.form.submit()'>%s</select></label>"
                      "<label>%s <input class='si-campo' type='search' name='q' value='%s' "
                      "placeholder='%s'></label><button type='submit' class='btn'>%s</button>"
                      "</form>"
                      % (ocultos, _esc(t("Host")), opcoes_host, _esc(t("Severidade")),
                         opcoes_sev, _esc(t("Busca")), _esc(busca),
                         _esc(t("comando, caminho, usuario")), _esc(t("Filtrar"))))

        def _url_pagina(p):
            base = _url(agent=agente, types=tipos)
            return base + "&pag=%d" % p
        paginacao = ""
        if paginas > 1:
            paginacao = ("<div class='paginacao'>%s %s %d %s %d (%d %s) %s</div>"
                         % (("<a class='btn' href='%s'>&larr;</a>" % _url_pagina(pagina - 1))
                            if pagina > 1 else "",
                            _esc(t("Pagina")), pagina, _esc(t("de")), paginas, total_linhas,
                            _esc(t("linhas")),
                            ("<a class='btn' href='%s'>&rarr;</a>" % _url_pagina(pagina + 1))
                            if pagina < paginas else ""))

        atalhos = ""
        for m, rotulo in ((15, "15min"), (60, "1h"), (360, "6h"), (1440, "24h")):
            ativo = ("background:#333;" if m == minutos else "")
            atalhos += ("<a class='btn' href='%s' "
                        "style='margin-right:6px;padding:3px 10px;%s'>%s</a>"
                        % (_url(min_=m, agent=agente, types=tipos), ativo,
                           rotulo))

        # Chips de tipo: clicar liga, clicar de novo desliga. A contagem ao lado
        # mostra o que cada um traz de volta, para desligar um filtro nao ser um
        # salto no escuro.
        chips = ""
        for tipo, (icone, cor, nome) in sorted(self.ICONE_EVENTO.items(),
                                               key=lambda kv: kv[1][2]):
            quantos = na_janela.get(tipo, 0)
            ligado = tipo in tipos
            if ligado:
                destino = _url(agent=agente,
                               types=[t for t in tipos if t != tipo])
            else:
                destino = _url(agent=agente, types=tipos + [tipo])
            chips += ("<a href='%s' title='%s: %s' style='display:inline-block;"
                      "margin:0 6px 6px 0;padding:3px 9px;border-radius:12px;"
                      "font-size:11px;text-decoration:none;border:1px solid %s;"
                      "color:%s;background:%s'>%s %s <span style='color:#a0a0a0'>"
                      "%d</span></a>"
                      % (destino, _esc(nome),
                         "clique para remover este filtro" if ligado
                         else "clique para ver so este tipo",
                         cor, "#000" if ligado else cor,
                         cor if ligado else "transparent",
                         icone, _esc(nome), quantos))

        limpar = ""
        if tipos or agente:
            ativos = []
            if agente:
                ativos.append("agente <b>%s</b>"
                              % _esc(nomes.get(agente, agente[:8])))
            if tipos:
                ativos.append("%d tipo(s) de evento" % len(tipos))
            # [F-258] "ver tudo" tirava o host E o recorte de uma vez, e quem
            # estava no dia de um host ia parar na lista geral da ultima hora.
            # Cada filtro ganha a propria saida, e o recorte (dia ou captura)
            # fica.
            saidas = ""
            if tipos:
                saidas += ("<a class='btn' href='%s' style='margin-left:10px;"
                           "padding:2px 10px'>todos os tipos</a>"
                           % _url(agent=agente))
            if agente:
                saidas += ("<a class='btn' href='%s' style='margin-left:10px;"
                           "padding:2px 10px'>todos os hosts</a>"
                           % _url(types=tipos))
            limpar = ("<div style='background:#2a2a1a;border-left:3px solid "
                      "#ffd166;padding:8px 14px;margin:10px 0;font-size:11px;"
                      "color:#ffd166'>Filtrado por %s: exibindo %d de %d "
                      "evento(s) %s. %s</div>"
                      % (" e ".join(ativos), len(eventos), total_janela,
                         recorte, saidas))

        cabecalho_tabela = (
            "<thead><tr>"
            "<th title='Instante corrigido pelo desvio de relogio do host, "
            "para ser comparavel entre maquinas'>Hora</th>"
            "<th title='Natureza do evento; o icone repete o do filtro acima'>"
            "Tipo</th>"
            "<th>Agente</th>"
            "<th>O que aconteceu</th>"
            "<th title='Tecnica MITRE ATT&amp;CK associada, quando ha. Passe o "
            "mouse para o nome e a tatica.'>ATT&amp;CK</th>"
            "<th title='Nivel de risco e, ao lado, o numero cru do anomaly "
            "score. O numero e um campo de bits: cada bit e um sinal observado, "
            "nao uma magnitude. Veja o ? acima.'>Risco</th>"
            "<th title='A seta em espiral abre este processo na arvore da "
            "captura de onde o evento saiu; o relogio indica que a hora ja foi "
            "corrigida pelo desvio do host'>Arvore / relogio</th>"
            "</tr></thead>")

        # As duas barras no mesmo desenho da aba Processes do laudo, com a
        # ajuda no mesmo canto e na mesma forma.
        barras = ("<div class='controles'>"
                  "<span class='rotulo'>Janela</span>%s"
                  "<span class='sep'>|</span>"
                  "<span class='rotulo'>Tipo de evento</span>%s"
                  "<span style='margin-left:auto'>%s</span></div>%s"
                  % (atalhos, chips, _ajuda_risco(), limpar))

        corpo = (voltar_cal + "<style>%s%s</style>" % (calendario.CSS, CSS_TIMELINE)
                 + barra_fixa + faixa_horas + barras + topo + paginacao
                 + "<p style='color:#a0a0a0;font-size:12px'>%s; "
                   "%d %s, em %d linha(s): o evento repetido aparece uma "
                   "vez, com a contagem. Ordem cronologica corrigida "
                   "pelo desvio de relogio de cada host. A correlacao acima "
                   "analisa exatamente esta janela. O simbolo &#8631; leva do "
                   "evento ao processo na arvore do relatorio.</p>"
                   "<table>%s<tbody>%s</tbody></table>"
                   % (("%d eventos no total" % stats["total"])
                      if stats.get("total") is not None
                      else "total de eventos nao pode ser lido (ver o log do "
                           "servidor)", total_janela, recorte,
                      total_linhas, cabecalho_tabela, linhas)
                 + paginacao + JS_LINHA_CLICAVEL)

        # [F-258] Quando o recorte tem mais eventos do que o limite exibido,
        # dizer. Ate 2026-10-10 a tela dizia "1500 no dia" num dia com mais,
        # e o corte era silencioso.
        if total_janela >= limite:
            corpo = ("<div style='background:#2a1a1a;border-left:3px solid "
                     "#ff6b6b;padding:8px 14px;margin:10px 0;font-size:11px;"
                     "color:#ff9b9b'>Exibindo so os %d eventos mais recentes "
                     "%s; ha mais. Escolha uma hora na faixa acima, restrinja "
                     "por tipo de evento, ou abra o dia pelo calendario de "
                     "Capturas / Coletas e escolha uma captura.</div>"
                     % (limite, recorte)) + corpo

        # O titulo diz ONDE se esta: host e recorte. "Linha do tempo" sozinho
        # fazia a lista de um host parecer a lista geral.
        titulo = "Linha do tempo"
        if agente:
            titulo += ": " + str(nomes.get(agente, agente[:8]))
        if dia_txt or captura_txt:
            titulo += ", " + recorte
        self._set_headers()
        self.wfile.write(self._pagina(_esc(titulo), corpo).encode("utf-8"))

    def _serve_capabilities(self, controller):
        """
        O que cada host consegue medir, e o que consegue exercitar.

        Existe para desfazer uma ambiguidade que ja custou caro: quando um
        agente acusa menos que outro, isso pode significar que a deteccao
        falhou OU que aquele host nunca teve como produzir o cenario. As duas
        situacoes sao opostas e produzem o mesmo resultado visivel, a ausencia.

        A tela responde antes de a pergunta ser feita, porque a alternativa e o
        analista deduzir, e deduzir errado aqui leva a tratar host saudavel
        como comprometido ou o contrario.
        """
        corpo = corpo_das_capacidades(controller.db.get_fleet_status() or [],
                                      controller.db.get_capabilities() or {})
        self._set_headers()
        self.wfile.write(self._pagina(t("Capacidades dos hosts"), corpo).encode("utf-8"))

    def _serve_queue(self, controller):
        """
        Situacao da fila de ingestao e ordem de atendimento dos agentes.

        A fila existe para o servidor nao ser derrubado por todos os hosts
        reportando ao mesmo tempo. Numa investigacao, porem, um host importa
        mais que os outros: esta tela permite coloca-lo na frente sem parar a
        coleta dos demais.

        Numero MENOR e atendido primeiro; o padrao e 50, deixando espaco tanto
        para adiantar quanto para atrasar um agente.
        """
        stats = controller.queue.stats()
        agentes = controller.db.get_fleet_status() or []

        linhas = ""
        for a in agentes:
            uuid = a.get("uuid") or a.get("agent_uuid") or ""
            pendentes = (stats["by_agent"].get(uuid) or {}).get("pending", 0)
            prioridade = controller.queue.get_priority(uuid)

            botoes = ""
            for valor, rotulo, titulo in (
                    (10, "&#9650;", "Investigacao: atende este agente primeiro"),
                    (50, "&#9679;", "Padrao"),
                    (90, "&#9660;", "Baixa: atende depois dos demais")):
                ativo = ("background:#333;" if prioridade == valor else "")
                botoes += ("<a href='/priority/%s/%s' title='%s' class='btn' "
                           "style='margin-left:4px;padding:3px 8px;%s'>%s</a>"
                           % (uuid, valor, titulo, ativo, rotulo))

            linhas += ("<tr class='item'>%s"
                       "<td style='color:%s;font-weight:bold'>%s</td>"
                       "<td>%s</td><td>%s</td></tr>"
                       % (_celulas_do_agente(a, uuid),
                          "#ffd166" if pendentes else "#666", pendentes,
                          prioridade, botoes))

        ajuda = _bolha_ajuda(
            "O que esta fila faz",
            "<div style='color:#bbb;font-size:11px;margin-top:8px;"
            "line-height:1.6'>"
            "Toda captura passa por aqui antes de virar evidencia guardada, "
            "venha da rede ou da coleta local. A fila existe para o servidor "
            "nao ser derrubado por todos os hosts reportando ao mesmo "
            "tempo.<br><br>"
            "Numa investigacao, porem, um host importa mais que os outros. A "
            "prioridade coloca esse host na frente sem parar a coleta dos "
            "demais: <b>numero MENOR e atendido primeiro</b>, e o padrao e 50, "
            "o que deixa espaco tanto para adiantar quanto para atrasar."
            "<br><br>Uma captura so e descartada da fila depois que o servidor "
            "CONFIRMA que ela esta guardada, e nao quando a recebe.</div>")

        # Os tres blocos respondem de imediato se a fila esta em dia. "0 na
        # fila" espalhado por quatro linhas nao responde isso.
        def _bloco(rotulo, valor, cor, titulo):
            # [UX-030] Barra compacta: numero e rotulo na mesma linha.
            return ("<div title='%s' style='background:var(--drk);"
                    "border-left:3px solid %s;padding:4px 12px;display:flex;"
                    "align-items:baseline;gap:8px'>"
                    "<span style='font-size:16px;color:%s'>%s</span>"
                    "<span style='color:#a0a0a0;font-size:10px;"
                    "text-transform:uppercase'>%s</span></div>"
                    % (_esc(titulo), cor, cor, valor, rotulo))

        painel = ("<div style='display:flex;gap:8px;flex-wrap:wrap;"
                  "margin:0 0 10px'>%s%s%s</div>"
                  % (_bloco("aguardando", stats["pending"],
                            "#ffd166" if stats["pending"] else "#666",
                            "Capturas recebidas e ainda nao gravadas"),
                     _bloco("processadas", stats["done"], "#6bcB77",
                            "Capturas ja gravadas como evidencia"),
                     _bloco("com falha", stats["failed"],
                            "#ff4d4d" if stats["failed"] else "#666",
                            "Capturas que nao puderam ser gravadas. Diferente "
                            "de zero aqui merece investigacao: e evidencia que "
                            "chegou e nao ficou.")))

        corpo = ("<div class='controles'>"
                 "<span class='rotulo'>Fila de ingestao</span>"
                 "<span style='color:#a0a0a0;font-size:11px'>Ordem em que o servidor grava "
                 "as capturas quando varios hosts enviam ao mesmo tempo: numero menor e "
                 "atendido primeiro (padrao 50). Os botoes so mudam algo quando ha "
                 "capturas aguardando.</span>"
                 "<span style='margin-left:auto'>%s</span></div>%s"
                 "<table class='si-ordenavel'><thead><tr>"
                 "<th>Host</th><th>IP</th><th>ID</th>"
                 "<th>Na fila</th><th>Prioridade</th><th class='si-sem-ordem'>Ordem</th></tr></thead>"
                 "<tbody>%s</tbody></table>"
                 % (ajuda, painel, linhas))

        self._set_headers()
        self.wfile.write(self._pagina("Fila de ingestao", corpo).encode("utf-8"))

    def _serve_command_log(self, controller):
        """
        Registro de todos os pedidos feitos aos agentes.

        Uma acao pedida a distancia precisa deixar rastro auditavel: quem pediu,
        quando entrou na fila, quando o agente recolheu, quando terminou e qual
        foi o resultado. Sem isso nao ha como responder "esse comando chegou a
        rodar?", que foi exatamente a duvida que motivou esta tela.
        """
        commands = controller.commands
        commands.expire_stuck()

        # Filtro por agente, vindo do badge da fila de comandos na Manager. E o
        # caminho de recuperacao: o operador clica no numero, ve o que esta preso
        # naquele host e age ali mesmo, sem precisar mexer no banco por fora.
        # [AUD-155] Parametros lidos por parse_qs, nao por split da URL.
        consulta = urlparse.parse_qs(urlparse.urlparse(self.path).query)
        agente_filtro = (consulta.get("agent") or [""])[0].strip()
        # [UX-031] Filtro rapido por estado (?estado=pendentes|concluidos|falhas),
        # aplicado no banco antes do limite (AUD-153).
        filtro_estado = (consulta.get("estado") or [""])[0]
        estados_do_filtro = {"pendentes": ("PENDING", "SENT"), "concluidos": ("DONE",),
                             "falhas": ("FAILED", "CANCELLED")}
        registros = commands.list_for(agente_filtro or None, limit=200,
                                      status_in=estados_do_filtro.get(filtro_estado))
        base_filtro = "/log?" + (("agent=%s&amp;" % _esc(urlparse.quote(agente_filtro, safe="")))
                                 if agente_filtro else "")
        chips_html = (
            "<div style='color:#a0a0a0;font-size:12px;margin:0 0 8px'>Todos os pedidos "
            "enviados do servidor aos agentes (captura, cenario de teste, OpenSCAP, cadencia, "
            "reinicio), com quem pediu e o desfecho.</div><div style='margin:0 0 10px'>"
            + " ".join("<a class='btn' href='%sestado=%s' style='%s'>%s</a>"
                       % (base_filtro, v, "background:#333;" if filtro_estado == v else "",
                          r) for v, r in (("", "Todos"), ("pendentes", "Pendentes"),
                                          ("concluidos", "Concluidos"),
                                          ("falhas", "Falhas")))
            # [UX-032] Cancelar em lote o que aguarda, na visao de pendentes.
            + ((" <a href='/cmdclear/todos' class='btn-warn' style='margin-left:14px;"
                "color:#ff8c42;text-decoration:none' title='Cancela os pedidos que ainda "
                "aguardam, em todos os agentes; nao afeta um pedido ja entregue'>"
                "&#128465; cancelar todos os que aguardam</a>")
               if filtro_estado == "pendentes" and not agente_filtro
               and any(r.get("status") == "PENDING" for r in registros) else "")
            + "</div>")

        # Identidade legivel de cada agente, buscada uma vez.
        frota = {}
        for a in (controller.db.get_fleet_status() or []):
            frota[a.get("uuid")] = a

        cores = {"PENDING": "#7fb3d5", "SENT": "#ffd166",
                 "DONE": "#6bcB77", "FAILED": "#ff4d4d",
                 "CANCELLED": "#9aa0a6"}

        # Cabecalho do recorte: diz de quem e a fila e oferece limpar o que
        # aguarda. Aparece SEMPRE que ha filtro, mesmo com zero pendente (D-020),
        # para o operador nunca ficar em duvida se a fila esta vazia ou se a tela
        # deixou de reportar.
        recorte_html = ""
        if agente_filtro:
            aguardando = commands.pending_count(agente_filtro)
            nome = _identifica_agente(frota.get(agente_filtro), agente_filtro, compacto=True)
            botao = ""
            if aguardando:
                botao = ("<a href='/cmdclear/%s' class='btn-warn' "
                         "title='Cancela os %d pedido(s) que ainda aguardam. "
                         "Nao afeta um pedido ja entregue ao agente.' "
                         "style='margin-left:14px;color:#ff8c42;"
                         "text-decoration:none'>&#128465; limpar a fila</a>"
                         % (_esc(agente_filtro), aguardando))
            recorte_html = (
                "<div style='background:#1a1a1a;border:1px solid #333;"
                "border-radius:6px;padding:10px 14px;margin-bottom:12px;"
                "font-size:12px'>"
                "<b style='color:#4ec9b0'>Fila de comandos</b> de %s "
                "&nbsp;&middot;&nbsp; <b>%d</b> aguardando o agente perguntar%s"
                "<div style='color:#a0a0a0;font-size:11px;margin-top:5px'>"
                "Esta e a fila de COMANDOS (pedidos esperando o agente). Nao "
                "confundir com a fila de INGESTAO (capturas esperando gravacao "
                "no servidor), que fica na tela Fila."
                "<a href='/log' style='color:#4ec9b0;text-decoration:none;"
                "margin-left:10px'>ver todos os agentes</a></div></div>"
                % (nome, aguardando, botao))

        # O que cada acao faz, e a tecnica que ela exercita quando for o caso.
        # Sem isso "chaos" e uma palavra sem significado para quem nao escreveu
        # a ferramenta, e o registro de uma acao precisa dizer que acao foi.
        ACOES = {
            "collect": ("&#128248;", "Captura sob demanda: o agente captura "
                        "agora, em vez de esperar o proximo ciclo.", ""),
            "chaos": ("&#9760;", "APENAS LAB: executa o cenario de teste, que "
                      "planta artefatos conhecidos para aferir a deteccao.",
                      "T1574.006"),
            "restart": ("&#128260;", "Reinicia o processo do agente no host "
                        "inspecionado.", ""),
        }

        linhas = ""
        for r in registros:
            cor = cores.get(r["status"], "#888")
            # D-020: o traco solto virou o estado de fato (AUD-036B).
            cinza = "<span style='color:#949494'>%s</span>"
            if r.get("delivered_at") and r.get("finished_at"):
                duracao = int(r["finished_at"] - r["delivered_at"])
            elif r.get("delivered_at"):
                duracao = cinza % "sem desfecho ainda"
            else:
                duracao = cinza % "nao entregue"
            if r.get("delivered_at"):
                espera = int(r["delivered_at"] - r["created_at"])
            else:
                espera = cinza % "aguardando o agente"

            # [AUD-194] Segundos em data-sort: a coluna mistura numero e texto.
            espera = _celula_segundos(espera)
            duracao = _celula_segundos(duracao)
            icone, explicacao, tecnica = ACOES.get(
                r["command"], ("&#9881;", "Acao sem descricao nesta versao.", ""))
            acao = ("<span title='%s'>%s %s</span>%s"
                    % (_esc(explicacao), icone, _esc(r["command"]),
                       ("<div style='margin-top:3px'>%s</div>"
                        % _selo_attck(tecnica)) if tecnica else ""))

            # O RESULTADO deixa de ser texto solto e vira caminho: um comando
            # que produziu captura leva ao laudo, e todo comando leva ao
            # historico e a janela da linha do tempo em que ele aconteceu. Sem
            # isso, o registro diz que algo aconteceu e obriga o analista a
            # procurar o efeito em outra tela, a mao.
            resultado = _esc((r.get("result") or "")[:120]) or (
                "<span style='color:#949494'>sem resultado</span>")
            atalhos = ""
            if r.get("agent_uuid"):
                quando = r.get("finished_at") or r.get("created_at") or 0
                # Janela centrada no comando, com folga para os dois lados: o
                # efeito de uma captura chega depois do comando terminar.
                minutos = max(15, int((time.time() - quando) / 60) + 5)
                atalhos = ("<div style='margin-top:4px'>"
                           "<a href='/agent/%s' title='Relatorio mais recente deste "
                           "agente' style='color:#4ec9b0;text-decoration:none;"
                           "font-size:11px;margin-right:8px'>&#128269; relatorio</a>"
                           "<a href='/history/%s' title='Capturas deste agente, "
                           "para achar a que este comando produziu' "
                           "style='color:#4ec9b0;text-decoration:none;"
                           "font-size:11px;margin-right:8px'>&#128337; "
                           "capturas</a>"
                           "<a href='/timeline?min=%d&agent=%s' title='Eventos "
                           "deste agente na janela que cobre este comando' "
                           "style='color:#4ec9b0;text-decoration:none;"
                           "font-size:11px'>&#8631; eventos</a></div>"
                           % (r["agent_uuid"], r["agent_uuid"], minutos,
                              r["agent_uuid"]))

            # Cancelar so aparece no que AINDA AGUARDA. Um pedido entregue esta
            # com o agente e o servidor nao tem como desfaze-lo; oferecer o botao
            # ali seria prometer na tela algo que nao acontece no host.
            if r["status"] == "PENDING":
                atalhos = ("<div style='margin-top:4px'>"
                           "<a href='/cmdcancel/%d?agent=%s' "
                           "title='Cancela este pedido antes de ele sair para o "
                           "agente. O registro permanece, marcado como "
                           "cancelado.' style='color:#ff8c42;"
                           "text-decoration:none;font-size:11px'>"
                           "&#10006; cancelar</a></div>"
                           % (r["id"], _esc(r.get("agent_uuid") or ""))) + atalhos

            linhas += ("<tr class='item'>"
                       "<td style='color:#a0a0a0;width:40px'>%s</td>"
                       "<td style='color:#4ec9b0;width:110px'>%s</td>"
                       "%s"
                       "<td style='color:%s; font-weight:bold;width:80px'>%s</td>"
                       "%s"
                       "%s%s"
                       "<td style='color:#949494;width:90px'>%s</td>"
                       "<td style='color:#aaa; font-size:11px'>%s%s</td></tr>"
                       % (r["id"], acao,
                          _celulas_do_agente(frota.get(r["agent_uuid"]), r["agent_uuid"]),
                          cor, r["status"], _celulas_da_data(r["created_at"]),
                          espera, duracao,
                          _esc(r.get("requested_by") or "nao registrado"),
                          resultado, atalhos))

        if not linhas:
            linhas = ("<tr><td colspan='12' style='color:#949494; padding:30px; "
                      "text-align:center'>Nenhum pedido registrado.</td></tr>")

        ajuda = _bolha_ajuda(
            "Como ler este registro",
            "<div style='color:#bbb;font-size:11px;margin-top:8px;"
            "line-height:1.6'>"
            "<b style='color:#7fb3d5'>PENDING</b> o pedido esta na fila; o "
            "servidor NUNCA inicia conexao com o host inspecionado, quem busca "
            "e o agente.<br>"
            "<b style='color:#ffd166'>SENT</b> foi entregue ao agente. Entregue "
            "nao e aceito: o desfecho so se conhece quando ele reporta.<br>"
            "<b style='color:#6bcB77'>DONE</b> o agente reportou conclusao.<br>"
            "<b style='color:#ff4d4d'>FAILED</b> falhou, ou passou de %ds sem "
            "desfecho e foi encerrado como sem retorno.<br><br>"
            "<b>Espera</b> = tempo ate o agente recolher o pedido, limitado "
            "pelo ciclo dele. <b>Duracao</b> = tempo de execucao no agente."
            "<br><br>Os atalhos de cada linha levam ao efeito do comando: o "
            "relatorio, a lista de capturas e a janela da linha do tempo que cobre "
            "aquele momento.</div>" % STUCK_LIMIT)

        corpo = (recorte_html + chips_html
                 + "<div class='controles'>"
                 "<span class='rotulo'>Registro de comandos</span>"
                 "<span style='color:#a0a0a0;font-size:11px'>%d pedido(s), do mais "
                 "recente para o mais antigo. Recarrega sozinho a cada 15s."
                 "</span><span style='margin-left:auto'>%s</span></div>"
                 "<table class='si-ordenavel'><thead><tr><th>#</th><th>Acao</th>"
                 "<th>Host</th><th>IP</th><th>ID</th>"
                 "<th>Estado</th><th>Pedido (Local)</th><th>Pedido (UTC)</th><th>Espera</th>"
                 "<th>Duracao</th><th>Solicitante</th>"
                 "<th>Resultado e para onde ele leva</th></tr></thead><tbody>"
                 % (len(registros), ajuda)
                 + linhas + "</tbody></table>")
        # Esta era a ultima tela com folha de estilo propria, e por isso a unica
        # sem cabecalho, sem versao e sem a barra de navegacao.
        html = self._pagina("Registro de comandos", corpo, refresh=15)
        self._set_headers()
        self.wfile.write(html.encode("utf-8"))

    def _serve_dashboard(self, db, db_commands=None):
        """Renders the Server Manager Dashboard HTML."""
        # Envia a status line e os headers antes do corpo. Sem isto a resposta
        # sai sem cabecalho HTTP (o cliente ve conexao malformada / HTTP 000).
        self._set_headers()
        # Usa a tabela 'agents' (colunas em claro) via get_agents, em vez de
        # extrair campos com json_extract do blob, que agora esta cifrado.
        # Estado de RISCO dos hosts, nao apenas a lista de agentes: com
        # achados criticos acontecendo, o gerente precisa mostrar isso na
        # primeira tela, senao o analista so descobre entrando host a host.
        agents = db.get_fleet_status()

        def _risk(item):
            f = item.get('findings') or {}
            return (f.get('Critical', 0) * 1000 + f.get('High', 0) * 100
                    + f.get('Medium', 0) * 10 + f.get('Low', 0))

        # Mais comprometido primeiro: a ordem responde "por onde comeco?".
        agents = sorted(agents, key=_risk, reverse=True)

        # Etiquetas e filtro por ambiente, criticidade e dono (?ambiente=...).
        from src.core.etiquetas import CAMPOS as _CAMPOS_ET, casa, filtro_do_pedido
        try:
            etiquetas_todos = db.get_agent_labels() or {}
        except Exception:
            etiquetas_todos = {}
        filtro_et = filtro_do_pedido(urlparse.parse_qs(urlparse.urlparse(self.path).query))
        if filtro_et:
            agents = [a for a in agents if casa(etiquetas_todos.get(a.get('uuid')), filtro_et)]
        valores_et = dict((c, sorted(set(str(e.get(c)) for e in etiquetas_todos.values()
                                         if e.get(c)), key=str.lower)) for c in _CAMPOS_ET)

        rows = ""
        faixas_topo = []
        faixas_pedidos = []
        # [UX-032] Capacidades de todos, lidas uma vez: dizem se o agente roda
        # em conteiner, para o selo na linha.
        # Falha na leitura so tira o selo; a tela continua.
        try:
            capacidades_todos = db.get_capabilities() or {}
        except Exception:
            capacidades_todos = {}
        for a in agents:
            uuid = a.get('uuid', '')
            host = a.get('hostname') or "Unknown Host"
            ip = a.get('ip_address') or "Unknown IP"
            seen = a.get('last_seen', '')
            # [UX-037] Chaves de ordenacao da linha (o texto exibido nao ordena).
            chave_seen = 0.0
            chave_next = 1e12

            # last_seen vem do CURRENT_TIMESTAMP do SQLite, que e UTC. O resto
            # do laudo usa a hora local do host, e misturar fusos numa
            # ferramenta forense pode inverter a ordem dos eventos numa linha
            # do tempo. O horario e comparado em UTC e exibido com o fuso
            # explicito, para nao restar ambiguidade.
            try:
                # [F-413] O texto gravado (UTC) vira epoch direto, sem ler o
                # relogio. Antes o fuso saia de now() - utcnow(), duas leituras
                # em sequencia: a diferenca de microssegundos entre elas levava
                # o resultado ao segundo anterior conforme o instante, e o
                # carimbo UTC exibido ficava um segundo antes do gravado.
                local_epoch = epoch_do_last_seen(seen)
                idade = time.time() - local_epoch
                chave_seen = local_epoch
                is_online = idade < 90
                # A coluna mostra a hora LOCAL curta, que e a que o analista
                # compara com o relogio dele. O carimbo completo em UTC, que
                # nao pode faltar num laudo, vai em letra miuda junto do host.
                # Data e hora completas, local e UTC, no MESMO formato das
                # demais telas (linha do tempo, comandos, laudo). Antes esta
                # coluna mostrava so a hora local curta ("22:01:23"), que nao diz
                # o dia; a idade legivel ("35s ago") continua ao lado.
                seen = ("%s<div style='color:#a0a0a0;font-size:10px'>(%s)</div>"
                        % (_fmt_datahora(local_epoch), _human_age(idade)))
                seen_full = ""

                # Proximo contato esperado, a partir do ciclo que o proprio
                # agente informou. Substitui o timeout fixo de 90s, que marcava
                # como offline um agente saudavel de ciclo longo e demorava a
                # perceber a ausencia de um de ciclo curto.
                ciclo = int(a.get('cycle_seconds') or 0)
                if ciclo:
                    restante = ciclo - idade
                    chave_next = restante
                    # Atrasar um ciclo inteiro ainda e tolerado; dois ja indica
                    # que o agente parou de conversar.
                    is_online = idade < (ciclo * 2)
                    if restante > 0:
                        proximo = "em %s" % _human_age(restante).replace(" ago", "")
                        cor = "#6bcB77"
                    else:
                        proximo = "atrasado %s" % _human_age(-restante).replace(" ago", "")
                        cor = "#ffd166" if idade < ciclo * 2 else "#ff4d4d"
                    proximo_html = ("<div style='color:%s; font-size:11px'>%s</div>"
                                    "<div style='color:#a0a0a0; font-size:10px'>ciclo %ss</div>"
                                    % (cor, proximo, ciclo))
                else:
                    proximo_html = "<span style='color:#949494'>-</span>"
                # [F-225] A cadencia leva a janela onde ela se muda.
                ocioso = a.get('idle_mode')
                proximo_html += (
                    "<a class='link-cadencia' href='/cadencia/%s' title='%s' "
                    "style='color:#4ec9b0;font-size:10px;text-decoration:none'>"
                    "&#9881; %s</a>"
                    % (_esc(a.get('uuid')),
                       _esc(t("Ver e mudar a cadencia de captura deste agente")),
                       _esc(texto_da_cadencia(
                        a.get('capture_every'),
                        None if ocioso is None else bool(ocioso)))))
                # [C-107 a C-115, F-452] Painel do agente ocioso, com o selo
                # do pior alarme recente, as sugestoes e a idade do heartbeat.
                from src.exporters.tela_ocioso import selo_do_ocioso
                proximo_html += selo_do_ocioso(a)
            except Exception:
                is_online = str(a.get('status', '')).upper() == 'ONLINE'
                seen_full = ""
                proximo_html = "<span style='color:#949494'>-</span>"

            # Quantos pedidos aguardam este agente perguntar. Deixa claro que a
            # acao foi enfileirada e ainda nao executada: o servidor nao alcanca
            # o agente, quem busca e ele.
            # Estado do ultimo comando pedido. Sem isso o analista clica e nao
            # sabe se o agente ja pegou, se esta executando ou se terminou: a
            # acao vira um botao que aparentemente nao faz nada.
            # SEMPRE renderiza, inclusive com zero (D-020). Antes o badge so
            # existia quando havia pedido: no zero ele sumia da linha, e um
            # controle que desaparece deixa o operador sem saber se a fila esta
            # vazia ou se a tela parou de reportar. Zero e informacao.
            #
            # E a FILA DE COMANDOS (pedidos esperando o agente perguntar), que
            # nao e a mesma coisa que a fila de ingestao da tela /queue (capturas
            # esperando gravacao no servidor). As duas ja foram lidas como se
            # fossem uma so e os numeros "divergiam"; o rotulo diz qual e qual.
            aguardando = db_commands.pending_count(uuid) if db_commands else 0
            cmd_badge = (
                "<a class='cmd-badge%s' href='/log?agent=%s' "
                "title='Fila de comandos: %d pedido(s) aguardando este agente "
                "perguntar. Clique para ver, cancelar ou limpar. Nao confundir "
                "com a fila de ingestao (capturas), na tela Fila.'>%d</a>"
                % ("" if aguardando else " cmd-badge-zero",
                   _esc(uuid), aguardando, aguardando))

            # Estado do ultimo comando como STEPPER (etapa atual destacada),
            # separado da cadencia automatica da coluna Next. Ver _selo_comando.
            historico = db_commands.list_for(uuid, limit=1) if db_commands else []
            cmd_state = _selo_comando(historico[0]) if historico else ""
            faixa_pedido = faixa_do_pedido(historico[0] if historico else None,
                                           a.get('hostname') or uuid)
            if faixa_pedido:
                faixas_pedidos.append(faixa_pedido)
            # Rodada de cenario: faixa na linha e, se em andamento, no topo do
            # painel (F-357). Some da linha so quando nunca houve cenario.
            faixa, est_cen = faixa_do_ultimo_cenario(
                db, db_commands, uuid, compacta=True)
            cmd_state += faixa
            if est_cen and est_cen["estado"] in (ATIVO, MONTANDO, AGUARDANDO):
                faixas_topo.append(faixa_do_ultimo_cenario(
                    db, db_commands, uuid, host=a.get('hostname') or uuid)[0])

            fqdn = a.get('fqdn') or ""
            # FQDN em COLUNA propria (pedido): SEMPRE mostra o valor
            # quando existe, mesmo que igual ao nome curto (nesse caso o host
            # simplesmente nao tem dominio configurado, e ver isso e informacao).
            # So vira um traco quando de fato nao ha FQDN, e o traco distingue
            # "host sem dominio" de "nao coletado".
            # [F-227] TODOS os nomes, principal em destaque. Os demais (alias de
            # /etc/hosts, reverso de DNS, nome curto) vao abaixo, menores: e por
            # eles que o mesmo host aparece com identidades diferentes em
            # sistemas diferentes, e esconde-los esconde metade do que amarra a
            # maquina ao laudo.
            outros_nomes = [n for n in (a.get('hostnames') or [])
                            if n and n != fqdn]
            if fqdn:
                fqdn_col = ("<span style='color:#ccc;font-family:monospace;"
                            "font-size:12px' title='Nome principal'>%s</span>"
                            % _esc(fqdn))
            else:
                fqdn_col = ("<span title='host sem FQDN resolvivel (sem dominio "
                            "configurado)' style='color:#949494'>sem FQDN</span>")
            if outros_nomes:
                fqdn_col += ("<div style='color:#a0a0a0;font-family:monospace;"
                             "font-size:10px' title='Outros nomes pelos quais "
                             "este host e conhecido (aliases e DNS reverso)'>"
                             "%s</div>"
                             % "<br>".join(_esc(n) for n in outros_nomes[:4]))
                if len(outros_nomes) > 4:
                    fqdn_col += ("<div style='color:#949494;font-size:10px'>+%d "
                                 "outro(s)</div>" % (len(outros_nomes) - 4))

            # [F-443] Distribuicao do agente, por selo de texto (sem logotipo).
            # [UX-034] Na coluna Hostname / UUID, logo acima do UUID.
            selo_distro = selo_da_distribuicao(a.get('os_info'))

            # [F-227] Mesmo tratamento para os enderecos: o da rota de saida em
            # destaque (e o que o servidor ve), os demais abaixo.
            todos_ips = [x for x in (a.get('ip_addresses') or []) if x]
            outros_ips = [x for x in todos_ips if x != ip]
            ip_col = ("<span title='Endereco usado na rota ate o servidor'>%s"
                      "</span>" % _esc(ip))
            if outros_ips:
                ip_col += ("<div style='color:#a0a0a0;font-family:monospace;"
                           "font-size:10px' title='Outros enderecos deste host'>"
                           "%s</div>"
                           % "<br>".join(_esc(x) for x in outros_ips[:4]))
                if len(outros_ips) > 4:
                    ip_col += ("<div style='color:#949494;font-size:10px'>+%d "
                               "outro(s)</div>" % (len(outros_ips) - 4))
            fqdn_html = ""
            seen_html = ""

            # UPTIME: do HOST (desde o boot) e do AGENTE (desde que subiu). Os
            # dois separados de proposito: um agente reiniciado num host antigo,
            # ou um host recem-ligado com o agente de sempre, sao leituras
            # diferentes na triagem, e so os dois numeros juntos as distinguem.
            hu = a.get('host_uptime')
            au = a.get('agent_uptime')
            uptime_col = (
                "<div title='Ha quanto tempo o HOST esta ligado (desde o boot)'>"
                "&#128421; %s</div>"
                "<div title='Ha quanto tempo o AGENTE esta capturando (desde que "
                "subiu)' style='color:#949494;font-size:11px'>&#129302; %s</div>"
                % (_dur_humana(hu) if hu is not None else "?",
                   _dur_humana(au) if au is not None else "?"))

            # Contagem por severidade, vinda em claro com a captura.
            findings = a.get('findings') or {}
            sev_colors = dict(SEVERIDADES_DO_PAINEL)
            # Montada em celula_de_severidade (testavel sem o banco).
            sev_cells = celula_de_severidade(findings)

            # A borda da linha acompanha a pior severidade encontrada.
            worst = next((c for lv, c in sev_colors.items() if findings.get(lv)), None)
            risk_border = f"border-left: 4px solid {worst};" if worst else ""

            # STATUS COMO ICONE (pedido): um ponto verde/vermelho le-se
            # mais rapido que a palavra, e o rotulo continua no title para quem
            # precisa da certeza. A cor da borda da linha ja carrega a gravidade;
            # o ponto carrega a presenca.
            # [F-226] O ponto sozinho nao dizia DE QUEM era o estado, nem desde
            # quando. Um host pode estar de pe com o agente mudo, e essa e
            # justamente a situacao que interessa. Agora o rotulo nomeia o
            # sujeito (o agente) e a ultima conversa aparece na propria celula,
            # sem depender de passar o mouse.
            # _dur_humana devolve so a duracao ("25s"); _human_age acrescenta
            # " ago" em ingles, e "falou ha 25s ago" mistura os dois idiomas e
            # diz a mesma coisa duas vezes.
            try:
                desde = _dur_humana(idade)
            except Exception:
                desde = "?"
            if is_online:
                status_cell = ("<div><span title='O AGENTE falou com o servidor "
                               "dentro do intervalo esperado' style='color:#51cf66;"
                               "font-size:18px'>&#9679;</span>"
                               "<span style='color:#51cf66;font-size:10px;"
                               "margin-left:5px'>agente ativo</span></div>"
                               "<div style='color:#a0a0a0;font-size:10px' "
                               "title='Ultima vez que este AGENTE falou com o "
                               "servidor'>falou ha %s</div>" % desde)
            else:
                status_cell = ("<div><span title='O AGENTE passou de dois ciclos "
                               "sem falar com o servidor. O host pode estar de pe: "
                               "isto e o estado do AGENTE' style='color:#ff6b6b;"
                               "font-size:18px'>&#9679;</span>"
                               "<span style='color:#ff6b6b;font-size:10px;"
                               "margin-left:5px'>agente mudo</span></div>"
                               "<div style='color:#a0a0a0;font-size:10px' "
                               "title='Ultima vez que este AGENTE falou com o "
                               "servidor'>desde ha %s</div>" % desde)
            border_style = risk_border or ("border-left: 4px solid #51cf66;" if is_online else "border-left: 4px solid #ff6b6b;")

            # [SEC-002] hostname e uuid vem do agente (o uuid, do corpo do
            # pedido de ingestao) e entravam crus no HTML e no href: quem tinha
            # o token plantava script no painel do analista. Escapados aqui,
            # depois do ultimo uso como chave de consulta.
            host = _esc(host)
            uuid = _esc(uuid)
            # [UX-032] Selo de conteiner e opcao de ocultar o agente inativo.
            # Ocultar e preferencia de quem olha (localStorage, como a ordem) e
            # so vale enquanto o agente estiver mudo: voltando, ele reaparece.
            selo_conteiner = ""
            if ((capacidades_todos.get(uuid) or {}).get("execucao") or {}).get("conteiner"):
                selo_conteiner = (" <span class='selo-conteiner' title='Agente rodando em "
                                  "conteiner (podman ou docker) neste host'>conteiner</span>")
            et = etiquetas_todos.get(uuid) or {}
            selo_conteiner += "".join(
                " <a class='selo-etiqueta' href='/?%s=%s' title='%s: %s (filtrar)'>%s</a>"
                % (c, _esc(urlparse.quote(et[c])), c, _esc(et[c]), _esc(et[c]))
                for c in _CAMPOS_ET if et.get(c))
            # [UX-037] Botao legivel; sem etiqueta, convida a cadastrar.
            selo_conteiner += (" <a href='/etiquetas/%s' class='selo-etiqueta-editar' "
                               "title='Editar as etiquetas deste agente'>%s</a>"
                               % (_esc(uuid),
                                  _esc(t("+ etiqueta")) if not any(et.get(c) for c in _CAMPOS_ET)
                                  else "&#9998; " + _esc(t("etiquetas"))))
            sev_n = [int(findings.get(s_) or 0) for s_ in ("Critical", "High", "Medium", "Low")]
            sev_max = next((4 - i for i, n_ in enumerate(sev_n) if n_), 0)
            nomes_busca = [a.get('hostname') or "", a.get('fqdn') or ""] + list(
                a.get('ip_addresses') or []) + [ip] + list(a.get('fqdns') or [])
            ord_attrs = (" data-k-host='%s' data-k-ip='%s' data-k-fqdn='%s' data-k-sev='%d'"
                         " data-k-sevmax='%d' data-k-seen='%.0f' data-k-next='%.0f'"
                         " data-k-uptime='%.0f' data-k-status='%d' data-busca='%s'"
                         % (_esc(str(a.get('hostname') or "").lower()), _esc(str(ip)),
                            _esc(str(a.get('fqdn') or "").lower()),
                            sev_n[0] * 10 ** 9 + sev_n[1] * 10 ** 6 + sev_n[2] * 10 ** 3 + sev_n[3],
                            sev_max, chave_seen, chave_next,
                            float(a.get('host_uptime') or -1), 1 if is_online else 0,
                            _esc(" ".join(str(x) for x in nomes_busca if x).lower())))
            inativo_attr = "" if is_online else " data-inativo='1'"
            ocultar_html = ("" if is_online else
                            "<a href='#' class='ocultar' role='button' title='Ocultar este "
                            "host inativo da lista'>&#8856;</a>")
            # [UX-031] Agente mudo: o pedido fica na fila ate ele voltar; a
            # confirmacao diz isso antes de enfileirar.
            mudo_attr = ""
            if not is_online:
                mudo_attr = (" data-mudo='%s'" % _esc(
                    "Este agente esta mudo (ultimo contato: %s). O pedido fica na fila e so "
                    "roda quando ele voltar a falar com o servidor. Enfileirar mesmo assim?"
                    % _so_texto(str(a.get('last_seen') or "nao registrado"))))
            rows += celulas_recortaveis(f"""
            <tr class='linha-agente' data-uuid='{uuid}' data-nome='{host}'{inativo_attr}{ord_attrs} style='background:#252526; border-bottom:1px solid #333; {border_style}'>
                <td>
                    <span class='ordem-ctl'><a href='#' class='fixar' role='button' title='Fixar esta linha no topo'>&#128204;</a><a href='#' class='mover' data-dir='up' role='button' title='Subir esta linha'>&#9650;</a><a href='#' class='mover' data-dir='down' role='button' title='Descer esta linha'>&#9660;</a>{ocultar_html}</span>
                    <a href='/agent/{uuid}' style='color:#4ec9b0; font-size:1.1em; font-weight:bold; text-decoration:none;'>{host}</a>{selo_conteiner}
                    {selo_distro}<small style='color:#949494; font-family:monospace'>{uuid}</small>
                    {fqdn_html}{seen_html}
                </td>
                <td style='color:#ccc;font-size:12px'>{ip_col}</td>
                <td>{fqdn_col}</td>
                {sev_cells}
                <td class='col-agente' style='color:#aaa;font-size:12px'>{seen}</td>
                <td class='col-agente'>{proximo_html}</td>
                <td class='col-agente' style='color:#aaa;font-size:12px'>{uptime_col}</td>
                <td class='col-agente'>{status_cell}</td>
                <td class='col-acao' style='white-space:normal;overflow-wrap:break-word'>
                    <span style='white-space:nowrap'>
                    <a href='/agent/{uuid}' class='btn-ico' title='Abrir o relatorio deste agente'>&#128269;</a>
                    <a href='/history/{uuid}' class='btn-ico' title='Capturas anteriores deste agente e comparacao entre duas: mostra o que mudou de uma para a outra'>&#128337;</a>
                    <a href='/cmd/collect/{uuid}'{mudo_attr} class='btn-ico' title='Solicitar captura agora. Entra na fila e o agente executa no proximo check-in (ate ~1 ciclo); a captura leva o tempo configurado (capture_duration)'>&#128248;</a>
                    <a href='/cmd/chaos/{uuid}'{mudo_attr} class='btn-ico btn-lab' title='APENAS LAB: gera cenario de teste, ESPERA ficar pronto e captura em seguida. Entra na fila; o agente executa no proximo check-in'>&#9760;</a>
                    <a href='/cmd/scap/{uuid}'{mudo_attr} class='btn-ico' title='Avaliar a conformidade com o OpenSCAP (perfil padrao do servidor). Entra na fila; o agente executa no proximo check-in. Exige oscap e o conteudo SCAP no host; o resultado sai na tela Conformidade'>&#9989;</a>
                    <a href='/conformidade/{uuid}' class='btn-ico' title='Conformidade (OpenSCAP): rodadas, deriva entre elas e pedido por perfil'>&#128203;</a>
                    <a href='/cmd/restart/{uuid}'{mudo_attr} class='btn-ico btn-warn' title='Reiniciar o agente (entra na fila)'>&#128260;</a>
                    </span>
                    {cmd_badge}
                    {cmd_state}
                </td>
            </tr>""")

        cabecalho = menu_unico("/") + _cabecalho_identidade(
            # Formatacao inteira antes de concatenar: com o "+" no meio, o "%"
            # valia so para o ultimo literal e a Manager quebrava (2026-11-24).
            ("<div style='margin-top:6px'><span id='contagem-agentes'>%d "
             "%s</span> <span id='estado-atualizacao' "
             "style='font-size:10px;color:#949494;margin-left:8px' title='A "
             "tabela se atualiza sozinha a cada 30 s, sem recarregar a "
             "pagina'>atualiza a cada 30 s</span></div>"
             % (len(agents), t("agente(s)")))
            + _filtros_da_lista()
            + _filtro_de_etiquetas(filtro_et, valores_et, bool(etiquetas_todos)),
            nome_tela="Manager")

        # Cronometro vivo: atualiza o "ha Ns" das etapas em curso a cada segundo,
        # entre os refreshes de 30s da pagina. String comum (chaves) para
        # nao colidir com o escape de chaves da f-string do html.
        js_ticker = (
            "<script>"
            "function siDur(s){if(s<0)return '?';"
            "var d=Math.floor(s/86400);s-=d*86400;"
            "var h=Math.floor(s/3600);s-=h*3600;"
            "var m=Math.floor(s/60);var x=s-m*60;"
            "if(d)return d+'d '+h+'h';if(h)return h+'h '+m+'m';"
            "if(m)return m+'m';return x+'s';}"
            "function siTick(){var now=Date.now()/1000;"
            "var els=document.getElementsByClassName('cmd-live');"
            "for(var i=0;i<els.length;i++){"
            "var t=parseFloat(els[i].getAttribute('data-since'));"
            "if(!isNaN(t))els[i].textContent=siDur(Math.floor(now-t));}}"
            "setInterval(siTick,1000);siTick();"
            "</script>")

        faixas_pedidos_html = bloco_de_pedidos(faixas_pedidos)
        html = f"""
        <html lang="{lang_html()}"><head><meta charset="UTF-8">{marca.LINK_ICONE_PAINEL}
        <title>Sys-Inspector v{__version__} | Manager</title>
        <style>
            {_CSS_IDENTIDADE}
            .ordem-ctl {{ float:right; font-size:11px; }}
            /* [UX-037] Cabecalho da Manager mais baixo: so margens e espacamentos. */
            .hdr {{ padding:4px 30px; }}
            .hdr .subtitle {{ margin-top:1px; }}
            .hdr .meta > div:first-child {{ margin-top:0 !important; }}
            .filtros-lista, .filtro-etiquetas {{ margin-top:2px !important; }}
            .aviso-etiquetas {{ margin-top:1px !important; }}
            #faixas-topo {{ margin:2px 0 !important; }}
            table.tab-manager {{ margin-top:-6px; }}
            table.tab-manager thead th {{ padding-top:2px; padding-bottom:3px; }}
            table.tab-manager .grp-linha th {{ padding:0 15px 1px 15px; }}
            .selo-etiqueta {{ font-size:10px; color:#c8a2ff; border:1px solid #6b4fa0;
                              border-radius:3px; padding:0 4px; text-decoration:none; }}
            .selo-etiqueta-editar {{ font-size:10px; text-decoration:none; color:#c8d6e5;
                                     background:#1e1e1e; border:1px solid #444; border-radius:9px;
                                     padding:0 6px; white-space:nowrap; }}
            .selo-etiqueta-editar:hover {{ color:#4ec9b0; border-color:#4ec9b0; }}
            table.tab-manager th[data-ordem] {{ cursor:pointer; }}
            table.tab-manager th.ord-asc::after {{ content:" \\25B2"; color:#4ec9b0; font-size:9px; }}
            table.tab-manager th.ord-desc::after {{ content:" \\25BC"; color:#4ec9b0; font-size:9px; }}
            .ordem-ctl a {{ text-decoration:none; color:#949494; margin-left:3px; }}
            .ordem-ctl a:hover {{ color:#4ec9b0; }}
            .ordem-ctl a.fixado {{ color:#ffd166; }}
            /* [F-230] A tabela ocupava 90% e ainda tinha 30px de margem: sobravam
               faixas largas dos dois lados numa tela cuja informacao e horizontal.
               [F-223] table-layout:fixed e o que permite a largura de coluna ser
               respeitada; sem isso o navegador recalcula tudo e o arraste nao gruda. */
            /* [F-223] Largura de cada coluna numa fonte so, como no laudo.
               Com `table-layout:fixed` quem manda e o colgroup (ou a PRIMEIRA
               linha). A linha de agrupamento que este cabecalho ganhou usa
               colspan, entao sem colgroup o navegador derivava tudo dela e as
               larguras individuais eram ignoradas: era por isso que o arraste
               nao pegava e a coluna Action ficava espremida. */
            :root {{
                --m-w-host: 230px;
                --m-w-ip: 150px;
                --m-w-fqdn: 190px;
                --m-w-sev: 150px;
                --m-w-seen: 190px;
                --m-w-next: 130px;
                --m-w-up: 120px;
                --m-w-stat: 150px;
                --m-w-act: 420px;
            }}
            table {{ width: 100%; margin: 12px 0 30px 0; border-collapse: separate;
                     border-spacing: 0 8px; table-layout: fixed; }}
            th {{ text-align: left; color: #a0a0a0; text-transform: uppercase; font-size: 10px; padding: 4px 10px 6px 10px; letter-spacing: 1px; position: relative; }}
            /* [UX-034] Cabecalho preso logo abaixo da barra superior ao rolar,
               com fundo opaco para as linhas nao aparecerem por tras. */
            table.tab-manager thead {{ position: sticky; top: var(--si-menu-altura, 34px); z-index: 5; }}
            table.tab-manager thead th {{ background: #121212; }}
            .sev-rotulos {{ margin-top: 3px; }}
            .sev-rotulo {{ background: transparent; color: #8a8a8a; font-size: 9px !important;
                           font-weight: normal !important; padding: 0 !important;
                           letter-spacing: 0; text-transform: none; }}
            /* Sem `overflow:hidden`: era ele que cortava o texto de estado
               da coluna Action pela metade. Com largura declarada, o
               conteudo quebra em linha em vez de sumir. */
            td {{ padding: 6px 10px; vertical-align: top; word-break: break-word; }}
            /* [F-222] Sem animacao de tamanho nem de posicao. `transform:scale`
               movia a linha inteira sob o cursor, deslocando o alvo do clique no
               instante em que se vai clicar. A mudanca de cor basta para dizer
               qual linha esta sob o mouse, e nao mexe em nada de lugar. */
            tr {{ transition: background 0.15s; }}
            tr:hover {{ background: #2a2d2e !important; }}
            /* [F-223] Alca de arraste na borda direita do cabecalho. */
            .col-grip {{ position:absolute; top:0; right:0; width:6px; bottom:0;
                            cursor:col-resize; user-select:none; }}
            .col-grip:hover {{ background:var(--cyn); opacity:0.5; }}
            /* [F-224] As quatro severidades num bloco so, em vez de quatro colunas
               largas para quatro numeros de um digito. */
            .sev-bloco {{ display:flex; gap:3px; align-items:center; }}
            .sev-cel {{ width:34px; box-sizing:border-box; text-align:center; padding:2px 0;
                        border-radius:3px; font-size:11px; font-weight:bold; }}
            /* [F-228] Last Seen, Next, Uptime e Status respondem a MESMA
               pergunta (o agente esta vivo e em que ritmo). Lidas como quatro
               colunas independentes elas parecem se contradizer; sob um rotulo
               comum, le-se um bloco so. */
            .grp-linha th {{ padding: 0 15px 4px 15px; }}
            .grp-vazio {{ border: none; }}
            .grp-agente {{ text-align:center !important; color:#8ab4f8 !important;
                           font-size:0.7em !important; letter-spacing:2px;
                           border-bottom:1px solid #2f4667; }}
            .col-agente {{ background:rgba(80,120,180,0.05); }}
            td.col-agente {{ background:rgba(80,120,180,0.05); }}
            .btn-view {{ background: #333; color: #fff; text-decoration: none; padding: 6px 12px; font-size: 10px; border-radius: 3px; border: 1px solid #555; transition:0.2s; }}
            /* Icones de acao no MESMO padrao da barra de filtros da aba
               Processes (.filter-btn): emoji "pelado", sem caixa, opacidade
               baixa que sobe e escala no hover. Antes tinham borda/caixa e
               destoavam da linguagem visual do laudo. */
            /* [F-005] Mesma geometria dos filtros da aba Processes (.filter-btn,
               .btn-act): 16px, margem 0 4px, opacidade 0.7, escala 1.2. */
            .btn-ico {{ display:inline-block; text-decoration:none; font-size:16px; margin:0 4px; opacity:0.7; transition:0.2s; line-height:1; vertical-align:middle; }}
            .btn-ico:hover {{ opacity:1; transform:scale(1.2); }}
            .btn-ico:focus-visible {{ opacity:1; outline:2px solid #4ec9b0; outline-offset:2px; border-radius:3px; }}
            /* [F-358] A caveira do cenario era quase invisivel com a
               opacidade e o cinza dos demais icones. */
            /* [F-364] Sem fundo cheio: com o fundo laranja o simbolo
               sumia num quadrado. Contorno laranja e o simbolo claro, no
               tamanho dos outros icones. */
            /* [UX-037] Sem borda: so a caveira laranja. */
            .btn-lab {{ opacity:1; filter:none; background:transparent;
                        color:#ff8c42; border:0; padding:0; font-size:17px; }}
            .btn-lab:hover {{ text-shadow:0 0 8px #ff8c42; }}
            .btn-warn:hover {{ text-shadow:0 0 8px var(--red); }}
            .cmd-badge {{ background:var(--acc); color:#fff; font-size:10px; padding:1px 7px; border-radius:8px; margin-left:4px; text-decoration:none; }}
            .cmd-badge:hover {{ filter:brightness(1.25); }}
            /* Zero continua VISIVEL (D-020), apenas discreto: um controle que
               some deixa o operador sem saber se a fila esta vazia ou se a tela
               parou de reportar. */
            .cmd-badge-zero {{ background:transparent; color:#949494; border:1px solid #3a3a3a; }}
            .cmd-step {{ margin-top:5px; font-size:10px; line-height:1.5; max-width:340px; }}
            .btn-view:hover {{ background: #0078d4; border-color: #0078d4; }}
            /* [UX-028, revisto em 2026-12-03] Hosts recolhidos: cada host numa
               faixa de uma linha (o conteudo principal de cada celula). Uma
               setinha unica, ao lado do titulo Hostname / UUID, recolhe ou
               expande todos. */
            body.hosts-compacto table.tab-manager tr.linha-agente td {{ padding-top:0; padding-bottom:0;
                                                                       height:28px; vertical-align:middle; }}
            /* Altura de linha fixa em todas as colunas: o corte cai sempre no fim
               da primeira linha (sem meia linha a mostra) e os textos de tamanhos
               diferentes ficam centralizados na mesma faixa. So o eixo vertical e
               cortado: os selos de severidade passam da largura da coluna. */
            body.hosts-compacto table.tab-manager tr.linha-agente td > div.cel {{ line-height:28px; height:28px; max-height:28px;
                                                                                 overflow-x:visible; overflow-y:clip; }}
            body.hosts-compacto table.tab-manager tr.linha-agente .ordem-ctl {{ line-height:28px; }}
            body.hosts-compacto table.tab-manager tr.linha-agente td > div.cel * {{ line-height:28px; }}
            #alterna-densidade {{ cursor:pointer; color:#ffd166; font-size:13px; user-select:none;
                                 display:inline-block; width:12px; }}
            #alterna-densidade:focus-visible {{ outline:2px solid #ffd166; outline-offset:2px; }}
            .selo-conteiner {{ font-size:10px; color:#c586c0; border:1px solid #c586c0;
                              border-radius:8px; padding:0 6px; vertical-align:middle; }}
            tr.linha-agente.oculto-visivel {{ opacity:.5; }}
        </style>
        </head><body>
        {cabecalho}
        {aviso_da_acao(self.path)}
        <div id="faixas-topo" style="margin:6px 0">{faixas_agrupadas(faixas_topo)}{faixas_pedidos_html}</div>
        <div id="ocultos-aviso" style="font-size:12px;color:#a0a0a0;margin:2px 0"></div>
        <script>document.addEventListener('DOMContentLoaded',function(){{
          var chave='si_hosts_compacto';
          var el=document.getElementById('alterna-densidade');
          if(!el)return;
          function ler(){{try{{return localStorage.getItem(chave)==='1';}}catch(e){{return false;}}}}
          function gravar(v){{try{{localStorage.setItem(chave,v?'1':'0');}}catch(e){{}}}}
          function aplicar(v){{document.body.classList.toggle('hosts-compacto',v);
            el.innerHTML=v?'&#9656;':'&#9662;';
            el.title=v?'Expandir os detalhes de todos os hosts':'Recolher os detalhes de todos os hosts';
            el.setAttribute('aria-label',el.title);el.setAttribute('aria-expanded',v?'false':'true');}}
          function alternar(ev){{ev.stopPropagation();var v=!document.body.classList.contains('hosts-compacto');aplicar(v);gravar(v);}}
          aplicar(ler());
          el.addEventListener('click',alternar);
          el.addEventListener('keydown',function(ev){{if(ev.key==='Enter'||ev.key===' '){{ev.preventDefault();alternar(ev);}}}});
        }});</script>
        <table class="tab-manager">
            <colgroup>
                <col style="width:var(--m-w-host)">
                <col style="width:var(--m-w-ip)">
                <col style="width:var(--m-w-fqdn)">
                <col style="width:var(--m-w-sev)">
                <col style="width:var(--m-w-seen)">
                <col style="width:var(--m-w-next)">
                <col style="width:var(--m-w-up)">
                <col style="width:var(--m-w-stat)">
                <col style="width:var(--m-w-act)">
            </colgroup>
            <thead>
            <tr class="grp-linha">
                <th colspan="3" class="grp-vazio"></th>
                <th class="grp-vazio"></th>
                <th colspan="4" class="grp-agente">Estado do agente</th>
                <th class="grp-vazio"></th>
            </tr>
            <tr>
                <th data-ordem="host" tabindex="0" title="Nome curto e UUID estavel da origem da captura"><span id="alterna-densidade" role="button" tabindex="0" aria-expanded="true" aria-label="Recolher os detalhes de todos os hosts" title="Recolher os detalhes de todos os hosts">&#9662;</span> Hostname / UUID<span class="col-grip" data-col="--m-w-host"></span></th>
                <th data-ordem="ip" tabindex="0" title="Enderecos deste host. O primeiro e o usado na rota de saida ate o servidor">IP<span class="col-grip" data-col="--m-w-ip"></span></th>
                <th data-ordem="fqdn" tabindex="0" title="Nomes de dominio deste host. O principal em destaque; os demais sao aliases e reverso de DNS">FQDN<span class="col-grip" data-col="--m-w-fqdn"></span></th>
                <th data-ordem="sev" tabindex="0" title="Achados da ultima captura, por severidade">Severidade{rotulos_de_severidade()}<span class="col-grip" data-col="--m-w-sev"></span></th>
                <th class="col-agente" data-ordem="seen" tabindex="0" title="Momento da ultima captura recebida, hora local e UTC">Last Seen<span class="col-grip" data-col="--m-w-seen"></span></th>
                <th class="col-agente" data-ordem="next" tabindex="0" title="AGENDADOR: proxima captura esperada, a partir do ciclo do agente (capture_duration + interval). O agente captura sozinho nessa cadencia; o icone de captura na acao pede uma captura agora, fora do ciclo.">Next / cadencia<span class="col-grip" data-col="--m-w-next"></span></th>
                <th class="col-agente" data-ordem="uptime" tabindex="0" title="Uptime do host (desde o boot) e do agente (desde que subiu)">Uptime<span class="col-grip" data-col="--m-w-up"></span></th>
                <th class="col-agente" data-ordem="status" tabindex="0" title="Estado do AGENTE, nao do host: verde = falou com o servidor dentro do intervalo esperado; vermelho = passou de dois ciclos sem falar">Status do agente<span class="col-grip" data-col="--m-w-stat"></span></th>
                <th title="Abrir relatorio, historico, pedir captura agora, cenario de teste (lab), reiniciar">Action</th>
            </tr></thead>
            <tbody>{rows}</tbody>
        </table>
        {js_ticker}
        {JS_COLUNAS_AJUSTAVEIS}
        {js_acoes_post()}
        {JS_AJUDA}
        {JS_MANAGER_VIVO}
        </body></html>
        """
        # [AUD-215] A Manager inteira pelo catalogo (titulos de coluna, estado do
        # agente, dicas e faixa de cenario), nao so os cabecalhos.
        self.wfile.write(traduzir_html(_traduz_cabecalhos_da_manager(html)).encode('utf-8'))


class ServerController:
    """
    Orchestrates the Server Mode.
    """
    def __init__(self, config, db_handler, shutdown_event):
        self.config = config
        self.db = db_handler
        self.shutdown_event = shutdown_event
        self.logger = logging.getLogger("ServerCtrl")

        # Fila de ingestao: TODA captura passa por ela antes de virar evidencia
        # guardada, venha da rede ou da coleta local. Um so mecanismo para os
        # modos server e live.
        self.queue = IngestQueue(sqldb.destino_da_config(config['storage']))
        # Fila de comandos: o analista pede, o AGENTE recolhe quando fala com o
        # servidor. O servidor nunca inicia conexao com o host inspecionado.
        self.commands = CommandQueue(sqldb.destino_da_config(config['storage']))

        # Aviso ativo. Desligado por padrao: um alerta que sai sem alguem ter
        # pedido e um vazamento, nao uma comodidade.
        self.notifier = Notifier(config)
        # Saida dos achados ao SIEM por syslog CEF (desligada sem a secao siem).
        from src.core.saida_cef import SaidaCEF
        self.siem = SaidaCEF(config, __version__)
        # Inicio do processo, para a tela Saude e o /metrics.
        self.inicio = time.time()
        # Linha do tempo, ao lado das capturas e no mesmo banco.
        self.events = EventStore(sqldb.destino_da_config(config['storage']))
        # [C-184] Quem abriu ou baixou cada captura, no mesmo banco.
        from src.core.acessos import RegistroDeAcessos
        self.acessos = RegistroDeAcessos(sqldb.destino_da_config(config['storage']))
        # [C-065] Rodadas de conformidade (OpenSCAP), gravadas na ingestao.
        from src.core.scap import ScapStore
        self.scap = ScapStore(sqldb.destino_da_config(config['storage']))
        # Chave publica de assinatura de cada agente (confere a assinatura do
        # registro de custodia) e carimbo de tempo RFC 3161, desligado por
        # padrao, numa fila propria que a ingestao nunca espera.
        from src.core.chaves_agentes import ChavesDosAgentes
        from src.core.carimbo_tempo import config_tsa, FilaDeCarimbos
        self.chaves = ChavesDosAgentes(sqldb.destino_da_config(config['storage']))
        self.tsa = config_tsa(config)
        self.carimbos = FilaDeCarimbos(self.db, self.tsa) if self.tsa["enabled"] else None
        if self.carimbos:
            self.logger.info("[TSA] Carimbo de tempo RFC 3161 ligado: %s", self.tsa["url"])
        # [C-116] Heartbeats desde a ultima limpeza do tipo idle.
        self.heartbeats_desde_limpeza = 0
        self.trava_da_limpeza = threading.Lock()
        rede = config.get('network', {}) or {}
        self.public_url = url_publica(rede, self.logger)
        if self.notifier.enabled:
            self.logger.info("[NOTIFY] Alerts enabled from severity %s",
                             self.notifier.min_severity)
        if self.siem.enabled:
            self.logger.info("[SIEM] CEF por %s para %s:%s a partir de %s",
                             self.siem.protocolo, self.siem.host, self.siem.port,
                             self.siem.min_severity)
        # [C-139, F-037, F-449, F-450] Login do PAINEL: varios usuarios, tres
        # perfis, sessao no servidor. Sempre ligado, inclusive em 127.0.0.1:
        # nao existe mais painel aberto. O network.auth antigo (um usuario so,
        # com hash) vira o administrador local de emergencia na primeira
        # subida; sem ele, o 'admin' nasce com senha aleatoria num arquivo 0600.
        # As rotas de ingestao continuam com a credencial do agente.
        auth_cfg = (rede.get('auth') or {})
        self.auth_enabled = True
        self.auth_user = auth_cfg.get('username', 'admin')
        self.auth_hash = auth_cfg.get('password_hash', '') or ''
        pasta_segredos = os.path.dirname(os.path.abspath(caminhos_tls(config)[0]))
        from src.core.autenticacao import Autenticacao, Cofre
        self.autenticacao = Autenticacao(
            sqldb.destino_da_config(config['storage']),
            Cofre(auth_cfg.get('secret_key_path')
                  or os.path.join(pasta_segredos, 'auth-secret.key')),
            self.acessos, auth_cfg)
        feito = self.autenticacao.garantir_admin_inicial(
            auth_cfg, auth_cfg.get('initial_password_file')
            or os.path.join(pasta_segredos, 'dashboard-password'))
        if feito != "mantido":
            self.logger.warning("[AUTH] Administrador do painel %s", feito)
        if auth_cfg.get('enabled') is False:
            self.logger.warning("[AUTH] network.auth.enabled=false ignorado: o painel "
                                "sempre exige login (F-449).")
        self.oidc = None
        oidc_cfg = auth_cfg.get('oidc') or {}
        if oidc_cfg.get('enabled'):
            try:
                from src.core.oidc import ClienteOidc
                self.oidc = ClienteOidc(oidc_cfg, ler_segredo(
                    oidc_cfg.get('client_secret_file'), ''))
                self.logger.info("[OIDC] Login pelo provedor %s ligado", oidc_cfg.get('issuer'))
            except Exception as e:
                self.logger.error("[OIDC] Configuracao recusada, login so local: %s", e)

        # [F-043] Token dos agentes direto no arquivo de configuracao ou num
        # arquivo proprio (server.auth_token_file, 0600), que vence o primeiro.
        srv_cfg = config.get('server', {}) or {}
        self.ingest_token = ler_segredo(srv_cfg.get('auth_token_file'),
                                        srv_cfg.get('auth_token', '') or '')
        # [F-036] Troca do token sem derrubar agentes: o anterior vale ate a data.
        self.token_anterior = (ler_segredo(srv_cfg.get('auth_token_previous_file'),
                                           srv_cfg.get('auth_token_previous', '') or ''),
                               instante_iso(srv_cfg.get('auth_token_previous_until')))
        if not self.ingest_token:
            self.logger.warning(
                "[INGEST] No auth_token configured: ingestion is OPEN. Set "
                "server.auth_token before using this outside a lab.")

        # [F-035] Identidade por agente: porta propria e CA dos agentes.
        self.modo_dos_agentes = str(srv_cfg.get('agent_auth_mode') or 'token').lower()
        self.porta_dos_agentes = int(srv_cfg.get('agent_port') or 0)
        self.validade_do_certificado = int(srv_cfg.get('agent_cert_days') or 90)
        self.certificados = None
        self.ca_dos_agentes = (
            srv_cfg.get('agent_ca_cert') or os.path.join(pasta_segredos, 'agent_ca_cert.pem'),
            srv_cfg.get('agent_ca_key') or os.path.join(pasta_segredos, 'agent_ca_key.pem'))
        if self.modo_dos_agentes not in ('token', 'hibrido', 'mtls'):
            raise RuntimeError("server.agent_auth_mode invalido: %s (token, hibrido ou mtls)"
                               % self.modo_dos_agentes)
        if self.modo_dos_agentes != 'token':
            if not self.porta_dos_agentes:
                raise RuntimeError("server.agent_auth_mode=%s exige server.agent_port: o "
                                   "certificado de cliente nao vai na porta do painel"
                                   % self.modo_dos_agentes)
            from src.core.mtls import Certificados, garantir_ca
            if garantir_ca(*self.ca_dos_agentes):
                self.logger.warning("[MTLS] CA dos agentes criada em %s", self.ca_dos_agentes[0])
            self.certificados = Certificados(
                sqldb.destino_da_config(config['storage']),
                int(srv_cfg.get('agent_cert_transition_hours') or 24))

        # Modelo unico cifrado: para renderizar o snapshot de um agente, o
        # server descriptografa com a chave privada local, se presente. Num
        # cenario zero-knowledge a chave pode nao existir aqui (o analista
        # descriptografa noutro ponto); nesse caso o view avisa.
        self.priv_key = None
        priv_path = config.get('security', {}).get('private_key_path', 'conf/private_key.pem')
        if os.path.exists(priv_path):
            try:
                self.priv_key = load_private_key(priv_path)
            except Exception as e:
                self.logger.error(f"[SECURITY] Failed to load Private Key: {e}")
        else:
            self.logger.warning("[SECURITY] Private Key not found; agent snapshots cannot be rendered here.")

    def decrypt(self, bundle):
        """Descriptografa um bundle cifrado; retorna dict em claro ou None."""
        if not self.priv_key or not bundle:
            return None
        try:
            return decrypt_data(bundle, self.priv_key)
        except Exception as e:
            self.logger.error(f"[SECURITY] Decryption failed: {e}")
            return None

    def _wrap_tls(self, server):
        """
        Protege a porta do servidor com TLS, gerando um certificado
        autoassinado se ainda nao houver um.

        As capturas ja viajam cifradas com a chave do analista, mas o TLS
        protege o que esta ao redor: o token de ingestao, os metadados em claro
        (hostname, endereco, contagem de achados) e o proprio painel, que
        expoe a situacao dos hosts. Sem ele, tudo isso trafega legivel na rede.

        Autoassinado e o padrao para nao exigir uma PKI antes do primeiro uso;
        num ambiente com CA propria basta apontar cert e key na configuracao.
        """
        cert, key = caminhos_tls(self.config)

        try:
            # [AUD-102] Nomes e enderecos extras do certificado autoassinado.
            ensure_self_signed_cert(cert, key, extras=nomes_extras_tls(self.config))
            context = tls_minimo_12(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
            context.load_cert_chain(certfile=cert, keyfile=key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            self.logger.info("[HTTPS] TLS enabled using %s", cert)
            return True
        except Exception as exc:
            # Falha aqui faz run() recusar a subida (D-033). A mensagem dizia
            # "serving plain HTTP", que nao acontece desde que o texto claro
            # saiu do codigo.
            self.logger.error("[HTTPS] Could not enable TLS with %s / %s: %s",
                              cert, key, exc)
            return False

    def run(self):
        """Starts the Server HTTP Daemon."""
        port = self.config['network']['bind_port']

        # Endereco de escuta da configuracao (network.bind_address). Era fixo
        # em 0.0.0.0, e quem configurava 127.0.0.1 para por um proxy na
        # frente expunha o painel em todas as interfaces sem saber.
        endereco = ((self.config.get('network') or {}).get('bind_address')
                    or '0.0.0.0')
        server = ThreadingHTTPServer((endereco, port), ServerHTTPHandler)
        server.controller = self

        # HTTPS e o UNICO transporte deste servidor (D-033). Nao existe ramo
        # de texto claro: nem por configuracao, nem como degradacao quando o
        # TLS falha.
        #
        # A degradacao silenciosa era o pior dos dois desfechos possiveis. O
        # operador pede cifra, o servidor nao consegue ativar, cai para HTTP e
        # segue servindo: a partir dai todos acreditam que a evidencia viaja
        # protegida, e ela nao viaja. Um servidor que NAO SOBE e um problema
        # visivel em trinta segundos; um que serve em claro acreditando-se
        # cifrado pode durar meses.
        if not self._wrap_tls(server):
            self.logger.critical(
                "[HTTPS] Nao foi possivel ativar TLS na porta %s. O servidor "
                "NAO vai subir: esta ferramenta nao serve evidencia forense em "
                "texto claro. Confira server.ssl_cert e server.ssl_key (ou "
                "network.ssl_cert e network.ssl_key), ou "
                "deixe os dois ausentes para que um par autoassinado seja "
                "gerado automaticamente.", port)
            server.server_close()
            raise RuntimeError("TLS indisponivel: o servidor nao sobe em claro")
        self.scheme = "https"

        # [F-035] Porta do painel x porta dos agentes.
        server.papel = "painel" if self.porta_dos_agentes else "ambos"
        t_server = threading.Thread(target=server.serve_forever)
        t_server.daemon = True
        t_server.start()
        servidor_agentes = None
        if self.porta_dos_agentes:
            servidor_agentes = ThreadingHTTPServer((endereco, self.porta_dos_agentes),
                                                   ServerHTTPHandler)
            servidor_agentes.controller = self
            servidor_agentes.papel = "agentes"
            try:
                cert, key = caminhos_tls(self.config)
                if self.certificados is not None:
                    from src.core.mtls import contexto_da_porta_dos_agentes
                    contexto = contexto_da_porta_dos_agentes(cert, key, self.ca_dos_agentes[0])
                else:
                    contexto = tls_minimo_12(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
                    contexto.load_cert_chain(certfile=cert, keyfile=key)
                servidor_agentes.socket = contexto.wrap_socket(servidor_agentes.socket,
                                                               server_side=True)
            except Exception as exc:
                servidor_agentes.server_close()
                server.shutdown()
                raise RuntimeError("TLS da porta dos agentes indisponivel: %s" % exc)
            t_agentes = threading.Thread(target=servidor_agentes.serve_forever)
            t_agentes.daemon = True
            t_agentes.start()
            self.logger.info("[HTTPS] Agent API on port %s (mode %s)", self.porta_dos_agentes,
                             self.modo_dos_agentes)

        # Processador da fila: drena para o armazenamento definitivo em ritmo
        # proprio, para uma rajada de entregas nao bloquear quem esta recebendo.
        # A retencao roda no MESMO laco da ingestao, logo apos gravar: e o
        # unico momento em que se sabe que a captura ja esta salva. Aplica-la em
        # paralelo arriscaria remover algo que ainda estava a caminho do disco.
        politica = RetentionPolicy(self.db.db_path, self.config)
        if politica.preserves_everything:
            self.logger.warning(
                "[RETENTION] Modo forense: nada sera apagado. O disco cresce "
                "sem limite, e essa e a escolha correta para investigacao.")
        else:
            self.logger.info("[RETENTION] Modo seguranca: payload mantido por "
                             "%dd, teto de %dMB, %d por agente. A cadeia de "
                             "custodia e preservada por lapide.",
                             politica.max_age_days, politica.max_total_mb,
                             politica.max_per_agent)

        def _registrar_eventos(snap_id, agent_uuid, payload):
            """
            Deriva a linha do tempo da captura recem-gravada.

            Acontece na ingestao porque e o unico momento em que o servidor ja
            tem a chave e o dado junto; derivar sob demanda obrigaria a
            decifrar tudo de novo a cada abertura da tela.
            """
            dados = self.decrypt(payload.get("bundle"))
            falhou = bool(dados is None and self.priv_key
                          and payload.get("bundle"))
            # [C-171] Confere a custodia na gravacao: conteudo contra o digest,
            # elo com a anterior do mesmo agente, continuidade da chave. Roda
            # mesmo sem a chave do analista (o conteudo fica "nao conferido").
            try:
                registro = payload.get("custody") or {}
                assinatura = None
                try:
                    if payload.get("agent_public_key"):
                        self.chaves.primeiro_uso(agent_uuid, payload["agent_public_key"],
                                                 registro)
                    assinatura = conferir_assinatura(registro, self.chaves.chave(agent_uuid))
                except Exception as e:
                    self.logger.error("[CUSTODY] Signature check failed for %s: %s",
                                      snap_id, e)
                resultado = conferir_na_ingestao(
                    payload.get("custody"), dados,
                    self.db.get_previous_custody(agent_uuid, snap_id),
                    falha_decifragem=falhou, assinatura=assinatura)
                resultado["carimbo"] = {"estado": C_PENDENTE if self.carimbos else C_DESLIGADO}
                self.db.set_custody_check(snap_id, resultado)
                if self.carimbos and registro.get("digest"):
                    self.carimbos.pedir(snap_id)
                if resultado.get("problemas"):
                    self.logger.warning("[CUSTODY] Capture %s of %s: %s",
                                        snap_id, agent_uuid,
                                        "; ".join(resultado["problemas"]))
            except Exception as e:
                self.logger.error("[CUSTODY] Check failed for %s: %s",
                                  snap_id, e)
            if not dados:
                return
            host = payload.get("host") or {}
            try:
                itens = itens_para_alerta(dados)
                if itens:
                    r = self.notifier.notify(
                        host.get("hostname") or agent_uuid, itens,
                        url="%s/agent/%s" % (self.public_url, agent_uuid),
                        origem=origem_da_escalada(dados))
                    if r.get("sent"):
                        self.logger.info("[NOTIFY] %s", r)
            except Exception as e:
                self.logger.error("[NOTIFY] Failed: %s", e)
            if self.siem.enabled:
                link = "%s/agent/%s?capture=%s" % (self.public_url, agent_uuid, snap_id)
                # Fila propria: receptor lento ou fora do ar nao segura a ingestao.
                self.siem.enfileirar(host.get("hostname") or agent_uuid, agent_uuid, snap_id,
                                     itens_para_alerta(dados), url=link)
            desvio = float((payload.get("host") or {}).get("clock_offset", 0.0))
            n = self.events.add(events_from_capture(dados, agent_uuid,
                                                    snap_id, desvio))
            if isinstance(dados.get("scap"), dict):
                try:
                    self.scap.add(agent_uuid, snap_id, dados["scap"])
                except Exception as e:
                    self.logger.error("[SCAP] Run of capture %s not stored: %s",
                                      snap_id, e)
            if n:
                self.logger.debug("[EVENTS] %d event(s) from capture %s",
                                  n, snap_id)

        def _drain():
            ciclos = 0
            while not self.shutdown_event.is_set():
                try:
                    done = process_batch(self.queue, self.db,
                                         on_stored=_registrar_eventos)
                    if done:
                        self.logger.info("[INGEST] %d capture(s) stored from the queue", done)
                except Exception as e:
                    self.logger.error(f"[INGEST] Queue processing error: {e}")

                # Nao a cada volta: varrer o banco a cada 3s custaria mais que o
                # espaco que economiza.
                ciclos += 1
                if ciclos % 100 == 0:
                    try:
                        r = politica.apply()
                        if r.get("purged"):
                            self.logger.info(
                                "[RETENTION] %d capture(s) purged (chain kept "
                                "by tombstone)", r["purged"])
                    except Exception as e:
                        self.logger.error("[RETENTION] Failed: %s", e)

                self.shutdown_event.wait(3)

        t_queue = threading.Thread(target=_drain)
        t_queue.daemon = True
        t_queue.start()

        self.logger.info(f"[HTTPS] Server Manager listening on port {port}")
        self.logger.info(f"[INFO] Dashboard available at https://<server-ip>:{port}")

        try:
            while not self.shutdown_event.is_set():
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            self.logger.info("[MODE] Stopping Server...")
            server.shutdown()
            if servidor_agentes is not None:
                servidor_agentes.shutdown()
