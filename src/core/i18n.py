# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/i18n.py
# DESCRIPTION: Interface language of the server screens and of the executive
#              report (F-062). Portuguese is the base text, written in the code
#              as it always was; the English catalog maps each Portuguese text
#              to its translation. A text with no translation comes out in
#              Portuguese, so a forgotten entry is visible and never empty.
#              The pt-BR catalog (PORTUGUES) maps the same base text to its
#              accented form; the base text stays US-ASCII and is the key of
#              both catalogs. Only screen text goes through t(): data from
#              the collection, CSV and JSON keep the base text.
#
#              The language is chosen per request, in this order: ?lang= in the
#              address, the si_lang cookie (set by the PT / EN switch of the
#              menu), general.language in the configuration, Accept-Language,
#              and pt-BR. It lives in a thread-local value, because the server
#              answers each request in its own thread.
#
# NOTES:       Compatible with Python 3.6. Strings in US-ASCII, like the rest
#              of the code: the Portuguese base text has no accents, and the
#              accented forms are written as \u escapes.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html as _html
import re
import threading

try:
    from http.cookies import SimpleCookie
except ImportError:  # pragma: no cover
    SimpleCookie = None
try:
    import urllib.parse as _urlparse
except ImportError:  # pragma: no cover
    _urlparse = None

PT = "pt-BR"
EN = "en"
IDIOMAS = (PT, EN)
NOME_DO_COOKIE = "si_lang"

_local = threading.local()


def normalizar(valor):
    """pt-BR, en ou None para um texto de idioma qualquer."""
    texto = str(valor or "").strip().lower().replace("_", "-")
    if texto.startswith("en"):
        return EN
    if texto.startswith("pt"):
        return PT
    return None


def definir(idioma):
    """Idioma do pedido em andamento nesta thread."""
    _local.idioma = normalizar(idioma) or PT


def atual():
    """Idioma do pedido em andamento; pt-BR fora de um pedido."""
    return getattr(_local, "idioma", PT)


def idioma_do_pedido(caminho, cabecalhos, config=None):
    """
    Idioma escolhido para um pedido HTTP.

    PARAMETER caminho: self.path (com a consulta).
    PARAMETER cabecalhos: mapeamento dos cabecalhos do pedido.
    PARAMETER config: configuracao do servidor (general.language).
    """
    if _urlparse is not None:
        consulta = _urlparse.parse_qs(_urlparse.urlparse(caminho or "").query)
        escolhido = normalizar((consulta.get("lang") or [""])[0])
        if escolhido:
            return escolhido
    bruto = (cabecalhos.get("Cookie") or "") if cabecalhos else ""
    if bruto and SimpleCookie is not None:
        biscoito = SimpleCookie()
        try:
            biscoito.load(bruto)
        except Exception:
            biscoito = {}
        if NOME_DO_COOKIE in biscoito:
            escolhido = normalizar(biscoito[NOME_DO_COOKIE].value)
            if escolhido:
                return escolhido
    geral = ((config or {}).get("general") or {}).get("language")
    if normalizar(geral):
        return normalizar(geral)
    aceita = (cabecalhos.get("Accept-Language") or "") if cabecalhos else ""
    primeiro = aceita.split(",")[0].split(";")[0]
    return normalizar(primeiro) or PT


def t(texto, idioma=None):
    """Texto no idioma do pedido. Sem traducao, o texto base (portugues)."""
    idioma = idioma or atual()
    if idioma == EN:
        return INGLES.get(texto, texto)
    return PORTUGUES.get(texto, texto)


# [Rodada I] Trechos do HTML: marcacao, comentario e texto entre elas.
# [AUD-196] script e style entram inteiros, com o conteudo: um "<" de uma
# comparacao em JavaScript nao abre marcacao nem engole o fechamento.
_PEDACOS_HTML = re.compile(r"(<!--.*?-->|<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<[^>]*>)",
                           re.S | re.I)
_BLOCO_INTEIRO = re.compile(r"^<(script|style)\b.*</\1\s*>$", re.S | re.I)
_ABRE_FECHA = re.compile(r"^<\s*(/?)\s*([A-Za-z0-9]+)")
_ATRIBUTO = re.compile(r"""(\s(?:title|placeholder|aria-label)=)(['"])([^'"<>]*)\2""")
# Dentro destes elementos o texto e dado (coleta, codigo, script), nunca rotulo.
_SEM_TRADUCAO = ("td", "code", "pre", "script", "style", "textarea", "kbd", "samp")


_VALOR = re.compile(r"%[sd]")
# [AUD-195] Texto mais longo que isto nao passa pelos moldes: nenhuma frase do
# catalogo chega perto, e o casamento com varios grupos cresce com o tamanho.
_MOLDE_TETO = 300
_MOLDES = None
_MOLDES_TRAVA = threading.Lock()


def _molde_de(chave):
    """Regex do molde: %d so casa numero, %s casa texto sem quebra de linha."""
    partes = _VALOR.split(chave)
    valores = _VALOR.findall(chave)
    padrao = "^" + re.escape(partes[0])
    for valor, parte in zip(valores, partes[1:]):
        padrao += (r"(-?\d+)" if valor == "%d" else r"([^\n]*?)") + re.escape(parte)
    return re.compile(padrao + "$"), tuple(p for p in partes if p.strip())


def _moldes():
    """
    Chaves com %s ou %d viram moldes: o no de texto que casa com o molde e
    traduzido e os valores entram como vieram (dado nao se traduz). Molde
    com menos de 8 letras fixas fica de fora, para nao casar com qualquer
    coisa. [AUD-197] Montados uma vez, sob trava, numa tupla imutavel.
    """
    global _MOLDES
    if _MOLDES is None:
        with _MOLDES_TRAVA:
            if _MOLDES is None:
                lista = []
                for chave in INGLES:
                    if not _VALOR.search(chave) or "%%" in chave:
                        continue
                    if len(re.sub(r"[^A-Za-z]", "", _VALOR.sub("", chave))) < 8:
                        continue
                    padrao, fixos = _molde_de(chave)
                    lista.append((padrao, fixos, chave))
                _MOLDES = tuple(lista)
    return _MOLDES


def _pelo_molde(texto, idioma):
    """Texto traduzido pelo molde que casar, ou None."""
    if len(texto) > _MOLDE_TETO:
        return None
    for padrao, fixos, chave in _moldes():
        # [AUD-195] O regex so roda quando todos os trechos fixos estao no texto.
        if not all(f in texto for f in fixos):
            continue
        m = padrao.match(texto)
        if m:
            destino = _VALOR.sub("%s", t(chave, idioma))
            try:
                return destino % m.groups()
            except (TypeError, ValueError):
                return None
    return None


def _troca(texto, idioma):
    """Texto do catalogo no idioma, ou None se o texto nao e uma chave nem casa com um molde."""
    chave = _html.unescape(texto)
    if chave in INGLES or chave in PORTUGUES:
        return _html.escape(t(chave, idioma), quote=False)
    novo = _pelo_molde(chave, idioma)
    if novo is None or novo == chave:
        return None
    return _html.escape(novo, quote=False)


def _atributo(a, idioma):
    """title, placeholder ou aria-label traduzido pelo catalogo, ou como veio."""
    novo = _troca(a.group(3).strip(), idioma) if a.group(3).strip() else None
    if novo is None:
        return a.group(0)
    return "%s%s%s%s" % (a.group(1), a.group(2),
                         novo.replace(a.group(2), "&#39;" if a.group(2) == "'" else "&quot;"),
                         a.group(2))


def traduzir_html(pagina, idioma=None):
    """
    Troca no HTML pronto, pelo catalogo, cada no de texto e cada title,
    placeholder e aria-label que for por inteiro uma chave (espacos das bordas
    mantidos). Texto e atributos dentro de td, code, pre, script, style,
    textarea, kbd e samp ficam como estao: ali vai dado da coleta, que nunca
    se traduz.
    """
    idioma = idioma or atual()
    pedacos = _PEDACOS_HTML.split(pagina or "")
    dentro = dict((nome, 0) for nome in _SEM_TRADUCAO)
    for i, pedaco in enumerate(pedacos):
        if not pedaco:
            continue
        if i % 2:
            if pedaco.startswith("<!--") or _BLOCO_INTEIRO.match(pedaco):
                continue
            m = _ABRE_FECHA.match(pedaco)
            if not m:
                continue
            nome = m.group(2).lower()
            if nome in dentro and not pedaco.rstrip().endswith("/>"):
                dentro[nome] = max(0, dentro[nome] + (-1 if m.group(1) else 1))
            # [AUD-196] Atributo de tag dentro (ou de abertura) de area de dado fica como veio.
            if any(dentro.values()):
                continue
            if "title=" in pedaco or "placeholder=" in pedaco or "aria-label=" in pedaco:
                pedacos[i] = _ATRIBUTO.sub(lambda a: _atributo(a, idioma), pedaco)
            continue
        if any(dentro.values()):
            continue
        miolo = pedaco.strip()
        if not miolo:
            continue
        novo = _troca(miolo, idioma)
        if novo is not None:
            ini = pedaco.index(miolo)
            pedacos[i] = pedaco[:ini] + novo + pedaco[ini + len(miolo):]
    return "".join(pedacos)


def seletor_de_idioma():
    """
    Links PT / EN do menu. Gravam o cookie e recarregam a mesma pagina, sem
    perder a captura nem os filtros da URL.
    """
    partes = []
    for codigo, rotulo in ((PT, "PT"), (EN, "EN")):
        marca = ("font-weight:bold;color:#fff" if atual() == codigo
                 else "color:#4ec9b0")
        partes.append(
            "<a href='#' class='navlink si-lang' data-lang='%s' style='%s' "
            "title='%s' onclick=\"document.cookie='%s=%s;path=/;samesite=strict';"
            # [AUD-079] O ?lang= da URL vence o cookie: so recarregar mantinha
            # o idioma antigo. Troca o parametro, se houver, e recarrega.
            # [UX-043] window.URL: no onclick inline o nome URL resolve primeiro
            # como document.URL (texto), e o construtor sem window quebrava o clique.
            "var u=new window.URL(location.href);if(u.searchParams.has('lang'))"
            "{u.searchParams.set('lang','%s');location.href=u.toString();}"
            "else{location.reload();}return false;\">%s</a>"
            % (codigo, marca, t("Idioma da interface"), NOME_DO_COOKIE, codigo,
               codigo, rotulo))
    return "<span class='si-idiomas' style='margin-left:8px'>%s</span>" % (
        "<span style='color:#a0a0a0'>|</span>".join(partes))


# ------------------------------------------------------------------------------
# CATALOGO INGLES (texto base em portugues -> ingles)
# ------------------------------------------------------------------------------
INGLES = {
    # Menu e moldura
    "Hosts": "Hosts",
    "Linha do tempo": "Timeline",
    "Capturas / Coletas": "Captures / Collections",
    "Fila": "Queue",
    "Registro de comandos": "Command log",
    "Cenarios": "Scenarios",
    "Capacidades": "Capabilities",
    "Fontes": "Sources",
    "Retencao": "Retention",
    "Agente ocioso": "Idle agent",
    "vitais e escalada": "vitals and escalation",
    "Vitais, alarmes de arquivo, rede e escalada deste agente":
        "Vitals, file alarms, network and escalation of this agent",
    "Ajustes da escalada gravados: o agente aplica no proximo check-in.":
        "Escalation settings saved: the agent applies them on the next check-in.",
    "Sugestoes dispensadas.": "Suggestions dismissed.",
    "Retencao: pedido aplicado; ver o resultado no log do servidor e os numeros abaixo.":
        "Retention: request applied; see the result in the server log and the numbers below.",
    "Vitais do host e saude do agente": "Host vitals and agent health",
    "Alarmes de arquivo": "File alarms",
    "Rede (contadores do kernel)": "Network (kernel counters)",
    "Sugestoes de captura": "Capture suggestions",
    "Escalada deste agente": "Escalation of this agent",
    "Pedir captura agora": "Request a capture now",
    "Dispensar sugestoes": "Dismiss suggestions",
    "Gravar ajustes deste agente": "Save this agent's settings",
    "definido para este agente": "set for this agent",
    "vem do config.yaml do agente": "comes from the agent's config.yaml",
    "usar o global": "use the global value",
    "Capturas completas": "Full captures",
    "Capturas de escalada": "Escalation captures",
    "Relogio nao medido (sem chrony) em:": "Clock not measured (no chrony) on:",
    "A ordem entre eventos de hosts diferentes pode estar errada por esse desvio.":
        "The order between events of different hosts may be wrong by that offset.",
    "arquivo vigiado apareceu ou sumiu": "watched file appeared or vanished",
    "arquivo vigiado mudou": "watched file changed",
    "sugestao(oes) de captura": "capture suggestion(s)",
    "heartbeat ha %s": "heartbeat %s ago",
    "observado em": "observed at",
    "Cobertura ATT&CK": "ATT&CK coverage",
    "dias": "days", "no total": "in total", "por agente": "per agent", "ou": "or",
    "sem limite": "no limit", "nao informado": "not informed",
    "Para que serve: controlar quanto do banco do servidor cada tipo de captura ocupa, e quando o conteudo antigo sai.":
        "What it is for: control how much of the server database each capture type takes, and when old content leaves.",
    "Quando usar: o banco cresce mais que o disco aguenta, ou uma investigacao terminou e o conteudo dela nao precisa mais ficar.":
        "When to use it: the database grows beyond what the disk holds, or an investigation ended and its content no longer needs to stay.",
    "Lapide: o conteudo pesado da captura sai; o digest, a assinatura e o carimbo ficam, e a cadeia de custodia continua conferivel.":
        "Tombstone: the heavy content of the capture leaves; the digest, the signature and the stamp stay, and the custody chain stays verifiable.",
    "Limpeza manual: com N dias, sai o que tem mais de N dias; com o campo vazio, valem os limites do tipo (idade, total e por agente).":
        "Manual cleanup: with N days, what is older than N days leaves; with the field empty, the limits of the type apply (age, total and per agent).",
    "sem heartbeat": "no heartbeat",
    "Capturas de cenario de teste": "Test scenario captures",
    "Heartbeats do agente ocioso": "Idle agent heartbeats",
    "automatico ligado": "automatic on",
    "automatico desligado": "automatic off",
    "ligar o automatico": "turn automatic on",
    "desligar o automatico": "turn automatic off",
    "Limpeza manual": "Manual cleanup",
    "Idioma da interface": "Interface language",
    "Voltar": "Back",
    # Avisos de volta das acoes
    "Pedido enfileirado: o agente executa no proximo check-in.":
        "Request queued: the agent runs it on its next check-in.",
    "Pedido recusado: ja existe um igual em andamento para este agente, ou o "
    "comando nao e permitido.":
        "Request refused: an identical one is already in progress for this "
        "agent, or the command is not allowed.",
    "Pedido cancelado.": "Request cancelled.",
    "Pedidos que aguardavam foram cancelados.": "Waiting requests were cancelled.",
    "Prioridade alterada.": "Priority changed.",
    "A acao falhou no servidor: ver o log do servidor.":
        "The action failed on the server: see the server log.",
    "Nova cadencia enfileirada: o agente aplica no proximo check-in e grava no "
    "config.yaml dele.":
        "New cadence queued: the agent applies it on its next check-in and "
        "writes it to its config.yaml.",
    "Cadencia recusada: capture_every precisa ser 0 ou de 60 a 604800 segundos.":
        "Cadence refused: capture_every must be 0 or 60 to 604800 seconds.",
    # Paginas de erro
    "Erro": "Error",
    "Codigo HTTP": "HTTP status",
    "Esta acao so e aceita pelos botoes do painel (POST). Abrir o endereco dela "
    "numa aba nao enfileira nada.":
        "This action is only accepted from the panel buttons (POST). Opening "
        "its address in a tab queues nothing.",
    "Acao recusada: o pedido nao saiu deste painel.":
        "Action refused: the request did not come from this panel.",
    "Identificador invalido.": "Invalid identifier.",
    "Agente nao encontrado, ou nenhuma captura recebida dele ainda.":
        "Agent not found, or no capture received from it yet.",
    "Pagina nao encontrada.": "Page not found.",
    "Nenhuma captura deste agente ainda.": "No captures from this agent yet.",
    "Agente nao encontrado.": "Agent not found.",
    "Informe as duas capturas a comparar.": "Give the two captures to compare.",
    "Captura nao encontrada para este agente.": "Capture not found for this agent.",
    "Captura nao encontrada, ou nao foi possivel decifra-la.":
        "Capture not found, or it could not be decrypted.",
    "Processo nao encontrado nesta captura.": "Process not found in this capture.",
    "PID ou captura invalidos.": "Invalid PID or capture.",
    "Este painel exige usuario e senha.": "This panel requires a user and password.",
    # Manager
    "Hostname / UUID": "Hostname / UUID",
    "Severidade": "Severity",
    "Next / cadencia": "Next / cadence",
    "Status do agente": "Agent status",
    "agente(s)": "agent(s)",
    "Detalhe de todos os processos": "Detail of all processes",
    # Cadencia
    "Cadencia de captura": "Capture cadence",
    "cadencia nao informada pelo agente": "cadence not reported by the agent",
    "captura a cada ciclo (modo ocioso desligado)":
        "captures every cycle (idle mode off)",
    "so por pedido (cadencia desligada)": "on request only (cadence off)",
    "captura a cada": "captures every",
    "Captura a cada (segundos, 0 ou 60 a 604800)":
        "Capture every (seconds, 0 or 60 to 604800)",
    "Modo ocioso": "Idle mode",
    "manter como esta": "keep as is",
    "ligado": "on",
    "desligado": "off",
    "aplicar a todos os agentes": "apply to all agents",
    "enfileirar": "queue",
    "Com o modo ocioso ligado, o agente so conversa com o servidor a cada ciclo e "
    "faz a captura pesada na cadencia abaixo (0 desliga: so por pedido). Com ele "
    "desligado, captura a cada ciclo e a cadencia nao se aplica. O agente valida "
    "o pedido, grava daemon.capture_every e daemon.idle_mode no proprio "
    "config.yaml e rele a configuracao; o desfecho aparece no Registro de "
    "comandos.":
        "With idle mode on, the agent only talks to the server each cycle and "
        "runs the heavy capture at the cadence below (0 turns it off: on request "
        "only). With it off, it captures every cycle and the cadence does not "
        "apply. The agent validates the request, writes daemon.capture_every and "
        "daemon.idle_mode to its own config.yaml and reloads the configuration; "
        "the outcome shows in the Command log.",
    "Ver e mudar a cadencia de captura deste agente":
        "See and change the capture cadence of this agent",
    # Relatorio executivo
    "Relatorio executivo": "Executive report",
    "Relatorio executivo desta captura": "Executive report of this capture",
    "Host": "Host",
    "Captura": "Capture",
    "Gerado por": "Generated by",
    "Situacao do host nesta captura": "Host status in this capture",
    "Acao imediata: ha achado critico.": "Immediate action: there is a critical finding.",
    "Investigar hoje: ha achado de severidade alta.":
        "Investigate today: there is a high severity finding.",
    "Acompanhar: ha achados de severidade media.":
        "Follow up: there are medium severity findings.",
    "Sem achado que peca acao nesta captura.":
        "No finding that calls for action in this capture.",
    "Achados por severidade": "Findings by severity",
    "O que pede acao": "What calls for action",
    "Achado": "Finding",
    "O que fazer": "What to do",
    "O que a acao destroi": "What the action destroys",
    "sem recomendacao registrada no achado": "no recommendation recorded in the finding",
    "e mais %d achado(s) no relatorio tecnico.":
        "and %d more finding(s) in the technical report.",
    "Antes de conter": "Before containment",
    "O host pede aquisicao de memoria antes de qualquer acao de contencao.":
        "The host calls for memory acquisition before any containment action.",
    "Integridade da captura": "Capture integrity",
    "Assinatura e encadeamento conferidos na gravacao.":
        "Signature and chain checked when stored.",
    "A conferencia da custodia apontou problema: ver o relatorio tecnico.":
        "The custody check reported a problem: see the technical report.",
    "Captura gravada sem registro de custodia.":
        "Capture stored without a custody record.",
    "Custodia nao conferida na gravacao desta captura.":
        "Custody not checked when this capture was stored.",
    "O que nao foi medido": "What was not measured",
    "Todos os coletores concluiram.": "All collectors finished.",
    "Desfecho dos coletores nao registrado nesta captura.":
        "Collector outcome not recorded in this capture.",
    "coletor(es) nao concluiram; a ausencia de achado deles nao significa nada "
    "encontrado:":
        "collector(s) did not finish; the absence of findings from them does not "
        "mean nothing was found:",
    "Captura feita com o cenario de teste em execucao: os achados misturam "
    "artefatos plantados pelo teste com o que mais acontecia no host.":
        "Capture taken with the test scenario running: the findings mix "
        "artifacts planted by the test with whatever else was happening on the "
        "host.",
    "Relatorio tecnico": "Technical report",
    "Captura disparada por escalada": "Capture triggered by escalation",
    "Imprimir / PDF": "Print / PDF",
    # Rodada H (2026-12-04): etiquetas, tela Saude.
    "Ambiente": "Environment",
    "Criticidade": "Criticality",
    "Dono": "Owner",
    "Etiquetas": "Labels",
    "Gravar": "Save",
    "Letras, numeros, espaco e . _ @ -, ate 40 caracteres. Campo vazio remove a etiqueta.":
        "Letters, digits, space and . _ @ -, up to 40 characters. An empty field removes "
        "the label.",
    "Voltar para Hosts": "Back to Hosts",
    "limpar filtro": "clear filter",
    "todos": "all",
    "Etiquetas gravadas.": "Labels saved.",
    "Saude": "Health",
    "Saude do servidor": "Server health",
    "As mesmas metricas saem em /metrics, no formato do Prometheus (lido tambem pelo "
    "OpenTelemetry Collector), com um token da tela Conta no cabecalho Authorization: "
    "Bearer.":
        "The same metrics are served at /metrics in Prometheus format (also read by the "
        "OpenTelemetry Collector), with a token from the Account screen in the "
        "Authorization: Bearer header.",
    "Metrica": "Metric",
    "Rotulos": "Labels",
    "Valor": "Value",
    "Descricao": "Description",
    # [UX-034] Severidade com os nomes do filtro de criticidade.
    "Critica": "Critical",
    "Alta": "High",
    "Media": "Medium",
    "Baixa": "Low",
    "Nenhum host tem etiquetas ainda: cadastre pelo icone de etiqueta na linha do host "
    "(coluna Hostname / UUID).":
        "No host has labels yet: add them with the label icon on the host row "
        "(Hostname / UUID column).",
    "Host(s):": "Host(s):",
    "nao identificado": "not identified",
    "todos os hosts": "all hosts",
    "todas": "all",
    "Busca": "Search",
    "comando, caminho, usuario": "command, path, user",
    "Filtrar": "Filter",
    "Pagina": "Page",
    "de": "of",
    "linhas": "rows",
    "capturas": "captures",
    "pior severidade:": "worst severity:",
    "ultima captura": "latest capture",
    "calendario deste host": "calendar of this host",
    "linha do tempo deste host": "timeline of this host",
    "Hosts neste mes": "Hosts this month",
    "Hosts no mes": "Hosts this month",
    "Calendario do mes": "Month calendar",
    "Todos os hosts": "All hosts",
    "Abrir": "Open",
    "Importancia": "Importance",
    "Status": "Status",
    "Todos": "All",
    "Ativos": "Active",
    "Mudos": "Silent",
    "Todas": "All",
    "Alta+": "High+",
    "Media+": "Medium+",
    "Com achados": "With findings",
    "Severidade dos achados": "Findings severity",
    "Etiquetas do host:": "Host labels:",
    "hostname, IP ou FQDN": "hostname, IP or FQDN",
    "+ etiqueta": "+ label",
    "etiquetas": "labels",
    "Ultimo contato (hora local)": "Last contact (local time)",
    "Ha quanto tempo": "How long ago",
    "sem achados": "no findings",
    "nao informada": "not reported",
    "nao medido": "not measured",
    "Ultimo contato por host": "Last contact per host",
    "Estado": "State",
    "Ultimo contato": "Last contact",
    "Nenhum agente registrado.": "No agent registered.",
    "Metricas tecnicas (/metrics)": "Technical metrics (/metrics)",
    "Servidor": "Server",
    "no ar ha": "up for",
    "Agentes": "Agents",
    "ativos": "active",
    "mudos": "silent",
    "Achados (ultima captura de cada host)": "Findings (latest capture of each host)",
    "Capturas guardadas": "Stored captures",
    "fila de ingestao": "ingest queue",
    "pendentes": "pending",
    "com falha": "failed",
    "SIEM": "SIEM",
    "eventos enviados": "events sent",
    "erros": "errors",
    "descartados": "dropped",
    "Banco": "Database",
    "livre no disco": "free on disk",
    "agente ativo": "agent active",
    "agente mudo": "agent silent",
    # Telas do agente ocioso, retencao, cenarios e cobertura (Rodada I)
    "Automatico": "Automatic",
    "Banco local": "Local database",
    "Boot do host": "Host boot",
    "Carga (1, 5, 15 min)": "Load (1, 5, 15 min)",
    "Descritores abertos do agente": "Agent open descriptors",
    "Detectada por": "Detected by",
    "Disco": "Disk",
    "Exercitada pelo cenario": "Exercised by the scenario",
    "Falhas de entrega seguidas": "Consecutive delivery failures",
    "Fila local nao entregue": "Local queue not delivered",
    "Heartbeats nao entram na cadeia e saem por linha. A limpeza automatica das capturas vem "
    "desligada: apagar evidencia sozinho nao e decisao de software.":
        "Heartbeats are not part of the chain and are removed row by row. Automatic cleanup of captures "
        "ships disabled: deleting evidence on its own is not a software decision.",
    "Limites do tipo:": "Type limits:",
    "Limpar agora o anterior a": "Clean up now anything older than",
    "Limpar agora? Capturas viram lapide (o conteudo sai, digest e assinatura ficam); heartbeats saem "
    "de vez.":
        "Clean up now? Captures become tombstones (the content goes, digest and signature stay); "
        "heartbeats are removed for good.",
    "Memoria disponivel": "Available memory",
    "Memoria do agente (RSS)": "Agent memory (RSS)",
    "Modo da retencao:": "Retention mode:",
    "Nenhum alarme de arquivo informado ainda (agente antigo, ou heartbeat desligado).":
        "No file alarm reported yet (old agent, or heartbeat disabled).",
    "Nenhuma sugestao pendente.": "No pending suggestion.",
    "No modo forensic nada e apagado, nem pela limpeza manual.":
        "In forensic mode nothing is deleted, not even by manual cleanup.",
    "Nome e tatica": "Name and tactic",
    "O que o cenario de teste exercita contra o que a ferramenta detecta. Tecnica exercitada e nao "
    "detectada e lacuna medida; detectada e nao exercitada ainda nao tem prova pelo cenario. A "
    "afericao de cada rodada, na captura do cenario, diz se a deteccao de fato aconteceu.":
        "What the test scenario exercises against what the tool detects. A technique exercised and not "
        "detected is a measured gap; one detected and not exercised has no proof from the scenario yet. "
        "The check of each round, in the scenario capture, says whether the detection actually happened.",
    "O valor em vigor aparece em negrito, com a origem. O global e o config.yaml do agente "
    "(daemon.escalation), informado no heartbeat. Campo vazio volta ao global. O agente recebe os "
    "ajustes no proximo check-in. O intervalo minimo e obrigatorio no modo auto: sem ele, um host em "
    "carga sustentada pediria captura a cada heartbeat.":
        "The value in force is shown in bold, with its origin. The global value is the agent config.yaml "
        "(daemon.escalation), reported in the heartbeat. An empty field goes back to the global value. "
        "The agent receives the settings at the next check-in. The minimum interval is mandatory in auto "
        "mode: without it, a host under sustained load would ask for a capture at every heartbeat.",
    "Recebido em": "Received at",
    "Sem contadores de rede ainda.": "No network counters yet.",
    "Sem heartbeat recebido.": "No heartbeat received.",
    "Sessoes abertas": "Open sessions",
    "Situacao": "Status",
    "Sockets TCP em uso por heartbeat": "TCP sockets in use per heartbeat",
    "Sockets TCP em uso: ultimo %s, maior %s no periodo; TIME_WAIT %s; orfaos %s; %d heartbeats.":
        "TCP sockets in use: last %s, highest %s in the period; TIME_WAIT %s; orphans %s; %d heartbeats.",
    "Tecnica": "Technique",
    "Tipo": "Type",
    "Ultima captura pesada ha": "Last full capture",
    "Ultimo boot": "Last boot",
    "Uso": "Usage",
    "Verde: inalterado desde a base. Ambar: o arquivo mudou nas ultimas 24 h. Vermelho: apareceu ou "
    "sumiu nas ultimas 24 h. Cinza: nao existe neste host. So o que muda vai ao servidor.":
        "Green: unchanged since the baseline. Amber: the file changed in the last 24 h. Red: it appeared "
        "or disappeared in the last 24 h. Grey: it does not exist on this host. Only what changes goes to "
        "the server.",
    "alterado": "changed",
    "ausente": "absent",
    "conteudo:": "content:",
    "desligada": "off",
    "dias (vazio: limites do tipo)": "days (empty: type limits)",
    "inalterado": "unchanged",
    "lapides": "tombstones",
    "ligada": "on",
    "limpar": "clean up",
    "mais antigo:": "oldest:",
    "nenhum artefato": "no artifact",
    "nenhum detector": "no detector",
    "origem:": "origin:",
    "registros": "records",
    "reinicio com parada limpa": "restart with a clean stop",
    "reiniciou sem parada limpa do agente": "restarted without a clean agent stop",
    "sem verbete": "no entry",
    "ultima mudanca:": "last change:",
    # Tela Relatorios e relatorios (Rodada I)
    "Este relatorio decifra a ultima captura completa de cada host; cada abertura fica no registro de "
    "acessos a evidencia.":
        "This report decrypts the latest full capture of each host; each opening is recorded in the "
        "evidence access log.",
    "Panorama executivo de risco": "Executive risk overview",
    "Hosts em alerta": "Hosts on alert",
    "Sem contato": "No contact",
    "Achados criticos": "Critical findings",
    "Achados altos": "High findings",
    "Hosts com mais achados graves (ultima captura)": "Hosts with the most severe findings (latest capture)",
    "Criticos": "Critical",
    "Altos": "High",
    "Nivel de alerta": "Alert level",
    "Vulnerabilidades por host ficam no relatorio de priorizacao e no de evolucao no tempo.":
        "Vulnerabilities per host are in the prioritization report and in the evolution over time report.",
    "Placar por grupo, dono e ambiente": "Scoreboard by group, owner and environment",
    "Conformidade OpenSCAP de varios hosts e deriva": "OpenSCAP compliance across hosts and drift",
    "Hosts com rodada": "Hosts with a run",
    "Regras violadas distintas": "Distinct failed rules",
    "Ultima rodada por host e perfil": "Latest run per host and profile",
    "Perfil": "Profile",
    "Rodada": "Run",
    "Passou": "Passed",
    "Falhou": "Failed",
    "Pontuacao": "Score",
    "Regras violadas em mais hosts": "Rules failed on the most hosts",
    "Regra": "Rule",
    "Quais": "Which",
    "Deriva entre as duas ultimas rodadas": "Drift between the last two runs",
    "Anterior": "Previous",
    "Atual": "Current",
    "Passaram a falhar": "Started failing",
    "Voltaram a passar": "Passing again",
    "Regras que passaram a falhar (ate 20)": "Rules that started failing (up to 20)",
    "Matriz de controles tocados": "Matrix of touched controls",
    "Tecnicas observadas": "Observed techniques",
    "Tecnicas e controles": "Techniques and controls",
    "Nome": "Name",
    "Tatica": "Tactic",
    "NIST SP 800-53": "NIST SP 800-53",
    "CIS v8": "CIS v8",
    "NIST CSF 2.0": "NIST CSF 2.0",
    "D3FEND": "D3FEND",
    "Auditoria de acesso a evidencia": "Evidence access audit",
    "Acessos listados": "Listed accesses",
    "Acessos por usuario": "Accesses per user",
    "Usuario": "User",
    "Acessos": "Accesses",
    "Linha": "Row",
    "Instante": "Instant",
    "Origem": "Origin",
    "Acao": "Action",
    "Resultado": "Result",
    "Inventario de software e SBOM de varios hosts": "Software inventory and SBOM across hosts",
    "Pacotes e versoes distintos": "Distinct packages and versions",
    "Distribuicao": "Distribution",
    "Gerenciador": "Manager",
    "Pacotes": "Packages",
    "Em uso": "In use",
    "Pacotes com versoes diferentes": "Packages with different versions",
    "Pacotes com versoes diferentes entre hosts da mesma distribuicao":
        "Packages with different versions across hosts of the same distribution",
    "Pacote": "Package",
    "Versoes": "Versions",
    "Versao (hosts)": "Version (hosts)",
    "A comparacao de versoes e feita so entre hosts da mesma distribuicao: distribuicoes diferentes "
    "tem versoes diferentes por natureza.":
        "Versions are compared only between hosts of the same distribution: different distributions have "
        "different versions by nature.",
    "O SBOM completo de cada host (CycloneDX 1.5 e SPDX 2.3) sai na pagina Pacotes do host.":
        "The full SBOM of each host (CycloneDX 1.5 and SPDX 2.3) is on the host Packages page.",
    "Endurecimento de kernel e contas locais": "Kernel hardening and local accounts",
    "Parametros do kernel fora do recomendado": "Kernel parameters outside the recommendation",
    "Problemas em contas locais": "Local account problems",
    "Por host": "Per host",
    "Kernel fora do recomendado": "Kernel outside the recommendation",
    "Contas locais": "Local accounts",
    "Kernel: parametros fora do recomendado": "Kernel: parameters outside the recommendation",
    "Parametro": "Parameter",
    "Valor lido": "Value read",
    "Recomendado": "Recommended",
    "Por que": "Why",
    "Problema": "Problem",
    "Contas (ate 20)": "Accounts (up to 20)",
    "Recomendacoes conforme o CIS Benchmark para Linux e a documentacao do kernel "
    "(admin-guide/sysctl); confira o perfil adotado pela sua organizacao.":
        "Recommendations follow the CIS Benchmark for Linux and the kernel documentation "
        "(admin-guide/sysctl); check the profile adopted by your organization.",
    "Insumos para comunicacao de incidente": "Inputs for incident notification",
    "Hosts com achado grave": "Hosts with a severe finding",
    "Primeiro registro grave": "First severe record",
    "Ultimo registro grave": "Last severe record",
    "Eventos graves lidos": "Severe events read",
    "Hosts afetados": "Affected hosts",
    "IP": "IP",
    "Achados graves": "Severe findings",
    "Alvo": "Target",
    "Tecnicas ATT&CK": "ATT&CK techniques",
    "Quais dados pessoais o host trata nao e medido pela ferramenta: a categoria dos dados e o numero "
    "de titulares vem do responsavel pelo sistema.":
        "Which personal data the host processes is not measured by the tool: the data category and the "
        "number of data subjects come from the system owner.",
    "Referencias proprias: LGPD art. 48 e Resolucao CD/ANPD n. 15/2024; GDPR arts. 33 e 34. O texto "
    "da comunicacao nao e gerado por este relatorio.":
        "Own references: LGPD art. 48 and Resolution CD/ANPD no. 15/2024; GDPR arts. 33 and 34. The "
        "notification text is not generated by this report.",
    "Correlacao e campanhas entre hosts": "Correlation and campaigns across hosts",
    "Eventos analisados": "Events analyzed",
    "Conclusoes": "Conclusions",
    "Conclusoes da correlacao": "Correlation conclusions",
    "Conclusao": "Conclusion",
    "Vezes": "Times",
    "Mapa de calor ATT&CK e contramedidas D3FEND": "ATT&CK heat map and D3FEND countermeasures",
    "Tecnicas": "Techniques",
    "Taticas": "Tactics",
    "Por tatica": "Per tactic",
    "Ocorrencias": "Occurrences",
    "Por tecnica": "Per technique",
    "Contramedidas D3FEND": "D3FEND countermeasures",
    "Persistencia, rootkit, privilegios e memoria em varios hosts":
        "Persistence, rootkit, privileges and memory across hosts",
    "Eventos": "Events",
    "Categoria": "Category",
    "Evento": "Event",
    "O detalhe de cada achado (evidencia, alvo completo) fica na captura cifrada; abra pela coluna "
    "Captura na pagina do host.":
        "The detail of each finding (evidence, full target) is in the encrypted capture; open it from the "
        "Capture column on the host page.",
    "STIX de varios hosts": "STIX across hosts",
    "Hosts no bundle": "Hosts in the bundle",
    "Objetos": "Objects",
    "Objetos STIX": "STIX objects",
    "Priorizacao de vulnerabilidades por execucao": "Vulnerability prioritization by execution",
    "Hosts avaliados": "Hosts assessed",
    "CVEs distintos": "Distinct CVEs",
    "Prioridade imediata": "Immediate priority",
    "Prioridade alta": "High priority",
    "Imediata": "Immediate",
    "Planejar": "Plan",
    "Conferir": "Check",
    "Por CVE (pior prioridade entre os hosts)": "Per CVE (worst priority across hosts)",
    "CVE": "CVE",
    "Prioridade": "Priority",
    "SSVC aproximado": "Approximate SSVC",
    "CVSS": "CVSS",
    "EPSS": "EPSS",
    "KEV": "KEV",
    "Em uso em": "In use on",
    "Quais hosts (ate 10)": "Which hosts (up to 10)",
    "Prioridade imediata e alta, por host": "Immediate and high priority, per host",
    "Escuta": "Listening",
    "SSVC aproximado: Act, Attend e Track pela exploracao (KEV ou EPSS >= 0,1) e pela exposicao "
    "(pacote em uso, endereco em escuta); sem impacto na missao, que a ferramenta nao mede. Track* = "
    "exploracao ou exposicao, nao as duas.":
        "Approximate SSVC: Act, Attend and Track by exploitation (KEV or EPSS >= 0.1) and by exposure "
        "(package in use, listening address); without mission impact, which the tool does not measure. "
        "Track* = exploitation or exposure, not both.",
    "A lista por host traz so as prioridades imediata e alta, tambem no CSV e no JSON; planejar e "
    "conferir aparecem na tabela por CVE e na contagem por host.":
        "The per-host list carries only immediate and high priorities, also in the CSV and JSON; plan and "
        "check appear in the per-CVE table and in the per-host count.",
    "Servicos que precisam reiniciar apos atualizacao": "Services that need a restart after an update",
    "Pacotes com copia apagada em uso": "Packages with a deleted copy in use",
    "Processos usando a versao antiga (apagada do disco)":
        "Processes using the old version (deleted from disk)",
    "Processos": "Processes",
    "Processo (PID), ate 20": "Process (PID), up to 20",
    "Integridade de pacotes e cadeia de suprimentos": "Package integrity and supply chain",
    "Sem assinatura": "Unsigned",
    "Chaves distintas": "Distinct keys",
    "Copias apagadas em uso": "Deleted copies in use",
    "Pacotes sem assinatura": "Unsigned packages",
    "Fornecedor": "Vendor",
    "Definicoes OVAL que nao avaliam a risca (outra chave de assinatura)":
        "OVAL definitions that do not evaluate strictly (other signing key)",
    "Evolucao das vulnerabilidades no tempo": "Vulnerability evolution over time",
    "Por dia (UTC, ultima captura de cada host no dia)":
        "Per day (UTC, latest capture of each host that day)",
    "Dia": "Day",
    "Total": "Total",
    "Situacao mais recente por host": "Latest status per host",
    "Contagens guardadas em claro para este relatorio; o detalhe de cada CVE fica cifrado com a chave "
    "do analista.":
        "Counts kept in clear for this report; the detail of each CVE stays encrypted with the analyst "
        "key.",
    "Saude e cobertura dos agentes": "Agent health and coverage",
    "Sem captura recebida": "No capture received",
    "Ultima captura": "Latest capture",
    "Ultimo heartbeat": "Last heartbeat",
    "Desvio de relogio (s)": "Clock offset (s)",
    "Alarmes": "Alarms",
    "Tendencia de recursos dos hosts": "Host resource trend",
    "Por host e dia (UTC)": "Per host and day (UTC)",
    "Capturas": "Captures",
    "CPU media (%)": "Average CPU (%)",
    "CPU maxima (%)": "Maximum CPU (%)",
    "Memoria media (MB)": "Average memory (MB)",
    "Memoria maxima (MB)": "Maximum memory (MB)",
    "Capturas em alerta": "Captures on alert",
    "Operacao do servidor e retencao": "Server operation and retention",
    "Metricas (as mesmas do /metrics)": "Metrics (the same as /metrics)",
    "Configuracao de retencao e armazenamento": "Retention and storage configuration",
    "Comandos remotos e afericao dos cenarios": "Remote commands and scenario checks",
    "Por comando": "Per command",
    "Comando": "Command",
    "Concluidos": "Completed",
    "Falharam": "Failed",
    "Pendentes": "Pending",
    "Cancelados": "Cancelled",
    "Comandos": "Commands",
    "Id": "Id",
    "Pedido por": "Requested by",
    "Pedido em": "Requested at",
    "Concluido em": "Completed at",
    "Certidao da cadeia de custodia da serie": "Chain of custody certificate of the series",
    "Series que conferem": "Series that verify",
    "Serie por host": "Series per host",
    "Com registro de custodia": "With custody record",
    "Arquivadas ou apagadas": "Archived or deleted",
    "Primeira": "First",
    "Ultima": "Last",
    "Cadeia": "Chain",
    "Resumo da ultima": "Digest of the last",
    "Problemas encontrados na conferencia": "Problems found in the check",
    "A conferencia usa os registros de custodia guardados (elos, resumos e continuidade da chave do "
    "agente), sem decifrar as capturas.":
        "The check uses the stored custody records (links, digests and agent key continuity), without "
        "decrypting the captures.",
    "Linha do tempo forense corrigida": "Corrected forensic timeline",
    "Eventos (instante corrigido pelo desvio de relogio de cada host)":
        "Events (instant corrected by each host clock offset)",
    "Instante corrigido": "Corrected instant",
    "Instante no host": "Instant on the host",
    "Desvio (s)": "Offset (s)",
    "Eventos em OCSF": "Events in OCSF",
    "Eventos exportados": "Exported events",
    "Classes OCSF": "OCSF classes",
    "Classe": "Class",
    "Detection Finding (2004)": "Detection Finding (2004)",
    "Base Event (0)": "Base Event (0)",
    "Eventos que nao sao achado saem como Base Event; o tipo original fica em "
    "unmapped.sys_inspector_type.":
        "Events that are not findings go out as Base Event; the original type is in "
        "unmapped.sys_inspector_type.",
    "Proveniencia em CASE/UCO": "Provenance in CASE/UCO",
    "Capturas exportadas por host": "Exported captures per host",
    "O prefixo kb: identifica os objetos deste arquivo; troque pelo da sua base de conhecimento ao "
    "importar.":
        "The kb: prefix identifies the objects of this file; replace it with your knowledge base prefix "
        "on import.",
    "Hosts em alerta, achados graves e conformidade em uma pagina.":
        "Hosts on alert, severe findings and compliance on one page.",
    "Qual e a situacao de risco agora e quais hosts pedem atencao primeiro? Para a reuniao de gestao "
    "e o acompanhamento semanal.":
        "What is the risk status now and which hosts need attention first? For the management meeting and "
        "the weekly follow-up.",
    "Achados e hosts em alerta somados por etiqueta.": "Findings and hosts on alert summed by label.",
    "Qual area, dono ou ambiente concentra os problemas? Para cobrar cada responsavel pelo que e "
    "dele.":
        "Which area, owner or environment concentrates the problems? To hold each owner accountable for "
        "their part.",
    "Executivo de uma captura": "Executive summary of a capture",
    "Resumo para gestao de um host, na pagina do host.": "Management summary of a host, on the host page.",
    "O que aconteceu neste host, em linguagem de gestao, para decidir a resposta.":
        "What happened on this host, in management language, to decide the response.",
    "Ultima rodada por perfil, regras violadas em mais hosts e deriva.":
        "Latest run per profile, rules failed on the most hosts and drift.",
    "Os hosts seguem o perfil de seguranca adotado e o que piorou desde a rodada anterior? Para "
    "auditoria e para a fila de correcao.":
        "Do the hosts follow the adopted security profile and what got worse since the previous run? For "
        "audit and for the remediation queue.",
    "Tecnicas observadas ligadas a NIST SP 800-53, CIS v8, CSF 2.0 e D3FEND.":
        "Observed techniques linked to NIST SP 800-53, CIS v8, CSF 2.0 and D3FEND.",
    "Quais controles das normas foram postos a prova pelo que foi observado? Para a auditoria ligar "
    "cada achado ao controle.":
        "Which controls of the standards were put to the test by what was observed? For the audit to link "
        "each finding to its control.",
    "Quem abriu qual captura, quando e de onde, com o estado da cadeia de hashes.":
        "Who opened which capture, when and from where, with the state of the hash chain.",
    "Quem viu a evidencia e quando? Para provar que o acesso a capturas foi controlado e registrado.":
        "Who saw the evidence and when? To prove that access to captures was controlled and recorded.",
    "Pacotes por host e versoes divergentes entre hosts da mesma distribuicao.":
        "Packages per host and diverging versions across hosts of the same distribution.",
    "O que esta instalado e onde ha versoes diferentes do mesmo pacote? Para inventario, licencas e "
    "padronizacao.":
        "What is installed and where are there different versions of the same package? For inventory, "
        "licenses and standardization.",
    "Parametros do kernel fora do recomendado e problemas em contas locais.":
        "Kernel parameters outside the recommendation and local account problems.",
    "Quais parametros de protecao do kernel e quais contas estao fora do recomendado, e o que ajustar "
    "em cada host.":
        "Which kernel protection parameters and which accounts are outside the recommendation, and what "
        "to adjust on each host.",
    "Hosts afetados, periodo, achados graves e tecnicas, para a comunicacao.":
        "Affected hosts, period, severe findings and techniques, for the notification.",
    "Quais fatos tecnicos a comunicacao do incidente precisa (hosts, periodo, o que foi visto)? Para "
    "o DPO e o juridico redigirem.":
        "Which technical facts does the incident notification need (hosts, period, what was seen)? For "
        "the DPO and legal to write it.",
    "Conclusoes das regras de correlacao sobre os eventos do periodo.":
        "Conclusions of the correlation rules over the events of the period.",
    "O mesmo ataque aparece em mais de um host? Para o SOC enxergar campanhas.":
        "Does the same attack appear on more than one host? For the SOC to see campaigns.",
    "Ocorrencias por tatica e tecnica, com as contramedidas.":
        "Occurrences per tactic and technique, with the countermeasures.",
    "Que tipo de comportamento de ataque foi mais visto e que defesa cobre cada tecnica? Para "
    "priorizar deteccao e protecao.":
        "Which kind of attack behavior was seen most and which defense covers each technique? To "
        "prioritize detection and protection.",
    "Comparacao de duas capturas": "Comparison of two captures",
    "O que mudou entre as duas ultimas capturas completas de um host.":
        "What changed between the last two full captures of a host.",
    "O que mudou no host entre antes e depois de um evento?":
        "What changed on the host before and after an event?",
    "Visao em 3 camadas": "3-layer view",
    "Comportamento, vulnerabilidade e conformidade de um host, na pagina do host.":
        "Behavior, vulnerability and compliance of a host, on the host page.",
    "Uma visao unica do host para entregar a quem corrige.":
        "A single view of the host to hand to whoever fixes it.",
    "Eventos dessas quatro classes em todos os hosts filtrados.":
        "Events of these four classes on all filtered hosts.",
    "Alguem se instalou para ficar, escondeu-se ou ganhou privilegio? Para a caca a ameacas.":
        "Did someone settle in to stay, hide or gain privilege? For threat hunting.",
    "Bundle STIX 2.1 com os achados da ultima captura de cada host.":
        "STIX 2.1 bundle with the findings of the latest capture of each host.",
    "Pacote de intercambio para plataformas de inteligencia (MISP, OpenCTI). A pagina so resume; o "
    "arquivo STIX e o que se importa.":
        "Exchange package for intelligence platforms (MISP, OpenCTI). The page only summarizes; the STIX "
        "file is what gets imported.",
    "CVEs por prioridade, em uso e em escuta, com SSVC aproximado.":
        "CVEs by priority, in use and listening, with approximate SSVC.",
    "Quais vulnerabilidades corrigir primeiro, considerando o que esta de fato em execucao e exposto?":
        "Which vulnerabilities to fix first, considering what is actually running and exposed?",
    "Processos que ainda usam a versao antiga de um pacote atualizado.":
        "Processes still using the old version of an updated package.",
    "O pacote foi atualizado, mas o processo antigo continua rodando? Para planejar os reinicios que "
    "completam a correcao.":
        "The package was updated, but is the old process still running? To plan the restarts that "
        "complete the fix.",
    "Pacotes sem assinatura, chaves por host e definicoes de outra chave.":
        "Unsigned packages, keys per host and definitions from another key.",
    "Ha software instalado sem assinatura ou de fornecedor inesperado?":
        "Is there software installed unsigned or from an unexpected vendor?",
    "Contagens por dia e por host, pelo indice em claro.":
        "Counts per day and per host, from the clear index.",
    "O backlog de vulnerabilidades esta diminuindo? Para acompanhar a gestao de correcoes ao longo do "
    "tempo.":
        "Is the vulnerability backlog shrinking? To follow remediation management over time.",
    "Contato, ultima captura, heartbeat, desvio de relogio e alarmes.":
        "Contact, latest capture, heartbeat, clock offset and alarms.",
    "Todos os hosts estao sendo observados e com relogio confiavel?":
        "Are all hosts being observed and with a reliable clock?",
    "CPU e memoria por host e dia.": "CPU and memory per host and day.",
    "Algum host esta perto do limite de CPU ou memoria? Para capacidade.":
        "Is any host close to its CPU or memory limit? For capacity.",
    "Metricas do servidor e a configuracao de retencao.": "Server metrics and the retention configuration.",
    "O servidor esta saudavel e guardando as capturas pelo tempo definido?":
        "Is the server healthy and keeping captures for the defined time?",
    "Comandos pedidos, por estado e por tipo.": "Requested commands, by state and by type.",
    "Quais comandos foram pedidos aos agentes, por quem, e se concluiram.":
        "Which commands were requested from the agents, by whom, and whether they completed.",
    "Relatorio pericial de uma captura": "Forensic report of a capture",
    "Relatorio tecnico pericial completo de uma captura, na pagina do host.":
        "Full technical forensic report of a capture, on the host page.",
    "O documento tecnico de uma captura para pericia e processo.":
        "The technical document of a capture for forensic examination and legal proceedings.",
    "Conferencia da serie de capturas de cada host, sem decifrar.":
        "Check of each host capture series, without decrypting.",
    "A serie de capturas esta integra, sem lacuna nem adulteracao?":
        "Is the capture series intact, without gaps or tampering?",
    "Eventos dos hosts no instante corrigido pelo desvio de relogio.":
        "Host events at the instant corrected by the clock offset.",
    "Em que ordem as coisas aconteceram entre hosts, com o relogio corrigido?":
        "In which order did things happen across hosts, with the clock corrected?",
    "Eventos do periodo em OCSF 1.1 (JSON Lines), para SIEM e data lake.":
        "Events of the period in OCSF 1.1 (JSON Lines), for SIEM and data lake.",
    "Pacote de intercambio para SIEM e data lake. A pagina so resume; o arquivo OCSF (JSON Lines) e o "
    "que se importa.":
        "Exchange package for SIEM and data lake. The page only summarizes; the OCSF file (JSON Lines) is "
        "what gets imported.",
    "Capturas e resumos SHA-256 em CASE/UCO (JSON-LD), para ferramentas forenses.":
        "Captures and SHA-256 digests in CASE/UCO (JSON-LD), for forensic tools.",
    "Pacote de intercambio para ferramentas forenses. A pagina so resume; o arquivo CASE/UCO "
    "(JSON-LD) e o que se importa.":
        "Exchange package for forensic tools. The page only summarizes; the CASE/UCO file (JSON-LD) is "
        "what gets imported.",
    "Banco do servidor indisponivel: nenhum host listado.": "Server database unavailable: no host listed.",
    "Linha do tempo de eventos indisponivel.": "Event timeline unavailable.",
    "Servidor sem chave privada do analista ou sem registro de acessos: nenhuma captura foi "
    "decifrada.":
        "Server without the analyst private key or without an access log: no capture was decrypted.",
    "O filtro de periodo nao se aplica: vale a ultima captura de cada host.":
        "The period filter does not apply: the latest capture of each host is used.",
    "Conformidade OpenSCAP (ultima rodada por perfil)": "OpenSCAP compliance (latest run per profile)",
    "Regras violadas": "Failed rules",
    "Rodadas do OpenSCAP indisponiveis.": "OpenSCAP runs unavailable.",
    "Em alerta": "On alert",
    "Medios": "Medium",
    "Baixos": "Low",
    "Bases de controles indisponiveis neste servidor.": "Control bases unavailable on this server.",
    "LGPD (referencia propria, quando o host trata dados pessoais)":
        "LGPD (own reference, when the host processes personal data)",
    "Dispositivo": "Provision",
    "Trecho": "Excerpt",
    "GDPR (referencia propria, quando o host trata dados pessoais de titulares na Uniao Europeia)":
        "GDPR (own reference, when the host processes personal data of data subjects in the European "
        "Union)",
    "Resumo": "Summary",
    "Registro de acessos indisponivel.": "Access log unavailable.",
    "Cadeia conferida ate a linha": "Chain verified up to row",
    "Conferida em": "Verified at",
    "A cadeia de hashes ainda nao foi conferida neste servidor.":
        "The hash chain has not been verified on this server yet.",
    "Base D3FEND nao guardada no servidor: contramedidas nao avaliadas.":
        "D3FEND base not stored on the server: countermeasures not assessed.",
    "Indice de vulnerabilidades indisponivel: rode --report-index no servidor.":
        "Vulnerability index unavailable: run --report-index on the server.",
    "Banco do servidor indisponivel.": "Server database unavailable.",
    "Sem periodo informado: ultimos 30 dias.": "No period given: last 30 days.",
    "Metricas do servidor indisponiveis.": "Server metrics unavailable.",
    "Fila de comandos indisponivel.": "Command queue unavailable.",
    "A cadeia e conferida sempre inteira, desde a primeira captura; o periodo recorta so as contagens "
    "e as datas exibidas.":
        "The chain is always verified whole, from the first capture; the period only narrows the counts "
        "and the dates shown.",
    "Fontes de vulnerabilidade indisponiveis neste servidor: CVEs nao avaliados; o que vem do "
    "inventario da captura continua no relatorio.":
        "Vulnerability sources unavailable on this server: CVEs not assessed; what comes from the capture "
        "inventory remains in the report.",
    "Diretoria e gestao": "Board and management",
    "Auditoria, GRC e protecao de dados": "Audit, GRC and data protection",
    "SOC e resposta a incidente": "SOC and incident response",
    "Gestao de vulnerabilidades": "Vulnerability management",
    "Operacoes e infraestrutura": "Operations and infrastructure",
    "Pericia": "Forensics",
    "Intercambio com outras ferramentas": "Exchange with other tools",
    "Diretoria": "Board",
    "Perfil OpenSCAP": "OpenSCAP profile",
    "Desde (UTC)": "From (UTC)",
    "Ate (UTC)": "Until (UTC)",
    "Time": "Team",
    "Recolher todos": "Collapse all",
    "Expandir todos": "Expand all",
    "Os filtros acima valem para o relatorio do botao clicado; o relatorio diz quais filtros usou e "
    "quais nao se aplicam. O PDF sai do botao Imprimir da pagina HTML. Datas e horarios em UTC.":
        "The filters above apply to the report of the button clicked; the report says which filters it "
        "used and which do not apply. The PDF comes from the Print button of the HTML page. Dates and "
        "times in UTC.",
    "nenhum": "none",
    "decifra capturas": "decrypts captures",
    "dados em claro": "data in clear",
    "escolha o host": "choose the host",
    "o host escolhido (a captura se escolhe na pagina do host)":
        "the chosen host (the capture is chosen on the host page)",
    "Filtros:": "Filters:",
    "Relatorios": "Reports",
    "host": "host",
    "ambiente": "environment",
    "criticidade": "criticality",
    "dono": "owner",
    "desde": "from",
    "ate": "until",
    "perfil OpenSCAP": "OpenSCAP profile",
    "Escolha o relatorio e o host.": "Choose the report and the host.",
    "Relatorio desconhecido.": "Unknown report.",
    "Sem permissao para este relatorio.": "No permission for this report.",
    "Formato desconhecido.": "Unknown format.",
    "Gerado em": "Generated at",
    "Filtros": "Filters",
    "Imprimir ou salvar em PDF": "Print or save as PDF",
    "Sem linhas.": "No rows.",
    "SHA-256 dos dados": "SHA-256 of the data",
    "O que este relatorio nao mede ou mediu em parte":
        "What this report does not measure or measured in part",
    "Versao do servidor": "Server version",
    "Relatorio": "Report",
    "Baixar": "Download",
    "Para que serve": "What it is for",
    "Normas e referencias": "Standards and references",
    "Mostrando %d de %d linhas. A tabela completa esta no CSV e no JSON.":
        "Showing %d of %d rows. The full table is in the CSV and the JSON.",
    # Times da tela Relatorios
    "Blue Team": "Blue Team",
    "Red Team": "Red Team",
    "Gray Team": "Gray Team",
    "GRC": "GRC",
    "Ops": "Ops",
    # Textos de no das telas de acesso, calendario, cenario, pacotes, 3 camadas e relatorio do agente (Rodada I)
    "Observability suite: painel do servidor": "Observability suite: server panel",
    "Senha": "Password",
    "Codigo do segundo fator": "Second factor code",
    "(opcional: so se estiver ligado na conta)": "(optional: only if enabled on the account)",
    "Entrar": "Sign in",
    "Senha atual": "Current password",
    "Tokens da API": "API tokens",
    "Leitura em JSON de hosts, capturas e achados em /api/pub/v1, com o perfil desta conta. Cada "
    "leitura de captura entra no registro de acessos.":
        "JSON reading of hosts, captures and findings at /api/pub/v1, with the profile of this account. "
        "Each capture read goes into the access log.",
    "Entrada": "Sign-in",
    "2o fator": "2nd factor",
    "Ultimo login": "Last login",
    "Sessoes": "Sessions",
    "Acoes": "Actions",
    "Novo usuario local": "New local user",
    "A senha inicial aparece uma vez e a troca e exigida no primeiro login. Usuarios do provedor "
    "corporativo (OIDC) entram sem cadastro, com o perfil dos grupos dele.":
        "The initial password is shown once and must be changed at the first login. Users of the "
        "corporate provider (OIDC) sign in without registration, with the profile of their groups.",
    "Busca (acao, detalhe, origem)": "Search (action, detail, origin)",
    "Limpar": "Clear",
    "Conferir a cadeia inteira": "Verify the whole chain",
    "Quando": "When",
    "Detalhe": "Detail",
    "A identidade por certificado esta desligada: os agentes usam o token compartilhado "
    "(server.agent_auth_mode = token). Para ligar, defina server.agent_port e server.agent_auth_mode "
    "(hibrido ou mtls).":
        "Certificate identity is off: the agents use the shared token (server.agent_auth_mode = token). "
        "To turn it on, set server.agent_port and server.agent_auth_mode (hibrido or mtls).",
    "Modo:": "Mode:",
    "Certificados emitidos": "Issued certificates",
    "Agente": "Agent",
    "Serie": "Serial",
    "Vence": "Expires",
    "Token de registro": "Registration token",
    "Rotulo": "Label",
    "So para o agente (uuid, opcional)": "Only for the agent (uuid, optional)",
    "Usos": "Uses",
    "Validade (min)": "Validity (min)",
    "Entrar pelo provedor corporativo (OIDC)": "Sign in through the corporate provider (OIDC)",
    ", perfil": ", profile",
    "Usuarios": "Users",
    "Certificados dos agentes": "Agent certificates",
    "Registro de acessos": "Access log",
    "Sessao": "Session",
    "Criado": "Created",
    "Ultimo uso": "Last use",
    "Token criado. Copie agora: ele nao aparece de novo.":
        "Token created. Copy it now: it is not shown again.",
    "Uso:": "Usage:",
    "Mais antigos": "Older",
    "Administracao": "Administration",
    "Trocar a senha": "Change the password",
    "O endereco deste segredo nao cabe num QR code; use a entrada manual abaixo.":
        "The address of this secret does not fit in a QR code; use the manual entry below.",
    "Segundo fator": "Second factor",
    "Leia o QR code no aplicativo autenticador (Ente Auth, por exemplo) e confirme com o primeiro "
    "codigo. O QR e o segredo aparecem so agora.":
        "Scan the QR code in the authenticator app (Ente Auth, for example) and confirm with the first "
        "code. The QR and the secret are shown only now.",
    "Entrada manual: segredo": "Manual entry: secret",
    ", TOTP, SHA1, 6 digitos, 30 segundos.": ", TOTP, SHA1, 6 digits, 30 seconds.",
    "Codigo": "Code",
    "Ligado.": "On.",
    "Desligado. Codigo de 6 digitos de um aplicativo autenticador, pedido a cada login.":
        "Off. 6-digit code from an authenticator app, asked at each login.",
    "mudou": "changed",
    ": a captura tem achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": the capture has Medium or higher findings different from the previous capture of the same "
        "host.",
    "fora do padrao": "out of pattern",
    ": o total de achados Medio ou acima difere do valor mais comum nas ultimas capturas daquele host "
    "(ate doze, nas 24 horas anteriores, sem as do cenario de teste, e com pelo menos tres para "
    "comparar).":
        ": the total of Medium or higher findings differs from the most common value in the latest "
        "captures of that host (up to twelve, in the previous 24 hours, without the test scenario ones, "
        "and with at least three to compare).",
    "lacuna": "gap",
    "critico,": "critical,",
    "alto,": "high,",
    "medio,": "medium,",
    "Nenhum achado Baixo ou acima": "No Low or higher finding",
    "nada encontrado": "nothing found",
    "Ajuda": "Help",
    "Fechar": "Close",
    "Como ler:": "How to read:",
    "cada dia mostra as capturas e os achados delas por severidade, com a letra e a quantidade (":
        "each day shows the captures and their findings by severity, with the letter and the count (",
    "baixo; A15 sao 15 achados altos).": "low; A15 is 15 high findings).",
    "marca captura do cenario de teste.": "marks a test scenario capture.",
    ": achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": Medium or higher findings different from the previous capture of the same host.",
    ": total de achados diferente do comum no host.":
        ": total of findings different from the usual on the host.",
    ": intervalo bem maior que o tipico.": ": interval much longer than the typical one.",
    "Capturado": "Captured",
    "e o instante no agente;": "is the instant on the agent;",
    "Coletado": "Collected",
    ", quando o servidor recebeu.": ", when the server received it.",
    "Horas do dia": "Hours of the day",
    "novos": "new",
    "relatorio": "report",
    "Capturas com achados Medio ou acima diferentes da anterior do mesmo host":
        "Captures with Medium or higher findings different from the previous one of the same host",
    "Capturas cujo total de achados Medio ou acima difere do mais comum do host":
        "Captures whose total of Medium or higher findings differs from the most common of the host",
    "Intervalos sem captura bem maiores que o tipico do host":
        "Intervals without capture much longer than the typical of the host",
    "Clique para listar so esta hora": "Click to list only this hour",
    "Coletado menos capturado: quanto a captura levou para chegar ao servidor":
        "Collected minus captured: how long the capture took to reach the server",
    "Atraso da coleta": "Collection delay",
    "Captura sem data na custodia: usada a data de coleta":
        "Capture without a date in custody: collection date used",
    "sem evento": "no event",
    "Achados que apareceram pela primeira vez neste dia":
        "Findings that appeared for the first time on this day",
    "Demais eventos: processos, conexoes, arquivos, persistencia, sessoes, comandos":
        "Other events: processes, connections, files, persistence, sessions, commands",
    "sem captura": "no capture",
    "varios": "several",
    "primeira": "first",
    "ultima": "last",
    "eventos": "events",
    "Cores da faixa:": "Band colors:",
    "registro de comandos": "command log",
    "Artefato": "Artifact",
    "O que e": "What it is",
    "abrir o relatorio do cenario": "open the scenario report",
    "Modulos que NAO rodaram nesta rodada:": "Modules that did NOT run in this round:",
    "Versao": "Version",
    "Arq.": "Arch.",
    "Chave de assinatura": "Signing key",
    "Processos (PID)": "Processes (PID)",
    "Em escuta": "Listening",
    "CVEs": "CVEs",
    "Licenca": "License",
    "Buscar por nome, versao, fornecedor ou CVE": "Search by name, version, vendor or CVE",
    "Buscar pacote": "Search package",
    "Chave GPG que assinou o pacote, lida da assinatura do cabecalho RPM (Key ID); o numero entre "
    "parenteses e de pacotes":
        "GPG key that signed the package, read from the RPM header signature (Key ID); the number in "
        "parentheses is the count of packages",
    "Host:": "Host:",
    "Com CVE": "With CVE",
    "Chave GPG:": "GPG key:",
    "nao": "no",
    "nenhuma": "none",
    "sem CVSS": "no CVSS",
    "Vulnerabilidades com acao": "Vulnerabilities with action",
    "Conformidade SCAP": "SCAP compliance",
    "Resposta por tecnica (MITRE D3FEND)": "Response per technique (MITRE D3FEND)",
    "Acao forense dos achados": "Forensic action of the findings",
    "Correcao das vulnerabilidades": "Vulnerability remediation",
    "NIST SP 800-61": "NIST SP 800-61",
    "Controles tocados (NIST SP 800-53, CIS, CSF 2.0)": "Touched controls (NIST SP 800-53, CIS, CSF 2.0)",
    "Mostra so os itens ligados ao selecionado; liga sozinho ao clicar num item":
        "Shows only the items linked to the selected one; turns on by itself when an item is clicked",
    "So ligados": "Linked only",
    "Limpar (Esc)": "Clear (Esc)",
    "1. Fato tecnico": "1. Technical fact",
    "2. Resposta": "2. Response",
    "3. Custodia e governanca": "3. Custody and governance",
    "Nenhum processo desta captura casa com o filtro.": "No process of this capture matches the filter.",
    "Mostrar ou ocultar System, Storage e Network, para dar espaco a arvore":
        "Show or hide System, Storage and Network, to give room to the tree",
    "Ordem sugerida para ler este relatorio": "Suggested order to read this report",
    "Ocultar inventario": "Hide inventory",
    "o que esta errado": "what is wrong",
    "quem executa": "who runs it",
    "Vulnerabilidades": "Vulnerabilities",
    "o que esta exposto": "what is exposed",
    "como foi colhido": "how it was collected",
    "Controles": "Controls",
    "o que mitiga e responde": "what mitigates and responds",
    "que tecnica e": "which technique it is",
    "Legenda dos badges": "Badge legend",
    "Badges da arvore de processos": "Process tree badges",
    "Sinais do anomaly score (campo de bits)": "Anomaly score signals (bit field)",
    # Moldes de frases com valor no meio (Rodada I)
    "Validade em dias (ate %d)": "Validity in days (up to %d)",
    ", porta dos agentes %s.": ", agent port %s.",
    "Usuario %s criado. Senha inicial (aparece so agora): %s":
        "User %s created. Initial password (shown only now): %s",
    "Senha nova (ao menos %d caracteres)": "New password (at least %d characters)",
    "rompida na linha %s": "broken at row %s",
    "%d fora do padrao": "%d out of pattern",
    "Nenhuma captura em %s.": "No capture on %s.",
    "Capturas de %s%s": "Captures of %s%s",
    "(%d capturas em %d grupos)": "(%d captures in %d groups)",
    "%d achado(s) Medio ou acima; o comum nas %d capturas anteriores deste host e %d":
        "%d Medium or higher finding(s); the usual in the %d previous captures of this host is %d",
    "%s sem captura antes desta": "%s without a capture before this one",
    "%d host(s) com achado novo": "%d host(s) with a new finding",
    "%d capturas iguais": "%d identical captures",
    "ver as %d capturas": "see the %d captures",
    "Baixo de %d a %d": "Low from %d to %d",
    "%sCenario%s: entregue ao agente, hora de entrega nao registrada":
        "%sScenario%s: delivered to the agent, delivery time not recorded",
    "%sCenario pedido%s: aguardando o agente buscar o pedido (pedido ha":
        "%sScenario requested%s: waiting for the agent to fetch the request (pending for",
    "%sCenario%s MONTANDO e capturando: ha": "%sScenario%s SETTING UP and capturing: for",
    "%sCENARIO ATIVO%s: rodando ha": "%sSCENARIO ACTIVE%s: running for",
    "de %s, faltam": "of %s, remaining",
    "(termina as %s)": "(ends at %s)",
    "%scaptura ja feita as %s (unica da rodada)": "%scapture already taken at %s (the only one of the round)",
    "%sUltimo cenario%s: %s a %s (%s), encerrado": "%sLast scenario%s: %s to %s (%s), finished",
    "%sCenario%s FALHOU: ver o registro de comandos": "%sScenario%s FAILED: see the command log",
    "%sCenario%s cancelado": "%sScenario%s cancelled",
    "%d artefato(s) gerado(s) e NAO detectado(s)": "%d artifact(s) generated and NOT detected",
    "tudo o que foi gerado foi detectado (%d de %d), mas o cenario NAO rodou completo":
        "everything generated was detected (%d of %d), but the scenario did NOT run completely",
    "cenario completo: %d de %d detectados": "complete scenario: %d of %d detected",
    "%sAfericao do cenario de teste: %s": "%sTest scenario check: %s",
    "(%s): %d em uso por algum processo, %d com CVE de acao ou a conferir, %d com endereco em escuta. "
    "Assinatura: %s.":
        "(%s): %d in use by some process, %d with a CVE to act on or to check, %d with a listening "
        "address. Signature: %s.",
    "| Captura: %s | Gerado por Sys-Inspector v%s": "| Capture: %s | Generated by Sys-Inspector v%s",
    "%d sem assinatura; por chave: %s": "%d unsigned; per key: %s",
    "Ver todas as %d CVEs (maior CVSS: %s)": "See all %d CVEs (highest CVSS: %s)",
    "Vulnerabilidades nao avaliadas nesta captura (%s): a coluna CVE fica vazia por isso, nao por "
    "ausencia de CVE.":
        "Vulnerabilities not assessed in this capture (%s): the CVE column is empty because of that, not "
        "because there is no CVE.",
    "Sys-Inspector | Visao em 3 camadas | %s": "Sys-Inspector | 3-layer view | %s",
    "LGPD: referencia da ferramenta, %s": "LGPD: tool reference, %s",
    "Coleta e custodia desta captura (%s)": "Collection and custody of this capture (%s)",
    "Nenhuma vulnerabilidade com prioridade de acao (%s).": "No vulnerability with action priority (%s).",
    "e mais %d na aba Vulnerabilidades do relatorio.":
        "and %d more in the Vulnerabilities tab of the report.",
    # UX-043: clareza das abas do relatorio
    "%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem":
        "%d finding(s) above Info; %d Info record(s) are not counted here",
    "%d aviso(s)": "%d warning(s)",
    "%d com problema": "%d with a problem",
    "Abrir o processo na aba Processes": "Open the process in the Processes tab",
    "Como usar esta aba:": "How to use this tab:",
    "Criterio": "Criterion",
    "Matriz de controles deste host no painel": "Control matrix of this host in the dashboard",
    "Mostra os achados que citam esta tecnica": "Shows the findings that cite this technique",
    "Normas: NIST SP 800-53, CIS, CSF 2.0, ISO/IEC 27001, PCI DSS e LGPD":
        "Standards: NIST SP 800-53, CIS, CSF 2.0, ISO/IEC 27001, PCI DSS and LGPD",
    "O processo terminou antes da captura e nao esta na arvore":
        "The process ended before the capture and is not in the tree",
    "O que fazer (MITRE D3FEND)": "What to do (MITRE D3FEND)",
    "Outras": "Others",
    "PID %s (encerrado)": "PID %s (ended)",
    "Referencia da ferramenta, no topo da aba": "Tool reference, at the top of the tab",
    "Sem acao do D3FEND ligada a esta tecnica": "No D3FEND action linked to this technique",
    "Ver achados": "See findings",
    "abra o cartao da tecnica; o bloco O que fazer traz as acoes do D3FEND (detectar, isolar, "
    "endurecer, remover) e o botao Ver achados volta aos achados que a citam. As normas ficam "
    "recolhidas no fim do cartao.":
        "open the technique card; the What to do block lists the D3FEND actions (detect, isolate, harden, "
        "evict) and the See findings button goes back to the findings that cite it. The standards stay "
        "collapsed at the end of the card.",
    "erro no modulo: %s": "module error: %s",
    "modulo pulado nesta rodada": "module skipped in this run",
    "modulo pulado: %s": "module skipped: %s",
    "nao estava em execucao na janela da captura": "was not running during the capture window",
    "sem %s no host": "no %s on the host",
    # Custodia: assinatura do agente e carimbo RFC 3161 (2026-12-08)
    'captura %s: assinatura do agente invalida ou com chave divergente':
        'capture %s: agent signature invalid or made with a different key',
    'captura %s: o carimbo de tempo nao cobre o registro':
        'capture %s: the timestamp does not cover the record',
    'conferida':
        'verified',
    'invalida':
        'invalid',
    'chave divergente':
        'key mismatch',
    'sem chave cadastrada':
        'no registered key',
    'sem assinatura':
        'unsigned',
    'valido':
        'valid',
    'invalido':
        'invalid',
    'erro':
        'error',
    'nao conferido':
        'not checked',
    'pendente':
        'pending',
    'tofu':
        'trust on first use',
    'cadastro':
        'registered by the administrator',
    'troca aprovada':
        'approved change',
    'Chave de assinatura cadastrada: %s (%s, %s)':
        'Registered signing key: %s (%s, %s)',
    'Troca de chave pendente de aprovacao: %s (main.py --approve-agent-key)':
        'Key change waiting for approval: %s (main.py --approve-agent-key)',
    'Nenhuma chave de assinatura cadastrada para este agente: as assinaturas nao sao conferidas.':
        'No signing key registered for this agent: signatures are not checked.',
    'Assinaturas conferidas agora: %d de %d.':
        'Signatures verified now: %d of %d.',
    'Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com carimbo valido.':
        'RFC 3161 timestamp on (%s): %d capture(s) with a valid timestamp.',
    'Carimbo de tempo RFC 3161 desligado (custody.tsa).':
        'RFC 3161 timestamp off (custody.tsa).',
    "esperava": "expected",
    "a marca %s no processo": "the %s mark on the process",
    "um achado %s ligado ao processo ou a um filho dele": "a %s finding linked to the process or to a child of it",
    " e ": " and ",
    "atendido": "met",
    "atencao": "attention",
    "com problema": "with a problem",
    "Detectar": "Detect",
    "Isolar": "Isolate",
    "Endurecer": "Harden",
    "Remover": "Evict",
    "Planejar patch": "Plan the patch",
    "Conferir origem": "Check the source",
    "Corrigir agora": "Fix now",
    "Priorizar o patch": "Prioritize the patch",
    "Agendar na proxima manutencao": "Schedule for the next maintenance window",
    "Verificar se o mantenedor ou o repositorio aplicou o patch":
        "Check whether the maintainer or the repository applied the patch",
    # UX-043: versao do chaos_maker e do agente
    "modulo %s ausente no chaos_maker deste agente (versao %s)":
        "module %s missing from this agent's chaos_maker (version %s)",
    "chaos_maker deste agente anterior a 2.0.0: o modulo %s pode nao existir nele":
        "this agent's chaos_maker predates 2.0.0: module %s may not exist in it",
    "Agente na versao %s e servidor na %s: atualize o agente antes do cenario":
        "Agent on version %s and server on %s: update the agent before the scenario",
    "Clique no host para abrir o resumo; o atalho leva a captura mais recente dele.": "Click a host to open its summary; the shortcut opens its latest capture.",
    # Tela /fontes (rodada 38).
    "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece so no servidor: os agentes nao precisam de instalacao nem de download para estas bases. Esta tela so mostra o que esta guardado; baixar e importar sao feitos no servidor, pelo comando, e a data do conteudo e a do arquivo publicado, nao a do download.":
        "Databases the server uses to cross-check the captures. The cross-check runs only on the server: the agents need no installation or download for these databases. This page only shows what is stored; downloading and importing are done on the server, by command, and the content date is the one of the published file, not of the download.",
    "Nenhuma base guardada: as abas do relatorio mostram \"nao avaliado\".":
        "No database stored: the report tabs show \"not evaluated\".",
    "Para atualizar, no servidor:":
        "To update, on the server:",
    "Nao guardada(s):":
        "Not stored:",
    "Para trazer, no servidor:":
        "To get them, on the server:",
    "ou":
        "or",
    "Produtos OVAL dos hosts registrados":
        "OVAL products of the registered hosts",
    "Produto":
        "Product",
    "guardado":
        "stored",
    "falta baixar":
        "not downloaded",
    "Para baixar os que faltam, no servidor:":
        "To download the missing ones, on the server:",
    "Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"nao avaliado\"):":
        "No OVAL source mapped (the vulnerabilities tab shows \"not evaluated\"):",
    "Agente sem os_id no registro (versao anterior):":
        "Agent without os_id in its registration (older version):",
}


# ------------------------------------------------------------------------------
# CATALOGO PT-BR (texto base sem acento -> texto acentuado, em escapes \u)
# ------------------------------------------------------------------------------
PORTUGUES = {
    "Cenarios":
        "Cen\u00e1rios",
    "Retencao":
        "Reten\u00e7\u00e3o",
    "Ajustes da escalada gravados: o agente aplica no proximo check-in.":
        "Ajustes da escalada gravados: o agente aplica no pr\u00f3ximo check-in.",
    "Sugestoes dispensadas.":
        "Sugest\u00f5es dispensadas.",
    "Retencao: pedido aplicado; ver o resultado no log do servidor e os numeros abaixo.":
        "Reten\u00e7\u00e3o: pedido aplicado; ver o resultado no log do servidor e os n\u00fameros "
        "abaixo.",
    "Vitais do host e saude do agente":
        "Vitais do host e sa\u00fade do agente",
    "Sugestoes de captura":
        "Sugest\u00f5es de captura",
    "Dispensar sugestoes":
        "Dispensar sugest\u00f5es",
    "Relogio nao medido (sem chrony) em:":
        "Rel\u00f3gio n\u00e3o medido (sem chrony) em:",
    "sugestao(oes) de captura":
        "sugest\u00e3o(\u00f5es) de captura",
    "heartbeat ha %s":
        "heartbeat h\u00e1 %s",
    "nao informado":
        "n\u00e3o informado",
    "Para que serve: controlar quanto do banco do servidor cada tipo de captura ocupa, e quando o "
    "conteudo antigo sai.":
        "Para que serve: controlar quanto do banco do servidor cada tipo de captura ocupa, e quando o "
        "conte\u00fado antigo sai.",
    "Quando usar: o banco cresce mais que o disco aguenta, ou uma investigacao terminou e o conteudo "
    "dela nao precisa mais ficar.":
        "Quando usar: o banco cresce mais que o disco aguenta, ou uma investiga\u00e7\u00e3o terminou e o "
        "conte\u00fado dela n\u00e3o precisa mais ficar.",
    "Lapide: o conteudo pesado da captura sai; o digest, a assinatura e o carimbo ficam, e a cadeia "
    "de custodia continua conferivel.":
        "L\u00e1pide: o conte\u00fado pesado da captura sai; o digest, a assinatura e o carimbo ficam, e "
        "a cadeia de cust\u00f3dia continua confer\u00edvel.",
    "Capturas de cenario de teste":
        "Capturas de cen\u00e1rio de teste",
    "automatico ligado":
        "autom\u00e1tico ligado",
    "automatico desligado":
        "autom\u00e1tico desligado",
    "ligar o automatico":
        "ligar o autom\u00e1tico",
    "desligar o automatico":
        "desligar o autom\u00e1tico",
    "Pedido enfileirado: o agente executa no proximo check-in.":
        "Pedido enfileirado: o agente executa no pr\u00f3ximo check-in.",
    "Pedido recusado: ja existe um igual em andamento para este agente, ou o comando nao e permitido.":
        "Pedido recusado: j\u00e1 existe um igual em andamento para este agente, ou o comando n\u00e3o "
        "\u00e9 permitido.",
    "A acao falhou no servidor: ver o log do servidor.":
        "A a\u00e7\u00e3o falhou no servidor: ver o log do servidor.",
    "Nova cadencia enfileirada: o agente aplica no proximo check-in e grava no config.yaml dele.":
        "Nova cad\u00eancia enfileirada: o agente aplica no pr\u00f3ximo check-in e grava no config.yaml "
        "dele.",
    "Cadencia recusada: capture_every precisa ser 0 ou de 60 a 604800 segundos.":
        "Cad\u00eancia recusada: capture_every precisa ser 0 ou de 60 a 604800 segundos.",
    "Codigo HTTP":
        "C\u00f3digo HTTP",
    "Esta acao so e aceita pelos botoes do painel (POST). Abrir o endereco dela numa aba nao "
    "enfileira nada.":
        "Esta a\u00e7\u00e3o s\u00f3 \u00e9 aceita pelos bot\u00f5es do painel (POST). Abrir o "
        "endere\u00e7o dela numa aba n\u00e3o enfileira nada.",
    "Acao recusada: o pedido nao saiu deste painel.":
        "A\u00e7\u00e3o recusada: o pedido n\u00e3o saiu deste painel.",
    "Identificador invalido.":
        "Identificador inv\u00e1lido.",
    "Agente nao encontrado, ou nenhuma captura recebida dele ainda.":
        "Agente n\u00e3o encontrado, ou nenhuma captura recebida dele ainda.",
    "Pagina nao encontrada.":
        "P\u00e1gina n\u00e3o encontrada.",
    "Agente nao encontrado.":
        "Agente n\u00e3o encontrado.",
    "Captura nao encontrada para este agente.":
        "Captura n\u00e3o encontrada para este agente.",
    "Captura nao encontrada, ou nao foi possivel decifra-la.":
        "Captura n\u00e3o encontrada, ou n\u00e3o foi poss\u00edvel decifr\u00e1-la.",
    "Processo nao encontrado nesta captura.":
        "Processo n\u00e3o encontrado nesta captura.",
    "PID ou captura invalidos.":
        "PID ou captura inv\u00e1lidos.",
    "Este painel exige usuario e senha.":
        "Este painel exige usu\u00e1rio e senha.",
    "Next / cadencia":
        "Next / cad\u00eancia",
    "Cadencia de captura":
        "Cad\u00eancia de captura",
    "cadencia nao informada pelo agente":
        "cad\u00eancia n\u00e3o informada pelo agente",
    "so por pedido (cadencia desligada)":
        "s\u00f3 por pedido (cad\u00eancia desligada)",
    "manter como esta":
        "manter como est\u00e1",
    "Com o modo ocioso ligado, o agente so conversa com o servidor a cada ciclo e faz a captura "
    "pesada na cadencia abaixo (0 desliga: so por pedido). Com ele desligado, captura a cada ciclo e "
    "a cadencia nao se aplica. O agente valida o pedido, grava daemon.capture_every e "
    "daemon.idle_mode no proprio config.yaml e rele a configuracao; o desfecho aparece no Registro de "
    "comandos.":
        "Com o modo ocioso ligado, o agente s\u00f3 conversa com o servidor a cada ciclo e faz a captura "
        "pesada na cad\u00eancia abaixo (0 desliga: s\u00f3 por pedido). Com ele desligado, captura a "
        "cada ciclo e a cad\u00eancia n\u00e3o se aplica. O agente valida o pedido, grava "
        "daemon.capture_every e daemon.idle_mode no pr\u00f3prio config.yaml e rel\u00ea a "
        "configura\u00e7\u00e3o; o desfecho aparece no Registro de comandos.",
    "Ver e mudar a cadencia de captura deste agente":
        "Ver e mudar a cad\u00eancia de captura deste agente",
    "Relatorio executivo":
        "Relat\u00f3rio executivo",
    "Relatorio executivo desta captura":
        "Relat\u00f3rio executivo desta captura",
    "Situacao do host nesta captura":
        "Situa\u00e7\u00e3o do host nesta captura",
    "Acao imediata: ha achado critico.":
        "A\u00e7\u00e3o imediata: h\u00e1 achado cr\u00edtico.",
    "Investigar hoje: ha achado de severidade alta.":
        "Investigar hoje: h\u00e1 achado de severidade alta.",
    "Acompanhar: ha achados de severidade media.":
        "Acompanhar: h\u00e1 achados de severidade m\u00e9dia.",
    "Sem achado que peca acao nesta captura.":
        "Sem achado que pe\u00e7a a\u00e7\u00e3o nesta captura.",
    "O que pede acao":
        "O que pede a\u00e7\u00e3o",
    "O que a acao destroi":
        "O que a a\u00e7\u00e3o destr\u00f3i",
    "sem recomendacao registrada no achado":
        "sem recomenda\u00e7\u00e3o registrada no achado",
    "e mais %d achado(s) no relatorio tecnico.":
        "e mais %d achado(s) no relat\u00f3rio t\u00e9cnico.",
    "O host pede aquisicao de memoria antes de qualquer acao de contencao.":
        "O host pede aquisi\u00e7\u00e3o de mem\u00f3ria antes de qualquer a\u00e7\u00e3o de "
        "conten\u00e7\u00e3o.",
    "Assinatura e encadeamento conferidos na gravacao.":
        "Assinatura e encadeamento conferidos na grava\u00e7\u00e3o.",
    "A conferencia da custodia apontou problema: ver o relatorio tecnico.":
        "A confer\u00eancia da cust\u00f3dia apontou problema: ver o relat\u00f3rio t\u00e9cnico.",
    "Captura gravada sem registro de custodia.":
        "Captura gravada sem registro de cust\u00f3dia.",
    "Custodia nao conferida na gravacao desta captura.":
        "Cust\u00f3dia n\u00e3o conferida na grava\u00e7\u00e3o desta captura.",
    "O que nao foi medido":
        "O que n\u00e3o foi medido",
    "Todos os coletores concluiram.":
        "Todos os coletores conclu\u00edram.",
    "Desfecho dos coletores nao registrado nesta captura.":
        "Desfecho dos coletores n\u00e3o registrado nesta captura.",
    "coletor(es) nao concluiram; a ausencia de achado deles nao significa nada encontrado:":
        "coletor(es) n\u00e3o conclu\u00edram; a aus\u00eancia de achado deles n\u00e3o significa nada "
        "encontrado:",
    "Captura feita com o cenario de teste em execucao: os achados misturam artefatos plantados pelo "
    "teste com o que mais acontecia no host.":
        "Captura feita com o cen\u00e1rio de teste em execu\u00e7\u00e3o: os achados misturam artefatos "
        "plantados pelo teste com o que mais acontecia no host.",
    "Relatorio tecnico":
        "Relat\u00f3rio t\u00e9cnico",
    "Letras, numeros, espaco e . _ @ -, ate 40 caracteres. Campo vazio remove a etiqueta.":
        "Letras, n\u00fameros, espa\u00e7o e . _ @ -, at\u00e9 40 caracteres. Campo vazio remove a "
        "etiqueta.",
    "Saude":
        "Sa\u00fade",
    "Saude do servidor":
        "Sa\u00fade do servidor",
    "As mesmas metricas saem em /metrics, no formato do Prometheus (lido tambem pelo OpenTelemetry "
    "Collector), com um token da tela Conta no cabecalho Authorization: Bearer.":
        "As mesmas m\u00e9tricas saem em /metrics, no formato do Prometheus (lido tamb\u00e9m pelo "
        "OpenTelemetry Collector), com um token da tela Conta no cabe\u00e7alho Authorization: Bearer.",
    "Metrica":
        "M\u00e9trica",
    "Rotulos":
        "R\u00f3tulos",
    "Descricao":
        "Descri\u00e7\u00e3o",
    "Critica":
        "Cr\u00edtica",
    "Media":
        "M\u00e9dia",
    "Nenhum host tem etiquetas ainda: cadastre pelo icone de etiqueta na linha do host (coluna "
    "Hostname / UUID).":
        "Nenhum host tem etiquetas ainda: cadastre pelo \u00edcone de etiqueta na linha do host (coluna "
        "Hostname / UUID).",
    "nao identificado":
        "n\u00e3o identificado",
    "comando, caminho, usuario":
        "comando, caminho, usu\u00e1rio",
    "Pagina":
        "P\u00e1gina",
    "ultima captura":
        "\u00faltima captura",
    "calendario deste host":
        "calend\u00e1rio deste host",
    "Hosts neste mes":
        "Hosts neste m\u00eas",
    "Hosts no mes":
        "Hosts no m\u00eas",
    "Calendario do mes":
        "Calend\u00e1rio do m\u00eas",
    "Importancia":
        "Import\u00e2ncia",
    "Media+":
        "M\u00e9dia+",
    "Ultimo contato (hora local)":
        "\u00daltimo contato (hora local)",
    "Ha quanto tempo":
        "H\u00e1 quanto tempo",
    "nao informada":
        "n\u00e3o informada",
    "nao medido":
        "n\u00e3o medido",
    "Ultimo contato por host":
        "\u00daltimo contato por host",
    "Ultimo contato":
        "\u00daltimo contato",
    "Metricas tecnicas (/metrics)":
        "M\u00e9tricas t\u00e9cnicas (/metrics)",
    "no ar ha":
        "no ar h\u00e1",
    "Achados (ultima captura de cada host)":
        "Achados (\u00faltima captura de cada host)",
    "fila de ingestao":
        "fila de ingest\u00e3o",
    "Automatico":
        "Autom\u00e1tico",
    "Exercitada pelo cenario":
        "Exercitada pelo cen\u00e1rio",
    "Fila local nao entregue":
        "Fila local n\u00e3o entregue",
    "Heartbeats nao entram na cadeia e saem por linha. A limpeza automatica das capturas vem "
    "desligada: apagar evidencia sozinho nao e decisao de software.":
        "Heartbeats n\u00e3o entram na cadeia e saem por linha. A limpeza autom\u00e1tica das capturas "
        "vem desligada: apagar evid\u00eancia sozinho n\u00e3o \u00e9 decis\u00e3o de software.",
    "Limpar agora? Capturas viram lapide (o conteudo sai, digest e assinatura ficam); heartbeats saem "
    "de vez.":
        "Limpar agora? Capturas viram l\u00e1pide (o conte\u00fado sai, digest e assinatura ficam); "
        "heartbeats saem de vez.",
    "Memoria disponivel":
        "Mem\u00f3ria dispon\u00edvel",
    "Memoria do agente (RSS)":
        "Mem\u00f3ria do agente (RSS)",
    "Modo da retencao:":
        "Modo da reten\u00e7\u00e3o:",
    "Nenhuma sugestao pendente.":
        "Nenhuma sugest\u00e3o pendente.",
    "No modo forensic nada e apagado, nem pela limpeza manual.":
        "No modo forensic nada \u00e9 apagado, nem pela limpeza manual.",
    "Nome e tatica":
        "Nome e t\u00e1tica",
    "O que o cenario de teste exercita contra o que a ferramenta detecta. Tecnica exercitada e nao "
    "detectada e lacuna medida; detectada e nao exercitada ainda nao tem prova pelo cenario. A "
    "afericao de cada rodada, na captura do cenario, diz se a deteccao de fato aconteceu.":
        "O que o cen\u00e1rio de teste exercita contra o que a ferramenta detecta. T\u00e9cnica "
        "exercitada e n\u00e3o detectada \u00e9 lacuna medida; detectada e n\u00e3o exercitada ainda "
        "n\u00e3o tem prova pelo cen\u00e1rio. A aferi\u00e7\u00e3o de cada rodada, na captura do "
        "cen\u00e1rio, diz se a detec\u00e7\u00e3o de fato aconteceu.",
    "O valor em vigor aparece em negrito, com a origem. O global e o config.yaml do agente "
    "(daemon.escalation), informado no heartbeat. Campo vazio volta ao global. O agente recebe os "
    "ajustes no proximo check-in. O intervalo minimo e obrigatorio no modo auto: sem ele, um host em "
    "carga sustentada pediria captura a cada heartbeat.":
        "O valor em vigor aparece em negrito, com a origem. O global \u00e9 o config.yaml do agente "
        "(daemon.escalation), informado no heartbeat. Campo vazio volta ao global. O agente recebe os "
        "ajustes no pr\u00f3ximo check-in. O intervalo m\u00ednimo \u00e9 obrigat\u00f3rio no modo auto: "
        "sem ele, um host em carga sustentada pediria captura a cada heartbeat.",
    "Sessoes abertas":
        "Sess\u00f5es abertas",
    "Situacao":
        "Situa\u00e7\u00e3o",
    "Sockets TCP em uso: ultimo %s, maior %s no periodo; TIME_WAIT %s; orfaos %s; %d heartbeats.":
        "Sockets TCP em uso: \u00faltimo %s, maior %s no per\u00edodo; TIME_WAIT %s; \u00f3rf\u00e3os %s; "
        "%d heartbeats.",
    "Tecnica":
        "T\u00e9cnica",
    "Ultima captura pesada ha":
        "\u00daltima captura pesada h\u00e1",
    "Ultimo boot":
        "\u00daltimo boot",
    "Verde: inalterado desde a base. Ambar: o arquivo mudou nas ultimas 24 h. Vermelho: apareceu ou "
    "sumiu nas ultimas 24 h. Cinza: nao existe neste host. So o que muda vai ao servidor.":
        "Verde: inalterado desde a base. \u00c2mbar: o arquivo mudou nas \u00faltimas 24 h. Vermelho: "
        "apareceu ou sumiu nas \u00faltimas 24 h. Cinza: n\u00e3o existe neste host. S\u00f3 o que muda "
        "vai ao servidor.",
    "conteudo:":
        "conte\u00fado:",
    "lapides":
        "l\u00e1pides",
    "reinicio com parada limpa":
        "rein\u00edcio com parada limpa",
    "ultima mudanca:":
        "\u00faltima mudan\u00e7a:",
    "Este relatorio decifra a ultima captura completa de cada host; cada abertura fica no registro de "
    "acessos a evidencia.":
        "Este relat\u00f3rio decifra a \u00faltima captura completa de cada host; cada abertura fica no "
        "registro de acessos \u00e0 evid\u00eancia.",
    "Achados criticos":
        "Achados cr\u00edticos",
    "Hosts com mais achados graves (ultima captura)":
        "Hosts com mais achados graves (\u00faltima captura)",
    "Criticos":
        "Cr\u00edticos",
    "Nivel de alerta":
        "N\u00edvel de alerta",
    "Vulnerabilidades por host ficam no relatorio de priorizacao e no de evolucao no tempo.":
        "Vulnerabilidades por host ficam no relat\u00f3rio de prioriza\u00e7\u00e3o e no de "
        "evolu\u00e7\u00e3o no tempo.",
    "Conformidade OpenSCAP de varios hosts e deriva":
        "Conformidade OpenSCAP de v\u00e1rios hosts e deriva",
    "Ultima rodada por host e perfil":
        "\u00daltima rodada por host e perfil",
    "Pontuacao":
        "Pontua\u00e7\u00e3o",
    "Deriva entre as duas ultimas rodadas":
        "Deriva entre as duas \u00faltimas rodadas",
    "Regras que passaram a falhar (ate 20)":
        "Regras que passaram a falhar (at\u00e9 20)",
    "Tecnicas observadas":
        "T\u00e9cnicas observadas",
    "Tecnicas e controles":
        "T\u00e9cnicas e controles",
    "Tatica":
        "T\u00e1tica",
    "Auditoria de acesso a evidencia":
        "Auditoria de acesso \u00e0 evid\u00eancia",
    "Acessos por usuario":
        "Acessos por usu\u00e1rio",
    "Usuario":
        "Usu\u00e1rio",
    "Acao":
        "A\u00e7\u00e3o",
    "Inventario de software e SBOM de varios hosts":
        "Invent\u00e1rio de software e SBOM de v\u00e1rios hosts",
    "Pacotes e versoes distintos":
        "Pacotes e vers\u00f5es distintos",
    "Distribuicao":
        "Distribui\u00e7\u00e3o",
    "Pacotes com versoes diferentes":
        "Pacotes com vers\u00f5es diferentes",
    "Pacotes com versoes diferentes entre hosts da mesma distribuicao":
        "Pacotes com vers\u00f5es diferentes entre hosts da mesma distribui\u00e7\u00e3o",
    "Versoes":
        "Vers\u00f5es",
    "Versao (hosts)":
        "Vers\u00e3o (hosts)",
    "A comparacao de versoes e feita so entre hosts da mesma distribuicao: distribuicoes diferentes "
    "tem versoes diferentes por natureza.":
        "A compara\u00e7\u00e3o de vers\u00f5es \u00e9 feita s\u00f3 entre hosts da mesma "
        "distribui\u00e7\u00e3o: distribui\u00e7\u00f5es diferentes tem vers\u00f5es diferentes por "
        "natureza.",
    "O SBOM completo de cada host (CycloneDX 1.5 e SPDX 2.3) sai na pagina Pacotes do host.":
        "O SBOM completo de cada host (CycloneDX 1.5 e SPDX 2.3) sai na p\u00e1gina Pacotes do host.",
    "Parametros do kernel fora do recomendado":
        "Par\u00e2metros do kernel fora do recomendado",
    "Kernel: parametros fora do recomendado":
        "Kernel: par\u00e2metros fora do recomendado",
    "Parametro":
        "Par\u00e2metro",
    "Contas (ate 20)":
        "Contas (at\u00e9 20)",
    "Recomendacoes conforme o CIS Benchmark para Linux e a documentacao do kernel "
    "(admin-guide/sysctl); confira o perfil adotado pela sua organizacao.":
        "Recomenda\u00e7\u00f5es conforme o CIS Benchmark para Linux e a documenta\u00e7\u00e3o do kernel "
        "(admin-guide/sysctl); confira o perfil adotado pela sua organiza\u00e7\u00e3o.",
    "Insumos para comunicacao de incidente":
        "Insumos para comunica\u00e7\u00e3o de incidente",
    "Ultimo registro grave":
        "\u00daltimo registro grave",
    "Tecnicas ATT&CK":
        "T\u00e9cnicas ATT&CK",
    "Quais dados pessoais o host trata nao e medido pela ferramenta: a categoria dos dados e o numero "
    "de titulares vem do responsavel pelo sistema.":
        "Quais dados pessoais o host trata n\u00e3o \u00e9 medido pela ferramenta: a categoria dos dados "
        "e o n\u00famero de titulares vem do respons\u00e1vel pelo sistema.",
    "Referencias proprias: LGPD art. 48 e Resolucao CD/ANPD n. 15/2024; GDPR arts. 33 e 34. O texto "
    "da comunicacao nao e gerado por este relatorio.":
        "Refer\u00eancias pr\u00f3prias: LGPD art. 48 e Resolu\u00e7\u00e3o CD/ANPD n. 15/2024; GDPR "
        "arts. 33 e 34. O texto da comunica\u00e7\u00e3o n\u00e3o \u00e9 gerado por este relat\u00f3rio.",
    "Correlacao e campanhas entre hosts":
        "Correla\u00e7\u00e3o e campanhas entre hosts",
    "Conclusoes":
        "Conclus\u00f5es",
    "Conclusoes da correlacao":
        "Conclus\u00f5es da correla\u00e7\u00e3o",
    "Conclusao":
        "Conclus\u00e3o",
    "Tecnicas":
        "T\u00e9cnicas",
    "Por tatica":
        "Por t\u00e1tica",
    "Ocorrencias":
        "Ocorr\u00eancias",
    "Por tecnica":
        "Por t\u00e9cnica",
    "Persistencia, rootkit, privilegios e memoria em varios hosts":
        "Persist\u00eancia, rootkit, privil\u00e9gios e mem\u00f3ria em v\u00e1rios hosts",
    "O detalhe de cada achado (evidencia, alvo completo) fica na captura cifrada; abra pela coluna "
    "Captura na pagina do host.":
        "O detalhe de cada achado (evid\u00eancia, alvo completo) fica na captura cifrada; abra pela "
        "coluna Captura na p\u00e1gina do host.",
    "STIX de varios hosts":
        "STIX de v\u00e1rios hosts",
    "Priorizacao de vulnerabilidades por execucao":
        "Prioriza\u00e7\u00e3o de vulnerabilidades por execu\u00e7\u00e3o",
    "Quais hosts (ate 10)":
        "Quais hosts (at\u00e9 10)",
    "SSVC aproximado: Act, Attend e Track pela exploracao (KEV ou EPSS >= 0,1) e pela exposicao "
    "(pacote em uso, endereco em escuta); sem impacto na missao, que a ferramenta nao mede. Track* = "
    "exploracao ou exposicao, nao as duas.":
        "SSVC aproximado: Act, Attend e Track pela explora\u00e7\u00e3o (KEV ou EPSS >= 0,1) e pela "
        "exposi\u00e7\u00e3o (pacote em uso, endere\u00e7o em escuta); sem impacto na miss\u00e3o, que a "
        "ferramenta n\u00e3o mede. Track* = explora\u00e7\u00e3o ou exposi\u00e7\u00e3o, n\u00e3o as "
        "duas.",
    "A lista por host traz so as prioridades imediata e alta, tambem no CSV e no JSON; planejar e "
    "conferir aparecem na tabela por CVE e na contagem por host.":
        "A lista por host traz s\u00f3 as prioridades imediata e alta, tamb\u00e9m no CSV e no JSON; "
        "planejar e conferir aparecem na tabela por CVE e na contagem por host.",
    "Servicos que precisam reiniciar apos atualizacao":
        "Servi\u00e7os que precisam reiniciar ap\u00f3s atualiza\u00e7\u00e3o",
    "Pacotes com copia apagada em uso":
        "Pacotes com c\u00f3pia apagada em uso",
    "Processos usando a versao antiga (apagada do disco)":
        "Processos usando a vers\u00e3o antiga (apagada do disco)",
    "Processo (PID), ate 20":
        "Processo (PID), at\u00e9 20",
    "Copias apagadas em uso":
        "C\u00f3pias apagadas em uso",
    "Definicoes OVAL que nao avaliam a risca (outra chave de assinatura)":
        "Defini\u00e7\u00f5es OVAL que n\u00e3o avaliam \u00e0 risca (outra chave de assinatura)",
    "Evolucao das vulnerabilidades no tempo":
        "Evolu\u00e7\u00e3o das vulnerabilidades no tempo",
    "Por dia (UTC, ultima captura de cada host no dia)":
        "Por dia (UTC, \u00faltima captura de cada host no dia)",
    "Situacao mais recente por host":
        "Situa\u00e7\u00e3o mais recente por host",
    "Contagens guardadas em claro para este relatorio; o detalhe de cada CVE fica cifrado com a chave "
    "do analista.":
        "Contagens guardadas em claro para este relat\u00f3rio; o detalhe de cada CVE fica cifrado com a "
        "chave do analista.",
    "Saude e cobertura dos agentes":
        "Sa\u00fade e cobertura dos agentes",
    "Ultima captura":
        "\u00daltima captura",
    "Ultimo heartbeat":
        "\u00daltimo heartbeat",
    "Desvio de relogio (s)":
        "Desvio de rel\u00f3gio (s)",
    "Tendencia de recursos dos hosts":
        "Tend\u00eancia de recursos dos hosts",
    "CPU media (%)":
        "CPU m\u00e9dia (%)",
    "CPU maxima (%)":
        "CPU m\u00e1xima (%)",
    "Memoria media (MB)":
        "Mem\u00f3ria m\u00e9dia (MB)",
    "Memoria maxima (MB)":
        "Mem\u00f3ria m\u00e1xima (MB)",
    "Operacao do servidor e retencao":
        "Opera\u00e7\u00e3o do servidor e reten\u00e7\u00e3o",
    "Metricas (as mesmas do /metrics)":
        "M\u00e9tricas (as mesmas do /metrics)",
    "Configuracao de retencao e armazenamento":
        "Configura\u00e7\u00e3o de reten\u00e7\u00e3o e armazenamento",
    "Comandos remotos e afericao dos cenarios":
        "Comandos remotos e aferi\u00e7\u00e3o dos cen\u00e1rios",
    "Concluidos":
        "Conclu\u00eddos",
    "Concluido em":
        "Conclu\u00eddo em",
    "Certidao da cadeia de custodia da serie":
        "Certid\u00e3o da cadeia de cust\u00f3dia da s\u00e9rie",
    "Series que conferem":
        "S\u00e9ries que conferem",
    "Serie por host":
        "S\u00e9rie por host",
    "Com registro de custodia":
        "Com registro de cust\u00f3dia",
    "Ultima":
        "\u00daltima",
    "Resumo da ultima":
        "Resumo da \u00faltima",
    "Problemas encontrados na conferencia":
        "Problemas encontrados na confer\u00eancia",
    "A conferencia usa os registros de custodia guardados (elos, resumos e continuidade da chave do "
    "agente), sem decifrar as capturas.":
        "A confer\u00eancia usa os registros de cust\u00f3dia guardados (elos, resumos e continuidade da "
        "chave do agente), sem decifrar as capturas.",
    "Eventos (instante corrigido pelo desvio de relogio de cada host)":
        "Eventos (instante corrigido pelo desvio de rel\u00f3gio de cada host)",
    "Eventos que nao sao achado saem como Base Event; o tipo original fica em "
    "unmapped.sys_inspector_type.":
        "Eventos que n\u00e3o s\u00e3o achado saem como Base Event; o tipo original fica em "
        "unmapped.sys_inspector_type.",
    "Proveniencia em CASE/UCO":
        "Proveni\u00eancia em CASE/UCO",
    "Hosts em alerta, achados graves e conformidade em uma pagina.":
        "Hosts em alerta, achados graves e conformidade em uma p\u00e1gina.",
    "Qual e a situacao de risco agora e quais hosts pedem atencao primeiro? Para a reuniao de gestao "
    "e o acompanhamento semanal.":
        "Qual \u00e9 a situa\u00e7\u00e3o de risco agora e quais hosts pedem aten\u00e7\u00e3o primeiro? "
        "Para a reuni\u00e3o de gest\u00e3o e o acompanhamento semanal.",
    "Qual area, dono ou ambiente concentra os problemas? Para cobrar cada responsavel pelo que e "
    "dele.":
        "Qual \u00e1rea, dono ou ambiente concentra os problemas? Para cobrar cada respons\u00e1vel pelo "
        "que \u00e9 dele.",
    "Resumo para gestao de um host, na pagina do host.":
        "Resumo para gest\u00e3o de um host, na p\u00e1gina do host.",
    "O que aconteceu neste host, em linguagem de gestao, para decidir a resposta.":
        "O que aconteceu neste host, em linguagem de gest\u00e3o, para decidir a resposta.",
    "Ultima rodada por perfil, regras violadas em mais hosts e deriva.":
        "\u00daltima rodada por perfil, regras violadas em mais hosts e deriva.",
    "Os hosts seguem o perfil de seguranca adotado e o que piorou desde a rodada anterior? Para "
    "auditoria e para a fila de correcao.":
        "Os hosts seguem o perfil de seguran\u00e7a adotado e o que piorou desde a rodada anterior? Para "
        "auditoria e para a fila de corre\u00e7\u00e3o.",
    "Tecnicas observadas ligadas a NIST SP 800-53, CIS v8, CSF 2.0 e D3FEND.":
        "T\u00e9cnicas observadas ligadas a NIST SP 800-53, CIS v8, CSF 2.0 e D3FEND.",
    "Quais controles das normas foram postos a prova pelo que foi observado? Para a auditoria ligar "
    "cada achado ao controle.":
        "Quais controles das normas foram postos \u00e0 prova pelo que foi observado? Para a auditoria "
        "ligar cada achado ao controle.",
    "Quem viu a evidencia e quando? Para provar que o acesso a capturas foi controlado e registrado.":
        "Quem viu a evid\u00eancia e quando? Para provar que o acesso a capturas foi controlado e "
        "registrado.",
    "Pacotes por host e versoes divergentes entre hosts da mesma distribuicao.":
        "Pacotes por host e vers\u00f5es divergentes entre hosts da mesma distribui\u00e7\u00e3o.",
    "O que esta instalado e onde ha versoes diferentes do mesmo pacote? Para inventario, licencas e "
    "padronizacao.":
        "O que \u00e9sta instalado e onde h\u00e1 vers\u00f5es diferentes do mesmo pacote? Para "
        "invent\u00e1rio, licen\u00e7as e padroniza\u00e7\u00e3o.",
    "Parametros do kernel fora do recomendado e problemas em contas locais.":
        "Par\u00e2metros do kernel fora do recomendado e problemas em contas locais.",
    "Quais parametros de protecao do kernel e quais contas estao fora do recomendado, e o que ajustar "
    "em cada host.":
        "Quais par\u00e2metros de prote\u00e7\u00e3o do kernel e quais contas est\u00e3o fora do "
        "recomendado, e o que ajustar em cada host.",
    "Hosts afetados, periodo, achados graves e tecnicas, para a comunicacao.":
        "Hosts afetados, per\u00edodo, achados graves e t\u00e9cnicas, para a comunica\u00e7\u00e3o.",
    "Quais fatos tecnicos a comunicacao do incidente precisa (hosts, periodo, o que foi visto)? Para "
    "o DPO e o juridico redigirem.":
        "Quais fatos t\u00e9cnicos a comunica\u00e7\u00e3o do incidente precisa (hosts, per\u00edodo, o "
        "que foi visto)? Para o DPO e o jur\u00eddico redigirem.",
    "Conclusoes das regras de correlacao sobre os eventos do periodo.":
        "Conclus\u00f5es das regras de correla\u00e7\u00e3o sobre os eventos do per\u00edodo.",
    "Ocorrencias por tatica e tecnica, com as contramedidas.":
        "Ocorr\u00eancias por t\u00e1tica e t\u00e9cnica, com as contramedidas.",
    "Que tipo de comportamento de ataque foi mais visto e que defesa cobre cada tecnica? Para "
    "priorizar deteccao e protecao.":
        "Que tipo de comportamento de ataque foi mais visto e que defesa cobre cada t\u00e9cnica? Para "
        "priorizar detec\u00e7\u00e3o e prote\u00e7\u00e3o.",
    "Comparacao de duas capturas":
        "Compara\u00e7\u00e3o de duas capturas",
    "O que mudou entre as duas ultimas capturas completas de um host.":
        "O que mudou entre as duas \u00faltimas capturas completas de um host.",
    "Visao em 3 camadas":
        "Vis\u00e3o em 3 camadas",
    "Comportamento, vulnerabilidade e conformidade de um host, na pagina do host.":
        "Comportamento, vulnerabilidade e conformidade de um host, na p\u00e1gina do host.",
    "Uma visao unica do host para entregar a quem corrige.":
        "Uma vis\u00e3o \u00fanica do host para entregar a quem corrige.",
    "Alguem se instalou para ficar, escondeu-se ou ganhou privilegio? Para a caca a ameacas.":
        "Algu\u00e9m se instalou para ficar, escondeu-se ou ganhou privil\u00e9gio? Para a ca\u00e7a a "
        "amea\u00e7as.",
    "Bundle STIX 2.1 com os achados da ultima captura de cada host.":
        "Bundle STIX 2.1 com os achados da \u00faltima captura de cada host.",
    "Pacote de intercambio para plataformas de inteligencia (MISP, OpenCTI). A pagina so resume; o "
    "arquivo STIX e o que se importa.":
        "Pacote de interc\u00e2mbio para plataformas de intelig\u00eancia (MISP, OpenCTI). A p\u00e1gina "
        "s\u00f3 resume; o arquivo STIX \u00e9 o que se importa.",
    "Quais vulnerabilidades corrigir primeiro, considerando o que esta de fato em execucao e exposto?":
        "Quais vulnerabilidades corrigir primeiro, considerando o que est\u00e1 de fato em "
        "execu\u00e7\u00e3o e exposto?",
    "Processos que ainda usam a versao antiga de um pacote atualizado.":
        "Processos que ainda usam a vers\u00e3o antiga de um pacote atualizado.",
    "O pacote foi atualizado, mas o processo antigo continua rodando? Para planejar os reinicios que "
    "completam a correcao.":
        "O pacote foi atualizado, mas o processo antigo continua rodando? Para planejar os rein\u00edcios "
        "que completam a corre\u00e7\u00e3o.",
    "Pacotes sem assinatura, chaves por host e definicoes de outra chave.":
        "Pacotes sem assinatura, chaves por host e defini\u00e7\u00f5es de outra chave.",
    "Ha software instalado sem assinatura ou de fornecedor inesperado?":
        "H\u00e1 software instalado sem assinatura ou de fornecedor inesperado?",
    "Contagens por dia e por host, pelo indice em claro.":
        "Contagens por dia e por host, pelo \u00edndice em claro.",
    "O backlog de vulnerabilidades esta diminuindo? Para acompanhar a gestao de correcoes ao longo do "
    "tempo.":
        "O backlog de vulnerabilidades est\u00e1 diminuindo? Para acompanhar a gest\u00e3o de "
        "corre\u00e7\u00f5es ao longo do tempo.",
    "Contato, ultima captura, heartbeat, desvio de relogio e alarmes.":
        "Contato, \u00faltima captura, heartbeat, desvio de rel\u00f3gio e alarmes.",
    "Todos os hosts estao sendo observados e com relogio confiavel?":
        "Todos os hosts est\u00e3o sendo observados e com rel\u00f3gio confi\u00e1vel?",
    "CPU e memoria por host e dia.":
        "CPU e mem\u00f3ria por host e dia.",
    "Algum host esta perto do limite de CPU ou memoria? Para capacidade.":
        "Algum host est\u00e1 perto do limite de CPU ou mem\u00f3ria? Para capacidade.",
    "Metricas do servidor e a configuracao de retencao.":
        "M\u00e9tricas do servidor e a configura\u00e7\u00e3o de reten\u00e7\u00e3o.",
    "O servidor esta saudavel e guardando as capturas pelo tempo definido?":
        "O servidor est\u00e1 saud\u00e1vel e guardando as capturas pelo tempo definido?",
    "Quais comandos foram pedidos aos agentes, por quem, e se concluiram.":
        "Quais comandos foram pedidos aos agentes, por quem, e se conclu\u00edram.",
    "Relatorio pericial de uma captura":
        "Relat\u00f3rio pericial de uma captura",
    "Relatorio tecnico pericial completo de uma captura, na pagina do host.":
        "Relat\u00f3rio t\u00e9cnico pericial completo de uma captura, na p\u00e1gina do host.",
    "O documento tecnico de uma captura para pericia e processo.":
        "O documento t\u00e9cnico de uma captura para per\u00edcia e processo.",
    "Conferencia da serie de capturas de cada host, sem decifrar.":
        "Confer\u00eancia da s\u00e9rie de capturas de cada host, sem decifrar.",
    "A serie de capturas esta integra, sem lacuna nem adulteracao?":
        "A s\u00e9rie de capturas est\u00e1 \u00edntegra, sem lacuna nem adultera\u00e7\u00e3o?",
    "Eventos dos hosts no instante corrigido pelo desvio de relogio.":
        "Eventos dos hosts no instante corrigido pelo desvio de rel\u00f3gio.",
    "Em que ordem as coisas aconteceram entre hosts, com o relogio corrigido?":
        "Em que ordem as coisas aconteceram entre hosts, com o rel\u00f3gio corrigido?",
    "Eventos do periodo em OCSF 1.1 (JSON Lines), para SIEM e data lake.":
        "Eventos do per\u00edodo em OCSF 1.1 (JSON Lines), para SIEM e data lake.",
    "Pacote de intercambio para SIEM e data lake. A pagina so resume; o arquivo OCSF (JSON Lines) e o "
    "que se importa.":
        "Pacote de interc\u00e2mbio para SIEM e data lake. A p\u00e1gina s\u00f3 resume; o arquivo OCSF "
        "(JSON Lines) \u00e9 o que se importa.",
    "Pacote de intercambio para ferramentas forenses. A pagina so resume; o arquivo CASE/UCO "
    "(JSON-LD) e o que se importa.":
        "Pacote de interc\u00e2mbio para ferramentas forenses. A p\u00e1gina s\u00f3 resume; o arquivo "
        "CASE/UCO (JSON-LD) \u00e9 o que se importa.",
    "Banco do servidor indisponivel: nenhum host listado.":
        "Banco do servidor indispon\u00edvel: nenhum host listado.",
    "Linha do tempo de eventos indisponivel.":
        "Linha do tempo de eventos indispon\u00edvel.",
    "O filtro de periodo nao se aplica: vale a ultima captura de cada host.":
        "O filtro de per\u00edodo n\u00e3o se aplica: vale a \u00faltima captura de cada host.",
    "Conformidade OpenSCAP (ultima rodada por perfil)":
        "Conformidade OpenSCAP (\u00faltima rodada por perfil)",
    "Rodadas do OpenSCAP indisponiveis.":
        "Rodadas do OpenSCAP indispon\u00edveis.",
    "Medios":
        "M\u00e9dios",
    "Bases de controles indisponiveis neste servidor.":
        "Bases de controles indispon\u00edveis neste servidor.",
    "LGPD (referencia propria, quando o host trata dados pessoais)":
        "LGPD (refer\u00eancia pr\u00f3pria, quando o host trata dados pessoais)",
    "GDPR (referencia propria, quando o host trata dados pessoais de titulares na Uniao Europeia)":
        "GDPR (refer\u00eancia pr\u00f3pria, quando o host trata dados pessoais de titulares na "
        "Uni\u00e3o Europeia)",
    "Registro de acessos indisponivel.":
        "Registro de acessos indispon\u00edvel.",
    "Cadeia conferida ate a linha":
        "Cadeia conferida at\u00e9 a linha",
    "A cadeia de hashes ainda nao foi conferida neste servidor.":
        "A cadeia de hashes ainda n\u00e3o foi conferida neste servidor.",
    "Base D3FEND nao guardada no servidor: contramedidas nao avaliadas.":
        "Base D3FEND n\u00e3o guardada no servidor: contramedidas n\u00e3o avaliadas.",
    "Indice de vulnerabilidades indisponivel: rode --report-index no servidor.":
        "\u00cdndice de vulnerabilidades indispon\u00edvel: rode --report-index no servidor.",
    "Banco do servidor indisponivel.":
        "Banco do servidor indispon\u00edvel.",
    "Sem periodo informado: ultimos 30 dias.":
        "Sem per\u00edodo informado: \u00faltimos 30 dias.",
    "Metricas do servidor indisponiveis.":
        "M\u00e9tricas do servidor indispon\u00edveis.",
    "Fila de comandos indisponivel.":
        "Fila de comandos indispon\u00edvel.",
    "A cadeia e conferida sempre inteira, desde a primeira captura; o periodo recorta so as contagens "
    "e as datas exibidas.":
        "A cadeia \u00e9 conferida sempre inteira, desde a primeira captura; o per\u00edodo recorta "
        "s\u00f3 as contagens e as datas exibidas.",
    "Fontes de vulnerabilidade indisponiveis neste servidor: CVEs nao avaliados; o que vem do "
    "inventario da captura continua no relatorio.":
        "Fontes de vulnerabilidade indispon\u00edveis neste servidor: CVEs n\u00e3o avaliados; o que vem "
        "do invent\u00e1rio da captura continua no relat\u00f3rio.",
    "Diretoria e gestao":
        "Diretoria e gest\u00e3o",
    "Auditoria, GRC e protecao de dados":
        "Auditoria, GRC e prote\u00e7\u00e3o de dados",
    "Gestao de vulnerabilidades":
        "Gest\u00e3o de vulnerabilidades",
    "Operacoes e infraestrutura":
        "Opera\u00e7\u00f5es e infraestrutura",
    "Pericia":
        "Per\u00edcia",
    "Intercambio com outras ferramentas":
        "Interc\u00e2mbio com outras ferramentas",
    "Ate (UTC)":
        "At\u00e9 (UTC)",
    "Os filtros acima valem para o relatorio do botao clicado; o relatorio diz quais filtros usou e "
    "quais nao se aplicam. O PDF sai do botao Imprimir da pagina HTML. Datas e horarios em UTC.":
        "Os filtros acima valem para o relat\u00f3rio do bot\u00e3o clicado; o relat\u00f3rio diz quais "
        "filtros usou e quais n\u00e3o se aplicam. O PDF sai do bot\u00e3o Imprimir da p\u00e1gina HTML. "
        "Datas e hor\u00e1rios em UTC.",
    "o host escolhido (a captura se escolhe na pagina do host)":
        "o host escolhido (a captura se escolhe na p\u00e1gina do host)",
    "Relatorios":
        "Relat\u00f3rios",
    "ate":
        "at\u00e9",
    "Escolha o relatorio e o host.":
        "Escolha o relat\u00f3rio e o host.",
    "Relatorio desconhecido.":
        "Relat\u00f3rio desconhecido.",
    "Sem permissao para este relatorio.":
        "Sem permiss\u00e3o para este relat\u00f3rio.",
    "O que este relatorio nao mede ou mediu em parte":
        "O que \u00e9ste relat\u00f3rio n\u00e3o mede ou mediu em parte",
    "Versao do servidor":
        "Vers\u00e3o do servidor",
    "Relatorio":
        "Relat\u00f3rio",
    "Normas e referencias":
        "Normas e refer\u00eancias",
    "Mostrando %d de %d linhas. A tabela completa esta no CSV e no JSON.":
        "Mostrando %d de %d linhas. A tabela completa est\u00e1 no CSV e no JSON.",
    "Codigo do segundo fator":
        "C\u00f3digo do segundo fator",
    "(opcional: so se estiver ligado na conta)":
        "(opcional: s\u00f3 se estiver ligado na conta)",
    "Ultimo login":
        "\u00daltimo login",
    "Sessoes":
        "Sess\u00f5es",
    "Acoes":
        "A\u00e7\u00f5es",
    "Novo usuario local":
        "Novo usu\u00e1rio local",
    "A senha inicial aparece uma vez e a troca e exigida no primeiro login. Usuarios do provedor "
    "corporativo (OIDC) entram sem cadastro, com o perfil dos grupos dele.":
        "A senha inicial aparece uma vez e a troca \u00e9 exigida no primeiro login. Usu\u00e1rios do "
        "provedor corporativo (OIDC) entram sem cadastro, com o perfil dos grupos dele.",
    "Busca (acao, detalhe, origem)":
        "Busca (a\u00e7\u00e3o, detalhe, origem)",
    "A identidade por certificado esta desligada: os agentes usam o token compartilhado "
    "(server.agent_auth_mode = token). Para ligar, defina server.agent_port e server.agent_auth_mode "
    "(hibrido ou mtls).":
        "A identidade por certificado est\u00e1 desligada: os agentes usam o token compartilhado "
        "(server.agent_auth_mode = token). Para ligar, defina server.agent_port e server.agent_auth_mode "
        "(hibrido ou mtls).",
    "Serie":
        "S\u00e9rie",
    "Rotulo":
        "R\u00f3tulo",
    "So para o agente (uuid, opcional)":
        "S\u00f3 para o agente (uuid, opcional)",
    "Usuarios":
        "Usu\u00e1rios",
    "Sessao":
        "Sess\u00e3o",
    "Ultimo uso":
        "\u00daltimo uso",
    "Token criado. Copie agora: ele nao aparece de novo.":
        "Token criado. Copie agora: ele n\u00e3o aparece de novo.",
    "Administracao":
        "Administra\u00e7\u00e3o",
    "O endereco deste segredo nao cabe num QR code; use a entrada manual abaixo.":
        "O endere\u00e7o deste segredo n\u00e3o cabe num QR code; use a entrada manual abaixo.",
    "Leia o QR code no aplicativo autenticador (Ente Auth, por exemplo) e confirme com o primeiro "
    "codigo. O QR e o segredo aparecem so agora.":
        "Leia o QR code no aplicativo autenticador (Ente Auth, por exemplo) e confirme com o primeiro "
        "c\u00f3digo. O QR e o segredo aparecem s\u00f3 agora.",
    ", TOTP, SHA1, 6 digitos, 30 segundos.":
        ", TOTP, SHA1, 6 d\u00edgitos, 30 segundos.",
    "Codigo":
        "C\u00f3digo",
    "Desligado. Codigo de 6 digitos de um aplicativo autenticador, pedido a cada login.":
        "Desligado. C\u00f3digo de 6 d\u00edgitos de um aplicativo autenticador, pedido a cada login.",
    ": a captura tem achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": a captura tem achados M\u00e9dio ou acima diferentes da captura anterior do mesmo host.",
    "fora do padrao":
        "fora do padr\u00e3o",
    ": o total de achados Medio ou acima difere do valor mais comum nas ultimas capturas daquele host "
    "(ate doze, nas 24 horas anteriores, sem as do cenario de teste, e com pelo menos tres para "
    "comparar).":
        ": o total de achados M\u00e9dio ou acima difere do valor mais comum nas \u00faltimas capturas "
        "daquele host (at\u00e9 doze, nas 24 horas anteriores, sem as do cen\u00e1rio de teste, e com "
        "pelo menos tr\u00eas para comparar).",
    "critico,":
        "cr\u00edtico,",
    "medio,":
        "m\u00e9dio,",
    "baixo; A15 sao 15 achados altos).":
        "baixo; A15 s\u00e3o 15 achados altos).",
    "marca captura do cenario de teste.":
        "marca captura do cen\u00e1rio de teste.",
    ": achados Medio ou acima diferentes da captura anterior do mesmo host.":
        ": achados M\u00e9dio ou acima diferentes da captura anterior do mesmo host.",
    ": intervalo bem maior que o tipico.":
        ": intervalo bem maior que o t\u00edpico.",
    "e o instante no agente;":
        "\u00e9 o instante no agente;",
    "relatorio":
        "relat\u00f3rio",
    "Capturas com achados Medio ou acima diferentes da anterior do mesmo host":
        "Capturas com achados M\u00e9dio ou acima diferentes da anterior do mesmo host",
    "Capturas cujo total de achados Medio ou acima difere do mais comum do host":
        "Capturas cujo total de achados M\u00e9dio ou acima difere do mais comum do host",
    "Intervalos sem captura bem maiores que o tipico do host":
        "Intervalos sem captura bem maiores que o t\u00edpico do host",
    "Clique para listar so esta hora":
        "Clique para listar s\u00f3 esta hora",
    "Captura sem data na custodia: usada a data de coleta":
        "Captura sem data na cust\u00f3dia: usada a data de coleta",
    "Demais eventos: processos, conexoes, arquivos, persistencia, sessoes, comandos":
        "Demais eventos: processos, conex\u00f5es, arquivos, persist\u00eancia, sess\u00f5es, comandos",
    "varios":
        "v\u00e1rios",
    "ultima":
        "\u00faltima",
    "O que e":
        "O que \u00e9",
    "abrir o relatorio do cenario":
        "abrir o relat\u00f3rio do cen\u00e1rio",
    "Modulos que NAO rodaram nesta rodada:":
        "M\u00f3dulos que N\u00c3O rodaram nesta rodada:",
    "Versao":
        "Vers\u00e3o",
    "Licenca":
        "Licen\u00e7a",
    "Buscar por nome, versao, fornecedor ou CVE":
        "Buscar por nome, vers\u00e3o, fornecedor ou CVE",
    "Chave GPG que assinou o pacote, lida da assinatura do cabecalho RPM (Key ID); o numero entre "
    "parenteses e de pacotes":
        "Chave GPG que assinou o pacote, lida da assinatura do cabe\u00e7alho RPM (Key ID); o n\u00famero "
        "entre par\u00eanteses \u00e9 de pacotes",
    "nao":
        "n\u00e3o",
    "Vulnerabilidades com acao":
        "Vulnerabilidades com a\u00e7\u00e3o",
    "Resposta por tecnica (MITRE D3FEND)":
        "Resposta por t\u00e9cnica (MITRE D3FEND)",
    "Acao forense dos achados":
        "A\u00e7\u00e3o forense dos achados",
    "Correcao das vulnerabilidades":
        "Corre\u00e7\u00e3o das vulnerabilidades",
    "Mostra so os itens ligados ao selecionado; liga sozinho ao clicar num item":
        "Mostra s\u00f3 os itens ligados ao selecionado; liga sozinho ao clicar num item",
    "So ligados":
        "S\u00f3 ligados",
    "1. Fato tecnico":
        "1. Fato t\u00e9cnico",
    "3. Custodia e governanca":
        "3. Cust\u00f3dia e governan\u00e7a",
    "Mostrar ou ocultar System, Storage e Network, para dar espaco a arvore":
        "Mostrar ou ocultar System, Storage e Network, para dar espa\u00e7o \u00e0 \u00e1rvore",
    "Ordem sugerida para ler este relatorio":
        "Ordem sugerida para ler este relat\u00f3rio",
    "Ocultar inventario":
        "Ocultar invent\u00e1rio",
    "o que esta errado":
        "o que est\u00e1 errado",
    "o que esta exposto":
        "o que est\u00e1 exposto",
    "que tecnica e":
        "que t\u00e9cnica \u00e9",
    "Badges da arvore de processos":
        "Badges da \u00e1rvore de processos",
    "Validade em dias (ate %d)":
        "Validade em dias (at\u00e9 %d)",
    "Usuario %s criado. Senha inicial (aparece so agora): %s":
        "Usu\u00e1rio %s criado. Senha inicial (aparece s\u00f3 agora): %s",
    "%d fora do padrao":
        "%d fora do padr\u00e3o",
    "%d achado(s) Medio ou acima; o comum nas %d capturas anteriores deste host e %d":
        "%d achado(s) M\u00e9dio ou acima; o comum nas %d capturas anteriores deste host \u00e9 %d",
    "%sCenario%s: entregue ao agente, hora de entrega nao registrada":
        "%sCen\u00e1rio%s: entregue ao agente, hora de entrega n\u00e3o registrada",
    "%sCenario pedido%s: aguardando o agente buscar o pedido (pedido ha":
        "%sCen\u00e1rio pedido%s: aguardando o agente buscar o pedido (pedido h\u00e1",
    "%sCenario%s MONTANDO e capturando: ha":
        "%sCen\u00e1rio%s MONTANDO e capturando: h\u00e1",
    "%sCENARIO ATIVO%s: rodando ha":
        "%sCEN\u00c1RIO ATIVO%s: rodando h\u00e1",
    "(termina as %s)":
        "(termina \u00e0s %s)",
    "%scaptura ja feita as %s (unica da rodada)":
        "%scaptura j\u00e1 feita \u00e0s %s (\u00fanica da rodada)",
    "%sUltimo cenario%s: %s a %s (%s), encerrado":
        "%s\u00daltimo cen\u00e1rio%s: %s a %s (%s), encerrado",
    "%sCenario%s FALHOU: ver o registro de comandos":
        "%sCen\u00e1rio%s FALHOU: ver o registro de comandos",
    "%sCenario%s cancelado":
        "%sCen\u00e1rio%s cancelado",
    "%d artefato(s) gerado(s) e NAO detectado(s)":
        "%d artefato(s) gerado(s) e N\u00c3O detectado(s)",
    "tudo o que foi gerado foi detectado (%d de %d), mas o cenario NAO rodou completo":
        "tudo o que foi gerado foi detectado (%d de %d), mas o cen\u00e1rio N\u00c3O rodou completo",
    "cenario completo: %d de %d detectados":
        "cen\u00e1rio completo: %d de %d detectados",
    "%sAfericao do cenario de teste: %s":
        "%sAferi\u00e7\u00e3o do cen\u00e1rio de teste: %s",
    "(%s): %d em uso por algum processo, %d com CVE de acao ou a conferir, %d com endereco em escuta. "
    "Assinatura: %s.":
        "(%s): %d em uso por algum processo, %d com CVE de a\u00e7\u00e3o ou a conferir, %d com "
        "endere\u00e7o em escuta. Assinatura: %s.",
    "Vulnerabilidades nao avaliadas nesta captura (%s): a coluna CVE fica vazia por isso, nao por "
    "ausencia de CVE.":
        "Vulnerabilidades n\u00e3o avaliadas nesta captura (%s): a coluna CVE fica vazia por isso, "
        "n\u00e3o por aus\u00eancia de CVE.",
    "Sys-Inspector | Visao em 3 camadas | %s":
        "Sys-Inspector | Vis\u00e3o em 3 camadas | %s",
    "LGPD: referencia da ferramenta, %s":
        "LGPD: refer\u00eancia da ferramenta, %s",
    "Coleta e custodia desta captura (%s)":
        "Coleta e cust\u00f3dia desta captura (%s)",
    "Nenhuma vulnerabilidade com prioridade de acao (%s).":
        "Nenhuma vulnerabilidade com prioridade de a\u00e7\u00e3o (%s).",
    "e mais %d na aba Vulnerabilidades do relatorio.":
        "e mais %d na aba Vulnerabilidades do relat\u00f3rio.",
    "%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem":
        "%d achado(s) acima de Info; %d registro(s) Info n\u00e3o entram nesta contagem",
    "Criterio":
        "Crit\u00e9rio",
    "Mostra os achados que citam esta tecnica":
        "Mostra os achados que citam esta t\u00e9cnica",
    "O processo terminou antes da captura e nao esta na arvore":
        "O processo terminou antes da captura e n\u00e3o est\u00e1 na \u00e1rvore",
    "Referencia da ferramenta, no topo da aba":
        "Refer\u00eancia da ferramenta, no topo da aba",
    "Sem acao do D3FEND ligada a esta tecnica":
        "Sem a\u00e7\u00e3o do D3FEND ligada a esta t\u00e9cnica",
    "abra o cartao da tecnica; o bloco O que fazer traz as acoes do D3FEND (detectar, isolar, "
    "endurecer, remover) e o botao Ver achados volta aos achados que a citam. As normas ficam "
    "recolhidas no fim do cartao.":
        "abra o cart\u00e3o da t\u00e9cnica; o bloco O que fazer traz as a\u00e7\u00f5es do D3FEND "
        "(detectar, isolar, endurecer, remover) e o bot\u00e3o Ver achados volta aos achados que a citam. "
        "As normas ficam recolhidas no fim do cart\u00e3o.",
    "erro no modulo: %s":
        "erro no m\u00f3dulo: %s",
    "modulo pulado nesta rodada":
        "m\u00f3dulo pulado nesta rodada",
    "modulo pulado: %s":
        "m\u00f3dulo pulado: %s",
    'captura %s: assinatura do agente invalida ou com chave divergente':
        "captura %s: assinatura do agente inv\u00e1lida ou com chave divergente",
    'captura %s: o carimbo de tempo nao cobre o registro':
        "captura %s: o carimbo de tempo n\u00e3o cobre o registro",
    'invalida':
        "inv\u00e1lida",
    'valido':
        "v\u00e1lido",
    'invalido':
        "inv\u00e1lido",
    'nao conferido':
        "n\u00e3o conferido",
    'Troca de chave pendente de aprovacao: %s (main.py --approve-agent-key)':
        "Troca de chave pendente de aprova\u00e7\u00e3o: %s (main.py --approve-agent-key)",
    'Nenhuma chave de assinatura cadastrada para este agente: as assinaturas nao sao conferidas.':
        "Nenhuma chave de assinatura cadastrada para este agente: as assinaturas n\u00e3o s\u00e3o conferidas.",
    'Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com carimbo valido.':
        "Carimbo de tempo RFC 3161 ligado (%s): %d captura(s) com carimbo v\u00e1lido.",
    "nao estava em execucao na janela da captura":
        "n\u00e3o estava em execu\u00e7\u00e3o na janela da captura",
    "atencao":
        "aten\u00e7\u00e3o",
    "Agendar na proxima manutencao":
        "Agendar na pr\u00f3xima manuten\u00e7\u00e3o",
    "Verificar se o mantenedor ou o repositorio aplicou o patch":
        "Verificar se o mantenedor ou o reposit\u00f3rio aplicou o patch",
    "modulo %s ausente no chaos_maker deste agente (versao %s)":
        "m\u00f3dulo %s ausente no chaos_maker deste agente (vers\u00e3o %s)",
    "chaos_maker deste agente anterior a 2.0.0: o modulo %s pode nao existir nele":
        "chaos_maker deste agente anterior a 2.0.0: o m\u00f3dulo %s pode n\u00e3o existir nele",
    "Agente na versao %s e servidor na %s: atualize o agente antes do cenario":
        "Agente na vers\u00e3o %s e servidor na %s: atualize o agente antes do cen\u00e1rio",
    "Clique no host para abrir o resumo; o atalho leva a captura mais recente dele.":
        "Clique no host para abrir o resumo; o atalho leva \u00e0 captura mais recente dele.",
    # Tela /fontes (rodada 38).
    "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece so no servidor: os agentes nao precisam de instalacao nem de download para estas bases. Esta tela so mostra o que esta guardado; baixar e importar sao feitos no servidor, pelo comando, e a data do conteudo e a do arquivo publicado, nao a do download.":
        "Bases que o servidor usa para cruzar as capturas. O cruzamento acontece s\u00f3 no servidor: os agentes n\u00e3o precisam de instala\u00e7\u00e3o nem de download para estas bases. Esta tela s\u00f3 mostra o que est\u00e1 guardado; baixar e importar s\u00e3o feitos no servidor, pelo comando, e a data do conte\u00fado \u00e9 a do arquivo publicado, n\u00e3o a do download.",
    "Nenhuma base guardada: as abas do relatorio mostram \"nao avaliado\".":
        "Nenhuma base guardada: as abas do relat\u00f3rio mostram \"n\u00e3o avaliado\".",
    "Nao guardada(s):":
        "N\u00e3o guardada(s):",
    "Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"nao avaliado\"):":
        "Sem fonte OVAL mapeada (a aba de vulnerabilidades mostra \"n\u00e3o avaliado\"):",
    "Agente sem os_id no registro (versao anterior):":
        "Agente sem os_id no registro (vers\u00e3o anterior):",
}
