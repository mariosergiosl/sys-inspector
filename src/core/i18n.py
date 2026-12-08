# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: src/core/i18n.py
# DESCRIPTION: Interface language of the server screens and of the executive
#              report (F-062). Portuguese is the base text, written in the code
#              as it always was; the English catalog maps each Portuguese text
#              to its translation. A text with no translation comes out in
#              Portuguese, so a forgotten entry is visible and never empty.
#
#              The language is chosen per request, in this order: ?lang= in the
#              address, the si_lang cookie (set by the PT / EN switch of the
#              menu), general.language in the configuration, Accept-Language,
#              and pt-BR. It lives in a thread-local value, because the server
#              answers each request in its own thread.
#
# NOTES:       Compatible with Python 3.6. Strings in US-ASCII, like the rest
#              of the code: the Portuguese base text has no accents.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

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
    return texto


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
            "var u=new URL(location.href);if(u.searchParams.has('lang'))"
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
    "Clique no host para abrir o resumo; o atalho leva a captura mais recente dele.": "Click a host to open its summary; the shortcut opens its latest capture.",
}
