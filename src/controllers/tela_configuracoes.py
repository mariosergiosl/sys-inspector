# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/tela_configuracoes.py
# DESCRIPTION: [F-513] Settings screen, for administrators: the settings that may change without
#              entering the server, each one with its reason, what it affects and what is gained or
#              lost; the ones that may not, with the reason and where the manual explains them; the
#              history, and the copy of the configuration without credentials.
#
#              Every change takes two steps: the check, which stores nothing and shows the effect,
#              and the confirmation, which asks for the password (and the second factor) again.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
import os
import time
import urllib.parse as urlparse

from src.core import config_painel as cp
from src.core.autenticacao import ORIGEM_LOCAL
from src.core.findings import SEVERITY_ORDER
from src.core.i18n import atual, t

ROTA = "/configuracoes"
ROTA_DA_COPIA = ROTA + "/copia"
CONFIRMACAO = "confirmacao de identidade nas configuracoes"
SITE = "https://mariosergiosl.github.io/sys-inspector/docs.html?doc="
NOMES = {"webhook": "Webhook", "splunk": "Splunk HEC", "elastic": "Elasticsearch", "otlp": "OpenTelemetry",
         "email": "E-mail", "syslog": "Syslog (LEEF, CEF)", "gelf": "Graylog GELF", "taxii": "TAXII 2.1"}
TITULOS = {cp.CARIMBO: "Carimbo de tempo RFC 3161", cp.RETENCAO: "Retencao das capturas",
           cp.SAIDAS: "Destinos de exportacao", cp.ALERTAS: "Alertas"}
TIPOS = {"full": "Completa", "escalation": "Escalada", "chaos": "Cenario de teste", "idle": "Ociosa (heartbeat)"}
CSS = """
.cf-s{border:1px solid #333;border-radius:6px;padding:6px 16px 14px;margin:0 0 18px;overflow-x:auto}
.cf-s h3{font-weight:400;margin:10px 0 4px}.cf-f{color:#a0a0a0;font-size:12px}
.cf-o{display:grid;grid-template-columns:minmax(220px,300px) 1fr;gap:4px 24px;border-top:1px solid #2a2a2a;
padding:10px 0}.cf-o>div{min-width:0}
.cf-o label{display:block;color:#ddd}.cf-o dl{margin:0;font-size:12px;color:#bbb}
.cf-o dt{color:#4ec9b0;float:left;clear:left;margin-right:6px}.cf-o dd{margin:0 0 3px}
.cf-s input[type=text],.cf-s input[type=number],.cf-s input[type=password],.cf-s select{background:#1a1a1a;
color:#ddd;border:1px solid #444;border-radius:4px;padding:5px;margin-top:4px;max-width:100%;box-sizing:border-box}
.cf-s input[type=text],.cf-s select{width:280px}.cf-s input[type=number]{width:120px}
.cf-t{width:100%;border-collapse:separate;border-spacing:0 3px}.cf-t td,.cf-t th{text-align:left;vertical-align:top;
padding:5px 8px}.cf-t td{background:var(--drk);overflow-wrap:anywhere}.cf-t th{color:#a0a0a0;font-weight:400}
.cf-ok{color:#4caf50}.cf-aviso{color:#ffd166}.cf-erro{color:#ff6b6b}.cf-s a{color:#4ec9b0}
.cf-b{background:transparent;color:#4ec9b0;border:1px solid #4ec9b0;border-radius:4px;padding:4px 12px;
cursor:pointer;font-size:12px}.cf-b.risco{color:#ffd166;border-color:#ffd166}.cf-l{display:inline}
@media (max-width:760px){.cf-o{grid-template-columns:1fr}}
"""

# Explanation of each option: reason, what it affects, what changes, standards.
EXPLICACOES = {
    "timestamp.enabled": (
        "Prova, por uma autoridade de fora, que a captura ja existia naquele instante.",
        "Um pedido de rede por captura nova, em fila propria: a gravacao da captura nunca espera. So o resumo "
        "SHA-256 sai do servidor, nunca o conteudo.",
        "Ligado, vale para as capturas novas; as antigas continuam sem carimbo. Desligado, a hora das capturas "
        "novas depende so do relogio dos hosts e do servidor. Os carimbos ja guardados ficam.",
        "Usa o protocolo da RFC 3161. Ajuda a responder quando a evidencia foi coletada (RFC 3227, secao 4.1)."),
    "timestamp.url": (
        "E o servico que assina a hora. Qualquer TSA que siga a RFC 3161 serve, inclusive uma interna.",
        "O servidor passa a se conectar a este endereco a cada captura nova.",
        "Com https o pedido vai cifrado. Com http ele segue aberto na rede, mas leva so o resumo, e a resposta "
        "continua conferida pela assinatura da TSA.",
        "O valor da prova depende de quem opera a TSA: confira se ela e aceita no seu processo."),
    "timestamp.ca_cert": (
        "E com este certificado que o servidor confere se a resposta foi assinada pela TSA.",
        "Nada na rede. A lista mostra os certificados da pasta do servidor; confira a impressao digital com a "
        "publicada pela TSA antes de copiar o arquivo para la.",
        "Sem ele, o carimbo e guardado, mas aparece como assinatura nao conferida. Com o certificado de outra TSA, "
        "os carimbos novos aparecem como invalidos.",
        "Sem conferir a assinatura, o carimbo ajuda menos como prova."),
    "timestamp.timeout": (
        "Limita a espera por uma TSA lenta.",
        "So a fila do carimbo.",
        "Um tempo curto demais deixa capturas sem carimbo, com o erro registrado; um longo atrasa a fila.",
        ""),
    "retention.mode": (
        "Decide se alguma captura pode sair sozinha do servidor.",
        "O espaco em disco: no modo forense ele cresce sem limite.",
        "Forense: nada e apagado, nem pela limpeza manual. Seguranca: valem os limites abaixo, nos tipos com a "
        "limpeza automatica ligada.",
        "O modo forense ajuda na preservacao da evidencia (ISO/IEC 27037). O modo seguranca ajuda a nao guardar "
        "dados pessoais alem do necessario (LGPD, arts. 15 e 16)."),
    "retention.limits": (
        "Equilibra o historico disponivel e o disco do servidor. 0 desliga o limite.",
        "O disco e o tempo de historico que as telas alcancam.",
        "O conteudo que sai nao volta, nem desfazendo a alteracao: ficam o resumo, a assinatura e o carimbo, que "
        "mantem a cadeia de custodia conferivel. Por isso um limite menor so comeca a valer 24 horas depois.",
        "Um prazo menor que o exigido na sua organizacao ou por ordem judicial faz perder evidencia; confira antes "
        "de reduzir (RFC 3227; ISO/IEC 27037; LGPD, arts. 15 e 16)."),
    "exports.repeat_window": (
        "Evita mandar de novo, a cada captura, o mesmo achado do mesmo host.",
        "O volume que chega a cada destino.",
        "Menor: mais repeticoes no SIEM. Maior: um achado que continua aberto demora mais a ser lembrado.",
        ""),
    "exports.max_age_hours": (
        "Limita quanto tempo um achado espera por um destino fora do ar.",
        "O tamanho da fila no banco.",
        "O que passa deste tempo sem entrega e descartado para aquele destino e contado; a captura continua aqui.",
        ""),
    "alerts.enabled": (
        "Avisa sem que alguem precise abrir o painel.",
        "Uma mensagem por captura com achado novo, em fila propria.",
        "O aviso leva o host, o titulo e a severidade a um servico de fora; nunca o conteudo da captura.",
        "Ajuda no tempo de resposta a incidentes; nao substitui o registro no servidor."),
    "alerts.min_severity": (
        "Separa o que interrompe alguem do que pode esperar.",
        "A quantidade de mensagens.",
        "Mais baixa: mais avisos, e o risco de ninguem mais ler. Mais alta: um achado medio so aparece no painel.",
        ""),
    "alerts.repeat_window": (
        "O mesmo achado nao gera um aviso por captura.",
        "A quantidade de mensagens.",
        "Maior: menos repeticao, e um achado sem tratamento demora mais a ser lembrado.",
        ""),
    "alerts.max_per_round": (
        "Uma captura com muitos achados vira uma mensagem curta.",
        "O tamanho da mensagem.",
        "Os que ficam de fora sao contados na propria mensagem; todos estao no relatorio.",
        ""),
    "alerts.quiet": (
        "Entrega sem som, para quem recebe fora do expediente.",
        "So o Telegram.",
        "A mensagem chega igual, sem tocar o aparelho.",
        ""),
    "destination.address": (
        "E para onde os achados vao.",
        "O servidor passa a se conectar a este endereco com os achados a partir da severidade escolhida.",
        "Os achados levam nomes de hosts, processos e arquivos: quem opera o destino passa a ve-los. Pela tela so "
        "entra https, e nunca esta propria maquina.",
        "Confira se o destino pode receber esses dados (LGPD, quando houver dado pessoal)."),
    "destination.secret_file": (
        "O segredo nunca e digitado nem mostrado aqui: a tela so aponta para um arquivo que ja esta no servidor.",
        "O arquivo e lido a cada envio; trocar o conteudo nao pede reinicio.",
        "So aparecem arquivos com nome export-... na pasta do servidor. Um arquivo ja usado com um endereco nao e "
        "enviado a outro.",
        ""),
    "destination.min_severity": (
        "Cada destino recebe so o que interessa a ele.",
        "O volume enviado.",
        "O que fica abaixo nao e enviado, mas continua no servidor.",
        ""),
}
ROTULOS = {
    "timestamp.enabled": "Pedir o carimbo de cada captura nova", "timestamp.url": "Endereco da TSA",
    "timestamp.ca_cert": "Certificado da CA da TSA", "timestamp.timeout": "Espera por pedido, em segundos",
    "retention.mode": "Modo", "retention.limits": "Limites de cada tipo de captura",
    "exports.repeat_window": "Nao repetir o mesmo achado por, em segundos",
    "exports.max_age_hours": "Descartar o que nao foi entregue em, em horas",
    "alerts.enabled": "Enviar alertas", "alerts.min_severity": "A partir da severidade",
    "alerts.repeat_window": "Nao repetir o mesmo achado por, em segundos",
    "alerts.max_per_round": "Achados citados por mensagem", "alerts.quiet": "Entregar sem som",
}
ROTULOS_DO_DESTINO = {
    "url": "Endereco (https)", "secret_file": "Arquivo do segredo", "ca_file": "Certificado da CA do destino",
    "index": "Indice", "sourcetype": "Sourcetype", "secret_header": "Cabecalho que leva o segredo",
    "host": "Servidor", "port": "Porta", "security": "Protecao (TLS)", "username": "Usuario do e-mail",
    "from": "Remetente", "to": "Destinatarios", "protocol": "Protocolo", "format": "Formato",
    "facility": "Facility", "title": "Titulo da colecao", "keep_days": "Dias guardados na colecao"}
ESCOLHAS = {"security": ("starttls", "tls"), "protocol": ("tls", "tcp", "udp"), "format": ("leef", "cef")}

# What the screen does not change: (title, keys, why, how, [(manual, section)]).
SO_NO_SERVIDOR = (
    ("Login, segundo fator e OIDC", ("network.auth",),
     "Quem controlasse uma sessao do painel poderia trocar quem entra nele.",
     "Edite network.auth no arquivo do servidor e reinicie o servico. Usuarios e senhas ficam na tela Conta.",
     (("instalacao", "4.2"), ("referencia", "4.1"))),
    ("Banco de dados", ("storage",),
     "Trocar o banco com o servidor no ar deixaria capturas divididas entre dois bancos.",
     "Pare o servico, copie os dados com a ferramenta de copia, edite storage e inicie de novo.",
     (("referencia", "2.3"), ("instalacao", "8.2"))),
    ("Porta, endereco e certificado TLS", ("network.bind_address", "network.bind_port", "server.ssl_cert",
                                           "server.ssl_key"),
     "Um erro aqui derruba o proprio painel e corta os agentes, que confiam neste certificado.",
     "Edite network e server no arquivo, confira o certificado e reinicie o servico.",
     (("instalacao", "4.1"), ("referencia", "4.2"))),
    ("Credencial e certificado dos agentes", ("server.auth_token_file", "server.agent_auth_mode",
                                              "server.agent_port", "server.allowed_agents"),
     "E o que decide quem pode entregar evidencia ao servidor.",
     "Edite server no arquivo e reinicie. A troca do token tem um periodo em que o antigo ainda vale.",
     (("instalacao", "4.3"), ("referencia", "4.2"))),
    ("Chaves e pastas do servidor", ("security.public_key_path", "security.private_key_path"),
     "Elas decidem quem abre as capturas. Uma pasta errada faria o servidor ler ou gravar onde nao deve.",
     "Edite security no arquivo, com a copia de seguranca feita, e reinicie o servico.",
     (("referencia", "2.2"), ("instalacao", "8.2"))),
    ("Telegram, webhook simples e saida CEF antiga", ("notify.telegram_token_file", "notify.webhook_url",
                                                      "siem.enabled"),
     "O endereco do webhook simples e o token do Telegram sao a propria credencial.",
     "Edite notify e siem no arquivo e reinicie. Para uma saida nova, prefira um destino de exportacao desta tela.",
     (("referencia", "4.3"),)),
    ("Conferencia do certificado dos destinos", ("custody.tsa.verify_tls", "notify.verify_tls"),
     "Desligar a conferencia permite que alguem no meio da rede se passe pelo destino.",
     "So no arquivo do servidor, e so para laboratorio.",
     (("instalacao", "5.2"),)),
)
_MANUAIS = {
    "instalacao": (("pt-BR/manual-instalacao-configuracao.md", "Manual de instalacao e configuracao"),
                   ("en/installation-configuration-guide.md", "Manual de instalacao e configuracao")),
    "referencia": (("pt-BR/referencia-configuracao-e-cli.md", "Referencia de configuracao e CLI"),
                   ("en/configuration-and-cli-reference.md", "Referencia de configuracao e CLI"))}
_ANCORAS = {
    ("instalacao", "4.1"): ("41-certificado-tls-do-servidor", "41-server-tls-certificate"),
    ("instalacao", "4.2"): ("42-login-obrigatorio-rbac-totp-e-oidc", "42-mandatory-login-rbac-totp-and-oidc"),
    ("instalacao", "4.3"): ("43-autenticacao-mutua-de-agentes-mtls", "43-mutual-agent-authentication-mtls"),
    ("instalacao", "5.2"): ("52-carimbo-de-tempo-externo-rfc-3161-srccorecarimbotempopy",
                            "52-external-rfc-3161-timestamping-srccorecarimbotempopy"),
    ("instalacao", "8.2"): ("82-backup-e-restauracao-srccorebackuppy", "82-backup-and-restore-srccorebackuppy"),
    ("referencia", "2.2"): ("22-bloco-security", "22-section-security"),
    ("referencia", "2.3"): ("23-bloco-storage", "23-section-storage"),
    ("referencia", "4.1"): ("41-bloco-network-painel-https-rbac-totp-e-oidc",
                            "41-section-network-https-dashboard-rbac-totp-and-oidc"),
    ("referencia", "4.2"): ("42-bloco-server-tls-controle-de-agentes-rotacao-de-token-e-mtls",
                            "42-section-server-tls-agent-allowlist-token-rotation-and-mtls"),
    ("referencia", "4.3"): ("43-blocos-custodytsa-retention-vulnerabilitypriority-e-siem",
                            "43-sections-custodytsa-retention-vulnerabilitypriority-and-siem")}
RESULTADOS = {"aplicada": ("ok", "Alteracao aplicada, sem reiniciar o servidor."),
              "agendada": ("aviso", "Alteracao guardada. Ela so comeca a valer no horario mostrado na secao."),
              "cancelada": ("ok", "Alteracao cancelada antes de valer."),
              "tarde": ("erro", "Esta alteracao ja estava valendo ou ja tinha sido cancelada.")}
RECUSAS = {"credencial": "Senha errada: nada foi alterado.", "segundo_fator": "Codigo errado: nada foi alterado.",
           "travado": "Conta travada por tentativas demais: nada foi alterado."}


def _esc(valor):
    return html.escape("" if valor is None else str(valor), quote=True)


def _hora(instante):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(instante)))


def _valor(v):
    """Value on the screen, in words."""
    if v is None or v == "":
        return t("vazio")
    if isinstance(v, bool):
        return t("sim") if v else t("nao")
    if v == cp.OMITIDO:
        return t("(oculto)")
    return ", ".join(str(x) for x in v) if isinstance(v, (list, tuple)) else str(v)


def _ajuda(chave):
    partes = zip(("Por que:", "Afeta:", "O que muda:", "Normas e prova:"), EXPLICACOES[chave])
    return "<dl>%s</dl>" % "".join("<dt>%s</dt><dd>%s</dd>" % (_esc(t(r)), _esc(t(x))) for r, x in partes if x)


def _opcao(chave, controle, rotulo=None):
    return "<div class='cf-o'><div><label>%s<br>%s</label></div><div>%s</div></div>" % (
        _esc(t(rotulo or ROTULOS[chave])), controle, _ajuda(chave))


def _numero(nome, valor, minimo, maximo):
    return "<input type='number' name='%s' value='%s' min='%d' max='%d' required>" % (
        _esc(nome), _esc(valor), minimo, maximo)


def _lista(nome, opcoes, atual_):
    """opcoes: [(value, label)]."""
    return "<select name='%s'>%s</select>" % (_esc(nome), "".join(
        "<option value='%s'%s>%s</option>" % (_esc(v), " selected" if str(v) == str(atual_ or "") else "", _esc(r))
        for v, r in opcoes))


def _marca(nome, valor):
    return "<input type='checkbox' name='%s' value='1'%s>" % (_esc(nome), " checked" if valor else "")


def _arquivos(nome, lista, atual_):
    """Files by name; one in use that is not in the list stays as an option."""
    lista = list(lista) + ([atual_] if atual_ and atual_ not in lista else [])
    pastas = os.path.commonpath([os.path.dirname(c) for c in lista]) if lista else ""
    return _lista(nome, [("", t("nenhum"))] + [(c, os.path.relpath(c, pastas)) for c in lista], atual_)


def _severidades(atual_):
    return _lista("min_severity", [(s, t(s)) for s in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True)],
                  atual_)


def _formulario(secao, op, corpo, base, extra=(), botao="Conferir"):
    ocultos = [("secao", secao), ("op", op), ("base", base), ("acao", "conferir")] + list(extra)
    return "<form method='post' action='%s'>%s%s<div style='margin-top:10px'><button class='cf-b'>%s</button></div></form>" % (
        ROTA, "".join("<input type='hidden' name='%s' value='%s'>" % (_esc(k), _esc(v)) for k, v in ocultos), corpo,
        _esc(t(botao)))


def _botao(secao, op, base, rotulo, extra=(), risco=False):
    ocultos = [("secao", secao), ("op", op), ("base", base), ("acao", "conferir")] + list(extra)
    return "<form class='cf-l' method='post' action='%s'>%s<button class='cf-b%s'>%s</button></form>" % (
        ROTA, "".join("<input type='hidden' name='%s' value='%s'>" % (_esc(k), _esc(v)) for k, v in ocultos),
        " risco" if risco else "", _esc(t(rotulo)))


# ------------------------------------------------------------------------------
# SECTIONS
# ------------------------------------------------------------------------------
def _carimbo(painel, v, base):
    corpo = (_opcao("timestamp.enabled", _marca("enabled", v["enabled"]))
             + _opcao("timestamp.url", "<input type='text' name='url' value='%s' maxlength='500'>" % _esc(v["url"]))
             + _opcao("timestamp.ca_cert", _arquivos("ca_cert", cp.certificados(painel.arquivo), v["ca_cert"]))
             + _opcao("timestamp.timeout", _numero("timeout", v["timeout"], 1, 60)))
    return _formulario(cp.CARIMBO, "editar", corpo, base)


def _retencao(_painel, v, base):
    modos = _lista("mode", (("security", t("Seguranca (apaga pelos limites)")),
                            ("forensic", t("Forense (nao apaga nada)"))), v["mode"])
    cabeca = "".join("<th>%s</th>" % _esc(t(c)) for c in (
        "Tipo", "Idade maxima, em dias", "Espaco maximo, em MB", "Maximo por agente"))
    linhas = ""
    for tipo in ("full", "escalation", "chaos", "idle"):
        linhas += "<tr><td>%s</td>%s</tr>" % (_esc(t(TIPOS[tipo])), "".join(
            "<td>%s</td>" % (_numero("%s.%s" % (tipo, c), v["by_type"][tipo][c], 0, 100000000)
                             if c in v["by_type"][tipo] else "-") for c in cp.LIMITES_POR_TIPO))
    corpo = (_opcao("retention.mode", modos)
             + "<div class='cf-o' style='grid-template-columns:1fr'><div><b>%s</b><table class='cf-t'><tr>%s</tr>%s"
               "</table></div><div>%s</div></div>" % (_esc(t(ROTULOS["retention.limits"])), cabeca, linhas,
                                                      _ajuda("retention.limits"))
             + "<p class='cf-f'>%s <a href='/retencao'>%s</a></p>" % (
                 _esc(t("A limpeza automatica de cada tipo se liga e desliga na tela")), _esc(t("Retencao"))))
    return _formulario(cp.RETENCAO, "editar", corpo, base)


def _alertas(painel, v, base):
    do_arquivo = cp.secao(painel.arquivo, cp.ALERTAS)
    tem = any(do_arquivo.get(k) for k in ("telegram_token_file", "telegram_token", "webhook_url"))
    corpo = ("" if tem else "<p class='cf-aviso'>%s</p>" % _esc(t(
        "Nenhum Telegram nem webhook esta configurado no arquivo do servidor: ligar aqui ainda nao entrega nada."))) + (
        _opcao("alerts.enabled", _marca("enabled", v["enabled"]))
        + _opcao("alerts.min_severity", _severidades(v["min_severity"]))
        + _opcao("alerts.repeat_window", _numero("repeat_window", v["repeat_window"], 60, 2592000))
        + _opcao("alerts.max_per_round", _numero("max_per_round", v["max_per_round"], 1, 100))
        + _opcao("alerts.quiet", _marca("quiet", v["quiet"])))
    return _formulario(cp.ALERTAS, "editar", corpo, base)


def _saidas(_painel, v, base):
    linhas = ""
    for d in v["destinations"]:
        nome = str(d.get("name") or "")
        editar = ""
        if d.get("type") in cp.CAMPOS_DO_DESTINO:
            editar = "<a href='%s?%s#%s'>%s</a> " % (
                ROTA, _esc(urlparse.urlencode({"destino": nome})), cp.SAIDAS, _esc(t("Editar")))
        linhas += "<tr><td><b>%s</b></td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s%s</td></tr>" % (
            _esc(nome), _esc(NOMES.get(d.get("type"), d.get("type"))), _esc(cp.endereco_do_destino(d) or "-"),
            _esc(t(str(d.get("min_severity") or "High"))), editar,
            _botao(cp.SAIDAS, "remover", base, "Remover", [("destino", nome)], risco=True))
    tabela = ("<table class='cf-t'><tr>%s</tr>%s</table>" % ("".join("<th>%s</th>" % _esc(t(c)) for c in (
        "Destino", "Tipo", "Endereco", "A partir de", "Acoes")), linhas) if linhas else
        "<p class='cf-f'>%s</p>" % _esc(t("Nenhum destino configurado.")))
    novos = " ".join("<a class='btn' href='%s?novo=%s#%s'>%s</a>" % (ROTA, k, cp.SAIDAS, _esc(NOMES[k]))
                     for k in cp.CAMPOS_DO_DESTINO)
    gerais = (_opcao("exports.repeat_window", _numero("repeat_window", int(v["repeat_window"]), 60, 2592000))
              + _opcao("exports.max_age_hours", _numero("max_age_hours", int(v["max_age_hours"]), 1, 720)))
    return ("%s<p><span class='cf-f'>%s</span> %s</p><p class='cf-f'>%s <a href='/exportacao'>%s</a></p>%s"
            % (tabela, _esc(t("Novo destino:")), novos, _esc(t("O estado de cada entrega aparece na tela")),
               _esc(t("Exportacao")), _formulario(cp.SAIDAS, "editar", gerais, base)))


def _destino(painel, d, tipo, base):
    """Form of one destination: d {} for a new one."""
    def texto(campo, padrao=""):
        valor = d.get(campo, padrao)
        valor = ", ".join(str(x) for x in valor) if isinstance(valor, list) else valor
        return "<input type='text' name='%s' value='%s' maxlength='500'>" % (campo, _esc(valor))
    nome = d.get("name") or ""
    corpo = "<h3>%s: %s</h3>" % (_esc(NOMES[tipo]), _esc(nome or t("novo destino")))
    if not nome:
        corpo += "<div class='cf-o'><div><label>%s<br>%s</label></div><div class='cf-f'>%s</div></div>" % (
            _esc(t("Nome")), texto("name"), _esc(t("De 1 a 64 letras, numeros, ponto, hifen ou sublinhado. "
                                                   "O nome guarda o lugar do destino na fila.")))
    corpo += _opcao("destination.min_severity", _severidades(d.get("min_severity") or "High"), "A partir da severidade")
    simples = ""
    for campo in cp.CAMPOS_DO_DESTINO[tipo]:
        if campo in ESCOLHAS:
            controle = _lista(campo, [(v, v) for v in ESCOLHAS[campo]], d.get(campo) or (
                "tcp" if campo == "protocol" and nome else ESCOLHAS[campo][0]))
        elif campo == "ca_file":
            controle = _arquivos(campo, cp.certificados(painel.arquivo), d.get(campo))
        elif campo == "secret_file":
            controle = _arquivos(campo, cp.segredos(painel.arquivo), d.get(campo))
        else:
            controle = texto(campo)
        if campo in ("url", "host"):
            corpo += _opcao("destination.address", controle, ROTULOS_DO_DESTINO[campo])
        elif campo == "secret_file":
            corpo += _opcao("destination.secret_file", controle, ROTULOS_DO_DESTINO[campo])
        else:
            simples += "<label style='display:inline-block;margin:0 20px 10px 0'>%s<br>%s</label>" % (
                _esc(t(ROTULOS_DO_DESTINO[campo])), controle)
    if simples:
        corpo += "<div class='cf-o' style='grid-template-columns:1fr'><div>%s<p class='cf-f'>%s</p></div></div>" % (
            simples, _esc(t("Campo vazio usa o padrao do produto. Sem certificado escolhido, valem as CAs do "
                            "sistema. No syslog, prefira tls: tcp e udp seguem abertos na rede, e o udp nao "
                            "confirma a entrega.") if tipo == "syslog" else
                          t("Campo vazio usa o padrao do produto. Sem certificado escolhido, valem as CAs do sistema.")))
    return (_formulario(cp.SAIDAS, "destino", corpo, base, [("destino", nome), ("type", tipo)])
            + "<p><a href='%s#%s'>%s</a></p>" % (ROTA, cp.SAIDAS, _esc(t("Voltar sem alterar"))))


def _origem(painel, nome, vigente, pendente):
    linha = _esc(t("Valendo pelo arquivo do servidor."))
    if vigente and vigente["value"]:
        linha = "<span class='cf-aviso'>%s</span> %s" % (
            _esc(t("Valendo pela tela")),
            _esc(t("desde %s, por %s.") % (_hora(vigente["created_at"]), vigente["created_by"])))
    saida = "<p class='cf-f'>%s</p>" % linha
    if vigente and vigente["value"]:
        saida += "<p>%s</p>" % _botao(nome, "arquivo", painel.base(nome), "Voltar ao arquivo do servidor")
    if pendente:
        saida += ("<p class='cf-aviso'>%s</p><form method='post' action='%s'>"
                  "<input type='hidden' name='acao' value='cancelar'><input type='hidden' name='id' value='%d'>"
                  "<button class='cf-b risco'>%s</button></form>"
                  % (_esc(t("Uma alteracao de %s espera ate %s para valer.") % (
                      pendente["created_by"], _hora(pendente["effective_at"]))), ROTA, pendente["id"],
                     _esc(t("Cancelar a alteracao que espera"))))
    return saida


def _ler(config, chave):
    valor = config
    for parte in chave.split("."):
        valor = valor.get(parte) if isinstance(valor, dict) else None
    return cp.mascarar(chave.rpartition(".")[2], valor)


def _so_no_servidor(controller):
    ingles = atual() == "en"
    linhas = ""
    for titulo, chaves, motivo, como, manuais in SO_NO_SERVIDOR:
        valores = ""
        for c in chaves:
            v = _ler(controller.config, c)
            v = t("configurado") if isinstance(v, dict) and v else _valor(v if not isinstance(v, dict) else None)
            valores += "<div><code>%s</code>: %s</div>" % (_esc(c), _esc(v))
        links = "<br>".join("<a href='%s%s#%s' target='_blank' rel='noopener noreferrer'>%s, %s</a>" % (
            SITE, _MANUAIS[m][ingles][0], _ANCORAS[(m, s)][ingles], _esc(t(_MANUAIS[m][ingles][1])), s)
            for m, s in manuais)
        linhas += "<tr><td><b>%s</b>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            _esc(t(titulo)), valores, _esc(t(motivo)), _esc(t(como)), links)
    return "<table class='cf-t'><tr>%s</tr>%s</table>" % ("".join("<th>%s</th>" % _esc(t(c)) for c in (
        "Opcao", "Por que nao muda por aqui", "Como mudar no servidor", "Manual")), linhas)


def _historico(painel, agora):
    linhas = ""
    for r in painel.linhas(30):
        estado = (t("cancelada") if r["cancelled_at"] else t("espera ate %s") % _hora(r["effective_at"])
                  if r["effective_at"] > agora else "")
        voltar = (_botao(r["section"], "restaurar", painel.base(r["section"]), "Voltar a esta", [("id", r["id"])])
                  if painel.ligada and not r["cancelled_at"] and r["effective_at"] <= agora else "")
        linhas += "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            _esc(_hora(r["created_at"])), _esc(r["created_by"]), _esc(t(TITULOS.get(r["section"], r["section"]))),
            _esc(t(r["action"])), _esc(estado), voltar)
    if not linhas:
        return "<p class='cf-f'>%s</p>" % _esc(t("Nenhuma alteracao feita por esta tela."))
    return "<table class='cf-t'><tr>%s</tr>%s</table><p class='cf-f'>%s <a href='/admin/acessos'>%s</a></p>" % (
        "".join("<th>%s</th>" % _esc(t(c)) for c in ("Quando", "Quem", "Secao", "Acao", "Estado", "")), linhas,
        _esc(t("O valor anterior e o novo de cada opcao estao no")), _esc(t("Registro de acessos")))


def corpo(controller, consulta, agora=None):
    """Body of the screen."""
    agora = time.time() if agora is None else agora
    painel = controller.config_painel
    saida = "<style>%s</style>" % CSS
    tom, texto = RESULTADOS.get((consulta.get("feito") or [""])[0], ("", ""))
    if texto:
        saida += "<p class='cf-%s'>%s</p>" % (tom, _esc(t(texto)))
    if painel.falha:
        saida += "<p class='cf-erro'>%s <code>%s</code></p>" % (
            _esc(t("Uma alteracao guardada nao subiu neste servidor e os valores anteriores continuam:")),
            _esc(painel.falha))
    saida += ("<p class='cf-f'>%s</p><p><a class='btn' href='%s'>%s</a> <span class='cf-f'>%s</span></p>"
              % (_esc(t("Cada alteracao e conferida antes, pede a sua senha de novo, fica no registro de acessos e pode "
                        "ser desfeita. O arquivo do servidor nunca e alterado: o que muda aqui fica no banco e vale "
                        "por cima dele.")), ROTA_DA_COPIA, _esc(t("Baixar copia sanitizada")),
                 _esc(t("A configuracao em vigor, em YAML, sem credenciais nem caminhos."))))
    if painel.ligada:
        vigentes, pendentes, config = painel.vigentes(agora), painel.pendentes(agora), painel.efetiva(agora)
        novo, editar = (consulta.get("novo") or [""])[0], (consulta.get("destino") or [""])[0]
        for nome, desenho in ((cp.CARIMBO, _carimbo), (cp.RETENCAO, _retencao), (cp.SAIDAS, _saidas),
                              (cp.ALERTAS, _alertas)):
            v, base = cp.valores(config, nome), painel.base(nome)
            miolo = desenho(painel, v, base)
            if nome == cp.SAIDAS:
                d = next((x for x in v["destinations"] if editar and x.get("name") == editar), None)
                if d and d.get("type") in cp.CAMPOS_DO_DESTINO:
                    miolo = _destino(painel, d, d["type"], base)
                elif novo in cp.CAMPOS_DO_DESTINO:
                    miolo = _destino(painel, {}, novo, base)
            saida += "<div class='cf-s' id='%s'><h3>%s</h3>%s%s</div>" % (
                nome, _esc(t(TITULOS[nome])), _origem(painel, nome, vigentes.get(nome), pendentes.get(nome)), miolo)
    else:
        saida += "<p class='cf-aviso'>%s</p>" % _esc(t(
            "A alteracao pela tela esta desligada no arquivo do servidor (settings_screen.enabled). O que tinha sido "
            "mudado por aqui esta ignorado, e vale so o arquivo."))
    return saida + (
        "<div class='cf-s'><h3>%s</h3>%s</div><div class='cf-s'><h3>%s</h3>%s</div>"
        % (_esc(t("O que so muda no servidor")), _so_no_servidor(controller), _esc(t("Alteracoes feitas por esta tela")),
           _historico(painel, agora)))


# ------------------------------------------------------------------------------
# CHECK AND CONFIRMATION
# ------------------------------------------------------------------------------
def _avisos(controller, nome, valor, config, vale, agora):
    """What the person has to know before confirming."""
    painel, saida = controller.config_painel, []
    if nome == cp.RETENCAO:
        from src.core.retention import RetentionPolicy
        antes = RetentionPolicy(controller.db.db_path, controller.config).previsao()
        depois = RetentionPolicy(controller.db.db_path, config).previsao()
        for tipo in TIPOS:
            if depois[tipo] > antes[tipo]:
                saida.append(t("%s: %d captura(s) perderiam o conteudo na primeira limpeza, contra %d hoje.") % (
                    t(TIPOS[tipo]), depois[tipo], antes[tipo]))
        if vale > agora:
            saida.append(t("Como o prazo ou o limite diminui, a alteracao so comeca a valer em %s. Ate la ela pode ser "
                           "cancelada; depois, o conteudo apagado nao volta.") % _hora(vale))
    if nome == cp.CARIMBO:
        v = cp.valores(config, nome)
        if v["enabled"] and not v["ca_cert"]:
            saida.append(t("Sem o certificado da CA, a assinatura da TSA nao sera conferida."))
        if v["enabled"] and v["url"].startswith("http://"):
            saida.append(t("O pedido a TSA vai sem TLS. Ele leva so o resumo da captura."))
    if nome == cp.SAIDAS and valor:
        for d in valor.get("destinations") or []:
            if d.get("type") == "syslog" and str(d.get("protocol") or "tcp") != "tls":
                saida.append(t("%s: os achados seguem sem cifra pela rede.") % d.get("name"))
    if valor is None and painel.arquivo.get("custody") is None and nome == cp.CARIMBO:
        saida.append(t("O arquivo do servidor nao tem esta secao: vale o padrao da ferramenta."))
    return saida


def _pagina_da_conferencia(controller, campos, nome, valor, principal, erro=""):
    painel, agora = controller.config_painel, time.time()
    dif = painel.diferencas(nome, valor)
    voltar = "<p><a href='%s#%s'>%s</a></p>" % (ROTA, nome, _esc(t("Voltar sem alterar")))
    if not dif:
        return "<style>%s</style><div class='cf-s'><p>%s</p>%s</div>" % (
            CSS, _esc(t("Nada mudaria: os valores sao os mesmos que ja estao valendo.")), voltar)
    linhas = "".join("<tr><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
        _esc(c), _esc(_valor(a)), _esc(_valor(d))) for c, a, d in dif)
    avisos = "".join("<p class='cf-aviso'>%s</p>" % _esc(a) for a in _avisos(
        controller, nome, valor, painel.com(nome, valor), painel.vale_desde(nome, valor, agora), agora))
    ocultos = "".join("<input type='hidden' name='%s' value='%s'>" % (_esc(k), _esc(v)) for k, v in sorted(campos.items())
                      if k not in ("acao", "senha", "codigo"))
    if principal.get("origem") != ORIGEM_LOCAL:
        confirmar = "<p class='cf-aviso'>%s</p>" % _esc(t(
            "Esta conta entra pelo provedor de identidade e nao tem senha aqui para confirmar. Entre com um "
            "administrador local para aplicar."))
    else:
        confirmar = (
            "<form method='post' action='%s' autocomplete='off'>%s<input type='hidden' name='acao' value='aplicar'>"
            "<p><label>%s<br><input type='password' name='senha' required autocomplete='current-password'></label></p>%s"
            "<button class='cf-b risco'>%s</button></form>"
            % (ROTA, ocultos, _esc(t("Sua senha")),
               "<p><label>%s<br><input type='text' name='codigo' inputmode='numeric' maxlength='8' required "
               "autocomplete='one-time-code'></label></p>" % _esc(t("Codigo do segundo fator"))
               if principal.get("totp_ligado") else "", _esc(t("Aplicar"))))
    return ("<style>%s</style><div class='cf-s'><h3>%s</h3><p class='cf-f'>%s</p>%s<table class='cf-t'><tr><th>%s</th>"
            "<th>%s</th><th>%s</th></tr>%s</table>%s%s%s</div>"
            % (CSS, _esc(t(TITULOS[nome])), _esc(t("Conferido. Nada foi alterado ainda.")),
               "<p class='cf-erro'>%s</p>" % _esc(t(erro)) if erro else "", _esc(t("Opcao")), _esc(t("Hoje")),
               _esc(t("Depois")), linhas, avisos, confirmar, voltar))


def _responder(h, corpo_, status=200):
    h._set_headers(status=status)
    h.wfile.write(h._pagina(t("Configuracoes"), corpo_, voltar=ROTA).encode("utf-8"))


def _recusar(h, mensagem, nome=""):
    _responder(h, "<style>%s</style><div class='cf-s'><p class='cf-erro'>%s</p><p>%s</p><p><a href='%s#%s'>%s</a></p></div>"
               % (CSS, _esc(t(str(mensagem))), _esc(t("Nada foi alterado.")), ROTA, _esc(nome), _esc(t("Voltar"))), 400)


ACOES = {"editar": "Alteracao", "destino": "Destino alterado", "remover": "Destino removido",
         "restaurar": "Volta a uma alteracao anterior", "arquivo": "Volta ao arquivo do servidor"}


def receber(h, controller, principal):
    """POST /configuracoes: check, apply and cancel."""
    from src.controllers.painel_acesso import _endereco, _navegador, _redireciona, ler_formulario
    campos, painel = ler_formulario(h), getattr(controller, "config_painel", None)
    if not campos or painel is None:
        _recusar(h, "Formulario invalido.")
        return
    senha, codigo, acao = campos.pop("senha", ""), campos.pop("codigo", ""), campos.pop("acao", "")
    op, nome = campos.get("op") or "", campos.get("secao") or ""

    def registrar(o_que, resultado, detalhe=""):
        controller.acessos.registrar(principal["nome"], _endereco(h), ROTA, o_que, None, None, tipo="administracao",
                                     resultado=resultado, navegador=_navegador(h), detalhe=detalhe,
                                     perfil=principal["perfil"])
    if acao == "cancelar":
        # Only a change that still waits: cancelling it keeps evidence, so no password is asked.
        numero = campos.get("id") or ""
        espera = next((p for p in painel.pendentes().values() if str(p["id"]) == numero), None)
        feito = bool(espera) and painel.cancelar(espera["id"])
        registrar("configuracao: alteracao em espera cancelada", "ok" if feito else "sem efeito", numero[:20])
        _redireciona(h, "%s?feito=%s" % (ROTA, "cancelada" if feito else "tarde"))
        return
    try:
        valor = painel.propor(op, nome, campos)
        dif = painel.diferencas(nome, valor)
    except cp.ErroDeConfig as exc:
        registrar("configuracao recusada na conferencia", "recusado", "%s: %s" % (nome[:20], exc))
        _recusar(h, exc, nome if nome in cp.SECOES else "")
        return
    if acao != "aplicar" or not dif:
        _responder(h, _pagina_da_conferencia(controller, campos, nome, valor, principal))
        return
    if principal.get("origem") != ORIGEM_LOCAL:
        _responder(h, _pagina_da_conferencia(controller, campos, nome, valor, principal), 403)
        return
    confirmado, motivo = controller.autenticacao.entrar(
        principal["nome"], senha, codigo, endereco=_endereco(h), navegador=_navegador(h), confirmar=CONFIRMACAO)
    if not confirmado or confirmado["id"] != principal["id"]:
        _responder(h, _pagina_da_conferencia(controller, campos, nome, valor, principal,
                                             RECUSAS.get(motivo, RECUSAS["credencial"])), 403)
        return
    try:
        base = int(campos.get("base") or 0)
    except ValueError:
        base = -1
    try:
        vale = painel.aplicar(controller, nome, valor, ACOES[op], principal["nome"], base)
    except cp.ErroDeConfig as exc:
        registrar("configuracao nao aplicada", "erro", "%s: %s" % (nome, exc))
        _recusar(h, exc, nome)
        return
    for chave, antes, depois in dif:
        registrar("configuracao alterada", "ok", "%s: %s -> %s%s" % (
            chave, _registro(antes), _registro(depois),
            "" if vale <= time.time() else " (a partir de %s)" % _hora(vale)))
    _redireciona(h, "%s?feito=%s#%s" % (ROTA, "aplicada" if vale <= time.time() else "agendada", nome))


def _registro(valor):
    """Value in the access record, always in the same words, cut so that both sides fit."""
    texto = ", ".join(str(x) for x in valor) if isinstance(valor, (list, tuple)) else str(valor)
    texto = "vazio" if valor in (None, "") else texto
    return texto if len(texto) <= 90 else texto[:87] + "..."


def atender(h, controller):
    """GET /configuracoes and the sanitized copy."""
    painel = getattr(controller, "config_painel", None)
    partes = urlparse.urlparse(h.path)
    if painel is None:
        h._responde_erro(404, "Configuracoes indisponiveis neste servidor.")
        return
    if partes.path == ROTA_DA_COPIA:
        from src.controllers.painel_acesso import _endereco, _navegador
        principal = h.principal
        controller.acessos.registrar(principal["nome"], _endereco(h), ROTA_DA_COPIA, "baixou a configuracao sanitizada",
                                     None, None, tipo="administracao", navegador=_navegador(h),
                                     perfil=principal["perfil"])
        dados = ("# Sys-Inspector: configuration in force, without credentials nor paths. Not a valid server file.\n"
                 + cp.copia_sanitizada(controller.config)).encode("utf-8")
        h.send_response(200)
        h.send_header("Content-Type", "text/yaml; charset=utf-8")
        h.send_header("Content-Disposition", "attachment; filename=sys-inspector-config.yaml")
        h.send_header("Content-Length", str(len(dados)))
        h.end_headers()
        h.wfile.write(dados)
        return
    _responder(h, corpo(controller, urlparse.parse_qs(partes.query)))
