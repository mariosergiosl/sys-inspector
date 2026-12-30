# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/tela_configuracoes.py
# DESCRIPTION: [F-513] Settings screen, for administrators: the settings that may change without
#              entering the server, each one explained in plain text (what it is, what to fill in, where
#              to get it, what is gained or lost); the ones that may not, with the reason and where the manual explains them; the
#              history, and the copy of the configuration without credentials.
#
#              Every change takes two steps: the check, which stores nothing and shows the effect,
#              and the confirmation, which asks for the password (and the second factor) again.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import html
import os
import re
import time
import urllib.parse as urlparse

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID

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
.cf-o label{display:block;color:#ddd}.cf-p{font-size:13px;line-height:1.5;color:#c4c4c4;max-width:900px}
.cf-p p{margin:0 0 7px}.cf-p code{overflow-wrap:anywhere}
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

# Help of the screen: plain paragraphs. {pasta} is the folder of the server certificate and
# `text` becomes <code>. First what opens each section, then each option, then each destination type.
INTRODUCOES = {
    "timestamp": (
        "Uma TSA (autoridade de carimbo do tempo) e um servico, em geral de outra organizacao, que assina a data "
        "e a hora. O servidor manda a ela o resumo SHA-256 do registro de custodia de cada captura nova e guarda "
        "a resposta assinada. Isso prova que a captura ja existia naquele instante, sem depender do relogio dos "
        "hosts nem do servidor. O conteudo da captura nao sai daqui. O protocolo e o da RFC 3161.",
        "O Sys-Inspector pede e confere o carimbo, mas nao traz uma TSA nem da suporte ao servico dela, que e de "
        "terceiros. Para uso continuo, a sua organizacao deve contratar uma TSA ou manter a propria. So para "
        "testar, ha servicos publicos que nao pedem cadastro, como a FreeTSA (`https://freetsa.org/tsr`) e a "
        "DigiCert (`http://timestamp.digicert.com`). Para evidencia que vai a um processo, confirme antes que a "
        "TSA escolhida e aceita ali, porque o valor da prova depende de quem opera o servico.",
        "Para ligar sao necessarias tres coisas: o endereco da TSA, o certificado da autoridade dela copiado para"
        " este servidor e a saida de rede deste servidor ate ela. Vale para todos os hosts, e so para as capturas"
        " novas. Para confirmar que funcionou, espere a proxima captura e abra o menu Custodia, o nome do host e "
        "a coluna do carimbo.",
        "Se a TSA recusar o pedido ou nao responder, a captura fica guardada do mesmo jeito, mas sem o carimbo, e o "
        "pedido nao se repete. Servico publico tem limite de pedidos e nao garante resposta. Se todas as capturas "
        "precisam do carimbo, sem falhas, contrate um servico ou mantenha o seu.",),
    "retention": (
        "Aqui se decide por quanto tempo o conteudo das capturas fica no banco deste servidor. Quando uma captura"
        " sai, o conteudo e apagado e nao volta, nem desfazendo a alteracao. Ficam o resumo, a assinatura e o "
        "carimbo, e por isso a cadeia de custodia continua conferivel.",
        "Os limites so apagam nos tipos com a limpeza automatica ligada, o que se faz na tela Retencao. De "
        "fabrica ela esta ligada so para o sinal de vida dos agentes: mudar os numeros dos outros tipos sem ligar"
        " a limpeza nao apaga nada.",),
    "exports": (
        "O servidor pode mandar os achados novos a outros sistemas, como um SIEM, um coletor de registros ou uma "
        "caixa de e-mail. Cada destino recebe a partir da severidade escolhida para ele e tem o proprio lugar na "
        "fila: se um parar, os outros continuam, e ele recebe o atraso quando voltar.",
        "Se o destino usa token ou senha, grave esse segredo num arquivo deste servidor antes de criar o destino;"
        " o formulario de cada tipo diz o que o arquivo deve ter. Depois escolha o tipo em Novo destino, preencha"
        " e confira. O estado de cada entrega, com o motivo quando o destino recusa, aparece na tela Exportacao.",),
    "alerts": (
        "O alerta e uma mensagem curta para uma pessoa, pelo Telegram ou por um webhook, quando uma captura traz "
        "um achado novo. Ela leva o host, o titulo, a severidade e o link da captura, nunca o conteudo. Para "
        "mandar os achados a um SIEM, use os destinos de exportacao.",
        "Para onde a mensagem vai e definido no arquivo do servidor, porque o token do Telegram e o endereco do "
        "webhook sao a propria credencial: `notify.telegram_token_file` e `notify.telegram_chat_file` para o "
        "Telegram, `notify.webhook_url` para o webhook. Com isso pronto, esta tela liga, desliga e ajusta os "
        "avisos.",),
    "server": (
        "Estas opcoes ficam so no arquivo do servidor, porque um erro nelas derruba o painel ou abre o acesso a "
        "evidencia. Para mudar uma delas, entre no servidor como root, faca uma copia do "
        "`/etc/sys-inspector/config-server.yaml`, edite o arquivo e reinicie com `systemctl restart "
        "sys-inspector-server`. No conteiner, edite o arquivo montado e reinicie o conteiner.",),
}
EXPLICACOES = {
    "timestamp.enabled": (
        "Marcada, cada captura nova faz um pedido a TSA. O pedido corre numa fila propria: se a TSA demorar ou "
        "cair, a captura e gravada do mesmo jeito, e o erro fica registrado. Desmarcar interrompe os pedidos "
        "novos; os carimbos ja guardados continuam valendo.",),
    "timestamp.url": (
        "Copie o endereco completo da documentacao da TSA, por exemplo `https://freetsa.org/tsr`. Com `https` o "
        "pedido vai cifrado. Com `http` ele vai aberto, mas leva so o resumo, e a assinatura da resposta e "
        "conferida do mesmo jeito.",
        "Se houver firewall, libere a saida deste servidor para esse endereco. Como e um pedido por captura, "
        "confira antes o limite de uso do servico. A FreeTSA aceita um pedido por segundo de cada endereco IP.",),
    "timestamp.ca_cert": (
        "Com este certificado o servidor confere se a resposta foi assinada mesmo por essa TSA. Escolha o da "
        "autoridade (CA) da TSA, marcado na lista como autoridade, e nao o da propria TSA. Sem nenhum, o carimbo "
        "e guardado, mas aparece como assinatura nao conferida; com o de outra TSA, aparece como invalido.",
        "Se ele nao esta na lista, copie o arquivo para `{pasta}` neste servidor e abra esta tela de novo. O da "
        "FreeTSA esta em `https://freetsa.org/files/cacert.pem`. O da DigiCert e o DigiCert Trusted Root G4, que "
        "no openSUSE e no SLES ja existe em `/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem`. Antes de usar um "
        "arquivo baixado, compare a impressao digital dele com a publicada pela TSA: `openssl x509 -in cacert.pem"
        " -noout -fingerprint -sha256`.",),
    "timestamp.timeout": (
        "Quanto o servidor espera por cada resposta, de 1 a 60 segundos. Comece com 5 e aumente so se houver "
        "capturas sem carimbo por tempo esgotado. Um valor alto com uma TSA fora do ar atrasa a fila dos "
        "carimbos, nunca a gravacao das capturas.",),
    "retention.mode": (
        "O modo Seguranca apaga pelos limites abaixo. E o indicado para o monitoramento do dia a dia: controla o "
        "disco e ajuda a nao guardar dados pessoais alem do necessario (LGPD, arts. 15 e 16).",
        "O modo Forense nao apaga nada, nem pela limpeza manual. Use quando as capturas sao evidencia e tem de "
        "ser preservadas (ISO/IEC 27037). O banco cresce sem limite, entao acompanhe o espaco em disco.",),
    "retention.limits": (
        "Basta passar de um dos limites para sair, e saem primeiro as capturas mais antigas. O valor 0 desliga "
        "aquele limite. Completa e a captura normal; Escalada e a que o agente faz ao achar algo grave; Cenario "
        "de teste e a feita durante o `chaos_maker.sh`; Ociosa e o sinal de vida do agente.",
        "Antes de reduzir, confira o prazo exigido pela sua organizacao ou por ordem judicial, porque um prazo "
        "menor perde evidencia. Por isso uma reducao so comeca a valer 24 horas depois de aplicada e pode ser "
        "cancelada ate la. Um aumento vale na hora.",),
    "retention.events": (
        "Os eventos sao as linhas da Linha do tempo: programas iniciados, conexoes e achados, tirados das "
        "capturas. Os mais antigos que este prazo saem sozinhos, aos poucos, e nao voltam. O valor 0 guarda "
        "todos, e no modo Forense nenhum sai.",
        "Os eventos ocupam boa parte do banco. A captura de onde vieram segue os limites acima, por isso um prazo "
        "menor aqui nao apaga evidencia assinada: apaga a linha do tempo pronta para consulta.",),
    "exports.repeat_window": (
        "Um problema que continua aberto aparece em toda captura. O mesmo achado do mesmo host e enviado uma vez "
        "e so volta a ser enviado depois deste intervalo. 86400 e um dia e 3600 e uma hora. Vale para todos os "
        "destinos: um intervalo curto enche o SIEM de repeticoes, e um longo demora a lembrar o que ficou sem "
        "tratamento.",),
    "exports.max_age_hours": (
        "Se um destino ficar fora do ar por mais tempo que isto, os achados mais velhos deixam de ser enviados a "
        "ele e entram na contagem de descartados. Eles continuam neste servidor. O padrao, 72, sao tres dias.",),
    "alerts.enabled": (
        "Marcada, cada captura com achado novo, a partir da severidade abaixo, gera uma mensagem. O nome do host "
        "e o titulo do achado passam pelo servico que entrega a mensagem, que e de outra organizacao: confira se "
        "isso e permitido na sua.",),
    "alerts.min_severity": (
        "Escolha Alta ou Critica para avisar so do que precisa de acao logo. Com Media ou menos chegam muitas "
        "mensagens, e as importantes se perdem entre elas. O que fica abaixo continua no painel.",),
    "alerts.repeat_window": (
        "O mesmo achado do mesmo host so gera outra mensagem depois deste intervalo. 3600 e uma hora e 86400 e um"
        " dia. Aumente se o mesmo aviso chega repetido enquanto alguem ja trata o problema.",),
    "alerts.max_per_round": (
        "Quantos achados a mensagem descreve quando uma captura traz varios. Os outros entram como um numero no "
        "fim da mensagem, e todos estao no relatorio da captura.",),
    "alerts.quiet": (
        "So para o Telegram: a mensagem chega sem tocar o aparelho. Serve para um grupo acompanhado em horario de"
        " trabalho. Nao marque se alguem precisa ser acordado por um achado critico.",),
    "destination.name": (
        "Um nome curto para reconhecer o destino, como `splunk-soc`: de 1 a 64 letras, numeros, ponto, hifen ou "
        "sublinhado. Ele nao muda depois, porque marca o lugar do destino na fila.",),
    "destination.min_severity": (
        "O destino recebe os achados desta severidade para cima. Alta e um bom comeco; escolha Media ou Baixa se "
        "o SIEM vai correlacionar com outras fontes e suporta o volume.",),
    "destination.address": (
        "So `https` e aceito, e nunca esta propria maquina. Se houver firewall, libere a saida deste servidor "
        "para esse endereco e porta.",
        "Os achados levam o nome do host e podem levar nomes de processos e caminhos de arquivos. Quem opera o "
        "destino passa a ve-los: confira se ele pode receber esses dados, inclusive pela LGPD quando houver dado "
        "pessoal.",),
    "destination.host": (
        "O nome ou o endereco IP do servidor que recebe, sem `https://`. Nunca esta propria maquina. Se houver "
        "firewall, libere a saida deste servidor para ele.",
        "Os achados levam o nome do host e podem levar nomes de processos e caminhos de arquivos. Quem opera o "
        "destino passa a ve-los: confira se ele pode receber esses dados, inclusive pela LGPD quando houver dado "
        "pessoal.",),
    "destination.secret_file": (
        "O valor nao e digitado aqui. Crie o arquivo neste servidor com nome comecado por `export-`, por exemplo "
        "`install -m 600 /dev/null {pasta}/export-soc`, cole o valor nele com um editor e abra esta tela de novo:"
        " ele aparece na lista. O dono tem de ser o usuario que roda o servidor.",
        "O arquivo e lido a cada envio, entao trocar o valor nao pede reinicio. Um arquivo ja usado com um "
        "endereco nao e enviado a outro: para um destino novo, crie outro arquivo.",),
    "destination.ca_file": (
        "Escolha so se o certificado do destino foi emitido por uma autoridade interna da sua organizacao. Nesse "
        "caso, copie o certificado dessa autoridade para `{pasta}`. Com nenhum, valem as autoridades publicas ja "
        "instaladas no sistema. Com o certificado errado, nada e entregue, e o erro aparece na tela Exportacao.",),
    "destination.port": (
        "Vazia, usa 587 com `starttls` e 465 com `tls`.",),
    "destination.port_syslog": (
        "A porta em que o SIEM escuta. Vazia, usa 514. Com `tls`, muitos usam a 6514.",),
    "destination.security": (
        "`starttls` comeca a conexao e passa a cifrar em seguida; `tls` cifra desde o inicio. Use o que o "
        "servidor de e-mail pedir. Envio sem cifra nao e aceito.",),
    "destination.username": (
        "A conta que envia, se o servidor de e-mail pedir login. Com ela, o arquivo do segredo passa a ser "
        "obrigatorio. Deixe vazio se o servidor aceita o envio sem login.",),
    "destination.from": (
        "O endereco que aparece como remetente, por exemplo `sys-inspector@example.org`. O servidor de e-mail "
        "precisa aceitar esse remetente.",),
    "destination.to": (
        "Um ou mais enderecos, separados por virgula.",),
    "destination.index_splunk": (
        "O indice que recebe os eventos, que precisa existir e estar liberado para o token. Vazio, vale o indice "
        "padrao do token.",),
    "destination.index_elastic": (
        "O indice ou fluxo de dados que recebe os eventos. Vazio, usa `logs-sys_inspector-default`.",),
    "destination.sourcetype": (
        "O nome com que o Splunk classifica os eventos. Vazio, usa `sys_inspector:ocsf`. Mude so se ja existe uma"
        " regra sua para outro nome.",),
    "destination.secret_header": (
        "O cabecalho HTTP em que o conteudo do arquivo do segredo e enviado. Vazio, usa `Authorization`. Mude so "
        "se o coletor pedir outro, como `X-API-Key`.",),
    "destination.protocol": (
        "Prefira `tls`, que cifra e confere o destino. `tcp` e `udp` seguem abertos na rede, e com `udp` nao ha "
        "como saber se o achado chegou.",),
    "destination.format": (
        "`leef` e o formato do IBM QRadar. `cef` e lido por ArcSight e por varios outros SIEMs.",),
    "destination.facility": (
        "A categoria do syslog, usada pelo SIEM para separar as origens. Vazia, usa `local4`.",),
    "destination.title": (
        "O nome com que a colecao aparece para quem a le. Vazio, usa `Sys-Inspector findings`.",),
    "destination.keep_days": (
        "Por quantos dias um achado fica na colecao depois de visto pela ultima vez. Vazio, usa 90. As capturas "
        "nao sao afetadas.",),
}
SOBRE_O_DESTINO = {
    "webhook": (
        "Manda um JSON assinado a um programa seu ou a uma ferramenta de automacao, um envio por captura. Quem "
        "recebe confere a assinatura com o mesmo segredo; o formato e um exemplo pronto estao no manual de API e "
        "integracoes, secao 2.2.",
        "O arquivo do segredo guarda uma frase secreta criada por voce e igual a configurada em quem recebe. Ela "
        "assina cada envio e nunca e enviada.",),
    "splunk": (
        "Manda os achados ao HTTP Event Collector (HEC) do Splunk. No Splunk, crie um token em Settings, Data "
        "inputs, HTTP Event Collector. O endereco e o do servidor com a porta do HEC, como "
        "`https://splunk.example.org:8088`; o resto do caminho e acrescentado sozinho.",
        "O arquivo do segredo guarda so o token do HEC.",),
    "elastic": (
        "Grava os achados num indice do Elasticsearch. O endereco e o do servidor com a porta, como "
        "`https://elastic.example.org:9200`; o resto do caminho e acrescentado sozinho.",
        "O arquivo do segredo guarda a chave de API no formato `encoded`, mostrado quando ela e criada. A chave "
        "precisa de `monitor` no cluster e de `auto_configure`, `create_doc` e `view_index_metadata` no indice.",),
    "otlp": (
        "Manda os achados como registros a um OpenTelemetry Collector, que os repassa a outros sistemas. O "
        "endereco e o do receptor OTLP por HTTP, como `https://otel.example.org:4318`; o resto do caminho e "
        "acrescentado sozinho.",
        "O arquivo do segredo so e necessario se o coletor pedir autenticacao, e guarda o valor inteiro do "
        "cabecalho, por exemplo `Bearer` seguido do token.",),
    "gelf": (
        "Manda os achados ao Graylog. No Graylog, crie uma entrada GELF HTTP com TLS e use o endereco dela, como "
        "`https://graylog.example.org:12201`; o resto do caminho e acrescentado sozinho. Nao usa segredo.",),
    "email": (
        "Manda um resumo por captura, com o link para o relatorio. Peca a quem cuida do e-mail o servidor de "
        "envio, a protecao usada e uma conta para isso.",
        "O arquivo do segredo guarda a senha dessa conta. Alguns servicos pedem uma senha de aplicativo no lugar "
        "da senha comum.",),
    "syslog": (
        "Manda os achados a um SIEM que recebe syslog, como o IBM QRadar. No SIEM, cadastre este servidor como "
        "origem e veja em que porta e protocolo ele escuta. Nao usa segredo.",),
    "taxii": (
        "Aqui nada e enviado: outro programa vem buscar os achados, em STIX 2.1, no endereco `/taxii2/` deste "
        "servidor. Ele entra com um token de API, criado no menu Conta. So uma colecao por servidor.",),
}
ROTULOS = {
    "timestamp.enabled": "Pedir o carimbo de cada captura nova", "timestamp.url": "Endereco da TSA",
    "timestamp.ca_cert": "Certificado da CA da TSA", "timestamp.timeout": "Espera por pedido, em segundos",
    "retention.mode": "Modo", "retention.limits": "Limites de cada tipo de captura",
    "retention.events": "Prazo dos eventos da Linha do tempo, em dias",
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
                   ("en/configuration-and-cli-reference.md", "Referencia de configuracao e CLI")),
    "api": (("pt-BR/api-e-integracoes.md", "API e integracoes"),
            ("en/api-and-integrations.md", "API e integracoes"))}
MANUAL_DA_SECAO = {cp.CARIMBO: ("instalacao", "5.2"), cp.RETENCAO: ("referencia", "4.3"), cp.SAIDAS: ("api", "2.1"),
                   cp.ALERTAS: ("instalacao", "5.4")}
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
    ("referencia", "4.3"): ("43-blocos-custodytsa-retention-vulnerabilitypriority-exports-notify-e-siem",
                            "43-sections-custodytsa-retention-vulnerabilitypriority-exports-notify-and-siem"),
    ("instalacao", "5.4"): ("54-tela-configuracoes", "54-settings-screen"),
    ("api", "2.1"): ("21-saidas-com-fila-no-banco-exports", "21-outputs-with-a-queue-in-the-database-exports")}
# Example shown in the empty field, and help of the fields whose text depends on the destination type.
EXEMPLOS = {"splunk": "https://splunk.example.org:8088", "elastic": "https://elastic.example.org:9200",
            "otlp": "https://otel.example.org:4318", "gelf": "https://graylog.example.org:12201",
            "webhook": "https://soar.example.org/hooks/sys-inspector", "email": "smtp.example.org",
            "syslog": "siem.example.org"}
AJUDA_POR_TIPO = {("index", "splunk"): "destination.index_splunk", ("index", "elastic"): "destination.index_elastic",
                  ("port", "syslog"): "destination.port_syslog", ("url", ""): "destination.address"}
RESULTADOS = {"aplicada": ("ok", "Alteracao aplicada, sem reiniciar o servidor."),
              "agendada": ("aviso", "Alteracao guardada. Ela so comeca a valer no horario mostrado na secao."),
              "cancelada": ("ok", "Alteracao cancelada antes de valer."),
              "tarde": ("erro", "Esta alteracao ja estava valendo ou ja tinha sido cancelada.")}
RECUSAS = {"credencial": "Senha errada: nada foi alterado.", "segundo_fator": "Codigo errado: nada foi alterado.",
           "travado": "Conta travada por tentativas demais: nada foi alterado.",
           "limite": "Muitas tentativas deste endereco. Espere um minuto e tente de novo."}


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


def _paragrafos(painel, textos):
    """Help text: one <p> each, with the folder of the server filled in and `text` as code."""
    pasta = cp.pasta_dos_arquivos(painel.arquivo)
    return "<div class='cf-p'>%s</div>" % "".join("<p>%s</p>" % re.sub(
        r"`([^`]+)`", r"<code>\1</code>", _esc(t(x).replace("{pasta}", pasta))) for x in textos)


def _opcao(painel, chave, controle, rotulo=None):
    return "<div class='cf-o'><div><label>%s<br>%s</label></div>%s</div>" % (
        _esc(t(rotulo or ROTULOS[chave])), controle, _paragrafos(painel, EXPLICACOES[chave]))


def _manual(manual, secao):
    ingles = atual() == "en"
    return "<a href='%s%s#%s' target='_blank' rel='noopener noreferrer'>%s, %s</a>" % (
        SITE, _MANUAIS[manual][ingles][0], _ANCORAS[(manual, secao)][ingles],
        _esc(t(_MANUAIS[manual][ingles][1])), secao)


def _texto(nome, valor, exemplo=""):
    return "<input type='text' name='%s' value='%s' maxlength='500'%s>" % (
        _esc(nome), _esc(valor), " placeholder='%s'" % _esc(exemplo) if exemplo else "")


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
    return _lista(nome, [("", t("nenhum"))] + [(c, os.path.relpath(c, pastas) + _dono(c)) for c in lista], atual_)


def _dono(caminho):
    """" (name, authority)" of a certificate, so that the CA is told from the server; "" for other files."""
    if not caminho.lower().endswith((".pem", ".crt", ".cer")):
        return ""
    try:
        with open(caminho, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read(1024 * 1024), default_backend())
        nomes = (cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                 or cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME))
        nome = str(nomes[0].value) if nomes else ""
        nome = nome if len(nome) <= 60 else nome[:57] + "..."
    except (OSError, ValueError):
        return ""
    try:
        ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except (x509.ExtensionNotFound, ValueError):
        ca = cert.subject == cert.issuer
    return " (%s)" % ", ".join(x for x in (nome, t("autoridade") if ca else t("nao e autoridade")) if x)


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
    corpo = (_opcao(painel, "timestamp.enabled", _marca("enabled", v["enabled"]))
             + _opcao(painel, "timestamp.url", _texto("url", v["url"], "https://freetsa.org/tsr"))
             + _opcao(painel, "timestamp.ca_cert", _arquivos("ca_cert", cp.certificados(painel.arquivo), v["ca_cert"]))
             + _opcao(painel, "timestamp.timeout", _numero("timeout", v["timeout"], 1, 60)))
    return _formulario(cp.CARIMBO, "editar", corpo, base)


def _retencao(painel, v, base):
    modos = _lista("mode", (("security", t("Seguranca (apaga pelos limites)")),
                            ("forensic", t("Forense (nao apaga nada)"))), v["mode"])
    cabeca = "".join("<th>%s</th>" % _esc(t(c)) for c in (
        "Tipo", "Idade maxima, em dias", "Espaco maximo, em MB", "Maximo por agente"))
    linhas = ""
    for tipo in ("full", "escalation", "chaos", "idle"):
        linhas += "<tr><td>%s</td>%s</tr>" % (_esc(t(TIPOS[tipo])), "".join(
            "<td>%s</td>" % (_numero("%s.%s" % (tipo, c), v["by_type"][tipo][c], 0, 100000000)
                             if c in v["by_type"][tipo] else "-") for c in cp.LIMITES_POR_TIPO))
    corpo = (_opcao(painel, "retention.mode", modos)
             + "<div class='cf-o' style='grid-template-columns:1fr'><div><b>%s</b><table class='cf-t'><tr>%s</tr>%s"
               "</table></div>%s</div>" % (_esc(t(ROTULOS["retention.limits"])), cabeca, linhas,
                                           _paragrafos(painel, EXPLICACOES["retention.limits"]))
             + _opcao(painel, "retention.events", _numero("events_max_age_days", v["events_max_age_days"], 0, 36500))
             + "<p class='cf-f'>%s <a href='/retencao'>%s</a></p>" % (
                 _esc(t("A limpeza automatica de cada tipo se liga e desliga na tela")), _esc(t("Retencao"))))
    return _formulario(cp.RETENCAO, "editar", corpo, base)


def _alertas(painel, v, base):
    do_arquivo = cp.secao(painel.arquivo, cp.ALERTAS)
    tem = any(do_arquivo.get(k) for k in ("telegram_token_file", "telegram_token", "webhook_url"))
    corpo = ("" if tem else "<p class='cf-aviso'>%s</p>" % _esc(t(
        "Nenhum Telegram nem webhook esta configurado no arquivo do servidor: ligar aqui ainda nao entrega nada."))) + (
        _opcao(painel, "alerts.enabled", _marca("enabled", v["enabled"]))
        + _opcao(painel, "alerts.min_severity", _severidades(v["min_severity"]))
        + _opcao(painel, "alerts.repeat_window", _numero("repeat_window", v["repeat_window"], 60, 2592000))
        + _opcao(painel, "alerts.max_per_round", _numero("max_per_round", v["max_per_round"], 1, 100))
        + _opcao(painel, "alerts.quiet", _marca("quiet", v["quiet"])))
    return _formulario(cp.ALERTAS, "editar", corpo, base)


def _saidas(painel, v, base):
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
    gerais = (_opcao(painel, "exports.repeat_window", _numero("repeat_window", int(v["repeat_window"]), 60, 2592000))
              + _opcao(painel, "exports.max_age_hours", _numero("max_age_hours", int(v["max_age_hours"]), 1, 720)))
    return ("%s<p><span class='cf-f'>%s</span> %s</p><p class='cf-f'>%s <a href='/exportacao'>%s</a></p>%s"
            % (tabela, _esc(t("Novo destino:")), novos, _esc(t("O estado de cada entrega aparece na tela")),
               _esc(t("Exportacao")), _formulario(cp.SAIDAS, "editar", gerais, base)))


def _destino(painel, d, tipo, base):
    """Form of one destination: d {} for a new one."""
    def texto(campo):
        valor = d.get(campo, "")
        return _texto(campo, ", ".join(str(x) for x in valor) if isinstance(valor, list) else valor,
                      EXEMPLOS.get(tipo, "") if campo in ("url", "host") else "")
    nome = d.get("name") or ""
    corpo = "<h3>%s: %s</h3>%s" % (_esc(NOMES[tipo]), _esc(nome or t("novo destino")),
                                   _paragrafos(painel, SOBRE_O_DESTINO[tipo]))
    if not nome:
        corpo += _opcao(painel, "destination.name", texto("name"), "Nome")
    corpo += _opcao(painel, "destination.min_severity", _severidades(d.get("min_severity") or "High"),
                    "A partir da severidade")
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
        chave = AJUDA_POR_TIPO.get((campo, tipo)) or AJUDA_POR_TIPO.get((campo, "")) or "destination." + campo
        corpo += _opcao(painel, chave, controle, ROTULOS_DO_DESTINO[campo])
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
    linhas = ""
    for titulo, chaves, motivo, como, manuais in SO_NO_SERVIDOR:
        valores = ""
        for c in chaves:
            v = _ler(controller.config, c)
            v = t("configurado") if isinstance(v, dict) and v else _valor(v if not isinstance(v, dict) else None)
            valores += "<div><code>%s</code>: %s</div>" % (_esc(c), _esc(v))
        links = "<br>".join(_manual(m, s) for m, s in manuais)
        linhas += "<tr><td><b>%s</b>%s</td><td>%s %s</td><td>%s</td></tr>" % (
            _esc(t(titulo)), valores, _esc(t(motivo)), _esc(t(como)), links)
    return "<table class='cf-t'><tr>%s</tr>%s</table>" % ("".join("<th>%s</th>" % _esc(t(c)) for c in (
        "Opcao", "Motivo e como mudar", "Manual")), linhas)


def _historico(painel, agora):
    linhas, lidas = "", painel.linhas(31)
    for r in lidas[:30]:
        estado = (t("cancelada") if r["cancelled_at"] else t("espera ate %s") % _hora(r["effective_at"])
                  if r["effective_at"] > agora else "")
        voltar = (_botao(r["section"], "restaurar", painel.base(r["section"]), "Voltar a esta", [("id", r["id"])])
                  if painel.ligada and not r["cancelled_at"] and r["effective_at"] <= agora else "")
        linhas += "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            _esc(_hora(r["created_at"])), _esc(r["created_by"]), _esc(t(TITULOS.get(r["section"], r["section"]))),
            _esc(t(r["action"])), _esc(estado), voltar)
    if not linhas:
        return "<p class='cf-f'>%s</p>" % _esc(t("Nenhuma alteracao feita por esta tela."))
    corte = ("<p class='cf-f'>%s</p>" % _esc(t("Exibindo as 30 alteracoes mais recentes."))) if len(lidas) > 30 else ""
    return "<table class='cf-t'><tr>%s</tr>%s</table>%s<p class='cf-f'>%s <a href='/admin/acessos'>%s</a></p>" % (
        "".join("<th>%s</th>" % _esc(t(c)) for c in ("Quando", "Quem", "Secao", "Acao", "Estado", "")), linhas, corte,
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
            saida += "<div class='cf-s' id='%s'><h3>%s</h3>%s<p class='cf-f'>%s %s</p>%s%s</div>" % (
                nome, _esc(t(TITULOS[nome])), _paragrafos(painel, INTRODUCOES[nome]), _esc(t("Mais detalhes:")),
                _manual(*MANUAL_DA_SECAO[nome]), _origem(painel, nome, vigentes.get(nome), pendentes.get(nome)), miolo)
    else:
        saida += "<p class='cf-aviso'>%s</p>" % _esc(t(
            "A alteracao pela tela esta desligada no arquivo do servidor (settings_screen.enabled). O que tinha sido "
            "mudado por aqui esta ignorado, e vale so o arquivo."))
    return saida + (
        "<div class='cf-s'><h3>%s</h3>%s%s</div><div class='cf-s'><h3>%s</h3>%s</div>"
        % (_esc(t("O que so muda no servidor")), _paragrafos(painel, INTRODUCOES["server"]), _so_no_servidor(controller), _esc(t("Alteracoes feitas por esta tela")),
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
        if depois["events"] > antes["events"]:
            saida.append(t("%d evento(s) da Linha do tempo sairiam na primeira limpeza, contra %d hoje.") % (
                depois["events"], antes["events"]))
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
