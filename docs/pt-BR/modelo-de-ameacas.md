# Modelo de ameaças do Sys-Inspector (STRIDE)

Language / Idioma: [English](../en/threat-model.md) | Português

Ameaças à própria ferramenta, organizadas pelo método STRIDE (falsificação de identidade, adulteração, repúdio,
vazamento de informação, negação de serviço e elevação de privilégio), com o controle que existe no código e o que
continua em aberto. Vale para a versão 2.0.0.

## 1. Componentes e fronteiras de confiança

- **Agente**: roda como root no host inspecionado, carrega sondas eBPF e lê `/proc`, `/etc` e os bancos de pacotes.
  Tudo o que ele lê vem de um host que pode estar comprometido.
- **Servidor**: recebe as capturas cifradas, guarda no SQLite ou no PostgreSQL e serve o painel em HTTPS.
- **Analista**: usa o painel pelo navegador e guarda a chave privada que decifra as capturas.
- **Provedor de identidade** (opcional): entrega a identidade do usuário pelo OIDC.

As fronteiras são três: host inspecionado e agente, agente e servidor (rede), navegador e servidor (rede).

## 2. Ameaças e controles

| Categoria | Ameaça | Controle | Em aberto |
| --- | --- | --- | --- |
| Falsificação | Agente falso entrega captura em nome de outro | Certificado por agente, com o uuid no SAN, conferido contra o corpo do pedido (modos `hibrido` e `mtls`); lista de agentes permitidos | No modo `token`, quem tem o token fala por qualquer agente |
| Falsificação | Servidor falso recebe as capturas | HTTPS obrigatório, `verify_tls` ligado por padrão, CA do servidor entregue pelo `init-agent` | Com `verify_tls: false` o agente não confere quem está do outro lado |
| Falsificação | Login com senha roubada | Segundo fator (TOTP) por usuário; OIDC com o MFA do provedor | Segundo fator não é obrigatório |
| Adulteração | Captura alterada no caminho ou no banco | Captura cifrada e assinada pelo agente, digest canônico, encadeamento por agente e conferência na ingestão | O operador do banco pode apagar capturas; a cadeia mostra o buraco, não o impede |
| Adulteração | Registro de acessos alterado | Linhas encadeadas por SHA-256, gatilhos que recusam `UPDATE` e `DELETE`, conferência completa sob demanda | Quem administra o banco pode tirar o gatilho; a conferência completa acusa |
| Repúdio | Analista nega ter aberto uma captura ou enfileirado um comando | Toda decifragem, login, recusa e ação de administração vai ao registro de acessos com usuário, perfil, endereço e navegador; `requested_by` da fila de comandos é o usuário da sessão | Sem carimbo de tempo externo |
| Vazamento | Painel lido sem login | Login sempre exigido, inclusive em `127.0.0.1`; sessão no servidor, cookie `HttpOnly`, `Secure`, `SameSite=Lax`, CSP restritiva | Nenhum conhecido |
| Vazamento | Segredos no disco do servidor | Token e senhas em arquivos 0600 (`*_file`), segredo do TOTP cifrado com chave fora do banco, chave da CA dos agentes 0600, senha do PostgreSQL só em `pgpass` | A chave privada do analista no servidor decifra tudo; o modo sem ela no servidor existe e é o mais forte |
| Vazamento | Nome de usuário descoberto pelo tempo de resposta | Usuário inexistente calcula o mesmo hash que senha errada | Nenhum conhecido |
| Negação de serviço | Rajada de capturas derruba o servidor | Fila de ingestão com vagas concedidas pelo servidor, teto de corpo por rota | Sem limite de taxa por endereço no painel |
| Negação de serviço | Conta de emergência travada por terceiros | Tentativas erradas travam só o endereço de origem nessa conta | Nenhum conhecido |
| Negação de serviço | Texto torto do host trava a captura | Leitores testados com entrada gerada ao acaso (`tests/test_entrada_hostil.py`); `stat` evitado em montagens de rede | Cobertura dos leitores, não de todos os coletores |
| Elevação | Auditor ou analista executa ação de risco | Perfis conferidos em todo pedido, antes da rota; cenário de teste, reinício e retenção só para administrador | Nenhum conhecido |
| Elevação | Página de terceiro dispara ação no painel logado | Ações só por `POST` com conferência de origem (`Sec-Fetch-Site`, `Origin`, `Referer`); cookie `SameSite=Lax` | Nenhum conhecido |
| Elevação | Agente executa comando arbitrário vindo do servidor | Lista fechada de comandos no agente; a correção do OpenSCAP nunca é executada | Comprometimento do servidor permite pedir captura e cenário de teste |

## 3. Verificações automáticas

- Análise estática (Bandit) e dependências com vulnerabilidade conhecida (pip-audit) a cada envio ao repositório.
- SBOM CycloneDX do projeto instalado e atestado de origem assinado dos pacotes em cada versão.
- Varredura dinâmica do painel (OWASP ZAP, modo de linha de base).
- Testes de entrada hostil nos leitores de texto do host e de XML.

O fluxo fica em `.github/workflows/security.yml`.
