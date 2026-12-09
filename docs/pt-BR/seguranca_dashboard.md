# Segurança do Dashboard (Autenticação e HTTPS)

> **Atualizado em 2026-12-02.** O painel passou a ter vários usuários com perfis, e o login é exigido
> sempre, inclusive em `127.0.0.1`. HTTPS continua sendo o único transporte (decisão D-033).

O dashboard do servidor exige login em toda tela e serve **sempre** sobre HTTPS. A configuração fica na seção
`network.auth` do `conf/config.yaml` (ou `/etc/sys-inspector/config-server.yaml`); os usuários ficam no banco do servidor e
são geridos pela tela **Conta > Usuários**.

## Login e perfis

A guarda fica **antes do roteamento**, e não dentro de cada rota: uma rota nova nasce protegida por omissão. Ela
confere a sessão e, em seguida, se o perfil do usuário pode usar a rota.

| Perfil | Pode |
| --- | --- |
| auditor | ver telas e relatórios e o registro de acessos |
| analista | ver telas e relatórios e pedir captura, cadência, prioridade, conformidade e mexer na fila |
| administrador | tudo, inclusive cenário de teste, reinício de agente, retenção, usuários e certificados dos agentes |

`network.auth.analyst_can_run_destructive: true` dá ao analista o cenário de teste e o reinício de agente.

- **Sessão no servidor**: o navegador guarda só um identificador aleatório no cookie `si_sessao` (`HttpOnly`,
  `Secure`, `SameSite=Lax`); o banco guarda o hash dele. A sessão vence por inatividade
  (`session_idle_minutes`, 30) e por idade (`session_max_hours`, 8), e cai quando o perfil do usuário muda, quando a
  senha é trocada ou quando a conta é desativada.
- **Senha**: hash PBKDF2-SHA256, no mesmo formato do `tools/gen_password.py`; mínimo de 12 caracteres.
- **Segundo fator**: código de 6 dígitos (TOTP, RFC 6238) ligado pelo próprio usuário em **Conta**. O segredo fica
  cifrado no banco, com a chave num arquivo 0600 (`secret_key_path`), e o mesmo código não vale duas vezes.
- **Tentativas erradas**: senha ou código errado contam igual; com `max_attempts` erros a conta trava por
  `lockout_minutes`. A conta local de emergência não trava inteira: a trava vale só para o endereço de onde vieram
  as tentativas, para ninguém de fora conseguir trancá-la.
- **Mesma resposta para tudo**: usuário inexistente, senha errada, código errado e conta travada mostram a mesma
  frase, e usuário inexistente custa o mesmo cálculo de hash que senha errada.
- **Scripts**: `curl -u usuario:senha` (HTTP Basic) funciona para usuário local sem segundo fator; sem credencial
  válida a resposta é 401, sem desafio do navegador.
- **Ações**: tudo o que muda estado vai por `POST` e só quando o pedido sai do próprio painel (conferência de
  `Sec-Fetch-Site`, `Origin` ou `Referer`). Quem pediu cada comando fica na fila com o nome do usuário.

### Primeira subida

- Com `network.auth.username` e `password_hash` (o login antigo, de um usuário só), esse usuário vira o
  administrador local de emergência, com a mesma senha.
- Sem eles, o servidor cria o usuário `admin` com senha aleatória gravada em `dashboard-password`, ao lado do
  certificado do servidor (modo 0600, nunca no log). A troca da senha é exigida no primeiro login.
- `network.auth.enabled: false` não desliga mais nada: o servidor avisa no log e exige login.
- O último administrador local ativo não pode ser desativado nem rebaixado.

### Login pelo provedor corporativo (OIDC)

`network.auth.oidc` liga o botão **Entrar pelo provedor corporativo** (Keycloak, Dex, Entra ID e outros; o LDAP e o
Active Directory chegam por eles, sem a senha passar pelo Sys-Inspector). O fluxo é o código de autorização com PKCE;
a assinatura do `id_token` é conferida pelas chaves do provedor, junto com emissor, cliente, validade e `nonce`; o
cliente não segue redirecionamento para fora do HTTPS. O perfil vem dos grupos (`groups_claim` e `role_map`); sem
grupo mapeado o login é recusado, a menos que `default_role` diga outro.

```yaml
    network:
      auth:
        oidc:
          enabled: true
          issuer: "https://idp.exemplo/realms/forense"
          client_id: "sys-inspector"
          client_secret_file: "/etc/sys-inspector/oidc-secret"
          redirect_uri: "https://servidor:8443/auth/oidc/callback"
          role_map: {admin: [si-admin], analista: [si-analista], auditor: [si-auditor]}
```

### Tokens da API e métricas

A API somente leitura (`/api/pub/v1`) e o `/metrics` aceitam só token enviado
em `Authorization: Bearer <token>`; o cookie de sessão não vale ali. Os tokens
são criados e revogados na tela Conta e mostrados uma vez só. O admin revoga
todos os tokens de um usuário pela tela de usuários; desativar ou reativar o
usuário os revoga, e o usuário com troca de senha exigida não consegue usá-los.
Mais de 20 recusas vindas do mesmo endereço em 60 s recebem 429.

### Registro de acessos

Abrir ou baixar uma captura, entrar, sair, errar a senha e qualquer ação na gestão de usuários e de certificados vão
para o mesmo registro encadeado por SHA-256, com usuário, perfil, endereço, navegador e resultado. O banco recusa
`UPDATE` e `DELETE` nessa tabela. A tela **Conta > Registro de acessos** (administrador e auditor) filtra por tipo e
confere a cadeia inteira sob demanda.

## HTTPS: único transporte, sem chave para desligar

**Não existe mais `tls_enabled`.** O transporte em texto claro foi removido do
código, e não apenas desligado por padrão (D-033).

```yaml
    network:
      ssl_cert: "/etc/sys-inspector/server_cert.pem"
      ssl_key: "/etc/sys-inspector/server_key.pem"
```

Comportamento:

- Se os dois arquivos existem, são usados como estão (sua própria PKI / CA
  corporativa).
- Se algum faltar, um par certificado/chave autoassinado RSA-2048 é gerado
  automaticamente na primeira execução. O navegador avisa sobre o emissor
  desconhecido, o que é esperado. **Ligar TLS por padrão não quebra a primeira
  subida por causa disso.**
- O certificado gerado é emitido para o FQDN da máquina e traz, como nomes
  alternativos, o nome curto, o FQDN, `localhost`, `127.0.0.1`, `::1`, os
  endereços da máquina e os nomes de `server.tls_san`. Tem os usos de chave de
  um certificado de servidor e vale por 398 dias. Para emitir outro (endereço
  novo, nome acrescentado em `server.tls_san`, vencimento), rode
  `main.py --mode server --regen-tls-cert`: o par anterior fica guardado com
  sufixo de data, e o servidor passa a usar o novo depois de reiniciar. Duas
  execuções no mesmo segundo guardam os dois pares anteriores (sufixo numerado),
  e, se o par novo não puder ser emitido, o anterior volta ao lugar, para o
  servidor nunca ficar sem certificado.
- Se o TLS não puder ser ativado, o servidor **não sobe**. Ele não volta para
  HTTP puro: um servidor que não inicia é um problema visível em trinta
  segundos, enquanto um que serve em claro acreditando-se cifrado pode durar
  meses.

### Por que a opção foi removida, e não apenas invertida

O padrão anterior era pior do que parecia. No agente, o transporte era decidido
pelo **número da porta** (`use_tls = server_port == 443`): qualquer porta
diferente (8080, o caso comum em laboratório e rede interna) fazia o agente
falar em claro sem avisar, levando junto a captura e o cabeçalho
`Authorization: Bearer <token>`.

Enquanto existir uma chave capaz de desligar a cifra, existem três caminhos de
volta, nenhum deles hipotético: a configuração escrita errada, o exemplo copiado
de um documento antigo, e o *"só nesta rede, só por hoje"* que fica permanente.

### O que continua sendo escolha

A **verificação do certificado** (`daemon.verify_tls`, no agente), porque ela
depende de infraestrutura que nem todo ambiente tem: uma CA que assine o
certificado do servidor. Desligar protege contra escuta passiva e **não** contra
um interceptador ativo, e essa diferença muda o quanto o relatório daquele agente
vale; por isso ela é registrada no **log**, toda vez, e não só no arquivo de
configuração.

## Recomendação

Para um dashboard alcançável além do `localhost`, ligue o segundo fator das contas locais, use o OIDC quando houver
provedor corporativo e dê a cada pessoa o menor perfil que atenda o trabalho dela.
