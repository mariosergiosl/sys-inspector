# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/attack.py
# DESCRIPTION: Local MITRE ATT&CK reference for the techniques this tool
#              reports, so an identifier like "T1053.003" reads as a technique
#              name and a tactic instead of an opaque code.
#
# WHY LOCAL:   The report is a self-contained piece of evidence and must be
#              readable offline, in an air-gapped lab or attached to a case
#              file. The catalogue therefore ships with the tool; the MITRE URL
#              is offered as an extra for whoever has connectivity.
#
# SOURCE:      https://attack.mitre.org/ (MITRE ATT&CK for Enterprise)
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

# [F-708] Shape of an identifier of the public catalogue. The agent sends the technique as
# text, and it becomes an address and a label on the screens.
FORMA_DA_TECNICA = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?\Z")


def tecnica_valida(technique_id):
    """True only for text in the shape of an ATT&CK identifier."""
    return isinstance(technique_id, str) and bool(FORMA_DA_TECNICA.match(technique_id))


# id -> (name, tactic, short one-sentence description)
#
# NAME and TACTIC keep the official MITRE terms (in English): they are the taxonomy,
# and translating them would break the cross-reference with the public catalogue and other
# tools. The DESCRIPTION, which is the plain-language explanation for the
# report reader, stays in PORTUGUESE WITHOUT ACCENTS (the project US-ASCII code rule).
TECHNIQUES = {
    "T1003.008": (
        "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "Credential Access",
        "Ler o /etc/shadow da os hashes de senha das contas, que podem ser "
        "quebrados fora do host para reaproveitar as credenciais."),
    "T1014": (
        "Rootkit",
        "Defense Evasion",
        "Codigo que esconde processos, arquivos ou conexoes das ferramentas que "
        "um administrador usaria, de modo que o sistema relata errado o proprio "
        "estado."),
    "T1036": (
        "Masquerading",
        "Defense Evasion",
        "O artefato assume o nome ou o local de um software legitimo para "
        "sobreviver a um olhar apressado na lista de processos."),
    "T1036.003": (
        "Rename System Utilities",
        "Defense Evasion",
        "Um utilitario do sistema e copiado com outro nome e executado assim, "
        "para escapar de regras que procuram o nome original do programa."),
    "T1053": (
        "Scheduled Task/Job",
        "Execution, Persistence, Privilege Escalation",
        "Um mecanismo de agendamento relanca o payload sozinho, o que transforma "
        "uma execucao pontual em algo que volta."),
    "T1136.001": (
        "Create Account: Local Account",
        "Persistence",
        "Uma conta local criada pelo atacante, como uma segunda conta com UID 0, "
        "garante acesso que sobrevive a troca de senha das contas conhecidas."),
    "T1078.003": (
        "Valid Accounts: Local Accounts",
        "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        "Uma conta local utilizavel (sem senha, ou de servico com shell) e uma "
        "porta de entrada que nao depende de malware."),
    "T1562.001": (
        "Impair Defenses: Disable or Modify Tools",
        "Defense Evasion",
        "Desligar uma protecao do sistema, como a aleatorizacao de enderecos, "
        "torna a exploracao confiavel e e passo comum antes de um exploit."),
    "T1222.002": (
        "File and Directory Permissions Modification: Linux",
        "Defense Evasion",
        "Mudar atributos do arquivo, como o flag imutavel, faz o artefato "
        "resistir a remocao e a inspecao; e tecnica comum de anti-forense e "
        "anti-remocao sobre o proprio arquivo."),
    "T1055": (
        "Process Injection",
        "Defense Evasion, Privilege Escalation",
        "Codigo do atacante roda DENTRO de um processo legitimo, herdando a "
        "identidade e os privilegios dele e sem deixar um processo separado para "
        "notar."),
    "T1040": (
        "Network Sniffing",
        "Credential Access, Discovery",
        "Uma interface em modo promiscuo recebe trafego destinado a outras "
        "maquinas, o que permite capturar credenciais e mapear a rede."),
    # [C-039 to C-047] Detection modules of 2026-12-01 (src/detections).
    "T1059.004": (
        "Command and Scripting Interpreter: Unix Shell",
        "Execution",
        "Comandos executados por um interpretador de shell. Num shell reverso, "
        "o interpretador recebe os comandos pela rede, de quem controla o host."),
    "T1552.004": (
        "Unsecured Credentials: Private Keys",
        "Credential Access",
        "Leitura de chaves privadas (SSH, GnuPG) guardadas em arquivo, para "
        "entrar em outros hosts com a identidade do dono da chave."),
    "T1555": (
        "Credentials from Password Stores",
        "Credential Access",
        "Leitura de chaveiros do sistema ou do ambiente grafico, onde ficam "
        "senhas e tokens salvos pelo usuario."),
    "T1555.003": (
        "Credentials from Password Stores: Credentials from Web Browsers",
        "Credential Access",
        "Leitura do banco de senhas salvas pelo navegador, que guarda o login de "
        "sites e sistemas internos do usuario."),
    # [C-202] Root of a user session with no mediator (AM-001-L1).
    "T1068": (
        "Exploitation for Privilege Escalation",
        "Privilege Escalation",
        "Falha explorada no kernel ou num programa privilegiado para virar root "
        "sem passar por um mecanismo legitimo de elevacao, como sudo ou su."),
    "T1611": (
        "Escape to Host",
        "Privilege Escalation",
        "Processo de dentro de um conteiner que alcanca o host: troca de "
        "namespace, montagem do sistema de arquivos do host, nova raiz ou "
        "carga de modulo de kernel."),
    # [F-436] Signals of the probes of 2026-12-01.
    "T1548.001": (
        "Abuse Elevation Control Mechanism: Setuid and Setgid",
        "Privilege Escalation, Defense Evasion",
        "Ligar o bit setuid ou setgid num executavel faz ele rodar com o dono do "
        "arquivo, normalmente root: e uma porta de volta ao privilegio que "
        "sobrevive a troca de senha."),
    "T1620": (
        "Reflective Code Loading",
        "Defense Evasion",
        "Carregar e executar codigo direto da memoria (memfd_create seguido de "
        "execveat) evita gravar o binario em disco, onde o antivirus e a pericia "
        "o encontrariam."),
    # [C-170] File anti-forensics observed by the probes of 2026-11-24.
    "T1070.006": (
        "Indicator Removal: Timestomp",
        "Defense Evasion",
        "Trocar a data de acesso ou de modificacao de um arquivo esconde quando "
        "ele foi plantado ou alterado, e quebra a linha do tempo montada pelas "
        "datas do sistema de arquivos."),
    "T1070.002": (
        "Indicator Removal: Clear Linux or Mac System Logs",
        "Defense Evasion",
        "Zerar ou cortar um log (truncate) apaga o rastro sem apagar o arquivo, "
        "e por isso nao aparece como arquivo removido."),
    "T1070.004": (
        "Indicator Removal: File Deletion",
        "Defense Evasion",
        "Apagar o proprio binario ou os artefatos depois de executar impede a "
        "analise do arquivo e e tecnica corrente de anti-forense."),
    "T1071": (
        "Application Layer Protocol",
        "Command and Control",
        "O trafego de comando e controle se esconde dentro de um protocolo comum, "
        "entao a conexao parece uso normal de aplicacao."),
    "T1078": (
        "Valid Accounts",
        "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        "Usa credenciais legitimas em vez de malware, e por isso a atividade "
        "passa por toda checagem que pergunta se o usuario tem permissao."),
    "T1037": (
        "Boot or Logon Initialization Scripts",
        "Persistence, Privilege Escalation",
        "Scripts executados no boot ou no logon rodam o codigo do atacante "
        "automaticamente toda vez que o sistema sobe ou um usuario entra."),
    "T1053.003": (
        "Scheduled Task/Job: Cron",
        "Execution, Persistence, Privilege Escalation",
        "Uma entrada de cron relanca o payload do atacante em horario marcado, "
        "restaurando o acesso mesmo depois de o processo ser morto."),
    "T1098.004": (
        "Account Manipulation: SSH Authorized Keys",
        "Persistence",
        "Adicionar uma chave publica ao authorized_keys da acesso remoto "
        "silencioso e sem senha, que sobrevive a troca de senha."),
    "T1548": (
        "Abuse Elevation Control Mechanism",
        "Privilege Escalation, Defense Evasion",
        "Privilegio obtido por mecanismo do sistema em vez de credencial de "
        "root, como uma capability de alto impacto numa conta comum."),
    "T1548.003": (
        "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "Privilege Escalation, Defense Evasion",
        "Uma regra de sudo ou doas permissiva (sem senha, sem restricao de "
        "comando, ou executando algo de diretorio gravavel) da root a quem "
        "controla a conta ou o arquivo."),
    "T1546.004": (
        "Event Triggered Execution: Unix Shell Configuration Modification",
        "Privilege Escalation, Persistence",
        "Um comando plantado no .bashrc, .profile ou equivalente roda a cada "
        "login daquela conta, sem servico, sem cron e sem root."),
    "T1543.002": (
        "Create or Modify System Process: Systemd Service",
        "Persistence, Privilege Escalation",
        "Uma unit do systemd sobe o payload no boot, em geral como root, e pode "
        "reinicia-lo sozinho quando ele morre."),
    "T1547": (
        "Boot or Logon Autostart Execution",
        "Persistence, Privilege Escalation",
        "Mecanismo generico de autostart que roda o codigo do atacante como "
        "parte da inicializacao do sistema ou do usuario."),
    "T1547.006": (
        "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
        "Persistence, Privilege Escalation",
        "Um modulo de kernel malicioso carregado no boot da a forma mais "
        "privilegiada de persistencia e pode esconder outros artefatos."),
    "T1556.003": (
        "Modify Authentication Process: Pluggable Authentication Modules",
        "Credential Access, Defense Evasion, Persistence",
        "Uma pilha PAM adulterada pode capturar credenciais no login ou aceitar "
        "uma senha de backdoor."),
    "T1574.006": (
        "Hijack Execution Flow: Dynamic Linker Hijacking",
        "Persistence, Privilege Escalation, Defense Evasion",
        "Precarregar uma biblioteca pelo ld.so.preload injeta codigo do atacante "
        "em todo processo dinamicamente ligado, o classico rootkit de userland."),
}

MITRE_URL = "https://attack.mitre.org/techniques/"


def describe(technique_id):
    """
    Returns (name, tactic, description) of the technique, or None if unknown.
    It never raises: a new id simply gets no caption.
    """
    if not tecnica_valida(technique_id):
        return None
    return TECHNIQUES.get(technique_id)


def technique_url(technique_id):
    """
    Builds the technique URL on the MITRE site. Sub-techniques use a slash:
    T1053.003 -> https://attack.mitre.org/techniques/T1053/003/
    """
    if not tecnica_valida(technique_id):
        return ""
    return MITRE_URL + technique_id.replace(".", "/") + "/"


def used_techniques(findings):
    """
    Extracts the techniques present in a list of findings (serialized dicts),
    sorted by identifier, to build the caption of that capture.
    """
    ids = set()
    for finding in findings or []:
        tech = finding.get("technique") if isinstance(finding, dict) else None
        if tecnica_valida(tech):
            ids.add(tech)
    return sorted(ids)
