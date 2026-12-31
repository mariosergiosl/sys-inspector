/* ============================================================================
 * FILE: website/app.js
 * DESCRIPTION: Vanilla client-side interactions for Sys-Inspector landing page:
 *              theme toggle, EN/PT-BR i18n switcher (text + doc links),
 *              install tabs, copy button, right-edge technical ruler and
 *              scroll-spy.
 * AUTHOR: Mario Luz (Sys-Inspector Project)
 * LICENSE: AGPL-3.0-only
 * ============================================================================ */

(function () {
  "use strict";

  var INSTALL_SNIPPETS = {
    suse: {
      title_en: "openSUSE Leap / Tumbleweed / SLES 15 SP6, SP7 / SLES 16.0, 16.1 (OBS GPG-signed RPM)",
      title_pt: "openSUSE Leap / Tumbleweed / SLES 15 SP6, SP7 / SLES 16.0, 16.1 (RPM assinado GPG no OBS)",
      note_en: "Replace 15.6 with the repository of the system: 15.3, 15.5, 15.7 (SLES 15 SP7), 16.0 (openSUSE Leap 16.0), openSUSE_Tumbleweed, SLE_15_SP6, SLES_16.0 or SLES_16.1. Default server port: 8080 (network.bind_port). On first start, the server creates admin and writes the initial password to /etc/sys-inspector/dashboard-password (mode 0600, change forced at first login).",
      note_pt: "Troque 15.6 pelo reposit\u00f3rio do sistema: 15.3, 15.5, 15.7 (SLES 15 SP7), 16.0 (openSUSE Leap 16.0), openSUSE_Tumbleweed, SLE_15_SP6, SLES_16.0 ou SLES_16.1. Porta padr\u00e3o do painel: 8080 (network.bind_port). No primeiro in\u00edcio, o servidor cria o usu\u00e1rio admin e grava a senha inicial em /etc/sys-inspector/dashboard-password (modo 0600, troca exigida no primeiro login).",
      code: [
        "# Repository: 15.3, 15.5, 15.6, 15.7 (SLES 15 SP7), 16.0 (Leap 16.0), openSUSE_Tumbleweed, SLE_15_SP6, SLES_16.0 or SLES_16.1",
        "zypper addrepo https://download.opensuse.org/repositories/home:mariosergiosl:sys-inspector/15.6/home:mariosergiosl:sys-inspector.repo",
        "zypper --gpg-auto-import-keys refresh",
        "zypper install sys-inspector-server   # central server (port 8080; password in /etc/sys-inspector/dashboard-password)",
        "zypper install sys-inspector-agent    # inspected host (eBPF CO-RE; BCC on Leap 15.3)",
        "rpm -q --qf '%{NAME} %{SIGPGP:pgpsig}\\n' sys-inspector-agent   # Key ID 9f8d1ac9e2beeabc"
      ].join("\n")
    },
    debian: {
      title_en: "Debian 13 (trixie) / Ubuntu 24.04 LTS (Agent CO-RE .deb)",
      title_pt: "Debian 13 (trixie) / Ubuntu 24.04 LTS (Agente CO-RE .deb)",
      note_en: "Replace Debian_13 with xUbuntu_24.04 on Ubuntu 24.04. Configure /etc/sys-inspector/config-agent.yaml (daemon: server_ip, server_port: 8080, auth_token_file, verify_tls: true, ca_cert) or run init-agent with the bundle exported by sys-inspector init-server --bundle-out. Package integrity is checked via dpkg --verify.",
      note_pt: "Troque Debian_13 por xUbuntu_24.04 no Ubuntu 24.04. Configure /etc/sys-inspector/config-agent.yaml (se\u00e7\u00e3o daemon: server_ip, server_port: 8080, auth_token_file, verify_tls: true, ca_cert) ou use init-agent com o pacote gerado por sys-inspector init-server --bundle-out. Integridade conferida via dpkg --verify.",
      code: [
        "sudo apt-get update && sudo apt-get install -y curl gpg",
        "sudo install -d -m 0755 /etc/apt/keyrings",
        "curl -fsSL https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/Debian_13/Release.key \\",
        "  | sudo gpg --dearmor -o /etc/apt/keyrings/sys-inspector.gpg",
        "echo 'deb [signed-by=/etc/apt/keyrings/sys-inspector.gpg] https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/Debian_13/ /' \\",
        "  | sudo tee /etc/apt/sources.list.d/sys-inspector.list",
        "sudo apt-get update && sudo apt-get install -y sys-inspector-agent"
      ].join("\n")
    },
    rhel: {
      title_en: "Rocky Linux 9 / Oracle Linux 9 / AlmaLinux 10 / Fedora 45 / Amazon Linux 2023",
      title_pt: "Rocky Linux 9 / Oracle Linux 9 / AlmaLinux 10 / Fedora 45 / Amazon Linux 2023",
      note_en: "Oracle Linux 9 uses the RockyLinux_9 repository too; replace it with AlmaLinux_10, Fedora_45 or AmazonLinux_2023 on those systems. Rocky and Alma need --enablerepo=crb; Oracle Linux 9 needs --enablerepo=ol9_codeready_builder. After installing, configure /etc/sys-inspector/config-agent.yaml (daemon: server_ip, server_port: 8080, auth_token_file, verify_tls: true, ca_cert) and enable sys-inspector.service.",
      note_pt: "O Oracle Linux 9 tamb\u00e9m usa o reposit\u00f3rio RockyLinux_9; troque-o por AlmaLinux_10, Fedora_45 ou AmazonLinux_2023 nesses sistemas. Rocky e Alma exigem --enablerepo=crb; Oracle Linux 9 exige --enablerepo=ol9_codeready_builder. Ap\u00f3s instalar, configure /etc/sys-inspector/config-agent.yaml (se\u00e7\u00e3o daemon: server_ip, server_port: 8080, auth_token_file, verify_tls: true, ca_cert) e ative sys-inspector.service.",
      code: [
        "# Repository: RockyLinux_9 (Rocky Linux 9 and Oracle Linux 9), AlmaLinux_10, Fedora_45 or AmazonLinux_2023",
        "sudo tee /etc/yum.repos.d/sys-inspector.repo <<'EOF'",
        "[sys-inspector]",
        "name=Sys-Inspector (OBS)",
        "baseurl=https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/RockyLinux_9/",
        "enabled=1",
        "gpgcheck=1",
        "gpgkey=https://download.opensuse.org/repositories/home:/mariosergiosl:/sys-inspector/RockyLinux_9/repodata/repomd.xml.key",
        "EOF",
        "sudo dnf install --enablerepo=crb -y sys-inspector-agent   # Oracle Linux 9: --enablerepo=ol9_codeready_builder",
        "rpm -q --qf '%{NAME} %{SIGPGP:pgpsig}\\n' sys-inspector-agent   # Key ID 9f8d1ac9e2beeabc"
      ].join("\n")
    },
    container: {
      title_en: "Server + PostgreSQL 16 or Agent Container (Podman / Docker)",
      title_pt: "Servidor + PostgreSQL 16 ou Cont\u00eainer do Agente (Podman / Docker)",
      note_en: "Images also on Docker Hub (docker.io/mariosergiosl/sys-inspector-server and -agent). Server runs as non-root UID 990 with PostgreSQL 16 (registry.opensuse.org/opensuse/postgres:16); the compose file builds the image from the repository only when no image named sys-inspector-server exists. The agent container runs with a list of capabilities instead of --privileged (run-agent.sh -P switches to --privileged). Agents on other hosts need port 8443 published on an interface they reach (docker-compose.yml) and a host name or IP listed in SI_TLS_SAN on the first start; containers/server/README.md, section Enrolling Agents.",
      note_pt: "Imagens tamb\u00e9m no Docker Hub (docker.io/mariosergiosl/sys-inspector-server e -agent). O servidor roda como usu\u00e1rio n\u00e3o-root UID 990 com PostgreSQL 16 (registry.opensuse.org/opensuse/postgres:16); o compose s\u00f3 constr\u00f3i a imagem a partir do reposit\u00f3rio quando n\u00e3o existe imagem chamada sys-inspector-server. O cont\u00eainer do agente roda com uma lista de capacidades em vez de --privileged (run-agent.sh -P muda para --privileged). Agentes em outros hosts precisam da porta 8443 publicada numa interface que eles alcancem (docker-compose.yml) e de um nome ou IP listado no SI_TLS_SAN na primeira inicializa\u00e7\u00e3o; containers/server/README.pt-BR.md, se\u00e7\u00e3o Cadastro de agentes.",
      code: [
        "git clone https://github.com/mariosergiosl/sys-inspector.git",
        "cd sys-inspector/containers/server",
        "install -d -m 0700 segredo",
        "python3 -c \"import secrets; print(secrets.token_urlsafe(24))\" > segredo/pg_password.txt",
        "chmod 0644 segredo/pg_password.txt",
        "podman pull ghcr.io/mariosergiosl/sys-inspector-server:2.1.0",
        "podman tag ghcr.io/mariosergiosl/sys-inspector-server:2.1.0 sys-inspector-server",
        "SI_TLS_SAN=<agents-reach-name-or-ip> podman compose up -d   # without the pull and tag: add --build",
        "C=$(podman ps --filter label=com.docker.compose.service=server --format '{{.Names}}')",
        "podman exec \"$C\" sys-inspector-server-entrypoint --bundle-out /var/lib/sys-inspector/agent-bundle.tar.gz --server-name <same-name-or-ip>",
        "podman cp \"$C\":/var/lib/sys-inspector/agent-bundle.tar.gz /root/agent-bundle.tar.gz",
        "# Agent host: containers/agent/run-agent.sh -i ghcr.io/mariosergiosl/sys-inspector-agent:2.1.0 -b /root/agent-bundle.tar.gz"
      ].join("\n")
    },
    pypi: {
      title_en: "Python Package Index (Python 3.6 to 3.14)",
      title_pt: "Python Package Index (Python 3.6 a 3.14)",
      note_en: "Requires Linux with BTF + libbpf1 (>= 1.0) for CO-RE, or python3-bcc + kernel headers for legacy SLE/openSUSE kernels.",
      note_pt: "Requer Linux com BTF + libbpf1 (>= 1.0) para CO-RE, ou python3-bcc + cabe\u00e7alhos do kernel em kernels antigos de SLE/openSUSE.",
      code: [
        "pip install sys-inspector",
        "sudo sys-inspector --mode daemon --once"
      ].join("\n")
    },
    vagrant: {
      title_en: "Disposable Two-VM Lab (Vagrant: si-server + si-agent)",
      title_pt: "Laborat\u00f3rio Descart\u00e1vel de 2 VMs (Vagrant: si-server + si-agent)",
      note_en: "Mounts source read-only, provisions TLS and onboarding bundle automatically with zero hardcoded secrets, and forwards the dashboard to https://127.0.0.1:8443.",
      note_pt: "Monta o c\u00f3digo somente leitura, provisiona TLS e pacote de onboarding sem segredos fixos e exp\u00f5e o painel em https://127.0.0.1:8443.",
      code: [
        "git clone https://github.com/mariosergiosl/sys-inspector.git",
        "cd sys-inspector/examples/lab-vagrant",
        "vagrant up"
      ].join("\n")
    }
  };

  var I18N_PT = {
    "nav.overview": "Vis\u00e3o Geral",
    "nav.positioning": "Posicionamento",
    "nav.modules": "M\u00f3dulos",
    "nav.principles": "Princ\u00edpios",
    "nav.distros": "Distros",
    "nav.install": "Instala\u00e7\u00e3o",
    "nav.commercial": "Comercial",
    "strip.01": "Vis\u00e3o Geral",
    "strip.pos": "Posicionamento",
    "strip.02": "M\u00f3dulos",
    "strip.03": "Princ\u00edpios",
    "strip.04": "Distribui\u00e7\u00f5es",
    "strip.05": "Instala\u00e7\u00e3o R\u00e1pida",
    "strip.06": "C\u00f3digo Aberto e Comercial",
    "hero.kicker": "LINUX eBPF FORENSE \u00b7 VERS\u00c3O 2.1.0",
    "hero.title.a": "Vis\u00e3o do kernel.",
    "hero.title.b": "Cust\u00f3dia verific\u00e1vel.",
    "hero.desc": "Plataforma Linux de inspe\u00e7\u00e3o de sistemas, seguran\u00e7a e forense digital com 85 sondas eBPF (CO-RE e BCC), cadeia de cust\u00f3dia assinada com carimbo de tempo RFC 3161, prioriza\u00e7\u00e3o de vulnerabilidades por execu\u00e7\u00e3o efetiva e 28 relat\u00f3rios t\u00e9cnicos e executivos.",
    "hero.cta.install": "Instalar v2.1.0",
    "hero.cta.docs": "Ler Documenta\u00e7\u00e3o",
    "hero.cta.github": "Ver no GitHub",
    "hero.spec": "LINUX x86_64 \u00b7 AGPL-3.0-ONLY \u00b7 6.507 TESTES APROVADOS",
    "hero.spec.link": "Ver os 15 alvos do OBS \u2193",
    "share.label": "Links",
    "share.copy": "Copiar URL",
    "tile.probes": "Sondas eBPF",
    "tile.engines": "Motores (CO-RE + BCC)",
    "tile.custody": "Assinatura (RSA-PSS + TSA)",
    "tile.reports": "Relat\u00f3rios",
    "tile.distros": "Alvos do OBS",
    "tile.tests.val": "6.507",
    "tile.tests": "Testes Passando",
    "tile.crypto": "Envelope (RSA + AES-GCM)",
    "tile.standards": "Feeds (KEV + EPSS + SBOM)",
    "tile.license": "N\u00facleo Aberto (Open Core)",
    "pos.h2.a": "Onde o Sys-Inspector",
    "pos.h2.b": "se posiciona.",
    "pos.lead": "Quatro disciplinas reunidas em um servidor Linux leve (SQLite ou PostgreSQL, sem cluster de busca), com fronteiras claras sobre o que atende e o que n\u00e3o substitui.",
    "pos.why.kicker": "POR QUE O SYS-INSPECTOR EXISTE",
    "pos.why.p1": "Com o avan\u00e7o da automa\u00e7\u00e3o e dos modelos de linguagem, inclusive executados localmente, qualquer servi\u00e7o Linux exposto sofre varredura e tentativa de explora\u00e7\u00e3o em escala e velocidade cada vez maiores. Manter a infraestrutura segura, em conformidade com normas de mercado e com visibilidade cont\u00ednua normalmente obriga as equipes a costurar quatro ou cinco ferramentas separadas: uma para telemetria, outra para vulnerabilidades em disco, outra para conformidade, outra para coleta forense e relat\u00f3rios manuais para a gest\u00e3o. Esse modelo fragmentado torna a opera\u00e7\u00e3o lenta, cara e imprecisa.",
    "pos.why.p2": "O Sys-Inspector foi constru\u00eddo a partir dessa lacuna: reunir observabilidade de kernel por eBPF, triagem forense com cadeia de cust\u00f3dia verific\u00e1vel, prioriza\u00e7\u00e3o de vulnerabilidades pelo que est\u00e1 em execu\u00e7\u00e3o e conformidade OpenSCAP em uma \u00fanica plataforma Linux, atendendo da opera\u00e7\u00e3o t\u00e9cnica (SRE, SOC e per\u00edcia) \u00e0 vis\u00e3o executiva e de auditoria.",
    "pos.col.cap": "Capacidade",
    "pos.col.edr": "EDR Propriet\u00e1rio",
    "pos.no": "N\u00e3o",
    "pos.addon": "M\u00f3dulo pago \u00e0 parte",
    "pos.r1.c": "Telemetria eBPF no kernel (CO-RE + BCC)",
    "pos.r1.si": "Nativo (85 sondas)",
    "pos.r1.w": "Logs / auditd",
    "pos.r1.f": "Nativo (runtime)",
    "pos.r1.o": "eBPF opcional",
    "pos.r1.v": "Consultas VQL",
    "pos.r1.t": "N\u00e3o (scan est\u00e1tico)",
    "pos.r1.a": "Linux Audit (auditd)",
    "pos.r1.e": "Sensor fechado",
    "pos.r2.c": "Cadeia de cust\u00f3dia verific\u00e1vel (RSA-PSS + RFC 3161 + CASE/UCO)",
    "pos.r2.si": "Nativo",
    "pos.r2.v": "Hash de artefatos",
    "pos.r3.c": "Vulnerabilidades por execu\u00e7\u00e3o efetiva (OVAL + KEV/EPSS + RAM)",
    "pos.r3.si": "Nativo (em mem\u00f3ria)",
    "pos.r3.w": "Invent\u00e1rio de pacotes",
    "pos.r3.o": "Somente invent\u00e1rio",
    "pos.r3.v": "VQL manual",
    "pos.r3.t": "Est\u00e1tico / SBOM",
    "pos.r3.a": "Checagem est\u00e1tica (Lynis)",
    "pos.r4.c": "Conformidade OpenSCAP + deriva + scripts de remedia\u00e7\u00e3o",
    "pos.r4.si": "Nativo (ARF)",
    "pos.r4.w": "Regras SCA",
    "pos.r4.o": "Consultas SQL",
    "pos.r4.v": "VQL manual",
    "pos.r4.t": "Checagens IaC / K8s",
    "pos.r4.a": "Auditoria (Lynis)",
    "pos.r5.c": "Relat\u00f3rios t\u00e9cnicos, executivos e GRC prontos",
    "pos.r5.si": "28 relat\u00f3rios prontos",
    "pos.r5.w": "Pain\u00e9is",
    "pos.r5.f": "Somente alertas",
    "pos.r5.o": "Backend externo",
    "pos.r5.v": "Notebooks",
    "pos.r5.t": "CLI / JSON / SARIF",
    "pos.r5.a": "Texto em CLI",
    "pos.r5.e": "Console em nuvem",
    "pos.r6.c": "Servidor \u00fanico leve (sem OpenSearch / cluster de busca)",
    "pos.r6.si": "SQLite / PostgreSQL",
    "pos.r6.w": "Cluster OpenSearch",
    "pos.r6.f": "SIEM / stack K8s",
    "pos.r6.o": "Servidor externo",
    "pos.r6.v": "Servidor \u00fanico",
    "pos.r6.t": "CLI / scanner CI",
    "pos.r6.a": "Local por host",
    "pos.r6.e": "Nuvem SaaS fechada",
    "pos.r7.c": "Bloqueio ativo no kernel / preven\u00e7\u00e3o (EDR)",
    "pos.r7.si": "Passivo por projeto",
    "pos.r7.w": "Resposta ativa",
    "pos.r7.f": "Sim (Tetragon)",
    "pos.r7.v": "Resposta ao vivo",
    "pos.r7.t": "Bloqueio em CI",
    "pos.r7.e": "Sim (EDR ativo)",
    "pos.r8.c": "Sistemas operacionais alvo",
    "pos.r8.si": "Linux e cont\u00eaineres (15 alvos do OBS)",
    "pos.r8.all": "Linux, Win, macOS",
    "pos.r8.f": "Linux / K8s",
    "pos.r8.t": "Imagens / FS / K8s",
    "pos.r8.a": "Linux / Unix",
    "pos.footnote": "As marcas pertencem aos respectivos titulares. O quadro reflete o escopo padr\u00e3o de cada projeto; o Sys-Inspector v2.1.0 observa cont\u00eaineres Docker e Podman em hosts Linux (enriquecimento nativo de pods Kubernetes est\u00e1 planejado para ap\u00f3s a v2.1.0).",
    "dl.kicker": "ARQUITETURA DE DETEC\u00c7\u00c3O EM TR\u00caS CAMADAS",
    "dl.h2.a": "Comportamental no n\u00facleo.",
    "dl.h2.b": "Heur\u00edstica e assinatura combinadas.",
    "dl.lead": "O Sys-Inspector n\u00e3o depende apenas de nomes de bin\u00e1rios ou hashes conhecidos. Tr\u00eas camadas complementares observam primitivas do kernel, pontuam o contexto de execu\u00e7\u00e3o e verificam assinaturas determin\u00edsticas.",
    "dl.l1.idx": "CAMADA 01 \u00b7 PRINCIPAL",
    "dl.l1.badge": "BASEADA EM TTP",
    "dl.l1.title": "Comportamental no Kernel",
    "dl.l1.desc": "85 sondas eBPF (CO-RE e BCC) e 18 detectores modulares observam a\u00e7\u00f5es no kernel independentemente do nome do processo: execu\u00e7\u00e3o em mem\u00f3ria (memfd + execveat), p\u00e1ginas W+X, shell reverso (dup2 + socket), setuid/setgid fora do gerenciador de pacotes, fuga de cont\u00eainer (setns/unshare) e PIDs ocultos.",
    "dl.l2.idx": "CAMADA 02 \u00b7 CONTEXTO",
    "dl.l2.badge": "HEUR\u00cdSTICA",
    "dl.l2.title": "Heur\u00edstica de Risco e Correla\u00e7\u00e3o",
    "dl.l2.desc": "Combina 32 bits de risco (src/core/risk.py), contexto de execu\u00e7\u00e3o (cont\u00eainer, SSH, sudo, bin\u00e1rio apagado em disco, utilit\u00e1rio renomeado) e regras de correla\u00e7\u00e3o entre processos e capturas, separando fato observado de confian\u00e7a heur\u00edstica.",
    "dl.l3.idx": "CAMADA 03 \u00b7 DETERMIN\u00cdSTICA",
    "dl.l3.badge": "ASSINATURA",
    "dl.l3.title": "Assinatura e Integridade",
    "dl.l3.desc": "Complementa a telemetria em tempo de execu\u00e7\u00e3o com varredura YARA em arquivos (yara_arquivos), bases OVAL multi-distro cruzadas com CISA KEV e EPSS, verifica\u00e7\u00e3o de integridade de pacotes (rpmverifyfile / dpkg) e hashes SHA-256.",
    "m01.cat": "Telemetria de Kernel",
    "m01.desc": "85 sondas kprobe e tracepoint em libbpf/CO-RE (sem compilador no host) com reserva BCC em kernels antigos de SLE e openSUSE.",
    "m02.cat": "Cadeia de Cust\u00f3dia",
    "m02.desc": "Hash can\u00f4nico encadeado, assinatura rsa-pss-sha256 verificada no servidor com prova de posse e carimbo de tempo opcional RFC 3161.",
    "m03.cat": "Vulnerabilidades",
    "m03.desc": "Cruzamento OVAL multi-distro, CISA KEV, EPSS e SSVC aproximado distinguindo pacote em disco de c\u00f3digo carregado em mem\u00f3ria ou escutando na rede.",
    "m04.cat": "Detec\u00e7\u00e3o Comportamental",
    "m04.desc": "Detectores modulares de processos ocultos, mem\u00f3ria W+X, execveat, bit setid, utilit\u00e1rio renomeado e persist\u00eancia, mapeados a MITRE ATT&CK e D3FEND.",
    "m05.cat": "Conformidade",
    "m05.desc": "Avalia\u00e7\u00e3o OpenSCAP (ARF) com detec\u00e7\u00e3o de deriva, scripts de remedia\u00e7\u00e3o e cruzamento de desvio est\u00e1tico com execu\u00e7\u00e3o observada.",
    "m06.cat": "Relat\u00f3rios",
    "m06.desc": "28 relat\u00f3rios multi-host e por host em HTML, CSV, JSON, CASE/UCO e vis\u00e3o executiva, com linha do tempo corrigida por desvio de rel\u00f3gio.",
    "m07.cat": "Seguran\u00e7a Corporativa",
    "m07.desc": "HTTPS obrigat\u00f3rio (TLS 1.2+), RBAC com TOTP e OIDC, mTLS por agente, prote\u00e7\u00e3o CSRF, auditoria de acesso encadeada e PostgreSQL.",
    "m08.cat": "Integra\u00e7\u00f5es",
    "m08.desc": "API REST p\u00fablica, Syslog CEF ass\u00edncrono, STIX 2.1, OCSF, SBOM (CycloneDX e SPDX), Prometheus /metrics e alertas Telegram.",
    "card.explore": "Explorar documenta\u00e7\u00e3o",
    "p.h2.a": "Constru\u00eddo para",
    "p.h2.b": "evid\u00eancia.",
    "p.lead": "Seis decis\u00f5es de engenharia que separam telemetria comum de uma ferramenta defens\u00e1vel em auditoria t\u00e9cnica e resposta a incidentes.",
    "p01.t": "Arquitetura pull-only",
    "p01.d": "O servidor nunca abre conex\u00e3o para o agente. O host inspecionado n\u00e3o exp\u00f5e porta de escuta nem servidor web.",
    "p02.t": "Envelope zero-knowledge",
    "p02.d": "Capturas s\u00e3o cifradas com AES-256-GCM e RSA-4096 antes de tocar o disco. A chave privada nunca entra no agente.",
    "p03.t": "Cust\u00f3dia verific\u00e1vel",
    "p03.d": "Encadeamento criptogr\u00e1fico desde o g\u00eanese, assinatura RSA-PSS conferida no servidor e carimbo RFC 3161 opcional.",
    "p04.t": "Prioridade por execu\u00e7\u00e3o",
    "p04.d": "Cruza pacotes instalados, CVEs, KEV e EPSS com processos efetivamente em mem\u00f3ria e sockets abertos no kernel.",
    "p05.t": "Superf\u00edcie m\u00ednima",
    "p05.d": "Pacotes separados por papel (base, agent, server) e cont\u00eainer do agente com capacidades m\u00ednimas, sem --privileged.",
    "p06.t": "Foco exclusivo em Linux",
    "p06.d": "Desenhado para profundidade no kernel Linux e distribui\u00e7\u00f5es corporativas, com n\u00facleo aberto sob AGPL-3.0-only.",
    "d.h2.a": "15 alvos do OBS.",
    "d.h2.b": "Suportadas e testadas.",
    "d.lead": "O servidor roda em SLE e openSUSE. Cada alvo abaixo tem reposit\u00f3rio pr\u00f3prio no OBS; o agente roda em m\u00e1quinas do laborat\u00f3rio com 13 deles, e os pacotes de todos os alvos foram instalados a partir dos reposit\u00f3rios de publica\u00e7\u00e3o.",
    "d.col1": "Fam\u00edlia SUSE",
    "d.col2": "Fam\u00edlia Debian",
    "d.col3": "Fam\u00edlia Red Hat",
    "d.role1": "Servidor + Agente",
    "d.role2": "Somente Agente \u00b7 .DEB",
    "d.role3": "Somente Agente \u00b7 .RPM",
    "i.h2.a": "Instale por",
    "i.h2.b": "papel.",
    "i.lead": "Selecione um canal na coluna esquerda para copiar os comandos exatos de instala\u00e7\u00e3o (OBS, DEB, RPM, Podman/Docker, PyPI ou Vagrant).",
    "i.sidebar": "Escolha o canal (clique)",
    "c.kicker": "AGPL-3.0-ONLY \u00b7 LICENCIAMENTO COMERCIAL E SUPORTE",
    "c.h2.a": "C\u00f3digo aberto no n\u00facleo.",
    "c.h2.b": "Pronto para empresas.",
    "c.desc": "Todo o n\u00facleo da v2.1.0 permanece aberto sob AGPL-3.0-only. Para licen\u00e7a comercial fora da AGPL, implanta\u00e7\u00e3o assistida, consultoria ou m\u00f3dulos corporativos futuros, fale diretamente pelo canal oficial.",
    "c.t1.title": "Community Core",
    "c.t1.badge": "AGPL-3.0-ONLY \u00b7 GRATUITO",
    "c.t1.1": "N\u00facleo completo v2.1.0: 85 sondas eBPF (CO-RE + BCC) e detectores modulares",
    "c.t1.2": "Cadeia de cust\u00f3dia com assinatura RSA-PSS e carimbo de tempo RFC 3161",
    "c.t1.3": "28 relat\u00f3rios t\u00e9cnicos e executivos, OpenSCAP ARF, OVAL + KEV/EPSS e SBOM",
    "c.t1.4": "Pacotes assinados GPG no OBS, cont\u00eaineres OCI, PyPI e laborat\u00f3rio Vagrant",
    "c.t2.title": "Commercial & Enterprise",
    "c.t2.badge": "LICEN\u00c7A E SUPORTE",
    "c.t2.1": "Licenciamento comercial fora da AGPL-3.0-only para uso propriet\u00e1rio ou embarcado",
    "c.t2.2": "Implanta\u00e7\u00e3o em escala, arquitetura, treinamento e suporte t\u00e9cnico direto",
    "c.t2.3": "M\u00f3dulos futuros: alta disponibilidade, campos e grupos de hosts e Kubernetes nativo",
    "c.t2.4": "M\u00f3dulo de triagem com LLM local (API compat\u00edvel com OpenAI, sem nuvem) e op\u00e7\u00e3o de appliance dedicado",
    "c.t2.5": "Sa\u00edda completa de dados para ferramentas de SIEM, SOAR e chamados, com guia de integra\u00e7\u00e3o",
    "c.btn.contact": "Contato Comercial",
    "c.btn.cla": "Acordo de Contribui\u00e7\u00e3o (CLA)",
    "c.btn.github": "Reposit\u00f3rio GitHub",
    "f.product": "Produto",
    "f.dist": "Distribui\u00e7\u00e3o",
    "f.gov": "Governan\u00e7a",
    "f.gov.lic": "Licen\u00e7a (AGPL-3.0-only)",
    "f.gov.cla": "Acordo de Contribui\u00e7\u00e3o (CLA)",
    "f.gov.tm": "Pol\u00edtica de Marca",
    "f.gov.sec": "Pol\u00edtica de Seguran\u00e7a",
    "f.gov.contrib": "Guia de Contribui\u00e7\u00e3o",
    "f.docs": "Documenta\u00e7\u00e3o Oficial (v2.1.0)",
    "f.doc.01": "In\u00edcio R\u00e1pido",
    "f.doc.02": "Instala\u00e7\u00e3o e Configura\u00e7\u00e3o",
    "f.doc.03": "Interface do Relat\u00f3rio",
    "f.doc.04": "Motor de Relat\u00f3rios",
    "f.doc.05": "Metodologia Forense e Captura",
    "f.doc.06": "Seguran\u00e7a e Auditoria",
    "f.doc.07": "Conformidade e Normas",
    "f.doc.08": "API P\u00fablica e Integra\u00e7\u00f5es",
    "f.doc.09": "Decis\u00f5es de Arquitetura (ADR)",
    "f.doc.10": "Equipes e Casos de Uso",
    "f.doc.11": "Infraestrutura e Dimensionamento",
    "f.doc.12": "Matriz de Testes",
    "f.doc.13": "Manual do Operador e Playbooks",
    "f.doc.14": "Refer\u00eancia de Configura\u00e7\u00e3o e CLI"
  };

  var originals = {};
  var currentLang = "en";
  var currentTab = "suse";

  function captureOriginals() {
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute("data-i18n");
      if (!(key in originals)) {
        originals[key] = nodes[i].textContent;
      }
    }
  }

  function applyLang(lang) {
    currentLang = lang === "pt" ? "pt" : "en";
    document.documentElement.lang = currentLang === "pt" ? "pt-BR" : "en";
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute("data-i18n");
      if (currentLang === "pt" && I18N_PT[key]) {
        nodes[i].textContent = I18N_PT[key];
      } else if (originals[key]) {
        nodes[i].textContent = originals[key];
      }
    }
    var docLinks = document.querySelectorAll("a[data-href-en][data-href-pt]");
    for (var j = 0; j < docLinks.length; j++) {
      docLinks[j].setAttribute(
        "href",
        currentLang === "pt" ? docLinks[j].getAttribute("data-href-pt") : docLinks[j].getAttribute("data-href-en")
      );
    }
    var btn = document.getElementById("lang-toggle");
    if (btn) {
      btn.textContent = currentLang === "pt" ? "EN" : "PT-BR";
    }
    renderInstallTab(currentTab);
    try {
      localStorage.setItem("si_site_lang", currentLang);
    } catch (e) {
      /* ignore storage restrictions */
    }
  }

  function applyTheme(theme) {
    var t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.setAttribute("aria-label", t === "light" ? "Switch to dark theme" : "Switch to light theme");
      btn.textContent = t === "light" ? "DARK" : "LIGHT";
    }
    try {
      localStorage.setItem("si_site_theme", t);
    } catch (e) {
      /* ignore storage restrictions */
    }
  }

  function renderInstallTab(key) {
    currentTab = INSTALL_SNIPPETS[key] ? key : "suse";
    var data = INSTALL_SNIPPETS[currentTab];
    var tabs = document.querySelectorAll(".install-tab");
    for (var i = 0; i < tabs.length; i++) {
      var selected = tabs[i].getAttribute("data-tab") === currentTab;
      tabs[i].setAttribute("aria-selected", selected ? "true" : "false");
    }
    var titleEl = document.getElementById("install-title");
    var codeEl = document.getElementById("install-code");
    var noteEl = document.getElementById("install-note");
    if (titleEl) {
      titleEl.textContent = currentLang === "pt" ? data.title_pt : data.title_en;
    }
    if (codeEl) {
      codeEl.textContent = data.code;
    }
    if (noteEl) {
      noteEl.textContent = currentLang === "pt" ? data.note_pt : data.note_en;
    }
  }

  function copyText(text, button) {
    if (!text) {
      return;
    }
    var done = function () {
      var prev = button.textContent;
      button.textContent = currentLang === "pt" ? "COPIADO" : "COPIED";
      setTimeout(function () {
        button.textContent = prev;
      }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(done);
    } else {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
      } catch (e) {
        /* ignore */
      }
      document.body.removeChild(ta);
      done();
    }
  }

  function buildRuler() {
    var container = document.getElementById("ruler-ticks");
    if (!container) {
      return;
    }
    for (var p = 0; p <= 100; p += 2) {
      var tick = document.createElement("span");
      var isMajor = p % 10 === 0;
      tick.className = isMajor ? "ruler-tick major" : "ruler-tick";
      tick.style.top = p + "%";
      container.appendChild(tick);
      if (isMajor && p > 0 && p < 100) {
        var lbl = document.createElement("span");
        lbl.className = "ruler-tick-num";
        lbl.style.top = p + "%";
        lbl.textContent = String(p).padStart(2, "0");
        container.appendChild(lbl);
      }
    }
  }

  function updateScrollSpy() {
    var doc = document.documentElement;
    var scrollTop = window.pageYOffset || doc.scrollTop || 0;
    var maxScroll = Math.max(1, doc.scrollHeight - window.innerHeight);
    var pct = Math.min(100, Math.max(0, Math.round((scrollTop / maxScroll) * 100)));

    var ind = document.getElementById("ruler-indicator");
    var pctEl = document.getElementById("ruler-pct");
    if (ind) {
      ind.style.top = pct + "%";
    }
    if (pctEl) {
      pctEl.textContent = String(pct).padStart(3, "0") + " %";
    }

    var sections = document.querySelectorAll("section[data-spy]");
    var activeId = "overview";
    for (var i = 0; i < sections.length; i++) {
      var rect = sections[i].getBoundingClientRect();
      if (rect.top <= 140) {
        activeId = sections[i].id;
      }
    }

    var links = document.querySelectorAll(".nav-link, .ruler-nav a");
    for (var j = 0; j < links.length; j++) {
      var target = links[j].getAttribute("href");
      links[j].classList.toggle("active", target === "#" + activeId);
    }
  }

  function initReveal() {
    var items = document.querySelectorAll(".reveal");
    if (!("IntersectionObserver" in window)) {
      for (var i = 0; i < items.length; i++) {
        items[i].classList.add("visible");
      }
      return;
    }
    var io = new IntersectionObserver(
      function (entries) {
        for (var j = 0; j < entries.length; j++) {
          if (entries[j].isIntersecting) {
            entries[j].target.classList.add("visible");
            io.unobserve(entries[j].target);
          }
        }
      },
      { threshold: 0.08 }
    );
    for (var k = 0; k < items.length; k++) {
      io.observe(items[k]);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    captureOriginals();
    buildRuler();
    initReveal();

    var savedTheme = "dark";
    var savedLang = "en";
    try {
      savedTheme = localStorage.getItem("si_site_theme") || "dark";
      savedLang = localStorage.getItem("si_site_lang") || "en";
    } catch (e) {
      /* ignore */
    }
    applyTheme(savedTheme);
    applyLang(savedLang);

    var themeBtn = document.getElementById("theme-toggle");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme");
        applyTheme(cur === "light" ? "dark" : "light");
      });
    }

    var langBtn = document.getElementById("lang-toggle");
    if (langBtn) {
      langBtn.addEventListener("click", function () {
        applyLang(currentLang === "pt" ? "en" : "pt");
      });
    }

    var tabs = document.querySelectorAll(".install-tab");
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].addEventListener("click", function (ev) {
        renderInstallTab(ev.currentTarget.getAttribute("data-tab"));
      });
    }

    var copyInstallBtn = document.getElementById("copy-install-btn");
    if (copyInstallBtn) {
      copyInstallBtn.addEventListener("click", function () {
        var codeEl = document.getElementById("install-code");
        copyText(codeEl ? codeEl.textContent : "", copyInstallBtn);
      });
    }

    var copyUrlBtn = document.getElementById("copy-repo-url");
    if (copyUrlBtn) {
      copyUrlBtn.addEventListener("click", function () {
        copyText("https://github.com/mariosergiosl/sys-inspector", copyUrlBtn);
      });
    }

    window.addEventListener("scroll", updateScrollSpy, { passive: true });
    window.addEventListener("resize", updateScrollSpy, { passive: true });
    updateScrollSpy();
  });
})();
