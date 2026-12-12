# Laboratório descartável com Vagrant (`sys-inspector`)

Este diretório sobe duas máquinas virtuais openSUSE Leap 15.6 em rede privada local para testar o `sys-inspector` de ponta a ponta sem alterar a estação local:

- **`si-server`** (`192.168.56.10`): servidor com HTTPS na porta `8443`, encaminhada para `127.0.0.1:8443` no host.
- **`si-agent`** (`192.168.56.11`): agente com motor eBPF CO-RE (ou BCC como reserva se o kernel não expuser BTF), provisionado automaticamente via `init-agent --bundle`.

Nenhum segredo (token, senha ou chave privada) fica gravado neste diretório: o `init-server` gera credenciais aleatórias na subida e grava o pacote de entrada em `.lab-state/` (ignorado pelo Git).

## Pré-requisitos

- Vagrant (`>= 2.3`)
- VirtualBox ou libvirt/KVM

## Como subir o laboratório

Se estiver executando a partir de `examples/lab-vagrant/` dentro do repositório:

```bash
vagrant up
```

Se estiver executando a partir de outra pasta, informe o caminho do repositório via `SI_REPO_DIR`:

```bash
SI_REPO_DIR=/caminho/para/sys-inspector vagrant up
```

No Windows PowerShell:

```powershell
$env:SI_REPO_DIR = 'C:\caminho\para\sys-inspector'
vagrant up
```

## Opções por variável de ambiente

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `SI_DB` | `sqlite` | Banco do servidor: `sqlite` (subida rápida) ou `postgresql`. |
| `SI_VAGRANT_BOX` | `opensuse/Leap-15.6.x86_64` | Box Vagrant utilizada nas duas VMs. |
| `SI_SERVER_IP` | `192.168.56.10` | IP privado da VM do servidor. |
| `SI_AGENT_IP` | `192.168.56.11` | IP privado da VM do agente. |
| `SI_REPO_DIR` | `../..` | Caminho do repositório `sys-inspector` montado em modo somente leitura nas VMs. |

## Acesso ao painel e testes

1. Consulte a senha inicial gerada na VM do servidor:
   ```bash
   vagrant ssh si-server -c "sudo cat /etc/sys-inspector/dashboard-password"
   ```
2. Abra `https://127.0.0.1:8443` no navegador e entre com o usuário `admin`.
3. Para validar as detecções no agente, acione um cenário pelo painel ou diretamente na VM (o agente do laboratório é provisionado com `daemon.allow_scenarios: true`; fora dele, o cenário vem desligado):
   ```bash
   vagrant ssh si-agent -c "sudo bash /usr/share/sys-inspector/tools/chaos_maker.sh --all --duration 60"
   ```

## Encerramento

```bash
vagrant destroy -f
```
