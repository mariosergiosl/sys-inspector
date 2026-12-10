# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/pacotes_requisitos.py
# DESCRIPTION: What must be installed on the host for each collection or
#              scenario that depends on an external tool, and the command that
#              installs it, per distribution family. A single source for the
#              reason the agent returns, the Compliance screen and the
#              Capabilities screen: the screen says what is missing, where and how to solve it.
#
#              Package names checked on 2026-12-04 in the repositories of the
#              lab VMs (openSUSE Leap 15.6, Debian 13, Ubuntu 24.04,
#              Rocky 9.9, Fedora 45, Amazon Linux 2023, Oracle Linux 9.5,
#              AlmaLinux 10.3), by installation or by querying the repository.
#              Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

SUSE = "suse"
RPM = "rpm"
DEBIAN = "debian"
UBUNTU = "ubuntu"

INSTALADOR = {SUSE: "zypper install", RPM: "dnf install", DEBIAN: "apt install",
              UBUNTU: "apt install"}

# item -> (what it is for, {family: packages}). Family missing: the package does not
# exist in its repositories.
REQUISITOS = {
    "oscap": ("avaliacao de conformidade (OpenSCAP)",
              {SUSE: "openscap-utils", RPM: "openscap-scanner",
               DEBIAN: "openscap-scanner", UBUNTU: "openscap-scanner"}),
    "conteudo-scap": ("conteudo SCAP da distribuicao (perfis e regras)",
                      {SUSE: "scap-security-guide", RPM: "scap-security-guide",
                       DEBIAN: "ssg-base ssg-debian", UBUNTU: "ssg-base ssg-debderived"}),
    "gcc": ("cenario de teste: compilar os binarios do cenario",
            {SUSE: "gcc", RPM: "gcc", DEBIAN: "gcc", UBUNTU: "gcc"}),
    "podman": ("cenario de teste: conteiner",
               {SUSE: "podman", RPM: "podman", DEBIAN: "podman", UBUNTU: "podman"}),
    "docker": ("cenario de teste: conteiner (alternativa ao podman)", {}),
    "tc": ("cenario de teste: controle de trafego",
           {SUSE: "iproute2", RPM: "iproute-tc", DEBIAN: "iproute2", UBUNTU: "iproute2"}),
    "iptables": ("cenario de teste: regra de firewall",
                 {SUSE: "iptables", RPM: "iptables-nft", DEBIAN: "iptables",
                  UBUNTU: "iptables"}),
    "chattr": ("cenario de teste: atributo imutavel",
               {SUSE: "e2fsprogs", RPM: "e2fsprogs", DEBIAN: "e2fsprogs", UBUNTU: "e2fsprogs"}),
    "sudo": ("cenario de teste: elevacao",
             {SUSE: "sudo", RPM: "sudo", DEBIAN: "sudo", UBUNTU: "sudo"}),
    "yara": ("deteccao por regras YARA (modulo yara-python)",
             {SUSE: "python3-yara", RPM: "python3-yara", DEBIAN: "python3-yara",
              UBUNTU: "python3-yara"}),
    "python3": ("cenario de teste: scripts do cenario",
                {SUSE: "python3", RPM: "python3", DEBIAN: "python3", UBUNTU: "python3"}),
}

# Exceptions measured on 2026-12-04: the package does not exist in the enabled
# repositories of that distribution. (item, word in the distribution name, sentence)
SEM_PACOTE = (
    ("podman", "amzn", "o Amazon Linux 2023 nao publica o podman"),
    ("yara", "amzn", "o Amazon Linux 2023 nao publica o python3-yara"),
    ("yara", "rocky", "python3-yara ausente nos repositorios padrao do Rocky; "
                      "habilitar um repositorio que o publique antes de instalar"),
    ("yara", "alma", "python3-yara ausente nos repositorios padrao do AlmaLinux; "
                     "habilitar um repositorio que o publique antes de instalar"),
)


def familia(texto):
    """Package family from the os-release ID or the distribution name."""
    t = (texto or "").lower()
    if "suse" in t or t.startswith("sle") or "sles" in t:
        return SUSE
    if "ubuntu" in t:
        return UBUNTU
    if "debian" in t:
        return DEBIAN
    if any(n in t for n in ("rhel", "red hat", "rocky", "alma", "oracle",
                            "centos", "fedora", "amazon", "amzn")) or \
            re.search(r"\bol\b", t):
        return RPM
    return None


def _sem_pacote(item, texto):
    t = (texto or "").lower().replace("amazon", "amzn")
    return next((frase for i, chave, frase in SEM_PACOTE if i == item and chave in t), None)


def instrucao(item, texto_distro):
    """
    Sentence with the package and the command that installs the item on this distribution, or the
    reason there is no package. Unknown distribution: lists the names per
    family, for the installer to choose.
    """
    # [AUD-215] Sentence in the request language (the agent, with no request, stays in pt).
    from src.core.i18n import t, traduzir_frase
    uso, pacotes = REQUISITOS.get(item, (item, {}))
    uso = t(uso)
    excecao = _sem_pacote(item, texto_distro)
    if excecao:
        # [AUD-221] The catalogue key is the whole sentence ("yara: <motivo>.").
        return traduzir_frase("%s: %s." % (item, excecao))
    fam = familia(texto_distro)
    if fam and pacotes.get(fam):
        return t("%s (%s): instalar no host com '%s %s'.") % (
            item, uso, INSTALADOR[fam], pacotes[fam])
    if pacotes:
        return t("%s (%s): pacote %s.") % (item, uso, "; ".join(
            t("%s em %s") % (p, f) for f, p in sorted(pacotes.items())))
    return t("%s (%s): sem pacote indicado.") % (item, uso)
