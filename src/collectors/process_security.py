# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/process_security.py
# DESCRIPTION: Ambiente de risco e privilegio efetivo de cada processo: uma
#              lista FECHADA de variaveis de ambiente (LD_PRELOAD, LD_AUDIT e
#              semelhantes) e as capabilities efetivas, NoNewPrivs e Seccomp de
#              /proc/<pid>/status.
#
# WHY:         Parte 4.1 A da auditoria externa v1.4.1 (2026-11-20). Um
#              LD_PRELOAD no ambiente de um processo injeta codigo em tudo que
#              ele executa, e uma conta comum com CAP_SYS_ADMIN e root sem uid
#              0; nenhum dos dois aparecia na captura.
#
# PRIVACIDADE: do environ so ficam as chaves da lista fechada. Segredo de
#              aplicacao (AWS_SECRET_ACCESS_KEY, senhas em variavel) nunca
#              entra na captura, nem o nome dele.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import os

from src.core.textos_do_agente import MOLDE_ARQUIVO_DE_CREDENCIAL

from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SEV_LOW,
                               SRC_HEURISTIC, CONF_CONFIRMED, CONF_HEURISTIC)

LOG = logging.getLogger("ProcSecurity")

PROC = "/proc"

# Variaveis que mudam o que o processo carrega ou executa. Lista fechada: o
# resto do ambiente e descartado na leitura.
AMBIENTE_DE_RISCO = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH",
                     "PROMPT_COMMAND", "BASH_ENV", "HISTFILE", "HISTSIZE")
# As que injetam biblioteca em tudo que o processo executa.
AMBIENTE_DE_INJECAO = ("LD_PRELOAD", "LD_AUDIT")

MAX_ENVIRON = 64 * 1024
MAX_VALOR = 300

# Bits de capability de alto impacto (include/uapi/linux/capability.h).
CAPS_ALTAS = {
    1: "CAP_DAC_OVERRIDE",
    # CAP_DAC_READ_SEARCH le qualquer arquivo (o shadow inclusive) e
    # CAP_SETUID vira qualquer uid: equivalentes a root (AUD-058).
    2: "CAP_DAC_READ_SEARCH",
    7: "CAP_SETUID",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    16: "CAP_SYS_MODULE",
    19: "CAP_SYS_PTRACE",
    21: "CAP_SYS_ADMIN",
    39: "CAP_BPF",
}


# As de rede sao comuns em servico legitimo sem root (systemd-networkd,
# resolvedores, ferramentas de diagnostico): sozinhas, o achado fica Low. As
# demais equivalem a root e o achado e High.
CAPS_DE_REDE = ("CAP_NET_ADMIN", "CAP_NET_RAW")


def severidade_das_caps(caps):
    """High com capability equivalente a root; Low so com as de rede."""
    if any(c not in CAPS_DE_REDE for c in caps or []):
        return SEV_HIGH
    return SEV_LOW if caps else None


def ler_ambiente_de_risco(bruto):
    """
    Variaveis da lista fechada encontradas num environ (bytes separados por NUL).

    PARAMETER bruto: conteudo de /proc/<pid>/environ, ou None.
    Devolve dict nome -> valor (truncado); None quando bruto e None.
    """
    if bruto is None:
        return None
    achadas = {}
    for item in bruto[:MAX_ENVIRON].split(b"\0"):
        if b"=" not in item:
            continue
        nome, valor = item.split(b"=", 1)
        nome = nome.decode("ascii", "replace")
        if nome in AMBIENTE_DE_RISCO:
            achadas[nome] = valor.decode("utf-8", "replace")[:MAX_VALOR]
    return achadas


def ler_status_seguranca(texto):
    """
    Capabilities efetivas, NoNewPrivs e Seccomp de /proc/<pid>/status.

    Devolve dict com cap_eff (hex), caps_altas (nomes), no_new_privs e seccomp
    (inteiros, ou None quando o kernel nao traz a linha); None sem texto.
    """
    if texto is None:
        return None
    campos = {}
    for linha in texto.splitlines():
        if ":" in linha:
            chave, valor = linha.split(":", 1)
            campos[chave.strip()] = valor.strip()
    cap_eff = campos.get("CapEff")
    try:
        bits = int(cap_eff, 16) if cap_eff else 0
    except ValueError:
        bits = 0
        cap_eff = None

    def _inteiro(nome):
        try:
            return int(campos[nome])
        except (KeyError, ValueError):
            return None
    return {"cap_eff": cap_eff,
            "caps_altas": [n for b, n in sorted(CAPS_ALTAS.items())
                           if bits & (1 << b)],
            "no_new_privs": _inteiro("NoNewPrivs"),
            "seccomp": _inteiro("Seccomp")}


def _le(caminho, binario=False):
    """Conteudo de um arquivo de /proc, ou None quando nao pode ser lido."""
    try:
        with open(caminho, "rb" if binario else "r") as fh:
            return fh.read(MAX_ENVIRON) if binario else fh.read()
    except (IOError, OSError):
        return None


TIPOS_DE_NAMESPACE = ("user", "mnt", "net", "pid", "ipc", "uts", "cgroup")


def ler_namespaces(pid, raiz=PROC):
    """
    Namespaces de um processo: tipo -> identificador ("mnt:[4026531840]").

    Devolve None quando nenhum pode ser lido (processo encerrado, sem
    permissao).
    """
    ns = {}
    for tipo in TIPOS_DE_NAMESPACE:
        try:
            ns[tipo] = os.readlink("%s/%s/ns/%s" % (raiz, pid, tipo))
        except (OSError, AttributeError):
            continue
    return ns or None


_CACHE_INIT = {"quando": 0.0, "ns": None}


def namespaces_do_init(validade=30.0):
    """
    Namespaces do PID 1, lidos uma vez por captura.

    Eram lidos de novo para cada processo (sete readlink por PID, a toa:
    o PID 1 nao muda de namespace durante uma captura) (AUD-061).
    """
    import time
    agora = time.monotonic()
    if _CACHE_INIT["ns"] is None or agora - _CACHE_INIT["quando"] > validade:
        _CACHE_INIT["ns"] = ler_namespaces(1)
        _CACHE_INIT["quando"] = agora
    return _CACHE_INIT["ns"]


def namespaces_diferentes(do_processo, do_init):
    """
    Tipos em que o processo esta num namespace diferente do PID 1.

    Dado de inventario, sem achado: servicos do systemd com PrivateTmp ou
    ProtectSystem ja rodam em namespace de montagem proprio, e conteiner
    diverge em quase todos. O valor esta em ler junto com o contexto (Parte
    4.1 A da auditoria). None quando um dos dois nao foi lido.
    """
    if not do_processo or not do_init:
        return None
    return sorted(t for t, v in do_processo.items()
                  if t in do_init and do_init[t] != v)


def coletar_do_processo(pid, raiz=PROC):
    """(ambiente_de_risco, seguranca) de um PID; cada um pode ser None."""
    return (ler_ambiente_de_risco(_le("%s/%d/environ" % (raiz, pid), True)),
            ler_status_seguranca(_le("%s/%d/status" % (raiz, pid))))


# Arquivos de credencial e quem tem motivo para abri-los (C-040). Programa
# fora da lista que abre /etc/shadow na janela e leitura de hash de senha.
ARQUIVOS_DE_CREDENCIAL = ("/etc/shadow", "/etc/gshadow", "/etc/security/opasswd")
MEDIADORES_DE_CREDENCIAL = (
    "sshd", "login", "su", "sudo", "sudo-rs", "sudoedit", "passwd", "chpasswd",
    "chage", "useradd", "usermod", "userdel", "groupadd", "groupmod",
    "groupdel", "gpasswd", "newgrp", "vipw", "vigr", "pwck", "grpck",
    "pwconv", "pwunconv", "grpconv", "unix_chkpwd", "unix2_chkpwd", "sssd",
    "sssd_be", "nscd", "systemd", "systemd-logind", "systemd-userdbd",
    "gdm", "gdm-session-worker", "lightdm", "sddm", "polkitd", "cron",
    "crond", "atd", "dovecot", "saslauthd", "shadow", "pam_tally2",
    "faillock", "rpm", "zypper", "dnf", "yum", "apt", "dpkg")


# [AUD-058] So conta como mediador o executavel instalado num diretorio do
# sistema. Um "sshd" copiado para /tmp ou /dev/shm tem o mesmo nome.
DIRS_DE_MEDIADOR = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/",
                    "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/")


def _programa(proc):
    """
    Nome do executavel que o processo de fato roda.

    Vem do caminho do executavel (/proc/<pid>/exe, gravado como exe_path) e
    so na falta dele do argv[0]: o argv[0] e escolhido por quem executa
    (exec -a sshd ...) e bastava para entrar na lista de mediadores (AUD-058).

    Com exe_path presente, devolve "" (nenhum mediador) quando o binario foi
    apagado do disco, roda de memoria (/memfd:) ou fica fora de
    DIRS_DE_MEDIADOR: nesses tres casos o nome nao prova o programa.
    """
    exe = (proc.get("exe_path") or "").strip()
    if exe:
        if (exe.startswith("/memfd:") or exe.endswith(" (deleted)")
                or not exe.startswith(DIRS_DE_MEDIADOR)):
            return ""
        return os.path.basename(exe)
    texto = (proc.get("cmd") or "").strip()
    if texto.startswith("sshd:"):
        return "sshd"
    return os.path.basename(texto.split()[0]) if texto else ""


def _e_o_proprio_agente(pid):
    """
    O agente le o shadow para o inventario de contas; nao e achado.

    Pelo PID do proprio processo, e nao pela linha de comando: qualquer
    programa com "main.py --mode" na linha escapava (AUD-058).
    """
    try:
        return int(pid) == os.getpid()
    except (TypeError, ValueError):
        return False


def collect_process_security(processos):
    """
    Achados a partir do que a arvore ja coletou (env_risco e seguranca).

    - Conta nao root com capability de alto impacto: High, confirmado (o
      kernel declarou a capability); Low quando sao so as de rede.
    - LD_PRELOAD ou LD_AUDIT no ambiente: Medium, heuristico (ha usos
      legitimos, como fakeroot e alocadores de memoria).

    PARAMETER processos: dict pid -> dados do processo (captura serializada).
    """
    achados = []
    for pid, proc in (processos or {}).items():
        if not isinstance(proc, dict):
            continue
        cmd = (proc.get("cmd") or "")[:160]
        seg = proc.get("seguranca") or {}
        try:
            uid = int(proc.get("uid"))
        except (TypeError, ValueError):
            uid = None
        if uid not in (None, 0) and seg.get("caps_altas"):
            achados.append(Finding(
                title="Non-root process holds high-impact capabilities (PID %s)"
                      % pid,
                severity=severidade_das_caps(seg["caps_altas"]),
                source=SRC_HEURISTIC, category="privilege",
                target="pid:%s" % pid,
                description=("Process of uid %d runs with %s. These capabilities "
                             "give root-level power without uid 0 (module "
                             "loading, reading other processes, raw network, "
                             "bypassing file permissions)."
                             % (uid, ", ".join(seg["caps_altas"]))),
                evidence={"pid": pid, "uid": uid, "cmd": cmd,
                          "cap_eff": seg.get("cap_eff"),
                          "no_new_privs": seg.get("no_new_privs"),
                          "seccomp": seg.get("seccomp")},
                technique="T1548", confidence=CONF_CONFIRMED))
        abertos = [f for f in (proc.get("open_files") or [])
                   if str(f) in ARQUIVOS_DE_CREDENCIAL]
        programa = _programa(proc)
        if abertos and programa not in MEDIADORES_DE_CREDENCIAL \
                and not _e_o_proprio_agente(pid):
            achados.append(Finding(
                title="Credential file opened by an unexpected program (PID %s)"
                      % pid,
                severity=SEV_HIGH, source=SRC_HEURISTIC, category="credentials",
                target="pid:%s" % pid,
                description=("%s opened %s during the capture. Only "
                             "authentication and account tools have a reason to "
                             "read password hashes; any other program doing it "
                             "is a credential dump candidate."
                             % (programa or "?", ", ".join(sorted(set(abertos))))),
                evidence={"pid": pid, "cmd": cmd, "files": sorted(set(abertos))},
                technique="T1003.008", confidence=CONF_HEURISTIC))
            # [F-480] Molde e partes ao lado do texto em ingles: a tela monta
            # titulo e descricao no idioma do pedido.
            molde_t, molde_d = MOLDE_ARQUIVO_DE_CREDENCIAL
            achados[-1].textos = {
                "title": [molde_t, [str(pid)]],
                "description": [molde_d, [programa or "?", ", ".join(sorted(set(abertos)))]]}
        env = proc.get("env_risco") or {}
        injecao = dict((k, v) for k, v in env.items()
                       if k in AMBIENTE_DE_INJECAO and v)
        if injecao:
            achados.append(Finding(
                title="Library injection variable in process environment "
                      "(PID %s)" % pid,
                severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="process",
                target="pid:%s" % pid,
                description=("%s loads the listed library into every program "
                             "this process starts. Legitimate tools use it "
                             "(fakeroot, memory allocators); a library from a "
                             "writable directory or unknown to the host is "
                             "injection." % " and ".join(sorted(injecao))),
                evidence={"pid": pid, "cmd": cmd, "variables": injecao},
                technique="T1574.006", confidence=CONF_HEURISTIC))
    return achados
