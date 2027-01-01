# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/packages.py
# DESCRIPTION: Installed packages and the packages in use (C-067, C-069).
#
#              The agent sends facts; the server builds the SBOM (CycloneDX,
#              SPDX) and crosses the packages with vulnerability data (D-040,
#              D-041). This collector gathers:
#
#              - the installed packages (rpm or dpkg), in compact rows;
#              - the identity of the distribution (/etc/os-release: ID,
#                VERSION_ID, CPE_NAME), which picks the vulnerability feed;
#              - for each package, the processes running a binary or a library
#                that belongs to it (read from /proc/PID/exe and maps);
#              - the processes that still map a file already removed from
#                disk: the old copy of an updated library, still vulnerable in
#                memory even with the package fixed.
#
#              Every external call has a time limit, and a failure is recorded
#              in the block, never raised: the inventory must not cost the
#              capture.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil
import subprocess
import time

# Fields of each package row, in the order they go in the capture. A row as a
# list, not a dictionary, because a host has 1500 to 3000 packages and the name
# of each field repeated in every row would triple the size.
CAMPOS = ("name", "epoch", "version", "release", "arch", "vendor", "license",
          "installtime", "sigkey")

PRAZO_S = 30          # maximum time of each rpm or dpkg call
LOTE_DE_CAMINHOS = 200  # paths per rpm -qf call
MAX_BYTES_DO_LOTE = 100000  # characters of the paths of one call
# [F-643] Of the files one common user maps, in all its processes together.
MAX_LINHAS_POR_USUARIO = 500000
MOTIVO_USO = "arquivos em uso: %d processos de usuarios comuns nao lidos, acima do limite por usuario"
MAX_PIDS = 20         # processes listed per package (the total goes in "n")
PROC = "/proc"

# rpm -qa format: one package per line, fields separated by tabs.
# %{EPOCH} comes out "(none)" when the package has no epoch. The last field is the
# header signature ("RSA/SHA256, <date>, Key ID <16 hex>"), which gives the
# key that signed the package: the openSUSE OVAL requires a package signed with
# its key ("is signed with openSUSE key"), and without this data the definition
# cannot be evaluated. Measured on rpm 4.14.3 of Leap 15.6 on 2026-11-25: 0.56 s
# for 2269 packages.
FORMATO_RPM = ("%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t"
               "%{VENDOR}\\t%{LICENSE}\\t%{INSTALLTIME}\\t"
               "%|RSAHEADER?{%{RSAHEADER:pgpsig}}:{%|DSAHEADER?{%{DSAHEADER:pgpsig}}:{(none)}|}|"
               "\\n")
FORMATO_DPKG = "${Package}\\t${Version}\\t${Architecture}\\t${Maintainer}\\n"

# rpm pseudo-packages that hold GPG keys, not installed software.
IGNORADOS = ("gpg-pubkey",)

# Cache of file owners, valid while the manager database does not
# change: each capture only queries the new paths.
_DONOS = {}
_MARCA_DO_BANCO = [None]

BANCOS_RPM = ("/usr/lib/sysimage/rpm", "/var/lib/rpm")
BANCO_DPKG = "/var/lib/dpkg/status"


def _rodar(cmd, prazo=PRAZO_S):
    """Runs without a shell; returns (code, output). A failure becomes (-1, reason)."""
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=prazo)
        return r.returncode, r.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, "tempo esgotado (%ds)" % prazo
    except OSError as exc:
        return -1, str(exc)


def ler_os_release(caminho="/etc/os-release"):
    """
    ID, VERSION_ID, ID_LIKE, CPE_NAME and PRETTY_NAME from /etc/os-release.

    They are what the server uses to pick the product vulnerability file:
    the readable name ("openSUSE Leap 15.6") is not a usable key.
    """
    dados = {}
    try:
        with open(caminho, "r", encoding="utf-8", errors="replace") as arq:
            for linha in arq:
                linha = linha.strip()
                if "=" not in linha or linha.startswith("#"):
                    continue
                chave, valor = linha.split("=", 1)
                if chave in ("ID", "VERSION_ID", "ID_LIKE", "CPE_NAME",
                             "PRETTY_NAME"):
                    dados[chave.lower()] = valor.strip().strip('"').strip("'")
    except (IOError, OSError):
        pass
    return dados


def gerenciador():
    """'rpm', 'dpkg' or None, by the database present and the binary in PATH."""
    if shutil.which("rpm") and any(os.path.isdir(b) for b in BANCOS_RPM):
        rc, _ = _rodar(["rpm", "-q", "rpm"], prazo=10)
        if rc == 0:
            return "rpm"
    if shutil.which("dpkg-query") and os.path.isfile(BANCO_DPKG):
        return "dpkg"
    return None


def marca_do_banco(tipo):
    """Date and size of the database files: they change when a package changes."""
    alvos = []
    if tipo == "rpm":
        for base in BANCOS_RPM:
            if os.path.isdir(base):
                try:
                    alvos += [os.path.join(base, n) for n in sorted(os.listdir(base))]
                except OSError:
                    alvos.append(base)      # cannot be listed: its own date still changes
                break
    elif tipo == "dpkg":
        alvos = [BANCO_DPKG]
    marca = []
    for alvo in alvos:
        try:
            st = os.stat(alvo)
            marca.append((alvo, st.st_mtime, st.st_size))
        except OSError:
            pass
    return tuple(marca)


def chave_da_assinatura(texto):
    """
    The 16 hexadecimal digits after "Key ID", in lowercase, or "".

    "RSA/SHA256, Mon Oct 13 11:48:16 2025, Key ID 70af9e8139db7c82" (rpm 4.14.3,
    measured on 2026-11-25). An unsigned package comes out "(none)" and becomes "".
    """
    marca = "Key ID "
    if marca not in (texto or ""):
        return ""
    chave = texto.split(marca, 1)[1].strip().split()[0].lower()
    return chave if all(c in "0123456789abcdef" for c in chave) else ""


def ler_saida_rpm(texto):
    """rpm -qa lines in the FORMATO_RPM format, without the pseudo-packages."""
    itens = []
    for linha in texto.splitlines():
        partes = linha.split("\t")
        if len(partes) != len(CAMPOS) or partes[0] in IGNORADOS:
            continue
        nome, epoch, versao, release, arch, vendor, licenca, instalado, sig = partes
        try:
            instalado = int(instalado)
        except ValueError:
            instalado = None
        itens.append([nome, "" if epoch == "(none)" else epoch, versao,
                      release, arch, "" if vendor == "(none)" else vendor,
                      "" if licenca == "(none)" else licenca, instalado,
                      chave_da_assinatura(sig)])
    return itens


def ler_saida_dpkg(texto):
    """
    dpkg-query lines in the FORMATO_DPKG format.

    The Debian version is [epoch:]upstream[-revision]; the revision is the last
    hyphen, because upstream may have hyphens too.
    """
    itens = []
    for linha in texto.splitlines():
        partes = linha.split("\t")
        if len(partes) != 4 or not partes[0]:
            continue
        nome, completa, arch, mantenedor = partes
        epoch, resto = "", completa
        if ":" in resto:
            epoch, resto = resto.split(":", 1)
        versao, release = resto, ""
        if "-" in resto:
            versao, release = resto.rsplit("-", 1)
        itens.append([nome, epoch, versao, release, arch, mantenedor, "", None, ""])
    return itens


def listar_pacotes(tipo):
    """(items, error): the installed packages, sorted by name and architecture."""
    if tipo == "rpm":
        rc, saida = _rodar(["rpm", "-qa", "--queryformat", FORMATO_RPM])
        if rc != 0:
            return [], "rpm -qa: %s" % saida.strip()[:200]
        itens = ler_saida_rpm(saida)
    elif tipo == "dpkg":
        rc, saida = _rodar(["dpkg-query", "-W", "-f", FORMATO_DPKG])
        if rc != 0:
            return [], "dpkg-query: %s" % saida.strip()[:200]
        itens = ler_saida_dpkg(saida)
    else:
        return [], "sem gerenciador de pacotes reconhecido (rpm ou dpkg)"
    itens.sort(key=lambda i: (i[0], i[4] or ""))
    return itens, None


def _apagado(alvo, *do_processo):
    """
    [F-652] Whether the file of a link that ends in " (deleted)" left the disk. A file may have
    that very name: then it is on the disk, with the same device and inode.
    """
    try:
        st = os.stat(alvo)
    except (OSError, ValueError):
        return True
    return (st.st_dev, st.st_ino) != tuple(do_processo)


def exe_apagado(alvo, link):
    """The same, from the link /proc/PID/exe, which reaches the file even after it left the disk."""
    try:
        st = os.stat(link)
    except OSError:
        return True
    return _apagado(alvo, st.st_dev, st.st_ino)


def _apagado_no_mapa(caminho, partes):
    """The same, from the device (major:minor) and inode of a line of /proc/PID/maps."""
    try:
        maior, menor = [int(p, 16) for p in partes[3].split(":")]
        return _apagado(caminho, os.makedev(maior, menor), int(partes[4]))
    except (ValueError, AttributeError):
        return True


def _dono_do_pid(proc, nome):
    try:
        return os.stat(os.path.join(proc, nome)).st_uid
    except OSError:
        return 0


def arquivos_em_uso(proc=PROC, cortes=None):
    """
    {path: {"pids": set, "exe": bool, "apagado": bool}} of the live processes.

    Reads /proc/PID/exe and /proc/PID/maps. A mapping marked "(deleted)" is a
    file that left the disk and stays in the process memory.

    PARAMETER cortes: list that receives the pid of each process of a common user whose maps
        were not read, above MAX_LINHAS_POR_USUARIO.
    """
    from src.collectors.tetos_da_captura import Tetos
    tetos, linhas, cortes = Tetos(), {}, [] if cortes is None else cortes
    uso = {}

    def anota(caminho, pid, exe=False, apagado=False):
        reg = uso.setdefault(caminho, {"pids": set(), "exe": False,
                                       "apagado": False})
        reg["pids"].add(pid)
        reg["exe"] = reg["exe"] or exe
        reg["apagado"] = reg["apagado"] or apagado

    try:
        nomes = os.listdir(proc)
    except OSError:
        return uso
    for nome in nomes:
        if not nome.isdigit():
            continue
        pid = int(nome)
        dono = tetos.dono(_dono_do_pid(proc, nome))
        try:
            alvo = os.readlink(os.path.join(proc, nome, "exe"))
            apagado = alvo.endswith(" (deleted)")
            if apagado:
                apagado = exe_apagado(alvo, os.path.join(proc, nome, "exe"))
            if apagado:
                alvo = alvo[:-len(" (deleted)")]
            if alvo.startswith("/"):
                anota(alvo, pid, exe=True, apagado=apagado)
        except OSError:
            pass
        if dono != 0 and linhas.get(dono, 0) >= MAX_LINHAS_POR_USUARIO:
            cortes.append(pid)
            continue
        try:
            with open(os.path.join(proc, nome, "maps"), "r", encoding="utf-8",
                      errors="replace", newline="\n") as arq:
                for linha in arq:
                    linhas[dono] = linhas.get(dono, 0) + 1
                    partes = linha.split(None, 5)
                    if len(partes) < 6:
                        continue
                    caminho = partes[5].strip()
                    apagado = caminho.endswith(" (deleted)") and _apagado_no_mapa(caminho, partes)
                    if apagado:
                        caminho = caminho[:-len(" (deleted)")]
                    if (caminho.startswith("/") and not caminho.startswith(
                            ("/dev/", "/proc/", "/sys/", "/memfd:"))):
                        anota(caminho, pid, apagado=apagado)
        except (IOError, OSError):
            pass
    return uso


# [F-571] Listening addresses listed per process. With 10, the eleventh port of a program
# did not differ from the reference machine. Written in the block ("listening_max"), so the
# comparison knows when a list was cut.
MAX_ENDERECOS = 1000


def _endereco_hex(texto):
    """
    "0100007F:0016" from /proc/net/tcp into ("127.0.0.1", 22).

    The address comes in 32-bit words in the host native order (one for
    IPv4, four for IPv6); the port, in plain hexadecimal.
    """
    import socket
    import struct
    ip_hex, porta_hex = texto.split(":")
    palavras = [ip_hex[i:i + 8] for i in range(0, len(ip_hex), 8)]
    crus = b"".join(struct.pack("=I", int(p, 16)) for p in palavras)
    if len(crus) == 4:
        ip = socket.inet_ntoa(crus)
    elif len(crus) == 16:
        ip = socket.inet_ntop(socket.AF_INET6, crus)
    else:
        raise ValueError("endereco de tamanho inesperado: %r" % texto)
    return ip, int(porta_hex, 16)


def ler_sockets_em_escuta(texto, protocolo):
    """
    {inode: "tcp 0.0.0.0:22"} from the lines of /proc/net/<protocol>.

    TCP: state 0A (LISTEN). UDP: state 07 with a zeroed remote address, the
    socket bound to a port and waiting for datagrams. A line out of format is
    ignored.
    """
    escuta = {}
    for linha in texto.splitlines()[1:]:
        campos = linha.split()
        if len(campos) < 10:
            continue
        local, remoto, estado, inode = campos[1], campos[2], campos[3], campos[9]
        if protocolo.startswith("tcp") and estado != "0A":
            continue
        if protocolo.startswith("udp") and (estado != "07" or set(
                remoto.split(":")[0]) != {"0"}):
            continue
        try:
            ip, porta = _endereco_hex(local)
        except (ValueError, OSError):
            continue
        # [AUD-098] Port 0 receives nothing: a UDP socket not yet bound.
        if porta == 0:
            continue
        nome = "%s %s:%d" % (protocolo.rstrip("6"), "[%s]" % ip if ":" in ip else ip, porta)
        if inode != "0":
            escuta[inode] = nome
    return escuta


def sockets_em_escuta(proc=PROC):
    """
    {pid: ["tcp 0.0.0.0:22", ...]} of the processes with a listening socket now.

    Unlike the 'listening' signal of the probes, which records only the socket opened
    for listening DURING the window: here the services that were already
    listening before (sshd, for example) are included too. It says whether a
    vulnerable package in use is exposed on the network.
    """
    por_inode = {}
    for protocolo in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(os.path.join(proc, "net", protocolo), "r", encoding="utf-8",
                      errors="replace") as arq:
                por_inode.update(ler_sockets_em_escuta(arq.read(), protocolo))
        except (IOError, OSError):
            continue
    if not por_inode:
        return {}
    resultado = {}
    try:
        nomes = os.listdir(proc)
    except OSError:
        return {}
    for nome in nomes:
        if not nome.isdigit():
            continue
        pasta = os.path.join(proc, nome, "fd")
        try:
            descritores = os.listdir(pasta)
        except OSError:
            continue
        enderecos = set()
        for fd in descritores:
            try:
                alvo = os.readlink(os.path.join(pasta, fd))
            except OSError:
                continue
            if alvo.startswith("socket:[") and alvo[8:-1] in por_inode:
                enderecos.add(por_inode[alvo[8:-1]])
        if enderecos:
            resultado[nome] = sorted(enderecos)[:MAX_ENDERECOS]
    return resultado


def ler_donos_rpm(caminhos, saida, marcador):
    """
    Owner of each path in the output of
    'rpm -qf --qf "%{NAME}\\n" c1 MARCADOR c2 MARCADOR ...'.

    Measured on rpm 4.14.3 (Leap 15.6, 2026-11-25): the owner goes to stdout, one per
    line; a file without owner comes out as "file X is not owned by any package",
    also on stdout; a file of two packages comes out in two lines; a nonexistent
    path only goes to stderr, and stdout loses alignment. That is why each
    path is followed by the MARCADOR, a file without owner: the lines before each
    marker message belong to the path in that position. A package name
    has no space; a line with a space is a message.
    """
    grupos, atual = [], []
    for linha in saida.splitlines():
        linha = linha.strip()
        if not linha:
            continue
        if marcador in linha:
            grupos.append(atual)
            atual = []
        else:
            atual.append(linha)
    if len(grupos) != len(caminhos):
        # An answer outside the measured format: nothing is attributed by guess.
        return dict((c, None) for c in caminhos)
    donos = {}
    for caminho, linhas in zip(caminhos, grupos):
        nomes = [l for l in linhas if " " not in l]
        donos[caminho] = nomes[0] if nomes else None
    return donos


def _consultar_donos_rpm(lote):
    """Runs rpm -qf for a batch with the marker interleaved."""
    import tempfile
    existentes = [c for c in lote if os.path.exists(c)]
    donos = dict((c, None) for c in lote)
    if not existentes:
        return donos
    fd, marcador = tempfile.mkstemp(prefix="si-marcador-")
    os.close(fd)
    try:
        args = []
        for caminho in existentes:
            args += [caminho, marcador]
        env = dict(os.environ, LC_ALL="C", LANG="C")
        try:
            r = subprocess.run(["rpm", "-qf", "--queryformat", "%{NAME}\\n"] + args,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=PRAZO_S, env=env)
            saida = r.stdout.decode("utf-8", "replace")
        except (subprocess.TimeoutExpired, OSError):
            return {}       # no answer: asked again in the next capture
        donos.update(ler_donos_rpm(existentes, saida, marcador))
    finally:
        try:
            os.unlink(marcador)
        except OSError:
            pass
    return donos


def ler_saida_dpkg_s(texto):
    """
    {path: package} from the output of "dpkg -S" with several paths: one line
    "package[:arch][, other]: path" per path found; diversion
    lines are left out (the same ones integrity._parse_dpkg_search ignores).
    """
    donos = {}
    for linha in (texto or "").splitlines():
        if not linha or linha.startswith("diversion") or ": " not in linha:
            continue
        esquerda, caminho = linha.split(": ", 1)
        pacote = esquerda.split(",")[0].split(":")[0].strip()
        if pacote and caminho.strip() and caminho.strip() not in donos:
            donos[caminho.strip()] = pacote
    return donos


def _consultar_donos_dpkg(lote):
    """
    Owner of each path of the batch in a single "dpkg -S" call (AUD-096: before
    it was one subprocess per path, thousands per capture on Debian and Ubuntu).

    [F-645] The same query as the check of setuid files, which takes the name of a file as
    text: "/tmp/*" was a pattern, and gave the owner of another file. Empty when dpkg did not
    answer: it is asked again in the next capture.
    """
    from src.collectors.integrity import _lote_dpkg
    return _lote_dpkg(lote) or {}


def donos_dos_arquivos(tipo, caminhos):
    """{path: package or None}, querying only what is not in the cache."""
    marca = marca_do_banco(tipo)
    if marca != _MARCA_DO_BANCO[0]:
        _DONOS.clear()
        _MARCA_DO_BANCO[0] = marca
    # [F-643] Only the paths in use now stay in memory: programs of ever new names made it grow.
    pedidos = set(caminhos)
    for caminho in [c for c in _DONOS if c not in pedidos]:
        del _DONOS[caminho]
    # [F-662] A line break in the name mixes with the lines of the answer; no package has one.
    faltam = sorted(c for c in pedidos if c not in _DONOS and "\n" not in c)
    lote, tamanho = [], 0
    for caminho in faltam + [None]:
        if lote and (caminho is None or len(lote) >= LOTE_DE_CAMINHOS or tamanho > MAX_BYTES_DO_LOTE):
            if tipo == "rpm":
                _DONOS.update(_consultar_donos_rpm(lote))
            elif tipo == "dpkg":
                _DONOS.update(_consultar_donos_dpkg(lote))
            lote, tamanho = [], 0
        if caminho is not None:
            lote.append(caminho)
            tamanho += len(caminho)
    return {c: _DONOS.get(c) for c in pedidos}


def pacotes_em_uso(tipo, uso, escutando=None):
    """
    {pacote: {"pids": [..], "n": total, "exe": bool, "apagado": bool,
    "escuta": [enderecos]}}.

    "exe": some process runs a binary of the package. "apagado": some
    process still uses a copy removed from disk of a package file.
    "escuta": listening addresses of ALL processes of the package, not just of
    the MAX_PIDS listed; and those listening come first in the pids list (AUD-096:
    with the cut, a listening service of a common library vanished from the tab).
    """
    escutando = escutando or {}
    donos = donos_dos_arquivos(tipo, list(uso))
    por_pacote = {}
    for caminho, reg in uso.items():
        pacote = donos.get(caminho)
        if not pacote:
            continue
        alvo = por_pacote.setdefault(pacote, {"pids": set(), "exe": False,
                                              "apagado": False})
        alvo["pids"] |= reg["pids"]
        alvo["exe"] = alvo["exe"] or reg["exe"]
        alvo["apagado"] = alvo["apagado"] or reg["apagado"]
    saida = {}
    for pacote, reg in por_pacote.items():
        pids = sorted(reg["pids"], key=lambda p: (str(p) not in escutando, p))
        escuta = sorted(set(e for p in pids for e in escutando.get(str(p), [])))
        saida[pacote] = {"pids": pids[:MAX_PIDS], "n": len(pids),
                         "exe": reg["exe"], "apagado": reg["apagado"], "escuta": escuta}
    return saida


def collect_packages(config=None):
    """
    "packages" block of the capture.

    Turned off by packages.enabled: false in the config. Any failure is
    recorded in "erro", with what could be gathered.
    """
    cfg = (config or {}).get("packages", {}) or {}
    if cfg.get("enabled", True) is False:
        return {"enabled": False}
    inicio = time.time()
    bloco = {"enabled": True, "fields": list(CAMPOS),
             "os": ler_os_release(), "collected_at": inicio}
    erros = []
    tipo = gerenciador()
    bloco["manager"] = tipo
    itens, erro = listar_pacotes(tipo)
    if erro:
        erros.append(erro)
    bloco["items"] = itens
    bloco["count"] = len(itens)
    # Listening before use: the per-package use needs it (AUD-096).
    try:
        bloco["listening"], bloco["listening_max"] = sockets_em_escuta(), MAX_ENDERECOS
    except Exception as exc:
        bloco["listening"] = {}
        erros.append("sockets em escuta: %s" % exc)
    try:
        cortes = []
        bloco["in_use"] = (pacotes_em_uso(tipo, arquivos_em_uso(cortes=cortes), bloco["listening"])
                           if tipo else {})
        if cortes:
            erros.append(MOTIVO_USO % len(cortes))
    except Exception as exc:   # the inventory does not take down the capture
        bloco["in_use"] = {}
        erros.append("pacotes em uso: %s" % exc)
    if erros:
        bloco["error"] = "; ".join(erros)
    bloco["duration_s"] = round(time.time() - inicio, 2)
    return bloco
