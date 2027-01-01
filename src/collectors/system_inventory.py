# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ===============================================================================
# FILE: src/collectors/system_inventory.py
# DESCRIPTION: Collects static system information (OS, Hardware, Network, Disk).
#              Serves as the initial snapshot data for the report.
#
#              UPDATED v0.70.03:
#              - FIX: Restored 'generated' key for html_report compatibility (Critical).
#              - FEAT: Physical Network Drop detection (CRC/Frame errors).
#              - MAINTAINED: Full logic from v0.61/v0.79.00.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import socket
import platform
import subprocess
import datetime
import time
import re
import struct
import threading

# Deadline of each name lookup (getfqdn, getaddrinfo, reverse DNS).
PRAZO_RESOLUCAO_S = 3.0
# [F-675] Of all of them in a capture: with DNS down, one deadline per address added up to 54 seconds.
PRAZO_DOS_NOMES_S = 9.0
# import glob


# ------------------------------------------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------------------------------------------

def collect_host_names():
    """
    Gathers ALL the names this host is known by.

    A host rarely has a single name: there is the short name, the resolved FQDN,
    the /etc/hosts aliases and the names reverse DNS returns for each
    interface address. In an investigation this matters because the same host
    shows up with different names in the logs of different systems, and correlating
    those records requires knowing all of them.

    Returns (principal, lista_completa_ordenada).
    """
    nomes = set()
    fim = time.monotonic() + PRAZO_DOS_NOMES_S
    curto = socket.gethostname()
    if curto:
        nomes.add(curto)

    principal = ""
    try:
        # Resolution with a deadline (AUD-021): getfqdn and gethostbyaddr have no
        # timeout of their own, and a DNS that was down held the capture for tens
        # of seconds, one resolver deadline per address.
        principal = _com_prazo(socket.getfqdn) or ""
        if principal:
            nomes.add(principal)
    except Exception:
        principal = curto

    # Aliases declared locally for the host itself.
    try:
        with open("/etc/hosts", "r", errors="replace") as handle:
            for linha in handle:
                linha = linha.split("#", 1)[0].strip()
                if not linha:
                    continue
                partes = linha.split()
                if len(partes) > 1 and (curto in partes[1:] or principal in partes[1:]):
                    nomes.update(partes[1:])
    except Exception:
        pass

    # Reverse DNS of the interface addresses.
    try:
        enderecos = _com_prazo(lambda: socket.getaddrinfo(curto, None)) or []
        for endereco in sorted(set(info[4][0] for info in enderecos))[:16]:
            resta = fim - time.monotonic()
            if resta <= 0:
                break
            reverso = _com_prazo(lambda e=endereco: socket.gethostbyaddr(e), min(resta, PRAZO_RESOLUCAO_S))
            if not reverso:
                continue
            nome, aliases, _ = reverso
            nomes.add(nome)
            nomes.update(aliases or [])
    except Exception:
        pass

    nomes.discard("localhost")
    nomes.discard("")
    if not principal:
        principal = curto
    return principal, sorted(nomes)


def _com_prazo(funcao, prazo=PRAZO_RESOLUCAO_S):
    """
    Runs a function in a thread and waits at most prazo seconds.

    Returns the result, or None on error or timeout. A thread that stays
    stuck in the resolver is a daemon and does not hold up the agent exit.
    """
    resultado = {}

    def alvo():
        try:
            resultado["v"] = funcao()
        except Exception:
            pass
    t = threading.Thread(target=alvo)
    t.daemon = True
    t.start()
    t.join(prazo)
    return resultado.get("v")


def _run_cmd(cmd):
    """
    Executes a shell command and returns the output string.

    Args:
        cmd (list): List of command arguments.

    Returns:
        str: Stdout content or "N/A" on failure.
    """
    try:
        # timeout: without it a hung lsblk or ip held up the capture (AUD-021).
        return subprocess.check_output(
            cmd,
            stderr=subprocess.DEVNULL,
            universal_newlines=True,
            errors="replace",
            timeout=10
        ).strip()
    except Exception:
        return "N/A"


def _get_physical_net_errors():
    """
    [v0.70 NEW] Parses /proc/net/dev to find physical layer errors.
    Returns a dict mapping interface -> error_count (if > 0).
    """
    phy_issues = {}
    try:
        with open("/proc/net/dev", "r", errors="replace") as f:
            lines = f.readlines()

        # Skip header lines (first 2)
        for line in lines[2:]:
            parts = line.strip().split(':')
            if len(parts) < 2: continue

            iface = parts[0].strip()
            # Stats are in the second part, split by whitespace
            stats = parts[1].split()
            # RX fields: [0]bytes [1]packets [2]errs [3]drop [4]fifo [5]frame [6]compressed [7]multicast
            # We focus on CRC/Frame/Fifo which are definitely HW/Driver issues
            if len(stats) >= 8:
                try:
                    rx_errs = int(stats[2])
                    # rx_drop = int(stats[3]) # Ignored here (logical drops)
                    rx_fifo = int(stats[4])
                    rx_frame = int(stats[5])

                    hw_errors = rx_errs + rx_fifo + rx_frame
                    # TX: [8]bytes [9]packets [10]errs [11]drop [12]fifo
                    # [13]colls [14]carrier. Only reception was added up
                    # (AUD-021); errors, fifo and carrier on transmission are
                    # also link or driver failures.
                    if len(stats) >= 15:
                        hw_errors += (int(stats[10]) + int(stats[12])
                                      + int(stats[14]))

                    if hw_errors > 0:
                        phy_issues[iface] = hw_errors
                except ValueError:
                    pass
    except Exception:
        pass
    return phy_issues


# ------------------------------------------------------------------------------
# OS & HARDWARE COLLECTORS
# ------------------------------------------------------------------------------
def get_os_info():
    """Retrieves Operating System details."""
    principal, todos = collect_host_names()
    d = {
        "hostname": socket.gethostname(),
        "fqdn": principal,
        "hostnames": todos,
        "kernel": platform.release(),
        "uptime": "N/A",
        "os_pretty_name": ""
    }

    # Try /etc/os-release
    try:
        if os.path.exists("/etc/os-release"):
            with open("/etc/os-release", "r", errors="replace") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        d["os_pretty_name"] = line.split("=", 1)[1].strip().strip('"')
                        break
    except Exception: pass

    # Fallback to /etc/issue
    if not d["os_pretty_name"] and os.path.exists("/etc/issue"):
        try:
            with open("/etc/issue", "r", errors="replace") as f:
                d["os_pretty_name"] = f.read().split('\\')[0].strip()
        except Exception: pass

    if not d["os_pretty_name"]:
        d["os_pretty_name"] = f"{platform.system()} {platform.release()}"

    # Uptime
    try:
        with open("/proc/uptime", "r", errors="replace") as f:
            up_seconds = float(f.read().split()[0])
            d["uptime"] = str(datetime.timedelta(seconds=int(up_seconds)))
    except Exception: pass

    return d


# /proc/cpuinfo keys that name the processor, per architecture. Only
# "model name" was read (x86), and ARM, POWER and s390x came out "Unknown CPU"
# (AUD-021).
CHAVES_MODELO_CPU = ("model name", "Hardware", "Model", "cpu model", "cpu",
                     "machine", "Processor")


def modelo_da_cpu(texto):
    """Processor name read from /proc/cpuinfo, or "" if there is none."""
    campos = {}
    for linha in (texto or "").splitlines():
        if ":" not in linha:
            continue
        chave, valor = linha.split(":", 1)
        chave = chave.strip()
        if chave not in campos and valor.strip():
            campos[chave] = valor.strip()
    for chave in CHAVES_MODELO_CPU:
        if chave in campos:
            return campos[chave]
    return ""


def get_hw_info():
    """Retrieves basic Hardware details (CPU/RAM)."""
    d = {"cpu": "Unknown CPU", "mem_mb": 0}

    # CPU Model
    try:
        with open("/proc/cpuinfo", "r", errors="replace") as f:
            d["cpu"] = modelo_da_cpu(f.read()) or d["cpu"]
    except Exception: pass

    # Memory
    try:
        with open("/proc/meminfo", "r", errors="replace") as f:
            for line in f:
                if "MemTotal" in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        d["mem_mb"] = int(int(parts[1]) / 1024)
                    break
    except Exception: pass

    return d


# ------------------------------------------------------------------------------
# NETWORK COLLECTOR
# ------------------------------------------------------------------------------
def get_net_info():
    """Retrieves Network Interfaces, IPs, Gateway, and DNS."""

    # [v0.70] Check Physical Errors
    phy_errors = _get_physical_net_errors()

    net_data = {
        "interfaces": [],
        "gateway": "N/A",
        "dns": [],
        "phy_errors": phy_errors,
        "has_phy_issues": len(phy_errors) > 0
    }

    # Interfaces & IPs
    try:
        with open("/proc/net/dev", "r", errors="replace") as f:
            lines = f.readlines()[2:]
            for line in lines:
                if ":" in line:
                    iface = line.split(":")[0].strip()
                    if iface == "lo": continue

                    # All addresses, v4 and v6 (AUD-021): it was only the
                    # first IPv4, and the secondary one or the IPv6 of the interface
                    # did not show. "ip" is still the first IPv4,
                    # for the reports that already read it.
                    ip_out = _run_cmd(["ip", "-o", "addr", "show", iface])
                    enderecos = enderecos_da_interface(ip_out)
                    ip = next((e for e in enderecos if ":" not in e), "N/A")

                    net_data["interfaces"].append({"name": iface, "ip": ip,
                                                   "addresses": enderecos})
    except Exception: pass

    # Gateway
    try:
        route_out = _run_cmd(["ip", "route", "show", "default"])
        match = re.search(r"default via ([0-9\.]+)", route_out)
        if match:
            net_data["gateway"] = match.group(1)
    except Exception: pass

    # [AUD-037, RFC 3227] Full routing table, ARP cache and interfaces in
    # promiscuous mode, read from /proc and /sys with no subprocess. Until 2026-11-23
    # only the default route was collected, and compliance said "Covered". None when
    # the source cannot be read (not captured), an empty list when it was read and
    # there was nothing (D-020).
    # [F-571] Only inventory: a list cut at _MAX_LINHAS_REDE says so in the block itself.
    totais = {}
    for nome, arquivo, ler, cabecalho in (("routes", "route", ler_rotas_v4, 1), ("routes6", "ipv6_route", ler_rotas_v6, 0),
                                          ("arp", "arp", ler_arp, 1)):
        texto = _le_proc("/proc/net/" + arquivo)
        net_data[nome] = ler(texto)
        linhas = (texto or "").count("\n") - cabecalho
        if linhas > _MAX_LINHAS_REDE - cabecalho:
            totais[nome] = linhas
    if totais:
        net_data["network_totals"] = totais
    # [F-370] Physical and virtual ones separated: a container bridge end
    # (veth, docker0, podman0) is promiscuous by construction, and flagging it together
    # with a physical card in promiscuous mode was noise.
    promisc = interfaces_promiscuas([i["name"] for i in net_data["interfaces"]])
    if promisc is None:
        net_data["promiscuous"] = None
        net_data["promiscuous_virtual"] = None
    else:
        net_data["promiscuous"] = [n for n in promisc if not _e_virtual(n)]
        net_data["promiscuous_virtual"] = [n for n in promisc if _e_virtual(n)]

    # DNS
    try:
        if os.path.exists("/etc/resolv.conf"):
            with open("/etc/resolv.conf", "r", errors="replace") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) > 1:
                            net_data["dns"].append(parts[1])
    except Exception: pass

    return net_data


# ------------------------------------------------------------------------------
# ROUTES, ARP AND PROMISCUOUS MODE (read from /proc and /sys)
# ------------------------------------------------------------------------------
IFF_PROMISC = 0x100
_MAX_LINHAS_REDE = 4096


def _le_proc(caminho):
    """Text of a /proc file, or None when it cannot be read."""
    try:
        with open(caminho, "r", errors="replace") as fh:
            return fh.read()
    except (IOError, OSError):
        return None


def _ipv4_hex(valor):
    """
    IPv4 address from /proc/net/route.

    The kernel writes the 32-bit value in the host NATIVE order; packing with
    "=I" returns the bytes as they are in memory, which is the network order of the
    address. The fixed little-endian computation reversed the IPs on s390x
    (AUD-059).
    """
    try:
        n = int(valor, 16)
        return socket.inet_ntoa(struct.pack("=I", n))
    except (ValueError, struct.error, OSError):
        return None


def _ipv6_hex(valor):
    """Endereco IPv6 de /proc/net/ipv6_route (32 digitos hex)."""
    if len(valor) != 32:
        return None
    try:
        return socket.inet_ntop(socket.AF_INET6, bytes.fromhex(valor))
    except (ValueError, OSError):
        return None


def enderecos_da_interface(saida_ip):
    """Addresses (v4 and v6, no prefix) from the output of "ip -o addr show"."""
    # Optional prefix: on a point-to-point interface (tun, ppp) the local address
    # comes without "/n" ("inet 10.0.0.2 peer 10.0.0.1/32") and was lost (AUD-059).
    return re.findall(r"\binet6?\s+([0-9A-Fa-f:.]+)(?:/|\s)", saida_ip or "")


def ler_rotas_v4(texto):
    """
    IPv4 routes from /proc/net/route: interface, destination, mask, gateway.

    PARAMETER texto: file content, or None (returns None).
    """
    if texto is None:
        return None
    rotas = []
    for linha in texto.splitlines()[1:_MAX_LINHAS_REDE]:
        c = linha.split()
        if len(c) < 8:
            continue
        rotas.append({"iface": c[0], "destination": _ipv4_hex(c[1]),
                      "gateway": _ipv4_hex(c[2]), "mask": _ipv4_hex(c[7]),
                      "metric": int(c[6]) if c[6].isdigit() else None})
    return rotas


def ler_rotas_v6(texto):
    """Rotas IPv6 de /proc/net/ipv6_route: destino/prefixo, proximo salto."""
    if texto is None:
        return None
    rotas = []
    for linha in texto.splitlines()[:_MAX_LINHAS_REDE]:
        c = linha.split()
        if len(c) < 10:
            continue
        try:
            prefixo = int(c[1], 16)
        except ValueError:
            continue
        rotas.append({"iface": c[9], "destination": "%s/%d"
                      % (_ipv6_hex(c[0]), prefixo),
                      "next_hop": _ipv6_hex(c[4])})
    return rotas


def ler_arp(texto):
    """ARP cache from /proc/net/arp: address, MAC and interface."""
    if texto is None:
        return None
    vizinhos = []
    for linha in texto.splitlines()[1:_MAX_LINHAS_REDE]:
        c = linha.split()
        if len(c) < 6:
            continue
        vizinhos.append({"ip": c[0], "mac": c[3], "iface": c[5],
                         "complete": c[2] != "0x0"})
    return vizinhos


def _e_virtual(nome, raiz="/sys/class/net"):
    """
    Interface with no physical device (veth, bridge, tun): it has no
    "device" entry in /sys/class/net/<name>.
    """
    return not os.path.exists(os.path.join(raiz, nome, "device"))


def interfaces_promiscuas(nomes, raiz="/sys/class/net"):
    """
    Interfaces with IFF_PROMISC set (capture of other traffic, ATT&CK T1040).

    Returns None when no interface can be read.
    """
    lidas = 0
    promiscuas = []
    for nome in nomes or []:
        try:
            with open(os.path.join(raiz, nome, "flags"), "r", errors="replace") as fh:
                flags = int(fh.read().strip(), 16)
        except (IOError, OSError, ValueError):
            continue
        lidas += 1
        if flags & IFF_PROMISC:
            promiscuas.append(nome)
    return promiscuas if lidas else None


# ------------------------------------------------------------------------------
# STORAGE COLLECTOR (Enhanced)
# ------------------------------------------------------------------------------
def get_storage_info():
    """Retrieves Block Device topology using lsblk and /proc/mounts."""
    # Use -P for key="value" pairs, easier to parse correctly
    cmd = ["lsblk", "-P", "-o", "NAME,KNAME,PKNAME,MODEL,SERIAL,SIZE,TYPE,FSTYPE,UUID,MOUNTPOINT,HCTL"]
    out = _run_cmd(cmd)

    all_devices = {}
    mount_map = {}

    # 1. Parse lsblk output flat list
    for line in out.splitlines():
        d = {}
        for m in re.finditer(r'(\w+)="([^"]*)"', line):
            d[m.group(1).lower()] = m.group(2)

        kname = d.get('kname')
        if not kname: continue
        if not d.get('hctl'): d['hctl'] = ""

        d['children'] = []
        all_devices[kname] = d

        if d.get('mountpoint'):
            mount_map[d['mountpoint']] = d

    # 2. ENRICHMENT: Fallback to /proc/mounts
    try:
        with open("/proc/mounts", "r", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3: continue

                dev_path = parts[0]
                mount_point = parts[1]

                if mount_point in mount_map: continue

                matched_dev = None
                base_name = os.path.basename(dev_path)

                if base_name in all_devices:
                    matched_dev = all_devices[base_name]
                elif dev_path.startswith("/dev/mapper/"):
                    try:
                        real_path = os.path.realpath(dev_path)
                        real_base = os.path.basename(real_path)
                        if real_base in all_devices:
                            matched_dev = all_devices[real_base]
                    except Exception: pass

                if matched_dev:
                    if not matched_dev.get('mountpoint'):
                        matched_dev['mountpoint'] = mount_point
                    mount_map[mount_point] = matched_dev
    except Exception:
        pass

    # 3. Build Hierarchy
    roots = []
    for kname, dev in all_devices.items():
        pkname = dev.get('pkname')

        if not dev.get('hctl') and pkname and pkname in all_devices:
            dev['hctl'] = all_devices[pkname].get('hctl', '')

        if pkname and pkname in all_devices:
            all_devices[pkname]['children'].append(dev)
        else:
            roots.append(dev)

    return {"roots": roots, "mounts": mount_map}


# ------------------------------------------------------------------------------
# MAIN AGGREGATOR
# ------------------------------------------------------------------------------
def collect_full_inventory():
    """
    Aggregates all system info into a single dictionary.
    """
    return {
        "os": get_os_info(),
        "hw": get_hw_info(),
        "net": get_net_info(),
        "storage": get_storage_info(),

        # [FIX] Restored 'generated' key for html_report compatibility
        "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),

        # [v0.70] Also keep raw timestamp for internal logic if needed
        "timestamp": time.time()
    }
