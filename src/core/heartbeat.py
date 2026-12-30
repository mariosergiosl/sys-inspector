# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/heartbeat.py
# DESCRIPTION: What the idle agent tells the server on each check-in (section 13
#              of the backlog, C-107 to C-111). FIXED cost and size: each read is
#              a constant-size /proc file or a stat, never a
#              scan that grows with the number of processes or connections.
#
#              Four blocks:
#                vitais     load, memory, disk of /, /var and /tmp, boot
#                           instant, open sessions (C-107)
#                saude      local queue, database size, age of the last
#                           heavy capture, memory and descriptors of the agent
#                           itself, delivery failures (C-108)
#                alarmes    sensitive files of a declared list, only what
#                           CHANGED since the previous check-in (C-109)
#                rede       /proc/net/sockstat (C-110)
#
#              And the triggers: a vitals threshold crossed, or a file
#              alarm, asks for the heavy capture (C-111). Each trigger fires on the
#              CROSSING of the threshold, not on every check-in in which it stays
#              crossed.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import os
import time

# Files and folders watched by default (daemon.heartbeat.tripwires). A folder is
# watched by its stat: the mtime changes when a file enters or leaves.
TRIPWIRES_PADRAO = (
    "/etc/ld.so.preload",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/root/.ssh/authorized_keys",
    "/etc/systemd/system",
)

# File whose APPEARANCE or change always asks for a capture (C-111): a library
# preload in every process is the signature of a user space rootkit.
TRIPWIRE_QUE_ESCALA = "/etc/ld.so.preload"

# Default thresholds of the vitals triggers.
CARGA_POR_CPU_PADRAO = 4.0      # 5-minute average divided by the number of CPUs
DISCO_PERCENTUAL_PADRAO = 95    # /var usage

# State kept between agent runs (boot instant and clean shutdown),
# next to the local database. Without it, a reboot cannot be told from a restart.
ARQUIVO_DE_ESTADO = "heartbeat_estado.json"

# Ceiling of the size of the block sent: the alarm list is declared by the
# operator and could grow; the heartbeat cannot.
MAX_TRIPWIRES = 64


def _ler(caminho):
    try:
        with open(caminho, "r", errors="replace") as arq:
            return arq.read()
    except Exception:
        return None


def _na_raiz(raiz, caminho):
    """Path inside an alternative root (tests); '/' is the host."""
    if not raiz or raiz == "/":
        return caminho
    return os.path.join(raiz, caminho.lstrip("/"))


# ------------------------------------------------------------------------------
# VITAIS DO HOST (C-107)
# ------------------------------------------------------------------------------
def ler_vitais(raiz="/", pontos=("/", "/var", "/tmp")):
    """Host vitals. A field that cannot be read stays None, never invented."""
    v = {"carga": None, "cpus": None, "memoria": None, "discos": {},
         "boot": None, "sessoes": None}
    bruto = _ler(_na_raiz(raiz, "/proc/loadavg"))
    if bruto:
        partes = bruto.split()
        try:
            v["carga"] = [float(partes[0]), float(partes[1]), float(partes[2])]
        except (IndexError, ValueError):
            pass
    try:
        v["cpus"] = os.cpu_count() if raiz == "/" else _cpus_do_stat(raiz)
    except Exception:
        v["cpus"] = None
    bruto = _ler(_na_raiz(raiz, "/proc/meminfo"))
    if bruto:
        campos = {}
        for linha in bruto.splitlines():
            nome, _sep, resto = linha.partition(":")
            try:
                campos[nome.strip()] = int(resto.split()[0])
            except (IndexError, ValueError):
                continue
        v["memoria"] = {"total_kb": campos.get("MemTotal"),
                        "disponivel_kb": campos.get("MemAvailable"),
                        "swap_total_kb": campos.get("SwapTotal"),
                        "swap_livre_kb": campos.get("SwapFree")}
    for ponto in pontos:
        try:
            st = os.statvfs(_na_raiz(raiz, ponto))
        except Exception:
            continue
        total = st.f_blocks * st.f_frsize
        livre = st.f_bavail * st.f_frsize
        usado = total - st.f_bfree * st.f_frsize
        v["discos"][ponto] = {
            "total_mb": int(total / 1048576),
            "livre_mb": int(livre / 1048576),
            "uso_pct": int(round(100.0 * usado / total)) if total else None}
    bruto = _ler(_na_raiz(raiz, "/proc/stat"))
    if bruto:
        for linha in bruto.splitlines():
            if linha.startswith("btime "):
                try:
                    v["boot"] = int(linha.split()[1])
                except (IndexError, ValueError):
                    pass
                break
    v["sessoes"] = contar_sessoes(_na_raiz(raiz, "/var/run/utmp"))
    return v


def _cpus_do_stat(raiz):
    bruto = _ler(_na_raiz(raiz, "/proc/stat")) or ""
    n = sum(1 for linha in bruto.splitlines()
            if linha.startswith("cpu") and linha[3:4].isdigit())
    return n or None


def contar_sessoes(caminho_utmp):
    """
    Open user sessions (USER_PROCESS records of utmp). A read of
    limited size: utmp has one record per terminal, not per process.
    """
    try:
        with open(caminho_utmp, "rb") as arq:
            dados = arq.read(384 * 512)
    except Exception:
        return None
    tamanho = 384                     # struct utmp on Linux x86_64 and aarch64
    usuario_processo = 7
    n = 0
    for i in range(0, len(dados) - tamanho + 1, tamanho):
        tipo = int.from_bytes(dados[i:i + 2], "little")
        if tipo == usuario_processo:
            n += 1
    return n


# ------------------------------------------------------------------------------
# SAUDE DO AGENTE (C-108)
# ------------------------------------------------------------------------------
def saude_do_agente(pendentes=None, banco=None, ultima_captura=None,
                    falhas=None, agora=None, raiz="/", perdidas=None, atraso=None):
    """State of the agent itself: a descriptor leak would show here."""
    agora = time.time() if agora is None else agora
    s = {"fila_pendente": pendentes, "banco_mb": None,
         "idade_ultima_captura": None, "rss_kb": None, "descritores": None,
         "falhas_de_entrega": falhas, "capturas_perdidas": perdidas,
         "atraso_da_entrega": atraso}
    if banco:
        try:
            s["banco_mb"] = round(os.path.getsize(banco) / 1048576.0, 1)
        except Exception:
            pass
    if ultima_captura:
        s["idade_ultima_captura"] = int(max(0, agora - ultima_captura))
    bruto = _ler(_na_raiz(raiz, "/proc/self/status"))
    if bruto:
        for linha in bruto.splitlines():
            if linha.startswith("VmRSS:"):
                try:
                    s["rss_kb"] = int(linha.split()[1])
                except (IndexError, ValueError):
                    pass
                break
    try:
        s["descritores"] = len(os.listdir(_na_raiz(raiz, "/proc/self/fd")))
    except Exception:
        pass
    return s


# ------------------------------------------------------------------------------
# FILE ALARMS (C-109)
# ------------------------------------------------------------------------------
class Tripwires(object):
    """
    Declared list of sensitive files and folders. On each measurement, one stat per
    item; what goes to the server is only what changed since the previous measurement.
    """

    def __init__(self, caminhos=None, raiz="/"):
        lista = list(caminhos) if caminhos else list(TRIPWIRES_PADRAO)
        self.caminhos = [str(c) for c in lista if str(c).startswith("/")][:MAX_TRIPWIRES]
        self.raiz = raiz
        self._anterior = None

    def _estado(self, caminho):
        try:
            # [F-653] The date of the content can be put back; the one of the inode cannot.
            st = os.lstat(_na_raiz(self.raiz, caminho))
        except OSError:
            return None
        return [int(st.st_mtime), int(st.st_size), int(st.st_ino), int(st.st_mode), int(st.st_ctime)]

    def medir(self):
        """
        Returns (first, changes). On the first measurement there is no delta: it is the
        baseline, and the server receives only which items exist.
        """
        atual = dict((c, self._estado(c)) for c in self.caminhos)
        if self._anterior is None:
            self._anterior = atual
            return True, [{"caminho": c, "existe": e is not None}
                          for c, e in sorted(atual.items())]
        mudancas = []
        for c in self.caminhos:
            antes, depois = self._anterior.get(c), atual.get(c)
            if antes is None and depois is not None:
                mudancas.append({"caminho": c, "mudanca": "apareceu"})
            elif antes is not None and depois is None:
                mudancas.append({"caminho": c, "mudanca": "sumiu"})
            elif antes is not None and antes != depois:
                mudancas.append({"caminho": c, "mudanca": "alterado"})
        self._anterior = atual
        return False, mudancas


# ------------------------------------------------------------------------------
# REDE BARATA (C-110)
# ------------------------------------------------------------------------------
def ler_sockstat(raiz="/"):
    """
    /proc/net/sockstat: fixed-size socket counters. The list of listening
    ports requires /proc/net/tcp, which grows with connections, and stays in the
    heavy capture.
    """
    bruto = _ler(_na_raiz(raiz, "/proc/net/sockstat"))
    if not bruto:
        return None
    saida = {}
    for linha in bruto.splitlines():
        rotulo, _sep, resto = linha.partition(":")
        campos = resto.split()
        valores = {}
        for i in range(0, len(campos) - 1, 2):
            try:
                valores[campos[i]] = int(campos[i + 1])
            except ValueError:
                continue
        if valores:
            saida[rotulo.strip()] = valores
    return saida


# ------------------------------------------------------------------------------
# ESTADO ENTRE EXECUCOES: reboot e parada limpa
# ------------------------------------------------------------------------------
class EstadoDoAgente(object):
    """
    Keeps the boot instant seen and whether the last run ended cleanly. A
    reboot requested from the service (clean shutdown recorded); a power loss or
    a hang leave no mark, and that is what separates an unexpected reboot.
    """

    def __init__(self, pasta):
        self.caminho = os.path.join(pasta, ARQUIVO_DE_ESTADO) if pasta else None
        self.dados = {}
        if self.caminho:
            try:
                with open(self.caminho, "r") as arq:
                    self.dados = json.load(arq) or {}
            except Exception:
                self.dados = {}

    def _gravar(self):
        if not self.caminho:
            return
        try:
            tmp = self.caminho + ".tmp"
            with open(tmp, "w") as arq:
                json.dump(self.dados, arq)
            os.replace(tmp, self.caminho)
        except Exception:
            pass

    def avaliar_boot(self, boot):
        """
        Compares the current boot with the stored one. Returns None (no reboot or no
        history), "reboot" (with a clean shutdown before) or "reboot_inesperado".
        Marks the current run as not finished.
        """
        anterior = self.dados.get("boot")
        limpa = bool(self.dados.get("parada_limpa"))
        self.dados["boot"] = boot
        self.dados["parada_limpa"] = False
        self._gravar()
        if not boot or not anterior or abs(int(boot) - int(anterior)) <= 2:
            return None
        return "reboot" if limpa else "reboot_inesperado"

    def marcar_parada_limpa(self):
        self.dados["parada_limpa"] = True
        self._gravar()


# ------------------------------------------------------------------------------
# VITALS TRIGGERS (C-111)
# ------------------------------------------------------------------------------
class GatilhosDosVitais(object):
    """
    Turns vitals and alarms into capture requests. Each condition fires
    on the crossing (was below, crossed), and re-arms when it goes back.
    """

    def __init__(self, carga_por_cpu=CARGA_POR_CPU_PADRAO,
                 disco_pct=DISCO_PERCENTUAL_PADRAO):
        self.carga_por_cpu = float(carga_por_cpu)
        self.disco_pct = int(disco_pct)
        self._ativos = set()

    def _passagem(self, chave, condicao):
        if condicao and chave not in self._ativos:
            self._ativos.add(chave)
            return True
        if not condicao:
            self._ativos.discard(chave)
        return False

    def avaliar(self, vitais, mudancas=(), boot=None):
        """List of triggers {regra, descricao} of this check-in."""
        saida = []
        if boot == "reboot_inesperado":
            saida.append({"regra": "reboot_inesperado",
                          "descricao": "o host reiniciou sem parada limpa do agente"})
        carga = (vitais or {}).get("carga")
        cpus = (vitais or {}).get("cpus") or 1
        if carga:
            por_cpu = carga[1] / float(cpus)
            if self._passagem("carga", por_cpu >= self.carga_por_cpu):
                saida.append({"regra": "carga_alta",
                              "descricao": "carga de 5 min %.2f por CPU (limiar %.2f)"
                                           % (por_cpu, self.carga_por_cpu)})
        var = ((vitais or {}).get("discos") or {}).get("/var") or {}
        uso = var.get("uso_pct")
        if uso is not None and self._passagem("disco_var", uso >= self.disco_pct):
            saida.append({"regra": "disco_cheio",
                          "descricao": "/var com %d%% ocupado (limiar %d%%)"
                                       % (uso, self.disco_pct)})
        for m in mudancas or ():
            if m.get("caminho") == TRIPWIRE_QUE_ESCALA and m.get("mudanca") in (
                    "apareceu", "alterado"):
                saida.append({"regra": "ld_so_preload",
                              "descricao": "%s %s" % (TRIPWIRE_QUE_ESCALA,
                                                      m["mudanca"])})
        return saida


# ------------------------------------------------------------------------------
# PER-AGENT ESCALATION ADJUSTMENTS (C-112)
# ------------------------------------------------------------------------------
# Keys the server may adjust per agent, with the accepted range. A value out
# of range is discarded and the global one still applies.
AJUSTES_DA_ESCALADA = {
    "enabled": ("bool", None, None),
    "mode": ("escolha", ("auto", "suggest"), None),
    "min_interval": ("int", 30, 86400),
    "max_chain": ("int", 1, 20),
    "capture_duration": ("int", 5, 600),
    "recipe": ("escolha", ("agora", "rajada"), None),
    "load_per_cpu": ("float", 0.5, 64.0),
    "disk_percent": ("int", 50, 100),
    # [F-528] D-071: exemption of the systemd children in root_sem_trocador.
    "systemd_exemption": ("escolha", ("pid1", "name", "none"), None),
}


def validar_ajustes(ajustes):
    """Filters a dict of adjustments by the table above; returns only the valid ones."""
    saida = {}
    for chave, valor in (ajustes or {}).items():
        regra = AJUSTES_DA_ESCALADA.get(chave)
        if regra is None or valor is None or valor == "":
            continue
        tipo, a, b = regra
        try:
            if tipo == "bool":
                if isinstance(valor, str):
                    valor = valor.strip().lower() in ("1", "true", "sim", "ligada", "on")
                saida[chave] = bool(valor)
            elif tipo == "escolha":
                if str(valor) in a:
                    saida[chave] = str(valor)
            elif tipo == "int":
                n = int(valor)
                if a <= n <= b:
                    saida[chave] = n
            elif tipo == "float":
                n = float(valor)
                if a <= n <= b:
                    saida[chave] = n
        except (TypeError, ValueError):
            continue
    return saida


def ajustes_recusados(ajustes):
    """
    [REV-044] Known adjustments that were filled and failed the table above
    (type or range). Empty fields and unknown keys are not refused.
    """
    aceitos = validar_ajustes(ajustes)
    return sorted(chave for chave, valor in (ajustes or {}).items()
                  if chave in AJUSTES_DA_ESCALADA and valor is not None and valor != ""
                  and chave not in aceitos)


def efetivos(global_cfg, por_agente):
    """
    Value in force of each adjustment and where it came from ("agente" or "global"),
    so the screen says which one applies (D-020).
    """
    g = dict(global_cfg or {})
    g.setdefault("enabled", True)
    g.setdefault("mode", "auto")
    g.setdefault("min_interval", 120)
    g.setdefault("max_chain", 3)
    g.setdefault("capture_duration", 30)
    g.setdefault("recipe", "agora")
    g.setdefault("load_per_cpu", CARGA_POR_CPU_PADRAO)
    g.setdefault("disk_percent", DISCO_PERCENTUAL_PADRAO)
    g.setdefault("systemd_exemption", "pid1")
    p = validar_ajustes(por_agente)
    saida = {}
    for chave in AJUSTES_DA_ESCALADA:
        if chave in p:
            saida[chave] = {"valor": p[chave], "origem": "agente"}
        else:
            saida[chave] = {"valor": g.get(chave), "origem": "global"}
    return saida


# ------------------------------------------------------------------------------
# SANITIZING ON THE SERVER (AUD-111 to AUD-113)
# ------------------------------------------------------------------------------
# The heartbeat comes from an agent that may be compromised: the server keeps
# only the known structure, with checked types and limited size. That way the
# stored JSON never needs to be cut, and the screen never receives a wrong type.
MAX_CORPO_DO_CHECKIN = 65536      # bytes accepted in the check-in POST
MAX_SUGESTOES = 20
MUDANCAS = ("apareceu", "sumiu", "alterado")
BOOTS = ("reboot", "reboot_inesperado")


def _num(valor, inteiro=False):
    """Finite number (int or float) or None. bool does not count as a number."""
    import math
    if isinstance(valor, bool) or not isinstance(valor, (int, float)):
        return None
    if isinstance(valor, float) and not math.isfinite(valor):
        return None
    return int(valor) if inteiro else valor


def _texto(valor, limite):
    return valor[:limite] if isinstance(valor, str) else None


def _dict_de_numeros(bruto, chaves=None, limite=16):
    saida = {}
    if not isinstance(bruto, dict):
        return saida
    for chave, valor in list(bruto.items())[:64]:
        if not isinstance(chave, str) or (chaves and chave not in chaves):
            continue
        n = _num(valor)
        if n is not None:
            saida[chave[:32]] = n
        if len(saida) >= limite:
            break
    return saida


def sanear_vitais(bruto):
    if not isinstance(bruto, dict):
        return {}
    carga = bruto.get("carga")
    carga = ([_num(c) for c in carga[:3]] if isinstance(carga, list) and len(carga) >= 3
             else None)
    if carga and any(c is None for c in carga):
        carga = None
    discos = {}
    if isinstance(bruto.get("discos"), dict):
        for ponto, d in list(bruto["discos"].items())[:8]:
            if isinstance(ponto, str) and ponto.startswith("/"):
                discos[ponto[:64]] = _dict_de_numeros(d, ("total_mb", "livre_mb", "uso_pct"))
    return {"carga": carga, "cpus": _num(bruto.get("cpus"), True),
            "memoria": _dict_de_numeros(bruto.get("memoria"),
                                        ("total_kb", "disponivel_kb", "swap_total_kb",
                                         "swap_livre_kb")) or None,
            "discos": discos, "boot": _num(bruto.get("boot"), True),
            "sessoes": _num(bruto.get("sessoes"), True)}


def sanear_saude(bruto):
    return _dict_de_numeros(bruto, ("fila_pendente", "banco_mb", "idade_ultima_captura",
                                    "rss_kb", "descritores", "falhas_de_entrega",
                                    "capturas_perdidas", "atraso_da_entrega"))


def sanear_rede(bruto):
    if not isinstance(bruto, dict):
        return None
    saida = {}
    for rotulo, valores in list(bruto.items())[:16]:
        if isinstance(rotulo, str):
            d = _dict_de_numeros(valores)
            if d:
                saida[rotulo[:16]] = d
    return saida or None


def sanear_alarmes(lista, base=False):
    saida = []
    if not isinstance(lista, list):
        return saida
    for item in lista[:MAX_TRIPWIRES * len(MUDANCAS)]:
        if not isinstance(item, dict):
            continue
        caminho = _texto(item.get("caminho"), 256)
        if not caminho or not caminho.startswith("/"):
            continue
        if base:
            saida.append({"caminho": caminho, "existe": bool(item.get("existe"))})
        elif item.get("mudanca") in MUDANCAS:
            quando = _num(item.get("quando"))
            saida.append(dict({"caminho": caminho, "mudanca": item["mudanca"], "quando": quando},
                              **_repeticoes(item, "vezes")))
    return saida


def sanear_sugestoes(lista):
    saida = []
    if not isinstance(lista, list):
        return saida
    for s in lista[-MAX_SUGESTOES:]:
        if not isinstance(s, dict):
            continue
        g = s.get("gatilho") if isinstance(s.get("gatilho"), dict) else s
        saida.append(dict({"quando": _num(s.get("quando")),
                           "regra": _texto(g.get("regra"), 40) or "",
                           "descricao": _texto(g.get("descricao"), 200) or ""},
                          **dict(_repeticoes(s, "vezes"), **_repeticoes(s, "quantos"))))
        if "quantos" in saida[-1]:
            saida[-1]["ultima"] = _num(s.get("ultima"))
    return saida


def _repeticoes(item, campo):
    """{campo: n} when the line stands for more than one, else {}."""
    vezes = _num(item.get(campo))
    return {campo: int(min(vezes, 10 ** 9))} if vezes and vezes >= 2 else {}


def sanear_heartbeat(bruto):
    """Received heartbeat, reduced to the known structure. None if it is not a dict."""
    if not isinstance(bruto, dict):
        return None
    esc = bruto.get("escalada") if isinstance(bruto.get("escalada"), dict) else {}
    hb = {"momento": _num(bruto.get("momento")),
          "vitais": sanear_vitais(bruto.get("vitais")),
          "saude": sanear_saude(bruto.get("saude")),
          "rede": sanear_rede(bruto.get("rede")),
          "alarmes": sanear_alarmes(bruto.get("alarmes")),
          "boot": bruto.get("boot") if bruto.get("boot") in BOOTS else None,
          "sugestoes": sanear_sugestoes(bruto.get("sugestoes")),
          "gatilhos": sanear_sugestoes(bruto.get("gatilhos")),
          "escalada_global": validar_ajustes(bruto.get("escalada_global")
                                             if isinstance(bruto.get("escalada_global"), dict)
                                             else {}),
          "escalada": {
              "ligada": bool(esc.get("ligada")) if "ligada" in esc else None,
              "modo": esc.get("modo") if esc.get("modo") in ("auto", "suggest") else None,
              "receita": esc.get("receita") if esc.get("receita") in RECEITAS_VALIDAS else None,
              "intervalo_minimo": _num(esc.get("intervalo_minimo"), True),
              "max_cadeia": _num(esc.get("max_cadeia"), True),
              "duracao": _num(esc.get("duracao"), True),
              "isencao_systemd": esc.get("isencao_systemd")
              if esc.get("isencao_systemd") in AJUSTES_DA_ESCALADA["systemd_exemption"][1] else None}}
    if "alarmes_base" in bruto:
        hb["alarmes_base"] = sanear_alarmes(bruto.get("alarmes_base"), base=True)
    return hb


RECEITAS_VALIDAS = ("agora", "rajada")

# Escalation recipes (C-115): how many captures and how long each one lasts.
RECEITAS = {
    "agora": {"capturas": 1, "duracao": None},       # duracao da escalada
    "rajada": {"capturas": 10, "duracao": 20},
}
