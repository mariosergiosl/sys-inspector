# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/config_painel.py
# DESCRIPTION: [F-513] Server settings changed on the Settings screen: the closed list of options,
#              the checks, the table that keeps each change, and the application without a restart.
#
#              The server configuration file is never written. What the screen changes is kept in
#              the database, by section, and is laid over the file; each change is a new row, so
#              the previous value can always be put back. settings_screen.enabled: false in the file
#              turns the screen off and makes the server ignore every stored change.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import copy
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.parse
from contextlib import closing

from src.core import sqldb
from src.core.entrada_do_agente import inteiro_do_texto
from src.core.findings import SEVERITY_ORDER
from src.core.i18n import t

LOG = logging.getLogger("Settings")

CARIMBO, RETENCAO, SAIDAS, ALERTAS = "timestamp", "retention", "exports", "alerts"
SECOES = (CARIMBO, RETENCAO, SAIDAS, ALERTAS)
# A shorter retention only starts after this time, so that a mistake can still be cancelled.
CARENCIA = 24 * 3600
LIMITES_POR_TIPO = ("max_age_days", "max_total_mb", "max_per_agent")
OPCOES_DE_ALERTA = ("enabled", "min_severity", "repeat_window", "max_per_round", "quiet")
OPCOES_DE_CARIMBO = ("enabled", "url", "ca_cert", "timeout")
OMITIDO = "<omitted>"

# Fields of each type of destination, besides name and min_severity.
CAMPOS_DO_DESTINO = {
    "webhook": ("url", "secret_file", "ca_file"),
    "splunk": ("url", "secret_file", "index", "sourcetype", "ca_file"),
    "elastic": ("url", "secret_file", "index", "ca_file"),
    "otlp": ("url", "secret_file", "secret_header", "ca_file"),
    "gelf": ("url", "ca_file"),
    "email": ("host", "port", "security", "username", "secret_file", "from", "to", "ca_file"),
    "syslog": ("host", "port", "protocol", "format", "facility", "ca_file"),
    "taxii": ("title", "keep_days"),
}
_SEGREDO = re.compile(r"passw|senha|token|secret|segredo|credential|dsn|chat|private|hash", re.I)
_CAMINHO = re.compile(r"(_path|_file|_dir|_cert|_key|_db|^path|^ca_cert|^ca_file|^ssl_)", re.I)
_CONTROLE = re.compile(r"[\x00-\x1f\x7f]")


class ErroDeConfig(ValueError):
    """Value refused; the text goes to the screen."""


# ------------------------------------------------------------------------------
# WHAT MAY BE CHOSEN
# ------------------------------------------------------------------------------
def pasta_dos_arquivos(config):
    """Folder of the server certificate: the one the backup copies whole."""
    servidor = (config or {}).get("server") or {}
    rede = (config or {}).get("network") or {}
    return os.path.dirname(os.path.abspath(
        servidor.get("ssl_cert") or rede.get("ssl_cert") or "/etc/sys-inspector/server_cert.pem"))


def _arquivos(config):
    """Regular files of that folder and of its first level of subfolders, without links."""
    pasta, saida = pasta_dos_arquivos(config), []
    try:
        for nome in sorted(os.listdir(pasta)):
            caminho = os.path.join(pasta, nome)
            if os.path.islink(caminho):
                continue
            if os.path.isdir(caminho):
                saida += [os.path.join(caminho, n) for n in sorted(os.listdir(caminho))
                          if os.path.isfile(os.path.join(caminho, n)) and not os.path.islink(os.path.join(caminho, n))]
            elif os.path.isfile(caminho):
                saida.append(caminho)
    except OSError as exc:
        LOG.warning("[SETTINGS] folder %s not read: %s", pasta, exc)
    return saida


def certificados(config):
    """PEM certificates without a private key inside."""
    saida = []
    for caminho in _arquivos(config):
        if not caminho.lower().endswith((".pem", ".crt", ".cer")):
            continue
        try:
            with open(caminho, "rb") as f:
                conteudo = f.read(1024 * 1024)
        except OSError:
            continue
        if b"BEGIN CERTIFICATE" in conteudo and b"PRIVATE KEY" not in conteudo:
            saida.append(caminho)
    return saida


def segredos(config):
    """
    Secret files the screen may point to: only export-*. Any other file of the folder (session
    key, private key, agent token) would leave the server inside a header.
    """
    ca = set(certificados(config))
    return [c for c in _arquivos(config) if os.path.basename(c).startswith("export-") and c not in ca]


def endereco_do_destino(destino):
    """host:port a destination connects to, or "" (the TAXII collection connects to nobody)."""
    if destino.get("url"):
        partes = urllib.parse.urlsplit(str(destino["url"]))
        try:
            porta = partes.port
        except ValueError:
            porta = None
        return "%s:%s" % ((partes.hostname or "").lower(), porta or (443 if partes.scheme == "https" else 80))
    if destino.get("host"):
        padrao = {"email": 465 if destino.get("security") == "tls" else 587}.get(destino.get("type"), 514)
        return "%s:%s" % (str(destino["host"]).lower(), destino.get("port") or padrao)
    return ""


def _host_na_lista(host, permitidos):
    host = host.lower()
    return any(host == p or (p.startswith("*.") and host.endswith(p[1:])) for p in permitidos)


def conferir_host(host, permitidos):
    """
    Refuses this machine, link-local and multicast addresses, and what is outside
    settings_screen.allowed_hosts, when the file has that list.
    """
    host = str(host or "").strip().lower().rstrip(".")
    if not host or not re.match(r"^[a-z0-9._:\[\]-]{1,253}\Z", host):
        raise ErroDeConfig(t("Endereco invalido."))
    if permitidos and not _host_na_lista(host, permitidos):
        raise ErroDeConfig(t("Endereco fora da lista settings_screen.allowed_hosts do arquivo do servidor."))
    try:
        enderecos = [host.strip("[]")] if ":" in host or re.match(r"^[0-9.]+\Z", host) else sorted(
            set(r[4][0] for r in socket.getaddrinfo(host, None)))
    except OSError:
        enderecos = []       # a name that does not resolve now is accepted: the queue tries again
    for e in enderecos:
        try:
            ip = ipaddress.ip_address(e.split("%")[0])
        except ValueError:
            raise ErroDeConfig(t("Endereco invalido."))
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ErroDeConfig(t("Endereco desta propria maquina ou de rede local de enlace: "
                                 "so pelo arquivo do servidor."))
    if host == "localhost" or host.endswith(".localhost"):
        raise ErroDeConfig(t("Endereco desta propria maquina ou de rede local de enlace: "
                             "so pelo arquivo do servidor."))


def _url(texto, permitidos, esquemas):
    if _CONTROLE.search(texto) or len(texto) > 500 or " " in texto:
        raise ErroDeConfig(t("Endereco invalido."))
    try:
        partes = urllib.parse.urlsplit(texto)
        partes.port
    except ValueError:
        raise ErroDeConfig(t("Endereco invalido."))
    if partes.scheme not in esquemas or not partes.hostname:
        raise ErroDeConfig(t("Informe um endereco completo que comece por %s.")
                           % " / ".join(e + "://" for e in esquemas))
    if partes.username or partes.password:
        raise ErroDeConfig(t("Credencial nao entra no endereco: ela fica num arquivo no servidor."))
    conferir_host(partes.hostname, permitidos)
    return texto


def _inteiro(campos, nome, minimo, maximo):
    texto = str(campos.get(nome) or "").strip()
    if not re.match(r"^[0-9]{1,9}\Z", texto) or not minimo <= int(texto) <= maximo:
        raise ErroDeConfig("%s: %s" % (nome, t("use um numero inteiro de %d a %d.") % (minimo, maximo)))
    return int(texto)


def _severidade(campos):
    valor = campos.get("min_severity")
    if valor not in SEVERITY_ORDER:
        raise ErroDeConfig(t("Severidade desconhecida."))
    return valor


def _escolhido(valor, lista, atual):
    """A file from the list, the one already in use, or none."""
    valor = str(valor or "").strip()
    if valor and valor != (atual or "") and valor not in lista:
        raise ErroDeConfig(t("Arquivo fora da lista oferecida pela tela."))
    return valor


# ------------------------------------------------------------------------------
# SANITIZED COPY
# ------------------------------------------------------------------------------
def mascarar(chave, valor):
    """Value for the screen, the access record and the copy: no secret, no path, no URL query."""
    if isinstance(valor, dict):
        if chave and _SEGREDO.search(str(chave)):
            return OMITIDO
        # [F-741] The address of a webhook destination carries its credential in the path.
        do_webhook = str(valor.get("type") or "").lower() == "webhook"
        return dict((k, mascarar("webhook_url" if do_webhook and k == "url" else k, v))
                    for k, v in valor.items() if not str(k).startswith("_"))
    if isinstance(valor, (list, tuple)):
        return [mascarar(chave, v) for v in valor]
    if valor in (None, "") or isinstance(valor, bool):
        return valor
    # Before the numbers: a chat id or a numeric token written without quotes is a number.
    if _SEGREDO.search(str(chave)):
        return OMITIDO
    if isinstance(valor, (int, float)):
        return valor
    texto = str(valor)
    if _CAMINHO.search(str(chave)) or os.path.isabs(texto) or texto.startswith("/"):
        return OMITIDO
    if "://" in texto:
        partes = urllib.parse.urlsplit(texto)
        limpo = "%s://%s" % (partes.scheme, partes.netloc.rpartition("@")[2])
        # A simple webhook (Slack, Teams) has its credential in the path.
        return limpo + ("" if "webhook" in str(chave) else partes.path)
    return texto


def copia_sanitizada(config):
    """The configuration in force as YAML text, without credentials nor paths."""
    import yaml
    return yaml.safe_dump(mascarar("", config), default_flow_style=False, sort_keys=True)


def _plano(valor, prefixo=""):
    """{path: value} of a section; destinations are named by their name."""
    saida = {}
    if isinstance(valor, dict):
        for k, v in valor.items():
            saida.update(_plano(v, "%s.%s" % (prefixo, k) if prefixo else str(k)))
    elif isinstance(valor, list) and valor and all(isinstance(v, dict) for v in valor):
        for n, v in enumerate(valor, 1):
            saida.update(_plano(v, "%s[%s]" % (prefixo, v.get("name") or n)))
    elif valor != []:
        saida[prefixo] = valor
    return saida


# ------------------------------------------------------------------------------
# SECTIONS OF THE CONFIGURATION
# ------------------------------------------------------------------------------
def secao(config, nome):
    """The block of the configuration a section of the screen stands for (a copy)."""
    config = config or {}
    bloco = {CARIMBO: ((config.get("custody") or {}).get("tsa")), RETENCAO: config.get("retention"),
             SAIDAS: config.get("exports"), ALERTAS: config.get("notify")}[nome]
    return copy.deepcopy(bloco) if isinstance(bloco, dict) else {}


def _por(config, nome, bloco):
    """Writes the block in the configuration."""
    if nome == CARIMBO:
        config["custody"] = dict(config.get("custody") or {}, tsa=bloco)
    else:
        config[{RETENCAO: "retention", SAIDAS: "exports", ALERTAS: "notify"}[nome]] = bloco


def valores(config, nome):
    """What the section is worth, with the defaults filled in: what the form shows and compares."""
    if nome == RETENCAO:
        modo, tipos, dos_eventos = limites_de_retencao(config)
        return {"mode": modo, "by_type": tipos, "events_max_age_days": dos_eventos}
    bloco = secao(config, nome)
    if nome == CARIMBO:
        from src.core.carimbo_tempo import config_tsa
        return dict((k, v) for k, v in config_tsa(config).items() if k in OPCOES_DE_CARIMBO)
    if nome == ALERTAS:
        from src.core.notify import JANELA_REPETICAO, MAXIMO_POR_RODADA
        padrao = {"enabled": False, "min_severity": "High", "repeat_window": JANELA_REPETICAO,
                  "max_per_round": MAXIMO_POR_RODADA, "quiet": False}
        return dict((k, bloco.get(k, v)) for k, v in padrao.items())
    from src.core.fila_de_saida import IDADE_MAXIMA_HORAS, JANELA_REPETICAO as JANELA_DAS_SAIDAS
    return {"repeat_window": bloco.get("repeat_window", JANELA_DAS_SAIDAS),
            "max_age_hours": bloco.get("max_age_hours", IDADE_MAXIMA_HORAS),
            "destinations": [d for d in bloco.get("destinations") or [] if isinstance(d, dict)]}


def limites_de_retencao(config):
    """(mode, {type: limits}, days of the events) as the policy reads them."""
    from src.core.retention import RetentionPolicy
    p = RetentionPolicy(None, config)
    return p.mode, copy.deepcopy(p.por_tipo), p.events_max_age_days


def retencao_menor(antes, depois):
    """True when some capture or event may leave earlier than before."""
    modo_a, tipos_a, eventos_a = limites_de_retencao(antes)
    modo_d, tipos_d, eventos_d = limites_de_retencao(depois)
    if modo_d == "forensic":
        return False
    if modo_a == "forensic" or (eventos_d > 0 and (eventos_a <= 0 or eventos_d < eventos_a)):
        return True
    for tipo in tipos_d:
        for chave, valor in tipos_d[tipo].items():
            if chave == "auto":
                if valor and not tipos_a[tipo]["auto"]:
                    return True
            elif valor > 0 and (tipos_a[tipo][chave] <= 0 or valor < tipos_a[tipo][chave]):
                return True
    return False


class ConfigDoPainel(object):
    """The changes made on the screen, over the configuration of the file."""

    def __init__(self, destino, config):
        self.db_path = destino
        self.arquivo = copy.deepcopy(config or {})
        tela = self.arquivo.get("settings_screen")
        tela = tela if isinstance(tela, dict) else {}
        self.ligada = tela.get("enabled", True) is not False
        lista = tela.get("allowed_hosts") or []
        self.permitidos = [str(p).strip().lower() for p in (lista if isinstance(lista, list) else [lista]) if p]
        self.trava = threading.RLock()
        self.aplicada = None
        self.falha = ""
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl(
                "CREATE TABLE IF NOT EXISTS panel_settings (id {ID_AUTO}, section TEXT NOT NULL, value TEXT, "
                "action TEXT NOT NULL, created_at REAL NOT NULL, created_by TEXT, effective_at REAL NOT NULL, "
                "cancelled_at REAL)"))
            conn.commit()

    def _conn(self):
        return sqldb.conectar(self.db_path)

    # --------------------------------------------------------------------------
    # READING
    # --------------------------------------------------------------------------
    def _ler(self, onde="", valores_=(), limite=None):
        """Rows of the changes, the newest first."""
        with closing(self._conn()) as conn:
            return [dict(zip(("id", "section", "value", "action", "created_at", "created_by", "effective_at",
                              "cancelled_at"), r)) for r in conn.execute(
                "SELECT id, section, value, action, created_at, created_by, effective_at, cancelled_at "
                "FROM panel_settings%s ORDER BY id DESC%s" % (
                    " WHERE " + onde if onde else "", " LIMIT ?" if limite else ""),
                tuple(valores_) + ((limite,) if limite else ())).fetchall()]

    def linhas(self, limite=200):
        """The newest changes, up to the limit."""
        return self._ler(limite=limite)

    def vigentes(self, agora=None):
        """{section: row} of the change in force in each section."""
        if not self.ligada:
            return {}
        agora = time.time() if agora is None else agora
        saida = {}
        with closing(self._conn()) as conn:
            for nome in SECOES:
                r = conn.execute(
                    "SELECT id, value, created_at, created_by FROM panel_settings WHERE section = ? AND "
                    "cancelled_at IS NULL AND effective_at <= ? ORDER BY id DESC LIMIT 1", (nome, agora)).fetchone()
                if r:
                    saida[nome] = {"id": r[0], "value": r[1], "created_at": r[2], "created_by": r[3]}
        return saida

    def pendentes(self, agora=None):
        """{section: row} of the change that waits for its time."""
        agora = time.time() if agora is None else agora
        # [F-730] Asked to the database: among the newest rows only, an older one that still waits
        # disappeared from the screen, and with it the button that cancels it.
        return dict((r["section"], r) for r in reversed(self._ler(
            "cancelled_at IS NULL AND effective_at > ?", (agora,)))) if self.ligada else {}

    def base(self, nome):
        """Id of the last change of the section: what the screen was showing."""
        with closing(self._conn()) as conn:
            r = conn.execute("SELECT MAX(id) FROM panel_settings WHERE section = ?", (nome,)).fetchone()
        return int(r[0] or 0) if r else 0

    @staticmethod
    def _valor(linha):
        """Stored block, or None when the section follows the file."""
        if not linha or not linha.get("value"):
            return None
        valor = json.loads(linha["value"])
        if not isinstance(valor, dict):
            raise ValueError("not a block")
        return valor

    def sobre_o_arquivo(self, nome, valor):
        """Configuration block of the section: the file, with the stored keys over it."""
        bloco = secao(self.arquivo, nome)
        bloco.update(copy.deepcopy(valor or {}))
        return bloco

    def efetiva(self, agora=None, vigentes=None):
        """The whole configuration in force."""
        config = copy.deepcopy(self.arquivo)
        for nome, linha in (self.vigentes(agora) if vigentes is None else vigentes).items():
            try:
                valor = self._valor(linha)
            except (TypeError, ValueError) as exc:
                LOG.error("[SETTINGS] change %s of %s unreadable, the file prevails: %s", linha["id"], nome, exc)
                continue
            if valor is not None:
                _por(config, nome, self.sobre_o_arquivo(nome, valor))
        return config

    def com(self, nome, valor):
        """The configuration in force with this value in the section (None: back to the file)."""
        config = self.efetiva()
        _por(config, nome, self.sobre_o_arquivo(nome, valor))
        return config

    # --------------------------------------------------------------------------
    # PROPOSALS: form fields to a stored value
    # --------------------------------------------------------------------------
    def propor(self, op, nome, campos):
        """The value the section would keep. Raises ErroDeConfig with the reason."""
        if not self.ligada:
            raise ErroDeConfig(t("A tela esta desligada no arquivo do servidor (settings_screen.enabled)."))
        if nome not in SECOES:
            raise ErroDeConfig(t("Opcao fora da lista desta tela."))
        if any(_CONTROLE.search(str(v)) or len(str(v)) > 500 for v in campos.values()):
            raise ErroDeConfig(t("Texto com caractere de controle ou longo demais."))
        if op == "arquivo":
            return None
        if op == "restaurar":
            return self._restaurar(nome, campos)
        atual = secao(self.efetiva(), nome)
        if op == "editar":
            return {CARIMBO: self._carimbo, RETENCAO: self._retencao, SAIDAS: self._saidas,
                    ALERTAS: self._alertas}[nome](campos, atual)
        if nome == SAIDAS and op in ("destino", "remover"):
            destinos = [d for d in atual.get("destinations") or [] if isinstance(d, dict)]
            novo = self._destino(campos, destinos) if op == "destino" else None
            alvo = campos.get("destino") or ""
            if op == "remover" and not any(d.get("name") == alvo for d in destinos):
                raise ErroDeConfig(t("Destino nao encontrado."))
            if alvo:
                lista = [novo if d.get("name") == alvo else d for d in destinos]
                lista = [d for d in lista if d]
            else:
                lista = destinos + [novo]
            return dict(self._gerais_das_saidas(atual), destinations=lista)
        raise ErroDeConfig(t("Opcao fora da lista desta tela."))

    @staticmethod
    def _gerais_das_saidas(atual):
        return dict((k, atual[k]) for k in ("repeat_window", "max_age_hours") if k in atual)

    def _carimbo(self, campos, atual):
        url = str(campos.get("url") or "").strip()
        ligado = campos.get("enabled") == "1"
        do_arquivo = valores(self.arquivo, CARIMBO)
        # Turned on, the address in use is checked again: only the one of the server file is taken as it is.
        if url and url != do_arquivo.get("url") and (ligado or url != atual.get("url")):
            _url(url, self.permitidos, ("https", "http"))
        if ligado and not url:
            raise ErroDeConfig(t("Falta o endereco da TSA, o servico que assina a hora. Para testar, use um servico "
                                 "publico, como https://freetsa.org/tsr. A explicacao completa esta no quadro do carimbo."))
        aceito = do_arquivo if ligado else atual
        return {"enabled": ligado, "url": url, "timeout": _inteiro(campos, "timeout", 1, 60),
                "ca_cert": _escolhido(campos.get("ca_cert"), certificados(self.arquivo), aceito.get("ca_cert"))}

    def _retencao(self, campos, _atual):
        tipos = limites_de_retencao(self.efetiva())[1]
        novo = campos.get("mode")
        if novo not in ("security", "forensic"):
            raise ErroDeConfig(t("Modo de retencao desconhecido."))
        for tipo, limites in tipos.items():
            for chave in LIMITES_POR_TIPO:
                if chave in limites:
                    limites[chave] = _inteiro(campos, "%s.%s" % (tipo, chave), 0, 100000000)
        return {"mode": novo, "by_type": tipos,
                "events_max_age_days": _inteiro(campos, "events_max_age_days", 0, 36500)}

    def _alertas(self, campos, _atual):
        return {"enabled": campos.get("enabled") == "1", "min_severity": _severidade(campos),
                "repeat_window": _inteiro(campos, "repeat_window", 60, 2592000),
                "max_per_round": _inteiro(campos, "max_per_round", 1, 100), "quiet": campos.get("quiet") == "1"}

    def _saidas(self, campos, atual):
        return {"repeat_window": _inteiro(campos, "repeat_window", 60, 2592000),
                "max_age_hours": _inteiro(campos, "max_age_hours", 1, 720),
                "destinations": atual.get("destinations") or []}

    def _uso_dos_segredos(self):
        """{secret file: addresses it was already configured with}, in the file and in every change."""
        listas = [secao(self.arquivo, SAIDAS)]
        for linha in self._ler("section = ?", (SAIDAS,)):
            try:
                listas.append(self._valor(linha) or {})
            except ValueError:
                continue
        uso = {}
        for bloco in listas:
            for d in bloco.get("destinations") or []:
                if isinstance(d, dict) and d.get("secret_file"):
                    uso.setdefault(d["secret_file"], set()).add(endereco_do_destino(d))
        return uso

    def _destino(self, campos, destinos):
        from src.core import taxii  # noqa: F401  (registers its type in destinos)
        from src.core.destinos import criar
        antigo = campos.get("destino") or ""
        atual = next((d for d in destinos if d.get("name") == antigo), None) if antigo else {}
        if atual is None:
            raise ErroDeConfig(t("Destino nao encontrado."))
        tipo = str(atual.get("type") or campos.get("type") or "").lower()
        if tipo not in CAMPOS_DO_DESTINO:
            raise ErroDeConfig(t("Opcao fora da lista desta tela."))
        novo = copy.deepcopy(atual)
        novo.update({"type": tipo, "name": antigo or str(campos.get("name") or "").strip(),
                     "min_severity": _severidade(campos)})
        if not antigo and any(d.get("name") == novo["name"] for d in destinos):
            raise ErroDeConfig(t("Ja existe um destino com esse nome."))
        if tipo == "taxii" and not antigo and any(d.get("type") == "taxii" for d in destinos):
            raise ErroDeConfig(t("So uma colecao TAXII por servidor."))
        for campo in CAMPOS_DO_DESTINO[tipo]:
            valor = str(campos.get(campo) or "").strip()
            if campo == "ca_file":
                valor = _escolhido(valor, certificados(self.arquivo), atual.get(campo))
            elif campo == "secret_file":
                valor = _escolhido(valor, segredos(self.arquivo), atual.get(campo))
            elif campo == "port" and valor:
                valor = _inteiro(campos, "port", 1, 65535)
            elif campo == "keep_days" and valor:
                valor = _inteiro(campos, "keep_days", 1, 3650)
            elif campo == "to":
                valor = [p for p in re.split(r"[\s,;]+", valor) if p]
            if valor in ("", []):
                novo.pop(campo, None)
            else:
                novo[campo] = valor
        if endereco_do_destino(novo) != endereco_do_destino(atual) or (novo.get("url") or "") != (atual.get("url") or ""):
            if novo.get("url"):
                _url(novo["url"], self.permitidos, ("https",))
            elif novo.get("host"):
                conferir_host(novo["host"], self.permitidos)
        usados = self._uso_dos_segredos().get(novo.get("secret_file"))
        if usados and endereco_do_destino(novo) not in usados:
            raise ErroDeConfig(t("Este arquivo de segredo ja foi usado com outro endereco e nao e enviado a um novo. "
                                 "Crie no servidor um arquivo export-... para este destino."))
        try:
            criar(novo)
        except ValueError as exc:
            raise ErroDeConfig(str(exc))
        return novo

    def _restaurar(self, nome, campos):
        numero = inteiro_do_texto(campos.get("id")) or 0
        linha = next(iter(self._ler("id = ? AND section = ?", (numero, nome))), None)
        if linha is None:
            raise ErroDeConfig(t("Alteracao nao encontrada."))
        try:
            valor = self._valor(linha)
        except ValueError:
            raise ErroDeConfig(t("Alteracao nao encontrada."))
        self._conferir_restaurada(nome, valor)
        return valor

    def _conferir_restaurada(self, nome, valor):
        """
        The rules of today apply to an old value, also to one turned off: the list of hosts, and each
        file in the list of the screen, which has no links. What the server file says is taken as it is.
        """
        from src.core import taxii  # noqa: F401  (registers its type in destinos)
        from src.core.destinos import criar
        if nome == CARIMBO and valor:
            arquivo = valores(self.arquivo, CARIMBO)
            if valor.get("url") and valor["url"] != arquivo.get("url"):
                _url(valor["url"], self.permitidos, ("https", "http"))
            self._conferir_arquivo(valor.get("ca_cert"), certificados(self.arquivo), [arquivo.get("ca_cert")])
        if nome != SAIDAS or not valor:
            return
        do_arquivo = [d for d in secao(self.arquivo, SAIDAS).get("destinations") or [] if isinstance(d, dict)]
        listas = {"ca_file": certificados(self.arquivo), "secret_file": segredos(self.arquivo)}
        for d in valor.get("destinations") or []:
            if d in do_arquivo:
                continue
            endereco = endereco_do_destino(d)
            if endereco:
                conferir_host(endereco.rpartition(":")[0], self.permitidos)
            for campo in ("secret_file", "ca_file"):
                self._conferir_arquivo(d.get(campo), listas[campo], [x.get(campo) for x in do_arquivo], d.get("name"))
            try:
                criar(d)
            except ValueError as exc:
                raise ErroDeConfig("%s: %s" % (d.get("name"), exc))

    @staticmethod
    def _conferir_arquivo(caminho, lista, do_arquivo, dono=""):
        if caminho and caminho not in lista and not (caminho in do_arquivo and os.path.isfile(caminho)):
            raise ErroDeConfig((dono + ": " if dono else "")
                               + t("o arquivo escolhido nao existe mais no servidor, ou virou um link."))

    # --------------------------------------------------------------------------
    # EFFECT AND WRITING
    # --------------------------------------------------------------------------
    def diferencas(self, nome, valor):
        """[(option, before, after)] with secrets and paths hidden."""
        antes = _plano(valores(self.efetiva(), nome), nome)
        depois = _plano(valores(self.com(nome, valor), nome), nome)
        saida = []
        for chave in sorted(set(antes) | set(depois)):
            a, d = antes.get(chave), depois.get(chave)
            if a != d and not (a in (None, "") and d in (None, "")):
                curta = chave.rpartition(".")[2]
                if curta in ("ca_cert", "ca_file", "secret_file"):
                    # The name of the file, without the folder, says what was chosen.
                    a, d = (os.path.basename(str(x)) if x else x for x in (a, d))
                else:
                    a, d = mascarar(curta, a), mascarar(curta, d)
                saida.append((chave, a, d))
        return saida

    def vale_desde(self, nome, valor, agora=None):
        agora = time.time() if agora is None else agora
        if nome == RETENCAO and retencao_menor(self.efetiva(), self.com(nome, valor)):
            return agora + CARENCIA
        return agora

    def gravar(self, nome, valor, acao, quem, base, vale_desde, agora=None):
        """Keeps the change and returns its id. A change made meanwhile by someone else refuses this one."""
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            sqldb.travar_para_escrita(conn, "panel_settings")
            ultimo = conn.execute("SELECT MAX(id) FROM panel_settings WHERE section = ?", (nome,)).fetchone()[0] or 0
            if int(ultimo) != int(base):
                raise ErroDeConfig(t("Esta secao mudou depois que a tela foi aberta. Abra de novo e confira."))
            conn.execute("UPDATE panel_settings SET cancelled_at = ? WHERE section = ? AND cancelled_at IS NULL "
                         "AND effective_at > ?", (agora, nome, agora))
            conn.execute("INSERT INTO panel_settings (section, value, action, created_at, created_by, effective_at) "
                         "VALUES (?, ?, ?, ?, ?, ?)",
                         (nome, None if valor is None else json.dumps(valor, sort_keys=True), str(acao)[:40], agora,
                          str(quem)[:64], vale_desde))
            novo = conn.execute("SELECT MAX(id) FROM panel_settings WHERE section = ?", (nome,)).fetchone()[0]
            conn.commit()
        return int(novo)

    def cancelar(self, numero, agora=None):
        """Cancels a change; one still waiting never takes effect."""
        with closing(self._conn()) as conn:
            feito = conn.execute("UPDATE panel_settings SET cancelled_at = ? WHERE id = ? AND cancelled_at IS NULL",
                                 (time.time() if agora is None else agora, int(numero))).rowcount
            conn.commit()
        return bool(feito)

    # --------------------------------------------------------------------------
    # APPLICATION
    # --------------------------------------------------------------------------
    def assinatura(self, vigentes):
        return tuple(sorted((k, v["id"]) for k, v in vigentes.items()))

    def sincronizar(self, controller, agora=None):
        """
        Makes the running server follow what is stored: a change whose time came, or one made in
        another server of the same database. Returns True when something was applied.
        """
        with self.trava:
            vigentes = self.vigentes(agora)
            marca = self.assinatura(vigentes)
            if marca == self.aplicada:
                return False
            try:
                trocar(controller, self.efetiva(vigentes=vigentes))
                self.falha = ""
            except Exception as exc:
                self.falha = str(exc)[:200]
                LOG.error("[SETTINGS] change not applied, the previous values stay: %s", exc)
                raise
            finally:
                self.aplicada = marca
            LOG.warning("[SETTINGS] settings of the screen applied: %s", marca)
            return True

    def aplicar(self, controller, nome, valor, acao, quem, base, agora=None):
        """
        Keeps the change and applies it. When it does not come up, the change is cancelled and the
        server keeps what it had. Returns the time from which it is valid.
        """
        agora = time.time() if agora is None else agora
        with self.trava:
            vale = self.vale_desde(nome, valor, agora)
            numero = self.gravar(nome, valor, acao, quem, base, vale, agora)
            try:
                self.sincronizar(controller, agora)
            except Exception as exc:
                self.cancelar(numero)
                self.aplicada = self.assinatura(self.vigentes(agora))
                raise ErroDeConfig("%s %s" % (t("A alteracao nao subiu e foi desfeita:"), exc))
            return vale


def trocar(controller, nova):
    """
    Puts the new configuration in the running server. Everything that can fail is built first; the
    objects in use are only replaced after that, and come back if the replacement fails.
    """
    from src.core.carimbo_tempo import FilaDeCarimbos, config_tsa
    from src.core.notify import Notifier
    from src.core.retention import RetentionPolicy
    config = controller.config
    mudou = [n for n in SECOES if secao(config, n) != secao(nova, n)]
    tsa = config_tsa(nova)
    Notifier(nova)
    RetentionPolicy(None, nova)
    antigas = controller.saidas
    novas = antigas.outra(nova) if SAIDAS in mudou else None
    guardada = dict((k, config.get(k)) for k in ("custody", "retention", "exports", "notify"))
    carimbos, tsa_antiga = controller.carimbos, controller.tsa
    try:
        for nome in mudou:
            _por(config, nome, secao(nova, nome))
        if CARIMBO in mudou:
            if tsa["enabled"] and carimbos:
                carimbos.cfg = tsa
            elif tsa["enabled"]:
                controller.carimbos = FilaDeCarimbos(controller.db, tsa)
            else:
                controller.carimbos = None
            controller.tsa = tsa
        if ALERTAS in mudou:
            controller.notifier.configurar(config)
        if RETENCAO in mudou and getattr(controller, "politica", None):
            controller.politica.configurar(config)
        if novas is not None:
            controller.saidas = novas
            novas.suceder(antigas)
    except Exception:
        for k, v in guardada.items():
            if v is None:
                config.pop(k, None)
            else:
                config[k] = v
        controller.carimbos, controller.tsa, controller.saidas = carimbos, tsa_antiga, antigas
        if carimbos:
            carimbos.cfg = tsa_antiga
        controller.notifier.configurar(config)
        if getattr(controller, "politica", None):
            controller.politica.configurar(config)
        raise
    if CARIMBO in mudou and carimbos and controller.carimbos is None:
        # The captures already in the queue still get their stamp; then the thread ends.
        carimbos.encerrar()
