# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/carimbo_tempo.py
# DESCRIPTION: External RFC 3161 timestamp for the custody record of
#              each capture. Off by default (custody.tsa.enabled), so as
#              not to depend on the internet in an isolated environment.
#
#              The request (TimeStampReq) is built in DER right here, with no
#              new dependency; the response (TimeStampResp) is read by a
#              minimal DER reader, which extracts the status, the token and, from inside
#              it, the TSTInfo (genTime, serial, policy and messageImprint).
#              The TSA signature over the token is checked by the
#              "openssl ts -verify" command against the configured ca_cert.
#
#              What gets stamped: SHA-256 of the custody record as the agent
#              signed it (with the signature, and with timestamp_authority as None),
#              so the stamp covers the capture digest, the chain and the
#              agent signature.
#
#              Structures per RFC 3161, sections 2.4.1 (TimeStampReq,
#              MessageImprint), 2.4.2 (TimeStampResp, PKIStatusInfo, TSTInfo,
#              id-ct-TSTInfo) and 3.4 (HTTP transport).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import hashlib
import logging
import os
import queue
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

LOG = logging.getLogger("CarimboTempo")

# Content type of the request and the response (RFC 3161, 3.4).
TIPO_PEDIDO = "application/timestamp-query"
TIPOS_RESPOSTA = ("application/timestamp-reply", "application/timestamp-response")
# A TSA response is a few KB; the ceiling prevents reading endlessly from a destination
# that sends something else.
MAX_RESPOSTA = 256 * 1024

# Estados gravados em timestamp_authority["status"].
CARIMBADO = "carimbado"
RECUSADO = "recusado"
ERRO = "erro"

# Check states, stored in custody_check["carimbo"]["estado"].
C_DESLIGADO = "desligado"
C_PENDENTE = "pendente"
C_VALIDO = "valido"
C_INVALIDO = "invalido"
C_ERRO = "erro"
C_NAO_CONFERIDO = "nao conferido"

_OID_SHA256 = bytes((0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01))
_OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"

# Fields the server adds to the record after the agent signs; in the
# signature check and in computing what gets stamped, they go back to the value
# the agent stored.
CAMPOS_DO_SERVIDOR = {"timestamp_authority": None}


class ErroDeCarimbo(Exception):
    """Timestamp request or response that cannot be used."""


# ------------------------------------------------------------------------------
# DER: the minimum to build the request and read the response
# ------------------------------------------------------------------------------
def _comprimento(n):
    if n < 0x80:
        return bytes((n,))
    corpo = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(corpo),)) + corpo


def _tlv(etiqueta, conteudo):
    return bytes((etiqueta,)) + _comprimento(len(conteudo)) + conteudo


def _inteiro(n):
    corpo = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if corpo[0] & 0x80:
        corpo = b"\x00" + corpo
    return _tlv(0x02, corpo)


def montar_pedido(digest_hex, nonce=None):
    """
    TimeStampReq in DER (RFC 3161, 2.4.1): version 1, messageImprint with
    SHA-256, nonce and certReq true (the token carries the TSA certificate,
    for the offline check). Returns (bytes, nonce).
    """
    hashed = bytes.fromhex(digest_hex)
    if len(hashed) != 32:
        raise ErroDeCarimbo("o digest a carimbar precisa ter 32 bytes (SHA-256)")
    nonce = secrets.randbits(63) if nonce is None else int(nonce)
    algoritmo = _tlv(0x30, _OID_SHA256 + b"\x05\x00")
    imprint = _tlv(0x30, algoritmo + _tlv(0x04, hashed))
    corpo = _inteiro(1) + imprint + _inteiro(nonce) + b"\x01\x01\xff"
    return _tlv(0x30, corpo), nonce


def _ler(dados, pos):
    """(tag, content start, content end) of the element at pos."""
    if pos + 2 > len(dados):
        raise ErroDeCarimbo("DER truncado")
    etiqueta = dados[pos]
    n = dados[pos + 1]
    pos += 2
    if n & 0x80:
        tam = n & 0x7F
        if tam == 0 or tam > 4 or pos + tam > len(dados):
            raise ErroDeCarimbo("comprimento DER invalido")
        n = int.from_bytes(dados[pos:pos + tam], "big")
        pos += tam
    if pos + n > len(dados):
        raise ErroDeCarimbo("DER truncado")
    return etiqueta, pos, pos + n


def _filhos(dados, inicio, fim):
    """Elements inside a SEQUENCE/SET/[n]: list of (tag, start, end, tlv_start)."""
    saida, pos = [], inicio
    while pos < fim:
        etiqueta, ini, f = _ler(dados, pos)
        saida.append((etiqueta, ini, f, pos))
        pos = f
    return saida


def _oid(conteudo):
    if not conteudo:
        return ""
    partes = [conteudo[0] // 40, conteudo[0] % 40]
    valor = 0
    for b in conteudo[1:]:
        valor = (valor << 7) | (b & 0x7F)
        if not b & 0x80:
            partes.append(valor)
            valor = 0
    return ".".join(str(p) for p in partes)


def _gentime_utc(texto):
    """GeneralizedTime (AAAAMMDDhhmmss[.f]Z) em ISO 8601 UTC."""
    t = texto.decode("ascii", "replace")
    if len(t) < 15 or not t.endswith("Z"):
        return t
    base = "%s-%s-%sT%s:%s:%s" % (t[0:4], t[4:6], t[6:8], t[8:10], t[10:12], t[12:14])
    fracao = t[14:-1]
    return base + (fracao if fracao.startswith(".") else "") + "Z"


def ler_tstinfo(token):
    """
    From the token (ContentInfo with SignedData), the TSTInfo: genTime in UTC, serial,
    policy, algorithm and value of the messageImprint (RFC 3161, 2.4.2).
    """
    et, ini, fim = _ler(token, 0)
    ci = _filhos(token, ini, fim)
    if et != 0x30 or len(ci) < 2 or _oid(token[ci[0][1]:ci[0][2]]) != _OID_SIGNED_DATA:
        raise ErroDeCarimbo("token sem SignedData")
    _e, ini, fim = _ler(token, ci[1][1])  # [0] EXPLICIT -> SignedData
    sd = _filhos(token, ini, fim)
    if len(sd) < 3:
        raise ErroDeCarimbo("SignedData incompleto")
    eci = _filhos(token, sd[2][1], sd[2][2])
    if len(eci) < 2 or _oid(token[eci[0][1]:eci[0][2]]) != _OID_TSTINFO:
        raise ErroDeCarimbo("o token nao traz TSTInfo")
    et, ini, fim = _ler(token, eci[1][1])  # [0] EXPLICIT -> OCTET STRING
    if et != 0x04:
        raise ErroDeCarimbo("eContent fora do formato DER esperado")
    tst = token[ini:fim]
    _e, ini, fim = _ler(tst, 0)
    campos = _filhos(tst, ini, fim)
    if len(campos) < 5:
        raise ErroDeCarimbo("TSTInfo incompleto")
    # [AUD-205] Structure checked before indexing: malformed DER becomes
    # ErroDeCarimbo, never IndexError.
    if campos[2][0] != 0x30:
        raise ErroDeCarimbo("messageImprint fora do formato DER esperado")
    imp = _filhos(tst, campos[2][1], campos[2][2])
    if len(imp) < 2 or imp[0][0] != 0x30 or imp[1][0] != 0x04:
        raise ErroDeCarimbo("messageImprint incompleto")
    alg = _filhos(tst, imp[0][1], imp[0][2])
    if len(alg) < 1:
        raise ErroDeCarimbo("algoritmo do messageImprint ausente")
    if campos[4][0] != 0x18:
        raise ErroDeCarimbo("genTime fora do formato DER esperado")
    # [AUD-200] nonce (RFC 3161, 2.4.2): first INTEGER after genTime
    # (accuracy and ordering, optional, come before; tsa [0] and extensions [1],
    # after). None when the TSA returned no nonce.
    nonce = None
    for c in campos[5:]:
        if c[0] == 0x02:
            nonce = int.from_bytes(tst[c[1]:c[2]], "big", signed=True)
            break
        if c[0] in (0xA0, 0xA1):
            break
    return {
        "nonce": nonce,
        "politica": _oid(tst[campos[1][1]:campos[1][2]]),
        "algoritmo": "sha256" if tst[alg[0][3]:alg[0][2]] == _OID_SHA256
        else _oid(tst[alg[0][1]:alg[0][2]]),
        "digest": tst[imp[1][1]:imp[1][2]].hex(),
        "serial": int.from_bytes(tst[campos[3][1]:campos[3][2]], "big"),
        "gen_time_utc": _gentime_utc(tst[campos[4][1]:campos[4][2]]),
    }


def ler_resposta(resposta):
    """
    TimeStampResp (RFC 3161, 2.4.2): (PKIStatus status, token in bytes or None).
    status 0 (granted) and 1 (grantedWithMods) carry a token.
    """
    et, ini, fim = _ler(resposta, 0)
    if et != 0x30:
        raise ErroDeCarimbo("resposta nao e um TimeStampResp")
    partes = _filhos(resposta, ini, fim)
    if not partes:
        raise ErroDeCarimbo("resposta vazia")
    info = _filhos(resposta, partes[0][1], partes[0][2])
    if not info or info[0][0] != 0x02:
        raise ErroDeCarimbo("PKIStatusInfo sem status")
    status = int.from_bytes(resposta[info[0][1]:info[0][2]], "big")
    token = resposta[partes[1][3]:partes[1][2]] if len(partes) > 1 else None
    return status, token


# ------------------------------------------------------------------------------
# WHAT GETS STAMPED
# ------------------------------------------------------------------------------
def registro_do_agente(registro):
    """The record as the agent signed it: server fields at their original value."""
    original = dict(registro or {})
    original.update(CAMPOS_DO_SERVIDOR)
    return original


def digest_a_carimbar(registro):
    """SHA-256 (hex) of the agent record, with the signature, in canonical form."""
    from src.core.custody import canonical_bytes
    return hashlib.sha256(canonical_bytes(registro_do_agente(registro))).hexdigest()


# ------------------------------------------------------------------------------
# CONFIGURACAO E TRANSPORTE
# ------------------------------------------------------------------------------
def config_tsa(config):
    """custody.tsa normalized; enabled false when the URL is not http(s)."""
    bruto = (((config or {}).get("custody") or {}).get("tsa") or {})
    url = str(bruto.get("url") or "").strip()
    cfg = {"enabled": bool(bruto.get("enabled")), "url": url,
           "ca_cert": str(bruto.get("ca_cert") or "").strip(),
           "timeout": max(1, min(60, int(bruto.get("timeout") or 5))),
           "verify_tls": bruto.get("verify_tls", True) is not False}
    if cfg["enabled"] and not url_aceita(url):
        LOG.error("[TSA] custody.tsa.url invalida (so http ou https com host): carimbo desligado")
        cfg["enabled"] = False
    return cfg


def url_aceita(url):
    """Only http or https with a host."""
    try:
        partes = urllib.parse.urlparse(url or "")
    except ValueError:
        return False
    return partes.scheme in ("http", "https") and bool(partes.netloc)


class _SemRedirecionamento(urllib.request.HTTPRedirectHandler):
    """The request goes to the configured TSA and only to it (same rule as notify)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def enviar_http(url, corpo, timeout, verify_tls=True):
    """POST of the TimeStampReq; returns the response body (bytes)."""
    from src.core.tls import tls_minimo_12
    if not url_aceita(url):
        raise ErroDeCarimbo("URL da TSA recusada")
    contexto = ssl.create_default_context()
    if not verify_tls:
        contexto.check_hostname = False
        contexto.verify_mode = ssl.CERT_NONE
    tls_minimo_12(contexto)
    abridor = urllib.request.build_opener(_SemRedirecionamento(),
                                          urllib.request.HTTPSHandler(context=contexto))
    req = urllib.request.Request(url, data=corpo, method="POST",
                                 headers={"Content-Type": TIPO_PEDIDO,
                                          "Accept": TIPOS_RESPOSTA[0]})
    with abridor.open(req, timeout=timeout) as r:
        tipo = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if tipo and tipo not in TIPOS_RESPOSTA:
            raise ErroDeCarimbo("resposta com tipo %s" % tipo)
        dados = r.read(MAX_RESPOSTA + 1)
    if len(dados) > MAX_RESPOSTA:
        raise ErroDeCarimbo("resposta maior que %d bytes" % MAX_RESPOSTA)
    return dados


def obter_carimbo(registro, cfg, enviar=None, agora=None):
    """
    Asks the TSA for the record stamp. Never raises: a failure becomes
    {"status": "erro"} with the reason, so it is recorded in the capture.
    """
    enviar = enviar or enviar_http
    agora = time.time() if agora is None else agora
    base = {"url": cfg.get("url"), "hash_algorithm": "sha256",
            "pedido_em_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(agora))}
    try:
        alvo = digest_a_carimbar(registro)
        base["digest_carimbado"] = alvo
        pedido, nonce = montar_pedido(alvo)
        status, token = ler_resposta(enviar(cfg["url"], pedido, cfg.get("timeout", 5),
                                            cfg.get("verify_tls", True)))
        if status not in (0, 1) or not token:
            return dict(base, status=RECUSADO, erro="TSA recusou o pedido (PKIStatus %d)" % status)
        info = ler_tstinfo(token)
        if info["digest"] != alvo:
            return dict(base, status=RECUSADO,
                        erro="o token da TSA nao cobre o digest pedido")
        # [AUD-200] RFC 3161, 2.4.2: the token nonce must be the request one;
        # missing or different, the response may be a replay of another one.
        if info["nonce"] != nonce:
            return dict(base, status=RECUSADO,
                        erro="o token da TSA nao traz o nonce do pedido")
        return dict(base, status=CARIMBADO, gen_time_utc=info["gen_time_utc"],
                    serial=str(info["serial"]), politica=info["politica"],
                    nonce=str(nonce), token_b64=base64.b64encode(token).decode("ascii"))
    except Exception as exc:
        return dict(base, status=ERRO, erro=str(exc)[:300])


# ------------------------------------------------------------------------------
# CONFERENCIA OFFLINE
# ------------------------------------------------------------------------------
def conferir_carimbo(registro, ca_cert="", openssl=None):
    """
    Checks, with no network, the stamp stored in the record:
      1. the token covers exactly the digest of the agent record (always);
      2. the TSA signature, with "openssl ts -verify" against ca_cert,
         when there are ca_cert and openssl.
    Returns {"estado", "detalhe", "gen_time_utc"}.
    """
    carimbo = (registro or {}).get("timestamp_authority")
    if not carimbo:
        return {"estado": C_DESLIGADO, "detalhe": "sem carimbo de tempo externo"}
    if carimbo.get("status") != CARIMBADO:
        return {"estado": C_ERRO, "detalhe": "carimbo nao obtido: %s"
                % (carimbo.get("erro") or carimbo.get("status"))}
    try:
        token = base64.b64decode(carimbo.get("token_b64") or "")
        info = ler_tstinfo(token)
    except Exception as exc:
        return {"estado": C_INVALIDO, "detalhe": "token ilegivel: %s" % exc}
    alvo = digest_a_carimbar(registro)
    if info["algoritmo"] != "sha256" or info["digest"] != alvo:
        return {"estado": C_INVALIDO, "gen_time_utc": info["gen_time_utc"],
                "detalhe": "o token nao cobre o registro desta captura"}
    ok_digest = "token cobre o digest %s, genTime %s" % (alvo[:16], info["gen_time_utc"])
    binario = openssl or shutil.which("openssl")
    if not ca_cert or not os.path.isfile(ca_cert):
        return {"estado": C_NAO_CONFERIDO, "gen_time_utc": info["gen_time_utc"],
                "detalhe": ok_digest + "; assinatura da TSA nao conferida (sem ca_cert)"}
    if not binario:
        return {"estado": C_NAO_CONFERIDO, "gen_time_utc": info["gen_time_utc"],
                "detalhe": ok_digest + "; assinatura da TSA nao conferida (sem openssl)"}
    pasta = tempfile.mkdtemp(prefix="si_tsa_")
    try:
        arq = os.path.join(pasta, "token.der")
        # [AUD-205] token written for the owner only (0600).
        fd = os.open(arq, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(token)
        r = subprocess.run([binario, "ts", "-verify", "-digest", alvo, "-token_in",
                            "-in", arq, "-CAfile", ca_cert],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        saida = (r.stdout + r.stderr).decode("utf-8", "replace")
    except Exception as exc:
        return {"estado": C_NAO_CONFERIDO, "gen_time_utc": info["gen_time_utc"],
                "detalhe": ok_digest + "; openssl falhou: %s" % exc}
    finally:
        shutil.rmtree(pasta, ignore_errors=True)
    # The measured fact is the "Verification: OK" line; the return code alone
    # is not enough.
    if r.returncode == 0 and "Verification: OK" in saida:
        return {"estado": C_VALIDO, "gen_time_utc": info["gen_time_utc"],
                "detalhe": ok_digest + "; assinatura da TSA conferida contra o ca_cert"}
    return {"estado": C_INVALIDO, "gen_time_utc": info["gen_time_utc"],
            "detalhe": "assinatura da TSA recusada pelo openssl: %s"
            % " ".join(saida.split())[:200]}


# ------------------------------------------------------------------------------
# OWN QUEUE: ingestion never waits for the TSA
# ------------------------------------------------------------------------------
PENDENTES_POR_VEZ = 500


class FilaDeCarimbos(object):
    """
    Own thread that asks for the stamp of each stored capture. Ingestion only
    enqueues; a TSA that is down becomes an error recorded in the capture and in the log, without
    delaying or rejecting anything.

    [F-781] A capture that did not fit in the queue, or that was still in it when the server
    stopped, is read from the database when the queue empties: it is there as pending.
    """

    def __init__(self, db, cfg, enviar=None, teto=1000):
        self.db = db
        self.cfg = cfg
        self.enviar = enviar
        self.fila = queue.Queue(maxsize=teto)
        self._desde = 0          # id to look for pending ones after, or None with nothing to look for
        self.contadores = {"carimbado": 0, "falha": 0, "descartado": 0}
        # [AUD-205] counters changed by ingestion and by the queue thread.
        self._trava = threading.Lock()
        self._fim = False
        self._thread = threading.Thread(target=self._laco, name="tsa", daemon=True)
        self._thread.start()

    def encerrar(self):
        """[F-513] Ends the thread once the captures already in the queue have their stamp."""
        self._fim = True
        try:
            self.fila.put_nowait(None)
        except queue.Full:
            pass                 # the loop also ends when it empties the queue

    def pedir(self, snap_id):
        """Enqueues without blocking; with the queue full, the capture is left for later and counted."""
        try:
            self.fila.put_nowait(snap_id)
            return True
        except queue.Full:
            self._contar("descartado")
            with self._trava:
                self._desde = snap_id - 1 if self._desde is None else min(self._desde, snap_id - 1)
            LOG.warning("[TSA] Fila cheia: captura %s recebe o carimbo quando a fila esvaziar", snap_id)
            return False

    def processar(self, snap_id):
        """Asks for, stores and checks the stamp of one capture (used by the loop and in tests)."""
        registro, _ = self.db.get_custody_of(snap_id)
        if not registro:
            return None
        # Read once: the Settings screen may change it between the request and the check.
        cfg = self.cfg
        carimbo = obter_carimbo(registro, cfg, enviar=self.enviar)
        registro = dict(registro, timestamp_authority=carimbo)
        conferencia = conferir_carimbo(registro, cfg.get("ca_cert"))
        self.db.set_custody_timestamp(snap_id, carimbo, conferencia)
        if carimbo.get("status") == CARIMBADO:
            self._contar("carimbado")
        else:
            self._contar("falha")
            LOG.warning("[TSA] Captura %s sem carimbo: %s", snap_id, carimbo.get("erro"))
        return carimbo

    def _contar(self, chave):
        with self._trava:
            self.contadores[chave] += 1

    def _ja_carimbada(self, snap_id):
        """A capture stored while the pending ones were read may come twice."""
        registro, _ = self.db.get_custody_of(snap_id)
        return bool((registro or {}).get("timestamp_authority"))

    def _buscar_pendentes(self):
        """Puts back in the queue the captures the database has as pending, a part at a time."""
        with self._trava:
            desde, self._desde = self._desde, None
        if desde is None or not hasattr(self.db, "capturas_sem_carimbo"):
            return
        try:
            ids = self.db.capturas_sem_carimbo(desde, PENDENTES_POR_VEZ)
        except Exception as exc:
            LOG.error("[TSA] Capturas pendentes nao lidas: %s", exc)
            return
        for snap_id in ids:
            self.pedir(snap_id)
        if len(ids) == PENDENTES_POR_VEZ:
            with self._trava:
                self._desde = ids[-1] if self._desde is None else min(self._desde, ids[-1])

    def _laco(self):
        while not (self._fim and self.fila.empty()):
            if self._desde is not None and self.fila.empty() and not self._fim:
                self._buscar_pendentes()
                if self.fila.empty():
                    continue
            snap_id = self.fila.get()
            try:
                if snap_id is not None and not self._ja_carimbada(snap_id):
                    self.processar(snap_id)
            except Exception as exc:
                self.contadores["falha"] += 1
                LOG.error("[TSA] Falha ao carimbar a captura %s: %s", snap_id, exc)
            finally:
                self.fila.task_done()
