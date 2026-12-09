# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/oidc.py
# DESCRIPTION: Login do painel por OpenID Connect (F-037, F-450): fluxo de
#              codigo de autorizacao com PKCE (RFC 7636), descoberta pelo
#              /.well-known/openid-configuration, assinatura do id_token
#              conferida pela chave publica do provedor (RS256/384/512 e
#              ES256/384/512) e as reivindicacoes obrigatorias do OIDC Core 1.0
#              (iss, aud, exp, nbf, nonce, sub). So biblioteca padrao e o
#              cryptography, que o projeto ja usa.
#
#              Adaptado do estudo da auditoria (estudo-seguranca-auth). Correcao
#              da avaliacao de 2026-11-30, ponto 9: o cliente nao segue
#              redirecionamento para fora do HTTPS (mesma classe da base de
#              vulnerabilidades). O perfil vem dos grupos do provedor; sem grupo
#              mapeado, o login e recusado (falha fechada).
#
#              O estado do fluxo (state, nonce, verificador PKCE) fica na
#              memoria do processo por 10 minutos, um uso so.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import hashlib
import hmac
import json
import secrets
import ssl
import threading
import time
import urllib.parse
import urllib.request

from src.core.tls import tls_minimo_12
from src.core.vulndb import RedirecionamentoSoHttps

ALGORITMOS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")
CURVAS = {"P-256": "SECP256R1", "P-384": "SECP384R1", "P-521": "SECP521R1"}
ORDEM_DOS_PERFIS = ("admin", "analista", "auditor")
VALIDADE_DO_ESTADO = 600
MAX_ESTADOS = 1000
COOKIE_DO_ESTADO = "si_oidc"


class ErroOidc(RuntimeError):
    """Descoberta, troca do codigo ou conferencia do id_token falhou."""


def b64url(dados):
    """Base64URL sem preenchimento."""
    return base64.urlsafe_b64encode(dados).decode("ascii").rstrip("=")


def de_b64url(texto):
    """Bytes de um Base64URL sem preenchimento."""
    cru = str(texto or "").encode("ascii")
    return base64.urlsafe_b64decode(cru + b"=" * ((4 - len(cru) % 4) % 4))


def par_pkce():
    """(verificador, desafio S256) do PKCE."""
    verificador = b64url(secrets.token_bytes(32))
    return verificador, b64url(hashlib.sha256(verificador.encode("ascii")).digest())


def _hash(alg):
    from cryptography.hazmat.primitives import hashes
    return {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}[alg[2:]]()


def chave_publica(jwk):
    """Chave publica do cryptography a partir de um JWK RSA ou EC."""
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    tipo = str((jwk or {}).get("kty", "")).upper()
    inteiro = (lambda campo: int.from_bytes(de_b64url(jwk[campo]), "big"))
    if tipo == "RSA":
        return rsa.RSAPublicNumbers(inteiro("e"), inteiro("n")).public_key(default_backend())
    if tipo == "EC":
        curva = CURVAS.get(str(jwk.get("crv", "")))
        if not curva:
            raise ErroOidc("curva EC nao suportada: %s" % jwk.get("crv"))
        return ec.EllipticCurvePublicNumbers(inteiro("x"), inteiro("y"),
                                             getattr(ec, curva)()).public_key(default_backend())
    raise ErroOidc("tipo de chave nao suportado: %s" % tipo)


def conferir_assinatura(token, jwk):
    """(cabecalho, reivindicacoes) do JWT cuja assinatura confere com o JWK."""
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    partes = str(token or "").split(".")
    if len(partes) != 3:
        raise ErroOidc("JWT malformado")
    try:
        cabecalho = json.loads(de_b64url(partes[0]).decode("utf-8"))
        corpo = json.loads(de_b64url(partes[1]).decode("utf-8"))
        assinatura = de_b64url(partes[2])
    except Exception as exc:
        raise ErroOidc("JWT ilegivel: %s" % exc)
    alg = str(cabecalho.get("alg", ""))
    if alg not in ALGORITMOS:
        raise ErroOidc("algoritmo recusado: %s" % alg)
    chave = chave_publica(jwk)
    entrada = (partes[0] + "." + partes[1]).encode("ascii")
    try:
        if alg.startswith("RS"):
            if not isinstance(chave, rsa.RSAPublicKey):
                raise ErroOidc("chave nao e RSA para %s" % alg)
            chave.verify(assinatura, entrada, padding.PKCS1v15(), _hash(alg))
        else:
            if not isinstance(chave, ec.EllipticCurvePublicKey):
                raise ErroOidc("chave nao e EC para %s" % alg)
            meio = len(assinatura) // 2
            if not meio or len(assinatura) % 2:
                raise ErroOidc("assinatura ECDSA de tamanho invalido")
            der = utils.encode_dss_signature(int.from_bytes(assinatura[:meio], "big"),
                                             int.from_bytes(assinatura[meio:], "big"))
            chave.verify(der, entrada, ec.ECDSA(_hash(alg)))
    except ErroOidc:
        raise
    except Exception as exc:
        raise ErroOidc("assinatura do JWT nao confere: %s" % exc)
    return cabecalho, corpo


def perfil_dos_grupos(grupos, mapa, padrao=""):
    """Perfil mais alto cujos grupos casam; sem casamento, o padrao (vazio recusa)."""
    meus = set(str(g).strip() for g in (grupos or []) if str(g).strip())
    for perfil in ORDEM_DOS_PERFIS:
        if meus & set(str(g).strip() for g in ((mapa or {}).get(perfil) or [])):
            return perfil
    return padrao if padrao in ORDEM_DOS_PERFIS else None


def _url_https(url):
    if urllib.parse.urlsplit(str(url or "")).scheme != "https":
        raise ErroOidc("endereco do provedor tem de ser HTTPS: %s" % url)


class ClienteOidc(object):
    """Cliente do provedor OIDC configurado em network.auth.oidc."""

    def __init__(self, opcoes, segredo_do_cliente=""):
        op = opcoes or {}
        self.emissor = str(op.get("issuer") or "").rstrip("/")
        self.cliente = str(op.get("client_id") or "")
        self.retorno = str(op.get("redirect_uri") or "")
        self.segredo = str(segredo_do_cliente or "")
        self.escopos = list(op.get("scopes") or ["openid", "profile", "email"])
        self.ca = str(op.get("ca_cert") or "")
        self.reivindicacao_dos_grupos = str(op.get("groups_claim") or "groups")
        self.mapa = dict(op.get("role_map") or {})
        self.padrao = str(op.get("default_role") or "")
        self.folga = int(op.get("clock_skew_seconds", 60))
        self.tempo = int(op.get("timeout", 10))
        for url in (self.emissor, self.retorno):
            _url_https(url)
        if not self.cliente:
            raise ErroOidc("network.auth.oidc.client_id vazio")
        self._descoberta = None
        self._chaves = {}
        self._chaves_em = 0.0
        self._estados = {}
        self._trava = threading.Lock()

    def _abrir(self):
        contexto = tls_minimo_12(ssl.create_default_context(cafile=self.ca or None))
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=contexto),
                                           RedirecionamentoSoHttps())

    def _json(self, url, formulario=None):
        _url_https(url)
        dados = urllib.parse.urlencode(formulario).encode("utf-8") if formulario else None
        pedido = urllib.request.Request(url, data=dados)
        pedido.add_header("Accept", "application/json")
        if dados is not None:
            pedido.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with self._abrir().open(pedido, timeout=self.tempo) as resp:
                return json.loads(resp.read(1024 * 1024).decode("utf-8"))
        except Exception as exc:
            raise ErroOidc("pedido ao provedor falhou (%s): %s"
                           % (urllib.parse.urlsplit(url).netloc, exc))

    def descobrir(self):
        if self._descoberta is None:
            doc = self._json(self.emissor + "/.well-known/openid-configuration")
            for campo in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
                if not doc.get(campo):
                    raise ErroOidc("descoberta sem %s" % campo)
                if campo != "issuer":
                    _url_https(doc[campo])
            if str(doc["issuer"]).rstrip("/") != self.emissor:
                raise ErroOidc("descoberta com emissor diferente do configurado")
            self._descoberta = doc
        return self._descoberta

    def iniciar(self, volta="/"):
        """URL do provedor para onde mandar o navegador; guarda o estado."""
        return self.iniciar_com_estado(volta)[0]

    def iniciar_com_estado(self, volta="/"):
        """(URL do provedor, state): o state vai tambem no cookie de correlacao."""
        doc = self.descobrir()
        estado = b64url(secrets.token_bytes(32))
        nonce = b64url(secrets.token_bytes(32))
        verificador, desafio = par_pkce()
        agora = time.time()
        with self._trava:
            for k in [k for k, v in self._estados.items() if v["ate"] < agora]:
                del self._estados[k]
            while len(self._estados) >= MAX_ESTADOS:
                # [AUD-145] Cheio, sai o mais antigo: pedidos publicos em massa
                # nao derrubam o login dos outros por 10 minutos.
                del self._estados[min(self._estados, key=lambda k: self._estados[k]["ate"])]
            self._estados[hashlib.sha256(estado.encode("ascii")).hexdigest()] = {
                "nonce": nonce, "verificador": verificador, "volta": volta,
                "ate": agora + VALIDADE_DO_ESTADO}
        params = {"response_type": "code", "client_id": self.cliente,
                  "redirect_uri": self.retorno, "scope": " ".join(self.escopos),
                  "state": estado, "nonce": nonce, "code_challenge": desafio,
                  "code_challenge_method": "S256"}
        sep = "&" if "?" in doc["authorization_endpoint"] else "?"
        return doc["authorization_endpoint"] + sep + urllib.parse.urlencode(params), estado

    def _estado(self, estado):
        chave = hashlib.sha256(str(estado or "").encode("utf-8")).hexdigest()
        with self._trava:
            dados = self._estados.pop(chave, None)
        if not dados or dados["ate"] < time.time():
            raise ErroOidc("estado desconhecido ou vencido")
        return dados

    def _chave(self, kid):
        for forcar in (False, True):
            if forcar or not self._chaves or time.time() - self._chaves_em > 300:
                doc = self._json(self.descobrir()["jwks_uri"])
                # [AUD-149] So chave de assinatura (use ausente ou "sig").
                self._chaves = dict((str(k["kid"]), k) for k in (doc.get("keys") or [])
                                    if k.get("kid") and k.get("use", "sig") == "sig")
                self._chaves_em = time.time()
            if kid in self._chaves:
                return self._chaves[kid]
        raise ErroOidc("chave kid=%r ausente no JWKS" % kid)

    def conferir_id_token(self, token, nonce, agora=None):
        """Reivindicacoes do id_token, com assinatura e campos obrigatorios conferidos."""
        try:
            cabecalho = json.loads(de_b64url(str(token).split(".")[0]).decode("utf-8"))
        except Exception:
            raise ErroOidc("cabecalho do id_token ilegivel")
        _, rei = conferir_assinatura(token, self._chave(str(cabecalho.get("kid") or "")))
        agora = int(time.time() if agora is None else agora)
        if str(rei.get("iss", "")).rstrip("/") != self.emissor:
            raise ErroOidc("emissor do id_token diferente")
        aud = rei.get("aud")
        if self.cliente not in (aud if isinstance(aud, list) else [aud]):
            raise ErroOidc("id_token de outro cliente")
        if isinstance(aud, list) and len(aud) > 1 and rei.get("azp") != self.cliente:
            # [AUD-149] OIDC Core 1.0, secao 3.1.3.7: com varios publicos, o azp
            # tem de ser este cliente.
            raise ErroOidc("id_token com varios publicos sem azp deste cliente")
        exp, nbf = rei.get("exp"), rei.get("nbf")
        if not isinstance(exp, (int, float)) or agora >= exp + self.folga:
            raise ErroOidc("id_token vencido")
        if isinstance(nbf, (int, float)) and agora < nbf - self.folga:
            raise ErroOidc("id_token ainda nao valido")
        if not nonce or not hmac.compare_digest(str(rei.get("nonce", "")), str(nonce)):
            raise ErroOidc("nonce do id_token diferente")
        if not rei.get("sub"):
            raise ErroOidc("id_token sem sub")
        return rei

    def concluir(self, estado, codigo):
        """Troca o codigo, confere o id_token e devolve a identidade com o perfil."""
        dados = self._estado(estado)
        formulario = {"grant_type": "authorization_code", "code": str(codigo),
                      "redirect_uri": self.retorno, "client_id": self.cliente,
                      "code_verifier": dados["verificador"]}
        if self.segredo:
            formulario["client_secret"] = self.segredo
        resposta = self._json(self.descobrir()["token_endpoint"], formulario)
        if not resposta.get("id_token"):
            raise ErroOidc("resposta do provedor sem id_token")
        rei = self.conferir_id_token(resposta["id_token"], dados["nonce"])
        grupos = rei.get(self.reivindicacao_dos_grupos) or []
        if isinstance(grupos, str):
            grupos = [grupos]
        perfil = perfil_dos_grupos(grupos, self.mapa, self.padrao)
        if perfil is None:
            raise PermissionError("nenhum grupo do usuario tem perfil no painel")
        nome = rei.get("preferred_username") or rei.get("email") or rei.get("sub")
        return {"sub": str(rei["sub"]), "nome": str(nome), "exibicao": str(rei.get("name") or nome),
                "email": str(rei.get("email") or ""), "perfil": perfil, "volta": dados["volta"]}
