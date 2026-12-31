# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/autenticacao.py
# DESCRIPTION: Panel login with several users and profiles (F-037, F-449,
#              F-450). A single core: users, server-side sessions, profiles and the
#              permission matrix; the login methods (local password with
#              second factor, OIDC in src/core/oidc.py) only say who it is.
#
#              Adapted from the audit study (estudo-seguranca-auth), with the
#              fixes recorded in the review of 2026-11-30:
#              - a wrong second factor code counts as an attempt, and the same
#                code is not valid twice (RFC 6238, section 5.2);
#              - the second factor secret is encrypted (AES-GCM), with the
#                key in a 0600 file outside the database;
#              - a nonexistent user costs the same hash computation as a wrong
#                password, so timing does not reveal which names exist;
#              - the emergency account is not locked as a whole: the
#                wrong attempts lock only the address they came from, and
#                nobody from outside can lock it;
#              - a change of profile or password, or deactivation, drops the open
#                sessions (the session checks the current profile on every request);
#              - password always, including on 127.0.0.1 (F-449): there is no
#                open panel mode;
#              - a single access record (C-184, src/core/acessos.py), with the
#                event type and the result.
#              LDAP is out of this version: the directory comes through OIDC
#              (Keycloak, Dex, Entra ID), without the password passing through the tool.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import binascii
import hashlib
import hmac
import logging
import os
import secrets
import struct
import threading
import time
from contextlib import closing

from src.core import sqldb
from src.core.entrada_do_agente import inteiro_do_texto

LOG = logging.getLogger("Autenticacao")

ADMIN = "admin"
ANALISTA = "analista"
AUDITOR = "auditor"
PERFIS = (ADMIN, ANALISTA, AUDITOR)
NIVEL = {AUDITOR: 1, ANALISTA: 2, ADMIN: 3}

ORIGEM_LOCAL = "local"
ORIGEM_OIDC = "oidc"

# Permissions. Checked on the server on every request, before routing.
VER = "ver"                        # screens and reports (each opening goes to C-184)
VER_ACESSOS = "ver_acessos"        # access record and chain check
COMANDAR = "comandar"              # capture, cadence, priority, queue, SCAP
COMANDO_DE_RISCO = "comando_de_risco"  # test scenario, restart, retention
GERIR_USUARIOS = "gerir_usuarios"
PROPRIA_CONTA = "propria_conta"

PERMISSOES = {
    AUDITOR: frozenset([VER, VER_ACESSOS, PROPRIA_CONTA]),
    ANALISTA: frozenset([VER, COMANDAR, PROPRIA_CONTA]),
    ADMIN: frozenset([VER, VER_ACESSOS, COMANDAR, COMANDO_DE_RISCO, GERIR_USUARIOS,
                      PROPRIA_CONTA]),
}

# Routes that require more than VIEW. The first match wins.
ROTAS_DE_RISCO = ('/cmd/chaos/', '/cmd/restart/', '/cmdretencao')
ROTAS_DE_COMANDO = ('/cmd/', '/cmdcancel/', '/cmdclear/', '/priority/', '/cmdcadencia/',
                    '/cmdescalada/', '/cmdsugestoes/', '/cmdetiquetas/', '/cmdreferencia/',
                    '/cmdplano/', '/planos/confirmar',
                    # [AUD-167] The labels form only serves those who write.
                    '/etiquetas/')
ROTAS_DE_USUARIOS = ('/admin/usuarios', '/admin/certificados', '/admin/chaves-agentes', '/configuracoes')
ROTAS_DE_ACESSOS = ('/admin/acessos',)
ROTAS_DA_CONTA = ('/conta',)
# Open without a session: the login itself.
ROTAS_PUBLICAS = ('/login', '/auth/oidc/login', '/auth/oidc/callback')

SENHA_MINIMA = 12
# Public read API tokens.
PREFIXO_TOKEN_API = "si_"
TOKEN_API_DIAS = 90
TOKEN_API_DIAS_MAXIMO = 365
TOKENS_API_POR_USUARIO = 20   # valid ones at the same time (F-783)
PASSO_TOTP = 30
# Hash of any password, only to spend the same time on a user that
# does not exist (computed once, the first time it is needed).
_HASH_FICTICIO = []


def permissao_da_rota(rota):
    """Permission required by a panel route (None for the public ones)."""
    rota = (rota or "/").split("?")[0]
    if rota.startswith(ROTAS_PUBLICAS):
        return None
    for prefixos, permissao in ((ROTAS_DE_RISCO, COMANDO_DE_RISCO),
                                (ROTAS_DE_COMANDO, COMANDAR),
                                (ROTAS_DE_USUARIOS, GERIR_USUARIOS),
                                (ROTAS_DE_ACESSOS, VER_ACESSOS),
                                (ROTAS_DA_CONTA, PROPRIA_CONTA)):
        if rota.startswith(prefixos):
            return permissao
    return VER


def pode(perfil, permissao, analista_com_risco=False):
    """Whether the profile has the permission. Unknown profile or permission: no."""
    if permissao is None:
        return True
    if permissao in PERMISSOES.get(perfil, ()):
        return True
    return bool(analista_com_risco and perfil == ANALISTA and permissao == COMANDO_DE_RISCO)


# ------------------------------------------------------------------------------
# SENHA
# ------------------------------------------------------------------------------
ITERACOES_PBKDF2 = 600000


def hash_da_senha(senha):
    """
    PBKDF2-SHA256 in the Werkzeug format ("pbkdf2:sha256:N$sal$hex"), the same
    as network.auth.password_hash, done with the standard library only.
    """
    sal = secrets.token_urlsafe(12)
    dk = hashlib.pbkdf2_hmac("sha256", str(senha).encode("utf-8"), sal.encode("utf-8"),
                             ITERACOES_PBKDF2)
    return "pbkdf2:sha256:%d$%s$%s" % (ITERACOES_PBKDF2, sal, binascii.hexlify(dk).decode())


def _calcula(metodo, sal, senha):
    """Hex of the Werkzeug method (pbkdf2:<hash>[:N] or scrypt[:n:r:p]), or None."""
    partes = metodo.split(":")
    try:
        if partes[0] == "pbkdf2":
            nome = partes[1] if len(partes) > 1 else "sha256"
            n = int(partes[2]) if len(partes) > 2 else 260000
            return binascii.hexlify(hashlib.pbkdf2_hmac(
                nome, senha.encode("utf-8"), sal.encode("utf-8"), n)).decode()
        if partes[0] == "scrypt":
            n, r, p = (int(x) for x in (partes[1:4] if len(partes) >= 4 else (32768, 8, 1)))
            return binascii.hexlify(hashlib.scrypt(
                senha.encode("utf-8"), salt=sal.encode("utf-8"), n=n, r=r, p=p,
                maxmem=132 * n * r * p, dklen=64)).decode()
    except (ValueError, AttributeError, TypeError):
        return None
    return None


def confere_senha(guardado, senha):
    """Checks the password; without a stored hash, spends the same time and refuses."""
    if not guardado:
        if not _HASH_FICTICIO:
            _HASH_FICTICIO.append(hash_da_senha(secrets.token_hex(16)))
        confere_senha(_HASH_FICTICIO[0], senha)
        return False
    if str(guardado).count("$") != 2:
        return False
    metodo, sal, esperado = str(guardado).split("$")
    calculado = _calcula(metodo, sal, str(senha or ""))
    return bool(calculado) and hmac.compare_digest(calculado, esperado)


def senha_aleatoria():
    """Initial password: 24 characters of the URL-safe alphabet."""
    return secrets.token_urlsafe(18)


# ------------------------------------------------------------------------------
# SEGUNDO FATOR (TOTP, RFC 6238)
# ------------------------------------------------------------------------------
def segredo_totp():
    """New Base32 secret, without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def uri_totp(segredo, usuario, emissor="Sys-Inspector"):
    """otpauth:// URI for the authenticator app."""
    # [AUD-149] Label and issuer encoded: a name with a space, ':' or '&'
    # broke the URI (and the QR code).
    from urllib.parse import quote
    return ("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30"
            % (quote(emissor, safe=""), quote(str(usuario), safe=""), segredo,
               quote(emissor, safe="")))


def codigo_totp(segredo, passo):
    """6-digit code of the step (30 s counter)."""
    limpo = str(segredo or "").strip().upper().replace(" ", "")
    chave = base64.b32decode(limpo + "=" * ((8 - len(limpo) % 8) % 8), casefold=True)
    resumo = hmac.new(chave, struct.pack(">Q", int(passo)), hashlib.sha1).digest()
    desloc = resumo[-1] & 0x0F
    numero = struct.unpack(">I", resumo[desloc:desloc + 4])[0] & 0x7FFFFFFF
    return str(numero % 1000000).zfill(6)


def passo_do_codigo(segredo, codigo, ultimo_passo, agora=None, janela=1):
    """
    Step in which the code is valid, or None. Only accepts a step greater than the last one
    used: the same code does not get in twice (RFC 6238, section 5.2).
    """
    codigo = str(codigo or "").strip()
    if not segredo or len(codigo) != 6 or inteiro_do_texto(codigo) is None:
        return None
    atual = int((time.time() if agora is None else agora) // PASSO_TOTP)
    for passo in range(atual - janela, atual + janela + 1):
        if passo <= int(ultimo_passo or 0):
            continue
        if hmac.compare_digest(codigo, codigo_totp(segredo, passo)):
            return passo
    return None


class Cofre(object):
    """
    Encrypts the second factor secret (AES-GCM). The key lives in a 0600 file
    outside the database: a copy of the database alone does not give away the secrets.
    """

    def __init__(self, caminho):
        self.caminho = caminho
        self._chave = None
        self._trava_da_chave = threading.Lock()

    def _carregar(self):
        # [AUD-149] Two threads on the first load do not create two keys.
        with self._trava_da_chave:
            return self._carregar_sem_trava()

    def _carregar_sem_trava(self):
        if self._chave is None:
            if not os.path.exists(self.caminho):
                pasta = os.path.dirname(os.path.abspath(self.caminho))
                os.makedirs(pasta, exist_ok=True)
                fd = os.open(self.caminho, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as arq:
                    arq.write(secrets.token_bytes(32))
            with open(self.caminho, "rb") as arq:
                chave = arq.read()
            if len(chave) != 32:
                raise RuntimeError("chave de %s com tamanho invalido" % self.caminho)
            self._chave = chave
        return self._chave

    def cifrar(self, texto):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = secrets.token_bytes(12)
        corpo = AESGCM(self._carregar()).encrypt(nonce, texto.encode("utf-8"), b"totp")
        return "v1:" + base64.b64encode(nonce + corpo).decode("ascii")

    def decifrar(self, guardado):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if not str(guardado or "").startswith("v1:"):
            raise ValueError("segredo sem cifra conhecida")
        cru = base64.b64decode(guardado[3:])
        return AESGCM(self._carregar()).decrypt(cru[:12], cru[12:], b"totp").decode("utf-8")


# ------------------------------------------------------------------------------
# ARMAZENAMENTO
# ------------------------------------------------------------------------------
_COLUNAS_USUARIO = ("id", "nome", "exibicao", "email", "origem", "sub_externo", "perfil",
                    "hash_senha", "totp_cifrado", "totp_ligado", "totp_ultimo_passo",
                    "emergencia", "desativado", "trocar_senha", "tentativas", "travado_ate",
                    "criado", "atualizado", "ultimo_login")


class TentativasPorEndereco(object):
    """
    Password checks an address may cause in a window, in memory.

    The check costs CPU on purpose (PBKDF2). The place is taken before it, so
    requests sent at the same time do not pass together, and a correct login gives
    it back.
    """

    def __init__(self, maximo, janela=60):
        self.maximo = maximo
        self.janela = janela
        self._trava = threading.Lock()
        self._feitas = {}

    def _vivas(self, endereco, agora):
        return [m for m in self._feitas.get(endereco, ()) if agora - m < self.janela]

    def tomar(self, endereco):
        """(mark, None) when the attempt may go on; (None, True when it is the first refusal)."""
        if not self.maximo:
            return 0, None
        agora = time.monotonic()
        with self._trava:
            for outro in [e for e, m in self._feitas.items() if agora - m[-1] >= self.janela]:
                del self._feitas[outro]
            vivas = self._vivas(endereco, agora)
            if len(vivas) > self.maximo:
                return None, False
            # One mark above the limit records that the refusal was already told.
            self._feitas[endereco] = vivas + [agora]
            return (None, True) if len(vivas) == self.maximo else (agora, None)

    def devolver(self, endereco, marca):
        with self._trava:
            marcas = self._feitas.get(endereco) or []
            if marca in marcas:
                marcas.remove(marca)
                if not marcas:
                    del self._feitas[endereco]


class ErrosPorNome(object):
    """
    Wrong logins of each user name in a window, adding up the addresses, in memory.

    The lock is by address, so many addresses can try the same account: above the
    limit, every answer of that name takes longer, the correct one included, and
    nobody is kept out. A name that does not exist counts the same, or the wait
    would tell which names exist.
    """
    NOMES = 10000
    ESPERA_MAXIMA = 5.0

    def __init__(self, limite, janela):
        self.limite = max(1, limite)
        self.janela = janela
        self._trava = threading.Lock()
        self._erros = {}

    def _vivos(self, nome, agora):
        return [m for m in self._erros.get(nome, ()) if agora - m < self.janela]

    def espera(self, nome):
        """Seconds the answer of this name has to wait: 0, 1, 2, 4 and then 5."""
        with self._trava:
            n = len(self._vivos(nome, time.monotonic()))
        return min(self.ESPERA_MAXIMA, 2.0 ** (n // self.limite - 1)) if n >= self.limite else 0.0

    def errou(self, nome):
        """Counts one; True when this one started the wait."""
        agora = time.monotonic()
        with self._trava:
            if nome not in self._erros and len(self._erros) >= self.NOMES:
                for outro in [n for n, m in self._erros.items() if agora - m[-1] >= self.janela]:
                    del self._erros[outro]
                if len(self._erros) >= self.NOMES:
                    # The one with fewest errors leaves; the attacked names stay.
                    del self._erros[min(self._erros, key=lambda n: len(self._erros[n]))]
            # What is above four times the limit no longer changes the wait.
            self._erros[nome] = (self._vivos(nome, agora) + [agora])[-4 * self.limite:]
            return len(self._erros[nome]) == self.limite

    def esquecer(self, nome):
        with self._trava:
            self._erros.pop(nome, None)


class Autenticacao(object):
    """Users, sessions and panel login, in the server database."""

    def __init__(self, destino, cofre, acessos=None, opcoes=None):
        self.destino = destino
        self.cofre = cofre
        self.acessos = acessos
        op = opcoes or {}
        self.inatividade = int(op.get("session_idle_minutes", 30)) * 60
        self.validade = int(op.get("session_max_hours", 8)) * 3600
        self.max_tentativas = max(1, int(op.get("max_attempts", 5)))
        self.trava = int(op.get("lockout_minutes", 15)) * 60
        self.por_nome = ErrosPorNome(4 * self.max_tentativas, self.trava)
        self.por_endereco = TentativasPorEndereco(max(0, int(op.get("max_attempts_per_address", 20))))
        self.senha_minima = max(SENHA_MINIMA, int(op.get("min_password_length", SENHA_MINIMA)))
        self.analista_com_risco = bool(op.get("analyst_can_run_destructive", False))
        self._trava = threading.Lock()
        self._init_schema()

    def _conn(self):
        return sqldb.conectar(self.destino)

    def _init_schema(self):
        with closing(self._conn()) as conn:
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS painel_usuarios (
                    id {ID_AUTO},
                    nome TEXT NOT NULL UNIQUE,
                    exibicao TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    origem TEXT NOT NULL DEFAULT 'local',
                    sub_externo TEXT,
                    perfil TEXT NOT NULL,
                    hash_senha TEXT NOT NULL DEFAULT '',
                    totp_cifrado TEXT NOT NULL DEFAULT '',
                    totp_ligado INTEGER NOT NULL DEFAULT 0,
                    totp_ultimo_passo INTEGER NOT NULL DEFAULT 0,
                    emergencia INTEGER NOT NULL DEFAULT 0,
                    desativado INTEGER NOT NULL DEFAULT 0,
                    trocar_senha INTEGER NOT NULL DEFAULT 0,
                    tentativas INTEGER NOT NULL DEFAULT 0,
                    travado_ate REAL NOT NULL DEFAULT 0,
                    criado REAL NOT NULL,
                    atualizado REAL NOT NULL,
                    ultimo_login REAL
                )
            """))
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS painel_sessoes (
                    id {ID_AUTO},
                    hash TEXT NOT NULL UNIQUE,
                    usuario_id INTEGER NOT NULL,
                    perfil TEXT NOT NULL,
                    origem TEXT NOT NULL,
                    endereco TEXT NOT NULL DEFAULT '',
                    navegador TEXT NOT NULL DEFAULT '',
                    criada REAL NOT NULL,
                    vista REAL NOT NULL,
                    expira REAL NOT NULL,
                    revogada INTEGER NOT NULL DEFAULT 0,
                    motivo TEXT NOT NULL DEFAULT ''
                )
            """))
            # Attempts of each account per address. travado_ate is the end of the lock
            # or, with no lock, the time of the last wrong attempt.
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS painel_tentativas (
                    usuario_id INTEGER NOT NULL,
                    endereco TEXT NOT NULL,
                    tentativas INTEGER NOT NULL DEFAULT 0,
                    travado_ate REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY (usuario_id, endereco)
                )
            """))
            # Public read API tokens: only the SHA-256 is stored, the
            # value shows once, at creation. The profile is the user's at the
            # time of use, not at creation.
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS painel_tokens_api (
                    id {ID_AUTO},
                    hash TEXT NOT NULL UNIQUE,
                    usuario_id INTEGER NOT NULL,
                    nome TEXT NOT NULL DEFAULT '',
                    criado REAL NOT NULL,
                    expira REAL NOT NULL,
                    ultimo_uso REAL,
                    revogado INTEGER NOT NULL DEFAULT 0
                )
            """))
            conn.execute("CREATE INDEX IF NOT EXISTS idx_painel_sessoes_usuario "
                         "ON painel_sessoes (usuario_id, revogada)")
            conn.commit()

    # ---------------------------------------------------------------- registro
    def _registrar(self, usuario, acao, resultado, endereco="", navegador="", detalhe="",
                   perfil=""):
        """Authentication or administration event in the single record (C-184)."""
        if self.acessos is None:
            return
        tipo = "administracao" if acao.startswith("usuario") else "autenticacao"
        self.acessos.registrar(usuario, endereco, "", acao, None, None, tipo=tipo,
                               resultado=resultado, navegador=navegador, detalhe=detalhe,
                               perfil=perfil)

    # ---------------------------------------------------------------- usuarios
    def _usuario(self, conn, where, params):
        linha = conn.execute("SELECT %s FROM painel_usuarios WHERE %s"
                             % (", ".join(_COLUNAS_USUARIO), where), params).fetchone()
        return dict(zip(_COLUNAS_USUARIO, linha)) if linha else None

    def usuario(self, usuario_id):
        """User by id (dict) or None."""
        with closing(self._conn()) as conn:
            return self._usuario(conn, "id = ?", (int(usuario_id),))

    def usuario_pelo_nome(self, nome):
        """User by name (dict) or None."""
        with closing(self._conn()) as conn:
            return self._usuario(conn, "nome = ?", (str(nome or ""),))

    def usuarios(self):
        """All users, without hash or secret."""
        with closing(self._conn()) as conn:
            linhas = conn.execute("SELECT %s FROM painel_usuarios ORDER BY nome"
                                  % ", ".join(_COLUNAS_USUARIO)).fetchall()
        saida = []
        for l in linhas:
            d = dict(zip(_COLUNAS_USUARIO, l))
            d.pop("hash_senha", None)
            d.pop("totp_cifrado", None)
            saida.append(d)
        return saida

    def admins_locais_ativos(self, menos=None):
        """How many active local administrators exist (minus one id, optional)."""
        with closing(self._conn()) as conn:
            linha = conn.execute(
                "SELECT COUNT(*) FROM painel_usuarios WHERE origem = ? AND perfil = ? "
                "AND desativado = 0 AND id <> ?",
                (ORIGEM_LOCAL, ADMIN, int(menos or 0))).fetchone()
        return int(linha[0])

    def validar_senha_nova(self, senha):
        """Raises ValueError when the password does not meet the policy."""
        if not senha or len(str(senha)) < self.senha_minima:
            raise ValueError("A senha precisa ter ao menos %d caracteres." % self.senha_minima)

    def criar_local(self, nome, senha, perfil, exibicao="", email="", emergencia=False,
                    hash_pronto=None, trocar_senha=False, quem="sistema"):
        """Creates a local user; returns the id."""
        nome = str(nome or "").strip()
        if not nome or len(nome) > 64 or any(c in nome for c in " \t\r\n<>\"'&"):
            raise ValueError("Nome de usuario invalido.")
        if perfil not in PERFIS:
            raise ValueError("Perfil invalido.")
        if hash_pronto is None:
            self.validar_senha_nova(senha)
            hash_pronto = hash_da_senha(senha)
        agora = time.time()
        with closing(self._conn()) as conn:
            if self._usuario(conn, "nome = ?", (nome,)):
                raise ValueError("Ja existe usuario com esse nome.")
            novo = sqldb.inserir(
                conn, "INSERT INTO painel_usuarios (nome, exibicao, email, origem, perfil, "
                "hash_senha, emergencia, trocar_senha, criado, atualizado) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (nome, str(exibicao or "")[:120], str(email or "")[:200], ORIGEM_LOCAL, perfil,
                 hash_pronto, 1 if emergencia else 0, 1 if trocar_senha else 0, agora, agora))
            conn.commit()
        self._registrar(quem, "usuario criado", "ok", detalhe="%s (%s)" % (nome, perfil))
        return novo

    def garantir_admin_inicial(self, legado, arquivo_senha):
        """
        [F-449] The panel never opens without login. With no active local administrator:
        imports the user from the old network.auth (with its hash), or creates
        'admin' with a random password written to a 0600 file. Returns what it did,
        without the password.
        """
        if self.admins_locais_ativos() > 0:
            return "mantido"
        legado = legado or {}
        nome = str(legado.get("username") or "admin").strip() or "admin"
        existente = self.usuario_pelo_nome(nome)
        if legado.get("password_hash") and not existente:
            self.criar_local(nome, None, ADMIN, exibicao="Administrador (network.auth)",
                             emergencia=True, hash_pronto=str(legado["password_hash"]))
            return "importado de network.auth: %s" % nome
        if existente:
            nome = "admin-%s" % secrets.token_hex(3)
        senha = senha_aleatoria()
        pasta = os.path.dirname(os.path.abspath(arquivo_senha))
        os.makedirs(pasta, exist_ok=True)
        fd = os.open(arquivo_senha, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as arq:
            arq.write("%s\n%s\n" % (nome, senha))
        os.chmod(arquivo_senha, 0o600)
        self.criar_local(nome, senha, ADMIN, exibicao="Administrador inicial", emergencia=True,
                         trocar_senha=True)
        return "criado: %s, senha em %s" % (nome, arquivo_senha)

    def _revogar_do_usuario(self, conn, usuario_id, motivo, menos_hash=None):
        conn.execute("UPDATE painel_sessoes SET revogada = 1, motivo = ? WHERE usuario_id = ? "
                     "AND revogada = 0 AND hash <> ?",
                     (motivo, int(usuario_id), menos_hash or ""))

    def _revogar_tokens_api(self, conn, usuario_id):
        return conn.execute("UPDATE painel_tokens_api SET revogado = 1 WHERE usuario_id = ? "
                            "AND revogado = 0", (int(usuario_id),)).rowcount

    def revogar_tokens_api_do_usuario(self, usuario_id, quem):
        """Administrative revocation of all API tokens of a user."""
        with closing(self._conn()) as conn:
            n = self._revogar_tokens_api(conn, usuario_id)
            conn.commit()
        self._registrar(quem, "tokens da API revogados", "ok",
                        detalhe="usuario %s: %d" % (int(usuario_id), n))
        return n

    def alterar_perfil(self, usuario_id, perfil, quem, esperado=None):
        """
        Changes the profile and drops the user's open sessions (F-450, point 8).

        [REV-051] Returns (name, previous profile, new profile) for the notice.
        A request for the current profile changes nothing (it was recorded as a
        change and dropped the sessions), and esperado, the profile the screen
        showed, refuses a click made on a screen loaded before another change.
        """
        if perfil not in PERFIS:
            raise ValueError("Perfil invalido.")
        alvo = self.usuario(usuario_id)
        if not alvo:
            raise ValueError("Usuario nao encontrado.")
        if esperado and esperado != alvo["perfil"]:
            raise ValueError("A tela estava desatualizada: o perfil de %s ja tinha mudado; "
                             "nada foi alterado." % alvo["nome"])
        if perfil == alvo["perfil"]:
            raise ValueError("O usuario %s ja tem esse perfil; nada foi alterado." % alvo["nome"])
        if (alvo["origem"] == ORIGEM_LOCAL and alvo["perfil"] == ADMIN and perfil != ADMIN
                and self.admins_locais_ativos(menos=alvo["id"]) == 0):
            raise ValueError("Este e o ultimo administrador local ativo.")
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET perfil = ?, atualizado = ? WHERE id = ?",
                         (perfil, time.time(), int(usuario_id)))
            self._revogar_do_usuario(conn, usuario_id, "perfil alterado")
            conn.commit()
        self._registrar(quem, "usuario perfil alterado", "ok",
                        detalhe="%s: %s -> %s" % (alvo["nome"], alvo["perfil"], perfil))
        return alvo["nome"], alvo["perfil"], perfil

    def desativar(self, usuario_id, desativado, quem):
        """Turns the account on or off; never the last active local administrator."""
        alvo = self.usuario(usuario_id)
        if not alvo:
            raise ValueError("Usuario nao encontrado.")
        if (desativado and alvo["origem"] == ORIGEM_LOCAL and alvo["perfil"] == ADMIN
                and self.admins_locais_ativos(menos=alvo["id"]) == 0):
            raise ValueError("Este e o ultimo administrador local ativo.")
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET desativado = ?, atualizado = ?, "
                         "tentativas = 0, travado_ate = 0 WHERE id = ?",
                         (1 if desativado else 0, time.time(), int(usuario_id)))
            if desativado:
                self._revogar_do_usuario(conn, usuario_id, "conta desativada")
            # [AUD-164] Deactivating or reactivating invalidates the API tokens: a
            # reactivated account does not get back tokens issued before.
            self._revogar_tokens_api(conn, usuario_id)
            conn.execute("DELETE FROM painel_tentativas WHERE usuario_id = ?", (int(usuario_id),))
            conn.commit()
        self.por_nome.esquecer(alvo["nome"])
        self._registrar(quem, "usuario %s" % ("desativado" if desativado else "reativado"),
                        "ok", detalhe=alvo["nome"])

    def redefinir_senha(self, usuario_id, quem):
        """New temporary password (returned once), change required at the next login."""
        alvo = self.usuario(usuario_id)
        if not alvo or alvo["origem"] != ORIGEM_LOCAL:
            raise ValueError("So usuario local tem senha aqui.")
        senha = senha_aleatoria()
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET hash_senha = ?, trocar_senha = 1, "
                         "tentativas = 0, travado_ate = 0, atualizado = ? WHERE id = ?",
                         (hash_da_senha(senha), time.time(), int(usuario_id)))
            self._revogar_do_usuario(conn, usuario_id, "senha redefinida")
            conn.execute("DELETE FROM painel_tentativas WHERE usuario_id = ?", (int(usuario_id),))
            conn.commit()
        self.por_nome.esquecer(alvo["nome"])
        self._registrar(quem, "usuario senha redefinida", "ok", detalhe=alvo["nome"])
        return senha

    def trocar_senha(self, usuario_id, atual, nova, hash_da_sessao=None):
        """The user changes their own password; their other sessions drop."""
        alvo = self.usuario(usuario_id)
        if not alvo or alvo["origem"] != ORIGEM_LOCAL:
            raise ValueError("So usuario local tem senha aqui.")
        if not confere_senha(alvo["hash_senha"], atual):
            self._registrar(alvo["nome"], "troca de senha", "recusado", detalhe="senha atual errada")
            raise ValueError("Senha atual errada.")
        self.validar_senha_nova(nova)
        if confere_senha(alvo["hash_senha"], nova):
            raise ValueError("A senha nova e igual a atual.")
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET hash_senha = ?, trocar_senha = 0, "
                         "atualizado = ? WHERE id = ?",
                         (hash_da_senha(nova), time.time(), int(usuario_id)))
            self._revogar_do_usuario(conn, usuario_id, "senha trocada", menos_hash=hash_da_sessao)
            conn.commit()
        self._registrar(alvo["nome"], "troca de senha", "ok")

    def iniciar_totp(self, usuario_id):
        """
        New secret, still off; turns on only after the first correct code.

        [REV-050] With the second factor already on, it refuses: starting again
        turned it off silently (totp_ligado 0, no line in the record) and the
        next login entered with the password alone. Turning it off is its own
        action, which is recorded.
        """
        alvo = self.usuario(usuario_id)
        if not alvo or alvo["origem"] != ORIGEM_LOCAL:
            raise ValueError("Segundo fator so para usuario local.")
        if alvo["totp_ligado"]:
            self._registrar(alvo["nome"], "segundo fator iniciado", "recusado",
                            detalhe="segundo fator ja ligado")
            raise ValueError("O segundo fator ja esta ligado; desligue-o antes de gerar outro.")
        segredo = segredo_totp()
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET totp_cifrado = ?, totp_ligado = 0, "
                         "totp_ultimo_passo = 0, atualizado = ? WHERE id = ?",
                         (self.cofre.cifrar(segredo), time.time(), int(usuario_id)))
            conn.commit()
        self._registrar(alvo["nome"], "segundo fator iniciado", "ok")
        return segredo, uri_totp(segredo, alvo["nome"])

    def confirmar_totp(self, usuario_id, codigo, hash_da_sessao=None):
        """Turns on the second factor with the first correct code; the other sessions drop."""
        alvo = self.usuario(usuario_id)
        if not alvo or not alvo["totp_cifrado"]:
            raise ValueError("Inicie o segundo fator antes.")
        passo = passo_do_codigo(self.cofre.decifrar(alvo["totp_cifrado"]), codigo,
                                alvo["totp_ultimo_passo"])
        if passo is None:
            # [REV-050] The wrong code is recorded, like the wrong password.
            self._registrar(alvo["nome"], "segundo fator ligado", "recusado",
                            detalhe="codigo errado")
            raise ValueError("Codigo errado.")
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET totp_ligado = 1, totp_ultimo_passo = ?, "
                         "atualizado = ? WHERE id = ?", (passo, time.time(), int(usuario_id)))
            # [AUD-146] Sessions opened before the second factor do not continue.
            self._revogar_do_usuario(conn, usuario_id, "segundo fator ligado",
                                     menos_hash=hash_da_sessao)
            conn.commit()
        self._registrar(alvo["nome"], "segundo fator ligado", "ok")

    def desligar_totp(self, usuario_id, quem, hash_da_sessao=None):
        """Turns off the second factor (the user or an administrator); sessions drop."""
        alvo = self.usuario(usuario_id)
        if not alvo:
            raise ValueError("Usuario nao encontrado.")
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET totp_ligado = 0, totp_cifrado = '', "
                         "totp_ultimo_passo = 0, atualizado = ? WHERE id = ?",
                         (time.time(), int(usuario_id)))
            # [AUD-146] Whoever turned it off stays; the other sessions of the user drop.
            self._revogar_do_usuario(conn, usuario_id, "segundo fator desligado",
                                     menos_hash=hash_da_sessao)
            conn.commit()
        self._registrar(quem, "segundo fator desligado", "ok", detalhe=alvo["nome"])

    # ------------------------------------------------------------------- login
    def _travado(self, conn, alvo, endereco, agora):
        """
        The lock is of the account for one address. Until 2026-12-29 it was of the whole
        account, and whoever knew a user name could keep that person out.
        """
        linha = conn.execute("SELECT travado_ate FROM painel_tentativas WHERE usuario_id = ? "
                             "AND endereco = ?", (alvo["id"], endereco)).fetchone()
        return bool(linha and float(linha[0]) > agora)

    def enderecos_travados(self, agora=None):
        """{user id: number of addresses locked now}, for the users screen."""
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            return {int(l[0]): int(l[1]) for l in conn.execute(
                "SELECT usuario_id, COUNT(*) FROM painel_tentativas WHERE travado_ate > ? "
                "GROUP BY usuario_id", (agora,)).fetchall()}

    def _falhou(self, conn, alvo, endereco, agora):
        """Counts the wrong attempt; returns True when the lock was armed now."""
        linha = conn.execute("SELECT tentativas, travado_ate FROM painel_tentativas WHERE usuario_id = ? "
                             "AND endereco = ?", (alvo["id"], endereco)).fetchone()
        recente = linha and agora - float(linha[1] or 0) < self.trava
        n = (int(linha[0]) if recente else 0) + 1
        travou = n >= self.max_tentativas
        valores = (0 if travou else n, agora + self.trava if travou else agora, alvo["id"], endereco)
        if linha:
            conn.execute("UPDATE painel_tentativas SET tentativas = ?, travado_ate = ? "
                         "WHERE usuario_id = ? AND endereco = ?", valores)
        else:
            conn.execute("INSERT INTO painel_tentativas (tentativas, travado_ate, usuario_id, "
                         "endereco) VALUES (?, ?, ?, ?)", valores)
        return travou

    def entrar(self, nome, senha, codigo="", endereco="", navegador="", agora=None, confirmar=""):
        """
        Local login. Returns (user, reason): user (dict) when logged in, or
        None with the reason ("credencial", "travado", "segundo_fator",
        "desativado", "limite": too many attempts from the address in the last
        minute, refused before any password computation). The screen shows a single sentence for all reasons.
        PARAMETER confirmar: [F-513] action confirmed by someone already logged in; the same
                             checks and lock, recorded with that name instead of "login".
        """
        agora = time.time() if agora is None else agora
        nome = str(nome or "").strip()[:64]
        endereco = str(endereco or "")[:64]
        marca, primeira = self.por_endereco.tomar(endereco)
        if marca is None:
            if primeira:
                # One line in the access record per window, not one per attempt.
                self._registrar(nome or "vazio", confirmar or "login", "recusado", endereco, navegador,
                                detalhe="limite de tentativas do endereco")
            return None, "limite"
        espera = self.por_nome.espera(nome)
        if espera:
            time.sleep(espera)
        # [AUD-142] The hash (PBKDF2, 600 thousand iterations) is computed outside the lock
        # and with no open connection: simultaneous attempts do not queue the other
        # logins. A nonexistent or deactivated user costs the same computation.
        with closing(self._conn()) as conn:
            previo = self._usuario(conn, "nome = ? AND origem = ?", (nome, ORIGEM_LOCAL))
        hash_previo = previo["hash_senha"] if previo and not previo["desativado"] else ""
        senha_ok = confere_senha(hash_previo, senha)
        with self._trava, closing(self._conn()) as conn:
            alvo = self._usuario(conn, "nome = ? AND origem = ?", (nome, ORIGEM_LOCAL))
            if alvo is not None and alvo["hash_senha"] != hash_previo:
                # The password changed between the two reads: the check is not valid.
                senha_ok = False
            if alvo is None:
                motivo = "credencial"
            elif alvo["desativado"]:
                motivo = "desativado"
            elif self._travado(conn, alvo, endereco, agora):
                motivo = "travado"
            elif not senha_ok:
                motivo = "travado" if self._falhou(conn, alvo, endereco, agora) else "credencial"
            elif alvo["totp_ligado"]:
                try:
                    segredo = self.cofre.decifrar(alvo["totp_cifrado"])
                except Exception as exc:
                    LOG.error("[AUTH] Segredo do segundo fator de %s ilegivel: %s", nome, exc)
                    segredo = ""
                passo = passo_do_codigo(segredo, codigo, alvo["totp_ultimo_passo"], agora)
                if passo is None:
                    # [F-450, ponto 1] Codigo errado conta tentativa.
                    motivo = ("travado" if self._falhou(conn, alvo, endereco, agora)
                              else "segundo_fator")
                else:
                    conn.execute("UPDATE painel_usuarios SET totp_ultimo_passo = ? WHERE id = ?",
                                 (passo, alvo["id"]))
                    motivo = None
            else:
                motivo = None
            if motivo is None:
                conn.execute("UPDATE painel_usuarios SET tentativas = 0, travado_ate = 0, "
                             "ultimo_login = ? WHERE id = ?", (agora, alvo["id"]))
                conn.execute("DELETE FROM painel_tentativas WHERE usuario_id = ? AND "
                             "endereco = ?", (alvo["id"], endereco))
            conn.commit()
        if motivo is None:
            self.por_endereco.devolver(endereco, marca)
            acao = confirmar or ("login da conta de emergencia" if alvo["emergencia"] else "login")
            self._registrar(alvo["nome"], acao, "ok", endereco, navegador, perfil=alvo["perfil"])
            if alvo["emergencia"] and not confirmar:
                LOG.warning("[AUTH] Login da conta de emergencia %s de %s", alvo["nome"], endereco)
            return alvo, None
        self._registrar(nome or "vazio", confirmar or "login", "recusado", endereco, navegador, detalhe=motivo)
        if self.por_nome.errou(nome):
            LOG.warning("[AUTH] %d wrong logins of %r in the last %d minutes: every login of this name "
                        "now waits before the answer", self.por_nome.limite, nome, self.trava // 60)
            self._registrar(nome or "vazio", confirmar or "login", "recusado", endereco, navegador,
                            detalhe="muitas senhas erradas para este usuario: respostas atrasadas")
        return None, motivo

    def entrar_federado(self, origem, sub, nome, perfil, exibicao="", email="", endereco="",
                        navegador=""):
        """OIDC login: creates or updates the user (profile from the groups)."""
        if perfil not in PERFIS or not sub or not nome:
            raise ValueError("Identidade federada incompleta.")
        agora = time.time()
        nome_local = ("%s@%s" % (str(nome)[:56], origem))[:64]
        with self._trava, closing(self._conn()) as conn:
            alvo = self._usuario(conn, "origem = ? AND sub_externo = ?", (origem, str(sub)))
            if alvo and alvo["desativado"]:
                conn.commit()
                self._registrar(nome_local, "login", "recusado", endereco, navegador,
                                detalhe="desativado")
                return None
            if alvo:
                if alvo["perfil"] != perfil:
                    self._revogar_do_usuario(conn, alvo["id"], "perfil alterado")
                conn.execute("UPDATE painel_usuarios SET perfil = ?, exibicao = ?, email = ?, "
                             "ultimo_login = ?, atualizado = ? WHERE id = ?",
                             (perfil, str(exibicao)[:120], str(email)[:200], agora, agora,
                              alvo["id"]))
                uid = alvo["id"]
            else:
                if self._usuario(conn, "nome = ?", (nome_local,)):
                    nome_local = ("%s-%s" % (nome_local[:57], secrets.token_hex(3)))
                uid = sqldb.inserir(
                    conn, "INSERT INTO painel_usuarios (nome, exibicao, email, origem, "
                    "sub_externo, perfil, criado, atualizado, ultimo_login) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (nome_local, str(exibicao)[:120], str(email)[:200], origem, str(sub), perfil,
                     agora, agora, agora))
            conn.commit()
        alvo = self.usuario(uid)
        self._registrar(alvo["nome"], "login", "ok", endereco, navegador, detalhe=origem,
                        perfil=perfil)
        return alvo

    # ----------------------------------------------------------------- sessoes
    def abrir_sessao(self, usuario, endereco="", navegador="", agora=None):
        """New session; returns the cookie identifier (the database keeps the hash)."""
        agora = time.time() if agora is None else agora
        token = secrets.token_urlsafe(32)
        with closing(self._conn()) as conn:
            # [AUD-149] Purge of sessions expired more than a day ago and of
            # attempts from addresses with no lock in force.
            conn.execute("DELETE FROM painel_sessoes WHERE expira < ?", (agora - 86400,))
            conn.execute("DELETE FROM painel_tentativas WHERE travado_ate < ?",
                         (agora - self.trava,))
            sqldb.inserir(
                conn, "INSERT INTO painel_sessoes (hash, usuario_id, perfil, origem, endereco, "
                "navegador, criada, vista, expira) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (hashlib.sha256(token.encode("ascii")).hexdigest(), int(usuario["id"]),
                 usuario["perfil"], usuario["origem"], str(endereco or "")[:64],
                 str(navegador or "")[:200], agora, agora, agora + self.validade))
            conn.commit()
        return token

    def sessao(self, token, agora=None):
        """
        Who is in the session (dict with id, nome, perfil, origem, trocar_senha and
        session hash) or None. An expired or revoked session, of a deactivated account
        or with a profile different from the user's current one is not valid.
        """
        if not token or len(token) > 100:
            return None
        agora = time.time() if agora is None else agora
        resumo = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
        with closing(self._conn()) as conn:
            linha = conn.execute(
                "SELECT s.id, s.perfil, s.vista, s.expira, s.revogada, u.id, u.nome, u.perfil, "
                "u.origem, u.desativado, u.trocar_senha, u.emergencia, u.totp_ligado "
                "FROM painel_sessoes s JOIN painel_usuarios u ON u.id = s.usuario_id "
                "WHERE s.hash = ?", (resumo,)).fetchone()
            if not linha or int(linha[4]) or int(linha[9]):
                return None
            if agora >= float(linha[3]) or agora - float(linha[2]) > self.inatividade:
                return None
            if linha[1] != linha[7]:
                # [F-450, point 8] Profile changed after login: the session drops.
                conn.execute("UPDATE painel_sessoes SET revogada = 1, motivo = ? WHERE id = ?",
                             ("perfil alterado", int(linha[0])))
                conn.commit()
                return None
            if agora - float(linha[2]) > 30:
                conn.execute("UPDATE painel_sessoes SET vista = ? WHERE id = ?",
                             (agora, int(linha[0])))
                conn.commit()
        return {"id": int(linha[5]), "nome": linha[6], "perfil": linha[7], "origem": linha[8],
                "trocar_senha": bool(linha[10]), "emergencia": bool(linha[11]),
                "totp_ligado": bool(linha[12]), "sessao_hash": resumo}

    def encerrar_sessao(self, token, motivo="logout"):
        """Revokes the cookie session."""
        if not token:
            return False
        resumo = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_sessoes SET revogada = 1, motivo = ? WHERE hash = ? "
                         "AND revogada = 0", (motivo, resumo))
            conn.commit()
        return True

    def encerrar_sessoes_do_usuario(self, usuario_id, quem):
        """Drops all sessions of a user (users screen)."""
        with closing(self._conn()) as conn:
            self._revogar_do_usuario(conn, usuario_id, "encerradas pelo administrador")
            conn.commit()
        alvo = self.usuario(usuario_id) or {"nome": str(usuario_id)}
        self._registrar(quem, "usuario sessoes encerradas", "ok", detalhe=alvo["nome"])

    def sessoes_ativas(self, agora=None):
        """Valid sessions per usuario_id (count), for the users screen."""
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            linhas = conn.execute(
                "SELECT usuario_id, COUNT(*) FROM painel_sessoes WHERE revogada = 0 AND "
                "expira > ? AND vista > ? GROUP BY usuario_id",
                (agora, agora - self.inatividade)).fetchall()
        return dict((int(a), int(b)) for a, b in linhas)

    # ---------------------------------------------------------- tokens da API
    def criar_token_api(self, usuario_id, nome, dias=TOKEN_API_DIAS, agora=None):
        """
        Creates a public read API token and returns the value, which is not
        stored anywhere: only the SHA-256 goes to the database.
        """
        nome = str(nome or "").strip()[:60]
        if not nome:
            raise ValueError("De um nome ao token (por exemplo, o script que vai usa-lo).")
        dias = int(dias)
        if not 1 <= dias <= TOKEN_API_DIAS_MAXIMO:
            raise ValueError("Validade entre 1 e %d dias." % TOKEN_API_DIAS_MAXIMO)
        alvo = self.usuario(usuario_id)
        if not alvo or alvo["desativado"]:
            raise ValueError("Usuario inexistente ou desativado.")
        agora = time.time() if agora is None else agora
        valor = PREFIXO_TOKEN_API + secrets.token_urlsafe(32)
        with closing(self._conn()) as conn:
            n = conn.execute("SELECT COUNT(*) FROM painel_tokens_api WHERE usuario_id = ? AND revogado = 0 "
                             "AND expira > ?", (int(usuario_id), agora)).fetchone()[0]
            if int(n) >= TOKENS_API_POR_USUARIO:
                raise ValueError("Limite de %d tokens validos por usuario: revogue um que nao usa mais."
                                 % TOKENS_API_POR_USUARIO)
            conn.execute("INSERT INTO painel_tokens_api (hash, usuario_id, nome, criado, expira) "
                         "VALUES (?, ?, ?, ?, ?)",
                         (hashlib.sha256(valor.encode("utf-8")).hexdigest(), int(usuario_id),
                          nome, agora, agora + dias * 86400))
            conn.commit()
        self._registrar(alvo["nome"], "token da API criado", "ok", detalhe=nome,
                        perfil=alvo["perfil"])
        return valor

    def tokens_api(self, usuario_id, agora=None):
        """Tokens of the user (without the value): the valid ones first, then the 50 newest of the others."""
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            linhas = conn.execute(
                "SELECT id, nome, criado, expira, ultimo_uso, revogado FROM painel_tokens_api "
                "WHERE usuario_id = ? ORDER BY CASE WHEN revogado = 0 AND expira > ? THEN 0 ELSE 1 END, id DESC "
                "LIMIT ?", (int(usuario_id), agora, TOKENS_API_POR_USUARIO + 50)).fetchall()
        return [{"id": int(r[0]), "nome": r[1], "criado": float(r[2]), "expira": float(r[3]),
                 "ultimo_uso": float(r[4]) if r[4] is not None else None,
                 "valido": not int(r[5]) and float(r[3]) > agora,
                 "revogado": bool(int(r[5]))} for r in linhas]

    def revogar_token_api(self, token_id, usuario_id, quem):
        """Revokes a token of the user. Returns True when it revoked."""
        with closing(self._conn()) as conn:
            cur = conn.execute("UPDATE painel_tokens_api SET revogado = 1 WHERE id = ? AND "
                               "usuario_id = ? AND revogado = 0", (int(token_id), int(usuario_id)))
            conn.commit()
            feito = cur.rowcount > 0
        if feito:
            self._registrar(quem, "token da API revogado", "ok", detalhe=str(token_id))
        return feito

    def principal_do_token(self, token, agora=None):
        """
        Who uses the token (the same dict as the session) or None. A revoked,
        expired or deactivated-account token is not valid; the profile is the user's current one.
        """
        token = str(token or "")
        if not token.startswith(PREFIXO_TOKEN_API) or len(token) > 100:
            return None
        agora = time.time() if agora is None else agora
        resumo = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with closing(self._conn()) as conn:
            linha = conn.execute(
                "SELECT t.id, t.expira, t.revogado, t.ultimo_uso, u.id, u.nome, u.perfil, "
                "u.origem, u.desativado, u.emergencia, u.trocar_senha FROM painel_tokens_api t "
                "JOIN painel_usuarios u ON u.id = t.usuario_id WHERE t.hash = ?",
                (resumo,)).fetchone()
            # A pending password change (password reset by the administrator)
            # also blocks the token, as it blocks Basic login.
            if (not linha or int(linha[2]) or int(linha[8]) or int(linha[10] or 0)
                    or agora >= float(linha[1])):
                return None
            if linha[3] is None or agora - float(linha[3]) > 30:
                conn.execute("UPDATE painel_tokens_api SET ultimo_uso = ? WHERE id = ?",
                             (agora, int(linha[0])))
                conn.commit()
        return {"id": int(linha[4]), "nome": linha[5], "perfil": linha[6], "origem": linha[7],
                "trocar_senha": False, "emergencia": bool(linha[9]), "totp_ligado": False,
                "sessao_hash": None, "token_api": int(linha[0])}
