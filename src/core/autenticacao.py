# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/autenticacao.py
# DESCRIPTION: Login do painel com varios usuarios e perfis (F-037, F-449,
#              F-450). Nucleo unico: usuarios, sessoes no servidor, perfis e a
#              matriz de permissoes; as formas de login (senha local com
#              segundo fator, OIDC em src/core/oidc.py) so dizem quem e.
#
#              Adaptado do estudo da auditoria (estudo-seguranca-auth), com as
#              correcoes registradas na avaliacao de 2026-11-30:
#              - codigo do segundo fator errado conta tentativa, e o mesmo
#                codigo nao vale duas vezes (RFC 6238, secao 5.2);
#              - o segredo do segundo fator fica cifrado (AES-GCM), com a
#                chave num arquivo 0600 fora do banco;
#              - usuario inexistente custa o mesmo calculo de hash que senha
#                errada, para o tempo nao revelar quais nomes existem;
#              - a conta de emergencia nao e travada por inteiro: as
#                tentativas erradas travam so o endereco de onde vieram, e
#                ninguem de fora consegue tranca-la;
#              - troca de perfil, de senha ou desativacao derrubam as sessoes
#                abertas (a sessao confere o perfil atual a cada pedido);
#              - senha sempre, inclusive em 127.0.0.1 (F-449): nao existe modo
#                de painel aberto;
#              - um registro de acessos so (C-184, src/core/acessos.py), com o
#                tipo do evento e o resultado.
#              Fica fora desta versao o LDAP: o diretorio chega pelo OIDC
#              (Keycloak, Dex, Entra ID), sem a senha passar pela ferramenta.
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

LOG = logging.getLogger("Autenticacao")

ADMIN = "admin"
ANALISTA = "analista"
AUDITOR = "auditor"
PERFIS = (ADMIN, ANALISTA, AUDITOR)
NIVEL = {AUDITOR: 1, ANALISTA: 2, ADMIN: 3}

ORIGEM_LOCAL = "local"
ORIGEM_OIDC = "oidc"

# Permissoes. Conferidas no servidor em todo pedido, antes do roteamento.
VER = "ver"                        # telas e relatorios (cada abertura vai ao C-184)
VER_ACESSOS = "ver_acessos"        # registro de acessos e conferencia da cadeia
COMANDAR = "comandar"              # captura, cadencia, prioridade, fila, SCAP
COMANDO_DE_RISCO = "comando_de_risco"  # cenario de teste, reinicio, retencao
GERIR_USUARIOS = "gerir_usuarios"
PROPRIA_CONTA = "propria_conta"

PERMISSOES = {
    AUDITOR: frozenset([VER, VER_ACESSOS, PROPRIA_CONTA]),
    ANALISTA: frozenset([VER, COMANDAR, PROPRIA_CONTA]),
    ADMIN: frozenset([VER, VER_ACESSOS, COMANDAR, COMANDO_DE_RISCO, GERIR_USUARIOS,
                      PROPRIA_CONTA]),
}

# Rotas que pedem mais que VER. A primeira que casar vale.
ROTAS_DE_RISCO = ('/cmd/chaos/', '/cmd/restart/', '/cmdretencao')
ROTAS_DE_COMANDO = ('/cmd/', '/cmdcancel/', '/cmdclear/', '/priority/', '/cmdcadencia/',
                    '/cmdescalada/', '/cmdsugestoes/', '/cmdetiquetas/',
                    # [AUD-167] O formulario das etiquetas so serve a quem grava.
                    '/etiquetas/')
ROTAS_DE_USUARIOS = ('/admin/usuarios', '/admin/certificados')
ROTAS_DE_ACESSOS = ('/admin/acessos',)
ROTAS_DA_CONTA = ('/conta',)
# Abertas sem sessao: a propria entrada.
ROTAS_PUBLICAS = ('/login', '/auth/oidc/login', '/auth/oidc/callback')

SENHA_MINIMA = 12
# Tokens da API publica de leitura.
PREFIXO_TOKEN_API = "si_"
TOKEN_API_DIAS = 90
TOKEN_API_DIAS_MAXIMO = 365
PASSO_TOTP = 30
# Hash de uma senha qualquer, so para gastar o mesmo tempo com usuario que
# nao existe (calculado uma vez, na primeira necessidade).
_HASH_FICTICIO = []


def permissao_da_rota(rota):
    """Permissao exigida por uma rota do painel (None para as publicas)."""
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
    """Se o perfil tem a permissao. Perfil ou permissao desconhecidos: nao."""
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
    PBKDF2-SHA256 no formato do Werkzeug ("pbkdf2:sha256:N$sal$hex"), o mesmo
    do network.auth.password_hash, feito so com a biblioteca padrao.
    """
    sal = secrets.token_urlsafe(12)
    dk = hashlib.pbkdf2_hmac("sha256", str(senha).encode("utf-8"), sal.encode("utf-8"),
                             ITERACOES_PBKDF2)
    return "pbkdf2:sha256:%d$%s$%s" % (ITERACOES_PBKDF2, sal, binascii.hexlify(dk).decode())


def _calcula(metodo, sal, senha):
    """Hex do metodo do Werkzeug (pbkdf2:<hash>[:N] ou scrypt[:n:r:p]), ou None."""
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
    """Confere a senha; sem hash guardado, gasta o mesmo tempo e recusa."""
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
    """Senha inicial: 24 caracteres do alfabeto seguro para URL."""
    return secrets.token_urlsafe(18)


# ------------------------------------------------------------------------------
# SEGUNDO FATOR (TOTP, RFC 6238)
# ------------------------------------------------------------------------------
def segredo_totp():
    """Segredo novo em Base32, sem preenchimento."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def uri_totp(segredo, usuario, emissor="Sys-Inspector"):
    """URI otpauth:// para o aplicativo autenticador."""
    # [AUD-149] Rotulo e emissor codificados: nome com espaco, ':' ou '&'
    # quebrava a URI (e o QR code).
    from urllib.parse import quote
    return ("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30"
            % (quote(emissor, safe=""), quote(str(usuario), safe=""), segredo,
               quote(emissor, safe="")))


def codigo_totp(segredo, passo):
    """Codigo de 6 digitos do passo (contador de 30 s)."""
    limpo = str(segredo or "").strip().upper().replace(" ", "")
    chave = base64.b32decode(limpo + "=" * ((8 - len(limpo) % 8) % 8), casefold=True)
    resumo = hmac.new(chave, struct.pack(">Q", int(passo)), hashlib.sha1).digest()
    desloc = resumo[-1] & 0x0F
    numero = struct.unpack(">I", resumo[desloc:desloc + 4])[0] & 0x7FFFFFFF
    return str(numero % 1000000).zfill(6)


def passo_do_codigo(segredo, codigo, ultimo_passo, agora=None, janela=1):
    """
    Passo em que o codigo vale, ou None. So aceita passo maior que o ultimo ja
    usado: o mesmo codigo nao entra duas vezes (RFC 6238, secao 5.2).
    """
    codigo = str(codigo or "").strip()
    if not segredo or len(codigo) != 6 or not codigo.isdigit():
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
    Cifra o segredo do segundo fator (AES-GCM). A chave fica num arquivo 0600
    fora do banco: copia do banco sozinha nao entrega os segredos.
    """

    def __init__(self, caminho):
        self.caminho = caminho
        self._chave = None
        self._trava_da_chave = threading.Lock()

    def _carregar(self):
        # [AUD-149] Duas threads na primeira carga nao criam duas chaves.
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


class Autenticacao(object):
    """Usuarios, sessoes e entrada no painel, no banco do servidor."""

    def __init__(self, destino, cofre, acessos=None, opcoes=None):
        self.destino = destino
        self.cofre = cofre
        self.acessos = acessos
        op = opcoes or {}
        self.inatividade = int(op.get("session_idle_minutes", 30)) * 60
        self.validade = int(op.get("session_max_hours", 8)) * 3600
        self.max_tentativas = max(1, int(op.get("max_attempts", 5)))
        self.trava = int(op.get("lockout_minutes", 15)) * 60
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
            # [F-450, ponto 4] Tentativas da conta de emergencia por endereco.
            conn.execute(sqldb.ddl("""
                CREATE TABLE IF NOT EXISTS painel_tentativas (
                    usuario_id INTEGER NOT NULL,
                    endereco TEXT NOT NULL,
                    tentativas INTEGER NOT NULL DEFAULT 0,
                    travado_ate REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY (usuario_id, endereco)
                )
            """))
            # Tokens da API publica de leitura: so o SHA-256 fica guardado, o
            # valor aparece uma vez, na criacao. O perfil e o do usuario no
            # momento do uso, nao o da criacao.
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
        """Evento de autenticacao ou de administracao no registro unico (C-184)."""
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
        """Usuario pelo id (dict) ou None."""
        with closing(self._conn()) as conn:
            return self._usuario(conn, "id = ?", (int(usuario_id),))

    def usuario_pelo_nome(self, nome):
        """Usuario pelo nome (dict) ou None."""
        with closing(self._conn()) as conn:
            return self._usuario(conn, "nome = ?", (str(nome or ""),))

    def usuarios(self):
        """Todos os usuarios, sem hash nem segredo."""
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
        """Quantos administradores locais ativos existem (menos um id, opcional)."""
        with closing(self._conn()) as conn:
            linha = conn.execute(
                "SELECT COUNT(*) FROM painel_usuarios WHERE origem = ? AND perfil = ? "
                "AND desativado = 0 AND id <> ?",
                (ORIGEM_LOCAL, ADMIN, int(menos or 0))).fetchone()
        return int(linha[0])

    def validar_senha_nova(self, senha):
        """Levanta ValueError quando a senha nao atende a politica."""
        if not senha or len(str(senha)) < self.senha_minima:
            raise ValueError("A senha precisa ter ao menos %d caracteres." % self.senha_minima)

    def criar_local(self, nome, senha, perfil, exibicao="", email="", emergencia=False,
                    hash_pronto=None, trocar_senha=False, quem="sistema"):
        """Cria usuario local; devolve o id."""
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
        [F-449] O painel nunca abre sem login. Sem administrador local ativo:
        importa o usuario do network.auth antigo (com o hash dele), ou cria o
        'admin' com senha aleatoria gravada em arquivo 0600. Devolve o que fez,
        sem a senha.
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
        """Revogacao administrativa de todos os tokens da API de um usuario."""
        with closing(self._conn()) as conn:
            n = self._revogar_tokens_api(conn, usuario_id)
            conn.commit()
        self._registrar(quem, "tokens da API revogados", "ok",
                        detalhe="usuario %s: %d" % (int(usuario_id), n))
        return n

    def alterar_perfil(self, usuario_id, perfil, quem):
        """Troca o perfil e derruba as sessoes abertas do usuario (F-450, ponto 8)."""
        if perfil not in PERFIS:
            raise ValueError("Perfil invalido.")
        alvo = self.usuario(usuario_id)
        if not alvo:
            raise ValueError("Usuario nao encontrado.")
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

    def desativar(self, usuario_id, desativado, quem):
        """Liga ou desliga a conta; nunca o ultimo administrador local ativo."""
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
            # [AUD-164] Desativar ou reativar invalida os tokens da API: a conta
            # reativada nao recupera tokens emitidos antes.
            self._revogar_tokens_api(conn, usuario_id)
            conn.commit()
        self._registrar(quem, "usuario %s" % ("desativado" if desativado else "reativado"),
                        "ok", detalhe=alvo["nome"])

    def redefinir_senha(self, usuario_id, quem):
        """Senha temporaria nova (devolvida uma vez), troca exigida no proximo login."""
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
        self._registrar(quem, "usuario senha redefinida", "ok", detalhe=alvo["nome"])
        return senha

    def trocar_senha(self, usuario_id, atual, nova, hash_da_sessao=None):
        """O proprio usuario troca a senha; as outras sessoes dele caem."""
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
        """Segredo novo, ainda desligado; liga so depois do primeiro codigo certo."""
        alvo = self.usuario(usuario_id)
        if not alvo or alvo["origem"] != ORIGEM_LOCAL:
            raise ValueError("Segundo fator so para usuario local.")
        segredo = segredo_totp()
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET totp_cifrado = ?, totp_ligado = 0, "
                         "totp_ultimo_passo = 0, atualizado = ? WHERE id = ?",
                         (self.cofre.cifrar(segredo), time.time(), int(usuario_id)))
            conn.commit()
        return segredo, uri_totp(segredo, alvo["nome"])

    def confirmar_totp(self, usuario_id, codigo, hash_da_sessao=None):
        """Liga o segundo fator com o primeiro codigo certo; as outras sessoes caem."""
        alvo = self.usuario(usuario_id)
        if not alvo or not alvo["totp_cifrado"]:
            raise ValueError("Inicie o segundo fator antes.")
        passo = passo_do_codigo(self.cofre.decifrar(alvo["totp_cifrado"]), codigo,
                                alvo["totp_ultimo_passo"])
        if passo is None:
            raise ValueError("Codigo errado.")
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET totp_ligado = 1, totp_ultimo_passo = ?, "
                         "atualizado = ? WHERE id = ?", (passo, time.time(), int(usuario_id)))
            # [AUD-146] Sessoes abertas antes do segundo fator nao continuam.
            self._revogar_do_usuario(conn, usuario_id, "segundo fator ligado",
                                     menos_hash=hash_da_sessao)
            conn.commit()
        self._registrar(alvo["nome"], "segundo fator ligado", "ok")

    def desligar_totp(self, usuario_id, quem, hash_da_sessao=None):
        """Desliga o segundo fator (o proprio usuario ou um administrador); sessoes caem."""
        alvo = self.usuario(usuario_id)
        if not alvo:
            raise ValueError("Usuario nao encontrado.")
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_usuarios SET totp_ligado = 0, totp_cifrado = '', "
                         "totp_ultimo_passo = 0, atualizado = ? WHERE id = ?",
                         (time.time(), int(usuario_id)))
            # [AUD-146] Quem desligou fica; as outras sessoes do usuario caem.
            self._revogar_do_usuario(conn, usuario_id, "segundo fator desligado",
                                     menos_hash=hash_da_sessao)
            conn.commit()
        self._registrar(quem, "segundo fator desligado", "ok", detalhe=alvo["nome"])

    # ------------------------------------------------------------------- login
    def _travado(self, conn, alvo, endereco, agora):
        if alvo["emergencia"]:
            linha = conn.execute("SELECT travado_ate FROM painel_tentativas WHERE usuario_id = ? "
                                 "AND endereco = ?", (alvo["id"], endereco)).fetchone()
            return bool(linha and float(linha[0]) > agora)
        return float(alvo["travado_ate"] or 0) > agora

    def _falhou(self, conn, alvo, endereco, agora):
        """Conta a tentativa errada; devolve True quando a trava foi armada agora."""
        if alvo["emergencia"]:
            linha = conn.execute("SELECT tentativas FROM painel_tentativas WHERE usuario_id = ? "
                                 "AND endereco = ?", (alvo["id"], endereco)).fetchone()
            n = (int(linha[0]) if linha else 0) + 1
            ate = agora + self.trava if n >= self.max_tentativas else 0
            if linha:
                conn.execute("UPDATE painel_tentativas SET tentativas = ?, travado_ate = ? "
                             "WHERE usuario_id = ? AND endereco = ?",
                             (0 if ate else n, ate, alvo["id"], endereco))
            else:
                conn.execute("INSERT INTO painel_tentativas (usuario_id, endereco, tentativas, "
                             "travado_ate) VALUES (?, ?, ?, ?)",
                             (alvo["id"], endereco, 0 if ate else n, ate))
            return bool(ate)
        n = int(alvo["tentativas"] or 0) + 1
        ate = agora + self.trava if n >= self.max_tentativas else 0
        conn.execute("UPDATE painel_usuarios SET tentativas = ?, travado_ate = ? WHERE id = ?",
                     (0 if ate else n, ate, alvo["id"]))
        return bool(ate)

    def entrar(self, nome, senha, codigo="", endereco="", navegador="", agora=None):
        """
        Login local. Devolve (usuario, motivo): usuario (dict) quando entrou, ou
        None com o motivo ("credencial", "travado", "segundo_fator",
        "desativado"). A tela mostra uma frase so para todos os motivos.
        """
        agora = time.time() if agora is None else agora
        nome = str(nome or "").strip()[:64]
        endereco = str(endereco or "")[:64]
        # [AUD-142] O hash (PBKDF2, 600 mil iteracoes) e calculado fora da trava
        # e sem conexao aberta: tentativas simultaneas nao enfileiram os outros
        # logins. Usuario inexistente ou desativado custa o mesmo calculo.
        with closing(self._conn()) as conn:
            previo = self._usuario(conn, "nome = ? AND origem = ?", (nome, ORIGEM_LOCAL))
        hash_previo = previo["hash_senha"] if previo and not previo["desativado"] else ""
        senha_ok = confere_senha(hash_previo, senha)
        with self._trava, closing(self._conn()) as conn:
            alvo = self._usuario(conn, "nome = ? AND origem = ?", (nome, ORIGEM_LOCAL))
            if alvo is not None and alvo["hash_senha"] != hash_previo:
                # A senha mudou entre as duas leituras: a conferencia nao vale.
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
                if alvo["emergencia"]:
                    conn.execute("DELETE FROM painel_tentativas WHERE usuario_id = ? AND "
                                 "endereco = ?", (alvo["id"], endereco))
            conn.commit()
        if motivo is None:
            acao = "login da conta de emergencia" if alvo["emergencia"] else "login"
            self._registrar(alvo["nome"], acao, "ok", endereco, navegador, perfil=alvo["perfil"])
            if alvo["emergencia"]:
                LOG.warning("[AUTH] Login da conta de emergencia %s de %s", alvo["nome"], endereco)
            return alvo, None
        self._registrar(nome or "vazio", "login", "recusado", endereco, navegador, detalhe=motivo)
        return None, motivo

    def entrar_federado(self, origem, sub, nome, perfil, exibicao="", email="", endereco="",
                        navegador=""):
        """Login pelo OIDC: cria ou atualiza o usuario (perfil pelos grupos)."""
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
        """Sessao nova; devolve o identificador do cookie (o banco guarda o hash)."""
        agora = time.time() if agora is None else agora
        token = secrets.token_urlsafe(32)
        with closing(self._conn()) as conn:
            # [AUD-149] Expurgo das sessoes vencidas ha mais de um dia e das
            # tentativas de enderecos sem trava vigente.
            conn.execute("DELETE FROM painel_sessoes WHERE expira < ?", (agora - 86400,))
            conn.execute("DELETE FROM painel_tentativas WHERE travado_ate < ? AND tentativas = 0",
                         (agora,))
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
        Quem esta na sessao (dict com id, nome, perfil, origem, trocar_senha e
        hash da sessao) ou None. Sessao vencida, revogada, de conta desativada
        ou com perfil diferente do atual do usuario nao vale.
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
                # [F-450, ponto 8] Perfil mudou depois do login: a sessao cai.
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
        """Revoga a sessao do cookie."""
        if not token:
            return False
        resumo = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
        with closing(self._conn()) as conn:
            conn.execute("UPDATE painel_sessoes SET revogada = 1, motivo = ? WHERE hash = ? "
                         "AND revogada = 0", (motivo, resumo))
            conn.commit()
        return True

    def encerrar_sessoes_do_usuario(self, usuario_id, quem):
        """Derruba todas as sessoes de um usuario (tela de usuarios)."""
        with closing(self._conn()) as conn:
            self._revogar_do_usuario(conn, usuario_id, "encerradas pelo administrador")
            conn.commit()
        alvo = self.usuario(usuario_id) or {"nome": str(usuario_id)}
        self._registrar(quem, "usuario sessoes encerradas", "ok", detalhe=alvo["nome"])

    def sessoes_ativas(self, agora=None):
        """Sessoes validas por usuario_id (contagem), para a tela de usuarios."""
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
        Cria um token da API publica de leitura e devolve o valor, que nao fica
        guardado em lugar nenhum: so o SHA-256 vai para o banco.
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
            conn.execute("INSERT INTO painel_tokens_api (hash, usuario_id, nome, criado, expira) "
                         "VALUES (?, ?, ?, ?, ?)",
                         (hashlib.sha256(valor.encode("utf-8")).hexdigest(), int(usuario_id),
                          nome, agora, agora + dias * 86400))
            conn.commit()
        self._registrar(alvo["nome"], "token da API criado", "ok", detalhe=nome,
                        perfil=alvo["perfil"])
        return valor

    def tokens_api(self, usuario_id, agora=None):
        """Tokens do usuario (sem o valor), do mais novo para o mais antigo."""
        agora = time.time() if agora is None else agora
        with closing(self._conn()) as conn:
            linhas = conn.execute(
                "SELECT id, nome, criado, expira, ultimo_uso, revogado FROM painel_tokens_api "
                "WHERE usuario_id = ? ORDER BY id DESC", (int(usuario_id),)).fetchall()
        return [{"id": int(r[0]), "nome": r[1], "criado": float(r[2]), "expira": float(r[3]),
                 "ultimo_uso": float(r[4]) if r[4] is not None else None,
                 "valido": not int(r[5]) and float(r[3]) > agora,
                 "revogado": bool(int(r[5]))} for r in linhas]

    def revogar_token_api(self, token_id, usuario_id, quem):
        """Revoga um token do proprio usuario. Devolve True quando revogou."""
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
        Quem usa o token (o mesmo dict da sessao) ou None. Token revogado,
        vencido ou de conta desativada nao vale; o perfil e o atual do usuario.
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
            # Troca de senha pendente (senha redefinida pelo administrador)
            # tambem barra o token, como barra o login por Basic.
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
