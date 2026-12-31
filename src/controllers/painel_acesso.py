# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/controllers/painel_acesso.py
# DESCRIPTION: Panel login and access screens (F-037, F-449, F-450):
#              login (local password with a second factor, or OIDC), logout, the
#              user's own account, user management, the access record
#              and the agent certificates. The server (server_controller)
#              calls porteiro() before any route: without a valid session, the
#              browser goes to /login; without the profile permission, 403.
#
#              Session in an HttpOnly, Secure, SameSite=Lax cookie; the database keeps
#              only the hash. Forms that change state go through the same
#              origin check as the panel actions.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import hmac
import json
import re
import threading
import time
import urllib.parse as urlparse

from src.core import autenticacao as aut
from src.core.entrada_do_agente import inteiro_do_texto
from src.core.i18n import t, traduzir_texto
from src.exporters.estilo_comum import aviso_de_corte, pill, texto_cortado
from src.core.i18n import esc_ou as _esc_ou, esc_rotulo as _rot
from src.exporters.html_report import _esc

COOKIE = "si_sessao"
# Public read API: access only by token (Bearer).
ROTA_DA_API = "/api/pub/"
# [C-100] TAXII 2.1: the same token, by Bearer or as the password of HTTP Basic, which is the
# scheme every TAXII client has.
ROTA_TAXII = "/taxii2/"
# Routes read by scripts: token only (Bearer), error response in JSON.
ROTAS_DE_TOKEN = (ROTA_DA_API, "/metrics", ROTA_TAXII)
# Tokens refused per address, to slow down serial attempts.
JANELA_DE_RECUSAS = 60.0
MAXIMO_DE_RECUSAS = 20
_recusas = {}
# The server answers in several threads: the count goes through a lock.
_trava_recusas = threading.Lock()
# [F-728] Requests of one user, by all their tokens, in the same window. A collector that reads a
# route every second fits; the ceiling is per user, so one cannot take the turn of another.
MAXIMO_DE_CONSULTAS = 300
_consultas = {}
# [F-731] One check of the whole record at a time: each one reads every row.
_trava_da_cadeia = threading.Lock()


def e_rota_taxii(rota):
    """[AUD-278] /taxii2 and what is under it (not /taxii2x)."""
    rota = (rota or "").split("?")[0]
    return rota == ROTA_TAXII.rstrip("/") or rota.startswith(ROTA_TAXII)


def e_rota_de_token(rota):
    """Token-only route: the whole API and /metrics exactly (not /metricsx)."""
    rota = (rota or "").split("?")[0]
    return rota.startswith(ROTA_DA_API) or rota == "/metrics" or e_rota_taxii(rota)


def _recusas_demais(endereco, agora=None, somar=False):
    """Counts token refusals per address in the window; True when it went past the maximum."""
    agora = time.time() if agora is None else agora
    with _trava_recusas:
        inicio, n = _recusas.get(endereco, (agora, 0))
        if agora - inicio > JANELA_DE_RECUSAS:
            inicio, n = agora, 0
        if somar:
            n += 1
            _recusas[endereco] = (inicio, n)
            if len(_recusas) > 10000:
                _recusas.clear()
    return n > MAXIMO_DE_RECUSAS


def _consultas_demais(usuario, agora=None):
    """[F-728] Counts one request of the user; seconds to wait when the window is spent, else 0."""
    agora = time.time() if agora is None else agora
    with _trava_recusas:
        inicio, n = _consultas.get(usuario, (agora, 0))
        if agora - inicio >= JANELA_DE_RECUSAS:
            inicio, n = agora, 0
        _consultas[usuario] = (inicio, n + 1)
    return max(1, int(inicio + JANELA_DE_RECUSAS - agora)) if n >= MAXIMO_DE_CONSULTAS else 0


CARTAO = ("background:#1a1a1a;border:1px solid #333;border-radius:6px;padding:10px 14px;"
          "min-width:280px;flex:1")
LIMITE_DO_FORMULARIO = 16384
ROTULO_DO_PERFIL = {aut.ADMIN: "administrador", aut.ANALISTA: "analista",
                    aut.AUDITOR: "auditor"}
# [REV-051] The profile buttons say the action, not only the profile name.
BOTAO_DO_PERFIL = {aut.ADMIN: "tornar administrador", aut.ANALISTA: "tornar analista",
                   aut.AUDITOR: "tornar auditor"}
_FRASE_DE_RECUSA = "Usuario, senha ou codigo invalidos, ou acesso temporariamente travado."
_FRASE_DO_LIMITE = "Muitas tentativas deste endereco. Espere um minuto e tente de novo."


def _hora(instante):
    if not instante:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(instante)))


def volta_segura(valor):
    """Destination after login: only a local path ('/x'), never '//host' or a URL."""
    valor = str(valor or "/")
    if not valor.startswith("/") or valor.startswith("//") or "\\" in valor:
        return "/"
    if any(ord(c) < 32 for c in valor):
        return "/"
    return valor[:500]


def _cookie_nomeado(headers, alvo):
    """Value of the cookie named 'alvo' in the request, or ''."""
    for parte in (headers.get("Cookie") or "").split(";"):
        nome, _, valor = parte.strip().partition("=")
        if nome == alvo:
            return valor.strip()
    return ""


def cookie_do_pedido(headers):
    """Value of the session cookie in the request, or ''."""
    return _cookie_nomeado(headers, COOKIE)


def ler_formulario(h):
    """Fields of a urlencoded form (first value of each), or None."""
    try:
        tamanho = int(h.headers.get("Content-Length") or 0)
    except ValueError:
        return None
    if tamanho < 0 or tamanho > LIMITE_DO_FORMULARIO:
        return None
    corpo = h.rfile.read(tamanho).decode("utf-8", "replace") if tamanho else ""
    return dict((k, v[0]) for k, v in urlparse.parse_qs(corpo, keep_blank_values=True).items())


def _endereco(h):
    return (getattr(h, "client_address", None) or ("",))[0]


def _navegador(h):
    return (h.headers.get("User-Agent") or "")[:200]


def _redireciona(h, destino, cookie=None):
    h.send_response(303)
    h.send_header("Location", destino)
    if cookie is not None:
        h.send_header("Set-Cookie", cookie)
    h.send_header("Content-Length", "0")
    h.end_headers()


def _cookie(valor, apagar=False):
    if apagar:
        return "%s=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" % COOKIE
    return "%s=%s; Path=/; HttpOnly; Secure; SameSite=Lax" % (COOKIE, valor)


def _html(h, status, corpo, cookie=None):
    dados = corpo.encode("utf-8")
    h.send_response(status)
    h.send_header("Content-Type", "text/html; charset=utf-8")
    h.send_header("Content-Length", str(len(dados)))
    if cookie is not None:
        h.send_header("Set-Cookie", cookie)
    h.end_headers()
    h.wfile.write(dados)


def _json_erro(h, status, mensagem, cabecalhos=()):
    """Public API error in JSON (cache is already disabled in every response)."""
    dados, tipo = json.dumps({"erro": mensagem}).encode("utf-8"), "application/json; charset=utf-8"
    if e_rota_taxii(h.path):
        # [AUD-280] A TAXII client expects the error message and the media type of the protocol.
        from src.core import taxii
        dados, tipo = taxii.corpo_do_erro(status, mensagem), taxii.MIDIA
    h.send_response(status)
    h.send_header("Content-Type", tipo)
    h.send_header("Content-Length", str(len(dados)))
    for nome, valor in cabecalhos:
        h.send_header(nome, valor)
    h.end_headers()
    h.wfile.write(dados)


# ------------------------------------------------------------------------------
# WHO IS ASKING
# ------------------------------------------------------------------------------
def principal_do_pedido(h, controller):
    """
    User of the request by session (cookie) or, for scripts, by Basic with a
    local user without a second factor. None when not identified.
    """
    autz = controller.autenticacao
    cabecalho = h.headers.get("Authorization") or ""
    if e_rota_de_token(h.path):
        # Public API and /metrics: token only (Bearer). A session cookie does not apply here, so
        # a script does not inherit the browser session, and the token does not apply on the
        # screens.
        if cabecalho.startswith("Basic ") and e_rota_taxii(h.path):
            try:
                token = base64.b64decode(cabecalho[6:].strip()).decode("utf-8", "replace").partition(":")[2]
            except ValueError:
                return None
            return autz.principal_do_token(token)
        if not cabecalho.startswith("Bearer "):
            return None
        return autz.principal_do_token(cabecalho[7:].strip())
    sessao = autz.sessao(cookie_do_pedido(h.headers))
    if sessao:
        return sessao
    if cabecalho.startswith("Basic "):
        try:
            nome, _, senha = base64.b64decode(cabecalho[6:].strip()).decode(
                "utf-8", "replace").partition(":")
        except Exception:
            return None
        usuario, _ = autz.entrar(nome, senha, endereco=_endereco(h), navegador=_navegador(h))
        if usuario and (usuario["totp_ligado"] or usuario["trocar_senha"]):
            # [AUD-149] The password matched, but Basic does not serve this account.
            autz._registrar(usuario["nome"], "login por Basic", "recusado", _endereco(h),
                            _navegador(h), detalhe="segundo fator ligado ou troca de senha "
                            "pendente: so pela tela de login")
            return None
        if usuario:
            return {"id": usuario["id"], "nome": usuario["nome"], "perfil": usuario["perfil"],
                    "origem": usuario["origem"], "trocar_senha": False,
                    "emergencia": bool(usuario["emergencia"]), "totp_ligado": False,
                    "sessao_hash": None}
    return None


def porteiro(h, controller):
    """
    Checks who asks and whether they may. Returns the principal (dict) to go on, or
    None when the response was already sent (redirect to login, 401 or 403).
    """
    rota = h.path.split("?")[0]
    if getattr(controller, "autenticacao", None) is None:
        if e_rota_de_token(rota):
            _json_erro(h, 404, "API indisponivel sem o nucleo de login.")
            return None
        # Controller without the login core (test doubles of screen tests): the
        # old rule, a single user.
        if h._painel_autorizado(controller):
            return {"id": 0, "nome": h._usuario_do_pedido_legado(controller),
                    "perfil": aut.ADMIN, "origem": "legado", "trocar_senha": False,
                    "emergencia": False, "totp_ligado": False, "sessao_hash": None}
        h._pede_credencial()
        return None
    if e_rota_de_token(rota) and _recusas_demais(_endereco(h)):
        _json_erro(h, 429, "Tokens recusados demais deste endereco; tente mais tarde.")
        return None
    principal = principal_do_pedido(h, controller)
    if principal is None and e_rota_de_token(rota):
        _recusas_demais(_endereco(h), somar=True)
        controller.logger.warning("[API] token ausente ou recusado em %s", rota)
        desafios = [("WWW-Authenticate", 'Bearer realm="sys-inspector"')]
        if e_rota_taxii(rota):
            desafios.insert(0, ("WWW-Authenticate", 'Basic realm="sys-inspector"'))
        _json_erro(h, 401, "Token ausente, vencido ou revogado.", desafios)
        return None
    if principal is None:
        if (h.headers.get("Authorization") or "").startswith("Basic "):
            h.send_response(401)
            h.send_header("Content-Length", "0")
            h.end_headers()
        else:
            # [REV-052] An action path comes back as the screen it is fired from.
            from src.controllers.server_controller import volta_depois_do_login
            _redireciona(h, "/login?volta=" + urlparse.quote(
                volta_segura(volta_depois_do_login(h.path)), safe=""))
        return None
    espera = _consultas_demais(principal["id"]) if e_rota_de_token(rota) else 0
    if espera:
        _json_erro(h, 429, "Consultas demais deste usuario; tente de novo em %d s." % espera,
                   [("Retry-After", str(espera))])
        return None
    if principal["trocar_senha"] and not rota.startswith(("/conta", "/logout")):
        _redireciona(h, "/conta?aviso_conta=trocar")
        return None
    permissao = aut.permissao_da_rota(rota)
    if not aut.pode(principal["perfil"], permissao, controller.autenticacao.analista_com_risco):
        controller.logger.warning("[AUTH] %s (%s) sem permissao %s em %s", principal["nome"],
                                  principal["perfil"], permissao, rota)
        if e_rota_de_token(rota):
            _json_erro(h, 403, "O perfil do token nao tem permissao para esta consulta.")
        else:
            h._responde_erro(403, "Seu perfil nao tem permissao para esta acao.")
        return None
    return principal


# ------------------------------------------------------------------------------
# LOGIN E SAIDA
# ------------------------------------------------------------------------------
def tela_login(h, controller, erro="", codigo=401):
    """GET /login: local form and, if configured, the OIDC button."""
    consulta = urlparse.parse_qs(urlparse.urlparse(h.path).query)
    volta = volta_segura((consulta.get("volta") or ["/"])[0])
    oidc = ""
    if getattr(controller, "oidc", None) is not None:
        oidc = ("<p style='margin-top:18px'><a href='/auth/oidc/login?volta=%s' "
                "style='color:#4ec9b0'>Entrar pelo provedor corporativo (OIDC)</a></p>"
                % _esc(urlparse.quote(volta, safe="")))
    aviso = ("<p style='color:#ff8c42'>%s</p>" % _rot(erro)) if erro else ""
    estilo_campo = ("display:block;width:260px;margin:4px 0 12px;padding:6px;background:#111;"
                    "color:#eee;border:1px solid #444;border-radius:4px")
    from src.core import marca
    from src.version import __version__
    corpo = ("<html><head><meta charset='UTF-8'>" + marca.LINK_ICONE_PAINEL
             + "<title>Sys-Inspector | Login</title></head>"
             "<body style='background:#1e1e1e;color:#ccc;font-family:sans-serif;margin:0;"
             "min-height:100vh;display:flex;align-items:center;justify-content:center'>"
             "<div style='background:#252526;border:1px solid #333;border-radius:8px;"
             "padding:24px 30px'>" + marca.mascote(120) +
             # Same title and subtitle as the screen header (Manager).
             "<h1 style='font-weight:300;font-size:26px;margin:0;color:#4da3ff;"
             "letter-spacing:-0.5px;text-align:center'>Sys-Inspector"
             "<b style='font-weight:600;color:#e0e0e0'> Login</b>"
             "<span style='font-size:0.6em;color:#949494;margin-left:10px'>v" + __version__ + "</span></h1>"
             "<div style='color:#949494;font-size:0.85em;text-transform:uppercase;letter-spacing:2px;"
             "font-weight:bold;margin:4px 0 18px;text-align:center'>OBSERVABILITY SUITE - "
             "Enterprise Forensic Report</div>%s"
             "<form method='post' action='/login' autocomplete='off'>"
             "<input type='hidden' name='volta' value='%s'>"
             "<label>Usuario<input name='usuario' style='%s' autofocus></label>"
             "<label>Senha<input name='senha' type='password' style='%s'></label>"
             "<label>Codigo do segundo fator <span style='color:#888'>(opcional: so se "
             "estiver ligado na conta)</span><input name='codigo' "
             "inputmode='numeric' maxlength='6' style='%s'></label>"
             "<button type='submit' style='background:transparent;color:#4ec9b0;"
             "border:1px solid #4ec9b0;border-radius:4px;padding:6px 18px;cursor:pointer'>"
             "Entrar</button></form>%s</div></body></html>"
             % (aviso, _esc(volta), estilo_campo, estilo_campo, estilo_campo, oidc))
    from src.core.i18n import traduzir_html
    _html(h, codigo if erro else 200, traduzir_html(corpo))


def entrar(h, controller):
    """POST /login."""
    from src.controllers.server_controller import pedido_da_propria_origem
    if not pedido_da_propria_origem(h.headers):
        h._responde_erro(403, "Acao recusada: o pedido nao saiu deste painel.")
        return
    campos = ler_formulario(h) or {}
    usuario, motivo = controller.autenticacao.entrar(
        campos.get("usuario"), campos.get("senha"), campos.get("codigo"),
        endereco=_endereco(h), navegador=_navegador(h))
    if not usuario:
        h.path = "/login?volta=" + urlparse.quote(volta_segura(campos.get("volta")), safe="")
        if motivo == "limite":
            tela_login(h, controller, erro=_FRASE_DO_LIMITE, codigo=429)
            return
        tela_login(h, controller, erro=_FRASE_DE_RECUSA)
        return
    token = controller.autenticacao.abrir_sessao(usuario, _endereco(h), _navegador(h))
    destino = "/conta?aviso_conta=trocar" if usuario["trocar_senha"] else \
        volta_segura(campos.get("volta"))
    _redireciona(h, destino, cookie=_cookie(token))


def sair(h, controller):
    """POST /logout: revokes the session and deletes the cookie."""
    from src.controllers.server_controller import pedido_da_propria_origem
    if not pedido_da_propria_origem(h.headers):
        h._responde_erro(403, "Acao recusada: o pedido nao saiu deste painel.")
        return
    token = cookie_do_pedido(h.headers)
    sessao = controller.autenticacao.sessao(token)
    controller.autenticacao.encerrar_sessao(token)
    if sessao:
        controller.autenticacao._registrar(sessao["nome"], "logout", "ok", _endereco(h),
                                           _navegador(h), perfil=sessao["perfil"])
    _redireciona(h, "/login", cookie=_cookie("", apagar=True))


def oidc_iniciar(h, controller):
    """GET /auth/oidc/login: sends the browser to the provider."""
    if getattr(controller, "oidc", None) is None:
        h._responde_erro(404, "Pagina nao encontrada.")
        return
    consulta = urlparse.parse_qs(urlparse.urlparse(h.path).query)
    try:
        destino, estado = controller.oidc.iniciar_com_estado(
            volta_segura((consulta.get("volta") or ["/"])[0]), _endereco(h))
    except Exception as exc:
        controller.logger.error("[OIDC] Falha ao iniciar: %s", exc)
        tela_login(h, controller, erro="Provedor corporativo indisponivel.")
        return
    # [AUD-145] The state is tied to this browser (RFC 9700, section 2.1):
    # the return is only valid with the same value in the cookie.
    _redireciona(h, destino, cookie="si_oidc=%s; Path=/auth/oidc/; HttpOnly; Secure; "
                 "SameSite=Lax; Max-Age=600" % estado)


def oidc_retorno(h, controller):
    """GET /auth/oidc/callback: exchanges the code, checks the id_token and opens the session."""
    if getattr(controller, "oidc", None) is None:
        h._responde_erro(404, "Pagina nao encontrada.")
        return
    consulta = urlparse.parse_qs(urlparse.urlparse(h.path).query)
    estado = (consulta.get("state") or [""])[0]
    try:
        if not estado or not hmac.compare_digest(estado, _cookie_nomeado(h.headers, "si_oidc")):
            raise ValueError("state sem o cookie de correlacao deste navegador")
        ident = controller.oidc.concluir(estado, (consulta.get("code") or [""])[0])
        usuario = controller.autenticacao.entrar_federado(
            aut.ORIGEM_OIDC, ident["sub"], ident["nome"], ident["perfil"], ident["exibicao"],
            ident["email"], _endereco(h), _navegador(h))
    except Exception as exc:
        controller.logger.warning("[OIDC] Login recusado: %s", exc)
        controller.autenticacao._registrar("oidc", "login", "recusado", _endereco(h),
                                           _navegador(h), detalhe=str(exc)[:200])
        h.path = "/login"
        tela_login(h, controller, erro="Login pelo provedor corporativo recusado.")
        return
    if not usuario:
        h.path = "/login"
        tela_login(h, controller, erro="Conta desativada neste painel.")
        return
    token = controller.autenticacao.abrir_sessao(usuario, _endereco(h), _navegador(h))
    _redireciona(h, volta_segura(ident.get("volta")), cookie=_cookie(token))


# ------------------------------------------------------------------------------
# TELAS
# ------------------------------------------------------------------------------
def _botao(rotulo, cor="#4ec9b0"):
    return ("<button type='submit' style='background:transparent;color:%s;border:1px solid %s;"
            "border-radius:4px;padding:4px 12px;cursor:pointer;font-size:12px'>%s</button>"
            % (cor, cor, _rot(rotulo)))


def _form_com_senha(acao, rotulo, campo, cor="#4ec9b0"):
    """[AUD-146] Account form that asks for the current password before the action."""
    return ("<form method='post' action='/conta'><input type='hidden' name='acao' value='%s'>"
            "<label>Senha atual<input type='password' name='senha' %s></label>%s</form>"
            % (_esc(acao), campo, _botao(rotulo, cor)))


def _form(acao, campos, rotulo, cor="#4ec9b0", destino="/conta"):
    ocultos = "".join("<input type='hidden' name='%s' value='%s'>" % (_esc(k), _esc(v))
                      for k, v in campos)
    return ("<form method='post' action='%s' style='display:inline'>"
            "<input type='hidden' name='acao' value='%s'>%s%s</form>"
            % (destino, _esc(acao), ocultos, _botao(rotulo, cor)))


_AVISOS_DA_CONTA = {
    "trocar": "Troque a senha antes de continuar.",
    "senha": "Senha trocada; as outras sessoes desta conta foram encerradas.",
    "totp": "Segundo fator ligado.",
    "totp_off": "Segundo fator desligado.",
    "api_revogado": "Token da API revogado.",
    "api_recusado": "Token nao revogado: inexistente, de outra conta ou ja revogado.",
}


def tela_conta(h, controller, principal, aviso="", segredo=None, novo_token=None):
    """GET /conta: identity, password change, second factor, links by profile."""
    consulta = urlparse.parse_qs(urlparse.urlparse(h.path).query)
    aviso = aviso or _AVISOS_DA_CONTA.get((consulta.get("aviso_conta") or [""])[0], "")
    partes = ["<p>%s</p>"
              % (t("Usuario <b>%s</b>, perfil <b>%s</b>, entrada %s%s.")
                 % (_esc(principal["nome"]), _rot(ROTULO_DO_PERFIL.get(principal["perfil"], "")),
                    _rot(principal["origem"]),
                    t(", conta de emergencia") if principal.get("emergencia") else ""))]
    if aviso:
        partes.append("<p style='color:#ffd166'>%s</p>" % _rot(aviso))
    links = []
    if aut.pode(principal["perfil"], aut.GERIR_USUARIOS):
        links.append("<a class='btn' href='/admin/usuarios'>Usuarios</a>")
        links.append("<a class='btn' href='/admin/certificados'>Certificados dos agentes</a>")
    if aut.pode(principal["perfil"], aut.VER_ACESSOS):
        links.append("<a class='btn' href='/admin/acessos'>Registro de acessos</a>")
    # [REV-045] One whole sentence per profile, so the catalogue translates it.
    escopo = {aut.ADMIN: "O perfil administrador permite: tudo, inclusive usuarios, "
                         "certificados e acoes de risco.",
              aut.ANALISTA: "O perfil analista permite: telas, relatorios e pedidos aos agentes.",
              aut.AUDITOR: "O perfil auditor permite: leitura das telas e do registro de acessos."}
    partes.append("<p style='color:#a0a0a0;font-size:12px'>%s</p>"
                  % _rot(escopo.get(principal["perfil"], "")))
    if links:
        # [UX-031] Administration separate from the data of the account itself.
        partes.append("<div style='border:1px solid #333;border-radius:6px;padding:8px 12px;"
                      "margin:8px 0 14px'><b style='color:#ddd'>Administracao</b>"
                      "<p style='margin:6px 0 0'>%s</p></div>" % " ".join(links))
    # [UX-032] The cards container only exists for the local account (OIDC has
    # no password or second factor here).
    if principal["origem"] == aut.ORIGEM_LOCAL:
        partes.append("<div style='display:flex;flex-wrap:wrap;gap:14px;align-items:flex-start'>")
    campo = ("style='display:block;width:260px;margin:4px 0 10px;padding:5px;background:#111;"
             "color:#eee;border:1px solid #444;border-radius:4px'")
    if principal["origem"] == aut.ORIGEM_LOCAL:
        partes.append(
            "<div style='%s'><h3 style='margin-top:0'>Trocar a senha</h3>"
            "<form method='post' action='/conta'>" % CARTAO + ""
            "<input type='hidden' name='acao' value='senha'>"
            "<label>Senha atual<input type='password' name='atual' %s></label>"
            "<label>Senha nova (ao menos %d caracteres)<input type='password' name='nova' %s>"
            "</label>%s</form></div>" % (campo, controller.autenticacao.senha_minima, campo,
                                         _botao("Trocar a senha")))
        partes.append("<div style='%s'>" % CARTAO)
        if segredo:
            from src.core.qrcode_svg import svg as qr_svg
            try:
                qr = qr_svg(segredo[1])
            except ValueError:
                # [AUD-154] A TOTP address larger than the QR holds (a name with
                # many accents): enrollment goes on through manual entry.
                qr = ("<p style='color:#ffd166'>O endereco deste segredo nao cabe num QR "
                      "code; use a entrada manual abaixo.</p>")
            partes.append(
                "<h3 style='margin-top:0'>Segundo fator</h3><p>Leia o QR code no aplicativo autenticador (Ente Auth, "
                "por exemplo) e confirme com o primeiro codigo. O QR e o segredo aparecem so "
                "agora.</p><div style='margin:8px 0'>%s</div>"
                "<p style='font-size:12px;color:#a0a0a0'>Entrada manual: segredo <code>%s</code>, "
                "TOTP, SHA1, 6 digitos, 30 segundos.</p><form method='post' action='/conta'>"
                "<input type='hidden' name='acao' value='totp_confirmar'>"
                "<label>Codigo<input name='codigo' inputmode='numeric' maxlength='6' %s></label>"
                "%s</form>" % (qr, _esc(segredo[0]), campo,
                               _botao("Confirmar")))
        elif principal.get("totp_ligado"):
            partes.append("<h3 style='margin-top:0'>Segundo fator</h3><p>Ligado.</p>"
                          + _form_com_senha("totp_desligar", "Desligar o segundo fator",
                                            campo, "#ff8c42"))
        else:
            partes.append("<h3 style='margin-top:0'>Segundo fator</h3><p>Desligado. Codigo de 6 digitos de um "
                          "aplicativo autenticador, pedido a cada login.</p>"
                          + _form_com_senha("totp_iniciar", "Ligar o segundo fator", campo))
    if principal["origem"] == aut.ORIGEM_LOCAL:
        partes.append("</div></div>")
    partes.append(_cartao_tokens(controller, principal, campo, novo_token))
    partes.append("<h3>Sessao</h3><form method='post' action='/logout'>%s</form>"
                  % _botao("Sair", "#ff8c42"))
    _html(h, 200, h._pagina("Conta", "".join(partes)))


def _cartao_tokens(controller, principal, campo, novo_token):
    """Tokens of the public read API of the user."""
    def quando(t):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "nunca"
    linhas = []
    for tok in controller.autenticacao.tokens_api(principal["id"]):
        situacao = ("revogado" if tok["revogado"] else "valido" if tok["valido"] else "vencido")
        acao = ""
        if tok["valido"]:
            acao = ("<form method='post' action='/conta' style='display:inline'>"
                    "<input type='hidden' name='acao' value='api_revogar'>"
                    "<input type='hidden' name='id' value='%d'>%s</form>"
                    % (tok["id"], _botao("revogar", "#ff8c42")))
        linhas.append("<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                      "<td>%s</td><td>%s</td></tr>"
                      % (_esc(tok["nome"]), quando(tok["criado"]), quando(tok["expira"]),
                         quando(tok["ultimo_uso"]), situacao, acao))
    tabela = ("<table><tr><th>Nome</th><th>Criado</th><th>Vence</th><th>Ultimo uso</th>"
              "<th>Situacao</th><th></th></tr>%s</table>" % "".join(linhas)) if linhas else ""
    novo = ""
    if novo_token:
        novo = ("<p style='color:#ffd166'>Token criado. Copie agora: ele nao aparece de novo."
                "</p><p><code style='user-select:all'>%s</code></p>"
                "<p style='font-size:12px;color:#a0a0a0'>Uso: <code>curl -H 'Authorization: "
                "Bearer &lt;token&gt;' https://&lt;servidor&gt;:8443/api/pub/v1/hosts</code></p>"
                % _esc(novo_token))
    return ("<div style='%s;margin:14px 0'><h3 style='margin-top:0'>Tokens da API</h3>"
            "<p style='font-size:12px;color:#a0a0a0'>Leitura em JSON de hosts, capturas e "
            "achados em /api/pub/v1, com o perfil desta conta. Cada leitura de captura entra "
            "no registro de acessos.</p>%s%s"
            "<form method='post' action='/conta'><input type='hidden' name='acao' "
            "value='api_criar'><label>Nome<input name='nome' maxlength='60' %s></label>"
            "<label>Validade em dias (ate %d)<input name='dias' inputmode='numeric' value='%d' "
            "%s></label>%s</form></div>"
            % (CARTAO, novo, tabela, campo, aut.TOKEN_API_DIAS_MAXIMO, aut.TOKEN_API_DIAS,
               campo, _botao("Criar token")))


def acao_da_conta(h, controller, principal):
    """POST /conta."""
    campos = ler_formulario(h) or {}
    acao = campos.get("acao")
    autz = controller.autenticacao
    try:
        if acao == "senha":
            autz.trocar_senha(principal["id"], campos.get("atual"), campos.get("nova"),
                              principal.get("sessao_hash"))
            # [AUD-149] New session identifier after the password change.
            autz.encerrar_sessao(cookie_do_pedido(h.headers), motivo="senha trocada")
            novo = autz.abrir_sessao(autz.usuario(principal["id"]), _endereco(h), _navegador(h))
            _redireciona(h, "/conta?aviso_conta=senha", cookie=_cookie(novo))
            return
        if acao in ("totp_iniciar", "totp_desligar"):
            # [AUD-146] Touching the second factor asks for the current password.
            alvo = autz.usuario(principal["id"]) or {}
            if not aut.confere_senha(alvo.get("hash_senha", ""), campos.get("senha")):
                # [REV-050] Refusal recorded, like the password change.
                autz._registrar(alvo.get("nome") or principal.get("nome", ""),
                                "segundo fator iniciado" if acao == "totp_iniciar"
                                else "segundo fator desligado", "recusado",
                                detalhe="senha atual errada")
                raise ValueError("Senha atual errada.")
        if acao == "totp_iniciar":
            segredo = autz.iniciar_totp(principal["id"])
            h.path = "/conta"
            tela_conta(h, controller, principal, segredo=segredo)
            return
        if acao == "api_criar":
            valor = autz.criar_token_api(principal["id"], campos.get("nome"),
                                         campos.get("dias") or aut.TOKEN_API_DIAS)
            h.path = "/conta"
            tela_conta(h, controller, principal, novo_token=valor)
            return
        if acao == "api_revogar":
            ok = autz.revogar_token_api(campos.get("id") or 0, principal["id"],
                                        principal["nome"])
            _redireciona(h, "/conta?aviso_conta=" + ("api_revogado" if ok else "api_recusado"))
            return
        if acao == "totp_confirmar":
            autz.confirmar_totp(principal["id"], campos.get("codigo"),
                                principal.get("sessao_hash"))
            _redireciona(h, "/conta?aviso_conta=totp")
            return
        if acao == "totp_desligar":
            autz.desligar_totp(principal["id"], principal["nome"], principal.get("sessao_hash"))
            _redireciona(h, "/conta?aviso_conta=totp_off")
            return
    except ValueError as exc:
        h.path = "/conta"
        tela_conta(h, controller, principal, aviso=str(exc))
        return
    h._responde_erro(400, "Acao desconhecida.")


def tela_usuarios(h, controller, principal, aviso=""):
    """GET /admin/usuarios."""
    autz = controller.autenticacao
    sessoes = autz.sessoes_ativas()
    travados = autz.enderecos_travados()
    linhas = []
    for u in autz.usuarios():
        acoes = [_form("perfil", [("id", u["id"]), ("perfil", p), ("atual", u["perfil"])],
                       BOTAO_DO_PERFIL[p], destino="/admin/usuarios")
                 for p in aut.PERFIS if p != u["perfil"]]
        acoes.append(_form("reativar" if u["desativado"] else "desativar", [("id", u["id"])],
                           "reativar" if u["desativado"] else "desativar", "#ff8c42",
                           destino="/admin/usuarios"))
        if u["origem"] == aut.ORIGEM_LOCAL:
            acoes.append(_form("senha", [("id", u["id"])], "nova senha", "#ffd166",
                               destino="/admin/usuarios"))
        if u["totp_ligado"]:
            acoes.append(_form("totp_desligar", [("id", u["id"])], "desligar 2o fator",
                               "#ffd166", destino="/admin/usuarios"))
        acoes.append(_form("tokens", [("id", u["id"])], "revogar tokens da API", "#ff8c42",
                           destino="/admin/usuarios"))
        if sessoes.get(u["id"]):
            acoes.append(_form("sessoes", [("id", u["id"])], "encerrar sessoes", "#ff8c42",
                               destino="/admin/usuarios"))
        linhas.append(
            "<tr class='item'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%d</td><td>%s</td></tr>"
            % (_esc(u["nome"]), _rot(ROTULO_DO_PERFIL.get(u["perfil"], u["perfil"])),
               _rot(u["origem"]), "desativada" if u["desativado"] else
               ("travada para %d endereco(s)" % travados[u["id"]] if travados.get(u["id"]) else "ativa"),
               "sim" if u["totp_ligado"] else "nao",
               _esc(_hora(u["ultimo_login"])), sessoes.get(u["id"], 0), " ".join(acoes)))
    campo = ("style='margin:0 8px 0 4px;padding:4px;background:#111;color:#eee;"
             "border:1px solid #444;border-radius:4px'")
    corpo = ("%s<table><tr><th>Usuario</th><th>Perfil</th><th>Entrada</th><th>Situacao</th>"
             "<th>2o fator</th><th>Ultimo login</th><th>Sessoes</th><th>Acoes</th></tr>%s</table>"
             "<h3>Novo usuario local</h3><form method='post' action='/admin/usuarios'>"
             "<input type='hidden' name='acao' value='criar'>"
             "<label>Nome<input name='nome' %s></label>"
             "<label>Perfil<select name='perfil' %s>%s</select></label>%s</form>"
             "<p style='color:#a0a0a0;font-size:12px'>A senha inicial aparece uma vez e a troca "
             "e exigida no primeiro login. Usuarios do provedor corporativo (OIDC) entram sem "
             "cadastro, com o perfil dos grupos dele.</p>"
             % (("<p style='color:#ffd166'>%s</p>" % aviso) if aviso else "", "".join(linhas),
                campo, campo, "".join("<option value='%s'>%s</option>"
                                      % (p, ROTULO_DO_PERFIL[p]) for p in aut.PERFIS),
                _botao("Criar")))
    _html(h, 200, h._pagina("Usuarios", corpo, voltar="/conta"))


def acao_de_usuarios(h, controller, principal):
    """POST /admin/usuarios."""
    campos = ler_formulario(h) or {}
    acao = campos.get("acao")
    autz = controller.autenticacao
    quem = principal["nome"]
    aviso = ""
    try:
        alvo = inteiro_do_texto(campos.get("id")) or 0
        if acao == "criar":
            senha = aut.senha_aleatoria()
            autz.criar_local(campos.get("nome"), senha, campos.get("perfil"),
                             trocar_senha=True, quem=quem)
            aviso = ("Usuario %s criado. Senha inicial (aparece so agora): %s"
                     % (_esc(campos.get("nome")), "<code>%s</code>" % _esc(senha)))
        elif acao == "perfil":
            nome, antes, depois = autz.alterar_perfil(alvo, campos.get("perfil"), quem,
                                                      esperado=campos.get("atual"))
            aviso = ("Perfil de %s: %s -> %s; as sessoes abertas do usuario foram encerradas."
                     % (_esc(nome), traduzir_texto(ROTULO_DO_PERFIL.get(antes, antes)),
                        traduzir_texto(ROTULO_DO_PERFIL.get(depois, depois))))
        elif acao in ("desativar", "reativar"):
            if acao == "desativar" and alvo == principal["id"]:
                raise ValueError("Nao desative a propria conta.")
            autz.desativar(alvo, acao == "desativar", quem)
            aviso = "Conta %s." % ("desativada" if acao == "desativar" else "reativada")
        elif acao == "senha":
            senha = autz.redefinir_senha(alvo, quem)
            aviso = ("Senha temporaria (aparece so agora; troca exigida no login): <code>%s"
                     "</code>" % _esc(senha))
        elif acao == "totp_desligar":
            autz.desligar_totp(alvo, quem)
            aviso = "Segundo fator desligado."
        elif acao == "tokens":
            n = autz.revogar_tokens_api_do_usuario(alvo, quem)
            aviso = "%d token(s) da API revogado(s)." % n
        elif acao == "sessoes":
            autz.encerrar_sessoes_do_usuario(alvo, quem)
            aviso = "Sessoes encerradas."
        else:
            raise ValueError("Acao desconhecida.")
    except ValueError as exc:
        aviso = _rot(str(exc))
    h.path = "/admin/usuarios"
    tela_usuarios(h, controller, principal, aviso=aviso)


def _dia_utc(texto, fim=False):
    """Epoch of the start (or end) of day YYYY-MM-DD in UTC; None if invalid."""
    import calendar
    import datetime
    try:
        dia = datetime.datetime.strptime(str(texto or ""), "%Y-%m-%d")
    except ValueError:
        return None
    base = calendar.timegm(dia.timetuple())
    # [AUD-194] Exclusive end of day: the query uses instant < end.
    return base + 86400.0 if fim else float(base)


# Actions whose detail is only a name someone typed (an account, a token): data, never translated.
_DETALHE_E_NOME = frozenset((
    "usuario criado", "usuario desativado", "usuario reativado", "usuario senha redefinida",
    "usuario sessoes encerradas", "segundo fator desligado", "token da API criado", "token de registro criado"))


def tela_acessos(h, controller, principal):
    """GET /admin/acessos[?tipo=&usuario=&resultado=&desde=&ate=&q=&antes=&conferir=1]."""
    consulta = urlparse.parse_qs(urlparse.urlparse(h.path).query)
    tipo = (consulta.get("tipo") or [""])[0]
    usuario = (consulta.get("usuario") or [""])[0][:200]
    antes = (consulta.get("antes") or [""])[0]
    resultado = (consulta.get("resultado") or [""])[0]
    resultado = resultado if resultado in ("ok", "erro") else ""
    busca = (consulta.get("q") or [""])[0][:200]
    desde_txt = (consulta.get("desde") or [""])[0][:10]
    ate_txt = (consulta.get("ate") or [""])[0][:10]
    desde = _dia_utc(desde_txt)
    ate = _dia_utc(ate_txt, fim=True)
    # [AUD-194] Date echoed in the field format (YYYY-MM-DD with zeros).
    if desde is not None:
        desde_txt = time.strftime("%Y-%m-%d", time.gmtime(desde))
    if ate is not None:
        ate_txt = time.strftime("%Y-%m-%d", time.gmtime(ate - 86400.0))
    registro = controller.acessos
    completa = (consulta.get("conferir") or [""])[0] == "1"
    pediu_completa = completa
    # Another full check running: this screen does the short one and says so.
    completa = completa and _trava_da_cadeia.acquire(False)
    try:
        ok, valor = registro.conferir_cadeia(completa=completa)
    finally:
        if completa:
            _trava_da_cadeia.release()
    # [F-464] Same visual pattern as the new screens: chain state in a
    # pill, selected filter highlighted, action separate from the filters and the
    # cited capture as a link to its report.
    # [F-486] The sentence goes through t() whole: the chain state and the count split it.
    cadeia = ("<p>%s %s</p>"
              % (pill("confere" if ok else "rompida", "ok" if ok else "erro"),
                 t("Cadeia %s: %s.") % (
                     t("completa") if completa else t("desde o ultimo ponto conferido"),
                     (t("%d registro(s) conferidos") % valor) if ok
                     else t("rompida na linha %s") % _esc(valor))))
    if pediu_completa and not completa:
        cadeia += "<p style='color:#ffd166'>%s</p>" % _esc(t(
            "Outra conferencia da cadeia inteira esta em andamento. Tente de novo em instantes."))
    linhas = registro.recentes(200, tipo=tipo or None, usuario=usuario or None,
                               antes_de=inteiro_do_texto(antes),
                               resultado=resultado or None, desde=desde, ate=ate,
                               busca=busca or None)
    filtro_atual = dict((k, v) for k, v in (("tipo", tipo), ("usuario", usuario),
                                            ("resultado", resultado), ("desde", desde_txt if desde
                                                                       is not None else ""),
                                            ("ate", ate_txt if ate is not None else ""),
                                            ("q", busca)) if v)

    def _link(**troca):
        q = dict(filtro_atual)
        q.update(troca)
        return "/admin/acessos?" + urlparse.urlencode(sorted((k, v) for k, v in q.items() if v))
    classe_tipo = {"evidencia": "info", "autenticacao": "ok", "administracao": "alerta"}

    def detalhe(l):
        texto = str(l.get("detalhe") or "")
        if texto.startswith("serie "):
            texto = _esc(t("serie %s") % texto[len("serie "):])
        else:
            texto = (_esc if l["acao"] in _DETALHE_E_NOME else _rot)(texto)
        if l.get("capture_id"):
            alvo = str(l.get("agent_uuid") or "")
            if re.match(r"^[A-Za-z0-9_.-]{1,64}\Z", alvo):
                texto += (" <a href='/agent/%s?capture=%d'>captura %d</a>"
                          % (_esc(alvo), int(l["capture_id"]), int(l["capture_id"])))
            else:
                texto += " captura %s" % _esc(l["capture_id"])
        return texto
    corpo_linhas = "".join(
        "<tr><td class='num'>%d</td><td data-sort='%s'>%s</td><td>%s</td><td>%s</td><td>%s</td>"
        "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (int(l["id"]), _esc(str(l["instante"] or "")), _esc(_hora(l["instante"])),
           pill(_rot(l.get("tipo") or "evidencia"),
                classe_tipo.get(l.get("tipo") or "evidencia", "info")),
           _esc(l["usuario"]), _rot(l.get("perfil") or ""), _rot(l["origem"] or ""),
           _rot(l["acao"]),
           pill(_rot(l.get("resultado") or ""), "ok" if (l.get("resultado") or "") == "ok"
                else "erro") if l.get("resultado") else "",
           detalhe(l))
        for l in linhas)
    mais = ("<p><a class='btn' href='%s'>Mais antigos</a></p>"
            % _esc(_link(antes=str(int(linhas[-1]["id"]))))) if len(linhas) == 200 else ""
    botoes_tipo = " ".join("<a class='btn%s' href='%s'>%s</a>"
                           % (" btn-ativo" if v == tipo else "", _esc(_link(tipo=v)), r)
                           for v, r in (("", "todos"), ("evidencia", "evidencia"),
                                        ("autenticacao", "login"),
                                        ("administracao", "administracao")))
    try:
        nomes = registro.usuarios(501)
        if len(nomes) > 500:
            # [F-782] A refused login writes the name that was typed: those names must not push the
            # accounts out of the list.
            contas = [u["nome"] for u in controller.autenticacao.usuarios()]
            nomes = sorted(set(contas) | set(nomes[:500]))
            cadeia += "<p class='aviso-limite' style='color:#ffd166;font-size:12px'>%s</p>" % _esc(t(
                "O filtro de usuario mostra as contas e os 500 primeiros nomes do registro. Para outro nome, "
                "use a busca."))
    except Exception:
        nomes = []
    if usuario and usuario not in nomes:
        nomes = [usuario] + nomes
    opcoes_usuario = "<option value=''>todos</option>" + "".join(
        "<option value='%s'%s>%s</option>" % (_esc(n), " selected" if n == usuario else "", _esc(n))
        for n in nomes)
    opcoes_resultado = "".join(
        "<option value='%s'%s>%s</option>" % (v, " selected" if v == resultado else "", r)
        for v, r in (("", "todos"), ("ok", "ok"), ("erro", "erro")))
    # [UX-042] Record filters: type in buttons, and user, result,
    # period (UTC) and search in a form; checking the chain sits on the right.
    filtros = ("<div>%s</div><form method='get' action='/admin/acessos' "
               "style='display:flex;flex-wrap:wrap;gap:8px 12px;align-items:flex-end;margin-top:8px'>"
               "<input type='hidden' name='tipo' value='%s'>"
               "<label>Usuario<select name='usuario' class='si-campo'>%s</select></label>"
               "<label>Resultado<select name='resultado' class='si-campo'>%s</select></label>"
               "<label>Desde (UTC)<input type='date' name='desde' class='si-campo' value='%s'></label>"
               "<label>Ate (UTC)<input type='date' name='ate' class='si-campo' value='%s'></label>"
               "<label>Busca (acao, detalhe, origem)<input type='search' name='q' class='si-campo' "
               "value='%s' maxlength='200'></label><button class='btn'>Filtrar</button>"
               "<a class='btn' href='/admin/acessos'>Limpar</a></form>"
               % (botoes_tipo, _esc(tipo), opcoes_usuario, opcoes_resultado,
                  _esc(desde_txt if desde is not None else ""),
                  _esc(ate_txt if ate is not None else ""), _esc(busca)))
    corpo = ("%s<div class='si-filtros' style='justify-content:space-between;align-items:flex-start'>"
             "<div>%s</div><a class='btn btn-primario' href='/admin/acessos?conferir=1'>"
             "Conferir a cadeia inteira</a></div>"
             "<table class='si-tabela si-ordenavel'><thead><tr><th class='num'>#</th><th>Quando</th>"
             "<th>Tipo</th><th>Usuario</th><th>Perfil</th><th>Origem</th><th>Acao</th>"
             "<th>Resultado</th><th>Detalhe</th></tr></thead><tbody>%s</tbody></table>%s"
             % (cadeia, filtros, corpo_linhas, mais))
    _html(h, 200, h._pagina("Registro de acessos", corpo, voltar="/conta"))


def tela_certificados(h, controller, principal, aviso=""):
    """GET /admin/certificados: registration tokens and issued certificates."""
    cert = getattr(controller, "certificados", None)
    if cert is None:
        corpo = ("<p>A identidade por certificado esta desligada: os agentes usam o token "
                 "compartilhado (server.agent_auth_mode = token). Para ligar, defina "
                 "server.agent_port e server.agent_auth_mode (hibrido ou mtls).</p>")
        _html(h, 200, h._pagina("Certificados dos agentes", corpo, voltar="/conta"))
        return
    linhas = "".join(
        "<tr class='item'><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td>%s</td>"
        "<td>%s</td></tr>"
        % (_esc(c["agent_uuid"]), texto_cortado(c["serial"], 16), _rot(c["situacao"]),
           _esc(_hora(c["ate"])),
           _form("revogar", [("serial", c["serial"])], "revogar", "#ff4d4d",
                 destino="/admin/certificados") if c["situacao"] != "revogado" else
           _esc(c.get("motivo") or ""))
        for c in cert.do_agente())
    todos = cert.tokens()
    tokens = "".join(
        "<tr class='item'><td>%s</td><td><code>%s</code></td><td>%d de %d</td><td>%s</td>"
        "<td>%s</td></tr>"
        % (_esc(t["rotulo"]), _esc_ou(t["so_uuid"], "qualquer"), int(t["usos"]),
           int(t["usos_max"]), _esc(_hora(t["vence"])),
           "revogado" if t["revogado"] else _form("revogar_token", [("id", t["id"])], "revogar",
                                                  "#ff4d4d", destino="/admin/certificados"))
        for t in todos[:50])
    campo = ("style='margin:0 8px 0 4px;padding:4px;background:#111;color:#eee;"
             "border:1px solid #444;border-radius:4px'")
    corpo = ("%s<p>Modo: <b>%s</b>, porta dos agentes %s.</p>"
             "<h3>Certificados emitidos</h3><table><tr><th>Agente</th><th>Serie</th>"
             "<th>Situacao</th><th>Vence</th><th>Acao</th></tr>%s</table>"
             "<p style='color:#949494;font-size:12px'>Revogar um certificado revoga todos os do "
             "mesmo agente ainda dentro da validade.</p>"
             "<h3>Token de registro</h3><form method='post' action='/admin/certificados'>"
             "<input type='hidden' name='acao' value='token'>"
             "<label>Rotulo<input name='rotulo' %s></label>"
             "<label>So para o agente (uuid, opcional)<input name='so_uuid' %s></label>"
             "<label>Usos<input name='usos' value='1' size='3' %s></label>"
             "<label>Validade (min)<input name='validade' value='60' size='4' %s></label>%s"
             "</form><p style='color:#949494;font-size:12px'>Token sem agente serve so para "
             "registrar agente novo. Para reinstalar um agente que ja tem certificado ativo, "
             "informe o uuid dele.</p>"
             "<table><tr><th>Rotulo</th><th>Agente</th><th>Usos</th><th>Vence</th><th>Acao</th>"
             "</tr>"
             "%s</table>%s"
             % (("<p style='color:#ffd166'>%s</p>" % aviso) if aviso else "",
                _esc(controller.modo_dos_agentes), _esc(controller.porta_dos_agentes), linhas,
                campo, campo, campo, campo, _botao("Gerar"), tokens, aviso_de_corte(50, len(todos))))
    _html(h, 200, h._pagina("Certificados dos agentes", corpo, voltar="/conta"))


def _inteiro_do_campo(campos, nome, padrao):
    """Number of a form field, the default when empty; ValueError when it is not a number."""
    numero = inteiro_do_texto(campos.get(nome)) if campos.get(nome) else padrao
    if numero is None:
        raise ValueError(t("Numero invalido no campo %s.") % nome)
    return numero


def acao_de_certificados(h, controller, principal):
    """POST /admin/certificados."""
    cert = getattr(controller, "certificados", None)
    campos = ler_formulario(h) or {}
    aviso = ""
    try:
        if cert is None:
            raise ValueError("Identidade por certificado desligada.")
        if campos.get("acao") == "token":
            bruto = cert.criar_token(principal["nome"], campos.get("rotulo") or "",
                                     (campos.get("so_uuid") or "").strip(),
                                     _inteiro_do_campo(campos, "usos", 1),
                                     _inteiro_do_campo(campos, "validade", 60))
            controller.acessos.registrar(principal["nome"], _endereco(h), "", "token de registro "
                                         "criado", None, None, tipo="administracao",
                                         resultado="ok", detalhe=campos.get("rotulo") or "",
                                         perfil=principal["perfil"])
            aviso = "Token (aparece so agora): <code>%s</code>" % _esc(bruto)
        elif campos.get("acao") == "revogar_token":
            ok = cert.revogar_token(inteiro_do_texto(campos.get("id")) or 0)
            controller.acessos.registrar(principal["nome"], _endereco(h), "", "token de registro "
                                         "revogado", None, None, tipo="administracao",
                                         resultado="ok" if ok else "sem efeito",
                                         detalhe=str(campos.get("id")), perfil=principal["perfil"])
            aviso = "Token revogado." if ok else "Nada a revogar."
        elif campos.get("acao") == "revogar":
            quantos = cert.revogar(campos.get("serial") or "", principal["nome"])
            controller.acessos.registrar(principal["nome"], _endereco(h), "", "certificado "
                                         "revogado", None, None, tipo="administracao",
                                         resultado="ok" if quantos else "sem efeito",
                                         detalhe="%s (%d)" % ((campos.get("serial") or "")[:40], quantos),
                                         perfil=principal["perfil"])
            aviso = "Certificados do agente revogados: %d." % quantos if quantos else "Nada a revogar."
        else:
            raise ValueError("Acao desconhecida.")
    except Exception as exc:
        aviso = _rot(str(exc))
    h.path = "/admin/certificados"
    tela_certificados(h, controller, principal, aviso=aviso)
