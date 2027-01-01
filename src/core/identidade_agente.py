# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/identidade_agente.py
# DESCRIPTION: Signing identity of the agent: where the private key is kept
#              (file or TPM 2.0), how it signs and how it is changed.
#
#              security.agent_key_store: file (default) or tpm. With "file"
#              and no change made, nothing differs from the previous versions.
#              With "tpm" and no TPM, the agent refuses: it never goes back
#              to the file by itself.
#
#              A change of key is signed by the key that leaves. The statement
#              goes in the custody record of the first capture made with the
#              new key and along with each delivery, and the server decides
#              (src/core/chaves_agentes.py).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import io
import json
import logging
import os
import time

from src.core import crypto

LOG = logging.getLogger("Custody")

GUARDA_ARQUIVO = "file"
GUARDA_TPM = "tpm"
GUARDAS = (GUARDA_ARQUIVO, GUARDA_TPM)
EVENTO_TROCA = "changed"
ARQUIVO_DE_ESTADO = "agent_key.json"
TPM_PUBLICO, TPM_PRIVADO, TPM_PEM = "agent_tpm_key.pub", "agent_tpm_key.priv", "agent_tpm_key.pem"
SUFIXO_TROCADA = ".replaced-"
CAMPOS_DA_TROCA = ("agent_uuid", "from", "from_store", "to", "to_store", "at")


class ErroDeIdentidade(Exception):
    """The configured signing key cannot be used. The text says why."""


class Identidade(object):
    """Key in use: fingerprint, PEM, store, algorithm, event and signed change."""

    def __init__(self, guarda, pem, assinar, evento=None, troca=None):
        self.guarda = guarda
        self.pem = pem
        self.assinar = assinar
        self.evento = evento
        self.troca = troca
        self.impressao = crypto.impressao_da_publica(crypto.carregar_publica(pem))
        self.algoritmo = crypto.algoritmo_da_chave(crypto.carregar_publica(pem))


# ------------------------------------------------------------------------------
# SIGNED CHANGE (used by the agent and by the server)
# ------------------------------------------------------------------------------
def _bytes_da_troca(troca):
    linhas = ["sys-inspector agent key change"]
    linhas += [str(troca.get(campo) or "") for campo in CAMPOS_DA_TROCA]
    return "\n".join(linhas).encode("utf-8")


def assinar_troca(antiga, nova, agent_uuid):
    """Statement of the change, signed by the key that leaves."""
    troca = {"agent_uuid": agent_uuid, "from": antiga.impressao, "from_store": antiga.guarda,
             "to": nova.impressao, "to_store": nova.guarda,
             "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "previous_public_key": antiga.pem}
    troca["signature"] = base64.b64encode(antiga.assinar(_bytes_da_troca(troca))).decode("ascii")
    return troca


def troca_confere(troca, agent_uuid, de, para):
    """
    True when the statement says "de" gave its place to "para" for this agent
    and the signature is of the key whose fingerprint is "de".
    """
    if not isinstance(troca, dict) or not de or not para:
        return False
    if (troca.get("from") != de or troca.get("to") != para
            or troca.get("agent_uuid") != str(agent_uuid)):
        return False
    try:
        publica = crypto.carregar_publica(troca.get("previous_public_key"))
        if crypto.impressao_da_publica(publica) != de:
            return False
        return crypto.verify_bytes(_bytes_da_troca(troca),
                                   base64.b64decode(troca.get("signature") or ""), publica)
    except Exception:
        return False


def troca_do_registro(registro, de):
    """True when the custody record carries the change, signed by "de", to its own key."""
    registro = registro or {}
    return troca_confere(registro.get("agent_key_change"), registro.get("agent_uuid"), de,
                         registro.get("agent_key_fingerprint"))


# ------------------------------------------------------------------------------
# AGENT
# ------------------------------------------------------------------------------
def guarda_pedida(config):
    """Value of security.agent_key_store. An unknown value is refused, not guessed."""
    valor = ((config or {}).get("security") or {}).get("agent_key_store")
    if valor in (None, ""):
        return GUARDA_ARQUIVO
    if valor not in GUARDAS:
        raise ErroDeIdentidade("security.agent_key_store must be file or tpm, found %r" % (valor,))
    return valor


def _pasta(db, config):
    from src.core.custody import caminhos_da_identidade
    pasta = (getattr(db, "estado_dir", None)
             or os.path.dirname(getattr(db, "db_path", "") or ""))
    return pasta or os.path.dirname(caminhos_da_identidade(db, config)[0]) or "."


def _estado(pasta):
    """State of the identity, or None when the key was never in the TPM nor changed."""
    caminho = os.path.join(pasta, ARQUIVO_DE_ESTADO)
    if not os.path.exists(caminho):
        return None
    try:
        with io.open(caminho, encoding="utf-8") as arq:
            dados = json.load(arq)
        if dados["store"] not in GUARDAS:
            raise ValueError("store %r" % (dados["store"],))
        return dados
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # Guessing here would create another key over the one in use.
        raise ErroDeIdentidade("cannot read %s: %s" % (caminho, exc))


def _gravar_estado(pasta, dados):
    caminho = os.path.join(pasta, ARQUIVO_DE_ESTADO)
    provisorio = caminho + ".tmp"
    crypto.grava_privado(provisorio, json.dumps(dados, sort_keys=True, indent=1).encode("utf-8"))
    os.replace(provisorio, caminho)


def _ler(caminho, modo="rb"):
    with io.open(caminho, modo) as arq:
        return arq.read()


def _abrir_arquivo(db, config, herdar):
    from src.core.custody import caminhos_da_identidade
    privada, publica, legado = caminhos_da_identidade(db, config)
    evento = crypto.ensure_agent_identity(privada, publica, legacy_paths=legado if herdar else None)
    chave = crypto.load_private_key(privada)
    return Identidade(GUARDA_ARQUIVO, _ler(publica).decode("ascii"),
                      lambda dados: crypto.sign_bytes(dados, chave), evento)


def _ha_arquivo(db, config, herdar):
    """True when there is a file key in place (or in the old folder, to inherit)."""
    from src.core.custody import caminhos_da_identidade
    privada, publica, legado = caminhos_da_identidade(db, config)
    pares = [(privada, publica)] + ([legado] if herdar and legado else [])
    return any(os.path.exists(a) and os.path.exists(b) for a, b in pares)


def _do_tpm(blob_pub, blob_priv, pem, evento=None):
    from src.core import chave_tpm
    return Identidade(GUARDA_TPM, pem,
                      lambda dados: chave_tpm.assinar(dados, blob_pub, blob_priv, pem), evento)


def _abrir_tpm(pasta):
    try:
        return _do_tpm(_ler(os.path.join(pasta, TPM_PUBLICO)),
                       _ler(os.path.join(pasta, TPM_PRIVADO)),
                       _ler(os.path.join(pasta, TPM_PEM)).decode("ascii"),
                       crypto.IDENTITY_EXISTING)
    except (OSError, ValueError) as exc:
        raise ErroDeIdentidade("signing key of the TPM not readable: %s" % exc)


def _criar_tpm(pasta, antes_de_gravar=None):
    from src.core import chave_tpm
    try:
        publico, privado, pem = chave_tpm.criar()
    except chave_tpm.ErroDoTPM as exc:
        raise ErroDeIdentidade("security.agent_key_store is tpm and the key cannot be created: "
                               "%s" % exc)
    if antes_de_gravar:
        antes_de_gravar()
    if not os.path.isdir(pasta):
        os.makedirs(pasta)
    crypto.grava_privado(os.path.join(pasta, TPM_PUBLICO), publico)
    crypto.grava_privado(os.path.join(pasta, TPM_PRIVADO), privado)
    crypto.grava_privado(os.path.join(pasta, TPM_PEM), pem.encode("ascii"))
    return _do_tpm(publico, privado, pem, crypto.IDENTITY_CREATED)


def _aposentar(db, config, pasta, guarda, impressao):
    """
    Renames the files of the key that left. Nothing is deleted: the operator
    removes them. A key that left never comes back into use.
    """
    from src.core.custody import MARCA_DE_CHAVE_NOVA, caminhos_da_identidade
    if guarda == GUARDA_TPM:
        nomes = [os.path.join(pasta, n) for n in (TPM_PUBLICO, TPM_PRIVADO, TPM_PEM)]
    else:
        nomes = list(caminhos_da_identidade(db, config)[:2])
        marca = nomes[0] + MARCA_DE_CHAVE_NOVA
        if os.path.exists(marca):
            os.remove(marca)
    for nome in nomes:
        if os.path.exists(nome):
            os.replace(nome, nome + SUFIXO_TROCADA + impressao.split(":")[-1][:12])


def _trocar(db, config, pasta, antiga, destino):
    """Creates the key of the new store, with the change signed by the old one."""
    uuid = getattr(db, "agent_id", "local")
    if antiga is not None:
        # Before anything is created: a key that cannot sign cannot authorize its change.
        try:
            antiga.assinar(b"sys-inspector")
        except Exception as exc:
            raise ErroDeIdentidade(
                "the present signing key cannot authorize the change (%s); create another with "
                "sys-inspector --new-agent-key, and approve it on the server" % exc)
    if destino == GUARDA_TPM:
        # The present key only leaves after the TPM has created the other one.
        nova = _criar_tpm(pasta, (lambda: _aposentar(db, config, pasta, GUARDA_TPM,
                                                     antiga.impressao))
                          if antiga is not None and antiga.guarda == GUARDA_TPM else None)
    else:
        if antiga is not None and antiga.guarda == GUARDA_ARQUIVO:
            _aposentar(db, config, pasta, GUARDA_ARQUIVO, antiga.impressao)
        nova = _abrir_arquivo(db, config, herdar=False)
    troca = assinar_troca(antiga, nova, uuid) if antiga is not None else None
    _gravar_estado(pasta, {"store": destino, "fingerprint": nova.impressao, "change": troca,
                           "announce": EVENTO_TROCA if troca else crypto.IDENTITY_CREATED})
    if antiga is not None and antiga.guarda != destino:
        _aposentar(db, config, pasta, antiga.guarda, antiga.impressao)
    LOG.warning("Agent signing key %s, kept in: %s%s", nova.impressao, destino,
                ", authorized by the previous key %s" % antiga.impressao if troca else "")
    return nova


def abrir(db, config, consumir=False):
    """
    Signing identity of this agent, creating or changing the key when the
    configuration asks for it. Raises ErroDeIdentidade when it cannot.

    PARAMETER consumir: the caller writes the event in a custody record, so the
        next captures do not repeat it.
    """
    pedida = guarda_pedida(config)
    pasta = _pasta(db, config)
    estado = _estado(pasta)
    atual = estado["store"] if estado else GUARDA_ARQUIVO
    herdar = estado is None
    if pedida != atual:
        if atual == GUARDA_TPM:
            antiga = _abrir_tpm(pasta)
        else:
            antiga = _abrir_arquivo(db, config, herdar) if _ha_arquivo(db, config, herdar) else None
        identidade = _trocar(db, config, pasta, antiga, pedida)
        estado = _estado(pasta)
    elif atual == GUARDA_TPM:
        identidade = _abrir_tpm(pasta)
    else:
        identidade = _abrir_arquivo(db, config, herdar)
        if estado and identidade.evento == crypto.IDENTITY_CREATED:
            # The file of the key was lost: a new identity, with nothing to authorize it.
            _gravar_estado(pasta, {"store": GUARDA_ARQUIVO, "fingerprint": identidade.impressao,
                                   "change": None, "announce": None if consumir
                                   else crypto.IDENTITY_CREATED})
            return identidade
    if estado:
        if estado.get("fingerprint") != identidade.impressao:
            raise ErroDeIdentidade("the signing key on disk is not the one recorded in %s"
                                   % os.path.join(pasta, ARQUIVO_DE_ESTADO))
        identidade.troca = estado.get("change")
        identidade.evento = estado.get("announce") or crypto.IDENTITY_EXISTING
        if consumir and estado.get("announce"):
            _gravar_estado(pasta, dict(estado, announce=None))
    return identidade


def em_uso_fora_do_padrao(db, config):
    """True when the key is not simply the file one, never changed."""
    return guarda_pedida(config) != GUARDA_ARQUIVO or _estado(_pasta(db, config)) is not None


def nova_chave(db, config):
    """
    --new-agent-key: another key in the configured store. Signed by the
    present one when it still signs; otherwise the server waits for approval.
    """
    destino = guarda_pedida(config)
    if destino == GUARDA_TPM:
        from src.core import chave_tpm
        faltas = chave_tpm.falta_para_usar()
        if faltas:
            raise ErroDeIdentidade("; ".join(faltas))
    pasta = _pasta(db, config)
    antiga = None
    try:
        estado = _estado(pasta)
        antiga = abrir(db, dict(config, security=dict(
            config.get("security") or {},
            agent_key_store=estado["store"] if estado else GUARDA_ARQUIVO)))
        antiga.assinar(b"sys-inspector")
    except Exception as exc:
        LOG.warning("The present signing key does not sign (%s): the new key will need the "
                    "approval of the administrator on the server", exc)
        for guarda in GUARDAS:
            _aposentar(db, config, pasta, guarda, time.strftime("%y%m%d%H%M%S"))
        antiga = None
    nova = _trocar(db, config, pasta, antiga, destino)
    nova.troca = _estado(pasta).get("change")
    return nova


def para_a_entrega(db, config):
    """(public PEM, change) sent with each delivery. ("", None) when unreadable."""
    try:
        from src.core.custody import caminhos_da_identidade
        estado = _estado(_pasta(db, config)) or {}
        if estado.get("store") == GUARDA_TPM:
            caminho = os.path.join(_pasta(db, config), TPM_PEM)
        else:
            caminho = caminhos_da_identidade(db, config)[1]
        return _ler(caminho)[:16 * 1024].decode("ascii"), estado.get("change")
    except Exception as exc:
        LOG.debug("[OUTBOX] Agent public key unavailable: %s", exc)
        return "", None
