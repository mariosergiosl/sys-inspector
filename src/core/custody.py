# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/custody.py
# DESCRIPTION: Chain of custody for captures: what makes the evidence hold up,
#              beyond keeping it secret.
#
# WHY:         Encryption protects confidentiality. It does not, by itself,
#              prove that evidence was not altered, that it came from a given
#              collector, or that a capture was not quietly removed from a
#              series. Those are integrity, authenticity and completeness, and
#              they are what a challenge in court actually targets.
#
# HOW:         Each capture gets a canonical SHA-256 digest, a signature made
#              with the agent's own key, and a reference to the digest of the
#              previous capture. Linking each record to the one before turns the
#              series into a chain: removing or reordering a capture breaks it
#              and the break is detectable.
#
# LIMIT:       The timestamp here is the host clock, which an intruder with root
#              can change. A trusted timestamp (RFC 3161) from an external
#              authority requires network access to a TSA and is offered as an
#              optional step, not assumed.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import json
import time

# The collector version enters the chain of custody; it comes from the SINGLE SOURCE so the
# forensic stamp does not diverge from the rest of the product (D-018).
from src.version import __version__
import base64
import collections
import hashlib
import logging
import platform
import threading

LOG = logging.getLogger("Custody")

# Digest of a chain that has no predecessor yet (first capture).
GENESIS = "0" * 64


def canonical_bytes(payload):
    """
    Serializes the content in a canonical and reproducible way.

    Two runs over the same data must produce exactly the same
    bytes, otherwise the digest changes without the evidence having changed. Sorted
    keys, no superfluous spaces and no escaping of non-ASCII characters.

    The content first goes through a JSON normalization, the same path the
    evidence goes through when encrypted and recovered. Without it the digest computed
    at collection would not match the one computed after decrypting: in memory the
    process keys are integers and, sorted, give 1, 2, 10; after JSON
    they become text and give "1", "10", "2". Same evidence, different bytes.
    """
    normalized = json.loads(json.dumps(payload, default=str))
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def compute_digest(payload):
    """SHA-256 of the canonical content, in hexadecimal."""
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def _boot_id():
    """
    Identifier of the current boot. Ties the capture to a specific session of the
    system: if the host rebooted, captures before and after are distinguishable
    even with a tampered clock.
    """
    try:
        with open("/proc/sys/kernel/random/boot_id", "r", errors="replace") as handle:
            return handle.read().strip()
    except Exception:
        return ""


def _machine_id():
    """Stable host identity, independent of hostname (which changes)."""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r", errors="replace") as handle:
                value = handle.read().strip()
                if value:
                    return value
        except Exception:
            continue
    return ""


def build_record(payload, agent_uuid, collector_version, previous_digest=None,
                 case_id="", operator="", signer=None,
                 key_fingerprint=None, key_event=None, key_store=None,
                 key_change=None, signature_algorithm="rsa-pss-sha256"):
    """
    Builds the custody record of a capture.

    PARAMETER payload: the captured content (dict), before encrypting.
    PARAMETER agent_uuid: identity of the agent that collected.
    PARAMETER collector_version: collector version, to reproduce the analysis.
    PARAMETER previous_digest: digest of the previous capture of this agent; None on the
        first, which uses GENESIS.
    PARAMETER case_id: case/procedure number, when given.
    PARAMETER operator: who conducted the collection.
    PARAMETER signer: function that receives bytes and returns a signature in bytes;
        None produces a record without a signature (still with digest and chain).
    PARAMETER key_fingerprint: [C-158] fingerprint of the signing key.
    PARAMETER key_event: [C-158] how this key got here in this run:
        "existing", "migrated" or "created". "created" is the only one that means
        discontinuity of identity, and that is why it must be written.
        "changed": the previous key authorized this one (key_change).
    PARAMETER key_store: where the private key is kept, "file" or "tpm".
    PARAMETER key_change: statement of the change, signed by the key that left.
    PARAMETER signature_algorithm: algorithm used by the signer.
    """
    digest = compute_digest(payload)
    prev = previous_digest or GENESIS

    agora = time.time()
    record = {
        "digest": digest,
        "previous_digest": prev,
        "algorithm": "sha256",
        "agent_uuid": agent_uuid,
        "collector_version": collector_version,
        # A single instant for both fields: two clock reads could
        # fall on different seconds (AUD-024B).
        "captured_at": agora,
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                         time.gmtime(agora)),
        "boot_id": _boot_id(),
        "machine_id": _machine_id(),
        "hostname": platform.node(),
        "case_id": case_id or "",
        "operator": operator or "",
        # [C-158] Who signed, and why this is the key.
        #
        # The fingerprint goes in EVERY capture, and not only when it changes: that way the
        # change shows in the piece itself, instead of showing only to whoever
        # compares signatures of different captures, which is the work the
        # opposing party does and we do not.
        #
        # The event explains the discontinuity when it exists. A new key
        # being born is a legitimate fact (new agent, first run); what
        # cannot happen is for it to be born SILENTLY, because then the same agent shows up signing
        # with two keys with nothing saying why.
        "agent_key_fingerprint": key_fingerprint or None,
        "agent_key_event": key_event or None,
        # Stated by the agent: the server has no proof of where the key is.
        "agent_key_store": key_store or None,
        "timestamp_authority": None,  # reserved for the RFC 3161 stamp
    }

    if key_change:
        record["agent_key_change"] = key_change

    # The signature covers the whole record, not only the content digest:
    # that way the custody metadata (who, when, which chain) are also
    # protected against change.
    if signer:
        try:
            signature = signer(canonical_bytes(record))
            record["signature"] = base64.b64encode(signature).decode("ascii")
            record["signature_algorithm"] = signature_algorithm
        except Exception as exc:
            LOG.error("Failed to sign custody record: %s", exc)
            record["signature"] = None
    else:
        record["signature"] = None

    return record


# Suffix of the file init-agent leaves next to a key it has just created.
MARCA_DE_CHAVE_NOVA = ".nova"


def caminhos_da_identidade(db, config):
    """
    (private, public, legacy) of the agent signing identity.

    Used by build_for_capture and by the capture sending (outbox), which sends the
    public key to the server: both read the same pair, by a single rule.
    """
    config = config or {}
    sec = config.get("security", {}) or {}

    # [C-158] The agent identity is STATE, and lives where state lives: next to
    # the database, together with `.agent_id`. Before, it was derived from the folder
    # of the analyst key, which is CONFIGURATION, and configuration gets recreated: on a
    # deployment folder change the key disappeared and a new one was born
    # silently, while the UUID, which lives next to the database, survived.
    #
    # That asymmetry was the defect. The identity number lasted longer than the
    # identity, and whoever checked the chain saw the same agent signing
    # with two different keys, with no explanation.
    #
    # A path declared in the configuration still rules: whoever chose where
    # the key lives chose it for some reason, and it is not up to an update to change
    # that on its own.
    # [C-158] Where the CONFIGURATION folder comes from, which is where the agent key
    # lived before and from where it must be inherited.
    #
    # Deriving this from `private_key_path` alone was a hole, found while preparing
    # the lab on 2026-09-18: that is the ANALYST key, and a correctly
    # hardened agent does NOT have it. On those hosts the path became ".",
    # relative to the process working folder, inheritance found
    # nothing and the agent generated a new key. That is, the defect this item exists
    # to avoid would survive inside the fix itself, and precisely on the
    # best configured agents.
    #
    # The order below goes from the most specific to the most generic, and ends at the
    # PUBLIC key, which every agent has by definition: without it it cannot
    # encrypt what it collects.
    base_conf = "."
    for chave in ("agent_private_key_path", "private_key_path",
                  "public_key_path"):
        caminho = os.path.dirname(sec.get(chave, "") or "")
        if caminho:
            base_conf = caminho
            break

    # estado_dir: with PostgreSQL db_path is an address, not a file.
    base_estado = (getattr(db, "estado_dir", None)
                   or os.path.dirname(getattr(db, "db_path", "") or "")
                   or base_conf)

    # The PAIR always lives together.
    #
    # Before, each half was resolved on its own: declaring only the private one
    # left the public one in the database folder, the pair was split between two
    # places, the code concluded it was incomplete and GENERATED A NEW KEY
    # ON TOP of the one the operator had declared. It is the same defect as the key that
    # vanishes on deploy, arriving by another path, and it destroys the identity that
    # someone chose to preserve. Found by a test on 2026-09-18.
    #
    # Declaring one half fixes the folder of both.
    agent_priv = sec.get("agent_private_key_path")
    agent_pub = sec.get("agent_public_key_path")
    if agent_priv and not agent_pub:
        agent_pub = os.path.join(os.path.dirname(agent_priv),
                                 "agent_public_key.pem")
    elif agent_pub and not agent_priv:
        agent_priv = os.path.join(os.path.dirname(agent_pub),
                                  "agent_private_key.pem")
    elif not agent_priv and not agent_pub:
        agent_priv = os.path.join(base_estado, "agent_private_key.pem")
        agent_pub = os.path.join(base_estado, "agent_public_key.pem")

    # Where to inherit from, when the destination does not exist yet: the old location, inside
    # the configuration folder. Inheriting is what keeps the fix ITSELF from
    # producing the key change it exists to avoid.
    legado = (os.path.join(base_conf, "agent_private_key.pem"),
              os.path.join(base_conf, "agent_public_key.pem"))
    return agent_priv, agent_pub, legado


def build_for_capture(db, config, payload, collector_version=None):
    """
    Builds the custody record of a capture, resolving the agent identity
    and the previous link from the database and the configuration.

    Shared by every mode that collects (snapshot and daemon), so that
    a capture taken by an agent in use has exactly the same chain of
    custody as a one-off collection: losing custody precisely on the automatic
    captures would be the worst case.

    Never raises: failing here cannot cost the capture, so the collection goes on
    without a signature and the problem is recorded.
    """
    # Without an explicit version, stamps the product version (single source).
    if collector_version is None:
        collector_version = __version__

    # Imported here to keep this module usable without the crypto backend.
    from src.core.crypto import IDENTITY_CREATED
    from src.core import identidade_agente

    agent_priv = caminhos_da_identidade(db, config)[0]

    signer = None
    key_event = None
    key_fp = None
    da_chave = {}
    try:
        identidade = identidade_agente.abrir(db, config, consumir=True)
        key_event = identidade.evento
        key_fp = identidade.impressao
        # [F-488] Key created by init-agent: the first capture states it, or a
        # reinstallation would show as a key change with no explanation.
        marca = agent_priv + MARCA_DE_CHAVE_NOVA
        if os.path.exists(marca):
            key_event = IDENTITY_CREATED
            os.remove(marca)
        if key_event == IDENTITY_CREATED:
            # High by choice: a new identity breaks the continuity of the
            # signatures of this agent. Legitimate on the first run, and a sign
            # that something was lost on any other.
            LOG.warning("New agent identity created (%s). Signatures before "
                        "this point were made with a different key; the "
                        "custody record states the change.", key_fp)
        da_chave = {"key_store": identidade.guarda,
                    "signature_algorithm": identidade.algoritmo}
        if key_event == identidade_agente.EVENTO_TROCA:
            da_chave["key_change"] = identidade.troca
        signer = identidade.assinar
    except Exception as exc:
        LOG.error("Agent identity unavailable, capture will be unsigned: %s", exc)

    agent_uuid = getattr(db, "agent_id", "local")
    try:
        previous = db.get_last_digest(agent_uuid)
    except Exception:
        previous = None

    forensic = config.get("forensics", {}) or {}
    return build_record(
        payload,
        agent_uuid=agent_uuid,
        collector_version=collector_version,
        previous_digest=previous,
        case_id=forensic.get("case_id", ""),
        operator=forensic.get("operator", ""),
        signer=signer,
        key_fingerprint=key_fp,
        key_event=key_event,
        **da_chave
    )


def verify_payload(payload, record):
    """
    Checks whether the content still matches the recorded digest.
    Returns True if intact, False if it was changed.
    """
    if not record or "digest" not in record:
        return False
    return compute_digest(payload) == record["digest"]


def verify_signature(record, verifier):
    """
    Checks the record signature.

    PARAMETER verifier: function (bytes, bytes) -> bool, receiving the signed
        content and the signature.
    Returns None when there is no signature to verify.
    """
    if not record or not record.get("signature"):
        return None
    unsigned = {k: v for k, v in record.items()
                if k not in ("signature", "signature_algorithm")}
    try:
        signature = base64.b64decode(record["signature"])
    except Exception:
        return False
    return bool(verifier(canonical_bytes(unsigned), signature))


def verify_chain(records, inicio_externo=False):
    """
    Validates a series of records in chronological order.

    Each record must point to the digest of the previous one. If a capture is
    removed, reordered or replaced, the link breaks and the index of the
    break point is reported.

    inicio_externo=True (REV-039): the first record may point to a capture that
    is not in the series (the agent had a chain before this database existed).
    Only the links inside the series are checked.

    Returns (ok, problems), where problems describes each break found.
    """
    problems = []
    if not records:
        return True, problems

    for index, record in enumerate(records):
        # A record without a digest cannot be a link: two in a row without a digest
        # passed as an intact chain (None == None), found on 2026-11-20.
        if not record.get("digest"):
            problems.append("record %d has no digest" % index)
        if index == 0 and inicio_externo:
            continue
        expected = GENESIS if index == 0 else records[index - 1].get("digest")
        actual = record.get("previous_digest")
        if actual != expected:
            problems.append(
                "record %d does not link to the previous capture "
                "(expected previous_digest %s, found %s)"
                % (index, expected, actual))

    return (not problems), problems


# ------------------------------------------------------------------------------
# CHECK (C-171)
# ------------------------------------------------------------------------------
# Until 2026-11-20 the chain was generated and never checked: verify_payload,
# verify_signature and verify_chain existed, had tests and no caller in the
# product (reference: the check test of HexisForensics, created when it was
# found that that tool "sealed and never checked").
#
# The server checks what it has a way to check. The signature does not go in: it is
# made with the AGENT private key, and the matching public key never
# reaches the server; only the fingerprint travels. Saying "signature checked"
# without the key would assert what was not measured, so the result says so.
ASSINATURA_NAO_CONFERIDA = ("nao conferida: o servidor nao tem a chave publica "
                            "do agente, so a impressao digital")

# [F-484] Content state of a capture the agent declared as lost.
CONTEUDO_PERDIDO = "perdida no agente antes da entrega"
CHAVE_TROCADA = "trocada, com a troca assinada pela chave anterior"

# States of the signature checked on the server (since 2026-12-08, with the public
# key of each agent kept in agent_signing_keys).
SIG_VERIFICADA = "verified"
SIG_INVALIDA = "invalid"
SIG_CHAVE_DIVERGENTE = "key_mismatch"
SIG_SEM_CHAVE = "unregistered"
SIG_SEM_ASSINATURA = "unsigned"

TEXTO_DA_ASSINATURA = {
    SIG_VERIFICADA: "conferida com a chave publica cadastrada do agente",
    SIG_INVALIDA: "invalida: o registro nao corresponde a assinatura",
    SIG_CHAVE_DIVERGENTE: "chave divergente da cadastrada para o agente",
    SIG_SEM_CHAVE: "nao conferida: agente sem chave publica cadastrada",
    SIG_SEM_ASSINATURA: "captura sem assinatura do agente",
}


def _chave_anterior(registro, chave_cadastrada, conferencia, encadeada, recebida=None):
    """
    Key that was replaced and signed this record while it was the enrolled one,
    or None. A replaced key does not vouch for anything new:
    at arrival only a record the stored series already points to is accepted
    (a loss declared late); later, only what was verified at arrival, what arrived
    before that key left (it was waiting for the approval) or, with no check stored,
    what the server received before the change (recebida, F-692).
    """
    anterior = (chave_cadastrada.get("anteriores") or {}).get(
        registro.get("agent_key_fingerprint"))
    if not anterior:
        return None
    if encadeada is not None:
        return anterior if encadeada else None
    status = (conferencia or {}).get("signature_status")
    if status == SIG_VERIFICADA:
        return anterior
    # With a check stored, the instant is the one of the server, not of the agent.
    quando = (conferencia.get("conferido_em") if status == SIG_CHAVE_DIVERGENTE
              else recebida)
    try:
        antes = float(quando) <= float(anterior.get("substituida_em"))
    except (TypeError, ValueError):
        return None
    return anterior if antes else None


def conferir_assinatura(registro, chave_cadastrada, conferencia=None, encadeada=None, recebida=None):
    """
    Checks the signature of the record with the enrolled public key of the
    agent, by the algorithm of that key, which must be the one recorded.

    The signature covers the record as the agent wrote it: the fields the
    server adds later (timestamp_authority, with the RFC 3161 stamp)
    go back to their original value before canonicalizing.

    PARAMETER registro: custody of the capture (dict).
    PARAMETER chave_cadastrada: {"pem", "impressao"} from ChavesDosAgentes, or None.
        With "anteriores", the replaced keys, by fingerprint.
    PARAMETER conferencia: check stored at arrival, for a live check.
    PARAMETER encadeada: only at arrival: whether a stored capture points to this one.
    Returns {"signature_status", "impressao_verificada", "impressao_do_registro"}.
    """
    from src.core.carimbo_tempo import registro_do_agente
    registro = registro or {}
    fp_registro = registro.get("agent_key_fingerprint")
    saida = {"impressao_do_registro": fp_registro, "impressao_verificada": None}
    if not registro.get("signature"):
        return dict(saida, signature_status=SIG_SEM_ASSINATURA)
    if not chave_cadastrada or not chave_cadastrada.get("pem"):
        return dict(saida, signature_status=SIG_SEM_CHAVE)
    if fp_registro and fp_registro != chave_cadastrada.get("impressao"):
        chave_cadastrada = _chave_anterior(registro, chave_cadastrada, conferencia, encadeada, recebida)
        if not chave_cadastrada:
            return dict(saida, signature_status=SIG_CHAVE_DIVERGENTE)
    try:
        from src.core.crypto import algoritmo_da_chave, carregar_publica, verify_bytes
        chave = carregar_publica(chave_cadastrada["pem"])
        # An old record does not name the algorithm: it is RSA.
        if (registro.get("signature_algorithm") or "rsa-pss-sha256") != algoritmo_da_chave(chave):
            return dict(saida, signature_status=SIG_INVALIDA)
        ok = verify_signature(registro_do_agente(registro),
                              lambda dados, assinatura: verify_bytes(dados, assinatura, chave))
    except Exception:
        ok = False
    if ok:
        return dict(saida, signature_status=SIG_VERIFICADA,
                    impressao_verificada=chave_cadastrada.get("impressao"))
    return dict(saida, signature_status=SIG_INVALIDA)


def conferir_na_ingestao(registro, conteudo, anterior, falha_decifragem=False,
                         assinatura=None, perda=None):
    """
    Checks a freshly stored capture against its own custody and the previous one.

    PARAMETER registro: custody of the capture (dict) or None.
    PARAMETER conteudo: decrypted capture (dict) or None, when there is no key.
    PARAMETER anterior: custody of the previous capture of the SAME agent, or None.
    PARAMETER falha_decifragem: True when the server HAS the key and even
              so could not decrypt (corrupted or tampered package).
    PARAMETER assinatura: result of conferir_assinatura, or None when the
              server did not check (old text, ASSINATURA_NAO_CONFERIDA).
    PARAMETER perda: [F-484] {"reason", "lost_at"} when the agent declared the
              capture lost before delivery: there is no content to check.
    Returns a dict with conteudo, elo, chave, assinatura and the list of problems.
    """
    from src.core.identidade_agente import troca_do_registro
    problemas = []
    if not registro or not registro.get("digest"):
        return {"conteudo": "sem custodia", "elo": "sem custodia",
                "chave": "sem custodia", "assinatura": ASSINATURA_NAO_CONFERIDA,
                "problemas": ["captura sem registro de custodia"],
                "conferido_em": time.time()}

    # Decryption that fails with the key present is not "no key": until
    # 2026-11-20 both cases gave the same None and the corrupted package passed
    # as "not checked", with no problem recorded.
    if perda:
        estado_conteudo = CONTEUDO_PERDIDO
    elif conteudo is None and falha_decifragem:
        estado_conteudo = "falha ao decifrar"
        problemas.append("o servidor tem a chave e nao conseguiu decifrar a "
                         "captura (pacote corrompido ou adulterado, ou chave publica "
                         "do agente diferente da do servidor)")
    elif conteudo is None:
        estado_conteudo = "nao conferido (sem a chave do analista)"
    elif verify_payload(conteudo, registro):
        estado_conteudo = "ok"
    else:
        estado_conteudo = "divergente"
        problemas.append("o conteudo nao corresponde ao digest registrado")

    # GENESIS is only valid as the first capture when the server keeps
    # no previous one of the agent. With a previous one stored, it is the chain restarted
    # in the middle of the series (agent local database deleted or swapped), which the
    # series check flags as a break; ingestion let it pass as valid.
    tem_anterior = bool(anterior and anterior.get("digest"))
    if registro.get("previous_digest") == GENESIS and not tem_anterior:
        estado_elo = "primeira captura"
    elif registro.get("previous_digest") == GENESIS:
        estado_elo = "cadeia reiniciada"
        problemas.append("a captura declara inicio de cadeia, mas o servidor "
                         "ja guarda capturas anteriores deste agente")
    elif not anterior or not anterior.get("digest"):
        estado_elo = "anterior nao guardada aqui"
        problemas.append(SEM_ANTERIOR)
    elif registro.get("previous_digest") == anterior.get("digest"):
        estado_elo = "ok"
    else:
        estado_elo = "quebrado"
        problemas.append(ELO_QUEBRADO)

    fp = registro.get("agent_key_fingerprint")
    fp_ant = (anterior or {}).get("agent_key_fingerprint")
    if not fp:
        estado_chave = "sem impressao digital"
    elif not fp_ant or fp == fp_ant:
        estado_chave = "ok"
    elif registro.get("agent_key_event") == "created":
        estado_chave = "chave nova declarada"
    elif troca_do_registro(registro, fp_ant):
        estado_chave = CHAVE_TROCADA
    else:
        estado_chave = "trocada sem declaracao"
        problemas.append("a chave do agente mudou sem evento de criacao")

    saida = {"conteudo": estado_conteudo, "elo": estado_elo,
             "chave": estado_chave, "assinatura": ASSINATURA_NAO_CONFERIDA,
             "problemas": problemas, "conferido_em": time.time()}
    if assinatura:
        status = assinatura.get("signature_status")
        saida.update(assinatura)
        saida["assinatura"] = TEXTO_DA_ASSINATURA.get(status, status)
        if status == SIG_INVALIDA:
            problemas.append("a assinatura do agente nao confere com o registro")
        elif status == SIG_CHAVE_DIVERGENTE:
            problemas.append("a captura foi assinada com chave diferente da cadastrada "
                             "para o agente; a troca depende de aprovacao do administrador")
    return saida


# Text of the two link problems that a capture stored late solves.
SEM_ANTERIOR = "a captura anterior deste agente nao esta no servidor"
ELO_QUEBRADO = ("o elo nao aponta para a captura anterior guardada "
                "(captura perdida ou fora de ordem)")


def refazer_elo(check):
    """
    Check of a capture whose previous one was stored late by the server.

    The break was of the order of storage, not of the agent: the link becomes ok,
    the problem leaves the list, and elo_refeito_em says when. None when there was
    no link problem.
    """
    if (check or {}).get("elo") not in ("quebrado", "anterior nao guardada aqui"):
        return None
    problemas = [p for p in check.get("problemas") or [] if p not in (SEM_ANTERIOR, ELO_QUEBRADO)]
    return dict(check, elo="ok", problemas=problemas, elo_refeito_em=time.time())


def registros_na_ordem(linhas):
    """
    [F-484] Custody records of an agent in the order of the chain.

    PARAMETER linhas: rows of get_custody_rows, in storage order.
    A declared loss may arrive long after its neighbours (a capture lost by an
    older version, declared after the upgrade). It goes back to its place only
    when it points to a capture of the series; otherwise it stays where it was
    stored, and conferir_serie reports the break. The same goes for a capture the
    server itself stored late, after a failed write (gravada_depois in its check).
    Every other record keeps the storage order: a capture out of order is still a
    break.
    """
    def _tardia(linha):
        return bool(linha.get("loss") or (linha.get("check") or {}).get("gravada_depois"))

    com_registro = [l for l in linhas or [] if l.get("custody")]
    digests = set(l["custody"].get("digest") for l in com_registro)
    soltas, seguintes, iniciais = [], {}, {}
    for l in com_registro:
        anterior = l["custody"].get("previous_digest")
        if _tardia(l) and anterior in digests:
            seguintes.setdefault(anterior, []).append(l["custody"])
        elif _tardia(l) and soltas:
            # It may come before everything stored here: placed below.
            iniciais[l["custody"].get("digest")] = l["custody"]
        else:
            soltas.append(l["custody"])
    saida = []
    for registro in soltas:
        while registro is not None:
            saida.append(registro)
            fila = seguintes.get(registro.get("digest"))
            registro = fila.pop(0) if fila else None
    # Losses older than the first capture stored: the first one points to them.
    primeiro = saida[0].get("previous_digest") if saida else None
    if primeiro in iniciais or primeiro in digests:
        antes = {}
        for fila in seguintes.values():
            antes.update((r.get("digest"), r) for r in fila)
        antes.update(iniciais)
        while primeiro in antes:
            registro = antes.pop(primeiro)
            saida.insert(0, registro)
            iniciais.pop(registro.get("digest"), None)
            for fila in seguintes.values():
                if registro in fila:
                    fila.remove(registro)
            primeiro = registro.get("previous_digest")
    saida.extend(iniciais.values())
    # Two losses claiming the same predecessor, or a loop between losses: not
    # attached to the series, so the check reports them.
    for fila in seguintes.values():
        saida.extend(fila)
    return saida


def conferir_serie(registros, chave_cadastrada=None):
    """
    Checks the whole series of an agent, in chronological order.

    Combines verify_chain (links and digests) with key continuity. Used by the
    on-demand check screen.

    [REV-039] The series of the database starts wherever the server started
    receiving: an agent with a chain from before that has a first record that
    does not point to the genesis. That is not a break (inicio_da_serie says it);
    a missing link in the middle still is.

    [F-693] A record that brings another key and calls it created is only accepted when that key
    is one the server enrolled (chave_cadastrada, with the replaced ones): the event is declared
    by who signs. Without the enrolled key the check cannot tell and keeps the declaration.
    """
    conhecidas = None
    if chave_cadastrada:
        conhecidas = set(chave_cadastrada.get("anteriores") or {}) | {chave_cadastrada.get("impressao")}
    from src.core.identidade_agente import troca_do_registro
    ok, problemas = verify_chain(registros, inicio_externo=True)
    # Compares with the LAST known fingerprint, not only with the
    # immediately previous record: a record without a fingerprint in the middle hid the
    # key change between the one before it and the next.
    ant = None
    for i, registro in enumerate(registros or []):
        fp = registro.get("agent_key_fingerprint")
        if not fp:
            continue
        criada = registro.get("agent_key_event") == "created" and (conhecidas is None or fp in conhecidas)
        if (ant and fp != ant and not criada
                and not troca_do_registro(registro, ant)):
            problemas.append("record %d: agent key changed without a creation "
                             "event" % i)
        ant = fp
    return (not problemas), problemas


def inicio_da_serie(registros):
    """
    [REV-039] Text for a series whose first record points to a capture outside
    this database, or None when it starts at the genesis (or is empty).
    """
    if not registros:
        return None
    anterior = (registros[0] or {}).get("previous_digest")
    if anterior in (None, GENESIS):
        return None
    return ("a serie comeca antes deste banco: o primeiro registro aponta para a "
            "captura %s, que nao esta no servidor" % (str(anterior)[:16]))


# Short label and color of each state, for the custody screen, the certificate and the
# Collection and Custody tab. Off and pending stay neutral: an isolated environment,
# with no TSA, never shows as a problem.
ROTULO_DA_ASSINATURA = {
    SIG_VERIFICADA: ("conferida", "#6bcB77"),
    SIG_INVALIDA: ("invalida", "#ff4d4d"),
    SIG_CHAVE_DIVERGENTE: ("chave divergente", "#ff4d4d"),
    SIG_SEM_CHAVE: ("sem chave cadastrada", "#a0a0a0"),
    SIG_SEM_ASSINATURA: ("sem assinatura", "#ffd166"),
}
COR_DO_CARIMBO = {"valido": "#6bcB77", "invalido": "#ff4d4d", "erro": "#ffd166",
                  "nao conferido": "#ffd166", "pendente": "#a0a0a0", "desligado": "#a0a0a0"}


_CONFERIDAS, _TRAVA_CONFERIDAS, MAX_CONFERIDAS = collections.OrderedDict(), threading.Lock(), 50000


def recebida_em(linha):
    """
    When the server received the capture of a row of get_custody_rows, or None: the row of a declared
    loss, or of a write that failed at first, is dated by the agent.
    """
    if linha.get("loss") or (linha.get("check") or {}).get("gravada_depois"):
        return None
    return linha.get("collected_at")


def conferencia_viva_guardada(registro, chave_cadastrada, check=None, recebida=None):
    """
    [F-711, F-765] conferencia_viva, once per content. The name of the kept result is the digest of
    everything it depends on (record, key and check at storage time), so a changed record, or an
    approved key, is checked again.
    """
    nome = hashlib.sha256(json.dumps([registro, chave_cadastrada, check, recebida], sort_keys=True,
                                     default=str).encode("utf-8", "replace")).digest()
    with _TRAVA_CONFERIDAS:
        if nome in _CONFERIDAS:
            _CONFERIDAS.move_to_end(nome)
            return dict(_CONFERIDAS[nome])
    lida = conferencia_viva(registro, chave_cadastrada, check, recebida)
    with _TRAVA_CONFERIDAS:
        _CONFERIDAS[nome] = lida
        while len(_CONFERIDAS) > MAX_CONFERIDAS:
            _CONFERIDAS.popitem(last=False)
    return dict(lida)


def conferencia_viva(registro, chave_cadastrada, check=None, recebida=None):
    """
    Signature and stamp of a capture checked NOW, with no network: the
    signature against the key enrolled today, and the RFC 3161 token against the
    record (does it cover exactly this record?). The TSA signature over the
    token, checked at storage time against ca_cert, comes from custody_check
    when the check now has no way to redo it.
    Returns {"assinatura": status, "carimbo": estado}.
    """
    from src.core import carimbo_tempo as ct
    sig = conferir_assinatura(registro, chave_cadastrada, conferencia=check, recebida=recebida)["signature_status"]
    estado = ct.conferir_carimbo(registro, "")["estado"]
    guardado = ((check or {}).get("carimbo") or {}).get("estado")
    if estado == ct.C_NAO_CONFERIDO and guardado in (ct.C_VALIDO, ct.C_INVALIDO):
        estado = guardado
    elif estado == ct.C_DESLIGADO and guardado == ct.C_PENDENTE:
        estado = ct.C_PENDENTE
    return {"assinatura": sig, "carimbo": estado}
