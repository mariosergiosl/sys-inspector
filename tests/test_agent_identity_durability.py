# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_agent_identity_durability.py
# DESCRIPTION: The identity that SIGNS the captures must last as long as the agent does (C-158).
#
# WHY: Observed while cleaning the VMs on 2026-08-20. The agent private key was looked up in the analyst key directory,
# which is CONFIGURATION, and configuration gets recreated. With a simple change of deployment directory the public key
# of the .161 agent went from 13e2eb55... to dcab6e89..., without any warning.
#
# The UUID survived, because it lives next to the database. The key did not. Whoever checked the chain would see the
# SAME
# agent signing with TWO different keys, with nothing explaining the change, which is precisely the sign the opposing
# party looks for in forensic evidence. And we produced it.
#
# WHAT IT PROVES: the three axes of the fix, which are independent and can regress separately:
# 1. the key is born next to the DATABASE, not next to the config file;
# 2. when a key exists in the old place, it is INHERITED, otherwise the fix itself would change the key of every host;
# 3. when a new key is still born, the custody record SAYS so, instead of changing silently.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src.core.crypto import ensure_agent_identity
from src.core.custody import build_for_capture

# The names below were BORN with the fix. Imported at the top of the module, a missing name becomes ImportError and
# breaks
# collection of the whole file: when checking these tests against the defective version the report would say "1 error"
# instead of saying which behaviors are missing. As text, they do not prevent collection, and each case fails saying
# what
# is missing.
IDENTITY_EXISTING = "existing"
IDENTITY_MIGRATED = "migrated"
IDENTITY_CREATED = "created"


def agent_key_fingerprint(public_path):
    """Calls the helper of the fix, resolved at the time of use."""
    from src.core.crypto import agent_key_fingerprint as impl
    return impl(public_path)


class _BancoFalso(object):
    """
    The minimum build_for_capture uses from the database: where it lives and what the UUID is.

    The database path is what matters for this file: it defines where the identity now lives.
    """

    def __init__(self, db_path, agent_id="uuid-de-teste"):
        self.db_path = db_path
        self.agent_id = agent_id

    def get_last_digest(self, _agent_uuid):
        return None


def _config(conf_dir):
    """Configuration with the ANALYST key in conf_dir, as deployed."""
    return {"security": {"private_key_path": os.path.join(conf_dir,
                                                          "private_key.pem")}}


# ==============================================================================
# 1. ONDE A IDENTIDADE MORA
# ==============================================================================

def test_a_identidade_nasce_ao_lado_do_banco_e_nao_da_configuracao(tmp_path):
    """
    FAILS ON THE DEFECTIVE VERSION: before, the pair went to `<conf>/`, derived from the analyst key path. The test
                                    fails
    against that code because the files show up in the wrong directory.

    The criterion is not aesthetic: `<conf>` is recreated on a redeploy, and `<state>` is not, which is why
    `.agent_id`
    always lived there.
    """
    conf = tmp_path / "conf"
    estado = tmp_path / "var"
    conf.mkdir()
    estado.mkdir()
    db = _BancoFalso(str(estado / "sys_inspector.db"))

    build_for_capture(db, _config(str(conf)), {"processes": {}})

    assert (estado / "agent_private_key.pem").exists(), (
        'the agent identity was not born next to the database (C-158)')
    assert (estado / "agent_public_key.pem").exists()
    assert not (conf / "agent_private_key.pem").exists(), (
        "a identidade voltou a nascer no diretorio de configuracao (C-158)")


def test_caminho_declarado_na_configuracao_continua_mandando(tmp_path):
    """
    LOSS OF FUNCTIONALITY the fix must not cause: whoever chose where the key lives chose it for a reason, and it is
    not up
    to an update to change that on its own.
    """
    escolhido = tmp_path / "escolhido"
    escolhido.mkdir()
    estado = tmp_path / "var"
    estado.mkdir()
    db = _BancoFalso(str(estado / "sys_inspector.db"))

    cfg = _config(str(tmp_path))
    cfg["security"]["agent_private_key_path"] = str(escolhido / "priv.pem")
    cfg["security"]["agent_public_key_path"] = str(escolhido / "pub.pem")

    build_for_capture(db, cfg, {"processes": {}})

    assert (escolhido / "priv.pem").exists()
    assert not (estado / "agent_private_key.pem").exists(), (
        'the path declared in the configuration was ignored (C-158)')


# ==============================================================================
# 2. INHERITANCE: THE FIX MUST NOT CAUSE THE DEFECT IT FIXES
# ==============================================================================

def test_a_chave_do_lugar_antigo_e_herdada_e_nao_regerada(tmp_path):
    """
    The case that decides whether the fix is any good.

    An agent already running has the key in the OLD place. If the update generated a new one for not finding anything
    in
    the new place, it would produce, at once and on every host, exactly the discontinuity this item exists to avoid.
    The key
    after the migration must be THE SAME.
    """
    conf = tmp_path / "conf"
    estado = tmp_path / "var"
    conf.mkdir()
    estado.mkdir()

    # Agent that was already running: identity in the old place.
    velha_priv = str(conf / "agent_private_key.pem")
    velha_pub = str(conf / "agent_public_key.pem")
    assert ensure_agent_identity(velha_priv, velha_pub) == IDENTITY_CREATED
    impressao_antes = agent_key_fingerprint(velha_pub)

    db = _BancoFalso(str(estado / "sys_inspector.db"))
    registro = build_for_capture(db, _config(str(conf)), {"processes": {}})

    impressao_depois = agent_key_fingerprint(str(estado / "agent_public_key.pem"))
    assert impressao_depois == impressao_antes, (
        'the update CHANGED the agent key instead of inheriting it (C-158)')
    assert registro["agent_key_event"] == IDENTITY_MIGRATED


def test_a_heranca_nao_apaga_a_chave_do_lugar_antigo(tmp_path):
    """
    COLLISION with an old process still running: if the migration REMOVED the original, an agent still pointing to the
    old
    path would find nothing and would generate another key, creating the discontinuity from the other side.
    """
    conf = tmp_path / "conf"
    estado = tmp_path / "var"
    conf.mkdir()
    estado.mkdir()
    velha_priv = str(conf / "agent_private_key.pem")
    velha_pub = str(conf / "agent_public_key.pem")
    ensure_agent_identity(velha_priv, velha_pub)

    db = _BancoFalso(str(estado / "sys_inspector.db"))
    build_for_capture(db, _config(str(conf)), {"processes": {}})

    assert os.path.exists(velha_priv), (
        "a migracao apagou a chave do lugar antigo (C-158)")


def test_a_segunda_captura_nao_migra_de_novo(tmp_path):
    """
    After migrating, the event becomes "existing". Keeping "migrated" on every capture would turn a one-time fact into
    noise, and noise hides the next actual change.
    """
    conf = tmp_path / "conf"
    estado = tmp_path / "var"
    conf.mkdir()
    estado.mkdir()
    ensure_agent_identity(str(conf / "agent_private_key.pem"),
                          str(conf / "agent_public_key.pem"))
    db = _BancoFalso(str(estado / "sys_inspector.db"))
    cfg = _config(str(conf))

    primeiro = build_for_capture(db, cfg, {"processes": {}})
    segundo = build_for_capture(db, cfg, {"processes": {}})

    assert primeiro["agent_key_event"] == IDENTITY_MIGRATED
    assert segundo["agent_key_event"] == IDENTITY_EXISTING
    assert segundo["agent_key_fingerprint"] == primeiro["agent_key_fingerprint"]


def test_heranca_ignorada_quando_o_par_antigo_esta_incompleto(tmp_path):
    """
    ADVERSE SCENARIO: only the public half was left in the old place. Inheriting a public key without the private one
                      would
    produce an agent that declares an identity it cannot sign with.
    """
    conf = tmp_path / "conf"
    estado = tmp_path / "var"
    conf.mkdir()
    estado.mkdir()
    (conf / "agent_public_key.pem").write_text("nao importa o conteudo")

    db = _BancoFalso(str(estado / "sys_inspector.db"))
    registro = build_for_capture(db, _config(str(conf)), {"processes": {}})

    assert registro["agent_key_event"] == IDENTITY_CREATED
    assert registro["signature"], (
        'the agent could no longer sign after a partial inheritance')


# ==============================================================================
# 3. DECLARACAO: A TROCA APARECE NA PROPRIA PECA
# ==============================================================================

def test_toda_captura_carrega_a_impressao_da_chave(tmp_path):
    """
    FAILS ON THE DEFECTIVE VERSION: the custody record did not say WHICH key signed. Without that, a change only shows
                                    to
    whoever compares signatures of different captures, which is the work the opposing party does and we do not.

    The fingerprint goes in EVERY capture, not only when it changes: a field that only shows up at the bad moment is a
    field nobody knows how to read.
    """
    estado = tmp_path / "var"
    estado.mkdir()
    db = _BancoFalso(str(estado / "sys_inspector.db"))

    registro = build_for_capture(db, _config(str(tmp_path)), {"processes": {}})

    assert registro["agent_key_fingerprint"], (
        'the capture does not say which key signed it (C-158)')
    assert registro["agent_key_fingerprint"].startswith("sha256:")
    esperada = agent_key_fingerprint(str(estado / "agent_public_key.pem"))
    assert registro["agent_key_fingerprint"] == esperada


def test_chave_nova_e_declarada_como_nova(tmp_path):
    """
    A new identity is a legitimate fact on the first run of an agent. What it must not be is born SILENT: that is the
    difference between an explained discontinuity and one discovered by whoever contests the report.
    """
    estado = tmp_path / "var"
    estado.mkdir()
    db = _BancoFalso(str(estado / "sys_inspector.db"))

    registro = build_for_capture(db, _config(str(tmp_path)), {"processes": {}})

    assert registro["agent_key_event"] == IDENTITY_CREATED


def test_a_impressao_e_do_conteudo_da_chave_e_nao_do_arquivo(tmp_path):
    """
    The fingerprint must identify the KEY, not the file. If it were the hash of the PEM, rewriting the file with the
    same
    pair would look like a key change, and a false alarm in forensic evidence costs as much as a missing alarm.
    """
    priv = str(tmp_path / "a.pem")
    pub = str(tmp_path / "b.pem")
    ensure_agent_identity(priv, pub)
    antes = agent_key_fingerprint(pub)

    # Rewrites the same content, changing mtime and possibly the line ending.
    conteudo = open(pub, "rb").read()
    with open(pub, "wb") as fh:
        fh.write(conteudo)

    assert agent_key_fingerprint(pub) == antes


def test_chave_ilegivel_nao_quebra_a_captura(tmp_path):
    """
    ADVERSE SCENARIO: the public key may be truncated or corrupted. The fingerprint becomes a missing field, and
                      collection
    goes on: failing here would cost the whole capture, the opposite of what a forensic tool needs.
    """
    pub = tmp_path / "quebrada.pem"
    pub.write_text("isto nao e uma chave")
    assert agent_key_fingerprint(str(pub)) is None


def test_a_assinatura_cobre_a_impressao_da_chave(tmp_path):
    """
    The new fields go BEFORE the signature, not after. An identity stamp outside the signed area could be rewritten
    without
    invalidating anything, and a forgeable custody field is worse than no field.
    """
    estado = tmp_path / "var"
    estado.mkdir()
    db = _BancoFalso(str(estado / "sys_inspector.db"))
    registro = build_for_capture(db, _config(str(tmp_path)), {"processes": {}})

    from src.core.crypto import load_public_key, verify_bytes
    from src.core.custody import canonical_bytes
    import base64

    assinatura = base64.b64decode(registro["signature"])
    sem_assinatura = dict(registro)
    sem_assinatura.pop("signature", None)
    sem_assinatura.pop("signature_algorithm", None)

    pub = load_public_key(str(estado / "agent_public_key.pem"))
    assert verify_bytes(canonical_bytes(sem_assinatura), assinatura, pub), (
        'the signature does not verify over the record with the identity fields')

    # And, tampering with the fingerprint, the signature must FAIL.
    adulterado = dict(sem_assinatura)
    adulterado["agent_key_fingerprint"] = "sha256:" + "0" * 64
    assert not verify_bytes(canonical_bytes(adulterado), assinatura, pub), (
        'the key fingerprint is outside the signed area (C-158)')


@pytest.mark.parametrize("evento", [IDENTITY_EXISTING, IDENTITY_MIGRATED,
                                    IDENTITY_CREATED])
def test_os_tres_eventos_tem_nome_estavel(evento):
    """
    The names travel inside the evidence and will be read by whoever checks the chain months later. Renaming them
    would
    break reading of captures already issued.
    """
    assert evento in ("existing", "migrated", "created")


# ==============================================================================
# 4. THE HARDENED AGENT, WHICH DOES NOT HAVE THE ANALYST KEY
# ==============================================================================
# Found on 2026-09-18 while preparing the lab, not by reading code. Inheritance was derived from `private_key_path`,
# which is the ANALYST key. A correct agent does NOT have it: it gets only the public one, because it must encrypt and
# must not decrypt. On those hosts the path became ".", relative to the working directory, inheritance found nothing and
# the agent generated a new key.
#
# In other words: the defect C-158 exists to avoid would survive INSIDE the fix, and precisely on the best configured
# agents. The lab did not show it at once only because its config declares the analyst key without having the file.
# ==============================================================================

def test_agente_sem_chave_do_analista_ainda_herda(tmp_path):
    """
    FAILS ON THE VERSION WITH THE GAP: with only `public_key_path` in the configuration, the key in the old place must
                                       be
    inherited all the same.
    """
    conf = tmp_path / "conf"
    estado = tmp_path / "var"
    conf.mkdir()
    estado.mkdir()

    velha_priv = str(conf / "agent_private_key.pem")
    velha_pub = str(conf / "agent_public_key.pem")
    ensure_agent_identity(velha_priv, velha_pub)
    impressao_antes = agent_key_fingerprint(velha_pub)

    # An actual AGENT configuration: only the analyst public key.
    cfg = {"security": {"public_key_path": str(conf / "public_key.pem")}}
    db = _BancoFalso(str(estado / "sys_inspector.db"))
    registro = build_for_capture(db, cfg, {"processes": {}})

    assert registro["agent_key_event"] == IDENTITY_MIGRATED, (
        "agente sem a chave do analista gerou identidade NOVA em vez de herdar "
        "a que ja existia (C-158)")
    assert agent_key_fingerprint(str(estado / "agent_public_key.pem")) == impressao_antes


def test_o_caminho_do_agente_tem_precedencia_sobre_o_do_analista(tmp_path):
    """
    Whoever declared where the AGENT key lives was explicit on this matter. That declaration weighs more than the
    analyst's,
    which is about something else.
    """
    explicito = tmp_path / "explicito"
    outro = tmp_path / "outro"
    estado = tmp_path / "var"
    for d in (explicito, outro, estado):
        d.mkdir()

    velha_priv = str(explicito / "agent_private_key.pem")
    velha_pub = str(explicito / "agent_public_key.pem")
    ensure_agent_identity(velha_priv, velha_pub)
    impressao = agent_key_fingerprint(velha_pub)

    cfg = {"security": {
        "agent_private_key_path": str(explicito / "agent_private_key.pem"),
        "private_key_path": str(outro / "private_key.pem"),
    }}
    db = _BancoFalso(str(estado / "sys_inspector.db"))
    registro = build_for_capture(db, cfg, {"processes": {}})

    # The explicit path rules, so the key stays where it was.
    assert registro["agent_key_event"] == IDENTITY_EXISTING
    assert registro["agent_key_fingerprint"] == impressao


def test_configuracao_sem_caminho_nenhum_nao_quebra(tmp_path):
    """
    ADVERSE SCENARIO: minimal configuration, no key declared. The capture must come out signed all the same, with a
                      new
    identity and the event declaring it.
    """
    estado = tmp_path / "var"
    estado.mkdir()
    db = _BancoFalso(str(estado / "sys_inspector.db"))
    registro = build_for_capture(db, {"security": {}}, {"processes": {}})

    assert registro["agent_key_event"] == IDENTITY_CREATED
    assert registro["signature"]
