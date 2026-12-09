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

# A versao do coletor entra na cadeia de custodia; vem da FONTE UNICA para o
# carimbo forense nao divergir do resto do produto (D-018).
from src.version import __version__
import base64
import hashlib
import logging
import platform

LOG = logging.getLogger("Custody")

# Digest de um encadeamento que ainda nao tem antecessor (primeira captura).
GENESIS = "0" * 64


def canonical_bytes(payload):
    """
    Serializa o conteudo de forma canonica e reproduzivel.

    Duas execucoes sobre o mesmo dado precisam produzir exatamente os mesmos
    bytes, senao o digest muda sem que a evidencia tenha mudado. Chaves
    ordenadas, sem espacos superfluos e sem escapar caracteres nao-ASCII.

    O conteudo passa antes por uma normalizacao em JSON, o mesmo caminho que a
    evidencia percorre ao ser cifrada e recuperada. Sem isso o digest calculado
    na coleta nao bateria com o calculado apos descriptografar: em memoria as
    chaves de processos sao inteiros e, ordenadas, dao 1, 2, 10; depois do JSON
    viram texto e dao "1", "10", "2". Mesma evidencia, bytes diferentes.
    """
    normalized = json.loads(json.dumps(payload, default=str))
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def compute_digest(payload):
    """SHA-256 do conteudo canonico, em hexadecimal."""
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def _boot_id():
    """
    Identificador do boot atual. Amarra a captura a uma sessao especifica do
    sistema: se o host reiniciou, capturas de antes e depois sao distinguiveis
    mesmo com o relogio adulterado.
    """
    try:
        with open("/proc/sys/kernel/random/boot_id", "r") as handle:
            return handle.read().strip()
    except Exception:
        return ""


def _machine_id():
    """Identidade estavel do host, independente de hostname (que muda)."""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r") as handle:
                value = handle.read().strip()
                if value:
                    return value
        except Exception:
            continue
    return ""


def build_record(payload, agent_uuid, collector_version, previous_digest=None,
                 case_id="", operator="", signer=None,
                 key_fingerprint=None, key_event=None):
    """
    Monta o registro de custodia de uma captura.

    PARAMETER payload: o conteudo capturado (dict), antes de cifrar.
    PARAMETER agent_uuid: identidade do agente que coletou.
    PARAMETER collector_version: versao do coletor, para reproduzir a analise.
    PARAMETER previous_digest: digest da captura anterior deste agente; None na
        primeira, que usa GENESIS.
    PARAMETER case_id: numero do caso/procedimento, quando informado.
    PARAMETER operator: quem conduziu a coleta.
    PARAMETER signer: funcao que recebe bytes e devolve assinatura em bytes;
        None produz um registro sem assinatura (ainda com digest e cadeia).
    PARAMETER key_fingerprint: [C-158] impressao digital da chave que assina.
    PARAMETER key_event: [C-158] como essa chave chegou aqui nesta execucao:
        "existing", "migrated" ou "created". "created" e o unico que significa
        descontinuidade da identidade, e por isso precisa estar escrito.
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
        # Um instante so para os dois campos: duas leituras do relogio podiam
        # cair em segundos diferentes (AUD-024B).
        "captured_at": agora,
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                         time.gmtime(agora)),
        "boot_id": _boot_id(),
        "machine_id": _machine_id(),
        "hostname": platform.node(),
        "case_id": case_id or "",
        "operator": operator or "",
        # [C-158] Quem assinou, e por que e esta a chave.
        #
        # A impressao digital vai em TODA captura, e nao so quando muda: assim a
        # troca aparece na propria peca, em vez de so aparecer para quem
        # comparar assinaturas de capturas distintas, que e o trabalho que a
        # parte contraria faz e nos nao.
        #
        # O evento explica a descontinuidade quando ela existe. Uma chave nova
        # nascendo e um fato legitimo (agente novo, primeira execucao); o que
        # nao pode e nascer CALADA, porque ai o mesmo agente aparece assinando
        # com duas chaves sem nada dizendo por que.
        "agent_key_fingerprint": key_fingerprint or None,
        "agent_key_event": key_event or None,
        "timestamp_authority": None,  # reservado para carimbo RFC 3161
    }

    # A assinatura cobre o registro inteiro, nao apenas o digest do conteudo:
    # assim os metadados de custodia (quem, quando, qual cadeia) tambem ficam
    # protegidos contra alteracao.
    if signer:
        try:
            signature = signer(canonical_bytes(record))
            record["signature"] = base64.b64encode(signature).decode("ascii")
            record["signature_algorithm"] = "rsa-pss-sha256"
        except Exception as exc:
            LOG.error("Failed to sign custody record: %s", exc)
            record["signature"] = None
    else:
        record["signature"] = None

    return record


def caminhos_da_identidade(db, config):
    """
    (privada, publica, legado) da identidade de assinatura do agente.

    Usada por build_for_capture e pelo envio da captura (outbox), que manda a
    chave publica ao servidor: os dois leem o mesmo par, por uma regra so.
    """
    config = config or {}
    sec = config.get("security", {}) or {}

    # [C-158] A identidade do agente e ESTADO, e mora onde o estado mora: ao
    # lado do banco, junto do `.agent_id`. Antes ela era derivada do diretorio
    # da chave do analista, que e CONFIGURACAO, e configuracao se recria: numa
    # troca de diretorio de implantacao a chave desaparecia e uma nova nascia em
    # silencio, enquanto o UUID, que mora ao lado do banco, sobrevivia.
    #
    # Era essa assimetria o defeito. O numero da identidade durava mais que a
    # identidade, e quem fosse verificar a cadeia via o mesmo agente assinando
    # com duas chaves diferentes, sem explicacao.
    #
    # Um caminho declarado na configuracao continua mandando: quem escolheu onde
    # a chave fica escolheu por algum motivo, e nao cabe a uma atualizacao mudar
    # isso por conta propria.
    # [C-158] De onde vem o diretorio de CONFIGURACAO, que e onde a chave do
    # agente morava antes e de onde ela precisa ser herdada.
    #
    # Derivar isso de `private_key_path` sozinho era um furo, achado ao preparar
    # o laboratorio em 2026-09-18: essa e a chave do ANALISTA, e um agente
    # corretamente enrijecido NAO a possui. Nesses hosts o caminho virava ".",
    # relativo ao diretorio de trabalho do processo, a heranca nao encontrava
    # nada e o agente gerava chave nova. Ou seja, o defeito que este item existe
    # para evitar sobreviveria dentro da propria correcao, e justamente nos
    # agentes mais bem configurados.
    #
    # A ordem abaixo vai do mais especifico ao mais generico, e termina na chave
    # PUBLICA, que todo agente tem por definicao: sem ela ele nao consegue
    # cifrar o que coleta.
    base_conf = "."
    for chave in ("agent_private_key_path", "private_key_path",
                  "public_key_path"):
        caminho = os.path.dirname(sec.get(chave, "") or "")
        if caminho:
            base_conf = caminho
            break

    # estado_dir: com o PostgreSQL o db_path e um endereco, nao um arquivo.
    base_estado = (getattr(db, "estado_dir", None)
                   or os.path.dirname(getattr(db, "db_path", "") or "")
                   or base_conf)

    # O PAR mora junto, sempre.
    #
    # Antes, cada metade era resolvida por conta propria: declarar so a privada
    # deixava a publica no diretorio do banco, o par ficava partido em dois
    # lugares, o codigo concluia que estava incompleto e GERAVA UMA CHAVE NOVA
    # POR CIMA da que o operador tinha declarado. E o mesmo defeito da chave que
    # some no deploy, chegando por outro caminho, e ele destroi a identidade que
    # alguem escolheu preservar. Achado por teste em 2026-09-18.
    #
    # Declarar uma metade fixa o diretorio das duas.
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

    # De onde herdar, quando o destino ainda nao existe: o local antigo, dentro
    # do diretorio de configuracao. Herdar e o que impede que a PROPRIA correcao
    # produza a troca de chave que ela existe para evitar.
    legado = (os.path.join(base_conf, "agent_private_key.pem"),
              os.path.join(base_conf, "agent_public_key.pem"))
    return agent_priv, agent_pub, legado


def build_for_capture(db, config, payload, collector_version=None):
    """
    Monta o registro de custodia de uma captura, resolvendo a identidade do
    agente e o elo anterior a partir do banco e da configuracao.

    Compartilhado por todos os modos que coletam (snapshot e daemon), para que
    uma captura feita por um agente em uso tenha exatamente a mesma cadeia de
    custodia de uma coleta pontual: perder a custodia justamente nas capturas
    automaticas seria o pior dos casos.

    Nunca levanta: falhar aqui nao pode custar a captura, entao a coleta segue
    sem assinatura e o problema fica registrado.
    """
    # Sem versao explicita, carimba a versao do produto (fonte unica).
    if collector_version is None:
        collector_version = __version__

    # Importado aqui para manter este modulo utilizavel sem o backend de cripto.
    from src.core.crypto import (ensure_agent_identity, agent_key_fingerprint,
                                 load_private_key, sign_bytes,
                                 IDENTITY_CREATED)

    agent_priv, agent_pub, legado = caminhos_da_identidade(db, config)

    signer = None
    key_event = None
    key_fp = None
    try:
        key_event = ensure_agent_identity(agent_priv, agent_pub,
                                          legacy_paths=legado)
        key_fp = agent_key_fingerprint(agent_pub)
        if key_event == IDENTITY_CREATED:
            # Alto por escolha: uma identidade nova rompe a continuidade das
            # assinaturas deste agente. Legitimo na primeira execucao, e sinal
            # de que algo se perdeu em qualquer outra.
            LOG.warning("New agent identity created (%s). Signatures before "
                        "this point were made with a different key; the "
                        "custody record states the change.", key_fp)
        agent_key = load_private_key(agent_priv)

        def _sign(data):
            return sign_bytes(data, agent_key)
        signer = _sign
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
    )


def verify_payload(payload, record):
    """
    Confere se o conteudo ainda corresponde ao digest registrado.
    Retorna True se integro, False se foi alterado.
    """
    if not record or "digest" not in record:
        return False
    return compute_digest(payload) == record["digest"]


def verify_signature(record, verifier):
    """
    Confere a assinatura do registro.

    PARAMETER verifier: funcao (bytes, bytes) -> bool, recebendo o conteudo
        assinado e a assinatura.
    Retorna None quando nao ha assinatura para verificar.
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


def verify_chain(records):
    """
    Valida uma serie de registros em ordem cronologica.

    Cada registro precisa apontar para o digest do anterior. Se uma captura for
    removida, reordenada ou substituida, o elo quebra e o indice do ponto de
    ruptura e reportado.

    Retorna (ok, problemas), onde problemas descreve cada quebra encontrada.
    """
    problems = []
    if not records:
        return True, problems

    for index, record in enumerate(records):
        # Registro sem digest nao pode ser elo: dois seguidos sem digest
        # passavam como cadeia integra (None == None), achado em 2026-11-20.
        if not record.get("digest"):
            problems.append("record %d has no digest" % index)
        expected = GENESIS if index == 0 else records[index - 1].get("digest")
        actual = record.get("previous_digest")
        if actual != expected:
            problems.append(
                "record %d does not link to the previous capture "
                "(expected previous_digest %s, found %s)"
                % (index, expected, actual))

    return (not problems), problems


# ------------------------------------------------------------------------------
# CONFERENCIA (C-171)
# ------------------------------------------------------------------------------
# Ate 2026-11-20 a cadeia era gerada e nunca conferida: verify_payload,
# verify_signature e verify_chain existiam, tinham teste e nenhum chamador no
# produto (referencia: o teste de conferencia do HexisForensics, criado quando se
# descobriu que aquela ferramenta "selava e nunca conferia").
#
# O servidor confere o que ele tem como conferir. A assinatura nao entra: ela e
# feita com a chave privada do AGENTE, e a chave publica correspondente nunca
# chega ao servidor; so a impressao digital viaja. Dizer "assinatura conferida"
# sem a chave seria afirmar o que nao foi medido, entao o resultado diz isso.
ASSINATURA_NAO_CONFERIDA = ("nao conferida: o servidor nao tem a chave publica "
                            "do agente, so a impressao digital")

# Estados da assinatura conferida no servidor (desde 2026-12-08, com a chave
# publica de cada agente guardada em agent_signing_keys).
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


def conferir_assinatura(registro, chave_cadastrada):
    """
    Confere a assinatura rsa-pss-sha256 do registro com a chave publica
    cadastrada do agente.

    A assinatura cobre o registro como o agente o gravou: os campos que o
    servidor acrescenta depois (timestamp_authority, com o carimbo RFC 3161)
    voltam ao valor original antes de canonicalizar.

    PARAMETER registro: custodia da captura (dict).
    PARAMETER chave_cadastrada: {"pem", "impressao"} de ChavesDosAgentes, ou None.
    Devolve {"signature_status", "impressao_verificada", "impressao_do_registro"}.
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
        return dict(saida, signature_status=SIG_CHAVE_DIVERGENTE)
    if registro.get("signature_algorithm") not in (None, "rsa-pss-sha256"):
        return dict(saida, signature_status=SIG_INVALIDA)
    try:
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import serialization
        from src.core.crypto import verify_bytes
        pem = chave_cadastrada["pem"]
        chave = serialization.load_pem_public_key(
            pem.encode("ascii") if isinstance(pem, str) else pem, backend=default_backend())
        ok = verify_signature(registro_do_agente(registro),
                              lambda dados, assinatura: verify_bytes(dados, assinatura, chave))
    except Exception:
        ok = False
    if ok:
        return dict(saida, signature_status=SIG_VERIFICADA,
                    impressao_verificada=chave_cadastrada.get("impressao"))
    return dict(saida, signature_status=SIG_INVALIDA)


def conferir_na_ingestao(registro, conteudo, anterior, falha_decifragem=False,
                         assinatura=None):
    """
    Confere uma captura recem-gravada contra a propria custodia e a anterior.

    PARAMETER registro: custodia da captura (dict) ou None.
    PARAMETER conteudo: captura decifrada (dict) ou None, quando nao ha chave.
    PARAMETER anterior: custodia da captura anterior do MESMO agente, ou None.
    PARAMETER falha_decifragem: True quando o servidor TEM a chave e mesmo
              assim nao conseguiu decifrar (pacote corrompido ou adulterado).
    PARAMETER assinatura: resultado de conferir_assinatura, ou None quando o
              servidor nao conferiu (texto antigo, ASSINATURA_NAO_CONFERIDA).
    Devolve dict com conteudo, elo, chave, assinatura e a lista de problemas.
    """
    problemas = []
    if not registro or not registro.get("digest"):
        return {"conteudo": "sem custodia", "elo": "sem custodia",
                "chave": "sem custodia", "assinatura": ASSINATURA_NAO_CONFERIDA,
                "problemas": ["captura sem registro de custodia"],
                "conferido_em": time.time()}

    # Decifragem que falha com a chave presente nao e "sem chave": ate
    # 2026-11-20 os dois casos davam o mesmo None e o pacote corrompido passava
    # como "nao conferido", sem problema registrado.
    if conteudo is None and falha_decifragem:
        estado_conteudo = "falha ao decifrar"
        problemas.append("o servidor tem a chave e nao conseguiu decifrar a "
                         "captura (pacote corrompido ou adulterado)")
    elif conteudo is None:
        estado_conteudo = "nao conferido (sem a chave do analista)"
    elif verify_payload(conteudo, registro):
        estado_conteudo = "ok"
    else:
        estado_conteudo = "divergente"
        problemas.append("o conteudo nao corresponde ao digest registrado")

    # GENESIS so vale como primeira captura quando o servidor nao guarda
    # nenhuma anterior do agente. Com anterior guardada, e a cadeia reiniciada
    # no meio da serie (banco local do agente apagado ou trocado), que a
    # conferencia da serie acusa como ruptura; a ingestao passava como valida.
    tem_anterior = bool(anterior and anterior.get("digest"))
    if registro.get("previous_digest") == GENESIS and not tem_anterior:
        estado_elo = "primeira captura"
    elif registro.get("previous_digest") == GENESIS:
        estado_elo = "cadeia reiniciada"
        problemas.append("a captura declara inicio de cadeia, mas o servidor "
                         "ja guarda capturas anteriores deste agente")
    elif not anterior or not anterior.get("digest"):
        estado_elo = "anterior nao guardada aqui"
        problemas.append("a captura anterior deste agente nao esta no servidor")
    elif registro.get("previous_digest") == anterior.get("digest"):
        estado_elo = "ok"
    else:
        estado_elo = "quebrado"
        problemas.append("o elo nao aponta para a captura anterior guardada "
                         "(captura perdida ou fora de ordem)")

    fp = registro.get("agent_key_fingerprint")
    fp_ant = (anterior or {}).get("agent_key_fingerprint")
    if not fp:
        estado_chave = "sem impressao digital"
    elif not fp_ant or fp == fp_ant:
        estado_chave = "ok"
    elif registro.get("agent_key_event") == "created":
        estado_chave = "chave nova declarada"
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


def conferir_serie(registros):
    """
    Confere a serie inteira de um agente, em ordem cronologica.

    Junta verify_chain (elos e digests) com a continuidade da chave. Usada pela
    tela de conferencia sob demanda.
    """
    ok, problemas = verify_chain(registros)
    # Compara com a ULTIMA impressao digital conhecida, nao so com o registro
    # imediatamente anterior: um registro sem impressao no meio escondia a
    # troca de chave entre o anterior a ele e o seguinte.
    ant = None
    for i, registro in enumerate(registros or []):
        fp = registro.get("agent_key_fingerprint")
        if not fp:
            continue
        if ant and fp != ant and registro.get("agent_key_event") != "created":
            problemas.append("record %d: agent key changed without a creation "
                             "event" % i)
        ant = fp
    return (not problemas), problemas


# Rotulo curto e cor de cada estado, para a tela de custodia, a certidao e a
# aba Coleta e Custodia. Desligado e pendente ficam neutros: ambiente isolado,
# sem TSA, nunca aparece como problema.
ROTULO_DA_ASSINATURA = {
    SIG_VERIFICADA: ("conferida", "#6bcB77"),
    SIG_INVALIDA: ("invalida", "#ff4d4d"),
    SIG_CHAVE_DIVERGENTE: ("chave divergente", "#ff4d4d"),
    SIG_SEM_CHAVE: ("sem chave cadastrada", "#a0a0a0"),
    SIG_SEM_ASSINATURA: ("sem assinatura", "#ffd166"),
}
COR_DO_CARIMBO = {"valido": "#6bcB77", "invalido": "#ff4d4d", "erro": "#ffd166",
                  "nao conferido": "#ffd166", "pendente": "#a0a0a0", "desligado": "#a0a0a0"}


def conferencia_viva(registro, chave_cadastrada, check=None):
    """
    Assinatura e carimbo de uma captura conferidos AGORA, sem rede: a
    assinatura contra a chave cadastrada hoje, e o token RFC 3161 contra o
    registro (cobre exatamente este registro?). A assinatura da TSA sobre o
    token, conferida na gravacao contra o ca_cert, vem do custody_check
    quando a conferencia de agora nao tem como refaze-la.
    Devolve {"assinatura": status, "carimbo": estado}.
    """
    from src.core import carimbo_tempo as ct
    sig = conferir_assinatura(registro, chave_cadastrada)["signature_status"]
    estado = ct.conferir_carimbo(registro, "")["estado"]
    guardado = ((check or {}).get("carimbo") or {}).get("estado")
    if estado == ct.C_NAO_CONFERIDO and guardado in (ct.C_VALIDO, ct.C_INVALIDO):
        estado = guardado
    elif estado == ct.C_DESLIGADO and guardado == ct.C_PENDENTE:
        estado = ct.C_PENDENTE
    return {"assinatura": sig, "carimbo": estado}
