# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/standards.py
# DESCRIPTION: Central catalog of the standards the tool relates to (C-183).
#
#              First layer implemented: collection and custody (RFC 3227,
#              ISO/IEC 27037, 27042 and 27043, NIST SP 800-86 and 800-92, and
#              the Brazilian Code of Criminal Procedure, arts. 158-A to
#              158-F). Each requirement names the fact the capture records
#              and a function that measures it in one capture, in the three
#              states of D-020: met in this capture, with a problem, or not
#              measured. It is technical evidence of the capture, never a
#              statement of legal compliance.
#
#              Sources read on 2026-11-25: RFC 3227 (full text, sections
#              cited), CPP arts. 158-A to 158-F (official text at planalto.gov.br),
#              ISO/IEC 27037, 27042 and 27043 (public abstracts at iso.org; the
#              standards are paid). NIST SP 800-86 and 800-92 as already
#              documented in docs/en/standards-compliance.md.
#
#              The enrichment runs on the server; the agent sends facts only.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import INCOMPLETO  # noqa: E402
from src.core.i18n import t, traduzir_frase  # noqa: E402

ATENDIDO = "atendido"
PROBLEMA = "com problema"
# [UX-043] A fact that calls for reading without invalidating the evidence: an optional collector
# turned off, a capture with the test scenario, a one-off buffer drop.
ATENCAO = "atencao"
NAO_MEDIDO = "nao medido"

NORMAS = {
    "RFC3227": {"nome": "RFC 3227",
                "titulo": "Guidelines for Evidence Collection and Archiving",
                "url": "https://www.rfc-editor.org/rfc/rfc3227",
                "base": "texto integral lido em 2026-11-25"},
    "ISO27037": {"nome": "ISO/IEC 27037:2012",
                 "titulo": "Identification, collection, acquisition and preservation "
                           "of digital evidence",
                 "url": "https://www.iso.org/standard/44381.html",
                 "base": "resumo publico lido em 2026-11-25 (norma paga)"},
    "ISO27042": {"nome": "ISO/IEC 27042:2015",
                 "titulo": "Analysis and interpretation of digital evidence",
                 "url": "https://www.iso.org/standard/44406.html",
                 "base": "resumo publico lido em 2026-11-25 (norma paga)"},
    "ISO27043": {"nome": "ISO/IEC 27043:2015",
                 "titulo": "Incident investigation principles and processes",
                 "url": "https://www.iso.org/standard/44407.html",
                 "base": "resumo publico lido em 2026-11-25 (norma paga)"},
    "NIST80086": {"nome": "NIST SP 800-86",
                  "titulo": "Guide to Integrating Forensic Techniques into Incident Response",
                  "url": "https://csrc.nist.gov/pubs/sp/800/86/final",
                  "base": "conforme docs/en/standards-compliance.md"},
    "NIST80092": {"nome": "NIST SP 800-92",
                  "titulo": "Guide to Computer Security Log Management",
                  "url": "https://csrc.nist.gov/pubs/sp/800/92/final",
                  "base": "conforme docs/en/standards-compliance.md"},
    "RFC3161": {"nome": "RFC 3161",
                "titulo": "Time-Stamp Protocol (TSP)",
                "url": "https://www.rfc-editor.org/rfc/rfc3161",
                "base": "secoes 2.4.1, 2.4.2 e 3.4 lidas em 2026-12-08"},
    "CPP158": {"nome": "CPP, arts. 158-A a 158-F",
               "titulo": "Cadeia de custodia (Decreto-Lei 3.689/1941, redacao da Lei "
                         "13.964/2019)",
               "url": "https://www.planalto.gov.br/ccivil_03/decreto-lei/del3689.htm",
               "base": "texto oficial lido em 2026-11-25"},
}


def _custodia(data):
    bloco = (data or {}).get("custody_capture") or {}
    return bloco.get("record"), bloco.get("check")


def _medir_identificacao(data):
    registro, _ = _custodia(data)
    os_d = (data or {}).get("os") or {}
    agente = (data or {}).get("agent_uuid") or (registro or {}).get("agent_uuid")
    host = os_d.get("fqdn") or os_d.get("hostname") or (registro or {}).get("hostname")
    if not agente and not host:
        return NAO_MEDIDO, "captura sem identificacao do agente e do host"
    # [AUD-215] Pieces in the request language (the custody screen and the report).
    partes = [t("agente %s") % (agente or t("nao informado")),
              "host %s" % (host or t("nao informado"))]
    for chave, rotulo in (("machine_id", "machine-id"), ("boot_id", "boot")):
        if (registro or {}).get(chave):
            partes.append("%s %s" % (rotulo, registro[chave]))
    if not agente or not host:
        return PROBLEMA, "; ".join(partes)
    return ATENDIDO, "; ".join(partes)


def _medir_relogio(data):
    registro, _ = _custodia(data)
    quando = (registro or {}).get("captured_at_utc") or (data or {}).get("generated")
    desvio = (data or {}).get("clock_offset")
    # Measured without a value is not zero offset (AUD-090): it stays "not measured".
    # [AUD-101] bool is a subclass of int: True is not a measured offset.
    if (not (data or {}).get("clock_measured") or isinstance(desvio, bool)
            or not isinstance(desvio, (int, float))):
        return NAO_MEDIDO, (t("instante %s") % (quando or t("nao informado")) + "; "
                            + t("desvio do relogio do host nao medido nesta captura"))
    texto = (t("instante %s") % (quando or t("nao informado")) + "; "
             + t("desvio medido de %s s") % ("%.3f" % desvio))
    if abs(desvio) > LIMITE_DESVIO_S:
        return PROBLEMA, texto + " " + t("(acima de %s s)") % ("%.0f" % LIMITE_DESVIO_S)
    return ATENDIDO, texto


LIMITE_DESVIO_S = 1.0


def _medir_integridade(data):
    """
    Says what the write check (custody.conferir_na_ingestao) measured,
    field by field. The signature has its own requirement (_medir_assinatura);
    here it shows only as text. Content not
    checked for lack of the analyst key is "not measured", never "met"
    (AUD-090).
    """
    registro, conferencia = _custodia(data)
    if not registro:
        return NAO_MEDIDO, "captura gravada sem registro de custodia"
    digest = (registro.get("digest") or "")[:16]
    chave = registro.get("agent_key_fingerprint") or t("sem impressao digital da chave")
    if not conferencia:
        return NAO_MEDIDO, (t("digest %s, chave %s; conferencia nao feita na gravacao")
                            % (digest, chave))
    problemas = conferencia.get("problemas") or []
    # [AUD-216] The state comes from the raw values of the check; translated
    # before, "primeira captura" became "first capture" in English and the first
    # valid capture fell from met to not measured.
    conteudo = conferencia.get("conteudo") or "nao informado"
    elo = conferencia.get("elo") or "nao informado"
    # [AUD-215] In the displayed row, the values go in the request language.
    texto = (t("digest %s; conteudo: %s; elo com a anterior: %s; chave %s; assinatura: %s")
             % (digest, traduzir_frase(conteudo), traduzir_frase(elo), chave,
                traduzir_frase(conferencia.get("assinatura") or "nao conferida")))
    if problemas:
        return PROBLEMA, texto + "; " + "; ".join(str(p) for p in problemas)
    if conteudo != "ok" or elo not in ("ok", "primeira captura"):
        return NAO_MEDIDO, texto
    return ATENDIDO, texto


def _medir_assinatura(data):
    """
    rsa-pss-sha256 signature of the agent, checked by the server with the registered
    public key (custody.conferir_assinatura). Invalid or with a divergent
    key is a problem; an agent without a registered key is "not measured".
    """
    from src.core import custody
    registro, conferencia = _custodia(data)
    if not registro:
        return NAO_MEDIDO, "captura gravada sem registro de custodia"
    status = (conferencia or {}).get("signature_status")
    impressao = registro.get("agent_key_fingerprint") or t("sem impressao digital")
    # [AUD-215] Signature text in the request language.
    texto = t(custody.TEXTO_DA_ASSINATURA.get(status, ""))
    if status == custody.SIG_VERIFICADA:
        return ATENDIDO, "%s (%s)" % (texto, conferencia.get("impressao_verificada") or impressao)
    if status in (custody.SIG_INVALIDA, custody.SIG_CHAVE_DIVERGENTE):
        return PROBLEMA, "%s; %s" % (texto, t("impressao no registro %s") % impressao)
    if status == custody.SIG_SEM_ASSINATURA:
        return ATENCAO, texto
    if status == custody.SIG_SEM_CHAVE:
        return NAO_MEDIDO, "%s (%s)" % (texto, t("impressao no registro %s") % impressao)
    return NAO_MEDIDO, t("assinatura nao conferida na gravacao desta captura")


def _medir_carimbo(data):
    """
    External RFC 3161 timestamp. Off (isolated environment) is "not
    measured", never a problem; only a token that does not cover the capture, or a refused
    TSA signature, is a problem.
    """
    from src.core import carimbo_tempo as ct
    registro, conferencia = _custodia(data)
    carimbo = (conferencia or {}).get("carimbo") or {}
    estado = carimbo.get("estado") or ct.C_DESLIGADO
    detalhe = traduzir_frase(carimbo.get("detalhe") or "")
    tsa = ((registro or {}).get("timestamp_authority") or {}).get("url") or ""
    if estado == ct.C_DESLIGADO:
        return NAO_MEDIDO, "carimbo de tempo externo desligado (custody.tsa)"
    if estado == ct.C_PENDENTE:
        return NAO_MEDIDO, "carimbo pedido a %s, ainda sem resposta" % (tsa or "TSA")
    if estado == ct.C_VALIDO:
        return ATENDIDO, "%s; TSA %s" % (detalhe, tsa)
    if estado == ct.C_INVALIDO:
        return PROBLEMA, detalhe
    return ATENCAO, detalhe or estado


def _medir_volatilidade(data):
    data = data or {}
    tem_processos = bool(data.get("processes"))
    net = data.get("net") or {}
    tem_rede = bool(net.get("routes") or net.get("route") or net.get("arp")
                    or net.get("interfaces"))
    perdidos = data.get("eventos_perdidos") or 0
    entre = data.get("eventos_entre_capturas") or {}
    partes = [t("tabela de processos coletada" if tem_processos else "tabela de processos ausente"),
              t("rede (rotas, ARP, interfaces) coletada" if tem_rede
                else "rede (rotas, ARP, interfaces) ausente")]
    if entre:
        partes.append(t("eventos fora da janela registrados (modo %s)") % entre.get("modo"))
    if not tem_processos:
        return NAO_MEDIDO, "; ".join(partes)
    if perdidos:
        partes.append(t("%d evento(s) descartado(s) pelo kernel") % perdidos)
        return ATENCAO, "; ".join(partes)
    if entre.get("cortados"):
        partes.append(t("%d evento(s) acima da cota por segundo") % entre["cortados"])
        return ATENCAO, "; ".join(partes)
    # Network is the second most volatile item (RFC 3227, 2.1): without it, the order of
    # volatility was not fully followed (AUD-090).
    if not tem_rede:
        return NAO_MEDIDO, "; ".join(partes)
    return ATENDIDO, "; ".join(partes)


def _medir_coletores(data):
    desfecho = (data or {}).get("collector_outcome")
    if not desfecho:
        return NAO_MEDIDO, "captura sem registro do desfecho de cada coletor"
    # [UX-043] Only failure and refusal are a problem; "not run" is an optional
    # collector turned off or lacking what it needed, and becomes attention.
    falhas = [d.get("coletor") for d in desfecho
              if d.get("situacao") not in ("concluido", "nao executado", INCOMPLETO)]
    if falhas:
        return PROBLEMA, "coletor(es) sem conclusao: %s" % "; ".join(str(f) for f in falhas)
    parciais = [d.get("coletor") for d in desfecho if d.get("situacao") == INCOMPLETO]
    if parciais:
        return ATENCAO, "coletor(es) com leitura incompleta: %s" % "; ".join(str(f) for f in parciais)
    fora = [d.get("coletor") for d in desfecho if d.get("situacao") == "nao executado"]
    if fora:
        return ATENCAO, "coletor(es) nao executado(s): %s" % "; ".join(str(f) for f in fora)
    return ATENDIDO, "%d coletor(es) concluido(s), cada um com o desfecho registrado" % len(desfecho)


def _medir_metodo(data):
    registro, _ = _custodia(data)
    versao = (registro or {}).get("collector_version")
    if not versao:
        return NAO_MEDIDO, "versao do coletor nao registrada"
    caso = (registro or {}).get("case_id")
    operador = (registro or {}).get("operator")
    # [F-767] The fact is "version, case and operator": the version alone does not attend it.
    faltam = [n for n, v in (("caso", caso), ("operador", operador)) if not v]
    return ATENCAO if faltam else ATENDIDO, "versao do coletor %s%s%s%s" % (
        versao, "; caso %s" % caso if caso else "", "; operador %s" % operador if operador else "",
        "; nao registrado: %s" % " e ".join(faltam) if faltam else "")


def _medir_alteracao(data):
    tipo = (data or {}).get("capture_type")
    texto = ("o agente nao grava relatorio nem arquivo de trabalho no host inspecionado "
             "(propriedade do projeto, D-025)")
    if tipo == "chaos" or (data or {}).get("scenario_observed"):
        return ATENCAO, ("captura feita com o cenario de teste em execucao: o host foi "
                         "alterado de proposito pelo teste")
    return NAO_MEDIDO, texto + "; nao ha medicao por captura"


def _medir_acesso(data):
    """
    [C-184] Record of who decrypted this capture on the server. Without the block
    (report generated outside the server), not measured; a broken chain is a problem.
    """
    reg = (data or {}).get("acessos_registrados")
    if not isinstance(reg, dict):
        return NAO_MEDIDO, ("relatorio gerado fora do servidor: o registro de acessos so "
                            "existe no servidor")
    if reg.get("erro"):
        return NAO_MEDIDO, t("o registro de acessos nao pode ser lido: %s") % reg["erro"]
    linhas = reg.get("linhas") or []
    ok, valor = reg.get("cadeia") or (False, None)
    if not ok:
        return PROBLEMA, (t("registro de acessos alterado: a cadeia rompe na linha %s; "
                            "%d acesso(s) a esta captura registrados") % (valor, len(linhas)))
    import datetime
    ultimos = "; ".join(
        "%s UTC, %s, %s, %s" % (
            datetime.datetime.fromtimestamp(l["instante"], datetime.timezone.utc)
            .strftime("%Y-%m-%d %H:%M:%S"), traduzir_frase(l["usuario"]),
            l["origem"] or t("origem nao informada"),
            # [AUD-215] User and action stay stored in Portuguese (evidence
            # does not change); the display goes in the request language.
            traduzir_frase(l["acao"])) for l in linhas[-3:])
    return ATENDIDO, (t("%d acesso(s) a esta captura registrados no servidor, com usuario, "
                        "origem e rota; cadeia de %d registro(s) conferida. Ultimos: %s")
                      % (len(linhas), valor, ultimos or t("nenhum")))


# Each requirement: the fact the capture records, the function that measures it, and the
# references (standard, location, short excerpt of the text read).
REQUISITOS_DE_COLETA = (
    {"id": "identificacao", "fato": "Identificacao do equipamento e da sessao",
     "medir": _medir_identificacao,
     "refs": (("ISO27037", "resumo", "identification ... of potential digital evidence"),
              ("RFC3227", "4.1", "Where, when, and by whom was the evidence discovered and "
                                 "collected"))},
    {"id": "relogio", "fato": "Instante da captura e desvio do relogio do host",
     "medir": _medir_relogio,
     "refs": (("RFC3227", "2", "Note the difference between the system clock and UTC"),
              ("RFC3227", "3.2", "Record the extent of the system's clock drift"),
              ("NIST80092", "sincronia de tempo", "time synchronisation across sources"))},
    {"id": "integridade", "fato": "Integridade e cadeia de custodia da captura",
     "medir": _medir_integridade,
     "refs": (("RFC3227", "3.2", "generating checksums and cryptographically signing the "
                                 "collected evidence"),
              ("RFC3227", "4.1", "Chain of Custody"),
              ("CPP158", "art. 158-A", "manter e documentar a historia cronologica do vestigio"),
              ("ISO27037", "resumo", "preservation of potential digital evidence"),
              ("NIST80092", "protecao contra adulteracao", "protection against tampering"))},
    {"id": "assinatura", "fato": "Assinatura do agente conferida no servidor",
     "medir": _medir_assinatura,
     "refs": (("RFC3227", "3.2", "generating checksums and cryptographically signing the "
                                 "collected evidence"),
              ("CPP158", "art. 158-A", "manter e documentar a historia cronologica do vestigio"))},
    {"id": "carimbo", "fato": "Carimbo de tempo externo (RFC 3161)",
     "medir": _medir_carimbo,
     "refs": (("RFC3161", "2.4.2", "The messageImprint MUST have the same value as the "
                                   "similar field in TimeStampReq"),
              ("RFC3227", "4.1", "Where, when, and by whom was the evidence discovered and "
                                 "collected"))},
    {"id": "volatilidade", "fato": "Ordem de volatilidade e perdas registradas",
     "medir": _medir_volatilidade,
     "refs": (("RFC3227", "2.1", "proceed from the volatile to the less volatile"),
              ("NIST80086", "coleta", "collection phase"))},
    {"id": "coletores", "fato": "Desfecho de cada coletor e limites da aquisicao",
     "medir": _medir_coletores,
     "refs": (("RFC3227", "3.2", "Document each step"),
              ("ISO27037", "resumo", "collection, acquisition"),
              ("NIST80086", "coleta e exame", "collection, examination"))},
    {"id": "metodo", "fato": "Registro do metodo: versao do coletor, caso e operador",
     "medir": _medir_metodo,
     "refs": (("ISO27042", "resumo", "recording sufficient information to allow such "
               "processes to be subjected to independent scrutiny"),
              ("ISO27043", "resumo", "incident investigation principles and processes"),
              ("CPP158", "art. 158-B, V", "data, hora e nome de quem coletou e acondicionou"))},
    {"id": "alteracao", "fato": "Minima alteracao do host inspecionado",
     "medir": _medir_alteracao,
     "refs": (("RFC3227", "2", "Minimise changes to the data as you are collecting it"),
              ("CPP158", "art. 158-B, II", "evitar que se altere o estado das coisas"))},
    {"id": "acesso", "fato": "Registro de quem acessou a evidencia",
     "medir": _medir_acesso,
     "refs": (("RFC3227", "4.2", "Access to evidence should be extremely restricted, and "
                                 "should be clearly documented"),
              ("CPP158", "art. 158-E, par. 3", "pessoas que tiverem acesso ao vestigio "
               "armazenado deverao ser identificadas"))},
)


def avaliar_coleta(data):
    """
    Each collection and custody requirement measured in the capture: list of
    {id, fact, state, detail, refs}. A failure of one measurement becomes "not measured"
    with the reason; it never brings the report down.
    """
    linhas = []
    for req in REQUISITOS_DE_COLETA:
        try:
            estado, detalhe = req["medir"](data)
        except Exception as exc:
            estado, detalhe = NAO_MEDIDO, "falha ao medir: %s" % exc
        linhas.append({"id": req["id"], "fato": req["fato"], "estado": estado,
                       "detalhe": detalhe,
                       "refs": [{"norma": n, "nome": NORMAS[n]["nome"], "local": local,
                                 "trecho": trecho, "url": NORMAS[n]["url"]}
                                for n, local, trecho in req["refs"]]})
    return linhas
