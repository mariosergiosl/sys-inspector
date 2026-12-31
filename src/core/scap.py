# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/scap.py
# DESCRIPTION: Compliance through OpenSCAP (C-060 to C-066).
#
#              On the agent: runs oscap on request from the panel (never on every
#              capture), with the SCAP content installed on the host
#              (scap-security-guide), keeps the compressed ARF on the host itself
#              with its SHA-256 and sends in the capture only the per-rule result, the
#              remediation script that OpenSCAP ITSELF generates (offered for
#              download, never run: D-050) and the crossing of the violated
#              rules with what the capture observed running (C-066).
#
#              The ARF of a profile is 7 to 23 MB (measured on .161 on
#              2026-12-01): carrying it in every capture would cross the acquisition
#              boundary (D-032). The hash identifies the stored ARF; whoever
#              needs it fetches it from the host.
#
#              On the server: keeps each run (ScapStore) to measure the drift
#              between runs of the same profile (C-065).
#
#              Interface measured, not assumed (2026-12-01, .161, oscap 1.3.6,
#              scap-security-guide 0.1.80): oscap returns 0 when everything passes
#              or does not apply, 2 when some rule fails and 1 on error; the
#              SLE 15 datastream references the SUSE patches OVAL as a
#              remote resource, which oscap skips without --fetch-remote-resources and
#              warns about on standard error.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib
import json
import logging
import lzma
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

from src.core import pacotes_requisitos
from src.core.entrada_do_agente import inteiro_do_texto

LOG = logging.getLogger("Scap")

DIR_SSG = "/usr/share/xml/scap/ssg/content"
PERFIL_PADRAO = "standard"
# Request with the default profile the host content does not carry (the
# RHEL 9 and 10, Alma and Rocky content has no 'standard'): the agent uses the
# first of this list that exists, and records which one was requested. A profile chosen
# on the screen (other than the default) is still refused with the list of the available ones.
PERFIS_DE_RESERVA = ("standard", "cis_server_l1", "cis_level1_server", "cis", "pci-dss", "pci-dss-4")
PREFIXO_PERFIL = "xccdf_org.ssgproject.content_profile_"
PREFIXO_REGRA = "xccdf_org.ssgproject.content_rule_"
NS_XCCDF = "http://checklists.nist.gov/xccdf/1.2"
TIMEOUT_PADRAO = 1800
TETO_CORRECAO = 512 * 1024
TIPOS_DE_CORRECAO = ("bash", "ansible")
EXTENSAO = {"bash": "sh", "ansible": "yml"}
_PERFIL_VALIDO = re.compile(r"^[A-Za-z0-9_.-]{1,120}\Z")
_REMOTO = re.compile(r"Skipping '(https?://[^']+)'")

SITUACAO_CONCLUIDO = "concluido"
SITUACAO_NAO_EXECUTADO = "nao_executado"
SITUACAO_FALHOU = "falhou"

FALHAS = ("fail", "error")
SEVERIDADES = ("high", "medium", "low", "unknown")


# ------------------------------------------------------------------------------
# CONTENT AND PROFILES (C-060, C-061)
# ------------------------------------------------------------------------------
def ler_os_release(caminho="/etc/os-release"):
    """/etc/os-release fields in lowercase, without quotes."""
    campos = {}
    try:
        with open(caminho, errors="replace") as arq:
            for linha in arq:
                chave, sep, valor = linha.strip().partition("=")
                if sep:
                    campos[chave.lower()] = valor.strip().strip('"').strip("'")
    except OSError:
        pass
    return campos


def candidatos_de_datastream(os_release):
    """ssg-<product>-ds.xml names, in order of preference, for the distribution."""
    ident = (os_release.get("id") or "").lower()
    versao = os_release.get("version_id") or ""
    maior = versao.split(".")[0]
    if ident in ("sles", "sled", "sles_sap", "sle_hpc") or ident.startswith("sle"):
        nomes = ["sle%s" % maior]
    elif ident.startswith("opensuse"):
        nomes = ["opensuse"]
    elif ident in ("sl-micro", "suse-microos", "slmicro"):
        nomes = ["slmicro%s" % maior]
    elif ident == "ubuntu":
        nomes = ["ubuntu%s" % versao.replace(".", "")]
    elif ident == "rocky":
        # Rocky's scap-security-guide publishes 'ssg-rl9-ds.xml' (measured on Rocky 9.9).
        nomes = ["rl%s" % maior, "rocky%s" % maior, "rocky"]
    elif ident == "amzn":
        # Amazon Linux 2023: 'ssg-al2023-ds.xml' (medido em 2026-12-04).
        nomes = ["al%s" % maior, "amzn"]
    elif ident in ("rhel", "centos", "almalinux", "ol", "fedora", "debian"):
        nomes = ["%s%s" % (ident, maior), ident]
    else:
        nomes = [ident] if ident else []
    return ["ssg-%s-ds.xml" % n for n in nomes if n]


def conteudo_do_host(os_release=None, dir_ssg=DIR_SSG):
    """Content files the agent looks for and those the folder has."""
    os_release = os_release if os_release is not None else ler_os_release()
    try:
        presentes = sorted(n for n in os.listdir(dir_ssg) if n.endswith("-ds.xml"))
    except OSError:
        presentes = []
    return {"esperados": candidatos_de_datastream(os_release), "presentes": presentes,
            "pasta": dir_ssg}


# [F-480] Reasons and instructions the agent stores: template (catalogue key,
# in Portuguese without accents) and parts, next to the built text. The server builds
# it in the request language (textos_do_agente.no_idioma); the built text stays the
# same as before, and an old capture matches the template through the catalogue.
MOTIVO_SEM_OSCAP = "oscap ausente no host (comando nao encontrado no PATH)"
MOTIVO_SEM_CONTEUDO_OUTROS = ("conteudo SCAP ausente: nenhum de %s em %s; presentes, de outras "
                              "versoes ou distribuicoes: %s")
MOTIVO_SEM_CONTEUDO_VAZIO = "conteudo SCAP ausente: nenhum de %s em %s; a pasta nao tem nenhum conteudo SCAP"
MOTIVO_SEM_CONTEUDO_PREVISTO_OUTROS = ("conteudo SCAP ausente: nenhum de nenhum arquivo previsto em %s; "
                                       "presentes, de outras versoes ou distribuicoes: %s")
MOTIVO_SEM_CONTEUDO_PREVISTO_VAZIO = ("conteudo SCAP ausente: nenhum de nenhum arquivo previsto em %s; "
                                      "a pasta nao tem nenhum conteudo SCAP")
MOTIVO_INFO_FALHOU = "oscap info falhou: %s"
MOTIVO_SEM_PERFIL = "perfil '%s' nao existe neste conteudo; disponiveis: %s"
MOTIVO_SEM_PERFIL_NENHUM = "perfil '%s' nao existe neste conteudo; disponiveis: nenhum"
MOTIVO_TEMPO_ESGOTADO = "oscap passou de %ss (daemon.scap.timeout)"
MOTIVO_OSCAP_TERMINOU = "oscap terminou com %s: %s"
MOTIVO_OVAL_SEM_ARQUIVO = "arquivo ausente: %s"
INSTRUCAO_SEM_CONTEUDO_DA_VERSAO = (
    "o pacote de conteudo SCAP esta instalado, mas nao traz o arquivo desta versao "
    "da distribuicao (procurado: %s; presentes em %s: %s). Reinstalar o pacote nao "
    "resolve. Sem conteudo oficial para esta versao, a alternativa e apontar "
    "daemon.scap.datastream no config.yaml do agente para o arquivo da versao mais "
    "proxima, sabendo que as regras sao de outra versao e o resultado e aproximado.")
INSTRUCAO_SEM_CONTEUDO_DA_VERSAO_NENHUM = INSTRUCAO_SEM_CONTEUDO_DA_VERSAO.replace(
    "(procurado: %s;", "(procurado: nenhum;")


def _partes_sem_conteudo(esperados, presentes, dir_ssg):
    """Template and parts of the instruction for content installed without the file of this version."""
    if esperados:
        return INSTRUCAO_SEM_CONTEUDO_DA_VERSAO, [", ".join(esperados), dir_ssg, ", ".join(presentes)]
    return INSTRUCAO_SEM_CONTEUDO_DA_VERSAO_NENHUM, [dir_ssg, ", ".join(presentes)]


def sem_conteudo_da_versao(esperados, presentes, dir_ssg=DIR_SSG):
    """
    Sentence for the case where the content package is installed but does not carry the
    file of this distribution version (Debian 13 with ssg-debian 0.1.76, which
    carries only Debian 11 and 12, measured on 2026-12-04): reinstalling does not help.
    [F-480] In the request language (the agent, with no request, stays in Portuguese).
    """
    from src.core.i18n import t
    molde, partes = _partes_sem_conteudo(esperados, presentes, dir_ssg)
    return t(molde) % tuple(partes)


def _motivo(bloco, molde, *partes):
    """[F-480] Stores the built reason and, next to it, the template and the parts."""
    from src.core.textos_do_agente import gravar
    gravar(bloco, "motivo", molde, *partes)
    return bloco


def datastream_do_host(os_release, dir_ssg=DIR_SSG):
    """Path of the host datastream, or None when the content is not installed."""
    for nome in candidatos_de_datastream(os_release):
        caminho = os.path.join(dir_ssg, nome)
        if os.path.isfile(caminho):
            return caminho
    return None


def ler_perfis(saida):
    """[(id, title)] of the output of 'oscap info --profiles'."""
    perfis = []
    for linha in (saida or "").splitlines():
        ident, sep, titulo = linha.partition(":")
        if sep and ident.startswith("xccdf_"):
            perfis.append((ident.strip(), titulo.strip()))
    return perfis


def resolver_perfil(pedido, perfis):
    """Full id of the requested profile (accepts the short name, like 'stig'), or None."""
    pedido = (pedido or PERFIL_PADRAO).strip()
    if not _PERFIL_VALIDO.match(pedido):
        return None
    ids = [p[0] for p in perfis]
    for candidato in (pedido, PREFIXO_PERFIL + pedido):
        if candidato in ids:
            return candidato
    return None


def perfil_de_reserva(perfis):
    """Full id of the first profile of PERFIS_DE_RESERVA present in the content, or None."""
    for nome in PERFIS_DE_RESERVA:
        achado = resolver_perfil(nome, perfis)
        if achado:
            return achado
    return None


def nome_curto(ident, prefixo):
    """Id without the SSG project prefix."""
    return ident[len(prefixo):] if ident and ident.startswith(prefixo) else (ident or "")


# ------------------------------------------------------------------------------
# EXECUCAO
# ------------------------------------------------------------------------------
def _rodar(cmd, timeout):
    """(rc, stdout, stderr), with low priority; kills and reaps on timeout."""
    if shutil.which("nice"):
        cmd = ["nice", "-n", "10"] + list(cmd)
    # [AUD-136] Its own process group: on timeout the signal goes to the
    # whole group (oscap and the probes it opened), not only to the first.
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, start_new_session=True, errors="replace")
    try:
        saida, erro = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, AttributeError):
            proc.kill()
        try:
            proc.wait(timeout=10)
        except Exception:
            pass
        raise
    return proc.returncode, saida or "", erro or ""


def _sha256(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as arq:
        for bloco in iter(lambda: arq.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def _config(config):
    cfg = dict(((config or {}).get("daemon") or {}).get("scap") or {})
    try:
        cfg["timeout"] = max(60, min(14400, int(cfg.get("timeout", TIMEOUT_PADRAO))))
    except (TypeError, ValueError):
        cfg["timeout"] = TIMEOUT_PADRAO
    try:
        cfg["keep_arf"] = max(0, min(50, int(cfg.get("keep_arf", 3))))
    except (TypeError, ValueError):
        cfg["keep_arf"] = 3
    tipos = cfg.get("fix_types", list(TIPOS_DE_CORRECAO))
    cfg["fix_types"] = [t for t in (tipos or []) if t in TIPOS_DE_CORRECAO]
    return cfg


def _guardar_arf(arf, pasta_dados, perfil_curto, manter):
    """
    Compressed ARF in <pasta_dados>/scap/, keeping the 'manter' most recent ones.
    Returns (path, sha256 of the compressed file) or (None, None) with manter=0.
    """
    if manter <= 0 or not pasta_dados:
        return None, None
    destino_dir = os.path.join(pasta_dados, "scap")
    os.makedirs(destino_dir, mode=0o700, exist_ok=True)
    nome = "%s-%s.arf.xml.xz" % (time.strftime("%Y%m%dT%H%M%S"),
                                 re.sub(r"[^A-Za-z0-9_.-]", "_", perfil_curto))
    destino = os.path.join(destino_dir, nome)
    # [AUD-140] Created here, 0600, without following a link planted with the same name:
    # lzma.open by path opened whatever was in its place.
    fd = os.open(destino, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    with open(arf, "rb") as origem, os.fdopen(fd, "wb") as bruto, \
            lzma.open(bruto, "wb") as saida:
        shutil.copyfileobj(origem, saida, 1 << 20)
    guardados = sorted(n for n in os.listdir(destino_dir) if n.endswith(".arf.xml.xz"))
    for antigo in guardados[:-manter]:
        try:
            os.unlink(os.path.join(destino_dir, antigo))
        except OSError:
            pass
    return destino, _sha256(destino)


def _ler_correcao(caminho):
    """Text of the script generated by OpenSCAP, with a declared ceiling."""
    tamanho = os.path.getsize(caminho)
    with open(caminho, "rb") as arq:
        bruto = arq.read(TETO_CORRECAO)
    return {"texto": bruto.decode("utf-8", "replace"), "tamanho": tamanho,
            "truncado": tamanho > TETO_CORRECAO,
            "sha256": hashlib.sha256(bruto).hexdigest() if tamanho <= TETO_CORRECAO
            else _sha256(caminho)}


def _soltar(elem, pilha):
    """Clears the element and removes it from the parent (iterparse with a stack of open ones)."""
    elem.clear()
    if pilha:
        try:
            pilha[-1].remove(elem)
        except ValueError:
            pass


def ler_arf(caminho):
    """
    Per-rule result of the ARF (C-063): {rules, count, start, end,
    score}. Read in pieces (iterparse): the ARF goes past 20 MB.
    """
    titulos, idents, regras = {}, {}, []
    inicio = fim = pontuacao = None

    def tag(nome):
        return "{%s}%s" % (NS_XCCDF, nome)
    pilha = []
    for evento, elem in ET.iterparse(caminho, events=("start", "end")):
        # [AUD-136] The parent keeps holding the cleared child; without removing the child
        # from the parent, the whole ARF (7 to 23 MB) stayed in memory.
        if evento == "start":
            pilha.append(elem)
            continue
        pilha.pop()
        if elem.tag == tag("Rule"):
            ident = elem.get("id")
            t = elem.find(tag("title"))
            titulos[ident] = (t.text or "").strip() if t is not None else ""
            cce = [i.text for i in elem.findall(tag("ident"))
                   if (i.get("system") or "").endswith("cce") and i.text]
            idents[ident] = cce[0] if cce else ""
            _soltar(elem, pilha)
        elif elem.tag == tag("rule-result"):
            r = elem.find(tag("result"))
            regras.append([elem.get("idref"), (r.text or "").strip() if r is not None else "",
                           elem.get("severity") or "unknown"])
            _soltar(elem, pilha)
        elif elem.tag == tag("TestResult"):
            inicio, fim = elem.get("start-time"), elem.get("end-time")
            s = elem.find(tag("score"))
            pontuacao = float(s.text) if s is not None and s.text else None
    contagem = {}
    saida = []
    for ident, resultado, severidade in regras:
        contagem[resultado] = contagem.get(resultado, 0) + 1
        if resultado == "notselected":
            # The ARF lists all rules of the content; those outside the profile only
            # go into the count (measured: hundreds per evaluation).
            continue
        saida.append({"id": nome_curto(ident, PREFIXO_REGRA), "resultado": resultado,
                      "severidade": severidade if severidade in SEVERIDADES else "unknown",
                      "titulo": titulos.get(ident, ""), "cce": idents.get(ident, "")})
    return {"regras": saida, "contagem": contagem, "inicio": inicio, "fim": fim,
            "pontuacao": pontuacao}


def ler_resultado_oval(caminho):
    """OVAL definitions with result 'true' (C-062): [{id, class, title}]."""
    ns_res = "http://oval.mitre.org/XMLSchema/oval-results-5"
    ns_def = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
    definicoes, verdadeiras = {}, []
    pilha = []
    for evento, elem in ET.iterparse(caminho, events=("start", "end")):
        if evento == "start":
            pilha.append(elem)
            continue
        pilha.pop()
        if elem.tag == "{%s}definition" % ns_def:
            t = elem.find("{%s}metadata/{%s}title" % (ns_def, ns_def))
            definicoes[elem.get("id")] = (elem.get("class") or "",
                                          (t.text or "").strip() if t is not None else "")
            _soltar(elem, pilha)
        elif elem.tag == "{%s}definition" % ns_res:
            if elem.get("result") == "true":
                verdadeiras.append(elem.get("definition_id"))
            _soltar(elem, pilha)
    return [{"id": d, "classe": definicoes.get(d, ("", ""))[0],
             "titulo": definicoes.get(d, ("", ""))[1]} for d in verdadeiras]


def avaliar(config, params=None, pasta_dados=None, os_release=None, dir_ssg=DIR_SSG):
    """
    [C-060] Evaluates the host with oscap. Returns the 'scap' block of the capture,
    always with 'situacao' (concluido, nao_executado, falhou) and the reason.
    """
    cfg = _config(config)
    params = params or {}
    bloco = {"situacao": SITUACAO_NAO_EXECUTADO, "pedido_em": time.time()}
    os_release = os_release if os_release is not None else ler_os_release()
    distro = "%s %s" % (os_release.get("id") or "", os_release.get("id_like") or "")
    oscap = shutil.which("oscap")
    if not oscap:
        _motivo(bloco, MOTIVO_SEM_OSCAP)
        bloco["instrucao"] = pacotes_requisitos.instrucao("oscap", distro)
        return bloco
    ds = cfg.get("datastream") or datastream_do_host(os_release, dir_ssg)
    if not ds or not os.path.isfile(ds):
        try:
            presentes = sorted(n for n in os.listdir(dir_ssg) if n.endswith("-ds.xml"))
        except OSError:
            presentes = []
        previstos = ", ".join(candidatos_de_datastream(os_release))
        if previstos:
            _motivo(bloco, MOTIVO_SEM_CONTEUDO_OUTROS if presentes else MOTIVO_SEM_CONTEUDO_VAZIO,
                    previstos, dir_ssg, *([", ".join(presentes)] if presentes else []))
        else:
            _motivo(bloco, MOTIVO_SEM_CONTEUDO_PREVISTO_OUTROS if presentes
                    else MOTIVO_SEM_CONTEUDO_PREVISTO_VAZIO,
                    dir_ssg, *([", ".join(presentes)] if presentes else []))
        if presentes:
            from src.core.textos_do_agente import gravar
            molde, partes = _partes_sem_conteudo(candidatos_de_datastream(os_release),
                                                 presentes, dir_ssg)
            gravar(bloco, "instrucao", molde, *partes)
        else:
            bloco["instrucao"] = pacotes_requisitos.instrucao("conteudo-scap", distro)
        return bloco
    bloco["datastream"] = {"caminho": ds, "sha256": _sha256(ds)}
    try:
        _rc, saida, _erro = _rodar([oscap, "--version"], 60)
        bloco["oscap_versao"] = (saida.splitlines() or [""])[0].strip()
        _rc, saida, _erro = _rodar([oscap, "info", "--profiles", ds], 300)
    except (OSError, subprocess.SubprocessError) as exc:
        bloco["situacao"] = SITUACAO_FALHOU
        _motivo(bloco, MOTIVO_INFO_FALHOU, exc)
        return bloco
    perfis = ler_perfis(saida)
    bloco["perfis_disponiveis"] = [{"id": nome_curto(i, PREFIXO_PERFIL), "titulo": t}
                                   for i, t in perfis]
    perfil = resolver_perfil(params.get("profile") or cfg.get("profile"), perfis)
    substituido = None
    if not perfil and (params.get("profile_default") or not params.get("profile")):
        perfil = perfil_de_reserva(perfis)
        if perfil:
            substituido = params.get("profile") or cfg.get("profile") or PERFIL_PADRAO
    if not perfil:
        bloco["situacao"] = SITUACAO_FALHOU
        pedido = params.get("profile") or cfg.get("profile") or PERFIL_PADRAO
        disponiveis = ", ".join(p["id"] for p in bloco["perfis_disponiveis"])
        if disponiveis:
            _motivo(bloco, MOTIVO_SEM_PERFIL, pedido, disponiveis)
        else:
            _motivo(bloco, MOTIVO_SEM_PERFIL_NENHUM, pedido)
        return bloco
    bloco["perfil"] = {"id": nome_curto(perfil, PREFIXO_PERFIL),
                       "titulo": dict(perfis).get(perfil, "")}
    if substituido:
        # Default profile missing in this content; what ran is in "id".
        bloco["perfil"]["pedido"] = substituido
    pasta = tempfile.mkdtemp(prefix="si-scap-", dir=pasta_dados if pasta_dados and
                             os.path.isdir(pasta_dados) else None)
    try:
        arf = os.path.join(pasta, "arf.xml")
        comeco = time.time()
        try:
            rc, _saida, erro = _rodar([oscap, "xccdf", "eval", "--profile", perfil,
                                       "--results-arf", arf, ds], cfg["timeout"])
        except subprocess.TimeoutExpired:
            bloco["situacao"] = SITUACAO_FALHOU
            _motivo(bloco, MOTIVO_TEMPO_ESGOTADO, cfg["timeout"])
            return bloco
        bloco["duracao_s"] = round(time.time() - comeco, 1)
        bloco["codigo_oscap"] = rc
        bloco["componentes_remotos_pulados"] = sorted(set(_REMOTO.findall(erro)))
        if rc not in (0, 2) or not os.path.isfile(arf):
            bloco["situacao"] = SITUACAO_FALHOU
            _motivo(bloco, MOTIVO_OSCAP_TERMINOU, rc, (erro.strip().splitlines() or [""])[-1][:300])
            return bloco
        bloco.update(ler_arf(arf))
        bloco["plataforma_aplicavel"] = any(
            r["resultado"] not in ("notapplicable", "notselected") for r in bloco["regras"])
        guardado, sha_guardado = _guardar_arf(arf, pasta_dados, bloco["perfil"]["id"],
                                              cfg["keep_arf"])
        bloco["arf"] = {"sha256": _sha256(arf), "tamanho": os.path.getsize(arf),
                        "guardado_em": guardado, "sha256_guardado": sha_guardado,
                        "guardados_no_host": cfg["keep_arf"]}
        # [C-064, D-050] Remediation script of OpenSCAP ITSELF, for download;
        # the tool never runs it.
        correcoes = {}
        for tipo in cfg["fix_types"]:
            destino = os.path.join(pasta, "correcao.%s" % EXTENSAO[tipo])
            try:
                rc_fix, _s, erro_fix = _rodar([oscap, "xccdf", "generate", "fix",
                                               "--fix-type", tipo, "--result-id", "",
                                               "--output", destino, arf], 600)
            except (OSError, subprocess.SubprocessError) as exc:
                correcoes[tipo] = {"erro": str(exc)}
                continue
            if rc_fix == 0 and os.path.isfile(destino):
                correcoes[tipo] = _ler_correcao(destino)
            else:
                correcoes[tipo] = {"erro": (erro_fix.strip().splitlines() or ["?"])[-1][:300]}
        bloco["correcoes"] = correcoes
        oval = cfg.get("oval_file")
        if oval:
            bloco["oval"] = _avaliar_oval(oscap, oval, pasta, cfg["timeout"])
        bloco["situacao"] = SITUACAO_CONCLUIDO
        return bloco
    except Exception as exc:
        LOG.error("[SCAP] Avaliacao falhou: %s", exc)
        bloco.update(situacao=SITUACAO_FALHOU, motivo=str(exc)[:300])
        return bloco
    finally:
        shutil.rmtree(pasta, ignore_errors=True)


def _avaliar_oval(oscap, arquivo, pasta, timeout):
    """[C-062] OVAL definitions of a local file (daemon.scap.oval_file)."""
    if not os.path.isfile(arquivo):
        return _motivo({"situacao": SITUACAO_NAO_EXECUTADO}, MOTIVO_OVAL_SEM_ARQUIVO, arquivo)
    resultado = os.path.join(pasta, "oval-resultado.xml")
    try:
        rc, _s, erro = _rodar([oscap, "oval", "eval", "--results", resultado, arquivo],
                              timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"situacao": SITUACAO_FALHOU, "motivo": str(exc)[:300]}
    if rc != 0 or not os.path.isfile(resultado):
        return {"situacao": SITUACAO_FALHOU,
                "motivo": (erro.strip().splitlines() or ["?"])[-1][:300]}
    verdadeiras = ler_resultado_oval(resultado)
    return {"situacao": SITUACAO_CONCLUIDO, "arquivo": arquivo, "sha256": _sha256(arquivo),
            "verdadeiras": verdadeiras[:500], "total_verdadeiras": len(verdadeiras)}


# ------------------------------------------------------------------------------
# CROSSING WITH THE OBSERVED EXECUTION (C-066)
# ------------------------------------------------------------------------------
_GRAVAVEIS = ("/tmp/", "/dev/shm/", "/var/tmp/")


def _de_gravavel(p):
    programa = p.get("exe_path") or p.get("exec_path") or ((p.get("cmd") or "").split() or [""])[0]
    return "UNSAFE" in (p.get("context_tags") or []) or str(programa).startswith(_GRAVAVEIS)


def _root_por_ssh(p):
    return "SSH" in (p.get("context_tags") or []) and str(p.get("uid")) == "0"


def _com_sinal(*sinais):
    return lambda p: any(s in (p.get("context_tags") or []) for s in sinais)


# Folders of installed programs, where a common user does not write.
_INSTALADOS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/")


def _rodando(nome):
    """[F-656] By the executable the kernel reports, installed: the command line is chosen by the process."""
    def confere(p):
        exe = str(p.get("exe_path") or "")
        return os.path.basename(exe) == nome and exe.startswith(_INSTALADOS)
    return confere


# (rule pattern, what was observed, predicate about the process)
CRUZAMENTOS = (
    (re.compile(r"mount_option_(tmp|dev_shm|var_tmp)_noexec"),
     "programa executado de diretorio gravavel", _de_gravavel),
    (re.compile(r"sshd_disable_root_login"), "sessao SSH como root", _root_por_ssh),
    (re.compile(r"file_permissions_unauthorized_s[ug]id|setuid"),
     "bit setuid ou setgid aplicado em execucao", _com_sinal("SETID_BIT")),
    (re.compile(r"sysctl_kernel_yama_ptrace_scope"),
     "acesso a memoria de outro processo", _com_sinal("MEM_ACCESS")),
    # Only the rule that forbids ANY load: the kernel_module_<name>_disabled ones
    # deal with a specific module, and the KMOD_LOAD signal does not say which one.
    (re.compile(r"sysctl_kernel_modules_disabled"),
     "carga de modulo de kernel", _com_sinal("KMOD_LOAD")),
    (re.compile(r"sysctl_kernel_kexec_load_disabled"),
     "kexec chamado", _com_sinal("KEXEC_LOAD")),
    (re.compile(r"sysctl_kernel_unprivileged_bpf_disabled"),
     "uso de BPF", _com_sinal("BPF_USE")),
)


def _cruzamento_de_servico(regra):
    """service_<x>_disabled and package_<x>_removed: <x> itself running."""
    m = re.match(r"(?:service_([A-Za-z0-9_.-]+)_disabled|package_([A-Za-z0-9_.+-]+)_removed)\Z",
                 regra)
    if not m:
        return None
    nome = m.group(1) or m.group(2)
    return ("%s em execucao" % nome, _rodando(nome))


def cruzar_com_execucao(bloco, processos):
    """
    [C-066] Violated rules whose subject was seen happening in the capture:
    the deviation stops being hypothetical. [{rule, observed, pids}]
    """
    saida = []
    processos = processos or {}
    for r in (bloco or {}).get("regras") or []:
        if r.get("resultado") not in FALHAS:
            continue
        testes = [(o, f) for padrao, o, f in CRUZAMENTOS if padrao.search(r["id"])]
        servico = _cruzamento_de_servico(r["id"])
        if servico:
            testes.append(servico)
        for observado, predicado in testes:
            pids = sorted(inteiro_do_texto(pid) for pid, p in processos.items()
                          if isinstance(p, dict) and predicado(p) and inteiro_do_texto(pid) is not None)
            if pids:
                saida.append({"regra": r["id"], "observado": observado, "pids": pids[:20],
                              "total": len(pids)})
                break
    return saida


def pids_do_cruzamento(cruz):
    """PIDs of a crossing in one text, saying how many were left out."""
    pids = cruz.get("pids") or []
    try:
        fora = max(0, int(cruz.get("total") or 0) - len(pids))
    except (TypeError, ValueError):
        fora = 0
    return ", ".join(str(p) for p in pids) + (" (+%d)" % fora if fora else "")


# Violated rules that become findings, one each.
MAX_ACHADOS = 40


def achados(bloco):
    """
    Findings of the evaluation: a violated rule with observed execution (High) and a violated
    high severity rule (Medium). The others stay only in the compliance
    section of the report, so the evaluation does not drown the findings list.
    """
    from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SRC_SCAP,
                                   CONF_CONFIRMED, make_referral)
    if not bloco or bloco.get("situacao") != SITUACAO_CONCLUIDO:
        return []
    perfil = (bloco.get("perfil") or {}).get("id", "")
    cruzadas = dict((c["regra"], c) for c in bloco.get("cruzamentos") or [])
    saida = []
    # [F-677] The rules seen in execution first: they used to depend on the order of the content.
    violadas = [r for r in bloco.get("regras") or [] if r["resultado"] in FALHAS
                and (r["id"] in cruzadas or r["severidade"] == "high")]
    violadas.sort(key=lambda r: r["id"] not in cruzadas)
    for r in violadas[:MAX_ACHADOS]:
        cruz = cruzadas.get(r["id"])
        titulo = r["titulo"] or r["id"]
        saida.append(Finding(
            title=("Regra de conformidade violada e observada em execucao: %s" % titulo
                   if cruz else "Regra de conformidade de severidade alta violada: %s"
                   % titulo),
            severity=SEV_HIGH if cruz else SEV_MEDIUM,
            source=SRC_SCAP, category="compliance", target=r["id"],
            description=(
                "O OpenSCAP avaliou a regra '%s' do perfil '%s' com resultado '%s'.%s"
                % (r["id"], perfil, r["resultado"],
                   (" A captura viu %s (PID %s): o desvio da politica esta em uso, "
                    "nao e so configuracao." % (cruz["observado"],
                                                pids_do_cruzamento(cruz)))
                   if cruz else "")),
            evidence={"regra": r["id"], "perfil": perfil, "resultado": r["resultado"],
                      "severidade_scap": r["severidade"], "cce": r.get("cce", ""),
                      **({"observado": cruz["observado"], "pids": cruz["pids"], "total_pids": cruz.get("total", len(cruz["pids"]))}
                         if cruz else {})},
            recommendation=("O script de correcao gerado pelo OpenSCAP para esta "
                            "avaliacao esta na tela de conformidade do host; a "
                            "ferramenta nao o executa."),
            confidence=CONF_CONFIRMED,
            referral=make_referral(
                "revisao da configuracao do host contra o perfil %s" % perfil,
                "o OpenSCAP mediu a regra como %s" % r["resultado"],
                "regra %s" % r["id"])))
    fora = violadas[MAX_ACHADOS:]
    if fora:
        em_uso = sum(1 for r in fora if r["id"] in cruzadas)
        saida.append(Finding(
            title="Compliance findings left out of the list: %d" % len(fora),
            severity=SEV_HIGH if em_uso else SEV_MEDIUM, source=SRC_SCAP, category="compliance", target=perfil,
            description="The evaluation violated more rules than the %d that become findings. %d of the others were "
                        "seen in execution. All of them are in the compliance section of the report." % (
                            MAX_ACHADOS, em_uso),
            evidence={"fora": len(fora), "fora_em_execucao": em_uso, "regras": [r["id"] for r in fora[:100]]},
            recommendation="Open the compliance section of the report, or the compliance screen of the host.",
            confidence=CONF_CONFIRMED,
            referral=make_referral("revisao da configuracao do host contra o perfil %s" % perfil,
                                   "o OpenSCAP mediu %d regras violadas alem do limite da lista" % len(fora),
                                   "tela de conformidade do host")))
    return saida


# ------------------------------------------------------------------------------
# SERVIDOR: RODADAS E DERIVA (C-065)
# ------------------------------------------------------------------------------
def _ler_resumo(texto):
    """[F-709] The stored run in the types the screens expect, also when an earlier version stored it."""
    from src.core.forma_da_captura import RESUMO_SCAP, sanear_bloco
    try:
        return sanear_bloco(json.loads(texto), RESUMO_SCAP)
    except (TypeError, ValueError):
        return {}


def resumo_para_guardar(bloco):
    """What the server keeps of a run (without the remediations, which are kept apart)."""
    from src.core.forma_da_captura import CAPTURA, sanear_bloco
    bloco = sanear_bloco(dict(bloco), CAPTURA["scap"])
    regras = [r for r in bloco.get("regras") or [] if r.get("id") and r.get("resultado")]
    return {"perfil": (bloco.get("perfil") or {}).get("id", ""),
            # Default profile requested and replaced (empty when there was no replacement).
            "perfil_pedido": (bloco.get("perfil") or {}).get("pedido", ""),
            "datastream": os.path.basename((bloco.get("datastream") or {}).get("caminho") or ""),
            "contagem": bloco.get("contagem") or {},
            "regras": dict((r["id"], r["resultado"]) for r in regras),
            "cruzamentos": len(bloco.get("cruzamentos") or []),
            # Title and severity only of the violated ones, for the screen table without
            # keeping the text of the hundreds of passed rules.
            "detalhes": dict((r["id"], {"t": r.get("titulo") or "",
                                        "s": r.get("severidade") or "unknown"})
                             for r in regras if r["resultado"] in FALHAS),
            "vistas": sorted(set(c.get("regra") for c in bloco.get("cruzamentos") or []
                                 if c.get("regra"))),
            "pontuacao": bloco.get("pontuacao")}


def deriva(anterior, atual):
    """
    Result changes between two runs of the same profile: rules that
    started failing, that passed again, new and removed.
    """
    antes = (anterior or {}).get("regras") or {}
    agora = (atual or {}).get("regras") or {}
    passou_a_falhar = sorted(r for r, v in agora.items()
                             if v in FALHAS and antes.get(r) == "pass")
    voltou_a_passar = sorted(r for r, v in agora.items()
                             if v == "pass" and antes.get(r) in FALHAS)
    return {"passou_a_falhar": passou_a_falhar, "voltou_a_passar": voltou_a_passar,
            "novas": sorted(set(agora) - set(antes)),
            "removidas": sorted(set(antes) - set(agora))}


MAX_RODADAS = 100


class ScapStore(object):
    """Compliance runs per agent, stored at ingestion."""

    def __init__(self, db_path):
        from src.core import sqldb
        self._sqldb = sqldb
        self.db_path = db_path
        try:
            conn = sqldb.conectar(db_path)
            try:
                conn.execute(sqldb.ddl("""
                    CREATE TABLE IF NOT EXISTS scap_runs (
                        id {ID_AUTO},
                        agent_uuid TEXT NOT NULL,
                        capture_id INTEGER,
                        ts REAL NOT NULL,
                        perfil TEXT,
                        resumo TEXT NOT NULL,
                        correcoes TEXT
                    )""", sqldb.motor_da_conexao(conn)))
                conn.execute("CREATE INDEX IF NOT EXISTS idx_scap_agente "
                             "ON scap_runs (agent_uuid, ts)")
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            LOG.error("[SCAP] Esquema falhou: %s", exc)

    def add(self, agent_uuid, capture_id, bloco):
        """Stores the finished run; returns True when it stored it."""
        if not isinstance(bloco, dict) or bloco.get("situacao") != SITUACAO_CONCLUIDO:
            return False
        resumo = resumo_para_guardar(bloco)
        correcoes = dict((t, c) for t, c in (bloco.get("correcoes") or {}).items()
                         if isinstance(c, dict) and "texto" in c)
        conn = self._sqldb.conectar(self.db_path)
        try:
            # The step is repeated after a stop of the server: one row per capture.
            conn.execute("DELETE FROM scap_runs WHERE agent_uuid = ? AND capture_id = ?",
                         (agent_uuid, capture_id))
            conn.execute("INSERT INTO scap_runs (agent_uuid, capture_id, ts, perfil, resumo, "
                         "correcoes) VALUES (?, ?, ?, ?, ?, ?)",
                         (agent_uuid, capture_id, float(bloco.get("pedido_em") or time.time()),
                          resumo["perfil"], json.dumps(resumo), json.dumps(correcoes)))
            # [AUD-140] Retention: scap_runs grew without limit (each run carries
            # the remediation scripts, up to 512 KB each).
            conn.execute("DELETE FROM scap_runs WHERE agent_uuid = ? AND id NOT IN "
                         "(SELECT id FROM scap_runs WHERE agent_uuid = ? ORDER BY id DESC "
                         "LIMIT %d)" % MAX_RODADAS, (agent_uuid, agent_uuid))
            conn.commit()
        finally:
            conn.close()
        return True

    def rodadas(self, agent_uuid, limite=50):
        """Runs of the agent, from the newest to the oldest (without remediations)."""
        conn = self._sqldb.conectar(self.db_path)
        try:
            linhas = conn.execute(
                "SELECT id, capture_id, ts, perfil, resumo FROM scap_runs "
                "WHERE agent_uuid = ? ORDER BY ts DESC, id DESC LIMIT ?",
                (agent_uuid, int(limite))).fetchall()
        finally:
            conn.close()
        saida = []
        for l in linhas:
            resumo = _ler_resumo(l["resumo"])
            saida.append({"id": l["id"], "capture_id": l["capture_id"], "ts": l["ts"],
                          "perfil": l["perfil"], "resumo": resumo})
        return saida

    def perfis_avaliados(self):
        """[F-738] Every profile that has a run, for the filter of the reports."""
        conn = self._sqldb.conectar(self.db_path)
        try:
            return [r[0] for r in conn.execute("SELECT DISTINCT perfil FROM scap_runs").fetchall() if r[0]]
        finally:
            conn.close()

    def rodadas_de_todos_os_hosts(self, desde=None, ate=None, limite=5000):
        """
        Runs of all agents in a single query, from the newest to the
        oldest (tiebreak by id), with the period applied in SQL (F-464).
        """
        condicoes, params = [], []
        if desde is not None:
            condicoes.append("ts >= ?")
            params.append(float(desde))
        if ate is not None:
            condicoes.append("ts <= ?")
            params.append(float(ate))
        onde = (" WHERE " + " AND ".join(condicoes)) if condicoes else ""
        conn = self._sqldb.conectar(self.db_path)
        try:
            linhas = conn.execute(
                "SELECT id, agent_uuid, capture_id, ts, perfil, resumo FROM scap_runs%s "
                "ORDER BY ts DESC, id DESC LIMIT ?" % onde,
                tuple(params) + (int(limite),)).fetchall()
        finally:
            conn.close()
        saida = []
        for l in linhas:
            resumo = _ler_resumo(l["resumo"])
            saida.append({"id": l["id"], "agent_uuid": l["agent_uuid"],
                          "capture_id": l["capture_id"], "ts": l["ts"],
                          "perfil": l["perfil"], "resumo": resumo})
        return saida

    def correcao(self, agent_uuid, rodada_id, tipo):
        """Remediation script generated by OpenSCAP in a run, or None."""
        if tipo not in TIPOS_DE_CORRECAO:
            return None
        conn = self._sqldb.conectar(self.db_path)
        try:
            l = conn.execute("SELECT correcoes FROM scap_runs WHERE id = ? AND agent_uuid = ?",
                             (int(rodada_id), agent_uuid)).fetchone()
        finally:
            conn.close()
        if not l:
            return None
        try:
            return (json.loads(l["correcoes"] or "{}") or {}).get(tipo)
        except ValueError:
            return None
