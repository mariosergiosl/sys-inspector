# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/scap.py
# DESCRIPTION: Conformidade pelo OpenSCAP (C-060 a C-066).
#
#              No agente: roda o oscap sob pedido do painel (nunca a cada
#              captura), com o conteudo SCAP instalado no host
#              (scap-security-guide), guarda o ARF comprimido no proprio host
#              com o SHA-256 e manda na captura so o resultado por regra, o
#              script de correcao que o PROPRIO OpenSCAP gera (oferecido para
#              baixar, nunca executado: D-050) e o cruzamento das regras
#              violadas com o que a captura observou em execucao (C-066).
#
#              O ARF de um perfil tem de 7 a 23 MB (medido na .161 em
#              2026-12-01): transporta-lo em cada captura passaria da fronteira
#              de aquisicao (D-032). O hash identifica o ARF guardado; quem
#              precisar dele busca no host.
#
#              No servidor: guarda cada rodada (ScapStore) para medir a deriva
#              entre rodadas do mesmo perfil (C-065).
#
#              Interface medida, nao suposta (2026-12-01, .161, oscap 1.3.6,
#              scap-security-guide 0.1.80): o oscap devolve 0 quando tudo passa
#              ou nao se aplica, 2 quando alguma regra falha e 1 em erro; o
#              datastream do SLE 15 referencia o OVAL de patches da SUSE como
#              recurso remoto, que o oscap pula sem --fetch-remote-resources e
#              avisa na saida de erro.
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

LOG = logging.getLogger("Scap")

DIR_SSG = "/usr/share/xml/scap/ssg/content"
PERFIL_PADRAO = "standard"
# [Rodada 44] Pedido com o perfil padrao que o conteudo do host nao traz (o
# conteudo do RHEL 9 e 10, Alma e Rocky, nao tem 'standard'): o agente usa o
# primeiro desta lista que existir, e grava qual foi pedido. Perfil escolhido
# na tela (diferente do padrao) continua recusado com a lista dos disponiveis.
PERFIS_DE_RESERVA = ("standard", "cis_server_l1", "cis_level1_server", "cis", "pci-dss", "pci-dss-4")
PREFIXO_PERFIL = "xccdf_org.ssgproject.content_profile_"
PREFIXO_REGRA = "xccdf_org.ssgproject.content_rule_"
NS_XCCDF = "http://checklists.nist.gov/xccdf/1.2"
TIMEOUT_PADRAO = 1800
TETO_CORRECAO = 512 * 1024
TIPOS_DE_CORRECAO = ("bash", "ansible")
EXTENSAO = {"bash": "sh", "ansible": "yml"}
_PERFIL_VALIDO = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
_REMOTO = re.compile(r"Skipping '(https?://[^']+)'")

SITUACAO_CONCLUIDO = "concluido"
SITUACAO_NAO_EXECUTADO = "nao_executado"
SITUACAO_FALHOU = "falhou"

FALHAS = ("fail", "error")
SEVERIDADES = ("high", "medium", "low", "unknown")


# ------------------------------------------------------------------------------
# CONTEUDO E PERFIS (C-060, C-061)
# ------------------------------------------------------------------------------
def ler_os_release(caminho="/etc/os-release"):
    """Campos de /etc/os-release em minusculas, sem aspas."""
    campos = {}
    try:
        with open(caminho) as arq:
            for linha in arq:
                chave, sep, valor = linha.strip().partition("=")
                if sep:
                    campos[chave.lower()] = valor.strip().strip('"').strip("'")
    except OSError:
        pass
    return campos


def candidatos_de_datastream(os_release):
    """Nomes ssg-<produto>-ds.xml, na ordem de preferencia, para a distribuicao."""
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
        # O scap-security-guide do Rocky publica 'ssg-rl9-ds.xml' (medido no Rocky 9.9).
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
    """Arquivos de conteudo que o agente procura e os que a pasta tem."""
    os_release = os_release if os_release is not None else ler_os_release()
    try:
        presentes = sorted(n for n in os.listdir(dir_ssg) if n.endswith("-ds.xml"))
    except OSError:
        presentes = []
    return {"esperados": candidatos_de_datastream(os_release), "presentes": presentes,
            "pasta": dir_ssg}


# [F-480] Motivos e instrucoes que o agente grava: molde (chave do catalogo,
# em portugues sem acento) e partes, ao lado do texto montado. O servidor monta
# no idioma do pedido (textos_do_agente.no_idioma); o texto montado continua o
# mesmo de antes, e a captura antiga casa com o molde pelo catalogo.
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
    """Molde e partes da instrucao de conteudo instalado sem o arquivo desta versao."""
    if esperados:
        return INSTRUCAO_SEM_CONTEUDO_DA_VERSAO, [", ".join(esperados), dir_ssg, ", ".join(presentes)]
    return INSTRUCAO_SEM_CONTEUDO_DA_VERSAO_NENHUM, [dir_ssg, ", ".join(presentes)]


def sem_conteudo_da_versao(esperados, presentes, dir_ssg=DIR_SSG):
    """
    Frase para o caso em que o pacote de conteudo esta instalado mas nao traz o
    arquivo desta versao da distribuicao (Debian 13 com ssg-debian 0.1.76, que
    traz so Debian 11 e 12, medido em 2026-12-04): reinstalar nao resolve.
    [F-480] No idioma do pedido (o agente, sem pedido, fica em portugues).
    """
    from src.core.i18n import t
    molde, partes = _partes_sem_conteudo(esperados, presentes, dir_ssg)
    return t(molde) % tuple(partes)


def _motivo(bloco, molde, *partes):
    """[F-480] Grava o motivo montado e, ao lado, o molde e as partes."""
    from src.core.textos_do_agente import gravar
    gravar(bloco, "motivo", molde, *partes)
    return bloco


def datastream_do_host(os_release, dir_ssg=DIR_SSG):
    """Caminho do datastream do host, ou None quando o conteudo nao esta instalado."""
    for nome in candidatos_de_datastream(os_release):
        caminho = os.path.join(dir_ssg, nome)
        if os.path.isfile(caminho):
            return caminho
    return None


def ler_perfis(saida):
    """[(id, titulo)] da saida de 'oscap info --profiles'."""
    perfis = []
    for linha in (saida or "").splitlines():
        ident, sep, titulo = linha.partition(":")
        if sep and ident.startswith("xccdf_"):
            perfis.append((ident.strip(), titulo.strip()))
    return perfis


def resolver_perfil(pedido, perfis):
    """Id completo do perfil pedido (aceita o nome curto, como 'stig'), ou None."""
    pedido = (pedido or PERFIL_PADRAO).strip()
    if not _PERFIL_VALIDO.match(pedido):
        return None
    ids = [p[0] for p in perfis]
    for candidato in (pedido, PREFIXO_PERFIL + pedido):
        if candidato in ids:
            return candidato
    return None


def perfil_de_reserva(perfis):
    """Id completo do primeiro perfil de PERFIS_DE_RESERVA presente no conteudo, ou None."""
    for nome in PERFIS_DE_RESERVA:
        achado = resolver_perfil(nome, perfis)
        if achado:
            return achado
    return None


def nome_curto(ident, prefixo):
    """Id sem o prefixo do projeto SSG."""
    return ident[len(prefixo):] if ident and ident.startswith(prefixo) else (ident or "")


# ------------------------------------------------------------------------------
# EXECUCAO
# ------------------------------------------------------------------------------
def _rodar(cmd, timeout):
    """(rc, stdout, stderr), com prioridade baixa; mata e recolhe no tempo esgotado."""
    if shutil.which("nice"):
        cmd = ["nice", "-n", "10"] + list(cmd)
    # [AUD-136] Grupo de processos proprio: no tempo esgotado o sinal vai ao
    # grupo inteiro (o oscap e as sondas que ele abriu), nao so ao primeiro.
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, start_new_session=True)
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
    ARF comprimido em <pasta_dados>/scap/, mantidos os 'manter' mais recentes.
    Devolve (caminho, sha256 do comprimido) ou (None, None) com manter=0.
    """
    if manter <= 0 or not pasta_dados:
        return None, None
    destino_dir = os.path.join(pasta_dados, "scap")
    os.makedirs(destino_dir, mode=0o700, exist_ok=True)
    nome = "%s-%s.arf.xml.xz" % (time.strftime("%Y%m%dT%H%M%S"),
                                 re.sub(r"[^A-Za-z0-9_.-]", "_", perfil_curto))
    destino = os.path.join(destino_dir, nome)
    # [AUD-140] Criado aqui, 0600, sem seguir link plantado com o mesmo nome:
    # o lzma.open por caminho abria o que estivesse no lugar.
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
    """Texto do script gerado pelo OpenSCAP, com teto declarado."""
    tamanho = os.path.getsize(caminho)
    with open(caminho, "rb") as arq:
        bruto = arq.read(TETO_CORRECAO)
    return {"texto": bruto.decode("utf-8", "replace"), "tamanho": tamanho,
            "truncado": tamanho > TETO_CORRECAO,
            "sha256": hashlib.sha256(bruto).hexdigest() if tamanho <= TETO_CORRECAO
            else _sha256(caminho)}


def _soltar(elem, pilha):
    """Limpa o elemento e o tira do pai (iterparse com pilha de abertos)."""
    elem.clear()
    if pilha:
        try:
            pilha[-1].remove(elem)
        except ValueError:
            pass


def ler_arf(caminho):
    """
    Resultado por regra do ARF (C-063): {regras, contagem, inicio, fim,
    pontuacao}. Lido aos pedacos (iterparse): o ARF passa de 20 MB.
    """
    titulos, idents, regras = {}, {}, []
    inicio = fim = pontuacao = None

    def tag(nome):
        return "{%s}%s" % (NS_XCCDF, nome)
    pilha = []
    for evento, elem in ET.iterparse(caminho, events=("start", "end")):
        # [AUD-136] O pai continua guardando o filho limpo; sem tirar o filho
        # do pai, o ARF inteiro (7 a 23 MB) ficava na memoria.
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
            # O ARF lista todas as regras do conteudo; as fora do perfil so
            # entram na contagem (medido: centenas por avaliacao).
            continue
        saida.append({"id": nome_curto(ident, PREFIXO_REGRA), "resultado": resultado,
                      "severidade": severidade if severidade in SEVERIDADES else "unknown",
                      "titulo": titulos.get(ident, ""), "cce": idents.get(ident, "")})
    return {"regras": saida, "contagem": contagem, "inicio": inicio, "fim": fim,
            "pontuacao": pontuacao}


def ler_resultado_oval(caminho):
    """Definicoes OVAL com resultado 'true' (C-062): [{id, classe, titulo}]."""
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
    [C-060] Avalia o host com o oscap. Devolve o bloco 'scap' da captura,
    sempre com 'situacao' (concluido, nao_executado, falhou) e o motivo.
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
        # Perfil padrao ausente neste conteudo; o que rodou esta em "id".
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
        # [C-064, D-050] Script de correcao do PROPRIO OpenSCAP, para baixar;
        # a ferramenta nunca o executa.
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
    """[C-062] Definicoes OVAL de um arquivo local (daemon.scap.oval_file)."""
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
# CRUZAMENTO COM A EXECUCAO OBSERVADA (C-066)
# ------------------------------------------------------------------------------
_GRAVAVEIS = ("/tmp/", "/dev/shm/", "/var/tmp/")


def _de_gravavel(p):
    cmd = (p.get("cmd") or "").split()
    return "UNSAFE" in (p.get("context_tags") or []) or bool(
        cmd and cmd[0].startswith(_GRAVAVEIS))


def _root_por_ssh(p):
    return "SSH" in (p.get("context_tags") or []) and str(p.get("uid")) == "0"


def _com_sinal(*sinais):
    return lambda p: any(s in (p.get("context_tags") or []) for s in sinais)


def _rodando(nome):
    return lambda p: os.path.basename(((p.get("cmd") or "").split() or [""])[0]) == nome


# (padrao da regra, o que foi observado, predicado sobre o processo)
CRUZAMENTOS = (
    (re.compile(r"mount_option_(tmp|dev_shm|var_tmp)_noexec"),
     "programa executado de diretorio gravavel", _de_gravavel),
    (re.compile(r"sshd_disable_root_login"), "sessao SSH como root", _root_por_ssh),
    (re.compile(r"file_permissions_unauthorized_s[ug]id|setuid"),
     "bit setuid ou setgid aplicado em execucao", _com_sinal("SETID_BIT")),
    (re.compile(r"sysctl_kernel_yama_ptrace_scope"),
     "acesso a memoria de outro processo", _com_sinal("MEM_ACCESS")),
    # So a regra que proibe QUALQUER carga: as kernel_module_<nome>_disabled
    # tratam de um modulo especifico, e o sinal KMOD_LOAD nao diz qual foi.
    (re.compile(r"sysctl_kernel_modules_disabled"),
     "carga de modulo de kernel", _com_sinal("KMOD_LOAD")),
    (re.compile(r"sysctl_kernel_kexec_load_disabled"),
     "kexec chamado", _com_sinal("KEXEC_LOAD")),
    (re.compile(r"sysctl_kernel_unprivileged_bpf_disabled"),
     "uso de BPF", _com_sinal("BPF_USE")),
)


def _cruzamento_de_servico(regra):
    """service_<x>_disabled e package_<x>_removed: o proprio <x> em execucao."""
    m = re.match(r"(?:service_([A-Za-z0-9_.-]+)_disabled|package_([A-Za-z0-9_.+-]+)_removed)$",
                 regra)
    if not m:
        return None
    nome = m.group(1) or m.group(2)
    return ("%s em execucao" % nome, _rodando(nome))


def cruzar_com_execucao(bloco, processos):
    """
    [C-066] Regras violadas cujo assunto foi visto acontecendo na captura:
    o desvio deixa de ser hipotetico. [{regra, observado, pids}]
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
            pids = sorted(int(pid) for pid, p in processos.items()
                          if isinstance(p, dict) and predicado(p) and str(pid).isdigit())
            if pids:
                saida.append({"regra": r["id"], "observado": observado, "pids": pids[:20]})
                break
    return saida


def achados(bloco):
    """
    Findings da avaliacao: regra violada com execucao observada (High) e regra
    de severidade alta violada (Medium). As demais ficam so na secao de
    conformidade do relatorio, para a avaliacao nao afogar a lista de achados.
    """
    from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SRC_SCAP,
                                   CONF_CONFIRMED, make_referral)
    if not bloco or bloco.get("situacao") != SITUACAO_CONCLUIDO:
        return []
    perfil = (bloco.get("perfil") or {}).get("id", "")
    cruzadas = dict((c["regra"], c) for c in bloco.get("cruzamentos") or [])
    saida = []
    for r in bloco.get("regras") or []:
        if r["resultado"] not in FALHAS:
            continue
        cruz = cruzadas.get(r["id"])
        if not cruz and r["severidade"] != "high":
            continue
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
                                                ", ".join(str(p) for p in cruz["pids"])))
                   if cruz else "")),
            evidence={"regra": r["id"], "perfil": perfil, "resultado": r["resultado"],
                      "severidade_scap": r["severidade"], "cce": r.get("cce", ""),
                      **({"observado": cruz["observado"], "pids": cruz["pids"]}
                         if cruz else {})},
            recommendation=("O script de correcao gerado pelo OpenSCAP para esta "
                            "avaliacao esta na tela de conformidade do host; a "
                            "ferramenta nao o executa."),
            confidence=CONF_CONFIRMED,
            referral=make_referral(
                "revisao da configuracao do host contra o perfil %s" % perfil,
                "o OpenSCAP mediu a regra como %s" % r["resultado"],
                "regra %s" % r["id"])))
        if len(saida) >= 40:
            break
    return saida


# ------------------------------------------------------------------------------
# SERVIDOR: RODADAS E DERIVA (C-065)
# ------------------------------------------------------------------------------
def resumo_para_guardar(bloco):
    """O que o servidor guarda de uma rodada (sem as correcoes, que ficam a parte)."""
    return {"perfil": (bloco.get("perfil") or {}).get("id", ""),
            # [Rodada 44] Perfil padrao pedido e trocado (vazio quando nao houve troca).
            "perfil_pedido": (bloco.get("perfil") or {}).get("pedido", ""),
            "datastream": os.path.basename((bloco.get("datastream") or {}).get("caminho", "")),
            "contagem": bloco.get("contagem") or {},
            "regras": dict((r["id"], r["resultado"]) for r in bloco.get("regras") or []),
            "cruzamentos": len(bloco.get("cruzamentos") or []),
            # Titulo e severidade so das violadas, para a tabela da tela sem
            # guardar o texto das centenas de regras aprovadas.
            "detalhes": dict((r["id"], {"t": r.get("titulo") or "",
                                        "s": r.get("severidade") or "unknown"})
                             for r in bloco.get("regras") or [] if r.get("resultado") in FALHAS),
            "vistas": sorted(set(c.get("regra") for c in bloco.get("cruzamentos") or []
                                 if c.get("regra"))),
            "pontuacao": bloco.get("pontuacao")}


def deriva(anterior, atual):
    """
    Mudancas de resultado entre duas rodadas do mesmo perfil: regras que
    passaram a falhar, que voltaram a passar, novas e removidas.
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
    """Rodadas de conformidade por agente, gravadas na ingestao."""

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
        """Grava a rodada concluida; devolve True quando gravou."""
        if not isinstance(bloco, dict) or bloco.get("situacao") != SITUACAO_CONCLUIDO:
            return False
        resumo = resumo_para_guardar(bloco)
        correcoes = dict((t, c) for t, c in (bloco.get("correcoes") or {}).items()
                         if isinstance(c, dict) and "texto" in c)
        conn = self._sqldb.conectar(self.db_path)
        try:
            conn.execute("INSERT INTO scap_runs (agent_uuid, capture_id, ts, perfil, resumo, "
                         "correcoes) VALUES (?, ?, ?, ?, ?, ?)",
                         (agent_uuid, capture_id, float(bloco.get("pedido_em") or time.time()),
                          resumo["perfil"], json.dumps(resumo), json.dumps(correcoes)))
            # [AUD-140] Retencao: o scap_runs crescia sem limite (cada rodada leva
            # os scripts de correcao, ate 512 KB cada).
            conn.execute("DELETE FROM scap_runs WHERE agent_uuid = ? AND id NOT IN "
                         "(SELECT id FROM scap_runs WHERE agent_uuid = ? ORDER BY id DESC "
                         "LIMIT %d)" % MAX_RODADAS, (agent_uuid, agent_uuid))
            conn.commit()
        finally:
            conn.close()
        return True

    def rodadas(self, agent_uuid, limite=50):
        """Rodadas do agente, da mais recente para a mais antiga (sem correcoes)."""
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
            try:
                resumo = json.loads(l["resumo"])
            except ValueError:
                resumo = {}
            saida.append({"id": l["id"], "capture_id": l["capture_id"], "ts": l["ts"],
                          "perfil": l["perfil"], "resumo": resumo})
        return saida

    def rodadas_de_todos_os_hosts(self, desde=None, ate=None, limite=5000):
        """
        Rodadas de todos os agentes numa consulta so, da mais recente para a
        mais antiga (desempate por id), com o periodo aplicado no SQL (F-464).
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
            try:
                resumo = json.loads(l["resumo"])
            except ValueError:
                resumo = {}
            saida.append({"id": l["id"], "agent_uuid": l["agent_uuid"],
                          "capture_id": l["capture_id"], "ts": l["ts"],
                          "perfil": l["perfil"], "resumo": resumo})
        return saida

    def correcao(self, agent_uuid, rodada_id, tipo):
        """Script de correcao gerado pelo OpenSCAP numa rodada, ou None."""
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
