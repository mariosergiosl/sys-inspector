# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/catalogo.py
# DESCRIPTION: Reports catalogue (F-464 to F-467, D-052 to D-058).
#
#              Each report receives the sources (src/reports/fontes.py, or an
#              object with the same attributes in the tests) and the common filters,
#              and returns a Relatorio. A missing source, a ceiling reached or a filter
#              that does not apply become a row in the transparency block (D-020),
#              never an exception nor an empty table without explanation.
#
#              The reports of a single capture (executive, forensic,
#              comparison, three layers) already exist on the host page: the
#              catalogue lists them with the address, without generating another version.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import calendar
import datetime
import json
import time

from src.exporters.estilo_comum import primeiros
from src.reports.modelo import Relatorio, TextoDoServidor, agente_passa, instante_passa
from src.core.entrada_do_agente import inteiro_tolerante, real_tolerante
from src.reports.saidas import data_legivel
from src.core.ocsf import evento as evento_ocsf, nome_da_tecnica, tatica

_SEVERIDADES = ("critical", "high", "medium", "low")
_GRAVES = ("critical", "high")

# Audience groups, in screen order.
GRUPOS = (("gestao", "Diretoria e gestao"),
          ("grc", "Auditoria, GRC e protecao de dados"),
          ("soc", "SOC e resposta a incidente"),
          ("vuln", "Gestao de vulnerabilidades"),
          ("ops", "Operacoes e infraestrutura"),
          ("pericia", "Pericia"),
          ("troca", "Intercambio com outras ferramentas"))

# Read ceilings; when reached, the report says so.
TETO_EVENTOS = 5000
TETO_ACESSOS = 1000
TETO_COMANDOS = 1000
TETO_HISTORICO = 20000
TETO_CUSTODIA = 5000
# Default limit of rodadas_de_todos_os_hosts (src/core/scap.py).
TETO_RODADAS_SCAP = 5000
# Ceiling of records read per host in the custody certificate (AUD-191).
TETO_SERIE_CUSTODIA = 200000
SEM_PERIODO = "Este relatorio mostra o estado atual: o filtro de periodo nao se aplica."
# Default window when the period was not given (AUD-182): without it the whole
# timeline became hundreds of pages.
UM_DIA = 86400.0
UMA_SEMANA = 7 * UM_DIA


# ------------------------------------------------------------------------------
# Apoio
# ------------------------------------------------------------------------------
def epoch(valor):
    """
    Instant as epoch: a number goes straight through; the text "YYYY-MM-DD HH:MM:SS" is the
    last_seen written by CURRENT_TIMESTAMP, in UTC on both engines (F-413).
    An unreadable value becomes None.
    """
    if valor is None or valor == "":
        return None
    if isinstance(valor, (int, float)):
        return float(valor)
    try:
        return float(valor)
    except (TypeError, ValueError):
        pass
    try:
        momento = datetime.datetime.strptime(str(valor), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return float(calendar.timegm(momento.timetuple()))


def _fonte(fontes, nome):
    return getattr(fontes, nome, None)


def _com_janela(rel, filtros, segundos, agora, rotulo):
    """
    Filters with "desde" filled in when no period was given; the
    report says which window it used.
    """
    if filtros.get("desde") is not None or filtros.get("ate") is not None:
        return filtros
    agora = time.time() if agora is None else agora
    rel.avisar("Sem periodo informado: %s (de %s ate agora). Informe Desde e Ate para "
               "outro intervalo.", rotulo, data_legivel(agora - segundos), dado=(1,))
    novo = dict(filtros)
    novo["desde"] = agora - segundos
    return novo


def duracao_legivel(segundos):
    """Seconds as short text: 45 s, 12 min, 5 h, 3 d."""
    try:
        s_ = float(segundos)
    except (TypeError, ValueError):
        return segundos
    for limite, div, sufixo in ((60, 1, "s"), (3600, 60, "min"), (86400, 3600, "h")):
        if abs(s_) < limite:
            return "%d %s" % (round(s_ / div), sufixo)
    return "%.1f d" % (s_ / 86400.0) if abs(s_) < 10 * 86400 else "%d d" % round(s_ / 86400.0)


def tamanho_legivel(octetos):
    """Bytes as short text: 512 B, 20 MB, 1.5 GB."""
    try:
        b = float(octetos)
    except (TypeError, ValueError):
        return octetos
    for unidade in ("B", "KB", "MB", "GB"):
        if abs(b) < 1024 or unidade == "GB":
            return ("%d %s" % (b, unidade)) if unidade == "B" else ("%.1f %s" % (b, unidade)).replace(
                ".0 ", " ")
        b /= 1024.0
    return octetos


def _agentes(fontes, filtros):
    """(filtered agents, labels) from the db; empty lists without a db."""
    db = _fonte(fontes, "db")
    if db is None:
        return [], {}
    etiquetas = db.get_agent_labels() or {}
    return [a for a in (db.get_fleet_status() or [])
            if agente_passa(a, etiquetas, filtros)], etiquetas


def _uuids_filtrados(fontes, filtros):
    """
    UUIDs that meet the host and label filters, by the same criterion
    as the Hosts screen, or None when none of these filters was requested (all pass).
    That way "Host ou UUID" accepts the host name in any report.
    """
    if not any(filtros.get(c) for c in ("agente", "ambiente", "criticidade", "dono")):
        return None
    return set(a.get("uuid") for a in _agentes(fontes, filtros)[0])


def _nomes(fontes):
    db = _fonte(fontes, "db")
    if db is None:
        return {}
    return dict((a.get("uuid"), _nome(a)) for a in (db.get_fleet_status() or []))


def _pacote_legivel(pacote):
    """
    [AUD-220] Package of the vulnerability row (vulndb.cruzar stores a dict with
    name, arch, installed and fixed_in) as text: "name version (fix: X)".
    """
    if not isinstance(pacote, dict):
        return str(pacote)
    texto = " ".join(str(pacote.get(c)) for c in ("nome", "instalado") if pacote.get(c)) or "?"
    if pacote.get("corrigido_em"):
        texto += " (fix: %s)" % pacote["corrigido_em"]
    return texto


def _nome(agente):
    return agente.get("hostname") or agente.get("uuid") or ""


def _contagem_findings(agente):
    achados = agente.get("findings") or {}
    if not isinstance(achados, dict):
        return dict((s, 0) for s in _SEVERIDADES)
    baixo = dict((str(k).lower(), v) for k, v in achados.items())
    return dict((s, inteiro_tolerante(baixo.get(s))) for s in _SEVERIDADES)


def _sem_contato(agente, agora):
    """Same rule as the Hosts screen (metricas._agente_ativo): two cycles, or 90 s."""
    visto = epoch(agente.get("last_seen"))
    if visto is None:
        return True
    from src.core.metricas import _agente_ativo
    return not _agente_ativo(agente, agora, lambda _v: visto)[1]


def _sem_banco(rel, fontes):
    if _fonte(fontes, "db") is None:
        rel.avisar("Banco do servidor indisponivel: nenhum host listado.")
        return True
    return False


def _eventos(rel, fontes, filtros, tipos=None):
    """Events of the period and of the filtered hosts (declared ceiling)."""
    ev = _fonte(fontes, "events")
    if ev is None:
        rel.avisar("Linha do tempo de eventos indisponivel.")
        return []
    uuids = _uuids_filtrados(fontes, filtros)
    # [REV-033] Hosts and types go into the query, before the ceiling.
    lidos = ev.timeline(inicio=filtros.get("desde"), fim=filtros.get("ate"),
                        limit=TETO_EVENTOS, agentes=uuids, tipos=tipos) or []
    rel.teto_de_eventos = len(lidos) >= TETO_EVENTOS
    if rel.teto_de_eventos:
        rel.avisar("Teto de %d eventos atingido: o periodo foi lido a partir do mais "
                   "recente. Estreite o periodo para ver o inicio." % TETO_EVENTOS)
    return [e for e in lidos
            if (uuids is None or e.get("agent_uuid") in uuids)
            and (tipos is None or e.get("type") in tipos)]


def _instante_evento(e):
    return e.get("corrected_ts") if e.get("corrected_ts") is not None else e.get("ts")


def _capturas(rel, fontes, filtros, chave, eventos_no_periodo=False):
    """
    [(agent, capture_id, instant, data)] of the last full capture of each
    filtered host, decrypted with the access recorded. Declares what did not open.
    """
    from src.reports.fontes import TETO_DE_HOSTS_DECIFRADOS
    rel.avisar("Este relatorio decifra a ultima captura completa de cada host; cada "
               "abertura fica no registro de acessos a evidencia.")
    if not hasattr(fontes, "ultima_captura") or not (
            getattr(fontes, "pode_decifrar", lambda: True)()):
        rel.avisar("Servidor sem chave privada do analista ou sem registro de acessos: "
                   "nenhuma captura foi decifrada.")
        return []
    agentes, _ = _agentes(fontes, filtros)
    if len(agentes) > TETO_DE_HOSTS_DECIFRADOS:
        rel.avisar("Teto de %d hosts decifrados atingido; filtre por ambiente ou dono."
                   % TETO_DE_HOSTS_DECIFRADOS)
        agentes = agentes[:TETO_DE_HOSTS_DECIFRADOS]
    saida, sem = [], []
    for a in agentes:
        aberta = fontes.ultima_captura(a.get("uuid"), chave)
        if not aberta:
            sem.append(_nome(a))
            continue
        saida.append((a, aberta[0], aberta[1], aberta[2]))
    if sem:
        rel.avisar("Sem captura completa legivel: %s.", ", ".join(sorted(sem)), dado=(0,))
    if filtros.get("desde") is not None or filtros.get("ate") is not None:
        # [F-772] A report that also reads events does follow the period, in that part.
        rel.avisar("O filtro de periodo vale para os eventos; os achados sao os da ultima captura de cada host."
                   if eventos_no_periodo else
                   "O filtro de periodo nao se aplica: vale a ultima captura de cada host.")
    return saida


def _achados(dados):
    return [f for f in (dados or {}).get("findings") or [] if isinstance(f, dict)]


# ------------------------------------------------------------------------------
# Diretoria e gestao
# ------------------------------------------------------------------------------
def panorama_executivo(fontes, filtros, agora=None):
    """Executive risk overview (DIR-01): hosts, findings, compliance, without decrypting."""
    agora = time.time() if agora is None else agora
    rel = Relatorio("panorama", "Panorama executivo de risco", filtros, agora)
    _sem_banco(rel, fontes)
    agentes, _ = _agentes(fontes, filtros)
    totais = dict((s, 0) for s in _SEVERIDADES)
    piores = []
    for a in agentes:
        c = _contagem_findings(a)
        for s in _SEVERIDADES:
            totais[s] += c[s]
        piores.append((c["critical"], c["high"], _nome(a), _nivel_de_alerta(a.get("alert_score"))))
    rel.acrescentar_resumo("Hosts", len(agentes))
    rel.acrescentar_resumo("Hosts em alerta", sum(1 for a in agentes if a.get("is_alert")))
    rel.acrescentar_resumo("Sem contato", sum(1 for a in agentes if _sem_contato(a, agora)))
    rel.acrescentar_resumo("Achados criticos", totais["critical"])
    rel.acrescentar_resumo("Achados altos", totais["high"])
    rel.secao("Hosts com mais achados graves (ultima captura)",
              ["Host", "Criticos", "Altos", "Nivel de alerta"],
              [[n, c, h, s] for c, h, n, s in sorted(piores, key=lambda x: (x[0], x[1]),
                                                     reverse=True)[:15] if c or h],
              pilulas=("Nivel de alerta",), numericas=("Criticos", "Altos"))
    graves = sum(1 for c, h, _n, _s in piores if c or h)
    if graves > 15:
        rel.avisar("Hosts com achados graves: a tabela mostra %d de %d.", 15, graves)
    scap = _fonte(fontes, "scap")
    if scap is not None and hasattr(scap, "rodadas_de_todos_os_hosts"):
        uuids = set(a.get("uuid") for a in agentes)
        nomes = dict((a.get("uuid"), _nome(a)) for a in agentes)
        vistos, linhas = set(), []
        rodadas = scap.rodadas_de_todos_os_hosts() or []
        if len(rodadas) >= TETO_RODADAS_SCAP:
            rel.avisar("Lidas as %d rodadas mais recentes do OpenSCAP: um host com rodada so mais antiga que "
                       "elas nao aparece.", TETO_RODADAS_SCAP)
        for r in rodadas:
            chave = (r.get("agent_uuid"), r.get("perfil"))
            if r.get("agent_uuid") not in uuids or chave in vistos:
                continue
            vistos.add(chave)
            c = (r.get("resumo") or {}).get("contagem") or {}
            linhas.append([nomes.get(r.get("agent_uuid"), r.get("agent_uuid")),
                           r.get("perfil"), (r.get("resumo") or {}).get("pontuacao"),
                           int(c.get("fail") or 0)])
        rel.secao("Conformidade OpenSCAP (ultima rodada por perfil)",
                  ["Host", "Perfil", "Pontuacao", "Regras violadas"], linhas,
                  numericas=("Pontuacao", "Regras violadas"))
    else:
        rel.avisar("Rodadas do OpenSCAP indisponiveis.")
    rel.avisar(SEM_PERIODO)
    rel.avisar("Vulnerabilidades por host ficam no relatorio de priorizacao e no de "
               "evolucao no tempo.")
    return rel


def _nivel_de_alerta(score):
    """alert_score is a bit field (src/core/risk.py): it becomes the named level."""
    if not score:
        return "nada encontrado"
    try:
        from src.core import risk
        return risk.level(int(score)) or "nada encontrado"
    except Exception:
        return "nao avaliado"


def placar_por_grupo(fontes, filtros, agora=None):
    """Placar por grupo, dono e ambiente (DIR-02)."""
    rel = Relatorio("placar", "Placar por grupo, dono e ambiente", filtros, agora)
    _sem_banco(rel, fontes)
    agentes, etiquetas = _agentes(fontes, filtros)
    for campo, titulo in (("ambiente", "Por ambiente"), ("dono", "Por dono"),
                          ("criticidade", "Por criticidade")):
        grupos = {}
        for a in agentes:
            chave = str((etiquetas.get(a.get("uuid")) or {}).get(campo)
                        or TextoDoServidor("(sem etiqueta)"))
            g = grupos.setdefault(chave, dict([("hosts", 0), ("alerta", 0)]
                                              + [(s, 0) for s in _SEVERIDADES]))
            g["hosts"] += 1
            g["alerta"] += 1 if a.get("is_alert") else 0
            for s, n in _contagem_findings(a).items():
                g[s] += n
        linhas = [[TextoDoServidor(k) if k == "(sem etiqueta)" else k, g["hosts"], g["alerta"]]
                  + [g[s] for s in _SEVERIDADES] for k, g in sorted(grupos.items())]
        rel.secao(titulo, [campo.capitalize(), "Hosts", "Em alerta", "Criticos",
                           "Altos", "Medios", "Baixos"], linhas,
                  numericas=("Hosts", "Em alerta", "Criticos", "Altos", "Medios", "Baixos"))
    rel.acrescentar_resumo("Hosts", len(agentes))
    rel.avisar(SEM_PERIODO)
    return rel


# ------------------------------------------------------------------------------
# Auditoria e GRC
# ------------------------------------------------------------------------------
def conformidade_openscap(fontes, filtros, agora=None):
    """OpenSCAP compliance of several hosts and drift (GRC-01), in a single query."""
    rel = Relatorio("conformidade", "Conformidade OpenSCAP de varios hosts e deriva",
                    filtros, agora)
    scap = _fonte(fontes, "scap")
    agentes, _ = _agentes(fontes, filtros)
    nomes = dict((a.get("uuid"), _nome(a)) for a in agentes)
    from src.core.scap import deriva
    por_chave = {}
    if scap is None:
        rel.avisar("Rodadas do OpenSCAP indisponiveis.")
    else:
        rodadas = scap.rodadas_de_todos_os_hosts(filtros.get("desde"), filtros.get("ate")) or []
        if len(rodadas) >= TETO_RODADAS_SCAP:
            rel.avisar("Teto de %d rodadas do OpenSCAP atingido: estreite o periodo."
                       % TETO_RODADAS_SCAP)
        for r in rodadas:
            if r.get("agent_uuid") not in nomes:
                continue
            if filtros.get("perfil") and r.get("perfil") != filtros["perfil"]:
                continue
            por_chave.setdefault((r.get("agent_uuid"), r.get("perfil") or ""), []).append(r)
    resumo_linhas, deriva_linhas, falhas_por_regra = [], [], {}
    for (uuid, perfil), lista in sorted(por_chave.items(), key=lambda x: (nomes[x[0][0]], x[0][1])):
        atual = lista[0]
        resumo = atual.get("resumo") or {}
        contagem = resumo.get("contagem") or {}
        resumo_linhas.append([nomes[uuid], perfil, data_legivel(atual.get("ts")),
                              int(contagem.get("pass") or 0), int(contagem.get("fail") or 0),
                              int(contagem.get("error") or 0), resumo.get("pontuacao")])
        for regra, valor in (resumo.get("regras") or {}).items():
            if valor in ("fail", "error"):
                falhas_por_regra.setdefault(regra, set()).add(nomes[uuid])
        if len(lista) > 1:
            mud = deriva(lista[1].get("resumo"), resumo)
            deriva_linhas.append([nomes[uuid], perfil, data_legivel(lista[1].get("ts")),
                                  data_legivel(atual.get("ts")),
                                  len(mud["passou_a_falhar"]), len(mud["voltou_a_passar"]),
                                  ", ".join(mud["passou_a_falhar"][:20])])
    rel.acrescentar_resumo("Hosts com rodada", len(set(l[0] for l in resumo_linhas)))
    rel.acrescentar_resumo("Regras violadas distintas", len(falhas_por_regra))
    rel.secao("Ultima rodada por host e perfil",
              ["Host", "Perfil", "Rodada", "Passou", "Falhou", "Erro", "Pontuacao"],
              resumo_linhas, numericas=("Passou", "Falhou", "Erro", "Pontuacao"))
    rel.secao("Regras violadas em mais hosts", ["Regra", "Hosts", "Quais"],
              [[r, len(h), ", ".join(sorted(h))] for r, h in
               sorted(falhas_por_regra.items(), key=lambda x: (-len(x[1]), x[0]))],
              numericas=("Hosts",))
    rel.secao("Deriva entre as duas ultimas rodadas",
              ["Host", "Perfil", "Anterior", "Atual", "Passaram a falhar",
               "Voltaram a passar", "Regras que passaram a falhar (ate 20)"], deriva_linhas,
              numericas=("Passaram a falhar", "Voltaram a passar"))
    return rel


# Matrix columns and the name of each base in the touched controls section.
_BASES_DA_MATRIZ = (("nist", "NIST SP 800-53"), ("cis", "CIS v8"), ("csf", "NIST CSF 2.0"),
                    ("d3fend", "D3FEND"))


def matriz_de_controles(fontes, filtros, agora=None):
    """Touched controls matrix (GRC-02): techniques of the findings x controls."""
    rel = Relatorio("controles", "Matriz de controles tocados", filtros, agora)
    eventos = _eventos(rel, fontes, filtros, ("finding.raised",))
    tecnicas = {}
    for e in eventos:
        t = (e.get("detail") or {}).get("technique")
        if t:
            tecnicas.setdefault(t, set()).add(e.get("agent_uuid"))
    rel.acrescentar_resumo("Tecnicas observadas", len(tecnicas))
    cruz = fontes.controles(tecnicas) if tecnicas and hasattr(fontes, "controles") else None
    if tecnicas and cruz is None:
        rel.avisar("Bases de controles indisponiveis neste servidor.")
    elif cruz:
        if cruz.get("situacao") != "avaliado":
            rel.avisar("Controles: %s.", str(cruz.get("situacao")))
        for base in cruz.get("nao_avaliado") or []:
            rel.avisar("Base %s nao guardada no servidor: coluna nao avaliada.", str(base),
                       dado=(0,))

    def ids(valor):
        """Identifiers without repetition, in base order."""
        vistos = []
        for v in valor or []:
            ident = str(v[0] if isinstance(v, (list, tuple)) else v)
            if ident not in vistos:
                vistos.append(ident)
        return vistos

    def lista(valor):
        if valor is None:
            return "nao avaliado"
        return ", ".join(ids(valor)) or "-"
    linhas = []
    # Touched controls per base: name (from the base itself), techniques
    # and hosts that touched them; the count goes to the summary.
    tocados = {}
    subcategorias = (cruz or {}).get("subcategorias") or {}
    por_tecnica = dict((l.get("tecnica"), l) for l in (cruz or {}).get("tecnicas") or [])
    for t in sorted(tecnicas):
        l = por_tecnica.get(t, {})
        linhas.append([t, nome_da_tecnica(t), tatica(t), len(tecnicas[t]),
                       lista(l.get("nist")), lista(l.get("cis")), lista(l.get("csf")),
                       lista(l.get("d3fend"))])
        for chave, base in _BASES_DA_MATRIZ:
            for v in l.get(chave) or []:
                ident = str(v[0] if isinstance(v, (list, tuple)) else v)
                nome = (str(v[1]) if isinstance(v, (list, tuple)) and len(v) > 1 and v[1]
                        else ((subcategorias.get(ident) or {}).get("texto") or ""))
                item = tocados.setdefault((base, ident),
                                          {"nome": nome, "tecnicas": set(), "hosts": set()})
                item["tecnicas"].add(t)
                item["hosts"].update(tecnicas[t])
    for _chave, base in _BASES_DA_MATRIZ:
        rel.acrescentar_resumo("Controles tocados: %s" % base,
                               sum(1 for (b, _i) in tocados if b == base))
    rel.secao("Tecnicas e controles", ["Tecnica", "Nome", "Tatica", "Hosts",
                                       "NIST SP 800-53", "CIS v8", "NIST CSF 2.0", "D3FEND"],
              linhas, numericas=("Hosts",),
              traduzidas=("NIST SP 800-53", "CIS v8", "NIST CSF 2.0", "D3FEND"))
    ordem = dict((base, i) for i, (_c, base) in enumerate(_BASES_DA_MATRIZ))
    rel.secao("Controles tocados", ["Base", "Controle", "Nome", "Tecnicas", "Hosts"],
              [[base, ident, item["nome"], ", ".join(sorted(item["tecnicas"])), len(item["hosts"])]
               for (base, ident), item in sorted(tocados.items(),
                                                 key=lambda x: (ordem[x[0][0]], x[0][1]))],
              numericas=("Hosts",))
    if cruz and cruz.get("lgpd"):
        rel.secao("LGPD (referencia propria, quando o host trata dados pessoais)",
                  ["Dispositivo", "Trecho"],
                  [[i.get("local"), i.get("trecho")] for i in cruz["lgpd"].get("itens") or []],
                  traduzidas=("Dispositivo", "Trecho"))
    if cruz and cruz.get("gdpr"):
        rel.secao("GDPR (referencia propria, quando o host trata dados pessoais de titulares "
                  "na Uniao Europeia)", ["Dispositivo", "Resumo"],
                  [[i.get("local"), i.get("trecho")] for i in cruz["gdpr"].get("itens") or []])
    return rel


def auditoria_de_acessos(fontes, filtros, agora=None):
    """Evidence access audit (GRC-03). Read only: it does not redo the chain."""
    rel = Relatorio("acessos", "Auditoria de acesso a evidencia", filtros, agora)
    acessos = _fonte(fontes, "acessos")
    if acessos is None:
        rel.avisar("Registro de acessos indisponivel.")
        return rel
    ponto = acessos.ultimo_ponto() if hasattr(acessos, "ultimo_ponto") else None
    if ponto and ponto.get("ate_id"):
        rel.acrescentar_resumo("Cadeia conferida ate a linha", ponto["ate_id"])
        rel.acrescentar_resumo("Conferida em", data_legivel(ponto.get("instante")))
        if ponto.get("ultimo_id") and ponto["ultimo_id"] > ponto["ate_id"]:
            rel.avisar("Linhas %d a %d ainda nao conferidas: use \"Conferir a cadeia inteira\" "
                       "na tela Registro de acessos.", ponto["ate_id"] + 1, ponto["ultimo_id"])
    else:
        rel.avisar("A cadeia de hashes ainda nao foi conferida neste servidor.")
    filtros = _com_janela(rel, filtros, UMA_SEMANA, agora, "ultimos 7 dias")
    uuids = _uuids_filtrados(fontes, filtros)
    nomes = _nomes(fontes)
    lidas = acessos.recentes(limite=TETO_ACESSOS) or []
    if len(lidas) >= TETO_ACESSOS:
        rel.avisar("Teto de %d linhas mais recentes atingido." % TETO_ACESSOS)
    linhas = []
    for l in lidas:
        if not instante_passa(l.get("instante"), filtros):
            continue
        if uuids is not None and l.get("agent_uuid") not in uuids:
            continue
        linhas.append([l.get("id"), data_legivel(l.get("instante")), l.get("usuario"),
                       l.get("origem"), l.get("tipo"), l.get("acao"), l.get("resultado"),
                       nomes.get(l.get("agent_uuid"), l.get("agent_uuid")), l.get("capture_id")])
    por_usuario = {}
    for l in linhas:
        por_usuario[l[2]] = por_usuario.get(l[2], 0) + 1
    rel.acrescentar_resumo("Acessos listados", len(linhas))
    rel.secao("Acessos por usuario", ["Usuario", "Acessos"],
              sorted([[u, c] for u, c in por_usuario.items()], key=lambda x: (-x[1], str(x[0]))),
              numericas=("Acessos",))
    rel.secao("Acessos", ["Linha", "Instante", "Usuario", "Origem", "Tipo", "Acao",
                          "Resultado", "Host", "Captura"], linhas,
              pilulas=("Tipo", "Resultado"), numericas=("Linha", "Captura"),
              traduzidas=("Acao",))
    return rel


def _distribuicao(bloco):
    """Label of the inventory distribution (OS and version), or the package manager."""
    so = bloco.get("os")
    if isinstance(so, dict):
        rot = " ".join(str(so.get(k)) for k in ("id", "version_id") if so.get(k))
        return rot or str(so.get("name") or bloco.get("manager") or "?")
    return str(so or bloco.get("manager") or "?")


def inventario_de_software(fontes, filtros, agora=None):
    """Software inventory of several hosts (GRC-04), from the last capture."""
    rel = Relatorio("software", "Inventario de software e SBOM de varios hosts", filtros, agora)
    por_pacote, hosts = {}, []
    for a, cid, ts, dados in _capturas(rel, fontes, filtros, "software"):
        bloco = dados.get("packages") or {}
        campos = bloco.get("fields") or []
        itens = bloco.get("items") or []
        distro = _distribuicao(bloco)
        hosts.append([_nome(a), distro, cid, data_legivel(ts), bloco.get("manager"),
                      len(itens), len(bloco.get("in_use") or {})])
        try:
            i_nome, i_ver = campos.index("name"), campos.index("version")
        except ValueError:
            continue
        for it in itens:
            if not isinstance(it, (list, tuple)) or len(it) <= max(i_nome, i_ver):
                continue
            por_pacote.setdefault((distro, it[i_nome], it[i_ver]), set()).add(_nome(a))
    rel.acrescentar_resumo("Hosts", len(hosts))
    rel.acrescentar_resumo("Pacotes e versoes distintos", len(por_pacote))
    rel.secao("Hosts", ["Host", "Distribuicao", "Captura", "Instante", "Gerenciador", "Pacotes",
                        "Em uso"], hosts, numericas=("Captura", "Pacotes", "Em uso"))
    por_nome = {}
    for (distro, nome, versao), h in por_pacote.items():
        por_nome.setdefault((distro, nome), []).append((versao, h))
    divergentes = [[d, n, len(v), "; ".join("%s (%d)" % (ver, len(h)) for ver, h in
                                            sorted(v, key=lambda x: str(x[0])))]
                   for (d, n), v in sorted(por_nome.items(),
                                           key=lambda x: (str(x[0][0]), str(x[0][1])))
                   if len(v) > 1]
    rel.acrescentar_resumo("Pacotes com versoes diferentes", len(divergentes))
    rel.secao("Pacotes com versoes diferentes entre hosts da mesma distribuicao",
              ["Distribuicao", "Pacote", "Versoes", "Versao (hosts)"], divergentes,
              numericas=("Versoes",))
    rel.avisar("A comparacao de versoes e feita so entre hosts da mesma distribuicao: "
               "distribuicoes diferentes tem versoes diferentes por natureza.")
    rel.avisar("O SBOM completo de cada host (CycloneDX 1.5 e SPDX 2.3) sai na pagina "
               "Pacotes do host.")
    return rel


# Kernel parameter -> (minimum accepted value, recommended, reason). Reference:
# CIS Benchmarks for Linux and kernel documentation (admin-guide/sysctl).
_KERNEL_RECOMENDADO = (
    ("kernel.randomize_va_space", 2, "2",
     "ASLR completo: enderecos de memoria imprevisiveis para exploits."),
    ("kernel.kptr_restrict", 1, "1 ou 2",
     "Oculta enderecos do kernel em /proc de usuarios sem privilegio."),
    ("kernel.dmesg_restrict", 1, "1",
     "Impede usuario comum de ler o log do kernel (enderecos e detalhes)."),
    ("kernel.yama.ptrace_scope", 1, "1 ou mais",
     "Limita ptrace ao processo pai: dificulta ler memoria de outro processo."),
    ("kernel.unprivileged_bpf_disabled", 1, "1 ou 2",
     "Usuario sem privilegio nao carrega programas eBPF."),
    ("fs.protected_hardlinks", 1, "1",
     "Bloqueia hardlink para arquivo de outro dono (escalada por /tmp)."),
    ("fs.protected_symlinks", 1, "1",
     "Bloqueia seguir symlink de outro dono em diretorio compartilhado."),
)

_RECOMENDACAO_DE_CONTA = {
    "Additional account with UID 0":
        "Deixar so o root com UID 0; conferir quem criou a conta e remover ou trocar o UID.",
    "System accounts with an interactive shell":
        "Trocar o shell das contas de sistema para /sbin/nologin ou /usr/sbin/nologin.",
    "Accounts with an empty password":
        "Definir senha ou bloquear a conta (passwd -l).",
}


def _desvios_do_kernel(postura):
    """[(parameter, value read, recommended, reason)] outside the recommendation."""
    saida = []
    for nome, minimo, recomendado, motivo in _KERNEL_RECOMENDADO:
        valor = (postura or {}).get(nome)
        if valor is None:
            continue
        try:
            fora = int(str(valor).strip()) < minimo
        except ValueError:
            fora = True
        if fora:
            saida.append((nome, valor, recomendado, motivo))
    lockdown = (postura or {}).get("lockdown")
    if lockdown is not None and lockdown == "none":
        saida.append(("lockdown", lockdown, "integrity",
                      "Kernel lockdown impede alterar o kernel em execucao, mesmo como root."))
    if (postura or {}).get("lsm") == []:
        saida.append(("lsm", "(nenhum)", "SELinux ou AppArmor ativo",
                      "Sem modulo de seguranca ativo, so as permissoes Unix protegem o host."))
    return saida


def endurecimento(fontes, filtros, agora=None):
    """Kernel and local accounts hardening (GRC-05), from the last capture."""
    rel = Relatorio("endurecimento", "Endurecimento de kernel e contas locais", filtros, agora)
    kernel, contas, por_host, nao_lidos = [], [], [], set()
    for a, cid, ts, dados in _capturas(rel, fontes, filtros, "endurecimento"):
        n_kernel = n_contas = 0
        # An isolated parameter finding and the general posture speak of the same parameter;
        # each parameter goes in once per host.
        vistos = set()
        for f in _achados(dados):
            cat = f.get("category")
            if cat == "kernel" and f.get("title") == "Kernel hardening posture":
                postura = f.get("evidence") or {}
                for nome, _m, _r, _mo in _KERNEL_RECOMENDADO:
                    if postura.get(nome) is None:
                        nao_lidos.add(nome)
                for nome, valor, rec, motivo in _desvios_do_kernel(postura):
                    if nome in vistos:
                        continue
                    vistos.add(nome)
                    kernel.append([_nome(a), nome, valor, rec, motivo])
                    n_kernel += 1
            elif cat == "kernel":
                alvo = str(f.get("target") or "")
                if alvo.startswith("/proc/sys/"):
                    alvo = alvo[len("/proc/sys/"):].replace("/", ".")
                if alvo and alvo in vistos:
                    continue
                if alvo:
                    vistos.add(alvo)
                kernel.append([_nome(a), alvo or f.get("title"),
                               (f.get("evidence") or {}).get("value", ""), "",
                               f.get("title")])
                n_kernel += 1
            elif cat == "accounts" and f.get("title") != "Local accounts inventoried":
                ev = f.get("evidence") or {}
                quais = ev.get("accounts") or []
                nomes_contas = ", ".join(str(c.get("name") if isinstance(c, dict) else c)
                                         for c in quais[:20])
                contas.append([_nome(a), f.get("severity"), f.get("title"), nomes_contas,
                               _RECOMENDACAO_DE_CONTA.get(f.get("title"))
                               or f.get("recommendation") or ""])
                n_contas += 1
        por_host.append([_nome(a), cid, n_kernel, n_contas])
    rel.acrescentar_resumo("Hosts", len(por_host))
    rel.acrescentar_resumo("Parametros do kernel fora do recomendado", len(kernel))
    rel.acrescentar_resumo("Problemas em contas locais", len(contas))
    rel.secao("Por host", ["Host", "Captura", "Kernel fora do recomendado", "Contas locais"],
              por_host, numericas=("Captura", "Kernel fora do recomendado", "Contas locais"))
    rel.secao("Kernel: parametros fora do recomendado",
              ["Host", "Parametro", "Valor lido", "Recomendado", "Por que"], kernel,
              traduzidas=("Recomendado", "Por que"))
    rel.secao("Contas locais", ["Host", "Severidade", "Problema", "Contas (ate 20)",
                                "O que fazer"], contas, pilulas=("Severidade",),
              traduzidas=("Problema", "O que fazer"))
    if nao_lidos:
        rel.avisar("Parametros nao lidos em ao menos um host (nao lido nao e desligado): %s.",
                   ", ".join(sorted(nao_lidos)), dado=(0,))
    rel.avisar("Recomendacoes conforme o CIS Benchmark para Linux e a documentacao do kernel "
               "(admin-guide/sysctl); confira o perfil adotado pela sua organizacao.")
    return rel


def insumos_de_incidente(fontes, filtros, agora=None):
    """
    Inputs for incident notification (GRC-06, D-056): the facts that the
    notification to the authority and to data subjects asks for, without legal judgement.
    """
    rel = Relatorio("incidente", "Insumos para comunicacao de incidente", filtros, agora)
    capturas = _capturas(rel, fontes, filtros, "incidente", eventos_no_periodo=True)
    afetados, achados, tecnicas = [], [], set()
    for a, cid, ts, dados in capturas:
        graves = [f for f in _achados(dados) if str(f.get("severity")).lower() in _GRAVES]
        if graves:
            afetados.append([_nome(a), a.get("ip_address"), cid, data_legivel(ts), len(graves)])
        for f in graves:
            achados.append([_nome(a), f.get("severity"), f.get("title"), f.get("technique"),
                            f.get("target")])
            if f.get("technique"):
                tecnicas.add(f["technique"])
    eventos = [e for e in _eventos(rel, fontes, filtros, ("finding.raised",))
               if str(e.get("severity")).lower() in _GRAVES]
    # The period joins the severe events read and the captures with a severe finding,
    # so the card does not contradict the table (AUD-183).
    instantes = [_instante_evento(e) for e in eventos if _instante_evento(e)]
    instantes += [float(ts) for _a, _c, ts, d in capturas
                  if ts and any(str(f.get("severity")).lower() in _GRAVES for f in _achados(d))]
    rel.acrescentar_resumo("Hosts com achado grave", len(afetados))
    rel.acrescentar_resumo("Primeiro registro grave", data_legivel(min(instantes))
                           if instantes else "")
    rel.acrescentar_resumo("Ultimo registro grave", data_legivel(max(instantes))
                           if instantes else "")
    rel.acrescentar_resumo("Eventos graves lidos", len(eventos))
    rel.secao("Hosts afetados", ["Host", "IP", "Captura", "Instante", "Achados graves"],
              afetados, numericas=("Captura", "Achados graves"))
    rel.secao("Achados graves", ["Host", "Severidade", "Achado", "Tecnica", "Alvo"], achados,
              pilulas=("Severidade",))
    rel.secao("Tecnicas ATT&CK", ["Tecnica", "Nome", "Tatica"],
              [[t, nome_da_tecnica(t), tatica(t)] for t in sorted(tecnicas)])
    rel.avisar("Quais dados pessoais o host trata nao e medido pela ferramenta: a "
               "categoria dos dados e o numero de titulares vem do responsavel pelo sistema.")
    rel.avisar("Referencias proprias: LGPD art. 48 e Resolucao CD/ANPD n. 15/2024; GDPR "
               "arts. 33 e 34. O texto da comunicacao nao e gerado por este relatorio.")
    return rel


# ------------------------------------------------------------------------------
# SOC
# ------------------------------------------------------------------------------
def correlacao(fontes, filtros, agora=None):
    """Correlacao e campanhas entre hosts (SOC-01)."""
    rel = Relatorio("correlacao", "Correlacao e campanhas entre hosts", filtros, agora)
    eventos = _eventos(rel, fontes, filtros)
    from src.core.correlation import agrupar_conclusoes, correlate
    try:
        conclusoes = agrupar_conclusoes(correlate(eventos) or [])
    except Exception as exc:
        rel.avisar("Correlacao falhou: %s", str(exc), dado=(0,))
        conclusoes = []
    nomes = _nomes(fontes)
    linhas = []
    for c, vezes in conclusoes:
        evid = getattr(c, "evidence", None) or {}
        hosts = evid.get("hosts") or ([evid["host"]] if evid.get("host") else [])
        alvo = str(getattr(c, "target", "") or "")
        for u, n in nomes.items():
            if u and n and u in alvo:
                alvo = alvo.replace(u, n)
        linhas.append([getattr(c, "severity", ""), getattr(c, "title", ""),
                       getattr(c, "technique", ""),
                       ", ".join(sorted(nomes.get(h, h) for h in hosts if h)),
                       alvo, vezes])
    rel.acrescentar_resumo("Eventos analisados", len(eventos))
    rel.acrescentar_resumo("Conclusoes", len(linhas))
    rel.secao("Conclusoes da correlacao", ["Severidade", "Conclusao", "Tecnica", "Hosts",
                                           "Alvo", "Vezes"], linhas, pilulas=("Severidade",),
              numericas=("Vezes",))
    return rel


def mapa_attck(fontes, filtros, agora=None):
    """ATT&CK heat map and D3FEND countermeasures (SOC-02)."""
    rel = Relatorio("attck", "Mapa de calor ATT&CK e contramedidas D3FEND", filtros, agora)
    eventos = _eventos(rel, fontes, filtros, ("finding.raised",))
    por_tecnica = {}
    for e in eventos:
        t = (e.get("detail") or {}).get("technique")
        if not t:
            continue
        g = por_tecnica.setdefault(t, {"n": 0, "hosts": set()})
        g["n"] += 1
        g["hosts"].add(e.get("agent_uuid"))
    cruz = fontes.controles(por_tecnica) if por_tecnica and hasattr(fontes, "controles") else None
    d3 = dict((l.get("tecnica"), l.get("d3fend")) for l in (cruz or {}).get("tecnicas") or [])
    if por_tecnica and (cruz is None or "d3fend" in (cruz.get("nao_avaliado") or [])):
        rel.avisar("Base D3FEND nao guardada no servidor: contramedidas nao avaliadas.")
    por_tatica = {}
    for t, g in por_tecnica.items():
        for tat in [x.strip() for x in (tatica(t) or "").split(",") if x.strip()] \
                or ["(tatica desconhecida)"]:
            por_tatica[tat] = por_tatica.get(tat, 0) + g["n"]
    rel.acrescentar_resumo("Tecnicas", len(por_tecnica))
    rel.acrescentar_resumo("Taticas", len(por_tatica))
    rel.secao("Por tatica", ["Tatica", "Ocorrencias"],
              sorted([[k, v] for k, v in por_tatica.items()], key=lambda x: -x[1]),
              numericas=("Ocorrencias",))
    rel.secao("Por tecnica", ["Tecnica", "Nome", "Tatica", "Ocorrencias", "Hosts",
                              "Contramedidas D3FEND"],
              [[t, nome_da_tecnica(t), tatica(t), g["n"], len(g["hosts"]),
                ", ".join(_sem_repeticao(d3.get(t))) or "-"]
               for t, g in sorted(por_tecnica.items(), key=lambda x: -x[1]["n"])],
              numericas=("Ocorrencias", "Hosts"))
    return rel


def _sem_repeticao(valores):
    """D3FEND codes (text or tuples, with commas inside) without repetition, in order."""
    vistos = []
    for v in valores or []:
        texto = str(v[0] if isinstance(v, (list, tuple)) else v)
        for parte in texto.split(","):
            parte = parte.strip()
            if parte and parte not in vistos:
                vistos.append(parte)
    return vistos


_CATEGORIAS_SOC05 = (("persistencia", ("Persistence",),
                      ("T1053", "T1547", "T1037")),
                     ("rootkit", ("Defense Evasion",), ("T1014",)),
                     ("privilegio", ("Privilege Escalation",), ("T1548",)),
                     ("memoria", (), ("T1055", "T1620")))


def _categoria_soc05(tecnica):
    base = (tecnica or "").split(".")[0]
    tat = tatica(tecnica)
    for nome, taticas, prefixos in _CATEGORIAS_SOC05:
        if base in prefixos:
            return nome
    for nome, taticas, prefixos in _CATEGORIAS_SOC05:
        if tat in taticas:
            return nome
    return None


def persistencia_e_privilegio(fontes, filtros, agora=None):
    """Persistence, rootkit, privileges and memory across several hosts (SOC-05)."""
    rel = Relatorio("persistencia", "Persistencia, rootkit, privilegios e memoria em "
                    "varios hosts", filtros, agora)
    filtros = _com_janela(rel, filtros, UMA_SEMANA, agora, "ultimos 7 dias")
    eventos = _eventos(rel, fontes, filtros, ("finding.raised", "persistence.created"))
    nomes = _nomes(fontes)
    linhas, contagem = [], {}
    for e in eventos:
        d = e.get("detail") or {}
        cat = "persistencia" if e.get("type") == "persistence.created" else \
            _categoria_soc05(d.get("technique"))
        if not cat:
            continue
        contagem[cat] = contagem.get(cat, 0) + 1
        linhas.append([data_legivel(_instante_evento(e)), nomes.get(e.get("agent_uuid"),
                                                                    e.get("agent_uuid")),
                       cat, e.get("severity"), e.get("subject"), d.get("technique"),
                       e.get("capture_id")])
    for cat, _, _ in _CATEGORIAS_SOC05:
        rel.acrescentar_resumo(cat.capitalize(), contagem.get(cat, 0))
    rel.secao("Eventos", ["Instante", "Host", "Categoria", "Severidade", "Evento", "Tecnica",
                          "Captura"], linhas, pilulas=("Severidade",), numericas=("Captura",),
              traduzidas=("Categoria", "Evento"))
    rel.avisar("O detalhe de cada achado (evidencia, alvo completo) fica na captura cifrada; "
               "abra pela coluna Captura na pagina do host.")
    return rel


def stix_dos_hosts(fontes, filtros, agora=None):
    """STIX 2.1 of several hosts (INT-01): one bundle with the findings of the last capture."""
    rel = Relatorio("stix", "STIX de varios hosts", filtros, agora)
    from src.exporters.stix import bundle_da_captura
    objetos, vistos, hosts = [], set(), []
    for a, cid, ts, dados in _capturas(rel, fontes, filtros, "stix"):
        b = bundle_da_captura(dados, _nome(a), a.get("uuid"), cid, ts,
                              getattr(fontes, "versao", "") or "")
        if not b:
            continue
        hosts.append([_nome(a), cid, len(b.get("objects") or [])])
        for o in b.get("objects") or []:
            if o.get("id") not in vistos:
                vistos.add(o.get("id"))
                objetos.append(o)
    rel.secao("Hosts no bundle", ["Host", "Captura", "Objetos"], hosts,
              numericas=("Captura", "Objetos"))
    rel.anexo = {"type": "bundle", "id": "bundle--%s" % _uuid5("hosts|%s|%s" % (
        json.dumps(filtros, sort_keys=True), len(objetos))), "objects": objetos}
    rel.acrescentar_resumo("Objetos STIX", len(objetos))
    return rel


def _uuid5(texto):
    import uuid
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "sys-inspector:" + texto))


# ------------------------------------------------------------------------------
# Vulnerabilidades
# ------------------------------------------------------------------------------
def _copias_apagadas(dados):
    """Packages whose binary in use was deleted from disk (comes only from the inventory)."""
    uso = ((dados or {}).get("packages") or {}).get("in_use") or {}
    return sorted([{"pacote": p, "pids": r.get("pids", []), "n": r.get("n", 0)}
                   for p, r in uso.items() if isinstance(r, dict) and r.get("apagado")],
                  key=lambda x: x["pacote"])


def _cruzamentos(rel, fontes, filtros, chave):
    """
    [(agent, capture, instant, data, crossing)]. Without vulnerability
    sources the host stays (AUD-180): signature and deleted copies
    come from the capture inventory, not from OVAL.
    """
    saida = []
    for a, cid, ts, dados in _capturas(rel, fontes, filtros, chave):
        r = fontes.vulnerabilidades(cid, dados) if hasattr(fontes, "vulnerabilidades") else None
        if r is None:
            rel.avisar("Fontes de vulnerabilidade indisponiveis neste servidor: CVEs nao "
                       "avaliados; o que vem do inventario da captura continua no relatorio.")
            r = {"situacao": "sem fontes", "linhas": [], "copias_apagadas": _copias_apagadas(dados)}
        elif r.get("situacao") != "avaliado":
            rel.avisar("%s: %s.", str(_nome(a)), str(r.get("situacao")), dado=(0,))
        saida.append((a, cid, ts, dados, r))
    return saida


def _ssvc_aproximado(linha):
    """
    Approximate SSVC decision (D-055): exploitation by KEV or EPSS, exposure
    by use and by listening. It is not the full CISA tree (impact on the
    mission and on well-being is missing, which the tool does not measure).
    """
    explorada = bool(linha.get("kev")) or (linha.get("epss") or 0) >= 0.1
    exposta = bool(linha.get("escuta"))
    em_uso = bool(linha.get("em_uso"))
    if explorada and exposta:
        return "Act"
    if explorada and em_uso:
        return "Attend"
    if explorada or exposta:
        return "Track*"
    return "Track"


_ORDEM_PRIORIDADE = {"imediata": 0, "alta": 1, "planejar": 2, "conferir": 3}
_ORDEM_SSVC = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}


def priorizacao_de_vulnerabilidades(fontes, filtros, agora=None):
    """Vulnerability prioritization by execution (VUL-01), with approximate SSVC."""
    rel = Relatorio("vulnerabilidades", "Priorizacao de vulnerabilidades por execucao",
                    filtros, agora)
    graves, por_host, por_cve = [], [], {}
    for a, cid, ts, dados, r in _cruzamentos(rel, fontes, filtros, "vulnerabilidades"):
        conta = {}
        for l in r.get("linhas") or []:
            prio = l.get("prioridade")
            conta[prio] = conta.get(prio, 0) + 1
            ssvc = _ssvc_aproximado(l)
            g = por_cve.setdefault(l.get("cve"), {"prio": prio, "ssvc": ssvc, "cvss": None,
                                                  "epss": None, "kev": False, "hosts": set(),
                                                  "uso": set(), "pacotes": set()})
            if _ORDEM_PRIORIDADE.get(prio, 9) < _ORDEM_PRIORIDADE.get(g["prio"], 9):
                g["prio"] = prio
            if _ORDEM_SSVC.get(ssvc, 9) < _ORDEM_SSVC.get(g["ssvc"], 9):
                g["ssvc"] = ssvc
            g["cvss"] = max(x for x in (g["cvss"], l.get("cvss4") or l.get("cvss3"), -1)
                            if x is not None)
            g["epss"] = max(x for x in (g["epss"], l.get("epss"), -1) if x is not None)
            g["kev"] = g["kev"] or bool(l.get("kev"))
            g["hosts"].add(_nome(a))
            if l.get("em_uso"):
                g["uso"].add(_nome(a))
            g["pacotes"].update(_pacote_legivel(p) for p in l.get("pacotes") or [])
            if prio in ("imediata", "alta"):
                graves.append([_nome(a), l.get("cve"), prio, ssvc,
                               l.get("cvss4") or l.get("cvss3"), l.get("epss"),
                               "sim" if l.get("kev") else "nao",
                               "sim" if l.get("em_uso") else "nao",
                               ", ".join(l.get("escuta") or []),
                               primeiros([_pacote_legivel(p) for p in l.get("pacotes") or []], 5)])
        por_host.append([_nome(a), cid, conta.get("imediata", 0), conta.get("alta", 0),
                         conta.get("planejar", 0), conta.get("conferir", 0)])
    linhas_cve = []
    for cve, g in sorted(por_cve.items(), key=lambda x: (
            _ORDEM_PRIORIDADE.get(x[1]["prio"], 9), -len(x[1]["hosts"]), str(x[0]))):
        linhas_cve.append([cve, g["prio"], g["ssvc"], None if g["cvss"] in (None, -1) else g["cvss"],
                           None if g["epss"] in (None, -1) else g["epss"],
                           "sim" if g["kev"] else "nao", len(g["hosts"]), len(g["uso"]),
                           primeiros(sorted(g["hosts"]), 10), primeiros(sorted(g["pacotes"]), 5)])
    rel.acrescentar_resumo("Hosts avaliados", len(por_host))
    rel.acrescentar_resumo("CVEs distintos", len(por_cve))
    rel.acrescentar_resumo("Prioridade imediata", sum(h[2] for h in por_host))
    rel.acrescentar_resumo("Prioridade alta", sum(h[3] for h in por_host))
    rel.secao("Por host", ["Host", "Captura", "Imediata", "Alta", "Planejar", "Conferir"],
              por_host, numericas=("Captura", "Imediata", "Alta", "Planejar", "Conferir"))
    rel.secao("Por CVE (pior prioridade entre os hosts)",
              ["CVE", "Prioridade", "SSVC aproximado", "CVSS", "EPSS", "KEV", "Hosts",
               "Em uso em", "Quais hosts (ate 10)", "Pacotes"], linhas_cve,
              pilulas=("Prioridade", "SSVC aproximado"),
              numericas=("CVSS", "EPSS", "Hosts", "Em uso em"), traduzidas=("KEV",))
    rel.secao("Prioridade imediata e alta, por host",
              ["Host", "CVE", "Prioridade", "SSVC aproximado", "CVSS", "EPSS", "KEV", "Em uso",
               "Escuta", "Pacotes"], graves,
              pilulas=("Prioridade", "SSVC aproximado"), numericas=("CVSS", "EPSS"),
              traduzidas=("KEV", "Em uso"))
    rel.avisar("SSVC aproximado: Act, Attend e Track pela exploracao (KEV ou EPSS >= 0,1) e "
               "pela exposicao (pacote em uso, endereco em escuta); sem impacto na missao, "
               "que a ferramenta nao mede. Track* = exploracao ou exposicao, nao as duas.")
    rel.avisar("A lista por host traz so as prioridades imediata e alta, tambem no CSV e "
               "no JSON; planejar e conferir aparecem na tabela por CVE e na contagem por host.")
    return rel


def _processos_por_pid(dados):
    """pid (text) -> short process name, from the capture tree."""
    saida = {}
    procs = (dados or {}).get("processes") or {}
    if isinstance(procs, dict):
        for pid, p in procs.items():
            if isinstance(p, dict):
                cmd = str(p.get("cmd") or "").split(" ")[0]
                saida[str(pid)] = cmd.rsplit("/", 1)[-1] or "?"
    return saida


def servicos_para_reiniciar(fontes, filtros, agora=None):
    """Services that need a restart after an update (VUL-02)."""
    rel = Relatorio("reiniciar", "Servicos que precisam reiniciar apos atualizacao",
                    filtros, agora)
    linhas = []
    for a, cid, ts, dados in _capturas(rel, fontes, filtros, "reiniciar"):
        nomes_pid = _processos_por_pid(dados)
        for c in _copias_apagadas(dados):
            linhas.append([_nome(a), cid, c.get("pacote"), c.get("n"),
                           ", ".join("%s (%s)" % (nomes_pid.get(str(p), "?"), p)
                                     for p in (c.get("pids") or [])[:20])])
    rel.acrescentar_resumo("Pacotes com copia apagada em uso", len(linhas))
    rel.acrescentar_resumo("Hosts", len(set(l[0] for l in linhas)))
    rel.secao("Processos usando a versao antiga (apagada do disco)",
              ["Host", "Captura", "Pacote", "Processos", "Processo (PID), ate 20"], linhas,
              numericas=("Captura", "Processos"))
    return rel


def integridade_de_pacotes(fontes, filtros, agora=None):
    """Package integrity and supply chain (VUL-03)."""
    rel = Relatorio("integridade", "Integridade de pacotes e cadeia de suprimentos",
                    filtros, agora)
    por_host, sem_assinatura, outra_chave = [], [], []
    for a, cid, ts, dados, r in _cruzamentos(rel, fontes, filtros, "integridade"):
        bloco = dados.get("packages") or {}
        campos = bloco.get("fields") or []
        chaves, sem = {}, 0
        if "sigkey" in campos and "name" in campos:
            i_c, i_n = campos.index("sigkey"), campos.index("name")
            i_v = campos.index("vendor") if "vendor" in campos else None
            for it in bloco.get("items") or []:
                # A row without the key column is not "without signature": it is unreadable.
                if not isinstance(it, (list, tuple)) or max(i_n, i_c) >= len(it):
                    continue
                ch = it[i_c]
                if not ch:
                    sem += 1
                    sem_assinatura.append([_nome(a), it[i_n],
                                           it[i_v] if i_v is not None and i_v < len(it) else ""])
                else:
                    chaves[ch] = chaves.get(ch, 0) + 1
        elif bloco.get("manager") == "dpkg":
            rel.avisar("%s: pacotes .deb nao trazem chave por pacote; a confianca vem do "
                       "repositorio.", str(_nome(a)), dado=(0,))
        for l in r.get("linhas") or []:
            if l.get("categoria") and l.get("categoria") != "vulneravel":
                outra_chave.append([_nome(a), l.get("cve"), l.get("categoria"),
                                    primeiros([_pacote_legivel(p) for p in l.get("pacotes") or []], 5)])
        por_host.append([_nome(a), cid, len(bloco.get("items") or []), sem, len(chaves),
                         len(r.get("copias_apagadas") or [])])
    rel.secao("Por host", ["Host", "Captura", "Pacotes", "Sem assinatura", "Chaves distintas",
                           "Copias apagadas em uso"], por_host,
              numericas=("Captura", "Pacotes", "Sem assinatura", "Chaves distintas",
                         "Copias apagadas em uso"))
    rel.secao("Pacotes sem assinatura", ["Host", "Pacote", "Fornecedor"], sem_assinatura)
    rel.secao("Definicoes OVAL que nao avaliam a risca (outra chave de assinatura)",
              ["Host", "CVE", "Categoria", "Pacotes"], outra_chave, traduzidas=("Categoria",))
    return rel


def evolucao_de_vulnerabilidades(fontes, filtros, agora=None):
    """Vulnerability evolution over time (VUL-04), from the clear index (F-465)."""
    rel = Relatorio("evolucao", "Evolucao das vulnerabilidades no tempo", filtros, agora)
    indice = _fonte(fontes, "indice")
    if indice is None:
        rel.avisar("Indice de vulnerabilidades indisponivel: rode --report-index no servidor.")
        return rel
    uuids = _uuids_filtrados(fontes, filtros)
    nomes = _nomes(fontes)
    por_dia = {}
    from src.reports.indice import TETO_DA_SERIE
    serie = indice.serie(filtros.get("desde"), filtros.get("ate")) or []
    if len(serie) >= TETO_DA_SERIE:
        rel.avisar("Teto de %d linhas do indice atingido: estreite o periodo." % TETO_DA_SERIE)
    for l in serie:
        if uuids is not None and l["agent_uuid"] not in uuids:
            continue
        dia = time.strftime("%Y-%m-%d", time.gmtime(l["ts"]))
        # Per day and host the last capture of the day applies.
        chave = (dia, l["agent_uuid"])
        if chave not in por_dia or por_dia[chave]["ts"] < l["ts"]:
            por_dia[chave] = l
    dias = {}
    for (dia, uuid), l in por_dia.items():
        d = dias.setdefault(dia, {"hosts": 0, "imediata": 0, "alta": 0, "planejar": 0,
                                  "kev": 0, "total": 0})
        d["hosts"] += 1
        for k in ("imediata", "alta", "planejar", "kev", "total"):
            d[k] += int(l.get(k) or 0)
    rel.secao("Por dia (UTC, ultima captura de cada host no dia)",
              ["Dia", "Hosts", "Imediata", "Alta", "Planejar", "KEV", "Total"],
              [[dia, d["hosts"], d["imediata"], d["alta"], d["planejar"], d["kev"], d["total"]]
               for dia, d in sorted(dias.items())],
              numericas=("Hosts", "Imediata", "Alta", "Planejar", "KEV", "Total"))
    ultimos = {}
    for (dia, uuid), l in por_dia.items():
        if uuid not in ultimos or ultimos[uuid]["ts"] < l["ts"]:
            ultimos[uuid] = l
    rel.secao("Situacao mais recente por host",
              ["Host", "Instante", "Imediata", "Alta", "Planejar", "KEV", "Total"],
              [[nomes.get(u, u), data_legivel(l["ts"]), l.get("imediata"), l.get("alta"),
                l.get("planejar"), l.get("kev"), l.get("total")]
               for u, l in sorted(ultimos.items(), key=lambda x: str(nomes.get(x[0], x[0]) or ""))],
              numericas=("Imediata", "Alta", "Planejar", "KEV", "Total"))
    pend = indice.pendentes(_fonte(fontes, "db")) if hasattr(indice, "pendentes") else 0
    if pend:
        rel.avisar("%d capturas ainda fora do indice: rode --report-index para incluir." % pend)
    rel.avisar("Contagens guardadas em claro para este relatorio; o detalhe de cada CVE "
               "fica cifrado com a chave do analista.")
    return rel


# ------------------------------------------------------------------------------
# Operacoes
# ------------------------------------------------------------------------------
def saude_e_cobertura(fontes, filtros, agora=None):
    """Agent health and coverage (OPS-01)."""
    agora = time.time() if agora is None else agora
    rel = Relatorio("saude", "Saude e cobertura dos agentes", filtros, agora)
    _sem_banco(rel, fontes)
    agentes, _ = _agentes(fontes, filtros)
    sem = [a for a in agentes if _sem_contato(a, agora)]
    sem_captura = [a for a in agentes if not a.get("last_capture")]
    rel.acrescentar_resumo("Agentes", len(agentes))
    rel.acrescentar_resumo("Sem contato", len(sem))
    rel.acrescentar_resumo("Sem captura recebida", len(sem_captura))
    linhas = []
    for a in agentes:
        desvio = a.get("clock_offset")
        linhas.append([_nome(a), a.get("ip_address") or "",
                       "sem contato" if _sem_contato(a, agora) else "ativo",
                       data_legivel(epoch(a.get("last_seen"))), data_legivel(a.get("last_capture")),
                       data_legivel(a.get("heartbeat_em")),
                       "" if desvio is None else desvio, len(a.get("alarmes") or {})])
    rel.secao("Agentes", ["Host", "IP", "Situacao", "Ultimo contato", "Ultima captura",
                          "Ultimo heartbeat", "Desvio de relogio (s)", "Alarmes"], linhas,
              pilulas=("Situacao",), numericas=("Desvio de relogio (s)", "Alarmes"))
    rel.avisar(SEM_PERIODO)
    return rel


def tendencia_de_recursos(fontes, filtros, agora=None):
    """Host resource trend (OPS-02): CPU and memory per day, in clear."""
    agora = time.time() if agora is None else agora
    rel = Relatorio("recursos", "Tendencia de recursos dos hosts", filtros, agora)
    db = _fonte(fontes, "db")
    if db is None:
        rel.avisar("Banco do servidor indisponivel.")
        return rel
    uuids = _uuids_filtrados(fontes, filtros)
    nomes = _nomes(fontes)
    desde = filtros.get("desde") if filtros.get("desde") is not None else agora - 30 * 86400
    if filtros.get("desde") is None:
        rel.avisar("Sem periodo informado: ultimos 30 dias.")
    hist = db.get_history(desde, filtros.get("ate") or agora, limit=TETO_HISTORICO) or []
    if len(hist) >= TETO_HISTORICO:
        rel.avisar("Teto de %d capturas atingido." % TETO_HISTORICO)
    grupos = {}
    for h in hist:
        if uuids is not None and h.get("agent_uuid") not in uuids:
            continue
        dia = time.strftime("%Y-%m-%d", time.gmtime(float(h.get("timestamp") or 0)))
        g = grupos.setdefault((h.get("agent_uuid"), dia), [])
        g.append(h)
    linhas = []
    for (uuid, dia), lista in sorted(grupos.items(), key=lambda x: (nomes.get(x[0][0], ""), x[0][1])):
        cpu = [real_tolerante(x.get("cpu_avg")) for x in lista]
        mem = [real_tolerante(x.get("mem_used_mb")) for x in lista]
        linhas.append([nomes.get(uuid, uuid), dia, len(lista), round(sum(cpu) / len(cpu), 1),
                       round(max(cpu), 1), round(sum(mem) / len(mem)), round(max(mem)),
                       sum(1 for x in lista if x.get("is_alert"))])
    rel.secao("Por host e dia (UTC)", ["Host", "Dia", "Capturas", "CPU media (%)",
                                       "CPU maxima (%)", "Memoria media (MB)",
                                       "Memoria maxima (MB)", "Capturas em alerta"], linhas,
              numericas=("Capturas", "CPU media (%)", "CPU maxima (%)", "Memoria media (MB)",
                         "Memoria maxima (MB)", "Capturas em alerta"))
    return rel


def operacao_do_servidor(fontes, filtros, agora=None):
    """Server operation and retention (OPS-03)."""
    rel = Relatorio("operacao", "Operacao do servidor e retencao", filtros, agora)
    metricas = fontes.metricas() if hasattr(fontes, "metricas") else []
    if not metricas:
        rel.avisar("Metricas do servidor indisponiveis.")
    linhas = []
    for m in metricas:
        rot = ", ".join("%s=%s" % (k, v) for k, v in sorted((m.rotulos or {}).items()))
        valor = m.valor
        if m.nome.endswith("_bytes"):
            valor = tamanho_legivel(m.valor)
        elif m.nome.endswith(("_time_seconds", "_timestamp_seconds")):
            valor = data_legivel(m.valor)
        elif m.nome.endswith("_seconds"):
            valor = duracao_legivel(m.valor)
        linhas.append([m.nome, rot, valor, m.ajuda])
    rel.secao("Metricas (as mesmas do /metrics)", ["Metrica", "Rotulos", "Valor", "Descricao"],
              linhas)
    ret = ((getattr(fontes, "config", None) or {}).get("retention")
           or (getattr(fontes, "config", None) or {}).get("storage") or {})
    rel.secao("Configuracao de retencao e armazenamento", ["Parametro", "Valor"],
              [[k, _valor_de_config(k, v)]
               for k, v in sorted(_sem_segredos(ret).items())])
    rel.avisar(SEM_PERIODO)
    return rel


_CHAVES_SECRETAS = ("senha", "password", "passwd", "token", "secret", "segredo", "dsn", "url",
                    "chave_privada", "private_key")


def _sem_segredos(valor):
    """Copy of the dictionary without keys that hold secrets, at any level (AUD-192)."""
    if isinstance(valor, dict):
        return dict((k, _sem_segredos(v)) for k, v in valor.items()
                    if not any(s in str(k).lower() for s in _CHAVES_SECRETAS))
    if isinstance(valor, list):
        return [_sem_segredos(v) for v in valor]
    return valor


def _valor_de_config(chave, valor):
    """Readable configuration value: bytes and seconds with a unit."""
    if isinstance(valor, (dict, list)):
        return json.dumps(valor, ensure_ascii=False)
    k = str(chave).lower()
    if isinstance(valor, (int, float)) and not isinstance(valor, bool):
        if k.endswith("_bytes") or k.endswith("bytes"):
            return tamanho_legivel(valor)
        if k.endswith("_seconds") or k.endswith("_s") or k.endswith("segundos"):
            return duracao_legivel(valor)
    return valor


def comandos_remotos(fontes, filtros, agora=None):
    """Remote commands and scenario assessment (OPS-04)."""
    rel = Relatorio("comandos", "Comandos remotos e afericao dos cenarios", filtros, agora)
    fila = _fonte(fontes, "commands")
    if fila is None:
        rel.avisar("Fila de comandos indisponivel.")
        return rel
    uuids = _uuids_filtrados(fontes, filtros)
    nomes = _nomes(fontes)
    lidos = fila.list_for(limit=TETO_COMANDOS) or []
    if len(lidos) >= TETO_COMANDOS:
        rel.avisar("Teto de %d comandos mais recentes atingido." % TETO_COMANDOS)
    linhas, por_estado, por_comando = [], {}, {}
    for c in lidos:
        if uuids is not None and c.get("agent_uuid") not in uuids:
            continue
        if not instante_passa(c.get("created_at"), filtros):
            continue
        estado = c.get("status") or ""
        por_estado[estado] = por_estado.get(estado, 0) + 1
        g = por_comando.setdefault(c.get("command"), {})
        g[estado] = g.get(estado, 0) + 1
        linhas.append([c.get("id"), nomes.get(c.get("agent_uuid"), c.get("agent_uuid")),
                       c.get("command"), estado, c.get("requested_by"),
                       data_legivel(c.get("created_at")), data_legivel(c.get("finished_at"))])
    for estado, n in sorted(por_estado.items()):
        rel.acrescentar_resumo(estado, n)
    rel.secao("Por comando", ["Comando", "Concluidos", "Falharam", "Pendentes", "Cancelados"],
              [[k, g.get("DONE", 0), g.get("FAILED", 0), g.get("PENDING", 0) + g.get("SENT", 0),
                g.get("CANCELLED", 0)] for k, g in sorted(por_comando.items())],
              numericas=("Concluidos", "Falharam", "Pendentes", "Cancelados"))
    rel.secao("Comandos", ["Id", "Host", "Comando", "Estado", "Pedido por", "Pedido em",
                           "Concluido em"], linhas, pilulas=("Estado",), numericas=("Id",))
    return rel


# ------------------------------------------------------------------------------
# Pericia
# ------------------------------------------------------------------------------
def certidao_de_custodia(fontes, filtros, agora=None):
    """Custody chain certificate of the series (FOR-02), without decrypting."""
    rel = Relatorio("custodia", "Certidao da cadeia de custodia da serie", filtros, agora)
    db = _fonte(fontes, "db")
    if db is None:
        rel.avisar("Banco do servidor indisponivel.")
        return rel
    from src.core.custody import (conferir_serie, conferencia_viva_guardada, SIG_VERIFICADA,
                                  SIG_INVALIDA, SIG_CHAVE_DIVERGENTE, recebida_em, registros_na_ordem)
    agentes, _ = _agentes(fontes, filtros)
    linhas, problemas, das_chaves = [], [], []
    # Public signing key of each agent, to check the signature of
    # each record (since 2026-12-08). Without the table, the column says there was
    # no check.
    try:
        from src.core.chaves_agentes import ChavesDosAgentes, TEXTO_DA_GUARDA, TEXTO_DA_ORIGEM
        chaves = ChavesDosAgentes(db.db_path)
    except Exception:
        chaves = None
    lidas = 0
    for n, a in enumerate(agentes):
        # [F-765] The ceiling is of the report: one per host made the work grow with the hosts.
        if lidas >= TETO_SERIE_CUSTODIA:
            rel.avisar("Teto de %d registros lidos: %d host(s) ficaram de fora. Filtre os hosts.",
                       TETO_SERIE_CUSTODIA, len(agentes) - n)
            break
        # The series is checked whole (the first link is the initial record);
        # the period only trims what is displayed (AUD-179).
        todos = db.get_custody_rows(a.get("uuid"), limite=TETO_SERIE_CUSTODIA) or []
        lidas += len(todos)
        if len(todos) >= TETO_SERIE_CUSTODIA:
            rel.avisar("%s: teto de %d registros lidos; a conferencia cobre so os primeiros.",
                       str(_nome(a)), TETO_SERIE_CUSTODIA, dado=(0,))
        cust = registros_na_ordem(todos)
        perdas = sum(1 for r in todos if r.get("loss"))
        if perdas:
            rel.avisar("%s: %d captura(s) perdida(s) no agente antes da entrega; o registro "
                       "assinado chegou e o elo confere.", str(_nome(a)), perdas, dado=(0,))
        chave = chaves.chave(a.get("uuid")) if chaves else None
        ok, erros = conferir_serie(cust, chave) if cust else (None, [])
        for k in ([] if not chave else list(chave["anteriores"].values()) + [chave]):
            das_chaves.append([
                _nome(a), k["impressao"], TEXTO_DA_GUARDA.get(k["guarda"], k["guarda"]),
                TEXTO_DA_ORIGEM.get(k["origem"], k["origem"]), data_legivel(k["registrada_em"]),
                data_legivel(k["substituida_em"]) if k.get("substituida_em") else "em uso"])
        vivas = [(r.get("id"), conferencia_viva_guardada(r["custody"], chave, r.get("check"), recebida_em(r)))
                 for r in todos if r.get("custody")]
        for ident, v in vivas:
            if v["assinatura"] in (SIG_INVALIDA, SIG_CHAVE_DIVERGENTE):
                erros = list(erros) + ["captura %s: assinatura do agente invalida ou com chave "
                                       "divergente" % ident]
            if v["carimbo"] == "invalido":
                erros = list(erros) + ["captura %s: o carimbo de tempo nao cobre o registro"
                                       % ident]
        if ok and len(erros) > 0:
            ok = False
        regs = [r for r in todos if instante_passa(epoch(r.get("collected_at")), filtros)]
        ids_periodo = set(r.get("id") for r in regs)
        no_periodo = [v for i, v in vivas if i in ids_periodo]
        # [AUD-217] "3 de 5" with the template kept: the HTML shows it in the request language.
        assinadas = (TextoDoServidor.de_molde(
            "%d de %d", sum(1 for v in no_periodo if v["assinatura"] == SIG_VERIFICADA),
            len(no_periodo)) if chave else "sem chave cadastrada")
        carimbos = TextoDoServidor.de_molde(
            "%d de %d", sum(1 for v in no_periodo if v["carimbo"] == "valido"), len(no_periodo))
        primeiro = regs[0] if regs else {}
        ultimo = regs[-1] if regs else {}
        linhas.append([_nome(a), len(regs), sum(1 for r in regs if r.get("custody")),
                       sum(1 for r in regs if not r.get("has_payload")),
                       data_legivel(epoch(primeiro.get("collected_at"))),
                       data_legivel(epoch(ultimo.get("collected_at"))),
                       "sem registro" if ok is None else ("confere" if ok else "rompida"),
                       assinadas, carimbos,
                       ((ultimo.get("custody") or {}).get("digest")
                        or (ultimo.get("custody") or {}).get("payload_sha256") or "")[:64]])
        for e in erros[:50]:
            problemas.append([_nome(a), e])
        if len(erros) > 50:
            rel.avisar("%s: a tabela de problemas mostra %d de %d.", str(_nome(a)), 50, len(erros), dado=(0,))
    rel.acrescentar_resumo("Hosts", len(linhas))
    rel.acrescentar_resumo("Series que conferem", sum(1 for l in linhas if l[6] == "confere"))
    rel.secao("Serie por host", ["Host", "Capturas", "Com registro de custodia",
                                 "Arquivadas ou apagadas", "Primeira", "Ultima", "Cadeia",
                                 "Assinaturas conferidas", "Carimbos RFC 3161 validos",
                                 "Resumo da ultima"], linhas, pilulas=("Cadeia",),
              traduzidas=("Assinaturas conferidas", "Carimbos RFC 3161 validos"),
              numericas=("Capturas", "Com registro de custodia", "Arquivadas ou apagadas"))
    rel.secao("Chaves de assinatura dos agentes", [
        "Host", "Chave", "Onde fica, informado pelo agente", "Como entrou", "Desde", "Ate"],
        das_chaves, traduzidas=("Onde fica, informado pelo agente", "Como entrou", "Ate"))
    rel.secao("Problemas encontrados na conferencia", ["Host", "Problema"], problemas)
    rel.avisar("A conferencia usa os registros de custodia guardados (elos, resumos e "
               "continuidade da chave do agente), sem decifrar as capturas.")
    rel.avisar("A assinatura de cada registro e conferida com a chave publica cadastrada do "
               "agente; o carimbo RFC 3161, quando houver, e conferido contra o proprio "
               "registro, sem rede, e a assinatura da TSA vem da conferencia feita na "
               "gravacao contra o ca_cert.")
    if filtros.get("desde") is not None or filtros.get("ate") is not None:
        rel.avisar("A cadeia e conferida sempre inteira, desde a primeira captura; o periodo "
                   "recorta so as contagens e as datas exibidas.")
    return rel


def linha_do_tempo(fontes, filtros, agora=None):
    """Corrected forensic timeline (FOR-03)."""
    rel = Relatorio("linha_do_tempo", "Linha do tempo forense corrigida", filtros, agora)
    filtros = _com_janela(rel, filtros, UM_DIA, agora, "ultimas 24 horas")
    eventos = _eventos(rel, fontes, filtros)
    nomes = _nomes(fontes)
    linhas = [[data_legivel(_instante_evento(e)), data_legivel(e.get("ts")),
               e.get("clock_offset"), nomes.get(e.get("agent_uuid"), e.get("agent_uuid")),
               e.get("type"), e.get("severity"), e.get("subject"), e.get("capture_id")]
              for e in eventos]
    rel.acrescentar_resumo("Eventos", len(linhas))
    rel.acrescentar_resumo("Hosts", len(set(e.get("agent_uuid") for e in eventos)))
    rel.secao("Eventos (instante corrigido pelo desvio de relogio de cada host)",
              ["Instante corrigido", "Instante no host", "Desvio (s)", "Host", "Tipo",
               "Severidade", "Evento", "Captura"], linhas, pilulas=("Severidade",),
              numericas=("Desvio (s)", "Captura"))
    return rel


# ------------------------------------------------------------------------------
# Exchange (F-466): OCSF and CASE/UCO from the clear events
# ------------------------------------------------------------------------------


def ocsf(fontes, filtros, agora=None):
    """
    Events in OCSF 1.1 format: findings as Detection Finding (class 2004),
    the rest as Base Event (class 0). JSON Lines in the attachment.
    """
    agora = time.time() if agora is None else agora
    rel = Relatorio("ocsf", "Eventos em OCSF", filtros, agora)
    eventos = _eventos(rel, fontes, filtros)
    nomes = _nomes(fontes)
    versao = getattr(fontes, "versao", "") or ""
    saida = []
    for e in eventos:
        saida.append(evento_ocsf(
            _instante_evento(e), e.get("severity"), e.get("subject"), e.get("fingerprint") or str(e.get("id")),
            e.get("agent_uuid"), nomes.get(e.get("agent_uuid"), ""), versao, e.get("ts"),
            {"sys_inspector_type": e.get("type"), "capture_id": e.get("capture_id"),
             "clock_offset": e.get("clock_offset")},
            achado=e.get("type") == "finding.raised", tecnica=(e.get("detail") or {}).get("technique") or ""))
    rel.acrescentar_resumo("Eventos exportados", len(saida))
    if getattr(rel, "teto_de_eventos", False):
        # [REV-033] The attachment is what the SIEM imports: the cut is said in it
        # too, as a last line that is not an event (no class_uid).
        saida.append({"sys_inspector_export": {
            "truncated": True, "ceiling": TETO_EVENTOS, "events": len(saida),
            "note": "ceiling reached: only the most recent events of the period; "
                    "narrow the period to export the beginning"}})
    rel.anexo_linhas = saida
    rel.secao("Classes OCSF", ["Classe", "Eventos"],
              [["Detection Finding (2004)", sum(1 for x in saida if x.get("class_uid") == 2004)],
               ["Base Event (0)", sum(1 for x in saida if x.get("class_uid") == 0)]],
              numericas=("Eventos",))
    rel.avisar("Eventos que nao sao achado saem como Base Event; o tipo original fica em "
               "unmapped.sys_inspector_type.")
    return rel


def case_uco(fontes, filtros, agora=None):
    """
    Provenance in CASE/UCO 1.3 (JSON-LD): each capture of the series as a
    ProvenanceRecord with the SHA-256 digest recorded in custody.
    """
    rel = Relatorio("case_uco", "Proveniencia em CASE/UCO", filtros, agora)
    db = _fonte(fontes, "db")
    if db is None:
        rel.avisar("Banco do servidor indisponivel.")
        return rel
    agentes, _ = _agentes(fontes, filtros)
    grafo = [{"@id": "kb:tool-sys-inspector", "@type": "uco-tool:Tool",
              "uco-core:name": "Sys-Inspector",
              "uco-tool:version": getattr(fontes, "versao", "") or ""}]
    total, por_host, teto = 0, [], False
    from src.core.custody import conferencia_viva_guardada, recebida_em, SIG_VERIFICADA, TEXTO_DA_ASSINATURA
    try:
        from src.core.chaves_agentes import ChavesDosAgentes
        chaves = ChavesDosAgentes(db.db_path)
    except Exception:
        chaves = None
    for a in agentes:
        exportadas, quando_min, quando_max = 0, None, None
        chave = chaves.chave(a.get("uuid")) if chaves else None
        dispositivo = "kb:device-%s" % a.get("uuid")
        grafo.append({"@id": dispositivo, "@type": "uco-observable:ObservableObject",
                      "uco-core:hasFacet": [{"@type": "uco-observable:DeviceFacet",
                                             "uco-observable:serialNumber": a.get("uuid")},
                                            {"@type": "uco-observable:ComputerSpecificationFacet",
                                             "uco-observable:hostname": _nome(a)}]})
        for r in db.get_custody_rows(a.get("uuid"), desde=filtros.get("desde"),
                                     ate=filtros.get("ate"),
                                     limite=max(TETO_CUSTODIA - total, 0) + 1) or []:
            quando = epoch(r.get("collected_at"))
            if not instante_passa(quando, filtros):
                continue
            if total >= TETO_CUSTODIA:
                teto = True
                break
            exportadas += 1
            if quando is not None:
                quando_min = quando if quando_min is None else min(quando_min, quando)
                quando_max = quando if quando_max is None else max(quando_max, quando)
            c = r.get("custody") or {}
            resumo = c.get("digest") or c.get("payload_sha256")
            item = {"@id": "kb:capture-%s" % r.get("id"),
                    "@type": "uco-observable:ObservableObject",
                    "uco-core:name": "captura %s" % r.get("id"),
                    "uco-core:hasFacet": [{"@type": "uco-observable:ContentDataFacet",
                                           "uco-observable:hash": ([{
                                               "@type": "uco-types:Hash",
                                               "uco-types:hashMethod": "SHA256",
                                               "uco-types:hashValue": resumo}] if resumo else [])}]}
            # Agent signature and RFC 3161 stamp, checked now without network
            # (uco-observable:DigitalSignatureInfoFacet, UCO 1.5.0).
            viva = conferencia_viva_guardada(c, chave, r.get("check"), recebida_em(r)) if c else None
            if viva:
                item["uco-core:hasFacet"].append({
                    "@type": "uco-observable:DigitalSignatureInfoFacet",
                    "uco-observable:signatureExists": bool(c.get("signature")),
                    "uco-observable:signatureVerified": viva["assinatura"] == SIG_VERIFICADA,
                    "uco-observable:signatureDescription": (
                        "%s do agente, chave %s: %s"
                        % (c.get("signature_algorithm") or "rsa-pss-sha256",
                           c.get("agent_key_fingerprint") or "sem impressao",
                           TEXTO_DA_ASSINATURA.get(viva["assinatura"], viva["assinatura"])))})
                carimbo = c.get("timestamp_authority") or {}
                if carimbo.get("status") == "carimbado":
                    item["uco-core:hasFacet"].append({
                        "@type": "uco-observable:DigitalSignatureInfoFacet",
                        "uco-observable:signatureExists": True,
                        "uco-observable:signatureVerified": viva["carimbo"] == "valido",
                        "uco-observable:signatureDescription": (
                            "carimbo de tempo RFC 3161 de %s, genTime %s, serial %s: %s"
                            % (carimbo.get("url"), carimbo.get("gen_time_utc"),
                               carimbo.get("serial"), viva["carimbo"]))})
            acao = {"@id": "kb:collect-%s" % r.get("id"), "@type": "case-investigation:InvestigativeAction",
                    "uco-core:name": "captura do agente",
                    "uco-action:instrument": {"@id": "kb:tool-sys-inspector"},
                    "uco-action:object": [{"@id": dispositivo}],
                    "uco-action:result": [{"@id": item["@id"]}]}
            if quando is not None:
                # Without a known instant, the field is left out (AUD-187).
                acao["uco-action:startTime"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                             time.gmtime(quando))
            grafo.extend([item, acao])
            total += 1
        por_host.append([_nome(a), exportadas, data_legivel(quando_min), data_legivel(quando_max)])
        if teto:
            # [F-770, F-771] The file goes alone to other tools: it says by itself that it is partial.
            faltam = len(agentes) - len(por_host)
            grafo.append({"@id": "kb:export-notice", "@type": "uco-core:Bundle",
                          "uco-core:description": "Partial export: ceiling of %d captures reached; %d host(s) "
                          "after the last one listed were not read." % (TETO_CUSTODIA, faltam)})
            if faltam:
                rel.avisar("%d host(s) nao foram lidos por causa do teto.", faltam)
            break
    rel.anexo = {"@context": {"kb": "http://example.org/kb/",
                              "case-investigation": "https://ontology.caseontology.org/case/investigation/",
                              "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
                              "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
                              "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
                              "uco-tool": "https://ontology.unifiedcyberontology.org/uco/tool/",
                              "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/"},
                 "@graph": grafo}
    rel.acrescentar_resumo("Hosts", len(agentes))
    rel.acrescentar_resumo("Capturas", total)
    rel.secao("Capturas exportadas por host", ["Host", "Capturas", "Primeira", "Ultima"], por_host,
              numericas=("Capturas",))
    if teto:
        rel.avisar("Teto de %d capturas atingido: estreite o periodo ou filtre os hosts."
                   % TETO_CUSTODIA)
    rel.avisar("O prefixo kb: identifica os objetos deste arquivo; troque pelo da sua base "
               "de conhecimento ao importar.")
    return rel


# ------------------------------------------------------------------------------
# Catalogo
# ------------------------------------------------------------------------------
class Item(object):
    """Entrada do catalogo."""

    def __init__(self, chave, titulo, grupo, descricao, funcao=None, filtros=(),
                 decifra=False, rota_do_host=None, anexo=None, normas=(), para_que=""):
        self.chave = chave
        self.titulo = titulo
        self.grupo = grupo
        self.descricao = descricao
        self.funcao = funcao
        self.filtros = tuple(filtros)
        self.decifra = decifra
        # Report of a capture that already exists on the host page: only the address.
        self.rota_do_host = rota_do_host
        # Own attachment format (stix, ocsf, case_uco): comes in addition to HTML/CSV/JSON.
        self.anexo = anexo
        # [UX-040] Standards and references the report supports (the mapping of the
        # reports study) and the question it answers.
        self.normas = tuple(normas)
        self.para_que = para_que
        # Teams that use the report (filled by _times_do_item).
        self.times = ()


_HOST = ("agente", "ambiente", "criticidade", "dono")
_TUDO = _HOST + ("desde", "ate")

CATALOGO = (
    Item("panorama", "Panorama executivo de risco", "gestao",
         "Hosts em alerta, achados graves e conformidade em uma pagina.",
         panorama_executivo, _HOST,
         normas=("NIST CSF 2.0", "ISO/IEC 27001", "CIS v8"),
         para_que="Qual e a situacao de risco agora e quais hosts pedem atencao primeiro? "
                  "Para a reuniao de gestao e o acompanhamento semanal."),
    Item("placar", "Placar por grupo, dono e ambiente", "gestao",
         "Achados e hosts em alerta somados por etiqueta.", placar_por_grupo, _HOST,
         normas=("NIST CSF 2.0", "ISO/IEC 27001"),
         para_que="Qual area, dono ou ambiente concentra os problemas? Para cobrar cada "
                  "responsavel pelo que e dele."),
    Item("executivo", "Executivo de uma captura", "gestao",
         "Resumo para gestao de um host, na pagina do host.", rota_do_host="/executivo/%s",
         decifra=True, normas=("NIST SP 800-86", "RFC 3227"),
         para_que="O que aconteceu neste host, em linguagem de gestao, para decidir a resposta."),
    Item("conformidade", "Conformidade OpenSCAP de varios hosts e deriva", "grc",
         "Ultima rodada por perfil, regras violadas em mais hosts e deriva.",
         conformidade_openscap, _TUDO + ("perfil",),
         normas=("OpenSCAP XCCDF", "CIS Benchmarks", "DISA STIG"),
         para_que="Os hosts seguem o perfil de seguranca adotado e o que piorou desde a "
                  "rodada anterior? Para auditoria e para a fila de correcao."),
    Item("controles", "Matriz de controles tocados", "grc",
         "Tecnicas observadas ligadas a NIST SP 800-53, CIS v8, CSF 2.0 e D3FEND.",
         matriz_de_controles, _TUDO,
         normas=("MITRE ATT&CK", "NIST SP 800-53", "CIS v8", "NIST CSF 2.0", "ISO/IEC 27001",
                 "PCI-DSS", "LGPD", "GDPR"),
         para_que="Quais controles das normas foram postos a prova pelo que foi observado? "
                  "Para a auditoria ligar cada achado ao controle."),
    Item("acessos", "Auditoria de acesso a evidencia", "grc",
         "Quem abriu qual captura, quando e de onde, com o estado da cadeia de hashes.",
         auditoria_de_acessos, _TUDO,
         normas=("RFC 3227", "ISO/IEC 27001 A.8.15", "NIST SP 800-92", "CPP art. 158"),
         para_que="Quem viu a evidencia e quando? Para provar que o acesso a capturas foi "
                  "controlado e registrado."),
    Item("software", "Inventario de software e SBOM de varios hosts", "grc",
         "Pacotes por host e versoes divergentes entre hosts da mesma distribuicao.",
         inventario_de_software, _HOST, decifra=True,
         normas=("CycloneDX 1.5", "SPDX 2.3", "NTIA SBOM", "ISO/IEC 27001"),
         para_que="O que esta instalado e onde ha versoes diferentes do mesmo pacote? Para "
                  "inventario, licencas e padronizacao."),
    Item("endurecimento", "Endurecimento de kernel e contas locais", "grc",
         "Parametros do kernel fora do recomendado e problemas em contas locais.", endurecimento,
         _HOST, decifra=True,
         normas=("CIS Benchmarks", "NIST SP 800-53", "PCI-DSS"),
         para_que="Quais parametros de protecao do kernel e quais contas estao fora do "
                  "recomendado, e o que ajustar em cada host."),
    Item("incidente", "Insumos para comunicacao de incidente", "grc",
         "Hosts afetados, periodo, achados graves e tecnicas, para a comunicacao.",
         insumos_de_incidente, _TUDO, decifra=True,
         normas=("LGPD", "GDPR", "ISO/IEC 27043"),
         para_que="Quais fatos tecnicos a comunicacao do incidente precisa (hosts, periodo, "
                  "o que foi visto)? Para o DPO e o juridico redigirem."),
    Item("correlacao", "Correlacao e campanhas entre hosts", "soc",
         "Conclusoes das regras de correlacao sobre os eventos do periodo.", correlacao, _TUDO,
         normas=("MITRE ATT&CK", "NIST SP 800-86"),
         para_que="O mesmo ataque aparece em mais de um host? Para o SOC enxergar campanhas."),
    Item("attck", "Mapa de calor ATT&CK e contramedidas D3FEND", "soc",
         "Ocorrencias por tatica e tecnica, com as contramedidas.", mapa_attck, _TUDO,
         normas=("MITRE ATT&CK", "MITRE D3FEND"),
         para_que="Que tipo de comportamento de ataque foi mais visto e que defesa cobre "
                  "cada tecnica? Para priorizar deteccao e protecao."),
    Item("comparacao", "Comparacao de duas capturas", "soc",
         "O que mudou entre as duas ultimas capturas completas de um host.",
         rota_do_host="/history/%s", decifra=True,
         normas=("NIST SP 800-86", "ISO/IEC 27042"),
         para_que="O que mudou no host entre antes e depois de um evento?"),
    Item("tres_camadas", "Visao em 3 camadas", "soc",
         "Comportamento, vulnerabilidade e conformidade de um host, na pagina do host.",
         rota_do_host="/normas/%s", decifra=True,
         normas=("MITRE ATT&CK", "CVE", "OpenSCAP", "NIST SP 800-53", "CIS v8", "RFC 3227"),
         para_que="Uma visao unica do host para entregar a quem corrige."),
    Item("persistencia", "Persistencia, rootkit, privilegios e memoria em varios hosts", "soc",
         "Eventos dessas quatro classes em todos os hosts filtrados.",
         persistencia_e_privilegio, _TUDO,
         normas=("MITRE ATT&CK",),
         para_que="Alguem se instalou para ficar, escondeu-se ou ganhou privilegio? Para a "
                  "caca a ameacas."),
    Item("stix", "STIX de varios hosts", "troca",
         "Bundle STIX 2.1 com os achados da ultima captura de cada host.", stix_dos_hosts,
         _HOST, decifra=True, anexo="stix",
         normas=("OASIS STIX 2.1",),
         para_que="Pacote de intercambio para plataformas de inteligencia (MISP, OpenCTI). "
                  "A pagina so resume; o arquivo STIX e o que se importa."),
    Item("vulnerabilidades", "Priorizacao de vulnerabilidades por execucao", "vuln",
         "CVEs por prioridade, em uso e em escuta, com SSVC aproximado.",
         priorizacao_de_vulnerabilidades, _HOST, decifra=True,
         normas=("OVAL", "CVE", "CVSS", "FIRST EPSS", "CISA KEV", "SSVC"),
         para_que="Quais vulnerabilidades corrigir primeiro, considerando o que esta de fato "
                  "em execucao e exposto?"),
    Item("reiniciar", "Servicos que precisam reiniciar apos atualizacao", "vuln",
         "Processos que ainda usam a versao antiga de um pacote atualizado.",
         servicos_para_reiniciar, _HOST, decifra=True,
         normas=("ISO/IEC 27001 A.8.8",),
         para_que="O pacote foi atualizado, mas o processo antigo continua rodando? Para "
                  "planejar os reinicios que completam a correcao."),
    Item("integridade", "Integridade de pacotes e cadeia de suprimentos", "vuln",
         "Pacotes sem assinatura, chaves por host e definicoes de outra chave.",
         integridade_de_pacotes, _HOST, decifra=True,
         normas=("ISO/IEC 27001 A.8.9", "NIST SP 800-53 SI-7"),
         para_que="Ha software instalado sem assinatura ou de fornecedor inesperado?"),
    Item("evolucao", "Evolucao das vulnerabilidades no tempo", "vuln",
         "Contagens por dia e por host, pelo indice em claro.", evolucao_de_vulnerabilidades,
         _TUDO, normas=("NIST CSF 2.0", "CIS v8"),
         para_que="O backlog de vulnerabilidades esta diminuindo? Para acompanhar a gestao "
                  "de correcoes ao longo do tempo."),
    Item("saude", "Saude e cobertura dos agentes", "ops",
         "Contato, ultima captura, heartbeat, desvio de relogio e alarmes.", saude_e_cobertura,
         _HOST, normas=("NIST SP 800-92", "RFC 3227"),
         para_que="Todos os hosts estao sendo observados e com relogio confiavel?"),
    Item("recursos", "Tendencia de recursos dos hosts", "ops",
         "CPU e memoria por host e dia.", tendencia_de_recursos, _TUDO,
         normas=(),
         para_que="Algum host esta perto do limite de CPU ou memoria? Para capacidade."),
    Item("operacao", "Operacao do servidor e retencao", "ops",
         "Metricas do servidor e a configuracao de retencao.", operacao_do_servidor, (),
         normas=("NIST SP 800-92",),
         para_que="O servidor esta saudavel e guardando as capturas pelo tempo definido?"),
    Item("comandos", "Comandos remotos e afericao dos cenarios", "ops",
         "Comandos pedidos, por estado e por tipo.", comandos_remotos, _TUDO,
         normas=("ISO/IEC 27042",),
         para_que="Quais comandos foram pedidos aos agentes, por quem, e se concluiram."),
    Item("pericial", "Relatorio pericial de uma captura", "pericia",
         "Relatorio tecnico pericial completo de uma captura, na pagina do host.",
         rota_do_host="/agent/%s", decifra=True,
         normas=("RFC 3227", "ISO/IEC 27037", "ISO/IEC 27042", "NIST SP 800-86", "CPP art. 158"),
         para_que="O documento tecnico de uma captura para pericia e processo."),
    Item("custodia", "Certidao da cadeia de custodia da serie", "pericia",
         "Conferencia da serie de capturas de cada host, sem decifrar.",
         certidao_de_custodia, _TUDO,
         normas=("RFC 3227", "ISO/IEC 27037", "CPP art. 158"),
         para_que="A serie de capturas esta integra, sem lacuna nem adulteracao?"),
    Item("linha_do_tempo", "Linha do tempo forense corrigida", "pericia",
         "Eventos dos hosts no instante corrigido pelo desvio de relogio.", linha_do_tempo,
         _TUDO, normas=("RFC 3227", "NIST SP 800-86", "ISO/IEC 27042"),
         para_que="Em que ordem as coisas aconteceram entre hosts, com o relogio corrigido?"),
    Item("ocsf", "Eventos em OCSF", "troca",
         "Eventos do periodo em OCSF 1.1 (JSON Lines), para SIEM e data lake.", ocsf, _TUDO,
         anexo="ocsf", normas=("OCSF 1.1",),
         para_que="Pacote de intercambio para SIEM e data lake. A pagina so resume; o arquivo "
                  "OCSF (JSON Lines) e o que se importa."),
    Item("case_uco", "Proveniencia em CASE/UCO", "troca",
         "Capturas e resumos SHA-256 em CASE/UCO (JSON-LD), para ferramentas forenses.",
         case_uco, _TUDO, anexo="case_uco", normas=("CASE/UCO",),
         para_que="Pacote de intercambio para ferramentas forenses. A pagina so resume; o "
                  "arquivo CASE/UCO (JSON-LD) e o que se importa."),
)


def item(chave):
    """Catalogue entry by key, or None."""
    return next((i for i in CATALOGO if i.chave == chave), None)


def chaves():
    """Keys of the reports generated by the server, in display order."""
    return [i.chave for i in CATALOGO if i.funcao is not None]


# Teams that use each report: Blue (defense), Red (attack and scenario
# assessment), Gray (governance, audit and proof), plus the group audience.
TIMES = ("Blue Team", "Red Team", "Gray Team", "Diretoria", "GRC", "Ops", "Pericia")
_BLUE = ("correlacao", "attck", "comparacao", "tres_camadas", "persistencia", "vulnerabilidades",
         "reiniciar", "integridade", "evolucao", "endurecimento", "saude", "comandos", "stix",
         "ocsf")
_RED = ("attck", "comandos", "persistencia", "endurecimento", "vulnerabilidades", "conformidade")
_GRAY = ("conformidade", "controles", "acessos", "software", "endurecimento", "incidente",
         "tres_camadas", "custodia", "linha_do_tempo", "comandos", "panorama", "placar",
         "case_uco")
_TIME_DO_GRUPO = {"gestao": "Diretoria", "grc": "GRC", "ops": "Ops", "pericia": "Pericia"}


def _times_do_item(it):
    """Teams of the item, in TIMES order."""
    tem = set()
    for time_, chaves in (("Blue Team", _BLUE), ("Red Team", _RED), ("Gray Team", _GRAY)):
        if it.chave in chaves:
            tem.add(time_)
    if it.grupo in _TIME_DO_GRUPO:
        tem.add(_TIME_DO_GRUPO[it.grupo])
    return tuple(t for t in TIMES if t in tem)


for _it in CATALOGO:
    _it.times = _times_do_item(_it)


def gerar_relatorio(chave, fontes, filtros, agora=None):
    """Report of the requested key; KeyError if it is not in the catalogue."""
    entrada = item(chave)
    if entrada is None or entrada.funcao is None:
        raise KeyError(chave)
    rel = entrada.funcao(fontes, filtros, agora=agora)
    rel.para_que = entrada.para_que or None
    rel.normas = entrada.normas
    rel.times = tuple(getattr(entrada, "times", ()) or ())
    ignorados = sorted(k for k in filtros if k not in entrada.filtros)
    if ignorados:
        rel.avisar("Filtro(s) sem efeito neste relatorio: %s." % ", ".join(ignorados))
    return rel
