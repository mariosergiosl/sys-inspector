# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/exporters/html_report.py
# DESCRIPTION: Generates the HTML reports (Static & Dynamic).
#              Handles visual formatting, Cgroup interpretation, and AJAX fragments.
#
#              UPDATED:
#              - UX: Added "ACTIVE CONNECTIONS" label to distinguish from Drops.
#              - SAFETY: Limited Blocked Packets list to Top 50 to prevent
#                        HTML explosion during massive Port Scans.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

# import os
import re
import datetime
import html as html_lib
from urllib.parse import quote as urlquote
from src.exporters.web_assets import (HTML_TEMPLATE, CSS_BASE, JS_BLOCK,
                                      _JS_COLUNAS_CORE,
                                      LEGEND_HTML, FILTER_BAR_HTML,
                                      BADGE_LEGEND_HTML)
from src.core.findings import (SEV_INFO, SEV_LOW, SEVERITY_ORDER, confidence_label,
                               custody_label, custody_level, has_referral,
                               CONF_CONFIRMED,
                               CONF_PROBABLE, CONF_HEURISTIC, CUSTODY_NONE)
from src.core import marca
from src.core import risk
from src.core.i18n import t, lang_html, traduzir_frase
from src.core.textos_do_agente import achados_no_idioma, no_idioma
from src.core import badges as badges_reg
from src.core.attack import describe, technique_url, used_techniques


# ------------------------------------------------------------------------------
# LOGIC HELPERS
# ------------------------------------------------------------------------------
def format_bytes(size):
    """Converts bytes to human readable string."""
    if size < 1024:
        return "0"
    for unit in ['K', 'M', 'G', 'T']:
        size /= 1024
        if size < 1024:
            return f"{size:.1f}{unit}"
    return f"{size:.1f}P"


def format_number(num):
    """Formats large numbers (e.g. 37000 -> 37k)."""
    if num >= 1000000:
        return f"{num/1000000:.1f}M"
    if num >= 1000:
        return f"{num/1000:.1f}k"
    return str(num)


# [UX-016] Diretorios de biblioteca do sistema. Biblioteca daqui, e fora da
# lista suspeita, vai para o bloco recolhido do detalhe: continua na tela, com
# a contagem, mas nao empurra para baixo o que e incomum.
_DIRS_LIB_SISTEMA = ("/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/",
                     "/usr/libexec/")

# Descritores que nao sao arquivo com nome: socket, pipe e inode anonimo.
_PREFIXOS_SEM_NOME = ("socket:[", "pipe:[", "anon_inode:", "[eventfd]",
                      "[eventpoll]", "[signalfd]", "[timerfd]")


def _recolhido(titulo, itens_html):
    """Bloco recolhido com a contagem no titulo (UX-016)."""
    if not itens_html:
        return ""
    return ("<details class='det-recolhido'><summary>%s (%d)</summary>"
            "<div class='list-box'>%s</div></details>"
            % (titulo, len(itens_html), "\n".join(itens_html)))


def is_suspicious_lib(libpath):
    """Checks if a library path is suspicious."""
    bad_prefixes = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/")
    if libpath.startswith(bad_prefixes) or "(deleted)" in libpath:
        return True
    return False


def _format_security_context(ctx):
    """Parses security context string to identify SELinux or AppArmor."""
    ctx = ctx.strip() if ctx else ""
    # [SEC-002] O contexto vem do host analisado; a classificacao abaixo olha
    # ":" "/" "(", que o escape nao altera.
    ctx_bruto = ctx
    ctx = _esc(ctx)

    if not ctx_bruto or ctx_bruto == "N/A" or ctx_bruto == "unconfined":
        tooltip = "Process is running without mandatory access control enforcement."
        return f"<span style='color:#a0a0a0; cursor:help' title='{tooltip}'>[None] No SELinux Context / No AppArmor Confinement</span> <span style='font-size:0.9em;color:#949494'>({ctx if ctx else 'Empty'})</span>"

    if ":" in ctx and len(ctx.split(":")) >= 3:
        tooltip = "SELinux Context:\nUser : Role : Type : Level"
        return f"<span style='color:var(--acc-txt);cursor:help' title='{tooltip}'>[SELinux]</span> {ctx}"

    if "/" in ctx or "(" in ctx:
        tooltip = "AppArmor Profile:\nName (Mode)"
        return f"<span style='color:var(--pur);cursor:help' title='{tooltip}'>[AppArmor]</span> {ctx}"

    return f"<span style='color:#ccc'>[Custom/Other]</span> {ctx}"


def build_disk_string(path, mount_map, is_container=False):
    """
    Matches a file path to its mount point metadata.
    Includes logic for Root Fallback, Tmpfs, and Container Overlay.
    """
    if path.startswith(("/proc/", "/sys/", "socket:", "pipe:", "anon_inode:")):
        return "<span class='disk-str'>(Pseudo/Virtual)</span>"

    best_match = ""
    info = None
    for mp, d in mount_map.items():
        if path == mp or path.startswith(mp + "/"):
            if len(mp) > len(best_match):
                best_match = mp
                info = d

    if not info and path.startswith("/") and '/' in mount_map:
        best_match = '/'
        info = mount_map['/']

    if info:
        meta = []
        # [SEC-002] Campos do lsblk do host analisado, escapados.
        if info.get('fstype'): meta.append(f"FS:{_esc(info['fstype'])}")
        if info.get('name'): meta.append(f"DEV:/dev/{_esc(info['name'])}")
        if info.get('uuid'): meta.append(f"UUID:{_esc(info['uuid'])}")
        if info.get('hctl'): meta.append(f"<span class='hctl-tag'>HCTL:{_esc(info['hctl'])}</span>")
        return f"<span class='disk-str'>({' '.join(meta)})</span>"

    if path.startswith(("/dev/shm", "/run", "/var/run", "/tmp")):
        return "<span class='disk-str'>(FS:tmpfs/Memory)</span>"

    if is_container:
        return "<span class='disk-str'>(FS:Overlay/Container)</span>"

    if path.startswith("/"):
        return "<span class='disk-str'>(FS: Host Filesystem | Mount info missing)</span>"

    return ""


# [2026-08-18, pedido] "Probe Signals" nao e o UNICO lugar do
# detalhe do processo com dado ligado a um badge -- Security Forensics
# tambem e. As frases de detection_reasons sao texto livre (nao tem uma
# chave estruturada como as sondas do F-201), entao o icone vem de casar um
# pedaco do texto com o badge que aquela deteccao de fato dispara em
# process_tree.py. Ordem importa: o primeiro pedaco que bater vence.
_ICONE_POR_TRECHO_DO_MOTIVO = (
    ("Executable deleted from disk", "DELETED"),
    ("INTEGRITY: Binary file has been deleted", "DELETED"),
    ("Fileless execution from memory", "DELETED"),
    ("Unsafe Library Path", "UNSAFE"),
    ("Executed from unsafe path", "UNSAFE"),
    ("LOCATION: Executed from temporary", "UNSAFE"),
    ("GPU Hardware Access", "GPU"),
    ("GPU Library Loaded", "GPU"),
    ("Heuristic Name Match", "MINER"),
    ("Filesystem Anomaly", "IMMUTABLE"),
    ("Security Inspector", "EDR/AV"),
    ("INSPECTION TYPE", "EDR/AV"),
    ("Sync mode causes", "EDR/AV"),
    ("ZOMBIE/DEFUNCT", "ZOMBIE"),
)


def _icone_do_motivo(motivo):
    """Icone do badge que este motivo de deteccao dispara, ou "" se nenhum bater."""
    for trecho, tag in _ICONE_POR_TRECHO_DO_MOTIVO:
        if trecho in motivo:
            return badges_reg.TAG_MAP.get(tag, ("",))[0]
    return ""


def _explicacao_do_motivo(motivo):
    """
    [F-425] O que este motivo significa: o significado do mesmo badge que da o
    icone (TAG_MAP, quarto campo), fonte unica com a dica e o popup. "" quando
    nenhum trecho bate.
    """
    for trecho, tag in _ICONE_POR_TRECHO_DO_MOTIVO:
        if trecho in motivo:
            entrada = badges_reg.TAG_MAP.get(tag)
            return entrada[3] if entrada and len(entrada) > 3 else ""
    return ""


def _get_anomaly_reasons(node):
    reasons = []
    if hasattr(node, 'detection_reasons') and node.detection_reasons:
        for r in node.detection_reasons:
            reasons.append(r)

    if node.is_inspector:
        reasons.append("PROCESS ROLE: Security Inspector. Holds FANOTIFY handle.")
        if node.inspector_data:
            mode = node.inspector_data.get("mode", "Unknown")
            flags = node.inspector_data.get("flags", "")
            reasons.append(f"INSPECTION TYPE: {mode} (Flags: {flags})")
            if "SYNC" in mode:
                reasons.append("IMPACT: Sync mode causes direct I/O latency on target processes.")

    from src.collectors.process_tree import unsafe_path_in_cmdline
    unsafe = unsafe_path_in_cmdline(node.cmd)
    if unsafe and not any("unsafe path" in r for r in reasons):
        reasons.append(f"LOCATION: Executed from temporary directory: {unsafe}")

    if "(deleted)" in node.cmd:
        reasons.append("INTEGRITY: Binary file has been deleted from disk while running")

    return reasons


# ------------------------------------------------------------------------------
# CGROUP LOGIC
# ------------------------------------------------------------------------------
def _analyze_cgroup_path(path):
    html = ""
    category = "System"
    runtime_color = "#888"
    runtime_name = "Unknown/System"

    if "libpod" in path:
        runtime_name = "Podman (Libpod)"
        runtime_color = "#b180ff"
        category = "Container"
    elif "docker" in path:
        runtime_name = "Docker Engine"
        runtime_color = "#0078d4"
        category = "Container"
    elif "kubepods" in path:
        runtime_name = "Kubernetes (K8s)"
        runtime_color = "#4ec9b0"
        category = "Container"
    elif "machine.slice" in path:
        runtime_name = "Systemd VM/LXC"
        runtime_color = "#fcc419"
        category = "VM"
    elif ".slice" in path or ".service" in path:
        parts = path.split('/')
        svc = parts[-1] if parts else path
        if svc == "": svc = "Root Slice"
        runtime_name = svc
        category = "System"

    # [SEC-002] Nome do servico e caminho do cgroup vem do host analisado.
    html = f"<span style='color:{runtime_color}; font-weight:bold'>{_esc(runtime_name)}</span>"

    full_id = path
    match = re.search(r'([a-f0-9]{64})', path)
    if match:
        full_id = match.group(1)
        html += f" <span style='color:#949494'>ID:</span> <span style='font-family:monospace; color:#ccc'>{full_id}</span>"
    else:
        if category == "System":
            clean = path.strip("/")
            if not clean: clean = "/"
            html += f" <span style='color:#a0a0a0'>{_esc(clean)}</span>"

    return category, html, full_id


def _process_cgroups_block(raw_cgroups):
    if not raw_cgroups: return ""

    grouped = {}

    for line in raw_cgroups:
        parts = line.split(':')
        if len(parts) < 3: continue

        controllers = parts[1] if parts[1] else "unified"
        path = parts[2]

        is_v2 = "unified" in controllers
        ver_label = "[v2]" if is_v2 else "[v1]"
        ver_style = "color:var(--cyn); font-size:9px; border:1px solid var(--cyn); padding:0 3px; border-radius:2px; margin-right:5px" if is_v2 else "color:#888; font-size:9px; border:1px solid #555; padding:0 3px; border-radius:2px; margin-right:5px"
        ver_html = f"<span style='{ver_style}'>{ver_label}</span>"

        if path not in grouped:
            cat, display_html, _ = _analyze_cgroup_path(path)
            grouped[path] = {
                "html": display_html,
                "ctrls": set(),
                "ver_html": ver_html
            }

        for c in controllers.split(','):
            if c: grouped[path]["ctrls"].add(c)

    final_html = ""
    for path, data in grouped.items():
        ctrl_tags = ""
        for c in sorted(data["ctrls"]):
            ctrl_tags += f"<span style='background:#333; color:#aaa; border:1px solid #555; padding:2px 4px; font-size:10px; border-radius:3px; margin-right:4px; display:inline-block;'>{_esc(c)}</span>"

        final_html += f"<div style='margin-bottom:6px; border-bottom:1px dashed #333; padding-bottom:4px'>"
        final_html += f"<div>{data['html']}</div>"
        final_html += f"<div style='margin-top:4px'>{ctrl_tags} {data['ver_html']}</div>"
        final_html += f"<div style='font-size:9px; color:#949494; margin-top:2px; word-break:break-all'>{_esc(path)}</div>"
        final_html += "</div>"

    return final_html


# ------------------------------------------------------------------------------
# HTML SAFETY
# ------------------------------------------------------------------------------
def _esc(value):
    """
    Escapa um valor para insercao segura no relatorio (texto ou atributo).

    Necessario porque o conteudo capturado e controlado por quem esta no host
    analisado: linha de comando, caminhos de arquivo e bibliotecas podem conter
    aspas, '<' ou '&'. Sem escapar, uma aspa numa cmdline fecha o atributo
    title="..." e o restante do texto vaza para a pagina; um processo nomeado
    com marcacao poderia ainda injetar HTML no laudo lido pelo analista.

    Aplicar SEMPRE ao dado, nunca ao HTML montado pelo proprio renderizador.
    """
    return html_lib.escape("" if value is None else str(value), quote=True)


# ------------------------------------------------------------------------------
# SEVERITY
# ------------------------------------------------------------------------------
# Escala UNICA do produto, compartilhada com src/core/findings.py: a arvore de
# processos e a aba Findings falam a mesma lingua e usam a mesma cor. Antes o
# badge exibia o numero cru do tree_max_score (maximo da subarvore), entao TODO
# ancestral do pior processo mostrava o mesmo valor (ex.: 64 = SCORE_NET_ISSUE),
# dando falsa impressao de contagem.
#
# A traducao do anomaly_score para a escala vive em src/core/risk.py, e nao
# aqui. O que existia neste ponto era um corte por faixa (>=128, >=32, >=8) que
# tratava como magnitude um valor que e campo de bits, e por isso classificava um
# processo defunto (128) acima de um binario apagado executando de /dev/shm
# (8+2=10). Havia ainda um segundo corte, em 70, no diff e na linha do tempo: o
# mesmo numero recebia tres leituras diferentes em tres telas.
SEVERITY_COLORS = dict(risk.CORES)


def _severity_label(score):
    """
    Traduz um anomaly_score na escala unica (ou None se nenhum sinal presente).

    Mantido como funcao deste modulo porque o laudo inteiro a chama; o criterio,
    porem, e um so para o produto e mora em src/core/risk.py.
    """
    return risk.level(score)


# ------------------------------------------------------------------------------
# COMPONENT RENDERERS
# ------------------------------------------------------------------------------
def _render_badges(node, tree=None):
    badges = []
    # Registro unico (src/core/badges.py): a barra de filtro do topo nasce da
    # MESMA lista, para um sinal novo nunca aparecer so como badge sem forma
    # de isolar na arvore (D-028).
    tag_map = badges_reg.TAG_MAP

    if node.is_new:
        badges.append('<span class="tag t-new" data-filter="NEW" title="New Process">✨<span class="visually-hidden">NEW</span></span>')

    # Rotulos que outro trecho do relatorio ja desenha com tratamento proprio
    # (contagem de falhas de rede, selo de severidade). Ignora-los aqui evita
    # badge duplicado, e nomea-los deixa claro que a omissao e deliberada, e nao
    # mais um caso de rotulo perdido.
    tratados_em_outro_lugar = ("NET ERR", "WARN", "ZOMBIE_PARENT", "🧊")

    seen = set()
    for tag in node.context_tags:
        if "INSPECTOR" in tag: tag = "EDR/AV"

        # Um rotulo desconhecido aparece com aviso em vez de sumir. Descartar em
        # silencio ja custou caro: um sinal forte (binario apagado) chegava ao
        # laudo e desaparecia na renderizacao, sem nada que denunciasse a perda.
        # Numa ferramenta forense, sinal perdido sem rastro e o pior desfecho
        # possivel: o analista conclui que nao havia nada.
        if (tag not in tag_map and tag not in seen
                and tag not in tratados_em_outro_lugar):
            badges.append('<span class="tag t-unknown" data-filter="%s" '
                          'title="Rotulo sem representacao visual definida: '
                          'o coletor sinalizou algo que esta tela ainda nao '
                          'sabe desenhar">%s</span>'
                          % (_esc(tag), _esc(tag)))
            seen.add(tag)
            continue

        if tag in tag_map and tag not in seen:
            icon, cls, tooltip, significado = tag_map[tag]
            tooltip = traduzir_frase(tooltip)
            # O significado forense/seguranca entra no MESMO tooltip do
            # badge, nao so no popup de legenda: quem esta olhando UM
            # processo especifico nao devia precisar abrir outra tela para
            # entender o que aquele icone quer dizer (achado,
            # 2026-08-18).
            tooltip += "\n\n" + traduzir_frase(significado)
            if tag == "ZOMBIE" and tree:
                parent_node = tree.get(node.ppid)
                if parent_node:
                    tooltip += f"\nWaiting for Parent PID: {node.ppid}\nParent Cmd: {parent_node.cmd}\nParent User: {parent_node.username}"
                else:
                    tooltip += f"\nParent PID {node.ppid} not found in tree."
            # A cmdline do processo pai entra aqui; sem escapar, uma aspa nela
            # fecha o atributo title="..." e o resto do texto vaza para a pagina.
            badges.append(f'<span class="tag {cls}" data-filter="{tag}" title="{_esc(tooltip)}">{icon}<span class="visually-hidden">{tag}</span></span>')
            seen.add(tag)

    # [F-243] A conta do badge de rede tem que FECHAR na tela.
    #
    # Foi observado um processo pai com 7, um filho com 6, e nenhum descarte
    # proprio visivel no pai. Nao era erro de contagem: o badge sempre somou a
    # SUBARVORE (o processo mais todos os descendentes), enquanto o painel de
    # detalhe mostrava apenas o contador PROPRIO do processo. Dois numeros
    # respondendo perguntas diferentes, sem nada dizendo qual era qual.
    #
    # E a mesma familia da copia silenciosa: duas leituras do mesmo fato, cada
    # uma correta no seu escopo, que se leem como contradicao porque o escopo
    # nao esta escrito. A correcao e escrever o escopo, nao mudar a conta.
    tree_drops = getattr(node, 'tree_tcp_drops', 0)
    tree_retrans = getattr(node, 'tree_tcp_retrans', 0)
    net_issues = tree_drops + tree_retrans
    if net_issues > 0:
        proprios_d = getattr(node, 'tcp_drops', 0) or 0
        proprios_r = getattr(node, 'tcp_retrans', 0) or 0
        # Nunca negativo: uma thread de kernel tem contador proprio e subarvore
        # zerada de proposito (ela nao possui socket), e a subtracao crua daria
        # um numero impossivel no lugar mais sensivel da tela.
        desc_d = max(0, tree_drops - proprios_d)
        desc_r = max(0, tree_retrans - proprios_r)
        tooltip = (
            f"Network Issues: {net_issues} = {tree_drops} drops + "
            f"{tree_retrans} retransmits.\n"
            f"O numero cobre este processo E todos os descendentes dele.\n"
            f"Deste processo: {proprios_d} drops, {proprios_r} retransmits.\n"
            f"Dos descendentes: {desc_d} drops, {desc_r} retransmits.\n"
            f"Por isso o badge do pai pode ser maior que a soma visivel dos "
            f"filhos que estao expandidos: os que ainda nao foram abertos "
            f"tambem entram na conta.")
        badges.append(f'<span class="tag t-err" data-filter="NET ERR" title="{_esc(tooltip)}">❌ {format_number(net_issues)}<span class="visually-hidden">NET ERR</span></span>')

    score_to_show = getattr(node, 'tree_max_score', node.anomaly_score)
    severity = _severity_label(score_to_show)
    if severity:
        # O NUMERO CRU volta ao lado do rotulo. Ele e o dado coletado (o campo de
        # bits), e o rotulo e a leitura dele; exibir so o rotulo escondia a
        # evidencia atras da interpretacao. O tooltip decodifica o numero nos
        # sinais que ele carrega, cada um nomeado, e o "?" ao lado da tabela
        # (LEGEND_HTML) traz a legenda completa da escala.
        sinais = risk.decode(score_to_show)
        # [AUD-215] Moldes e nomes dos sinais pelo catalogo: o tooltip e
        # montado de varias partes e nao casaria inteiro com uma chave.
        if sinais:
            linhas_sinais = "\n".join("- %s (+%d, %s): %s"
                                      % (t(s["label"]), s["bit"], s["severity"],
                                         traduzir_frase(s["explanation"])) for s in sinais)
        else:
            linhas_sinais = "- " + t("agregado de um processo filho")
        desconhecidos = risk.unknown_bits(score_to_show)
        if desconhecidos:
            linhas_sinais += ("\n- " + t("+%d de bit(s) que esta versao ainda nao "
                                         "sabe nomear") % desconhecidos)

        if node.anomaly_score < score_to_show:
            tooltip = (t("Severidade %s (score %d), o pior da subarvore.\n"
                         "Este processo soma %d.\nSinais no maximo da subarvore:\n%s")
                       % (severity, score_to_show, node.anomaly_score,
                          linhas_sinais))
        else:
            tooltip = (t("Severidade %s. O numero e um campo de bits, nao uma "
                         "magnitude: cada bit e um sinal observado.\n"
                         "Sinais presentes (score %d):\n%s")
                       % (severity, score_to_show, linhas_sinais))
        # Escape for safe use inside the title="" attribute (as razoes incluem
        # a cmdline do processo).
        # [F-311] No lugar do numero cru, os NOMES dos sinais, em fonte menor
        # que os icones: ate dois nomes e "+N" para o resto. O numero continua
        # no tooltip (o dado coletado) e no texto oculto, que a busca alcanca;
        # o "?" da tabela traz a legenda dos bits. Tirar o numero sem por o
        # nome no lugar esconderia a evidencia (em 2026-11-23).
        if sinais:
            nomes = [t(s["label"]) for s in sinais]
        else:
            nomes = [t("agregado de filho")]
        visiveis = ", ".join(nomes[:2])
        resto = len(nomes) - 2
        if resto > 0:
            visiveis += " +%d" % resto
        tooltip += "\n" + t("Campo de bits: %d") % score_to_show
        badges.append(f'<b class="tag t-warn" data-filter="WARN" title="{_esc(tooltip)}">⚠️ {severity} <span class="t-sinais">{_esc(visiveis)}</span><span class="visually-hidden">WARN severity {severity} score {score_to_show}</span></b>')
    elif risk.unknown_bits(score_to_show):
        # [F-397, AUD-070] So bits que esta versao nao sabe nomear: o nivel sai
        # vazio e o processo ficava sem selo nenhum, como se nada houvesse. O
        # sinal novo do coletor aparece como nao reconhecido, com o valor.
        desconhecidos = risk.unknown_bits(score_to_show)
        tooltip = ("Sinal que esta versao ainda nao sabe nomear: +%d no campo de bits "
                   "(campo inteiro: %d). Pode vir de um agente mais novo que o servidor; "
                   "a severidade nao e avaliada." % (desconhecidos, score_to_show))
        badges.append('<b class="tag t-warn" data-filter="WARN" title="%s">&#9888; '
                      '<span class="t-sinais">sinal nao reconhecido</span>'
                      '<span class="visually-hidden">WARN sinal nao reconhecido score %d</span></b>'
                      % (_esc(tooltip), score_to_show))

    # [FIX] EDR-WAIT is already emitted by the context_tags loop above (it is in
    # tag_map), so the previous dedicated block here produced a duplicate badge.
    # Removed to render it exactly once.

    return " ".join(badges)


def _fmt_epoch(value):
    """Formata um timestamp epoch para leitura no laudo; '-' se ausente."""
    if not value:
        return "-"
    try:
        return datetime.datetime.fromtimestamp(float(value)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "-"


def _bloco_vazio(titulo, motivo):
    """
    Bloco de detalhe SEM dado, mas presente (D-020).

    A regra do projeto e que todo campo fica visivel sempre, em um de tres
    estados. Um bloco que simplesmente nao e desenhado deixa o analista sem
    saber se aquele processo nao TEM o dado ou se a ferramenta nao COLETOU,
    e numa peca forense essas duas respostas sao muito diferentes.
    """
    return ("<div class='det-blk'><span class='det-title'>%s</span>"
            "<div class='list-box' style='color:#949494;font-style:italic'>"
            "%s</div></div>" % (titulo, motivo))


def _render_ancestry(node, tree):
    """
    Monta a cadeia de ancestrais do processo (do mais antigo ate ele).

    Responde a pergunta forense "como este processo chegou aqui": um shell
    filho de um servidor web, ou um binario de /tmp lancado por cron, contam a
    historia da intrusao melhor do que o processo isolado.
    """
    if not tree:
        return ""

    chain = []
    seen = set()
    current = node
    # Sobe ate PID 1 (ou ate um ciclo/ausencia), limitando a profundidade.
    while current is not None and len(chain) < 32:
        if current.pid in seen:
            break
        seen.add(current.pid)
        chain.append(current)
        parent = tree.get(getattr(current, "ppid", 0)) if hasattr(tree, "get") else None
        if parent is None or parent.pid == current.pid:
            break
        current = parent

    # [D-020] Cadeia de um elemento so tambem e resposta: quer dizer que
    # este processo nao tem ancestral capturado nesta janela.
    if len(chain) < 2:
        return _bloco_vazio("Process Ancestry",
                            "sem ancestral capturado nesta janela")

    chain.reverse()
    parts = []
    for depth, item in enumerate(chain):
        is_self = (item.pid == node.pid)
        style = ("color:var(--acc-txt); font-weight:bold"
                 if is_self else "color:#bbb")
        arrow = "" if depth == 0 else "<span style='color:#949494'> &rarr; </span>"
        parts.append(f"{arrow}<span style='{style}' title='PID {item.pid}'>"
                     f"{_esc(item.cmd[:60])} <span style='color:#949494'>[{item.pid}]</span></span>")

    return ("<div class='det-blk'><span class='det-title'>Process Ancestry</span>"
            "<div class='list-box' style='line-height:1.8'>" + "".join(parts) + "</div></div>")


def _botao_de_ir(rotulo, funcao, dica, atributo="", valor=""):
    """
    Botao de ida a outra aba. O valor do achado vai num atributo data- e a
    funcao o le de this.dataset: nunca entra no texto do onclick, onde o
    escape de HTML nao protege o JavaScript (test_onclick_nao_carrega_valor_do_achado).
    """
    dado = (" data-%s='%s'" % (atributo, _esc(valor))) if atributo else ""
    chamada = ("%s(this.dataset.%s)" % (funcao, atributo)) if atributo else funcao
    return ("<span class='fnd-ir'%s onclick=\"%s; event.stopPropagation();\" "
            "title='%s'>&#9654; %s</span>" % (dado, chamada, _esc(dica), _esc(rotulo)))


def _botao_sem_destino(rotulo, motivo):
    """Destino sem ligacao para este achado: aparece apagado, com o motivo (D-020)."""
    return "<span class='fnd-ir-off' title='%s'>%s</span>" % (_esc(motivo), _esc(rotulo))


def _navegacao_do_achado(pids, tecnica):
    """
    [F-428] Um botao por aba de destino: processos e vulnerabilidades pelo PID,
    controles e ATT&CK pela tecnica, coleta e custodia pela captura.
    """
    lista = ",".join(str(p) for p in pids or [])
    botoes = []
    if lista:
        botoes.append(_botao_de_ir("Processes", "pivotToProcess",
                                   "Leva ao processo na arvore (PID %s)" % lista, "pids", lista))
        botoes.append(_botao_de_ir("Vulnerabilidades", "pivotToVulns",
                                   "Destaca as vulnerabilidades dos pacotes usados por estes "
                                   "processos (PID %s)" % lista, "pids", lista))
    else:
        botoes.append(_botao_sem_destino("Processes", "O achado nao aponta processo."))
        botoes.append(_botao_sem_destino("Vulnerabilidades",
                                         "Sem processo, nao ha pacote em uso a cruzar."))
    botoes.append(_botao_de_ir("Coleta e Custodia",
                               "showTab('coleta', document.querySelector('.tab[data-tab=coleta]'))",
                               "Como esta captura foi colhida e conferida, frente as normas"))
    if tecnica:
        botoes.append(_botao_de_ir("Controles e Resposta", "pivotToControls",
                                   "Resposta (D3FEND) e controles que mitigam a tecnica %s"
                                   % tecnica, "tid", tecnica))
        botoes.append(_botao_de_ir("ATT&CK", "pivotToAttack",
                                   "Descricao da tecnica %s" % tecnica, "tid", tecnica))
    else:
        motivo = "O achado nao cita tecnica ATT&CK."
        botoes.append(_botao_sem_destino("Controles e Resposta", motivo))
        botoes.append(_botao_sem_destino("ATT&CK", motivo))
    return "<div class='fnd-nav'>%s</div>" % "".join(botoes)


def _render_exe_provenance(node):
    """
    Bloco de proveniencia do executavel: caminho resolvido, se foi apagado do disco
    ou roda apenas em memoria, MAC times e tamanho. Um binario apagado em
    execucao e um dos indicadores mais fortes de anti-forense.
    """
    exe_path = getattr(node, "exe_path", "") or ""
    # [D-020] Sem caminho de executavel o bloco continua aparecendo,
    # dizendo POR QUE esta vazio: um processo de kernel nao tem binario
    # em disco, e isso e uma resposta, nao ausencia de coleta.
    if not exe_path:
        return _bloco_vazio(
            "Executable Provenance",
            "sem binario em disco (processo de kernel, ou caminho ilegivel)")

    # [2026-08-18, pedido] O icone do badge que essa condicao
    # dispara (DELETED, mesma tag para os dois casos -- ver
    # process_tree.py::_collect_exe_provenance) junto do rotulo, para ligar
    # visualmente esta linha ao selo que aparece na arvore.
    icone_deleted = badges_reg.TAG_MAP["DELETED"][0]
    flags = []
    if getattr(node, "exe_deleted", False):
        flags.append(f"<span class='tag t-unsafe'>{icone_deleted} DELETED FROM DISK</span>")
    if getattr(node, "exe_memfd", False):
        flags.append(f"<span class='tag t-unsafe'>{icone_deleted} FILELESS (memfd)</span>")
    flag_html = (" ".join(flags)) if flags else ""

    size = getattr(node, "exe_size", 0)
    rows = [
        ("Path", f"{_esc(exe_path)} {flag_html}"),
        ("Size", format_bytes(size) if size else "-"),
        ("Modified (mtime)", _fmt_epoch(getattr(node, "exe_mtime", 0))),
        ("Changed (ctime)", _fmt_epoch(getattr(node, "exe_ctime", 0))),
        ("Accessed (atime)", _fmt_epoch(getattr(node, "exe_atime", 0))),
    ]
    body = "".join(
        f"<tr><td class='ctx-lbl'>{lbl}:</td><td class='ctx-val'>{val}</td></tr>"
        for lbl, val in rows)

    return ("<div class='det-blk'><span class='det-title'>Executable Provenance</span>"
            f"<table class='ctx-tbl'>{body}</table></div>")


# [F-201] Ordem de exibicao: chave em process_tree.py/risk.py, rotulo da
# linha, funcao que formata a lista/contador daquele campo do Node, e a
# chave em risk.SINAIS que explica o que aquele numero significa para
# seguranca/pericia (mesmo texto do popup do anomaly score e do badge --
# fonte unica, D-021/D-028). None quando o campo nao vira bit (nenhum caso
# hoje: todo campo que aparece aqui ja tem badge e sinal correspondente).
_PROBE_SIGNAL_ROWS = (
    ("cred_changes", "Credential Changes", "list", "cred_change"),
    ("kernel_module_loads", "Kernel Modules Loaded", "count_with_args:module_args", "kmod_load"),
    ("listening", "Listening", "list", "new_listener"),
    ("accepted", "Accepted Connections", "list", "accepted_conn"),
    ("mem_access", "Memory Access", "list", "mem_access"),
    ("memfd_created", "Memfd Created", "count_with_args:memfd_names", "memfd_create"),
    ("exec_mem_grants", "Exec Mem Grants (mprotect)", "count", "exec_mem_grant"),
    ("bpf_calls", "BPF Calls", "count", "bpf_use"),
    ("files_deleted", "Files Deleted", "count_with_args:deleted_names", "file_deleted"),
    ("files_renamed", "Files Renamed", "count_with_args:renamed_names", "file_renamed"),
    ("time_changes", "File Times Changed (utimensat)", "list", "time_change"),
    ("truncations", "Files Truncated", "list", "file_truncated"),
    ("special_files", "Special Files Created (mknod)", "list", "special_file"),
    ("execveat_calls", "Executed by Descriptor (execveat)", "list", "execveat"),
    ("setid_changes", "Setuid/Setgid Bit Set (chmod)", "list", "setid_bit"),
    ("kernel_primitives", "io_uring / userfaultfd", "list", "kernel_primitive"),
    ("ns_changes", "Namespace Changes", "count", "ns_change"),
    ("kexec_calls", "Kexec Calls", "count", "kexec_load"),
    ("dns_queries", "DNS Queries", "list", "dns_query"),
    # [Lote 2, 2026-08-19] SNI logo abaixo do DNS de proposito: sao a mesma
    # pergunta ("com quem este processo falou") por dois caminhos, e ler os
    # dois lado a lado e o que mostra o caso interessante -- fluxo TLS para um
    # nome que NAO aparece em nenhuma consulta DNS desta captura.
    ("tls_sni", "TLS SNI (nome do destino)", "list", "tls_sni"),
    ("mount_ops", "Mount Operations", "list", "mount_op"),
    ("pivot_roots", "Pivot Root", "list", "pivot_root"),
)

_EXPLICACAO_RISCO_POR_CHAVE = {
    chave: explicacao for _bit, chave, _rotulo, _sev, explicacao in risk.SINAIS
}


def _render_probe_signals(node):
    """
    Dado bruto das sondas de 2026-08-17 que ainda nao tem bloco proprio no
    laudo (F-201). So aparece linha para campo que TEM dado: silencio aqui
    significa "a sonda olhou e nao havia", nao "nao foi coletado" (D-020) --
    os campos existem sempre no Node (ver ProcessNode.__init__), so o valor
    varia.

    [2026-08-18] Cada linha traz, junto do numero cru, o QUE aquele numero
    significa para seguranca/pericia (mesmo texto de risk.SINAIS que ja
    explica o badge e o popup de score). Antes so o numero aparecia ("BPF
    Calls: 3"), e foi relatado ter que ir procurar em outro lugar o que
    aquilo queria dizer -- e a mesma dica que motivou D-028 (todo indicador
    presente, todo encaminhamento dito): um numero sem explicacao ao lado e
    presenca so formal.
    """
    rows = []
    for campo, rotulo, modo, chave_risco in _PROBE_SIGNAL_ROWS:
        # [D-020, corrigido em 2026-08-20] Registro: "temos uma regra de nunca
        # esconder um campo sem valor". Antes a linha era PULADA quando o sinal
        # nao tinha disparado, e o silencio era tratado como resposta. Nao e: da
        # tela nao havia como distinguir "a sonda olhou e nao achou" de "esta
        # captura nao produziu o campo", e a segunda invalida qualquer conclusao
        # tirada da ausencia. Todo campo declarado aparece agora, em um dos tres
        # estados da D-020.
        tem_chave = hasattr(node, campo)
        valor = getattr(node, campo, None)
        estado = "disparou"
        if not tem_chave:
            estado = "ausente"
            texto = ("<span style='color:%s' title=\"%s\">%s</span>"
                     % (ESTADO_AUSENTE[1], _esc(ESTADO_AUSENTE[2]),
                        ESTADO_AUSENTE[0]))
        elif not valor:
            estado = "vazio"
            texto = ("<span style='color:%s' title=\"%s\">%s</span>"
                     % (ESTADO_VAZIO[1], _esc(ESTADO_VAZIO[2]),
                        ESTADO_VAZIO[0]))
        elif modo == "list":
            texto = ", ".join(_esc(v) for v in valor)
        elif modo == "count":
            texto = str(valor)
        else:  # "count_with_args:<campo_da_lista>"
            campo_args = modo.split(":", 1)[1]
            args = getattr(node, campo_args, None)
            texto = str(valor)
            if args:
                texto += " - " + ", ".join(_esc(a) for a in args)
        significado = _EXPLICACAO_RISCO_POR_CHAVE.get(chave_risco, "")
        # [2026-08-18, pedido] O icone do MESMO badge que apareceu
        # na arvore vai junto do rotulo aqui: "qual informacao e relacionada
        # aquele probe/deteccao" fica visivel de cara, sem ter que decorar
        # qual emoji e qual campo. A chave de risk.py em maiusculo bate
        # exatamente com a chave de badges.TAG_MAP para os 13 sinais do
        # F-201 (cred_change -> CRED_CHANGE, etc.).
        icone = badges_reg.TAG_MAP.get(chave_risco.upper(), ("", "", "", ""))[0]
        rows.append((icone, rotulo, texto, significado, estado, chave_risco))

    # [D-020] Quarta violacao encontrada olhando a tela: o
    # bloco de sinais das sondas sumia inteiro quando nenhuma sonda
    # tinha disparado para aquele processo. Era o caso da MAIORIA dos
    # processos, e quem lia o laudo nao sabia se aquele processo nao
    # acionou sonda nenhuma ou se as sondas nao rodaram para ele.
    if not rows:
        return _bloco_vazio(
            "Probe Signals",
            "nenhuma sonda eBPF disparou para este processo nesta captura")

    # [UX-007, F-204] Os sinais que DISPARARAM vem no topo, com a explicacao
    # completa; os demais (nada encontrado e nao medido) continuam todos na
    # tela (D-020), agrupados num bloco recolhido com a contagem no titulo.
    # Antes a lista inteira ocupava tres alturas de tela num unico processo.
    disparados = [r for r in rows if r[4] == "disparou"]
    calados = [r for r in rows if r[4] != "disparou"]
    body = "".join(
        f"<tr><td class='ctx-lbl'>{icone} {lbl}:</td><td class='ctx-val'>{val}"
        f"<div class='probe-sig'>{_esc(sig)}</div></td></tr>"
        for icone, lbl, val, sig, _e, _k in disparados)
    if not disparados:
        body = ("<tr><td colspan='2' class='ctx-val' style='color:#888'>"
                "Nenhuma sonda disparou para este processo nesta captura.</td></tr>")
    resto = ""
    if calados:
        n_vazio = sum(1 for r in calados if r[4] == "vazio")
        n_aus = len(calados) - n_vazio
        partes = []
        if n_vazio:
            partes.append("%d sem disparo (a sonda olhou e nao havia)" % n_vazio)
        if n_aus:
            partes.append("%d nao medido(s) nesta captura" % n_aus)
        # [F-423] A explicacao de cada sinal volta a aparecer tambem nos que
        # nao dispararam, numa linha abaixo do valor, mais discreta que a dos
        # disparados. Desde a UX-007 ela so existia na dica (title), e quem
        # abria o bloco via o nome e "nada encontrado", sem saber o que a
        # sonda procura. A dica continua.
        # [F-426] O texto e o mesmo em todo processo (risk.SINAIS): sai uma
        # vez no relatorio (window.SI_SINAIS) e cada linha leva so a chave. A
        # pagina preenche texto e dica ao abrir o bloco e antes de imprimir.
        # Medido em 2026-11-27: repetido, era 18% de um relatorio de 39,7 MB.
        linhas = "".join(
            f"<tr><td class='ctx-lbl'>{icone} {lbl}:</td><td class='ctx-val' "
            f"data-sig='{_esc(chave)}'>{val}"
            + (f"<div class='probe-sig probe-sig-calado' data-sig='{_esc(chave)}'></div>"
               if sig else "")
            + "</td></tr>"
            for icone, lbl, val, sig, _e, chave in calados)
        resto = ("<details class='probe-calados'><summary>Demais sinais: %s"
                 "</summary><table class='ctx-tbl'>%s</table></details>"
                 % (", ".join(partes), linhas))
    return ("<div class='det-blk'><span class='det-title'>Probe Signals "
            "<span style='font-weight:normal; color:#a0a0a0; font-size:0.85em'>"
            "(dado bruto das sondas eBPF, nesta captura)</span></span>"
            f"<table class='ctx-tbl'>{body}</table>{resto}</div>")


def _get_details_html(node, mounts, tree=None):
    """Builds the hidden detail row content."""
    html = "<div class='det-grid'><div><table class='ctx-tbl'>"
    html += f"<tr><td class='ctx-lbl'>Full Command:</td><td class='ctx-val'>{_esc(node.cmd)}</td></tr>"
    html += f"<tr><td class='ctx-lbl'>MD5:</td><td class='ctx-val'>{_esc(node.md5)}</td></tr>"

    user_display = f"{_esc(node.username)} ({node.uid})"
    login_user = getattr(node, 'loginuser', None)
    if login_user and login_user != "unset" and login_user != node.username:
        user_display += f" <span style='color:var(--yel); font-weight:bold; margin-left:5px'>&larr; via {_esc(login_user)}</span>"
    html += f"<tr><td class='ctx-lbl'>User/UID:</td><td class='ctx-val'>{user_display}</td></tr>"

    raw_sec = getattr(node, 'security_context', 'N/A')
    formatted_sec = _format_security_context(raw_sec)
    html += f"<tr><td class='ctx-lbl'>Security:</td><td class='ctx-val'>{formatted_sec}</td></tr>"
    html += render_privilegio_e_ambiente(node)
    # [v0.70 FEAT] Temporal Details
    html += f"<tr><td class='ctx-lbl'>Started ON:</td><td class='ctx-val' style='color:var(--yel)'>{_esc(getattr(node, 'start_ts_abs', 'N/A'))}</td></tr>"
    html += f"<tr><td class='ctx-lbl'>Life Time:</td><td class='ctx-val' style='color:var(--grn)'>{_esc(getattr(node, 'duration_str', 'N/A'))}</td></tr>"

    # [F-256] Pela mesma regra do badge (argv[0]), como o SSH.
    is_sudo = "Yes" if "SUDO" in (getattr(node, "context_tags", None) or []) else "No"
    # [F-206] O detalhe le a MESMA decisao do badge, em vez de repetir a regra.
    is_ssh = "Yes" if "SSH" in (getattr(node, "context_tags", None) or []) else "No"
    html += f"<tr><td class='ctx-lbl'>Sudo/SSH:</td><td class='ctx-val'>Sudo:{is_sudo} / SSH:{is_ssh}</td></tr>"

    # [F-201] sched_process_exit nao vira badge de anomalia (todo processo
    # termina), mas o dado e coletado e por D-020 nao pode ficar invisivel.
    exit_style = "color:var(--red); font-weight:bold" if getattr(node, "exited", False) and node.exit_code != 0 else ""
    exit_val = (f"Exited (code {node.exit_code})" if getattr(node, "exited", False)
                else "Running")
    html += f"<tr><td class='ctx-lbl'>Exit Status:</td><td class='ctx-val' style='{exit_style}'>{_esc(exit_val)}</td></tr>"

    role_val = "Standard Process"
    role_style = ""
    if node.is_inspector:
        role_val = "Security Inspector (EDR/AV)"
        role_style = "color:var(--acc-txt); font-weight:bold"

    role_tooltip = "Standard: Normal application.\nInspector: Security tool monitoring other processes via Fanotify."
    html += f"<tr><td class='ctx-lbl' style='{role_style}' title='{role_tooltip}'>Process Role <span style='cursor:help;font-size:10px;border:1px solid #555;border-radius:50%;width:12px;height:12px;display:inline-flex;align-items:center;justify-content:center'>?</span>:</td><td class='ctx-val' style='{role_style}'>{role_val}</td></tr>"

    c_id = _esc(node.container_id or 'Host')
    html += f"<tr><td class='ctx-lbl'>Container:</td><td class='ctx-val'>{c_id}</td></tr>"

    if hasattr(node, 'cgroups') and node.cgroups:
        formatted_cgroups = _process_cgroups_block(node.cgroups)
        cg_tooltip = "Kernel Limits (v1/v2)"
        html += f"<tr><td class='ctx-lbl' title='{cg_tooltip}'>Resource Limits <span style='cursor:help;font-size:10px;border:1px solid #555;border-radius:50%;width:12px;height:12px;display:inline-flex;align-items:center;justify-content:center'>?</span> (Cgroups):</td><td class='ctx-val'><div class='list-box'>{formatted_cgroups}</div></td></tr>"

    r_val = format_bytes(node.read_bytes_delta)
    w_val = format_bytes(node.write_bytes_delta)
    html += f"<tr><td class='ctx-lbl'>Session I/O:</td><td class='ctx-val'>R: {r_val} | W: {w_val}</td></tr>"

    mem_rss = format_bytes(getattr(node, 'rss', 0))
    mem_vsz = format_bytes(getattr(node, 'vsz', 0))
    html += f"<tr><td class='ctx-lbl'>Memory Usage:</td><td class='ctx-val'>RSS: {mem_rss} | VSZ: {mem_vsz}</td></tr>"

    net_tx_tot = format_bytes(getattr(node, 'net_tx_bytes', 0))
    net_rx_tot = format_bytes(getattr(node, 'net_rx_bytes', 0))
    html += f"<tr><td class='ctx-lbl'>Session Network:</td><td class='ctx-val'>TX: {net_tx_tot} | RX: {net_rx_tot}</td></tr>"

    lat_ms = node.io_latency_tot / 1000000.0
    ops = node.io_ops_count
    avg_lat = (lat_ms / ops) if ops > 0 else 0
    html += f"<tr><td class='ctx-lbl'>Disk Latency:</td><td class='ctx-val'>Total: {lat_ms:.2f}ms | Avg: {avg_lat:.2f}ms | Ops: {ops}</td></tr>"

    html += "</table></div>"

    # [UPDATED] Network Section: Separated Active from Blocked
    html += "<div><span class='det-title'>Network Resilience</span>"
    # [F-243] O escopo de cada numero fica ESCRITO.
    #
    # Este painel sempre mostrou o contador PROPRIO do processo, e o badge da
    # arvore sempre mostrou a SUBARVORE. Os dois estavam certos, e liam-se como
    # contradicao: um pai com badge 7 e detalhe 0 parece defeito de contagem
    # quando e so o pai nao ter descarte proprio, com os 7 vindo dos filhos.
    #
    # Agora as duas leituras aparecem lado a lado, rotuladas, e a conta fecha
    # sem ninguem precisar deduzir qual numero responde a que pergunta (D-020:
    # o campo aparece mesmo quando o valor e zero, porque zero aqui e resposta).
    retr_style = "color:var(--red);font-weight:bold" if node.tcp_retrans > 0 else "color:#888"
    drop_style = "color:var(--red);font-weight:bold" if node.tcp_drops > 0 else "color:#888"
    html += (f"<div style='margin-bottom:4px'>"
             f"<span title='Contadores deste processo, sem os filhos.'>"
             f"Deste processo: Retransmits: "
             f"<span style='{retr_style}'>{node.tcp_retrans}</span> | Drops: "
             f"<span style='{drop_style}'>{node.tcp_drops}</span></span></div>")

    tree_r = getattr(node, 'tree_tcp_retrans', node.tcp_retrans)
    tree_d = getattr(node, 'tree_tcp_drops', node.tcp_drops)
    html += (f"<div style='margin-bottom:8px; color:#888; font-size:11px'>"
             f"<span title='Este processo mais TODOS os descendentes. E este o "
             f"numero que o badge da arvore exibe, somado.'>"
             f"Com os descendentes: Retransmits: {tree_r} | "
             f"Drops: {tree_d} "
             f"<b style='color:#aaa'>(badge: {tree_r + tree_d})</b>"
             f"</span></div>")

    # [NEW] Active Connections Label
    html += "<div style='font-size:10px; font-weight:bold; color:#a0a0a0; margin-bottom:2px; text-transform:uppercase'>Active Connections:</div>"
    if node.connections:
        for c in node.connections:
            html += f"<div class='mono' style='color:#bbb; font-size:11px'>{_esc(c)}</div>"
    else:
        html += "<div class='d-na' style='margin-left:10px'>No active connections</div>"

    # [NEW] Blocked Packets (Limited to 50 items)
    if hasattr(node, 'network_drops_details') and node.network_drops_details:
        html += "<div style='margin-top:10px; border-top:1px dashed #444; padding-top:5px'>"
        html += "<span style='color:var(--red); font-weight:bold; font-size:11px'> BLOCKED PACKETS SUMMARY:</span>"

        counts = {}
        for drop in node.network_drops_details:
            counts[drop] = counts.get(drop, 0) + 1

        sorted_counts = sorted(counts.items(), key=lambda item: item[1], reverse=True)

        # SAFETY LIMIT: 50 items
        limit = 50
        display_items = sorted_counts[:limit]
        remainder = len(sorted_counts) - limit

        html += "<div class='list-box' style='max-height:150px; margin-top:5px'>"
        for pair, count in display_items:
            html += f"<div class='mono' style='color:#ff6b6b; font-size:11px; margin-left:5px'>{_esc(pair)} <span style='color:#fff;font-weight:bold'>[x{count}]</span></div>"

        if remainder > 0:
            html += f"<div style='color:#a0a0a0; font-style:italic; margin-left:5px; margin-top:2px'>... and {remainder} more unique blocked targets.</div>"

        html += "</div></div>"

    html += "</div></div>"

    # Proveniencia do binario e cadeia de ancestrais: o "de onde veio" e o
    # "como chegou aqui", que a linha do processo sozinha nao conta.
    html += _render_exe_provenance(node)
    html += _render_ancestry(node, tree)
    html += _render_probe_signals(node)

    # [D-020] O bloco aparece SEMPRE. Estava dentro de `if reasons:`, entao
    # sumia da tela quando o processo estava limpo, e o analista ficava sem
    # saber se nao havia motivo de seguranca ou se a analise nao tinha rodado
    # para aquele processo. Ausencia de achado e uma resposta, e resposta se
    # escreve.
    reasons = _get_anomaly_reasons(node)
    if reasons:
        html += "<div class='det-blk'><span class='det-title' style='color:var(--red)'>Security Forensics</span>"
        for r in reasons:
            icone = _icone_do_motivo(r)
            prefixo = f"{icone} " if icone else ""
            html += f"<div style='color:#ff6b6b; margin-left:10px; font-weight:bold;'>&bull; {prefixo}{_esc(r)}</div>"
            # [F-425] O que o motivo significa, abaixo dele, na mesma forma
            # da explicacao dos sinais das sondas.
            explicacao = _explicacao_do_motivo(r)
            if explicacao:
                html += (f"<div class='probe-sig' style='margin-left:22px'>"
                         f"{_esc(explicacao)}</div>")
        html += "</div>"
    else:
        html += _bloco_vazio("Security Forensics",
                             "nenhum motivo de seguranca disparou para este "
                             "processo nesta captura")

    html += "<div class='det-blk'><span class='det-title'>Loaded Libraries</span>"
    if node.libs:
        ls_html = []
        ls_sistema = []
        is_cont = (node.container_id is not None)
        # [UX-016] Fora do padrao primeiro: suspeitas, depois as que nao estao
        # nos diretorios do sistema; as do sistema ficam recolhidas.
        ordem = sorted(node.libs, key=lambda l: (not is_suspicious_lib(l), l))
        for lib in ordem:
            dstr = build_disk_string(lib, mounts, is_cont)
            # Escapa o caminho ANTES de envolver na marcacao de destaque.
            safe_lib = _esc(lib)
            if is_suspicious_lib(lib):
                icone_unsafe = badges_reg.TAG_MAP["UNSAFE"][0]
                safe_lib = (f"<span style='color:var(--red);font-weight:bold'>{_esc(lib)} "
                            f"<span class='tag t-unsafe'>{icone_unsafe} [UNSAFE]</span></span>")
            elif lib.startswith(_DIRS_LIB_SISTEMA):
                ls_sistema.append(f"<div>{safe_lib} {dstr}</div>")
                continue
            ls_html.append(f"<div>{safe_lib} {dstr}</div>")

        libs_content = '\n'.join(ls_html)
        if ls_html:
            html += f"<div class='list-box'>{libs_content}</div>"
        else:
            html += ("<div class='d-na' style='margin-left:10px'>Nenhuma "
                     "biblioteca fora dos diretorios do sistema.</div>")
        html += _recolhido("Bibliotecas dos diretorios do sistema", ls_sistema)
    else:
        html += "<span class='d-na'>N/A (No libs captured)</span>"
    html += "</div>"

    html += "<div class='det-blk'><span class='det-title'>Active Files</span>"
    if node.open_files:
        ls_files = []
        ls_sem_nome = []
        is_cont = (node.container_id is not None)
        for f in sorted(node.open_files):
            if str(f).startswith(_PREFIXOS_SEM_NOME):
                ls_sem_nome.append("<div style='font-family:monospace; "
                                   "font-size:11px'>%s</div>" % _esc(f))
                continue
            dstr = build_disk_string(f, mounts, is_cont)
            meta = ""
            if hasattr(node, 'file_metadata') and f in node.file_metadata:
                m_str = node.file_metadata[f]
                if m_str:
                    meta = f"<span style='color:#aaa;font-size:0.9em;margin-right:5px'>[{_esc(m_str)}]</span>"

            ls_files.append(f"<div style='font-family:monospace; font-size:11px'>{_esc(f)} {meta} {dstr}</div>")

        files_content = '\n'.join(ls_files)
        if ls_files:
            html += f"<div class='list-box'>{files_content}</div>"
        else:
            html += ("<div class='d-na' style='margin-left:10px'>Nenhum "
                     "arquivo com nome aberto.</div>")
        html += _recolhido("Sockets, pipes e descritores anonimos", ls_sem_nome)
    else:
        html += "<div class='d-na' style='margin-left:10px'>No file activity</div>"
    html += "</div>"
    return html


# ------------------------------------------------------------------------------
# HEADER RENDERERS
# ------------------------------------------------------------------------------
# D-020: TODO CAMPO SEMPRE VISIVEL, EM UM DE TRES ESTADOS
#
# Um campo omitido faz o leitor deduzir, e as duas deducoes possiveis levam a
# lugares opostos: "o host nao tinha" versus "a ferramenta nao olhou". A segunda
# invalida qualquer conclusao tirada da ausencia, e o laudo nao dizia qual das
# duas era o caso.
#
# O criterio para separar as duas: a CHAVE presente no dado coletado significa
# que a coleta olhou; o valor vazio significa que nao havia. Chave ausente
# significa que aquela captura nao produziu o campo, o que acontece com laudo de
# agente mais antigo que a versao do campo.
ESTADO_VAZIO = ("nada encontrado", "#666",
                "A ferramenta olhou e nao havia valor. A ausencia aqui e uma "
                "observacao, e nao uma falha de captura.")
ESTADO_AUSENTE = ("nao capturado", "#c586c0",
                  "Esta captura NAO produziu este campo, entao nada se pode "
                  "concluir a partir da ausencia dele. Costuma acontecer com "
                  "relatorio gerado por agente anterior a versao que passou a "
                  "capturar o campo.")


def _campo(rotulo, dados, chave, formata=None, estilo="", nota=""):
    """
    Uma linha do bloco de identificacao, sempre presente, declarando seu estado.

    PARAMETER dados: dict da coleta.
    PARAMETER chave: nome do campo dentro dele.
    PARAMETER formata: funcao opcional para apresentar o valor.
    PARAMETER nota: explicacao do campo, exibida no tooltip do rotulo.
    """
    dica_rotulo = (" title='%s'" % _esc(nota)) if nota else ""
    presente = isinstance(dados, dict) and chave in dados
    valor = (dados or {}).get(chave)

    if not presente:
        texto, cor, dica = ESTADO_AUSENTE
    elif valor in (None, "", [], {}, "N/A"):
        texto, cor, dica = ESTADO_VAZIO
    else:
        texto = _esc(formata(valor) if formata else valor)
        return ("<div class='kv'><span class='kv-k'%s>%s</span>"
                "<span class='kv-v' style='%s'>%s</span></div>"
                % (dica_rotulo, _esc(rotulo), estilo, texto))

    return ("<div class='kv'><span class='kv-k'%s>%s</span>"
            "<span class='kv-v' title='%s' style='color:%s;font-style:italic;"
            "font-size:11px'>%s</span></div>"
            % (dica_rotulo, _esc(rotulo), _esc(dica), cor, texto))


def render_os_block(os_data, hw_data, agent_uuid=None):
    """
    Bloco SYSTEM do laudo.

    O UUID do agente identifica a ORIGEM da captura de forma estavel: hostname
    e endereco mudam, e num laudo e o identificador que amarra a evidencia ao
    host que a produziu, junto da cadeia de custodia.

    Nenhuma linha deste bloco desaparece (D-020). O FQDN e os nomes alternativos
    sumiam quando o host nao os tinha, e comparar dois laudos lado a lado dava a
    impressao de que a coleta havia regredido num deles.
    """
    os_data = os_data or {}
    hw_data = hw_data or {}

    html = "<div class='kv-list'>"
    html += _campo("Hostname", os_data, "hostname",
                   nota="Nome curto que o proprio host responde.")

    # Um host costuma ter mais de um nome (FQDN, aliases de /etc/hosts, DNS
    # reverso por interface). Numa pericia isso importa: o mesmo host aparece
    # com nomes diferentes nos logs de sistemas diferentes, e correlacionar
    # esses registros exige conhecer todos.
    html += _campo("FQDN", os_data, "fqdn",
                   nota="Nome qualificado. Vazio significa que 'hostname -f' "
                        "nao resolve neste host, o que e comum e legitimo.")

    outros = [n for n in (os_data.get('hostnames') or [])
              if n and n != os_data.get('hostname') and n != os_data.get('fqdn')]
    html += _campo("Other names",
                   dict(os_data, _outros=outros) if 'hostnames' in os_data
                   else {}, "_outros",
                   formata=lambda v: ", ".join(v),
                   estilo="font-size:11px",
                   nota="Aliases de /etc/hosts e DNS reverso por interface. O "
                        "mesmo host aparece com nomes diferentes em logs de "
                        "sistemas diferentes.")

    html += _campo("Agent UUID", {"uuid": agent_uuid} if agent_uuid else {},
                   "uuid", estilo="font-family:monospace; font-size:11px",
                   nota="Identificador estavel da origem da captura: hostname "
                        "e endereco mudam, este nao.")
    html += _campo("Kernel", os_data, "kernel")
    html += _campo("Uptime", os_data, "uptime")
    html += _campo("OS", os_data, "os_pretty_name")
    html += _campo("CPU", hw_data, "cpu")
    html += _campo("Memory", hw_data, "mem_mb", formata=lambda v: "%s MB" % v)
    html += "</div>"
    return html


def render_net_block(net_data):
    net_data = net_data or {}
    # [v0.70 FEAT] Physical Hardware Alert
    phy_alert = ""
    if net_data.get('has_phy_issues'):
        errors = net_data.get('phy_errors', {})
        err_details = ", ".join([f"{_esc(k)}:{_esc(v)}" for k, v in errors.items()])
        phy_alert = f"<div class='phys-alert'>⚠️ HARDWARE NETWORK DROPS DETECTED: {err_details} (Check Cables/SFP)</div>"

    html = f"{phy_alert}<div class='kv-list'>"

    # D-020 aplicado a topologia: um host com menos interfaces que outro nao
    # significa coleta incompleta. Comparando dois laudos, a diferenca de
    # interfaces foi lida como "perdemos a topologia de rede", quando um host
    # tinha podman e o outro nao. A tela agora declara o que observou.
    interfaces = net_data.get('interfaces')
    if interfaces is None:
        html += ("<div class='kv'><span class='kv-k'>Interfaces</span>"
                 "<span class='kv-v' title='%s' style='color:%s;"
                 "font-style:italic;font-size:11px'>%s</span></div>"
                 % (_esc(ESTADO_AUSENTE[2]), ESTADO_AUSENTE[1],
                    ESTADO_AUSENTE[0]))
    elif not interfaces:
        html += ("<div class='kv'><span class='kv-k'>Interfaces</span>"
                 "<span class='kv-v' title='A enumeracao rodou e nao "
                 "encontrou interface alguma alem da de loopback.' "
                 "style='color:#949494;font-style:italic;font-size:11px'>"
                 "nenhuma alem de loopback</span></div>")
    else:
        for iface in interfaces:
            # Demais enderecos (IPv6, secundarios) no title e em contagem, para
            # a linha nao crescer; captura antiga nao traz "addresses".
            outros = [e for e in (iface.get('addresses') or [])
                      if e != iface.get('ip')]
            extra = (" <span style='color:#888;font-size:11px' title='%s'>"
                     "+%d</span>" % (_esc(", ".join(outros)), len(outros))
                     if outros else "")
            html += ("<div class='kv'><span class='kv-k'>%s</span>"
                     "<span class='kv-v'>%s%s</span></div>"
                     % (_esc(iface.get('name')),
                        _esc(iface.get('ip')) or
                        "<span style='color:#949494;font-style:italic'>sem "
                        "endereco</span>", extra))

    gw = net_data.get('gateway') or ""
    dns = ", ".join(net_data.get('dns') or [])
    vazio = ("<span style='color:#949494;font-style:italic' title='%s'>%s</span>"
             % (_esc(ESTADO_VAZIO[2]), ESTADO_VAZIO[0]))
    html += ("<div class='net-gw-dns'><div><b>GW:</b> %s</div>"
             "<div><b>DNS:</b> %s</div></div>"
             % (_esc(gw) if gw else vazio, _esc(dns) if dns else vazio))
    html += render_rotas_arp(net_data)
    html += "</div>"
    return html


def _contagem_ou_estado(lista):
    """Numero de itens, ou o estado D-020 quando a fonte nao foi lida."""
    if lista is None:
        return ("<span style='color:%s;font-style:italic' title='%s'>%s</span>"
                % (ESTADO_AUSENTE[1], _esc(ESTADO_AUSENTE[2]),
                   ESTADO_AUSENTE[0]))
    return "%d" % len(lista)


def render_rotas_arp(net_data):
    """
    Linha de rotas, vizinhos ARP e modo promiscuo (RFC 3227, AUD-037).

    Captura anterior a esta coleta nao traz as chaves e nao ganha a linha: a
    ausencia ali e de versao, nao de dado.
    """
    if not any(k in net_data for k in ("routes", "routes6", "arp",
                                       "promiscuous")):
        return ""
    titulo = ("Rotas e vizinhos lidos de /proc/net/route, /proc/net/ipv6_route "
              "e /proc/net/arp no instante da captura.")
    html = ("<div class='net-gw-dns' title='%s'><div><b>Rotas:</b> %s IPv4, "
            "%s IPv6</div><div><b>ARP:</b> %s vizinho(s)</div></div>"
            % (_esc(titulo), _contagem_ou_estado(net_data.get("routes")),
               _contagem_ou_estado(net_data.get("routes6")),
               _contagem_ou_estado(net_data.get("arp"))))
    promisc = net_data.get("promiscuous")
    virtuais = net_data.get("promiscuous_virtual")
    if virtuais:
        html += ("<div style='color:#888;font-size:11px' title='Interfaces "
                 "virtuais (ponta de bridge de conteiner, veth, tun) ficam em "
                 "modo promiscuo por construcao.'>Promiscuas virtuais "
                 "(bridge/conteiner): %s</div>" % _esc(", ".join(virtuais)))
    if promisc:
        html += ("<div class='phys-alert' title='Interface em modo promiscuo "
                 "recebe trafego destinado a outras maquinas: captura de rede "
                 "(ATT&amp;CK T1040), ou ponte e conteiner que precisam disso.'>"
                 "Interface(s) FISICA(S) em modo promiscuo: %s</div>"
                 % _esc(", ".join(promisc)))
    return html


def render_disk_block(storage_data):
    html = ""
    roots = storage_data.get('roots', [])

    def render_disk_recursive(children, level=0):
        block = ""
        for child in children:
            padding = level * 15
            name_bruto = str(child.get('name', 'disk'))
            safe_name = re.sub(r'[^a-zA-Z0-9_-]', '_', name_bruto)
            # [SEC-002] Campos do lsblk do host analisado: escapados no texto, e
            # o onclick recebe o nome ja saneado (o toggleDisk saneia de novo e
            # chega ao mesmo id), sem o nome cru dentro do JavaScript.
            name = _esc(name_bruto)

            if level == 0:
                size = _esc(child.get('size', ''))
                model = _esc(child.get('model', 'HARDDISK'))
                hctl = f"<span class='hctl-tag'>HCTL: {_esc(child.get('hctl'))}</span>" if child.get('hctl') else ""
                block += f"<div class='disk-root'><div class='disk-header'><span id='db-{safe_name}' class='disk-icon' onclick='toggleDisk(\"{safe_name}\")'>+</span><span>{name} ({size})</span><span style='font-weight:normal;color:#aaa'>{model}</span>{hctl}</div>"
                block += f"<div id='dd-{safe_name}' class='disk-details'>"
                if child.get('children'): block += render_disk_recursive(child['children'], level + 1)
                block += "</div></div>"
            else:
                fstype = _esc(child.get('fstype', 'part'))
                size = _esc(child.get('size', ''))
                mount = f"MNT:{_esc(child.get('mountpoint'))}" if child.get('mountpoint') else ""
                uuid = f"UUID:{_esc(child.get('uuid'))}" if child.get('uuid') else ""
                prefix = "&lfloor; " if level > 1 else ""
                block += f"<div class='disk-part' style='padding-left:{padding}px'>{prefix}<b>{name}</b> ({fstype}) <span class='disk-meta'>{mount} Size:{size} {uuid}</span></div>"
                if child.get('children'): block += render_disk_recursive(child['children'], level + 1)
        return block
    html = render_disk_recursive(roots)
    return html


# ------------------------------------------------------------------------------
# PROCESS ROW RENDERER
# ------------------------------------------------------------------------------
# [F-236] Texto do detalhe omitido na visualizacao reduzida.
DETALHE_OMITIDO = (
    "<div class='d-na' style='padding:6px 10px'>Detalhe deste processo omitido "
    "nesta visualizacao, que mostra so o detalhe dos processos com sinal. Use "
    "'Detalhe de todos os processos' na barra do relatorio. O arquivo baixado "
    "traz sempre o detalhe completo.</div>")


def detalhe_sob_demanda(pid):
    """
    [F-064] Na tela reduzida, o detalhe de um processo sem sinal vem do
    servidor quando a linha e aberta (window.SI_DETALHE_URL, posta pela rota
    /agent/). Sem a URL, fica o aviso de omissao. O arquivo baixado e sempre
    completo e nunca passa por aqui.
    """
    return ("<div class='det-sob-demanda' data-pid='%d'>%s</div>"
            % (int(pid), DETALHE_OMITIDO))


def detalhe_de_um_processo(inventory, process_tree, pid):
    """HTML do detalhe de UM processo, igual ao da arvore completa, ou None."""
    node = (getattr(process_tree, "nodes", {}) or {}).get(int(pid))
    if node is None:
        return None
    mounts = ((inventory or {}).get("storage") or {}).get("mounts", {})
    # [AUD-215] A rota /detalhe entrega este pedaco sozinho: passa pelo catalogo aqui.
    from src.core.i18n import traduzir_html
    return traduzir_html(_get_details_html(node, mounts, process_tree))


def _tem_sinal(node):
    """Processo com algum badge ou sinal: o detalhe dele sempre e renderizado."""
    # [AUD-070] tree_max_score: o pai que mostra o alerta do filho tambem
    # tem o detalhe renderizado.
    return bool(getattr(node, "anomaly_score", 0)
                or getattr(node, "tree_max_score", 0)
                or getattr(node, "is_new", False)
                or getattr(node, "context_tags", None)
                or getattr(node, "tree_tcp_drops", 0)
                or getattr(node, "tree_tcp_retrans", 0))


def render_process_rows(tree, mounts, so_com_sinal=False):
    """
    Linhas da arvore. Com so_com_sinal, o detalhe dos processos SEM sinal sai
    como aviso (F-236): o laudo passa de 10 MB, e a maior parte e detalhe de
    processo de rotina. Afeta so a tela; o download e sempre completo.
    """
    rows_html = ""
    all_pids = set(tree.nodes.keys())

    roots = [n for pid, n in tree.nodes.items() if n.ppid not in all_pids]
    roots.sort(key=lambda x: x.pid)

    if not roots:
        return "<tr><td colspan='11' style='text-align:center; padding:20px; color:#a0a0a0'>No process data captured. Check permissions or BPF status.</td></tr>"

    system_root = None
    kernel_root = None
    orphans = []

    for r in roots:
        if r.pid == 1: system_root = r
        elif r.pid == 2: kernel_root = r
        else: orphans.append(r)

    render_roots = []
    if system_root: render_roots.append(system_root)
    if kernel_root: render_roots.append(kernel_root)
    if not system_root: render_roots.extend(orphans)

    def walk(node, level, is_adopted=False):
        nonlocal rows_html

        children = [n for pid, n in tree.nodes.items() if n.ppid == node.pid]

        if node.pid == 1 and system_root:
            children.extend(orphans)

        children.sort(key=lambda x: x.pid)
        has_kids = len(children) > 0

        row_cls = "row proc-row"
        if level == 0: row_cls += " root"
        else:
            parent_id = 1 if is_adopted else node.ppid
            row_cls += f" hidden c-{parent_id}"

        if node.anomaly_score > 0: row_cls += " warn"

        indent = f"<span style='padding-left:{level*25}px;border-left:1px solid #444'></span>"
        exp_id = f"b-{node.pid}"

        if has_kids:
            expander = f"<span id='{exp_id}' class='exp' onclick='event.stopPropagation();toggleBranch({node.pid})'>+</span>"
        else:
            expander = ""
            if level > 0: expander = f"|-- <span class='exp' onclick='event.stopPropagation();toggleBranch({node.pid})'>&bull;</span>"
            elif level == 0: expander = "<span class='exp' onclick='event.stopPropagation()'>&bull;</span>"

        pid_style = "color:#569cd6"
        cmd_style = ""
        if is_adopted:
            pid_style = "color:#88aaff; font-style:italic"
            cmd_style = "font-style:italic; color:#bbb"

        cpu_style = "cpu-hi" if node.cpu_usage_pct > 50 else ""

        io_hot_display = ""
        if node.tree_read_delta > 0 or node.tree_write_delta > 0:
            r_str = format_bytes(node.tree_read_delta)
            w_str = format_bytes(node.tree_write_delta)
            io_hot_display = f"<span class='io-r'>R:{r_str}</span><br><span class='io-w'>W:{w_str}</span>"
            if node.read_bytes_delta > 0:
                io_hot_display += f"<br><span style='font-size:9px;color:#a0a0a0'>(Own:{format_bytes(node.read_bytes_delta)})</span>"
        else: io_hot_display = "<span class='d-na'>-</span>"

        tree_io = f"R:{format_bytes(node.tree_read)}<br>W:{format_bytes(node.tree_write)}"
        tree_io_html = f"<span style='color:#888;font-size:10px'>{tree_io}</span>"

        net_tx = format_bytes(node.net_tx_bytes)
        if node.tree_net_tx > 0: net_tx += f"<br><span class='net-agg'>&Sigma; {format_bytes(node.tree_net_tx)}</span>"

        net_rx = format_bytes(node.net_rx_bytes)
        if node.tree_net_rx > 0: net_rx += f"<br><span class='net-agg'>&Sigma; {format_bytes(node.tree_net_rx)}</span>"

        alerts_html = _render_badges(node, tree)

        total_io = node.tree_read + node.tree_write
        own_net_total = node.net_tx_bytes + node.net_rx_bytes
        nice_val = getattr(node, 'nice', 0)
        prio_color = "var(--red)" if nice_val < 0 else "var(--grn)"

        # data-ppid permite ao pivo (aba Findings) subir a cadeia e revelar
        # todos os ancestrais ate o processo alvo.
        data_attrs = f'data-pid="{node.pid}" data-ppid="{node.ppid}" data-prio="{-nice_val}" data-cpu="{node.cpu_usage_pct}" data-mem="{node.rss}" data-io="{total_io}" data-net="{own_net_total}"'

        rows_html += f"""<tr class="{row_cls}" {data_attrs} onclick="toggleDet({node.pid})">
            <td style="{cmd_style}">{indent}{expander} {_esc(node.cmd)}</td>
            <td style="{pid_style}">{node.pid}</td>
            <td>{_esc(getattr(node, 'duration_str', 'N/A'))}</td>
            <td>{_esc(node.username)}</td>
            <td style="color:{prio_color}">{nice_val}</td>
            <td class="{cpu_style}">{node.cpu_usage_pct:.1f}%</td>
            <td>{format_bytes(node.rss)}</td>
            <td>{io_hot_display}</td>
            <td>{tree_io_html}</td>
            <td>{net_tx}</td>
            <td>{net_rx}</td>
            <td>{alerts_html}</td>
        </tr>"""

        if so_com_sinal and not _tem_sinal(node):
            det_content = detalhe_sob_demanda(node.pid)
        else:
            det_content = _get_details_html(node, mounts, tree)
        # [UX-016] Fechar o detalhe sem rolar de volta ate a linha do processo.
        fechar = (f"<span class='btn-fechar-det' role='button' tabindex='0' "
                  f"onclick='toggleDet({node.pid})' "
                  f"title='Fechar o detalhe do PID {node.pid}'>Fechar detalhe &#10005;</span>")
        rows_html += f"""<tr id="d-{node.pid}" class="det-row"><td colspan="12" class="det-cell">{fechar}{det_content}</td></tr>"""

        for child in children:
            child_is_adopted = (node.pid == 1) and (child in orphans)
            walk(child, level + 1, is_adopted=child_is_adopted)

    for root in render_roots:
        walk(root, 0, is_adopted=False)

    return rows_html


# ------------------------------------------------------------------------------
# ENTRY POINTS
# ------------------------------------------------------------------------------
def render_privilegio_e_ambiente(node):
    """
    Linhas de privilegio efetivo e de ambiente de risco no detalhe do processo.

    Processo de captura anterior a esta coleta nao tem os campos e nao ganha
    as linhas; campo lido e vazio e dito como tal (D-020).
    """
    if not hasattr(node, "seguranca") and not hasattr(node, "env_risco"):
        return ""
    linhas = ""
    seg = getattr(node, "seguranca", None)
    if seg is None:
        valor = "<span style='color:#c586c0'>nao capturado</span>"
    else:
        altas = seg.get("caps_altas") or []
        valor = ("<span style='color:var(--red)'>%s</span>"
                 % _esc(", ".join(altas)) if altas
                 else "<span style='color:#949494'>nenhuma capability de alto "
                      "impacto</span>")
        valor += (" <span style='color:#888;font-size:11px'>CapEff %s, "
                  "NoNewPrivs %s, Seccomp %s</span>"
                  % (_esc(seg.get("cap_eff")), _esc(seg.get("no_new_privs")),
                     _esc(seg.get("seccomp"))))
    linhas += ("<tr><td class='ctx-lbl' title='Capabilities de alto impacto que o processo "
               "tem efetivas (CapEff), como CAP_SYS_ADMIN, CAP_SYS_PTRACE e CAP_NET_ADMIN, "
               "que dao poder de root parcial. NoNewPrivs 1 impede ganhar privilegio por "
               "setuid; Seccomp 2 indica filtro de chamadas de sistema ligado.'>Capabilities "
               "<span style='cursor:help;font-size:10px;border:1px solid #555;"
               "border-radius:50%%;width:12px;height:12px;display:inline-flex;"
               "align-items:center;justify-content:center'>?</span>:</td>"
               "<td class='ctx-val'>%s</td></tr>" % valor)
    env = getattr(node, "env_risco", None)
    if env is None:
        valor = "<span style='color:#c586c0'>nao capturado</span>"
    elif not env:
        valor = ("<span style='color:#949494'>nenhuma variavel da lista "
                 "verificada</span>")
    else:
        valor = "<br>".join("<code>%s=%s</code>" % (_esc(k), _esc(v))
                            for k, v in sorted(env.items()))
    linhas += ("<tr><td class='ctx-lbl' title='So variaveis de uma lista "
               "fechada (LD_PRELOAD, LD_AUDIT, PYTHONPATH e semelhantes); o "
               "resto do ambiente nao e lido.'>Risky env:</td>"
               "<td class='ctx-val'>%s</td></tr>" % valor)
    if hasattr(node, "ns_diff"):
        ns = getattr(node, "ns_diff", None)
        if ns is None:
            valor = "<span style='color:#c586c0'>nao capturado</span>"
        elif not ns:
            valor = ("<span style='color:#949494'>os mesmos do PID 1</span>")
        else:
            valor = _esc(", ".join(ns))
        # [UX-035] Quais namespaces foram comparados e, no PID 1, os ids.
        lidos = getattr(node, "ns_lidos", None) or (
            ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"] if ns is not None else [])
        if lidos:
            valor += (" <span style='color:#888;font-size:11px'>(verificados: %s)</span>"
                      % _esc(", ".join(lidos)))
        ids = getattr(node, "ns_ids", None)
        if ids:
            valor += ("<div style='color:#888;font-size:11px;font-family:monospace'>%s</div>"
                      % "<br>".join(_esc(ids[k]) for k in sorted(ids)))
        linhas += ("<tr><td class='ctx-lbl' title='Namespaces em que o processo "
                   "difere do PID 1. Servico com PrivateTmp e conteiner divergem "
                   "por construcao; ler junto do contexto.'>Namespaces:</td>"
                   "<td class='ctx-val'>%s</td></tr>" % valor)
    return linhas


def _report_help(titulo, corpo_html, largura=340):
    """
    Bolha de ajuda "?" no MESMO padrao do "?" da tabela de score (legend-icon +
    tooltip no hover). Existe para toda tela ganhar o mesmo facilitador de
    leitura, em vez de o analista ter de deduzir o que cada coluna significa.
    """
    # Padrao CLICAVEL das demais legendas (toggleLegend, fundo e botao de
    # fechar). Este "?" ficou no padrao antigo de hover quando o CSS passou a
    # abrir so por clique, e os botoes de Findings e ATT&CK deixaram de abrir
    # (AUD-032, UX-001).
    fechar = "this.closest('.score-legend-wrapper').classList.remove('open')"
    return ("<span class='score-legend-wrapper'>"
            "<span class='legend-icon' title='Ajuda' "
            "onclick='toggleLegend(this)'>?</span>"
            "<span class='legend-backdrop' onclick=\"%s\"></span>"
            "<span class='score-tooltip' style='width:%dpx'>"
            "<span class='legend-close' onclick=\"%s\" title='Fechar'>"
            "&times;</span>"
            "<h4>%s</h4>%s</span></span>"
            % (fechar, largura, fechar, titulo, corpo_html))


# Explicacao curta de cada chave de evidencia, para o analista saber "para que
# serve esta informacao" (pergunta). Chave desconhecida nao ganha
# tooltip, e isso e honesto: nao inventamos significado.
_EVIDENCE_HELP = {
    "reference": "O alvo efetivo que o mecanismo dispara: o que de fato roda.",
    "content": "A linha literal encontrada no arquivo: a prova crua.",
    "meta": "Metadados do arquivo (dono, permissao, datas mtime/ctime/atime): "
            "permite datar o artefato e ver quem podia escrever.",
    "provenance": "Veio de pacote? verificado? Separa o que pertence ao sistema "
                  "do que foi plantado (packaged:false = fora do gerenciador).",
    "attributes": "Atributos do arquivo lidos por lsattr (ex.: imutavel).",
    "count": "Contagem de itens inventariados nesta captura (baseline).",
    "user": "Usuario dono do mecanismo (ex.: dono do authorized_keys).",
    "key_count": "Quantas chaves SSH aceitam login para este usuario.",
    "key_comments": "Comentario/identidade de cada chave, para reconhecer o dono.",
    "libraries": "Bibliotecas carregadas de local nao confiavel pelo processo.",
    "regions": "Regioes de memoria gravaveis e executaveis ao mesmo tempo.",
    "total_kb": "Tamanho total das regioes suspeitas, em KB.",
    "jit_capable": "Se o processo gera codigo por natureza (JIT), o que explica "
                   "o W+X sem inocenta-lo.",
    "cmd": "Linha de comando do processo envolvido.",
    "pid": "Identificador do processo envolvido.",
    "mapped_inode": "Inode do binario que o processo esta executando em memoria.",
    "disk_inode": "Inode do binario no disco agora: se difere, foi trocado.",
}

# Confianca: cor e explicacao do nivel (contrato, D-022). O selo modula como ler
# a severidade: uma heuristica critica pede confirmacao antes de conclusao.
_CONFIDENCE_STYLE = {
    CONF_CONFIRMED: ("#6bcB77", "fato verificado: o objeto foi lido ou existe"),
    CONF_PROBABLE: ("#ffd166", "forte indicio, coerente, mas nao confirmado"),
    CONF_HEURISTIC: ("#7fb3d5", "regra local; admite falso positivo conhecido"),
}


def _confidence_badge(confidence):
    """
    Selo de confianca do achado. Quando o coletor nao declarou, um rotulo
    cinza diz isso (D-020, F-431): nao e selo de certeza nenhuma.
    """
    if confidence not in _CONFIDENCE_STYLE:
        return ("<span class='conf-na' title='O coletor nao declarou a confianca "
                "deste achado'>confianca nao informada</span>")
    cor, tip = _CONFIDENCE_STYLE[confidence]
    return ("<span class='fnd-conf' style='border-color:%s;color:%s' "
            "title='Confianca (%s): %s'>%s</span>"
            % (cor, cor, _esc(confidence_label(confidence)), _esc(tip),
               _esc(confidence_label(confidence))))


def _custody_line(custody):
    """
    Linha de custodia: o que foi de fato preservado do artefato, e o que NAO foi.

    [C-043/D-032] Passou a declarar os limites, e nao so o nivel. Tres coisas
    tinham que aparecer, porque cada uma muda a leitura da evidencia:

    - o ESCOPO do hash. Um sha256 calculado so sobre o recorte identifica o
      recorte, nao o objeto. Exibi-lo do mesmo jeito que o hash do objeto
      inteiro faria o leitor concluir que a amostra esta identificada quando
      nao esta;
    - a TRUNCAGEM do recorte, pelo mesmo motivo: recorte cortado em silencio e
      lido como artefato inteiro (D-020);
    - o MOTIVO de nao haver aquisicao. "Aquisicao desligada neste agente" e
      uma resposta; a ausencia muda de significado quando se sabe disso.
    """
    nivel = custody_level(custody)
    dados = custody if isinstance(custody, dict) else {}
    partes = []

    if dados.get("sha256"):
        escopo = dados.get("hash_scope", "full")
        if escopo == "full":
            rotulo = "sha256 do objeto inteiro"
        elif escopo == "prefix":
            rotulo = ("sha256 dos primeiros %s apenas (tamanho do objeto "
                      "desconhecido, maior que o teto de leitura)"
                      % format_bytes(dados.get("hash_bytes") or 0))
        else:
            rotulo = ("sha256 do RECORTE apenas (objeto grande demais para "
                      "varrer no host medido)")
        partes.append("%s: <code>%s</code>" % (rotulo, _esc(str(dados["sha256"]))))

    if dados.get("size"):
        partes.append("tamanho do objeto: %s" % _esc(format_bytes(dados["size"])))

    if dados.get("excerpt_bytes"):
        corte = (" de %s, o restante NAO foi preservado"
                 % _esc(format_bytes(dados.get("size", 0)))
                 if dados.get("truncated") else " (objeto inteiro)")
        partes.append("recorte preservado: %s%s"
                      % (_esc(format_bytes(dados["excerpt_bytes"])), corte))

    if dados.get("copy_path"):
        partes.append("copia integral em <code>%s</code>"
                      % _esc(str(dados["copy_path"])))
    if dados.get("copy_mismatch"):
        partes.append("<span style='color:var(--red)'>a copia NAO e o objeto do "
                      "hash: o arquivo mudou entre a leitura e a copia (sha256 da "
                      "copia %s)</span>"
                      % _esc(str(dados.get("copy_sha256", ""))[:16]))
    if dados.get("copy_error"):
        partes.append("<span style='color:var(--red)'>a copia falhou: %s</span>"
                      % _esc(str(dados["copy_error"])))

    if dados.get("acquired") is False and dados.get("reason"):
        partes.append("<span style='color:#999'>nao adquirido: %s</span>"
                      % _esc(str(dados["reason"])))

    aviso = ("" if nivel != CUSTODY_NONE or partes else
             ": nada do artefato foi retido para pericia")
    detalhe = ("<div class='fnd-cust-det'>" + " &middot; ".join(partes) + "</div>"
               if partes else "")

    return ("<div class='fnd-custody' title='Custodia: o que foi preservado do "
            "artefato para a pericia. A aquisicao e DIRIGIDA (D-032): hash, "
            "metadado e um recorte pequeno, o suficiente para identificar e "
            "direcionar. A massa que PROVA e trabalho de analise aprofundada, "
            "fora do host.'>"
            "<b>Custodia:</b> %s%s%s</div>"
            % (_esc(custody_label(custody)), aviso, detalhe))


def _referral_block(referral):
    """
    Encaminhamento para analise (C-044; ate a 1.4.0 dizia "a bancada"),
    VISIVEL no detalhe do achado.

    Nao vai em title/tooltip de proposito. A D-028 pede todo encaminhamento
    DITO, e um texto que so aparece com o mouse em cima nao esta dito: numa lista
    de dezenas de achados ninguem passa o mouse em cada um para descobrir se
    havia direcionamento ali.

    Ausencia tambem e resposta: quando o achado se conclui dentro do alcance da
    hosts, o bloco simplesmente nao aparece, e isso significa "nao precisa de
    analise aprofundada", nao "esqueceram de preencher" (D-020).
    """
    if not has_referral(referral):
        return ""
    return (
        "<div class='fnd-referral'>"
        "<div class='fnd-ref-hdr'>&#128269; Encaminhamento para analise"
        "<span class='fnd-ref-why'>o que esta ferramenta NAO conclui, e quem "
        "conclui</span></div>"
        "<table class='fnd-ref-tbl'>"
        "<tr><td class='fnd-ref-k'>Analise necessaria</td><td>%s</td></tr>"
        "<tr><td class='fnd-ref-k'>Por que este achado a motiva</td><td>%s</td></tr>"
        "<tr><td class='fnd-ref-k'>Objeto</td><td><code>%s</code></td></tr>"
        "</table></div>"
        % (_esc(referral.get("analysis", "")),
           _esc(referral.get("reason", "")),
           _esc(referral.get("object", ""))))


def _texto_evidencia(valor):
    """
    [F-267] Valor de evidencia legivel: texto como esta, lista com um item por
    linha, dicionario como "chave: valor". Ate 2026-10-10 tudo que nao era
    texto saia como repr() do Python ("[{'bit': 12, 'flag': 'O', ...}]"),
    visto em 2026-10-10 no achado de kernel tainted.
    """
    if isinstance(valor, str):
        return valor
    if isinstance(valor, dict):
        return ", ".join("%s: %s" % (k, _texto_evidencia(v))
                         for k, v in valor.items())
    if isinstance(valor, (list, tuple)):
        return "\n".join(_texto_evidencia(v) for v in valor)
    return str(valor)


def _evidence_key_html(key):
    """Chave da evidencia com tooltip explicativo quando conhecida."""
    ajuda = _EVIDENCE_HELP.get(key)
    if ajuda:
        return ("<span class='fnd-ev-k' style='cursor:help' title='%s'>%s</span>"
                % (_esc(ajuda), _esc(key)))
    return "<span class='fnd-ev-k'>%s</span>" % _esc(key)


# [F-242] Alvo de achado que aponta um processo: "pid:1234". Espelha
# _ALVO_PID de src/collectors/manager.py de proposito: la ele serve a
# correlacao, aqui serve ao desenho do laudo, e o laudo precisa desenhar o
# atalho mesmo quando a correlacao nao rodou.
_ALVO_PID_LAUDO = re.compile(r'^pid:(\d+)$')


def _pid_nomeado_pelo_achado(finding):
    """
    O PID que o proprio achado nomeia, quando ele nomeia algum.

    Duas fontes, na mesma ordem usada pela correlacao: o campo `target` no
    formato "pid:NNNN", que e como os coletores de runtime identificam o
    objeto, e `evidence["pid"]`.

    Devolve None quando o achado simplesmente nao e sobre um processo. Um
    achado de kernel, de arquivo ou de hosts nao tem PID, e isso nao e ausencia
    de dado: e a resposta certa para aquele achado.

    PARAMETER finding: dict de Finding.to_dict.
    """
    alvo = str(finding.get("target") or "")
    encontrado = _ALVO_PID_LAUDO.match(alvo)
    if encontrado:
        return int(encontrado.group(1))
    pid = (finding.get("evidence") or {}).get("pid")
    try:
        return int(pid) if pid is not None else None
    except (TypeError, ValueError):
        return None


def _pids_do_achado(finding):
    """
    PIDs que levam do achado a arvore: related_pids da correlacao ou, na falta
    deles, o PID que o proprio achado nomeia. Lista vazia quando o achado nao
    e sobre processo (resposta certa, e nao dado ausente).
    """
    related = []
    for p in (finding.get("related_pids") or []):
        try:
            related.append(int(p))
        except (TypeError, ValueError):
            continue
    if not related:
        nomeado = _pid_nomeado_pelo_achado(finding)
        if nomeado is not None:
            related = [nomeado]
    return related


def _tabela_evidencia(valor):
    """
    [UX-014] Lista de dicionarios (caminhos, modulos, regioes) vira uma
    mini-tabela com uma coluna por chave, em vez de "chave: valor" emendado
    numa linha so. Devolve None quando o valor nao tem essa forma; o chamador
    cai no texto do F-267.
    """
    if not isinstance(valor, (list, tuple)) or not valor:
        return None
    if not all(isinstance(v, dict) for v in valor):
        return None
    colunas = []
    for item in valor:
        for chave in item:
            if chave not in colunas:
                colunas.append(chave)
    if not colunas or len(colunas) > 8:
        return None
    cab = "".join("<th>%s</th>" % _esc(c) for c in colunas)
    linhas = []
    for item in valor[:200]:
        cels = "".join("<td>%s</td>" % _esc(_texto_evidencia(item.get(c, "")))
                       for c in colunas)
        linhas.append("<tr>%s</tr>" % cels)
    resto = ""
    if len(valor) > 200:
        resto = ("<div class='fnd-ev-resto'>+%d linhas nao exibidas (a "
                 "captura guarda todas)</div>" % (len(valor) - 200))
    return ("<table class='fnd-ev-tab'><thead><tr>%s</tr></thead>"
            "<tbody>%s</tbody></table>%s" % (cab, "".join(linhas), resto))


# [F-200] Primeira acao com implicacao forense (D-031): o que a acao que o
# operador tende a tomar DESTROI. Regra do laudo, aplicada no servidor sobre o
# alvo do achado, sem aumentar o payload do agente.
_IMPACTO_DA_ACAO = (
    ("processo",
     "Encerrar o processo apaga a memoria dele, que pode ser a unica copia do "
     "codigo injetado ou do binario ja apagado do disco. Adquirir a memoria "
     "(e o /proc/<pid>/exe) antes de encerrar."),
    ("kmod",
     "Descarregar o modulo (rmmod) tira da memoria o codigo que provaria o "
     "rootkit, e um rootkit pode recusar ou falsear a descarga. Adquirir a "
     "memoria do kernel antes."),
    ("conta",
     "Desabilitar ou apagar a conta pode avisar o atacante (sessao derrubada, "
     "tarefa agendada falhando) e apaga o historico ligado a ela. Registrar "
     "sessoes abertas, chaves autorizadas e tarefas da conta antes."),
    ("unit",
     "Parar ou desabilitar a unit executa o ExecStop dela e pode disparar "
     "rotacao de log, levando o rastro junto. Copiar a unit, os drop-ins e o "
     "journal dela antes."),
    ("arquivo",
     "Apagar, mover ou editar o arquivo destroi o inode e as datas (mtime, "
     "ctime), que sustentam a linha do tempo. Copiar com hash e metadados "
     "antes."),
)


def _impacto_da_acao(finding):
    """Texto do F-200 para o achado, ou "" quando nao ha acao a ponderar."""
    if (finding.get("severity") or SEV_INFO) == SEV_INFO:
        return ""
    alvo = str(finding.get("target") or "")
    categoria = str(finding.get("category") or "")
    if _ALVO_PID_LAUDO.match(alvo) or categoria in ("memory", "hidden", "process"):
        tipo = "processo"
    elif alvo.startswith("kmod:") or categoria == "rootkit":
        tipo = "kmod"
    elif categoria in ("accounts", "credentials"):
        tipo = "conta"
    elif re.search(r"\.(service|timer|socket|path)$", alvo):
        tipo = "unit"
    elif alvo.startswith("/"):
        tipo = "arquivo"
    else:
        return ""
    for chave, texto in _IMPACTO_DA_ACAO:
        if chave == tipo:
            return texto
    return ""


def render_apontamento_aquisicao(findings):
    """
    [C-046] Quando os indicadores justificam, o laudo DECLARA que o host pede
    aquisicao de memoria, com o processo e a regiao que motivam. Indicadores:
    achado de memoria (gravavel e executavel, binario trocado em execucao,
    biblioteca de local nao confiavel) acima de Low, e processo oculto.
    Sem indicador, nada e afirmado.
    """
    motivos = []
    for f in findings or []:
        sev = f.get("severity") or SEV_INFO
        if sev in (SEV_INFO, SEV_LOW):
            continue
        cat = f.get("category")
        if cat not in ("memory", "hidden"):
            continue
        pids = _pids_do_achado(f)
        ev = f.get("evidence") or {}
        regioes = []
        for r in (ev.get("regions") or [])[:3]:
            if isinstance(r, dict) and r.get("start"):
                regioes.append("%s-%s" % (r.get("start"), r.get("end", "?")))
        motivos.append((pids, f.get("title", ""), regioes))
    if not motivos:
        return ""
    itens = []
    todos_pids = set()
    for pids, titulo, regioes in motivos:
        todos_pids.update(pids)
        alvo = ("PID " + ", ".join(str(p) for p in pids)) if pids else "processo sem PID no achado"
        reg = (" | regiao: " + ", ".join(regioes)) if regioes else ""
        itens.append("<li><b>%s</b>: %s%s</li>" % (_esc(alvo), _esc(titulo), _esc(reg)))
    # [UX-037] Bloco retratil: com mais de 3 motivos nasce recolhido, para
    # nao empurrar os achados para fora da tela. O resumo diz o que fazer e
    # por que, sem depender de abrir a lista.
    n_proc = len(todos_pids)
    return ("<details class='aquisicao-aviso'%s><summary><b>Copiar a memoria antes de "
            "conter</b>: %s com sinal de codigo em memoria (regiao gravavel e executavel, "
            "binario trocado em execucao, biblioteca fora de local confiavel ou processo "
            "oculto) (%d %s)</summary>"
            "<p style='margin:6px 0'>Antes de isolar o host, encerrar esses processos ou "
            "reiniciar, faca a aquisicao da memoria deles: o que esta so em memoria se perde "
            "com o processo. Em programas com compilacao em tempo de execucao (navegadores, "
            "Java, Node.js) a regiao gravavel e executavel pode ser normal; confira o "
            "processo de cada item.</p><ul>%s</ul></details>"
            % ("" if len(itens) > 3 else " open",
               ("%d processo" % n_proc if n_proc == 1 else "%d processos" % n_proc)
               if n_proc else "achados", len(itens),
               "motivo" if len(itens) == 1 else "motivos", "".join(itens)))


def render_findings_panel(findings):
    """
    Monta a aba Findings: resumo por severidade e a lista ranqueada de achados.

    Recebe a lista ja serializada (dicts de Finding.to_dict), que e o formato
    que viaja no payload da captura. Cada item mostra o que foi encontrado, o
    quanto e grave, QUEM encontrou (source) e a evidencia bruta que sustenta a
    conclusao, para o analista poder refazer o raciocinio.
    """
    if not findings:
        return ("<div class='fnd-empty'>Nenhum achado foi produzido nesta "
                "captura. Ausencia aqui e uma leitura, nao uma falha: os "
                "coletores rodaram e nao encontraram o que procuram.</div>")

    # Resumo por severidade, do mais grave para o menos grave.
    counts = {}
    for f in findings:
        sev = f.get("severity", SEV_INFO)
        counts[sev] = counts.get(sev, 0) + 1

    chips = []
    for sev in sorted(SEVERITY_ORDER, key=lambda s: -SEVERITY_ORDER[s]):
        qty = counts.get(sev, 0)
        cls = "fnd-chip" + ("" if qty else " fnd-chip-zero")
        chips.append(
            f"<span class='{cls}' data-sev='{_esc(sev)}' data-qty='{qty}' onclick=\"filterFindings(this.dataset.sev)\" "
            f"style='border-color:{SEVERITY_COLORS.get(sev, '#888')}'>"
            f"<b style='color:{SEVERITY_COLORS.get(sev, '#888')}'>{qty}</b> {_esc(sev)}</span>")

    # Ajuda "?" da aba, no mesmo padrao das demais telas. Inclui a legenda de
    # severidade COM A ACAO esperada do operador (pedido: a
    # classificacao Critical/High/Low nao dizia o que significa nem o que fazer).
    ajuda = _report_help(
        "Como ler os achados",
        "<div style='color:#bbb;font-size:11px;line-height:1.6'>"
        "Cada linha e um <b>achado</b>: o que foi encontrado, quao grave, QUEM "
        "encontrou (a fonte) e a evidencia bruta que sustenta a conclusao. "
        "Clique num achado para abrir a evidencia, a acao recomendada, a "
        "<b>confianca</b> e a <b>custodia</b>.<br><br>"
        "<b>Severidade e o que fazer:</b>"
        "<table style='width:100%;border-collapse:collapse;margin:4px 0'>"
        "<tr><td style='color:#ff4d4d'><b>Critical</b></td>"
        "<td>artefato ativo de alto risco: conter agora (confirmar, preservar, isolar)</td></tr>"
        "<tr><td style='color:#ff8c42'><b>High</b></td>"
        "<td>forte indicio: investigar hoje</td></tr>"
        "<tr><td style='color:#ffd166'><b>Medium</b></td>"
        "<td>sinal relevante: revisar no turno</td></tr>"
        "<tr><td style='color:#6bcB77'><b>Low</b></td>"
        "<td>contexto de risco: registrar, baseline</td></tr>"
        "<tr><td style='color:#7fb3d5'><b>Info</b></td>"
        "<td>inventario: referencia, sem acao</td></tr></table>"
        "A severidade sai da leitura unica do score (os sinais nomeados). A "
        "<b>confianca</b> ao lado dela modula tudo: uma heuristica critica pede "
        "confirmacao antes de conclusao.<br><br>"
        "Os selos coloridos no topo sao <b>legenda E filtros</b>: clique para ver "
        "so aquela severidade; 'Ver todos os niveis' limpa o filtro.<br><br>"
        "Quando o achado diz respeito a um processo, aparece "
        "'Ver processo', que leva a ele na arvore. Isso acontece em dois "
        "casos: o achado nomeia o PID, ou o caminho que ele denuncia esta "
        "sendo executado por alguem. Se o processo ja nao estiver nesta "
        "captura, a tela diz isso: e resposta, nao falha.</div>", 420)

    # Legenda dos selos de prioridade, acima deles: sao clicaveis (filtros).
    rotulo_prio = ("<div class='fnd-rotulo-prio' style='color:#a0a0a0;font-size:11px;"
                   "margin:0 0 4px'>Prioridade (clique para filtrar):</div>")
    legenda = ""
    # [F-431] Resumo no topo, como nas abas novas: quanto do caso cada achado
    # ja liga a processo e a tecnica, e de que coletores ele vem.
    com_proc = sum(1 for f in findings if _pids_do_achado(f))
    tecnicas = set(f.get("technique") for f in findings if f.get("technique"))
    com_tec = sum(1 for f in findings if f.get("technique"))
    fontes = sorted(set(str(f.get("source") or "nao informada") for f in findings))
    legenda = ("<div class='vuln-cab'><b>%d achado(s)</b>: %d apontam processo, %d citam "
               "tecnica ATT&amp;CK (%d tecnica(s) distinta(s)); fonte(s): %s.</div>"
               % (len(findings), com_proc, com_tec, len(tecnicas),
                  _esc(", ".join(fontes)))) + legenda

    head = (rotulo_prio + "<div style='display:flex;align-items:center;justify-content:"
            "space-between'><div class='fnd-summary'>" + "".join(chips) +
            "<span class='fnd-chip fnd-chip-all' onclick=\"filterFindings('')\" "
            "title='Limpa o filtro de severidade e volta a mostrar todos os "
            "achados desta captura'>Ver todos os niveis</span></div>"
            + ajuda + "</div>" + legenda
            # [UX-015] Pilula fixa do filtro ativo e aviso de filtro sem item.
            + "<div class='fnd-filtro-ativo' id='fnd-filtro-ativo' "
              "onclick=\"filterFindings('')\" title='Remove o filtro'></div>"
            + "<div class='fnd-vazio' id='fnd-vazio'></div>"
            + render_apontamento_aquisicao(findings))

    # Lista ordenada: mais grave primeiro (rank), depois titulo, para ser estavel.
    ordered = sorted(findings,
                     key=lambda f: (-int(f.get("rank", 0) or 0), str(f.get("title", ""))))

    items = []
    for idx, f in enumerate(ordered):
        sev = f.get("severity", SEV_INFO)
        color = SEVERITY_COLORS.get(sev, "#888")
        technique = f.get("technique") or ""
        tech_html = ""
        if technique:
            info = describe(technique)
            if info:
                name, tactic, _desc = info
                tip = f"{technique} - {name}\nTatica: {tactic}\nClique para ver na aba ATT&CK."
            else:
                tip = f"{technique} (tecnica MITRE ATT&CK). Clique para ver na aba ATT&CK."
            # Clicavel: pivota para a aba ATT&CK na tecnica, sem abrir/fechar o
            # achado (stopPropagation). E o acoplamento forte pedido.
            tech_html = (f"<span class='fnd-tech' title='{_esc(tip)}' "
                         f"data-tid='{_esc(technique)}' "
                         f"onclick=\"pivotToAttack(this.dataset.tid); event.stopPropagation();\">"
                         f"{_esc(technique)}</span>")

        # Pivo para o runtime. DUAS origens, e a segunda foi o F-242.
        #
        # 1. related_pids, preenchido pela correlacao quando o CAMINHO
        #    denunciado pelo achado esta sendo executado por algum processo
        #    capturado. Responde "a persistencia plantada esta rodando?".
        #
        # 2. O PID que o proprio achado NOMEIA. Medido em 2026-08-20: o laudo
        #    servido tinha 5 pivos em 33 cards, e a maioria dos que faltavam
        #    era justamente a dos achados mais precisos (memoria gravavel-e-
        #    executavel, processo oculto, divergencia de threads), que dizem o
        #    PID no proprio alvo. Eles ficavam sem atalho quando a correlacao
        #    nao rodava ou quando o processo ja nao estava na arvore, que sao
        #    exatamente os casos em que o perito mais precisa do atalho.
        #
        # O pivo nunca mente: quando o PID nao esta na captura, o JS avisa em
        # tela que o processo nao esta ali e manda procurar no historico. Isso
        # e resposta, e nao falha, e e a mesma D-020 aplicada ao atalho.
        pivot_html = ""
        related = _pids_do_achado(f)
        if related:
            pid_list = ",".join(str(p) for p in related)
            label = ("Ver processo" if len(related) == 1
                     else f"Ver {len(related)} processos")
            pivot_html = (f"<span class='fnd-pivot' data-pids='{_esc(pid_list)}' "
                          f"onclick=\"pivotToProcess(this.dataset.pids); event.stopPropagation();\" "
                          f"title='Leva ao processo na arvore (PID {_esc(pid_list)}). Se ele nao estiver nesta captura, a tela diz isso em vez de falhar em silencio.'>"
                          f"&#9654; {label}</span>")

        # Evidencia bruta, exibida sob demanda (chave: valor).
        ev_rows = []
        for key, value in (f.get("evidence") or {}).items():
            tabela = _tabela_evidencia(value)
            if tabela:
                ev_rows.append(f"<div class='fnd-ev-row'>{_evidence_key_html(key)}"
                               f"{tabela}</div>")
                continue
            text = _texto_evidencia(value)
            if len(text) > 2000:
                text = text[:2000] + " ... [truncated]"
            ev_rows.append(f"<div class='fnd-ev-row'>{_evidence_key_html(key)}"
                           f"<pre class='fnd-ev-v'>{_esc(text)}</pre></div>")
        # [F-267] Captura de agente anterior a lista de modulos tainted: o
        # campo nao existe, e a ausencia nao pode parecer "nenhum modulo"
        # (D-020). Pergunta em 2026-10-10: "nas capturas antigas
        # deveria mostrar?". Nao: o agente nao registrou isso naquela hora, e
        # deduzir pelo estado de agora inventaria um fato.
        evid = f.get("evidence") or {}
        if "taint_bits" in evid and "modulos_com_a_marca" not in evid:
            rotulo, cor, dica = ESTADO_AUSENTE
            ev_rows.append(
                f"<div class='fnd-ev-row'>"
                f"{_evidence_key_html('modulos_com_a_marca')}"
                f"<pre class='fnd-ev-v' style='color:{cor}' title='{_esc(dica)}'>"
                f"{rotulo}: captura feita por versao anterior do agente, que "
                f"nao registrava quais modulos levavam a marca</pre></div>")
        ev_html = ("".join(ev_rows) if ev_rows
                   else "<div class='d-na'>Sem evidencia bruta anexada.</div>")

        rec = f.get("recommendation") or ""
        rec_html = (f"<div class='fnd-rec'><b>Acao recomendada:</b> {_esc(rec)}</div>"
                    if rec else "")
        impacto = _impacto_da_acao(f)
        if impacto:
            rec_html += (f"<div class='fnd-impacto'><b>Antes de agir, o que a "
                         f"acao destroi:</b> {_esc(impacto)}</div>")

        refs = f.get("references") or []
        refs_html = (f"<div class='fnd-refs'><b>Referencias:</b> {_esc(', '.join(str(r) for r in refs))}</div>"
                     if refs else "")

        # Confianca (na cabeca, pois modula como ler a severidade) e custodia (no
        # detalhe, junto da evidencia). Vem do contrato de resposta do achado.
        conf_html = _confidence_badge(f.get("confidence"))
        # [UX-035] Alvo (PID, caminho, unit) na primeira linha, a frente do
        # titulo, como selo: o cartao fecha numa linha so.
        alvo = str(f.get("target") or "")
        alvo_html = (f"<span class='fnd-target' title='Objeto afetado: caminho de arquivo, unit, "
                     f"PID ou usuario. {_esc(alvo)}'>{_esc(alvo)}</span>" if alvo else "")
        custody_html = _custody_line(f.get("custody"))
        referral_html = _referral_block(f.get("referral"))

        items.append(f"""
        <div class="fnd-item" data-sev="{_esc(sev)}" data-source="{_esc(f.get('source', ''))}" data-technique="{_esc(technique)}" data-pids="{_esc(','.join(str(p) for p in related))}">
            <div class="fnd-head" onclick="toggleFinding({idx})">
                <span class="fnd-sev" style="background:{color}">{_esc(sev)}</span>
                {alvo_html}
                <span class="fnd-title">{_esc(f.get('title', ''))}</span>
                {conf_html}
                {tech_html}
                {pivot_html}
                <span class="fnd-src" title="Qual coletor produziu este achado (ebpf, persistence, integrity, heuristic...)">{_esc(f.get('source', ''))}</span>
            </div>

            {_navegacao_do_achado(related, technique)}
            <div class="fnd-det" id="fnd-{idx}">
                <div class="fnd-desc">{_esc(f.get('description', ''))}</div>
                {rec_html}
                {custody_html}
                {referral_html}
                {refs_html}
                <div class="fnd-ev-title">Evidencia</div>
                {ev_html}
            </div>
        </div>""")

    return head + "<div class='fnd-list'>" + "".join(items) + "</div>"


# ------------------------------------------------------------------------------
# [C-151, C-069] ABA DE VULNERABILIDADES
# ------------------------------------------------------------------------------
_COR_PRIORIDADE = {"imediata": "#ff4d4d", "alta": "#ff8c42", "planejar": "#ffd166",
                   "conferir": "#a0a0a0"}
# [UX-020] Gravidade da SUSE em pilula, com as cores da escala de severidade.
_COR_GRAVIDADE = {"critical": "#ff4d4d", "important": "#ff8c42", "moderate": "#ffd166",
                  "low": "#6bcb77"}


# [UX-023] Lugar do link para a pagina de pacotes na aba Vulnerabilidades.
# Fica vazio no arquivo baixado (a peca nao aponta para o servidor); a tela do
# servidor troca o marcador pelo link.
MARCA_LINK_PACOTES = "<span class='si-link-pacotes'></span>"


def _pilula(texto, fundo, dica=""):
    """Pilula colorida com texto escuro; a cor so reforca o texto, que fica."""
    return ("<span class='pilula' style='background:%s'%s>%s</span>"
            % (fundo, (" title='%s'" % _esc(dica)) if dica else "", _esc(texto)))


_TEXTO_PRIORIDADE = {
    "imediata": "em uso e com exploracao registrada (KEV) ou provavel (EPSS)",
    "alta": "em uso com CVSS alto, ou com exploracao registrada no KEV",
    "planejar": "correcao publicada; sem uso observado ou sem sinal de exploracao",
    "conferir": "versao menor que a corrigida, mas o pacote foi assinado por outra "
                "chave e o OVAL do produto nao o avalia",
}


def pids_escutando(process_tree):
    """PIDs com socket em escuta nesta captura (sinal 'listening' das sondas)."""
    return set(pid for pid, node in (getattr(process_tree, "nodes", {}) or {}).items()
               if getattr(node, "listening", None))


def _fonte_vuln(entrada):
    if not entrada:
        return "nao obtida"
    return ("%s; conteudo de %s; obtido %s; SHA-256 %s" % (
        _esc(entrada.get("origem")), _esc(entrada.get("conteudo_de")),
        _esc(datetime.datetime.fromtimestamp(entrada.get("obtido_em") or 0)
             .strftime("%Y-%m-%d %H:%M")), _esc((entrada.get("sha256") or "")[:16])))


# [UX-043] Rotulo da prioridade na tela e a acao pratica de cada uma; as
# chaves internas (planejar, conferir) ficam, por compatibilidade com o banco,
# o CSV e o JSON.
_ROTULO_PRIORIDADE = {"imediata": "Imediata", "alta": "Alta", "planejar": "Planejar patch",
                      "conferir": "Conferir origem"}
_ACAO_PRIORIDADE = {
    "imediata": "Corrigir agora",
    "alta": "Priorizar o patch",
    "planejar": "Agendar na proxima manutencao",
    "conferir": "Verificar se o mantenedor ou o repositorio aplicou o patch",
}


def _pilula_prioridade(prio):
    """Selo da prioridade com o rotulo da tela e a acao no tooltip."""
    dica = "%s. %s: %s" % (t(_ACAO_PRIORIDADE.get(prio, "")), t("Criterio"),
                           _TEXTO_PRIORIDADE.get(prio, ""))
    return _pilula(t(_ROTULO_PRIORIDADE.get(prio, prio)), _COR_PRIORIDADE.get(prio, "#a0a0a0"), dica)


def _resumo_das_acoes():
    """[UX-043] Quatro linhas no topo: cada prioridade e a acao pratica."""
    return ("<div class='vuln-acoes' style='margin:6px 0;font-size:12px'>%s</div>"
            % "".join("<div>%s <span>%s</span></div>"
                      % (_pilula_prioridade(p), _esc(t(_ACAO_PRIORIDADE[p])))
                      for p in ("imediata", "alta", "planejar", "conferir")))


def _linha_vuln(linha, escutando):
    cve = linha.get("cve") or ""
    uso = linha.get("em_uso") or []
    pids = sorted(set(p for u in uso for p in u.get("pids", [])))
    # [AUD-097] Pacotes da mesma definicao dividem processos: somar "n"
    # contava o mesmo PID duas vezes. Com a lista inteira, conta a uniao; com
    # a lista cortada pelo agente, o numero e um piso e o texto diz isso.
    lista_inteira = all(len(u.get("pids") or []) >= (u.get("n") or 0) for u in uso)
    n_proc = (len(pids) if lista_inteira
              else max([len(pids)] + [u.get("n") or 0 for u in uso]))
    # Escuta medida pelo agente na captura (todos os servicos em escuta); o
    # sinal 'listening' das sondas (socket aberto na janela) completa.
    enderecos = linha.get("escuta") or []
    rede = bool(enderecos) or bool(set(pids) & escutando)
    apagado = any(u.get("apagado") for u in uso)
    exe = any(u.get("exe") for u in uso)
    # [AUD-097] Nota 0.0 e dado (nada a explorar), nao ausencia de dado.
    nota = linha.get("cvss4") if linha.get("cvss4") is not None else linha.get("cvss3")
    versao_cvss = ("4.0" if linha.get("cvss4") is not None
                   else ("3.1" if linha.get("cvss3") is not None else ""))
    vetor = linha.get("cvss4_vetor") or linha.get("cvss3_vetor") or ""
    epss = linha.get("epss")
    kev = linha.get("kev")
    pacotes = "<br>".join(
        "%s <span style='color:#a0a0a0'>%s &rarr; %s</span>" % (
            _esc(p["nome"]), _esc(p["instalado"]), _esc(p["corrigido_em"]))
        for p in linha.get("pacotes") or [])
    marcas = []
    if exe:
        marcas.append("executa o binario")
    if apagado:
        marcas.append("usa copia apagada")
    if rede:
        marcas.append("escuta na rede" + ((" (%s)" % _esc(", ".join(enderecos[:3])))
                                          if enderecos else ""))
    if n_proc:
        uso_txt = "%s%d processo(s)%s" % ("" if lista_inteira else "pelo menos ", n_proc,
                                          (": " + ", ".join(marcas)) if marcas else "")
        # [AUD-097] Sem PID citado, o botao levaria a lugar nenhum.
        if pids:
            uso_txt += (" <span class='fnd-pivot' data-pids='%s' onclick=\"pivotToProcess("
                        "this.dataset.pids); event.stopPropagation();\" title='Leva ao processo "
                        "na arvore (PID %s)'>&#9654; Ver processo</span>"
                        % (_esc(",".join(str(p) for p in pids)),
                           _esc(", ".join(str(p) for p in pids[:5]))))
            # [F-428] Volta aos achados destes processos.
            uso_txt += (" <span class='fnd-pivot' data-pids='%s' onclick=\"filterFindingsByPids("
                        "this.dataset.pids); event.stopPropagation();\" title='Mostra os achados "
                        "destes processos'>&#9664; Ver achados</span>"
                        % _esc(",".join(str(p) for p in pids)))
    else:
        uso_txt = "<span style='color:#a0a0a0'>sem uso observado</span>"
    prio = linha.get("prioridade") or "planejar"
    url = "https://www.suse.com/security/cve/%s/" % cve
    kev_txt = ("<span style='color:#ff4d4d'>sim, desde %s%s</span>%s" % (
        _esc(kev.get("dateAdded")),
        "; ransomware" if (kev.get("ransomware") or "").lower() == "known" else "",
        ("<br><span style='color:#a0a0a0'>%s</span>" % _esc(", ".join(kev.get("cwes") or [])))
        if kev.get("cwes") else "")
        if kev else "<span style='color:#a0a0a0'>nao</span>")
    epss_txt = ("%.3f <span style='color:#a0a0a0'>(percentil %.2f)</span>"
                % (epss, linha.get("epss_percentil") or 0) if epss is not None
                else "<span style='color:#a0a0a0'>sem dado</span>")
    # [UX-023] data-cve: a pagina de pacotes aponta a linha por #cve=.
    return ("<tr class='vuln-linha' data-cve='%s' data-kev='%d' data-uso='%d' data-rede='%d' "
            "data-pids='%s'>"
            "<td>%s</td>"
            "<td><a href='%s' target='_blank' rel='noopener noreferrer'>%s</a></td>"
            "<td>%s</td><td title='%s'>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (_esc(cve), 1 if kev else 0, 1 if n_proc else 0, 1 if rede else 0,
               _esc(",".join(str(p) for p in pids)),
               _pilula_prioridade(prio),
               _esc(url), _esc(cve),
               _pilula(linha.get("gravidade") or "sem dado",
                       _COR_GRAVIDADE.get((linha.get("gravidade") or "").lower(), "#a0a0a0")),
               _esc(vetor), ("%.1f <span style='color:#a0a0a0'>(v%s)</span>" % (nota, versao_cvss))
               if nota is not None else "<span style='color:#a0a0a0'>sem dado</span>",
               epss_txt, kev_txt, pacotes, uso_txt))


def _tabela_vuln(linhas, escutando):
    return ("<table class='fnd-ev-tab vuln-tab'><thead><tr><th>Prioridade</th><th>CVE</th>"
            "<th>Gravidade</th><th>CVSS</th><th>EPSS</th><th>KEV</th>"
            "<th>Pacote (instalado &rarr; corrigido)</th><th>Uso nesta captura</th></tr>"
            "</thead><tbody>%s</tbody></table>"
            % "".join(_linha_vuln(l, escutando) for l in linhas))


def render_vulnerabilidades(resultado, process_tree=None):
    """
    Aba de vulnerabilidades (C-151) a partir de vulndb.cruzar. Devolve
    (html, contagem para o rotulo). Quando nao deu para avaliar, diz o motivo e
    a contagem e None: ausencia de avaliacao nao e "zero vulnerabilidades"
    (D-020).
    """
    if not resultado:
        return ("<div class='fnd-empty'>Vulnerabilidades nao avaliadas nesta geracao do "
                "relatorio (sem dado de vulnerabilidade disponivel aqui).</div>", None)
    if resultado.get("situacao") != "avaliado":
        apagadas = _copias_apagadas(resultado.get("copias_apagadas"))
        return ("<div class='fnd-empty'>Vulnerabilidades nao avaliadas: %s.</div>%s"
                % (_esc(traduzir_frase(resultado.get("situacao") or "motivo nao informado")),
                   apagadas), None)
    escutando = pids_escutando(process_tree)
    linhas = resultado.get("linhas") or []
    vulneraveis = [l for l in linhas if l.get("categoria") == "vulneravel"]
    conferir = [l for l in linhas if l.get("categoria") != "vulneravel"]
    contagem = dict((p, sum(1 for l in vulneraveis if l.get("prioridade") == p))
                    for p in ("imediata", "alta", "planejar"))
    cab = ("<div class='vuln-cab'><b>%d vulnerabilidade(s)</b> com correcao publicada "
           "no produto <code>%s</code>: %d imediata(s), %d alta(s), %d a planejar. "
           "%d definicao(oes) nao avaliada(s). %s</div>"
           % (len(vulneraveis), _esc(resultado.get("produto")), contagem["imediata"],
              contagem["alta"], contagem["planejar"], resultado.get("nao_avaliadas") or 0,
              MARCA_LINK_PACOTES))
    fontes = ("<details class='det-recolhido'><summary>Fontes e criterio</summary>"
              "<div class='list-box'><div>OVAL: %s</div><div>EPSS: %s</div><div>KEV: %s</div>"
              "<div style='margin-top:4px'>Prioridade (regra da ferramenta): imediata = %s; "
              "alta = %s; planejar = %s; conferir = %s.</div>"
              "<div style='margin-top:4px;color:#a0a0a0'>%s</div></div></details>"
              % (_fonte_vuln(resultado.get("fonte_oval")), _fonte_vuln(resultado.get("fonte_epss")),
                 _fonte_vuln(resultado.get("fonte_kev")), _TEXTO_PRIORIDADE["imediata"],
                 _TEXTO_PRIORIDADE["alta"], _TEXTO_PRIORIDADE["planejar"],
                 _TEXTO_PRIORIDADE["conferir"],
                 _esc(" | ".join(e.get("atribuicao", "") for e in (
                     resultado.get("fonte_oval"), resultado.get("fonte_epss"),
                     resultado.get("fonte_kev")) if e))))
    filtros = ("<div class='vuln-filtros'>Mostrar so: "
               "<label><input type='checkbox' data-vuln-filtro='kev' "
               "onchange='filtraVulnerabilidades()'> no KEV</label> "
               "<label><input type='checkbox' data-vuln-filtro='uso' "
               "onchange='filtraVulnerabilidades()'> em uso</label> "
               "<label><input type='checkbox' data-vuln-filtro='rede' "
               "onchange='filtraVulnerabilidades()'> escutando na rede</label></div>")
    corpo = (_tabela_vuln(vulneraveis, escutando) if vulneraveis else
             "<div class='fnd-empty'>Nenhuma definicao do OVAL deu verdadeira para os "
             "pacotes desta captura.</div>")
    extra = ""
    if conferir:
        extra = ("<details class='det-recolhido'><summary>A conferir: versao menor que a "
                 "corrigida, pacote assinado por outra chave (%d)</summary>%s</details>"
                 % (len(conferir), _tabela_vuln(conferir, escutando)))
    return (cab + _resumo_das_acoes() + fontes + filtros + corpo + extra
            + _copias_apagadas(resultado.get("copias_apagadas")), len(vulneraveis))


def _copias_apagadas(lista):
    """Processos que ainda usam a copia apagada de um arquivo do pacote."""
    if not lista:
        return ""
    # [AUD-097] Botao so com PID citado.
    itens = "".join(
        "<div>%s: %d processo(s)%s</div>"
        % (_esc(c.get("pacote")), c.get("n") or 0,
           (" <span class='fnd-pivot' data-pids='%s' onclick=\"pivotToProcess("
            "this.dataset.pids); event.stopPropagation();\">&#9654; Ver processo</span>"
            % _esc(",".join(str(p) for p in c.get("pids"))))
           if c.get("pids") else "")
        for c in lista)
    return ("<details class='det-recolhido'><summary>Processos que ainda usam a copia "
            "apagada de um arquivo do pacote, a versao antiga em memoria (%d)</summary>"
            "<div class='list-box'>%s</div></details>" % (len(lista), itens))


def _contagem_de_controles(tid, controles):
    """
    [F-431] Linha do cartao com quantas defesas e controles a tecnica tem, do
    cruzamento da aba Controles e Resposta. Sem cruzamento, diz "nao avaliado".
    """
    linhas = (controles or {}).get("tecnicas") if isinstance(controles, dict) else None
    linha = next((l for l in (linhas or []) if l.get("tecnica") == tid), None)
    if linha is None:
        return ("<div class='atk-ctl'>Controles e resposta: nao avaliados nesta captura."
                "</div>")
    partes = []
    for chave, rotulo in (("d3fend", "defesa(s) D3FEND"), ("nist", "controle(s) do NIST SP 800-53"),
                          ("cis", "salvaguarda(s) CIS")):
        itens = linha.get(chave)
        if itens is None:
            partes.append("%s: %s" % (rotulo.split("(s) ", 1)[1] if "(s) " in rotulo else rotulo,
                                      linha.get(chave + "_estado") or "nao avaliado"))
        else:
            partes.append("%d %s" % (len(set(i[0] for i in itens)), rotulo))
    return "<div class='atk-ctl'>Controles e resposta: %s.</div>" % _esc("; ".join(partes))


def render_attack_panel(findings, controles=None):
    """
    Monta a aba ATT&CK: legenda das tecnicas presentes NESTA captura.

    Um identificador como "T1053.003" nao diz nada a quem le o laudo. Aqui ele
    ganha nome, tatica e uma explicacao curta. O catalogo e local, porque o
    relatorio precisa ser legivel offline; o link para o MITRE e um extra para
    quem tiver conectividade.
    """
    ids = used_techniques(findings)
    if not ids:
        return ("<div class='fnd-empty'>Nenhuma tecnica ATT&amp;CK foi "
                "referenciada nesta captura.</div>")

    # Quantos achados citam cada tecnica, para o analista pesar o que investigar.
    counts = {}
    pids_por_tec = {}
    pior_sev = {}
    for f in findings or []:
        tech = f.get("technique")
        if tech:
            counts[tech] = counts.get(tech, 0) + 1
            lista = pids_por_tec.setdefault(tech, [])
            for p in _pids_do_achado(f):
                if p not in lista:
                    lista.append(p)
            sev = f.get("severity") or SEV_INFO
            if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(pior_sev.get(tech), -1):
                pior_sev[tech] = sev

    # Ordem canonica do kill chain, para apresentar as taticas na sequencia em
    # que um ataque as percorre (nao na ordem alfabetica do identificador). E o
    # que transforma uma lista de etiquetas numa leitura de PROGRESSAO.
    ordem_taticas = ["Initial Access", "Execution", "Persistence",
                     "Privilege Escalation", "Defense Evasion",
                     "Credential Access", "Discovery", "Lateral Movement",
                     "Collection", "Command and Control", "Exfiltration",
                     "Impact"]

    def _peso(tid):
        info = describe(tid)
        if not info:
            return (99, tid)
        _n, tatica, _d = info
        primeira = (tatica or "").split(",")[0].strip()
        try:
            return (ordem_taticas.index(primeira), tid)
        except ValueError:
            return (90, tid)

    rows = []
    for tid in sorted(ids, key=_peso):
        info = describe(tid)
        qty = counts.get(tid, 0)
        url = technique_url(tid)
        if info:
            name, tactic, desc = info
        else:
            name, tactic, desc = ("Tecnica desconhecida", "-",
                                  "Este identificador ainda nao esta no catalogo "
                                  "local desta versao. O codigo e valido; o que "
                                  "falta e a legenda.")
        # Selo de tatica destacado, colorido para leitura rapida do estagio.
        taticas_selos = ""
        for tac in [x.strip() for x in (tactic or "").split(",") if x.strip()]:
            taticas_selos += ("<span class='atk-tac-badge'>%s</span>"
                              % _esc(tac))
        # Link de volta: da tecnica para os achados que a citam (acoplamento
        # bidirecional). So aparece quando ha achados desta captura citando-a.
        back = ""
        if qty:
            back = (f"<span class='atk-back' "
                    f"data-tid='{_esc(tid)}' "
                    f"onclick=\"filterFindingsByTechnique(this.dataset.tid)\" "
                    f"title='Filtra a aba Findings para os {qty} achado(s) que "
                    f"citam esta tecnica'>&#9664; Ver achados</span>")
        # [C-146] Da tecnica direto aos processos: a tecnica nao carrega PID,
        # quem carrega e o achado, entao a lista vem dos achados que a citam.
        pids = pids_por_tec.get(tid) or []
        if pids:
            lista_pids = ",".join(str(p) for p in pids)
            rotulo_p = ("Ver processo" if len(pids) == 1
                        else "Ver %d processos" % len(pids))
            back += (f"<span class='atk-back atk-proc' "
                     f"data-pids='{_esc(lista_pids)}' "
                     f"onclick=\"pivotToProcess(this.dataset.pids)\" "
                     f"title='Leva aos processos (PID {_esc(lista_pids)}) "
                     f"apontados pelos achados desta tecnica'>&#9654; {rotulo_p}</span>")
        elif qty:
            back += ("<span class='atk-semproc' title='Os achados desta tecnica "
                     "sao sobre arquivo, conta ou kernel, e nao sobre um "
                     "processo'>achados sem processo</span>")
        # [F-428] Da tecnica para a resposta e os controles que a mitigam.
        back += (f"<span class='atk-back' data-tid='{_esc(tid)}' "
                 f"onclick=\"pivotToControls(this.dataset.tid)\" "
                 f"title='Resposta (D3FEND) e controles que mitigam esta tecnica'>"
                 f"&#9654; Ver controles</span>")
        cor_borda = SEVERITY_COLORS.get(pior_sev.get(tid), "#444")
        rows.append(f"""
        <div class="atk-item" id="atk-{_esc(tid)}" style="border-left:4px solid {cor_borda}">
            <div class="atk-head">
                <span class="atk-id">{_esc(tid)}</span>
                <a class="atk-link atk-link-inline" href="{_esc(url)}" target="_blank" rel="noopener noreferrer" title="Referencia no MITRE: {_esc(url)}">MITRE &#8599;</a>
                <span class="atk-name">{_esc(name)}</span>
                <span class="atk-qty" title="Quantos achados citam esta tecnica">{qty}x</span>
                {back}
            </div>
            <div class="atk-tactic">Tatica(s): {taticas_selos or _esc(tactic)}</div>
            <div class="atk-desc">{_esc(desc)}</div>
            {_contagem_de_controles(tid, controles)}
        </div>""")

    ajuda = _report_help(
        "O que e a matriz ATT&CK",
        "<div style='color:#bbb;font-size:12px;line-height:1.6'>"
        "MITRE ATT&CK e um catalogo publico de <b>tecnicas de ataque</b> "
        "documentadas a partir de ataques observados, organizadas por <b>tatica</b> (o objetivo "
        "do atacante naquele passo: executar, persistir, evadir, exfiltrar...)."
        "<br><br>As tecnicas abaixo sao as que os achados desta captura citam, "
        "apresentadas na <b>ordem do kill chain</b> (das primeiras taticas as "
        "ultimas), para se ler como uma progressao e nao como etiquetas soltas. "
        "O numero e quantos achados citam cada uma.<br><br>"
        "As descricoes ficam guardadas localmente, para o relatorio continuar "
        "legivel sem internet; o link leva ao MITRE para quem tiver conexao."
        "</div>", 420)

    intro = ("<div class='atk-intro' style='display:flex;align-items:flex-start;"
             "justify-content:space-between;gap:12px'>"
             "<span>MITRE ATT&amp;CK e um catalogo publico de tecnicas de "
             "adversarios documentadas a partir de ataques observados. As tecnicas abaixo, na "
             "ordem do kill chain, sao as citadas pelos achados desta captura. "
             "As descricoes ficam locais, para o relatorio ser legivel offline.</span>"
             + ajuda + "</div>")

    # [F-431] Resumo e matriz compacta: as taticas na ordem do kill chain, com
    # as tecnicas desta captura em cada coluna. Clicar leva ao cartao.
    por_tatica = {}
    for tid in ids:
        info = describe(tid)
        for tac in [x.strip() for x in ((info[1] if info else "") or "-").split(",") if x.strip()]:
            por_tatica.setdefault(tac, []).append(tid)
    colunas = sorted(por_tatica, key=lambda t: (ordem_taticas.index(t)
                                                if t in ordem_taticas else 99, t))
    # [UX-035] Legenda curta logo acima dos quadradinhos.
    legenda = ("<div class='atk-legenda'>Cada coluna e uma tatica, na ordem do kill chain; "
               "cada quadrado e uma tecnica citada pelos achados. A cor da borda e a pior "
               "severidade entre esses achados: <span style='color:%s'>Critical</span>, "
               "<span style='color:%s'>High</span>, <span style='color:%s'>Medium</span>, "
               "<span style='color:%s'>Low</span>. Clique para ir ao cartao.</div>"
               % tuple(SEVERITY_COLORS.get(s, "#888")
                       for s in ("Critical", "High", "Medium", "Low")))
    matriz = legenda + ("<div class='atk-matriz'>%s</div>" % "".join(
        "<div class='atk-col'><div class='atk-col-tit'>%s</div>%s</div>" % (
            _esc(t), "".join(
                "<span class='atk-cel' data-tid='%s' onclick=\"pivotToAttack(this.dataset.tid)\" "
                "style='border-left-color:%s' title='%s'>%s</span>"
                % (_esc(tid), SEVERITY_COLORS.get(pior_sev.get(tid), "#444"),
                   _esc((describe(tid) or ("",))[0]), _esc(tid))
                for tid in por_tatica[t]))
        for t in colunas))
    com_proc = sum(1 for tid in ids if pids_por_tec.get(tid))
    linhas_ctl = ((controles or {}).get("tecnicas") or []) if isinstance(controles, dict) else []
    com_ctl = sum(1 for l in linhas_ctl if l.get("d3fend") or l.get("nist") or l.get("cis"))
    resumo = ("<div class='vuln-cab'><b>%d tecnica(s)</b> em %d tatica(s): %d ligada(s) a "
              "processo, %s.</div>"
              % (len(ids), len(colunas), com_proc,
                 ("%d com controle ou resposta publicada" % com_ctl) if linhas_ctl
                 else "controles nao avaliados nesta captura"))
    fonte = ("<details class='det-recolhido'><summary>Fonte do catalogo</summary>"
             "<div class='list-box'>Nome e tatica nos termos oficiais do MITRE ATT&amp;CK for "
             "Enterprise; descricao curta em portugues, escrita para este relatorio a partir "
             "de <a href='https://attack.mitre.org/' target='_blank' "
             "rel='noopener noreferrer'>attack.mitre.org</a>. A versao do ATT&amp;CK de cada "
             "verbete nao e registrada no catalogo local (src/core/attack.py).</div></details>")
    # [F-444] Explicacao no topo, recolhida; o conteudo segue na ordem.
    return (intro + fonte + resumo + matriz + "<div class='atk-list'>" + "".join(rows)
            + "</div>")


# [F-281] Desvio a partir do qual o relatorio avisa. Abaixo de 1 s e ruido de
# sincronizacao; a Linha do tempo usa o mesmo limite para o icone do relogio.
DESVIO_RELOGIO_AVISO_S = 1.0


def linha_desvio_relogio(inventory):
    """
    Aviso do desvio do relogio do host, para o canto do relatorio.

    O horario do relatorio e o do RELOGIO DO HOST. Ate 2026-11-20 o desvio
    medido so aparecia como icone na Linha do tempo, e quem lia o relatorio
    datava o material sem saber que aquele relogio estava errado (referencia: o
    HexisForensics escreve o desvio por extenso e o leva ao laudo). Desvio nao
    medido tambem e dito: ausencia de medida nao e desvio zero.

    PARAMETER inventory: captura decifrada; usa clock_offset e clock_measured,
              que o servidor acrescenta a partir do ultimo valor do agente.
    Devolve HTML; vazio so quando a captura nao traz a medida.
    """
    if "clock_measured" not in inventory:
        return ""
    if not inventory.get("clock_measured"):
        return ("<br><span style='color:#999'>desvio do relogio do host nao "
                "medido</span>")
    try:
        off = float(inventory.get("clock_offset") or 0.0)
    except (TypeError, ValueError):
        return ""
    if abs(off) < DESVIO_RELOGIO_AVISO_S:
        # Medido e dentro da margem tambem e dito: vazio confundia "conferido e
        # certo" com "nada a dizer" (D-020).
        return ("<br><span style='color:#a0a0a0'>relogio do host conferido "
                "(desvio abaixo de %d s)</span>" % DESVIO_RELOGIO_AVISO_S)
    sentido = "adiantado" if off > 0 else "atrasado"
    return ("<br><span style='color:#ffd166' title='Horario pelo relogio do "
            "host. Ultimo desvio medido pelo servidor.'>&#9201; relogio do host "
            "%s %s (%+.1f s)</span>"
            % (sentido, _esc(format_duracao_curta(abs(off))), off))


def format_duracao_curta(segundos):
    """3725 -> "1 h 2 min"; 42 -> "42 s"."""
    total = int(round(segundos))
    if total < 60:
        return "%d s" % total
    dias, resto = divmod(total, 86400)
    horas, resto = divmod(resto, 3600)
    mins = resto // 60
    partes = []
    if dias:
        partes.append("%d d" % dias)
    if horas:
        partes.append("%d h" % horas)
    if mins:
        partes.append("%d min" % mins)
    return " ".join(partes)


def render_custodia_da_captura(dados):
    """
    [C-160] Custodia da captura inteira: digest, elo com a anterior, impressao
    da chave, evento de identidade e o que o servidor conferiu na gravacao.

    Destaca o que importa para a peca: elo quebrado, cadeia reiniciada, chave
    nova ou trocada, conteudo divergente. Relatorio gerado fora do servidor
    (sem estes dados) nao ganha o bloco.
    """
    if not isinstance(dados, dict):
        return ""
    reg = dados.get("record") or {}
    chk = dados.get("check") or {}
    if not reg:
        return ("<div style='color:#c586c0;font-size:11px;margin:4px 0'>"
                "Custodia desta captura: sem registro (captura gravada sem "
                "custodia).</div>")
    problemas = chk.get("problemas") or []
    evento = reg.get("agent_key_event")
    alerta = bool(problemas) or evento == "created"
    # Sem conferencia na gravacao nao ha o que chamar de "sem problema": verde
    # so quando houve conferencia e ela nao achou nada (D-020, AUD-057).
    cor = ("#ff4d4d" if problemas else "#ffd166" if alerta
           else "#6bcB77" if chk else "#999")
    linhas = [
        ("digest", "<code>%s</code>" % _esc((reg.get("digest") or "")[:64])),
        ("elo com a anterior", "<code>%s</code>"
         % _esc((reg.get("previous_digest") or "")[:64])),
        ("impressao da chave do agente", "<code>%s</code>"
         % _esc(reg.get("agent_key_fingerprint") or "sem impressao")),
        ("evento de identidade", _esc(evento or "nao registrado")),
    ]
    if chk:
        linhas += [("conferido na gravacao: conteudo", _esc(chk.get("conteudo"))),
                   ("conferido na gravacao: elo", _esc(chk.get("elo"))),
                   ("conferido na gravacao: chave", _esc(chk.get("chave"))),
                   ("assinatura", _esc(chk.get("assinatura")))]
    else:
        linhas.append(("conferencia na gravacao", "nao conferida (captura "
                       "anterior a conferencia)"))
    corpo = "".join("<tr><td style='color:#999;padding-right:10px'>%s</td>"
                    "<td>%s</td></tr>" % (k, v) for k, v in linhas)
    aviso = ""
    if problemas:
        aviso = ("<div style='color:#ff4d4d'>Problemas: %s</div>"
                 % _esc("; ".join(problemas)))
    elif evento == "created":
        aviso = ("<div style='color:#ffd166'>Chave do agente CRIADA nesta "
                 "captura: inicio de identidade nova.</div>")
    return ("<details style='border-left:3px solid %s;padding:4px 10px;"
            "margin:6px 0;font-size:12px'%s><summary>Custodia desta captura: "
            "%s</summary>%s<table style='font-size:11px'>%s</table></details>"
            % (cor, " open" if alerta else "",
               "com problema" if problemas else ("atencao" if alerta
                                                 else "sem problema na "
                                                 "conferencia" if chk
                                                 else "nao conferida na "
                                                 "gravacao"),
               aviso, corpo))


def render_escalada(esc):
    """
    [F-241] Faixa da captura disparada por gatilho: qual regra, que evento,
    a posicao na cadeia e se o teto foi atingido.
    """
    if not isinstance(esc, dict) or not esc:
        return ""
    gat = esc.get("gatilho") or {}
    reg = gat.get("registro") or {}
    alvo = ""
    if reg:
        alvo = " (PID %s, %s %s)" % (reg.get("pid"), reg.get("comm") or "",
                                     reg.get("arquivo") or "")
    teto = (" Teto da cadeia atingido: o achado novo desta captura nao disparou "
            "outra." if esc.get("teto_atingido") else "")
    return ("<div class='aviso-escalada' style='border-left:4px solid #ff8c42;"
            "padding:6px 10px;margin:6px 0;font-size:12px'><b>Captura de "
            "escalada %s de %s</b>, %ss, disparada por: %s%s. Achados novos "
            "nesta captura: %s.%s</div>"
            % (_esc(esc.get("cadeia", "?")), _esc(esc.get("max_cadeia", "?")),
               _esc(esc.get("duracao", "?")), _esc(gat.get("descricao") or "?"),
               _esc(alvo), _esc(esc.get("achados_novos", "?")), _esc(teto)))


def _contador_de_findings(acima_de_info, so_info):
    """
    [UX-043] Contador da aba Findings, com o tooltip dizendo que ele soma so os
    achados acima de Info e quantos registros Info ficaram de fora.
    """
    if not acima_de_info:
        return ""
    dica = t("%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem") % (
        acima_de_info, so_info)
    return "<span class='tab-count' title='%s'>%d</span>" % (_esc(dica), acima_de_info)


MAX_REGISTROS_NA_TELA = 200


def _celula_pid_fora_da_janela(pid, pids_da_arvore):
    """
    [UX-043] PID de um evento fora da janela: link para a aba Processes quando
    o processo esta na arvore da captura; "PID n (encerrado)" quando ja tinha
    terminado; o numero puro quando a arvore nao foi informada.
    """
    if pid in (None, ""):
        return ""
    if pids_da_arvore is None:
        return _esc(pid)
    if str(pid) in pids_da_arvore:
        return ("<span class='fnd-pivot' data-pids='%s' title='%s' onclick=\"pivotToProcess("
                "this.dataset.pids); event.stopPropagation();\">%s</span>"
                % (_esc(pid), _esc(t("Abrir o processo na aba Processes")), _esc(pid)))
    return ("<span style='color:#a0a0a0' title='%s'>%s</span>"
            % (_esc(t("O processo terminou antes da captura e nao esta na arvore")),
               _esc(t("PID %s (encerrado)") % pid)))


def render_eventos_entre_capturas(bloco, perdidos=None, pids_da_arvore=None):
    """
    [F-241, C-155] O que as sondas viram fora da janela desde a captura
    anterior. Sem o bloco (agente antigo ou modo captura), diz que nao foi
    observado, que e diferente de nada ter acontecido (D-020).

    PARAMETER pids_da_arvore: PIDs (texto) presentes na arvore da captura,
              para o PID de cada evento virar link (UX-043); None mantem o
              numero puro.
    """
    perda = ""
    try:
        if int(perdidos or 0) > 0:
            perda = (" <b style='color:#ff8c42'>%d evento(s) descartado(s) pelo "
                     "kernel por buffer cheio.</b>" % int(perdidos))
    except (TypeError, ValueError):
        perda = ""
    if not isinstance(bloco, dict):
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Fora da "
                "janela de captura: nao observado (agente sem a vigilancia entre "
                "capturas).%s</div>" % perda)
    if bloco.get("modo") == "captura":
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Modo das "
                "sondas: so na captura. Entre a captura anterior e esta, nada foi "
                "observado.%s</div>" % perda)
    regs = [r for r in (bloco.get("registros") or []) if isinstance(r, dict)]
    gatilhos = sum(1 for r in regs if r.get("gatilho"))
    linhas = "".join(
        "<tr%s><td class='col-quando'>%s</td><td>%s</td><td class='col-pid'>%s</td>"
        "<td>%s</td><td>%s</td></tr>"
        % (" style='color:#ff8c42'" if r.get("gatilho") else "",
           _esc(_fmt_epoch(r.get("ts"))), _esc(r.get("descricao") or r.get("tipo")),
           _celula_pid_fora_da_janela(r.get("pid"), pids_da_arvore), _esc(r.get("comm") or ""),
           _esc(("%s %s" % (r.get("arquivo") or "", r.get("args") or "")).strip()))
        for r in sorted(regs, key=lambda r: (not r.get("gatilho"), r.get("ts") or 0)
                        )[:MAX_REGISTROS_NA_TELA])
    resto = len(regs) - MAX_REGISTROS_NA_TELA
    descartados = int(bloco.get("descartados") or 0)
    notas = []
    if resto > 0:
        notas.append("%d registro(s) alem dos %d exibidos" % (resto, MAX_REGISTROS_NA_TELA))
    if descartados:
        notas.append("%d registro(s) acima do teto do agente, contados e nao "
                     "guardados" % descartados)
    somados = bloco.get("somados_por_processo") or {}
    if somados:
        notas.append("I/O e arquivos de %d processo(s) somados" % len(somados))
    tabela = ("<table class='fnd-ev-tab'><thead><tr><th>Quando</th><th>Evento</th>"
              "<th>PID</th><th>Processo</th><th>Alvo</th></tr></thead><tbody>%s"
              "</tbody></table>" % linhas) if linhas else ""
    # D-044: recolhido por padrao, aberto so com evento de gatilho. A auditoria
    # (AUD-103, 2026-11-27) pediu sempre recolhido; fica a decisao vigente ate
    # nova decisao.
    return ("<details style='border-left:3px solid %s;padding:4px 10px;margin:6px 0;"
            "font-size:12px'%s><summary>Fora da janela (modo %s): %d evento(s) de "
            "seguranca, %d com gatilho, de %s a %s.%s</summary>%s%s</details>"
            % ("#ff8c42" if gatilhos else "#4ec9b0", " open" if gatilhos else "",
               _esc(bloco.get("modo") or "?"), len(regs), gatilhos,
               _esc(_fmt_epoch(bloco.get("desde"))), _esc(_fmt_epoch(bloco.get("ate"))),
               perda, tabela,
               ("<div style='color:#a0a0a0;font-size:11px'>%s.</div>"
                % _esc("; ".join(notas))) if notas else ""))


def render_desfecho_coletores(desfecho):
    """
    [F-282] Linha que diz quais coletores rodaram nesta captura.

    So aparece com destaque quando algum falhou ou nao rodou: a ausencia de
    achado de um coletor que falhou nao e "nada encontrado". Captura
    anterior a este registro diz que o desfecho nao foi registrado.
    """
    if desfecho is None:
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>"
                "Desfecho dos coletores nao registrado nesta captura.</div>")
    ok = [d for d in desfecho if d.get("situacao") == "concluido"]
    ruins = [d for d in desfecho if d.get("situacao") != "concluido"]
    texto = "Coletores nesta captura: %d concluido(s)" % len(ok)
    if not ruins:
        # [UX-028] Recolhido, com o resumo de uma linha: so abre se pedido.
        return ("<details class='blk-coletores' style='color:#a0a0a0;font-size:11px;"
                "margin:4px 0'><summary>%s, nenhuma falha.</summary><div>%s</div></details>"
                % (_esc(texto), _esc(", ".join(d.get("coletor", "?") for d in ok))))
    itens = "".join(
        "<li>%s: %s%s</li>" % (_esc(d.get("coletor", "?")),
                               _esc(d.get("situacao", "?")),
                               (" (%s)" % _esc(no_idioma(d, "motivo")))
                               if d.get("motivo") else "")
        for d in ruins)
    return ("<div style='border-left:3px solid #ffd166;padding:4px 10px;"
            "margin:6px 0;font-size:12px'>%s; <b>%d nao concluido(s)</b>: a "
            "ausencia de achado deles NAO significa nada encontrado.<ul "
            "style='margin:4px 0'>%s</ul></div>"
            % (_esc(texto), len(ruins), itens))


NOME_DO_MOTOR = {"core": "CO-RE (libbpf)", "bcc": "BCC"}


def render_mecanismos(deteccao):
    """
    [C-122] Versao do conjunto de mecanismos de deteccao e de cada modulo,
    ao lado do motor: quem reproduzir a analise sabe o que a produziu.
    """
    if not isinstance(deteccao, dict) or not deteccao.get("versao"):
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>"
                "Mecanismos de deteccao nao registrados nesta captura.</div>")
    modulos = ", ".join("%s %s%s" % (m.get("nome"), m.get("versao"),
                                     "" if m.get("situacao") == "concluido"
                                     else " (%s)" % m.get("situacao"))
                        for m in deteccao.get("modulos") or [])
    return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Mecanismos de "
            "deteccao: <b style='color:#ddd'>%s</b>%s</div>"
            % (_esc(deteccao["versao"]), (" (" + _esc(modulos) + ")") if modulos else ""))


def render_conformidade(bloco):
    """
    [C-060 a C-066] Avaliacao do OpenSCAP levada por esta captura: perfil,
    conteudo, resultado por regra, regras violadas vistas em execucao, ARF
    guardado no host e os scripts de correcao gerados pelo OpenSCAP (baixados
    na tela de conformidade do servidor; a ferramenta nao os executa).
    """
    if not isinstance(bloco, dict):
        return ""
    estilo = "border-left:4px solid %s;padding:8px 12px;background:#1b1b1b;margin:10px 0"
    if bloco.get("situacao") != "concluido":
        return ("<div style='%s'><b>Conformidade (OpenSCAP):</b> %s. %s</div>"
                % (estilo % "#ffd166", _esc(bloco.get("situacao", "")),
                   _esc(no_idioma(bloco, "motivo"))))
    perfil = bloco.get("perfil") or {}
    contagem = ", ".join("%s %s" % (k, v) for k, v in sorted(
        (bloco.get("contagem") or {}).items()))
    partes = ["<b>Conformidade (OpenSCAP):</b> perfil <code>%s</code> (%s), conteudo "
              "<code>%s</code>, %s, em %ss. Resultado por regra: %s."
              % (_esc(perfil.get("id")), _esc(perfil.get("titulo")),
                 _esc(((bloco.get("datastream") or {}).get("caminho") or "").split("/")[-1]),
                 _esc(bloco.get("oscap_versao", "")), _esc(bloco.get("duracao_s")),
                 _esc(contagem or "nenhuma regra"))]
    if not bloco.get("plataforma_aplicavel", True):
        partes.append("<br><span style='color:#ffd166'>Nenhuma regra se aplica a este "
                      "host: o conteudo e de outra plataforma (a conferencia de CPE do "
                      "OpenSCAP marcou todas como notapplicable).</span>")
    remotos = bloco.get("componentes_remotos_pulados") or []
    if remotos:
        partes.append("<br><span style='color:#ffd166'>Componentes remotos do conteudo "
                      "nao avaliados (o agente nao busca na rede): %s</span>"
                      % _esc(", ".join(remotos)))
    arf = bloco.get("arf") or {}
    if arf:
        partes.append("<br><span style='color:#a0a0a0'>ARF: SHA-256 <code>%s</code>, %s "
                      "bytes; %s</span>" % (
                          _esc(arf.get("sha256")), _esc(arf.get("tamanho")),
                          _esc("guardado comprimido no host em %s" % arf["guardado_em"])
                          if arf.get("guardado_em") else "nao guardado no host "
                          "(daemon.scap.keep_arf = 0)"))
    correcoes = [t for t, c in (bloco.get("correcoes") or {}).items()
                 if isinstance(c, dict) and "texto" in c]
    if correcoes:
        partes.append("<br>Scripts de correcao gerados pelo OpenSCAP (%s), para baixar "
                      "na tela de conformidade do host; a ferramenta nao os executa."
                      % _esc(", ".join(correcoes)))
    cruz = bloco.get("cruzamentos") or []
    falhas = [r for r in bloco.get("regras") or [] if r.get("resultado") in ("fail", "error")]
    ordem = {"high": 0, "medium": 1, "low": 2}
    falhas.sort(key=lambda r: (ordem.get(r.get("severidade"), 3), r.get("id", "")))
    vistas = dict((c["regra"], c) for c in cruz)
    linhas = "".join(
        "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (_esc(r.get("id")), _esc(r.get("titulo")), _esc(r.get("severidade")),
           _esc(r.get("resultado")),
           _esc("%s (PID %s)" % (vistas[r["id"]]["observado"], ", ".join(
               str(p) for p in vistas[r["id"]]["pids"]))) if r.get("id") in vistas else "")
        for r in falhas)
    tabela = ("<details%s><summary>%d regra(s) violada(s), %d vista(s) em execucao nesta "
              "captura</summary><table class='ctx-tbl'><tr><th>Regra</th><th>Titulo</th>"
              "<th>Severidade</th><th>Resultado</th><th>Observado em execucao</th></tr>"
              "%s</table></details>" % (" open" if cruz else "", len(falhas), len(cruz),
                                        linhas)) if falhas else ""
    oval = bloco.get("oval") or {}
    oval_html = ""
    if oval:
        oval_html = ("<div>OVAL (%s): %s</div>" % (
            _esc(oval.get("arquivo") or ""),
            _esc(oval.get("motivo") or "%s definicao(oes) verdadeira(s)"
                 % oval.get("total_verdadeiras", 0))))
    # [UX-028] Recolhido como os outros blocos, com o resumo no titulo; abre
    # sozinho quando ha regra violada vista em execucao.
    resumo = ("Conformidade (OpenSCAP): perfil %s, %s"
              % (_esc((perfil or {}).get("id")), _esc(contagem or "nenhuma regra")))
    return ("<details class='blk-conformidade'%s style='%s'><summary>%s</summary>%s%s%s"
            "</details>"
            % (" open" if cruz else "", estilo % ("#ff4d4d" if cruz else "#4ec9b0"), resumo,
               "".join(partes), tabela, oval_html))


def render_motor_das_sondas(motor, comparacao=None):
    """
    [D-051, F-454] Linha com o motor de sondas que fez a captura e o motivo,
    e, no modo comparar, a contagem de eventos de cada motor por tipo.
    Captura anterior ao registro diz isso.
    """
    if not isinstance(motor, dict):
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>"
                "Motor das sondas nao registrado nesta captura.</div>")
    nome = NOME_DO_MOTOR.get(motor.get("motor"), motor.get("motor") or "nenhum")
    linha = ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Motor das sondas: "
             "<b style='color:#ddd'>%s</b> (%s)</div>"
             % (_esc(nome), _esc(motor.get("motivo") or "")))
    if not isinstance(comparacao, dict) or not comparacao.get("por_tipo"):
        return linha
    linhas = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (_esc(t), _esc(v.get("principal")), _esc(v.get("secundario")))
        for t, v in sorted(comparacao["por_tipo"].items()))
    dif = comparacao.get("diferencas") or []
    resumo = ("as contagens batem em todos os tipos" if not dif else
              "diferenca nos tipos: %s" % ", ".join(dif))
    return linha + (
        "<details style='font-size:11px;color:#a0a0a0;margin:4px 0'><summary>"
        "Comparacao dos motores nesta janela: %s</summary><table class='ctx-tbl'>"
        "<tr><th>tipo</th><th>%s</th><th>%s</th></tr>%s</table></details>"
        % (_esc(resumo), _esc(NOME_DO_MOTOR.get(comparacao.get("principal"), "principal")),
           _esc(NOME_DO_MOTOR.get(comparacao.get("secundario"), "secundario")), linhas))


# [F-233, D-034] Nome do script do cenario de teste. E a UNICA coisa do
# cenario mapeada diretamente: o aviso diz que ele rodava, e nao separa quais
# achados vieram dele (se separasse, a afericao seria circular).
NOME_DO_CENARIO = "chaos_maker"


def aviso_cenario_em_execucao(process_tree):
    """
    Faixa no topo do laudo quando um processo do chaos_maker estava vivo na
    captura, rodado pelo painel ou a mao. O laudo de laboratorio deixa de ser
    indistinguivel de um laudo de host em uso.
    """
    pids = []
    for pid, node in (getattr(process_tree, "nodes", {}) or {}).items():
        if NOME_DO_CENARIO in str(getattr(node, "cmd", "") or ""):
            pids.append(pid)
    if not pids:
        return ""
    pids.sort()
    return ("<div class='aviso-cenario' role='alert'>&#9888; Esta captura foi "
            "feita com o cenario de teste (%s) em execucao, PID %s. Os achados "
            "podem misturar artefatos plantados pelo teste com o que mais "
            "acontecia no host; o relatorio nao separa uns dos outros.</div>"
            % (NOME_DO_CENARIO, ", ".join(str(p) for p in pids[:5])))


def aviso_cenario_encerrado(janela):
    """
    [C-153] Cenario que nao esta mais vivo, mas foi visto pelo agente ha pouco:
    a captura pode trazer os artefatos dele sem o processo, e o relatorio diz.
    """
    if not isinstance(janela, dict) or janela.get("ativo_agora") or not janela.get("visto_ate"):
        return ""
    import datetime as _dt

    def _f(ts):
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    return ("<div class='aviso-cenario' role='note'>&#9888; O cenario de teste (%s) "
            "terminou ha %ss: o agente o viu de %s a %s (%s). Artefatos que ele "
            "deixou ainda podem aparecer nesta captura.</div>"
            % (NOME_DO_CENARIO, _esc(janela.get("encerrado_ha")), _f(janela["visto_de"]),
               _f(janela["visto_ate"]), _esc(janela.get("origem") or "origem nao informada")))


def resumo_do_inventario(inventory):
    """
    [UX-017] Linha unica que descreve o inventario recolhido: SO, kernel,
    discos e interfaces. Campo sem dado aparece como "nao informado", e nao
    some (D-020).
    """
    os_d = inventory.get("os") or {}
    net = inventory.get("net") or {}
    sto = inventory.get("storage") or {}

    def _v(valor):
        return _esc(valor) if valor not in (None, "") else _esc(t("nao informado"))
    interfaces = net.get("interfaces")
    n_if = ("%d" % len(interfaces)) if isinstance(interfaces, (list, dict)) else _esc(t("nao informado"))
    raizes = sto.get("roots")
    n_disco = ("%d" % len(raizes)) if isinstance(raizes, list) else _esc(t("nao informado"))
    return ("<span class='inv-resumo'>%s &middot; kernel %s &middot; %s: %s "
            "&middot; interfaces: %s</span>"
            % (_v(os_d.get("os_pretty_name")), _v(os_d.get("kernel")),
               _esc(t("discos")), n_disco, n_if))


def generate_report(inventory, process_tree, output_file, version,
                    detalhe_so_com_sinal=False):
    """
    Full Static HTML Generator.

    detalhe_so_com_sinal: visualizacao reduzida da tela (F-236). Quem gera
    arquivo para anexar nunca liga esta opcao.
    """
    # [F-480] Achado com molde (titulo e descricao) no idioma do pedido; o
    # inventario recebido nao muda.
    if isinstance(inventory, dict) and inventory.get('findings'):
        inventory = dict(inventory, findings=achados_no_idioma(inventory['findings']))
    try:
        os_c = render_os_block(inventory['os'], inventory['hw'],
                               inventory.get('agent_uuid'))
        net_c = render_net_block(inventory['net'])
        disk_c = render_disk_block(inventory['storage'])
        mounts = inventory['storage'].get('mounts', {})
        rows = render_process_rows(process_tree, mounts,
                                   so_com_sinal=detalhe_so_com_sinal)

        # Achados normalizados capturados junto com a arvore (persistencia hoje,
        # demais fontes conforme forem implementadas).
        findings = inventory.get('findings', []) or []
        # [F-361] Captura de cenario: a afericao do termometro vem antes de
        # tudo, porque e a resposta que essa captura existe para dar.
        from src.core.cenario import aferir, render_aferimento
        findings_html = (
            render_escalada(inventory.get('escalation'))
            + render_eventos_entre_capturas(inventory.get('eventos_entre_capturas'),
                                            inventory.get('eventos_perdidos'),
                                            set(str(p) for p in getattr(process_tree, 'nodes', {}) or {}))
            + render_custodia_da_captura(inventory.get('custody_capture'))
            + render_aferimento(aferir(inventory.get('chaos_check'),
                                       inventory.get('processes'), findings))
            + render_desfecho_coletores(inventory.get('collector_outcome'))
            + render_motor_das_sondas(inventory.get('probe_engine'),
                                      inventory.get('probe_engine_comparison'))
            + render_mecanismos(inventory.get('detections'))
            + render_conformidade(inventory.get('scap'))
            + render_findings_panel(findings))
        # Contagem de achados que exigem atencao, exibida na propria aba.
        actionable = sum(1 for f in findings if f.get('severity') != SEV_INFO)
        findings_badge = _contador_de_findings(actionable, len(findings) - actionable)
        # Quantas tecnicas ATT&CK distintas esta captura cita, no rotulo da aba.
        n_tec = len(used_techniques(findings))
        # [F-029] Rotulo "ATT&CK (N tecnicas)", decidido em
        # 2026-11-23; zero tambem aparece, porque e resposta.
        # [AUD-215] Sem entidade acentuada: o texto passa pelo catalogo.
        attack_badge = ("<span class='tab-count-txt'>%s</span>"
                        % _esc(t("(%d tecnica)" if n_tec == 1 else "(%d tecnicas)") % n_tec))

        html = HTML_TEMPLATE.format(
            LANG=lang_html(),
            VERSION=version,
            # Favicon e simbolo embutidos: o relatorio abre sem rede.
            ICONE=marca.link_icone_embutido(),
            SIMBOLO=marca.simbolo(),
            # [F-235] O canto do laudo mostrava so o nome curto. A tela
            # Manager ja exibe o FQDN, e o laudo, que e a peca que sai
            # daqui, nao pode identificar o host com menos precisao que o
            # painel. Quando nao ha dominio configurado, o nome curto
            # continua sendo a resposta certa.
            # [SEC-002] Nome e horario vem do host analisado: escapados.
            HOSTNAME=_esc(inventory['os'].get('fqdn')
                          or inventory['os']['hostname']),
            TIMESTAMP=(_esc(inventory['generated'])
                       + linha_desvio_relogio(inventory)),
            CSS_BLOCK=CSS_BASE,
            # [F-219] O nucleo do arraste de colunas entra AQUI, dentro do
            # <script> que o template ja tem, em vez de virar um placeholder
            # novo. Placeholder novo obriga todo teste que monta o template a
            # mao a ser atualizado junto, e foi exatamente isso que dois testes
            # acusaram na primeira tentativa.
            JS_BLOCK=(JS_BLOCK + _JS_COLUNAS_CORE
                      + "\n    // Auto-start check handled by main.py injection or manual call"),
            LEGEND_HTML=LEGEND_HTML,
            FILTER_BAR_HTML=FILTER_BAR_HTML,
            BADGE_LEGEND_HTML=BADGE_LEGEND_HTML,
            OS_CONTENT=os_c,
            DISK_CONTENT=disk_c,
            NET_CONTENT=net_c,
            FINDINGS_CONTENT=findings_html,
            FINDINGS_BADGE=findings_badge,
            ATTACK_CONTENT=render_attack_panel(findings, inventory.get('controles')),
            ATTACK_BADGE=attack_badge,
            TABLE_ROWS=rows
        )
        # [UX-017] Resumo do inventario ao lado do controle de recolher. Por
        # substituicao, e nao placeholder novo: os testes que montam o
        # template a mao continuam validos.
        html = html.replace('<span id="inv-rotulo">',
                            resumo_do_inventario(inventory) + '<span id="inv-rotulo">', 1)
        aviso_cen = (aviso_cenario_em_execucao(process_tree)
                     or aviso_cenario_encerrado(inventory.get('scenario_window')))
        if aviso_cen:
            html = html.replace('<div class="read-guide"', aviso_cen + '<div class="read-guide"', 1)
        html = _com_aba_de_vulnerabilidades(html, inventory, process_tree)
        html = _com_aba_de_coleta(html, inventory)
        html = _com_aba_de_controles(html, inventory)
        html = _com_dicionario_de_sinais(html)
        # [Rodada I] Rotulos pelo catalogo de idioma; dado da coleta fica como veio.
        from src.core.i18n import traduzir_html
        html = traduzir_html(html)
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html)
        return True
    except Exception as e:
        import traceback
        traceback.print_exc()
        return False


_ANCORA_ABA_ATTACK = '<span class="tab" data-tab="attack"'
_ANCORA_PAINEL_PROCESSOS = '<div class="table-container panel-hidden" data-panel="processes">'


def _com_aba_de_vulnerabilidades(html, inventory, process_tree):
    """
    [C-151] Aba "Vulnerabilidades" antes da ATT&CK, por substituicao: sem
    placeholder novo no template, os testes que o montam a mao continuam
    validos. O rotulo traz a contagem, ou "nao avaliado" quando o cruzamento
    nao rodou (D-020: nao avaliado nao e zero).
    """
    conteudo, contagem = render_vulnerabilidades(inventory.get("vulnerabilidades"),
                                                 process_tree)
    rotulo = "(%d)" % contagem if contagem is not None else "(nao avaliado)"
    aba = ("<span class=\"tab\" data-tab=\"vulns\" onclick=\"showTab('vulns', this)\">"
           "Vulnerabilidades <span class='tab-count-txt'>%s</span></span>\n            "
           % rotulo)
    painel = ("<div class=\"findings-container panel-hidden\" data-panel=\"vulns\">"
              "%s</div>\n\n    " % conteudo)
    if _ANCORA_ABA_ATTACK not in html or _ANCORA_PAINEL_PROCESSOS not in html:
        return html
    html = html.replace(_ANCORA_ABA_ATTACK, aba + _ANCORA_ABA_ATTACK, 1)
    return html.replace(_ANCORA_PAINEL_PROCESSOS, painel + _ANCORA_PAINEL_PROCESSOS, 1)


# ------------------------------------------------------------------------------
# [C-183] ABA COLETA E CUSTODIA
# ------------------------------------------------------------------------------
_COR_ESTADO_COLETA = {"atendido": "#6bcB77", "com problema": "#ff4d4d",
                      "atencao": "#ffd166", "nao medido": "#a0a0a0"}


def _pilula_coleta(estado):
    """[UX-043] Selo do estado de coleta, no idioma da tela (td nao se traduz)."""
    return _pilula(t(estado), _COR_ESTADO_COLETA.get(estado, "#a0a0a0"))


def _rotulo_aba_coleta(problemas, avisos):
    """[UX-043] Rotulo da aba: problemas e avisos contados em separado."""
    partes = []
    if problemas:
        partes.append(t("%d com problema") % problemas)
    if avisos:
        partes.append(t("%d aviso(s)") % avisos)
    return "(%s)" % ", ".join(partes) if partes else ""


def render_coleta_e_custodia(data):
    """
    Cada requisito de coleta e custodia (standards.REQUISITOS_DE_COLETA)
    medido nesta captura, com as normas que o pedem e o trecho lido. Devolve
    (html, requisitos com problema, requisitos em atencao).
    """
    from src.core import standards
    linhas = standards.avaliar_coleta(data)
    problemas = sum(1 for l in linhas if l["estado"] == standards.PROBLEMA)
    avisos = sum(1 for l in linhas if l["estado"] == standards.ATENCAO)
    corpo = []
    for l in linhas:
        refs = "".join(
            "<div class='probe-sig' style='font-style:normal'>"
            "<a href='%s' target='_blank' rel='noopener noreferrer'>%s</a>, %s: "
            "<em>%s</em></div>" % (_esc(r["url"]), _esc(r["nome"]), _esc(t(r["local"])),
                                   _esc(r["trecho"]))
            for r in l["refs"])
        corpo.append(
            "<tr><td>%s</td><td class='col-estado'>%s</td>"
            "<td>%s</td><td>%s</td></tr>"
            % (_esc(l["fato"]), _pilula_coleta(l["estado"]), _esc(l["detalhe"]), refs))
    fontes = "".join("<div>%s: %s (%s)</div>" % (_esc(n["nome"]), _esc(traduzir_frase(n["titulo"])),
                                                 _esc(traduzir_frase(n["base"])))
                     for n in standards.NORMAS.values())
    html = ("<div class='vuln-cab'>Evidencia tecnica desta captura frente as normas de "
            "coleta e custodia: o que cada uma pede e o que a captura registrou. Nao e "
            "declaracao de conformidade juridica; os requisitos administrativos, fisicos "
            "e de procedimento humano ficam fora do que o agente mede.</div>"
            # [UX-021] Normas no topo, recolhidas, como "Fontes e criterio" da
            # aba Vulnerabilidades; no rodape ficavam fora da vista.
            "<details class='det-recolhido'><summary>Normas e base de cada uma (%d)</summary>"
            "<div class='list-box'>%s</div></details>"
            "<table class='fnd-ev-tab coleta-tab'><thead><tr><th>Requisito</th><th>Estado</th>"
            "<th>Medido nesta captura</th><th>Normas que pedem</th></tr></thead>"
            "<tbody>%s</tbody></table>"
            % (len(standards.NORMAS), fontes, "".join(corpo)))
    return html, problemas, avisos


_ANCORA_ABA_ATTACK_COLETA = '<span class="tab" data-tab="attack"'


def _com_aba_de_coleta(html, inventory):
    """[C-183] Aba "Coleta e Custodia" antes da ATT&CK, por substituicao."""
    if (_ANCORA_ABA_ATTACK_COLETA not in html
            or _ANCORA_PAINEL_PROCESSOS not in html):
        return html
    conteudo, problemas, avisos = render_coleta_e_custodia(inventory)
    rotulo = _rotulo_aba_coleta(problemas, avisos)
    aba = ("<span class=\"tab\" data-tab=\"coleta\" onclick=\"showTab('coleta', this)\">"
           "%s <span class='tab-count-txt'>%s</span></span>\n            "
           % (_esc(t("Coleta e Custodia")), rotulo))
    painel = ("<div class=\"findings-container panel-hidden\" data-panel=\"coleta\">"
              "%s</div>\n\n    " % conteudo)
    html = html.replace(_ANCORA_ABA_ATTACK_COLETA, aba + _ANCORA_ABA_ATTACK_COLETA, 1)
    return html.replace(_ANCORA_PAINEL_PROCESSOS, painel + _ANCORA_PAINEL_PROCESSOS, 1)


# ------------------------------------------------------------------------------
# [C-183] ABA CONTROLES E RESPOSTA
# ------------------------------------------------------------------------------
_NOME_DA_BASE = {"d3fend": "MITRE D3FEND", "ctid_80053": "NIST SP 800-53 Rev. 5 (CTID)",
                 "ctid_cis": "CIS Controls 8.1.2 (CTID)",
                 "olir": "NIST CSF 2.0, referencias informativas (NIST OLIR)"}
_TEXTO_DO_ESTADO = {"nao avaliado": "nao avaliado: base nao guardada no servidor",
                    "fora da base": "a base nao cita esta tecnica",
                    "sem controle publicado": "a base cita a tecnica sem controle ligado"}


def _lista_ou_estado(itens, estado, formato, mae=False):
    """Itens formatados, ou a frase do estado quando nao ha ligacao (D-020)."""
    if not itens:
        return "<span class='probe-sig'>%s</span>" % _esc(
            _TEXTO_DO_ESTADO.get(estado, estado or "nao avaliado"))
    # [F-430] Um item por linha: a lista corrida com ";" nao se lia.
    texto = "".join("<div class='ctl-item'>%s</div>" % formato(i) for i in itens)
    if mae:
        texto += "<div class='probe-sig'>(pela tecnica-mae)</div>"
    return texto


# [UX-043] Bloco operacional do cartao: as acoes do D3FEND agrupadas pelo
# que o operador faz. As demais taticas (Model, Deceive, Restore) entram em
# "Outras", com o nome da tatica.
_GRUPO_OPERACIONAL = (("Detect", "Detectar"), ("Isolate", "Isolar"),
                      ("Harden", "Endurecer"), ("Evict", "Remover"))


def _bloco_operacional(taticas, tid):
    """[UX-043] Acoes do D3FEND pelo nome legivel, por grupo, e a volta aos achados."""
    grupos = dict(_GRUPO_OPERACIONAL)
    linhas = []
    for tatica, rotulo in _GRUPO_OPERACIONAL:
        nomes = sorted(set(v[0] for v in (taticas.get(tatica) or {}).values() if v[0]))
        if nomes:
            # Nome oficial do D3FEND entre parenteses; em ingles o rotulo ja e ele.
            texto = t(rotulo)
            if texto != tatica:
                texto = "%s (%s)" % (texto, tatica)
            linhas.append("<div class='ctl-op-linha'><b>%s</b>: %s</div>"
                          % (_esc(texto), _esc(", ".join(nomes))))
    outras = sorted(set("%s (%s)" % (v[0], tatica) for tatica, defs in taticas.items()
                        if tatica not in grupos for v in defs.values() if v[0]))
    if outras:
        linhas.append("<div class='ctl-op-linha'><b>%s</b>: %s</div>"
                      % (_esc(t("Outras")), _esc(", ".join(outras))))
    if not linhas:
        linhas.append("<div class='probe-sig'>%s</div>"
                      % _esc(t("Sem acao do D3FEND ligada a esta tecnica")))
    volta = ("<span class='fnd-pivot' data-tid='%s' "
             "onclick=\"filterFindingsByTechnique(this.dataset.tid)\" title='%s'>"
             "&#9664; %s</span>" % (_esc(tid), _esc(t("Mostra os achados que citam esta tecnica")),
                                    _esc(t("Ver achados"))))
    return ("<div class='ctl-op'><div class='ctl-tit'>%s</div>%s<div class='fnd-nav'>%s</div></div>"
            % (_esc(t("O que fazer (MITRE D3FEND)")), "".join(linhas), volta))


def _bloco_da_tecnica(linha, subcategorias):
    """Um bloco por tecnica: resposta, controles e o que vem pelo CSF 2.0."""
    tid = linha.get("tecnica") or ""
    info = describe(tid)
    nome = info[0] if info else ""
    # Uma tecnica defensiva por tatica, com os artefatos juntos: o D3FEND
    # devolve uma ligacao por artefato, e a lista repetia o mesmo nome.
    taticas = {}
    for item in linha.get("d3fend") or []:
        por_def = taticas.setdefault(item[2] or "-", {})
        nome_def, artefatos = por_def.setdefault(item[0], [item[1], []])
        artefato = item[3] or item[4]
        if artefato and artefato not in artefatos:
            artefatos.append(artefato)
    if taticas:
        # [F-430] Taticas na ordem da matriz do D3FEND, cada uma com o que ela
        # quer dizer; uma tecnica defensiva por linha.
        from src.core.controls import TATICAS_D3FEND
        ordem = [t for t, _s in TATICAS_D3FEND]
        sentido = dict(TATICAS_D3FEND)
        resposta = "".join(
            "<div class='ctl-tatica'><b>%s</b> <span class='probe-sig'>%s</span></div>%s" % (
                _esc(t), _esc(sentido.get(t, "")), "".join(
                    "<div class='ctl-item'>%s %s <span class='probe-sig'>(pelo artefato %s)</span>"
                    "</div>" % (_esc(d), _esc(v[0]), _esc(", ".join(v[1]) or "-"))
                    for d, v in sorted(defs.items())))
            for t, defs in sorted(taticas.items(),
                                  key=lambda kv: (ordem.index(kv[0]) if kv[0] in ordem else 99,
                                                  kv[0])))
        if linha.get("d3fend_pela_mae"):
            resposta += "<div class='probe-sig'>(pela tecnica-mae)</div>"
    else:
        resposta = _lista_ou_estado(None, linha.get("d3fend_estado"), str)
    nist = _lista_ou_estado(linha.get("nist"), linha.get("nist_estado"),
                            lambda i: "%s %s" % (_esc(i[0]), _esc(i[1])),
                            linha.get("nist_pela_mae"))
    cis = _lista_ou_estado(linha.get("cis"), linha.get("cis_estado"),
                           lambda i: "%s %s" % (_esc(i[0]), _esc(i[1])),
                           linha.get("cis_pela_mae"))
    csf = linha.get("csf")
    if csf is None and linha.get("nist_estado") == "fora da base":
        via_csf = ("<span class='probe-sig'>sem controle do SP 800-53 para esta tecnica, "
                   "logo sem caminho ao CSF 2.0</span>")
    elif csf is None:
        via_csf = "<span class='probe-sig'>nao avaliado: depende do SP 800-53 e do NIST OLIR</span>"
    elif not csf and linha.get("nist_estado") == "sem controle publicado":
        # [AUD-100] Sem controle ligado nao ha subcategoria a procurar.
        via_csf = ("<span class='probe-sig'>o SP 800-53 cita a tecnica sem controle ligado, "
                   "logo sem caminho ao CSF 2.0</span>")
    elif not csf:
        via_csf = "<span class='probe-sig'>nenhuma subcategoria ligada aos controles</span>"
    else:
        subs = "".join("<div>%s %s</div>" % (_esc(s), _esc(((subcategorias or {}).get(s)
                                                            or {}).get("texto") or ""))
                       for s in csf)
        via_csf = ("<details class='det-recolhido'><summary>%d subcategoria(s) do CSF 2.0, "
                   "%d item(ns) da ISO/IEC 27001:2022, %d requisito(s) do PCI DSS</summary>"
                   "<div class='list-box'>%s<div><b>ISO/IEC 27001:2022</b>: %s</div>"
                   "<div><b>PCI DSS</b>: %s</div></div></details>"
                   % (len(csf), len(linha.get("iso27001") or []), len(linha.get("pci") or []),
                      subs, _esc("; ".join(linha.get("iso27001") or [])) or "-",
                      _esc("; ".join(linha.get("pci") or [])) or "-"))
    # [F-428] Volta aos achados da tecnica e a ela na aba ATT&CK.
    # [UX-021] Os botoes ficam no resumo do cartao recolhivel: preventDefault
    # impede que o clique no botao abra ou feche o cartao.
    volta = ("<div class='fnd-nav'><span class='fnd-pivot' data-tid='%s' "
             "onclick=\"filterFindingsByTechnique(this.dataset.tid); event.preventDefault(); "
             "event.stopPropagation();\" "
             "title='Mostra os achados que citam esta tecnica'>&#9664; Ver achados</span>"
             "<span class='fnd-pivot' data-tid='%s' onclick=\"pivotToAttack(this.dataset.tid); "
             "event.preventDefault(); event.stopPropagation();\" "
             "title='Descricao da tecnica na aba ATT&amp;CK'>"
             "&#9654; ATT&amp;CK</span></div>" % (_esc(tid), _esc(tid)))
    n_def = sum(len(defs) for defs in taticas.values())
    contagem = ("D3FEND %d &middot; NIST %d &middot; CIS %d &middot; CSF %d"
                % (n_def, len(linha.get("nist") or []), len(linha.get("cis") or []),
                   len(csf or [])))
    # [UX-020] Um cartao por tecnica: cabecalho com a tecnica e os botoes,
    # grade de duas colunas (resposta de um lado, controles do outro).
    # [UX-021] Recolhido: o resumo de uma linha traz a tecnica, as contagens
    # e os botoes; o salto de outra aba abre o cartao (pivotToControls).
    # [UX-043] Dentro do cartao: o bloco operacional aberto; o detalhe por
    # tatica e as normas ficam num <details> recolhido.
    return ("<details class='ctl-card' id='ctl-%s'><summary class='ctl-cab'><b>%s</b> "
            "<span class='ctl-nome'>%s</span><span class='ctl-conta'>%s</span>%s</summary>"
            "%s<details class='det-recolhido ctl-normas'><summary>%s</summary>"
            "<div class='ctl-grade'>"
            "<div><div class='ctl-tit'>Resposta (D3FEND)</div>%s</div>"
            "<div><div class='ctl-tit'>NIST SP 800-53</div>%s"
            "<div class='ctl-tit'>CIS Controls</div>%s"
            "<div class='ctl-tit'>CSF 2.0, ISO/IEC 27001, PCI DSS (pelos controles do 800-53)</div>"
            "%s<div class='ctl-tit'>LGPD</div><div class='probe-sig'>%s</div></div></div>"
            "</details></details>"
            % (_esc(tid), _esc(tid), _esc(nome), contagem, volta, _bloco_operacional(taticas, tid),
               _esc(t("Normas: NIST SP 800-53, CIS, CSF 2.0, ISO/IEC 27001, PCI DSS e LGPD")),
               resposta, nist, cis, via_csf,
               _esc(t("Referencia da ferramenta, no topo da aba"))))


def _como_usar_controles(agent_uuid=None):
    """
    [UX-043] Faixa "Como usar esta aba" e, com o relatorio servido pelo
    painel (http ou https), o atalho para a matriz de controles do host.
    """
    faixa = ("<div class='vuln-cab ctl-como-usar'><b>%s</b> %s</div>"
             % (_esc(t("Como usar esta aba:")),
                _esc(t("abra o cartao da tecnica; o bloco O que fazer traz as acoes do D3FEND "
                       "(detectar, isolar, endurecer, remover) e o botao Ver achados volta aos "
                       "achados que a citam. As normas ficam recolhidas no fim do cartao."))))
    if not agent_uuid:
        return faixa
    return faixa + (
        "<a class='fnd-pivot ctl-painel' style='display:none' "
        "href='/relatorios/controles?agente=%s'>%s</a>"
        "<script>(function(){if(/^https?:$/.test(location.protocol)){"
        "var a=document.querySelectorAll('.ctl-painel');"
        "for(var i=0;i<a.length;i++){a[i].style.display='';}}})();</script>"
        % (_esc(urlquote(str(agent_uuid), safe="")),
           _esc(t("Matriz de controles deste host no painel"))))


def render_controles(resultado, agent_uuid=None):
    """
    Controles e resposta das tecnicas ATT&CK da captura. Devolve (html,
    numero de tecnicas, ou None quando nao avaliado).
    """
    from src.core import controls
    if not isinstance(resultado, dict):
        return ("<div class='fnd-empty'>Controles nao avaliados: o servidor nao cruzou "
                "esta captura com as bases de controles.</div>", None)
    tecnicas = resultado.get("tecnicas") or []
    situacao = resultado.get("situacao") or ""
    corpo = "".join(_bloco_da_tecnica(l, resultado.get("subcategorias")) for l in tecnicas)
    fontes = []
    for tipo in controls.TIPOS:
        e = (resultado.get("fontes") or {}).get(tipo)
        if e:
            fontes.append("<div><b>%s</b>: conteudo de %s, %s, SHA-256 %s. %s</div>" % (
                _esc(_NOME_DA_BASE[tipo]), _esc(e.get("conteudo_de") or "-"),
                _esc(e.get("origem") or ""), _esc((e.get("sha256") or "")[:16]),
                _esc(e.get("atribuicao") or "")))
        else:
            fontes.append("<div><b>%s</b>: nao guardada no servidor "
                          "(--controles-baixar).</div>" % _esc(_NOME_DA_BASE[tipo]))
    lgpd = resultado.get("lgpd") or controls.referencia_lgpd()
    itens_lgpd = "".join("<div>%s: <em>%s</em>%s</div>" % (
        _esc(i["local"]), _esc(i["trecho"]), "" if i["literal"] else " (resumo)")
        for i in lgpd["itens"])
    cab = ("<div class='vuln-cab'>Para cada tecnica ATT&amp;CK desta captura: a resposta "
           "(MITRE D3FEND), os controles que a mitigam (NIST SP 800-53 e CIS Controls, pelos "
           "mapeamentos do Center for Threat-Informed Defense) e, pelos controles do 800-53, "
           "as subcategorias do NIST CSF 2.0 e os itens da ISO/IEC 27001:2022 e do PCI DSS que "
           "o NIST liga a elas. Ligacao indireta: o controle mitiga a tecnica, o que nao diz "
           "que o host o atende. Situacao: %s.</div>" % _esc(situacao))
    if tecnicas:
        # [UX-021] Abrir ou recolher todos os cartoes de uma vez.
        botoes = ("<div class='fnd-nav ctl-todos'><span class='fnd-pivot' "
                  "onclick=\"abreCartoesDeControle(true)\" title='Abre todos os cartoes'>"
                  "Expandir todas</span><span class='fnd-pivot' "
                  "onclick=\"abreCartoesDeControle(false)\" title='Recolhe todos os cartoes'>"
                  "Recolher todas</span></div>")
        tabela = "%s<div class='controles-tab'>%s</div>" % (botoes, corpo)
    else:
        tabela = "<div class='fnd-empty'>%s</div>" % _esc(situacao or "sem tecnica")
    # [F-444] LGPD e fontes sao explicacao: no topo, recolhidas; os cartoes
    # das tecnicas (conteudo) vem depois.
    html = (_como_usar_controles(agent_uuid) + cab
            + "<details class='det-recolhido'><summary>LGPD (Lei 13.709/2018): referencia da "
              "ferramenta, %s</summary><div class='list-box'><div class='probe-sig'>Nao ha "
              "mapeamento publicado da LGPD a partir do ATT&amp;CK; estes artigos sao a "
              "referencia da propria ferramenta, nao do legislador. Texto em <a href='%s' "
              "target='_blank' rel='noopener noreferrer'>planalto.gov.br</a>.</div>%s</div>"
              "</details>" % (_esc(lgpd["aplica_se"]), _esc(lgpd["url"]), itens_lgpd)
            + "<details class='det-recolhido'><summary>Fontes e atribuicao (%d)</summary>"
              "<div class='list-box'>%s</div></details>" % (len(fontes), "".join(fontes))
            + tabela)
    avaliado = situacao == "avaliado" or (not tecnicas and situacao.startswith("captura sem"))
    return html, (len(tecnicas) if avaliado else None)


def _com_dicionario_de_sinais(html):
    """
    [F-426] Explicacao de cada sinal das sondas, uma vez por relatorio, para a
    pagina preencher as linhas de sinal sem disparo (data-sig).
    """
    import json as _json
    # [AUD-215] O dicionario vai como dado (JSON), fora do alcance do
    # tradutor da pagina: a explicacao sai aqui no idioma do pedido.
    dados = _json.dumps(dict((k, traduzir_frase(v)) for k, v in _EXPLICACAO_RISCO_POR_CHAVE.items()),
                        ensure_ascii=True, sort_keys=True).replace("</", "<\\/")
    bloco = "<script>window.SI_SINAIS = %s;</script>\n" % dados
    # A ULTIMA ocorrencia: o JavaScript do relatorio tem "</body>" dentro de
    # uma string (printStorage), e inserir na primeira quebrava o script todo.
    corte = html.rfind("</body>")
    if corte >= 0:
        return html[:corte] + bloco + html[corte:]
    return html + bloco


def _com_aba_de_controles(html, inventory):
    """[C-183] Aba "Controles e Resposta" antes da ATT&CK, por substituicao."""
    if _ANCORA_ABA_ATTACK not in html or _ANCORA_PAINEL_PROCESSOS not in html:
        return html
    conteudo, contagem = render_controles(inventory.get("controles"), inventory.get("agent_uuid"))
    rotulo = (_esc(t("(%d tecnica)" if contagem == 1 else "(%d tecnicas)") % contagem)
              if contagem is not None else _esc(t("(nao avaliado)")))
    aba = ("<span class=\"tab\" data-tab=\"controles\" onclick=\"showTab('controles', this)\">"
           "%s <span class='tab-count-txt'>%s</span></span>\n            "
           % (_esc(t("Controles e Resposta")), rotulo))
    painel = ("<div class=\"findings-container panel-hidden\" data-panel=\"controles\">"
              "%s</div>\n\n    " % conteudo)
    html = html.replace(_ANCORA_ABA_ATTACK, aba + _ANCORA_ABA_ATTACK, 1)
    return html.replace(_ANCORA_PAINEL_PROCESSOS, painel + _ANCORA_PAINEL_PROCESSOS, 1)


def generate_table_fragment(inventory, process_tree):
    """Generates ONLY the <tbody> rows (For Live Mode AJAX)."""
    try:
        mounts = inventory['storage'].get('mounts', {})
        return render_process_rows(process_tree, mounts)
    except Exception:
        return ""


# ------------------------------------------------------------------------------
# [F-061] RELATORIO EXECUTIVO
# ------------------------------------------------------------------------------
# Uma pagina por captura para quem decide: a situacao do host numa frase, os
# achados que pedem acao com o que fazer e o que essa acao destroi, se o host
# pede aquisicao de memoria antes de conter, a integridade da captura e o que
# nao foi medido. Sem arvore de processos, sem evidencia bruta: isso fica no
# relatorio tecnico, que esta pagina aponta. Mesmo dado, outra leitura; a
# fonte continua sendo a captura cifrada no banco.
MAX_ACHADOS_EXECUTIVO = 10

_FRASE_DA_SITUACAO = (
    ("Critical", "Acao imediata: ha achado critico."),
    ("High", "Investigar hoje: ha achado de severidade alta."),
    ("Medium", "Acompanhar: ha achados de severidade media."),
)


def _situacao_executiva(findings):
    """(severidade que manda, frase) da pior severidade entre os achados."""
    presentes = set(f.get("severity") for f in findings or [])
    for sev, frase in _FRASE_DA_SITUACAO:
        if sev in presentes:
            return sev, frase
    return None, "Sem achado que peca acao nesta captura."


def _custodia_executiva(dados):
    """Uma frase sobre a integridade da captura, com a cor do estado."""
    from src.core.i18n import t
    if not isinstance(dados, dict) or not dados.get("record"):
        return "#c586c0", t("Captura gravada sem registro de custodia.")
    chk = dados.get("check") or {}
    if chk.get("problemas"):
        return "#ff4d4d", t("A conferencia da custodia apontou problema: ver o "
                            "relatorio tecnico.")
    if not chk:
        return "#a0a0a0", t("Custodia nao conferida na gravacao desta captura.")
    return "#6bcB77", t("Assinatura e encadeamento conferidos na gravacao.")


def gerar_relatorio_executivo(inventory, process_tree, version, link_tecnico=""):
    """
    HTML completo do relatorio executivo de uma captura, no idioma do pedido.

    PARAMETER inventory: os dados decifrados da captura, como o relatorio
              tecnico os recebe (findings, os, custody_capture,
              collector_outcome, generated).
    PARAMETER process_tree: a arvore, so para o aviso de cenario em execucao.
    PARAMETER version: versao do codigo que gera a pagina.
    PARAMETER link_tecnico: endereco do relatorio tecnico desta captura.
    """
    from src.core.i18n import t, atual
    inventory = inventory or {}
    findings = list(inventory.get("findings") or [])
    os_data = inventory.get("os") or {}
    host = os_data.get("fqdn") or os_data.get("hostname") or "?"
    sev, frase = _situacao_executiva(findings)
    cor = SEVERITY_COLORS.get(sev, "#6bcB77")

    contagem = "".join(
        "<span class='ex-sev' style='border-color:%s'><b style='color:%s'>%d</b> %s</span>"
        % (SEVERITY_COLORS.get(s, "#999"), SEVERITY_COLORS.get(s, "#999"),
           sum(1 for f in findings if f.get("severity") == s), _esc(s))
        for s in ("Critical", "High", "Medium", "Low"))

    acionaveis = sorted(
        (f for f in findings if f.get("severity") in ("Critical", "High", "Medium")),
        key=lambda f: (-SEVERITY_ORDER.get(f.get("severity"), 0), -(f.get("rank") or 0)))
    linhas = ""
    for f in acionaveis[:MAX_ACHADOS_EXECUTIVO]:
        impacto = _impacto_da_acao(f)
        linhas += (
            "<tr><td><span class='ex-tag' style='background:%s'>%s</span></td>"
            "<td>%s</td><td>%s%s</td></tr>"
            % (SEVERITY_COLORS.get(f.get("severity"), "#999"), _esc(f.get("severity")),
               _esc(f.get("title") or ""),
               _esc(f.get("recommendation") or t("sem recomendacao registrada no achado")),
               ("<div class='ex-impacto'><b>%s:</b> %s</div>"
                % (_esc(t("O que a acao destroi")), _esc(impacto))) if impacto else ""))
    resto = len(acionaveis) - MAX_ACHADOS_EXECUTIVO
    if resto > 0:
        linhas += ("<tr><td colspan='3' class='ex-nota'>%s</td></tr>"
                   % _esc(t("e mais %d achado(s) no relatorio tecnico.") % resto))
    tabela = ""
    if linhas:
        tabela = ("<h2>%s</h2><table class='ex-tab'><thead><tr><th>%s</th>"
                  "<th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table>"
                  % (_esc(t("O que pede acao")), _esc(t("Severidade")),
                     _esc(t("Achado")), _esc(t("O que fazer")), linhas))

    aquisicao = ""
    if render_apontamento_aquisicao(findings):
        aquisicao = ("<h2>%s</h2><p class='ex-alerta'>%s</p>"
                     % (_esc(t("Antes de conter")),
                        _esc(t("O host pede aquisicao de memoria antes de "
                               "qualquer acao de contencao."))))

    cor_cust, texto_cust = _custodia_executiva(inventory.get("custody_capture"))

    desfecho = inventory.get("collector_outcome")
    if desfecho is None:
        medido = "<p>%s</p>" % _esc(t("Desfecho dos coletores nao registrado nesta captura."))
    else:
        ruins = [d for d in desfecho if d.get("situacao") != "concluido"]
        if not ruins:
            medido = "<p>%s</p>" % _esc(t("Todos os coletores concluiram."))
        else:
            medido = ("<p>%d %s</p><ul>%s</ul>"
                      % (len(ruins), _esc(t("coletor(es) nao concluiram; a ausencia "
                                            "de achado deles nao significa nada "
                                            "encontrado:")),
                         "".join("<li>%s: %s</li>" % (_esc(d.get("coletor", "?")),
                                                      _esc(d.get("situacao", "?")))
                                 for d in ruins)))

    if isinstance(inventory.get("escalation"), dict) and inventory["escalation"]:
        esc = inventory["escalation"]
        frase_esc = ("<p class='ex-alerta'>%s %s/%s: %s</p>"
                     % (_esc(t("Captura disparada por escalada")),
                        _esc(esc.get("cadeia", "?")), _esc(esc.get("max_cadeia", "?")),
                        _esc((esc.get("gatilho") or {}).get("descricao") or "?")))
    else:
        frase_esc = ""
    cenario = frase_esc
    if aviso_cenario_em_execucao(process_tree):
        cenario += ("<p class='ex-alerta'>%s</p>"
                    % _esc(t("Captura feita com o cenario de teste em execucao: os "
                             "achados misturam artefatos plantados pelo teste com o "
                             "que mais acontecia no host.")))

    link = ""
    if link_tecnico:
        link = ("<a class='ex-btn' href='%s'>%s</a>"
                % (_esc(link_tecnico), _esc(t("Relatorio tecnico"))))

    return (
        "<!DOCTYPE html><html lang='%s'><head><meta charset='UTF-8'>"
        "<title>Sys-Inspector | %s | %s</title><style>"
        "body{background:#1e1e1e;color:#ddd;font-family:Segoe UI,Arial,sans-serif;"
        "margin:0;padding:24px;max-width:960px}"
        "h1{font-weight:300;margin:0 0 4px}h2{font-weight:400;font-size:16px;"
        "margin:22px 0 8px;color:#4ec9b0}"
        ".ex-meta{color:#a0a0a0;font-size:12px}"
        ".ex-situacao{border-left:6px solid %s;padding:10px 14px;margin:16px 0;"
        "font-size:18px;background:#252526}"
        ".ex-sev{display:inline-block;border:1px solid;border-radius:3px;"
        "padding:3px 9px;margin-right:6px;font-size:13px}"
        ".ex-tab{width:100%%;border-collapse:collapse;font-size:13px}"
        ".ex-tab th{text-align:left;color:#a0a0a0;border-bottom:1px solid #444;"
        "padding:6px}.ex-tab td{padding:6px;border-bottom:1px solid #333;"
        "vertical-align:top}"
        ".ex-tag{color:#1e1e1e;border-radius:3px;padding:1px 6px;font-weight:bold;"
        "font-size:11px}"
        ".ex-impacto{color:#e8d9a8;font-size:12px;margin-top:4px}"
        ".ex-nota{color:#a0a0a0;font-style:italic}"
        ".ex-alerta{border-left:4px solid #ffd166;padding:6px 10px;"
        "background:rgba(252,196,25,.07)}"
        ".ex-btn{color:#4ec9b0;border:1px solid #4ec9b0;border-radius:4px;"
        "padding:4px 12px;text-decoration:none;font-size:12px;margin-right:8px;"
        "cursor:pointer;background:transparent}"
        "@media print{body{background:#fff;color:#000}.ex-situacao{background:#fff}"
        ".ex-btn{display:none}.ex-meta,.ex-nota,.ex-tab th{color:#000}"
        "h2{color:#000}.ex-impacto{color:#000}}"
        "</style></head><body>"
        "<div>%s<button class='ex-btn' onclick='window.print()'>%s</button></div>"
        "<h1>%s</h1>"
        "<div class='ex-meta'>%s: <b>%s</b> | %s: %s | %s Sys-Inspector v%s</div>"
        "<div class='ex-situacao' role='status'><b>%s:</b> %s</div>"
        "<h2>%s</h2><div>%s</div>"
        "%s%s%s"
        "<h2>%s</h2><p style='border-left:4px solid %s;padding:4px 10px'>%s</p>"
        "<h2>%s</h2>%s"
        "</body></html>"
        % (atual(), _esc(t("Relatorio executivo")), _esc(host), cor,
           link, _esc(t("Imprimir / PDF")),
           _esc(t("Relatorio executivo")),
           _esc(t("Host")), _esc(host), _esc(t("Captura")),
           _esc(inventory.get("generated") or "?"), _esc(t("Gerado por")),
           _esc(version),
           _esc(t("Situacao do host nesta captura")), _esc(t(frase)),
           _esc(t("Achados por severidade")), contagem,
           cenario, tabela, aquisicao,
           _esc(t("Integridade da captura")), cor_cust, texto_cust,
           _esc(t("O que nao foi medido")), medido))
