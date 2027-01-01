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
from src.exporters.estilo_comum import primeiros, texto_cortado
from src.core import risk
from src.core.i18n import esc as _esc, esc_ou as _esc_ou, esc_rotulo as _rot
from src.core.scap import pids_do_cruzamento
from src.core.entrada_do_agente import numero_finito
from src.core.i18n import t, lang_html, frase_com_dado, traduzir_frase
from src.core.textos_ilegiveis import CAMINHO as CAMINHO_ILEGIVEL
from src.core.textos_do_agente import (PEDIDO_DE_EXECUCAO, achados_no_idioma, alvo_da_sonda, descricao_do_modulo,
                                       motivo_do_coletor, no_idioma)
from src.core import badges as badges_reg
from src.core.attack import describe, technique_url, tecnica_valida, used_techniques


# ------------------------------------------------------------------------------
# LOGIC HELPERS
# ------------------------------------------------------------------------------
def format_bytes(size):
    """Converts bytes to human readable string."""
    if size < 1024:
        return "%dB" % size if size > 0 else "0"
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


# [UX-016] System library directories. A library from here, and outside the
# suspicious list, goes to the collapsed block of the detail: it stays on screen, with
# the count, but does not push down what is unusual.
_DIRS_LIB_SISTEMA = ("/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/",
                     "/usr/libexec/")

# Descriptors that are not named files: socket, pipe and anonymous inode.
_PREFIXOS_SEM_NOME = ("socket:[", "pipe:[", "anon_inode:", "[eventfd]",
                      "[eventpoll]", "[signalfd]", "[timerfd]")


def _recolhido(titulo, itens_html):
    """Collapsed block with the count in the title (UX-016)."""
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
    # [SEC-002] The context comes from the analyzed host; the classification below looks at
    # ":" "/" "(", which escaping does not change.
    ctx_bruto = ctx
    ctx = _esc(ctx)

    # [F-508] The labels pass through the catalogue: until 2026-12-23 they were fixed in English
    # and showed in English on the Portuguese report.
    if not ctx_bruto or ctx_bruto == "N/A" or ctx_bruto == "unconfined":
        tooltip = _esc(t("O processo roda sem controle de acesso obrigatorio (MAC) aplicado."))
        rotulo = _esc(t("[Nenhum] Sem contexto SELinux / sem confinamento AppArmor"))
        return (f"<span style='color:#a0a0a0; cursor:help' title='{tooltip}'>{rotulo}</span> "
                f"<span style='font-size:0.9em;color:#949494'>({ctx if ctx else _esc(t('vazio'))})</span>")

    if ":" in ctx and len(ctx.split(":")) >= 3:
        tooltip = _esc(t("Contexto SELinux:\nUsuario : Papel : Tipo : Nivel"))
        return f"<span style='color:var(--acc-txt);cursor:help' title='{tooltip}'>[SELinux]</span> {ctx}"

    if "/" in ctx or "(" in ctx:
        tooltip = _esc(t("Perfil AppArmor:\nNome (Modo)"))
        return f"<span style='color:var(--pur);cursor:help' title='{tooltip}'>[AppArmor]</span> {ctx}"

    return f"<span style='color:#ccc'>{_esc(t('[Outro]'))}</span> {ctx}"


def dados_dos_discos(mount_map):
    """{mount point: [text, HCTL]}: what the page writes next to each file."""
    discos = {}
    for ponto, info in (mount_map or {}).items():
        meta = [rotulo + str(info[campo]) for rotulo, campo in
                (("FS:", "fstype"), ("DEV:/dev/", "name"), ("UUID:", "uuid")) if info.get(campo)]
        discos[ponto] = [" ".join(meta), str(info.get("hctl") or "")]
    return discos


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
        # [F-426] The disk data goes out once per report (window.SI_DISCOS) and each
        # file carries only the mount point; repeated, it was 10% of the report.
        # [SEC-002] Mount point of the analyzed host, escaped.
        return f"<i class='disk-str' data-dk='{_esc(best_match)}'></i>"

    if path.startswith(("/dev/shm", "/run", "/var/run", "/tmp")):
        return "<span class='disk-str'>(FS:tmpfs/Memory)</span>"

    if is_container:
        return "<span class='disk-str'>(FS:Overlay/Container)</span>"

    if path.startswith("/"):
        return "<span class='disk-str'>(FS: Host Filesystem | Mount info missing)</span>"

    return ""


# [2026-08-18, request] "Probe Signals" is not the ONLY place in the
# process detail with data tied to a badge: Security Forensics
# is too. The detection_reasons sentences are free text (they have no
# structured key like the F-201 probes), so the icon comes from matching a
# piece of the text with the badge that detection actually fires in
# process_tree.py. Order matters: the first piece that matches wins.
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
    """Icon of the badge this detection reason fires, or "" if none matches."""
    for trecho, tag in _ICONE_POR_TRECHO_DO_MOTIVO:
        if trecho in motivo:
            return badges_reg.TAG_MAP.get(tag, ("",))[0]
    return ""


def _explicacao_do_motivo(motivo):
    """
    [F-425] What this reason means: the meaning of the same badge that gives the
    icon (TAG_MAP, fourth field), a single source with the hint and the popup. "" when
    no piece matches.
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
    # Without the mark there is no text: the collection already took it out of the
    # installation scripts of the package manager (F-485).
    unsafe = ("UNSAFE" in (getattr(node, "context_tags", None) or [])
              and unsafe_path_in_cmdline(node.cmd))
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

    # [SEC-002] Service name and cgroup path come from the analyzed host.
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
# _esc (src/core/i18n.py) escapes a value for text or attribute. The captured content is
# controlled by whoever is on the analyzed host: without it, a quote in a command line closes
# the attribute title="..." and a process named with markup injects HTML into the report the
# analyst reads. ALWAYS apply it to the data, never to HTML built by the renderer itself. The
# value stays as it came in both languages; text of the product goes through esc_rotulo.


# ------------------------------------------------------------------------------
# SEVERITY
# ------------------------------------------------------------------------------
# The SINGLE product scale, shared with src/core/findings.py: the process
# tree and the Findings tab speak the same language and use the same color. Before, the
# badge showed the raw number of tree_max_score (maximum of the subtree), so EVERY
# ancestor of the worst process showed the same value (e.g.: 64 = SCORE_NET_ISSUE),
# giving a false impression of a count.
#
# The translation of anomaly_score to the scale lives in src/core/risk.py, and not
# here. What existed at this point was a cut by range (>=128, >=32, >=8) that
# treated as magnitude a value that is a bit field, and so classified a
# defunct process (128) above a deleted binary running from /dev/shm
# (8+2=10). There was also a second cut, at 70, in the diff and the timeline: the
# same number got three different readings on three screens.
SEVERITY_COLORS = dict(risk.CORES)


def _severity_label(score):
    """
    Translates an anomaly_score into the single scale (or None if no signal is present).

    Kept as a function of this module because the whole report calls it; the criterion,
    however, is a single one for the product and lives in src/core/risk.py.
    """
    return risk.level(score)


# ------------------------------------------------------------------------------
# COMPONENT RENDERERS
# ------------------------------------------------------------------------------
DADO_NA_DICA = 200


def _dado_na_dica(valor):
    """Value of the host inside a tooltip: escaped, with a limit, and the cut is written."""
    texto = str(valor if valor is not None else "")
    if len(texto) <= DADO_NA_DICA:
        return _esc(texto)
    return _esc(texto[:DADO_NA_DICA]) + _rot(t("... (cortado: %d de %d caracteres)") % (DADO_NA_DICA, len(texto)))


def _render_badges(node, tree=None):
    badges = []
    # Single registry (src/core/badges.py): the top filter bar is born from the
    # SAME list, so a new signal never shows only as a badge with no way
    # to isolate it in the tree (D-028).
    tag_map = badges_reg.TAG_MAP

    if node.is_new:
        badges.append('<span class="tag t-new" data-filter="NEW" title="New Process">✨<span class="visually-hidden">NEW</span></span>')

    # Labels another part of the report already draws with its own treatment
    # (network failure count, severity badge). Ignoring them here avoids a
    # duplicate badge, and naming them makes it clear the omission is deliberate, and not
    # another case of a lost label.
    tratados_em_outro_lugar = ("NET ERR", "WARN", "ZOMBIE_PARENT", "🧊")

    seen = set()
    for tag in node.context_tags:
        if "INSPECTOR" in tag: tag = "EDR/AV"

        # An unknown label shows with a warning instead of vanishing. Discarding it
        # silently has already cost dearly: a strong signal (deleted binary) reached the
        # report and disappeared in rendering, with nothing that exposed the loss.
        # In a forensic tool, a signal lost without a trace is the worst possible
        # outcome: the analyst concludes there was nothing.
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
            # The forensic/security meaning goes in the SAME tooltip as the
            # badge, not only in the legend popup: whoever is looking at ONE
            # specific process should not need to open another screen to
            # understand what that icon means (finding,
            # 2026-08-18).
            tooltip += "\n\n" + traduzir_frase(significado)
            dica = _rot(tooltip)
            if tag == "ZOMBIE" and tree:
                parent_node = tree.get(node.ppid)
                if parent_node:
                    # [F-856] What the host wrote goes through _esc and has a limit: the children of a
                    # parent with a long command line repeat it, one tooltip each.
                    dica += "\n" + "\n".join((_rot(t("Espera o processo pai: PID %s") % node.ppid),
                                              _rot(t("Comando do pai: %s")) % _dado_na_dica(parent_node.cmd),
                                              _rot(t("Usuario do pai: %s")) % _dado_na_dica(parent_node.username)))
                else:
                    dica += "\n" + _rot(t("O processo pai (PID %s) nao esta na arvore.") % node.ppid)
            badges.append(f'<span class="tag {cls}" data-filter="{tag}" title="{dica}">{icon}<span class="visually-hidden">{tag}</span></span>')
            seen.add(tag)

    # [F-243] The network badge count has to ADD UP on the screen.
    #
    # A parent process was observed with 7, a child with 6, and no own
    # drop visible on the parent. It was not a counting error: the badge always summed the
    # SUBTREE (the process plus all descendants), while the detail panel
    # showed only the OWN counter of the process. Two numbers
    # answering different questions, with nothing saying which was which.
    #
    # It is the same family as the silent copy: two readings of the same fact, each
    # one correct in its scope, that read as a contradiction because the scope
    # is not written. The fix is to write the scope, not to change the count.
    tree_drops = getattr(node, 'tree_tcp_drops', 0)
    tree_retrans = getattr(node, 'tree_tcp_retrans', 0)
    net_issues = tree_drops + tree_retrans
    if net_issues > 0:
        proprios_d = getattr(node, 'tcp_drops', 0) or 0
        proprios_r = getattr(node, 'tcp_retrans', 0) or 0
        # Never negative: a kernel thread has its own counter and a subtree
        # zeroed on purpose (it owns no socket), and the raw subtraction would give
        # an impossible number in the most sensitive place on the screen.
        desc_d = max(0, tree_drops - proprios_d)
        desc_r = max(0, tree_retrans - proprios_r)
        tooltip = (
            "\n".join((
                t("Falhas de rede: %d = %d drops + %d retransmits.") % (net_issues, tree_drops, tree_retrans),
                t("O numero cobre este processo E todos os descendentes dele."),
                t("Deste processo: %d drops, %d retransmits.") % (proprios_d, proprios_r),
                t("Dos descendentes: %d drops, %d retransmits.") % (desc_d, desc_r),
                t("Por isso o badge do pai pode ser maior que a soma visivel dos filhos que estao "
                  "expandidos: os que ainda nao foram abertos tambem entram na conta."))))
        badges.append(f'<span class="tag t-err" data-filter="NET ERR" title="{_rot(tooltip)}">❌ {format_number(net_issues)}<span class="visually-hidden">NET ERR</span></span>')

    score_to_show = getattr(node, 'tree_max_score', node.anomaly_score)
    severity = _severity_label(score_to_show)
    if severity:
        # The RAW NUMBER is back next to the label. It is the collected data (the bit
        # field), and the label is its reading; showing only the label hid the
        # evidence behind interpretation. The tooltip decodes the number into the
        # signals it carries, each one named, and the "?" next to the table
        # (LEGEND_HTML) brings the full legend of the scale.
        sinais = risk.decode(score_to_show)
        # [AUD-215] Templates and signal names through the catalogue: the tooltip is
        # built from several parts and would not match a key whole.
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
        # Escape for safe use inside the title="" attribute (the reasons include
        # the process cmdline).
        # [F-311] Instead of the raw number, the NAMES of the signals, in a font smaller
        # than the icons: up to two names and "+N" for the rest. The number stays
        # in the tooltip (the collected data) and in the hidden text, which search reaches;
        # the table "?" brings the bit legend. Removing the number without putting the
        # name in its place would hide the evidence (on 2026-11-23).
        if sinais:
            nomes = [t(s["label"]) for s in sinais]
        else:
            nomes = [t("agregado de filho")]
        visiveis = ", ".join(nomes[:2])
        resto = len(nomes) - 2
        if resto > 0:
            visiveis += " +%d" % resto
        tooltip += "\n" + t("Campo de bits: %d") % score_to_show
        badges.append(f'<b class="tag t-warn" data-filter="WARN" title="{_rot(tooltip)}">⚠️ {severity} <span class="t-sinais">{_rot(visiveis)}</span><span class="visually-hidden">WARN severity {severity} score {score_to_show}</span></b>')
    elif risk.unknown_bits(score_to_show):
        # [F-397, AUD-070] Only bits this version cannot name: the level comes out
        # empty and the process stayed without any badge, as if there were nothing. The
        # new collector signal shows as unrecognized, with the value.
        desconhecidos = risk.unknown_bits(score_to_show)
        tooltip = ("Sinal que esta versao ainda nao sabe nomear: +%d no campo de bits "
                   "(campo inteiro: %d). Pode vir de um agente mais novo que o servidor; "
                   "a severidade nao e avaliada." % (desconhecidos, score_to_show))
        badges.append('<b class="tag t-warn" data-filter="WARN" title="%s">&#9888; '
                      '<span class="t-sinais">sinal nao reconhecido</span>'
                      '<span class="visually-hidden">WARN sinal nao reconhecido score %d</span></b>'
                      % (_rot(tooltip), score_to_show))

    # EDR-WAIT is already emitted by the context_tags loop above (it is in
    # tag_map), so the previous dedicated block here produced a duplicate badge.
    # Removed to render it exactly once.

    return " ".join(badges)


def _fmt_epoch(value):
    """Formats an epoch timestamp for reading in the report; '-' if missing."""
    if not value:
        return "-"
    try:
        return datetime.datetime.fromtimestamp(float(value)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "-"


def _bloco_vazio(titulo, motivo):
    """
    Detail block WITHOUT data, but present (D-020).

    The project rule is that every field is always visible, in one of three
    states. A block that is simply not drawn leaves the analyst without
    knowing whether that process does not HAVE the data or the tool did not COLLECT it,
    and in a forensic piece those two answers are very different.
    """
    return ("<div class='det-blk'><span class='det-title'>%s</span>"
            "<div class='list-box' style='color:#949494;font-style:italic'>"
            "%s</div></div>" % (titulo, motivo))


def _render_ancestry(node, tree):
    """
    Builds the ancestor chain of the process (from the oldest down to it).

    Answers the forensic question "how did this process get here": a shell
    child of a web server, or a /tmp binary launched by cron, tell the
    story of the intrusion better than the isolated process.
    """
    if not tree:
        return ""

    chain = []
    seen = set()
    current = node
    # Climbs up to PID 1 (or up to a cycle/absence), limiting the depth.
    while current is not None and len(chain) < 32:
        if current.pid in seen:
            break
        seen.add(current.pid)
        chain.append(current)
        parent = tree.get(getattr(current, "ppid", 0)) if hasattr(tree, "get") else None
        if parent is None or parent.pid == current.pid:
            break
        current = parent
    acima = (tree.get(getattr(chain[-1], "ppid", 0)) if len(chain) == 32 and hasattr(tree, "get") else None)

    # [D-020] A single-element chain is an answer too: it means
    # this process has no captured ancestor in this window.
    if len(chain) < 2:
        return _bloco_vazio("Process Ancestry",
                            "sem ancestral capturado nesta janela")

    chain.reverse()
    parts = []
    if acima is not None and acima.pid not in seen:
        parts.append("<span title='%s'>...</span> &rarr; " % _esc(t("Ha outros processos acima deste na cadeia.")))
    for depth, item in enumerate(chain):
        is_self = (item.pid == node.pid)
        style = ("color:var(--acc-txt); font-weight:bold"
                 if is_self else "color:#bbb")
        arrow = "" if depth == 0 else "<span style='color:#949494'> &rarr; </span>"
        parts.append(f"{arrow}<span style='{style}' title='PID {item.pid}'>"
                     f"{texto_cortado(item.cmd, 60)} <span style='color:#949494'>[{item.pid}]</span></span>")

    return ("<div class='det-blk'><span class='det-title'>Process Ancestry</span>"
            "<div class='list-box' style='line-height:1.8'>" + "".join(parts) + "</div></div>")


def _botao_de_ir(rotulo, funcao, dica, atributo="", valor=""):
    """
    Button to go to another tab. The finding value goes in a data- attribute and the
    function reads it from this.dataset: it never goes into the onclick text, where
    HTML escaping does not protect JavaScript (test_onclick_nao_carrega_valor_do_achado).
    """
    dado = (" data-%s='%s'" % (atributo, _esc(valor))) if atributo else ""
    chamada = ("%s(this.dataset.%s)" % (funcao, atributo)) if atributo else funcao
    return ("<span class='fnd-ir'%s onclick=\"%s; event.stopPropagation();\" "
            "title='%s'>&#9654; %s</span>" % (dado, chamada, _rot(dica), _rot(rotulo)))


def _botao_sem_destino(rotulo, motivo):
    """A destination with no link for this finding: shown dimmed, with the reason (D-020)."""
    return "<span class='fnd-ir-off' title='%s'>%s</span>" % (_rot(motivo), _rot(rotulo))


def _navegacao_do_achado(pids, tecnica):
    """
    [F-428] One button per destination tab: processes and vulnerabilities by PID,
    controls and ATT&CK by technique, collection and custody by capture.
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
    Provenance block of the executable: resolved path, whether it was deleted from disk
    or runs only in memory, MAC times and size. A deleted binary
    running is one of the strongest anti-forensics indicators.
    """
    exe_path = getattr(node, "exe_path", "") or ""
    # [D-020] Without an executable path the block still shows,
    # saying WHY it is empty: a kernel process has no binary
    # on disk, and that is an answer, not an absence of collection.
    if not exe_path:
        return _bloco_vazio(
            "Executable Provenance",
            "sem binario em disco (processo de kernel, ou caminho ilegivel)")

    # [2026-08-18, request] The icon of the badge this condition
    # fires (DELETED, the same tag for both cases: see
    # process_tree.py::_collect_exe_provenance) next to the label, to tie
    # this row visually to the badge that shows in the tree.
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


# [F-201] Display order: key in process_tree.py/risk.py, row
# label, function that formats the list/counter of that Node field, and the
# key in risk.SINAIS that explains what that number means for
# security/forensics (the same text as the anomaly score popup and the badge:
# single source, D-021/D-028). None when the field does not become a bit (no case
# today: every field that shows here already has a matching badge and signal).
_PROBE_SIGNAL_ROWS = (
    ("cred_changes", "Credential Changes", "list", "cred_change"),
    ("kernel_module_loads", "Kernel Modules Loaded", "count_with_args:modules_loaded", "kmod_load"),
    ("module_args", "Module Load Parameters", "list", "module_param"),
    ("refused_calls", "Calls Refused by the Kernel (attempt)", "list", "refused_call"),
    ("refused_execs", "Programs Asked For and Not Executed (attempt)", "list", "refused_exec"),
    ("listening", "Listening", "list", "new_listener"),
    ("accepted", "Accepted Connections", "list", "accepted_conn"),
    ("mem_access", "Memory Access", "list", "mem_access"),
    ("memfd_created", "Memfd Created", "count_with_args:memfd_names", "memfd_create"),
    ("exec_mem_grants", "Exec Mem Grants (mprotect)", "count", "exec_mem_grant"),
    ("bpf_calls", "BPF Calls", "count", "bpf_use"),
    ("files_deleted", "Files Deleted", "count_with_args:deleted_names", "file_deleted"),
    ("files_renamed", "Files Renamed", "count_with_args:renamed_names", "file_renamed"),
    ("time_changes", "File Times Changed (utimensat/utimes)", "list", "time_change"),
    ("truncations", "Files Truncated", "list", "file_truncated"),
    ("special_files", "Special Files Created (mknod)", "list", "special_file"),
    ("execveat_calls", "Executed by Descriptor (execveat)", "list", "execveat"),
    ("setid_changes", "Setuid/Setgid Bit Set (chmod)", "list", "setid_bit"),
    ("kernel_primitives", "io_uring / userfaultfd", "list", "kernel_primitive"),
    ("ns_changes", "Namespace Changes", "count", "ns_change"),
    ("ns_children", "Processes Created in a New Namespace (clone)", "list", "ns_child"),
    ("kexec_calls", "Kexec Calls", "count", "kexec_load"),
    ("dns_queries", "DNS Queries", "list", "dns_query"),
    # [2026-08-19] SNI right below DNS on purpose: they are the same
    # question ("who did this process talk to") through two paths, and reading
    # both side by side is what shows the interesting case: a TLS flow to a
    # name that does NOT show in any DNS query of this capture.
    ("tls_sni", "TLS SNI (nome do destino)", "list", "tls_sni"),
    ("mount_ops", "Mount Operations", "list", "mount_op"),
    ("pivot_roots", "Pivot Root", "list", "pivot_root"),
)

_EXPLICACAO_RISCO_POR_CHAVE = {
    chave: explicacao for _bit, chave, _rotulo, _sev, explicacao in risk.SINAIS
}
# Rows that explain another one and add nothing to the score of the process.
_EXPLICACAO_RISCO_POR_CHAVE.update({
    "module_param": "Parametros da carga: o texto entregue ao kernel no pedido de carga de um modulo. O pedido pode "
                    "ter sido recusado; os modulos aceitos ficam em Kernel Modules Loaded.",
    "refused_call": "Chamada recusada: o processo pediu para carregar modulo ou trocar o kernel sem a permissao que o "
                    "kernel exige. Nada foi carregado. Serve para mostrar a tentativa, nunca como prova de que houve "
                    "carga.",
    "refused_exec": "Programa pedido e nao executado: o processo pediu a execucao e o kernel nao a confirmou (arquivo "
                    "inexistente, sem permissao ou formato invalido). O processo continuou com o programa que tinha. "
                    "A procura de um comando nas pastas do PATH nao entra aqui.",
})


# [F-850] Class of the event behind each list, which says what the agent wrote in it. The lists that
# are not here hold a sentence of the agent; the ones with None, only names that the host chose.
_CLASSE_DA_LISTA = {
    "listening": "L", "accepted": "A", "time_changes": "H", "truncations": "J", "special_files": "V",
    "setid_changes": "F", "ns_children": "C", "mount_ops": "T", "pivot_roots": "T", "kernel_primitives": "I",
    "memfd_names": "G", "deleted_names": None, "renamed_names": None, "modules_loaded": None, "module_args": "M",
    "execveat_calls": PEDIDO_DE_EXECUCAO, "refused_execs": PEDIDO_DE_EXECUCAO,
}


def _nomes_na_tela(valores, lista=""):
    """The first names of a list of the probes; how many more the capture has is said."""
    def no_idioma(valor):
        if lista in _CLASSE_DA_LISTA:
            return alvo_da_sonda(_CLASSE_DA_LISTA[lista], valor)
        return frase_com_dado(valor, lista=False)
    texto = ", ".join(_esc(no_idioma(v)) for v in list(valores)[:MAX_NOMES_NA_TELA])
    resto = len(valores) - MAX_NOMES_NA_TELA
    return texto + (", " + _esc(t("e mais %d na captura") % resto) if resto > 0 else "")


def _render_probe_signals(node):
    """
    Raw data of the 2026-08-17 probes that still has no block of its own in the
    report (F-201). A row only shows for a field that HAS data: silence here
    means "the probe looked and there was nothing", not "it was not collected" (D-020):
    the fields always exist in the Node (see ProcessNode.__init__), only the value
    varies.

    [2026-08-18] Each row carries, next to the raw number, WHAT that number
    means for security/forensics (the same text of risk.SINAIS that already
    explains the badge and the score popup). Before only the number showed ("BPF
    Calls: 3"), and it was reported one had to go look elsewhere for what
    it meant: it is the same hint that motivated D-028 (every indicator
    present, every forwarding stated): a number with no explanation next to it is
    only formally present.
    """
    rows = []
    for campo, rotulo, modo, chave_risco in _PROBE_SIGNAL_ROWS:
        # [D-020, fixed on 2026-08-20] Record: "temos uma regra de nunca
        # esconder um campo sem valor". Before, the row was SKIPPED when the signal
        # had not fired, and silence was treated as an answer. It is not: from the
        # screen there was no way to tell "the probe looked and found nothing" from "this
        # capture did not produce the field", and the second invalidates any conclusion
        # drawn from the absence. Every declared field shows now, in one of the three
        # states of D-020.
        tem_chave = hasattr(node, campo)
        valor = getattr(node, campo, None)
        estado = "disparou"
        if not tem_chave:
            estado = "ausente"
            texto = ("<span style='color:%s' title=\"%s\">%s</span>"
                     % (ESTADO_AUSENTE[1], _rot(ESTADO_AUSENTE[2]),
                        ESTADO_AUSENTE[0]))
        elif not valor:
            estado = "vazio"
            texto = ("<span style='color:%s' title=\"%s\">%s</span>"
                     % (ESTADO_VAZIO[1], _rot(ESTADO_VAZIO[2]),
                        ESTADO_VAZIO[0]))
        elif modo == "list":
            texto = _nomes_na_tela(valor, campo)
        elif modo == "count":
            texto = str(valor)
        else:  # "count_with_args:<campo_da_lista>"
            campo_args = modo.split(":", 1)[1]
            args = getattr(node, campo_args, None)
            texto = str(valor)
            if args:
                texto += " - " + _nomes_na_tela(args, campo_args)
        significado = _EXPLICACAO_RISCO_POR_CHAVE.get(chave_risco, "")
        # [2026-08-18, request] The icon of the SAME badge that showed
        # in the tree goes next to the label here: "which information is related
        # to that probe/detection" is visible at once, without having to memorize
        # which emoji is which field. The uppercase risk.py key matches
        # exactly the badges.TAG_MAP key for the 13 signals of
        # F-201 (cred_change -> CRED_CHANGE, etc.).
        icone = badges_reg.TAG_MAP.get(chave_risco.upper(), ("", "", "", ""))[0]
        rows.append((icone, rotulo, texto, significado, estado, chave_risco))

    # [D-020] Fourth violation found looking at the screen: the
    # probe signals block vanished whole when no probe
    # had fired for that process. That was the case for MOST
    # processes, and whoever read the report did not know whether that process
    # triggered no probe or the probes did not run for it.
    if not rows:
        return _bloco_vazio(
            "Probe Signals",
            "nenhuma sonda eBPF disparou para este processo nesta captura")

    # [UX-007, F-204] The signals that FIRED come at the top, with the full
    # explanation; the others (nothing found and not measured) all stay on the
    # screen (D-020), grouped in a collapsed block with the count in the title.
    # Before, the whole list took three screen heights in a single process.
    disparados = [r for r in rows if r[4] == "disparou"]
    calados = [r for r in rows if r[4] != "disparou"]
    body = "".join(
        f"<tr><td class='ctx-lbl'>{icone} {lbl}:</td><td class='ctx-val'>{val}"
        f"<div class='probe-sig'>{_rot(sig)}</div></td></tr>"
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
        # [F-423] The explanation of each signal shows again also on those that
        # did not fire, on a line below the value, more discreet than that of the
        # fired ones. Since UX-007 it only existed in the hint (title), and whoever
        # opened the block saw the name and "nothing found", without knowing what the
        # probe looks for. The hint stays.
        # [F-426] The text is the same in every process (risk.SINAIS): it goes out once
        # in the report (window.SI_SINAIS) and each row carries only the key. The
        # page fills text and hint when opening the block and before printing.
        # Measured on 2026-11-27: repeated, it was 18% of a 39.7 MB report.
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


def _texto_do_md5(node):
    """[F-583] The MD5, or why it was not calculated, with the size of the file."""
    motivo = getattr(node, "md5_motivo", None) or {}
    tamanho = format_bytes(numero_finito(motivo.get("tamanho")) or 0)
    if motivo.get("motivo") == "arquivo":
        return t("Nao calculado: arquivo de %s, acima do limite de %s por arquivo.") % (
            tamanho, format_bytes(numero_finito(motivo.get("limite")) or 0))
    if motivo.get("motivo") == "captura":
        return t("Nao calculado: arquivo de %s; o limite de leitura desta captura para este usuario ja tinha sido "
                 "usado. Se o programa continuar em execucao, a proxima captura tenta de novo.") % tamanho
    if motivo.get("motivo") == "mudou":
        return t("Nao calculado: o arquivo (%s) mudou durante a leitura.") % tamanho
    if motivo.get("motivo") == "montagem":
        return t("Nao calculado: a montagem remota %s nao respondeu.") % motivo.get("montagem")
    if motivo.get("motivo") == "espera":
        return t("Nao calculado: a espera desta captura por montagens remotas para este usuario ja tinha sido usada "
                 "(montagem %s).") % motivo.get("montagem")
    return node.md5


_NOME_DA_LISTA = {"open_files": "Active Files", "libs": "Loaded Libraries", "connections": "Active Connections",
                  "network_drops_details": "Blocked Packets", "module_args": "Module Load Parameters", "modules_loaded": "Kernel Modules Loaded",
                  "refused_calls": "Calls Refused by the Kernel (attempt)",
                  "refused_execs": "Programs Asked For and Not Executed (attempt)",
                  "memfd_names": "Memfd Created", "deleted_names": "Files Deleted",
                  "renamed_names": "Files Renamed"}


def _cortes_do_processo(node):
    """[F-587] Rows saying what of this process the capture did not keep, and why."""
    linhas = []
    corte = getattr(node, "cmd_cut", None) or {}
    if corte and not corte.get("tamanho"):          # [F-895]
        linhas.append(t("linha de comando: %s caracteres; o resto nao foi lido, acima do limite por usuario") % len(node.cmd))
    elif corte:
        linhas.append(t("linha de comando: %s de %s caracteres; SHA-256 do texto inteiro: %s") % (
            len(node.cmd), corte.get("tamanho"), corte.get("sha256")))
    if getattr(node, "args_unread", False):         # [F-889]
        linhas.append(t("argumentos: [?] esta no lugar do que nao pode ser lido da memoria do processo"))
    nomes = dict((campo, rotulo) for campo, rotulo, _m, _c in _PROBE_SIGNAL_ROWS)
    nomes.update(_NOME_DA_LISTA)
    cortes = getattr(node, "cut_counts", None) or {}
    for campo in sorted(cortes):
        linhas.append(t("%s: %s registros nao guardados, acima do limite") % (
            t(nomes.get(campo, campo)), cortes[campo]))
    if not linhas:
        return ""
    return ("<tr><td class='ctx-lbl'>%s:</td><td class='ctx-val' style='color:var(--yel)'>%s</td></tr>"
            % (_esc(t("Cortado na captura")), "<br>".join(_esc(x) for x in linhas)))


def _get_details_html(node, mounts, tree=None):
    """Builds the hidden detail row content."""
    html = "<div class='det-grid'><div><table class='ctx-tbl'>"
    html += f"<tr><td class='ctx-lbl'>Full Command:</td><td class='ctx-val'>{_esc(node.cmd)}</td></tr>"
    html += f"<tr><td class='ctx-lbl'>MD5:</td><td class='ctx-val'>{_esc(_texto_do_md5(node))}</td></tr>"
    html += _cortes_do_processo(node)
    # [REV-002] Fields the server rejected because the capture carried another type.
    invalidos = getattr(node, "invalid_fields", None)
    if invalidos:
        html += ("<tr><td class='ctx-lbl'>Invalid in capture:</td>"
                 f"<td class='ctx-val' style='color:var(--red)'>{_esc(', '.join(invalidos))}"
                 "</td></tr>")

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

    # [F-256] By the same rule as the badge (argv[0]), like SSH.
    is_sudo = "Yes" if "SUDO" in (getattr(node, "context_tags", None) or []) else "No"
    # [F-206] The detail reads the SAME decision as the badge, instead of repeating the rule.
    is_ssh = "Yes" if "SSH" in (getattr(node, "context_tags", None) or []) else "No"
    html += f"<tr><td class='ctx-lbl'>Sudo/SSH:</td><td class='ctx-val'>Sudo:{is_sudo} / SSH:{is_ssh}</td></tr>"

    # [F-201] sched_process_exit does not become an anomaly badge (every process
    # ends), but the data is collected and per D-020 cannot stay invisible.
    exit_style = "color:var(--red); font-weight:bold" if getattr(node, "exited", False) and node.exit_code != 0 else ""
    exit_val = (f"Exited (code {node.exit_code})" if getattr(node, "exited", False)
                else "Running")
    html += f"<tr><td class='ctx-lbl'>Exit Status:</td><td class='ctx-val' style='{exit_style}'>{_rot(exit_val)}</td></tr>"

    role_val = "Standard Process"
    role_style = ""
    if node.is_inspector:
        role_val = "Security Inspector (EDR/AV)"
        role_style = "color:var(--acc-txt); font-weight:bold"

    role_tooltip = "Standard: Normal application.\nInspector: Security tool monitoring other processes via Fanotify."
    html += f"<tr><td class='ctx-lbl' style='{role_style}' title='{role_tooltip}'>Process Role <span style='cursor:help;font-size:10px;border:1px solid #555;border-radius:50%;width:12px;height:12px;display:inline-flex;align-items:center;justify-content:center'>?</span>:</td><td class='ctx-val' style='{role_style}'>{role_val}</td></tr>"

    c_id = _esc_ou(node.container_id, 'Host')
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
    # [F-243] The scope of each number stays WRITTEN.
    #
    # This panel always showed the OWN counter of the process, and the tree
    # badge always showed the SUBTREE. Both were right, and read as a
    # contradiction: a parent with badge 7 and detail 0 looks like a counting defect
    # when it is only the parent having no own drop, with the 7 coming from the children.
    #
    # Now both readings show side by side, labeled, and the count adds up
    # without anyone needing to deduce which number answers which question (D-020:
    # the field shows even when the value is zero, because zero here is an answer).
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

    # Active Connections Label
    abertas = getattr(node, "established", None) or []
    html += "<div style='font-size:10px; font-weight:bold; color:#a0a0a0; margin-bottom:2px; text-transform:uppercase'>Active Connections:</div>"
    if node.connections:
        for c in node.connections:
            html += f"<div class='mono' style='color:#bbb; font-size:11px'>{_esc(c)}</div>"
    elif not abertas:
        html += "<div class='d-na' style='margin-left:10px'>No active connections</div>"
    if abertas:
        total = getattr(node, "established_total", 0) or 0
        html += ("<div style='font-size:10px; font-weight:bold; color:#a0a0a0; margin:4px 0 2px 0; "
                 "text-transform:uppercase'>%s%s</div>" % (
                     _esc(t("Abertas antes da captura")),
                     " (%s)" % _esc(t("%d de %d") % (len(abertas), total)) if total > len(abertas) else ""))
        for c in abertas:
            html += f"<div class='mono' style='color:#bbb; font-size:11px'>{_esc(c)}</div>"

    # Blocked Packets (Limited to 50 items)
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

    # Binary provenance and ancestor chain: the "where it came from" and the
    # "how it got here", which the process row alone does not tell.
    html += _render_exe_provenance(node)
    html += _render_ancestry(node, tree)
    html += _render_probe_signals(node)

    # [D-020] The block ALWAYS shows. It was inside `if reasons:`, so
    # it vanished from the screen when the process was clean, and the analyst did not
    # know whether there was no security reason or the analysis had not run
    # for that process. Absence of a finding is an answer, and an answer is
    # written down.
    reasons = _get_anomaly_reasons(node)
    if reasons:
        html += "<div class='det-blk'><span class='det-title' style='color:var(--red)'>Security Forensics</span>"
        for r in reasons:
            icone = _icone_do_motivo(r)
            prefixo = f"{icone} " if icone else ""
            html += f"<div style='color:#ff6b6b; margin-left:10px; font-weight:bold;'>&bull; {prefixo}<span>{_rot(r)}</span></div>"
            # [F-425] What the reason means, below it, in the same form
            # as the explanation of the probe signals.
            explicacao = _explicacao_do_motivo(r)
            if explicacao:
                html += (f"<div class='probe-sig' style='margin-left:22px'>"
                         f"{_rot(explicacao)}</div>")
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
        # [UX-016] Out of the pattern first: suspicious ones, then those not
        # in the system directories; the system ones stay collapsed.
        ordem = sorted(node.libs, key=lambda l: (not is_suspicious_lib(l), l))
        for lib in ordem:
            dstr = build_disk_string(lib, mounts, is_cont)
            # Escapes the path BEFORE wrapping it in the highlight markup.
            safe_lib = _esc(lib)
            if is_suspicious_lib(lib):
                icone_unsafe = badges_reg.TAG_MAP["UNSAFE"][0]
                safe_lib = (f"<span style='color:var(--red);font-weight:bold'>{_esc(lib)} "
                            f"<span class='tag t-unsafe'>{icone_unsafe} UNSAFE</span></span>")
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
            if str(f).startswith(_PREFIXOS_SEM_NOME) or f == CAMINHO_ILEGIVEL:
                ls_sem_nome.append("<div style='font-family:monospace; "
                                   "font-size:11px'>%s</div>" % _esc(alvo_da_sonda("O", f)))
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
# D-020: EVERY FIELD ALWAYS VISIBLE, IN ONE OF THREE STATES
#
# An omitted field makes the reader deduce, and the two possible deductions lead to
# opposite places: "the host did not have it" versus "the tool did not look". The second
# invalidates any conclusion drawn from the absence, and the report did not say which of the
# two was the case.
#
# The criterion to separate the two: the KEY present in the collected data means
# the collection looked; the empty value means there was nothing. A missing key
# means that capture did not produce the field, which happens with a report from an
# agent older than the field version.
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
    A row of the identification block, always present, declaring its state.

    PARAMETER dados: collection dict.
    PARAMETER chave: field name inside it.
    PARAMETER formata: optional function to present the value.
    PARAMETER nota: field explanation, shown in the label tooltip.
    """
    dica_rotulo = (" title='%s'" % _rot(nota)) if nota else ""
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
                % (dica_rotulo, _rot(rotulo), estilo, texto))

    return ("<div class='kv'><span class='kv-k'%s>%s</span>"
            "<span class='kv-v' title='%s' style='color:%s;font-style:italic;"
            "font-size:11px'>%s</span></div>"
            % (dica_rotulo, _rot(rotulo), _rot(dica), cor, texto))


def render_os_block(os_data, hw_data, agent_uuid=None):
    """
    SYSTEM block of the report.

    The agent UUID identifies the ORIGIN of the capture in a stable way: hostname
    and address change, and in a report it is the identifier that ties the evidence to the
    host that produced it, together with the custody chain.

    No row of this block disappears (D-020). The FQDN and the alternative names
    vanished when the host did not have them, and comparing two reports side by side gave the
    impression that the collection had regressed in one of them.
    """
    os_data = os_data or {}
    hw_data = hw_data or {}

    html = "<div class='kv-list'>"
    html += _campo("Hostname", os_data, "hostname",
                   nota="Nome curto que o proprio host responde.")

    # A host usually has more than one name (FQDN, /etc/hosts aliases, reverse
    # DNS per interface). In an examination this matters: the same host shows
    # with different names in the logs of different systems, and correlating
    # those records requires knowing all of them.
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

    html = f"{phy_alert}<div class='net-box'><div class='kv-list'>"

    # D-020 applied to topology: a host with fewer interfaces than another does not
    # mean incomplete collection. Comparing two reports, the interface difference
    # was read as "we lost the network topology", when one host
    # had podman and the other did not. The screen now declares what it observed.
    interfaces = net_data.get('interfaces')
    if interfaces is None:
        html += ("<div class='kv'><span class='kv-k'>Interfaces</span>"
                 "<span class='kv-v' title='%s' style='color:%s;"
                 "font-style:italic;font-size:11px'>%s</span></div>"
                 % (_rot(ESTADO_AUSENTE[2]), ESTADO_AUSENTE[1],
                    ESTADO_AUSENTE[0]))
    elif not interfaces:
        html += ("<div class='kv'><span class='kv-k'>Interfaces</span>"
                 "<span class='kv-v' title='A enumeracao rodou e nao "
                 "encontrou interface alguma alem da de loopback.' "
                 "style='color:#949494;font-style:italic;font-size:11px'>"
                 "nenhuma alem de loopback</span></div>")
    else:
        for iface in interfaces:
            # [F-504] Every address on the screen, one per line. Until 2026-12-23 the
            # others were a "+N" with the text only in the tooltip. An old capture does
            # not carry "addresses" and shows the one it has.
            enderecos = [iface.get('ip')] if iface.get('ip') else []
            enderecos += [e for e in (iface.get('addresses') or []) if e not in enderecos]
            html += ("<div class='kv'><span class='kv-k'>%s</span>"
                     "<span class='kv-v'>%s</span></div>"
                     % (_esc(iface.get('name')),
                        "<br>".join(_esc(e) for e in enderecos) or
                        "<span style='color:#949494;font-style:italic'>sem "
                        "endereco</span>"))

    gw = net_data.get('gateway') or ""
    dns = ", ".join(net_data.get('dns') or [])
    vazio = ("<span style='color:#949494;font-style:italic' title='%s'>%s</span>"
             % (_rot(ESTADO_VAZIO[2]), ESTADO_VAZIO[0]))
    html += ("<div class='net-gw-dns'><div><b>GW:</b> %s</div>"
             "<div><b>DNS:</b> %s</div></div>"
             % (_esc(gw) if gw else vazio, _esc(dns) if dns else vazio))
    html += render_rotas_arp(net_data)
    html += "</div></div>"
    return html


def _contagem_ou_estado(lista, total=None):
    """
    Number of items, or the D-020 state when the source was not read.

    PARAMETER total: how many there were on the host, when the list was cut.
    """
    if lista is None:
        return ("<span style='color:%s;font-style:italic' title='%s'>%s</span>"
                % (ESTADO_AUSENTE[1], _rot(ESTADO_AUSENTE[2]),
                   ESTADO_AUSENTE[0]))
    return _esc(t("%d de %d") % (len(lista), total)) if isinstance(total, int) else "%d" % len(lista)


def _prefixo_da_mascara(mascara):
    """255.255.255.0 -> /24; empty when the mask was not captured."""
    try:
        return "/%d" % sum(bin(int(parte)).count("1") for parte in mascara.split("."))
    except (AttributeError, ValueError):
        return ""


def _linhas_de_rotas(rotas):
    """One line per route: destination, next hop (or direct) and interface."""
    linhas = []
    for r in rotas or []:
        if not r.get("destination"):
            continue
        salto = r.get("gateway") or r.get("next_hop")
        caminho = "via %s" % salto if salto and salto not in ("0.0.0.0", "::") else t("direta")
        if r["destination"] == "::/0" and r.get("iface") == "lo":
            # The null entry of the kernel: it is there when there is NO default route.
            caminho = t("sem rota (entrada nula do kernel)")
        metrica = " %s %s" % (t("metrica"), r["metric"]) if r.get("metric") else ""
        linhas.append("%s%s %s dev %s%s" % (r["destination"], _prefixo_da_mascara(r.get("mask")), caminho,
                                            r.get("iface") or "?", metrica))
    return linhas


def _linhas_de_vizinhos(vizinhos):
    """One line per ARP neighbor: address, MAC and interface."""
    return ["%s %s dev %s%s" % (v["ip"], v.get("mac") or "?", v.get("iface") or "?",
                                "" if v.get("complete", True) else " (%s)" % t("sem resposta"))
            for v in vizinhos or [] if v.get("ip")]


def _bloco_de_linhas(linhas):
    return ("<div class='net-linhas'>%s</div>" % "".join("<div>%s</div>" % _esc(x) for x in linhas)
            if linhas else "")


def render_rotas_arp(net_data):
    """
    Routes, ARP neighbors and promiscuous mode (RFC 3227, AUD-037), each one listed
    [F-504] and not only counted.

    A capture older than this collection does not carry the keys and does not get the row: the
    absence there is of version, not of data.
    """
    if not any(k in net_data for k in ("routes", "routes6", "arp",
                                       "promiscuous")):
        return ""
    titulo = ("Rotas e vizinhos lidos de /proc/net/route, /proc/net/ipv6_route "
              "e /proc/net/arp no instante da captura.")
    totais = net_data.get("network_totals")
    totais = totais if isinstance(totais, dict) else {}
    html = ("<div class='net-gw-dns' title='%s'><div><b>Rotas:</b> %s IPv4, "
            "%s IPv6</div>%s<div><b>ARP:</b> %s vizinho(s)</div>%s</div>"
            % (_rot(titulo), _contagem_ou_estado(net_data.get("routes"), totais.get("routes")),
               _contagem_ou_estado(net_data.get("routes6"), totais.get("routes6")),
               _bloco_de_linhas(_linhas_de_rotas(net_data.get("routes"))
                                + _linhas_de_rotas(net_data.get("routes6"))),
               _contagem_ou_estado(net_data.get("arp"), totais.get("arp")),
               _bloco_de_linhas(_linhas_de_vizinhos(net_data.get("arp")))))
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


def _tempo_do_disco(nome, tempos):
    """[C-212] Average response time of the disk in the window, or "" when it was not used."""
    for m in tempos or []:
        if isinstance(m, dict) and nome in (m.get("disco"), m.get("nome")):
            partes = [t(rotulo) % (m[ms], m.get(n) or 0) for rotulo, ms, n in (
                ("leitura %s ms (%s)", "ms_leitura", "leituras"),
                ("gravacao %s ms (%s)", "ms_gravacao", "gravacoes")) if m.get(ms) is not None]
            return "<span class='disk-meta' title='%s'>%s</span>" % (
                _esc(t("Tempo medio de resposta durante a captura e numero de operacoes")),
                _esc(", ".join(partes)))
    return ""


def render_disk_block(storage_data, tempos=None):
    html = ""
    roots = storage_data.get('roots', [])

    def render_disk_recursive(children, level=0):
        block = ""
        for child in children:
            padding = level * 15
            name_bruto = str(child.get('name', 'disk'))
            safe_name = re.sub(r'[^a-zA-Z0-9_-]', '_', name_bruto)
            # [SEC-002] lsblk fields of the analyzed host: escaped in the text, and
            # the onclick receives the already sanitized name (toggleDisk sanitizes again and
            # reaches the same id), without the raw name inside JavaScript.
            name = _esc(name_bruto)

            if level == 0:
                size = _esc(child.get('size', ''))
                model = _esc(child.get('model', 'HARDDISK'))
                hctl = f"<span class='hctl-tag'>HCTL: {_esc(child.get('hctl'))}</span>" if child.get('hctl') else ""
                block += f"<div class='disk-root'><div class='disk-header'><span id='db-{safe_name}' class='disk-icon' onclick='toggleDisk(\"{safe_name}\")'>+</span><span>{name} ({size})</span><span style='font-weight:normal;color:#aaa'>{model}</span>{hctl}{_tempo_do_disco(name_bruto, tempos)}</div>"
                block += f"<div id='dd-{safe_name}' class='disk-details'>"
                if child.get('children'): block += render_disk_recursive(child['children'], level + 1)
                block += "</div></div>"
            else:
                fstype = _esc(child.get('fstype', 'part'))
                size = _esc(child.get('size', ''))
                mount = f"MNT:{_esc(child.get('mountpoint'))}" if child.get('mountpoint') else ""
                uuid = f"UUID:{_esc(child.get('uuid'))}" if child.get('uuid') else ""
                prefix = "&lfloor; " if level > 1 else ""
                block += f"<div class='disk-part' style='padding-left:{padding}px'>{prefix}<b>{name}</b> ({fstype}) <span class='disk-meta'>{mount} Size:{size} {uuid}</span>{_tempo_do_disco(name_bruto, tempos)}</div>"
                if child.get('children'): block += render_disk_recursive(child['children'], level + 1)
        return block
    html = render_disk_recursive(roots)
    return html


# ------------------------------------------------------------------------------
# PROCESS ROW RENDERER
# ------------------------------------------------------------------------------
# [F-236] Detail text omitted in the reduced view.
DETALHE_OMITIDO = (
    "<div class='d-na' style='padding:6px 10px'>Detalhe deste processo omitido "
    "nesta visualizacao, que mostra so o detalhe dos processos com sinal. Use "
    "'Detalhe de todos os processos' na barra do relatorio. O arquivo baixado "
    "traz sempre o detalhe completo.</div>")


def detalhe_sob_demanda(pid):
    """
    [F-064] On the reduced screen, the detail of a process without a signal comes from the
    server when the row is opened (window.SI_DETALHE_URL, set by the route
    /agent/). Without the URL, the omission notice stays. The downloaded file is always
    complete and never goes through here.
    """
    return ("<div class='det-sob-demanda' data-pid='%d'>%s</div>"
            % (int(pid), DETALHE_OMITIDO))


def detalhe_de_um_processo(inventory, process_tree, pid):
    """HTML of the detail of ONE process, the same as in the full tree, or None."""
    node = (getattr(process_tree, "nodes", {}) or {}).get(int(pid))
    if node is None:
        return None
    mounts = ((inventory or {}).get("storage") or {}).get("mounts", {})
    # [AUD-215] The /detalhe route delivers this piece alone: it goes through the catalogue here.
    from src.core.i18n import traduzir_html
    return traduzir_html(_get_details_html(node, mounts, process_tree))


def _tem_sinal(node):
    """A process with some badge or signal: its detail is always rendered."""
    # [AUD-070] tree_max_score: the parent that shows the child alert also
    # has its detail rendered.
    return bool(getattr(node, "anomaly_score", 0)
                or getattr(node, "tree_max_score", 0)
                or getattr(node, "is_new", False)
                or getattr(node, "context_tags", None)
                or getattr(node, "tree_tcp_drops", 0)
                or getattr(node, "tree_tcp_retrans", 0))


_DICA_LONGA = re.compile(r""" title=(['"])([^'"<>]{60,})\1""")


def _dicas_uma_vez(html, dicas):
    """
    [F-426] Long hints of the process detail: each different text goes once to
    dicas and the element carries only its position (data-dica). Measured on
    2026-12-22: one sentence repeated 3,850 times in a report of 175 processes.
    """
    return _DICA_LONGA.sub(
        lambda m: " data-dica='%d'" % dicas.setdefault(m.group(2), len(dicas)), html)


def render_process_rows(tree, mounts, so_com_sinal=False, dicas=None):
    """
    Tree rows. With so_com_sinal, the detail of the processes WITHOUT a signal comes out
    as a notice (F-236): the report goes past 10 MB, and most of it is detail of
    routine processes. Affects only the screen; the download is always complete.
    """
    linhas = []
    all_pids = set(tree.nodes.keys())

    roots = [n for pid, n in tree.nodes.items() if n.ppid not in all_pids]
    roots.sort(key=lambda x: x.pid)

    if not tree.nodes:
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

    # Children of each process, found once: looking for them in the whole tree for each
    # row takes the square of the number of processes.
    filhos = {}
    for n in tree.nodes.values():
        filhos.setdefault(int(n.ppid), []).append(n)
    adotados = set(id(n) for n in orphans)

    def linha(node, level, is_adopted=False):
        """Writes the rows of one process; returns its children, in order."""
        # [REV-001] PID and PPID go into attributes and onclick handlers without
        # escaping: they must be integers here, whatever the capture carried.
        node.pid = int(node.pid)
        node.ppid = int(node.ppid)
        children = list(filhos.get(node.pid, ()))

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

        # data-ppid lets the pivot (Findings tab) climb the chain and reveal
        # all ancestors up to the target process.
        data_attrs = f'data-pid="{node.pid}" data-ppid="{node.ppid}" data-prio="{-nice_val}" data-cpu="{node.cpu_usage_pct}" data-mem="{node.rss}" data-io="{total_io}" data-net="{own_net_total}"'

        linhas.append(f"""<tr class="{row_cls}" {data_attrs} onclick="toggleDet({node.pid})">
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
        </tr>""")

        if so_com_sinal and not _tem_sinal(node):
            det_content = detalhe_sob_demanda(node.pid)
        else:
            det_content = _get_details_html(node, mounts, tree)
            if dicas is not None:
                det_content = _dicas_uma_vez(det_content, dicas)
        # [UX-016] Close the detail without scrolling back to the process row.
        fechar = (f"<span class='btn-fechar-det' role='button' tabindex='0' "
                  f"onclick='toggleDet({node.pid})' "
                  f"title='{t('Fechar o detalhe do PID %d') % node.pid}'>{t('Fechar detalhe')} &#10005;</span>")
        linhas.append(f"""<tr id="d-{node.pid}" class="det-row"><td colspan="12" class="det-cell">{fechar}{det_content}</td></tr>""")
        return children

    # A list instead of recursion: programs that each start the next one make a chain
    # longer than the recursion limit of Python, and the whole report was lost.
    vistos = set()
    a_escrever = [(root, 0, False) for root in reversed(render_roots)]
    # [F-744] Processes whose parents form a circle are under no root: they go last, as roots.
    em_circulo = iter(sorted(tree.nodes.values(), key=lambda x: x.pid))
    while True:
        while a_escrever:
            node, level, is_adopted = a_escrever.pop()
            if id(node) in vistos:
                continue
            vistos.add(id(node))
            a_escrever.extend((child, level + 1, node.pid == 1 and id(child) in adotados)
                              for child in reversed(linha(node, level, is_adopted)))
        fora = next((n for n in em_circulo if id(n) not in vistos), None)
        if fora is None:
            break
        a_escrever.append((fora, 0, False))

    return "".join(linhas)


# ------------------------------------------------------------------------------
# ENTRY POINTS
# ------------------------------------------------------------------------------
# What each capability of process_security.CAPS_ALTAS allows, from capabilities(7).
_SIGNIFICADO_DAS_CAPS = {
    "CAP_DAC_OVERRIDE": "ignora as permissoes de leitura, gravacao e execucao dos arquivos",
    "CAP_DAC_READ_SEARCH": "le qualquer arquivo e percorre qualquer pasta, sem olhar as permissoes",
    "CAP_SETUID": "troca de usuario, inclusive para root",
    "CAP_NET_ADMIN": "altera interfaces de rede, rotas e firewall",
    "CAP_NET_RAW": "abre sockets brutos: le e forja pacotes de rede",
    "CAP_SYS_MODULE": "carrega e remove modulos do kernel",
    "CAP_SYS_PTRACE": "le e altera a memoria de outros processos",
    "CAP_SYS_ADMIN": "administracao ampla do sistema (montagens, namespaces e outras); quase equivale a root",
    "CAP_BPF": "carrega programas eBPF no kernel",
}
_SIGNIFICADO_DO_NNP = {
    0: "desligado: um programa executado por este processo pode ganhar privilegio, por setuid por exemplo",
    1: "ligado: nenhum programa executado por este processo ganha privilegio",
}
_SIGNIFICADO_DO_SECCOMP = {
    0: "sem filtro de chamadas de sistema",
    1: "modo estrito: so read, write, exit e sigreturn",
    2: "com filtro de chamadas de sistema",
}


def _significado_do_capeff(cap_eff):
    """What the mask of effective capabilities says as a whole, or None when it was not read."""
    try:
        bits = int(cap_eff, 16)
    except (TypeError, ValueError):
        return None
    if not bits:
        return "mascara das capabilities efetivas: nenhuma ativa"
    # Every bit up to the last one of the kernel (37 or more, from 3.16 on): root without restriction.
    if bits >= (1 << 38) - 1 and not bits & (bits + 1):
        return "mascara das capabilities efetivas: todas ativas, o normal de um processo de root sem restricao"
    return "mascara das capabilities efetivas: parte delas ativa"


def _significado_do_privilegio(seg):
    """One line for each item shown in the row, with what it means, inside the block itself."""
    itens = [(cap, _SIGNIFICADO_DAS_CAPS.get(cap)) for cap in seg.get("caps_altas") or []]
    itens += [("CapEff", _significado_do_capeff(seg.get("cap_eff"))),
              ("NoNewPrivs %s" % seg.get("no_new_privs"), _SIGNIFICADO_DO_NNP.get(seg.get("no_new_privs"))),
              ("Seccomp %s" % seg.get("seccomp"), _SIGNIFICADO_DO_SECCOMP.get(seg.get("seccomp")))]
    return "<div class='cap-sig' style='font-size:11px;color:#a0a0a0'>%s</div>" % "".join(
        "<div><b>%s</b>: <span>%s</span></div>" % (_rot(nome), _esc(t(texto))) for nome, texto in itens if texto)


def render_privilegio_e_ambiente(node):
    """
    Rows of effective privilege and risky environment in the process detail.

    A process from a capture older than this collection does not have the fields and does not get
    the rows; a field read and empty is said as such (D-020).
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
        valor += _significado_do_privilegio(seg)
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
        # [UX-035] Which namespaces were compared and, for PID 1, the ids.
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
    "?" help bubble in the SAME pattern as the "?" of the score table (legend-icon +
    tooltip on hover). It exists so every screen gets the same reading
    aid, instead of the analyst having to deduce what each column means.
    """
    # The CLICKABLE pattern of the other legends (toggleLegend, background and close
    # button). This "?" stayed in the old hover pattern when the CSS started
    # opening only on click, and the Findings and ATT&CK buttons stopped opening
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


# Short explanation of each evidence key, so the analyst knows "what this
# information is for" (question). An unknown key gets no
# tooltip, and that is honest: we do not invent meaning.
_EVIDENCE_HELP = {
    "reference": "O alvo efetivo que o mecanismo dispara: o que de fato roda.",
    "content": "A linha literal encontrada no arquivo: a prova crua.",
    "content_total": "Tamanho do texto analisado, em caracteres; o trecho mostrado e o comeco dele.",
    "matched_line": "A linha do achado, com o numero dela, quando ela vem depois do trecho mostrado.",
    "rule_count": "Quantas regras do arquivo tem esse efeito; a lista mostra as primeiras.",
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

# Confidence: color and explanation of the level (contract, D-022). The badge modulates how to read
# the severity: a critical heuristic asks for confirmation before a conclusion.
_CONFIDENCE_STYLE = {
    CONF_CONFIRMED: ("#6bcB77", "fato verificado: o objeto foi lido ou existe"),
    CONF_PROBABLE: ("#ffd166", "forte indicio, coerente, mas nao confirmado"),
    CONF_HEURISTIC: ("#7fb3d5", "regra local; admite falso positivo conhecido"),
}


def _confidence_badge(confidence):
    """
    Confidence badge of the finding. When the collector did not declare it, a gray
    label says so (D-020, F-431): it is no certainty badge at all.
    """
    if confidence not in _CONFIDENCE_STYLE:
        return ("<span class='conf-na' title='O coletor nao declarou a confianca "
                "deste achado'>confianca nao informada</span>")
    cor, tip = _CONFIDENCE_STYLE[confidence]
    return ("<span class='fnd-conf' style='border-color:%s;color:%s' "
            "title='%s'>%s</span>"
            % (cor, cor, _esc(t("Confianca (%s): %s") % (t(confidence_label(confidence)), t(tip))),
               _rot(confidence_label(confidence))))


def _custody_line(custody):
    """
    Custody row: what was actually preserved of the artifact, and what was NOT.

    [C-043/D-032] It started declaring the limits, and not only the level. Three things
    had to show, because each one changes the reading of the evidence:

    - the SCOPE of the hash. A sha256 computed only over the excerpt identifies the
      excerpt, not the object. Showing it the same way as the hash of the whole
      object would make the reader conclude the sample is identified when
      it is not;
    - the TRUNCATION of the excerpt, for the same reason: an excerpt silently cut is
      read as the whole artifact (D-020);
    - the REASON there is no acquisition. "Acquisition off on this agent" is
      an answer; the absence changes meaning when one knows that.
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
                      % _rot(str(dados["copy_error"])))

    if dados.get("acquired") is False and dados.get("reason"):
        partes.append("<span style='color:#999'>nao adquirido: %s</span>"
                      % _rot(str(dados["reason"])))

    aviso = ("" if nivel != CUSTODY_NONE or partes else
             ": nada do artefato foi retido para pericia")
    detalhe = ("<div class='fnd-cust-det'>" + " &middot; ".join(partes) + "</div>"
               if partes else "")

    return ("<div class='fnd-custody' title='Custodia: o que foi preservado do "
            "artefato para a pericia. A aquisicao e DIRIGIDA (D-032): hash, "
            "metadado e um recorte pequeno, o suficiente para identificar e "
            "direcionar. A massa que PROVA e trabalho de analise aprofundada, "
            "fora do host.'>"
            "<b>Custodia:</b> %s%s</div>"
            % (_rot(custody_label(custody) + aviso), detalhe))


def _referral_block(referral):
    """
    Forwarding for analysis (C-044; up to 1.4.0 it said "the bench"),
    VISIBLE in the finding detail.

    It does not go in title/tooltip on purpose. D-028 asks for every forwarding
    STATED, and a text that only shows with the mouse over it is not stated: in a list
    of dozens of findings nobody hovers over each one to find out whether
    there was a direction there.

    Absence is an answer too: when the finding concludes within reach of the
    hosts, the block simply does not show, and that means "it needs no
    deeper analysis", not "they forgot to fill it in" (D-020).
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
        % (_rot(referral.get("analysis", "")),
           _rot(referral.get("reason", "")),
           _esc(frase_com_dado(referral.get("object", "")))))


def _texto_evidencia(valor):
    """
    [F-267] Readable evidence value: text as it is, a list with one item per
    line, a dictionary as "key: value". Until 2026-10-10 everything that was not
    text came out as Python repr() ("[{'bit': 12, 'flag': 'O', ...}]"),
    seen on 2026-10-10 in the kernel tainted finding.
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
    """Evidence key with an explanatory tooltip when known."""
    ajuda = _EVIDENCE_HELP.get(key)
    if ajuda:
        return ("<span class='fnd-ev-k' style='cursor:help' title='%s'>%s</span>"
                % (_rot(ajuda), _rot(key)))
    return "<span class='fnd-ev-k'>%s</span>" % _rot(key)


# [F-242] Target of a finding that points to a process: "pid:1234". It mirrors
# _ALVO_PID of src/collectors/manager.py on purpose: there it serves the
# correlation, here it serves drawing the report, and the report needs to draw the
# shortcut even when the correlation did not run.
_ALVO_PID_RELATORIO = re.compile(r'^pid:(\d+)\Z')


def _pid_nomeado_pelo_achado(finding):
    """
    The PID the finding itself names, when it names one.

    Two sources, in the same order used by the correlation: the `target` field in the
    "pid:NNNN" format, which is how runtime collectors identify the
    object, and `evidence["pid"]`.

    Returns None when the finding is simply not about a process. A
    kernel, file or hosts finding has no PID, and that is not an absence
    of data: it is the right answer for that finding.

    PARAMETER finding: dict from Finding.to_dict.
    """
    alvo = str(finding.get("target") or "")
    encontrado = _ALVO_PID_RELATORIO.match(alvo)
    if encontrado:
        return int(encontrado.group(1))
    pid = (finding.get("evidence") or {}).get("pid")
    try:
        return int(pid) if pid is not None else None
    except (TypeError, ValueError):
        return None


def _pids_do_achado(finding):
    """
    PIDs that lead from the finding to the tree: related_pids of the correlation or, lacking
    them, the PID the finding itself names. An empty list when the finding is not
    about a process (the right answer, and not missing data).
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
    [UX-014] A list of dictionaries (paths, modules, regions) becomes a
    mini table with one column per key, instead of "key: value" joined
    on a single line. Returns None when the value does not have that form; the caller
    falls back to the F-267 text.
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
    cab = "".join("<th>%s</th>" % _rot(c) for c in colunas)
    linhas = []
    for item in valor[:200]:
        cels = "".join("<td>%s</td>" % (_rot if c == "meaning" else _esc)(_texto_evidencia(item.get(c, "")))
                       for c in colunas)
        linhas.append("<tr>%s</tr>" % cels)
    resto = ""
    if len(valor) > 200:
        resto = ("<div class='fnd-ev-resto'>+%d linhas nao exibidas (a "
                 "captura guarda todas)</div>" % (len(valor) - 200))
    return ("<table class='fnd-ev-tab'><thead><tr>%s</tr></thead>"
            "<tbody>%s</tbody></table>%s" % (cab, "".join(linhas), resto))


# [F-200] First action with a forensic implication (D-031): what the action the
# operator tends to take DESTROYS. A report rule, applied on the server over the
# finding target, without growing the agent payload.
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
    """F-200 text for the finding, or "" when there is no action to weigh."""
    if (finding.get("severity") or SEV_INFO) == SEV_INFO:
        return ""
    alvo = str(finding.get("target") or "")
    categoria = str(finding.get("category") or "")
    if categoria == "performance":
        # A slow disk or a held process is not evidence to preserve.
        return ""
    if _ALVO_PID_RELATORIO.match(alvo) or categoria in ("memory", "hidden", "process"):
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


AVISO_DE_AQUISICAO = (
    "Antes de isolar o host, encerrar esses processos ou reiniciar, faca a aquisicao da memoria deles: o que esta "
    "so em memoria se perde com o processo. Em programas com compilacao em tempo de execucao (navegadores, Java, "
    "Node.js) a regiao gravavel e executavel pode ser normal; confira o processo de cada item.")


def render_apontamento_aquisicao(findings):
    """
    [C-046] When the indicators justify it, the report DECLARES that the host calls for
    memory acquisition, with the process and the region that motivate it. Indicators:
    a memory finding (writable and executable, binary replaced while running,
    library from an untrusted location) above Low, and a hidden process.
    Without an indicator, nothing is stated.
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
        for r in ev.get("regions") or []:
            if isinstance(r, dict) and r.get("start"):
                regioes.append("%s-%s" % (r.get("start"), r.get("end", "?")))
        motivos.append((pids, f.get("title", ""), regioes))
    if not motivos:
        return ""
    itens = []
    todos_pids = set()
    for pids, titulo, regioes in motivos:
        todos_pids.update(pids)
        alvo = ("PID " + ", ".join(str(p) for p in pids)) if pids else t("processo sem PID no achado")
        reg = (" | %s: %s" % (t("regiao"), primeiros(regioes, 3))) if regioes else ""
        itens.append("<li><b>%s</b>: %s%s</li>" % (_esc(alvo), _esc(traduzir_frase(titulo)), _esc(reg)))
    # [UX-037] Collapsible block: with more than 3 reasons it is born collapsed, so as
    # not to push the findings off the screen. The summary says what to do and
    # why, without depending on opening the list.
    n_proc = len(todos_pids)
    quantos = (t("%d processo" if n_proc == 1 else "%d processos") % n_proc) if n_proc else t("achados")
    return ("<details class='aquisicao-aviso'%s><summary><b>%s</b>: %s (%s)</summary>"
            "<p style='margin:6px 0'>%s</p><ul>%s</ul></details>"
            % ("" if len(itens) > 3 else " open", _esc(t("Copiar a memoria antes de conter")),
               _esc(t("%s com sinal de codigo em memoria (regiao gravavel e executavel, binario trocado em "
                      "execucao, biblioteca fora de local confiavel ou processo oculto)") % quantos),
               _esc(t("%d motivo" if len(itens) == 1 else "%d motivos") % len(itens)),
               _esc(t(AVISO_DE_AQUISICAO)), "".join(itens)))


def render_findings_panel(findings, desfecho=None):
    """
    Builds the Findings tab: summary by severity and the ranked list of findings.

    Receives the already serialized list (dicts from Finding.to_dict), which is the format
    that travels in the capture payload. Each item shows what was found, how
    severe it is, WHO found it (source) and the raw evidence that supports the
    conclusion, so the analyst can redo the reasoning.
    """
    if not findings and (not desfecho or any((d or {}).get("situacao") != "concluido" for d in desfecho)):
        # [F-758] Empty with a collector that did not finish, or without the record of them, proves nothing.
        return ("<div class='fnd-empty'>Nenhum achado foi produzido nesta captura, e ela nao "
                "comprova que todos os coletores terminaram: a ausencia aqui pode ser falta de "
                "leitura.</div>")
    if not findings:
        return ("<div class='fnd-empty'>Nenhum achado foi produzido nesta "
                "captura. Ausencia aqui e uma leitura, nao uma falha: os "
                "coletores rodaram e nao encontraram o que procuram.</div>")

    # Summary by severity, from the most to the least severe.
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
            f"<b style='color:{SEVERITY_COLORS.get(sev, '#888')}'>{qty}</b> {_rot(sev)}</span>")

    # "?" help of the tab, in the same pattern as the other screens. It includes the
    # severity legend WITH THE ACTION expected from the operator (request: the
    # Critical/High/Low classification did not say what it means nor what to do).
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

    # Legend of the priority badges, above them: they are clickable (filters).
    rotulo_prio = ("<div class='fnd-rotulo-prio' style='color:#a0a0a0;font-size:11px;"
                   "margin:0 0 4px'>Prioridade (clique para filtrar):</div>")
    legenda = ""
    # [F-431] Summary at the top, as in the new tabs: how much of the case each finding
    # already ties to a process and a technique, and which collectors it comes from.
    com_proc = sum(1 for f in findings if _pids_do_achado(f))
    tecnicas = set(f.get("technique") for f in findings if f.get("technique"))
    com_tec = sum(1 for f in findings if f.get("technique"))
    fontes = sorted(set(str(f.get("source") or "nao informada") for f in findings))
    legenda = ("<div class='vuln-cab'><b>%d achado(s)</b>: %d apontam processo, %d citam "
               "tecnica ATT&amp;CK (%d tecnica(s) distinta(s)); fonte(s): %s.</div>"
               % (len(findings), com_proc, com_tec, len(tecnicas),
                  _rot(", ".join(fontes)))) + legenda

    head = (rotulo_prio + "<div style='display:flex;align-items:center;justify-content:"
            "space-between'><div class='fnd-summary'>" + "".join(chips) +
            "<span class='fnd-chip fnd-chip-all' onclick=\"filterFindings('')\" "
            "title='Limpa o filtro de severidade e volta a mostrar todos os "
            "achados desta captura'>Ver todos os niveis</span></div>"
            + ajuda + "</div>" + legenda
            # [UX-015] Fixed pill of the active filter and notice of a filter without items.
            + "<div class='fnd-filtro-ativo' id='fnd-filtro-ativo' "
              "onclick=\"filterFindings('')\" title='Remove o filtro'></div>"
            + "<div class='fnd-vazio' id='fnd-vazio'></div>"
            + render_apontamento_aquisicao(findings))

    # Sorted list: most severe first (rank), then title, to be stable.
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
                tip = "%s - %s\n%s: %s\n%s" % (technique, name, t("Tatica"), tactic,
                                               t("Clique para ver na aba ATT&CK."))
            else:
                tip = "%s (%s). %s" % (technique, t("tecnica MITRE ATT&CK"),
                                       t("Clique para ver na aba ATT&CK."))
            # Clickable: pivots to the ATT&CK tab on the technique, without opening/closing the
            # finding (stopPropagation). It is the requested strong coupling.
            tech_html = (f"<span class='fnd-tech' title='{_rot(tip)}' "
                         f"data-tid='{_esc(technique)}' "
                         f"onclick=\"pivotToAttack(this.dataset.tid); event.stopPropagation();\">"
                         f"{_esc(technique)}</span>")

        # Pivot to runtime. TWO origins, and the second was F-242.
        #
        # 1. related_pids, filled by the correlation when the PATH
        #    reported by the finding is being run by some
        #    captured process. Answers "is the planted persistence running?".
        #
        # 2. The PID the finding itself NAMES. Measured on 2026-08-20: the
        #    served report had 5 pivots in 33 cards, and most of the missing ones
        #    were precisely those of the most precise findings (writable and
        #    executable memory, hidden process, thread divergence), which state the
        #    PID in the target itself. They stayed without a shortcut when the correlation
        #    did not run or when the process was no longer in the tree, which are
        #    exactly the cases in which the examiner most needs the shortcut.
        #
        # The pivot never lies: when the PID is not in the capture, the JS warns on
        # screen that the process is not there and sends one to search the history. That
        # is an answer, and not a failure, and it is the same D-020 applied to the shortcut.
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

        # Raw evidence, shown on demand (key: value).
        ev_rows = []
        for key, value in (f.get("evidence") or {}).items():
            tabela = _tabela_evidencia(value)
            if tabela:
                ev_rows.append(f"<div class='fnd-ev-row'>{_evidence_key_html(key)}"
                               f"{tabela}</div>")
                continue
            if key == "modulos_com_a_marca" and isinstance(value, (list, tuple)):
                value = [descricao_do_modulo(v) for v in value]
            text = _texto_evidencia(value)
            if len(text) > 2000:
                text = text[:2000] + " ... [truncated]"
            ev_rows.append(f"<div class='fnd-ev-row'>{_evidence_key_html(key)}"
                           f"<pre class='fnd-ev-v'>{_esc(text)}</pre></div>")
        # [F-267] Capture from an agent older than the tainted modules list: the
        # field does not exist, and the absence cannot look like "no module"
        # (D-020). Question on 2026-10-10: "nas capturas antigas
        # deveria mostrar?". No: the agent did not record it at that time, and
        # deducing from the current state would invent a fact.
        evid = f.get("evidence") or {}
        if "taint_bits" in evid and "modulos_com_a_marca" not in evid:
            rotulo, cor, dica = ESTADO_AUSENTE
            ev_rows.append(
                f"<div class='fnd-ev-row'>"
                f"{_evidence_key_html('modulos_com_a_marca')}"
                f"<pre class='fnd-ev-v' style='color:{cor}' title='{_rot(dica)}'>"
                f"{rotulo}: captura feita por versao anterior do agente, que "
                f"nao registrava quais modulos levavam a marca</pre></div>")
        ev_html = ("".join(ev_rows) if ev_rows
                   else "<div class='d-na'>Sem evidencia bruta anexada.</div>")

        rec = f.get("recommendation") or ""
        rec_html = (f"<div class='fnd-rec'><b>Acao recomendada:</b> {_rot(rec)}</div>"
                    if rec else "")
        impacto = _impacto_da_acao(f)
        if impacto:
            rec_html += (f"<div class='fnd-impacto'><b>Antes de agir, o que a "
                         f"acao destroi:</b> {_rot(impacto)}</div>")

        refs = f.get("references") or []
        refs_html = (f"<div class='fnd-refs'><b>Referencias:</b> {_esc(', '.join(str(r) for r in refs))}</div>"
                     if refs else "")

        # Confidence (in the header, because it modulates how to read the severity) and custody (in the
        # detail, next to the evidence). They come from the finding response contract.
        conf_html = _confidence_badge(f.get("confidence"))
        # [UX-035] Target (PID, path, unit) on the first line, ahead of the
        # title, as a badge: the card closes in a single line.
        alvo = str(f.get("target") or "")
        alvo_html = (f"<span class='fnd-target' title='Objeto afetado: caminho de arquivo, unit, "
                     f"PID ou usuario. {_esc(alvo)}'>{_esc(alvo)}</span>" if alvo else "")
        custody_html = _custody_line(f.get("custody"))
        referral_html = _referral_block(f.get("referral"))

        items.append(f"""
        <div class="fnd-item" data-sev="{_esc(sev)}" data-source="{_esc(f.get('source', ''))}" data-technique="{_esc(technique)}" data-fp="{_esc(f.get('fingerprint') or '')}" data-pids="{_esc(','.join(str(p) for p in related))}">
            <div class="fnd-head" onclick="toggleFinding({idx})">
                <span class="fnd-sev" style="background:{color}">{_rot(sev)}</span>
                {alvo_html}
                <span class="fnd-title">{_rot(f.get('title', ''))}</span>
                {conf_html}
                {tech_html}
                {pivot_html}
                <span class="fnd-src" title="Qual coletor produziu este achado (ebpf, persistence, integrity, heuristic...)">{_rot(f.get('source', ''))}</span>
            </div>

            {_navegacao_do_achado(related, technique)}
            <div class="fnd-det" id="fnd-{idx}">
                <div class="fnd-desc">{_rot(f.get('description', ''))}</div>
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
# [UX-020] SUSE severity in a pill, with the colors of the severity scale.
_COR_GRAVIDADE = {"critical": "#ff4d4d", "important": "#ff8c42", "moderate": "#ffd166",
                  "low": "#6bcb77"}


# [UX-023] Place of the link to the packages page in the Vulnerabilities tab.
# It stays empty in the downloaded file (the piece does not point to the server); the server
# screen replaces the marker with the link.
MARCA_LINK_PACOTES = "<span class='si-link-pacotes'></span>"
# [F-512] Where the panel puts the bars of the capture: below the title of each page.
MARCA_BARRAS_DA_CAPTURA = "<!-- barras-da-captura -->"
ANCORA_EXECUTIVO = "<div class='ex-situacao' role='status'>"


def _pilula(texto, fundo, dica=""):
    """Colored pill with dark text; the color only reinforces the text, which stays."""
    return ("<span class='pilula' style='background:%s'%s>%s</span>"
            % (fundo, (" title='%s'" % _rot(dica)) if dica else "", _rot(texto)))


_TEXTO_PRIORIDADE = {
    "imediata": "em uso e com exploracao registrada (KEV) ou provavel (EPSS)",
    "alta": "em uso com CVSS alto, ou com exploracao registrada no KEV",
    "planejar": "demais casos: sem uso observado ou sem sinal de exploracao",
    "conferir": "pacote com o mesmo nome e versao de um vulneravel, assinado por outra "
                "chave, que a fonte do produto nao avalia",
}


def pids_escutando(process_tree):
    """PIDs with a listening socket in this capture (probe 'listening' signal)."""
    return set(pid for pid, node in (getattr(process_tree, "nodes", {}) or {}).items()
               if getattr(node, "listening", None))


def _fonte_vuln(entrada):
    if not entrada:
        return t("nao obtida")
    return (t("%s; conteudo de %s; obtido %s; SHA-256 %s") % (
        _esc(traduzir_frase(entrada.get("origem"))), _esc(entrada.get("conteudo_de")),
        _esc(datetime.datetime.fromtimestamp(entrada.get("obtido_em") or 0)
             .strftime("%Y-%m-%d %H:%M")), _esc((entrada.get("sha256") or "")[:16])))


# [UX-043] Screen label of the priority and the practical action of each one; the
# internal keys (planejar, conferir) stay, for compatibility with the database,
# the CSV and the JSON.
_ROTULO_PRIORIDADE = {"imediata": "Imediata", "alta": "Alta", "planejar": "Planejar patch",
                      "conferir": "Conferir origem"}
_ACAO_PRIORIDADE = {
    "imediata": "Corrigir agora",
    "alta": "Priorizar o patch",
    "planejar": "Agendar na proxima manutencao",
    "conferir": "Verificar se o mantenedor ou o repositorio aplicou o patch",
}


def _pilula_prioridade(prio):
    """Priority badge with the screen label and the action in the tooltip."""
    dica = "%s. %s: %s" % (t(_ACAO_PRIORIDADE.get(prio, "")), t("Criterio"),
                           t(_TEXTO_PRIORIDADE.get(prio, "")))
    return _pilula(t(_ROTULO_PRIORIDADE.get(prio, prio)), _COR_PRIORIDADE.get(prio, "#a0a0a0"), dica)


def _resumo_das_acoes():
    """[UX-043] Four lines at the top: each priority and its practical action."""
    return ("<div class='vuln-acoes' style='margin:6px 0;font-size:12px'>%s</div>"
            % "".join("<div>%s <span>%s</span></div>"
                      % (_pilula_prioridade(p), _esc(t(_ACAO_PRIORIDADE[p])))
                      for p in ("imediata", "alta", "planejar", "conferir")))


# [F-468, F-476] Rows of vulnerabilities with no fix published and outside the KEV shown in
# each table. Ubuntu, Debian and Red Hat list thousands of them: measured on 2026-12-22, a
# host with 503 packages had 7,918, and the page went to 15.6 MB.
MAX_SEM_CORRECAO = 1000


def _cortar_sem_correcao(linhas):
    """(rows to show, how many were left out): the ones with a fix or in the KEV always show."""
    mostrar, sem = [], 0
    for l in linhas:
        if (not l.get("kev") and l.get("prioridade") not in ("imediata", "alta")
                and not any(p.get("corrigido_em") for p in l.get("pacotes") or [])):
            sem += 1
            if sem > MAX_SEM_CORRECAO:
                continue
        mostrar.append(l)
    return mostrar, max(0, sem - MAX_SEM_CORRECAO)


def _pacotes_da_linha(pacotes):
    """Packages of the row, the ones with the same installed and fixed versions together."""
    grupos = {}
    ordem = []
    for p in pacotes:
        chave = (p["instalado"], p["corrigido_em"])
        if chave not in grupos:
            grupos[chave] = []
            ordem.append(chave)
        if p["nome"] not in grupos[chave]:
            grupos[chave].append(p["nome"])
    return "<br>".join(
        "%s <span style='color:#a0a0a0'>%s &rarr; %s</span>" % (
            _esc(", ".join(grupos[c])), _esc(c[0]), _esc(c[1] or t("sem versao corrigida")))
        for c in ordem)


def _linha_vuln(linha, escutando):
    cve = linha.get("cve") or ""
    uso = linha.get("em_uso") or []
    pids = sorted(set(p for u in uso for p in u.get("pids", [])))
    # [AUD-097] Packages of the same definition share processes: adding "n"
    # counted the same PID twice. With the whole list, it counts the union; with
    # the list cut by the agent, the number is a floor and the text says so.
    lista_inteira = all(len(u.get("pids") or []) >= (u.get("n") or 0) for u in uso)
    n_proc = (len(pids) if lista_inteira
              else max([len(pids)] + [u.get("n") or 0 for u in uso]))
    # Listening measured by the agent in the capture (all listening services); the
    # probe 'listening' signal (socket opened in the window) completes it.
    enderecos = linha.get("escuta") or []
    rede = bool(enderecos) or bool(set(pids) & escutando)
    apagado = any(u.get("apagado") for u in uso)
    exe = any(u.get("exe") for u in uso)
    # [AUD-097] A 0.0 score is data (nothing to exploit), not an absence of data.
    nota = linha.get("cvss4") if linha.get("cvss4") is not None else linha.get("cvss3")
    versao_cvss = ("4.0" if linha.get("cvss4") is not None
                   else ("3.1" if linha.get("cvss3") is not None else ""))
    vetor = linha.get("cvss4_vetor") or linha.get("cvss3_vetor") or ""
    epss = linha.get("epss")
    kev = linha.get("kev")
    pacotes = _pacotes_da_linha(linha.get("pacotes") or [])
    marcas = []
    if exe:
        marcas.append(t("executa o binario"))
    if apagado:
        marcas.append(t("usa copia apagada"))
    if rede:
        marcas.append(t("escuta na rede") + (" (%s)" % _esc(primeiros(enderecos, 3)) if enderecos else ""))
    if n_proc:
        uso_txt = ((t("%d processo(s)") if lista_inteira else t("pelo menos %d processo(s)")) % n_proc
                   + ((": " + ", ".join(marcas)) if marcas else ""))
        # [AUD-097] Without a cited PID, the button would lead nowhere.
        if pids:
            uso_txt += (" <span class='fnd-pivot' data-pids='%s' onclick=\"pivotToProcess("
                        "this.dataset.pids); event.stopPropagation();\" title='%s'>&#9654; Ver processo</span>"
                        % (_esc(",".join(str(p) for p in pids)),
                           _esc(t("Leva ao processo na arvore (PID %s)") % primeiros(pids, 5))))
            # [F-428] Back to the findings of these processes.
            uso_txt += (" <span class='fnd-pivot' data-pids='%s' onclick=\"filterFindingsByPids("
                        "this.dataset.pids); event.stopPropagation();\" title='%s'>&#9664; Ver achados</span>"
                        % (_esc(",".join(str(p) for p in pids)), _esc(t("Mostra os achados destes processos"))))
    else:
        uso_txt = "<span style='color:#a0a0a0'>%s</span>" % _esc(t("sem uso observado"))
    prio = linha.get("prioridade") or "planejar"
    url = "https://www.suse.com/security/cve/%s/" % cve
    kev_txt = ("<span style='color:#ff4d4d'>%s %s%s</span>%s" % (
        _esc(t("sim, desde")), _esc(kev.get("dateAdded")),
        "; ransomware" if (kev.get("ransomware") or "").lower() == "known" else "",
        ("<br><span style='color:#a0a0a0'>%s</span>" % _esc(", ".join(kev.get("cwes") or [])))
        if kev.get("cwes") else "")
        if kev else "<span style='color:#a0a0a0'>nao</span>")
    epss_txt = ("%.3f <span style='color:#a0a0a0'>(%s %.2f)</span>"
                % (epss, t("percentil"), linha.get("epss_percentil") or 0) if epss is not None
                else "<span style='color:#a0a0a0'>%s</span>" % t("sem dado"))
    # [UX-023] data-cve: the packages page points to the row through #cve=.
    return ("<tr class='vuln-linha' data-cve='%s' data-kev='%d' data-uso='%d' data-rede='%d' "
            "data-pids='%s'>"
            "<td>%s</td>"
            "<td><a href='%s' target='_blank' rel='noopener noreferrer'>%s</a></td>"
            "<td>%s</td><td title='%s'>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (_esc(cve), 1 if kev else 0, 1 if n_proc else 0, 1 if rede else 0,
               _esc(",".join(str(p) for p in pids)),
               _pilula_prioridade(prio),
               _esc(url), _esc(cve),
               _pilula(linha.get("gravidade") or t("sem dado"),
                       _COR_GRAVIDADE.get((linha.get("gravidade") or "").lower(), "#a0a0a0")),
               _esc(vetor), ("%.1f <span style='color:#a0a0a0'>(v%s)</span>" % (nota, versao_cvss))
               if nota is not None else "<span style='color:#a0a0a0'>%s</span>" % t("sem dado"),
               epss_txt, kev_txt, pacotes, uso_txt))


def _tabela_vuln(linhas, escutando):
    linhas, fora = _cortar_sem_correcao(linhas)
    aviso = ""
    if fora:
        aviso = "<div class='fnd-empty'>%s</div>" % _esc(t(
            "Mais %d vulnerabilidade(s) sem correcao publicada e fora do KEV nao aparecem nesta pagina. A lista "
            "completa esta no menu Relatorios, em Priorizacao de vulnerabilidades por execucao, com exportacao "
            "em CSV.") % fora)
    return ("<table class='fnd-ev-tab vuln-tab'><thead><tr><th>%s</th><th>CVE</th>"
            "<th>%s</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>%s</th><th>%s</th></tr>"
            "</thead><tbody>%s</tbody></table>%s"
            % (t("Prioridade"), t("Gravidade"), t("Pacote (instalado &rarr; corrigido)"), t("Uso nesta captura"),
               "".join(_linha_vuln(l, escutando) for l in linhas), aviso))


def render_vulnerabilidades(resultado, process_tree=None):
    """
    Vulnerabilities tab (C-151) from vulndb.cruzar. Returns
    (html, count for the label). When it could not evaluate, it says the reason and
    the count is None: absence of evaluation is not "zero vulnerabilities"
    (D-020).
    """
    if not resultado:
        return ("<div class='fnd-empty'>%s</div>" % t(
            "Vulnerabilidades nao avaliadas nesta geracao do relatorio (sem dado de vulnerabilidade "
            "disponivel aqui)."), None)
    if resultado.get("situacao") != "avaliado":
        apagadas = _copias_apagadas(resultado.get("copias_apagadas"))
        return ("<div class='fnd-empty'>%s: %s.</div>%s"
                % (t("Vulnerabilidades nao avaliadas"), _esc(traduzir_frase(resultado.get("situacao") or "motivo nao informado")),
                   apagadas), None)
    escutando = pids_escutando(process_tree)
    linhas = resultado.get("linhas") or []
    vulneraveis = [l for l in linhas if l.get("categoria") == "vulneravel"]
    conferir = [l for l in linhas if l.get("categoria") != "vulneravel"]
    contagem = dict((p, sum(1 for l in vulneraveis if l.get("prioridade") == p))
                    for p in ("imediata", "alta", "planejar"))
    # [F-468, F-476] Ubuntu, Debian and Red Hat also list what has no fix yet; the
    # updateinfo of Fedora and Amazon Linux lists only what was already fixed, and the
    # empty list there does not mean "no vulnerability".
    sem_correcao = sum(1 for l in vulneraveis if not any(p.get("corrigido_em") for p in l.get("pacotes") or []))
    produto = str(resultado.get("produto") or "")
    aviso = ""
    if produto.startswith(("fedora-", "amzn-")):
        aviso = " " + _esc(t("Esta fonte so lista o que ja tem correcao: vulnerabilidade sem correcao publicada "
                             "nao aparece aqui."))
    cab = ("<div class='vuln-cab'>%s%s %s</div>"
           % (t("<b>%d vulnerabilidade(s)</b> no produto <code>%s</code>: %d imediata(s), %d alta(s), %d a "
                "planejar. Sem correcao publicada: %d. Definicoes nao avaliadas: %d.")
              % (len(vulneraveis), _esc(produto), contagem["imediata"], contagem["alta"], contagem["planejar"],
                 sem_correcao, resultado.get("nao_avaliadas") or 0), aviso, MARCA_LINK_PACOTES))
    fontes = ("<details class='det-recolhido'><summary>%s</summary>"
              "<div class='list-box'><div>OVAL: %s</div><div>EPSS: %s</div><div>KEV: %s</div>"
              "<div style='margin-top:4px'>%s</div>"
              "<div style='margin-top:4px;color:#a0a0a0'>%s</div></div></details>"
              % (t("Fontes e criterio"), _fonte_vuln(resultado.get("fonte_oval")),
                 _fonte_vuln(resultado.get("fonte_epss")), _fonte_vuln(resultado.get("fonte_kev")),
                 t("Prioridade (regra da ferramenta): imediata = %s; alta = %s; planejar = %s; conferir = %s.")
                 % tuple(t(_TEXTO_PRIORIDADE[p]) for p in ("imediata", "alta", "planejar", "conferir")),
                 _rot(" | ".join(e.get("atribuicao", "") for e in (
                     resultado.get("fonte_oval"), resultado.get("fonte_epss"),
                     resultado.get("fonte_kev")) if e))))
    filtros = ("<div class='vuln-filtros'>%s "
               "<label><input type='checkbox' data-vuln-filtro='kev' "
               "onchange='filtraVulnerabilidades()'> %s</label> "
               "<label><input type='checkbox' data-vuln-filtro='uso' "
               "onchange='filtraVulnerabilidades()'> %s</label> "
               "<label><input type='checkbox' data-vuln-filtro='rede' "
               "onchange='filtraVulnerabilidades()'> %s</label></div>"
               % (t("Mostrar so:"), t("no KEV"), t("em uso"), t("escutando na rede")))
    corpo = (_tabela_vuln(vulneraveis, escutando) if vulneraveis else
             "<div class='fnd-empty'>%s</div>" % _esc(t(
                 "Nenhuma vulnerabilidade da fonte atinge os pacotes desta captura.")))
    extra = ""
    if conferir:
        extra = ("<details class='det-recolhido'><summary>%s</summary>%s</details>"
                 % (_esc(t("A conferir: pacote vulneravel assinado por outra chave (%d)") % len(conferir)),
                    _tabela_vuln(conferir, escutando)))
    return (cab + _resumo_das_acoes() + fontes + filtros + corpo + extra
            + _copias_apagadas(resultado.get("copias_apagadas")), len(vulneraveis))


def _copias_apagadas(lista):
    """Processes that still use the deleted copy of a package file."""
    if not lista:
        return ""
    # [AUD-097] Button only with a cited PID.
    itens = "".join(
        "<div>%s: %s%s</div>"
        % (_esc(c.get("pacote")), t("%d processo(s)") % (c.get("n") or 0),
           (" <span class='fnd-pivot' data-pids='%s' onclick=\"pivotToProcess("
            "this.dataset.pids); event.stopPropagation();\">&#9654; Ver processo</span>"
            % _esc(",".join(str(p) for p in c.get("pids"))))
           if c.get("pids") else "")
        for c in lista)
    return ("<details class='det-recolhido'><summary>%s</summary><div class='list-box'>%s</div></details>"
            % (t("Processos que ainda usam a copia apagada de um arquivo do pacote, a versao antiga em memoria (%d)")
               % len(lista), itens))


_NOME_CURTO_DA_BASE = {"d3fend": "D3FEND", "nist": "NIST SP 800-53", "cis": "CIS"}


def _contagem_de_controles(tid, controles):
    """
    [F-431] Card line with how many defenses and controls the technique has, from the
    crossing of the Controls and Response tab. Without crossing, it says "not evaluated".
    """
    linhas = (controles or {}).get("tecnicas") if isinstance(controles, dict) else None
    linha = next((l for l in (linhas or []) if l.get("tecnica") == tid), None)
    if linha is None:
        return ("<div class='atk-ctl'>%s</div>"
                % t("Controles e resposta: nao avaliados nesta captura."))
    partes = []
    for chave, rotulo in (("d3fend", "defesa(s) D3FEND"), ("nist", "controle(s) do NIST SP 800-53"),
                          ("cis", "salvaguarda(s) CIS")):
        itens = linha.get(chave)
        if itens is None:
            partes.append("%s: %s" % (_NOME_CURTO_DA_BASE[chave],
                                      t(linha.get(chave + "_estado") or "nao avaliado")))
        else:
            partes.append("%d %s" % (len(set(i[0] for i in itens)), t(rotulo)))
    return "<div class='atk-ctl'>%s %s.</div>" % (t("Controles e resposta:"), _rot("; ".join(partes)))


def render_attack_panel(findings, controles=None):
    """
    Builds the ATT&CK tab: legend of the techniques present IN THIS capture.

    An identifier like "T1053.003" says nothing to whoever reads the report. Here it
    gets a name, a tactic and a short explanation. The catalogue is local, because the
    report needs to be readable offline; the link to MITRE is an extra for
    whoever has connectivity.
    """
    ids = used_techniques(findings)
    if not ids:
        return ("<div class='fnd-empty'>Nenhuma tecnica ATT&amp;CK foi "
                "referenciada nesta captura.</div>")

    # How many findings cite each technique, so the analyst weighs what to investigate.
    counts = {}
    pids_por_tec = {}
    pior_sev = {}
    for f in findings or []:
        tech = f.get("technique")
        if tecnica_valida(tech):
            counts[tech] = counts.get(tech, 0) + 1
            lista = pids_por_tec.setdefault(tech, [])
            for p in _pids_do_achado(f):
                if p not in lista:
                    lista.append(p)
            sev = f.get("severity") or SEV_INFO
            if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(pior_sev.get(tech), -1):
                pior_sev[tech] = sev

    # Canonical kill chain order, to present the tactics in the sequence in
    # which an attack goes through them (not in the alphabetical order of the identifier). It is
    # what turns a list of labels into a reading of PROGRESSION.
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
                                  "local desta versao. O formato e o do ATT&CK; "
                                  "a existencia dele nao foi conferida.")
        # Highlighted tactic badge, colored for a quick reading of the stage.
        taticas_selos = ""
        for tac in [x.strip() for x in (tactic or "").split(",") if x.strip()]:
            taticas_selos += ("<span class='atk-tac-badge'>%s</span>"
                              % _esc(tac))
        # Link back: from the technique to the findings that cite it (bidirectional
        # coupling). It only shows when there are findings of this capture citing it.
        back = ""
        if qty:
            back = (f"<span class='atk-back' "
                    f"data-tid='{_esc(tid)}' "
                    f"onclick=\"filterFindingsByTechnique(this.dataset.tid)\" "
                    f"title='Filtra a aba Findings para os {qty} achado(s) que "
                    f"citam esta tecnica'>&#9664; Ver achados</span>")
        # [C-146] From the technique straight to the processes: the technique carries no PID,
        # the finding does, so the list comes from the findings that cite it.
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
        # [F-428] From the technique to the response and the controls that mitigate it.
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
                <span class="atk-name">{_rot(name)}</span>
                <span class="atk-qty" title="Quantos achados citam esta tecnica">{qty}x</span>
                {back}
            </div>
            <div class="atk-tactic">Tatica(s): {taticas_selos or _rot(tactic)}</div>
            <div class="atk-desc">{_rot(desc)}</div>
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

    # [F-431] Summary and compact matrix: the tactics in kill chain order, with
    # the techniques of this capture in each column. Clicking leads to the card.
    por_tatica = {}
    for tid in ids:
        info = describe(tid)
        for tac in [x.strip() for x in ((info[1] if info else "") or "-").split(",") if x.strip()]:
            por_tatica.setdefault(tac, []).append(tid)
    colunas = sorted(por_tatica, key=lambda t: (ordem_taticas.index(t)
                                                if t in ordem_taticas else 99, t))
    # [UX-035] Short legend right above the small squares.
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
                   _rot((describe(tid) or ("",))[0]), _esc(tid))
                for tid in por_tatica[t]))
        for t in colunas))
    com_proc = sum(1 for tid in ids if pids_por_tec.get(tid))
    linhas_ctl = ((controles or {}).get("tecnicas") or []) if isinstance(controles, dict) else []
    com_ctl = sum(1 for l in linhas_ctl if l.get("d3fend") or l.get("nist") or l.get("cis"))
    resumo = ("<div class='vuln-cab'><b>%d tecnica(s)</b> em %d tatica(s): %d ligada(s) a "
              "processo, %s.</div>"
              % (len(ids), len(colunas), com_proc,
                 (t("%d com controle ou resposta publicada") % com_ctl) if linhas_ctl
                 else t("controles nao avaliados nesta captura")))
    fonte = ("<details class='det-recolhido'><summary>Fonte do catalogo</summary>"
             "<div class='list-box'>Nome e tatica nos termos oficiais do MITRE ATT&amp;CK for "
             "Enterprise; descricao curta em portugues, escrita para este relatorio a partir "
             "de <a href='https://attack.mitre.org/' target='_blank' "
             "rel='noopener noreferrer'>attack.mitre.org</a>. A versao do ATT&amp;CK de cada "
             "verbete nao e registrada no catalogo local (src/core/attack.py).</div></details>")
    # [F-444] Explanation at the top, collapsed; the content follows in order.
    return (intro + fonte + resumo + matriz + "<div class='atk-list'>" + "".join(rows)
            + "</div>")


# [F-281] Offset from which the report warns. Below 1 s it is
# synchronization noise; the Timeline uses the same limit for the clock icon.
DESVIO_RELOGIO_AVISO_S = 1.0


def linha_desvio_relogio(inventory):
    """
    Host clock offset warning, for the corner of the report.

    The report time is that of the HOST CLOCK. Until 2026-11-20 the measured
    offset only showed as an icon in the Timeline, and whoever read the report
    dated the material without knowing that clock was wrong (reference:
    HexisForensics writes the offset in full and carries it to the report). An unmeasured offset
    is stated too: absence of measurement is not zero offset.

    PARAMETER inventory: decrypted capture; uses clock_offset and clock_measured,
              which the server adds from the last value of the agent.
    Returns HTML; empty only when the capture does not carry the measurement.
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
        # Measured and within the margin is stated too: empty confused "checked and
        # right" with "nothing to say" (D-020).
        return ("<br><span style='color:#a0a0a0'>relogio do host conferido "
                "(desvio abaixo de %d s)</span>" % DESVIO_RELOGIO_AVISO_S)
    sentido = "adiantado" if off > 0 else "atrasado"
    return ("<br><span style='color:#ffd166' title='Horario pelo relogio do "
            "host. Ultimo desvio medido pelo servidor.'>&#9201; relogio do host "
            "%s %s (%+.1f s)</span>"
            % (sentido, _rot(format_duracao_curta(abs(off))), off))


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
    [C-160] Custody of the whole capture: digest, link to the previous one, key
    fingerprint, identity event and what the server checked at write time.

    Highlights what matters for the piece: broken link, restarted chain, new
    or replaced key, divergent content. A report generated outside the server
    (without these data) does not get the block.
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
    from src.core.chaves_agentes import TEXTO_DA_GUARDA
    alerta = bool(problemas) or evento == "created"
    # Without a check at write time there is nothing to call "no problem": green
    # only when there was a check and it found nothing (D-020, AUD-057).
    cor = ("#ff4d4d" if problemas else "#ffd166" if alerta
           else "#6bcB77" if chk else "#999")
    linhas = [
        ("digest", "<code>%s</code>" % _esc((reg.get("digest") or "")[:64])),
        ("elo com a anterior", "<code>%s</code>"
         % _esc((reg.get("previous_digest") or "")[:64])),
        ("impressao da chave do agente", "<code>%s</code>"
         % _esc_ou(reg.get("agent_key_fingerprint"), "sem impressao")),
        ("evento de identidade", _rot(evento or "nao registrado")),
        ("onde a chave fica, informado pelo agente",
         _rot(TEXTO_DA_GUARDA.get(reg.get("agent_key_store") or "", "nao informado"))),
    ]
    if chk:
        linhas += [("conferido na gravacao: conteudo", _rot(chk.get("conteudo"))),
                   ("conferido na gravacao: elo", _rot(chk.get("elo"))),
                   ("conferido na gravacao: chave", _rot(chk.get("chave"))),
                   ("assinatura", _rot(chk.get("assinatura")))]
    else:
        linhas.append(("conferencia na gravacao", "nao conferida (captura "
                       "anterior a conferencia)"))
    corpo = "".join("<tr><td style='color:#999;padding-right:10px'>%s</td>"
                    "<td>%s</td></tr>" % (k, v) for k, v in linhas)
    aviso = ""
    if problemas:
        aviso = ("<div style='color:#ff4d4d'>Problemas: %s</div>"
                 % _rot("; ".join(problemas)))
    elif evento == "created":
        aviso = ("<div style='color:#ffd166'>Chave do agente CRIADA nesta "
                 "captura: inicio de identidade nova.</div>")
    elif evento == "changed":
        aviso = ("<div style='color:#6bcB77'>Chave do agente TROCADA nesta captura, com a "
                 "troca assinada pela chave anterior: <code>%s</code></div>"
                 % _esc_ou((reg.get("agent_key_change") or {}).get("from"), "sem impressao"))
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


_ACHADO_NOVO = "achado novo na captura de escalada: %s"


def _gatilho_no_idioma(gatilho):
    """[F-514] What fired the escalation, in the language of the screen, with the title of the finding."""
    texto = str((gatilho or {}).get("descricao") or "?")
    prefixo = _ACHADO_NOVO[:-2]
    if texto.startswith(prefixo):
        return t(_ACHADO_NOVO) % traduzir_frase(texto[len(prefixo):])
    return traduzir_frase(texto)


def _gatilhos_da_escalada(esc):
    """[F-585] Every rule the capture answered, each one with its process."""
    outros = esc.get("outros_gatilhos")
    frases = []
    for gat in [esc.get("gatilho") or {}] + (outros if isinstance(outros, list) else []):
        if not isinstance(gat, dict):
            continue
        reg = gat.get("registro") or {}
        frases.append(_gatilho_no_idioma(gat) + (" (PID %s, %s %s)" % (
            reg.get("pid"), reg.get("comm") or "", reg.get("arquivo") or "") if reg else ""))
    return primeiros(frases, 11, "; ")


def render_escalada(esc):
    """
    [F-241] Band of a capture fired by a trigger: which rule, which event,
    the position in the chain and whether the ceiling was reached.
    """
    if not isinstance(esc, dict) or not esc:
        return ""
    teto = (" " + t("Teto da cadeia atingido: o achado novo desta captura nao disparou outra.")
            if esc.get("teto_atingido") else "")
    return ("<div class='aviso-escalada' style='border-left:4px solid #ff8c42;"
            "padding:6px 10px;margin:6px 0;font-size:12px'><b>%s</b>, %s%s</div>"
            % (_esc(t("Captura de escalada %s de %s") % (esc.get("cadeia", "?"), esc.get("max_cadeia", "?"))),
               _esc(t("%s s, disparada por: %s%s. Achados novos nesta captura: %s.") % (
                   esc.get("duracao", "?"), _gatilhos_da_escalada(esc), "",
                   esc.get("achados_novos", "?"))), _rot(teto)))


def _contador_de_findings(acima_de_info, so_info):
    """
    [UX-043] Counter of the Findings tab, with the tooltip saying it sums only the
    findings above Info and how many Info records were left out.
    """
    if not acima_de_info:
        return ""
    dica = t("%d achado(s) acima de Info; %d registro(s) Info nao entram nesta contagem") % (
        acima_de_info, so_info)
    return "<span class='tab-count' title='%s'>%d</span>" % (_rot(dica), acima_de_info)


MAX_REGISTROS_NA_TELA = 200
MAX_NOMES_NA_TELA = 200
MAX_DESCARTES_NA_TELA = 10


def _celula_pid_fora_da_janela(pid, pids_da_arvore):
    """
    [UX-043] PID of an event outside the window: link to the Processes tab when
    the process is in the capture tree; "PID n (encerrado)" when it had already
    ended; the bare number when the tree was not provided.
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


def _descartados_por(linhas):
    """[F-584] ": rule, UID n: how many", largest first; the rest is summed."""
    linhas = [d for d in linhas if isinstance(d, dict)] if isinstance(linhas, list) else []
    if not linhas:
        return ""
    from src.core.vigilancia import NOME_DO_TIPO, OUTROS_USUARIOS, REGRAS

    def frase(linha):
        nome = REGRAS.get(linha.get("regra")) or NOME_DO_TIPO.get(linha.get("tipo")) or "?"
        uid = linha.get("uid")
        dono = (t("outros usuarios") if uid == OUTROS_USUARIOS else
                t("usuario nao identificado") if uid is None else "UID %s" % uid)
        return "%s, %s: %d" % (traduzir_frase(nome), dono, numero_finito(linha.get("quantos")) or 0)
    resto = sum(int(numero_finito(d.get("quantos")) or 0) for d in linhas[MAX_DESCARTES_NA_TELA:])
    return " (%s%s)" % ("; ".join(frase(d) for d in linhas[:MAX_DESCARTES_NA_TELA]),
                        "; " + t("outros: %d") % resto if resto else "")


def _medidas_por_usuario(linhas):
    """[F-872] " (UID n: how many; ...)", largest first; the rest is summed."""
    linhas = [d for d in linhas if isinstance(d, dict)] if isinstance(linhas, list) else []
    quantos = [int(numero_finito(d.get("quantos")) or 0) for d in linhas]
    partes = ["%s: %d" % (t("usuario nao identificado") if d.get("uid") is None else "UID %s" % d["uid"], n)
              for d, n in zip(linhas, quantos)][:MAX_DESCARTES_NA_TELA]
    if len(linhas) > len(partes):
        partes.append(t("outros: %d") % sum(quantos[MAX_DESCARTES_NA_TELA:]))
    return " (%s)" % "; ".join(partes) if partes else ""


NOME_DO_CANAL = {"events": "eventos", "events_raros": "eventos raros", "args_events": "pedidos de execucao",
                 "events_de_root": "execucoes de root", "args_de_root": "pedidos de execucao de root",
                 "dns_events": "DNS", "tls_events": "TLS"}


def _perdas_das_sondas(bloco, perdidos):
    """
    [C-026, F-695, F-702] What was seen by the probes and did not reach the agent: the channel
    that was full, and the events of a user above the quota per second.
    """
    bloco = bloco if isinstance(bloco, dict) else {}
    texto = ""
    if int(numero_finito(perdidos) or 0) > 0:
        texto = t("%d evento(s) descartado(s) pelo kernel por buffer cheio") % int(numero_finito(perdidos))
        canais = [(NOME_DO_CANAL.get(c, "?"), int(numero_finito(n) or 0))
                  for c, n in sorted((bloco.get("perdidos_por_canal") or {}).items())]
        if canais:
            texto += " (%s)" % "; ".join("%s: %d" % (t(c), n) for c, n in canais)
        texto += ". "
    if int(numero_finito(bloco.get("cortados")) or 0) > 0:
        from src.core.vigilancia import NOME_DA_CLASSE, COTA_NO_FUNDO
        linhas = [c for c in bloco.get("cortados_por_usuario") or [] if isinstance(c, dict)]
        partes = ["%s, %s: %d" % (t(NOME_DA_CLASSE.get(c.get("tipo")) or "?"),
                                  t("todo o host") if c.get("uid") is None
                                  else t("espacos de nomes alem de 8 niveis") if c["uid"] == COTA_NO_FUNDO
                                  else "UID %s" % c["uid"],
                                  int(numero_finito(c.get("quantos")) or 0)) for c in linhas[:MAX_DESCARTES_NA_TELA]]
        resto = int(bloco["cortados"]) - sum(int(numero_finito(c.get("quantos")) or 0)
                                             for c in linhas[:MAX_DESCARTES_NA_TELA])
        if resto > 0:
            partes.append(t("outros: %d") % resto)
        texto += t("%d evento(s) acima da cota por segundo, contados e nao listados") % int(bloco["cortados"])
        texto += " (%s). " % "; ".join(partes)
    medidas = [(nome, int(numero_finito(n) or 0)) for nome, n in sorted((bloco.get("medidas_perdidas") or {}).items())]
    if sum(n for _nome, n in medidas) > 0:
        texto += t("%d medida(s) de leitura, gravacao, rede ou conexao aceita nao contada(s)") % sum(n for _n, n in medidas)
        texto += " (%s). " % "; ".join("%s: %d" % (t("mapa cheio") if nome == "mapas" else nome, n) for nome, n in medidas)
    puladas = bloco.get("passagens_puladas")
    puladas = sorted(((int(numero_finito(n) or 0), str(nome)) for nome, n in puladas.items()),
                     reverse=True) if isinstance(puladas, dict) else []
    total = sum(n for n, _nome in puladas)
    if total > 0:
        texto += t("%d passagem(ns) por sondas pulada(s) pelo kernel, com outro programa eBPF ou uma leitura de mapa "
                   "na mesma CPU: o que passou ali nesse instante nao consta") % total
        texto += " (%s). " % "; ".join(["%s: %d" % (nome, n) for n, nome in puladas[:MAX_DESCARTES_NA_TELA]]
                                       + ([t("outros: %d") % sum(n for n, _x in puladas[MAX_DESCARTES_NA_TELA:])]
                                          if len(puladas) > MAX_DESCARTES_NA_TELA else []))
    if bloco.get("retornos_no_limite"):
        texto += t("Funcoes com o limite de chamadas simultaneas do kernel: %s") % ", ".join(
            str(f) for f in bloco["retornos_no_limite"][:10]) + "."
    nota = (" " + _rot(t("Este kernel nao conta as passagens por sondas que ele pula: nao se sabe se houve alguma."))
            if numero_finito(bloco.get("puladas_sem_contagem")) else "")
    return (" <b style='color:#ff8c42'>%s</b>" % _rot(texto.strip()) if texto else "") + nota


def _notas_das_execucoes(bloco):
    """[F-878] What is not known of the executions, in every mode of the probes."""
    notas = []
    for campo, texto in (
            ("argumentos_perdidos", "argumentos de %d execucao(oes) sem o registro correspondente, descartados"),
            ("execucoes_sem_argumentos",
             "%d execucao(oes) sem os argumentos, que nao chegaram ao agente"),
            ("linhas_em_parte", "%d linha(s) de comando examinada(s) so em parte entre as capturas, "
                                "acima do limite por usuario"),
            ("execucoes_recusadas", "%d pedido(s) de execucao de programa sem execucao confirmada pelo kernel, "
                                    "contados e nao listados"),
            ("execucoes_sem_resposta", "%d pedido(s) de execucao sem resposta, com perda de eventos no intervalo: "
                                       "nao se sabe se foram executados")):
        quantos = int(numero_finito(bloco.get(campo)) or 0)
        if quantos:
            notas.append(t(texto) % quantos)
    return notas


def render_eventos_entre_capturas(bloco, perdidos=None, pids_da_arvore=None):
    """
    [F-241, C-155] What the probes saw outside the window since the previous
    capture. Without the block (old agent or capture mode), it says it was not
    observed, which is different from nothing having happened (D-020).

    PARAMETER pids_da_arvore: PIDs (text) present in the capture tree,
              so the PID of each event becomes a link (UX-043); None keeps the
              bare number.
    """
    perda = _perdas_das_sondas(bloco, perdidos)
    if not isinstance(bloco, dict):
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Fora da "
                "janela de captura: nao observado (agente sem a vigilancia entre "
                "capturas).%s</div>" % perda)
    if bloco.get("modo") == "captura":
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Modo das "
                "sondas: so na captura. Entre a captura anterior e esta, nada foi "
                "observado.%s%s</div>" % (perda, "".join(" %s." % _rot(n) for n in _notas_das_execucoes(bloco))))
    regs = [r for r in (bloco.get("registros") or []) if isinstance(r, dict)]
    gatilhos = sum(1 for r in regs if r.get("gatilho"))
    linhas = "".join(
        "<tr%s><td class='col-quando'>%s</td><td>%s</td><td class='col-pid'>%s</td>"
        "<td>%s</td><td>%s</td></tr>"
        % (" style='color:#ff8c42'" if r.get("gatilho") else "",
           _esc(_fmt_epoch(r.get("ts"))), _esc(traduzir_frase(r.get("descricao")) or r.get("tipo")),
           _celula_pid_fora_da_janela(r.get("pid"), pids_da_arvore), _esc(r.get("comm") or ""),
           _esc(("%s %s" % (alvo_da_sonda(r.get("tipo"), r.get("arquivo")), r.get("args") or "")).strip()
                + (" (%s)" % r["executavel"] if r.get("executavel") else "")
                + (" [%s]" % r["procedencia"] if r.get("procedencia") else "")
                + ((" %s" % (r.get("programa") or "")).rstrip() + " (UID %s -> %s, EUID %s)" % (
                    r.get("uid"), r.get("uid_novo"), r.get("euid_novo")) if r.get("euid_novo") is not None else "")))
        for r in sorted(regs, key=lambda r: (not r.get("gatilho"), r.get("ts") or 0)
                        )[:MAX_REGISTROS_NA_TELA])
    resto = len(regs) - MAX_REGISTROS_NA_TELA
    descartados = int(bloco.get("descartados") or 0)
    notas = []
    if resto > 0:
        notas.append(t("%d registro(s) alem dos %d exibidos") % (resto, MAX_REGISTROS_NA_TELA))
    if descartados:
        notas.append(t("%d registro(s) acima do teto do agente, contados e nao guardados") % descartados
                     + _descartados_por(bloco.get("descartados_por")))
    somados = bloco.get("somados_por_processo") or {}
    if somados:
        notas.append(t("I/O e arquivos de %d processo(s) somados") % len(somados))
        fora = sum(int(numero_finito(p.get("arquivos_fora")) or 0) for p in somados.values() if isinstance(p, dict))
        if fora:
            notas.append(t("%d abertura(s) de arquivo acima do limite por processo, contadas e nao listadas") % fora)
    if int(numero_finito(bloco.get("somados_descartados")) or 0):
        notas.append(t("%d medida(s) de processos acima do limite de processos somados, nao guardadas")
                     % int(numero_finito(bloco["somados_descartados"]))
                     + _medidas_por_usuario(bloco.get("somados_descartados_por")))
    for parada in (bloco.get("interrupcoes") if isinstance(bloco.get("interrupcoes"), list) else [])[:3]:
        if isinstance(parada, list) and len(parada) == 2:
            notas.append(t("agente parado de %s a %s: nada foi observado nesse periodo")
                         % (_fmt_epoch(numero_finito(parada[0])), _fmt_epoch(numero_finito(parada[1]))))
    notas.extend(_notas_das_execucoes(bloco))
    if bloco.get("temporarios_do_servidor"):
        notas.append(t("%d arquivo(s) temporario(s) do banco do servidor sys-inspector desta maquina, "
                       "contados e nao listados") % int(bloco["temporarios_do_servidor"]))
    tabela = ("<table class='fnd-ev-tab'><thead><tr><th>Quando</th><th>Evento</th>"
              "<th>PID</th><th>Processo</th><th>Alvo</th></tr></thead><tbody>%s"
              "</tbody></table>" % linhas) if linhas else ""
    # D-044: collapsed by default, opened only with a trigger event. The audit
    # (AUD-103, 2026-11-27) asked for always collapsed; the current decision stays until
    # a new decision.
    return ("<details style='border-left:3px solid %s;padding:4px 10px;margin:6px 0;"
            "font-size:12px'%s><summary>Fora da janela (modo %s): %d evento(s) de "
            "seguranca, %d com gatilho, de %s a %s.%s</summary>%s%s</details>"
            % ("#ff8c42" if gatilhos else "#4ec9b0", " open" if gatilhos else "",
               _rot(bloco.get("modo") or "?"), len(regs), gatilhos,
               _esc(_fmt_epoch(bloco.get("desde"))), _esc(_fmt_epoch(bloco.get("ate"))),
               perda, tabela,
               ("<div style='color:#a0a0a0;font-size:11px'>%s.</div>"
                % _rot("; ".join(notas))) if notas else ""))


def render_reconciliacao(resumo):
    """
    [C-155] One line with the check of the capture against the kernel records:
    how many processes started in the interval were checked and how many had no
    record. Without the summary (old agent), nothing is shown.
    """
    if not isinstance(resumo, dict) or resumo.get("situacao") not in ("conferido", "com_perda"):
        return ""
    faltam = int(resumo.get("total_sem_registro") or 0)
    texto = t("Conferencia com os registros do kernel: %d processo(s) iniciado(s) entre as capturas, "
              "%d sem registro de execucao.") % (int(resumo.get("avaliados") or 0), faltam)
    if resumo.get("situacao") == "com_perda":
        texto += " " + t("O kernel descartou eventos no intervalo; a conferencia nao conclui.")
    uids = resumo.get("usuarios_sem_conclusao")
    if isinstance(uids, list) and uids:
        texto += " " + t("O agente deixou registros de execucao de fora; a conferencia nao conclui para: %s.") % (
            ", ".join(t("outros usuarios") if u == -1 else "UID %s" % u for u in uids[:20]))
    return ("<div style='color:%s;font-size:11px;margin:4px 0'>%s</div>"
            % ("#ff8c42" if faltam else "#a0a0a0", _rot(texto)))


def render_dados_recusados(recusados):
    """
    [F-745] Names of the data of this capture that came in another type and were left out.
    Without it, a missing value would read as nothing found.
    """
    if not isinstance(recusados, dict) or not recusados.get("total"):
        return ""
    nomes = [str(n) for n in recusados.get("fields") or []]
    return ("<div class='blk-recusados' style='border-left:3px solid #ffd166;padding:4px 10px;margin:6px 0;"
            "font-size:12px'>%s <code>%s</code></div>"
            % (_esc(t("%d dado(s) desta captura vieram em tipo ou tamanho invalido e ficaram fora das telas. "
                      "A ausencia deles nao significa nada encontrado. A captura guardada nao mudou. Dados:")
                    % recusados["total"]), _esc(", ".join(nomes))))


def render_desfecho_coletores(desfecho):
    """
    [F-282] Line that says which collectors ran in this capture.

    It only shows highlighted when some failed or did not run: the absence of a
    finding from a collector that failed is not "nothing found". A capture
    older than this record says the outcome was not recorded.
    """
    if desfecho is None:
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>"
                "Desfecho dos coletores nao registrado nesta captura.</div>")
    ok = [d for d in desfecho if d.get("situacao") == "concluido"]
    ruins = [d for d in desfecho if d.get("situacao") != "concluido"]
    texto = "Coletores nesta captura: %d concluido(s)" % len(ok)
    if not ruins:
        # [UX-028] Collapsed, with the one-line summary: it only opens if asked.
        return ("<details class='blk-coletores' style='color:#a0a0a0;font-size:11px;"
                "margin:4px 0'><summary>%s, nenhuma falha.</summary><div>%s</div></details>"
                % (_rot(texto), _rot(", ".join(d.get("coletor", "?") for d in ok))))
    itens = "".join(
        "<li>%s</li>" % _rot(motivo_do_coletor(d)) for d in ruins)
    return ("<div style='border-left:3px solid #ffd166;padding:4px 10px;"
            "margin:6px 0;font-size:12px'>%s; <b>%d nao concluido(s)</b>: a "
            "ausencia de achado deles NAO significa nada encontrado.<ul "
            "style='margin:4px 0'>%s</ul></div>"
            % (_rot(texto), len(ruins), itens))


NOME_DO_MOTOR = {"core": "CO-RE (libbpf)", "bcc": "BCC"}


def render_mecanismos(deteccao):
    """
    [C-122] Version of the set of detection mechanisms and of each module,
    next to the engine: whoever reproduces the analysis knows what produced it.
    """
    if not isinstance(deteccao, dict) or not deteccao.get("versao"):
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>"
                "Mecanismos de deteccao nao registrados nesta captura.</div>")
    modulos = ", ".join("%s %s%s" % (m.get("nome"), m.get("versao"),
                                     "" if m.get("situacao") == "concluido"
                                     else " (%s)" % traduzir_frase(m.get("situacao") or ""))
                        for m in deteccao.get("modulos") or [])
    return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Mecanismos de "
            "deteccao: <b style='color:#ddd'>%s</b>%s</div>"
            % (_esc(deteccao["versao"]), (" (" + _rot(modulos) + ")") if modulos else ""))


def render_conformidade(bloco):
    """
    [C-060 to C-066] OpenSCAP evaluation carried by this capture: profile,
    content, per-rule result, violated rules seen running, ARF
    kept on the host and the remediation scripts generated by OpenSCAP (downloaded
    on the server compliance screen; the tool does not run them).
    """
    if not isinstance(bloco, dict):
        return ""
    estilo = "border-left:4px solid %s;padding:8px 12px;background:#1b1b1b;margin:10px 0"
    if bloco.get("situacao") != "concluido":
        return ("<div style='%s'><b>Conformidade (OpenSCAP):</b> %s. %s</div>"
                % (estilo % "#ffd166", _rot(bloco.get("situacao", "")),
                   _esc(no_idioma(bloco, "motivo"))))
    perfil = bloco.get("perfil") or {}
    contagem = ", ".join("%s %s" % (k, v) for k, v in sorted(
        (bloco.get("contagem") or {}).items()))
    partes = ["<b>Conformidade (OpenSCAP):</b> perfil <code>%s</code> (%s), conteudo "
              "<code>%s</code>, %s, em %ss. Resultado por regra: %s."
              % (_esc(perfil.get("id")), _esc(perfil.get("titulo")),
                 _esc(((bloco.get("datastream") or {}).get("caminho") or "").split("/")[-1]),
                 _esc(bloco.get("oscap_versao", "")), _esc(bloco.get("duracao_s")),
                 _rot(contagem or "nenhuma regra"))]
    if not bloco.get("plataforma_aplicavel", True):
        partes.append("<br><span style='color:#ffd166'>Nenhuma regra se aplica a este "
                      "host: o conteudo e de outra plataforma (a conferencia de CPE do "
                      "OpenSCAP marcou todas como notapplicable).</span>")
    remotos = bloco.get("componentes_remotos_pulados") or []
    if remotos:
        # [F-469] The package fixes those components check are crossed by the server,
        # on the Vulnerabilities tab; the sentence says so instead of leaving a gap.
        partes.append("<br><span style='color:#ffd166'>%s</span>" % _esc(t(
            "Componentes remotos do conteudo nao avaliados (o agente nao busca na rede): %s. "
            "As correcoes de pacote que eles conferem sao cruzadas pelo servidor na aba "
            "Vulnerabilidades.") % ", ".join(remotos)))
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
    cruz = [c for c in bloco.get("cruzamentos") or [] if c.get("regra")]
    falhas = [r for r in bloco.get("regras") or [] if r.get("resultado") in ("fail", "error")]
    ordem = {"high": 0, "medium": 1, "low": 2}
    falhas.sort(key=lambda r: (ordem.get(r.get("severidade"), 3), r.get("id", "")))
    vistas = dict((c["regra"], c) for c in cruz)      # one without the rule says nothing here
    linhas = "".join(
        "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (_esc(r.get("id")), _esc(r.get("titulo")), _rot(r.get("severidade")),
           _rot(r.get("resultado")),
           _esc("%s (PID %s)" % (vistas[r["id"]].get("observado"),
                                 pids_do_cruzamento(vistas[r["id"]]))) if r.get("id") in vistas else "")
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
            _rot(oval.get("motivo") or "%s definicao(oes) verdadeira(s)"
                 % oval.get("total_verdadeiras", 0))))
    # [UX-028] Collapsed like the other blocks, with the summary in the title; it opens
    # by itself when there is a violated rule seen running.
    resumo = ("Conformidade (OpenSCAP): perfil %s, %s"
              % (_esc((perfil or {}).get("id")), _rot(contagem or "nenhuma regra")))
    return ("<details class='blk-conformidade'%s style='%s'><summary>%s</summary>%s%s%s"
            "</details>"
            % (" open" if cruz else "", estilo % ("#ff4d4d" if cruz else "#4ec9b0"), resumo,
               "".join(partes), tabela, oval_html))


def render_motor_das_sondas(motor, comparacao=None):
    """
    [D-051, F-454] Line with the probe engine that made the capture and the reason,
    and, in compare mode, the count of events of each engine per type.
    A capture older than the record says so.
    """
    if not isinstance(motor, dict):
        return ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>"
                "Motor das sondas nao registrado nesta captura.</div>")
    nome = NOME_DO_MOTOR.get(motor.get("motor"), motor.get("motor") or "nenhum")
    linha = ("<div style='color:#a0a0a0;font-size:11px;margin:4px 0'>Motor das sondas: "
             "<b style='color:#ddd'>%s</b> (%s)</div>"
             % (_rot(nome), _esc(traduzir_frase(motor.get("motivo") or ""))))
    if not isinstance(comparacao, dict) or not comparacao.get("por_tipo"):
        return linha
    linhas = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (_esc(t), _rot(v.get("principal")), _rot(v.get("secundario")))
        for t, v in sorted(comparacao["por_tipo"].items()))
    dif = comparacao.get("diferencas") or []
    resumo = ("as contagens batem em todos os tipos" if not dif else
              "diferenca nos tipos: %s" % ", ".join(dif))
    return linha + (
        "<details style='font-size:11px;color:#a0a0a0;margin:4px 0'><summary>"
        "Comparacao dos motores nesta janela: %s</summary><table class='ctx-tbl'>"
        "<tr><th>tipo</th><th>%s</th><th>%s</th></tr>%s</table></details>"
        % (_rot(resumo), _rot(NOME_DO_MOTOR.get(comparacao.get("principal"), "principal")),
           _rot(NOME_DO_MOTOR.get(comparacao.get("secundario"), "secundario")), linhas))


# [F-233, D-034] Name of the test scenario script. It is the ONLY thing of the
# scenario mapped directly: the notice says it was running, and does not separate which
# findings came from it (if it did, the assessment would be circular).
NOME_DO_CENARIO = "chaos_maker"


def aviso_cenario_em_execucao(process_tree):
    """
    Band at the top of the report when a chaos_maker process was alive in the
    capture, run from the panel or by hand. A lab report is no longer
    indistinguishable from the report of a host in use.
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
            % (NOME_DO_CENARIO, primeiros(pids, 5)))


def aviso_cenario_encerrado(janela):
    """
    [C-153] A scenario that is no longer alive, but was seen by the agent recently:
    the capture may carry its artifacts without the process, and the report says so.
    """
    if not isinstance(janela, dict) or janela.get("ativo_agora") or not janela.get("visto_ate"):
        return ""
    import datetime as _dt

    def _f(ts):
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    return "<div class='aviso-cenario' role='note'>&#9888; %s</div>" % _esc(
        t("O cenario de teste (%s) terminou ha %s s: o agente o viu de %s a %s (%s). Artefatos que ele "
          "deixou ainda podem aparecer nesta captura.")
        % (NOME_DO_CENARIO, janela.get("encerrado_ha"), _f(janela["visto_de"]),
           _f(janela["visto_ate"]), t(janela.get("origem") or "origem nao informada")))


def resumo_do_inventario(inventory):
    """
    [UX-017] A single line that describes the collected inventory: OS, kernel,
    disks and interfaces. A field without data shows as "nao informado", and does not
    vanish (D-020).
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

    detalhe_so_com_sinal: reduced view of the screen (F-236). Whoever generates
    a file to attach never turns this option on.
    """
    # [F-480] A finding with a template (title and description) in the request language; the
    # received inventory does not change.
    if isinstance(inventory, dict) and inventory.get('findings'):
        inventory = dict(inventory, findings=achados_no_idioma(inventory.get('findings') or []))
    try:
        os_c = render_os_block(inventory.get('os') or {}, inventory.get('hw') or {},
                               inventory.get('agent_uuid'))
        net_c = render_net_block(inventory.get('net') or {})
        disk_c = render_disk_block(inventory.get('storage') or {}, inventory.get('disk_times'))
        mounts = (inventory.get('storage') or {}).get('mounts') or {}
        dicas = {}
        rows = render_process_rows(process_tree, mounts,
                                   so_com_sinal=detalhe_so_com_sinal, dicas=dicas)

        # Normalized findings captured together with the tree (persistence today,
        # other sources as they are implemented).
        findings = inventory.get('findings', []) or []
        # [F-361] Scenario capture: the thermometer assessment comes before
        # everything, because it is the answer this capture exists to give.
        from src.core.cenario import aferir, render_aferimento
        findings_html = (
            render_escalada(inventory.get('escalation'))
            + render_eventos_entre_capturas(inventory.get('eventos_entre_capturas'),
                                            inventory.get('eventos_perdidos'),
                                            set(str(p) for p in getattr(process_tree, 'nodes', {}) or {}))
            + render_reconciliacao(inventory.get('reconciliacao'))
            + render_custodia_da_captura(inventory.get('custody_capture'))
            + render_aferimento(aferir(inventory.get('chaos_check'),
                                       inventory.get('processes'), findings))
            + render_desfecho_coletores(inventory.get('collector_outcome'))
            + render_dados_recusados(inventory.get('invalid_in_capture'))
            + render_motor_das_sondas(inventory.get('probe_engine'),
                                      inventory.get('probe_engine_comparison'))
            + render_mecanismos(inventory.get('detections'))
            + render_conformidade(inventory.get('scap'))
            + render_findings_panel(findings, inventory.get('collector_outcome')))
        # Count of findings that require attention, shown on the tab itself.
        actionable = sum(1 for f in findings if f.get('severity') != SEV_INFO)
        findings_badge = _contador_de_findings(actionable, len(findings) - actionable)
        # How many distinct ATT&CK techniques this capture cites, in the tab label.
        n_tec = len(used_techniques(findings))
        # [F-029] Label "ATT&CK (N tecnicas)", decided on
        # 2026-11-23; zero shows too, because it is an answer.
        # [AUD-215] No accented entity: the text goes through the catalogue.
        attack_badge = ("<span class='tab-count-txt'>%s</span>"
                        % _esc(t("(%d tecnica)" if n_tec == 1 else "(%d tecnicas)") % n_tec))

        html = HTML_TEMPLATE.format(
            LANG=lang_html(),
            VERSION=version,
            # Embedded favicon and symbol: the report opens without network.
            ICONE=marca.link_icone_embutido(),
            SIMBOLO=marca.simbolo(),
            # [F-235] The report corner showed only the short name. The
            # Manager screen already shows the FQDN, and the report, which is the piece that leaves
            # here, cannot identify the host with less precision than the
            # panel. When there is no configured domain, the short name
            # remains the right answer.
            # [SEC-002] Name and time come from the analyzed host: escaped.
            HOSTNAME=_esc((inventory.get('os') or {}).get('fqdn')
                          or (inventory.get('os') or {}).get('hostname') or '?'),
            TIMESTAMP=(_esc(inventory.get('generated') or '?')
                       + linha_desvio_relogio(inventory)),
            CSS_BLOCK=CSS_BASE,
            # [F-219] The column drag core goes in HERE, inside the
            # <script> the template already has, instead of becoming a new
            # placeholder. A new placeholder forces every test that builds the template by
            # hand to be updated along, and that is exactly what two tests
            # flagged on the first attempt.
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
        # [UX-017] Inventory summary next to the collapse control. By
        # substitution, and not a new placeholder: the tests that build the
        # template by hand stay valid.
        html = html.replace('<span id="inv-rotulo">',
                            resumo_do_inventario(inventory) + '<span id="inv-rotulo">', 1)
        aviso_cen = (aviso_cenario_em_execucao(process_tree)
                     or aviso_cenario_encerrado(inventory.get('scenario_window')))
        if aviso_cen:
            html = html.replace('<div class="read-guide"', aviso_cen + '<div class="read-guide"', 1)
        html = _com_aba_de_vulnerabilidades(html, inventory, process_tree)
        html = _com_aba_de_coleta(html, inventory)
        html = _com_aba_de_controles(html, inventory)
        html = _com_dicionario_de_sinais(html, mounts, dicas)
        # Labels through the language catalogue; collection data stays as it came.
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
    [C-151] "Vulnerabilidades" tab before ATT&CK, by substitution: without a
    new placeholder in the template, the tests that build it by hand stay
    valid. The label carries the count, or "not evaluated" when the crossing
    did not run (D-020: not evaluated is not zero).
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
# [C-183] COLLECTION AND CUSTODY TAB
# ------------------------------------------------------------------------------
_COR_ESTADO_COLETA = {"atendido": "#6bcB77", "com problema": "#ff4d4d",
                      "atencao": "#ffd166", "nao medido": "#a0a0a0"}


def _pilula_coleta(estado):
    """[UX-043] Collection state badge, in the screen language (td is not translated)."""
    return _pilula(t(estado), _COR_ESTADO_COLETA.get(estado, "#a0a0a0"))


def _rotulo_aba_coleta(problemas, avisos):
    """[UX-043] Tab label: problems and warnings counted separately."""
    partes = []
    if problemas:
        partes.append(t("%d com problema") % problemas)
    if avisos:
        partes.append(t("%d aviso(s)") % avisos)
    return "(%s)" % ", ".join(partes) if partes else ""


def _link_da_cadeia(agent_uuid):
    """
    [F-511] Link to the custody chain of the host, shown only when the report is served by
    the panel: a downloaded file has nowhere to go.
    """
    if not agent_uuid:
        return ""
    return ("<div><a class='fnd-pivot cadeia-painel' style='display:none' href='/custodia/%s'>%s</a></div>"
            "<script>(function(){if(/^https?:$/.test(location.protocol)){"
            "var a=document.querySelectorAll('.cadeia-painel');"
            "for(var i=0;i<a.length;i++){a[i].style.display='';}}})();</script>"
            % (_esc(urlquote(str(agent_uuid), safe="")), _esc(t("Abrir a cadeia de custodia deste host"))))


def render_coleta_e_custodia(data):
    """
    Each collection and custody requirement (standards.REQUISITOS_DE_COLETA)
    measured in this capture, with the standards that ask for it and the excerpt read. Returns
    (html, requirements with a problem, requirements in attention).
    """
    from src.core import standards
    linhas = standards.avaliar_coleta(data)
    problemas = sum(1 for l in linhas if l["estado"] == standards.PROBLEMA)
    avisos = sum(1 for l in linhas if l["estado"] == standards.ATENCAO)
    corpo = []
    cadeia = _link_da_cadeia(data.get("agent_uuid"))
    for l in linhas:
        refs = "".join(
            "<div class='probe-sig' style='font-style:normal'>"
            "<a href='%s' target='_blank' rel='noopener noreferrer'>%s</a>, %s: "
            "<em>%s</em></div>" % (_esc(r["url"]), _esc(r["nome"]), _esc(t(r["local"])),
                                   _rot(r["trecho"]))
            for r in l["refs"])
        corpo.append(
            "<tr><td>%s</td><td class='col-estado'>%s</td>"
            "<td>%s</td><td>%s</td></tr>"
            % (_rot(l["fato"]) + (cadeia if l["id"] == "integridade" else ""),
               _pilula_coleta(l["estado"]), _rot(l["detalhe"]), refs))
    fontes = "".join("<div>%s: %s (%s)</div>" % (_esc(n["nome"]), _esc(traduzir_frase(n["titulo"])),
                                                 _esc(traduzir_frase(n["base"])))
                     for n in standards.NORMAS.values())
    html = ("<div class='vuln-cab'>Evidencia tecnica desta captura frente as normas de "
            "coleta e custodia: o que cada uma pede e o que a captura registrou. Nao e "
            "declaracao de conformidade juridica; os requisitos administrativos, fisicos "
            "e de procedimento humano ficam fora do que o agente mede.</div>"
            # [UX-021] Standards at the top, collapsed, like "Fontes e criterio" of the
            # Vulnerabilities tab; in the footer they were out of view.
            "<details class='det-recolhido'><summary>Normas e base de cada uma (%d)</summary>"
            "<div class='list-box'>%s</div></details>"
            "<table class='fnd-ev-tab coleta-tab'><thead><tr><th>Requisito</th><th>Estado</th>"
            "<th>Medido nesta captura</th><th>Normas que pedem</th></tr></thead>"
            "<tbody>%s</tbody></table>"
            % (len(standards.NORMAS), fontes, "".join(corpo)))
    return html, problemas, avisos


_ANCORA_ABA_ATTACK_COLETA = '<span class="tab" data-tab="attack"'


def _com_aba_de_coleta(html, inventory):
    """[C-183] "Coleta e Custodia" tab before ATT&CK, by substitution."""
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
    """Formatted items, or the state sentence when there is no link (D-020)."""
    if not itens:
        return "<span class='probe-sig'>%s</span>" % _rot(
            _TEXTO_DO_ESTADO.get(estado, estado or "nao avaliado"))
    # [F-430] One item per line: the run-on list with ";" could not be read.
    texto = "".join("<div class='ctl-item'>%s</div>" % formato(i) for i in itens)
    if mae:
        texto += "<div class='probe-sig'>(pela tecnica-mae)</div>"
    return texto


# [UX-043] Operational block of the card: the D3FEND actions grouped by
# what the operator does. The other tactics (Model, Deceive, Restore) go into
# "Outras", with the tactic name.
_GRUPO_OPERACIONAL = (("Detect", "Detectar"), ("Isolate", "Isolar"),
                      ("Harden", "Endurecer"), ("Evict", "Remover"))


def _bloco_operacional(taticas, tid):
    """[UX-043] D3FEND actions by readable name, per group, and the way back to the findings."""
    grupos = dict(_GRUPO_OPERACIONAL)
    linhas = []
    for tatica, rotulo in _GRUPO_OPERACIONAL:
        nomes = sorted(set(v[0] for v in (taticas.get(tatica) or {}).values() if v[0]))
        if nomes:
            # Official D3FEND name in parentheses; in English the label is already it.
            texto = t(rotulo)
            if texto != tatica:
                texto = "%s (%s)" % (texto, tatica)
            linhas.append("<div class='ctl-op-linha'><b>%s</b>: %s</div>"
                          % (_rot(texto), _esc(", ".join(nomes))))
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
    """One block per technique: response, controls and what comes through CSF 2.0."""
    tid = linha.get("tecnica") or ""
    info = describe(tid)
    nome = info[0] if info else ""
    # One defensive technique per tactic, with the artifacts together: D3FEND
    # returns one link per artifact, and the list repeated the same name.
    taticas = {}
    for item in linha.get("d3fend") or []:
        por_def = taticas.setdefault(item[2] or "-", {})
        nome_def, artefatos = por_def.setdefault(item[0], [item[1], []])
        artefato = item[3] or item[4]
        if artefato and artefato not in artefatos:
            artefatos.append(artefato)
    if taticas:
        # [F-430] Tactics in the order of the D3FEND matrix, each with what it
        # means; one defensive technique per line.
        from src.core.controls import TATICAS_D3FEND
        ordem = [t for t, _s in TATICAS_D3FEND]
        sentido = dict(TATICAS_D3FEND)
        resposta = "".join(
            "<div class='ctl-tatica'><b>%s</b> <span class='probe-sig'>%s</span></div>%s" % (
                _rot(tatica), _rot(sentido.get(tatica, "")), "".join(
                    "<div class='ctl-item'>%s %s <span class='probe-sig'>%s</span>"
                    "</div>" % (_rot(d), _rot(v[0]), _esc(t("(pelo artefato %s)") % (", ".join(v[1]) or "-")))
                    for d, v in sorted(defs.items())))
            for tatica, defs in sorted(taticas.items(),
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
        # [AUD-100] Without a linked control there is no subcategory to look for.
        via_csf = ("<span class='probe-sig'>o SP 800-53 cita a tecnica sem controle ligado, "
                   "logo sem caminho ao CSF 2.0</span>")
    elif not csf:
        via_csf = "<span class='probe-sig'>nenhuma subcategoria ligada aos controles</span>"
    else:
        subs = "".join("<div>%s %s</div>" % (_esc(s), _rot(((subcategorias or {}).get(s)
                                                            or {}).get("texto") or ""))
                       for s in csf)
        via_csf = ("<details class='det-recolhido'><summary>%d subcategoria(s) do CSF 2.0, "
                   "%d item(ns) da ISO/IEC 27001:2022, %d requisito(s) do PCI DSS</summary>"
                   "<div class='list-box'>%s<div><b>ISO/IEC 27001:2022</b>: %s</div>"
                   "<div><b>PCI DSS</b>: %s</div></div></details>"
                   % (len(csf), len(linha.get("iso27001") or []), len(linha.get("pci") or []),
                      subs, _esc("; ".join(linha.get("iso27001") or [])) or "-",
                      _esc("; ".join(linha.get("pci") or [])) or "-"))
    # [F-428] Back to the findings of the technique and to it in the ATT&CK tab.
    # [UX-021] The buttons sit in the summary of the collapsible card: preventDefault
    # keeps a click on the button from opening or closing the card.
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
    # [UX-020] One card per technique: header with the technique and the buttons,
    # two-column grid (response on one side, controls on the other).
    # [UX-021] Collapsed: the one-line summary carries the technique, the counts
    # and the buttons; a jump from another tab opens the card (pivotToControls).
    # [UX-043] Inside the card: the operational block open; the per-tactic detail
    # and the standards stay in a collapsed <details>.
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
    [UX-043] "Como usar esta aba" band and, with the report served by the
    panel (http or https), the shortcut to the host controls matrix.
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
    Controls and response of the ATT&CK techniques of the capture. Returns (html,
    number of techniques, or None when not evaluated).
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
                _rot(_NOME_DA_BASE[tipo]), _esc(e.get("conteudo_de") or "-"),
                _rot(e.get("origem") or ""), _esc((e.get("sha256") or "")[:16]),
                _rot(e.get("atribuicao") or "")))
        else:
            fontes.append("<div><b>%s</b>: nao guardada no servidor "
                          "(--controles-baixar).</div>" % _rot(_NOME_DA_BASE[tipo]))
    lgpd = resultado.get("lgpd") or controls.referencia_lgpd()
    itens_lgpd = "".join("<div>%s: <em>%s</em>%s</div>" % (
        _esc(i["local"]), _rot(i["trecho"]), "" if i["literal"] else " (resumo)")
        for i in lgpd["itens"])
    cab = ("<div class='vuln-cab'>Para cada tecnica ATT&amp;CK desta captura: a resposta "
           "(MITRE D3FEND), os controles que a mitigam (NIST SP 800-53 e CIS Controls, pelos "
           "mapeamentos do Center for Threat-Informed Defense) e, pelos controles do 800-53, "
           "as subcategorias do NIST CSF 2.0 e os itens da ISO/IEC 27001:2022 e do PCI DSS que "
           "o NIST liga a elas. Ligacao indireta: o controle mitiga a tecnica, o que nao diz "
           "que o host o atende. Situacao: %s.</div>" % _esc(traduzir_frase(situacao)))
    if tecnicas:
        # [UX-021] Open or collapse all cards at once.
        botoes = ("<div class='fnd-nav ctl-todos'><span class='fnd-pivot' "
                  "onclick=\"abreCartoesDeControle(true)\" title='Abre todos os cartoes'>"
                  "Expandir todas</span><span class='fnd-pivot' "
                  "onclick=\"abreCartoesDeControle(false)\" title='Recolhe todos os cartoes'>"
                  "Recolher todas</span></div>")
        tabela = "%s<div class='controles-tab'>%s</div>" % (botoes, corpo)
    else:
        tabela = "<div class='fnd-empty'>%s</div>" % _rot(situacao or "sem tecnica")
    # [F-444] LGPD and sources are explanation: at the top, collapsed; the cards
    # of the techniques (content) come after.
    html = (_como_usar_controles(agent_uuid) + cab
            + "<details class='det-recolhido'><summary>%s</summary><div class='list-box'><div class='probe-sig'>Nao ha "
              "mapeamento publicado da LGPD a partir do ATT&amp;CK; estes artigos sao a "
              "referencia da propria ferramenta, nao do legislador. Texto em <a href='%s' "
              "target='_blank' rel='noopener noreferrer'>planalto.gov.br</a>.</div>%s</div>"
              "</details>" % (_rot("LGPD (Lei 13.709/2018): referencia da ferramenta, %s" % lgpd["aplica_se"]),
                              _esc(lgpd["url"]), itens_lgpd)
            + "<details class='det-recolhido'><summary>Fontes e atribuicao (%d)</summary>"
              "<div class='list-box'>%s</div></details>" % (len(fontes), "".join(fontes))
            + tabela)
    avaliado = situacao == "avaliado" or (not tecnicas and situacao.startswith("captura sem"))
    return html, (len(tecnicas) if avaliado else None)


def _com_dicionario_de_sinais(html, mounts=None, dicas=None):
    """
    [F-426] Explanation of each probe signal and data of each disk, once per
    report, so the page fills the rows of signals without firing (data-sig) and
    the files of each process (data-dk).
    """
    import json as _json
    # [AUD-215] The dictionary goes as data (JSON), out of reach of the page
    # translator: the explanation comes out here in the request language.
    dados = _json.dumps(dict((k, traduzir_frase(v)) for k, v in _EXPLICACAO_RISCO_POR_CHAVE.items()),
                        ensure_ascii=True, sort_keys=True).replace("</", "<\\/")
    discos = _json.dumps(dados_dos_discos(mounts), ensure_ascii=True,
                         sort_keys=True).replace("<", "\\u003c")
    bloco = ("<script>window.SI_SINAIS = %s;\nwindow.SI_DISCOS = %s;</script>\n"
             % (dados, discos))
    # The hints stay as HTML, so the page translator reaches them.
    dicas = dicas or {}
    bloco += ("<div id='si-dicas' hidden>%s</div>\n"
              % "".join("<i title='%s'></i>" % d for d in sorted(dicas, key=dicas.get)))
    # The LAST occurrence: the report JavaScript has "</body>" inside
    # a string (printStorage), and inserting at the first one broke the whole script.
    corte = html.rfind("</body>")
    if corte >= 0:
        return html[:corte] + bloco + html[corte:]
    return html + bloco


def _com_aba_de_controles(html, inventory):
    """[C-183] "Controles e Resposta" tab before ATT&CK, by substitution."""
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
        mounts = (inventory.get('storage') or {}).get('mounts') or {}
        return render_process_rows(process_tree, mounts)
    except Exception:
        return ""


# ------------------------------------------------------------------------------
# [F-061] EXECUTIVE REPORT
# ------------------------------------------------------------------------------
# One page per capture for whoever decides: the host situation in one sentence, the
# findings that call for action with what to do and what that action destroys, whether the host
# calls for memory acquisition before containment, the capture integrity and what
# was not measured. No process tree, no raw evidence: that stays in the
# technical report, which this page points to. Same data, another reading; the
# source remains the encrypted capture in the database.
MAX_ACHADOS_EXECUTIVO = 10

_FRASE_DA_SITUACAO = (
    ("Critical", "Acao imediata: ha achado critico."),
    ("High", "Investigar hoje: ha achado de severidade alta."),
    ("Medium", "Acompanhar: ha achados de severidade media."),
)


def _situacao_executiva(findings):
    """(ruling severity, sentence) of the worst severity among the findings."""
    presentes = set(f.get("severity") for f in findings or [])
    for sev, frase in _FRASE_DA_SITUACAO:
        if sev in presentes:
            return sev, frase
    return None, "Sem achado que peca acao nesta captura."


def _custodia_executiva(dados):
    """One sentence about the capture integrity, with the state color."""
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
    Full HTML of the executive report of a capture, in the request language.

    PARAMETER inventory: the decrypted capture data, as the technical
              report receives them (findings, os, custody_capture,
              collector_outcome, generated).
    PARAMETER process_tree: the tree, only for the running scenario notice.
    PARAMETER version: version of the code that generates the page.
    PARAMETER link_tecnico: address of the technical report of this capture.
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
           sum(1 for f in findings if f.get("severity") == s), _rot(s))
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
            % (SEVERITY_COLORS.get(f.get("severity"), "#999"), _rot(f.get("severity")),
               _rot(f.get("title") or ""),
               _rot(f.get("recommendation") or t("sem recomendacao registrada no achado")),
               ("<div class='ex-impacto'><b>%s:</b> %s</div>"
                % (_esc(t("O que a acao destroi")), _rot(impacto))) if impacto else ""))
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
    if not desfecho:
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
                         "".join("<li>%s: %s</li>" % (_esc(traduzir_frase(d.get("coletor", "?"))),
                                                      _esc(traduzir_frase(d.get("situacao", "?"))))
                                 for d in ruins)))

    if isinstance(inventory.get("escalation"), dict) and inventory["escalation"]:
        esc = inventory["escalation"]
        frase_esc = ("<p class='ex-alerta'>%s %s/%s: %s</p>"
                     % (_esc(t("Captura disparada por escalada")),
                        _esc(esc.get("cadeia", "?")), _esc(esc.get("max_cadeia", "?")),
                        _rot(_gatilhos_da_escalada(esc))))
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
        "margin:0;padding:24px}"
        # The reading width is that of the text; the menu of the server uses the whole window.
        "body>*{max-width:960px}body>.si-menu{max-width:none;width:auto;margin:-24px -24px 16px}"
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
