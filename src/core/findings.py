# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/findings.py
# DESCRIPTION: Finding entity: the single normalized unit of evidence produced
#              by any collector (eBPF runtime heuristics, persistence
#              enumeration, integrity checks and, later, SCAP/OVAL).
#
#              A Finding always carries WHO produced it (source), so the analyst
#              can tell a runtime observation apart from a static configuration
#              check when reading the report.
#
# NOTES:       Kept compatible with Python 3.6 (no dataclasses).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import hashlib


# ------------------------------------------------------------------------------
# SEVERITY SCALE (single for the whole product)
# ------------------------------------------------------------------------------
SEV_INFO = "Info"
SEV_LOW = "Low"
SEV_MEDIUM = "Medium"
SEV_HIGH = "High"
SEV_CRITICAL = "Critical"

# Order for ranking/sorting (higher = more severe).
SEVERITY_ORDER = {
    SEV_INFO: 0,
    SEV_LOW: 1,
    SEV_MEDIUM: 2,
    SEV_HIGH: 3,
    SEV_CRITICAL: 4,
}


# ------------------------------------------------------------------------------
# SOURCES (who produced the finding; shown in the interface)
# ------------------------------------------------------------------------------
SRC_EBPF = "ebpf"                 # runtime heuristics through eBPF probes
SRC_PERSISTENCE = "persistence"   # enumeration of persistence mechanisms
SRC_INTEGRITY = "integrity"       # integrity check (rpm -Va, hashes)
SRC_SCAP = "scap"                 # OpenSCAP/OVAL/XCCDF (future)
SRC_HEURISTIC = "heuristic"       # generic local rules


# ------------------------------------------------------------------------------
# OUTCOME OF A COLLECTOR
# ------------------------------------------------------------------------------
INCOMPLETO = "incompleto"      # finished, but some folder could not be listed
MOTIVO_NAO_LIDAS = "pasta(s) nao lida(s): %s"
MOTIVO_CORTADOS = "arquivo(s) nao analisado(s) por inteiro: %s"
MOTIVO_ACIMA_DO_TETO = "mais de %s pastas nao lidas, entre elas: %s"
TETO_NAO_LIDAS = 100           # folders named in the outcome of one collector


def do_coletor(achados, coletor):
    """
    [F-569] The findings, each one with the name its collector has in the outcome of the
    capture: the comparison of two captures asks whether that collector finished.
    """
    achados = list(achados or [])
    for achado in achados:
        achado.coletor = coletor
    return achados


def desfecho_da_leitura(nao_lidas, limites=(), cortados=()):
    """
    [F-565] Outcome of a collector that finished: complete, or naming the folders it could not list.

    The folders go in a list of their own ("nao_lidas"), because the reason is a text cut
    at 200 characters. Above TETO_NAO_LIDAS there is no list, and the reason says so: the
    comparison of captures then takes the whole collector as not checked.

    PARAMETER limites: [(template, parts)] of each limit of time or of quantity that cut the
    collector (F-570). What was left out is then not only in the folders, so there is no
    list of them either, and the reason names every limit before the folders.
    PARAMETER cortados: files read only up to a ceiling. They go in the same list as the
    folders: only what was found in that file stays without an answer, so a huge file of a
    common user says nothing about the files of root (F-571).
    """
    nao_lidas, cortados = list(nao_lidas), list(cortados)
    if not nao_lidas and not limites and not cortados:
        return {"situacao": "concluido"}
    acima = len(nao_lidas) + len(cortados) > TETO_NAO_LIDAS
    if limites or cortados or acima:
        motivos = [(molde, [str(p) for p in partes]) for molde, partes in limites]
        if len(nao_lidas) > TETO_NAO_LIDAS:
            motivos.append((MOTIVO_ACIMA_DO_TETO, [str(TETO_NAO_LIDAS), ", ".join(nao_lidas[:3])[:100]]))
        elif nao_lidas:
            motivos.append((MOTIVO_NAO_LIDAS, [", ".join(nao_lidas)[:100]]))
        if cortados:
            motivos.append((MOTIVO_CORTADOS, [", ".join(cortados)[:100]]))
        molde = "; ".join(m for m, _p in motivos)
        partes = [p for _m, ps in motivos for p in ps]
        saida = {"situacao": INCOMPLETO, "motivo": molde % tuple(partes), "motivo_molde": molde,
                 "motivo_partes": partes}
        return saida if limites or acima else dict(saida, nao_lidas=nao_lidas + cortados)
    return {"situacao": INCOMPLETO, "motivo": (MOTIVO_NAO_LIDAS % ", ".join(nao_lidas))[:200],
            "nao_lidas": nao_lidas}


# ------------------------------------------------------------------------------
# CONFIDENCE (how sure the finding is; forensic honesty, D-022)
# ------------------------------------------------------------------------------
# Separates fact from indication from hypothesis, so the report does not present a heuristic as
# truth. It is the "confidence" next step of the finding answer contract.
CONF_CONFIRMED = "confirmed"   # verified fact (the object exists, was read)
CONF_PROBABLE = "probable"     # strong indication, coherent, but not confirmed
CONF_HEURISTIC = "heuristic"   # local rule; admits a known false positive

CONFIDENCE_ORDER = {
    CONF_HEURISTIC: 0,
    CONF_PROBABLE: 1,
    CONF_CONFIRMED: 2,
}

# Portuguese label for the interface (the code/data stays in English).
CONFIDENCE_LABELS = {
    CONF_CONFIRMED: "confirmado",
    CONF_PROBABLE: "provavel",
    CONF_HEURISTIC: "heuristico",
}


# ------------------------------------------------------------------------------
# CUSTODY (what was preserved of the artifact; forensic-first, D-022)
# ------------------------------------------------------------------------------
# Declares how much of the evidence was actually retained. Originally the tool collected only
# metadata; hash and copy of the artifact were on the roadmap. The field exists so the
# report tells the truth about what it has in hand, instead of letting the reader assume.
CUSTODY_NONE = "none"          # nothing preserved (e.g. a runtime finding with no file)
CUSTODY_METADATA = "metadata"  # metadata only (mtime, size, owner)
CUSTODY_HASH = "hash"          # metadata + hash of the artifact content
CUSTODY_FULL = "full"          # metadata + hash + preserved copy of the artifact

CUSTODY_ORDER = {
    CUSTODY_NONE: 0,
    CUSTODY_METADATA: 1,
    CUSTODY_HASH: 2,
    CUSTODY_FULL: 3,
}

CUSTODY_LABELS = {
    CUSTODY_NONE: "nada preservado",
    CUSTODY_METADATA: "so metadado",
    CUSTODY_HASH: "metadado + hash",
    CUSTODY_FULL: "metadado + hash + copia",
}


# ------------------------------------------------------------------------------
# REFERRAL FOR ANALYSIS (C-044, decisions D-028 and D-032)
# ------------------------------------------------------------------------------
# The field that keeps the scope boundary from becoming an omission.
#
# D-032 set that this tool collects enough to IDENTIFY and
# DIRECT, and not the mass that PROVES: no gigabytes of memory or of
# traffic. That is a defensible product decision, but it is only honest if
# it comes with the other half: saying who finishes the job. A
# tool that deliberately decides not to bring the proof takes on the obligation
# of pointing to where it is.
#
# Why the `recommendation` field that already existed does not serve: it speaks to the
# OPERATOR of the hosts, who acts on the host (contain, isolate, remove), and it is free prose.
# The referral speaks to whoever works OUTSIDE the hosts, and needs to be
# structured so the next tool receives an object, and not a paragraph.
#
# The three questions, and why they are exactly these three:
#   analysis -> WHICH analysis concludes what this finding does not conclude
#   reason   -> WHY this specific finding motivates it (without this the
#               referral becomes boilerplate pasted into every finding)
#   object   -> WHICH object, precisely enough to be looked up later
#               (pid, memory region, file path, host)
REFERRAL_CAMPOS = ("analysis", "reason", "object")


def make_referral(analysis, reason, obj):
    """
    Builds a referral for analysis.

    The three fields are REQUIRED together: a referral that names the analysis
    and does not name the object refers nothing, it only recommends generically. Returns an
    empty dict if any is missing, so the report can tell "not referred"
    from "half referred" (D-020).
    """
    if not (analysis and reason and obj):
        return {}
    return {"analysis": str(analysis), "reason": str(reason),
            "object": str(obj)}


def has_referral(referral):
    """Whether a finding actually declares a referral (the three fields present)."""
    return (isinstance(referral, dict)
            and all(referral.get(c) for c in REFERRAL_CAMPOS))


def confidence_label(confidence):
    """Portuguese label of a confidence level, or empty if not declared."""
    return CONFIDENCE_LABELS.get(confidence, "")


def custody_level(custody):
    """
    Custody level of a finding (custody dict). Returns CUSTODY_NONE
    when nothing was declared, never None: absence of custody is an answer.
    """
    if isinstance(custody, dict):
        level = custody.get("level")
        if level in CUSTODY_ORDER:
            return level
    return CUSTODY_NONE


def custody_label(custody):
    """Portuguese label of the custody level of a finding."""
    return CUSTODY_LABELS.get(custody_level(custody), CUSTODY_LABELS[CUSTODY_NONE])


class Finding(object):
    """
    Normalized finding unit.

    A Finding answers: what was found, how severe it is, who found it
    (source), where (target) and which raw evidence supports the conclusion.
    The evidence is kept with the finding for the chain of custody: the analyst
    must be able to redo the reasoning without trusting only the label.
    """

    def __init__(self, title, severity, source, category=None, target=None,
                 description=None, evidence=None, technique=None,
                 references=None, recommendation=None,
                 confidence=None, custody=None, referral=None):
        """
        PARAMETER title: short summary of the finding (shows in the list).
        PARAMETER severity: one of SEV_* (the single product scale).
        PARAMETER source: one of SRC_* (who produced it; visible in the interface).
        PARAMETER category: logical grouping (e.g. "persistence", "network").
        PARAMETER target: affected object (file path, PID, unit, user).
        PARAMETER description: explanation of why this matters.
        PARAMETER evidence: dict with the raw proof (content, mtime, hash, etc.).
        PARAMETER technique: MITRE ATT&CK technique (e.g. "T1053.003").
        PARAMETER references: list of references (CVE/CWE/control/URL).
        PARAMETER recommendation: suggested action when responding to the incident.
        PARAMETER confidence: one of CONF_* (how sure the finding is). None when
                  the collector has not declared it yet; the interface treats it as unstated.
        PARAMETER custody: custody dict {"level": CUSTODY_*, "sha256": ...,
                  "copy_path": ...}. Declares what was preserved of the artifact.
        PARAMETER referral: referral-for-analysis dict (see make_referral),
                  with analysis/reason/object. Empty when the finding concludes
                  within the reach of the hosts, and that is an answer too.
        """
        self.title = title
        self.severity = severity if severity in SEVERITY_ORDER else SEV_INFO
        self.source = source
        self.category = category or "general"
        self.target = target or ""
        self.description = description or ""
        self.evidence = evidence or {}
        self.technique = technique or ""
        self.references = references or []
        self.recommendation = recommendation or ""
        self.confidence = confidence if confidence in CONFIDENCE_ORDER else None
        self.custody = custody if isinstance(custody, dict) else {}
        # Only a complete referral gets in, and only with the three fields as text:
        # any dict used to pass whole and the report treated it as a
        # referral (AUD-024B, D-020).
        self.referral = (dict((c, str(referral[c])) for c in REFERRAL_CAMPOS)
                         if has_referral(referral) else {})

    @property
    def fingerprint(self):
        """
        Stable identifier of the finding, used to deduplicate across captures
        and correlate the same finding on several agents. Based on the fields
        that define identity (does not include the evidence, which may vary).
        """
        raw = "|".join([str(self.source), str(self.category),
                        str(self.title), str(self.target)])
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]

    @property
    def rank(self):
        """Numeric weight of the severity, to sort from most to least severe."""
        return SEVERITY_ORDER.get(self.severity, 0)

    def to_dict(self):
        """Serializes the finding for the capture payload (JSON-friendly)."""
        return {
            "fingerprint": self.fingerprint,
            "title": self.title,
            "severity": self.severity,
            "rank": self.rank,
            "source": self.source,
            "category": self.category,
            "target": self.target,
            "description": self.description,
            "evidence": self.evidence,
            "technique": self.technique,
            "references": self.references,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "custody": self.custody,
            "referral": self.referral,
            # [F-480] Template and parts of title and description, when the collector
            # stores them: the screen builds the text in the request language.
            **({"textos": self.textos} if getattr(self, "textos", None) else {}),
            # [F-569] Name of the collector in the outcome of the capture.
            **({"coletor": self.coletor} if getattr(self, "coletor", None) else {}),
        }

    def __repr__(self):
        return "<Finding %s [%s] %s: %s>" % (self.fingerprint, self.severity,
                                             self.source, self.title)


def sort_findings(findings):
    """
    Sorts findings from most to least severe; a tie is resolved by
    category and title, so the output is stable across runs.
    """
    # "or ''": a None title broke the comparison with text (AUD-024B).
    return sorted(findings,
                  key=lambda f: (-f.rank, f.category or "", f.title or ""))


MAX_OCORRENCIAS = 20        # evidence kept of findings with the same title and target


def dedupe_findings(findings):
    """
    One finding per fingerprint, preserving the order.

    [F-673] Two objects may have the same title and target. The gravest one stays, and the
    evidence of the others goes with it, with the total: it used to be lost.
    """
    lugar, unique, outras = {}, [], {}
    for f in findings:
        marca = f.fingerprint
        if marca not in lugar:
            lugar[marca] = len(unique)
            unique.append(f)
            continue
        fica = unique[lugar[marca]]
        if f.rank > fica.rank:
            unique[lugar[marca]], f, fica = f, fica, f
        if f.evidence != fica.evidence:
            outras.setdefault(marca, []).append(f.evidence)
    for marca, provas in outras.items():
        fica = unique[lugar[marca]]
        fica.evidence = dict(fica.evidence, other_occurrences=provas[:MAX_OCORRENCIAS],
                             total_occurrences=len(provas) + 1)
    return unique


def summarize_by_severity(findings):
    """Counts findings by severity (for the summary header/panel)."""
    counts = {}
    for level in SEVERITY_ORDER:
        counts[level] = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts
