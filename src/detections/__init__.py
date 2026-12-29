# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/__init__.py
# DESCRIPTION: Detection mechanisms as modules (C-120 to C-122, D-024): the
#              engine (collection, custody, correlation, report) follows the product
#              version; the mechanisms that turn what was collected into findings
#              live in files of this folder, discovered at load time, with their own
#              version. Same split as ClamAV (engine and definitions),
#              Suricata (engine and rules) and OpenSCAP (engine and content).
#
#              Module contract (one .py file in this folder):
#                META = {
#                  "nome": "shell_reverso",          # identifier
#                  "versao": "1.0",                  # of the mechanism
#                  "descricao": "...",
#                  "custo": "captura" | "ocioso",    # ocioso: fits in the heartbeat
#                  "precisa": ["processos"],         # what must have been collected
#                  "motor_minimo": "1.4.1",          # minimum product version
#                  "emite": ["T1059.004"],           # possible ATT&CK techniques
#                }
#                def detectar(contexto): -> list of Finding
#
#              A module that fails does not take down the others and stays in the
#              capture outcome with the reason; a module that needs something the
#              capture lacks stays "not executed", with what was missing (D-020).
#
#              Packaging (C-123): the modules ship in the agent package, with the
#              rest of the code; a fifth package only when there are mechanisms
#              published outside the product cycle.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import importlib
import logging
import os
import re

from src.core.findings import desfecho_da_leitura, do_coletor

# Version of the mechanism SET, next to the engine version in the report.
VERSAO_DOS_MECANISMOS = "2026.12.8"

CAMPOS_DO_META = ("nome", "versao", "descricao", "custo", "precisa", "motor_minimo", "emite")
CUSTOS = ("captura", "ocioso")
LOG = logging.getLogger("Detections")


class Contexto(object):
    """What a module receives: what this capture collected and where to keep state."""

    def __init__(self, processos=None, config=None, estado_dir=None, raiz="/", agora=None,
                 acquirer=None, conteiner_do_agente=None, janela=None):
        self.processos = processos or {}
        self.config = config or {}
        self.estado_dir = estado_dir
        self.raiz = raiz
        self.agora = agora
        self.acquirer = acquirer
        # Container id the running agent reads for itself; None when it runs on the host.
        self.conteiner_do_agente = conteiner_do_agente
        # Measures of the whole window (src/collectors/medidas_da_janela.py).
        self.discos = (janela or {}).get("discos") or []
        self.inspecao = (janela or {}).get("inspecao")
        # [F-565] Folders the module now running could not list; they go in its outcome.
        self.pastas_nao_lidas = []
        # [F-570] Limits that cut its reading or its findings: [(template, parts)], also in the outcome.
        self.limites = []
        # [F-571] Files read only up to a ceiling, or not read at all, also in the outcome.
        self.cortados = []

    def tem(self, requisito):
        """True when the capture has the requirement declared by the module."""
        if requisito == "processos":
            return bool(self.processos)
        if requisito == "estado":
            return bool(self.estado_dir) and os.path.isdir(self.estado_dir)
        # Not executed is different from nothing found: without the measure it says so.
        if requisito in ("discos", "inspecao"):
            return bool(getattr(self, requisito))
        return False


def _versao(texto):
    return tuple(int(p) for p in re.findall(r"\d+", str(texto))[:3])


def validar_meta(meta):
    """List of META problems (empty when the contract is met)."""
    if not isinstance(meta, dict):
        return ["META ausente"]
    problemas = ["campo %s ausente" % c for c in CAMPOS_DO_META if c not in meta]
    if meta.get("custo") not in CUSTOS:
        problemas.append("custo invalido: %r" % meta.get("custo"))
    if not isinstance(meta.get("precisa", []), list):
        problemas.append("precisa nao e lista")
    return problemas


def descobrir(pasta=None, pacote="src.detections"):
    """
    Modules of this folder, in name order: (name, module, problems). A file
    that does not import or does not meet the contract comes back with the
    problem, so the outcome reports it instead of it vanishing.
    """
    pasta = pasta or os.path.dirname(os.path.abspath(__file__))
    achados = []
    for arquivo in sorted(os.listdir(pasta)):
        if not arquivo.endswith(".py") or arquivo.startswith("_"):
            continue
        nome = arquivo[:-3]
        try:
            modulo = importlib.import_module("%s.%s" % (pacote, nome))
        except Exception as exc:
            achados.append((nome, None, ["nao importou: %s" % exc]))
            continue
        problemas = validar_meta(getattr(modulo, "META", None))
        if not callable(getattr(modulo, "detectar", None)):
            problemas.append("funcao detectar ausente")
        achados.append((nome, modulo, problemas))
    return achados


def executar(contexto, desfecho=None, versao_do_motor=None, modulos=None, so_custo=None):
    """
    Runs the discovered modules over the context. Returns (findings, inventory):
    inventory is the list {nome, versao, situacao, motivo} stored in the capture.
    """
    if versao_do_motor is None:
        from src.version import __version__ as versao_do_motor
    achados, inventario = [], []
    for nome, modulo, problemas in (modulos if modulos is not None else descobrir()):
        meta = getattr(modulo, "META", {}) or {}
        if not isinstance(meta, dict):
            # [AUD-138] A malformed META becomes a module refusal, not an exception in the loop.
            problemas = list(problemas or []) + ["META nao e um dicionario"]
            meta = {}
        item = {"nome": meta.get("nome", nome), "versao": meta.get("versao")}
        if problemas:
            item.update(situacao="recusado", motivo="; ".join(problemas))
        elif so_custo and meta.get("custo") != so_custo:
            continue
        elif _versao(meta["motor_minimo"]) > _versao(versao_do_motor):
            item.update(situacao="nao executado",
                        motivo="exige o motor %s" % meta["motor_minimo"])
        else:
            falta = [r for r in meta["precisa"] if not contexto.tem(r)]
            if falta:
                item.update(situacao="nao executado", motivo="falta: %s" % ", ".join(falta))
            else:
                from src.detections._comum import NaoExecutado
                contexto.pastas_nao_lidas, contexto.limites, contexto.cortados = [], [], []
                try:
                    novos = do_coletor(modulo.detectar(contexto),
                                       "deteccao %s v%s" % (item["nome"], item.get("versao")))
                    achados.extend(novos)
                    item.update(desfecho_da_leitura(contexto.pastas_nao_lidas, contexto.limites,
                                                    contexto.cortados),
                                achados=len(novos))
                except NaoExecutado as exc:
                    item.update(situacao="nao executado", motivo=str(exc)[:200])
                except Exception as exc:
                    LOG.error("[DETECTION] %s falhou: %s", nome, exc)
                    item.update(situacao="falhou", motivo="%s: %s" % (type(exc).__name__,
                                                                      str(exc)[:200]))
        inventario.append(item)
        if desfecho is not None:
            registro = {"coletor": "deteccao %s v%s" % (item["nome"], item.get("versao")),
                        "situacao": item["situacao"]}
            registro.update((c, item[c]) for c in ("motivo", "motivo_molde", "motivo_partes", "nao_lidas") if item.get(c))
            desfecho.append(registro)
    return achados, inventario
