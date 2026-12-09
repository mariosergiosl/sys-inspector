# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/__init__.py
# DESCRIPTION: Mecanismos de deteccao como modulos (C-120 a C-122, D-024): o
#              motor (coleta, custodia, correlacao, relatorio) segue a versao do
#              produto; os mecanismos que transformam o coletado em achado
#              ficam em arquivos desta pasta, descobertos na carga, com versao
#              propria. Mesma separacao do ClamAV (motor e definicoes), do
#              Suricata (motor e regras) e do OpenSCAP (motor e conteudo).
#
#              Contrato de um modulo (um arquivo .py nesta pasta):
#                META = {
#                  "nome": "shell_reverso",          # identificador
#                  "versao": "1.0",                  # do mecanismo
#                  "descricao": "...",
#                  "custo": "captura" | "ocioso",    # ocioso: cabe no heartbeat
#                  "precisa": ["processos"],         # o que tem de estar coletado
#                  "motor_minimo": "1.4.1",          # versao minima do produto
#                  "emite": ["T1059.004"],           # tecnicas ATT&CK possiveis
#                }
#                def detectar(contexto): -> lista de Finding
#
#              Um modulo que falha nao derruba os outros e fica no desfecho da
#              captura com o motivo; um modulo que precisa de algo que a
#              captura nao tem fica "nao executado", com o que faltou (D-020).
#
#              Empacotamento (C-123): os modulos vao no pacote do agente, com o
#              resto do codigo; um quinto pacote so quando houver mecanismos
#              publicados fora do ciclo do produto.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import importlib
import logging
import os
import re

# Versao do CONJUNTO de mecanismos, ao lado da versao do motor no relatorio.
VERSAO_DOS_MECANISMOS = "2026.12.2"

CAMPOS_DO_META = ("nome", "versao", "descricao", "custo", "precisa", "motor_minimo", "emite")
CUSTOS = ("captura", "ocioso")
LOG = logging.getLogger("Detections")


class Contexto(object):
    """O que um modulo recebe: o coletado nesta captura e onde guardar estado."""

    def __init__(self, processos=None, config=None, estado_dir=None, raiz="/", agora=None,
                 acquirer=None):
        self.processos = processos or {}
        self.config = config or {}
        self.estado_dir = estado_dir
        self.raiz = raiz
        self.agora = agora
        self.acquirer = acquirer

    def tem(self, requisito):
        """True quando a captura tem o requisito declarado pelo modulo."""
        if requisito == "processos":
            return bool(self.processos)
        if requisito == "estado":
            return bool(self.estado_dir) and os.path.isdir(self.estado_dir)
        return False


def _versao(texto):
    return tuple(int(p) for p in re.findall(r"\d+", str(texto))[:3])


def validar_meta(meta):
    """Lista de problemas do META (vazia quando o contrato e cumprido)."""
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
    Modulos desta pasta, em ordem de nome: (nome, modulo, problemas). Arquivo
    que nao importa ou que nao cumpre o contrato volta com o problema, para o
    desfecho dizer, e nao some.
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
    Roda os modulos descobertos sobre o contexto. Devolve (achados, inventario):
    inventario e a lista {nome, versao, situacao, motivo} que vai na captura.
    """
    if versao_do_motor is None:
        from src.version import __version__ as versao_do_motor
    achados, inventario = [], []
    for nome, modulo, problemas in (modulos if modulos is not None else descobrir()):
        meta = getattr(modulo, "META", {}) or {}
        if not isinstance(meta, dict):
            # [AUD-138] META torto vira recusa do modulo, nao excecao no laco.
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
                try:
                    novos = list(modulo.detectar(contexto) or [])
                    achados.extend(novos)
                    item.update(situacao="concluido", achados=len(novos))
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
            if item.get("motivo"):
                registro["motivo"] = item["motivo"]
            desfecho.append(registro)
    return achados, inventario
