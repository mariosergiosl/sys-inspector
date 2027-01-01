# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/cobertura.py
# DESCRIPTION: ATT&CK coverage matrix (F-070): what the test scenario
#              exercises against what the tool detects. The difference is the
#              roadmap: a technique exercised and not detected is a measured gap;
#              detected and not exercised is a detection without proof by the scenario.
#
#              The detected techniques come from the code itself (whoever emits a
#              finding with technique="Txxxx": collectors, correlation, detection
#              modules), and not from a hand-written list, which would go stale
#              by itself; the exercised ones, from the scenario manifest
#              (detection_check.ARTEFATOS).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re

RAIZ_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PADRAO = re.compile(r"""technique\s*=\s*["'](T\d{4}(?:\.\d{3})?)["']""")
FONTES = ("collectors", "detections", os.path.join("core", "correlation.py"))

EXERCITADA_E_DETECTADA = "exercitada e detectada"
SO_DETECTADA = "detectada, sem cenario que a prove"
PROVA_AUTOMATICA = "detectada, provada so nos testes automaticos"
LACUNA = "exercitada, sem deteccao (lacuna medida)"


# [F-539] Detected techniques without a step in the scenario, and why. The scenario plants
# only what it creates and undoes: it never changes accounts, services or the configuration of
# the host. The detection of each one is exercised with simulated data in the automatic tests
# (tests/test_cobertura_tem_prova.py, which refuses a technique with neither proof).
MUDARIA_O_HOST = "sem etapa: mudaria contas, servicos ou configuracao do host"
SO_NO_SERVIDOR = "sem etapa: o servidor compara varias capturas ou varios hosts"
MUDARIA_O_KERNEL = "sem etapa: exige carregar modulo no kernel"
SEM_ETAPA = {
    "T1014": MUDARIA_O_KERNEL, "T1547.006": MUDARIA_O_KERNEL,
    "T1053": SO_NO_SERVIDOR, "T1071": SO_NO_SERVIDOR, "T1078": SO_NO_SERVIDOR,
    "T1037": MUDARIA_O_HOST, "T1053.003": MUDARIA_O_HOST, "T1078.003": MUDARIA_O_HOST,
    "T1098.004": MUDARIA_O_HOST, "T1136.001": MUDARIA_O_HOST, "T1543.002": MUDARIA_O_HOST,
    "T1546.004": MUDARIA_O_HOST, "T1547": MUDARIA_O_HOST, "T1548.003": MUDARIA_O_HOST,
    "T1556.003": MUDARIA_O_HOST, "T1562.001": MUDARIA_O_HOST,
}


def tecnicas_detectadas(raiz=RAIZ_SRC):
    """{technique: [files that emit a finding with it]}."""
    saida = {}
    for fonte in FONTES:
        caminho = os.path.join(raiz, fonte)
        arquivos = ([caminho] if caminho.endswith(".py") else
                    [os.path.join(caminho, n) for n in sorted(os.listdir(caminho))
                     if n.endswith(".py")] if os.path.isdir(caminho) else [])
        for arquivo in arquivos:
            try:
                with open(arquivo, encoding="utf-8") as arq:
                    texto = arq.read()
            except (OSError, UnicodeDecodeError):
                continue
            # [AUD-138] Forward slash on any system: on Windows the same
            # file showed twice (with \ and with /).
            relativo = os.path.relpath(arquivo, raiz).replace(os.sep, "/")
            for tecnica in set(_PADRAO.findall(texto)):
                lista = saida.setdefault(tecnica, [])
                if relativo not in lista:
                    lista.append(relativo)
    try:
        from src import detections
        for nome, modulo, problemas in detections.descobrir():
            if modulo is not None and not problemas:
                for tecnica in modulo.META.get("emite") or []:
                    lista = saida.setdefault(tecnica, [])
                    origem = "detections/%s.py" % nome
                    if origem not in lista:
                        lista.append(origem)
    except Exception:
        pass
    return dict((t, sorted(v)) for t, v in saida.items())


def tecnicas_exercitadas():
    """{technique: [scenario artifacts that exercise it]}."""
    from src.core.detection_check import ARTEFATOS, _artefato
    saida = {}
    for item in ARTEFATOS:
        nome, _rotulo, _desc, tecnica = _artefato(item)
        if tecnica:
            saida.setdefault(tecnica, []).append(nome)
    return saida


def matriz():
    """Linhas {tecnica, nome, tatica, exercitada_por, detectada_por, situacao}."""
    from src.core.attack import TECHNIQUES
    detectadas, exercitadas = tecnicas_detectadas(), tecnicas_exercitadas()
    linhas = []
    for tecnica in sorted(set(detectadas) | set(exercitadas)):
        verbete = TECHNIQUES.get(tecnica) or ("", "", "")
        if tecnica in exercitadas and tecnica in detectadas:
            situacao = EXERCITADA_E_DETECTADA
        elif tecnica in detectadas:
            situacao = PROVA_AUTOMATICA if tecnica in SEM_ETAPA else SO_DETECTADA
        else:
            situacao = LACUNA
        linhas.append({"tecnica": tecnica, "nome": verbete[0], "tatica": verbete[1],
                       "exercitada_por": exercitadas.get(tecnica, []),
                       "detectada_por": detectadas.get(tecnica, []),
                       "motivo": "" if tecnica in exercitadas else SEM_ETAPA.get(tecnica, ""),
                       "situacao": situacao})
    return linhas


def corpo_da_tela(linhas, esc, t=lambda x: x):
    """HTML of the /cobertura screen."""
    cores = {EXERCITADA_E_DETECTADA: "#6bcb77", PROVA_AUTOMATICA: "#8ecae6", SO_DETECTADA: "#ffd166",
             LACUNA: "#ff4d4d"}
    contagem = dict((s, sum(1 for l in linhas if l["situacao"] == s)) for s in cores)
    topo = ("<p style='color:#bbb;font-size:12px'>%s</p><p style='font-size:12px'>%s</p>"
            % (esc(t("O que o cenario de teste exercita contra o que a ferramenta detecta. "
                     "Tecnica exercitada e nao detectada e lacuna medida. O cenario so mexe no "
                     "que ele mesmo cria: a tecnica que exigiria mudar o host e provada com "
                     "dados simulados, nos testes automaticos. A afericao de cada "
                     "rodada, na captura do cenario, diz se a deteccao de fato aconteceu.")),
               " &middot; ".join("<span style='color:%s'>%s: %d</span>"
                                 % (cores[s], esc(t(s)), contagem[s]) for s in cores)))
    corpo = "".join(
        "<tr class='item'><td><code>%s</code></td><td>%s<br><span style='color:#999;"
        "font-size:11px'>%s</span></td><td style='font-size:11px'>%s</td>"
        "<td style='font-size:11px'>%s</td><td style='color:%s'>%s</td></tr>"
        % (esc(l["tecnica"]), esc(l["nome"] or t("sem verbete")), esc(l["tatica"]),
           esc(", ".join(l["exercitada_por"]) or t(l.get("motivo") or "nenhum artefato")),
           esc(", ".join(l["detectada_por"]) or t("nenhum detector")), cores[l["situacao"]],
           esc(t(l["situacao"])))
        for l in linhas)
    return topo + ("<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>"
                   "%s</table>" % (esc(t("Tecnica")), esc(t("Nome e tatica")),
                                   esc(t("Exercitada pelo cenario")),
                                   esc(t("Detectada por")), esc(t("Situacao")), corpo))
