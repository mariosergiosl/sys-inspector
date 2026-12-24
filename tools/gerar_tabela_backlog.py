#!/usr/bin/python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tools/gerar_tabela_backlog.py
# USAGE: gerar_tabela_backlog.py [--stamp] [--backlog CAMINHO] [--saida CAMINHO]
# DESCRIPTION: Generates the linear tracking table from the backlog.
#
# WHY:         The detailed backlog is the SOURCE; the table is a VIEW.
#              Keeping both by hand would recreate the silent divergence this
#              project already paid for (the same fact in two places, drifting
#              apart without warning). Here the table is true by construction:
#              it can be deleted from disk and comes back identical from the
#              backlog.
#
#              --stamp writes the IDs BACK into the backlog, only once.
#              Without it the identifier would depend on the line position and
#              change at every insertion, and an ID that changes cannot become
#              a task.
#
# OPTIONS:      see the usage function
# REQUIREMENTS: Python 3.6+
# BUGS:         ---
# NOTES:        ---
# AUTHOR:       Mario Luz
# VERSION:      see src/version.py (single product version)
# CREATED:      2026-08-18
# REVISION:     ---
# ==============================================================================

import io
import os
import re
import sys
import datetime

BACKLOG = "../sys-inspector-internal/backlog-completo.md"
SAIDA = "../sys-inspector-internal/TABELA-acompanhamento.md"

# Recognized states, from done to not started. This order is also the display
# order within each theme.
ESTADOS = ["OK", "PARC", "DIREC", "ADIADO", "FORA", "--", "REGRA"]

ROTULO = {
    "OK": "concluido",
    "PARC": "parcial",
    "DIREC": "so direcionar",
    "ADIADO": "adiado",
    "FORA": "fora de escopo",
    "--": "aberto",
    "REGRA": "regra permanente",
}

# Drawer per section (D-023). Anything that does not match falls into F.
GAVETA_POR_SECAO = {
    "1.": "C", "2.": "C", "3.": "C", "4.": "C", "5.": "C",
    "7.": "C", "9.": "C", "13.": "C", "14.": "C", "15.": "C",
    "6.": "F", "8.": "F", "10.": "F", "11.": "F", "12.": "F",
}

# --------------------------------------------------------------------------
# THEME: the view regroups, because the backlog stores by ORIGIN
# --------------------------------------------------------------------------
# The backlog is a historical record and groups by WHERE the item was found:
# section 0 is "pending items accumulated up to the release", section 15 is
# "items that were outside the inventory". That has value and is not touched.
# But someone looking for an interface change goes to the "Interface" section
# and only finds what is already done there: measured on 2026-08-20, 14
# interface items were in section 8 and 33 were spread over the others. The
# table is a VIEW, so it can regroup by subject without touching the source.
# The "Origem" column keeps where the item came from, so the reclassification
# never hides the origin.
# [2026-08-20] FOUR themes, not sixteen. The previous taxonomy separated
# operational support from idle mode from distributed hosts, and the project
# owner did not recognize those boxes: "I see interface, collectors, agent
# and server". A classification the reader does not recognize does not
# organize, it scatters: the same subject falls into two boxes depending on
# the word used, and then disappears or duplicates. What the table must
# answer is what there is to do and what depends on what.
TEMA_POR_SECAO = {
    "1.": "Coletores",
    "2.": "Coletores",
    "2-B": "Interface",
    "3.": "Coletores",
    "4.": "Coletores",
    "5.": "Servidor",
    "6.": "Servidor",
    "7.": "Agente",
    "8.": "Interface",
    "9.": "Servidor",
    "10.": "Projeto",
    "11.": "Projeto",
    "12.": "Projeto",
    "13.": "Agente",
    "14.": "Coletores",
}

# Sections that are ORIGIN DRAWERS, not themes: their items are redistributed
# by keyword. Any other section keeps its own theme.
SECOES_PROCEDENCIA = ("0.", "15.")

# Display order of the themes. The most viewed first.
ORDEM_TEMA = [
    "Interface",
    "Coletores",
    "Agente",
    "Servidor",
    "Projeto",
    "Sem tema definido",
]

# Keyword classification, applied ONLY to the items of the origin drawers.
# Order matters: the first match wins, so the most specific comes first. A
# classification error here is visible (the item shows in the wrong theme)
# and not silent (the item disappears), which is the right trade-off.
TEMA_PALAVRAS = [
    ("Projeto",
     r"\brpm\b|pypi|\bobs\b|pacote|empacota|\.spec|release|versionamento|"
     r"changelog|\bteste|pytest|flake8|pylint|\blint\b|\bci\b|cobertura|"
     r"regress|document|readme|roadmap|manual|diagrama|\buml\b|"
     r"captura de tela|\.md\b|backlog|tabela de acompanhamento"),
    ("Interface",
     r"\btela|coluna|bot[ao]|\baba\b|arvore|[aá]rvore|badge|filtro|laudo|manager|"
     r"\bux\b|interface|icone|[íi]cone|legenda|tooltip|layout|dashboard|render|"
     r"emoji|navega|calend|exibi|clic|grafic|gr[áa]fic"),
    ("Coletores",
     r"sonda|probe|ebpf|kprobe|tracepoint|co-re|libbpf|\bbcc\b|coleta|captur|"
     r"kernel|rootkit|syscall|finding|achado|deteccao|detec[cç]|correlac|"
     r"correla[cç]|timeline|linha do tempo"),
    ("Servidor",
     r"servidor|ingest|dashboard|autentica|\bauth\b|\btls\b|https|certificad|"
     r"\btoken\b|allowlist|senha|\bca\b|frota"),
    ("Agente",
     r"agente|daemon|outbox|heartbeat|check.?in|reten[cç]|limpeza|\blog\b|"
     r"alerta|telegram|chaos|caos|fila|comando|ocioso"),
]

# Bold block without an ID: the generator was BLIND to it until 2026-08-20,
# and so the capture navigation decided on 2026-08-14 never showed in the
# table. Now it shows in a section of its own, marked, instead of vanishing.
BLOCO_SOLTO = re.compile(r"^\*\*([^*].{12,})\*\*\s*:?\s*$")
# Internal labels of an item (not items): "**Why:**", "**Peso**", etc.
ROTULO_INTERNO = re.compile(
    r"^(why|how to apply|motivo|nota|aten[cç][aã]o|peso|regra|decis[aã]o|"
    r"argumento|proposta|ressalva|dire[cç][aã]o|a[cç][aã]o aqui|consequ|"
    r"padr[aã]o definido|antes de implementar|verificado|status)", re.I)

ITEM = re.compile(r"^(\s*)-\s+\*\*\[(OK|PARC|DIREC|ADIADO|FORA|REGRA|--)\]\*\*\s+(.*)$")
ID_JA = re.compile(r"^`([A-Z]{1,2}-\d{3})`\s+")
SECAO = re.compile(r"^##\s+(.*)$")
SUBSECAO = re.compile(r"^###\s+(.*)$")
# Dependency declared in the item itself: "(dep: C-001, F-014)". It stays in
# the backlog, next to the item, because a dependency is a property OF the
# item: kept in a separate list, it would go stale without anyone noticing.
DEP = re.compile(r"\(dep:\s*([A-Z]{1,2}-\d{3}(?:\s*,\s*[A-Z]{1,2}-\d{3})*)\)")


LEGENDA = """## Legenda

**Letra do ID: a ORIGEM da demanda** (D-023). A separacao existe porque as tres
nascentes tem cadencias incompativeis, e a infinita sufocaria as finitas se
vivessem na mesma lista.

| Letra | Gaveta | Nasce de | Comportamento |
|---|---|---|---|
| `F` | **Ferramenta** | uso, bug, divida tecnica, UX, documentacao | finito, diminui quando se trabalha |
| `C` | **Capacidade** | visao de produto, arquitetura, coleta nova | finito, muda a fundacao |
| `AM` | **Ameaca** | analise de ameaca externa (acervo proprio) | INFINITO, cresce sozinho |

**Estado do item:**

| Estado | Significa |
|---|---|
| concluido | Feito e verificado |
| parcial | Comecado, falta parte declarada no item |
| aberto | Nao comecou |
| so direcionar | A ferramenta APONTA o caminho, nao executa (D-028, D-031) |
| adiado | Correto, mas atras de outro item |
| fora de escopo | Decidido NAO fazer, com a decisao que tirou |
| regra permanente | Nao e tarefa: e regra que vale sempre |

**Colunas de dependencia:**

- **Depende de**: precisa daqueles itens prontos antes. Se algum estiver aberto,
  este nao esta pronto para comecar.
- **Destrava**: o que passa a ser possivel quando este fechar. Numero alto aqui
  significa gargalo, e gargalo merece prioridade mesmo sendo pequeno.

---

"""


def gaveta(secao):
    """Find the drawer (F or C) from the section number."""
    for prefixo, g in GAVETA_POR_SECAO.items():
        if secao.strip().startswith(prefixo):
            return g
    return "F"


def tema(item):
    """
    Subject of the item, for the VIEW. Changes nothing in the backlog.

    A theme section decides: it is the classification the author gave. An
    origin section (0 and 15) says no subject, so the item is classified by
    its text. With no keyword match it falls into "Sem tema definido", which
    is visible on purpose: an unclassified item must be noticed.
    """
    s = item["secao"].strip()
    for prefixo in SECOES_PROCEDENCIA:
        if s.startswith(prefixo):
            # The name of the origin section is NOT used: "PENDENCIAS
            # ACUMULADAS ATE O RELEASE 1.0.0" contains "release", and that sent
            # the whole section 0 to packaging. Classifying by the drawer name
            # is classifying by the accident of its title.
            #
            # Three passes, from the most specific source to the most generic,
            # and the order matters. The FIRST LINE is the item declaring
            # itself, and weighs most: "Espacos vazios desperdicando altura de
            # tela no laudo" is interface, no doubt. The body is explanation,
            # and explanation mentions everything: that same item mentions
            # "durante o teste" and went to quality. So the body only decides
            # when the first line said nothing. The SUBSECTION TITLE comes
            # LAST for the same reason the section title is left out: it is the
            # name of a container, not of the item. The subsection "0.8 ABA
            # PROCESSES: correlacao EDR, documentacao e UX" sent to project (by
            # "documentacao") an item about adjustable columns in the Processes
            # tab.
            for fonte in (item["texto"],
                          item.get("corpo_todo") or "",
                          item["subsecao"]):
                for nome, padrao in TEMA_PALAVRAS:
                    if re.search(padrao, fonte, re.I):
                        return nome
            return "Sem tema definido"
    for prefixo, nome in TEMA_POR_SECAO.items():
        if s.startswith(prefixo):
            return nome
    return "Sem tema definido"


def rotulo_secao(secao):
    """Short name of the origin section, for the Origem column."""
    s = re.sub(r"\s*\[.*?\]\s*", "", secao).strip()
    return re.sub(r"\s+", " ", s)[:34]


def limpa(texto):
    """Readable text in a cell: no markup and without breaking the column."""
    # The dependency has its own column; repeating it in the text only wastes
    # space.
    t = DEP.sub("", texto)
    t = re.sub(r"\*\*|~~", "", t)
    t = t.replace("`", "").replace("|", "/").replace("\n", " ")
    return re.sub(r"\s+", " ", t).strip()


def ler_itens(caminho):
    """
    Walk the backlog and return one record per marked line.

    ALSO returns the bold blocks without an ID. Until 2026-08-20 they were
    simply ignored, and decided content stayed out of the view used to steer
    the project. Now they come out in a section of their own: better to show
    marked as unclassified than not to show.
    """
    itens = []
    soltos = []
    secao = ""
    subsecao = ""
    with io.open(caminho, encoding="utf-8") as fh:
        linhas = fh.readlines()

    for n, linha in enumerate(linhas):
        m = SECAO.match(linha)
        if m:
            secao = m.group(1).strip()
            subsecao = ""
            continue
        m = SUBSECAO.match(linha)
        if m:
            subsecao = m.group(1).strip()
            continue
        m = ITEM.match(linha.rstrip("\n"))
        if not m:
            # Loose block: only in the numbered sections. The appendices (A to
            # I) are decision records and project notes, not a work queue.
            b = BLOCO_SOLTO.match(linha.rstrip("\n"))
            if b and secao and secao[0].isdigit():
                titulo = b.group(1).strip()
                if not ROTULO_INTERNO.match(titulo):
                    soltos.append({"linha": n + 1, "texto": titulo,
                                   "secao": secao, "subsecao": subsecao})
            continue
        corpo = m.group(3)
        existente = ID_JA.match(corpo)
        deps = DEP.search(corpo)
        # Continuation of the item, for the theme CLASSIFICATION only. A
        # multi-line item often states its subject only from the second line
        # on, and classifying by the first line sent those items to "Sem tema
        # definido" for no reason.
        corpo_todo = [corpo]
        for adiante in linhas[n + 1:]:
            texto_adiante = adiante.rstrip("\n")
            if (ITEM.match(texto_adiante) or SECAO.match(adiante)
                    or SUBSECAO.match(adiante) or BLOCO_SOLTO.match(texto_adiante)):
                break
            corpo_todo.append(texto_adiante)
        itens.append({
            "corpo_todo": " ".join(corpo_todo),
            "linha": n,
            "indent": m.group(1),
            "estado": m.group(2),
            "id": existente.group(1) if existente else None,
            "texto": corpo[existente.end():] if existente else corpo,
            "secao": secao,
            "subsecao": subsecao,
            "dep": [d.strip() for d in deps.group(1).split(",")] if deps else [],
        })
    return itens, soltos, linhas


def carimbar(itens, linhas, caminho):
    """Write the IDs back into the backlog, keeping the existing ones."""
    contador = {}
    for item in itens:
        if item["id"]:
            g, num = item["id"].split("-")
            contador[g] = max(contador.get(g, 0), int(num))

    novos = 0
    for item in itens:
        if item["id"]:
            continue
        g = gaveta(item["secao"])
        contador[g] = contador.get(g, 0) + 1
        item["id"] = "%s-%03d" % (g, contador[g])
        linhas[item["linha"]] = "%s- **[%s]** `%s` %s\n" % (
            item["indent"], item["estado"], item["id"], item["texto"].rstrip())
        novos += 1

    if novos:
        with io.open(caminho, "w", encoding="utf-8") as fh:
            fh.writelines(linhas)
    return novos


def gerar(itens, soltos, saida, origem):
    """
    Write the tracking table: ONE queue, in execution order.

    [2026-08-20] The previous version had a long legend, an overview,
    progress bars per theme, a "logical order" list split by theme, another of
    blocked items, and then one table per theme. The same item showed in three
    places, and finding one required knowing which section it had fallen
    into. The request was direct: one large table, in the order of the next
    to run, saying what it depends on and what it unblocks. That is all a
    queue needs to answer.
    """
    hoje = datetime.date.today().isoformat()
    for i in itens:
        i["tema"] = tema(i)

    total = dict((e, 0) for e in ESTADOS)
    for i in itens:
        total[i["estado"]] += 1

    # What each item unblocks. An item with many dependents blocks others,
    # and a small blocking item deserves priority over a large isolated one.
    destrava = {}
    por_id = dict((i["id"], i) for i in itens if i["id"])
    for i in itens:
        for d in i["dep"]:
            destrava.setdefault(d, []).append(i["id"])

    abertos = [i for i in itens if i["estado"] in ("--", "PARC")]
    prontos, travados = [], []
    for i in abertos:
        pendentes = [d for d in i["dep"]
                     if d in por_id and por_id[d]["estado"] in ("--", "PARC")]
        i["espera"] = pendentes
        (travados if pendentes else prontos).append(i)

    # Queue order: first what can already start, and within it what unblocks
    # most. Then what waits on something, which only enters the queue when
    # the dependency is done.
    prontos.sort(key=lambda i: (-len(destrava.get(i["id"], [])),
                                ORDEM_TEMA.index(i["tema"])
                                if i["tema"] in ORDEM_TEMA else 99,
                                i["linha"]))
    travados.sort(key=lambda i: (len(i["espera"]), i["linha"]))

    out = []
    out.append("# Tabela de acompanhamento\n\n")
    out.append("> **GERADO AUTOMATICAMENTE em %s. Nao editar a mao.**\n" % hoje)
    out.append("> Fonte: `%s`\n" % origem)
    out.append("> Regenerar: `python3 tools/gerar_tabela_backlog.py`\n>\n")
    out.append("> O backlog detalhado e a FONTE; esta tabela e uma vista dele.\n")
    out.append("> Editar aqui cria duas versoes do mesmo fato.\n\n")

    out.append("**Aberto: %d** (%d prontos para comecar, %d esperando outro "
               "item)  |  **Concluido: %d**  |  **Total: %d**\n\n"
               % (len(abertos), len(prontos), len(travados),
                  total["OK"], len(itens)))

    out.append("Letra do ID: `F` ferramenta, `C` capacidade, `AM` ameaca "
               "(D-023). Tema: onde o trabalho acontece.\n\n")

    # ------------------------------------------------------------------
    # THE QUEUE
    # ------------------------------------------------------------------
    out.append("## A fila: proximo a executar primeiro\n\n")
    out.append("Ordenado por quanto cada item DESTRAVA. Os que esperam outro\n")
    out.append("item vem no fim, e so entram na fila quando a espera sair.\n\n")
    out.append("> **Cuidado ao ler:** \"depende de\" vazio significa dependencia\n")
    out.append("> **nao declarada**, e nao dependencia inexistente. So o que foi\n")
    out.append("> escrito como `(dep: ...)` no backlog e conhecido.\n\n")
    out.append("| # | ID | Tema | Item | Depende de | Libera |\n"
               "|---:|---|---|---|---|---|\n")
    pos = 0
    for i in prontos:
        pos += 1
        alvo = destrava.get(i["id"], [])
        out.append("| %d | `%s` | %s | %s | - | %s |\n"
                   % (pos, i["id"] or "-", i["tema"], limpa(i["texto"])[:110],
                      ", ".join("`%s`" % a for a in alvo) or "-"))
    for i in travados:
        pos += 1
        alvo = destrava.get(i["id"], [])
        out.append("| %d | `%s` | %s | %s | %s | %s |\n"
                   % (pos, i["id"] or "-", i["tema"], limpa(i["texto"])[:110],
                      ", ".join("`%s`" % d for d in i["espera"]),
                      ", ".join("`%s`" % a for a in alvo) or "-"))
    out.append("\n")

    # ------------------------------------------------------------------
    # UNCLASSIFIED: what the generator saw but could not count
    # ------------------------------------------------------------------
    if soltos:
        out.append("## Fora da fila: blocos sem ID\n\n")
        out.append("Escrito no backlog em bloco de negrito, **sem o formato de\n")
        out.append("item**, e por isso fora da fila acima. Ate 2026-08-20 estes\n")
        out.append("blocos eram ignorados, e decisao registrada podia nunca\n")
        out.append("aparecer aqui.\n\n")
        out.append("> **Para trazer um para a fila:** reescrever no backlog como\n")
        out.append("> `- **[--]** texto` e rodar `--stamp`, que atribui o ID.\n\n")
        out.append("**Total: %d blocos.**\n\n" % len(soltos))
        out.append("| Linha | Bloco | Secao de origem |\n|---:|---|---|\n")
        for b in sorted(soltos, key=lambda x: x["linha"]):
            out.append("| %d | %s | %s |\n"
                       % (b["linha"], limpa(b["texto"])[:96],
                          rotulo_secao(b["secao"])))
        out.append("\n")

    # ------------------------------------------------------------------
    # DONE: out of the way, but not deleted
    # ------------------------------------------------------------------
    feitos = [i for i in itens if i["estado"] not in ("--", "PARC")]
    if feitos:
        out.append("## Fechados\n\n")
        out.append("Fora da fila de propriedade: quem dirige o projeto olha o\n")
        out.append("que falta. Ficam aqui porque apagar o registro do que foi\n")
        out.append("feito e como perder o historico.\n\n")
        out.append("| ID | Tema | Estado | Item |\n|---|---|---|---|\n")
        for i in sorted(feitos, key=lambda i: (ESTADOS.index(i["estado"]),
                                               i["linha"])):
            out.append("| `%s` | %s | %s | %s |\n"
                       % (i["id"] or "-", i["tema"], ROTULO[i["estado"]],
                          limpa(i["texto"])[:110]))
        out.append("\n")

    with io.open(saida, "w", encoding="utf-8") as fh:
        fh.write("".join(out))
    return len(itens)


def usage():
    """Show the usage help."""
    print("Uso: gerar_tabela_backlog.py [--stamp] [--backlog X] [--saida Y]")
    print("  --stamp    escreve os IDs de volta no backlog (uma vez)")
    print("  --backlog  caminho do backlog (padrao: %s)" % BACKLOG)
    print("  --saida    caminho da tabela (padrao: %s)" % SAIDA)
    print("  --version  mostra a versao")
    sys.exit(0)


def main():
    """Main flow."""
    backlog = BACKLOG
    saida = SAIDA
    stamp = False

    args = sys.argv[1:]
    while args:
        a = args.pop(0)
        if a == "--stamp":
            stamp = True
        elif a == "--backlog":
            backlog = args.pop(0)
        elif a == "--saida":
            saida = args.pop(0)
        elif a in ("--help", "-h"):
            usage()
        elif a in ("--version", "-v"):
            print("gerar_tabela_backlog.py versao 1.0")
            sys.exit(0)
        else:
            print("Opcao desconhecida: %s" % a)
            sys.exit(2)

    if not os.path.exists(backlog):
        print("Backlog nao encontrado: %s" % backlog)
        sys.exit(1)

    itens, soltos, linhas = ler_itens(backlog)
    if stamp:
        novos = carimbar(itens, linhas, backlog)
        print("IDs novos carimbados no backlog: %d" % novos)
        itens, soltos, linhas = ler_itens(backlog)

    n = gerar(itens, soltos, saida, backlog)
    print("Tabela gerada: %s (%d itens)" % (saida, n))


if __name__ == "__main__":
    main()
