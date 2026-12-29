#!/usr/bin/python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tools/gerar_tabela_backlog.py
# USAGE: gerar_tabela_backlog.py [--stamp] [--backlog CAMINHO]... [--saida CAMINHO]
# DESCRIPTION: Generates the tracking table, by version, from the item files.
#
#              Since 2026-12-24 the items live in three files, one per question:
#              what is missing in 2.1, the scope of 3.0, and what was already
#              released. In all three, the level 2 title is the version (or
#              group) and the level 3 title is the section the item came from.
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

PASTA = "../sys-inspector-internal/planejamento/"
BACKLOG = [PASTA + "backlog-2.1.md", PASTA + "escopo-3.0-premium.md",
           PASTA + "historico-de-itens.md"]
SAIDA = PASTA + "tabela-acompanhamento.md"

# Recognized states, from done to not started. This order is also the display
# order within each theme.
ESTADOS = ["OK", "PRONTO", "PARC", "DIREC", "ADIADO", "FORA", "--", "REGRA"]

ROTULO = {
    "OK": "concluido",
    "PRONTO": "pronto, a espera da publicacao",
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

ITEM = re.compile(r"^(\s*)-\s+\*\*\[(OK|PRONTO|PARC|DIREC|ADIADO|FORA|REGRA|--)\]\*\*\s+(.*)$")
ID_JA = re.compile(r"^`([A-Z]{1,3}-\d{3})`\s+")
SECAO = re.compile(r"^##\s+(.*)$")
SUBSECAO = re.compile(r"^###\s+(.*)$")
# Dependency declared in the item itself: "(dep: C-001, F-014)". It stays in
# the backlog, next to the item, because a dependency is a property OF the
# item: kept in a separate list, it would go stale without anyone noticing.
DEP = re.compile(r"\(dep:\s*([A-Z]{1,2}-\d{3}(?:\s*,\s*[A-Z]{1,2}-\d{3})*)\)")

# Where a fix was found, once the code of a version is approved and the work on
# the next one starts: "(nasceu na 3.0: 2026-12-30, grupos de hosts)". The item
# still belongs to the version it is written under; the mark only says that it
# appeared later, during the work on the other one.
NASCEU = re.compile(r"\(nasceu na (\d+\.\d+)([^)]*)\)", re.I)
NASCEU_COM_DATA = re.compile(r"^: \d{4}-\d{2}-\d{2}, \S")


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
    t = NASCEU.sub("", DEP.sub("", texto))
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
    grupo = ""
    secao = ""
    subsecao = ""
    with io.open(caminho, encoding="utf-8") as fh:
        linhas = fh.readlines()

    for n, linha in enumerate(linhas):
        m = SECAO.match(linha)
        if m:
            grupo = m.group(1).strip()
            secao = ""
            continue
        m = SUBSECAO.match(linha)
        if m:
            secao = m.group(1).strip()
            continue
        m = ITEM.match(linha.rstrip("\n"))
        if not m:
            # Loose block: only in the numbered sections.
            b = BLOCO_SOLTO.match(linha.rstrip("\n"))
            if b and secao and secao[0].isdigit():
                titulo = b.group(1).strip()
                if not ROTULO_INTERNO.match(titulo):
                    soltos.append({"linha": n + 1, "texto": titulo,
                                   "arquivo": caminho,
                                   "secao": secao, "subsecao": subsecao})
            continue
        corpo = m.group(3)
        existente = ID_JA.match(corpo)
        deps = DEP.search(corpo)
        nasceu = NASCEU.search(corpo)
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
            "arquivo": caminho,
            "grupo": grupo,
            "linha": n,
            "indent": m.group(1),
            "estado": m.group(2),
            "id": existente.group(1) if existente else None,
            "texto": corpo[existente.end():] if existente else corpo,
            "secao": secao,
            "subsecao": subsecao,
            "dep": [d.strip() for d in deps.group(1).split(",")] if deps else [],
            "nasceu": nasceu.group(1) + nasceu.group(2) if nasceu else "",
            "marca_errada": bool(nasceu) and not NASCEU_COM_DATA.match(nasceu.group(2)),
        })
    return itens, soltos, linhas


def ler_todos(caminhos):
    """Items and loose blocks of every file, in the given order, and the lines of each file."""
    itens, soltos, linhas = [], [], {}
    for caminho in caminhos:
        dele, soltos_dele, linhas[caminho] = ler_itens(caminho)
        itens += dele
        soltos += soltos_dele
    return itens, soltos, linhas


def repetidos(itens):
    """IDs written in more than one item: the item was copied to another file instead of moved."""
    vistos, duas = set(), []
    for i in itens:
        if i["id"] and i["id"] in vistos:
            duas.append(i["id"])
        vistos.add(i["id"])
    return duas


def carimbar(itens, linhas):
    """Write the IDs back into the files. The number continues from the highest one of all files."""
    contador = {}
    for item in itens:
        if item["id"]:
            g, num = item["id"].split("-")
            contador[g] = max(contador.get(g, 0), int(num))

    mudou = set()
    novos = 0
    for item in itens:
        # A released item without an ID is an old record: numbering it now
        # would spend a number and say nothing.
        if item["id"] or item["estado"] == "OK":
            continue
        g = gaveta(item["secao"])
        contador[g] = contador.get(g, 0) + 1
        item["id"] = "%s-%03d" % (g, contador[g])
        linhas[item["arquivo"]][item["linha"]] = "%s- **[%s]** `%s` %s\n" % (
            item["indent"], item["estado"], item["id"], item["texto"].rstrip())
        mudou.add(item["arquivo"])
        novos += 1

    for caminho in mudou:
        with io.open(caminho, "w", encoding="utf-8", newline="\n") as fh:
            fh.writelines(linhas[caminho])
    return novos


def _linha_da_fila(pos, i, destrava):
    """One row of the queue: what the item waits for and what it unblocks."""
    return "| %d | `%s` | %s | %s | %s | %s | %s | %s |\n" % (
        pos, i["id"] or "-", ROTULO[i["estado"]], i["tema"], limpa(i["texto"])[:110], i["nasceu"] or "-",
        ", ".join("`%s`" % d for d in i["espera"]) or "-",
        ", ".join("`%s`" % a for a in destrava.get(i["id"], [])) or "-")


def gerar(itens, soltos, saida, origens):
    """
    Write the tracking table: one queue per version, then what was released.

    [2026-08-20] A single queue in execution order replaced the long legend
    and the repeated lists. [2026-12-24] The queue is split by version,
    because items of 2.1 and of 3.0 in the same list hid what is missing to
    release.
    """
    hoje = datetime.date.today().isoformat()
    grupos = []
    for i in itens:
        i["tema"] = tema(i)
        if i["grupo"] not in grupos:
            grupos.append(i["grupo"])

    # What each item unblocks. An item with many dependents blocks others,
    # and a small blocking item deserves priority over a large isolated one.
    destrava = {}
    por_id = dict((i["id"], i) for i in itens if i["id"])
    for i in itens:
        for d in i["dep"]:
            destrava.setdefault(d, []).append(i["id"])
    for i in itens:
        i["espera"] = [d for d in i["dep"]
                       if d in por_id and por_id[d]["estado"] in ("--", "PARC")]

    fila = [i for i in itens if i["estado"] in ("--", "PRONTO", "PARC", "ADIADO", "REGRA", "DIREC")]
    feitos = [i for i in itens if i["estado"] in ("OK", "FORA")]

    out = ["# Tabela de acompanhamento\n\n",
           "> **GERADO AUTOMATICAMENTE em %s. Nao editar a mao.**\n" % hoje,
           "> Fonte: %s\n" % ", ".join("`%s`" % os.path.basename(o) for o in origens),
           "> Regenerar: `python3 tools/gerar_tabela_backlog.py`\n\n",
           "Letra do ID: `F` ferramenta, `C` capacidade, `AM` ameaca (D-023). \"Depende de\" vazio\n",
           "significa dependencia nao declarada: so entra aqui a que foi escrita como `(dep: ...)`.\n\n",
           "\"Nasceu na\": versao em cujo trabalho a correcao apareceu, depois de aprovado o codigo da versao do grupo.\n\n",
           "## Resumo\n\n| Grupo | Abertos ou em parte | Outros | Concluidos | Nasceram em outra versao |\n"
           "|---|---:|---:|---:|---:|\n"]
    for g in grupos:
        deles = [i for i in itens if i["grupo"] == g]
        ab = len([i for i in deles if i["estado"] in ("--", "PARC")])
        ok = len([i for i in deles if i["estado"] == "OK"])
        out.append("| %s | %d | %d | %d | %d |\n" % (
            g, ab, len(deles) - ab - ok, ok, len([i for i in deles if i["nasceu"]])))
    out.append("| **Total** | %d | %d | %d | %d |\n\n" % (
        len([i for i in itens if i["estado"] in ("--", "PARC")]),
        len([i for i in itens if i["estado"] not in ("--", "PARC", "OK")]),
        len([i for i in itens if i["estado"] == "OK"]), len([i for i in itens if i["nasceu"]])))

    # Queue order: first what can already start, and within it what unblocks
    # most. Then what waits on something.
    for g in grupos:
        deles = [i for i in fila if i["grupo"] == g]
        if not deles:
            continue
        deles.sort(key=lambda i: (len(i["espera"]), -len(destrava.get(i["id"], [])),
                                  ORDEM_TEMA.index(i["tema"]), i["linha"]))
        out.append("## %s\n\n" % g)
        out.append("| # | ID | Estado | Tema | Item | Nasceu na | Depende de | Libera |\n"
                   "|---:|---|---|---|---|---|---|---|\n")
        for pos, i in enumerate(deles, 1):
            out.append(_linha_da_fila(pos, i, destrava))
        out.append("\n")

    if soltos:
        out.append("## Blocos sem ID\n\nPara trazer um para a fila: reescrever como `- **[--]** texto` e rodar\n"
                   "`--stamp`, que atribui o ID.\n\n| Arquivo | Linha | Bloco |\n|---|---:|---|\n")
        for b in soltos:
            out.append("| %s | %d | %s |\n" % (os.path.basename(b["arquivo"]), b["linha"], limpa(b["texto"])[:96]))
        out.append("\n")

    for g in grupos:
        deles = [i for i in feitos if i["grupo"] == g]
        if not deles:
            continue
        out.append("## Concluidos: %s\n\n| ID | Tema | Estado | Item | Nasceu na |\n"
                   "|---|---|---|---|---|\n" % g)
        for i in deles:
            out.append("| `%s` | %s | %s | %s | %s |\n" % (
                i["id"] or "-", i["tema"], ROTULO[i["estado"]], limpa(i["texto"])[:110], i["nasceu"] or "-"))
        out.append("\n")

    with io.open(saida, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("".join(out).rstrip("\n") + "\n")
    return len(itens)


def usage():
    """Show the usage help."""
    print("Uso: gerar_tabela_backlog.py [--stamp] [--backlog X]... [--saida Y]")
    print("  --stamp    escreve os IDs de volta nos arquivos (uma vez)")
    print("  --backlog  arquivo de itens, pode repetir (padrao: %s)" % ", ".join(BACKLOG))
    print("  --saida    caminho da tabela (padrao: %s)" % SAIDA)
    print("  --version  mostra a versao")
    sys.exit(0)


def main():
    """Main flow."""
    backlog = []
    saida = SAIDA
    stamp = False

    args = sys.argv[1:]
    while args:
        a = args.pop(0)
        if a == "--stamp":
            stamp = True
        elif a == "--backlog":
            backlog.append(args.pop(0))
        elif a == "--saida":
            saida = args.pop(0)
        elif a in ("--help", "-h"):
            usage()
        elif a in ("--version", "-v"):
            print("gerar_tabela_backlog.py versao 2.1")
            sys.exit(0)
        else:
            print("Opcao desconhecida: %s" % a)
            sys.exit(2)

    backlog = backlog or BACKLOG
    for caminho in backlog:
        if not os.path.exists(caminho):
            print("Arquivo de itens nao encontrado: %s" % caminho)
            sys.exit(1)

    itens, soltos, linhas = ler_todos(backlog)
    duas = repetidos(itens)
    if duas:
        print("ID em mais de um item: %s" % ", ".join(duas))
        sys.exit(1)
    erradas = [i["id"] or "linha %d" % (i["linha"] + 1) for i in itens if i["marca_errada"]]
    if erradas:
        print("Marca de origem sem data ou sem o trabalho em que apareceu: %s" % ", ".join(erradas))
        print("Forma: (nasceu na 3.0: AAAA-MM-DD, trabalho em que apareceu)")
        sys.exit(1)
    if stamp:
        novos = carimbar(itens, linhas)
        print("IDs novos carimbados: %d" % novos)
        itens, soltos, linhas = ler_todos(backlog)

    n = gerar(itens, soltos, saida, backlog)
    print("Tabela gerada: %s (%d itens)" % (saida, n))


if __name__ == "__main__":
    main()
