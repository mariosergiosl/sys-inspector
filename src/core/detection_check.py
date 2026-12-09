# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/detection_check.py
# DESCRIPTION: Afere o termometro: compara o que o cenario GEROU com o que a
#              captura ENXERGOU.
#
# WHY:         O chaos_maker e o instrumento com que se mede se a deteccao
#              funciona. Um instrumento que nunca e aferido nao mede nada: se um
#              artefato deixa de ser detectado, o resultado continua parecendo
#              normal, e a conclusao errada e indistinguivel da certa.
#
#              A conferencia precisa comparar contra a REALIDADE do host, e nao
#              contra o que o script diz ter feito. Um modulo do cenario pode
#              pular por falta de ferramenta (gcc, podman) e isso e legitimo; o
#              que nao pode e um artefato existir no host e a captura nao ve-lo.
#              Sao situacoes diferentes e o relatorio as separa, porque tratar
#              as duas como falha esconderia a unica que importa.
#
# NOTES:       Compativel com Python 3.6. So leitura.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging

LOG = logging.getLogger("DetectionCheck")

# Artefatos que o cenario cria, com o rotulo que a captura deveria atribuir a
# cada um. O rotulo vazio significa que basta o processo ser visto: nem todo
# artefato existe para disparar um sinal especifico, alguns existem para gerar
# carga ou ruido.
ARTEFATOS = (
    ("artifact_net.py", "", "trafego TCP/UDP/DNS"),
    ("artifact_fw.py", "", "conexoes bloqueadas por firewall"),
    ("artifact_io.py", "", "carga de disco"),
    ("artifact_unsafe.py", "UNSAFE", "biblioteca carregada de caminho gravavel"),
    ("artifact_zombie.py", "ZOMBIE", "processo zumbi"),
    ("artifact_fano.py", "", "simulacao de fanotify"),
    ("nice_test_low", "UNSAFE", "binario executado de caminho gravavel"),
    ("deleted_sleep", "DELETED", "binario apagado com o processo vivo"),
    ("kryptominer", "MINER", "assinatura de mineracao"),
    ("fake_edr", "EDR/AV", "processo que se apresenta como seguranca"),
    ("victim_loader", "", "processo congelado pelo falso EDR"),
    # [F-436] Sete sondas de baixa frequencia (MODULE 7.8 do cenario).
    ("probe_f436_execveat", "EXECVEAT", "execucao por descritor (memfd)", ""),
    ("probe_f436_kexec_file", "KEXEC_LOAD", "kexec_file_load de kernel do cenario", ""),
    ("probe_f436_setuid", "SETID_BIT", "bit setuid em arquivo do cenario", ""),
    ("probe_f436_uring_uffd", "KERNEL_PRIMITIVE", "io_uring e userfaultfd", ""),
    ("probe_f436_vm_writev", "MEM_ACCESS", "escrita na memoria de outro processo", ""),
    # [F-279, F-071] Tecnicas do catalogo Atomic Red Team (MODULE 7.9),
    # escritas no cenario, sem rodar os YAML do Atomic (D-036). A tecnica
    # esperada e conferida nos ACHADOS da captura, alem da marca.
    ("atomic_t1059_004_shell_reverso", "", "shell reverso para ouvinte local", "T1059.004"),
    ("atomic_t1548_001_setuid", "SETID_BIT", "setuid numa copia propria", "T1548.001"),
    ("si_chaos_renomeado", "", "utilitario renomeado (cp de /bin/sleep)", "T1036.003"),
    ("atomic_t1070_003_historico", "FILE_TRUNCATED", "historico do shell apagado", ""),
    ("atomic_t1070_006_data", "TIME_CHANGE", "data de arquivo alterada", ""),
    ("atomic_t1140_decodifica", "", "base64 decodificado para o shell", ""),
    ("atomic_t1552_004_chave", "", "chave privada falsa lida por programa alheio",
     "T1552.004"),
)

# Modulos que dependem de ferramenta externa. Ausente a ferramenta, o cenario
# pula o modulo e a ausencia do artefato NAO e falha de deteccao.
DEPENDENCIAS = {
    "artifact_unsafe.py": "gcc",
    "fake_edr": "gcc",
    "victim_loader": "gcc",
}

# Estados possiveis de cada artefato na conferencia.
OK = "ok"                    # existe no host e a captura viu
NAO_GERADO = "nao_gerado"    # nem o host tem: modulo pulado, nao e falha
NAO_VISTO = "nao_visto"      # existe no host e a captura NAO viu: FALHA
SEM_ROTULO = "sem_rotulo"    # a captura viu, mas nao atribuiu o sinal esperado


def available_tools(candidatas=None):
    """
    Quais ferramentas exigidas pelo cenario existem neste host.

    E o que permite dizer se um artefato faltou porque o modulo nao pode rodar
    ou porque simplesmente nao estava em execucao. Sem isso o relatorio atribui
    a ausencia a uma causa que pode nao ser a verdadeira.
    """
    # shutil.which: o shell por ferramenta nao tinha timeout e interpolava o
    # nome na linha de comando (AUD-024B).
    import shutil
    presentes = set()
    for ferramenta in (candidatas or set(DEPENDENCIAS.values())):
        if shutil.which(ferramenta):
            presentes.add(ferramenta)
    return presentes


def _artefato(item):
    """(nome, marca, descricao, tecnica) de uma linha de ARTEFATOS (3 ou 4 campos)."""
    nome, rotulo, descricao = item[:3]
    return nome, rotulo, descricao, (item[3] if len(item) > 3 else "")


def _descendentes(pid, arvore):
    """
    [UX-043] PIDs dos processos filhos e netos de pid na arvore capturada.
    O shell reverso do cenario e o /bin/sh aberto pelo script, nao o script.
    """
    filhos = {}
    for p, dados in (arvore or {}).items():
        if isinstance(dados, dict) and dados.get("ppid") is not None:
            filhos.setdefault(str(dados.get("ppid")), []).append(str(p))
    saida, fila = [], [str(pid)]
    while fila and len(saida) < 256:
        for f in filhos.get(fila.pop(0), []):
            if f not in saida:
                saida.append(f)
                fila.append(f)
    return saida


def _tecnica_vista(tecnica, pid, nome, achados, arvore=None):
    """
    [F-069] Algum achado da captura com a tecnica esperada e ligado ao
    artefato: pelo nome, pelo pid ou pelo pid de um descendente (UX-043).
    """
    import json
    pids = [pid] if pid is not None else []
    if pid is not None and arvore:
        pids += _descendentes(pid, arvore)
    for f in achados or []:
        if not isinstance(f, dict) or f.get("technique") != tecnica:
            continue
        texto = json.dumps(f, default=str)
        if nome in texto or any(_pid_no_achado(f, p) for p in pids):
            return True
    return False


def _pid_no_achado(achado, pid):
    """
    [AUD-138] O pid aparece no achado como valor (evidence.pid, related_pids
    ou "pid N" no alvo), e nao como pedaco de outro numero: 12 nao casa 1234.
    """
    import re
    alvo = str(pid)
    ev = achado.get("evidence") or {}
    if isinstance(ev, dict) and str(ev.get("pid")) == alvo:
        return True
    if alvo in [str(p) for p in (achado.get("related_pids") or [])]:
        return True
    return bool(re.search(r"\bpid %s\b" % re.escape(alvo), str(achado.get("target") or "")))


def check_detection(processos_do_host, arvore_capturada, ferramentas=None, achados=None):
    """
    Compara a realidade do host com o que a captura registrou.

    PARAMETER processos_do_host: texto com a listagem de processos do sistema
                                 (a saida de `ps -eo pid,args`), usada como
                                 verdade de referencia.
    PARAMETER arvore_capturada: dict pid -> dados do processo, como a captura
                                produziu.
    PARAMETER ferramentas: conjunto de ferramentas presentes no host. Sem ele, a
                           ausencia de um artefato compilado e atribuida a falta
                           da ferramenta mesmo quando ela existe, o que aponta a
                           causa errada.

    Retorna a lista de resultados por artefato e um resumo. Falha e apenas
    NAO_VISTO e SEM_ROTULO: sao os casos em que o host tem o artefato e a
    ferramenta nao o representa corretamente.
    """
    resultados = []

    for item in ARTEFATOS:
        nome, rotulo_esperado, descricao, tecnica = _artefato(item)
        no_host = nome in (processos_do_host or "")

        visto, pid_visto = None, None
        for pid, dados in (arvore_capturada or {}).items():
            if isinstance(dados, dict) and nome in (dados.get("cmd") or ""):
                visto, pid_visto = dados, pid
                break

        # [UX-043] faltou: o que a captura nao trouxe ("marca", "tecnica" ou os
        # dois), para a tela dizer o que esperava em vez de "(esperava )".
        faltou = []
        if not no_host:
            estado = NAO_GERADO
        elif visto is None:
            estado = NAO_VISTO
        else:
            if rotulo_esperado and rotulo_esperado not in (visto.get("context_tags") or []):
                faltou.append("marca")
            if tecnica and achados is not None and not _tecnica_vista(
                    tecnica, pid_visto, nome, achados, arvore_capturada):
                # [F-069] A marca existe, mas o achado com a tecnica esperada nao.
                faltou.append("tecnica")
            estado = SEM_ROTULO if faltou else OK

        resultados.append({
            "artifact": nome,
            "description": descricao,
            "expected_label": rotulo_esperado,
            "expected_technique": tecnica,
            "requires": DEPENDENCIAS.get(nome, ""),
            "tool_missing": bool(DEPENDENCIAS.get(nome)
                                 and ferramentas is not None
                                 and DEPENDENCIAS[nome] not in ferramentas),
            "state": estado,
            "faltou": faltou,
            "score": (visto or {}).get("anomaly_score", 0),
            "labels": list((visto or {}).get("context_tags") or []),
        })

    falhas = [r for r in resultados if r["state"] in (NAO_VISTO, SEM_ROTULO)]
    return {
        "results": resultados,
        "failures": falhas,
        "summary": {
            "ok": sum(1 for r in resultados if r["state"] == OK),
            "skipped": sum(1 for r in resultados if r["state"] == NAO_GERADO),
            "missed": sum(1 for r in resultados if r["state"] == NAO_VISTO),
            "unlabelled": sum(1 for r in resultados if r["state"] == SEM_ROTULO),
            "total": len(resultados),
        },
    }


def o_que_faltou(r, idioma=None):
    """
    [UX-043] Texto do que a captura nao trouxe para um artefato visto: a
    marca no processo, o achado com a tecnica ATT&CK, ou os dois.
    """
    from src.core.i18n import t
    faltou = r.get("faltou")
    if faltou is None:  # resultado gravado antes do campo existir
        faltou = ["marca"] if r.get("expected_label") else ["tecnica"]
    partes = []
    if "marca" in faltou and r.get("expected_label"):
        partes.append(t("a marca %s no processo", idioma) % r["expected_label"])
    if "tecnica" in faltou and r.get("expected_technique"):
        partes.append(t("um achado %s ligado ao processo ou a um filho dele", idioma)
                      % r["expected_technique"])
    return t(" e ", idioma).join(partes) or "?"


def format_report(conferencia):
    """Relatorio em texto, para rodar por ssh sem depender de interface."""
    linhas = ["%-22s %-12s %-10s %s" % ("ARTEFATO", "ESTADO", "SINAL", "OBSERVACAO")]
    simbolos = {OK: "ok", NAO_GERADO: "nao gerado", NAO_VISTO: "NAO VISTO",
                SEM_ROTULO: "SEM SINAL"}

    for r in conferencia["results"]:
        observacao = r["description"]
        if r["state"] == NAO_GERADO and r["tool_missing"]:
            observacao = "modulo pulado: este host nao tem %s" % r["requires"]
        elif r["state"] == NAO_GERADO and r["requires"]:
            observacao = ("nao estava em execucao na janela da captura "
                          "(%s existe neste host)" % r["requires"])
        elif r["state"] == NAO_GERADO:
            observacao = "nao estava em execucao na janela da captura"
        elif r["state"] == SEM_ROTULO:
            observacao = ("esperava %s, veio %s"
                          % (o_que_faltou(r), r["labels"] or "nada"))
        linhas.append("%-22s %-12s %-10s %s"
                      % (r["artifact"], simbolos[r["state"]],
                         r["expected_label"] or "-", observacao))

    s = conferencia["summary"]
    linhas.append("")
    linhas.append("%d detectados, %d pulados por falta de ferramenta, "
                  "%d NAO VISTOS, %d sem o sinal esperado (de %d)"
                  % (s["ok"], s["skipped"], s["missed"], s["unlabelled"],
                     s["total"]))
    if not conferencia["failures"]:
        linhas.append("Termometro aferido: nada que o host tem passou batido.")
    return "\n".join(linhas)
