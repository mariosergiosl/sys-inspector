# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/modulos_do_kernel.py
# DESCRIPTION: [F-579] Two questions about the loaded kernel modules, each with its own proof.
#
#              1. Did this module enter the kernel after the boot? Only the comparison of
#                 two captures of the same boot answers: absent in one, present in the other.
#              2. Does the loaded module come from a file of an installed package? Asked
#                 for every module, whatever the date.
#
# THE DATE:    Until 2.0.3 the date of the folder /sys/module/<name> was taken as the load
#              time. It is the instant the kernel created the inode of the folder in its
#              cache (fs/kernfs/inode.c, set_default_inode_attr): when the cache is dropped
#              the folder is created again with the date of now, and root can set it with
#              touch. It never proves a load, neither at boot nor after it.
#
# NOTES:       Compatible with Python 3.6. Read-only on the host; the state is one file in the
#              folder of the agent.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import time

from src.core.vigilancia import M_ACEITO, M_PERMITIDO
from src.core.findings import (Finding, SEV_MEDIUM, SEV_LOW, SRC_HEURISTIC, CONF_CONFIRMED,
                               CONF_PROBABLE, CUSTODY_METADATA)

ESTADO = "modulos"
# Ceiling of modules with a finding of their own; the rest goes in one finding, with the list.
MAX_ACHADOS_FORA = 20
# More than this without a file, or different from it, is a package removed or updated after the boot.
MAX_DO_MESMO_CASO = 5
# Programs kept as the ones that loaded a module.
MAX_PROGRAMAS = 200
# Names written in a sentence; the evidence always has them all.
MAX_NO_TEXTO = 40


def _data(instante):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(instante))


def _no_texto(nomes):
    """Names of a sentence: the first ones and how many are missing, "(+N)"."""
    return ", ".join(nomes[:MAX_NO_TEXTO]) + (" (+%d)" % (len(nomes) - MAX_NO_TEXTO)
                                              if len(nomes) > MAX_NO_TEXTO else "")


# ------------------------------------------------------------------------------
# 1. ENTERED THE KERNEL AFTER THE BOOT
# ------------------------------------------------------------------------------
def eventos_de_carga(processos, entre_capturas, agora):
    """
    Module loads the probe saw since the previous capture: [{ts, pid, comm, modulos}].

    [F-797] The module_load probe gives the name of each module the kernel accepted (modulos).
    Where it could not be attached, the call says who loaded and when, not which module. A call
    the kernel refused loaded nothing, and is not here.
    """
    registros = [r for r in (entre_capturas or {}).get("registros") or [] if r.get("tipo") == "M"]
    aceitos = [r for r in registros if (r.get("marcas") or 0) & M_ACEITO]
    eventos = [{"ts": r.get("ts") or 0, "pid": r.get("pid"), "comm": r.get("comm") or "",
                "modulos": [r["arquivo"]] if aceitos and r.get("arquivo") else []}
               for r in aceitos or registros if "marcas" not in r or r["marcas"] & (M_ACEITO | M_PERMITIDO)]
    for pid, no in (processos or {}).items():
        if isinstance(no, dict) and no.get("kernel_module_loads"):
            nome = os.path.basename(((no.get("exe_path") or no.get("cmd") or "").split() or [""])[0])
            eventos.append({"ts": agora, "pid": no.get("pid", pid), "comm": nome, "na_janela": True,
                            "modulos": [str(m).split(" ", 1)[0] for m in no.get("modules_loaded") or []]})
    return eventos


def _programas(eventos):
    """
    "program (PID n, instant)" of each load, in order; in the window the probe gives no instant.
    Above MAX_PROGRAMAS, the last item says how many are missing.
    """
    vistos = []
    for e in sorted(eventos, key=lambda e: e["ts"]):
        quando = "" if e.get("na_janela") or not e["ts"] else ", " + _data(e["ts"])
        texto = "%s (PID %s%s)" % (e["comm"] or "?", e["pid"], quando)
        if texto not in vistos:
            vistos.append(texto)
    return vistos[:MAX_PROGRAMAS] + (["(+%d)" % (len(vistos) - MAX_PROGRAMAS)] if len(vistos) > MAX_PROGRAMAS else [])


def cargas_tardias(estado, nomes, agora, boot_id, longe_do_boot, eventos=()):
    """
    (new state, {module: proof}) of the modules proven to have entered after the boot.

    The first capture, another boot and a previous capture still within the slack of the
    boot are only a starting point: nothing is known about what came before them. A proven
    module stays proven while it is loaded, in the same boot.
    """
    nomes = set(nomes)
    mesmo = bool(boot_id) and estado.get("boot_id") == boot_id
    if not nomes:
        # The list could not be read: neither a new starting point, nor modules gone.
        return estado, {}
    provas = dict((n, p) for n, p in (estado.get("tardios") or {}).items() if n in nomes) if mesmo else {}
    if mesmo and estado.get("longe_do_boot"):
        novos = nomes - set(estado.get("nomes") or [])
        nomeados = set(m for e in eventos for m in e.get("modulos") or ())
        sem_nome = [e for e in eventos if not e.get("modulos")]
        for nome in novos:
            dele = nome in nomeados
            provas[nome] = {"ausente_em": estado.get("visto") or 0, "presente_em": agora,
                            "programas": _programas([e for e in eventos if nome in (e.get("modulos") or ())]
                                                    if dele else sem_nome),
                            "candidatos": [nome] if dele else sorted(novos - nomeados)}
            if dele:
                provas[nome]["pelo_nome"] = True
    return {"boot_id": boot_id, "visto": agora, "longe_do_boot": bool(longe_do_boot), "nomes": sorted(nomes),
            "tardios": provas}, provas


def texto_da_prova(prova):
    """Between which captures the module appeared, for the line of the module."""
    return "apareceu entre as capturas de %s e %s" % (_data(prova["ausente_em"]), _data(prova["presente_em"]))


def achado_de_carga(nome, prova, initstate=None):
    """Finding of a module absent in a capture and present in a later one of the same boot."""
    antes, depois = _data(prova["ausente_em"]), _data(prova["presente_em"])
    programas, candidatos = prova.get("programas") or [], prova.get("candidatos") or [nome]
    inicio = ("O modulo nao estava carregado na captura de %s e esta na de %s, no mesmo boot. Carga depois do boot "
              "e rotina em muitos casos (automontagem de midia, sistema de arquivos usado pela primeira vez, DKMS) "
              "e sozinha nao acusa nada. Ela importa por ser o primeiro passo de todo rootkit de modulo.")
    if not programas:
        descricao = (inicio + " A sonda nao registrou quem carregou modulo nesse intervalo.") % (antes, depois)
    elif prova.get("pelo_nome"):
        descricao = (inicio + " A sonda registrou a carga deste modulo por %s.") % (antes, depois, _no_texto(programas))
    elif len(candidatos) == 1:
        descricao = (inicio + " A sonda registrou carga de modulo por %s, sem informar o nome do modulo: a ligacao "
                              "com este e provavel, nao confirmada.") % (antes, depois, _no_texto(programas))
    else:
        descricao = (inicio + " A sonda registrou carga de modulo por %s, sem informar o nome do modulo. "
                              "Candidatos, os modulos novos do intervalo: %s."
                     ) % (antes, depois, _no_texto(programas), _no_texto(candidatos))
    evidencia = {"module": nome, "absent_at": antes, "present_at": depois, "initstate": initstate}
    if programas:
        evidencia["module_loads_seen"] = programas
        evidencia["new_modules_in_interval"] = candidatos
    return Finding(
        title="Modulo de kernel carregado fora do boot: %s" % nome,
        severity=SEV_LOW, source=SRC_HEURISTIC, category="rootkit", target="kmod:%s" % nome,
        description=descricao, evidence=evidencia, technique="T1547.006", confidence=CONF_CONFIRMED,
        custody={"level": CUSTODY_METADATA},
        recommendation=("Cruzar o intervalo entre as duas capturas com o log de autenticacao e com o historico de "
                        "comandos: quem estava no host nesse periodo."))


# ------------------------------------------------------------------------------
# 2. OUTSIDE ANY PACKAGE
# ------------------------------------------------------------------------------
def fichas(texto):
    """{module: {arquivo, srcversion, signer}} from the output of modinfo with many modules."""
    saida, atual = {}, None
    for linha in (texto or "").splitlines():
        campo, _sep, valor = linha.partition(":")
        valor = valor.strip()
        if campo == "filename":
            if not valor.startswith("/"):
                atual = None                       # built into the kernel
                continue
            atual = {"arquivo": valor, "srcversion": "", "signer": ""}
            saida[os.path.basename(valor).split(".")[0].replace("-", "_")] = atual
        elif atual is not None and campo in ("srcversion", "signer") and not atual[campo]:
            atual[campo] = valor
    return saida


def _marca(arquivo):
    """What identifies the content of the file without reading it."""
    try:
        st = os.stat(arquivo)
        return [arquivo, st.st_ino, st.st_size, st.st_mtime_ns]
    except OSError:
        return [arquivo]


def procedencia(nomes, na_memoria, em_disco, conhecidos, donos_de):
    """
    ({module: situation}, known) of each loaded module.

    PARAMETER na_memoria: {module: srcversion of the loaded one, or ""}.
    PARAMETER em_disco: result of fichas().
    PARAMETER conhecidos: {module: mark} of the ones a package owned in the previous capture:
              the same file, untouched, is not asked again.
    PARAMETER donos_de: function (files) -> {file: owner, None (no package) or False (no answer)}.

    Situations: "pacote", "fora" (no package owns the file), "sem_arquivo", "difere" (the one
    in memory is not the one of the file) and "sem_resposta".
    """
    situacao, marcas, perguntar = {}, {}, {}
    for nome in nomes:
        ficha = em_disco.get(nome)
        if not ficha:
            situacao[nome] = "sem_arquivo"
            continue
        memoria = na_memoria.get(nome) or ""
        if memoria and ficha["srcversion"] and memoria != ficha["srcversion"]:
            situacao[nome] = "difere"
            continue
        marca = _marca(ficha["arquivo"]) + [memoria]
        if conhecidos.get(nome) == marca:
            situacao[nome], marcas[nome] = "pacote", marca
        else:
            perguntar[nome] = marca
    donos = donos_de([em_disco[n]["arquivo"] for n in perguntar]) if perguntar else {}
    for nome, marca in perguntar.items():
        dono = donos.get(em_disco[nome]["arquivo"], False)
        situacao[nome] = "pacote" if dono else "sem_resposta" if dono is False else "fora"
        if dono:
            marcas[nome] = marca
    return situacao, marcas


_LEGITIMO = ("Modulo fora de pacote e legitimo quando o host usa aquele driver (DKMS, adicionais do VirtualBox, driver "
             "de terceiro). Sem essa explicacao, e codigo de origem desconhecida dentro do kernel.")
_CONFIRMAR = ("Confirmar a procedencia do modulo com quem administra o host. Se nao houver explicacao, preservar o "
              "arquivo e a memoria do kernel antes de descarregar o modulo ou reiniciar.")


def _separar(situacao):
    """
    (modules with a finding of their own, modules of the grouped finding).

    Many modules in the same situation have one cause: the package of the running kernel was
    removed or replaced, or the kernel was built on the host. Each situation is judged on its
    own, so a module outside packages does not disappear among the ones of another cause.
    """
    proprios, grupo, sobra = [], [], MAX_ACHADOS_FORA
    for qual, teto in (("fora", MAX_ACHADOS_FORA), ("sem_arquivo", MAX_DO_MESMO_CASO),
                       ("difere", MAX_DO_MESMO_CASO)):
        nomes = sorted(n for n, s in situacao.items() if s == qual)
        if len(nomes) > min(teto, sobra) or (len(nomes) > 1 and len(nomes) == len(situacao)):
            grupo += nomes
        else:
            proprios += nomes
            sobra -= len(nomes)
    return proprios, grupo


def achados_fora_de_pacote(situacao, em_disco, sha256=lambda _arquivo: None):
    """Findings of the modules no package accounts for: one each, or one for all when they are many."""
    proprios, grupo = _separar(situacao)
    comum = {"severity": SEV_MEDIUM, "source": SRC_HEURISTIC, "category": "rootkit", "technique": "T1547.006",
             "custody": {"level": CUSTODY_METADATA}}
    achados = []
    if grupo:
        por_caso = dict((q, [n for n in grupo if situacao[n] == q]) for q in ("sem_arquivo", "difere", "fora"))
        evidencia = dict((chave, ", ".join(por_caso[q])) for q, chave in (
            ("sem_arquivo", "without_file"), ("difere", "differ_from_file"), ("fora", "outside_packages"))
            if por_caso[q])
        achados.append(Finding(
            title="Modulos de kernel fora de pacote: %d" % len(grupo), target="kernel",
            description=("%d dos %d modulos carregados nao conferem com arquivo de um pacote instalado. Sem arquivo em "
                         "/lib/modules: %d; causa provavel, o pacote do kernel em uso foi removido e o host ainda nao "
                         "reiniciou. Diferentes do arquivo em disco: %d; causa provavel, o pacote foi atualizado e o "
                         "host ainda nao reiniciou. Com arquivo que nenhum pacote possui: %d; causa provavel, um "
                         "kernel compilado neste host." % (
                             len(grupo), len(situacao), len(por_caso["sem_arquivo"]), len(por_caso["difere"]),
                             len(por_caso["fora"]))),
            evidence=evidencia, confidence=CONF_PROBABLE,
            recommendation=("Conferir no historico do gerenciador de pacotes se o kernel foi removido ou atualizado "
                            "depois do boot, ou se foi compilado neste host. Se nada disso aconteceu, tratar os "
                            "modulos da lista como de origem desconhecida."), **comum))
    for nome in proprios:
        ficha = em_disco.get(nome) or {}
        arquivo = ficha.get("arquivo")
        evidencia = {"module": nome, "owned_by_package": False}
        if situacao[nome] == "sem_arquivo":
            descricao = ("O modulo esta carregado e nao ha arquivo com o nome dele em /lib/modules: foi carregado de "
                         "outro lugar, ou o arquivo foi apagado depois. " + _LEGITIMO)
        else:
            evidencia.update(file=arquivo, sha256=sha256(arquivo), signer=ficha.get("signer") or "sem assinatura")
            if situacao[nome] == "fora":
                descricao = "O arquivo do modulo, %s, nao pertence a pacote nenhum instalado. " % arquivo + _LEGITIMO
            else:
                descricao = ("O modulo na memoria nao e o do arquivo %s: o srcversion dos dois difere. Acontece quando "
                             "o pacote do modulo foi atualizado e o host ainda nao reiniciou. Sem essa explicacao, e "
                             "codigo de origem desconhecida dentro do kernel." % arquivo)
        achados.append(Finding(title="Modulo de kernel fora de pacote: %s" % nome, target="kmod:%s" % nome,
                               description=descricao, evidence=evidencia,
                               recommendation=_CONFIRMAR,
                               confidence=CONF_PROBABLE if situacao[nome] == "difere" else CONF_CONFIRMED, **comum))
    return achados
