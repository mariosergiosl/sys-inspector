# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/integrity.py
# DESCRIPTION: Provenance and integrity of files on disk, answering two
#              questions a forensic examiner asks about any suspicious artifact:
#              does it belong to an installed package, and has it been modified
#              since it was installed?
#
# WHY IT MATTERS:
#              A systemd unit or cron entry that belongs to a package is
#              expected system software. One that belongs to no package was put
#              there by someone, which is the actual signal. And a packaged file
#              that no longer matches what the package shipped is a tampered
#              system file, one of the strongest indicators of compromise.
#
# NOTES:       Read-only. Degrades silently on systems without a package
#              manager (returns unknown), never breaking a capture.
#              Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import shutil
import logging
import subprocess

LOG = logging.getLogger("Integrity")

# Consultar o gerenciador de pacotes custa um processo por arquivo; a captura
# repete os mesmos caminhos, entao o resultado e memorizado.
_owner_cache = {}
_verify_cache = {}

# Teto de tempo por consulta: um banco RPM danificado nao pode travar a captura.
_CMD_TIMEOUT = 10

# Codigos de atributo do rpm -V que indicam adulteracao relevante do conteudo.
# Ver rpm(8): 5=digest(md5), S=size, M=mode, U=user, G=group, T=mtime.
_VERIFY_MEANING = {
    "5": "content digest differs",
    "S": "size differs",
    "M": "permissions differ",
    "U": "owner differs",
    "G": "group differs",
    "L": "symlink target differs",
    "D": "device number differs",
    "T": "modification time differs",
}


RC_SEM_RESPOSTA = -1


def _run(cmd):
    """Executa um comando curto e devolve (rc, stdout). Nunca levanta."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        try:
            out, _err = proc.communicate(timeout=_CMD_TIMEOUT)
        except Exception:
            # kill sem wait deixava o filho zumbi ate o fim do agente.
            proc.kill()
            try:
                proc.wait(timeout=_CMD_TIMEOUT)
            except Exception:
                pass
            # [AUD-143] Codigo proprio (nao 1): "nao respondeu" nao pode ser
            # lido como resposta do comando.
            return RC_SEM_RESPOSTA, ""
        return proc.returncode, out.decode("utf-8", "replace")
    except Exception as exc:
        LOG.debug("command failed %s: %s", cmd, exc)
        return RC_SEM_RESPOSTA, ""


def has_package_manager():
    """Verdadeiro se ha um gerenciador de pacotes consultavel neste host."""
    return bool(shutil.which("rpm") or shutil.which("dpkg"))


def package_owner(path):
    """
    Devolve o pacote dono do arquivo, ou None se nao pertencer a nenhum.

    O caminho e resolvido antes da consulta: units habilitadas em
    /etc/systemd/system sao symlinks para o arquivo do pacote em
    /usr/lib/systemd/system, e perguntar pelo link responderia, erradamente,
    que ninguem e dono.
    """
    if not path:
        return None

    try:
        real = os.path.realpath(path)
    except Exception:
        real = path

    if real in _owner_cache:
        return _owner_cache[real]

    owner = None
    # Pergunta primeiro ao rpm, depois ao dpkg. Nao basta o binario existir para
    # o sistema ser daquele gerenciador: o runner Ubuntu traz o rpm com um banco
    # vazio, e consultar so ele responderia "sem dono" para um arquivo que na
    # verdade pertence a um pacote dpkg. Tentar os dois e ficar com a primeira
    # resposta positiva mantem a proveniencia correta nas duas bases.
    if shutil.which("rpm"):
        rc, out = _run(["rpm", "-qf", "--queryformat",
                        "%{NAME}-%{VERSION}-%{RELEASE}", real])
        if rc == 0 and out and "not owned" not in out:
            owner = out.strip()
    if owner is None and shutil.which("dpkg"):
        owner = _dpkg_owner(path)

    _owner_cache[real] = owner
    return owner


def _rpm_owns(path):
    """
    Verdadeiro somente se o rpm reconhece o arquivo como pertencente a um
    pacote. So o rpm sabe verificar o conteudo instalado (rpm -V); num host
    dpkg, ou num host onde o binario rpm existe mas nao gerencia o sistema,
    esta verificacao nao se aplica.
    """
    if not shutil.which("rpm"):
        return False
    rc, out = _run(["rpm", "-qf", path])
    return rc == 0 and "not owned" not in out


def _usrmerge_variant(path):
    """
    Alterna um caminho entre /bin e /usr/bin (e afins) para contornar o
    usrmerge. Nesses sistemas /bin e um link para /usr/bin, mas o banco do dpkg
    registra o caminho na forma que o pacote instalou, entao a consulta precisa
    tentar as duas grafias.
    """
    if path.startswith("/usr/"):
        return path[4:]
    if path.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/")):
        return "/usr" + path
    return None


def _parse_dpkg_search(out, com_arquitetura=False):
    """
    Nome do pacote na saida de 'dpkg -S', ignorando linhas de diversion. A
    linha e "pacote[:arq][, outro]: caminho"; com_arquitetura mantem o ":arq".
    """
    for line in out.splitlines():
        if not line or "diversion" in line or ":" not in line:
            continue
        if com_arquitetura and ": " in line:
            return line.split(": ", 1)[0].split(",")[0].strip()
        return line.split(":", 1)[0].split(",")[0].strip()
    return None


_dpkg_verify_cache = {}


def _dpkg_owner(path, com_arquitetura=False):
    """
    Dono via dpkg, resiliente a usrmerge e a symlinks de alternativa.

    O caminho consultado pode diferir do que o dpkg registrou: com usrmerge
    /bin e link para /usr/bin, e /bin/sh e um symlink de alternativa que
    resolve para o dash. Tenta o caminho original, o resolvido e as variantes
    com e sem /usr, ficando com a primeira resposta valida.
    """
    try:
        real = os.path.realpath(path)
    except Exception:
        real = path

    candidates = []
    for base in (path, real):
        if not base:
            continue
        for cand in (base, _usrmerge_variant(base)):
            if cand and cand not in candidates:
                candidates.append(cand)

    for cand in candidates:
        rc, out = _run(["dpkg", "-S", cand])
        if rc == 0:
            pkg = _parse_dpkg_search(out, com_arquitetura)
            if pkg:
                return pkg
    return None


def verify_file(path):
    """
    Confere o arquivo contra o que o pacote instalou.

    Retorna None quando nao ha como verificar (sem pacote dono ou sem
    gerenciador), lista vazia quando o arquivo esta integro, ou a lista de
    diferencas encontradas (conteudo, tamanho, permissoes, dono).

    Um arquivo de sistema que nao confere mais com o pacote de origem e um
    forte indicador de adulteracao.
    """
    if not path:
        return None

    try:
        real = os.path.realpath(path)
    except Exception:
        real = path

    if real in _verify_cache:
        return _verify_cache[real]

    result = None
    # So verifica quando o proprio rpm e dono do arquivo. Rodar rpm -Vf num
    # arquivo dpkg produz saida vazia, que seria lida como "integro" e mascararia
    # uma adulteracao num host Debian/Ubuntu. Sem dono no rpm, o resultado fica
    # None (desconhecido), que e a resposta honesta.
    if _rpm_owns(real):
        rc, out = _run(["rpm", "-Vf", real])
        if rc == RC_SEM_RESPOSTA:
            # [AUD-143] Sem resposta do rpm: desconhecido, nunca integro.
            result = None
        elif rc == 0 and not out.strip():
            result = []  # integro
        else:
            issues = []
            for line in out.splitlines():
                parsed = parse_verify_line(line)
                if not parsed:
                    continue
                attrs, fname = parsed
                # rpm -Vf verifica o pacote inteiro; interessa a nossa linha.
                if os.path.realpath(fname) != real:
                    continue
                # "missing" nao tem letra de atributo, e sem esta linha o
                # arquivo apagado do disco saia sem diferenca, como integro.
                if attrs == "missing":
                    issues.append("file is missing from disk")
                    continue
                for code, meaning in _VERIFY_MEANING.items():
                    if code in attrs:
                        issues.append(meaning)
            result = issues
    elif shutil.which("dpkg"):
        result = _verificar_pelo_dpkg(path, real)

    _verify_cache[real] = result
    return result


def _verificar_pelo_dpkg(path, real):
    """
    [F-081] Conferencia em host Debian/Ubuntu: "dpkg --verify <pacote>".
    O dpkg so confere o resumo do conteudo (posicao 3 da linha, o "5") e o
    arquivo apagado ("missing"); a linha so aparece quando ha diferenca.
    None sem pacote dono; lista vazia quando o pacote nao acusa o arquivo.
    """
    pacote = _dpkg_owner(path, com_arquitetura=True)
    if not pacote:
        return None
    # [AUD-150] Uma execucao por pacote na captura (os arquivos do mesmo pacote
    # reaproveitam a saida), e o nome com a arquitetura (pkg:amd64): sem ela o
    # dpkg recusa pacote instalado em mais de uma arquitetura.
    if pacote not in _dpkg_verify_cache:
        _dpkg_verify_cache[pacote] = _run(["dpkg", "--verify", pacote])
    rc, out = _dpkg_verify_cache[pacote]
    if rc not in (0, 1):
        return None
    problemas = []
    for linha in out.splitlines():
        lido = parse_verify_line(linha)
        if not lido:
            continue
        configuracao = bool(re.match(r"^\S+\s+c\s+/", linha))
        attrs, fname = lido
        candidatos = {fname, _usrmerge_variant(fname) or fname}
        try:
            candidatos.add(os.path.realpath(fname))
        except Exception:
            pass
        if real not in candidatos and path not in candidatos:
            continue
        if attrs == "missing":
            problemas.append("file is missing from disk")
        elif len(attrs) >= 3 and attrs[2] == "5":
            # Arquivo de configuracao editado e rotina de administracao; o
            # binario alterado nao. As duas frases separam os casos.
            problemas.append("configuration file differs from the package" if configuracao
                             else _VERIFY_MEANING["5"])
    return problemas


def parse_verify_line(line):
    """
    Separa uma linha de `rpm -V` em (atributos, caminho).

    O formato e "SM5DLUGTP <tipo> <caminho>", em que <tipo> e uma letra que so
    aparece para arquivos marcados no pacote: c (%config), d (%doc), g (%ghost),
    l (%license) e r (%readme). Ate 2026-11-20 o leitor separava so pelo primeiro
    espaco, o caminho virava "c /etc/pam.d/sshd", nao casava com o arquivo e a
    adulteracao de um arquivo de configuracao saia como "integro". "missing"
    no lugar dos atributos e o arquivo apagado do disco.

    PARAMETER line: uma linha da saida de rpm -V.
    Devolve (attrs, caminho) ou None quando a linha nao e de arquivo.
    """
    parts = line.split(None, 1)
    if len(parts) != 2:
        return None
    attrs, resto = parts[0], parts[1].strip()
    tipo = re.match(r"^[cdglr]\s+(/.*)$", resto)
    if tipo:
        resto = tipo.group(1)
    if not resto.startswith("/"):
        return None
    return attrs, resto


def describe_provenance(path):
    """
    Resume a proveniencia de um caminho para anexar como evidencia.

    Chaves: package (dono ou None), packaged (bool), verified (True/False/None)
    e issues (lista de diferencas quando adulterado).
    """
    owner = package_owner(path)
    info = {
        "package": owner,
        "packaged": bool(owner),
        "verified": None,
        "issues": [],
    }
    if owner:
        issues = verify_file(path)
        if issues is None:
            info["verified"] = None
        else:
            info["verified"] = not issues
            info["issues"] = issues
    return info


def clear_cache():
    """Limpa a memorizacao (usado em teste e entre capturas longas)."""
    _owner_cache.clear()
    _verify_cache.clear()
    _dpkg_verify_cache.clear()
