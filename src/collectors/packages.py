# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/packages.py
# DESCRIPTION: Installed packages and the packages in use (C-067, C-069).
#
#              The agent sends facts; the server builds the SBOM (CycloneDX,
#              SPDX) and crosses the packages with vulnerability data (D-040,
#              D-041). This collector gathers:
#
#              - the installed packages (rpm or dpkg), in compact rows;
#              - the identity of the distribution (/etc/os-release: ID,
#                VERSION_ID, CPE_NAME), which picks the vulnerability feed;
#              - for each package, the processes running a binary or a library
#                that belongs to it (read from /proc/PID/exe and maps);
#              - the processes that still map a file already removed from
#                disk: the old copy of an updated library, still vulnerable in
#                memory even with the package fixed.
#
#              Every external call has a time limit, and a failure is recorded
#              in the block, never raised: the inventory must not cost the
#              capture.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil
import subprocess
import time

# Campos de cada linha de pacote, na ordem em que vao na captura. Linha em
# lista, e nao dicionario, porque um host tem de 1500 a 3000 pacotes e o nome
# de cada campo repetido em cada linha triplicaria o tamanho.
CAMPOS = ("name", "epoch", "version", "release", "arch", "vendor", "license",
          "installtime", "sigkey")

PRAZO_S = 30          # tempo maximo de cada chamada ao rpm ou dpkg
LOTE_DE_CAMINHOS = 200  # caminhos por chamada de rpm -qf
MAX_PIDS = 20         # processos citados por pacote (o total vai em "n")
PROC = "/proc"

# Formato do rpm -qa: um pacote por linha, campos separados por tabulacao.
# %{EPOCH} sai "(none)" quando o pacote nao tem epoch. O ultimo campo e a
# assinatura do cabecalho ("RSA/SHA256, <data>, Key ID <16 hex>"), de onde sai a
# chave que assinou o pacote: o OVAL do openSUSE exige pacote assinado pela
# chave dele ("is signed with openSUSE key"), e sem esse dado a definicao nao
# pode ser avaliada. Medido no rpm 4.14.3 do Leap 15.6 em 25/11/2026: 0,56 s
# para 2269 pacotes.
FORMATO_RPM = ("%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t"
               "%{VENDOR}\\t%{LICENSE}\\t%{INSTALLTIME}\\t"
               "%|RSAHEADER?{%{RSAHEADER:pgpsig}}:{%|DSAHEADER?{%{DSAHEADER:pgpsig}}:{(none)}|}|"
               "\\n")
FORMATO_DPKG = "${Package}\\t${Version}\\t${Architecture}\\t${Maintainer}\\n"

# Pseudo-pacotes do rpm que guardam chaves GPG, nao software instalado.
IGNORADOS = ("gpg-pubkey",)

# Cache dos donos dos arquivos, valido enquanto o banco do gerenciador nao
# muda: a cada captura so os caminhos novos sao consultados.
_DONOS = {}
_MARCA_DO_BANCO = [None]

BANCOS_RPM = ("/usr/lib/sysimage/rpm", "/var/lib/rpm")
BANCO_DPKG = "/var/lib/dpkg/status"


def _rodar(cmd, prazo=PRAZO_S):
    """Executa sem shell; devolve (codigo, saida). Falha vira (-1, motivo)."""
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=prazo)
        return r.returncode, r.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, "tempo esgotado (%ds)" % prazo
    except OSError as exc:
        return -1, str(exc)


def ler_os_release(caminho="/etc/os-release"):
    """
    ID, VERSION_ID, ID_LIKE, CPE_NAME e PRETTY_NAME do /etc/os-release.

    E por eles que o servidor escolhe o arquivo de vulnerabilidade do produto:
    o nome legivel ("openSUSE Leap 15.6") nao serve de chave.
    """
    dados = {}
    try:
        with open(caminho, "r", encoding="utf-8", errors="replace") as arq:
            for linha in arq:
                linha = linha.strip()
                if "=" not in linha or linha.startswith("#"):
                    continue
                chave, valor = linha.split("=", 1)
                if chave in ("ID", "VERSION_ID", "ID_LIKE", "CPE_NAME",
                             "PRETTY_NAME"):
                    dados[chave.lower()] = valor.strip().strip('"').strip("'")
    except (IOError, OSError):
        pass
    return dados


def gerenciador():
    """'rpm', 'dpkg' ou None, pelo banco presente e pelo binario no PATH."""
    if shutil.which("rpm") and any(os.path.isdir(b) for b in BANCOS_RPM):
        rc, _ = _rodar(["rpm", "-q", "rpm"], prazo=10)
        if rc == 0:
            return "rpm"
    if shutil.which("dpkg-query") and os.path.isfile(BANCO_DPKG):
        return "dpkg"
    return None


def marca_do_banco(tipo):
    """Data e tamanho dos arquivos do banco: muda quando um pacote muda."""
    alvos = []
    if tipo == "rpm":
        for base in BANCOS_RPM:
            if os.path.isdir(base):
                alvos += [os.path.join(base, n) for n in sorted(os.listdir(base))]
                break
    elif tipo == "dpkg":
        alvos = [BANCO_DPKG]
    marca = []
    for alvo in alvos:
        try:
            st = os.stat(alvo)
            marca.append((alvo, st.st_mtime, st.st_size))
        except OSError:
            pass
    return tuple(marca)


def chave_da_assinatura(texto):
    """
    Os 16 digitos hexadecimais depois de "Key ID", em minusculas, ou "".

    "RSA/SHA256, Mon Oct 13 11:48:16 2025, Key ID 70af9e8139db7c82" (rpm 4.14.3,
    medido em 25/11/2026). Pacote sem assinatura sai "(none)" e vira "".
    """
    marca = "Key ID "
    if marca not in (texto or ""):
        return ""
    chave = texto.split(marca, 1)[1].strip().split()[0].lower()
    return chave if all(c in "0123456789abcdef" for c in chave) else ""


def ler_saida_rpm(texto):
    """Linhas do rpm -qa no formato FORMATO_RPM, sem os pseudo-pacotes."""
    itens = []
    for linha in texto.splitlines():
        partes = linha.split("\t")
        if len(partes) != len(CAMPOS) or partes[0] in IGNORADOS:
            continue
        nome, epoch, versao, release, arch, vendor, licenca, instalado, sig = partes
        try:
            instalado = int(instalado)
        except ValueError:
            instalado = None
        itens.append([nome, "" if epoch == "(none)" else epoch, versao,
                      release, arch, "" if vendor == "(none)" else vendor,
                      "" if licenca == "(none)" else licenca, instalado,
                      chave_da_assinatura(sig)])
    return itens


def ler_saida_dpkg(texto):
    """
    Linhas do dpkg-query no formato FORMATO_DPKG.

    A versao do Debian e [epoch:]upstream[-revision]; a revisao e o ultimo
    hifen, porque o upstream pode ter hifen tambem.
    """
    itens = []
    for linha in texto.splitlines():
        partes = linha.split("\t")
        if len(partes) != 4 or not partes[0]:
            continue
        nome, completa, arch, mantenedor = partes
        epoch, resto = "", completa
        if ":" in resto:
            epoch, resto = resto.split(":", 1)
        versao, release = resto, ""
        if "-" in resto:
            versao, release = resto.rsplit("-", 1)
        itens.append([nome, epoch, versao, release, arch, mantenedor, "", None, ""])
    return itens


def listar_pacotes(tipo):
    """(itens, erro): os pacotes instalados, ordenados por nome e arquitetura."""
    if tipo == "rpm":
        rc, saida = _rodar(["rpm", "-qa", "--queryformat", FORMATO_RPM])
        if rc != 0:
            return [], "rpm -qa: %s" % saida.strip()[:200]
        itens = ler_saida_rpm(saida)
    elif tipo == "dpkg":
        rc, saida = _rodar(["dpkg-query", "-W", "-f", FORMATO_DPKG])
        if rc != 0:
            return [], "dpkg-query: %s" % saida.strip()[:200]
        itens = ler_saida_dpkg(saida)
    else:
        return [], "sem gerenciador de pacotes reconhecido (rpm ou dpkg)"
    itens.sort(key=lambda i: (i[0], i[4] or ""))
    return itens, None


def arquivos_em_uso(proc=PROC):
    """
    {caminho: {"pids": set, "exe": bool, "apagado": bool}} dos processos vivos.

    Le /proc/PID/exe e /proc/PID/maps. Um mapeamento marcado "(deleted)" e um
    arquivo que saiu do disco e continua na memoria do processo.
    """
    uso = {}

    def anota(caminho, pid, exe=False, apagado=False):
        reg = uso.setdefault(caminho, {"pids": set(), "exe": False,
                                       "apagado": False})
        reg["pids"].add(pid)
        reg["exe"] = reg["exe"] or exe
        reg["apagado"] = reg["apagado"] or apagado

    try:
        nomes = os.listdir(proc)
    except OSError:
        return uso
    for nome in nomes:
        if not nome.isdigit():
            continue
        pid = int(nome)
        try:
            alvo = os.readlink(os.path.join(proc, nome, "exe"))
            apagado = alvo.endswith(" (deleted)")
            if apagado:
                alvo = alvo[:-len(" (deleted)")]
            if alvo.startswith("/"):
                anota(alvo, pid, exe=True, apagado=apagado)
        except OSError:
            pass
        try:
            with open(os.path.join(proc, nome, "maps"), "r", encoding="utf-8",
                      errors="replace") as arq:
                for linha in arq:
                    partes = linha.split(None, 5)
                    if len(partes) < 6:
                        continue
                    caminho = partes[5].strip()
                    apagado = caminho.endswith(" (deleted)")
                    if apagado:
                        caminho = caminho[:-len(" (deleted)")]
                    if (caminho.startswith("/") and not caminho.startswith(
                            ("/dev/", "/proc/", "/sys/", "/memfd:"))):
                        anota(caminho, pid, apagado=apagado)
        except (IOError, OSError):
            pass
    return uso


MAX_ENDERECOS = 10    # enderecos em escuta citados por processo


def _endereco_hex(texto):
    """
    "0100007F:0016" de /proc/net/tcp em ("127.0.0.1", 22).

    O endereco vem em palavras de 32 bits na ordem nativa do host (uma para
    IPv4, quatro para IPv6); a porta, em hexadecimal comum.
    """
    import socket
    import struct
    ip_hex, porta_hex = texto.split(":")
    palavras = [ip_hex[i:i + 8] for i in range(0, len(ip_hex), 8)]
    crus = b"".join(struct.pack("=I", int(p, 16)) for p in palavras)
    if len(crus) == 4:
        ip = socket.inet_ntoa(crus)
    elif len(crus) == 16:
        ip = socket.inet_ntop(socket.AF_INET6, crus)
    else:
        raise ValueError("endereco de tamanho inesperado: %r" % texto)
    return ip, int(porta_hex, 16)


def ler_sockets_em_escuta(texto, protocolo):
    """
    {inode: "tcp 0.0.0.0:22"} das linhas de /proc/net/<protocolo>.

    TCP: estado 0A (LISTEN). UDP: estado 07 com endereco remoto zerado, o
    socket ligado a uma porta e esperando datagramas. Linha fora do formato e
    ignorada.
    """
    escuta = {}
    for linha in texto.splitlines()[1:]:
        campos = linha.split()
        if len(campos) < 10:
            continue
        local, remoto, estado, inode = campos[1], campos[2], campos[3], campos[9]
        if protocolo.startswith("tcp") and estado != "0A":
            continue
        if protocolo.startswith("udp") and (estado != "07" or set(
                remoto.split(":")[0]) != {"0"}):
            continue
        try:
            ip, porta = _endereco_hex(local)
        except (ValueError, OSError):
            continue
        # [AUD-098] Porta 0 nao recebe nada: socket UDP ainda sem bind.
        if porta == 0:
            continue
        nome = "%s %s:%d" % (protocolo.rstrip("6"), "[%s]" % ip if ":" in ip else ip, porta)
        if inode != "0":
            escuta[inode] = nome
    return escuta


def sockets_em_escuta(proc=PROC):
    """
    {pid: ["tcp 0.0.0.0:22", ...]} dos processos com socket em escuta agora.

    Diferente do sinal 'listening' das sondas, que registra so o socket aberto
    para escuta DURANTE a janela: aqui entram tambem os servicos que ja
    escutavam antes (sshd, por exemplo). E o que diz se um pacote vulneravel em
    uso esta exposto na rede.
    """
    por_inode = {}
    for protocolo in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(os.path.join(proc, "net", protocolo), "r", encoding="utf-8",
                      errors="replace") as arq:
                por_inode.update(ler_sockets_em_escuta(arq.read(), protocolo))
        except (IOError, OSError):
            continue
    if not por_inode:
        return {}
    resultado = {}
    try:
        nomes = os.listdir(proc)
    except OSError:
        return {}
    for nome in nomes:
        if not nome.isdigit():
            continue
        pasta = os.path.join(proc, nome, "fd")
        try:
            descritores = os.listdir(pasta)
        except OSError:
            continue
        enderecos = set()
        for fd in descritores:
            try:
                alvo = os.readlink(os.path.join(pasta, fd))
            except OSError:
                continue
            if alvo.startswith("socket:[") and alvo[8:-1] in por_inode:
                enderecos.add(por_inode[alvo[8:-1]])
        if enderecos:
            resultado[nome] = sorted(enderecos)[:MAX_ENDERECOS]
    return resultado


def ler_donos_rpm(caminhos, saida, marcador):
    """
    Dono de cada caminho na saida de
    'rpm -qf --qf "%{NAME}\\n" c1 MARCADOR c2 MARCADOR ...'.

    Medido no rpm 4.14.3 (Leap 15.6, 25/11/2026): o dono sai no stdout, um por
    linha; arquivo sem dono sai como "file X is not owned by any package",
    tambem no stdout; arquivo de dois pacotes sai em duas linhas; caminho
    inexistente sai so no stderr, e o stdout perde o alinhamento. Por isso cada
    caminho e seguido do MARCADOR, um arquivo sem dono: as linhas antes de cada
    mensagem do marcador pertencem ao caminho daquela posicao. Nome de pacote
    nao tem espaco; linha com espaco e mensagem.
    """
    grupos, atual = [], []
    for linha in saida.splitlines():
        linha = linha.strip()
        if not linha:
            continue
        if marcador in linha:
            grupos.append(atual)
            atual = []
        else:
            atual.append(linha)
    if len(grupos) != len(caminhos):
        # Resposta fora do formato medido: nada e atribuido por palpite.
        return dict((c, None) for c in caminhos)
    donos = {}
    for caminho, linhas in zip(caminhos, grupos):
        nomes = [l for l in linhas if " " not in l]
        donos[caminho] = nomes[0] if nomes else None
    return donos


def _consultar_donos_rpm(lote):
    """Executa o rpm -qf de um lote com o marcador intercalado."""
    import tempfile
    existentes = [c for c in lote if os.path.exists(c)]
    donos = dict((c, None) for c in lote)
    if not existentes:
        return donos
    fd, marcador = tempfile.mkstemp(prefix="si-marcador-")
    os.close(fd)
    try:
        args = []
        for caminho in existentes:
            args += [caminho, marcador]
        env = dict(os.environ, LC_ALL="C", LANG="C")
        try:
            r = subprocess.run(["rpm", "-qf", "--queryformat", "%{NAME}\\n"] + args,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=PRAZO_S, env=env)
            saida = r.stdout.decode("utf-8", "replace")
        except (subprocess.TimeoutExpired, OSError):
            return donos
        donos.update(ler_donos_rpm(existentes, saida, marcador))
    finally:
        try:
            os.unlink(marcador)
        except OSError:
            pass
    return donos


def ler_saida_dpkg_s(texto):
    """
    {caminho: pacote} da saida de "dpkg -S" com varios caminhos: uma linha
    "pacote[:arq][, outro]: caminho" por caminho encontrado; linhas de
    diversion ficam de fora (as mesmas que integrity._parse_dpkg_search ignora).
    """
    donos = {}
    for linha in (texto or "").splitlines():
        if not linha or linha.startswith("diversion") or ": " not in linha:
            continue
        esquerda, caminho = linha.split(": ", 1)
        pacote = esquerda.split(",")[0].split(":")[0].strip()
        if pacote and caminho.strip() and caminho.strip() not in donos:
            donos[caminho.strip()] = pacote
    return donos


def _candidatos_dpkg(caminho):
    """Mesmas grafias que integrity._dpkg_owner tenta: original, resolvido, usrmerge."""
    from src.collectors.integrity import _usrmerge_variant
    try:
        real = os.path.realpath(caminho)
    except Exception:
        real = caminho
    candidatos = []
    for base in (caminho, real):
        if not base:
            continue
        for cand in (base, _usrmerge_variant(base)):
            if cand and cand not in candidatos:
                candidatos.append(cand)
    return candidatos


def _consultar_donos_dpkg(lote):
    """
    Dono de cada caminho do lote numa chamada so de "dpkg -S" (AUD-096: antes
    era um subprocesso por caminho, milhares por captura em Debian e Ubuntu).
    """
    por_caminho = dict((c, _candidatos_dpkg(c)) for c in lote)
    todos = []
    for cands in por_caminho.values():
        for cand in cands:
            if cand not in todos:
                todos.append(cand)
    # Caminho nao encontrado so aparece no stderr, e o codigo de saida vira 1
    # mesmo com os outros encontrados: vale o que saiu no stdout.
    _rc, saida = _rodar(["dpkg", "-S"] + todos)
    achados = ler_saida_dpkg_s(saida)
    return dict((c, next((achados[x] for x in cands if x in achados), None))
                for c, cands in por_caminho.items())


def donos_dos_arquivos(tipo, caminhos):
    """{caminho: pacote ou None}, consultando so o que nao esta no cache."""
    marca = marca_do_banco(tipo)
    if marca != _MARCA_DO_BANCO[0]:
        _DONOS.clear()
        _MARCA_DO_BANCO[0] = marca
    faltam = sorted(c for c in caminhos if c not in _DONOS)
    for inicio in range(0, len(faltam), LOTE_DE_CAMINHOS):
        lote = faltam[inicio:inicio + LOTE_DE_CAMINHOS]
        if tipo == "rpm":
            _DONOS.update(_consultar_donos_rpm(lote))
        elif tipo == "dpkg":
            _DONOS.update(_consultar_donos_dpkg(lote))
        for caminho in lote:
            _DONOS.setdefault(caminho, None)
    return {c: _DONOS.get(c) for c in caminhos}


def pacotes_em_uso(tipo, uso, escutando=None):
    """
    {pacote: {"pids": [..], "n": total, "exe": bool, "apagado": bool,
    "escuta": [enderecos]}}.

    "exe": algum processo executa um binario do pacote. "apagado": algum
    processo ainda usa uma copia removida do disco de um arquivo do pacote.
    "escuta": enderecos em escuta de TODOS os processos do pacote, nao so dos
    MAX_PIDS citados; e os que escutam vem primeiro na lista de pids (AUD-096:
    com o corte, servico em escuta de biblioteca comum sumia da aba).
    """
    escutando = escutando or {}
    donos = donos_dos_arquivos(tipo, list(uso))
    por_pacote = {}
    for caminho, reg in uso.items():
        pacote = donos.get(caminho)
        if not pacote:
            continue
        alvo = por_pacote.setdefault(pacote, {"pids": set(), "exe": False,
                                              "apagado": False})
        alvo["pids"] |= reg["pids"]
        alvo["exe"] = alvo["exe"] or reg["exe"]
        alvo["apagado"] = alvo["apagado"] or reg["apagado"]
    saida = {}
    for pacote, reg in por_pacote.items():
        pids = sorted(reg["pids"], key=lambda p: (str(p) not in escutando, p))
        escuta = sorted(set(e for p in pids for e in escutando.get(str(p), [])))
        saida[pacote] = {"pids": pids[:MAX_PIDS], "n": len(pids),
                         "exe": reg["exe"], "apagado": reg["apagado"], "escuta": escuta}
    return saida


def collect_packages(config=None):
    """
    Bloco "packages" da captura.

    Desligado por packages.enabled: false no config. Qualquer falha fica
    registrada em "erro", com o que deu para levantar.
    """
    cfg = (config or {}).get("packages", {}) or {}
    if cfg.get("enabled", True) is False:
        return {"enabled": False}
    inicio = time.time()
    bloco = {"enabled": True, "fields": list(CAMPOS),
             "os": ler_os_release(), "collected_at": inicio}
    erros = []
    tipo = gerenciador()
    bloco["manager"] = tipo
    itens, erro = listar_pacotes(tipo)
    if erro:
        erros.append(erro)
    bloco["items"] = itens
    bloco["count"] = len(itens)
    # Escuta antes do uso: o uso por pacote precisa dela (AUD-096).
    try:
        bloco["listening"] = sockets_em_escuta()
    except Exception as exc:
        bloco["listening"] = {}
        erros.append("sockets em escuta: %s" % exc)
    try:
        bloco["in_use"] = (pacotes_em_uso(tipo, arquivos_em_uso(), bloco["listening"])
                           if tipo else {})
    except Exception as exc:   # o inventario nao derruba a captura
        bloco["in_use"] = {}
        erros.append("pacotes em uso: %s" % exc)
    if erros:
        bloco["error"] = "; ".join(erros)
    bloco["duration_s"] = round(time.time() - inicio, 2)
    return bloco
