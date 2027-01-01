# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE:        tests/test_linhas_de_texto.py
# DESCRIPTION: Configuration files read with the line ends of the program that uses each
#              one (F-828). Every case marked FAILS does so on 55edbe3.
# AUTHOR:      Mario Luz
# ==============================================================================
import os

import pytest

from src.collectors import estado_do_host, host_posture, persistence as P
from src.core.findings import SEV_HIGH, SEV_INFO
from src.core.linhas_de_texto import ate_o_nulo, campos_da_conta, linhas_de_contas
from src.core.montagens import Montagens
from src.detections import contas_e_chaves, credenciais

so_linux = pytest.mark.skipif(os.name == "nt", reason="names and folders of Linux")
# Ordinary characters for cron and the shell; str.splitlines() and str.strip() treat them as line ends or spaces.
SEPARADORES = ["\r", "\x0b", "\x0c", "\x1c", "\x85", u"\u2028"]


@pytest.fixture
def arquivo(tmp_path, monkeypatch):
    """Writes the text in the only file the collectors see, as if it were in the given folder."""
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    monkeypatch.setattr(P, "_mudou_com_data_antiga", lambda m: False)
    monkeypatch.setattr(P, "describe_provenance", lambda p: {
        "packaged": False, "owner": None, "status": "unpackaged", "badge": "untrusted", "integrity": None})

    def _grava(pasta, texto):
        alvo = tmp_path / "x"
        alvo.write_bytes(texto.encode("utf-8"))
        monkeypatch.setattr(P, "_listar", lambda d: ["x"] if d == pasta else [])
        monkeypatch.setattr(P, "_glob", lambda d, _p: [str(alvo)] if d == pasta else [])
        junta, existe = os.path.join, os.path.isfile
        monkeypatch.setattr(P.os.path, "join", lambda a, *b: str(alvo) if a == pasta else junta(a, *b))
        monkeypatch.setattr(P.os.path, "isfile", lambda c: existe(c) and str(tmp_path) in str(c))
        return str(alvo)
    return _grava


def _graves(achados, alvo):
    return [a.severity for a in achados if a.target == alvo and a.severity != SEV_INFO]


@so_linux
@pytest.mark.parametrize("sep", SEPARADORES)
@pytest.mark.parametrize("pasta,linha", [("/etc/cron.d", "* * * * * root echo "), ("/etc/cron.daily", "echo "),
                                         ("/var/spool/at", "echo "), ("/etc/cron.hourly", "")])
def test_separador_que_nao_termina_a_linha_do_cron(arquivo, pasta, linha, sep):
    """FAILS: what comes after the separator and "#" looked like a comment, and cron and the shell run it."""
    alvo = arquivo(pasta, linha + sep + "# ; /tmp/xmal\n")
    assert _graves(P._collect_cron(), alvo) == ["Critical"]


@so_linux
@pytest.mark.parametrize("pasta", ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
                                   "/var/spool/at", "/var/spool/atjobs", "/var/spool/cron/atjobs"])
def test_nulo_no_meio_do_caminho_que_o_shell_executa(arquivo, pasta):
    """FAILS: the shell skips the null and runs /tmp/xmal."""
    alvo = arquivo(pasta, "#!/bin/sh\n/t\0mp/xmal\n")
    assert _graves(P._collect_cron(), alvo) == ["Critical"]


@so_linux
def test_cron_corta_a_linha_no_nulo(arquivo):
    """cronie runs what comes before the null and ignores the rest. The null alone is a finding (FAILS)."""
    alvo = arquivo("/etc/cron.d", "* * * * * root /tmp/xmal\0 -q\n")
    assert _graves(P._collect_cron(), alvo) == ["Critical"]
    alvo = arquivo("/etc/cron.d", "* * * * * root /usr/bin/true \0 /tmp/xmal\n")
    achados = [a for a in P._collect_cron() if a.target == alvo]
    assert [a.severity for a in achados] == [SEV_HIGH] and "null character" in achados[0].description


ANACRONTAB = ("# /etc/anacrontab: configuration file for anacron\n\nSHELL=/bin/sh\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
              "MAILTO=root\nRANDOM_DELAY=45\nSTART_HOURS_RANGE=3-22\n\n"
              "1\t5\tcron.daily\t\tnice run-parts /etc/cron.daily\n"
              "@monthly 45\tcron.monthly\t\tnice run-parts /etc/cron.monthly\n")


@pytest.fixture
def anacrontab(tmp_path, monkeypatch, arquivo):
    """Writes the text in the only scheduled task file, taken as /etc/anacrontab."""
    alvo = arquivo("nenhuma", "")
    existe, le, dados = os.path.isfile, P._read_text, P._stat_info
    monkeypatch.setattr(P.os.path, "isfile", lambda c: c == "/etc/anacrontab" or existe(c))
    monkeypatch.setattr(P, "_read_text", lambda c, *a: le(alvo if c == "/etc/anacrontab" else c, *a))
    monkeypatch.setattr(P, "_stat_info", lambda c: dados(alvo if c == "/etc/anacrontab" else c))

    def _grava(texto):
        with open(alvo, "wb") as f:
            f.write(texto.encode("utf-8"))
        return _graves(P._collect_cron(), "/etc/anacrontab")
    return _grava


@so_linux
@pytest.mark.parametrize("linha", [
    "1 5 mal /tmp/xmal", "@monthly 45 mal nice /dev/shm/xmal", " \t1 5 mal /home/maria/xmal", "PATH=/tmp/x:/usr/bin",
    "PATH=/tmp:/usr/bin", "PATH = /usr/bin:/var/tmp", "SHELL=/tmp/sh", "1 5 mal /t\0mp/xmal", "# comentario\0\n1 5 mal /tmp/xmal",
    "1 5 mal /usr/bin/true; \\\n/tmp/xmal", "1 5 mal /t\\\nmp/xmal", "1 5 mal echo \r# ; /tmp/xmal"])
def test_anacrontab_que_executa_de_pasta_insegura(anacrontab, linha):
    """FAILS on 28be20d (F-831): the file runs as root and was only compared with the reference."""
    assert anacrontab(ANACRONTAB + linha) == ["Critical"]
    assert anacrontab(ANACRONTAB + linha + "\n") == ["Critical"]


@so_linux
@pytest.mark.parametrize("linha", ["", "# 1 5 mal /tmp/xmal", "# comentario \\\n1 5 mal /tmp/xmal", "# a\r1 5 mal /tmp/xmal",
                                   "HOME=/root\nLOGNAME=root", "PATH=/usr/tmp:/opt/tmp:/usr/bin"])
def test_anacrontab_comum_nao_vira_achado(anacrontab, linha):
    """What the packages install, and lines anacron does not run."""
    assert anacrontab(ANACRONTAB + linha + "\n") == []


@so_linux
@pytest.mark.parametrize("linha", ["PATH=/tmp:/usr/bin", "PATH=/usr/bin:/dev/shm", "PATH = /var/tmp"])
def test_pasta_temporaria_no_path_do_cron(arquivo, linha):
    """FAILS on 28be20d (F-831): without a slash after it, the folder was not recognized."""
    alvo = arquivo("/etc/cron.d", linha + "\n0 1 * * * root limpa\n")
    assert _graves(P._collect_cron(), alvo) == ["Critical"]


@so_linux
def test_cron_comum_nao_vira_achado(arquivo):
    for texto in ("# /tmp/x\r\n0 1 * * * root /usr/bin/true\r\n", "\t # /tmp/x\n\n", "# comentario\r\n\r\n"):
        for pasta in ("/etc/cron.d", "/etc/cron.daily"):
            assert _graves(P._collect_cron(), arquivo(pasta, texto)) == []


@so_linux
def test_nulo_e_separador_nos_outros_arquivos(arquivo):
    """FAILS: the null is a finding in PAM, in the shell scripts and in the settings of modules."""
    alvo = arquivo("/etc/pam.d", "auth required pam_unix.so \0 /tmp/x.so\n")
    assert _graves(P._collect_pam_modules(), alvo) == [SEV_HIGH]
    alvo = arquivo("/etc/modprobe.d", "options snd a=1\0\n")
    assert _graves(P._collect_kernel_modules(), alvo) == [SEV_HIGH]
    alvo = arquivo("/etc/profile.d", "echo a \x0c# ; /tmp/xmal\n")
    assert _graves(P._collect_startup_scripts(), alvo) == [SEV_HIGH]
    alvo = arquivo("/etc/profile.d", "true\n# \0\n")
    assert _graves(P._collect_startup_scripts(), alvo) == [SEV_HIGH]


@so_linux
def test_nulo_no_sudoers(arquivo):
    """The null cuts the rule for sudo, and is a finding by itself (FAILS)."""
    alvo = arquivo("/etc/sudoers.d", "ana ALL=(ALL) /usr/bin/id\0, /tmp/x\n")
    achados = [a for a in P._collect_sudoers() if a.target == alvo]
    assert [(a.severity, a.title) for a in achados] == [
        (SEV_HIGH, "Arquivo de regra de privilegio com atributos suspeitos")]


def test_nulo_e_separador_nas_chaves_do_ssh(tmp_path, monkeypatch):
    """sshd takes no key after a separator or a null: only the first line below is a key. The null FAILS."""
    pasta = tmp_path / ".ssh"
    pasta.mkdir()
    chave = "ssh-ed25519 AAAA ana"
    (pasta / "authorized_keys").write_bytes(
        (chave + "\n" + "".join("# x%s%s\n" % (s, chave) for s in SEPARADORES + ["\0"])).encode("utf-8"))
    monkeypatch.setattr(P, "_iter_user_homes", lambda: [("ana", str(tmp_path), "/bin/sh")])
    monkeypatch.setattr(P, "_is_recent", lambda m: False)
    monkeypatch.setattr(P, "_mudou_com_data_antiga", lambda m: False)
    achado = P._collect_authorized_keys()[0]
    assert achado.evidence["key_count"] == 1 and achado.severity == SEV_HIGH

    class Contexto(object):
        cortados = []
    monkeypatch.setattr(contas_e_chaves, "caminho", lambda _c, arq: arq)
    assert [len(v) for v in contas_e_chaves.ler_chaves(Contexto(), str(tmp_path)).values()] == [1]


# What glibc makes of each line, measured with fgetpwent() on 2026-12-30: all are accounts with UID 0.
CONTAS = ["m:x:0:0", "m:x:0:0:\0:/root:/bin/sh", "  m:x:0:0::/root:/bin/sh"] + [
    "m:x:0:0:a%sb:/root:/bin/sh" % s for s in SEPARADORES]


@pytest.mark.parametrize("linha", CONTAS)
def test_conta_que_o_glibc_aceita_nao_some(tmp_path, monkeypatch, linha):
    """FAILS, except the one with a null: the account with the powers of root was in no list."""
    (tmp_path / "etc").mkdir()
    alvo = tmp_path / "etc" / "passwd"
    alvo.write_bytes(("ana:x:1000:100::/home/ana:/bin/sh\n#z:x:0:0::/:/bin/sh\n\n%s\n" % linha).encode("utf-8"))
    monkeypatch.setattr(contas_e_chaves, "caminho", lambda _c, arq: str(alvo))

    class Contexto(object):
        limites = []
    lidas = contas_e_chaves.ler_contas(Contexto())
    assert sorted(lidas) == ["ana", "m"] and lidas["m"]["uid"] == 0
    assert [(c["nome"], c["uid"]) for c in estado_do_host.contas(str(tmp_path))] == [("m", 0), ("ana", 1000)]
    assert [(c["name"], c["uid"]) for c in host_posture.ler_passwd(host_posture._le(str(alvo)))] == [
        ("ana", 1000), ("m", 0)]
    if "/root" in linha.split("\0")[0]:
        le = P._read_text
        monkeypatch.setattr(P, "_read_text", lambda _p, limit: le(str(alvo), limit))
        assert [c[:2] for c in P._iter_user_homes()] == [("ana", "/home/ana"), ("m", "/root")]


def test_pasta_da_conta_entra_nas_credenciais(tmp_path, monkeypatch):
    """FAILS: the home folder of the account was not known."""
    alvo = tmp_path / "passwd"
    alvo.write_bytes("m:x:7:7:a\rb:/srv/m:/bin/sh\n".encode("utf-8"))
    monkeypatch.setattr(credenciais, "caminho", lambda _c, _arq: str(alvo))
    assert "/srv/m/" in credenciais._pastas_de_contas(None)


def test_shadow_e_linhas_de_conta():
    assert host_posture.estados_do_shadow("a:!:1\n b::1\nc:x\0:\n#d::\n") == {"a": "locked", "b": "empty", "c": "set"}
    assert list(linhas_de_contas("\n # x\na:b\0c\n")) == ["a:b"] and list(linhas_de_contas(None)) == []
    assert campos_da_conta("a:b:c") is None and campos_da_conta("a:b:1:2:g:/h:/s:t")[6] == "/s:t"
    assert ate_o_nulo("a\0b\0c\nd\n") == "a\nd\n"


def test_nome_de_pasta_nao_forja_linha_na_tabela_de_montagens(tmp_path):
    """FAILS: the kernel leaves a carriage return in a name, and it began another line of the table."""
    linha = u"36 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 36 0:50 / /home/ana/a\r7\x0c1\x0c8:1\x0c/\x0c/usr rw - fuse.x x rw\n"
    tabela = tmp_path / "mountinfo"
    tabela.write_bytes(linha.encode("utf-8"))
    m = Montagens(caminhos=(str(tabela),))
    assert m.no_host((8 << 20) | 1, "/usr/bin/id") == "/usr/bin/id"
    assert sorted(m._ler()) == ["0:50", "8:1"]
    if os.name != "nt":
        from src.collectors.process_tree import _ler_montagens_remotas, _ponto_remoto
        pontos = _ler_montagens_remotas(str(tabela))
        assert len(pontos) == 1 and _ponto_remoto("/usr/bin/id", pontos) is None
