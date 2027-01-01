# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_opcoes_dos_interpretadores.py
# DESCRIPTION: Every option of the table of interpreters (src/core/temp_exec.py), in each way of
#              writing it, whole and cut at each position. [F-902, F-903]
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
"""The rule: a cut line says there is no script only after an option of code or the standard input; awk without "-f"
is the exception, because what it opens is data (F-893)."""

import itertools
import random

import pytest

from src.core import temp_exec as T

PROGRAMA = {"shell": "bash"}
FIM = {"java": ".jar", "ruby": ".rb", "node": ".js", "awk": ".awk"}
SEM_ARQUIVO = ("fim", "codigo", "comando")
CARREGA = ("arquivo", "carrega", "jar", "classes")
NEUTRA = {"shell": "-e", "java": "-server", "tclsh": "--", "php": "-n", "expect": "-n", "fish": "-P", "lua": "-E",
          "node": "-i", "awk": "-b", "perl": "-w", "ruby": "-w", "python": "-B"}


def _opcoes():
    """(family, ways of writing the option with its value, what it does), from the table."""
    for familia, letras in sorted(T._CURTAS.items()):
        for letra, tipo in sorted(letras.items()):
            if tipo not in ("junto", "longa"):
                yield familia, tipo, (lambda v, o="-" + letra: [o, v], lambda v, o="-" + letra: [o + v])
    for familia, nomes in sorted(T._LONGAS.items()):
        for nome, tipo in sorted(nomes.items()):
            o = ("-" if familia in ("java", "tclsh") else "--") + nome
            formas = (lambda v, o=o: [o, v], lambda v, o=o: [o + "=" + v])
            yield familia, tipo, formas[:1] if familia in ("shell", "java", "tclsh") else formas
    for letra in "oO":
        yield "shell", "valor", (lambda v, o="-" + letra: [o, v],)


def _linhas():
    for familia, tipo, formas in _opcoes():
        fim = FIM.get(familia, ".x")
        for (n, forma), (valor, pasta) in itertools.product(enumerate(formas), (
                ("/tmp/m" + fim, None), ("./m" + fim, "/tmp"), ("v", None))):
            yield familia, tipo, n, valor, pasta, forma(valor)


LINHAS = list(_linhas())


def test_a_tabela_inteira_foi_gerada():
    assert len(LINHAS) > 400 and set(x[0] for x in LINHAS) == set(T._CURTAS) | set(T._LONGAS)


def _sem_script(familia, tipo, vistas, inteira):
    """Whether the options seen say that there is no script, or that it is another file."""
    return familia == "awk" or (vistas and tipo in SEM_ARQUIVO) or (inteira and tipo in ("arquivo", "jar"))


def test_linha_cortada_em_cada_posicao():
    """FAILS on 818f5dc: cut right after an option that takes a value, the line had "no script"."""
    erros = []
    for familia, tipo, n, valor, pasta, opcao in LINHAS:
        for antes in (0, 7):
            linha = ["/usr/bin/" + PROGRAMA.get(familia, familia)]
            linha += ([] if familia == "tclsh" else [NEUTRA[familia]]) * antes + opcao
            for corte in range(1, len(linha) + 1):
                lido = T.le_linha_cortada(linha[:corte] + [T.CORTE], pasta)
                vistas = corte > len(linha) - len(opcao)
                if lido is None and not _sem_script(familia, tipo, vistas, corte == len(linha)):
                    erros.append((linha[:corte], pasta))
                if familia == "awk" and vistas and corte < len(linha) and tipo in CARREGA and lido is None:
                    erros.append((linha[:corte], pasta))
    assert not erros, (len(erros), erros[:10])


def _que_recebem_arquivo():
    """(line, path) of each option that receives a file, in each way of writing it."""
    for familia, tipo, formas in _opcoes():
        if tipo not in CARREGA + ("ajuste",):
            continue
        antes = [nome + "=" for nome in T._AJUSTES_QUE_CARREGAM] if tipo == "ajuste" else [""]
        antes += ["file://"] if familia == "node" else []
        for forma, comeco in itertools.product(formas, antes):
            caminho = "/tmp/" + "0123456789" * 6 + FIM.get(familia, ".x")
            yield ["/usr/bin/" + PROGRAMA.get(familia, familia)] + forma(comeco + caminho), caminho
    for comeco, _tipo in T._DO_JAVA:
        yield ["/usr/bin/java", comeco + "/tmp/" + "0123456789" * 6 + ".jar"], "/tmp/" + "0123456789" * 6 + ".jar"


def test_valor_cortado_no_meio():
    """
    The path of the file, cut at each position: the file opened with that beginning is the one.
    FAILS on 3d97b90: "php -d auto_prepend_file=/tmp/x..." gave the cut path as if it were whole [F-910], and
    "node --import file:///tmp/x..." gave nothing [F-911].
    """
    erros = []
    for linha, caminho in _que_recebem_arquivo():
        for fica in range(1, len(caminho)):
            cortada = linha[:-1] + [linha[-1][:fica - len(caminho)] + T.CORTE]
            if T.programa_de_linha_cortada(cortada, [caminho])[0] != caminho:
                erros.append(cortada)
    assert not erros, (len(erros), erros[:5])


def test_arquivo_de_cada_opcao_e_o_programa_depois_dela():
    """FAILS on 818f5dc: "--require=/tmp/x", "--file /tmp/x" and the relative paths."""
    for familia, tipo, n, valor, pasta, opcao in LINHAS:
        programa = ["/usr/bin/" + PROGRAMA.get(familia, familia)]
        if valor != "v" and tipo in CARREGA:
            assert T.programa_em_pasta_temporaria(programa + opcao, pasta) == "/tmp/m" + FIM.get(familia, ".x"), opcao
            assert T.programa_em_pasta_temporaria(programa + opcao, "/opt") == (None if pasta else valor), opcao
        if valor == "v" and tipo in ("valor", "ajuste", "carrega", "texto", "classes") and familia != "awk":
            alvo = "/tmp/alvo" + FIM.get(familia, ".x")
            assert T.programa_em_pasta_temporaria(programa + opcao + [alvo]) == alvo, opcao
        if valor == "v" and tipo in ("codigo", "fim", "arquivo"):       # what follows is an argument
            assert T.programa_em_pasta_temporaria(programa + opcao + ["/tmp/dados"]) is None, opcao
        if valor.startswith("/tmp/") and tipo == "valor":
            assert T.programa_em_pasta_temporaria(programa + opcao) is None, opcao


# Run on 2026-12-31 with a file that prints a mark: these executed it.
@pytest.mark.parametrize("linha", [
    "bash --rcfile ./m -i", "bash -rcfile m -i", "dash -o errexit m", "python3 -W ignore m", "python3 -X dev m",
    "perl -I. m", "perl -C m", "perl -- m", "perl -0777 -l m", "ruby -r ./m.rb -e 1", "ruby -r./m -e 1",
    "ruby -e 1 -r ./m.rb", "ruby --encoding UTF-8 m", "ruby --external-encoding UTF-8 m", "ruby --disable gems m",
    "ruby -E UTF-8 m", "ruby -W2 m", "ruby -C /tmp m", "ruby -C/tmp m", "ruby -X /tmp m", "gawk -f m", "gawk -fm",
    "gawk --file=m", "gawk --file m", "gawk --fil=m", "gawk -W file=m", "mawk -W exec m", "mawk -Wexec m",
    "gawk -f /dev/null -f m", "gawk -i ./m.awk BEGIN{}", "gawk -im.awk BEGIN{}", "gawk -i m BEGIN{}",
    "gawk --include m.awk BEGIN{}", "gawk --inc=m.awk BEGIN{}", "gawk -E m", "gawk --exec m", "gawk -e BEGIN{} -f m",
    "gawk --source BEGIN{} -i m.awk", "gawk -d -f m", "gawk -L -f m", "gawk -bf m", "tclsh -encoding utf-8 m",
    "lua -W m", "lua -e x=1 m", "/lib64/ld-linux-x86-64.so.2 --library-path /lib64 /bin/bash m",
    "/lib64/ld-linux-x86-64.so.2 --argv0 x /bin/bash m"])
def test_formas_que_executaram_o_arquivo(linha):
    assert T.programa_em_pasta_temporaria(linha, "/tmp") in ("/tmp/m", "/tmp/m.rb", "/tmp/m.awk")
    if "/tmp" not in linha:
        assert T.programa_em_pasta_temporaria(linha, "/opt") is None


@pytest.mark.parametrize("linha,esperado", [
    ("java -javaagent:/tmp/m.jar=opt Main", "/tmp/m.jar"), ("java -agentpath:/tmp/m.so Main", "/tmp/m.so"),
    ("java -cp /opt/a.jar:/tmp/m.jar Main", "/tmp/m.jar"), ("java -Xbootclasspath/a:/tmp/m.jar Main", "/tmp/m.jar"),
    ("java -cp /tmp/m.jar -jar /opt/a.jar", None), ("node --import file:///tmp/m.mjs a.js", "/tmp/m.mjs"),
    ("php -d auto_prepend_file=/tmp/m.php a.php", "/tmp/m.php"), ("php -dextension=/tmp/m.so a.php", "/tmp/m.so"),
    ("php -z /tmp/m.so a.php", "/tmp/m.so"), ("fish -C /tmp/m a.fish", "/tmp/m"),
    ("fish --init-command=/tmp/m a.fish", "/tmp/m"),
    ("/lib64/ld-linux-x86-64.so.2 --preload /tmp/m.so /bin/ls", "/tmp/m.so")])
def test_outras_opcoes_que_carregam_um_arquivo(linha, esperado):
    assert T.programa_em_pasta_temporaria(linha) == esperado


@pytest.mark.parametrize("linha", [
    # A name that is not looked for in the current folder, or a value that is not a file to execute.
    "node -r dotenv/config /opt/a.js", "node --import tsx /opt/a.js", "ruby -r json /opt/a.rb", "ruby -rjson -e 1",
    "gawk -i inplace {print} dados", "php -d extension=curl /opt/a.php", "php -d error_log=/tmp/e.log /opt/a.php",
    "php -d memory_limit=1G /opt/a.php", "php -z opcache /opt/a.php", "java -cp /opt/a.jar:. Main /tmp/dados",
    "java -Djava.io.tmpdir=/tmp/x -cp /opt/a.jar Main", "java -Xlog:gc:/tmp/gc.log -jar /opt/a.jar /tmp/d.jar",
    "java -XX:HeapDumpPath=/tmp/d -jar /opt/a.jar", "java --module-path /opt/m -m app/Main /tmp/a.jar",
    "bash --rcfile=/tmp/m -i", "bash --rcfile /opt/rc -i", "gawk -f /opt/a.awk /tmp/dados",
    "gawk --file=/opt/a.awk /tmp/dados", "gawk -v a=/tmp/x {print} /tmp/dados", "gawk --lint {print} /tmp/dados",
    "node --eval 1 /tmp/dados", "node -p 1 /tmp/dados", "python3 -m json.tool /tmp/dados", "perl -ne print /tmp/dados",
    "ruby -C /tmp/x /opt/a.rb", "ruby -C /opt a.rb", "php -r 1; /tmp/dados", "php -B 1 -E 2 /tmp/dados",
    "/lib64/ld-linux-x86-64.so.2 --library-path /tmp/l /bin/ls"])
def test_uso_comum_continua_sem_achado(linha):
    assert T.programa_em_pasta_temporaria(linha, "/tmp/x") is None


@pytest.mark.parametrize("programa", ["bash", "python3", "node", "perl", "php", "lua", "ruby", "java", "fish", "awk"])
def test_interpretador_sozinho_dentro_de_pasta_temporaria(programa):
    for linha in ([programa], ["/usr/bin/" + programa], [programa, "-i"], [programa, ""]):
        assert T.programa_em_pasta_temporaria(linha, "/tmp/x") is None


def test_nenhuma_linha_interrompe_a_leitura():
    """FAILS on 818f5dc: an empty argument after a shell raised IndexError. [F-908]"""
    sorteio = random.Random(75)
    pedacos = ["", "-", "--", "+", "=", "-=", "--=", "...", "[?]", "-...", "--...", "a...", "/", ".", ":", "-W", "-c", "-o",
               "--rcfile", "-cp", "-jar", "-javaagent:", "-d", "x=", "extension=", "-r", "-e", "-C", "-X", "/tmp/", "/tmp/m",
               "--preload", "-0", "-l", "--e", "@", " ", ";", "'"]
    nomes = sorted(set(T._INTERPRETADORES_A_MAIS + T._SHELLS + tuple(T._REPASSADORES) + tuple(T._FAMILIAS)
                       + ("python3", "perl", "ruby", "node", "php", "lua", "awk", "ld-linux-x86-64.so.2")))
    for _ in range(40000):
        linha = [sorteio.choice(nomes)] + [sorteio.choice(pedacos) for _ in range(sorteio.randint(0, 6))]
        for pasta in (None, "/tmp/x"):
            for dada in (linha, " ".join(linha)):
                T.programa_em_pasta_temporaria(dada, pasta)
                T.programa_de_linha_cortada(dada, ["/tmp/m", "m"], pasta)


@pytest.mark.parametrize("linha", [
    ["python3", "-m", "..."], ["python3", "-c", "..."], ["python3", "-B", "-", "..."], ["perl", "-e", "..."],
    ["bash", "-c", "..."], ["bash", "-s", "..."], ["node", "-e", "..."], ["php", "-r", "..."], ["java", "-m", "..."],
    ["awk", "-F", "..."], ["awk", "-v", "a=1", "..."], ["ruby", "-e", "1", "..."], ["fish", "-c", "..."]])
def test_linha_cortada_depois_do_codigo_nao_tem_script(linha):
    """What a program given as text opens is data."""
    assert T.programa_de_linha_cortada(linha, ["/tmp/dados"]) == (None, "")
