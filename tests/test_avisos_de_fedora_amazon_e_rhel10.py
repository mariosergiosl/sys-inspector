# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_avisos_de_fedora_amazon_e_rhel10.py
# DESCRIPTION: [F-476] Vulnerabilities of the distributions without OVAL: updateinfo.xml
#              (Fedora, Amazon Linux 2023), CSAF VEX of Red Hat read in blocks (RHEL 10,
#              Rocky, AlmaLinux) and the file names of SLE Micro. The formats are the
#              ones read on 2026-12-22 at the addresses of each vendor.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import gzip
import hashlib
import io
import json
import shutil
import subprocess
import tarfile

import pytest

from src.core import avisos_rpm, vulndb

UPDATEINFO = u"""<?xml version="1.0" encoding="UTF-8"?>
<updates>
<update type="security"><id>ALAS2023-2026-002</id><title>Important update for openssl</title>
 <updated date="2026-05-02 10:00:00"/><severity>important</severity>
 <references><reference id="CVE-2026-1111" href="https://alas/CVE-2026-1111.html" type="cve"/></references>
 <pkglist><collection>
  <package name="openssl" version="3.0.8" release="4.amzn2023" epoch="1" arch="x86_64"/>
  <package name="openssl" version="3.0.8" release="4.amzn2023" epoch="1" arch="src"/>
  <package name="openssl-debuginfo" version="3.0.8" release="4.amzn2023" epoch="1" arch="x86_64"/>
 </collection></pkglist></update>
<update type="security"><id>ALAS2023-2026-001</id><title>Medium update for openssl</title>
 <issued date="2026-04-01 10:00:00"/><severity>medium</severity>
 <references><reference id="1" title="CVE-2026-1111 CVE-2026-2222 openssl: x" type="bugzilla"/></references>
 <pkglist><collection>
  <package name="openssl" version="3.0.8" release="2.amzn2023" epoch="1" arch="x86_64"/>
 </collection></pkglist></update>
<update type="security"><id>FEDORA-X</id><title>no CVE cited</title><references/>
 <pkglist><collection><package name="cloc" version="2" release="1" epoch="0" arch="noarch"/></collection>
 </pkglist></update>
<update type="bugfix"><id>B</id><title>CVE-2026-9999</title>
 <pkglist><collection><package name="bash" version="9" release="1" epoch="0" arch="x86_64"/></collection>
 </pkglist></update>
</updates>"""


def _item(nome, epoch, versao, release, arch="x86_64"):
    return [nome, epoch, versao, release, arch, "", "", None, ""]


def _avalia(indice, itens):
    achados, nao = vulndb.avaliar_oval(indice, itens)
    return dict((a["definicao"]["cve"], [(p["nome"], p["instalado"], p["corrigido_em"]) for p in a["pacotes"]])
                for a in achados), nao


def _grava(caminho, dados):
    with io.open(str(caminho), "wb") as arq:
        arq.write(dados)
    return str(caminho)


# ------------------------------------------------------------------------------
# updateinfo.xml
# ------------------------------------------------------------------------------
@pytest.fixture
def updateinfo(tmp_path):
    return _grava(tmp_path / "u.xml.gz", gzip.compress(UPDATEINFO.encode("utf-8")))


def test_updateinfo_vira_o_mesmo_indice(updateinfo):
    indice = vulndb.ler_base_do_produto(updateinfo)
    assert indice["meta"]["definitions"] == 2 and indice["meta"]["sem_cve"] == 1
    assert indice["meta"]["generated"] == "2026-05-02 10:00:00"
    # The first version that fixes counts: the later advisory repeats the CVE.
    assert _avalia(indice, [_item("openssl", "1", "3.0.8", "1.amzn2023")])[0] == {
        "CVE-2026-1111": [("openssl", "1:3.0.8-1.amzn2023", "1:3.0.8-2.amzn2023")],
        "CVE-2026-2222": [("openssl", "1:3.0.8-1.amzn2023", "1:3.0.8-2.amzn2023")]}
    assert _avalia(indice, [_item("openssl", "1", "3.0.8", "2.amzn2023")]) == ({}, 0)
    assert _avalia(indice, [_item("bash", "0", "5", "1"), _item("cloc", "0", "1", "1")]) == ({}, 0)


def test_versao_nova_ao_lado_da_antiga_nao_e_vulneravel(updateinfo):
    """Kernel: several versions of the same package installed at the same time."""
    indice = vulndb.ler_base_do_produto(updateinfo)
    dois = [_item("openssl", "1", "3.0.8", "1.amzn2023"), _item("openssl", "1", "3.0.8", "9.amzn2023")]
    assert _avalia(indice, dois) == ({}, 0)


@pytest.mark.parametrize("conteudo", [b"<updates></updates>", b"<updates><update", b"<!DOCTYPE a><updates/>"])
def test_updateinfo_invalido_e_recusado(tmp_path, conteudo):
    with pytest.raises(vulndb.FonteInvalida):
        vulndb.ler_base_do_produto(_grava(tmp_path / "x", conteudo))


def _repomd(soma, caminho="repodata/abc-updateinfo.xml.gz"):
    return ('<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="updateinfo">'
            '<checksum type="sha256">%s</checksum><location href="%s"/></data></repomd>' % (soma, caminho)).encode()


def _rede(paginas):
    def abrir(url, timeout):
        return io.BytesIO(paginas[url])
    return abrir


@pytest.mark.parametrize("produto", ["fedora-45", "amzn-2023"])
def test_download_segue_o_repomd_e_confere_a_soma(tmp_path, updateinfo, produto):
    dados = io.open(updateinfo, "rb").read()
    inicio = avisos_rpm.endereco(produto)
    if produto == "amzn-2023":
        base = "https://cdn.amazonlinux.com/al2023/core/guids/0a/x86_64/"
        paginas = {inicio: base.encode() + b"\n"}
    else:
        base, paginas = inicio[:-len("repodata/repomd.xml")], {}
    paginas[base + "repodata/repomd.xml"] = _repomd(hashlib.sha256(dados).hexdigest())
    paginas[base + "repodata/abc-updateinfo.xml.gz"] = dados
    fontes = vulndb.Fontes(str(tmp_path / "v"))
    entrada = fontes.baixar("oval", produto, abrir_url=_rede(paginas))
    assert entrada["itens"] == 2 and entrada["origem"].endswith("abc-updateinfo.xml.gz")
    assert "SUSE" not in entrada["atribuicao"]
    paginas[base + "repodata/repomd.xml"] = _repomd("0" * 64)
    with pytest.raises(vulndb.FonteInvalida):
        fontes.baixar("oval", produto, abrir_url=_rede(paginas))
    assert fontes.manifesto()["oval-" + produto]["itens"] == 2          # the good one stays


@pytest.mark.parametrize("caminho", ["../../x.gz", "https://outro/x.gz", "repodata/../x.gz", "repodata/x.zck"])
def test_repomd_com_caminho_de_fora_e_recusado(caminho):
    with pytest.raises(vulndb.FonteInvalida):
        avisos_rpm._updateinfo_do_repomd(_repomd("0" * 64, caminho).decode())


# ------------------------------------------------------------------------------
# CSAF VEX
# ------------------------------------------------------------------------------
def _vex(cve, corrigidos=(), afetados=(), nao_afetados=(), enchimento=0):
    return json.dumps({
        "document": {"aggregate_severity": {"namespace": "x", "text": "Important"}, "title": "sudo: \"x\" falha"},
        # The same identifiers show in the product tree, where they say nothing.
        "product_tree": {"branches": [], "relationships": [
            {"product_id": "BaseOS-10.1.Z:nada-0:9-9.el10.x86_64"}] + [
            {"product_id": "AppStream-9.4:%06d" % n} for n in range(enchimento)]},
        "vulnerabilities": [{
            "cve": cve, "flags": [{"product_ids": ["BaseOS-10.1.Z:outra-0:9-9.el10.x86_64"]}],
            "product_status": {"fixed": ["AppStream-9.4:%06d" % n for n in range(enchimento)] + list(corrigidos),
                               "known_affected": list(afetados), "known_not_affected": list(nao_afetados)},
            "remediations": [{"category": "vendor_fix", "product_ids": ["BaseOS-10.1.Z:mais-0:1-1.el10.x86_64"]}],
            "scores": [{"cvss_v3": {"baseScore": 7.8, "baseSeverity": "HIGH",
                                    "vectorString": "CVSS:3.1/AV:L/AC:L"}, "products": ["a"]}]}]},
        indent=2, sort_keys=True).encode("utf-8")


SUDO = _vex("CVE-2026-3333", enchimento=400,
            corrigidos=["BaseOS-10.0.Z.E2S:sudo-0:1.9-1.el10_0.x86_64", "BaseOS-10.1.Z:sudo-0:1.9-5.el10_1.x86_64",
                        "BaseOS-10.2.GA:sudo-0:1.9-9.el10_2.x86_64", "BaseOS-10.1.Z:sudo-0:1.9-5.el10_1.src",
                        "BaseOS-10.1.Z:sudo-debuginfo-0:1.9-5.el10_1.x86_64",
                        "BaseOS-9.6.0.Z.MAIN.EUS:sudo-0:1.8-1.el9.x86_64"],
            afetados=["red_hat_enterprise_linux_10:sudo-python-plugin", "red_hat_enterprise_linux_10:sudo.src",
                      "red_hat_enterprise_linux_9:velho", "red_hat_enterprise_linux_10:rhel10/podman"],
            nao_afetados=["red_hat_enterprise_linux_10:sudo-devel"])


@pytest.mark.parametrize("bloco", [97, 4096, 1024 * 1024])
def test_vex_lido_em_blocos_de_qualquer_tamanho(monkeypatch, bloco):
    monkeypatch.setattr(avisos_rpm, "BLOCO", bloco)
    e = avisos_rpm.ler_vex(io.BytesIO(SUDO), "CVE-2026-3333")
    # Main stream only, lowest version of each minor; neither source, debug package nor other version.
    assert e["corrigidos"] == {"sudo": {"1": "0:1.9-5.el10_1", "2": "0:1.9-9.el10_2"}}
    assert e["afetados"] == ["sudo-python-plugin"]
    assert (e["cvss3"], e["cvss3_vetor"]) == (7.8, "CVSS:3.1/AV:L/AC:L")
    if bloco > 1000:
        assert e["gravidade"] == "Important" and e["titulo"] == 'CVE-2026-3333: sudo: "x" falha'


KERNEL = {"2": "0:6.12.0-211.69.1.el10_2", "3": "0:6.12.0-264.24.1.el10_3"}


@pytest.mark.parametrize("instalados, vulneravel, corrigido", [
    # Built after the fix of 10.2 and before the one of 10.3: found on 2026-12-22 comparing
    # with dnf on AlmaLinux 10.3, where the lowest number of all hid three kernel CVEs.
    (["264.22.1.el10_3"], True, "6.12.0-264.24.1.el10_3"),
    (["264.24.1.el10_3"], False, None),
    (["264.22.1.el10_3", "264.25.1.el10_3"], False, None),
    (["211.60.1.el10_2"], True, "6.12.0-211.69.1.el10_2"),
    (["211.69.1.el10_2"], False, None),
    (["55.9.1.el10_0"], True, "6.12.0-211.69.1.el10_2"),
    (["270.el10"], False, None),
])
def test_correcao_da_versao_menor_do_host(instalados, vulneravel, corrigido):
    indice = avisos_rpm.montar_indice([{"cve": "CVE-2026-5", "corrigidos": {"kernel": KERNEL}}], {})
    achado, sem_resposta = _avalia(indice, [_item("kernel", "0", "6.12.0", r) for r in instalados])
    assert sem_resposta == 0 and bool(achado) is vulneravel
    if vulneravel:
        assert achado["CVE-2026-5"][0][2] == corrigido


def test_versao_menor_do_host_vem_dos_outros_pacotes():
    """Package without the minor version in its name, as samba 4.24.5-101.el10 on a 10.3 host."""
    indice = avisos_rpm.montar_indice([{"cve": "CVE-2026-6", "corrigidos": {
        "samba": {"2": "0:4.23.1-5.el10_2", "3": "0:4.24.5-102.el10_3"}}}], {})
    host = [_item("bash", "0", "5", "1.el10_3"), _item("samba", "0", "4.24.5", "101.el10")]
    assert _avalia(indice, host)[0]["CVE-2026-6"] == [("samba", "4.24.5-101.el10", "4.24.5-102.el10_3")]
    # Package of an earlier minor version, fixed there and kept by the host.
    host[1] = _item("samba", "0", "4.23.1", "5.el10_2")
    assert _avalia(indice, host) == ({}, 0)


def test_vex_sem_rhel_10_nao_entra():
    assert avisos_rpm.ler_vex(io.BytesIO(_vex("CVE-2026-1", ["BaseOS-9.6:a-0:1-1.el9.x86_64"])), "CVE-2026-1") is None
    assert avisos_rpm.ler_vex(io.BytesIO(b"{}\n"), "CVE-2026-1") is None


def test_vex_numa_linha_so_tem_teto(monkeypatch):
    monkeypatch.setattr(avisos_rpm, "BLOCO", 1000)
    monkeypatch.setattr(avisos_rpm, "TETO_DA_LINHA", 5000)
    with pytest.raises(vulndb.FonteInvalida):
        avisos_rpm.ler_vex(io.BytesIO(b"x" * 20000), "CVE-2026-1")


sem_zstd = pytest.mark.skipif(not shutil.which("zstd"), reason="zstd program absent")


@pytest.fixture
def acervo(tmp_path):
    saco = io.BytesIO()
    with tarfile.open(fileobj=saco, mode="w") as tar:
        for nome, dados in (("2026/cve-2026-3333.json", SUDO), ("2026/leia.txt", b"x"),
                            ("2026/cve-2026-4444.json", _vex("CVE-2026-4444"))):
            info = tarfile.TarInfo(nome)
            info.size = len(dados)
            tar.addfile(info, io.BytesIO(dados))
    proc = subprocess.Popen(["zstd", "-cq"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    return _grava(tmp_path / "csaf_vex_2026-12-20.tar.zst", proc.communicate(saco.getvalue())[0])


@sem_zstd
def test_acervo_reduzido_importado_e_reaproveitado(tmp_path, acervo):
    fontes = vulndb.Fontes(str(tmp_path / "v"))
    entrada = fontes.importar("oval", acervo, "rhel-10")
    assert entrada["itens"] == 1 and entrada["conteudo_de"] == "2026-12-20" and "Red Hat" in entrada["atribuicao"]
    # What is stored is the reduced file, and it serves a server without internet.
    outra = vulndb.Fontes(str(tmp_path / "w"))
    assert outra.importar("oval", entrada["caminho"] if "caminho" in entrada else
                          str(tmp_path / "v" / "oval-rhel-10.raw"), "rhel-10")["itens"] == 1
    bloco = {"manager": "rpm", "os": {"id": "rhel", "version_id": "10.1"}, "in_use": {},
             "items": [_item("sudo", "", "1.9", "1.el10_1"), _item("sudo-python-plugin", "", "1.9", "1.el10_1")]}
    linha = vulndb.cruzar(bloco, outra)["linhas"][0]
    assert linha["categoria"] == "vulneravel" and linha["cvss3"] == 7.8
    assert [(p["nome"], p["corrigido_em"]) for p in linha["pacotes"]] == [
        ("sudo", "1.9-5.el10_1"), ("sudo-python-plugin", "")]
    # AlmaLinux rebuilds and signs with its own key: to be checked, as in version 9.
    bloco["os"] = {"id": "almalinux", "version_id": "10.3"}
    linha = vulndb.cruzar(bloco, outra)["linhas"][0]
    assert (linha["categoria"], linha["prioridade"]) == ("assinatura_diferente", "conferir")


@sem_zstd
def test_download_do_acervo_confere_a_soma(tmp_path, acervo):
    dados, nome = io.open(acervo, "rb").read(), "csaf_vex_2026-12-20.tar.zst"
    paginas = {avisos_rpm.VEX + "archive_latest.txt": nome.encode(), avisos_rpm.VEX + nome: dados,
               avisos_rpm.VEX + nome + ".sha256": (hashlib.sha256(dados).hexdigest() + "  " + nome).encode()}
    fontes = vulndb.Fontes(str(tmp_path / "v"))
    assert fontes.baixar("oval", "rhel-10", abrir_url=_rede(paginas))["origem"].endswith(nome)
    # The next day, with the same archive published, the 500 MB are not downloaded again.
    primeiro = fontes.manifesto()["oval-rhel-10"]
    sem_acervo = dict(paginas)
    del sem_acervo[avisos_rpm.VEX + nome]
    de_novo = fontes.baixar("oval", "rhel-10", abrir_url=_rede(sem_acervo))
    assert de_novo["sha256"] == primeiro["sha256"] and de_novo["obtido_em"] >= primeiro["obtido_em"]
    for ruim in (b"0" * 64, b""):
        paginas[avisos_rpm.VEX + nome + ".sha256"] = ruim
        with pytest.raises(vulndb.FonteInvalida):
            fontes.baixar("oval", "rhel-10", abrir_url=_rede(paginas))
    # Interrupted in the middle: refused, and the previous one stays.
    paginas[avisos_rpm.VEX + nome] = dados[:len(dados) // 2]
    with pytest.raises(vulndb.FonteInvalida):
        fontes.baixar("oval", "rhel-10", abrir_url=_rede(paginas))
    assert fontes.manifesto()["oval-rhel-10"]["itens"] == 1


@sem_zstd
def test_updateinfo_em_zstd(tmp_path):
    proc = subprocess.Popen(["zstd", "-cq"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    dados = proc.communicate(UPDATEINFO.encode("utf-8"))[0]
    assert vulndb.ler_base_do_produto(_grava(tmp_path / "u.zst", dados))["meta"]["definitions"] == 2
    with pytest.raises(vulndb.FonteInvalida):
        vulndb.ler_base_do_produto(_grava(tmp_path / "t.zst", dados[:40]))


def test_servidor_sem_o_programa_zstd_diz_o_que_falta(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(vulndb.FonteInvalida) as erro:
        vulndb.ler_base_do_produto(_grava(tmp_path / "u.zst", avisos_rpm.MAGIA_ZSTD + b"x"))
    assert "zstd" in str(erro.value)


# ------------------------------------------------------------------------------
# Products, addresses and priority
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("ident, versao, produto, trecho", [
    ("fedora", "45", "fedora-45", "/updates/45/Everything/"),
    ("amzn", "2023", "amzn-2023", "amazonlinux.com/al2023/"),
    ("rhel", "10.1", "rhel-10", "/csaf/v2/vex/"),
    ("almalinux", "10.3", "rhel-10", "/csaf/v2/vex/"),
    ("sle-micro", "5.5", "suse.linux.enterprise.micro.5.5", "micro.5.5.xml.gz"),
    ("sl-micro", "6.2", "suse.linux.micro.6.2", "suse.linux.micro.6.2.xml.gz"),
    ("opensuse-leap-micro", "5.5", "opensuse.leap.micro.5.5", "leap.micro.5.5.xml.gz"),
])
def test_produto_e_endereco(ident, versao, produto, trecho):
    assert vulndb.produto_oval({"id": ident, "version_id": versao}) == produto
    assert trecho in vulndb.url_do_oval(produto)


def test_distribuicao_sem_fonte_continua_sem():
    for ident, versao in (("amzn", "2"), ("fedora", "rawhide"), ("rhel", "11.0"), ("sl-micro", "7.0")):
        assert vulndb.produto_oval({"id": ident, "version_id": versao}) is None


def test_gravidade_vale_quando_nao_ha_nota():
    p = vulndb.prioridade
    assert p({"em_uso": [1], "gravidade": "important"}) == "alta"
    assert p({"em_uso": [1], "gravidade": "medium"}) == "planejar"
    assert p({"gravidade": "Critical"}) == "planejar"
    # With a score, the score decides, as before.
    assert p({"em_uso": [1], "gravidade": "Critical", "cvss3": 5.0}) == "planejar"
