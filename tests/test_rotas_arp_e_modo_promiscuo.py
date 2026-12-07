# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_rotas_arp_e_modo_promiscuo.py
# DESCRIPTION: Tabela de rotas, cache ARP e modo promiscuo no inventario de rede.
#
# WHY:         2026-11-23. A conformidade com a RFC 3227 marcava "tabela de
#              rotas e cache ARP" como Coberto, e so a rota padrao era coletada
#              (auditoria AUD-037). As amostras abaixo seguem o formato dos
#              arquivos de /proc descrito na documentacao do kernel; a rodada no
#              laboratorio grava a amostra lida da .161 ao lado deste teste.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.collectors import system_inventory as S

ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU"
    "\tWindow\tIRTT\n"
    "eth0\t00000000\t0138A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "eth0\t0038A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")

ROUTE6 = (
    "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
    "00000000000000000000000000000000 00000100 00000001 00000000 00000001 "
    "eth0\n")

ARP = (
    "IP address       HW type     Flags       HW address            Mask     "
    "Device\n"
    "192.168.56.200   0x1         0x2         08:00:27:aa:bb:cc     *        "
    "eth0\n"
    "192.168.56.9     0x1         0x0         00:00:00:00:00:00     *        "
    "eth0\n")


def test_rotas_v4():
    rotas = S.ler_rotas_v4(ROUTE)
    assert rotas[0] == {"iface": "eth0", "destination": "0.0.0.0",
                        "gateway": "192.168.56.1", "mask": "0.0.0.0",
                        "metric": 100}
    assert rotas[1]["destination"] == "192.168.56.0"
    assert rotas[1]["mask"] == "255.255.255.0"


def test_rotas_v6():
    rotas = S.ler_rotas_v6(ROUTE6)
    assert rotas == [{"iface": "eth0", "destination": "fe80::/64",
                      "next_hop": "::"}]


def test_arp_marca_entrada_incompleta():
    vizinhos = S.ler_arp(ARP)
    assert [v["ip"] for v in vizinhos] == ["192.168.56.200", "192.168.56.9"]
    assert [v["complete"] for v in vizinhos] == [True, False]
    assert vizinhos[0]["mac"] == "08:00:27:aa:bb:cc"


def test_fonte_ilegivel_e_nao_capturado_e_vazia_e_lista_vazia():
    """D-020: None (nao lido) e [] (lido, nada) sao respostas diferentes."""
    assert S.ler_rotas_v4(None) is None
    assert S.ler_arp(None) is None
    assert S.ler_arp(ARP.splitlines()[0] + "\n") == []


def test_interface_promiscua(tmp_path):
    for nome, flags in (("eth0", "0x1103"), ("eth1", "0x1003")):
        d = tmp_path / nome
        d.mkdir()
        (d / "flags").write_text(flags + "\n")
    assert S.interfaces_promiscuas(["eth0", "eth1"], str(tmp_path)) == ["eth0"]
    assert S.interfaces_promiscuas(["nao-existe"], str(tmp_path)) is None


def test_relatorio_mostra_contagens_e_alerta():
    from src.exporters.html_report import render_rotas_arp
    html = render_rotas_arp({"routes": [{}, {}], "routes6": None, "arp": [],
                             "promiscuous": ["eth0"]})
    assert "2 IPv4" in html and "nao capturado" in html
    assert "0 vizinho(s)" in html and "modo promiscuo: eth0" in html
    assert render_rotas_arp({"interfaces": []}) == ""
