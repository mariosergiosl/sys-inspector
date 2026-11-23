# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_contas_e_postura_do_kernel.py
# DESCRIPTION: Contas locais (UID 0 duplicado, conta de sistema com shell, senha
#              vazia) e postura de endurecimento do kernel.
#
# WHY:         2026-11-23, Parte 4.1 C e D da auditoria externa e itens C-040 e
#              C-041. Amostras no formato de passwd(5), shadow(5) e das
#              entradas de /proc/sys e /sys/kernel/security; a rodada no
#              laboratorio confere contra a .161 e mede o ruido.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

from src.collectors import host_posture as H
from src.core.findings import SEV_HIGH, SEV_LOW, SEV_MEDIUM, SEV_INFO

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "toor:x:0:0::/root:/bin/sh\n"
    "daemon:x:2:2::/sbin:/usr/sbin/nologin\n"
    "postgres:x:26:26::/var/lib/pgsql:/bin/bash\n"
    "messagebus:x:499:499::/run/dbus:/bin/false\n"
    "ftp:x:40:49::/srv/ftp:/bin/bash\n"
    "testmec3:x:1000:100::/home/testmec3:/bin/bash\n")

SHADOW = (
    "root:$6$abc$hash:19000::::::\n"
    "toor:$6$x$y:19000::::::\n"
    "postgres:!:19000::::::\n"
    "ftp::19000::::::\n"
    "testmec3:$6$z$w:19000::::::\n")


def _por_titulo(achados):
    return dict((a.title, a) for a in achados)


def test_estado_do_shadow_sem_hash():
    estados = H.estados_do_shadow(SHADOW)
    assert estados == {"root": "set", "toor": "set", "postgres": "locked",
                       "ftp": "empty", "testmec3": "set"}
    assert "$6$" not in str(estados)


def test_uid_zero_duplicado_senha_vazia_e_conta_de_sistema_com_shell():
    achados = _por_titulo(H.analisar_contas(H.ler_passwd(PASSWD),
                                            H.estados_do_shadow(SHADOW)))
    raiz = achados["Additional account with UID 0"]
    assert raiz.severity == SEV_HIGH
    assert [c["name"] for c in raiz.evidence["accounts"]] == ["toor"]
    vazia = achados["Accounts with an empty password"]
    assert vazia.evidence["accounts"] == ["ftp"] and vazia.severity == SEV_HIGH
    shell = achados["System accounts with an interactive shell"]
    # postgres esta bloqueada; daemon e messagebus sem shell; root e excecao.
    assert [c["name"] for c in shell.evidence["accounts"]] == ["ftp"]
    assert shell.severity == SEV_LOW
    inv = achados["Local accounts inventoried"]
    assert inv.evidence["count"] == 7 and inv.evidence["shadow_read"] is True


def test_sem_shadow_diz_que_nao_conferiu():
    achados = _por_titulo(H.analisar_contas(H.ler_passwd(PASSWD), None))
    assert "Accounts with an empty password" not in achados
    inv = achados["Local accounts inventoried"]
    assert inv.evidence["shadow_read"] is False
    assert "NOT checked" in inv.description


def test_host_limpo_so_inventario():
    limpo = "root:x:0:0::/root:/bin/bash\nana:x:1000:100::/home/ana:/bin/bash\n"
    achados = H.analisar_contas(H.ler_passwd(limpo),
                                H.estados_do_shadow("root:$6$a$b:1::::::\n"))
    assert [a.severity for a in achados] == [SEV_INFO]


def test_postura_lida_de_arvore_sintetica(tmp_path):
    proc = tmp_path / "proc"
    sysd = tmp_path / "sys"
    (proc / "sys" / "kernel" / "yama").mkdir(parents=True)
    (proc / "sys" / "kernel" / "randomize_va_space").write_text("0\n")
    (proc / "sys" / "kernel" / "kptr_restrict").write_text("1\n")
    (proc / "sys" / "kernel" / "yama" / "ptrace_scope").write_text("1\n")
    (proc / "cmdline").write_text("BOOT_IMAGE=/vmlinuz root=/dev/sda2 quiet\n")
    (sysd / "kernel" / "security").mkdir(parents=True)
    (sysd / "kernel" / "security" / "lockdown").write_text(
        "none [integrity] confidentiality\n")
    (sysd / "kernel" / "security" / "lsm").write_text("lockdown,capability,apparmor\n")
    postura = H.ler_postura(str(proc), str(sysd))
    assert postura["kernel.kptr_restrict"] == "1"
    assert postura["kernel.yama.ptrace_scope"] == "1"
    assert postura["fs.protected_symlinks"] is None       # nao lido
    assert postura["lockdown"] == "integrity"
    assert postura["lsm"] == ["lockdown", "capability", "apparmor"]
    assert "root=/dev/sda2" in postura["cmdline"]
    achados = _por_titulo(H.analisar_postura(postura))
    assert achados["Address space layout randomization disabled"].severity \
        == SEV_MEDIUM
    assert achados["Kernel hardening posture"].evidence is postura


def test_aslr_ligado_nao_gera_achado():
    achados = H.analisar_postura({"kernel.randomize_va_space": "2"})
    assert [a.title for a in achados] == ["Kernel hardening posture"]


def test_coletores_novos_entram_no_desfecho():
    import io
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    fonte = io.open(os.path.join(raiz, "src", "collectors", "manager.py"),
                    encoding="utf-8").read()
    assert '("accounts", host_posture.collect_accounts)' in fonte
    assert "host_posture.collect_kernel_posture" in fonte
