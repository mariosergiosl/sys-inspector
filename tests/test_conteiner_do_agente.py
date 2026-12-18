# -*- coding: utf-8 -*-
"""
[F-082, part 2] Agent container: what the image carries, what the start script mounts from the host and the refusals
of
the entry script. Building the image and starting it against the host are checked in the lab, not here.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASTA = os.path.join(RAIZ, "containers", "agent")


def ler(nome):
    """Text of a file in the agent container folder."""
    with open(os.path.join(PASTA, nome), encoding="utf-8") as arq:
        return arq.read()


TEM_BASH = shutil.which("bash") is not None and os.name != "nt"


class TestImagem(unittest.TestCase):
    """The Containerfile carries the CO-RE engine and not BCC."""

    def test_objeto_core_vem_do_estagio_de_construcao(self):
        texto = ler("Containerfile")
        self.assertIn("AS build", texto)
        self.assertIn("COPY --from=build /build/core/base_trace.bpf.o "
                      "/usr/lib/sys-inspector/base_trace.bpf.o", texto)
        # The loader looks for the object at this path.
        from src.probes import backend_core
        self.assertIn("/usr/lib/sys-inspector/base_trace.bpf.o",
                      backend_core.CANDIDATOS_DO_OBJETO)

    def test_imagem_final_sem_bcc_e_sem_compilador(self):
        final = ler("Containerfile").split("AS build", 1)[1].split("FROM ", 1)[1]
        self.assertIn("libbpf1", final)
        for proibido in ("python3-bcc", "kernel-devel", "clang"):
            self.assertNotIn(proibido, final)

    def test_aplicacao_fora_de_opt_e_etc(self):
        """/opt and /etc may be host mounts."""
        for linha in ler("Containerfile").splitlines():
            if linha.startswith("COPY") and "--from" not in linha:
                destino = linha.split()[-1]
                self.assertFalse(destino.startswith(("/opt", "/etc")), linha)


class TestScriptDeSubida(unittest.TestCase):
    """run-agent.sh: privileged, host PID and network, host read-only."""

    def test_espacos_do_host(self):
        texto = ler("run-agent.sh")
        for opcao in ("--pid=host", "--network=host"):
            self.assertIn(opcao, texto)

    @unittest.skipUnless(TEM_BASH, "precisa de bash")
    def test_aud_137_capacidades_no_lugar_de_privileged(self):
        """FAILS on ef86dc5: unrestricted --privileged and BTF read-write."""
        saida = subprocess.run(["bash", os.path.join(PASTA, "run-agent.sh"), "-n"],
                               stdout=subprocess.PIPE, universal_newlines=True, timeout=30).stdout
        self.assertNotIn("--privileged", saida)
        for cap in ("BPF", "PERFMON", "SYS_PTRACE"):
            self.assertIn("--cap-add %s" % cap, saida)
        if os.path.isdir("/sys/kernel/btf"):
            self.assertIn("-v /sys/kernel/btf:/sys/kernel/btf:ro", saida)
        com_p = subprocess.run(["bash", os.path.join(PASTA, "run-agent.sh"), "-n", "-P"],
                               stdout=subprocess.PIPE, universal_newlines=True, timeout=30).stdout
        self.assertIn("--privileged", com_p)

    def test_aud_137_copia_do_pacote_sob_selinux(self):
        texto = ler("run-agent.sh")
        bloco = texto[texto.index("Preparing the volumes"):texto.index("Starting the agent")]
        self.assertIn("--security-opt label=disable", bloco)

    def test_caminhos_do_host_so_leitura(self):
        texto = ler("run-agent.sh")
        bloco = re.search(r'HOST_PATHS="([^"]+)"', texto).group(1).split()
        for caminho in ("/etc", "/var/lib/rpm", "/var/lib/dpkg", "/home", "/root"):
            self.assertIn(caminho, bloco)
        # [AUD-137] Revised on 2026-12-02: arguments as a list (bash array).
        self.assertIn('ARGS+=(-v "${p}:${p}:ro")', texto)

    @unittest.skipUnless(TEM_BASH, "precisa de bash")
    def test_dry_run_monta_etc_so_leitura(self):
        saida = subprocess.run(["bash", os.path.join(PASTA, "run-agent.sh"), "-n"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               universal_newlines=True, timeout=30)
        self.assertEqual(saida.returncode, 0, saida.stdout)
        self.assertIn("-v /etc:/etc:ro", saida.stdout)
        self.assertNotRegex(saida.stdout, r"-v /etc:/etc(\s|$)")


@unittest.skipUnless(TEM_BASH, "precisa de bash")
class TestScriptDeEntrada(unittest.TestCase):
    """Refusals of entrypoint.sh before any write."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="si-agent-ct-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _rodar(self, **env):
        ambiente = dict(os.environ, SI_CONFIG_DIR=os.path.join(self.tmp, "config"),
                        SI_APP_DIR=RAIZ, **env)
        os.makedirs(ambiente["SI_CONFIG_DIR"], exist_ok=True)
        return subprocess.run(["bash", os.path.join(PASTA, "entrypoint.sh")],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True, timeout=30, env=ambiente)

    def test_sem_btf_recusa(self):
        saida = self._rodar(SI_BTF=os.path.join(self.tmp, "nao-existe"))
        self.assertEqual(saida.returncode, 1)
        self.assertIn("CO-RE engine only", saida.stdout)

    def test_sem_config_e_sem_pacote_recusa_sem_gravar(self):
        btf = os.path.join(self.tmp, "btf")
        open(btf, "w").close()
        saida = self._rodar(SI_BTF=btf)
        self.assertEqual(saida.returncode, 1)
        self.assertIn("no entry bundle", saida.stdout)
        self.assertEqual(os.listdir(os.path.join(self.tmp, "config")), [])

    def test_aud_135_provisionamento_que_falhou_e_refeito(self):
        """FAILS on ef86dc5: config.yaml was born before init-agent and locked the loop."""
        btf = os.path.join(self.tmp, "btf")
        open(btf, "w").close()
        config = os.path.join(self.tmp, "config")
        os.makedirs(config)
        with open(os.path.join(config, "agent-bundle.tar.gz"), "wb") as arq:
            arq.write(b"nao e um pacote")
        for _ in range(2):
            saida = self._rodar(SI_BTF=btf)
            self.assertEqual(saida.returncode, 1, saida.stdout)
            self.assertIn("Provisioning failed", saida.stdout)
            self.assertFalse(os.path.exists(os.path.join(config, ".provisioned")))
            self.assertTrue(os.path.exists(os.path.join(config, "agent-bundle.tar.gz")))

    def test_chave_publica_fica_na_pasta_de_configuracao(self):
        """FAILS on 1534313: the key went to /etc/sys-inspector, the host /etc read-only.

        Measured on 2026-12-17 with the image of the agent on the .161:
        "OSError: [Errno 30] Read-only file system:
        '/etc/sys-inspector/public_key.pem.bak-...'" on every start.
        """
        sys.path.insert(0, RAIZ)
        from src.core import provisionamento as prov
        from src.core.crypto import generate_key_pair
        from src.core.tls import ensure_self_signed_cert
        import argparse
        import yaml
        servidor = os.path.join(self.tmp, "servidor")
        os.makedirs(servidor)
        cert = os.path.join(servidor, "server_cert.pem")
        ensure_self_signed_cert(cert, os.path.join(servidor, "server_key.pem"), ips=[])
        publica = os.path.join(servidor, "public_key.pem")
        generate_key_pair(os.path.join(servidor, "private_key.pem"), publica)
        config = os.path.join(self.tmp, "config")
        os.makedirs(config)
        # Port 9 (discard) on 127.0.0.1: nothing answers, init-agent only warns.
        prov.exportar_pacote_do_agente(os.path.join(config, "agent-bundle.tar.gz"), publica, cert,
                                       "token-de-teste-456",
                                       argparse.Namespace(server_name="127.0.0.1", server_port=9))
        with open(PASTA + "/entrypoint.sh", encoding="utf-8") as arq:
            script = arq.read()
        inicio = script.index("provision() {")
        funcao = script[inicio:script.index("\n}\n", inicio) + 3]
        roteiro = ("set -e\numask 077\nCONFIG_DIR=%s\nCONFIG_FILE=%s/config.yaml\n"
                   "BUNDLE=%s/agent-bundle.tar.gz\nAPP_DIR=%s\nTEMPLATE=%s/conf/config.yaml\n"
                   "MARKER=%s/.provisioned\n%s\nprovision\n"
                   % (config, config, config, RAIZ, RAIZ, config, funcao))
        saida = subprocess.run(["bash", "-c", roteiro], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
        self.assertEqual(saida.returncode, 0, saida.stdout)
        with open(os.path.join(config, "config.yaml"), encoding="utf-8") as arq:
            dados = yaml.safe_load(arq)
        self.assertEqual(dados["security"]["public_key_path"], os.path.join(config, "public_key.pem"))
        with open(publica, "rb") as a1, open(os.path.join(config, "public_key.pem"), "rb") as a2:
            self.assertEqual(a1.read(), a2.read())
        self.assertTrue(os.path.exists(os.path.join(config, ".provisioned")))

    def test_ajuda_e_versao(self):
        for opcao, trecho in (("--help", "--pid=host"), ("--version", "1.2")):
            saida = subprocess.run(["bash", os.path.join(PASTA, "entrypoint.sh"), opcao],
                                   stdout=subprocess.PIPE, universal_newlines=True, timeout=30)
            self.assertEqual(saida.returncode, 0)
            self.assertIn(trecho, saida.stdout)


if __name__ == "__main__":
    unittest.main()
