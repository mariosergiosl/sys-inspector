# -*- coding: utf-8 -*-
"""
[F-082, parte 2] Conteiner do agente: o que a imagem leva, o que o script de
subida monta do host e as recusas do script de entrada. A construcao da imagem
e a subida contra o host sao conferidas no laboratorio, nao aqui.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASTA = os.path.join(RAIZ, "containers", "agent")


def ler(nome):
    """Texto de um arquivo da pasta do conteiner do agente."""
    with open(os.path.join(PASTA, nome), encoding="utf-8") as arq:
        return arq.read()


TEM_BASH = shutil.which("bash") is not None and os.name != "nt"


class TestImagem(unittest.TestCase):
    """O Containerfile leva o motor CO-RE e nao o BCC."""

    def test_objeto_core_vem_do_estagio_de_construcao(self):
        texto = ler("Containerfile")
        self.assertIn("AS build", texto)
        self.assertIn("COPY --from=build /build/core/base_trace.bpf.o "
                      "/usr/lib/sys-inspector/base_trace.bpf.o", texto)
        # O carregador procura o objeto neste caminho.
        from src.probes import backend_core
        self.assertIn("/usr/lib/sys-inspector/base_trace.bpf.o",
                      backend_core.CANDIDATOS_DO_OBJETO)

    def test_imagem_final_sem_bcc_e_sem_compilador(self):
        final = ler("Containerfile").split("AS build", 1)[1].split("FROM ", 1)[1]
        self.assertIn("libbpf1", final)
        for proibido in ("python3-bcc", "kernel-devel", "clang"):
            self.assertNotIn(proibido, final)

    def test_aplicacao_fora_de_opt_e_etc(self):
        """/opt e /etc podem ser montagens do host."""
        for linha in ler("Containerfile").splitlines():
            if linha.startswith("COPY") and "--from" not in linha:
                destino = linha.split()[-1]
                self.assertFalse(destino.startswith(("/opt", "/etc")), linha)


class TestScriptDeSubida(unittest.TestCase):
    """run-agent.sh: privilegiado, PID e rede do host, host so leitura."""

    def test_espacos_do_host(self):
        texto = ler("run-agent.sh")
        for opcao in ("--pid=host", "--network=host"):
            self.assertIn(opcao, texto)

    @unittest.skipUnless(TEM_BASH, "precisa de bash")
    def test_aud_137_capacidades_no_lugar_de_privileged(self):
        """REPROVA ef86dc5: --privileged irrestrito e BTF em leitura e escrita."""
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
        # [AUD-137] Revisto em 2026-12-02: argumentos em lista (array do bash).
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
    """Recusas do entrypoint.sh antes de qualquer gravacao."""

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
        """REPROVA ef86dc5: o config.yaml nascia antes do init-agent e travava o laco."""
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

    def test_ajuda_e_versao(self):
        for opcao, trecho in (("--help", "--pid=host"), ("--version", "1.1")):
            saida = subprocess.run(["bash", os.path.join(PASTA, "entrypoint.sh"), opcao],
                                   stdout=subprocess.PIPE, universal_newlines=True, timeout=30)
            self.assertEqual(saida.returncode, 0)
            self.assertIn(trecho, saida.stdout)


if __name__ == "__main__":
    unittest.main()
