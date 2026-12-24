# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_conteiner_por_formato.py
# DESCRIPTION: Locks container detection by the FORMAT of the ID in the cgroup (C-166), not by substring.
#
# WHY: _get_container_info did `"docker" in line`. The host's dockerd and containerd have
# `0::/system.slice/docker.service`, and became a "docker container" with id 'service' on ANY host with Docker.
# Measuring
# on .161 on 2026-10-09 a second case showed up: Podman's conmon, which runs on the HOST, has
# `libpod-conmon-<hex>.scope`
# and became a podman container with id 'conmon2026ed'. That badge is the entry point of the container escape analysis:
# marking a host process as a container erases exactly the boundary that analysis needs to see.
#
# The lines below are the ones MEASURED on .161 (cgroup v2, Docker 28.5.1, Podman 4.9.5), plus the cgroup v1 form.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io

import pytest

pt = pytest.importorskip(
    "src.collectors.process_tree",
    reason="process_tree importa pwd, que so existe em Linux")

DOCKER_HEX = "7319d8e0c61ef24d54bf18294adf90c6c1fbba3f82ea77328f205b047c395bc0"
PODMAN_HEX = "2026edd24ff22110810b8efefb788bb0c0a281016d6101a8a03ef65effcc5ad2"


def _info(monkeypatch, conteudo):
    """Roda _get_container_info entregando `conteudo` como /proc/PID/cgroup."""
    def _abrir(caminho, *args, **kwargs):
        assert caminho.endswith("/cgroup")
        return io.StringIO(conteudo)
    monkeypatch.setattr(pt, "open", _abrir, raising=False)
    return pt._get_container_info(1234)


def test_dockerd_do_host_nao_e_conteiner(monkeypatch):
    """REPROVA A VERSAO ANTERIOR: virava docker com id 'service'."""
    assert _info(monkeypatch, "0::/system.slice/docker.service\n") == (
        None, "host")


def test_conmon_do_podman_nao_e_conteiner(monkeypatch):
    """REPROVA A VERSAO ANTERIOR: virava podman com id 'conmon2026ed'."""
    linha = "0::/machine.slice/libpod-conmon-%s.scope\n" % PODMAN_HEX
    assert _info(monkeypatch, linha) == (None, "host")


def test_conteiner_docker_cgroup_v2(monkeypatch):
    linha = "0::/system.slice/docker-%s.scope\n" % DOCKER_HEX
    assert _info(monkeypatch, linha) == (DOCKER_HEX[:12], "docker")


def test_conteiner_docker_cgroup_v1(monkeypatch):
    conteudo = ("12:pids:/docker/%s\n11:memory:/docker/%s\n"
                % (DOCKER_HEX, DOCKER_HEX))
    assert _info(monkeypatch, conteudo) == (DOCKER_HEX[:12], "docker")


def test_conteiner_podman(monkeypatch):
    linha = "0::/machine.slice/libpod-%s.scope\n" % PODMAN_HEX
    assert _info(monkeypatch, linha) == (PODMAN_HEX[:12], "podman")


def test_processo_comum_do_host(monkeypatch):
    linha = "0::/user.slice/user-0.slice/session-86.scope\n"
    assert _info(monkeypatch, linha) == (None, "host")


def test_nome_parecido_sem_id_nao_e_conteiner(monkeypatch):
    """A systemd unit that only MENTIONS docker in its name is not a container."""
    linha = "0::/system.slice/docker-cleanup.service\n"
    assert _info(monkeypatch, linha) == (None, "host")


POD = "0a1b2c3d_1111_2222_3333_444455556666"


@pytest.mark.parametrize("linha", [
    "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod%s.slice/cri-containerd-%s.scope" % (
        POD, DOCKER_HEX),
    "0::/kubepods.slice/kubepods-pod%s.slice/crio-%s.scope" % (POD, DOCKER_HEX),
    "11:memory:/kubepods/besteffort/pod%s/%s" % (POD.replace("_", "-"), DOCKER_HEX),
    "0::/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod%s.slice/cri-containerd-%s.scope" % (
        POD, DOCKER_HEX)])
def test_kubernetes_container_is_not_named_after_the_pod(monkeypatch, linha):
    """The first characters of the pod uid were stored as the id of the container."""
    assert _info(monkeypatch, linha + "\n") == (DOCKER_HEX[:12], "k8s")


def test_two_containers_of_a_pod_have_different_ids(monkeypatch):
    molde = "0::/kubepods.slice/kubepods-pod%s.slice/cri-containerd-%s.scope\n"
    assert _info(monkeypatch, molde % (POD, DOCKER_HEX)) != _info(monkeypatch, molde % (POD, PODMAN_HEX))


def test_kubernetes_without_container_id_says_pod_and_conmon_is_the_host(monkeypatch):
    pod = "0::/kubepods.slice/kubepods-pod%s.slice/" % POD
    assert _info(monkeypatch, pod + "other-runtime.scope\n") == ("pod-0a1b2c3d", "k8s")
    assert _info(monkeypatch, pod + "crio-conmon-%s.scope\n" % DOCKER_HEX) == (None, "host")
