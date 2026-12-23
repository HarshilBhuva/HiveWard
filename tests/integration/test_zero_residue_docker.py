"""Live Docker integration tests verifying strict zero-residue teardown."""

from __future__ import annotations

import docker
import pytest

from hiveward.runtime.docker_hygiene import (
    ZeroResidueDockerContext,
    snapshot_docker_state,
)


@pytest.mark.docker
def test_zero_residue_clean_exit() -> None:
    client = docker.from_env()
    try:
        baseline = snapshot_docker_state(client)
        with ZeroResidueDockerContext(client=client) as ctx:
            img = ctx.pull_image("busybox", tag="latest")
            net = ctx.create_network(f"hiveward-test-net-{ctx.run_id[:8]}")
            vol = ctx.create_volume(f"hiveward-test-vol-{ctx.run_id[:8]}")
            container = ctx.create_container(
                img.id or "busybox:latest",
                command=["sleep", "30"],
                network=net.name,
                volumes={vol.name: {"bind": "/data", "mode": "rw"}},
            )
            container.start()
        post = snapshot_docker_state(client)
        assert baseline.diff(post) == {}
    finally:
        client.close()


@pytest.mark.docker
def test_zero_residue_exception_exit() -> None:
    client = docker.from_env()
    try:
        baseline = snapshot_docker_state(client)
        with (
            pytest.raises(RuntimeError, match="simulated failure"),
            ZeroResidueDockerContext(client=client) as ctx,
        ):
            img = ctx.pull_image("busybox", tag="latest")
            net = ctx.create_network(f"hiveward-test-exc-net-{ctx.run_id[:8]}")
            vol = ctx.create_volume(f"hiveward-test-exc-vol-{ctx.run_id[:8]}")
            container = ctx.create_container(
                img.id or "busybox:latest",
                command=["sleep", "30"],
                network=net.name,
                volumes={vol.name: {"bind": "/data", "mode": "rw"}},
            )
            container.start()
            raise RuntimeError("simulated failure")
        post = snapshot_docker_state(client)
        assert baseline.diff(post) == {}
    finally:
        client.close()
