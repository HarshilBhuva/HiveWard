"""Mocked unit tests for ZeroResidueDockerContext."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from hiveward.runtime.docker_hygiene import (
    MANAGED_LABEL,
    MANAGED_VALUE,
    RUN_ID_LABEL,
    DockerResidueError,
    ZeroResidueDockerContext,
)


def _matches_filters(labels: dict[str, str], filters: dict[str, Any] | None) -> bool:
    if not filters:
        return True
    label_filters: list[str] = filters.get("label", [])
    for item in label_filters:
        key, _, value = item.partition("=")
        if labels.get(key) != value:
            return False
    return True


@dataclass
class _FakeContainer:
    id: str
    labels: dict[str, str] = field(default_factory=dict)
    removed: bool = False
    _store: list[_FakeContainer] = field(default_factory=list, repr=False)

    def remove(self, force: bool = False, v: bool = False) -> None:
        assert force is True and v is True
        self.removed = True
        if self in self._store:
            self._store.remove(self)


@dataclass
class _FakeNetwork:
    id: str
    name: str
    labels: dict[str, str] = field(default_factory=dict)
    _store: list[_FakeNetwork] = field(default_factory=list, repr=False)

    def remove(self) -> None:
        if self in self._store:
            self._store.remove(self)


@dataclass
class _FakeVolume:
    name: str
    labels: dict[str, str] = field(default_factory=dict)
    _store: list[_FakeVolume] = field(default_factory=list, repr=False)

    def remove(self, force: bool = False) -> None:
        assert force is True
        if self in self._store:
            self._store.remove(self)


@dataclass
class _FakeImage:
    id: str
    labels: dict[str, str] = field(default_factory=dict)


class _FakeContainersAPI:
    def __init__(self, store: list[_FakeContainer]) -> None:
        self._store = store

    def list(self, all: bool = False, filters: dict[str, Any] | None = None) -> list[Any]:
        return [c for c in self._store if _matches_filters(c.labels, filters)]

    def create(self, image: str, **kwargs: Any) -> _FakeContainer:
        labels = dict(kwargs.get("labels", {}))
        container = _FakeContainer(
            id=f"c-{len(self._store) + 1}-{image}",
            labels=labels,
            _store=self._store,
        )
        self._store.append(container)
        return container


class _FakeNetworksAPI:
    def __init__(self, store: list[_FakeNetwork]) -> None:
        self._store = store

    def list(self, filters: dict[str, Any] | None = None) -> list[Any]:
        return [n for n in self._store if _matches_filters(n.labels, filters)]

    def create(self, name: str, **kwargs: Any) -> _FakeNetwork:
        network = _FakeNetwork(
            id=f"n-{name}",
            name=name,
            labels=dict(kwargs.get("labels", {})),
            _store=self._store,
        )
        self._store.append(network)
        return network


class _FakeVolumesAPI:
    def __init__(self, store: list[_FakeVolume]) -> None:
        self._store = store

    def list(self, filters: dict[str, Any] | None = None) -> list[Any]:
        return [v for v in self._store if _matches_filters(v.labels, filters)]

    def create(self, name: str, **kwargs: Any) -> _FakeVolume:
        volume = _FakeVolume(
            name=name,
            labels=dict(kwargs.get("labels", {})),
            _store=self._store,
        )
        self._store.append(volume)
        return volume


class _FakeImagesAPI:
    def __init__(self, store: list[_FakeImage]) -> None:
        self._store = store

    def list(self, all: bool = False, filters: dict[str, Any] | None = None) -> list[Any]:
        return [i for i in self._store if _matches_filters(i.labels, filters)]

    def pull(self, repository: str, tag: str | None = None) -> _FakeImage:
        img = _FakeImage(id=f"sha256:{repository}:{tag or 'latest'}")
        self._store.append(img)
        return img

    def remove(self, image: str, force: bool = False, noprune: bool = False) -> None:
        self._store[:] = [i for i in self._store if i.id != image]


class _FakeDockerClient:
    def __init__(self) -> None:
        self._containers: list[_FakeContainer] = []
        self._networks: list[_FakeNetwork] = []
        self._volumes: list[_FakeVolume] = []
        self._images: list[_FakeImage] = []
        self.containers = _FakeContainersAPI(self._containers)
        self.networks = _FakeNetworksAPI(self._networks)
        self.volumes = _FakeVolumesAPI(self._volumes)
        self.images = _FakeImagesAPI(self._images)

    def close(self) -> None:
        pass


def _seeded_client() -> _FakeDockerClient:
    client = _FakeDockerClient()
    client._containers.append(
        _FakeContainer(id="pre-existing-c1", labels={"owner": "user"}, _store=client._containers)
    )
    client._networks.append(
        _FakeNetwork(id="pre-existing-n1", name="bridge", _store=client._networks)
    )
    client._volumes.append(_FakeVolume(name="pre-existing-v1", _store=client._volumes))
    client._images.append(_FakeImage(id="sha256:pre-existing-img"))
    return client


def test_clean_exit_removes_managed_and_preserves_preexisting() -> None:
    client = _seeded_client()
    with ZeroResidueDockerContext(client=client, run_id="run-clean") as ctx:  # type: ignore[arg-type]
        img = ctx.pull_image("busybox", tag="latest")
        assert img.id is not None
        net: Any = ctx.create_network("hw-test-net")
        vol: Any = ctx.create_volume("hw-test-vol")
        container = ctx.create_container(img.id)

        assert container.labels[MANAGED_LABEL] == MANAGED_VALUE
        assert container.labels[RUN_ID_LABEL] == "run-clean"
        assert net.labels[MANAGED_LABEL] == MANAGED_VALUE
        assert vol.labels[MANAGED_LABEL] == MANAGED_VALUE

    assert [c.id for c in client._containers] == ["pre-existing-c1"]
    assert [n.id for n in client._networks] == ["pre-existing-n1"]
    assert [v.name for v in client._volumes] == ["pre-existing-v1"]
    assert [i.id for i in client._images] == ["sha256:pre-existing-img"]


def test_exception_still_tears_down_resources() -> None:
    client = _seeded_client()
    with (
        pytest.raises(ValueError, match="boom"),
        ZeroResidueDockerContext(client=client, run_id="run-exc") as ctx,  # type: ignore[arg-type]
    ):
        ctx.pull_image("alpine", tag="3.20")
        ctx.create_network("hw-exc-net")
        ctx.create_volume("hw-exc-vol")
        ctx.create_container("alpine:3.20")
        raise ValueError("boom")

    assert [c.id for c in client._containers] == ["pre-existing-c1"]
    assert [n.id for n in client._networks] == ["pre-existing-n1"]
    assert [v.name for v in client._volumes] == ["pre-existing-v1"]
    assert [i.id for i in client._images] == ["sha256:pre-existing-img"]


def test_raises_docker_residue_error_on_simulated_leak() -> None:
    client = _seeded_client()
    with (
        pytest.raises(DockerResidueError) as exc_info,
        ZeroResidueDockerContext(client=client, run_id="run-leak"),  # type: ignore[arg-type]
    ):
        # Unlabeled container simulates a leaked resource not removed by label cleanup.
        client._containers.append(
            _FakeContainer(id="leaked-unlabeled-c9", labels={}, _store=client._containers)
        )

    assert "leaked-unlabeled-c9" in str(exc_info.value)
    assert exc_info.value.leaked == {"containers": ["leaked-unlabeled-c9"]}
