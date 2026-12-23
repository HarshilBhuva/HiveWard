"""Deterministic zero-residue Docker lifecycle and hygiene manager."""

from __future__ import annotations

import signal
import threading
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import docker
import structlog
from docker.errors import APIError, DockerException, NotFound

if TYPE_CHECKING:
    from types import FrameType, TracebackType

    from docker.models.containers import Container
    from docker.models.images import Image
    from docker.models.networks import Network
    from docker.models.volumes import Volume

logger = structlog.get_logger(__name__)

MANAGED_LABEL = "hiveward.managed"
MANAGED_VALUE = "true"
RUN_ID_LABEL = "hiveward.run_id"


@dataclass(frozen=True, slots=True)
class DockerSnapshot:
    """Immutable point-in-time snapshot of Docker daemon resource identifiers."""

    container_ids: frozenset[str]
    image_ids: frozenset[str]
    volume_names: frozenset[str]
    network_ids: frozenset[str]

    def counts(self) -> dict[str, int]:
        """Return resource counts for diagnostics and logging."""
        return {
            "containers": len(self.container_ids),
            "images": len(self.image_ids),
            "volumes": len(self.volume_names),
            "networks": len(self.network_ids),
        }

    def diff(self, post: DockerSnapshot) -> dict[str, list[str]]:
        """Compute resources present in ``post`` that were not in ``self`` (leaks)."""
        leaks: dict[str, list[str]] = {}
        containers = sorted(post.container_ids - self.container_ids)
        images = sorted(post.image_ids - self.image_ids)
        volumes = sorted(post.volume_names - self.volume_names)
        networks = sorted(post.network_ids - self.network_ids)
        if containers:
            leaks["containers"] = containers
        if images:
            leaks["images"] = images
        if volumes:
            leaks["volumes"] = volumes
        if networks:
            leaks["networks"] = networks
        return leaks

    def missing(self, post: DockerSnapshot) -> dict[str, list[str]]:
        """Compute resources present in ``self`` that disappeared in ``post``."""
        gone: dict[str, list[str]] = {}
        containers = sorted(self.container_ids - post.container_ids)
        images = sorted(self.image_ids - post.image_ids)
        volumes = sorted(self.volume_names - post.volume_names)
        networks = sorted(self.network_ids - post.network_ids)
        if containers:
            gone["containers"] = containers
        if images:
            gone["images"] = images
        if volumes:
            gone["volumes"] = volumes
        if networks:
            gone["networks"] = networks
        return gone


class DockerResidueError(RuntimeError):
    """Raised when post-run Docker state does not match the pre-run snapshot."""

    def __init__(
        self,
        *,
        run_id: str,
        leaked: dict[str, list[str]],
        missing: dict[str, list[str]] | None = None,
    ) -> None:
        self.run_id = run_id
        self.leaked = leaked
        self.missing = missing or {}
        parts = [f"Docker residue detected after run {run_id}:"]
        if leaked:
            parts.append(f"leaked={leaked}")
        if self.missing:
            parts.append(f"missing={self.missing}")
        super().__init__(" ".join(parts))


def _label_filters(run_id: str | None = None) -> list[str]:
    labels = [f"{MANAGED_LABEL}={MANAGED_VALUE}"]
    if run_id is not None:
        labels.append(f"{RUN_ID_LABEL}={run_id}")
    return labels


def snapshot_docker_state(client: docker.DockerClient) -> DockerSnapshot:
    """Capture existing Docker containers, images, volumes, and networks."""
    containers = client.containers.list(all=True)
    images = client.images.list(all=True)
    volumes = client.volumes.list()
    networks = client.networks.list()
    return DockerSnapshot(
        container_ids=frozenset(str(c.id) for c in containers if c.id),
        image_ids=frozenset(str(img.id) for img in images if img.id),
        volume_names=frozenset(str(v.name) for v in volumes if v.name),
        network_ids=frozenset(str(n.id) for n in networks if n.id),
    )


def _safe_remove_container(container: Any) -> bool:
    try:
        container.remove(force=True, v=True)
        return True
    except (NotFound, APIError) as exc:
        logger.warning("docker_container_remove_failed", id=container.id, error=str(exc))
        return False


def _safe_remove_network(network: Any) -> bool:
    try:
        network.remove()
        return True
    except (NotFound, APIError) as exc:
        logger.warning("docker_network_remove_failed", id=network.id, error=str(exc))
        return False


def _safe_remove_volume(volume: Any) -> bool:
    try:
        volume.remove(force=True)
        return True
    except (NotFound, APIError) as exc:
        logger.warning("docker_volume_remove_failed", name=volume.name, error=str(exc))
        return False


def _safe_remove_image(client: docker.DockerClient, image_id: str) -> bool:
    try:
        client.images.remove(image=image_id, force=True, noprune=False)
        return True
    except NotFound:
        return False
    except APIError as exc:
        logger.warning("docker_image_remove_failed", image_id=image_id, error=str(exc))
        return False


def cleanup_managed_resources(
    client: docker.DockerClient,
    *,
    run_id: str | None = None,
    pre_snapshot: DockerSnapshot | None = None,
    extra_image_ids: set[str] | None = None,
) -> dict[str, int]:
    """Force-remove HiveWard-managed Docker resources without touching unrelated host objects.

    If ``pre_snapshot`` is provided, also removes any image IDs that were not present
    before the run (e.g. newly pulled images).
    """
    filters: dict[str, Any] = {"label": _label_filters(run_id)}
    removed = {"containers": 0, "networks": 0, "volumes": 0, "images": 0}

    # 1. Containers (must go first so networks/volumes detach cleanly).
    for container in client.containers.list(all=True, filters=filters):
        if _safe_remove_container(container):
            removed["containers"] += 1

    # 2. Networks.
    for network in client.networks.list(filters=filters):
        if _safe_remove_network(network):
            removed["networks"] += 1

    # 3. Volumes.
    for volume in client.volumes.list(filters=filters):
        if _safe_remove_volume(volume):
            removed["volumes"] += 1

    # 4. Managed images + any newly pulled images not in pre-run snapshot.
    image_ids_to_remove: set[str] = set(extra_image_ids or ())
    for image in client.images.list(all=True, filters=filters):
        if image.id:
            image_ids_to_remove.add(str(image.id))

    if pre_snapshot is not None:
        current_images = {str(img.id) for img in client.images.list(all=True) if img.id}
        image_ids_to_remove.update(current_images - pre_snapshot.image_ids)
        # Never delete an image that existed before the run.
        image_ids_to_remove -= pre_snapshot.image_ids

    for image_id in sorted(image_ids_to_remove):
        if _safe_remove_image(client, image_id):
            removed["images"] += 1

    return removed


@dataclass
class _SignalState:
    installed: bool = False
    prev_sigint: Any = None
    prev_sigterm: Any = None


@dataclass
class ZeroResidueDockerContext:
    """Context manager guaranteeing zero residual Docker artifacts after execution."""

    client: docker.DockerClient | None = None
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    strict_missing: bool = False
    _owns_client: bool = field(init=False, default=False)
    _pre_snapshot: DockerSnapshot | None = field(init=False, default=None)
    _tracked_image_ids: set[str] = field(init=False, default_factory=set)
    _cleaned: bool = field(init=False, default=False)
    _signal_state: _SignalState = field(init=False, default_factory=_SignalState)

    @property
    def pre_snapshot(self) -> DockerSnapshot:
        """Return the baseline Docker snapshot captured on entering the context."""
        if self._pre_snapshot is None:
            raise RuntimeError("ZeroResidueDockerContext has not been entered yet.")
        return self._pre_snapshot

    @property
    def docker_client(self) -> docker.DockerClient:
        """Return the active Docker client."""
        if self.client is None:
            raise RuntimeError("ZeroResidueDockerContext has not been entered yet.")
        return self.client

    def labels(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        """Return mandatory HiveWard management labels merged with any optional labels."""
        merged = {
            MANAGED_LABEL: MANAGED_VALUE,
            RUN_ID_LABEL: self.run_id,
        }
        if extra:
            merged.update(extra)
        return merged

    def register_image_id(self, image_id: str) -> None:
        """Register a newly created/committed image ID for guaranteed teardown."""
        if image_id and (
            self._pre_snapshot is None or image_id not in self._pre_snapshot.image_ids
        ):
            self._tracked_image_ids.add(str(image_id))

    def pull_image(self, repository: str, tag: str | None = None) -> Image:
        """Pull an image and record its ID for guaranteed teardown if newly pulled."""
        image = self.docker_client.images.pull(repository, tag=tag)
        if image.id and image.id not in self.pre_snapshot.image_ids:
            self._tracked_image_ids.add(str(image.id))
        return image

    def create_network(self, name: str, **kwargs: Any) -> Network:
        """Create a Docker network tagged with HiveWard ownership labels."""
        labels = self.labels(kwargs.pop("labels", None))
        return self.docker_client.networks.create(name=name, labels=labels, **kwargs)

    def create_volume(self, name: str, **kwargs: Any) -> Volume:
        """Create a Docker volume tagged with HiveWard ownership labels."""
        labels = self.labels(kwargs.pop("labels", None))
        return self.docker_client.volumes.create(name=name, labels=labels, **kwargs)

    def create_container(self, image: str, **kwargs: Any) -> Container:
        """Create a Docker container tagged with HiveWard ownership labels."""
        labels = self.labels(kwargs.pop("labels", None))
        return self.docker_client.containers.create(image=image, labels=labels, **kwargs)

    def run_container(self, image: str, **kwargs: Any) -> Any:
        """Run a Docker container tagged with HiveWard ownership labels."""
        labels = self.labels(kwargs.pop("labels", None))
        return self.docker_client.containers.run(image=image, labels=labels, **kwargs)

    def __enter__(self) -> ZeroResidueDockerContext:
        if self.client is None:
            self.client = docker.from_env()
            self._owns_client = True
        self._pre_snapshot = snapshot_docker_state(self.client)
        self._cleaned = False
        self._install_signal_handlers()
        logger.info(
            "docker_hygiene_started",
            run_id=self.run_id,
            baseline=self._pre_snapshot.counts(),
        )
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        try:
            self.cleanup_and_verify()
        finally:
            self._restore_signal_handlers()
            if self._owns_client and self.client is not None:
                try:
                    self.client.close()
                except DockerException as exc:
                    logger.warning("docker_client_close_failed", error=str(exc))
                self.client = None

    def cleanup_and_verify(self) -> DockerSnapshot:
        """Tear down managed/new Docker resources and assert exact match to baseline."""
        if self._cleaned:
            return self.pre_snapshot
        self._cleaned = True

        client = self.docker_client
        pre = self.pre_snapshot
        removed = cleanup_managed_resources(
            client,
            run_id=self.run_id,
            pre_snapshot=pre,
            extra_image_ids=self._tracked_image_ids,
        )
        post = snapshot_docker_state(client)
        leaked = pre.diff(post)
        missing = pre.missing(post) if self.strict_missing else {}
        logger.info(
            "docker_hygiene_finished",
            run_id=self.run_id,
            removed=removed,
            baseline=pre.counts(),
            post=post.counts(),
            leaked=leaked,
        )
        if leaked or missing:
            raise DockerResidueError(run_id=self.run_id, leaked=leaked, missing=missing)
        return post

    def _install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        self._signal_state.prev_sigint = signal.getsignal(signal.SIGINT)
        self._signal_state.prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)
        self._signal_state.installed = True

    def _restore_signal_handlers(self) -> None:
        if not self._signal_state.installed:
            return
        if threading.current_thread() is not threading.main_thread():
            return
        signal.signal(signal.SIGINT, self._signal_state.prev_sigint)
        signal.signal(signal.SIGTERM, self._signal_state.prev_sigterm)
        self._signal_state.installed = False

    def _handle_signal(self, signum: int, _frame: FrameType | None) -> None:
        logger.warning("docker_hygiene_signal_received", run_id=self.run_id, signum=signum)
        try:
            self.cleanup_and_verify()
        except Exception as exc:
            logger.error("docker_hygiene_signal_cleanup_failed", run_id=self.run_id, error=str(exc))
        raise SystemExit(128 + signum)
