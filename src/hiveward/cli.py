"""Command-line interface for HiveWard."""

from __future__ import annotations

import docker
import typer
from docker.errors import DockerException

from hiveward import __version__
from hiveward.runtime.docker_hygiene import (
    cleanup_managed_resources,
    snapshot_docker_state,
)

app = typer.Typer(
    name="hiveward",
    help="HiveWard: autonomous multi-agent security monitoring and sandbox-verified patching.",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Print the HiveWard version."""
    typer.echo(f"hiveward {__version__}")


@app.command()
def doctor() -> None:
    """Check Docker daemon availability without creating or leaving artifacts."""
    try:
        client = docker.from_env()
    except DockerException as exc:
        typer.echo(f"docker: unavailable ({exc})", err=True)
        raise typer.Exit(code=1) from exc

    try:
        info = client.info()
        snap = snapshot_docker_state(client)
        server_version = info.get("ServerVersion", "unknown")
        typer.echo(f"docker: ok (server {server_version})")
        typer.echo(f"baseline: {snap.counts()}")
    except DockerException as exc:
        typer.echo(f"docker: unavailable ({exc})", err=True)
        raise typer.Exit(code=1) from exc
    finally:
        client.close()


@app.command()
def cleanup(
    verify: bool = typer.Option(
        False,
        "--verify",
        help="Verify no hiveward.managed=true resources remain after cleanup.",
    ),
) -> None:
    """Remove any leftover hiveward.managed=true Docker resources."""
    try:
        client = docker.from_env()
    except DockerException as exc:
        typer.echo(f"docker: unavailable ({exc})", err=True)
        raise typer.Exit(code=1) from exc

    try:
        removed = cleanup_managed_resources(client)
        typer.echo(f"removed: {removed}")
        if verify:
            filters: dict[str, str | list[str] | bool] = {"label": ["hiveward.managed=true"]}
            remaining = {
                "containers": len(client.containers.list(all=True, filters=filters)),
                "networks": len(client.networks.list(filters=filters)),
                "volumes": len(client.volumes.list(filters=filters)),
                "images": len(client.images.list(all=True, filters=filters)),
            }
            if any(remaining.values()):
                typer.echo(f"residue remaining: {remaining}", err=True)
                raise typer.Exit(code=1)
            typer.echo("verify: ok (0 hiveward.managed resources remaining)")
    except DockerException as exc:
        typer.echo(f"cleanup failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    finally:
        client.close()


if __name__ == "__main__":
    app()
