#!/usr/bin/env bash
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "Usage: $0 <command> [args...]" >&2
  exit 2
fi

if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is unavailable." >&2
  exit 1
fi

TMPDIR_STATE="$(mktemp -d)"
PRE_CONTAINERS="${TMPDIR_STATE}/pre_containers.txt"
PRE_IMAGES="${TMPDIR_STATE}/pre_images.txt"
PRE_VOLUMES="${TMPDIR_STATE}/pre_volumes.txt"
PRE_NETWORKS="${TMPDIR_STATE}/pre_networks.txt"

POST_CONTAINERS="${TMPDIR_STATE}/post_containers.txt"
POST_IMAGES="${TMPDIR_STATE}/post_images.txt"
POST_VOLUMES="${TMPDIR_STATE}/post_volumes.txt"
POST_NETWORKS="${TMPDIR_STATE}/post_networks.txt"

EPHEMERAL_BUILDER=""

snapshot_state() {
  local c_file="$1" i_file="$2" v_file="$3" n_file="$4"
  docker ps -aq --no-trunc | sort -u >"${c_file}"
  docker images -aq --no-trunc | sort -u >"${i_file}"
  docker volume ls -q | sort -u >"${v_file}"
  docker network ls -q --no-trunc | sort -u >"${n_file}"
}

cleanup_and_verify() {
  local exit_code=$?
  trap - EXIT INT TERM

  # Tear down any compose stack created under lab/docker-compose.yml (best-effort).
  if [[ -f "lab/docker-compose.yml" ]]; then
    docker compose -f lab/docker-compose.yml --profile lite --profile blind --profile cve --profile wazuh down --volumes --remove-orphans --rmi all >/dev/null 2>&1 || true
  fi

  # Remove any temporary BuildKit builder created by this wrapper (isolated build cache).
  if [[ -n "${EPHEMERAL_BUILDER}" ]]; then
    docker buildx rm --force "${EPHEMERAL_BUILDER}" >/dev/null 2>&1 || true
  fi

  # Remove only objects labeled hiveward.managed=true or newly created during this run.
  local mid_containers managed_containers mid_networks managed_networks mid_volumes managed_volumes mid_images managed_images
  mid_containers="$(comm -13 "${PRE_CONTAINERS}" <(docker ps -aq --no-trunc | sort -u) || true)"
  if [[ -n "${mid_containers}" ]]; then
    echo "${mid_containers}" | xargs -r docker rm -fv >/dev/null 2>&1 || true
  fi

  managed_containers="$(docker ps -aq --no-trunc --filter "label=hiveward.managed=true" || true)"
  if [[ -n "${managed_containers}" ]]; then
    echo "${managed_containers}" | xargs -r docker rm -fv >/dev/null 2>&1 || true
  fi

  mid_networks="$(comm -13 "${PRE_NETWORKS}" <(docker network ls -q --no-trunc | sort -u) || true)"
  if [[ -n "${mid_networks}" ]]; then
    echo "${mid_networks}" | xargs -r docker network rm >/dev/null 2>&1 || true
  fi

  managed_networks="$(docker network ls -q --no-trunc --filter "label=hiveward.managed=true" || true)"
  if [[ -n "${managed_networks}" ]]; then
    echo "${managed_networks}" | xargs -r docker network rm >/dev/null 2>&1 || true
  fi

  mid_volumes="$(comm -13 "${PRE_VOLUMES}" <(docker volume ls -q | sort -u) || true)"
  if [[ -n "${mid_volumes}" ]]; then
    echo "${mid_volumes}" | xargs -r docker volume rm -f >/dev/null 2>&1 || true
  fi

  managed_volumes="$(docker volume ls -q --filter "label=hiveward.managed=true" || true)"
  if [[ -n "${managed_volumes}" ]]; then
    echo "${managed_volumes}" | xargs -r docker volume rm -f >/dev/null 2>&1 || true
  fi

  mid_images="$(comm -13 "${PRE_IMAGES}" <(docker images -aq --no-trunc | sort -u) || true)"
  if [[ -n "${mid_images}" ]]; then
    echo "${mid_images}" | xargs -r docker rmi -f >/dev/null 2>&1 || true
  fi

  managed_images="$(docker images -aq --no-trunc --filter "label=hiveward.managed=true" || true)"
  if [[ -n "${managed_images}" ]]; then
    echo "${managed_images}" | xargs -r docker rmi -f >/dev/null 2>&1 || true
  fi

  snapshot_state "${POST_CONTAINERS}" "${POST_IMAGES}" "${POST_VOLUMES}" "${POST_NETWORKS}"

  local residue=0
  for kind in containers images volumes networks; do
    local pre_f="${TMPDIR_STATE}/pre_${kind}.txt"
    local post_f="${TMPDIR_STATE}/post_${kind}.txt"
    local leaked
    leaked="$(comm -13 "${pre_f}" "${post_f}" || true)"
    if [[ -n "${leaked}" ]]; then
      echo "ERROR: Residual Docker ${kind} detected:" >&2
      echo "${leaked}" >&2
      residue=1
    fi
  done

  rm -rf "${TMPDIR_STATE}"

  if [[ "${residue}" -ne 0 ]]; then
    exit 1
  fi
  exit "${exit_code}"
}

snapshot_state "${PRE_CONTAINERS}" "${PRE_IMAGES}" "${PRE_VOLUMES}" "${PRE_NETWORKS}"
trap cleanup_and_verify EXIT INT TERM

# Opt-in ephemeral BuildKit builder so build cache is destroyed with the builder.
if [[ "${HIVEWARD_EPHEMERAL_BUILDX:-0}" == "1" ]] && docker buildx version >/dev/null 2>&1; then
  EPHEMERAL_BUILDER="hiveward-ephemeral-$$"
  if docker buildx create --name "${EPHEMERAL_BUILDER}" --driver docker-container >/dev/null 2>&1; then
    export BUILDX_BUILDER="${EPHEMERAL_BUILDER}"
  else
    EPHEMERAL_BUILDER=""
  fi
fi

"$@"
