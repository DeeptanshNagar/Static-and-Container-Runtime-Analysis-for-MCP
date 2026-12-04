#!/usr/bin/env bash
# Replace the runner's rootful Docker with rootless Docker (GitHub ubuntu-24.04 runners).
# Exports DOCKER_HOST / XDG_RUNTIME_DIR to later steps via $GITHUB_ENV when present.
set -euxo pipefail
sudo apt-get update -q && sudo apt-get install -y -q uidmap
# Ubuntu 24.04 restricts unprivileged user namespaces; rootless Docker needs them.
if sysctl -n kernel.apparmor_restrict_unprivileged_userns >/dev/null 2>&1; then
  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
fi
if ! command -v dockerd-rootless-setuptool.sh >/dev/null; then
  sudo apt-get install -y -q docker-ce-rootless-extras
fi
sudo systemctl disable --now docker.service docker.socket
sudo rm -f /var/run/docker.sock
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
dockerd-rootless-setuptool.sh install --force
export DOCKER_HOST="unix://${XDG_RUNTIME_DIR}/docker.sock"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "DOCKER_HOST=${DOCKER_HOST}" >> "$GITHUB_ENV"
  echo "XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR}" >> "$GITHUB_ENV"
fi
docker info --format '{{json .SecurityOptions}}' | grep rootless
