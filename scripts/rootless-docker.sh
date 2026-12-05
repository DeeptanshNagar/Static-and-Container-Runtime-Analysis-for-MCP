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
  # The runner image installs docker-ce from Docker's apt repo and then removes
  # that repo (actions/runner-images install-docker.sh), so add it back and
  # install rootless-extras at the SAME version as the installed docker-ce.
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc]" \
       "https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -q
  version="$(dpkg-query -W -f='${Version}' docker-ce)"
  sudo apt-get install -y -q "docker-ce-rootless-extras=${version}"
fi
sudo systemctl disable --now docker.service docker.socket
sudo rm -f /var/run/docker.sock
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
dockerd-rootless-setuptool.sh install --force
export DOCKER_HOST="unix://${XDG_RUNTIME_DIR}/docker.sock"
wait_for_docker() {
  for _ in $(seq 60); do docker info >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
# Without a systemd user session the setup tool installs but does not start the daemon.
if ! wait_for_docker; then
  nohup dockerd-rootless.sh > /tmp/dockerd-rootless.log 2>&1 &
  wait_for_docker || { cat /tmp/dockerd-rootless.log; exit 1; }
fi
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "DOCKER_HOST=${DOCKER_HOST}" >> "$GITHUB_ENV"
  echo "XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR}" >> "$GITHUB_ENV"
fi
docker info --format '{{json .SecurityOptions}}' | grep rootless
