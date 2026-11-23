#!/usr/bin/env bash
# Interop tests of the SSH agent with real OpenSSH (>= 8.9) and Git (spec/09 §7, cmd/symbolon/interop_test.go,
# build tag "interop"). The agent runs in the test process against the in-memory server; ssh, sshd, ssh-add,
# ssh-keygen and git are the real programs. The tests run as root (sshd and the peer check with a second user).
#
#   scripts/interop-ssh.sh               build the test binary and run it here (CI job "ssh-interop": sudo)
#   scripts/interop-ssh.sh --container   build it and run it in a debian:13 container (PODMAN, default podman;
#                                        in a toolbox/distrobox: PODMAN="distrobox-host-exec podman")
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/out/interop"
mkdir -p "$out"
(cd "$root" && CGO_ENABLED=0 nice -n 10 go test -c -tags interop -o "$out/symbolon-interop.test" ./cmd/symbolon)
args=(-test.run '^TestInterop' -test.v -test.count=1)
if [ "${1:-}" = "--container" ]; then
  podman="${PODMAN:-podman}"
  $podman build -q -t symbolon-ssh-interop -f "$root/scripts/interop/Containerfile" "$root/scripts/interop"
  exec $podman run --rm -v "$out:/t:ro,Z" symbolon-ssh-interop /t/symbolon-interop.test "${args[@]}"
fi
if [ "$(id -u)" -ne 0 ]; then
  exec sudo env "PATH=$PATH" "$out/symbolon-interop.test" "${args[@]}"
fi
exec "$out/symbolon-interop.test" "${args[@]}"
