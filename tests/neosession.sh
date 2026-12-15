#!/bin/bash
# Builds as the ordinary user; the privileged phase owns a private PID/mount
# namespace, a pam_start_confdir config, and the fixed disposable cgroup root.
set -euo pipefail
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[[ $EUID != 0 ]] || { echo 'build as an ordinary user' >&2; exit 77; }
for cmd in cargo cc sudo unshare python3 mount umount; do command -v "$cmd" >/dev/null || exit 77; done
sudo -n unshare --mount --propagation private --pid --fork --mount-proc true || exit 77
username=$(id -un)
uid=$(id -u)
work=$(mktemp -d /tmp/neosession-build.XXXXXX)
trap 'rm -rf "$work"' EXIT
cc -Wall -Wextra -Werror "$repo/tests/neosession-pam.c" -lpam -o "$work/host"
cargo build --manifest-path "$repo/Cargo.toml" --locked -p pam-neosession
cargo build --manifest-path "$repo/Cargo.toml" --locked -p neosession --bin sessionctl --example check-lifecycle
sudo -n unshare --mount --propagation private --pid --fork --mount-proc \
    python3 -B "$repo/tests/neosession.py" "$work/host" \
    "$repo/target/debug/examples/check-lifecycle" "$repo/target/debug/libpam_neosession.so" "$username" "$uid"
sudo -n unshare --mount --propagation private --pid --fork --mount-proc \
    python3 -B "$repo/tests/sessionctl.py" "$work/host" \
    "$repo/target/debug/libpam_neosession.so" "$repo/target/debug/sessionctl" "$username" "$uid"
