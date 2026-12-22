#!/bin/bash
# Normal-user build, then an exclusively allocated cgroup and private mounts.
set -euo pipefail
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[[ $EUID != 0 ]] || { echo 'build as an ordinary user' >&2; exit 77; }
for command in cargo cc sudo dbus-daemon busctl python3 unshare mount findmnt setpriv; do command -v "$command" >/dev/null || exit 77; done
sudo -n true || exit 77
sudo -n unshare --cgroup --mount --propagation private true || { echo 'SKIP: private cgroup/mount namespaces unavailable' >&2; exit 77; }
work=$(mktemp -d /tmp/sessiond-root-build.XXXXXX)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
cc -Wall -Wextra -Werror -DTEST_UID="$(id -u)" -DTEST_GID="$(id -g)" "$repo/tests/root-manager.c" -o "$work/manager"
cc -shared -fPIC -Wall -Wextra -Werror "$repo/tests/root-private-pam.c" -lpam -o "$work/private-pam.so"
cc -Wall -Wextra -Werror "$repo/tests/root-e2e.c" -lpam -o "$work/host"
CARGO_TARGET_DIR="$work/target" SESSIOND_USER_SERVICE_MANAGER="$work/manager" cargo build --manifest-path "$repo/Cargo.toml" --workspace --locked
sudo -n python3 -B "$repo/tests/root-e2e.py" "$work" "$(id -un)" "$(id -u)" "$(id -g)"
