#!/bin/sh
# Boot systemd in a throwaway Debian container and run both sandboxed services
# in it (systemd-in-container.sh holds the checks).
#
# CI only. systemd as PID 1 and the units' mount namespaces need a privileged
# container, which could reach the machine under it, so this refuses to start
# anywhere but on a disposable GitHub Actions runner. The container has no
# network: the APIs it talks to are fakes on its own loopback.
set -eu

if [ "${GITHUB_ACTIONS:-}" != true ]; then
    echo "tests/e2e/systemd.sh: runs a privileged container; only for a GitHub Actions runner" >&2
    exit 1
fi

root=$(CDPATH="" cd -- "$(dirname -- "$0")/../.." && pwd)
base=${E2E_IMAGE:-mirror.gcr.io/library/debian:13}
image=dns-failover-e2e-systemd
container=dns-failover-e2e-systemd

# dnsmasq is disabled so that it first starts once its config is in place. The
# marker file is what systemd-in-container.sh requires before it does anything.
docker build --tag "$image" --build-arg "BASE=$base" - <<'DOCKERFILE'
ARG BASE
FROM ${BASE}
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      bind9-dnsutils ca-certificates dbus dnsmasq openssl python3 systemd systemd-sysv \
 && systemctl disable dnsmasq.service \
 && touch /etc/dns-failover-e2e-container
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE

trap 'docker rm --force "$container" >/dev/null 2>&1 || true' EXIT
docker run --detach --name "$container" \
    --privileged --cgroupns=private --network none \
    --tmpfs /run --tmpfs /run/lock \
    --env container=docker \
    --volume "$root:/src:ro" \
    "$image" >/dev/null

# "degraded" is a finished boot too: some stock units cannot work in a container.
state=
tries=0
while [ "$tries" -lt 60 ]; do
    state=$(docker exec "$container" systemctl is-system-running 2>/dev/null || true)
    case $state in running | degraded) break ;; esac
    tries=$((tries + 1))
    sleep 1
done
case $state in
    running | degraded) echo "systemd booted: $state" ;;
    *)
        echo "FAIL: systemd did not finish booting (state '$state')" >&2
        docker logs "$container" >&2 || true
        exit 1
        ;;
esac

docker exec "$container" bash /src/tests/e2e/systemd-in-container.sh
