#!/usr/bin/env bash
# Run dns-upstream-check.service and tailscale-dns-failover.service under a
# real systemd, inside the throwaway container that tests/e2e/systemd.sh boots.
#
#   sandbox    systemd reports every setting, and a probe started by each unit
#              finds the restrictions in force. The same probe in the unit
#              without its sandbox must find none, so it cannot pass by itself.
#   check 1    the local monitor writes servers.conf, and the packaged dnsmasq,
#              running as its own user, reloads when the primary stops answering
#   check 2    the Tailscale monitor reads its config under /root and writes its
#              state, against fake-api.py and placeholder credentials
#   check 3    systemd-analyze security scores each unit lower than before
#
# "Before" is the unit with its sandbox settings removed.
set -euo pipefail

if [ "$(id -u)" -ne 0 ] || [ ! -e /etc/dns-failover-e2e-container ] || [ ! -d /run/systemd/system ]; then
    echo "systemd-in-container.sh runs only in the container that tests/e2e/systemd.sh boots" >&2
    exit 1
fi

SRC=/src
UNITS=/etc/systemd/system
WORK=/run/e2e
PROBE=/usr/local/lib/e2e/sandbox-probe.py
CHECK=dns-upstream-check
TAILSCALE=tailscale-dns-failover
CONFIG=/root/.config/tailscale-dns-failover/config.json
STATE=/var/lib/tailscale-dns-failover/state.json
SERVERS=/run/dns-upstream/servers.conf
SANDBOX_KEYS='CapabilityBoundingSet|NoNewPrivileges|ProtectSystem|ProtectHome|PrivateTmp|PrivateDevices|ProtectKernelTunables|ProtectKernelModules|ProtectKernelLogs|ProtectControlGroups|RestrictNamespaces|RestrictSUIDSGID|LockPersonality|RestrictAddressFamilies'

fail() {
    echo "FAIL: $*" >&2
    systemctl --no-pager --full status "$CHECK.service" "$TAILSCALE.service" dnsmasq.service >&2 || true
    journalctl --sync || true
    journalctl --no-pager -n 150 >&2 || true
    if [ -f "$WORK/requests.log" ]; then
        echo "--- fake API requests" >&2
        cat "$WORK/requests.log" >&2
    fi
    exit 1
}
trap 'fail "unexpected error on line $LINENO"' ERR

pass() {
    echo "ok - $*"
}

prop() { # unit property
    systemctl show --property="$2" --value "$1.service"
}

expect_prop() { # unit property expected
    local got
    got=$(prop "$1" "$2")
    [ "$got" = "$3" ] || fail "$1.service: $2 is '$got', expected '$3'"
}

# Start a oneshot: systemctl waits for it and fails when the program does. It
# does not fail for a unit skipped by a Condition, and systemd unloads a finished
# unit, so systemctl show then reports defaults, not that run. Every caller
# therefore checks a file that only this run can have written. reset-failed
# clears the start rate limit, which runs this close together would hit.
run_service() { # unit
    systemctl reset-failed "$1.service" 2>/dev/null || true
    systemctl start "$1.service" || fail "$1.service did not succeed"
}

start_upstream() { # name port example-ip cloudflare-ip
    systemd-run --quiet --collect --unit="e2e-$1" \
        dnsmasq --keep-in-foreground --conf-file=/dev/null --no-resolv --no-hosts \
        --bind-interfaces --listen-address=127.0.0.1 --port="$2" --cache-size=0 \
        --address="/example.com/$3" --address="/cloudflare.com/$4" --pid-file="/run/e2e-$1.pid"
    expect_answer "$2" "$3"
}

expect_answer() { # port expected-address
    local got=""
    for _ in $(seq 1 50); do
        got=$(dig @127.0.0.1 -p "$1" example.com A +short +time=2 +tries=1 2>/dev/null || true)
        [ "$got" = "$2" ] && return 0
        sleep 0.1
    done
    fail "port $1 answered '$got', expected $2"
}

expect_selected() { # port
    local got
    got=$(cat "$SERVERS") || fail "$SERVERS was not written"
    [ "$got" = "server=127.0.0.1#$1" ] || fail "$SERVERS holds '$got', expected port $1"
}

expect_json() { # file python-expression-over-d
    python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(not eval(sys.argv[2]))' "$1" "$2" ||
        fail "$1 does not satisfy: $2; it holds: $(cat "$1")"
}

exposure() { # unit
    systemd-analyze security --no-pager "$1.service" |
        sed -n 's/.*Overall exposure level for [^:]*: \([0-9][0-9.]*\).*/\1/p'
}

# Run the probe in place of the program, inside the unit's own sandbox. It
# writes one "enforced NAME" or "open NAME" line per restriction to the unit's
# writable directory, which also shows that directory is writable.
probe() { # unit output-directory probe-arguments...
    local unit=$1 out=$2/sandbox-probe.txt dropin=/run/systemd/system/$1.service.d
    shift 2
    rm -f "$out"
    mkdir -p "$dropin"
    printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 %s --output %s %s\n' "$PROBE" "$out" "$*" > "$dropin/probe.conf"
    systemctl daemon-reload
    run_service "$unit"
    [ -s "$out" ] || fail "the probe in $unit.service wrote nothing"
    echo "--- probe in $unit.service"
    cat "$out"
    cp "$out" "$WORK/$unit.probe"
    rm -r "$out" "$dropin"
    systemctl daemon-reload
}

install -d -m 0700 "$WORK"
install -D -m 0755 "$SRC/tests/e2e/sandbox-probe.py" "$PROBE"
install -m 0755 "$SRC/dns-upstream-check.py" /usr/local/sbin/dns-upstream-check
install -m 0755 "$SRC/tailscale-dns-failover/monitor.py" /usr/local/sbin/tailscale-dns-failover
install -m 0644 "$SRC/$CHECK.service" "$SRC/tailscale-dns-failover/$TAILSCALE.service" "$UNITS/"
install -D -m 0644 "$SRC/dnsmasq-upstream-failover.conf" "$UNITS/dnsmasq.service.d/upstream-failover.conf"
for unit in "$CHECK" "$TAILSCALE"; do
    grep -vE "^($SANDBOX_KEYS)=" "$UNITS/$unit.service" > "$UNITS/$unit-before.service"
done
systemctl daemon-reload

# Placeholder credentials, in the layout configure.py writes.
install -d -m 0700 /root/.config "$(dirname "$CONFIG")"
(umask 077 && cat > "$CONFIG") <<'JSON'
{"tailnet": "-", "client_id": "YOUR_CLIENT_ID", "client_secret": "YOUR_CLIENT_SECRET",
 "auto_restore": false, "expected_resolver_id": "profile"}
JSON

# The sandbox is applied: what systemd loaded, then what a process meets.
for unit in "$CHECK" "$TAILSCALE"; do
    for key in NoNewPrivileges PrivateTmp PrivateDevices ProtectKernelTunables ProtectKernelModules \
        ProtectKernelLogs ProtectControlGroups RestrictNamespaces RestrictSUIDSGID LockPersonality; do
        expect_prop "$unit" "$key" yes
    done
    expect_prop "$unit" ProtectSystem strict
    families=$(prop "$unit" RestrictAddressFamilies | tr ' ' '\n' | sort | paste -sd ' ')
    [ "$families" = "AF_INET AF_INET6 AF_NETLINK AF_UNIX" ] || fail "$unit.service: RestrictAddressFamilies is '$families'"
done
expect_prop "$CHECK" ProtectHome yes
expect_prop "$CHECK" CapabilityBoundingSet cap_kill
expect_prop "$TAILSCALE" ProtectHome read-only
expect_prop "$TAILSCALE" CapabilityBoundingSet ""
pass "systemd loaded every sandbox setting of both units"

for suffix in "" -before; do
    # CAP_KILL is capability 5, so bit 0x20.
    probe "$CHECK$suffix" /run/dns-upstream --capabilities 0x20 --home hidden --config "$CONFIG"
    probe "$TAILSCALE$suffix" /var/lib/tailscale-dns-failover --capabilities 0 --home read-only --config "$CONFIG"
done
for unit in "$CHECK" "$TAILSCALE"; do
    ! grep -v '^enforced ' "$WORK/$unit.probe" || fail "$unit.service runs with part of its sandbox missing"
    ! grep -v '^open ' "$WORK/$unit-before.probe" || fail "the probe reports a restriction in $unit-before.service, which has none"
done
pass "both sandboxes are in force, and the probe can tell when they are not"

# Check 1. The packaged dnsmasq.service, with this repository's drop-in: the
# monitor runs first and creates servers.conf. The upstreams are not called
# stubby*.service, because the monitor's Wants= would start them again.
cat > /etc/dnsmasq.conf <<CONF
listen-address=127.0.0.1
bind-interfaces
no-resolv
servers-file=$SERVERS
cache-size=0
CONF
start_upstream primary 5453 192.0.2.1 192.0.2.2
start_upstream backup 5454 198.51.100.1 198.51.100.2
[ ! -e "$SERVERS" ] || fail "$SERVERS exists before the monitor ran"
systemctl start dnsmasq.service
expect_selected 5453
expect_answer 53 192.0.2.1
pid=$(prop dnsmasq MainPID)
[ "$pid" = "$(cat /run/dnsmasq/dnsmasq.pid)" ] || fail "dnsmasq.pid does not name the main process $pid"
owner=$(id -nu "$(awk '/^Uid:/ { print $3 }' "/proc/$pid/status")")
[ "$owner" = dnsmasq ] || fail "dnsmasq runs as '$owner', not as its own user"
pass "check 1: the monitor wrote servers.conf; dnsmasq (user $owner) answers from the primary"

systemctl stop e2e-primary.service
run_service "$CHECK"
expect_selected 5454
expect_answer 53 198.51.100.1
[ "$(prop dnsmasq MainPID)" = "$pid" ] || fail "dnsmasq was restarted, not reloaded"
expect_json /run/dns-upstream/state.json '"reload_pending" not in d'
pass "check 1: primary down: the same dnsmasq process reloaded and answers from the backup"

# Check 2. A CA made here, trusted only in this container, signs for both API
# names, which resolve to loopback. The backup resolver on 5454 is still up.
cat > "$WORK/tls.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = dns-failover e2e
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:api.tailscale.com, DNS:dns.controld.com
CNF
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config "$WORK/tls.cnf" -extensions ca \
    -subj "/CN=dns-failover e2e CA" -keyout "$WORK/ca.key" -out "$WORK/ca.crt" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -config "$WORK/tls.cnf" \
    -subj "/CN=dns-failover e2e API" -keyout "$WORK/api.key" -out "$WORK/api.csr" 2>/dev/null
openssl x509 -req -in "$WORK/api.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
    -extfile "$WORK/tls.cnf" -extensions leaf -out "$WORK/api.crt" 2>/dev/null
install -m 0644 "$WORK/ca.crt" /usr/local/share/ca-certificates/dns-failover-e2e.crt
update-ca-certificates >/dev/null 2>&1
echo "127.0.0.1 api.tailscale.com dns.controld.com" >> /etc/hosts
systemd-run --quiet --collect --unit=e2e-fake-api \
    /usr/bin/python3 "$SRC/tests/e2e/fake-api.py" --directory "$WORK"
for _ in $(seq 1 50); do
    [ -e "$WORK/ready" ] && break
    sleep 0.1
done
[ -e "$WORK/ready" ] || fail "the fake API did not start"

[ ! -e "$STATE" ] || fail "$STATE exists before the monitor ran"
run_service "$TAILSCALE"
expect_json "$STATE" 'd["failures"] == 0 and "healthy_since" in d'
[ "$(stat -c '%U %a' "$STATE")" = "root 600" ] || fail "$STATE is not a root-only file"
pass "check 2: ControlD healthy: the monitor read its config and wrote its state"

touch "$WORK/controld-down"
for count in 1 2 3; do
    expect_json "$WORK/dns-configuration.json" 'd["preferences"]["overrideLocalDNS"] is True'
    run_service "$TAILSCALE"
    expect_json "$STATE" "d['failures'] == $count and 'healthy_since' not in d"
done
expect_json "$STATE" 'd["restore_config"]["preferences"]["overrideLocalDNS"] is True'
expect_json "$WORK/dns-configuration.json" 'd["preferences"] == {"overrideLocalDNS": False, "magicDNS": True}'
grep -q '^POST /api/v2/oauth/token 200$' "$WORK/requests.log" || fail "the credentials never reached the fake API"
pass "check 2: ControlD down: the third failure turned override off in the fake API and saved the state"

# Check 3.
for unit in "$CHECK" "$TAILSCALE"; do
    before=$(exposure "$unit-before")
    after=$(exposure "$unit")
    if [ -z "$before" ] || [ -z "$after" ]; then
        fail "no exposure score for $unit.service (before '$before', after '$after')"
    fi
    awk -v before="$before" -v after="$after" 'BEGIN { exit !(after + 0 < before + 0) }' ||
        fail "$unit.service: exposure $after is not lower than $before"
    pass "check 3: $unit.service exposure $before before, $after now"
done

echo "SYSTEMD E2E PASSED"
