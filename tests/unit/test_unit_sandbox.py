"""The systemd sandbox of the two services that run as root.

Both units need root for one thing each: dns-upstream-check signals dnsmasq,
which runs as another user, and tailscale-dns-failover reads its config under
/root. These tests fail when a unit loses a restriction, and also when a
restriction is tightened, or a path moved, in a way that would stop the
program: a wrong sandbox takes failover down. They read the files only;
tests/e2e/systemd.sh starts the services under a real systemd.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHECK = "dns-upstream-check.service"
TAILSCALE = "tailscale-dns-failover/tailscale-dns-failover.service"

COMMON = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "RestrictNamespaces": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
}
SANDBOX = {
    # Without CAP_KILL the reload signal to dnsmasq is refused.
    CHECK: COMMON | {"ProtectHome": "yes", "CapabilityBoundingSet": "CAP_KILL"},
    # ProtectHome=yes would hide the config under /root.
    TAILSCALE: COMMON | {"ProtectHome": "read-only", "CapabilityBoundingSet": ""},
}


def parse(text):
    """The [Service] settings of a unit, each key mapped to the list of its values."""
    settings, section = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            section = line
        elif section == "[Service]":
            key, _, value = line.partition("=")
            settings.setdefault(key.strip(), []).append(value.strip())
    return settings


def service(relative):
    return parse((ROOT / relative).read_text())


def runs_as_root(settings):
    """Whether systemd starts the service as root. The last value of a key counts."""
    user = settings.get("User", [""])[-1]
    dynamic = settings.get("DynamicUser", ["no"])[-1].lower() in ("1", "yes", "y", "true", "t", "on")
    return user in ("root", "0") or (not user and not dynamic)


def find(pattern, relative):
    match = re.search(pattern, (ROOT / relative).read_text(), flags=re.MULTILINE)
    assert match, f"{relative} no longer matches {pattern!r}; update this test and the unit together"
    return Path(match.group(1))


def test_every_root_service_is_covered():
    units = [path for folder in (ROOT, ROOT / "tailscale-dns-failover") for path in folder.glob("*.service")]
    root_units = {
        str(path.relative_to(ROOT)) for path in units
        if runs_as_root(service(path.relative_to(ROOT)))
    }
    assert root_units == set(SANDBOX)


@pytest.mark.parametrize(("lines", "root"), [
    ("", True),
    ("User=root", True),
    ("User=0", True),
    ("User=", True),
    ("DynamicUser=no", True),
    ("User=stubby\nUser=root", True),
    ("User=stubby", False),
    ("DynamicUser=true", False),
    ("DynamicUser=yes", False),
])
def test_a_unit_that_names_root_counts_as_a_root_service(lines, root):
    assert runs_as_root(parse(f"[Service]\n{lines}\n")) is root


@pytest.mark.parametrize(("unit", "key"), [(unit, key) for unit, keys in SANDBOX.items() for key in keys])
def test_root_service_keeps_its_sandbox(unit, key):
    # Exactly one value: systemd lets a later line change or reset an earlier one.
    assert service(unit).get(key) == [SANDBOX[unit][key]]


def test_local_monitor_writes_only_in_its_runtime_directory():
    directory = find(r'"--directory", default="([^"]+)"', "dns-upstream-check.py")
    assert service(CHECK)["RuntimeDirectory"] == [directory.name]
    assert directory.parent == Path("/run")


def test_tailscale_monitor_writes_only_in_its_state_directory():
    state = find(r"^STATE = Path\('([^']+)'\)$", "tailscale-dns-failover/monitor.py")
    assert service(TAILSCALE)["StateDirectory"] == [state.parent.name]
    assert state.parent.parent == Path("/var/lib")
