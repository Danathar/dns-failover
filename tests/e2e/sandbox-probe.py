#!/usr/bin/env python3
"""Report which sandbox restrictions this process is under.

systemd-in-container.sh runs it in place of a service's program. It writes one
line per restriction, "enforced NAME" or "open NAME", and changes nothing else.
systemctl show only repeats the settings; this shows the kernel applies them.
"""
import argparse
import os
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--capabilities", type=lambda text: int(text, 0), required=True, help="expected bounding set")
    parser.add_argument("--home", choices=("hidden", "read-only"), required=True)
    parser.add_argument("--config", type=Path, required=True, help="a file under /root that exists")
    args = parser.parse_args()
    status = dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":\t" in line)
    config_readable = os.access(args.config, os.R_OK)
    results = {
        "capabilities": all(int(status[key], 16) == args.capabilities for key in ("CapBnd", "CapEff", "CapPrm")),
        "no-new-privileges": status["NoNewPrivs"] == "1",
        "seccomp-filter": status["Seccomp"] == "2",
        "home": not config_readable if args.home == "hidden" else config_readable and not os.access("/root", os.W_OK),
    }
    # Every path is writable for an unrestricted root in this container.
    for path in ("/usr", "/etc", "/var/lib", "/proc/sys/kernel/hostname", "/sys/fs/cgroup"):
        results[f"read-only {path}"] = not os.access(path, os.W_OK)
    args.output.write_text("".join(f"{'enforced' if ok else 'open'} {name}\n" for name, ok in results.items()))


if __name__ == "__main__":
    main()
