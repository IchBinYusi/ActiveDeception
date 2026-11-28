"""Convert a risk snapshot into an Nginx geo include."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import tempfile
from pathlib import Path

from suricata_risk_engine import SCHEMA_VERSION


def read_risky_ips(snapshot: Path) -> frozenset[str]:
    data = json.loads(snapshot.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported risk snapshot format")
    entries = data.get("risky_ips")
    if not isinstance(entries, dict):
        raise ValueError("Risk snapshot must contain a risky_ips object")
    addresses = set()
    for address, details in entries.items():
        if not isinstance(details, dict) or details.get("status") != "RISKY":
            raise ValueError(f"Invalid status in risk snapshot for {address!r}")
        if "%" in address:
            raise ValueError("Scoped IPv6 addresses are not supported by this policy")
        addresses.add(str(ipaddress.ip_address(address)))
    return frozenset(addresses)


def export_policy(snapshot: Path, output: Path) -> bool:
    """Replace the include atomically. Return whether its content changed."""
    if snapshot.resolve() == output.resolve():
        raise ValueError("Snapshot and policy must use different paths")
    addresses = read_risky_ips(snapshot)
    content = "# Generated from the ActiveDeception risk snapshot.\n"
    content += "".join(f"{address} 1;\n" for address in sorted(addresses))
    if output.is_file() and output.read_text(encoding="utf-8") == content:
        return False

    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary_name, output)
    finally:
        Path(temporary_name).unlink(missing_ok=True)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        changed = export_policy(args.snapshot, args.output)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Policy export failed: {exc}\n")
    print(f"{'Updated' if changed else 'Unchanged'}: {args.output}")


if __name__ == "__main__":
    main()
