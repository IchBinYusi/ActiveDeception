"""Run the ActiveDeception lab demo using synthetic EVE alerts and loopback HTTP."""

from __future__ import annotations

import json
import subprocess
import sys
from contextlib import contextmanager
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.request import urlopen

import nginx_policy
import suricata_risk_engine as engine

FLAGGED = "203.0.113.20"
NORMAL = "203.0.113.21"


@contextmanager
def serve(body: str):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            encoded = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/"
        finally:
            server.shutdown()
            thread.join()


def synthetic_events(flagged: str, normal: str):
    now = engine.utc_now_dt()
    for i, (address, sid) in enumerate([
        (flagged, 9901028),
        (flagged, 9901029),
        (normal, 9901028),
    ]):
        yield {
            "event_type": "alert",
            "timestamp": engine.isoformat_utc(now - timedelta(seconds=3 - i)),
            "flow_id": i + 1,
            "src_ip": address,
            "dest_ip": "192.0.2.150",
            "alert": {
                "signature_id": sid,
                "signature": "Synthetic lab alert",
                "metadata": {"confidence": ["high"]},
            },
        }


def check_routes(snapshot: Path):
    risky = nginx_policy.read_risky_ips(snapshot)
    with serve("web") as web, serve("honeypot") as honeypot:
        for actor, expected in ((NORMAL, "web"), (FLAGGED, "honeypot")):
            # The identity is supplied by the fixture, never by an HTTP header.
            upstream = honeypot if actor in risky else web
            with urlopen(upstream, timeout=3) as response:
                observed = response.read().decode("utf-8")
            if observed != expected:
                raise RuntimeError(f"{actor}: expected {expected}, got {observed}")
            print(f"{actor} -> {observed}")


def build_policy(work: Path, flagged: str, normal: str) -> Path:
    eve = work / "eve.json"
    with eve.open("w", encoding="utf-8") as log:
        for event in synthetic_events(flagged, normal):
            log.write(json.dumps(event) + "\n")
    controller = Path(__file__).with_name("suricata_risk_engine.py")
    subprocess.run(
        [sys.executable, str(controller), "--eve-log", str(eve), "--base-dir", str(work)],
        check=True,
    )
    snapshot = work / "risky_ips.json"
    policy = work / "risky.geo"
    nginx_policy.export_policy(snapshot, policy)
    rows = [line for line in policy.read_text().splitlines() if not line.startswith("#")]
    if rows != [f"{flagged} 1;"]:
        raise RuntimeError(f"Unexpected Nginx geo entries: {rows!r}")
    return snapshot


def main():
    with TemporaryDirectory(prefix="active-deception-") as temporary:
        snapshot = build_policy(Path(temporary), FLAGGED, NORMAL)
        check_routes(snapshot)
        print("PASS: synthetic alerts, risk snapshot, Nginx policy, and loopback upstream responses")


if __name__ == "__main__":
    main()
