#!/usr/bin/env python3

import ipaddress
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import suricata_risk_engine as engine


class RiskEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.config = engine.EngineConfig(
            eve_log=Path(self.temporary.name) / "eve.json",
            base_dir=Path(self.temporary.name),
            trusted_networks=tuple(
                ipaddress.ip_network(item)
                for item in engine.DEFAULT_TRUSTED_NETWORKS
            ),
        )
        self.now = datetime(2026, 7, 21, 12, 0, tzinfo=timezone.utc)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def event(
        self,
        sid: int,
        src: str,
        dst: str,
        seconds: int = 0,
        flow_id: int = 1,
    ) -> dict:
        return {
            "timestamp": engine.isoformat_utc(
                self.now + timedelta(seconds=seconds)
            ),
            "event_type": "alert",
            "flow_id": flow_id,
            "src_ip": src,
            "dest_ip": dst,
            "alert": {
                "signature_id": sid,
                "signature": f"test sid {sid}",
                "metadata": {
                    "confidence": ["High"],
                },
            },
        }

    def test_metadata_dictionary_list_value_is_normalized(self) -> None:
        parsed = engine.parse_metadata({"confidence": ["High"]})
        self.assertEqual(parsed["confidence"], "High")

    def test_response_alert_is_attributed_to_client(self) -> None:
        state = engine.default_state(self.config)
        event = self.event(
            9901047,
            src="192.0.2.150",
            dst="203.0.113.20",
        )
        result = engine.process_alert(event, state, self.config, self.now)
        self.assertEqual(result, "scored")
        self.assertIn("203.0.113.20", state["ips"])
        self.assertNotIn("192.0.2.150", state["ips"])

    def test_posture_event_does_not_score_client(self) -> None:
        state = engine.default_state(self.config)
        event = self.event(
            9901023,
            src="192.0.2.150",
            dst="203.0.113.20",
        )
        result = engine.process_alert(event, state, self.config, self.now)
        self.assertEqual(result, "posture")
        self.assertEqual(state["ips"], {})
        self.assertEqual(state["posture"]["event_count"], 1)

    def test_repeat_alert_receives_discount(self) -> None:
        state = engine.default_state(self.config)
        first = self.event(
            9901028,
            src="203.0.113.20",
            dst="192.0.2.150",
            flow_id=1,
        )
        second = self.event(
            9901028,
            src="203.0.113.20",
            dst="192.0.2.150",
            seconds=10,
            flow_id=2,
        )
        engine.process_alert(first, state, self.config, self.now)
        engine.process_alert(second, state, self.config, self.now)
        self.assertEqual(state["ips"]["203.0.113.20"]["score"], 12.5)

    def test_exact_event_replay_is_not_scored_twice(self) -> None:
        state = engine.default_state(self.config)
        event = self.event(
            9901028,
            src="203.0.113.20",
            dst="192.0.2.150",
        )
        first = engine.process_alert(event, state, self.config, self.now)
        second = engine.process_alert(event, state, self.config, self.now)
        self.assertEqual(first, "scored")
        self.assertEqual(second, "duplicate")
        self.assertEqual(state["ips"]["203.0.113.20"]["score"], 10.0)

    def test_score_decays_by_half_life(self) -> None:
        state = engine.default_state(self.config)
        record = engine.ensure_ip_record(
            state,
            "203.0.113.20",
            self.now - timedelta(hours=12),
        )
        record["score"] = 16.0
        record["last_seen"] = engine.isoformat_utc(
            self.now - timedelta(hours=12)
        )
        record["score_updated_at"] = record["last_seen"]
        engine.apply_score_decay(state, self.config, self.now)
        self.assertEqual(record["score"], 8.0)
        self.assertEqual(record["risk_level"], "WATCH")
        self.assertEqual(record["status"], "NORMAL")


    def test_checkpoint_retries_partial_records_and_skips_non_object_json(self) -> None:
        state = engine.default_state(self.config)
        event = self.event(9901028, "203.0.113.20", "192.0.2.150")
        self.config.eve_log.write_bytes(b"null\n" + json.dumps(event).encode())
        stats, checkpoint = engine.process_eve_log(state, self.config, self.now)
        self.assertEqual((stats.malformed_lines, stats.partial_lines), (1, 1))
        self.assertEqual(checkpoint["offset"], len(b"null\n"))
        engine.atomic_write_json(self.config.offset_file, checkpoint)

        with self.config.eve_log.open("ab") as log:
            log.write(b"\n")
        stats, _ = engine.process_eve_log(state, self.config, self.now)
        self.assertEqual((stats.read_lines, stats.scored_alerts), (1, 1))
        self.assertEqual(state["ips"]["203.0.113.20"]["score"], 10.0)


if __name__ == "__main__":
    unittest.main()
