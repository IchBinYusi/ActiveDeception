import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from nginx_policy import export_policy
from suricata_risk_engine import SCHEMA_VERSION


class NginxPolicyTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.snapshot = self.directory / "risky_ips.json"
        self.policy = self.directory / "risky.geo"

    def write_snapshot(self, *addresses):
        self.snapshot.write_text(json.dumps({
            "schema_version": SCHEMA_VERSION,
            "risky_ips": {address: {"status": "RISKY"} for address in addresses},
        }), encoding="utf-8")

    def test_invalid_address_preserves_previous_policy(self):
        self.write_snapshot("203.0.113.20")
        export_policy(self.snapshot, self.policy)
        original = self.policy.read_bytes()
        self.write_snapshot("not-an-address")

        with self.assertRaises(ValueError):
            export_policy(self.snapshot, self.policy)
        self.assertEqual(self.policy.read_bytes(), original)

    def test_expired_entries_are_removed_and_unchanged_policy_is_not_rewritten(self):
        self.write_snapshot("203.0.113.20", "2001:db8::20")
        self.assertTrue(export_policy(self.snapshot, self.policy))
        self.assertFalse(export_policy(self.snapshot, self.policy))
        self.write_snapshot()

        self.assertTrue(export_policy(self.snapshot, self.policy))
        self.assertNotIn(" 1;", self.policy.read_text(encoding="utf-8"))
