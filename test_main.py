import unittest
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys

from main import analyze

FIXTURE = json.loads((Path(__file__).parent / "examples" / "demo.json").read_text())


class PolicyTests(unittest.TestCase):
    def test_retires_and_flags_incomplete(self):
        result = analyze(FIXTURE)
        self.assertEqual(result["review_count"], 1)
        self.assertEqual(result["declarations"][1]["issues"], ["protocol_not_allowed", "owner_missing", "review_overdue", "mutual_auth_not_declared", "certificate_renewal_due"])

    def test_missing_certificate_on_required_protocol(self):
        data = deepcopy(FIXTURE)
        del data["declarations"][1]["certificate_expires"]
        self.assertIn("certificate_expiry_missing", analyze(data)["declarations"][0]["issues"])

    def test_certificate_expired_distinct_from_soon(self):
        data = deepcopy(FIXTURE)
        data["declarations"][0]["certificate_expires"] = "2026-04-30"
        self.assertIn("certificate_expired", analyze(data)["declarations"][1]["issues"])

    def test_invalid_renewal_bound_rejected(self):
        data = deepcopy(FIXTURE)
        data["renewal_window_days"] = True
        with self.assertRaisesRegex(ValueError, "renewal_window_days"):
            analyze(data)

    def test_cli_fixture(self):
        result = subprocess.run([sys.executable, "main.py", "examples/demo.json"], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(result.stdout), analyze(FIXTURE))
