import json
from pathlib import Path
import subprocess
import sys
import unittest

from main import analyze as engine

ROOT = Path(__file__).resolve().parent


class ExtendedTests(unittest.TestCase):
    def test_review_behavior_through_cli(self):
        name = "examples/extended.json"
        payload = json.loads((ROOT / name).read_text())
        process = subprocess.run(
            [sys.executable, "main.py", name], cwd=ROOT,
            check=True, capture_output=True, text=True,
        )
        result = json.loads(process.stdout)
        self.assertEqual(result, engine(payload))
        row = result["declarations"][0]
        self.assertEqual(row["issues"], ["protocol_sunset"])
        self.assertEqual(row["exceptions_applied"][0]["exception"], "W1")
        expired = engine(dict(payload, as_of="2026-05-02"))
        self.assertEqual(expired["declarations"][0]["issues"], ["version_below_minimum", "protocol_sunset"])
