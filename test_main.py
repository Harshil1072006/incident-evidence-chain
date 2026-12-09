import unittest
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys

from main import analyze

FIXTURE = json.loads((Path(__file__).parent / "examples" / "demo.json").read_text())


class ChainTests(unittest.TestCase):
    def test_gap_with_valid_hashes(self):
        out = analyze(FIXTURE)
        self.assertFalse(out["intact"])
        self.assertEqual([i["kind"] for i in out["issues"]], ["gap"])
        self.assertEqual(out["issues"][0]["first_missing"], 3)

    def test_modified_evidence_breaks_digest_and_next_link(self):
        data = deepcopy(FIXTURE)
        data["events"][0]["event"] = "Different note"
        kinds = {issue["kind"] for issue in analyze(data)["issues"]}
        self.assertTrue({"digest_mismatch", "broken_link"}.issubset(kinds))

    def test_truncation_detected_by_expected_head(self):
        data = deepcopy(FIXTURE)
        data["events"].pop()
        self.assertEqual(analyze(data)["issues"], [{"kind": "head_mismatch"}])

    def test_duplicates_are_invalid_input(self):
        data = deepcopy(FIXTURE)
        data["events"].append(data["events"][0])
        with self.assertRaisesRegex(ValueError, "duplicate evidence_id"):
            analyze(data)

    def test_cli_fixture(self):
        result = subprocess.run([sys.executable, "main.py", "examples/demo.json"], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(result.stdout), analyze(FIXTURE))
