import json
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from main import analyze
DATA = json.loads((Path(__file__).parent / 'examples' / 'extended.json').read_text())

class Advanced(unittest.TestCase):
    def test_independent_anchor_states(self):
        x=analyze(DATA)
        self.assertEqual([c["status"] for c in x["chains"]],["anchored","unanchored_tail"])
        self.assertEqual(x["chains"][1]["unanchored_records"],1)
    def test_hash_commits_custodian(self):
        d=deepcopy(DATA); d["chains"][1]["records"][1]["custodian"]="replaced"
        self.assertEqual(analyze(d)["broken_chains"],1)
        self.assertIn("checkpoint_mismatch",[i["code"] for i in analyze(d)["chains"][0]["issues"]])
    def test_expected_checkpoint_catches_truncation(self):
        d=deepcopy(DATA); d["chains"][1]["records"].pop()
        self.assertEqual(analyze(d)["chains"][0]["issues"][0]["code"],"checkpoint_record_missing")
    def test_ambiguous_anchors_rejected(self):
        d=deepcopy(DATA); d["checkpoints"].append(d["checkpoints"][0])
        with self.assertRaisesRegex(ValueError,"duplicate checkpoint"):
            analyze(d)
    def test_advanced_cli(self):
        p=subprocess.run([sys.executable,"main.py","examples/extended.json"],check=True,capture_output=True,text=True)
        self.assertEqual(json.loads(p.stdout),analyze(DATA))
