"""structors.py owns a destructor that tiny.py also matched: the two must not drop it on
alternate runs (the 2-cycle seen on a regeneration: written by both, then by neither). Synthetic."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config
import structors


class TinyYieldsTests(unittest.TestCase):
    def report(self, rows):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        Path(tmp.name, "report.json").write_text(json.dumps(rows), encoding="utf-8")
        p = patch.object(config, "BUILD", Path(tmp.name))
        p.start()
        self.addCleanup(p.stop)
        structors._elsewhere = None
        self.addCleanup(setattr, structors, "_elsewhere", None)

    def test_a_tiny_match_is_not_elsewhere(self):
        self.report([{"status": "match", "where": "0x00100000", "source": "src/main/generated/tiny_001.cpp"}])
        self.assertEqual(structors.matched_elsewhere(), set())

    def test_a_hand_source_is_elsewhere(self):
        self.report([{"status": "match", "where": "0x00100000", "source": "src/main/nn/Data.cpp"},
                     {"status": "match", "where": "0x00100010", "source": "src\\main\\generated\\tiny_000.cpp"},
                     {"status": "match", "where": "0x00100020", "source": "src/main/generated/dtors_000.cpp"},
                     {"status": "differ", "where": "0x00100030", "source": "src/main/x.cpp"}])
        self.assertEqual(structors.matched_elsewhere(), {structors.canonical("0x00100000")})


if __name__ == "__main__":
    unittest.main()
