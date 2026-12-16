"""packets.py: tiers, families, excerpts and the paths it shows. Synthetic, no game."""
import sys
import unittest
from collections import defaultdict
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "local"))
import config
import packets

GRAPH = ({"A": [], "B": ["A"], "C": ["B"], "D": ["A"], "X": []},
         {"A": ["B", "D"], "B": ["C"]})


def row(cls, slot="1", module="code.bin", start="00100000"):
    return {"class": cls, "slot": slot, "module": module, "start": start, "end": "00100010",
            "name": "", "method": "", "library": "game", "mode": "arm", "kind": "-"}


class FamilyTests(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(packets, "_graph", GRAPH)
        p.start()
        self.addCleanup(p.stop)

    def test_family_and_root(self):
        self.assertEqual(packets.family("B"), {"B", "C"})
        self.assertEqual(packets.family("A"), {"A", "B", "C", "D"})
        self.assertEqual(packets.family_root("C"), "A")

    def test_siblings_of_the_family_in_the_slot_hand_written_first(self):
        matched = defaultdict(list)
        matched[("1", "code.bin")] = [("0x1", "D", "src/main/generated/tiny_000.cpp", "sub_1"),
                                      ("0x2", "X", "src/main/x/X.cpp", "_ZN1X1fEv"),
                                      ("0x3", "B", "src/main/b/B.cpp", "_ZN1B1fEv")]
        got = packets.slot_siblings(row("C"), matched)
        self.assertEqual([m[0] for m in got], ["0x3", "0x1"])     # X is not of the family
        self.assertEqual(packets.tier(row("C"), got)[0], 2)
        self.assertEqual(packets.tier(row("C"), [])[0], 3)
        self.assertEqual(packets.slot_siblings(row("C", slot="-4"), matched), [])
        self.assertEqual(packets.slot_siblings(row("C", slot="2"), matched), [])


class TextTests(unittest.TestCase):
    SRC = "\n".join(['#include "a.h"', "", "//! 0x00100000 _ZN1AD1Ev", "//! 0x00100010 _ZN1AD0Ev",
                     "A::~A() {}", "", "//! 0x00100020 f", "void f() {}"])

    def test_a_shared_body_comes_with_both_markers(self):
        lines = self.SRC.splitlines()
        for where in ("0x00100010", "code.bin:0x00100000"):
            i, out = packets.function_text(lines, where)
            self.assertEqual(out, ["//! 0x00100000 _ZN1AD1Ev", "//! 0x00100010 _ZN1AD0Ev", "A::~A() {}"])
        self.assertEqual(packets.function_text(lines, "0x00100020")[1], ["//! 0x00100020 f", "void f() {}"])
        self.assertIn('#include "a.h"', packets.excerpt(self.SRC, "0x00100020"))
        self.assertNotIn("A::~A", packets.excerpt(self.SRC, "0x00100020"))

    def test_paths_outside_the_project_show_only_their_name(self):
        self.assertEqual(packets.shown_path(str(config.ROOT / "build" / "x" / "a.cpp")), "build/x/a.cpp")
        self.assertEqual(packets.shown_path("C:/Users/someone/private/a.cpp"), "a.cpp")
        self.assertEqual(packets.shown_path(None), "-")


if __name__ == "__main__":
    unittest.main()
