"""Regression checks for a vtable listed under two class names (an alias row in vtables.csv).

  python -I -m unittest discover -s tools -p test_class_aliases.py

a project that renames a class can keep the old name as a second set of rows for the same
vtable, so that sources still using it keep matching (match.py finds a _ZTV per name). the
tables that read vtables.csv must then take the first name as the class and the rest as
aliases. synthetic tables in a temporary folder: no game's files. FIX tests fail on the code
before the change; PINNED tests pass with and without it; NEW tests check a helper the change
adds.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import classify
import config
import ctors

FUNCTIONS = """module,start,end,body,mode,kind,name,class,slot,method,library
code.bin,00100000,00100010,16,arm,-,,,,,
code.bin,00100010,00100020,16,arm,-,,,,,
code.bin,00100020,00100030,16,arm,-,,,,,
"""
CLASSES = "module,typeinfo,class,bases\ncode.bin,00200A00,ns::Real,\n"
ROWS = [("code.bin", "00200108", "0", "{}", "0", "code.bin:00100000", ""),
        ("code.bin", "00200108", "0", "{}", "1", "code.bin:00100010", ""),
        ("code.bin", "00200108", "0", "{}", "2", "code.bin:00100020", "")]


def vtables(*names):
    lines = ["module,vtable,top,class,slot,target,name"]
    for n in names:
        lines += [",".join(r).format(n) for r in ROWS]
    return "\n".join(lines) + "\n"


class Tables:
    def __init__(self, vtables_csv):
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        (root / "functions.csv").write_text(FUNCTIONS, encoding="utf-8")
        (root / "classes.csv").write_text(CLASSES, encoding="utf-8")
        (root / "vtables.csv").write_text(vtables_csv, encoding="utf-8")
        self.root = root

    def __enter__(self):
        self.patch = patch.object(config, "CONFIG", self.root)
        self.patch.start()
        return self.root

    def __exit__(self, *exc):
        self.patch.stop()
        self.dir.cleanup()


class Classify(unittest.TestCase):
    def test_PINNED_one_name(self):
        with Tables(vtables("ns::Real")):
            m = classify.load()
        cls, top, slots = m.vtables[("code.bin", "00200108")]
        self.assertEqual((cls, top, len(slots)), ("ns::Real", 0, 3))

    def test_FIX_alias_rows_add_no_slots(self):
        with Tables(vtables("ns::Real", "Unk_Old_00200108")):
            m = classify.load()
        cls, top, slots = m.vtables[("code.bin", "00200108")]
        self.assertEqual((cls, len(slots)), ("ns::Real", 3))
        self.assertEqual(len(m.primary["ns::Real"][1]), 3)

    def test_FIX_alias_maps_to_the_first_name(self):
        with Tables(vtables("ns::Real", "Unk_Old_00200108")):
            m = classify.load()
        self.assertEqual(m.aliases, {"Unk_Old_00200108": "ns::Real"})
        self.assertNotIn("Unk_Old_00200108", m.primary)

    def test_PINNED_first_name_wins_either_order(self):
        with Tables(vtables("Unk_Old_00200108", "ns::Real")):
            m = classify.load()
        self.assertEqual(m.vtables[("code.bin", "00200108")][0], "Unk_Old_00200108")


class Ctors(unittest.TestCase):
    # read_vtables() is new: before it, ctors.main() read the table itself and kept the
    # last name of a vtable (dict assignment), where classify keeps the first
    def test_FIX_first_name_is_the_class(self):
        with Tables(vtables("ns::Real", "Unk_Old_00200108")) as root:
            found, slots = ctors.read_vtables(root / "vtables.csv")
        self.assertEqual(found[("code.bin", 0x200108)], ("ns::Real", 0))
        self.assertEqual(len(slots[("code.bin", "ns::Real")]), 3)

    def test_NEW_one_name(self):
        with Tables(vtables("ns::Real")) as root:
            found, _ = ctors.read_vtables(root / "vtables.csv")
        self.assertEqual(found, {("code.bin", 0x200108): ("ns::Real", 0)})


if __name__ == "__main__":
    unittest.main()
