"""Regression checks for headers.py: a generated header a source still includes is not thrown away.

  python -I -m unittest discover -s tools -p test_headers_keep_referenced.py

after the RTTI names a class, its legacy name (Unk_<tag>_vtable_<HEX>) is no longer written,
but committed sources (and the structors that match through them) still include its header.
deleting it made a run of refresh.py --derive on unchanged inputs drop recorded matches.
synthetic files only: no game's files.
"""
import tempfile
import unittest
from pathlib import Path

import headers

MARK = headers.MARK + " from the game's type information; remove this line when you edit the file\n"


class StaleHeadersTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.src, self.inc = root / "src", root / "include"
        (self.src / "DllTitle" / "generated").mkdir(parents=True)
        self.inc.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def header(self, name, body=""):
        path = self.inc / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(MARK + body, encoding="utf-8")
        return path

    def stale(self, *unproduced):
        return headers.stale_headers(self.inc, unproduced, roots=[self.src, self.inc])

    def test_unreferenced_header_is_stale(self):
        gone = self.header("Unk_main_vtable_005E117C.h")
        self.assertEqual(self.stale(gone), [gone])

    def test_header_a_source_includes_is_kept(self):
        alias = self.header("Unk_DllTitle_vtable_0001F12C.h")
        (self.src / "DllTitle" / "generated" / "dtors_000.cpp").write_text(
            '#include "Unk_DllTitle_vtable_0001F12C.h"\n', encoding="utf-8")
        self.assertEqual(self.stale(alias), [])

    def test_header_in_a_subdirectory_is_kept(self):
        alias = self.header("app/sparring_menu/Unk_X.h")
        (self.src / "a.cpp").write_text('#include "app/sparring_menu/Unk_X.h"\n', encoding="utf-8")
        self.assertEqual(self.stale(alias), [])

    def test_a_kept_header_keeps_what_it_includes(self):
        base = self.header("Unk_Base.h")
        alias = self.header("Unk_Alias.h", '#include "Unk_Base.h"\n')
        (self.src / "a.cpp").write_text('#include "Unk_Alias.h"\n', encoding="utf-8")
        self.assertEqual(self.stale(base, alias), [])

    def test_headers_only_stale_ones_include_are_stale(self):
        base = self.header("Unk_Base.h")
        alias = self.header("Unk_Alias.h", '#include "Unk_Base.h"\n')
        self.assertEqual(sorted(self.stale(base, alias)), sorted([base, alias]))

    def test_a_header_that_stays_keeps_what_it_includes(self):
        # a header written this run (or by a person) is not a candidate, and its includes count
        alias = self.header("Unk_Alias.h")
        (self.inc / "Person.h").write_text('#include "Unk_Alias.h"\n', encoding="utf-8")
        self.assertEqual(self.stale(alias), [])

    def test_a_mention_that_is_not_an_include_does_not_keep(self):
        alias = self.header("Unk_Alias.h")
        (self.src / "a.cpp").write_text('// Unk_Alias.h was here\n', encoding="utf-8")
        self.assertEqual(self.stale(alias), [alias])


if __name__ == "__main__":
    unittest.main()
