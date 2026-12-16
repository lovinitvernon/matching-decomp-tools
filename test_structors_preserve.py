"""Regression checks for structors.py keeping what an earlier run matched.

  python -I -m unittest discover -s tools -p test_structors_preserve.py

structors.py writes src/<program>/generated/dtors_*.cpp. before, it threw every earlier file
away and wrote what it matched now: a class whose library is no longer one to write (an RTTI
migration names nn:: classes, sdk) or whose header was renamed lost its matched functions. it
now writes the new files in build/ first and keeps an earlier file when the new ones do not
match all it matched, leaving its functions out of the new files. the judge is faked (a set of
functions that match) and the folders are temporary: no compiler and no game's files. FIX tests
fail on the code before the change; PINNED tests pass with and without it; NEW tests check
what the change adds.
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import config
import match
import structors

BODY = ([], set(), [])


def entry(cls, *wheres, kind="dtor"):
    """a candidate as candidates() gives it: (module, class, [(where, symbol)], body, kind)."""
    mangled = "".join(f"{len(p)}{p}" for p in cls.split("::"))
    return ("code.bin", cls, [(w, mangled + ("D1Ev" if i == 0 else "D0Ev")) for i, w in enumerate(wheres)], BODY, kind)


def earlier_file(folder, name, *pairs):
    """an earlier dtors_*.cpp naming (where, class) pairs."""
    lines = ["// written by tools/structors.py: destructors and constructors from the headers; each matches", ""]
    for where, cls in pairs:
        mangled = "".join(f"{len(p)}{p}" for p in cls.split("::"))
        lines += [f"//! {where} {mangled}D1Ev", f"{cls}::~{cls.split('::')[-1]}() {{}}", ""]
    path = folder / f"{name}.cpp"
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return path


class Project:
    """a temporary project: program folders and build/, a fake judge (matching: the functions
    that match, in any file), and candidates() giving the found entries."""

    def __init__(self, found, matching, done=(), argv=()):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        self.generated = self.root / "src" / "main" / "generated"
        self.generated.mkdir(parents=True)
        (self.root / "build").mkdir()
        self.found, self.matching, self.done, self.argv = found, set(matching), set(done), list(argv)

    def judge(self, jobs, *args, **kw):
        out = []
        for job in jobs:
            if len(job) > 2:
                Path(job[0]).write_text(job[2], encoding="utf-8", newline="\n")
            out.append(([("match" if w in self.matching else "differ", 0, 0, 0) for w, _ in job[1]], []))
        return out

    def judge_one(self, path, items, *args, **kw):
        return self.judge([(path, items)])[0][0]

    def __enter__(self):
        self.patches = [
            patch.object(config, "BUILD", self.root / "build"),
            patch.object(config, "program_dir", lambda module: self.root / "src" / "main"),
            patch.object(structors, "candidates", lambda modules: ([e[:4] for e in self.found if e[4] == "dtor"], [])),
            patch.object(structors, "ctor_candidates", lambda modules: ([e for e in self.found if e[4] == "ctor"], [])),
            patch.object(structors, "inline_copies", lambda module, classes: {}),
            patch.object(structors, "programs", lambda modules: ["code.bin"]),
            patch.object(structors, "matched_elsewhere", lambda: self.done),
            patch.object(match, "check_parallel", self.judge),
            patch.object(match, "check_many", self.judge_one),
            patch.object(sys, "argv", ["structors.py", *self.argv]),
        ]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self.patches):
            p.stop()
        self.dir.cleanup()

    def run(self):
        structors.main()
        return self

    def files(self):
        return {p.name: [w for w, _ in structors.named_in(p)] for p in sorted(self.generated.glob("dtors_*.cpp"))}

    def changes(self):
        path = self.root / "build" / "structors_changes.txt"
        return sorted(tuple(line.split()) for line in path.read_text(encoding="utf-8").splitlines())


class Preserve(unittest.TestCase):
    def test_PINNED_first_run_writes_what_matches(self):
        found = [entry("ns::A", "0x00100000", "0x00100010"), entry("ns::B", "0x00100020")]
        with Project(found, {"0x00100000", "0x00100010"}) as p:
            p.run()
            self.assertEqual(p.files(), {"dtors_000.cpp": ["0x00100000", "0x00100010"]})

    def test_PINNED_regenerated_file_is_replaced(self):
        found = [entry("ns::A", "0x00100000")]
        with Project(found, {"0x00100000"}) as p:
            earlier_file(p.generated, "dtors_000_part_000", ("0x00100000", "ns::A"))
            p.run()
            self.assertEqual(p.files(), {"dtors_000.cpp": ["0x00100000"]})
            self.assertEqual(p.changes(), [("again", "0x00100000", "dtors_000.cpp")])

    def test_FIX_a_class_no_longer_written_keeps_its_file(self):
        # ns::Lib's functions matched earlier; its library is no longer one to write, so it is
        # no candidate now. before: its file was thrown away
        found = [entry("ns::A", "0x00100000")]
        with Project(found, {"0x00100000", "0x00200000"}) as p:
            earlier_file(p.generated, "dtors_001", ("0x00200000", "nn::Lib"))
            p.run()
            self.assertEqual(p.files(), {"dtors_000.cpp": ["0x00100000"], "dtors_001.cpp": ["0x00200000"]})
            self.assertIn(("kept", "0x00200000", "dtors_001.cpp"), p.changes())

    def test_FIX_no_function_written_twice(self):
        # an earlier file kept (for 0x00200000) also names 0x00100000, which the new run would
        # write again: the new files leave it out
        found = [entry("ns::A", "0x00100000"), entry("ns::C", "0x00100020")]
        with Project(found, {"0x00100000", "0x00100020", "0x00200000"}) as p:
            earlier_file(p.generated, "dtors_000", ("0x00100000", "ns::A"), ("0x00200000", "nn::Lib"))
            p.run()
            files = p.files()
            self.assertEqual(files["dtors_000.cpp"], ["0x00100000", "0x00200000"])     # the earlier one, kept
            named = [w for ws in files.values() for w in ws]
            self.assertEqual(sorted(named), sorted(set(named)))
            self.assertIn("0x00100020", named)
            self.assertEqual(len(files), 2)                     # the new one took a free name

    def test_NEW_moved_to_another_source(self):
        # a person's source matches 0x00200000 now: the earlier file is dropped, not duplicated
        found = [entry("ns::A", "0x00100000")]
        with Project(found, {"0x00100000", "0x00200000"}, done={"0x00200000"}) as p:
            earlier_file(p.generated, "dtors_001", ("0x00200000", "nn::Lib"))
            p.run()
            self.assertEqual(p.files(), {"dtors_000.cpp": ["0x00100000"]})
            self.assertIn(("moved", "0x00200000", "dtors_001.cpp"), p.changes())

    def test_NEW_duplicate_spelled_another_way(self):
        # a person's source names 0x00200000 as code.bin:0x00200000: it is the same function
        found = [entry("ns::A", "0x00100000")]
        with Project(found, {"0x00100000", "0x00200000"}, done={"0x00200000"}) as p:
            p.done = {structors.canonical("code.bin:0x00200000")}
            earlier_file(p.generated, "dtors_001", ("0x00200000", "nn::Lib"))
            p.run()
            self.assertIn(("moved", "0x00200000", "dtors_001.cpp"), p.changes())
        self.assertEqual(structors.canonical("code.bin:0x0010ae4c"), "0x0010AE4C")
        self.assertEqual(structors.canonical("DllA:0x180"), "DllA:0x00000180")

    def test_NEW_earlier_file_that_no_longer_matches_is_removed_and_said(self):
        found = [entry("ns::A", "0x00100000")]
        with Project(found, {"0x00100000"}) as p:
            earlier_file(p.generated, "dtors_001", ("0x00200000", "nn::Lib"))
            p.run()
            self.assertEqual(p.files(), {"dtors_000.cpp": ["0x00100000"]})
            self.assertIn(("removed", "0x00200000", "dtors_001.cpp"), p.changes())

    def test_NEW_stale_line_of_a_kept_file_is_said(self):
        found = []
        with Project(found, {"0x00200000"}) as p:
            earlier_file(p.generated, "dtors_001", ("0x00200000", "nn::Lib"), ("0x00200010", "nn::Old"))
            p.run()
            self.assertEqual(p.files(), {"dtors_001.cpp": ["0x00200000", "0x00200010"]})
            self.assertIn(("stale", "0x00200010", "dtors_001.cpp"), p.changes())

    def test_NEW_replace_throws_earlier_files_away(self):
        found = [entry("ns::A", "0x00100000")]
        with Project(found, {"0x00100000", "0x00200000"}, argv=["--replace"]) as p:
            earlier_file(p.generated, "dtors_001", ("0x00200000", "nn::Lib"))
            p.run()
            self.assertEqual(p.files(), {"dtors_000.cpp": ["0x00100000"]})
            self.assertIn(("removed", "0x00200000", "dtors_001.cpp"), p.changes())

    def test_NEW_same_input_same_files(self):
        found = [entry("ns::A", "0x00100000"), entry("ns::B", "0x00100020")]
        with Project(found, {"0x00100000", "0x00100020", "0x00200000"}) as p:
            earlier_file(p.generated, "dtors_000", ("0x00200000", "nn::Lib"))
            p.run()
            first = {n: (p.generated / n).read_text(encoding="utf-8") for n in p.files()}
            p.run()
            second = {n: (p.generated / n).read_text(encoding="utf-8") for n in p.files()}
            self.assertEqual(first, second)


class Eligibility(unittest.TestCase):
    def test_PINNED_default_is_own(self):
        with patch.object(config, "STRUCTOR_LIBRARIES", config.OWN):
            for lib in ("", "unknown", *config.OWN, *(o + "?" for o in config.OWN)):
                self.assertTrue(config.structors_for(lib), lib)
            self.assertEqual(config.structors_for("sdk"), config.own("sdk"))

    def test_NEW_a_library_written_though_not_decompiled(self):
        with patch.object(config, "STRUCTOR_LIBRARIES", ("game", "sdk")), patch.object(config, "OWN", ("game",)):
            self.assertTrue(config.structors_for("sdk"))
            self.assertTrue(config.structors_for("sdk?"))
            self.assertFalse(config.own("sdk"))
            self.assertFalse(config.structors_for("nw"))


if __name__ == "__main__":
    unittest.main()
