"""Regression checks for functable.py's excluded starts (config/<version>/excluded_starts.txt).

  python -I -m unittest discover -s tools -p test_excluded_starts.py

synthetic tables only: no game's files, no Ghidra (its answers are given here).
"""
import csv
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config
import functable


def table(*starts):
    """Ghidra's functions at these starts: {start: [body_end, body, mode, kind, name]}."""
    return {s: [s + 8, 8, "arm", "-", ""] for s in starts}


class Parse(unittest.TestCase):
    def parse(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "excluded_starts.txt"
            path.write_text(text, encoding="utf-8")
            return functable.excluded_starts(path)

    def test_both_kinds_with_evidence(self):
        got = self.parse("code.bin 00100010  # inside 00100000: its pool is read at 00100008\n"
                         "\n# a comment line\n"
                         "DllX 00000040  # data: the pool of 00000020\n")
        self.assertEqual(got, {"code.bin": {0x100010: ("inside", 0x100000, 1)},
                               "DllX": {0x40: ("data", None, 4)}})

    def test_line_without_evidence_stops(self):
        for line in ("code.bin 00100010\n", "code.bin 00100010  # inside 00100000\n",
                     "code.bin 00100010  # data:\n", "code.bin 00100010  # because\n",
                     "code.bin  # data: no address\n"):
            with self.assertRaises(SystemExit, msg=line):
                self.parse(line)

    def test_no_file_is_no_exclusion(self):
        self.assertEqual(functable.excluded_starts(Path(tempfile.gettempdir()) / "no-such-excluded.txt"), {})


class Merge(unittest.TestCase):
    def test_excluded_start_left_out(self):
        funcs, notes = functable.merge("code.bin", table(0x100000, 0x100010, 0x100040),
                                       [], {0x100010: ("inside", 0x100000, 1)})
        self.assertEqual(sorted(funcs), [0x100000, 0x100040])
        self.assertEqual(notes, [])

    def test_data_merges_into_the_function_before(self):
        funcs, _ = functable.merge("code.bin", table(0x100000, 0x100800, 0x100804),
                                   [], {0x100800: ("data", None, 1)})
        self.assertEqual(sorted(funcs), [0x100000, 0x100804])

    def test_extra_start_added_and_excluded_one_dropped_together(self):
        # a new start before a false one: the false one is inside the new function
        funcs, _ = functable.merge("code.bin", table(0x100000, 0x100034, 0x1000C4),
                                   [(0x100030, "arm")], {0x100034: ("inside", 0x100030, 1)})
        self.assertEqual(sorted(funcs), [0x100000, 0x100030, 0x1000C4])
        self.assertEqual(funcs[0x100030], [0x100030, 0, "arm", "-", ""])

    def test_inside_must_name_the_start_before(self):
        with self.assertRaises(SystemExit):
            functable.merge("code.bin", table(0x100000, 0x100020, 0x100030), [], {0x100030: ("inside", 0x100000, 1)})

    def test_inside_checked_after_all_exclusions(self):
        # two false starts in one function: each is inside the same real start
        funcs, _ = functable.merge("code.bin", table(0x100000, 0x100010, 0x100020, 0x100040), [],
                                   {0x100010: ("inside", 0x100000, 1), 0x100020: ("inside", 0x100000, 2)})
        self.assertEqual(sorted(funcs), [0x100000, 0x100040])

    def test_listed_start_cannot_be_excluded(self):
        with self.assertRaises(SystemExit):
            functable.merge("code.bin", table(0x100000), [(0x100010, "arm")], {0x100010: ("data", None, 1)})

    def test_matched_start_cannot_be_excluded(self):
        with self.assertRaises(SystemExit):
            functable.merge("code.bin", table(0x100000, 0x100010), [], {0x100010: ("data", None, 1)},
                            {("code.bin", 0x100010)})

    def test_named_entry_cannot_be_excluded(self):
        funcs = table(0x100000, 0x100010)
        funcs[0x100010][4] = "nn::os::Thread::Start"
        with self.assertRaises(SystemExit):
            functable.merge("code.bin", funcs, [], {0x100010: ("inside", 0x100000, 1)})

    def test_placeholder_name_is_not_a_name(self):
        funcs = table(0x100000, 0x100010)
        funcs[0x100010][4] = "FUN_00100010"
        got, _ = functable.merge("code.bin", funcs, [], {0x100010: ("inside", 0x100000, 1)})
        self.assertEqual(sorted(got), [0x100000])

    def test_exclusion_of_a_non_start_is_reported_and_changes_nothing(self):
        funcs, notes = functable.merge("code.bin", table(0x100000, 0x100040), [], {0x100010: ("data", None, 3)})
        self.assertEqual(sorted(funcs), [0x100000, 0x100040])
        self.assertEqual(len(notes), 1)
        self.assertIn("excluded_starts.txt:3", notes[0])

    def test_other_modules_untouched(self):
        funcs, _ = functable.merge("DllY", table(0x10, 0x20), [], {})
        self.assertEqual(sorted(funcs), [0x10, 0x20])

    def test_deterministic_whatever_the_order(self):
        ex = {0x100010: ("inside", 0x100000, 1), 0x100800: ("data", None, 2)}
        a, _ = functable.merge("code.bin", table(0x100000, 0x100010, 0x100800, 0x100900), [], ex)
        b, _ = functable.merge("code.bin", dict(reversed(list(table(0x100000, 0x100010, 0x100800, 0x100900).items()))),
                               [], dict(reversed(list(ex.items()))))
        self.assertEqual(sorted(a.items()), sorted(b.items()))


class Matched(unittest.TestCase):
    def test_both_spellings_of_where(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "matched.csv"
            path.write_text("where,symbol\n0x00100010,a\ncode.bin:0x00100020,b\nDllX:0x00000040,c\n", encoding="utf-8")
            self.assertEqual(functable.matched_starts(path),
                             {("code.bin", 0x100010), ("code.bin", 0x100020), ("DllX", 0x40)})


class Build(unittest.TestCase):
    """the whole table: the function before an excluded start ends at the next start."""

    def test_end_of_the_function_before_is_the_next_start(self):
        answers = {
            ("programs",): "/code.bin\n",
            ("table", "code.bin"): ("00100000 00100008 8 arm - \n"
                                    "00100034 0010003C 8 arm - \n"
                                    "001000C4 001000CC 8 arm - \n"),
        }
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d)
            (cfg / "discovered_starts.txt").write_text("code.bin 00100030  # init_array\n", encoding="utf-8")
            (cfg / "excluded_starts.txt").write_text(
                "code.bin 00100034  # inside 00100030: its pool words are read from 00100030\n", encoding="utf-8")
            with mock.patch.object(config, "CONFIG", cfg), \
                    mock.patch.object(functable, "PATH", cfg / "functions.csv"), \
                    mock.patch.object(functable, "query", lambda args: answers[tuple(args)]), \
                    mock.patch.object(functable, "code_range", lambda module: (0x100000, 0x100100)):
                functable.build()
            with open(cfg / "functions.csv", encoding="utf-8", newline="") as f:
                rows = [(r["start"], r["end"], r["body"]) for r in csv.DictReader(f)]
        self.assertEqual(rows, [("00100000", "00100030", "8"), ("00100030", "001000C4", "0"),
                                ("001000C4", "00100100", "8")])


class Update(unittest.TestCase):
    """--update: the table kept, the starts applied, Ghidra's bodies for what changed."""
    HEADER = "module,start,end,body,mode,kind,name,class,slot,method,library\n"
    TABLE = (HEADER +
             "code.bin,00100000,00100040,64,arm,-,,A,,,game\n"
             "code.bin,00100040,00100060,28,arm,-,,B,vf2,f,game\n"
             "code.bin,00100060,00100080,32,arm,-,,,,,game\n"
             "code.bin,00100080,001000A0,32,arm,-,,,,,game\n"
             "DllX,00000180,000001A0,32,arm,-,,,,,game\n")
    GHIDRA = ("00100000 00100020 32 arm - FUN_00100000\n"
              "00100020 0010003C 28 thumb - FUN_00100020\n"
              "00100040 0010005C 28 arm - \n"
              "00100060 00100078 24 arm - FUN_00100060\n")

    def run_update(self, discovered="", excluded="", ghidra=None, matched=""):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d)
            (cfg / "functions.csv").write_text(self.TABLE, encoding="utf-8")
            (cfg / "discovered_starts.txt").write_text(discovered, encoding="utf-8")
            (cfg / "excluded_starts.txt").write_text(excluded, encoding="utf-8")
            if matched:
                (cfg / "matched.csv").write_text("where,name\n" + matched, encoding="utf-8")
            answers = {("table", "code.bin"): self.GHIDRA if ghidra is None else ghidra}
            with mock.patch.object(config, "CONFIG", cfg), \
                    mock.patch.object(functable, "PATH", cfg / "functions.csv"), \
                    mock.patch.object(functable, "query", lambda args: answers[tuple(args)]), \
                    mock.patch.object(functable, "code_range", lambda module: (0x100000, 0x1000A0)):
                functable.update()
            with open(cfg / "functions.csv", encoding="utf-8", newline="") as f:
                return [(r["module"], r["start"], r["end"], r["body"], r["mode"], r["class"]) for r in csv.DictReader(f)]

    def test_added_and_excluded_with_ghidras_bodies(self):
        rows = self.run_update("code.bin 00100020 thumb  # vtable\n",
                               "code.bin 00100080  # data: the pool of 00100060, read at 00100064\n")
        self.assertEqual(rows, [
            ("code.bin", "00100000", "00100020", "32", "arm", "A"),      # the host: Ghidra's body, its class kept
            ("code.bin", "00100020", "00100040", "28", "thumb", ""),     # added, as Ghidra analysed it
            ("code.bin", "00100040", "00100060", "28", "arm", "B"),      # untouched
            ("code.bin", "00100060", "001000A0", "24", "arm", ""),       # ends at the next start now
            ("DllX", "00000180", "000001A0", "32", "arm", "")])          # another module: as it was

    def test_nothing_listed_changes_nothing(self):
        rows = self.run_update()
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0], ("code.bin", "00100000", "00100040", "64", "arm", "A"))

    def test_start_ghidra_has_not_analysed_stops(self):
        with self.assertRaises(SystemExit):
            self.run_update("code.bin 00100030  # vtable\n")

    def test_mode_other_than_listed_stops(self):
        with self.assertRaises(SystemExit):
            self.run_update("code.bin 00100020  # vtable\n")      # listed arm, Ghidra thumb

    def test_body_past_the_next_start_stops(self):
        ghidra = self.GHIDRA.replace("00100020 0010003C 28 thumb", "00100020 00100048 40 thumb")
        with self.assertRaises(SystemExit):
            self.run_update("code.bin 00100020 thumb  # vtable\n", ghidra=ghidra)

    def test_body_zero_stops(self):
        ghidra = self.GHIDRA.replace("00100020 0010003C 28 thumb", "00100020 00100020 0 thumb")
        with self.assertRaises(SystemExit):
            self.run_update("code.bin 00100020 thumb  # vtable\n", ghidra=ghidra)

    def test_matched_start_is_not_excluded(self):
        with self.assertRaises(SystemExit):
            self.run_update("", "code.bin 00100080  # data: the pool of 00100060\n", matched="00100080,f\n")

    def test_unknown_module_stops(self):
        with self.assertRaises(SystemExit):
            self.run_update("DllY 00000200  # vtable\n")


if __name__ == "__main__":
    unittest.main()
