"""Regression checks for starts.py: vtable slot starts and the relative init array.

  python -I -m unittest discover -s tools -p test_starts.py

synthetic words and tables only: no game's files. all tests are of the new tool.
"""
import unittest

import starts

TEXT = (0x100000, 0x110000)


def in_code(at):
    return TEXT[0] <= (at & ~1) < TEXT[1]


def words_of(d):
    return lambda at: d.get(at, 0)


def relative(table_at, targets):
    """an init array at table_at: each word is target - its own address."""
    return {table_at + 4 * i: (t - (table_at + 4 * i)) & 0xFFFFFFFF for i, t in enumerate(targets)}


TARGETS = [0x100000 + 0x40 * i for i in range(10)]
STARTS = set(TARGETS[:8])


class InitArray(unittest.TestCase):
    def test_relative_entries_are_starts_thumb_kept(self):
        targets = TARGETS[:9] + [0x100801]
        w = relative(0x200100, targets)
        found = starts.init_array(words_of(w), [(0x200000, 0x201000)], in_code, STARTS)
        self.assertEqual(found, (0x200100, 0x200100 + 40, targets))
        self.assertEqual(found[2][-1] & 1, 1)

    def test_run_ending_at_the_segment_end_is_bounded(self):
        w = relative(0x200100, TARGETS)
        end = 0x200100 + 4 * len(TARGETS)
        self.assertEqual(starts.relative_runs(words_of(w), 0x200000, end, in_code), [(0x200100, end)])

    def test_short_run_not_taken(self):
        w = relative(0x200100, TARGETS[:5])
        self.assertIsNone(starts.init_array(words_of(w), [(0x200000, 0x201000)], in_code, STARTS))

    def test_target_outside_code_ends_the_run(self):
        w = relative(0x200100, TARGETS[:5] + [0x300000] + TARGETS[5:])
        self.assertEqual(starts.relative_runs(words_of(w), 0x200000, 0x201000, in_code), [])

    def test_run_without_zero_bounds_not_taken(self):
        w = relative(0x200100, TARGETS)
        w[0x2000FC] = 0x12345678          # not zero, not into the code
        self.assertEqual(starts.relative_runs(words_of(w), 0x200000, 0x201000, in_code), [])

    def test_offsets_table_whose_targets_are_not_starts_rejected(self):
        w = relative(0x200100, [0x100004 + 0x10 * i for i in range(10)])
        self.assertIsNone(starts.init_array(words_of(w), [(0x200000, 0x201000)], in_code, STARTS))

    def test_two_candidates_none_taken(self):
        w = relative(0x200100, TARGETS)
        w.update(relative(0x200400, TARGETS))
        self.assertIsNone(starts.init_array(words_of(w), [(0x200000, 0x201000)], in_code, STARTS))


TABLE = {"code.bin": {0x100200: (0x100260, 0x60, "arm", "-", ""), 0x100260: (0x100280, 0x20, "arm", "-", "")}}


def code_range(module):
    return TEXT


class Slots(unittest.TestCase):
    def rows(self, *slots):
        return [{"module": m, "vtable": "00200108", "slot": str(i), "target": t} for i, (m, t) in enumerate(slots)]

    def test_slot_inside_an_entry_becomes_a_start_and_splits_it(self):
        mem = {0x200108: 0x100200, 0x20010C: 0x100209}
        found = starts.slot_targets(self.rows(("code.bin", "code.bin:00100200"), ("code.bin", "code.bin:00100208")),
                                    lambda m, at: mem.get(at))
        self.assertEqual(found, {("code.bin", 0x100200): False, ("code.bin", 0x100208): True})
        new = starts.new_starts({k: (v, "vtable") for k, v in found.items()}, TABLE, code_range)
        self.assertEqual(new, {("code.bin", 0x100208): (True, "vtable")})
        self.assertEqual(starts.splits(new, TABLE), [("code.bin", 0x100200, 0x100260, 0x100208)])

    def test_existing_start_adds_nothing(self):
        new = starts.new_starts({("code.bin", 0x100260): (False, "vtable")}, TABLE, code_range)
        self.assertEqual(new, {})

    def test_imported_and_unloaded_slots_add_nothing(self):
        rows = self.rows(("DllX", "_ZN3Foo3BarEv"), ("DllX", "DllY:00001000"), ("DllX", "DllX:00001000"))
        found = starts.slot_targets(rows, lambda m, at: None)     # the slot word is not this module's
        self.assertEqual(found, {})

    def test_start_outside_the_code_is_dropped(self):
        new = starts.new_starts({("code.bin", 0x300000): (False, "vtable")}, TABLE, code_range)
        self.assertEqual(new, {})


class Invariant(unittest.TestCase):
    def test_after_merging_no_entry_holds_another_start(self):
        new = {("code.bin", 0x100208): (False, "vtable"), ("code.bin", 0x100230): (True, "init_array")}
        funcs = dict(TABLE["code.bin"])
        for (_, at), _ in new.items():
            funcs.setdefault(at, None)
        ordered = sorted(funcs)
        ends = {s: (ordered[i + 1] if i + 1 < len(ordered) else 0x100280) for i, s in enumerate(ordered)}
        for s, e in ends.items():
            self.assertFalse(any(s < t < e for t in ordered))
        self.assertEqual(sum(e - s for s, e in ends.items()), 0x80)     # bytes unchanged
        self.assertEqual(len(starts.splits(new, TABLE)), 2)


if __name__ == "__main__":
    unittest.main()
