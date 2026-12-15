"""Regression checks for rtti.py's base classes: access and virtual inheritance.

  python -I -m unittest discover -s tools -p test_rtti_inheritance.py

synthetic programs only (words laid out in a dict): no game's files. each test says what it is:
  FIX     behaviour of the correction (fails on the code before it)
  PINNED  behaviour that is unchanged, checked so that a later change is deliberate
  OPEN    a known ambiguity the scan reports as it is; a later fix changes this test
"""
import unittest

import rtti

TEXT = (0x100000, 0x110000)
RO = (0x200000, 0x201000)
CODE = 0x100100
KINDS = {"class": "_ZTVN10__cxxabiv117__class_type_infoE",
         "si": "_ZTVN10__cxxabiv120__si_class_type_infoE",
         "vmi": "_ZTVN10__cxxabiv121__vmi_class_type_infoE"}


class FakeExe(rtti.Space):
    """the parts of rtti.Executable that scan() uses, over a dict of words."""

    def __init__(self, words, strings):
        self.words, self.strings = words, strings
        self.ranges = [RO]
        self.name = "code.bin"

    def word(self, at):
        v = self.words.get(at, 0)
        return ("here", v) if TEXT[0] <= v < RO[1] else ("raw", v)

    def string(self, at):
        return self.strings[at]

    def is_code(self, at):
        return TEXT[0] <= (at & ~1) < TEXT[1]


def world(*classes):
    """the three kinds' address points, then type_infos: (name, kind, base or [(base, flags word)])
    at 0x200A00 + 0x40*i. {name: type_info}, words, strings, kinds."""
    words, strings, at, kinds = {}, {}, {}, {}
    for i, k in enumerate(("class", "si", "vmi")):
        kinds[0x200108 + 0x20 * i] = k
    point = {k: a for a, k in kinds.items()}
    for i, (name, kind, bases) in enumerate(classes):
        ti, s = 0x200A00 + 0x40 * i, 0x200900 + 0x10 * i
        strings[s] = name
        words[ti], words[ti + 4] = point[kind], s
        if kind == "si":
            words[ti + 8] = bases
        elif kind == "vmi":
            words[ti + 8], words[ti + 12] = 0, len(bases)
            for j, (b, fl) in enumerate(bases):
                words[ti + 16 + 8 * j], words[ti + 20 + 8 * j] = b, fl & 0xFFFFFFFF
        at[name] = ti
    return at, words, strings, kinds


def scan(words, strings, kinds, flags=None):
    exe = FakeExe(words, strings)
    return rtti.scan(exe, kinds) if flags is None else rtti.scan(exe, kinds, flags)


A = 0x200A00          # the first class of a world


class Flags(unittest.TestCase):
    def flags_of(self, *classes):
        at, words, strings, kinds = world(*classes)
        flags = {}
        classes_found, _ = scan(words, strings, kinds, flags)
        return at, classes_found, {name: [rtti.base_flag_names(f) for f in flags[ti]] for name, ti in at.items()}

    def test_FIX_public_and_nonpublic_bases(self):
        at, classes, names = self.flags_of(("1A", "class", None), ("1B", "class", None),
                                           ("1C", "vmi", [(A, 0x002), (A + 0x40, (8 << 8) | 0)]))
        self.assertEqual(names["1C"], ["public", "nonpublic"])
        self.assertEqual(classes[at["1C"]][1], [(("here", at["1A"]), 0), (("here", at["1B"]), 8)])

    def test_FIX_virtual_base_flagged_and_its_number_kept(self):
        at, classes, names = self.flags_of(("1V", "class", None), ("1D", "vmi", [(A, (-12 << 8) | 3)]))
        self.assertEqual(names["1D"], ["public+virtual"])
        # the number is where the vtable holds the virtual base's offset, kept as it was
        self.assertEqual(classes[at["1D"]][1], [(("here", at["1V"]), -12)])

    def test_FIX_si_base_is_public(self):
        _, _, names = self.flags_of(("1A", "class", None), ("1B", "si", A))
        self.assertEqual(names["1B"], ["public"])
        self.assertEqual(names["1A"], [])

    def test_FIX_flag_names(self):
        self.assertEqual([rtti.base_flag_names(f) for f in (0, 1, 2, 3)],
                         ["nonpublic", "nonpublic+virtual", "public", "public+virtual"])

    def test_PINNED_scan_without_flags_unchanged(self):
        at, words, strings, kinds = world(("1A", "class", None), ("1P", "vmi", [(A, 0)]),
                                          ("1D", "vmi", [(A, (-12 << 8) | 3)]))
        classes, _ = scan(words, strings, kinds)
        self.assertEqual(classes[at["1P"]][1], [(("here", at["1A"]), 0)])
        self.assertEqual(classes[at["1D"]][1], [(("here", at["1A"]), -12)])


class PrimaryVtables(unittest.TestCase):
    def test_OPEN_two_primary_vtables_for_one_class_are_both_reported(self):
        # a class with two top-0 vtables of different slots (a construction vtable, most
        # likely): scan reports both, and match.vtable_address() then gives None
        at, words, strings, kinds = world(("1A", "class", None))
        for start, slot in ((0x200C00, CODE), (0x200C20, CODE + 4)):
            words[start], words[start + 4], words[start + 8] = 0, at["1A"], slot
        _, vts = scan(words, strings, kinds)
        self.assertEqual(sum(1 for _, top, ref, _ in vts if top == 0 and ref == ("here", at["1A"])), 2)


if __name__ == "__main__":
    unittest.main()
