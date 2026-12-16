"""Regression checks for rtti.py: the type_info kinds and imports of them from static.crs.

  python -I -m unittest discover -s tools -p test_rtti.py

synthetic programs only (words laid out in a dict): no game's files. each test says what it is:
  FIX     behaviour of the correction (fails on the code before it)
  PINNED  behaviour that was already right, checked so that a later change is deliberate
"""
import unittest
from pathlib import Path

import rtti

TEXT = (0x100000, 0x110000)
RO = (0x200000, 0x201000)
CODE = 0x100100
PURE = 0x100F01               # a Thumb pure-virtual handler
ZTV = {"class": "_ZTVN10__cxxabiv117__class_type_infoE",
       "si": "_ZTVN10__cxxabiv120__si_class_type_infoE",
       "vmi": "_ZTVN10__cxxabiv121__vmi_class_type_infoE"}
ZTI = {k: "_ZTI" + v[4:] for k, v in ZTV.items()}


class FakeImage:
    def __init__(self, words):
        self.words = words

    def word(self, at):
        return self.words.get(at, 0)


class FakeExe(rtti.Space):
    """the parts of rtti.Executable that kinds() and scan() use, over a dict of words."""
    kinds = rtti.Executable.kinds

    def __init__(self, words, exports, strings=None):
        self.image = FakeImage(words)
        self.exports = exports
        self.strings = strings or {}
        self.ranges = [RO]
        self.name = "code.bin"

    def word(self, at):
        v = self.image.word(at)
        return ("here", v) if TEXT[0] <= v < RO[1] else ("raw", v)

    def string(self, at):
        return self.strings[at]

    def is_code(self, at):
        return TEXT[0] <= (at & ~1) < TEXT[1]


def exported_only(exe):
    """kinds() before the correction: from the _ZTV exports alone."""
    return {exe.exports[n] + 8: k for n, k in rtti.KINDS.items() if n in exe.exports}


def kind_vtables(words, exports, which, with_ztv=()):
    """the __cxxabiv1 kind vtables, [top 0][type_info][slot 0 ...]; their _ZTI always exported,
    their _ZTV only for the kinds in with_ztv. {kind: address point}."""
    out = {}
    for i, k in enumerate(("class", "si", "vmi")):
        if k not in which:
            continue
        ti, vt = 0x200800 + 0x10 * i, 0x200100 + 0x20 * i
        words[vt], words[vt + 4], words[vt + 8] = 0, ti, CODE + 0x10 * i
        exports[ZTI[k]] = ti
        if k in with_ztv:
            exports[ZTV[k]] = vt
        out[k] = vt + 8
    return out


def world(*classes, with_ztv=()):
    """kinds (their _ZTV exported for the kinds in with_ztv) + type_infos. classes: (name, kind, base type_info or [(base, flags)]) at 0x200A00 + 0x40*i."""
    words, exports = {}, {}
    k = kind_vtables(words, exports, ("class", "si", "vmi"), with_ztv)
    strings, at = {}, {}
    for i, (name, kind, bases) in enumerate(classes):
        ti, s = 0x200A00 + 0x40 * i, 0x200900 + 0x10 * i
        strings[s] = name
        words[ti], words[ti + 4] = k[kind], s
        if kind == "si":
            words[ti + 8] = bases
        elif kind == "vmi":
            words[ti + 8], words[ti + 12] = 0, len(bases)
            for j, (b, fl) in enumerate(bases):
                words[ti + 16 + 8 * j], words[ti + 20 + 8 * j] = b, fl & 0xFFFFFFFF
        at[name] = ti
    return words, exports, strings, at


def vtable(words, start, top, ti, slots):
    words[start], words[start + 4] = top & 0xFFFFFFFF, ti
    for i, s in enumerate(slots):
        words[start + 8 + 4 * i] = s
    return start + 8


def scan(words, exports, strings):
    exe = FakeExe(words, exports, strings)
    return rtti.scan(exe, exe.kinds())


class Kinds(unittest.TestCase):
    def test_PINNED_all_ztv_exported(self):
        words, exports = {}, {}
        want = kind_vtables(words, exports, ("class", "si", "vmi"), with_ztv=("class", "si", "vmi"))
        exe = FakeExe(words, exports)
        self.assertEqual(exe.kinds(), {v: k for k, v in want.items()})
        self.assertEqual(exe.kinds(), exported_only(exe))

    def test_FIX_no_ztv_found_through_zti(self):
        words, exports = {}, {}
        want = kind_vtables(words, exports, ("class", "si", "vmi"))
        exe = FakeExe(words, exports)
        self.assertEqual(exported_only(exe), {})
        self.assertEqual(exe.kinds(), {v: k for k, v in want.items()})

    def test_FIX_partial_ztv_fills_the_rest(self):
        words, exports = {}, {}
        want = kind_vtables(words, exports, ("class", "si", "vmi"), with_ztv=("si",))
        exe = FakeExe(words, exports)
        self.assertEqual(exported_only(exe), {want["si"]: "si"})
        self.assertEqual(exe.kinds(), {v: k for k, v in want.items()})

    def test_FIX_partial_zti_exports(self):
        words, exports = {}, {}
        want = kind_vtables(words, exports, ("class", "vmi"))
        self.assertEqual(FakeExe(words, exports).kinds(), {v: k for k, v in want.items()})

    def test_PINNED_nothing_exported(self):
        words, exports = {}, {}
        kind_vtables(words, exports, ("class", "si", "vmi"))
        exports.clear()
        self.assertEqual(FakeExe(words, exports).kinds(), {})

    def test_FIX_candidates_must_have_top_0_and_code_first(self):
        words, exports = {}, {}
        kind_vtables(words, exports, ("class",))
        ti = exports[ZTI["class"]]
        words.update({0x200600: 4, 0x200604: ti, 0x200608: CODE,          # top not 0
                      0x200640: 0, 0x200644: ti, 0x200648: 0x7FFF0000})   # first slot not code
        self.assertEqual(list(FakeExe(words, exports).kinds().values()), ["class"])

    def test_FIX_ambiguous_kind_left_out_others_kept(self):
        words, exports = {}, {}
        want = kind_vtables(words, exports, ("class", "si", "vmi"))
        words.update({0x200600: 0, 0x200604: exports[ZTI["si"]], 0x200608: CODE})  # a 2nd si candidate
        self.assertEqual(FakeExe(words, exports).kinds(), {want["class"]: "class", want["vmi"]: "vmi"})


class Scan(unittest.TestCase):
    def test_FIX_classes_and_vtables_without_ztv_exports(self):
        words, exports, strings, at = world(("1A", "class", None), ("1B", "class", None),
                                            ("1C", "vmi", [(0x200A00, 0x002), (0x200A40, (8 << 8) | 2)]))
        vtable(words, 0x200C00, 0, at["1C"], [CODE, CODE + 4])
        vtable(words, 0x200C10, -8, at["1C"], [CODE + 8])
        classes, vtables = scan(words, exports, strings)
        self.assertEqual({n for n, _ in classes.values()}, {"1A", "1B", "1C"})
        self.assertEqual(classes[at["1C"]][1], [(("here", at["1A"]), 0), (("here", at["1B"]), 8)])
        self.assertEqual(sorted(top for _, top, ref, _ in vtables if ref == ("here", at["1C"])), [-8, 0])
        exe = FakeExe(words, exports, strings)
        self.assertEqual(rtti.scan(exe, exported_only(exe))[0], {})    # before: nothing found

    def test_PINNED_thumb_slots_kept_odd_and_end_at_data(self):
        words, exports, strings, at = world(("1A", "class", None), with_ztv=("class", "si", "vmi"))
        vt = vtable(words, 0x200C00, 0, at["1A"], [CODE | 1, CODE + 0x20, 0x7FFF0000])
        _, vts = scan(words, exports, strings)
        self.assertEqual([s for v, _, _, s in vts if v == vt][0], [("here", CODE | 1), ("here", CODE + 0x20)])

    def test_PINNED_pure_virtual_slot_and_override(self):
        words, exports, strings, at = world(("1A", "class", None), ("1B", "si", 0x200A00), with_ztv=("class", "si", "vmi"))
        va = vtable(words, 0x200C00, 0, at["1A"], [CODE, PURE])
        vb = vtable(words, 0x200C20, 0, at["1B"], [CODE, CODE + 0x40])
        got = {v: s for v, _, _, s in scan(words, exports, strings)[1]}
        self.assertEqual(got[va][1], ("here", PURE))
        self.assertEqual(got[vb][1], ("here", CODE + 0x40))

    def test_PINNED_two_type_infos_with_one_name_are_both_kept(self):
        words, exports, strings, at = world(("1A", "class", None), ("1B", "class", None), with_ztv=("class", "si", "vmi"))
        strings[0x200910] = "1A"
        classes, _ = scan(words, exports, strings)
        self.assertEqual(sorted(n for n, _ in classes.values()), ["1A", "1A"])


class FakeCro:
    def __init__(self, stem, internal, imports, suffix=".cro"):
        self.path = Path(stem + suffix)
        self._internal, self._imports = internal, imports
        self.segments = [(0x0, 0x1000, 0), (0x1000, 0x1000, 1), (0x2000, 0x1000, 2)]

    def internal(self):
        return self._internal

    def imports(self):
        return self._imports

    def u32(self, at):
        return 0

    def tag(self, t):
        seg, off = t & 0xF, t >> 4
        return self.segments[seg][0] + off if seg < len(self.segments) else None


class FakeStatic(FakeCro):
    """static.crs: its segment 1 stands for the executable's constant data at 0x200000."""

    def __init__(self):
        super().__init__("static", {}, {}, ".crs")

    def tag(self, t):
        seg, off = t & 0xF, t >> 4
        return {1: 0x200000}.get(seg, 0) + off


class StaticImports(unittest.TestCase):
    VPTR = 0x200108                                       # a kind's address point in code.bin
    TAG = ((0x200108 - 8 - 0x200000) << 4) | 1

    def module(self):
        return FakeCro("DllX", {0x1004: 0x1800},
                       {0x1000: ("|static|", self.TAG, 8), 0x1010: ("|static|", self.TAG + 0x40, 0)})

    def test_FIX_kind_imported_from_static_is_a_kind(self):
        m = rtti.Module(self.module(), {"|static|": FakeStatic()}, {self.VPTR: "si"})
        self.assertEqual(m.word(0x1000), ("name", (ZTV["si"], 8)))

    def test_FIX_only_the_kind_import_changes(self):
        m = rtti.Module(self.module(), {"|static|": FakeStatic()}, {self.VPTR: "si"})
        self.assertEqual(m.word(0x1010)[0], "far")
        self.assertEqual(m.word(0x1004), ("here", 0x1800))

    def test_PINNED_without_static_kinds_nothing_changes(self):
        m = rtti.Module(self.module(), {"|static|": FakeStatic()})
        self.assertEqual(m.word(0x1000)[0], "far")


if __name__ == "__main__":
    unittest.main()
