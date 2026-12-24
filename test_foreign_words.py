"""a module's words with an address of another program, in match.compare. synthetic, no game."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402
import cro  # noqa: E402
import match  # noqa: E402

AT = 0x40                       # the function with the word, in DllUser
CODE, RODATA, DATA, BSS = range(4)


def tag(segment, offset):
    return offset << 4 | segment


def module(name, segments, imports=()):
    """a CRO0 with a header, its name, a segment table and anonymous imports: segments are
    [(start, size, kind)], imports [(program, tag, tag of the word filled, addend)]."""
    data = bytearray(0x400)
    data[0x80:0x84] = b"CRO0"
    put = lambda at, *words: struct.pack_into(f"<{len(words)}I", data, at, *words)
    strings = 0x138

    def string(text):
        nonlocal strings
        at, raw = strings, text.encode() + b"\0"
        data[at:at + len(raw)] = raw
        strings += len(raw)
        return at

    put(0x84, string(name))
    put(0xB0, *segments[0][:2])
    put(0xC8, 0x200, len(segments))
    for i, s in enumerate(segments):
        put(0x200 + 12 * i, *s)
    put(0xF0, 0x280, len(imports))
    for i, (program, symbol, word, addend) in enumerate(imports):
        batch, anonymous = 0x300 + 12 * i, 0x380 + 8 * i
        put(0x280 + 0x14 * i, string(program), 0, 0, anonymous, 1)
        put(anonymous, symbol, batch)
        struct.pack_into("<IBBHI", data, batch, word, 2, 1, 0, addend)
    return bytes(data)


USER = [(0x20, 0xE0, CODE), (0x100, 0x20, RODATA)]
# Owner calls itself DllOwner; its file has another spelling, as one of the game's modules has
OWNER = [(0x20, 0x60, CODE), (0x80, 0x40, RODATA), (0xC0, 0x40, DATA), (0, 0x100, BSS)]
STATIC = [(0x100000, 0x1000, CODE), (0x200000, 0x1000, RODATA), (0x300000, 0x1000, DATA)]

SYMBOLS = """\
Named = DllOwnerFile:0x00000090
Plain = 0x00200010
InTheExecutable = code.bin:0x00200020
Both = DllOwnerFile:0x00000094
Both = DllUser:0x00000100
data_DllOwnerFile_00000098 = DllOwnerFile:0x0000009C
_ZN4game4OnceC2Ev = DllOwnerFile:0x00000030
_ZN4game5TwiceC1Ev = DllOwnerFile:0x00000034
_ZN4game5TwiceC2Ev = DllOwnerFile:0x00000038
"""
VTABLES = """\
module,vtable,top,class,slot,target,name
DllOwnerFile,000000A8,0,game::Once,0,DllOwnerFile:00000020,
DllOwnerFile,000000B0,0,game::Twice,0,DllOwnerFile:00000020,
DllOwnerFile,000000B8,0,game::Twice,0,DllOwnerFile:00000020,
DllOwnerFile,000000B8,-4,game::Second,0,DllOwnerFile:00000020,
code.bin,00200108,0,game::Base,0,code.bin:00100000,
DllOwnerFile,00000088,0,game::Shared,0,DllOwnerFile:00000020,
DllUser,00000108,0,game::Shared,0,DllUser:00000040,
"""


class Object:
    sections = [{"name": ""}, {"name": ".text"}, {"name": ".data"}]


class ForeignWordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / "config"
        self.config.mkdir()
        (self.config / "symbols.txt").write_text(SYMBOLS, encoding="utf-8")
        (self.config / "vtables.csv").write_text(VTABLES, encoding="utf-8")
        self.romfs = self.root / "orig" / "v" / "romfs"
        self.romfs.mkdir(parents=True)
        (self.romfs / "DllOwnerFile.cro").write_bytes(module("DllOwner", OWNER))
        (self.romfs / "static.crs").write_bytes(module("|static|", STATIC))
        self.patch(config, ROOT=self.root, MAIN="v", CONFIG=self.config, ORIG=self.root / "orig" / "v", _programs={})
        self.patch(cro, _names={})
        self.patch(match, _symbols=None, _absolute={}, _exports=None, _vtables=None)
        exe = object.__new__(config.Image)
        exe.name, exe.version, exe.orig = "code.bin", "v", self.root / "orig" / "v"
        exe.text, exe.text_size = STATIC[0][:2]
        config._programs["v", "|static|"] = exe

    def patch(self, target, **values):
        for name, value in values.items():
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def found(self, program, symbol, plus, name, addend=0, section=0, bind=1):
        """the kinds of what compare() reports for a word of DllUser that the game fills with a
        place of a program, when ours refers to a symbol."""
        (self.romfs / "DllUser.cro").write_bytes(module("DllUser", USER, [(program, symbol, tag(0, AT - 0x20), plus)]))
        image = config.Image("DllUser", "v")
        self.assertEqual(image.reloc(AT), ("far", (program, symbol, plus)))
        sym = {"name": name, "section": section, "value": 0, "bind": bind}
        code = addend.to_bytes(4, "little")
        return [k for _, k, _ in match.compare(image, AT, code, {0: (match.R_ARM_ABS32, sym)}, Object)]

    def owner(self, at, plus, name, **more):
        return self.found("DllOwner", tag(1, at - 0x80), plus, name, **more)

    def static(self, at, plus, name, **more):
        return self.found("|static|", tag(1, at - 0x200000), plus, name, **more)

    def test_a_line_of_symbols_txt(self):
        self.assertEqual(self.owner(0x90, 0, "Named"), [])
        self.assertEqual(self.owner(0x94, 0, "Named"), ["diff"])
        self.assertEqual(self.static(0x200020, 0, "InTheExecutable"), [])

    def test_the_program_counts(self):
        # the same offset or address, in the program the symbol is not in
        self.assertEqual(self.static(0x200090, 0, "Named"), ["open"])
        self.assertEqual(self.owner(0x90, 0, "InTheExecutable"), ["open"])
        self.assertEqual(self.owner(0x90, 0, "data_00000090"), ["open"])
        self.assertEqual(self.owner(0x90, 0, "data_DllUser_00000090"), ["open"])

    def test_a_line_without_a_program_is_of_the_executable(self):
        self.assertEqual(self.static(0x200010, 0, "Plain"), [])
        self.assertEqual(self.owner(0x90, 0, "Plain"), ["open"])

    def test_the_addend_counts(self):
        self.assertEqual(self.owner(0x90, 4, "Named", addend=4), [])
        self.assertEqual(self.owner(0x90, 4, "Named"), ["diff"])
        self.assertEqual(self.owner(0x90, 0, "Named", addend=4), ["diff"])

    def test_an_address_in_the_name(self):
        self.assertEqual(self.owner(0x90, 0, "data_DllOwnerFile_00000090"), [])
        self.assertEqual(self.owner(0x94, 0, "data_DllOwnerFile_00000090"), ["diff"])
        self.assertEqual(self.static(0x200040, 0, "data_00200040"), [])
        self.assertEqual(self.found("|static|", tag(2, 8), 0, "data_00300008"), [])

    def test_a_vtable(self):
        self.assertEqual(self.owner(0xA0, 8, "_ZTVN4game4OnceE", addend=8), [])
        self.assertEqual(self.owner(0xA8, 8, "_ZTVN4game4OnceE", addend=8), ["diff"])
        self.assertEqual(self.static(0x200100, 8, "_ZTVN4game4BaseE", addend=8), [])
        self.assertEqual(self.owner(0xA0, 8, "_ZTVN4game4BaseE", addend=8), ["open"])

    def test_a_vtable_the_file_also_makes(self):
        # armcc puts a copy of a class's vtable in every file that uses it, which the linker drops
        self.assertEqual(self.owner(0xA0, 8, "_ZTVN4game4OnceE", addend=8, section=2, bind=match.WEAK), [])

    def test_two_places_are_none(self):
        self.assertEqual(self.owner(0xA8, 8, "_ZTVN4game5TwiceE", addend=8), ["open"])
        self.assertEqual(self.owner(0xB0, 8, "_ZTVN4game6SecondE", addend=8), ["open"])
        self.assertEqual(self.owner(0x98, 0, "data_DllOwnerFile_00000098"), ["open"])

    def test_a_place_in_this_program_too(self):
        self.assertEqual(self.owner(0x94, 0, "Both"), ["open"])
        self.assertEqual(self.owner(0x80, 8, "_ZTVN4game6SharedE", addend=8), ["open"])

    def test_no_known_place(self):
        self.assertEqual(self.owner(0x90, 0, "Unknown"), ["open"])
        self.assertEqual(self.owner(0x90, 0, ""), ["open"])

    def test_a_symbol_this_file_defines(self):
        self.assertEqual(self.owner(0x90, 0, "Named", section=2), ["open"])
        self.assertEqual(self.owner(0x90, 0, "Named", section=2, bind=0), ["open"])
        self.assertEqual(self.owner(0x90, 0, "Named", bind=0), ["open"])

    def test_a_program_or_a_place_that_is_not_there(self):
        self.assertEqual(self.found("DllGone", tag(1, 0x10), 0, "Named"), ["open"])
        self.assertEqual(self.found("DllOwner", tag(1, 0x40), 0, "data_DllOwnerFile_000000C0"), ["open"])
        self.assertEqual(self.found("DllOwner", tag(9, 0x10), 0, "Named"), ["open"])

    def test_two_modules_of_one_name_are_none(self):
        (self.romfs / "DllOther.cro").write_bytes(module("DllOwner", OWNER))
        self.assertEqual(self.owner(0x90, 0, "Named"), ["open"])

    def test_bss_of_a_module_is_not_told_apart(self):
        # .bss starts at 0: the offset is also one of the module's header or code
        self.assertEqual(self.found("DllOwner", tag(3, 0x90), 0, "Named"), ["open"])

    def test_code(self):
        self.assertEqual(self.found("|static|", tag(0, 0x40), 0, "sub_00100040"), [])
        self.assertEqual(self.found("|static|", tag(0, 0x44), 0, "sub_00100040"), ["diff"])
        self.assertEqual(self.found("|static|", tag(0, 0x41), 0, "sub_00100040"), ["open"])

    def test_a_constructor(self):
        # C1 is C2 when only that has a line; its own line comes first
        ctor = lambda at, name: self.found("DllOwner", tag(0, at - 0x20), 0, name)
        self.assertEqual(ctor(0x30, "_ZN4game4OnceC1Ev"), [])
        self.assertEqual(ctor(0x34, "_ZN4game4OnceC1Ev"), ["diff"])
        self.assertEqual(ctor(0x34, "_ZN4game5TwiceC1Ev"), [])
        self.assertEqual(ctor(0x38, "_ZN4game5TwiceC1Ev"), ["diff"])
        self.assertEqual(ctor(0x30, "_ZN4game6SecondC1Ev"), ["open"])

    def test_the_place_is_translated_to_the_version(self):
        moved = lambda self, addr: addr + 4
        with mock.patch.object(config.Image, "translate", moved):
            self.assertEqual(self.owner(0x94, 0, "Named"), [])
            self.assertEqual(self.owner(0x90, 0, "Named"), ["diff"])

    def test_words_of_other_kinds_are_judged_as_before(self):
        class Image:
            name, version = "DllUser.cro", "v"
            loaded = None
            word = lambda self, at: 0
            reloc = lambda self, at: self.loaded
            translate = lambda self, at: at
        image, code = Image(), bytes(4)
        for name, loaded, want in (("data_00000100", ("here", 0x100), []), ("data_00000100", ("here", 0x104), ["diff"]),
                                   ("Import", ("name", ("Import", 0)), []), ("Import", ("name", ("Else", 0)), ["diff"]),
                                   ("Named", None, ["diff"])):
            image.loaded = loaded
            sym = {"name": name, "section": 0, "value": 0, "bind": 1}
            found = match.compare(image, AT, code, {0: (match.R_ARM_ABS32, sym)}, Object)
            self.assertEqual([k for _, k, _ in found], want)


if __name__ == "__main__":
    unittest.main()
