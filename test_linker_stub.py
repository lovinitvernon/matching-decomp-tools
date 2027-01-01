"""a branch through an absolute linker stub in code.bin, and a tail call to Thumb code behind
its veneer (match.compare). synthetic, no game."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import match  # noqa: E402

BASE = 0x1000
STUB = 0x2000
TARGET = 0x3000


class Image:
    version = "synthetic"
    name = "code.bin"

    def __init__(self, words):
        self.words = words

    def word(self, addr):
        return self.words.get(addr, 0)

    def reloc(self, addr):
        return None

    def in_code(self, addr):
        return addr in self.words

    def translate(self, addr):
        return addr

    def bytes(self, addr, size):
        return struct.pack("<I", self.words.get(addr & ~3, 0))[addr & 2:][:size]


class Object:
    sections = [{"name": ""}, {"name": ".text"}]


def branch(word, pc, target):
    """an ARM b / bl word at pc that goes to target."""
    imm = ((target - (pc + 8)) >> 2) & 0xFFFFFF
    return (word & 0xFF000000) | imm


class LinkerStubTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        (Path(self.tmp.name) / "symbols.txt").write_text("# none\n", encoding="utf-8")
        for target, name, value in ((match.config, "CONFIG", Path(self.tmp.name)), (match, "_symbols", None),
                                    (match, "_absolute", {}), (match, "_exports", {})):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_stub_reaches_its_word(self):
        image = Image({STUB: 0xE51FF004, STUB + 4: TARGET | 1})
        self.assertEqual(match.linker_stub_target(image, STUB), TARGET | 1)
        self.assertIsNone(match.linker_stub_target(Image({}), STUB))

    def test_an_import_is_no_linker_stub(self):
        self.assertIsNone(match.linker_stub_target(Image({STUB: 0xE51FF004, STUB + 4: TARGET}), STUB))

    def found(self, image, ours, sym):
        return [k for _, k, _ in match.compare(image, BASE, ours.to_bytes(4, "little"),
                                                {0: (match.R_ARM_JUMP24, sym)}, Object)]

    def test_a_branch_to_the_stub_matches_the_target(self):
        game = Image({BASE: branch(0xEA000000, BASE, STUB), STUB: 0xE51FF004, STUB + 4: TARGET | 1})
        sym = {"name": "sub_00003000", "section": 0, "value": 0, "bind": 1}
        self.assertEqual(self.found(game, branch(0xEA000000, BASE, TARGET), sym), [])

    def test_a_branch_to_another_place_still_differs(self):
        game = Image({BASE: branch(0xEA000000, BASE, STUB), STUB: 0xE51FF004, STUB + 4: TARGET | 1})
        sym = {"name": "sub_00003010", "section": 0, "value": 0, "bind": 1}
        self.assertEqual(self.found(game, branch(0xEA000000, BASE, 0x3010), sym), ["diff"])

    def test_a_branch_to_an_import_is_not_a_branch_to_its_placeholder(self):
        game = Image({BASE: branch(0xEA000000, BASE, STUB), STUB: 0xE51FF004, STUB + 4: TARGET})
        sym = {"name": "sub_00003000", "section": 0, "value": 0, "bind": 1}
        self.assertEqual(self.found(game, branch(0xEA000000, BASE, TARGET), sym), ["diff"])

    def test_a_plain_bl_does_not_go_through_a_stub(self):
        """a bl to Thumb code is linked as blx."""
        game = Image({BASE: branch(0xEB000000, BASE, STUB), STUB: 0xE51FF004, STUB + 4: TARGET | 1})
        sym = {"name": "sub_00003000", "section": 0, "value": 0, "bind": 1}
        self.assertEqual(self.found(game, branch(0xEB000000, BASE, TARGET), sym), ["diff"])


class TailVeneerTests(unittest.TestCase):
    """a tail call to a Thumb function right after its veneer: the linker leaves a NOP where the
    branch was and puts the veneer after the function (0x001001B0)."""
    TABLE = {"code.bin": {0x1000: (0x1000, 4, "arm", "-", ""), 0x1004: (0x1004, 8, "arm", "-", ""),
                          0x100C: (0x100C, 4, "thumb", "-", "")}}

    def compare(self, mine, theirs, callee, extra=()):
        words = {0x1000: theirs, 0x1004: 0xE28FC001, 0x1008: 0xE12FFF1C}
        words.update(extra)
        relocs = {0: (match.R_ARM_JUMP24, dict(name="callee", section=0, value=0, bind=1))}
        with mock.patch.dict(match._modes, clear=True), \
                mock.patch.object(match.functable, "table", lambda: self.TABLE), \
                mock.patch.object(match, "symbol_address", lambda name, image: (None, callee)):
            return [kind for _, kind, _ in match.compare(Image(words), 0x1000, mine.to_bytes(4, "little"),
                                                         relocs, Object())]

    def test_a_tail_call_to_the_thumb_function_behind_the_veneer_is_a_nop(self):
        mine = branch(0xEA000000, 0x1000, 0x100C)
        self.assertEqual(self.compare(mine, 0xE1A00000, 0x100C), [])

    def test_the_same_nop_without_a_veneer_there_differs(self):
        mine = branch(0xEA000000, 0x1000, 0x100C)
        self.assertEqual(self.compare(mine, 0xE1A00000, 0x100C, {0x1004: 0xE12FFF1E}), ["diff"])

    def test_a_nop_before_another_target_differs(self):
        mine = branch(0xEA000000, 0x1000, 0x100C)
        self.assertEqual(self.compare(mine, 0xE1A00000, 0x1000), ["diff"])

    def test_a_bl_is_not_a_tail_call(self):
        mine = branch(0xEB000000, 0x1000, 0x100C)
        self.assertEqual(self.compare(mine, 0xE1A00000, 0x100C), ["diff"])


if __name__ == "__main__":
    unittest.main()
