"""match.dropped: a call to a one-instruction function that the game has no copy of. synthetic, no game."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402
import match  # noqa: E402

STORE, OTHER = 0xE5801004, 0xE5801008      # str r1, [r0, #4] / #8
BL, BLNE, B = 0xEBFFFFFE, 0x1BFFFFFE, 0xEAFFFFFE
SETTER = "_ZN4Unit3SetEj"


class Image:
    name, version = "code.bin", "synthetic"

    def __init__(self, words):
        self.words = words

    def translate(self, addr):
        return addr

    def word(self, addr):
        return self.words.get(addr, 0)


class Unit:
    sections = [dict(name="")]


class PlainInstructionTests(unittest.TestCase):
    def test_one_instruction_and_a_return(self):
        self.assertEqual(match.plain_instruction(STORE, match.BX_LR), STORE)
        self.assertEqual(match.plain_instruction(STORE, match.MOV_PC_LR), STORE)

    def test_what_the_linker_does_not_inline(self):
        for first, second in ((STORE, STORE), (match.NOP, match.BX_LR), (match.BX_LR, match.BX_LR),
                              (0x15801004, match.BX_LR),     # a condition
                              (0xED900A01, match.BX_LR),     # VFP
                              (0xEB000000, match.BX_LR),     # a call
                              (0xE59F0004, match.BX_LR),     # reads pc
                              (0xE1A0F001, match.BX_LR)):    # writes pc
            self.assertIsNone(match.plain_instruction(first, second), hex(first))


class DroppedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        folder = root / "src" / "main" / "inlined"
        folder.mkdir(parents=True)
        self.source = folder / "Unit.cpp"
        self.source.write_text(f"// inlined: {SETTER}\n", encoding="utf-8")
        match._dropped.clear()
        self.table = {"code.bin": {0x1000: (0x1010, 16, "arm", "")}}
        self.compiled = STORE
        for target, name, value in ((config, "ROOT", root),
                                    (match, "symbol_address", lambda name, image: None),
                                    (match, "one_instruction", lambda source, name: self.compiled),
                                    (match.functable, "table", lambda: self.table)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(match._dropped.clear)

    def compare(self, mine, theirs, name=SETTER, words=None, section=0, program="code.bin"):
        image = Image({0x1000: theirs, **(words or {})})
        image.name = program
        symbol = dict(name=name, section=section, bind=1, value=0)
        return match.compare(image, 0x1000, struct.pack("<I", mine), {0: (match.R_ARM_CALL, symbol)}, Unit)

    def test_the_instruction_in_place_of_the_call_is_accepted(self):
        self.assertEqual(self.compare(BL, STORE), [])

    def test_the_condition_of_the_call_is_kept(self):
        self.assertEqual(self.compare(BLNE, (STORE & 0x0FFFFFFF) | 0x10000000), [])
        self.assertTrue(self.compare(BLNE, STORE))

    def test_another_instruction_differs(self):
        self.assertEqual(self.compare(BL, OTHER)[0][1], "diff")

    def test_a_tail_call_is_never_replaced(self):
        self.assertEqual(self.compare(B, STORE)[0][1], "diff")

    def test_a_function_without_the_mark_differs(self):
        self.assertEqual(self.compare(BL, STORE, name="_ZN4Unit5OtherEj")[0][1], "diff")

    def test_a_call_that_is_still_a_call_stays_unverified(self):
        self.assertEqual(self.compare(BL, 0xEB000010)[0][1], "open")

    def test_a_source_that_is_more_than_one_instruction_differs(self):
        self.compiled = None
        self.assertEqual(self.compare(BL, STORE)[0][1], "diff")

    def test_a_game_with_a_copy_of_the_function_differs(self):
        self.table["code.bin"][0x2000] = (0x2008, 8, "arm", "")
        self.assertEqual(self.compare(BL, STORE, words={0x2000: STORE, 0x2004: match.BX_LR})[0][1], "diff")

    def test_no_function_table_means_no_exception(self):
        self.table = {}
        self.assertEqual(self.compare(BL, STORE)[0][1], "diff")

    def test_another_programs_folder_does_not_count(self):
        folder = Path(self.tmp.name) / "src" / "DllUnit" / "inlined"
        folder.mkdir(parents=True)
        self.source.rename(folder / "Unit.cpp")
        self.assertEqual(self.compare(BL, STORE)[0][1], "diff")

    def test_a_module_has_its_own_folder(self):
        folder = Path(self.tmp.name) / "src" / "DllUnit" / "inlined"
        folder.mkdir(parents=True)
        self.source.rename(folder / "Unit.cpp")
        self.table["DllUnit"] = {0x1000: (0x1010, 16, "arm", "")}
        for program in ("DllUnit", "DllUnit.cro"):
            self.assertEqual(self.compare(BL, STORE, program=program), [])

    def test_the_stamp_follows_the_source(self):
        before = match.inlined_stamp()
        self.source.write_text(f"// inlined: {SETTER}\n// changed\n", encoding="utf-8")
        self.assertNotEqual(before, match.inlined_stamp())


if __name__ == "__main__":
    unittest.main()
