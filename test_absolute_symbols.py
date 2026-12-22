"""symbols with a fixed address (`NAME = absolute:0x...`) in match.compare. synthetic, no game."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import match  # noqa: E402

BASE = 0x1000
FIXED = 0x30000000


class Image:
    version = "synthetic"

    def __init__(self, word, name="DllUnit.cro", loaded=None):
        self.value, self.name, self.loaded = word, name, loaded

    def word(self, addr):
        return self.value

    def reloc(self, addr):
        return self.loaded

    def in_code(self, addr):
        return False

    def translate(self, addr):
        return addr


class Object:
    sections = [{"name": ""}, {"name": ".text"}]


class AbsoluteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.symbols(f"# fixed\nGone = absolute:{FIXED:#010x}  # a removed section\nNone_ = absolute:0x00000000\nPlace = DllUnit:0x00000040\n")

    def symbols(self, text):
        (Path(self.tmp.name) / "symbols.txt").write_text(text, encoding="utf-8")
        for target, name, value in ((match.config, "CONFIG", Path(self.tmp.name)), (match, "_symbols", None),
                                    (match, "_absolute", {}), (match, "_exports", {})):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def found(self, image, name="Gone", addend=0, section=0, kind=match.R_ARM_ABS32):
        sym = {"name": name, "section": section, "value": 0, "bind": 1}
        code = addend.to_bytes(4, "little")
        return [k for _, k, _ in match.compare(image, BASE, code, {0: (kind, sym)}, Object)]

    def test_the_same_number(self):
        self.assertEqual(self.found(Image(FIXED)), [])

    def test_zero_is_an_address_too(self):
        self.assertEqual(self.found(Image(0), "None_"), [])
        self.assertEqual(self.found(Image(4), "None_"), ["diff"])

    def test_the_addend_counts(self):
        self.assertEqual(self.found(Image(FIXED + 0x26), addend=0x26), [])
        self.assertEqual(self.found(Image(FIXED), addend=0x26), ["diff"])

    def test_another_number_differs(self):
        self.assertEqual(self.found(Image(FIXED + 1)), ["diff"])

    def test_a_word_the_loader_fills_differs(self):
        for loaded in (("here", FIXED), ("name", ("Gone", 0)), ("far", ("x", "Gone", 0))):
            self.assertEqual(self.found(Image(FIXED, loaded=loaded)), ["diff"])

    def test_a_name_without_a_line_is_not_accepted(self):
        self.assertEqual(self.found(Image(FIXED), "Other"), ["diff"])

    def test_a_place_in_a_program_is_not_a_fixed_address(self):
        self.assertEqual(self.found(Image(0x40), "Place"), ["diff"])
        self.assertEqual(self.found(Image(0, loaded=("here", 0x40)), "Place"), [])

    def test_a_symbol_the_source_defines_is_not_one(self):
        self.assertEqual(self.found(Image(FIXED), section=1), ["diff"])

    def test_it_is_no_address_for_a_call(self):
        self.assertIsNone(match.symbol_address("Gone", Image(0)))
        bl = Image(0xEB000000)
        sym = {"name": "Gone", "section": 0, "value": 0, "bind": 1}
        found = match.compare(bl, BASE, (0xEBFFFFFE).to_bytes(4, "little"), {0: (match.R_ARM_CALL, sym)}, Object)
        self.assertEqual([k for _, k, _ in found], ["open"])

    def test_the_executable(self):
        self.assertEqual(self.found(Image(FIXED, "code.bin")), [])
        self.assertEqual(self.found(Image(0, "code.bin")), ["diff"])


if __name__ == "__main__":
    unittest.main()
