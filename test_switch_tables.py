"""jump tables in match.Object.body and match.compare. synthetic objects, no game."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import match  # noqa: E402

LDRLO, OTHER = 0x379FF100, 0xE1A00000      # ldrlo pc, [pc, r0, lsl #2]
BASE = 0x1000


def elf(words, symbols, relocs):
    """an object of one section: words, [(name, value, info)], [(offset, symbol index)]."""
    names, table = b"\0", struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)
    for name, value, info in symbols:
        table += struct.pack("<IIIBBH", len(names), value, 0, info, 0, 1)
        names += name.encode() + b"\0"
    rel = b"".join(struct.pack("<II", off, index << 8 | match.R_ARM_ABS32) for off, index in relocs)
    text = struct.pack(f"<{len(words)}I", *words)
    titles = b"\0.text\0"
    data, headers = b"", [(0,) * 10]
    for kind, body, link, info in ((1, text, 0, 0), (2, table, 3, 1), (3, names, 0, 0), (9, rel, 2, 1), (3, titles, 0, 0)):
        headers.append((1 if kind == 1 else 0, kind, 0, 0, 52 + len(data), len(body), link, info, 4, 0))
        data += body
    head = b"\x7fELF" + bytes(28) + struct.pack("<I", 52 + len(data)) + bytes(10) + struct.pack("<HHH", 40, len(headers), 5)
    return head.ljust(52, b"\0") + data + b"".join(struct.pack("<10I", *h) for h in headers)


class Image:
    version = "synthetic"

    def __init__(self, words, name="code.bin", loaded=None):
        self.words, self.name, self.loaded = words, name, loaded or {}

    def word(self, addr):
        return self.words[(addr - BASE) // 4]

    def reloc(self, addr):
        return self.loaded.get(addr)


# a function `first` of 2 words, then `second`: the jump, its default, two table words, two cases
CODE = [OTHER, OTHER, LDRLO, 0xEA000003, 4 + 8, 4 + 12, 0xE3A00001, 0xE3A00002]
FUNC, LOCAL = 0x12, 0x02
SYMBOLS = [("__switch$$", 12, LOCAL), ("first", 0, FUNC), ("second", 8, FUNC)]
RELOCS = [(16, 1), (20, 1)]
# the game's: the same with `second` at BASE; the marker is 4 bytes in it
GAME = [LDRLO, 0xEA000003, BASE + 16, BASE + 20, 0xE3A00001, 0xE3A00002]


class SwitchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.object(match, "symbol_address", lambda name, image: None)
        p.start()
        self.addCleanup(p.stop)

    def object(self, symbols=SYMBOLS):
        path = Path(self.tmp.name) / "unit.o"
        path.write_bytes(elf(CODE, symbols, RELOCS))
        return match.Object(path)

    def found(self, game, **kw):
        obj = self.object()
        code, relocs, _ = obj.body(obj.function("second"))
        return match.compare(Image(game, **kw), BASE, code, relocs, obj)

    def test_the_marker_is_not_a_function(self):
        self.assertEqual([f["name"] for f in self.object().functions()], ["first", "second"])

    def test_the_body_goes_past_the_table(self):
        obj = self.object()
        self.assertEqual(len(obj.body(obj.function("second"))[0]), 24)

    def test_the_body_still_ends_at_a_function(self):
        obj = self.object()
        self.assertEqual(len(obj.body(obj.function("first"))[0]), 8)

    def test_a_global_of_that_name_is_a_function(self):
        obj = self.object([("__switch$$", 12, FUNC), *SYMBOLS[1:]])
        self.assertEqual(len(obj.body(obj.function("second"))[0]), 4)

    def test_same_table(self):
        self.assertEqual(self.found(GAME), [])

    def test_another_case_differs(self):
        game = list(GAME)
        game[2], game[3] = game[3], game[2]
        self.assertEqual([(off, kind) for off, kind, _ in self.found(game)], [(8, "diff"), (12, "diff")])

    def test_the_code_after_the_table_counts(self):
        self.assertEqual([(off, kind) for off, kind, _ in self.found(GAME[:-1] + [0xE3A00003])], [(20, "diff")])

    def test_a_module_by_what_the_loader_writes(self):
        game = GAME[:2] + [0, 0] + GAME[4:]
        good = {BASE + 8: ("here", BASE + 16), BASE + 12: ("here", BASE + 20)}
        self.assertEqual(self.found(game, name="DllUnit.cro", loaded=good), [])
        for bad in (("here", BASE + 24), ("name", ("x", 0)), None):
            found = self.found(game, name="DllUnit.cro", loaded={**good, BASE + 12: bad})
            self.assertEqual([(off, kind) for off, kind, _ in found], [(12, "diff")])


if __name__ == "__main__":
    unittest.main()
