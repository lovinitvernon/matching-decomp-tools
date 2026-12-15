"""synthetic CRO layouts: a module's .bss addresses start at 0, so they are also file offsets
of its header and code. what a relocation points into must come from the relocation, not the
address. no game data: every module here is built from scratch."""
import struct
import tempfile
import unittest
from pathlib import Path

import config
import cro

TEXT, RODATA, DATA, BSS = 0, 1, 2, 3


def module(segments, relocs, size=0x400):
    """a CRO0 file: segments as (file offset, size, kind), relocs as (segment of the word,
    offset of the word, segment pointed into, addend)."""
    data = bytearray(size)
    data[0x80:0x84] = b"CRO0"
    struct.pack_into("<I", data, 0x84, 0x300)
    data[0x300:0x305] = b"Test\0"
    struct.pack_into("<II", data, 0xC8, 0x310, len(segments))
    for i, seg in enumerate(segments):
        struct.pack_into("<III", data, 0x310 + 12 * i, *seg)
    struct.pack_into("<II", data, 0x128, 0x360, len(relocs))
    for i, (wseg, woff, tseg, addend) in enumerate(relocs):
        struct.pack_into("<IBBxxI", data, 0x360 + 12 * i, (woff << 4) | wseg, 2, tseg, addend)
    path = Path(tempfile.mkdtemp()) / "Test.cro"
    path.write_bytes(data)
    return cro.Cro(path)


def image(c):
    im = config.Image.__new__(config.Image)
    im.name, im.data, im.base = "Test", c.data, 0
    im._internal, im._imports, im._cro = c.internal(), c.imports(), c
    return im


# text at 0x180 (0x100 long), rodata at 0x280, data at 0x2C0, bss at 0 (as every module has it)
SEGMENTS = [(0x180, 0x100, TEXT), (0x280, 0x40, RODATA), (0x2C0, 0x40, DATA), (0, 0x200, BSS)]
POOL = 0x1F0                                    # a literal pool in the code, 3 words
RELOCS = [(TEXT, POOL - 0x180, BSS, 0x1A0),     # a .bss global whose offset is inside .text
          (TEXT, POOL + 4 - 0x180, DATA, 8),
          (TEXT, POOL + 8 - 0x180, TEXT, 0x10)]


class BssTargets(unittest.TestCase):
    def setUp(self):
        self.c = module(SEGMENTS, RELOCS)
        self.im = image(self.c)

    def test_addresses_do_not_change(self):
        # recorded matches name .bss globals by these addresses: they must stay as they are
        self.assertEqual(self.c.internal(), {POOL: 0x1A0, POOL + 4: 0x2C8, POOL + 8: 0x190})

    def test_bss_pointer_into_text_range_is_bss(self):
        self.assertEqual(self.im.target_kind(POOL), BSS)

    def test_data_and_code_pointers(self):
        self.assertEqual(self.im.target_kind(POOL + 4), DATA)
        self.assertEqual(self.im.target_kind(POOL + 8), TEXT)

    def test_unrelocated_word(self):
        self.assertIsNone(self.im.target_kind(POOL + 12))

    def test_code_bin_has_no_relocations(self):
        im = config.Image.__new__(config.Image)
        im.name = "code.bin"
        self.assertIsNone(im.target_kind(0x100000))

    def test_address_lookup_is_ambiguous(self):
        # PINNED: by address alone the .bss global reads as code; this is why match.py,
        # objexport.py and tiny.py ask the relocation instead
        self.assertEqual(self.im.segment_kind(0x1A0), TEXT)
        self.assertTrue(self.im.in_code(0x1A0))

    def test_bss_at_offset_zero(self):
        c = module(SEGMENTS, [(TEXT, POOL - 0x180, BSS, 0)])
        self.assertEqual(c.internal(), {POOL: 0})
        self.assertEqual(image(c).target_kind(POOL), BSS)

    def test_module_without_bss(self):
        c = module(SEGMENTS[:3], [(TEXT, POOL - 0x180, DATA, 0)])
        self.assertEqual(image(c).target_kind(POOL), DATA)


if __name__ == "__main__":
    unittest.main()
