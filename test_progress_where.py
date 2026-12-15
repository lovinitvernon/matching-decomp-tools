"""Regression checks for tools/progress.py counting a function once, however its <where> is spelled.

  python -I -m unittest discover -s tools -p test_progress_where.py

two sources can name the same function as 0x00100000 and as code.bin:0x00100000 (both are
<where>s match.py reads). the totals counted each spelling once, so such a function was counted
twice. synthetic wheres only. FIX tests fail before the change; PINNED tests pass with and
without it.
"""
import unittest

import progress


class WhereKey(unittest.TestCase):
    def test_FIX_code_bin_spelled_two_ways_is_one(self):
        self.assertEqual(progress.where_key("0x00100000"), progress.where_key("code.bin:0x00100000"))
        self.assertEqual(progress.where_key("0x0010AE4C"), progress.where_key("code.bin:0x0010ae4c"))

    def test_PINNED_modules_and_addresses_differ(self):
        self.assertNotEqual(progress.where_key("DllA:0x00000100"), progress.where_key("DllB:0x00000100"))
        self.assertNotEqual(progress.where_key("0x00100000"), progress.where_key("0x00100004"))
        self.assertEqual(progress.where_key("DllA:0x100"), ("DllA", 0x100))


if __name__ == "__main__":
    unittest.main()
