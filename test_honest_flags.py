"""honest.flags_known: an include path is not a code-generation flag. synthetic, no game."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402
import honest  # noqa: E402


class FlagsKnownTests(unittest.TestCase):
    def setUp(self):
        honest._flagsets = {(config.DEFAULT_CC, " ".join(config.DEFAULT_FLAGS.split()))}

    def test_the_defaults_with_an_include_path_are_known(self):
        self.assertTrue(honest.flags_known(None, None))
        self.assertTrue(honest.flags_known(None, config.DEFAULT_FLAGS + " -I build/imports/x/_include"))
        self.assertTrue(honest.flags_known(None, config.DEFAULT_FLAGS + " -Ibuild/x"))

    def test_another_flag_is_still_a_trick(self):
        self.assertFalse(honest.flags_known(None, config.DEFAULT_FLAGS + " -O2"))
        self.assertFalse(honest.flags_known(None, config.DEFAULT_FLAGS.replace("-O3", "-O2") + " -I x"))
        self.assertFalse(honest.flags_known("other/b1", config.DEFAULT_FLAGS + " -I x"))

    def tearDown(self):
        honest._flagsets = None


if __name__ == "__main__":
    unittest.main()
