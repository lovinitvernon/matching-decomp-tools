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

    def test_a_named_line_is_known_and_found_by_its_name(self):
        known, named = honest.parse_flagsets(
            "# a comment\n"
            "4.1/b1 --thumb -O2\n"
            "plain = 4.1/b2 --arm  -O3   # two spaces are one\n")
        self.assertEqual(known, {("4.1/b1", "--thumb -O2"), ("4.1/b2", "--arm -O3")})
        self.assertEqual(named, {"plain": ("4.1/b2", "--arm -O3")})

    def test_a_flag_with_an_equals_sign_is_not_a_name(self):
        known, named = honest.parse_flagsets("4.1/b1 --cpu=MPCore --apcs=/interwork\n")
        self.assertEqual(known, {("4.1/b1", "--cpu=MPCore --apcs=/interwork")})
        self.assertEqual(named, {})

    def test_a_name_the_file_does_not_have_stops(self):
        honest._named = {}
        with self.assertRaises(SystemExit):
            honest.flagset("missing")

    def tearDown(self):
        honest._flagsets = honest._named = None


if __name__ == "__main__":
    unittest.main()
