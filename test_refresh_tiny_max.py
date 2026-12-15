"""Synthetic tests for [tiny] max configuration in config.py, tiny.py, and refresh.py."""
import importlib
import os
import tempfile
import unittest
from pathlib import Path

import config
import refresh


def _write_project(folder, extra=""):
    (Path(folder) / "project.toml").write_text(
        '[project]\nname = "synth"\nmain = "v1"\n'
        '[versions]\n"v1" = 1\n'
        '[compiler]\ndefault = "4.1/b1049"\nflags = ""\n'
        + extra,
        encoding="utf-8",
    )


class RefreshTinyMaxTests(unittest.TestCase):
    def setUp(self):
        self._orig = os.environ.get("MATCH_PROJECT")

    def tearDown(self):
        if self._orig is None:
            os.environ.pop("MATCH_PROJECT", None)
        else:
            os.environ["MATCH_PROJECT"] = self._orig
        importlib.reload(config)
        importlib.reload(refresh)

    def test_default_is_64_when_absent(self):
        with tempfile.TemporaryDirectory() as d:
            _write_project(d)
            os.environ["MATCH_PROJECT"] = d
            importlib.reload(config)
            importlib.reload(refresh)
            self.assertEqual(config.TINY_MAX, 64)
            self.assertIn(("tiny.py", "--max", "64"), refresh.DERIVE)

    def test_project_toml_overrides_tiny_max(self):
        with tempfile.TemporaryDirectory() as d:
            _write_project(d, "\n[tiny]\nmax = 128\n")
            os.environ["MATCH_PROJECT"] = d
            importlib.reload(config)
            importlib.reload(refresh)
            self.assertEqual(config.TINY_MAX, 128)
            self.assertIn(("tiny.py", "--max", "128"), refresh.DERIVE)


if __name__ == "__main__":
    unittest.main()
