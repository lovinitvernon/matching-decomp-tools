"""Regression checks for classify.py telling a template class's library.

  python -I -m unittest discover -s tools -p test_classify_template.py

rtti.py keeps a template class's name mangled (N2nn3fnd12HeapTemplateIiEE). classify.py read
the library of a class from its name's first namespace, and a mangled name has none: every
such class was "game". synthetic names; the libraries are patched in. FIX tests fail before
the change; PINNED tests pass with and without it.
"""
import unittest
from unittest.mock import patch

import classify


def library(cls):
    return classify.class_library(cls)


class TemplateLibrary(unittest.TestCase):
    def setUp(self):
        self.patch = patch.dict(classify.LIBRARY, {"nn": "sdk", "nw": "nw", "std": "armlib"}, clear=True)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_FIX_mangled_template_class(self):
        self.assertEqual(library("N2nn3fnd12HeapTemplateIiEE"), "sdk")
        self.assertEqual(library("N2nw3gfx5QueueINS0_7ElementEEE"), "nw")
        self.assertEqual(library("NSt6locale5facetE"), "armlib")
        self.assertEqual(library("N4game3BoxIN2nn3fnd4HeapEEE"), "game")    # the class's own, not an argument's

    def test_PINNED_plain_class(self):
        self.assertEqual(library("nn::fnd::Heap"), "sdk")
        self.assertEqual(library("app::Window"), "game")
        self.assertEqual(library(""), "")


if __name__ == "__main__":
    unittest.main()
