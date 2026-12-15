"""Synthetic tests for headers.py missing-base fallback and bases-first ordering."""
import unittest

import headers


class OrderBasesFirstTests(unittest.TestCase):
    def test_base_after_derived_alphabetically_comes_first(self):
        # Derived "app::Alpha" inherits from secondary base "app::Zeta"
        top = {"app::Alpha", "app::Zeta"}
        parents = {"app::Alpha": [("app::Zeta", 4)], "app::Zeta": []}
        got = headers.order_bases_first(top, parents)
        self.assertEqual(got, ["app::Zeta", "app::Alpha"])

    def test_multi_level_chain_and_secondary_bases(self):
        top = {"A", "B", "C", "D"}
        parents = {
            "A": [("C", 0), ("D", 8)],
            "C": [("B", 0)],
            "D": [("B", 0)],
            "B": [],
        }
        got = headers.order_bases_first(top, parents)
        self.assertLess(got.index("B"), got.index("C"))
        self.assertLess(got.index("B"), got.index("D"))
        self.assertLess(got.index("C"), got.index("A"))
        self.assertLess(got.index("D"), got.index("A"))

    def test_nested_base_maps_to_outer_header(self):
        top = {"Alpha", "Zeta"}
        parents = {"Alpha": [("Zeta::Inner", 4)]}
        header_of = {"Alpha": "Alpha", "Zeta": "Zeta", "Zeta::Inner": "Zeta"}
        got = headers.order_bases_first(top, parents, header_of)
        self.assertEqual(got, ["Zeta", "Alpha"])

    def test_missing_base_outside_top_level_is_ignored(self):
        top = {"Alpha", "Beta"}
        parents = {"Alpha": [("Template<int>", 0)], "Beta": []}
        got = headers.order_bases_first(top, parents)
        self.assertEqual(got, ["Alpha", "Beta"])

    def test_cycle_terminates_deterministically(self):
        top = {"A", "B"}
        parents = {"A": [("B", 0)], "B": [("A", 0)]}
        got1 = headers.order_bases_first(top, parents)
        got2 = headers.order_bases_first(top, parents)
        self.assertEqual(set(got1), {"A", "B"})
        self.assertEqual(got1, got2)


if __name__ == "__main__":
    unittest.main()
