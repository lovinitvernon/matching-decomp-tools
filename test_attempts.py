"""Checks for attempts.py: what the judge said of each candidate, kept per function.

  python -I -m unittest discover -s tools -p test_attempts.py

a temporary store only: nothing of the game, no compiler.
"""
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import attempts


class AttemptsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.src = self.base / "Thing.cpp"
        self.src.write_text("//! 0x00100000 f\nvoid f() {}\n", encoding="utf-8")
        attempts._db = None
        self.patches = [mock.patch.object(attempts, "folder", lambda: self.base / "knowledge"),
                        mock.patch.dict(os.environ, {"MATCH_NO_ATTEMPTS": "", "MATCH_TOOL": "test",
                                                     "MATCH_STRATEGY": "s1"})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        if attempts._db is not None:
            attempts._db.close()
        attempts._db = None
        self.tmp.cleanup()

    def test_key_spellings_are_one_function(self):
        self.assertEqual(attempts.key("0x00100000"), "code.bin:00100000")
        self.assertEqual(attempts.key("code.bin:0x100000"), "code.bin:00100000")
        self.assertEqual(attempts.key("DllField:0x0004CCA4"), "DllField:0004CCA4")

    def test_record_history_best(self):
        attempts.record(self.src, [("0x00100000", "f")], [("differ", 3, 0, 16)], "cc", "-O3")
        self.src.write_text("//! 0x00100000 f\nvoid f() { }\n", encoding="utf-8")
        attempts.record(self.src, [("code.bin:0x00100000", "f")], [("differ", 1, 0, 16)], "cc", "-O3")
        rows = attempts.history("0x100000")
        self.assertEqual(len(rows), 2)
        self.assertEqual({r["tool"] for r in rows}, {"test"})
        self.assertEqual({r["strategy"] for r in rows}, {"s1"})
        b = attempts.best("0x00100000")
        self.assertEqual(b["diffs"], 1)
        self.assertIn("void f() { }", attempts.source_of(b))

    def test_a_match_is_best(self):
        attempts.record(self.src, [("0x00100000", "f")], [("differ", 1, 0, 16)], "cc", "-O3")
        self.src.write_text("void f() {}  // matched\n", encoding="utf-8")
        attempts.record(self.src, [("0x00100000", "f")], [("match", 0, 0, 16)], "cc", "-O3")
        self.assertEqual(attempts.best("0x00100000")["status"], "match")
        self.assertEqual(attempts.open_functions(), [])

    def test_tried_knows_the_same_text(self):
        text = self.src.read_text(encoding="utf-8")
        attempts.record(self.src, [("0x00100000", "f")], [("differ", 2, 0, 16)], "cc", "-O3")
        self.assertEqual(attempts.tried(text, "code.bin:0x00100000", "cc", "-O3"), ("differ", 2, 0, 16))
        self.assertIsNone(attempts.tried(text + " ", "0x00100000", "cc", "-O3"))
        self.assertIsNone(attempts.tried(text, "0x00100000", "cc", "-O2"))

    def test_open_functions_closest_first(self):
        attempts.record(self.src, [("0x00100000", "f"), ("0x00100010", "g")],
                        [("differ", 5, 0, 16), ("differ", 1, 0, 16)], "cc", "-O3")
        self.assertEqual([r[0] for r in attempts.open_functions()], ["code.bin:00100010", "code.bin:00100000"])

    def test_a_size_gap_counts_its_words(self):
        self.assertEqual(attempts.distance(2, 4, 80), 2 + 18)       # one word against twenty
        self.assertEqual(attempts.distance(2, 8, 12), 2)            # one word short: as match.py
        self.assertEqual(attempts.distance(3, 12, 12), 3)
        self.assertEqual(attempts.distance(1, None, 12), 1)         # unknown sizes: as given
        self.assertIsNone(attempts.distance(None, 4, 8))

    def test_claims_are_leases(self):
        self.assertIsNone(attempts.claim("0x00100000", "a", hours=1))
        self.assertEqual(attempts.claim("code.bin:0x00100000", "b"), "a")     # one function, two spellings
        self.assertIsNone(attempts.claim("0x00100000", "a", hours=2))         # renews its own
        self.assertIn("code.bin:00100000", attempts.claims())
        self.assertFalse(attempts.release("0x00100000", "b"))
        self.assertTrue(attempts.release("0x00100000", "a"))
        self.assertEqual(attempts.claims(), {})

    def test_an_expired_claim_is_taken_over(self):
        attempts.claim("0x00100000", "a", hours=-1)
        self.assertEqual(attempts.claims(), {})
        self.assertIsNone(attempts.claim("0x00100000", "b"))

    def test_turned_off(self):
        with mock.patch.dict(os.environ, {"MATCH_NO_ATTEMPTS": "1"}):
            attempts.record(self.src, [("0x00100000", "f")], [("differ", 1, 0, 16)], "cc", "-O3")
        self.assertEqual(attempts.history("0x00100000"), [])

    def test_permute_resumes_from_the_closest(self):
        import sys
        sys.path.insert(0, str(Path(attempts.__file__).resolve().parent / "local"))
        import permute
        far = "//! 0x00100000 f\nvoid f() { int a = 1; }\n"
        near = "//! 0x00100000 f\nvoid f() { }\n"
        for text, diffs in ((far, 4), (near, 1)):
            self.src.write_text(text, encoding="utf-8")
            attempts.record(self.src, [("0x00100000", "f")], [("differ", diffs, 0, 16)], "cc", "-O3")
        self.assertEqual(permute.resume_text(far, "0x00100000"), near)
        self.assertEqual(permute.resume_text(near, "0x00100000"), near)
        self.assertEqual(permute.resume_text("x", "0x00100010"), "x")     # nothing tried there

    def test_sanitized_packets_reject_game_code(self):
        import sys
        sys.path.insert(0, str(Path(attempts.__file__).resolve().parent / "local"))
        import packets
        clean = "## 0x00100000  (16 bytes)\n\n- it calls: 00100010 g\n\n```cpp\nvoid f() {}\n```\n"
        self.assertEqual(packets.sanitized_problems(clean), [])
        shown = clean + "```\n00100000  E59F100C  ldr r1, [pc, #0xc]\n```\n"
        self.assertTrue(packets.sanitized_problems(shown))
        self.assertTrue(packets.sanitized_problems(clean + "```c\nint f(void) { return 0; }\n```\n"))

    def test_never_raises(self):
        attempts.record(self.base / "missing.cpp", [("0x00100000", "f")], [("error", 0, 0, 0)], "cc", "-O3")
        self.assertEqual(attempts.history("0x00100000"), [])


class FolderTests(unittest.TestCase):
    """where the attempts are kept: one store for the main checkout and all its worktrees."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.main, self.tree = Path(tmp.name).resolve() / "main", Path(tmp.name).resolve() / "tree"
        gitdir = self.main / ".git" / "worktrees" / "tree"
        for folder in (gitdir, self.tree):
            folder.mkdir(parents=True)
        for root in (self.main, self.tree):
            (root / "project.toml").write_text("", encoding="utf-8")
        (gitdir / "commondir").write_text("../..\n", encoding="utf-8")
        (self.tree / ".git").write_text(f"gitdir: {gitdir.as_posix()}\n", encoding="utf-8")
        attempts._told.clear()

    def folder(self, root, paths=None):
        with mock.patch.object(attempts.config, "ROOT", root), mock.patch.object(attempts.config, "PATHS", paths or {}):
            return attempts.folder()

    def test_the_main_checkout_keeps_its_own(self):
        self.assertEqual(self.folder(self.main), self.main / "knowledge")

    def test_a_worktree_uses_the_main_checkouts(self):
        self.assertEqual(self.folder(self.tree), self.main / "knowledge")

    def test_the_setting_wins(self):
        for root in (self.main, self.tree):
            self.assertEqual(self.folder(root, {"knowledge": Path("elsewhere")}), Path("elsewhere"))

    def test_a_worktree_with_a_store_of_its_own_is_told_once(self):
        (self.tree / "knowledge").mkdir()
        (self.tree / "knowledge" / "attempts.sqlite").write_bytes(b"")
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(self.folder(self.tree), self.main / "knowledge")
            self.folder(self.tree)
        self.assertEqual(err.getvalue().count("WARNING"), 1)

    def test_a_submodule_a_clone_and_a_foreign_repository_keep_their_own(self):
        (self.main / "project.toml").unlink()                       # the main checkout is no project
        self.assertEqual(self.folder(self.tree), self.tree / "knowledge")
        (self.main / ".git" / "worktrees" / "tree" / "commondir").unlink()      # as in a submodule
        self.assertEqual(self.folder(self.tree), self.tree / "knowledge")
        (self.tree / ".git").unlink()
        self.assertEqual(self.folder(self.tree), self.tree / "knowledge")


if __name__ == "__main__":
    unittest.main()
