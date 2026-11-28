import os
import tempfile
import unittest

from sandbox.safe_probe_dir import SafeProbeDir, PreexistingPathAbort


class Probe(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.path = os.path.join(self.root, "tcb-shared")

    def test_normal_cleanup(self):
        with SafeProbeDir(self.path) as probe:
            probe.add_file("a")
        self.assertTrue(probe.cleanup_complete)
        self.assertFalse(os.path.exists(self.path))

    def test_preexisting_dir_never_touched(self):
        os.mkdir(self.path)
        with open(os.path.join(self.path, "keep"), "w"):
            pass
        probe = SafeProbeDir(self.path)
        with self.assertRaises(PreexistingPathAbort):
            with probe:
                pass
        self.assertTrue(os.path.exists(os.path.join(self.path, "keep")))
        self.assertIsNone(probe.cleanup_complete)

    def test_foreign_file_survives_and_cleanup_incomplete(self):
        with SafeProbeDir(self.path) as probe:
            with open(os.path.join(self.path, "foreign"), "w"):
                pass
        self.assertFalse(probe.cleanup_complete)
        self.assertTrue(os.path.exists(os.path.join(self.path, "foreign")))

    def test_swapped_path_not_removed(self):
        with SafeProbeDir(self.path) as probe:
            os.rename(self.path, self.path + ".moved")
            os.mkdir(self.path)
            with open(os.path.join(self.path, "other"), "w"):
                pass
        self.assertFalse(probe.cleanup_complete)
        self.assertIn("path_identity_changed", probe.errors)
        self.assertTrue(os.path.exists(os.path.join(self.path, "other")))

    def test_exception_propagates_and_cleans(self):
        with self.assertRaises(ValueError):
            with SafeProbeDir(self.path) as probe:
                raise ValueError("x")
        self.assertTrue(probe.cleanup_complete)

    def test_rejects_parent_traversal_and_absolute_paths(self):
        with SafeProbeDir(self.path) as probe:
            for name in ("../escape", "/tmp/escape", "a/b", ".."):
                with self.assertRaises(ValueError):
                    probe.add_file(name, b"x")
        self.assertTrue(probe.cleanup_complete)
        self.assertFalse(os.path.exists(os.path.join(self.root, "escape")))

    def test_replacement_file_is_not_unlinked(self):
        with SafeProbeDir(self.path) as probe:
            probe.add_file("owned", b"owned")
            os.unlink(os.path.join(self.path, "owned"))
            with open(os.path.join(self.path, "owned"), "wb") as stream:
                stream.write(b"foreign")
        self.assertFalse(probe.cleanup_complete)
        with open(os.path.join(self.path, "owned"), "rb") as stream:
            self.assertEqual(stream.read(), b"foreign")

    def test_swapped_directory_is_not_removed(self):
        with SafeProbeDir(self.path) as probe:
            os.rename(self.path, self.path + ".moved")
            os.mkdir(self.path)
            with open(os.path.join(self.path, "foreign"), "w") as stream:
                stream.write("keep")
        self.assertFalse(probe.cleanup_complete)
        self.assertTrue(os.path.exists(os.path.join(self.path, "foreign")))

    def test_symlink_leaf_is_not_followed(self):
        os.symlink(self.root, self.path)
        with self.assertRaises(PreexistingPathAbort):
            with SafeProbeDir(self.path):
                pass
        self.assertTrue(os.path.islink(self.path))


if __name__ == "__main__":
    unittest.main()
