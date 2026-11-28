import itertools
import unittest
from dataclasses import replace

from sandbox.tcb_post_stop import Pre, Post, Verdict as V, classify


PRE = Pre("frontier-run@u1.service", "inv-A", "/sys/fs/cgroup/x", 111, 0, True, True)
DIRECT = Post("done", True, "inactive", "inv-A", 0, "empty", True, 0, "same_ino", 111)
GC = Post("done", False, None, None, None, "detached", None, None, "absent", 111)


class Classify(unittest.TestCase):
    def test_table(self):
        rows = [
            (PRE, DIRECT, V.VERIFIED_DIRECT),
            (PRE, GC, V.VERIFIED_GC),
            (PRE, replace(GC, fd_state="empty", procs_empty=True, pids_current=0, path_state="same_ino"), V.INCOMPLETE),
            (replace(PRE, name_single_use=False), GC, V.INCOMPLETE),
            (replace(PRE, wal_sealed=False), GC, V.INCOMPLETE),
            (PRE, replace(GC, job_result=None), V.INCOMPLETE),
            (PRE, replace(DIRECT, fd_state="populated"), V.STILL_POPULATED),
            (PRE, replace(GC, path_state="other_ino"), V.IDENTITY_REUSED),
            (PRE, replace(DIRECT, invocation_id="inv-B"), V.IDENTITY_REUSED),
            (PRE, replace(DIRECT, active_state="active"), V.IDENTITY_REUSED),
            (PRE, replace(DIRECT, n_restarts=1), V.IDENTITY_REUSED),
            (PRE, replace(DIRECT, procs_empty=False), V.INCOMPLETE),
            (PRE, replace(DIRECT, pids_current=2), V.INCOMPLETE),
            (PRE, replace(DIRECT, unit_loaded=None), V.INCOMPLETE),
            (PRE, replace(DIRECT, invocation_id=None), V.INCOMPLETE),
            (PRE, replace(GC, invocation_id="inv-A"), V.INCOMPLETE),
        ]
        for index, (before, after, expected) in enumerate(rows):
            self.assertEqual(classify(before, after), expected, f"row {index}")

    def test_exhaustive_no_false_pass(self):
        domain = dict(
            job_result=["done", None, "failed"],
            unit_loaded=[True, False, None],
            active_state=["inactive", "active", None],
            invocation_id=["inv-A", "inv-B", None],
            n_restarts=[0, 1],
            fd_state=["dead", "detached", "empty", "populated", None],
            procs_empty=[True, False, None],
            pids_current=[0, 3, None],
            path_state=["absent", "same_ino", "other_ino", None],
            fd_ino=[111, 222, None],
        )
        accepted = 0
        for values in itertools.product(*domain.values()):
            post = Post(**dict(zip(domain, values)))
            if classify(PRE, post) in (V.VERIFIED_DIRECT, V.VERIFIED_GC):
                accepted += 1
                self.assertEqual(post.job_result, "done")
                self.assertIn(post.fd_state, ("detached", "empty"))
                self.assertNotEqual(post.path_state, "other_ino")
                if post.fd_state == "empty":
                    self.assertTrue(post.procs_empty is True and post.pids_current == 0)
                if post.unit_loaded:
                    self.assertEqual((post.invocation_id, post.n_restarts, post.fd_ino), ("inv-A", 0, 111))
                else:
                    self.assertTrue(post.invocation_id is None and post.fd_state == "detached"
                                    and post.path_state == "absent" and post.fd_ino == 111)
        self.assertGreater(accepted, 0)

    def test_direct_requires_live_same_inode(self):
        self.assertEqual(classify(PRE, DIRECT), V.VERIFIED_DIRECT)
        self.assertEqual(classify(PRE, replace(DIRECT, fd_state="dead", path_state="absent")), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(DIRECT, path_state="absent")), V.VERIFIED_DIRECT)
        detached = replace(DIRECT, fd_state="detached", path_state="absent", procs_empty=None, pids_current=None)
        self.assertEqual(classify(PRE, detached), V.VERIFIED_DIRECT)
        self.assertEqual(classify(PRE, replace(detached, path_state="same_ino")), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(DIRECT, fd_state="dead")), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(DIRECT, fd_ino=222)), V.INCOMPLETE)

    def test_gc_requires_detached_fd_and_absent_path(self):
        self.assertEqual(classify(PRE, GC), V.VERIFIED_GC)
        self.assertEqual(classify(PRE, replace(GC, path_state="same_ino")), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(GC, fd_state="empty")), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(GC, fd_state="dead")), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(GC, fd_ino=222)), V.INCOMPLETE)

    def test_pre_inode_must_be_positive(self):
        self.assertEqual(classify(replace(PRE, cgroup_ino=0), GC), V.INCOMPLETE)
        self.assertEqual(classify(replace(PRE, cgroup_ino=-1), GC), V.INCOMPLETE)

    def test_boolean_numeric_observations_are_rejected(self):
        self.assertEqual(classify(PRE, replace(DIRECT, pids_current=False)), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(DIRECT, n_restarts=False)), V.INCOMPLETE)
        self.assertEqual(classify(PRE, replace(DIRECT, fd_ino=True)), V.INCOMPLETE)


if __name__ == "__main__":
    unittest.main()
