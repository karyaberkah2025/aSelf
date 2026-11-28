import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from sandbox.unit_lease_journal import (
    JournalIntegrityError, JournalSecurityError, LeaseReuseError, UnitLeaseJournal,
)

PAYLOAD = {
    "invocation_id": "0123456789abcdef0123456789abcdef",
    "cgroup_path": "/system.slice/frontier.service",
    "cgroup_ino": 12345,
    "n_restarts": 0,
}


class LeaseJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)
        self.db = self.root / "leases.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_reserve_seal_verify_and_reopen(self):
        with UnitLeaseJournal(str(self.db)) as journal:
            receipt = journal.reserve_and_seal("frontier-a.service", PAYLOAD)
            self.assertEqual(journal.verify_pre_stop(receipt.unit_name, receipt.lease_id), PAYLOAD)
            self.assertEqual(journal.verify_chain(), receipt.journal_head)
        with UnitLeaseJournal(str(self.db)) as reopened:
            self.assertEqual(reopened.verify_pre_stop(receipt.unit_name, receipt.lease_id), PAYLOAD)
            self.assertEqual(reopened.verify_chain(), receipt.journal_head)

    def test_single_use_rejected_after_restart(self):
        with UnitLeaseJournal(str(self.db)) as journal:
            receipt = journal.reserve_and_seal("frontier-once.service", PAYLOAD)
        with UnitLeaseJournal(str(self.db)) as reopened:
            with self.assertRaises(LeaseReuseError):
                reopened.reserve_and_seal("frontier-once.service", PAYLOAD)
            self.assertEqual(reopened.verify_pre_stop(receipt.unit_name, receipt.lease_id), PAYLOAD)

    def test_wal_and_permissions_are_enforced(self):
        with UnitLeaseJournal(str(self.db)) as journal:
            self.assertEqual(journal.conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            self.assertEqual(journal.conn.execute("PRAGMA synchronous").fetchone()[0], 2)
        self.assertEqual(os.stat(self.root).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(self.db).st_mode & 0o777, 0o600)

    def test_hash_chain_tampering_detected(self):
        with UnitLeaseJournal(str(self.db)) as journal:
            journal.reserve_and_seal("frontier-chain.service", PAYLOAD)
            journal.conn.execute("UPDATE journal SET payload_json='{}' WHERE seq=1")
            with self.assertRaises(JournalIntegrityError):
                journal.verify_chain()

    def test_pre_stop_payload_tampering_detected(self):
        with UnitLeaseJournal(str(self.db)) as journal:
            receipt = journal.reserve_and_seal("frontier-payload.service", PAYLOAD)
            journal.conn.execute(
                "UPDATE pre_stop_records SET payload_json='{}' WHERE lease_id=?",
                (receipt.lease_id,),
            )
            with self.assertRaises(JournalIntegrityError):
                journal.verify_pre_stop(receipt.unit_name, receipt.lease_id)

    def test_symlink_database_rejected(self):
        target = self.root / "target"
        target.write_text("not a database")
        os.symlink(target, self.db)
        with self.assertRaises(JournalSecurityError):
            UnitLeaseJournal(str(self.db))

    def test_insecure_parent_rejected(self):
        os.chmod(self.root, 0o755)
        with self.assertRaises(JournalSecurityError):
            UnitLeaseJournal(str(self.db))

    def test_concurrent_reservation_exactly_one_wins(self):
        with UnitLeaseJournal(str(self.db)):
            pass
        barrier = threading.Barrier(2)
        outcomes = []
        lock = threading.Lock()

        def reserve():
            with UnitLeaseJournal(str(self.db)) as journal:
                barrier.wait()
                try:
                    journal.reserve_and_seal("frontier-race.service", PAYLOAD)
                    result = "reserved"
                except LeaseReuseError:
                    result = "rejected"
                with lock:
                    outcomes.append(result)

        a = threading.Thread(target=reserve)
        b = threading.Thread(target=reserve)
        a.start(); b.start(); a.join(); b.join()
        self.assertCountEqual(outcomes, ["reserved", "rejected"])

    def test_required_identity_fields(self):
        with UnitLeaseJournal(str(self.db)) as journal:
            with self.assertRaises(ValueError):
                journal.reserve_and_seal("frontier-bad.service", {"invocation_id": "x"})
            with self.assertRaises(ValueError):
                journal.reserve_and_seal("frontier-bad.service", {**PAYLOAD, "cgroup_ino": True})


if __name__ == "__main__":
    unittest.main()
