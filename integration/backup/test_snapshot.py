"""Check the SQLite backup primitive with committed and unwritten WAL state."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from snapshot import sqlite_snapshot


class SQLiteSnapshotTest(unittest.TestCase):
    def test_backup_copies_committed_wal_and_ignores_uncommitted_rows(self):
        with tempfile.TemporaryDirectory(prefix="infracairn-backup-wal-") as directory:
            source = Path(directory) / "catalog.db"
            target = Path(directory) / "backup.db"
            with closing(sqlite3.connect(source)) as live:
                self.assertEqual(live.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
                live.execute("PRAGMA wal_autocheckpoint=0")
                for name in ("namespaces", "releases", "audit"):
                    live.execute(f"CREATE TABLE {name} (value TEXT)")
                live.execute("INSERT INTO audit VALUES ('already committed')")
                live.commit()
                self.assertGreater(source.with_name("catalog.db-wal").stat().st_size, 0)
                live.execute("INSERT INTO audit VALUES ('still uncommitted')")
                sqlite_snapshot(source, target)
                with closing(sqlite3.connect(target)) as backup:
                    self.assertEqual(backup.execute("SELECT value FROM audit").fetchall(), [("already committed",)])
                    self.assertEqual(backup.execute("PRAGMA journal_mode").fetchone(), ("delete",))
                self.assertFalse(target.with_name("backup.db-wal").exists())
                self.assertFalse(target.with_name("backup.db-shm").exists())


if __name__ == "__main__":
    unittest.main()
