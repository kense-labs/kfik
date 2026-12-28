import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from restore import checksum, restore


class RestoreTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.source, self.dest = root / "backup", root / "active"
        self.source.mkdir()
        (self.source / "journal").write_bytes(b"committed")
        self.expected = checksum(self.source)

    def test_preserve_existing(self):
        restore(self.source, self.dest, self.expected)
        self.assertEqual(checksum(self.dest), self.expected)
        with self.assertRaises(FileExistsError):
            restore(self.source, self.dest, self.expected)
        self.assertEqual(checksum(self.dest), self.expected)

    def test_reject_tampered_source(self):
        (self.source / "journal").write_bytes(b"truncated")
        with self.assertRaisesRegex(ValueError, "source checksum"):
            restore(self.source, self.dest, self.expected)
        self.assertFalse(self.dest.exists())

    def test_reject_incomplete_copy(self):
        def incomplete(source, dest, **kwargs):
            dest.mkdir()
            (dest / "journal").write_bytes(b"")
        with patch("restore.shutil.copytree", incomplete):
            with self.assertRaisesRegex(ValueError, "staged copy"):
                restore(self.source, self.dest, self.expected)
        self.assertEqual(list(self.source.parent.iterdir()), [self.source])

    def test_reject_permission_drift(self):
        item = self.source / "journal"
        item.chmod(0o600)
        expected = checksum(self.source)
        item.chmod(0o660)
        with self.assertRaisesRegex(ValueError, "source checksum"):
            restore(self.source, self.dest, expected)
        self.assertFalse(self.dest.exists())

    def test_reject_links(self):
        (self.source / "link").symlink_to("journal")
        with self.assertRaisesRegex(ValueError, "unsupported entry"):
            restore(self.source, self.dest, self.expected)
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
