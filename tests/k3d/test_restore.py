import io
import tarfile
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from backup import unpack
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

    def test_unpack_original_permissions(self):
        state = self.source / "database"
        state.mkdir()
        state.chmod(0o2750)
        key = state / "identity"
        key.write_text("fixture")
        key.chmod(0o600)
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w|gz") as archive:
            archive.add(self.source, arcname="state")
        data.seek(0)
        self.dest.mkdir()
        unpack(data, self.dest)
        self.assertEqual(checksum(self.source), checksum(self.dest / "state"))

    def test_unpack_rejects_non_fixture_entries(self):
        for name, kind in (("../extra", tarfile.REGTYPE), ("state/../extra", tarfile.REGTYPE),
                           ("/state/extra", tarfile.REGTYPE), ("state/link", tarfile.SYMTYPE)):
            with self.subTest(name=name):
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode="w|gz") as archive:
                    info = tarfile.TarInfo(name)
                    info.type = kind
                    archive.addfile(info)
                data.seek(0)
                with self.assertRaisesRegex(ValueError, "unexpected backup"):
                    unpack(data, self.dest)
                self.assertFalse(self.dest.exists())

    def test_reject_links(self):
        (self.source / "link").symlink_to("journal")
        with self.assertRaisesRegex(ValueError, "unsupported entry"):
            restore(self.source, self.dest, self.expected)
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
