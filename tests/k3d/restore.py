"""Publish a checked, offline copy of a stopped Kfik fixture on a fresh PVC."""
import argparse
import hashlib
from pathlib import Path
import shutil
import stat
import tempfile


def checksum(root):
    digest = hashlib.sha256()
    if not root.is_dir() or root.is_symlink():
        raise ValueError("missing state directory")
    digest.update(stat.S_IMODE(root.stat().st_mode).to_bytes(2, "big"))
    files = 0
    for entry in sorted(root.rglob("*")):
        mode = entry.lstat().st_mode
        digest.update(stat.S_IMODE(mode).to_bytes(2, "big"))
        name = entry.relative_to(root).as_posix().encode()
        digest.update(len(name).to_bytes(8, "big") + name)
        if stat.S_ISDIR(mode):
            digest.update(b"D")
        elif stat.S_ISREG(mode):
            with entry.open("rb") as f:
                content = hashlib.sha256()
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    content.update(block)
                digest.update(b"F" + content.digest())
            files += 1
        else:
            raise ValueError("unsupported entry in state tree")
    if not files:
        raise ValueError("empty state tree")
    return digest.hexdigest()


def restore(source, target, expected):
    if target.exists() or target.is_symlink():
        raise FileExistsError("restore requires a fresh destination")
    if checksum(source) != expected:
        raise ValueError("source checksum mismatch")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        staged = Path(tmp) / "staged"
        shutil.copytree(source, staged, symlinks=True)
        if checksum(staged) != expected:
            raise ValueError("staged copy checksum mismatch")
        staged.rename(target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("--restore", nargs=2, metavar=("TARGET", "SHA256"))
    args = parser.parse_args()
    if args.restore:
        dest, expected = args.restore
        restore(args.source, Path(dest), expected)
        print(checksum(Path(dest)))
    else:
        print(checksum(args.source))
