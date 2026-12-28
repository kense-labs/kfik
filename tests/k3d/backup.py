"""Stream a stopped fixture to another node. Only ciphertext leaves the source Pod."""
import argparse
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile

from restore import checksum, restore


def export(source, expected, recipient):
    if checksum(source) != expected:
        raise ValueError("read-only remount checksum mismatch")
    with subprocess.Popen(["age", "-r", recipient], stdin=subprocess.PIPE) as encrypt:
        with encrypt.stdin, tarfile.open(fileobj=encrypt.stdin, mode="w|gz") as archive:
            archive.add(source, arcname="state")
        if encrypt.wait(timeout=60) != 0:
            raise ValueError("could not encrypt backup")


def unpack(stream, directory):
    """Accept one fixture tree with ordinary files and directories only."""
    directories = []
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for item in archive:
            name = PurePosixPath(item.name)
            if not name.parts or name.parts[0] != "state" or ".." in name.parts:
                raise ValueError("unexpected backup path")
            path = directory / name
            if item.isdir():
                path.mkdir(mode=0o700)
                directories.append((path, item.mode))
            elif item.isfile():
                with archive.extractfile(item) as src, path.open("xb") as dest:
                    shutil.copyfileobj(src, dest)
                path.chmod(item.mode)
            else:
                raise ValueError("unexpected backup entry")
    # tar stores the original setgid bits. Apply directory modes after writing children.
    for path, mode in reversed(directories):
        path.chmod(mode)


def recover(archive, expected, target):
    # The private identity arrives over standard input, never in argv or the backup.
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)
        identity = path / "identity"
        identity.write_bytes(sys.stdin.buffer.read())
        identity.chmod(0o600)
        with tempfile.TemporaryFile(dir=path) as decrypted:
            subprocess.run(["age", "-d", "-i", identity, archive], stdout=decrypted, check=True, timeout=60)
            decrypted.seek(0)
            unpack(decrypted, path)
        restore(path / "state", target, expected)
    print(checksum(target))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("export", "recover"))
    parser.add_argument("path", type=Path)
    parser.add_argument("expected")
    parser.add_argument("destination")
    args = parser.parse_args()
    if args.mode == "export":
        export(args.path, args.expected, args.destination)
    else:
        recover(args.path, args.expected, Path(args.destination))
