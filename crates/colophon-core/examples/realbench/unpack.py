"""Extract the verified backup copy without links, special files or archived permissions."""

from pathlib import Path, PurePosixPath
import shutil
import sys
import tarfile


class InvalidBackup(Exception):
    pass


def unpack(archive, output):
    output.mkdir(mode=0o700)
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or not name.parts:
                raise InvalidBackup("invalid backup path")
            # macOS tar can carry AppleDouble metadata beside a regular file.
            if member.isreg() and name.name.startswith("._"):
                continue
            if name.parts[0] != "data" and str(name) not in {"config", "config/config.json"}:
                raise InvalidBackup("unexpected backup path")
            path = output.joinpath(*name.parts)
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True, mode=0o700)
            elif member.isreg():
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with tar.extractfile(member) as read, path.open("xb") as write:
                    shutil.copyfileobj(read, write)
            else:
                raise InvalidBackup("unexpected backup file type")


if __name__ == "__main__":
    archive, output = map(Path, sys.argv[1:])
    try:
        unpack(archive, output)
    except InvalidBackup as error:
        sys.exit(str(error))
    except (OSError, tarfile.TarError):
        sys.exit("backup extraction I/O failure")
