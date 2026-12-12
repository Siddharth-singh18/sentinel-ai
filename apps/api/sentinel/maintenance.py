"""Take or restore a consistent SQLite backup while respecting WAL state."""

import argparse
import os
import sqlite3
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["backup", "restore"])
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    active = Path(os.getenv("SENTINEL_DB", "data/sentinel.db")).resolve()
    archive = args.file.resolve()
    source, target = (active, archive) if args.operation == "backup" else (archive, active)
    if source == target or not source.is_file():
        parser.error("Source must exist and differ from the destination")
    if target.exists():
        parser.error("Destination already exists. Choose a new backup or restore path.")
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(source.as_uri()+"?mode=ro", uri=True) as src:
        if src.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            parser.error("Source file failed SQLite integrity checking")
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with sqlite3.connect(target) as dst:
                src.backup(dst)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
    print(f"{args.operation} complete: {target}")


if __name__ == "__main__":
    main()
