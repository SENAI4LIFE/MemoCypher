"""Package a directory tree into a single ``.zip``, to encrypt it as one container.

Used only by the "encrypt a folder as one archive" workflow. The zip is written
front to back into the container that is being sealed, so no unencrypted copy of
the folder reaches the disk.

An archive never lacks part of the folder silently. A file or subfolder that
cannot be read fails the whole archive; an entry that a zip cannot hold, such as
a link to a folder, is reported to the caller. A whole drive always has folders
reserved for the system, so there an unreadable entry is reported as well.
"""

from __future__ import annotations

import os
import time
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

from . import fsops
from .errors import CancelledError

CancelFn = Callable[[], bool]
ProgressFn = Callable[[int], None]

_CHUNK_SIZE = 1024 * 1024
_FIRST_DATE = (1980, 1, 1, 0, 0, 0)
_LAST_DATE = (2107, 12, 31, 23, 59, 59)


def list_folder(folder: Path) -> fsops.Tree:
    """List what goes into an archive of ``folder`` and what has to stay out.

    Raises :class:`OSError` when something cannot be read, unless ``folder`` is
    a whole drive.
    """

    folder = fsops.validate_source_dir(folder)
    tree = fsops.list_tree(folder)
    if tree.unreadable and not os.path.ismount(folder):
        raise tree.unreadable[0]
    return tree


def write_zip(
    folder: Path,
    tree: fsops.Tree,
    out: BinaryIO,
    *,
    cancel: CancelFn | None = None,
    progress: ProgressFn | None = None,
) -> None:
    """Write a deflate zip of ``tree``, the listing of ``folder``, to ``out``.

    ``out`` need not be seekable. Archive names are relative to ``folder`` so
    the folder name is not baked in. Empty directories are kept. A date outside
    the range of the format, 1980 to 2107, becomes the nearest one inside it.
    ``progress`` receives the number of bytes read from the files so far.
    """

    done = 0
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in tree.empty_dirs:
            zf.writestr(f"{path.relative_to(folder).as_posix()}/", b"")
        for path in tree.files:
            entry = _describe(path, path.relative_to(folder).as_posix())
            with open(path, "rb") as source, zf.open(entry, "w") as target:
                for chunk in _chunks(source, cancel):
                    target.write(chunk)
                    done += len(chunk)
                    if progress is not None:
                        progress(done)


def _describe(path: Path, name: str) -> zipfile.ZipInfo:
    """Do what ``ZipInfo.from_file`` does, for a file with any date.

    ``from_file`` asks the system for the local date and only then moves it into
    the range of the format. Windows fails for a time before 1970 or after 3000,
    so the time itself is limited first, to the years 1970 to 2242.
    """

    status = path.stat()
    date = time.localtime(min(max(status.st_mtime, 0), 1 << 33))[:6]
    info = zipfile.ZipInfo(name, min(max(date, _FIRST_DATE), _LAST_DATE))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (status.st_mode & 0xFFFF) << 16
    info.file_size = status.st_size
    return info


def _chunks(source: BinaryIO, cancel: CancelFn | None) -> Iterator[bytes]:
    """Read a file piece by piece, and stop as soon as ``cancel`` says so."""

    while True:
        if cancel is not None and cancel():
            raise CancelledError("Operation cancelled.")
        chunk = source.read(_CHUNK_SIZE)
        if not chunk:
            return
        yield chunk
