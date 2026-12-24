"""Package a directory tree into a single ``.zip`` so it can be encrypted as one
container.

Used only by the "encrypt a folder as one archive" workflow. The zip is written
atomically and, in that workflow, lives in a private temporary directory that is
deleted as soon as the container has been written. It is still an unencrypted
copy on disk for that short window, which the docs call out.

An archive never lacks part of the folder silently. A file or subfolder that
cannot be read fails the whole archive; an entry that a zip cannot hold, such as
a link to a folder, is reported to the caller. A whole drive always has folders
reserved for the system, so there an unreadable entry is reported as well.
"""

from __future__ import annotations

import os
import zipfile
from collections.abc import Callable
from pathlib import Path

from . import fsops
from .errors import CancelledError

CancelFn = Callable[[], bool]
LeftOutFn = Callable[[Path, str], None]
ProgressFn = Callable[[int], None]


def zip_directory(
    folder: Path,
    dest_zip: Path,
    *,
    cancel: CancelFn | None = None,
    progress: ProgressFn | None = None,
    on_left_out: LeftOutFn | None = None,
) -> int:
    """Write a deflate zip of ``folder``'s contents to ``dest_zip`` atomically.

    Archive names are relative to ``folder`` so the folder name is not baked in.
    Empty directories are kept. ``on_left_out`` receives each entry that is not
    in the archive and why. Raises :class:`OSError` when something cannot be
    read, unless ``folder`` is a whole drive. Returns the number of files
    written.
    """

    folder = fsops.validate_source_dir(folder)
    tree = fsops.list_tree(folder)
    if tree.unreadable and not os.path.ismount(folder):
        raise tree.unreadable[0]
    if on_left_out is not None:
        for path, reason in tree.missing:
            on_left_out(path, reason)

    written = 0
    with (
        fsops.atomic_writer(Path(dest_zip)) as raw,
        zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED) as zf,
    ):
        for path in tree.empty_dirs:
            zf.writestr(f"{path.relative_to(folder).as_posix()}/", b"")
        for path in tree.files:
            if cancel is not None and cancel():
                raise CancelledError("Archiving cancelled.")
            zf.write(path, path.relative_to(folder).as_posix())
            written += 1
            if progress is not None:
                progress(int(written / len(tree.files) * 100))
    return written
