"""Filesystem operations: atomic writes, collision handling, path checks.

The rules here exist so the rest of the program never has to think about
half-written files or accidental overwrites:

* Every write goes to a temporary file in the same directory and is renamed
  into place only after it is fully written and flushed. A crash leaves the
  destination either absent or complete, never truncated.
* Nothing is overwritten unless the caller explicitly asks for it. The
  default :data:`CollisionPolicy.ERROR` refuses; :data:`RENAME` picks the next
  free ``name (2).ext`` style name; ``OVERWRITE`` and ``SKIP`` are opt-in.
* A folder is never listed partially without saying so. :func:`list_tree`
  returns what it could not include next to what it found.
"""

from __future__ import annotations

import contextlib
import enum
import errno
import os
import stat
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .errors import CollisionError, MemocypherError
from .messages import Message

TakenFn = Callable[[Path], bool]

CONTAINER_SUFFIXES = (".age", ".mcz")
KEYFILE_SUFFIX = ".mckey"
LEGACY_CONTAINER_SUFFIXES = (".enc",)
LEGACY_KEYFILE_SUFFIXES = (".key",)

_FSYNC_UNSUPPORTED = {errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}
_DIR_FSYNC_UNSUPPORTED = _FSYNC_UNSUPPORTED | {errno.EBADF, errno.EACCES, errno.EPERM}
_ERROR_INVALID_FUNCTION = 1
_ERROR_NOT_SUPPORTED = 50


class CollisionPolicy(enum.StrEnum):
    ERROR = "error"
    RENAME = "rename"
    OVERWRITE = "overwrite"
    SKIP = "skip"


@contextlib.contextmanager
def atomic_writer(
    path: Path, *, mode: int | None = None, overwrite: bool = True
) -> Iterator[_AtomicFile]:
    """Context manager yielding a binary file that atomically replaces ``path``.

    On a clean exit the temp file is flushed, fsynced and renamed onto ``path``.
    On any exception the temp file is removed and ``path`` is left untouched.
    That includes a write error the system only reports at the end, so a caller
    may delete the original once the block has finished. The one error that can
    follow the rename is a folder that does not flush: the new file is then
    complete and in place, but may not survive a power failure.
    """

    path = Path(path)
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".part", dir=directory)
    tmp_path = Path(tmp_name)
    handle = _AtomicFile(os.fdopen(fd, "wb"))
    try:
        yield handle
        handle.flush_and_sync()
        handle.close()
        if mode is not None and os.name == "posix":
            os.chmod(tmp_path, mode)
        if not overwrite and path.exists():
            raise CollisionError(path)
        os.replace(tmp_path, path)
        _fsync_dir(directory)
    except BaseException:
        with contextlib.suppress(OSError):
            handle.close()
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


class _AtomicFile:
    """Binary file proxy that also knows how to fsync itself.

    Every unknown attribute (``seek``, ``tell``, ``seekable`` ...) is delegated
    to the wrapped handle, so the object can be handed to anything that expects
    a real file - ``zipfile.ZipFile`` included.
    """

    def __init__(self, fh):
        self._fh = fh

    def write(self, data) -> int:
        return self._fh.write(data)

    def __getattr__(self, name):
        return getattr(self._fh, name)

    def flush_and_sync(self) -> None:
        self._fh.flush()
        _fsync(self._fh.fileno())


def _fsync(fd: int) -> None:
    """Force a file to disk, unless its filesystem has no such operation.

    On Windows ``os.fsync`` reports every failure as a bad descriptor. The
    system call is made directly there, to tell a drive that cannot do it from
    one that failed.
    """

    if os.name != "nt":
        try:
            os.fsync(fd)
        except OSError as exc:
            if exc.errno not in _FSYNC_UNSUPPORTED:
                raise
        return

    import ctypes
    import msvcrt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    if not kernel32.FlushFileBuffers(ctypes.c_void_p(msvcrt.get_osfhandle(fd))):
        code = ctypes.get_last_error()
        if code not in (_ERROR_INVALID_FUNCTION, _ERROR_NOT_SUPPORTED):
            raise ctypes.WinError(code)


def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _DIR_FSYNC_UNSUPPORTED:
            raise
    finally:
        os.close(fd)


@dataclass
class Tree:
    """Contents of a folder as found by :func:`list_tree`.

    Attributes:
        files: every regular file, reached directly or through a link to it.
        empty_dirs: folders with nothing in them that can be stored.
        left_out: entries that cannot be stored, each with the reason.
        unreadable: one error per folder or file that exists but is off limits.
    """

    files: list[Path] = field(default_factory=list)
    empty_dirs: list[Path] = field(default_factory=list)
    left_out: list[tuple[Path, str]] = field(default_factory=list)
    unreadable: list[OSError] = field(default_factory=list)

    @property
    def missing(self) -> list[tuple[Path, str]]:
        """Everything a copy made from this list lacks, each with the reason."""

        return [(Path(error.filename), error.strerror) for error in self.unreadable] + self.left_out


def list_tree(root: Path) -> Tree:
    """List ``root`` recursively, in a stable order.

    Links to folders are left out, because they stand for a folder stored
    elsewhere and could trap the walk in a cycle. Windows junctions are such
    links too, including those the system locks, like ``Documents\\My Music``.
    """

    tree = Tree()
    for dirpath, dirnames, filenames in os.walk(root, onerror=tree.unreadable.append):
        here = Path(dirpath)
        dirnames.sort()
        links = [n for n in dirnames if os.path.islink(here / n) or _is_junction(here / n)]
        tree.left_out += [(here / name, Message("link to a folder")) for name in links]
        dirnames[:] = [name for name in dirnames if name not in links]
        found = len(tree.files)
        for name in sorted(filenames):
            path = here / name
            try:
                regular = stat.S_ISREG(path.stat().st_mode)
            except OSError as error:
                if os.path.islink(path):
                    reason = Message("link not followed: {error}", error=error.strerror)
                    tree.left_out.append((path, reason))
                else:
                    tree.unreadable.append(error)
                continue
            if regular:
                tree.files.append(path)
            else:
                tree.left_out.append((path, Message("not a regular file")))
        if here != Path(root) and len(tree.files) == found and not dirnames:
            tree.empty_dirs.append(here)
    return tree


def _is_junction(path: Path) -> bool:
    try:
        tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    except OSError:
        return False
    return tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)


def resolve_collision(
    path: Path, policy: CollisionPolicy, *, taken: TakenFn | None = None
) -> Path | None:
    """Return the path to write, or ``None`` when the policy says to skip.

    ``taken`` decides whether a candidate name is unavailable; it defaults to
    "exists on disk". Callers that also need to avoid names claimed earlier in
    the same batch pass their own predicate.

    Raises :class:`CollisionError` for :data:`CollisionPolicy.ERROR`.
    """

    path = Path(path)
    is_taken: TakenFn = taken or (lambda p: p.exists())
    if not is_taken(path):
        return path
    if policy is CollisionPolicy.OVERWRITE:
        return path
    if policy is CollisionPolicy.SKIP:
        return None
    if policy is CollisionPolicy.ERROR:
        raise CollisionError(path)
    if policy is CollisionPolicy.RENAME:
        return first_free_name(path, is_taken)
    raise ValueError(f"Unknown collision policy: {policy!r}")


def iter_name_candidates(path: Path) -> Iterator[Path]:
    """Yield ``path``, then ``name (2).ext``, ``name (3).ext``, ... forever."""

    path = Path(path)
    yield path
    stem, suffix = _split_compound_suffix(path)
    counter = 2
    while True:
        yield path.with_name(f"{stem} ({counter}){suffix}")
        counter += 1


def first_free_name(path: Path, taken: TakenFn, *, limit: int = 10_000) -> Path:
    """Return the first candidate name for which ``taken`` is False."""

    for offset, candidate in enumerate(iter_name_candidates(path)):
        if not taken(candidate):
            return candidate
        if offset > limit:
            break
    raise MemocypherError("Could not find a free name near {path}", path=path)


def _split_compound_suffix(path: Path) -> tuple[str, str]:
    """Split ``archive.tar.gz`` into ``('archive', '.tar.gz')`` for known pairs."""

    inner, suffix = _split_container_suffix(path)
    if suffix:
        base, dot, ext = inner.rpartition(".")
        return (base, f".{ext}{suffix}") if dot else (inner, suffix)
    p = Path(path.name)
    return p.stem, p.suffix


def _split_container_suffix(path: Path) -> tuple[str, str]:
    """Split off the suffix of a container; it is empty for any other name."""

    name = Path(path).name
    for suffix in CONTAINER_SUFFIXES + LEGACY_CONTAINER_SUFFIXES:
        if name.lower().endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)], name[-len(suffix) :]
    return name, ""


def decrypted_name(container: Path) -> str:
    """Best guess at the original name for a decrypted container."""

    name, suffix = _split_container_suffix(container)
    return name if suffix else f"{Path(container).stem or name}.decrypted"


def is_container_name(path: Path) -> bool:
    return Path(path).name.lower().endswith(CONTAINER_SUFFIXES + LEGACY_CONTAINER_SUFFIXES)


def is_keyfile_name(path: Path) -> bool:
    return Path(path).name.lower().endswith((KEYFILE_SUFFIX, *LEGACY_KEYFILE_SUFFIXES))


def validate_source_file(path: Path) -> Path:
    resolved = Path(path).expanduser().resolve()
    if not resolved.exists():
        raise MemocypherError("File does not exist: {path}", path=resolved)
    if not resolved.is_file():
        raise MemocypherError("Not a regular file: {path}", path=resolved)
    if not os.access(resolved, os.R_OK):
        raise MemocypherError("File is not readable: {path}", path=resolved)
    return resolved


def validate_source_dir(path: Path) -> Path:
    resolved = Path(path).expanduser().resolve()
    if not resolved.is_dir():
        raise MemocypherError("Not a directory: {path}", path=resolved)
    if not os.access(resolved, os.R_OK):
        raise MemocypherError("Directory is not readable: {path}", path=resolved)
    return resolved


def delete_file(path: Path) -> None:
    """Delete a file with a normal unlink.

    MemoCypher does not offer a "secure wipe": on SSDs, wear levelling and
    over-provisioning, and on journaling or copy-on-write filesystems the
    snapshotting layer, mean overwriting a file's visible blocks does not
    reliably erase the underlying data. Full-disk encryption is the dependable
    way to protect data at rest, so that is what the docs recommend instead.
    """

    p = Path(path)
    if p.is_file() or p.is_symlink():
        p.unlink()
