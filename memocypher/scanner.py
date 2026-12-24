"""Scan a working directory into the buckets the UI and CLI care about."""

from __future__ import annotations

import datetime as _dt
import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from . import fsops
from .containers import Header, is_legacy, read_header
from .errors import MemocypherError
from .keys import KeyRef, KeyStore, read_key_ref

_DEFAULT_MAX_ENTRIES = 20_000


@dataclass(frozen=True)
class FileEntry:
    """One row of the listing.

    ``keys`` holds the key files found that open the container. For a key file
    it holds that file.
    """

    path: Path
    size: int
    modified: float
    kind: str
    container: Header | None = None
    container_error: str = ""
    child_count: int = 0
    keys: tuple[KeyRef, ...] = ()

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def modified_str(self) -> str:
        """Local date, empty when the system cannot convert it.

        Windows converts none before 1970, and Python none after the year 9999.
        """

        try:
            return _dt.datetime.fromtimestamp(self.modified).strftime("%Y-%m-%d %H:%M")
        except (OSError, OverflowError, ValueError):
            return ""

    @property
    def cred_type(self) -> str:
        if self.container_error:
            return "unreadable"
        if self.container is None:
            return "legacy"
        return self.container.cred

    @property
    def key_id(self) -> str | None:
        """The key id in the header, or else that of the key file that fits."""

        stated = self.container.key_id if self.container else None
        return stated or next((ref.key_id for ref in self.keys), None)


@dataclass
class Workspace:
    root: Path
    plaintext: list[FileEntry] = field(default_factory=list)
    encrypted: list[FileEntry] = field(default_factory=list)
    keyfiles: list[FileEntry] = field(default_factory=list)
    folders: list[FileEntry] = field(default_factory=list)
    key_refs: list[KeyRef] = field(default_factory=list)
    truncated: bool = False

    def filter(self, query: str) -> Workspace:
        q = query.strip().lower()
        if not q:
            return self

        def keep(entry: FileEntry) -> bool:
            return q in entry.name.lower()

        return Workspace(
            root=self.root,
            plaintext=[e for e in self.plaintext if keep(e)],
            encrypted=[e for e in self.encrypted if keep(e)],
            keyfiles=[e for e in self.keyfiles if keep(e)],
            folders=[e for e in self.folders if keep(e)],
            key_refs=self.key_refs,
            truncated=self.truncated,
        )


def scan(
    root: Path,
    *,
    recursive: bool = True,
    key_search_roots: Iterable[Path] = (),
    max_entries: int = _DEFAULT_MAX_ENTRIES,
) -> Workspace:
    """List ``root``. An entry that cannot be read never hides the others."""

    root = Path(root).expanduser().resolve()
    if not os.path.isdir(root):
        raise MemocypherError("Not a directory: {path}", path=root)
    try:
        children = sorted(root.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        raise MemocypherError("Directory is not readable: {error}", error=str(exc)) from exc

    store = KeyStore()
    store.add_root(root, recursive=recursive)
    for extra in key_search_roots:
        store.add_root(extra, recursive=False)
    ws = Workspace(root=root, key_refs=store.scan())
    known = {ref.path: ref for ref in ws.key_refs}
    count = 0

    for child in children:
        if os.path.isdir(child):
            try:
                child_files = sum(1 for _ in child.iterdir())
            except OSError:
                child_files = 0
            ws.folders.append(
                FileEntry(child, 0, _safe_mtime(child), "folder", child_count=child_files)
            )

    for path in _walk_files(root, recursive=recursive):
        count += 1
        if count > max_entries:
            ws.truncated = True
            break
        try:
            stat = path.stat()
        except OSError:
            continue
        if fsops.is_keyfile_name(path):
            ref = known.get(path) or read_key_ref(path)
            ws.keyfiles.append(
                FileEntry(path, stat.st_size, stat.st_mtime, "keyfile", keys=(ref,))
            )
        elif fsops.is_container_name(path):
            header: Header | None = None
            err = ""
            try:
                header = read_header(path)
            except MemocypherError as exc:
                err = "" if is_legacy(path) else exc.message
            except OSError as exc:
                err = str(exc)
            ws.encrypted.append(
                FileEntry(
                    path,
                    stat.st_size,
                    stat.st_mtime,
                    "encrypted",
                    container=header,
                    container_error=err,
                    keys=tuple(store.match(header)) if header else (),
                )
            )
        else:
            ws.plaintext.append(
                FileEntry(path, stat.st_size, stat.st_mtime, "plaintext")
            )
    return ws


def _walk_files(root: Path, *, recursive: bool) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        if not recursive:
            dirnames.clear()
        yield from filter(os.path.isfile, (Path(dirpath, name) for name in filenames))


def _safe_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0
