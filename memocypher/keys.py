"""Key files: how to read, make and find them.

A key file (``.mckey``) is an identity file of the age format, so the original
age program can use it as well::

    # created: 2026-12-24T20:41:00Z
    # label: family photos
    # public key: age1pq1...
    AGE-SECRET-KEY-PQ-1...

The key is of the hybrid type, which is meant to resist quantum computers. A
file that another program made is accepted too, whatever its name, as long as
it holds one key.

The key files of version 1.0.0 hold a symmetric key, which works with ``.mcz``
containers only. They can still be read::

    memocypher-key/1
    id: 131c2d63fb4ed5f1
    key: 6Jr0k... (base64url, no padding, decodes to 32 bytes)
    created: 2026-08-26T09:41:00Z
    label: family photos

A key id is a fingerprint of the key. A ``.mcz`` container names the id of its
key. An ``.age`` file names none, so :class:`KeyStore` tries the keys on it.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as _dt
import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from . import fsops
from .agefile import HybridKey, parse_secret_key
from .containers import Header
from .crypto import AgeKeyCredential, KeyFileCredential
from .errors import KeyFileError

_V1_START = "memocypher-key/"
_SECRET_START = "AGE-"
_KEY_BYTES = 32


@dataclass(frozen=True)
class KeyRef:
    """What is known about a key file.

    Attributes:
        kind: ``age``, ``memocypher`` (version 1.0.0), ``legacy-fernet`` or ``unknown``.
        credential: the key, except in a legacy file and in one with an ``error``.
    """

    path: Path
    key_id: str | None
    label: str = ""
    created: str = ""
    kind: str = "age"
    error: str = ""
    credential: AgeKeyCredential | KeyFileCredential | None = field(
        default=None, repr=False, compare=False
    )

    @property
    def ok(self) -> bool:
        return not self.error

    @property
    def display_name(self) -> str:
        return self.label or self.path.name

    def opens(self, header: Header) -> bool:
        return self.credential is not None and self.credential.opens(header)


def generate_keyfile(path: Path, *, label: str = "", overwrite: bool = False) -> KeyRef:
    """Write a new key to ``path``, with ``.mckey`` at its end (mode 0600 on POSIX)."""

    path = Path(path)
    if path.suffix.lower() != fsops.KEYFILE_SUFFIX:
        path = path.with_name(path.name + fsops.KEYFILE_SUFFIX)
    key = HybridKey.generate()
    created = _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    label = " ".join(label.split())
    lines = [
        f"# created: {created}",
        *([f"# label: {label}"] if label else []),
        f"# public key: {key.public_text}",
        key.secret_text,
        "",
    ]
    with fsops.atomic_writer(path, mode=0o600, overwrite=overwrite) as fh:
        fh.write("\n".join(lines).encode("utf-8"))
    credential = AgeKeyCredential(key, source=path)
    return KeyRef(path, credential.key_id, label=label, created=created, credential=credential)


def load_credential(path: Path) -> AgeKeyCredential | KeyFileCredential:
    """The key in a key file of either kind. The content decides, not the name."""

    return _read(Path(path)).credential


def read_key_ref(path: Path) -> KeyRef:
    """Metadata for a key file; never raises, records the problem in ``error``."""

    path = Path(path)
    try:
        return _read(path)
    except KeyFileError as exc:
        error = exc.message
    with contextlib.suppress(OSError, ValueError):
        if len(base64.urlsafe_b64decode(path.read_bytes().strip())) == _KEY_BYTES:
            return KeyRef(path, None, kind="legacy-fernet")
    return KeyRef(path, None, kind="unknown", error=error)


def _read(path: Path) -> KeyRef:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise KeyFileError("Cannot read key file: {error}", error=str(exc)) from exc
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line]
    if lines and lines[0].startswith(_V1_START):
        return _parse_v1(path, lines[1:])

    secrets = [line for line in lines if line.startswith(_SECRET_START)]
    if not secrets:
        raise KeyFileError("The file holds no key.")
    if len(secrets) > 1:
        raise KeyFileError("The file holds several keys; only one is expected.")
    credential = AgeKeyCredential(parse_secret_key(secrets[0]), source=path)
    notes = _fields(line[1:] for line in lines if line.startswith("#"))
    return KeyRef(
        path,
        credential.key_id,
        label=notes.get("label", ""),
        created=notes.get("created", ""),
        credential=credential,
    )


def _parse_v1(path: Path, lines: list[str]) -> KeyRef:
    fields = _fields(lines)
    if "key" not in fields:
        raise KeyFileError("No 'key:' line found.")
    try:
        key_bytes = base64.urlsafe_b64decode(fields["key"] + "=" * (-len(fields["key"]) % 4))
    except ValueError as exc:
        raise KeyFileError("The 'key:' value is not valid base64.") from exc
    if len(key_bytes) != _KEY_BYTES:
        raise KeyFileError(
            "Key must decode to {wanted} bytes, got {got}.", wanted=_KEY_BYTES, got=len(key_bytes)
        )
    credential = KeyFileCredential(key_bytes, source=path)
    stated = fields.get("id", "").lower()
    if stated and stated != credential.key_id:
        raise KeyFileError(
            "Key file is inconsistent: states id {stated} but the key fingerprints to {actual}.",
            stated=stated,
            actual=credential.key_id,
        )
    return KeyRef(
        path,
        credential.key_id,
        label=fields.get("label", ""),
        created=fields.get("created", ""),
        kind="memocypher",
        credential=credential,
    )


def _fields(lines: Iterable[str]) -> dict[str, str]:
    """Collect the lines of the form ``name: value``."""

    parts = (line.partition(":") for line in lines)
    return {name.strip().lower(): value.strip() for name, colon, value in parts if colon}


def load_legacy_fernet_key(path: Path) -> bytes:
    return Path(path).read_bytes().strip()


def default_key_roots() -> list[Path]:
    """Folders searched for key files whatever folder the user works in.

    Only the files directly in them count: walking a whole home folder would
    take too long.
    """

    try:
        home = Path.home()
    except RuntimeError:
        return []
    return [home, home / ".memocypher" / "keys"]


_PRUNE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".tox"}


class KeyStore:
    """Index of key files found under one or more directories.

    Each root remembers whether it should be walked recursively. Recursion
    prunes well-known heavy directories and stops after ``max_files`` entries
    of a root, so pointing it at a large tree cannot wedge the app.
    """

    def __init__(self, roots: Iterable[Path] = (), *, recursive: bool = True):
        self._roots: list[tuple[Path, bool]] = []
        for root in roots:
            self.add_root(root, recursive=recursive)
        self._refs: list[KeyRef] = []

    def add_root(self, root: Path, *, recursive: bool = True) -> None:
        resolved = Path(root).expanduser().resolve()
        if all(existing != resolved for existing, _ in self._roots):
            self._roots.append((resolved, recursive))

    def scan(self, *, recursive: bool | None = None, max_files: int = 50_000) -> list[KeyRef]:
        seen: set[Path] = set()
        refs: list[KeyRef] = []
        for root, root_recursive in self._roots:
            if not os.path.isdir(root):
                continue
            budget = max_files
            walk = root_recursive if recursive is None else recursive
            for candidate in self._iter(root, walk):
                budget -= 1
                if budget <= 0:
                    break
                if not fsops.is_keyfile_name(candidate) or not os.path.isfile(candidate):
                    continue
                resolved = candidate.resolve()
                if resolved in seen:
                    continue
                seen.add(resolved)
                refs.append(read_key_ref(candidate))
        refs.sort(key=lambda r: (r.credential is None, r.display_name.lower()))
        self._refs = refs
        return refs

    @staticmethod
    def _iter(root: Path, recursive: bool) -> Iterator[Path]:
        if not recursive:
            try:
                yield from root.iterdir()
            except OSError:
                return
            return
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                entries = list(current.iterdir())
            except OSError:
                continue
            for entry in entries:
                if os.path.isdir(entry):
                    if entry.name not in _PRUNE_DIRS and not entry.is_symlink():
                        stack.append(entry)
                else:
                    yield entry

    def match(self, header: Header) -> list[KeyRef]:
        """The key files that open a container with this header."""

        return [r for r in self._refs if r.opens(header)]
