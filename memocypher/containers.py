"""The two container formats behind one set of functions.

``.age`` is the format of new files: its specification is public, and other
programs open it too. ``.mcz`` is the format of the first versions. It stays
readable, and it is still written with the key files of those versions, whose
keys have no place in an age file. Which format is written depends on the
credential; which one is read depends on the first bytes of the file, never on
its name.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import BinaryIO

from . import agefile, crypto, fsops
from .crypto import ContainerFormat, Credential
from .errors import UnsupportedFormatError, WrongCredentialError
from .stream import CancelFn, ProgressFn, SealingWriter, copy

Header = agefile.Header | crypto.ContainerHeader

_CHUNK_SIZE = 1024 * 1024
_LEGACY_START = b"gAAAAA"


def _format_of(source: BinaryIO) -> ContainerFormat | None:
    """Recognise the format of an open file, and return to its start."""

    start = source.read(max(map(len, (crypto.MAGIC, *agefile.STARTS))))
    source.seek(0)
    if start.startswith(crypto.MAGIC):
        return ContainerFormat.MCZ
    return ContainerFormat.AGE if start.startswith(agefile.STARTS) else None


def looks_like_container(path: os.PathLike | str) -> bool:
    try:
        with open(path, "rb") as source:
            return _format_of(source) is not None
    except OSError:
        return False


def is_legacy(path: os.PathLike | str) -> bool:
    """Whether a file is a whole-file Fernet container, the usual ``.enc``.

    Such a file is a text that starts with a version number and a date, whose
    first bytes do not change before the year 2106.
    """

    try:
        with open(path, "rb") as source:
            return source.read(len(_LEGACY_START)) == _LEGACY_START
    except OSError:
        return False


def read_header(path: os.PathLike | str) -> Header:
    """Read just the header of a container."""

    with open(path, "rb") as source:
        container_format = _format_of(source)
        if container_format is None:
            raise UnsupportedFormatError("Not a container that MemoCypher can read.")
        if container_format is ContainerFormat.MCZ:
            return crypto.read_header(source)
        return agefile.read_header(source)


def sealing_writer(dst: BinaryIO, credential: Credential) -> SealingWriter:
    """Start a new container in ``dst`` and return the file for its content."""

    if credential.container_format is ContainerFormat.MCZ:
        return crypto.sealing_writer(dst, credential)
    return agefile.sealing_writer(dst, credential.age_key)


def encrypt_file(
    src: os.PathLike | str,
    dst: os.PathLike | str,
    credential: Credential,
    *,
    progress: ProgressFn | None = None,
    cancel: CancelFn | None = None,
    overwrite: bool = False,
) -> None:
    with (
        open(src, "rb") as source,
        fsops.atomic_writer(Path(dst), overwrite=overwrite) as out,
        sealing_writer(out, credential) as container,
    ):
        copy(source, container, _CHUNK_SIZE, progress=progress, cancel=cancel)


def decrypt_file(
    src: os.PathLike | str,
    dst: os.PathLike | str,
    credential: Credential,
    *,
    progress: ProgressFn | None = None,
    cancel: CancelFn | None = None,
    overwrite: bool = False,
) -> None:
    """Decrypt ``src`` to ``dst``, which appears only once all of it is verified."""

    with (
        open(src, "rb") as source,
        fsops.atomic_writer(Path(dst), overwrite=overwrite) as out,
    ):
        if _format_of(source) is ContainerFormat.MCZ:
            crypto.decrypt_stream(source, out, credential, progress=progress, cancel=cancel)
        elif credential.age_key is None:
            raise WrongCredentialError("This key file opens .mcz containers only.")
        else:
            agefile.decrypt_stream(
                source, out, credential.age_key, progress=progress, cancel=cancel
            )


def decrypt_legacy_file(
    src: os.PathLike | str, dst: os.PathLike | str, fernet_key: bytes, *, overwrite: bool = False
) -> None:
    with (
        open(src, "rb") as source,
        fsops.atomic_writer(Path(dst), overwrite=overwrite) as out,
    ):
        crypto.decrypt_legacy_stream(source, out, fernet_key)
