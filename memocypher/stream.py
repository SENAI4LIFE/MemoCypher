"""Cut a file of any size into sealed segments, and put it together again.

Every segment is sealed on its own. Its nonce carries its position, and the last
one carries a mark, so a segment that is missing, moved or added is noticed. The
cipher, the nonce and the size of a segment belong to the container format,
which passes in a function that seals or opens one of them.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import BinaryIO

from cryptography.exceptions import InvalidTag

from .errors import CancelledError, IntegrityError

TAG_LEN = 16

ProgressFn = Callable[[int], None]
CancelFn = Callable[[], bool]
SegmentFn = Callable[[bytes, int, bool], bytes]


def check_cancel(cancel: CancelFn | None) -> None:
    if cancel is not None and cancel():
        raise CancelledError("Operation cancelled.")


def read_exact(fh: BinaryIO, size: int) -> bytes:
    """Read exactly ``size`` bytes unless EOF is reached first."""

    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = fh.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class SealingWriter:
    """A file to write to inside a ``with`` block, which encrypts into ``dst``.

    The output is written from front to back, so the total size need not be
    known and ``dst`` need not be seekable. ``seal`` receives a segment, its
    index and whether it is the last one. The last segment is held back until
    the block ends. A block that ends with an exception leaves it out, and what
    was written does not open.
    """

    def __init__(self, dst: BinaryIO, segment_size: int, seal: SegmentFn):
        if segment_size <= 0:
            raise ValueError("segment_size must be positive.")
        self._dst = dst
        self._segment_size = segment_size
        self._seal = seal
        self._pieces: list[memoryview] = []
        self._held = 0
        self._index = 0

    def __enter__(self) -> SealingWriter:
        return self

    def __exit__(self, exc_type, *_exc) -> None:
        if exc_type is None:
            self._write_segment(last=True)

    def write(self, data) -> int:
        view = memoryview(bytes(data))
        start = 0
        while start < len(view):
            if self._held == self._segment_size:
                self._write_segment(last=False)
            piece = view[start : start + self._segment_size - self._held]
            self._pieces.append(piece)
            self._held += len(piece)
            start += len(piece)
        return len(view)

    def flush(self) -> None:
        self._dst.flush()

    def _write_segment(self, *, last: bool) -> None:
        segment = self._pieces[0] if len(self._pieces) == 1 else b"".join(self._pieces)
        self._dst.write(self._seal(segment, self._index, last))
        self._pieces.clear()
        self._held = 0
        self._index += 1


def copy(
    src: BinaryIO,
    container: SealingWriter,
    chunk_size: int,
    *,
    progress: ProgressFn | None = None,
    cancel: CancelFn | None = None,
) -> None:
    """Feed ``src`` to ``container``, reporting the number of bytes read so far."""

    processed = 0
    while chunk := src.read(chunk_size):
        container.write(chunk)
        processed += len(chunk)
        if progress is not None:
            progress(processed)
        check_cancel(cancel)


def open_segments(
    src: BinaryIO,
    dst: BinaryIO,
    segment_size: int,
    unseal: SegmentFn,
    *,
    progress: ProgressFn | None = None,
    cancel: CancelFn | None = None,
) -> None:
    """Decrypt the segments from here to the end of ``src`` into ``dst``.

    ``unseal`` receives a sealed segment, its index and whether it is the last
    one, and raises :class:`InvalidTag` unless all three are as they were when
    it was sealed. A segment is written only after that.
    """

    sealed_size = segment_size + TAG_LEN
    processed = 0
    index = 0
    current = read_exact(src, sealed_size)
    while True:
        following = read_exact(src, sealed_size)
        last = not following
        if len(current) < TAG_LEN:
            raise IntegrityError("Ciphertext is truncated or empty.")
        try:
            plaintext = unseal(current, index, last)
        except InvalidTag as exc:
            raise IntegrityError(
                "Authentication failed: the file was truncated, reordered or modified."
            ) from exc
        dst.write(plaintext)
        processed += len(plaintext)
        if progress is not None:
            progress(processed)
        check_cancel(cancel)
        if last:
            return
        index += 1
        current = following
