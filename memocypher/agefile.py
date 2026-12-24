"""The age file format, version 1, as specified at https://age-encryption.org/v1.

A file starts with a text header. A random *file key* is wrapped in it once for
every key that may open the file, each time in a *stanza*, and the header ends
with a MAC made with the file key. The payload follows: a nonce, then segments
of 64 KiB sealed with ChaCha20-Poly1305 under a key derived from the file key
and the nonce.

Three key types of the specification are supported: a passphrase, X25519, and
the hybrid of ML-KEM-768 and X25519, which is meant to resist quantum computers.
The variant of the format that is stored as text, called armor, is not.

The header is read before anything in it is authenticated. The parser therefore
accepts only what the specification allows, and limits the size of the header
and the cost of checking a passphrase.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import BinaryIO, ClassVar, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import (
    IntegrityError,
    KeyFileError,
    UnsupportedFormatError,
    WrongCredentialError,
)
from .stream import TAG_LEN, CancelFn, ProgressFn, SealingWriter, open_segments, read_exact

MAGIC = b"age-encryption.org/v1\n"
SEGMENT_SIZE = 64 * 1024
WORK_FACTOR = 18

_ANY_VERSION = b"age-encryption.org/"
_ARMOR = b"-----BEGIN AGE ENCRYPTED FILE-----"
STARTS = (_ANY_VERSION, _ARMOR)

_KEY_LEN = 32
_FILE_KEY_LEN = 16
_NONCE_LEN = 16
_SALT_LEN = 16
_MLKEM_SHARE_LEN = 1120
_MAX_WORK_FACTOR = 20
_MAX_HEADER_LEN = 1 << 20
_BODY_COLUMNS = 64

_ARGUMENT_LINE = re.compile(rb"->((?: [!-~]+)+)\n")
_BODY_LINE = re.compile(rb"([A-Za-z0-9+/]{0,64})\n")
_MAC_LINE = re.compile(rb"--- ([A-Za-z0-9+/]{43})\n")
_WORK_FACTOR = re.compile("[1-9][0-9]*")

_BECH32_LETTERS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

_MALFORMED = "The header of the age file is malformed."


@dataclass(frozen=True)
class Stanza:
    """The file key, wrapped for one key."""

    type: str
    args: tuple[str, ...]
    body: bytes

    def encode(self) -> bytes:
        body = _b64(self.body)
        lines = [body[i : i + _BODY_COLUMNS] for i in range(0, len(body) + 1, _BODY_COLUMNS)]
        return "\n".join([" ".join(["->", self.type, *self.args]), *lines, ""]).encode("ascii")


@dataclass(frozen=True)
class Header:
    """The parsed header. ``signed`` is the part of it that ``mac`` covers.

    There is no ``key_id``, because an age file does not say which key opens it.
    """

    stanzas: tuple[Stanza, ...]
    signed: bytes
    mac: bytes
    key_id: ClassVar[None] = None

    @property
    def is_passphrase(self) -> bool:
        return any(stanza.type == Passphrase.stanza_type for stanza in self.stanzas)

    @property
    def cred(self) -> str:
        return "passphrase" if self.is_passphrase else "keyfile"


class Key(Protocol):
    """Something that wraps a file key in a stanza and gets it out again.

    ``unwrap`` receives stanzas of its own type only. It returns ``None`` when
    the stanza is meant for another key, and raises
    :class:`UnsupportedFormatError` when it breaks the rules of its type.
    """

    stanza_type: ClassVar[str]

    def wrap(self, file_key: bytes) -> Stanza: ...

    def unwrap(self, stanza: Stanza) -> bytes | None: ...


class Passphrase:
    """A passphrase, stretched with scrypt for every file anew.

    The format requires a new salt for each file, so a passphrase costs time per
    file. ``spellings`` are encodings of the same passphrase: a new file uses the
    first, an existing one is tried with all of them.
    """

    stanza_type = "scrypt"

    def __init__(self, spellings: Sequence[str], work_factor: int | None = None):
        self._spellings = tuple(spellings)
        self._work_factor = work_factor or WORK_FACTOR

    def wrap(self, file_key: bytes) -> Stanza:
        salt = os.urandom(_SALT_LEN)
        key = self._stretch(self._spellings[0], salt, self._work_factor)
        args = (_b64(salt), str(self._work_factor))
        return Stanza(self.stanza_type, args, _seal_file_key(key, file_key))

    def unwrap(self, stanza: Stanza) -> bytes | None:
        """Open the stanza, unless it asks for more than 1 GiB of memory."""

        encoded_salt, work_factor = _arguments(stanza, 2)
        salt = _decode(encoded_salt, _SALT_LEN)
        if not _WORK_FACTOR.fullmatch(work_factor):
            raise UnsupportedFormatError("The scrypt work factor in the header is malformed.")
        if len(work_factor) > 2 or int(work_factor) > _MAX_WORK_FACTOR:
            raise UnsupportedFormatError(
                "The file asks for a scrypt work factor of {wanted}; "
                "the highest one accepted is {limit}.",
                wanted=work_factor[:9],
                limit=_MAX_WORK_FACTOR,
            )
        for spelling in self._spellings:
            key = self._stretch(spelling, salt, int(work_factor))
            file_key = _open_file_key(key, stanza.body)
            if file_key is not None:
                return file_key
        return None

    @staticmethod
    def _stretch(passphrase: str, salt: bytes, work_factor: int) -> bytes:
        salt = b"age-encryption.org/v1/scrypt" + salt
        kdf = Scrypt(salt=salt, length=_KEY_LEN, n=1 << work_factor, r=8, p=1)
        return kdf.derive(passphrase.encode("utf-8"))


class SecretKey:
    """Base class for a key pair that is stored as 32 secret bytes."""

    secret_prefix: ClassVar[str]
    public_prefix: ClassVar[str]
    _public: bytes

    def __init__(self, secret: bytes):
        if len(secret) != _KEY_LEN:
            raise ValueError(f"A key must have {_KEY_LEN} bytes, got {len(secret)}.")
        self._secret = secret

    @property
    def secret_text(self) -> str:
        """The form that age reads from a key file, ``AGE-SECRET-KEY-...``."""

        return _bech32_encode(self.secret_prefix, self._secret).upper()

    @property
    def public_text(self) -> str:
        """The form that is given to others, ``age1...``."""

        return _bech32_encode(self.public_prefix, self._public)


class X25519Key(SecretKey):
    stanza_type = "X25519"
    secret_prefix = "age-secret-key-"
    public_prefix = "age"

    def __init__(self, secret: bytes):
        super().__init__(secret)
        self._private = X25519PrivateKey.from_private_bytes(secret)
        self._public = self._private.public_key().public_bytes_raw()

    def wrap(self, file_key: bytes) -> Stanza:
        ephemeral = X25519PrivateKey.generate()
        share = ephemeral.public_key().public_bytes_raw()
        key = self._derive_key(ephemeral.exchange(self._private.public_key()), share)
        return Stanza(self.stanza_type, (_b64(share),), _seal_file_key(key, file_key))

    def unwrap(self, stanza: Stanza) -> bytes | None:
        (encoded_share,) = _arguments(stanza, 1)
        share = _decode(encoded_share, _KEY_LEN)
        try:
            secret = self._private.exchange(X25519PublicKey.from_public_bytes(share))
        except ValueError as exc:
            raise UnsupportedFormatError("The X25519 share in the header is not valid.") from exc
        return _open_file_key(self._derive_key(secret, share), stanza.body)

    def _derive_key(self, secret: bytes, share: bytes) -> bytes:
        return _hkdf(secret, share + self._public, b"age-encryption.org/v1/X25519")


class HybridKey(SecretKey):
    """ML-KEM-768 with X25519: safe as long as one of the two is not broken."""

    stanza_type = "mlkem768x25519"
    secret_prefix = "age-secret-key-pq-"
    public_prefix = "age1pq"

    _info = b"age-encryption.org/mlkem768x25519"

    def __init__(self, secret: bytes):
        super().__init__(secret)
        self._suite = hpke.Suite(
            hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305
        )
        seeds = hashlib.shake_256(secret).digest(96)
        mlkem = MLKEM768PrivateKey.from_seed_bytes(seeds[:64])
        x25519 = X25519PrivateKey.from_private_bytes(seeds[64:])
        self._private = hpke.MLKEM768X25519PrivateKey(mlkem, x25519)
        self._public = (
            mlkem.public_key().public_bytes_raw() + x25519.public_key().public_bytes_raw()
        )

    @classmethod
    def generate(cls) -> HybridKey:
        return cls(os.urandom(_KEY_LEN))

    def wrap(self, file_key: bytes) -> Stanza:
        sealed = self._suite.encrypt(file_key, self._private.public_key(), info=self._info)
        share, body = sealed[:_MLKEM_SHARE_LEN], sealed[_MLKEM_SHARE_LEN:]
        return Stanza(self.stanza_type, (_b64(share),), body)

    def unwrap(self, stanza: Stanza) -> bytes | None:
        (encoded_share,) = _arguments(stanza, 1)
        share = _decode(encoded_share, _MLKEM_SHARE_LEN)
        try:
            return self._suite.decrypt(share + stanza.body, self._private, info=self._info)
        except InvalidTag:
            return None
        except ValueError as exc:
            raise UnsupportedFormatError("The hybrid share in the header is not valid.") from exc


def parse_secret_key(text: str) -> SecretKey:
    """Read a key in the form ``AGE-SECRET-KEY-...``, or raise :class:`KeyFileError`."""

    if not text.isascii() or text != text.upper():
        raise KeyFileError("An age key is written in capital letters.")
    prefix, secret = _bech32_decode(text.lower())
    for kind in (X25519Key, HybridKey):
        if prefix == kind.secret_prefix:
            return kind(secret)
    raise KeyFileError("Unknown type of age key: {name}", name=prefix[:40].upper())


def read_header(src: BinaryIO) -> Header:
    """Read the header, and leave ``src`` at the start of the payload."""

    first = src.readline(len(MAGIC))
    if first != MAGIC:
        if first.startswith(_ARMOR[: len(MAGIC)]):
            raise UnsupportedFormatError("age files stored as text (armor) are not supported.")
        if first.startswith(_ANY_VERSION):
            raise UnsupportedFormatError("This version of the age format is not supported.")
        raise UnsupportedFormatError("Not an age file.")

    lines = [first]
    left = _MAX_HEADER_LEN

    def next_line() -> bytes:
        nonlocal left
        line = src.readline(left)
        left -= len(line)
        if not line.endswith(b"\n"):
            raise UnsupportedFormatError("The header of the age file is truncated or too long.")
        lines.append(line)
        return line

    stanzas = []
    while not (line := next_line()).startswith(b"---"):
        stanzas.append(_read_stanza(line, next_line))
    mac = _decode(_match(_MAC_LINE, line), _KEY_LEN)
    if not stanzas:
        raise UnsupportedFormatError(_MALFORMED)
    if len(stanzas) > 1 and any(s.type == Passphrase.stanza_type for s in stanzas):
        raise UnsupportedFormatError("A passphrase cannot be combined with another key.")
    return Header(tuple(stanzas), b"".join(lines[:-1]) + b"---", mac)


def _read_stanza(first: bytes, next_line: Callable[[], bytes]) -> Stanza:
    """Parse one stanza. Its body ends with the first line that is not full."""

    kind, *args = _match(_ARGUMENT_LINE, first).split()
    body: list[str] = []
    while not body or len(body[-1]) == _BODY_COLUMNS:
        body.append(_match(_BODY_LINE, next_line()))
    return Stanza(kind, tuple(args), _decode("".join(body)))


def _match(pattern: re.Pattern[bytes], line: bytes) -> str:
    """The part of a header line that ``pattern`` captures."""

    match = pattern.fullmatch(line)
    if match is None:
        raise UnsupportedFormatError(_MALFORMED)
    return match[1].decode("ascii")


def _arguments(stanza: Stanza, count: int) -> tuple[str, ...]:
    """The arguments of a stanza whose type has ``count`` of them.

    The size of the body is checked here too, before anything is decrypted. A
    longer file key could be made to open with many passphrases at once.
    """

    if len(stanza.args) != count or len(stanza.body) != _FILE_KEY_LEN + TAG_LEN:
        raise UnsupportedFormatError(_MALFORMED)
    return stanza.args


def unwrap(header: Header, key: Key) -> bytes | None:
    """The file key, or ``None`` when ``key`` does not open the file."""

    for stanza in header.stanzas:
        if stanza.type == key.stanza_type:
            file_key = key.unwrap(stanza)
            if file_key is not None:
                return file_key
    return None


def sealing_writer(dst: BinaryIO, key: Key) -> SealingWriter:
    """Write the header of a new file to ``dst`` and return the file for its content."""

    file_key = os.urandom(_FILE_KEY_LEN)
    nonce = os.urandom(_NONCE_LEN)
    signed = MAGIC + key.wrap(file_key).encode() + b"---"
    mac = _b64(_mac(file_key, signed)).encode("ascii")
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))

    def seal(segment: bytes, index: int, last: bool) -> bytes:
        return cipher.encrypt(_segment_nonce(index, last), segment, None)

    dst.write(signed + b" " + mac + b"\n" + nonce)
    return SealingWriter(dst, SEGMENT_SIZE, seal)


def decrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    key: Key,
    *,
    progress: ProgressFn | None = None,
    cancel: CancelFn | None = None,
) -> None:
    """Decrypt ``src`` into ``dst`` (both open binary file objects)."""

    header = read_header(src)
    file_key = unwrap(header, key)
    if file_key is None:
        raise WrongCredentialError(
            "Incorrect passphrase."
            if isinstance(key, Passphrase)
            else "This key file does not open the file."
        )
    if not hmac.compare_digest(_mac(file_key, header.signed), header.mac):
        raise IntegrityError("Authentication failed: the header was modified.")
    nonce = read_exact(src, _NONCE_LEN)
    if len(nonce) != _NONCE_LEN:
        raise UnsupportedFormatError("The age file ends right after its header.")
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))

    def unseal(segment: bytes, index: int, last: bool) -> bytes:
        plaintext = cipher.decrypt(_segment_nonce(index, last), segment, None)
        if last and index and not plaintext:
            raise IntegrityError("Authentication failed: the last segment is empty.")
        return plaintext

    open_segments(src, dst, SEGMENT_SIZE, unseal, progress=progress, cancel=cancel)


def _segment_nonce(index: int, last: bool) -> bytes:
    return index.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def _hkdf(key: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=_KEY_LEN, salt=salt, info=info).derive(key)


def _mac(file_key: bytes, signed: bytes) -> bytes:
    return hmac.digest(_hkdf(file_key, b"", b"header"), signed, "sha256")


def _seal_file_key(key: bytes, file_key: bytes) -> bytes:
    """Wrap a file key. The nonce is fixed, because each ``key`` is used once."""

    return ChaCha20Poly1305(key).encrypt(bytes(12), file_key, None)


def _open_file_key(key: bytes, body: bytes) -> bytes | None:
    try:
        return ChaCha20Poly1305(key).decrypt(bytes(12), body, None)
    except InvalidTag:
        return None


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _decode(text: str, size: int | None = None) -> bytes:
    """Decode base64 without padding, in the one spelling the format allows."""

    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except ValueError as exc:
        raise UnsupportedFormatError(_MALFORMED) from exc
    if _b64(raw) != text or (size is not None and len(raw) != size):
        raise UnsupportedFormatError(_MALFORMED)
    return raw


def _bech32_checksum(prefix: str, values: list[int]) -> list[int]:
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    checksum = 1
    for value in [*expanded, *values, 0, 0, 0, 0, 0, 0]:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for bit, generator in enumerate(_BECH32_GENERATORS):
            if top >> bit & 1:
                checksum ^= generator
    return [(checksum ^ 1) >> 5 * (5 - i) & 31 for i in range(6)]


def _bech32_encode(prefix: str, data: bytes) -> str:
    padding = -8 * len(data) % 5
    number = int.from_bytes(data, "big") << padding
    count = (8 * len(data) + padding) // 5
    values = [number >> 5 * (count - 1 - i) & 31 for i in range(count)]
    text = "".join(_BECH32_LETTERS[v] for v in values + _bech32_checksum(prefix, values))
    return f"{prefix}1{text}"


def _bech32_decode(text: str) -> tuple[str, bytes]:
    """Split a lower-case Bech32 text into its prefix and data (BIP 173)."""

    prefix, _, letters = text.rpartition("1")
    values = [_BECH32_LETTERS.find(letter) for letter in letters]
    data, checksum = values[:-6], values[-6:]
    if not prefix or -1 in values or checksum != _bech32_checksum(prefix, data):
        raise KeyFileError("The key is not complete, or has a wrong character.")
    number = 0
    for value in data:
        number = number << 5 | value
    padding = 5 * len(data) % 8
    if padding > 4 or number & (1 << padding) - 1:
        raise KeyFileError("The key is not complete, or has a wrong character.")
    return prefix, (number >> padding).to_bytes(5 * len(data) // 8, "big")
