"""The ``.mcz`` container format, and the credentials that open containers.

Layout of a container (``memocypher/1``)::

    magic        8 bytes   b"MCYPHER1"
    header_len   2 bytes   big-endian uint16, length of the JSON header
    header       N bytes   UTF-8 JSON, see ``ContainerHeader``
    body         ...       AES-256-GCM-HKDF-STREAM segments

The body is a STREAM construction (the scheme used by Tink and age): a fresh
256-bit content key is derived per file with HKDF-SHA256, the file is split
into fixed-size segments, and each segment is sealed with AES-256-GCM under a
nonce built from a random per-file prefix, the segment index, and a
"final segment" flag. That flag, combined with the positional segment index,
makes truncation, reordering and extension of the ciphertext detectable.
A segment is written only after it has been authenticated, so what
:func:`decrypt_stream` wrote before it failed is a correct beginning of the
file, never altered data. :mod:`memocypher.containers` discards it.

Two credential types feed the master key:

* :class:`PassphraseCredential` - scrypt(passphrase, random salt).
* :class:`KeyFileCredential`   - 32 raw bytes from a key file of version 1.0.0.

A passphrase can write a file in the age format as well, and does so by default.
:class:`AgeKeyCredential`, the key in a newer key file, works with that format
only.

Nothing in this module touches the filesystem beyond the file objects handed
to it; path handling, collisions and atomic replacement live in
:mod:`memocypher.fsops`.
"""

from __future__ import annotations

import base64
import enum
import hashlib
import hmac
import json
import os
import struct
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256 as _SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import agefile
from .errors import (
    IntegrityError,
    MemocypherError,
    UnsupportedFormatError,
    WrongCredentialError,
)
from .stream import CancelFn, ProgressFn, SealingWriter, open_segments

MAGIC = b"MCYPHER1"
FORMAT_VERSION = 1

DEFAULT_SEGMENT_SIZE = 1024 * 1024
_KEY_LEN = 32
_HKDF_SALT_LEN = 16
_NONCE_PREFIX_LEN = 7
_MAX_HEADER_LEN = 8192
_KEY_ID_LEN = 16
_MAX_SCRYPT_COST = 1 << 23
_MAX_SCRYPT_R = 64
_MALFORMED = (KeyError, ValueError, TypeError, AttributeError, OverflowError)


@dataclass(frozen=True)
class ScryptParams:
    """scrypt cost parameters, stored per file so they can be raised later.

    A header is read before anything in it is authenticated. The cost it may
    ask for, ``n * r * p``, is therefore limited to eight times the default,
    which takes 1 GiB of memory. ``r`` has a limit of its own, because scrypt
    has buffers that grow with it whatever ``n`` is. The same limits apply to
    encryption, so that nothing is sealed that could not be opened again.
    """

    n: int = 1 << 17
    r: int = 8
    p: int = 1

    def __post_init__(self) -> None:
        n, r, p = self.n, self.r, self.p
        valid = n > 1 and n & (n - 1) == 0 and 1 <= r <= _MAX_SCRYPT_R and p >= 1
        if not valid or n >= 1 << 16 * r or n * r * p > _MAX_SCRYPT_COST:
            raise ValueError("scrypt parameters are out of range.")

    def to_dict(self) -> dict:
        return {"algo": "scrypt", "n": self.n, "r": self.r, "p": self.p}

    @classmethod
    def from_dict(cls, data: dict) -> ScryptParams:
        if data.get("algo") != "scrypt":
            raise UnsupportedFormatError("Unknown KDF: {name!r}", name=data.get("algo"))
        try:
            return cls(n=int(data["n"]), r=int(data["r"]), p=int(data["p"]))
        except (KeyError, ValueError, TypeError) as exc:
            raise UnsupportedFormatError("KDF parameters are missing or out of range.") from exc

    def derive(self, passphrase: str, salt: bytes) -> bytes:
        return Scrypt(salt=salt, length=_KEY_LEN, n=self.n, r=self.r, p=self.p).derive(
            passphrase.encode("utf-8")
        )


DEFAULT_SCRYPT = ScryptParams()


def key_fingerprint(key_bytes: bytes) -> str:
    """Stable short identifier for raw key material (``_KEY_ID_LEN`` hex chars)."""

    digest = hashlib.sha256(b"memocypher-key-v1" + key_bytes).hexdigest()
    return digest[:_KEY_ID_LEN]


def format_key_id(key_id: str) -> str:
    """Group a key id into 4-char blocks for display, e.g. ``0123 4567 89ab cdef``."""

    return " ".join(key_id[i : i + 4] for i in range(0, len(key_id), 4))


class ContainerFormat(enum.StrEnum):
    AGE = "age"
    MCZ = "mcz"

    @property
    def suffix(self) -> str:
        return f".{self}"


class Credential:
    """Base class: a user secret, in the form each container format needs.

    Attributes:
        container_format: the format of the containers it writes.
        age_key: what wraps the key of an age file, if the secret can do that.
    """

    cred_type: str = ""
    container_format: ContainerFormat
    age_key: agefile.Key | None = None

    def master_key_for_encrypt(self) -> tuple[bytes, dict]:
        """Return ``(master_key, cred_header_fields)`` for a new container."""

        raise NotImplementedError

    def master_key_for_decrypt(self, header: ContainerHeader) -> bytes:
        """Re-derive the master key for an existing container."""

        raise NotImplementedError


class PassphraseCredential(Credential):
    """A passphrase. ``params`` is its cost in ``.mcz`` containers.

    The ``.mcz`` containers sealed with one instance get the same scrypt salt, so
    a batch pays for a single derivation. As with a key file, the random HKDF
    salt still gives each container its own content key. The age format forbids
    this: there each file pays for a derivation of its own.
    """

    cred_type = "passphrase"

    def __init__(
        self,
        passphrase: str,
        params: ScryptParams = DEFAULT_SCRYPT,
        *,
        container_format: ContainerFormat = ContainerFormat.AGE,
    ):
        if not passphrase:
            raise ValueError("Passphrase must not be empty.")
        self.container_format = container_format
        self._passphrase = passphrase
        self.age_key = agefile.Passphrase(self._spellings())
        self._params = params
        self._salt = os.urandom(_HKDF_SALT_LEN)
        self._master_keys: dict[tuple[ScryptParams, str, bytes], bytes] = {}

    def master_key_for_encrypt(self) -> tuple[bytes, dict]:
        master_key = self._derive(self._params, self._spellings()[0], self._salt)
        fields = {
            "cred": self.cred_type,
            "kdf": {**self._params.to_dict(), "salt": _b64(self._salt)},
        }
        return master_key, fields

    def master_key_for_decrypt(self, header: ContainerHeader) -> bytes:
        """Try each spelling, also with a byte order mark in front.

        Version 1.0.0 took the mark at the start of a passphrase file for a part
        of the passphrase.
        """

        if header.kdf is None:
            raise UnsupportedFormatError("Container has no KDF block but a passphrase was given.")
        params, salt = _parse_kdf(header.kdf)
        spellings = self._spellings()
        for spelling in spellings + [f"\ufeff{form}" for form in spellings]:
            master_key = self._derive(params, spelling, salt)
            if _ct_equal(_passphrase_key_id(salt, master_key), header.key_id):
                return master_key
        raise WrongCredentialError("Incorrect passphrase.")

    def _derive(self, params: ScryptParams, spelling: str, salt: bytes) -> bytes:
        key = (params, spelling, salt)
        if key not in self._master_keys:
            self._master_keys[key] = params.derive(spelling, salt)
        return self._master_keys[key]

    def _spellings(self) -> list[str]:
        """Encodings of the same passphrase, the one for new containers first.

        Depending on the system and the program it comes from, an accented
        letter is one code point or a letter followed by a mark. New containers
        use the first form (NFC); version 1.0.0 used whatever it received.
        """

        given = self._passphrase
        composed, decomposed = (unicodedata.normalize(form, given) for form in ("NFC", "NFD"))
        return list(dict.fromkeys([composed, given, decomposed]))


class AgeKeyCredential(Credential):
    """The key pair in a key file, which works with ``.age`` files only."""

    cred_type = "keyfile"
    container_format = ContainerFormat.AGE

    def __init__(self, key: agefile.SecretKey, source: Path | None = None):
        self.age_key = key
        self.source = source
        self.key_id = hashlib.sha256(key.public_text.encode("ascii")).hexdigest()[:_KEY_ID_LEN]

    def master_key_for_decrypt(self, header: ContainerHeader) -> bytes:
        raise _wrong_key_file(header)

    def opens(self, header: ContainerHeader | agefile.Header) -> bool:
        """Try the key on the header, because an age file does not name its key."""

        if not isinstance(header, agefile.Header):
            return False
        try:
            return agefile.unwrap(header, self.age_key) is not None
        except UnsupportedFormatError:
            return False


class KeyFileCredential(Credential):
    """The key of a version 1.0.0 key file, which works with ``.mcz`` containers only."""

    cred_type = "keyfile"
    container_format = ContainerFormat.MCZ

    def __init__(self, key_bytes: bytes, source: Path | None = None):
        if len(key_bytes) != _KEY_LEN:
            raise ValueError(f"Key must be exactly {_KEY_LEN} bytes, got {len(key_bytes)}.")
        self._key = bytes(key_bytes)
        self.source = source

    @property
    def key_id(self) -> str:
        return key_fingerprint(self._key)

    def master_key_for_encrypt(self) -> tuple[bytes, dict]:
        return self._key, {"cred": self.cred_type}

    def master_key_for_decrypt(self, header: ContainerHeader) -> bytes:
        if not self.opens(header):
            raise _wrong_key_file(header)
        return self._key

    def opens(self, header: ContainerHeader | agefile.Header) -> bool:
        return header.key_id is not None and _ct_equal(self.key_id, header.key_id)


def _wrong_key_file(header: ContainerHeader) -> WrongCredentialError:
    return WrongCredentialError(
        "This key file does not match the container (container key id {key_id}).",
        key_id=format_key_id(header.key_id),
    )


def _passphrase_key_id(salt: bytes, master_key: bytes) -> str:
    digest = hashlib.sha256(b"memocypher-pp-v1" + salt + master_key).hexdigest()
    return digest[:_KEY_ID_LEN]


@dataclass
class ContainerHeader:
    version: int
    cred: str
    key_id: str
    segment_size: int
    hkdf_salt: bytes
    nonce_prefix: bytes
    kdf: dict | None = None
    body_offset: int = 0
    aad: bytes = b""

    @property
    def is_passphrase(self) -> bool:
        return self.cred == "passphrase"

    @property
    def is_keyfile(self) -> bool:
        return self.cred == "keyfile"


def _build_header_bytes(
    *,
    cred_fields: dict,
    key_id: str,
    segment_size: int,
    hkdf_salt: bytes,
    nonce_prefix: bytes,
) -> tuple[bytes, bytes]:
    header = {
        "version": FORMAT_VERSION,
        "cred": cred_fields["cred"],
        "key_id": key_id,
        "stream": {
            "algo": "AES-256-GCM-HKDF-STREAM",
            "segment": segment_size,
            "hkdf_salt": _b64(hkdf_salt),
            "nonce_prefix": _b64(nonce_prefix),
        },
    }
    if "kdf" in cred_fields:
        header["kdf"] = cred_fields["kdf"]
    body = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > _MAX_HEADER_LEN:
        raise MemocypherError("Encryption header unexpectedly large.")
    framed = MAGIC + struct.pack(">H", len(body)) + body
    return framed, framed


def _parse_kdf(kdf: dict) -> tuple[ScryptParams, bytes]:
    try:
        return ScryptParams.from_dict(kdf), _unb64(kdf["salt"])
    except _MALFORMED as exc:
        raise UnsupportedFormatError("Malformed KDF parameters") from exc


def parse_header(prefix: bytes) -> ContainerHeader:
    """Parse a container header from the leading bytes of a file.

    Every field is checked here, because the header is read before anything is
    authenticated. Any damage raises :class:`UnsupportedFormatError`.
    """

    if len(prefix) < len(MAGIC) + 2:
        raise UnsupportedFormatError("File is too short to be a MemoCypher container.")
    if not prefix.startswith(MAGIC):
        raise UnsupportedFormatError("Not a MemoCypher container (bad magic).")
    (header_len,) = struct.unpack(">H", prefix[len(MAGIC) : len(MAGIC) + 2])
    if header_len == 0 or header_len > _MAX_HEADER_LEN:
        raise UnsupportedFormatError("Container header length is out of range.")
    start = len(MAGIC) + 2
    end = start + header_len
    if len(prefix) < end:
        raise UnsupportedFormatError("Container header is truncated.")
    raw = prefix[start:end]
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise UnsupportedFormatError("Container header is not valid JSON.") from exc
    try:
        stream = data["stream"]
        header = ContainerHeader(
            version=int(data["version"]),
            cred=str(data["cred"]),
            key_id=str(data["key_id"]),
            segment_size=int(stream["segment"]),
            hkdf_salt=_unb64(stream["hkdf_salt"]),
            nonce_prefix=_unb64(stream["nonce_prefix"]),
            kdf=data.get("kdf"),
            body_offset=end,
            aad=prefix[:end],
        )
    except _MALFORMED as exc:
        raise UnsupportedFormatError("Container header is incomplete or malformed.") from exc
    if header.version != FORMAT_VERSION:
        raise UnsupportedFormatError(
            "Unsupported container version {version}.", version=header.version
        )
    if header.cred not in ("passphrase", "keyfile"):
        raise UnsupportedFormatError("Unknown credential type {name!r}.", name=header.cred)
    if len(header.key_id) != _KEY_ID_LEN or set(header.key_id) - set("0123456789abcdef"):
        raise UnsupportedFormatError("Container key id is malformed.")
    if header.kdf is not None:
        _parse_kdf(header.kdf)
    if len(header.hkdf_salt) != _HKDF_SALT_LEN or len(header.nonce_prefix) != _NONCE_PREFIX_LEN:
        raise UnsupportedFormatError("Container stream parameters are malformed.")
    if not (0 < header.segment_size <= 64 * 1024 * 1024):
        raise UnsupportedFormatError("Container segment size is out of range.")
    return header


def read_header(src: BinaryIO) -> ContainerHeader:
    """Read just the header, and leave ``src`` at the start of the body."""

    header = parse_header(src.read(len(MAGIC) + 2 + _MAX_HEADER_LEN))
    src.seek(header.body_offset)
    return header


def _derive_content_key(master_key: bytes, hkdf_salt: bytes, aad: bytes) -> bytes:
    return HKDF(algorithm=_SHA256(), length=_KEY_LEN, salt=hkdf_salt, info=aad).derive(master_key)


def _segment_nonce(prefix: bytes, index: int, last: bool) -> bytes:
    return prefix + struct.pack(">I", index) + (b"\x01" if last else b"\x00")


def sealing_writer(
    dst: BinaryIO, credential: Credential, *, segment_size: int = DEFAULT_SEGMENT_SIZE
) -> SealingWriter:
    """Write the header of a new container to ``dst`` and return the file for its content."""

    master_key, cred_fields = credential.master_key_for_encrypt()
    hkdf_salt = os.urandom(_HKDF_SALT_LEN)
    nonce_prefix = os.urandom(_NONCE_PREFIX_LEN)

    if cred_fields["cred"] == "passphrase":
        salt = _unb64(cred_fields["kdf"]["salt"])
        key_id = _passphrase_key_id(salt, master_key)
    else:
        key_id = key_fingerprint(master_key)

    header, aad = _build_header_bytes(
        cred_fields=cred_fields,
        key_id=key_id,
        segment_size=segment_size,
        hkdf_salt=hkdf_salt,
        nonce_prefix=nonce_prefix,
    )
    aesgcm = AESGCM(_derive_content_key(master_key, hkdf_salt, aad))

    def seal(segment: bytes, index: int, last: bool) -> bytes:
        if index >= 2**32 - 1:  # pragma: no cover - 4 PiB at 1 MiB segments
            raise MemocypherError("Input exceeds the maximum supported size.")
        return aesgcm.encrypt(_segment_nonce(nonce_prefix, index, last), segment, None)

    writer = SealingWriter(dst, segment_size, seal)
    dst.write(header)
    return writer


def decrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    credential: Credential,
    *,
    progress: ProgressFn | None = None,
    cancel: CancelFn | None = None,
) -> None:
    """Decrypt ``src`` into ``dst`` (both open binary file objects)."""

    header = read_header(src)
    master_key = credential.master_key_for_decrypt(header)
    aesgcm = AESGCM(_derive_content_key(master_key, header.hkdf_salt, header.aad))

    def unseal(segment: bytes, index: int, last: bool) -> bytes:
        return aesgcm.decrypt(_segment_nonce(header.nonce_prefix, index, last), segment, None)

    open_segments(src, dst, header.segment_size, unseal, progress=progress, cancel=cancel)


def decrypt_legacy_stream(src: BinaryIO, dst: BinaryIO, fernet_key: bytes) -> None:
    """Decrypt a legacy whole-file Fernet ``.enc`` blob.

    Fernet has no streaming mode, so the entire file is loaded into memory.
    """

    from cryptography.fernet import Fernet, InvalidToken

    try:
        fernet = Fernet(fernet_key.strip())
    except Exception as exc:  # noqa: BLE001 - library raises bare ValueError/binascii
        raise WrongCredentialError("Not a valid legacy Fernet key.") from exc
    data = src.read()
    try:
        plaintext = fernet.decrypt(data)
    except InvalidToken as exc:
        raise IntegrityError(
            "Legacy decryption failed: wrong key or the file is corrupted."
        ) from exc
    dst.write(plaintext)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _ct_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)
