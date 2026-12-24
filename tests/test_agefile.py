"""The age format, checked with its official test vectors.

Each file in ``vectors/age`` starts with lines that give the key and the
expected result, followed by an empty line and an age file.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import random
import zlib
from pathlib import Path

import pytest

from memocypher import agefile
from memocypher.errors import (
    IntegrityError,
    KeyFileError,
    UnsupportedFormatError,
    WrongCredentialError,
)

VECTORS = sorted((Path(__file__).parent / "vectors" / "age").iterdir())
ERRORS = {
    "armor failure": UnsupportedFormatError,
    "header failure": UnsupportedFormatError,
    "no match": WrongCredentialError,
    "HMAC failure": IntegrityError,
    "payload failure": IntegrityError,
}
SHARE_OF_LOW_ORDER = {"hybrid_identity", "hybrid_low_order"}

X25519_SECRET = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX"
X25519_PUBLIC = "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"
HYBRID_SECRET = "AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR"
HYBRID_PUBLIC_SHA256 = "a091dd7e0ee9d62b75173dcc98441a0424baa941e66a8776e570a4ae60ff61ea"

SEGMENT = agefile.SEGMENT_SIZE
SIZES = [0, 1, SEGMENT - 1, SEGMENT, SEGMENT + 1, 2 * SEGMENT, 3 * SEGMENT + 7]


def _encrypt(data: bytes, key: agefile.Key) -> bytes:
    out = io.BytesIO()
    with agefile.sealing_writer(out, key) as container:
        container.write(data)
    return out.getvalue()


def _decrypt(blob: bytes, key: agefile.Key) -> bytes:
    out = io.BytesIO()
    agefile.decrypt_stream(io.BytesIO(blob), out, key)
    return out.getvalue()


@pytest.fixture(params=["passphrase", "x25519", "hybrid"])
def key(request) -> agefile.Key:
    if request.param == "passphrase":
        return agefile.Passphrase(["correct horse battery staple"], work_factor=4)
    if request.param == "x25519":
        return agefile.X25519Key(os.urandom(32))
    return agefile.HybridKey.generate()


@pytest.mark.parametrize("path", VECTORS, ids=lambda path: path.name)
def test_official_vector(path):
    """Decrypt a file with the first key given for it, and compare the result.

    Files stored as text (armor) are refused, whatever they contain. The
    cryptography library reports a hybrid share of low order like a key that
    does not match. What was decrypted before a failure is not compared, because
    the program throws it away.
    """

    head, _, data = path.read_bytes().partition(b"\n\n")
    fields: dict[str, str] = {}
    for line in head.decode().splitlines():
        fields.setdefault(*line.split(": ", 1))
    if "compressed" in fields:
        data = zlib.decompress(data)
    if "passphrase" in fields:
        key = agefile.Passphrase([fields["passphrase"]])
    else:
        key = agefile.parse_secret_key(fields.get("identity", X25519_SECRET))

    expected = fields["expect"]
    if "armored" in fields:
        expected = "armor failure"
    elif path.name in SHARE_OF_LOW_ORDER:
        expected = "no match"
    if expected == "success":
        assert hashlib.sha256(_decrypt(data, key)).hexdigest() == fields["payload"]
    else:
        with pytest.raises(ERRORS[expected]):
            _decrypt(data, key)


@pytest.mark.parametrize("size", SIZES)
def test_roundtrip(size, key):
    data = os.urandom(size)
    blob = _encrypt(data, key)
    assert blob.startswith(agefile.MAGIC)
    assert _decrypt(blob, key) == data


def test_every_file_gets_its_own_key_and_salt(key):
    first, second = (_encrypt(b"same data", key) for _ in range(2))
    headers = [agefile.read_header(io.BytesIO(blob)) for blob in (first, second)]
    assert headers[0].stanzas[0].args != headers[1].stanzas[0].args
    assert agefile.unwrap(headers[0], key) != agefile.unwrap(headers[1], key)
    assert first[-25:] != second[-25:]


def test_another_key_does_not_open_the_file(key):
    others = [
        agefile.Passphrase(["correct horse battery stapler"], work_factor=4),
        agefile.X25519Key(os.urandom(32)),
        agefile.HybridKey.generate(),
    ]
    blob = _encrypt(b"data", key)
    for other in others:
        with pytest.raises(WrongCredentialError):
            _decrypt(blob, other)


def test_every_spelling_of_a_passphrase_is_tried():
    blob = _encrypt(b"data", agefile.Passphrase(["second"], work_factor=4))
    assert _decrypt(blob, agefile.Passphrase(["first", "second"])) == b"data"


def test_header_tells_a_passphrase_from_a_key(key):
    header = agefile.read_header(io.BytesIO(_encrypt(b"", key)))
    assert header.is_passphrase == isinstance(key, agefile.Passphrase)
    assert header.cred == ("passphrase" if header.is_passphrase else "keyfile")


def test_a_changed_header_is_noticed(key):
    blob = _encrypt(b"data", key)
    extra = agefile.Stanza("example.com/other", ("argument",), b"x" * 48).encode()
    changed = agefile.MAGIC + extra + blob[len(agefile.MAGIC) :]
    error = UnsupportedFormatError if isinstance(key, agefile.Passphrase) else IntegrityError
    with pytest.raises(error):
        _decrypt(changed, key)


def test_random_damage_raises_only_the_documented_errors(key):
    rng = random.Random(1)
    blob = _encrypt(b"data", key)
    for _ in range(300):
        damaged = bytearray(blob)
        for _ in range(rng.randint(1, 3)):
            damaged[rng.randrange(len(blob))] = rng.randrange(256)
        with contextlib.suppress(UnsupportedFormatError, IntegrityError, WrongCredentialError):
            _decrypt(bytes(damaged[: rng.randint(0, len(blob))]), key)


@pytest.mark.parametrize("work_factor", ["21", "63", "9" * 5000])
def test_a_passphrase_file_cannot_ask_for_an_unreasonable_cost(work_factor, monkeypatch):
    monkeypatch.setattr(agefile, "Scrypt", None)
    stanza = agefile.Stanza("scrypt", ("A" * 22, work_factor), bytes(32))
    with pytest.raises(UnsupportedFormatError, match="work factor"):
        agefile.Passphrase(["x"]).unwrap(stanza)


def test_an_endless_header_is_given_up():
    stanza = agefile.Stanza("example.com/other", (), bytes(1000)).encode()
    for header in (stanza * 2000, b"-> " + b"x" * (2 << 20)):
        source = io.BytesIO(agefile.MAGIC + header)
        with pytest.raises(UnsupportedFormatError, match="too long"):
            agefile.read_header(source)
        assert source.tell() <= (1 << 20) + len(agefile.MAGIC)


@pytest.mark.parametrize(
    "start, message",
    [
        (b"", "Not an age file"),
        (b"\x00" * 100, "Not an age file"),
        (b"age-encryption.org/v2\n", "version"),
        (b"-----BEGIN AGE ENCRYPTED FILE-----\n", "armor"),
    ],
)
def test_other_files_are_named(start, message):
    with pytest.raises(UnsupportedFormatError, match=message):
        agefile.read_header(io.BytesIO(start))


def test_keys_are_written_as_in_the_specification():
    x25519 = agefile.parse_secret_key(X25519_SECRET)
    assert (x25519.secret_text, x25519.public_text) == (X25519_SECRET, X25519_PUBLIC)
    hybrid = agefile.parse_secret_key(HYBRID_SECRET)
    assert hybrid.secret_text == HYBRID_SECRET
    assert hashlib.sha256(hybrid.public_text.encode()).hexdigest() == HYBRID_PUBLIC_SHA256


@pytest.mark.parametrize(
    "text",
    [
        "",
        "AGE-SECRET-KEY-1",
        X25519_SECRET.lower(),
        X25519_SECRET.capitalize(),
        X25519_SECRET[:-1],
        X25519_SECRET.replace("GFPQ4", "GFQP4"),
        X25519_SECRET.replace("Y", "B", 1),
        HYBRID_SECRET.replace("K", "\u212a", 1),
        X25519_PUBLIC.upper(),
        X25519_PUBLIC,
    ],
)
def test_a_damaged_key_is_refused(text):
    with pytest.raises(KeyFileError):
        agefile.parse_secret_key(text)
