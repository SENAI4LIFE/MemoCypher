from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import random
import struct

import pytest

from memocypher import containers, crypto, stream
from memocypher.errors import (
    IntegrityError,
    UnsupportedFormatError,
    WrongCredentialError,
)

COMPOSED = "cora\u00e7\u00e3o"
DECOMPOSED = "corac\u0327a\u0303o"
MADE_BY_1_0_0_WITH_DECOMPOSED = base64.b64decode(
    "TUNZUEhFUjEBD3siY3JlZCI6InBhc3NwaHJhc2UiLCJrZGYiOnsiYWxnbyI6InNjcnlwdCIsIm4iOjEwMjQsInAiOjEs"
    "InIiOjgsInNhbHQiOiJGNTJRdFFmNExPQ1JZcE8rMUQya3ZBPT0ifSwia2V5X2lkIjoiN2M3M2U1MjdlNjJkMGM2ZSIs"
    "InN0cmVhbSI6eyJhbGdvIjoiQUVTLTI1Ni1HQ00tSEtERi1TVFJFQU0iLCJoa2RmX3NhbHQiOiJKaENiejdTT0o1MTlS"
    "R0tkZ0V2QUZnPT0iLCJub25jZV9wcmVmaXgiOiJxbHZpcGtVMFlnPT0iLCJzZWdtZW50IjoxMDQ4NTc2fSwidmVyc2lv"
    "biI6MX1lUztaYYzANB6hOI6da01QDVU/sWtKf0Cg/w7c1SBeUw=="
)
MADE_BY_1_0_0_WITH_BYTE_ORDER_MARK = base64.b64decode(
    "TUNZUEhFUjEBD3siY3JlZCI6InBhc3NwaHJhc2UiLCJrZGYiOnsiYWxnbyI6InNjcnlwdCIsIm4iOjEwMjQsInAiOjEs"
    "InIiOjgsInNhbHQiOiJaaWhYejBGTU9zZlZvYTBlbEg2UzR3PT0ifSwia2V5X2lkIjoiMjJjNDE0NzJmY2ExNWQwNiIs"
    "InN0cmVhbSI6eyJhbGdvIjoiQUVTLTI1Ni1HQ00tSEtERi1TVFJFQU0iLCJoa2RmX3NhbHQiOiJqZzBCRGk5VC9sR3Nz"
    "U0ozUXJwZHN3PT0iLCJub25jZV9wcmVmaXgiOiJGK0J6NWZZN3F3PT0iLCJzZWdtZW50IjoxMDQ4NTc2fSwidmVyc2lv"
    "biI6MX06jyafZPgZHwSU1kRjuwCTbLHdJK6BGjJPWO46BQiENQ=="
)
SEGMENT = 256
SIZES = [0, 1, SEGMENT - 1, SEGMENT, SEGMENT + 1, 3 * SEGMENT, 5 * SEGMENT + 7]


def _encrypt(data: bytes, cred, segment=SEGMENT) -> bytes:
    out = io.BytesIO()
    with crypto.sealing_writer(out, cred, segment_size=segment) as container:
        container.write(data)
    return out.getvalue()


def _decrypt(blob: bytes, cred) -> bytes:
    out = io.BytesIO()
    crypto.decrypt_stream(io.BytesIO(blob), out, cred)
    return out.getvalue()


@pytest.mark.parametrize("size", SIZES)
def test_roundtrip_passphrase(size, passphrase_credential):
    data = os.urandom(size)
    assert _decrypt(_encrypt(data, passphrase_credential), passphrase_credential) == data


@pytest.mark.parametrize("size", SIZES)
def test_roundtrip_keyfile(size, keyfile_credential):
    data = os.urandom(size)
    assert _decrypt(_encrypt(data, keyfile_credential), keyfile_credential) == data


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("piece", [1, 100, SEGMENT, 3 * SEGMENT + 1])
def test_data_written_in_pieces_gives_the_same_segments(size, piece, keyfile_credential):
    data = os.urandom(size)
    out = io.BytesIO()
    with crypto.sealing_writer(out, keyfile_credential, segment_size=SEGMENT) as container:
        for start in range(0, size, piece):
            chunk = bytearray(data[start : start + piece])
            assert container.write(chunk) == len(chunk)
            chunk.clear()
    assert len(out.getvalue()) == len(_encrypt(data, keyfile_credential))
    assert _decrypt(out.getvalue(), keyfile_credential) == data


def test_a_container_that_was_not_completed_does_not_open(keyfile_credential):
    out = io.BytesIO()
    with (
        pytest.raises(OSError, match="gone"),
        crypto.sealing_writer(out, keyfile_credential, segment_size=SEGMENT) as container,
    ):
        container.write(os.urandom(3 * SEGMENT))
        raise OSError("the source is gone")
    with pytest.raises(IntegrityError):
        _decrypt(out.getvalue(), keyfile_credential)


def test_ciphertext_is_not_plaintext(keyfile_credential):
    data = b"the quick brown fox" * 50
    blob = _encrypt(data, keyfile_credential)
    assert data not in blob
    assert blob.startswith(crypto.MAGIC)


def test_wrong_passphrase_rejected(fast_scrypt):
    good = crypto.PassphraseCredential("open sesame", fast_scrypt)
    bad = crypto.PassphraseCredential("open sasame", fast_scrypt)
    blob = _encrypt(os.urandom(500), good)
    with pytest.raises(WrongCredentialError):
        _decrypt(blob, bad)


@pytest.mark.parametrize("typed", [COMPOSED, DECOMPOSED])
def test_accented_passphrase_opens_in_either_unicode_form(typed, fast_scrypt):
    reader = crypto.PassphraseCredential(typed, fast_scrypt)
    for written in (COMPOSED, DECOMPOSED):
        blob = _encrypt(b"data", crypto.PassphraseCredential(written, fast_scrypt))
        assert _decrypt(blob, reader) == b"data"
    assert _decrypt(MADE_BY_1_0_0_WITH_DECOMPOSED, reader) == b"written by 1.0.0"


def test_container_made_from_a_file_with_a_byte_order_mark_still_opens(fast_scrypt):
    reader = crypto.PassphraseCredential("senha")
    assert _decrypt(MADE_BY_1_0_0_WITH_BYTE_ORDER_MARK, reader) == b"written by 1.0.0"
    blob = _encrypt(b"data", crypto.PassphraseCredential(f"\ufeff{COMPOSED}", fast_scrypt))
    for typed in (COMPOSED, DECOMPOSED):
        assert _decrypt(blob, crypto.PassphraseCredential(typed, fast_scrypt)) == b"data"


@pytest.mark.parametrize(
    "change",
    [
        {"n": 1 << 21}, {"r": 128}, {"p": 9}, {"n": 100_000}, {"n": 1}, {"n": -2}, {"r": 0},
        {"p": 0}, {"n": 2, "r": 1 << 22}, {"n": 1 << 16, "r": 1}, {"r": 10**40},
    ],
)
def test_no_container_can_ask_for_an_unreasonable_cost(change):
    fields = {"n": 1 << 17, "r": 8, "p": 1, **change}
    with pytest.raises(UnsupportedFormatError):
        crypto.ScryptParams.from_dict({"algo": "scrypt", **fields})
    with pytest.raises(ValueError):
        crypto.ScryptParams(**fields)


def test_cost_can_be_raised_up_to_eight_times_the_default():
    raised = crypto.ScryptParams(n=1 << 20)
    assert crypto.ScryptParams.from_dict(raised.to_dict()) == raised


def test_one_derivation_serves_all_files_of_a_run(fast_scrypt, monkeypatch):
    calls = []
    derive = crypto.ScryptParams.derive
    monkeypatch.setattr(
        crypto.ScryptParams, "derive", lambda *args: calls.append(args) or derive(*args)
    )
    writer = crypto.PassphraseCredential("one run", fast_scrypt)
    blobs = [_encrypt(b"same data", writer) for _ in range(3)]
    assert len(calls) == 1
    reader = crypto.PassphraseCredential("one run", fast_scrypt)
    assert [_decrypt(blob, reader) for blob in blobs] == [b"same data"] * 3
    assert len(calls) == 2

    headers = [crypto.parse_header(blob) for blob in blobs]
    assert len({h.hkdf_salt for h in headers}) == 3
    next_run = crypto.parse_header(_encrypt(b"same data", reader))
    assert next_run.kdf["salt"] != headers[0].kdf["salt"]


def test_wrong_keyfile_rejected():
    blob = _encrypt(os.urandom(500), crypto.KeyFileCredential(os.urandom(32)))
    with pytest.raises(WrongCredentialError):
        _decrypt(blob, crypto.KeyFileCredential(os.urandom(32)))


def test_body_tamper_detected(keyfile_credential):
    blob = bytearray(_encrypt(os.urandom(1000), keyfile_credential))
    blob[-1] ^= 0x01
    with pytest.raises(IntegrityError):
        _decrypt(bytes(blob), keyfile_credential)


def test_header_tamper_detected(keyfile_credential):
    blob = bytearray(_encrypt(os.urandom(1000), keyfile_credential))
    idx = blob.index(b'"nonce_prefix"')
    blob[idx + 20] ^= 0x01
    with pytest.raises((IntegrityError, UnsupportedFormatError)):
        _decrypt(bytes(blob), keyfile_credential)


def test_truncation_of_final_segment_detected(keyfile_credential):
    blob = _encrypt(os.urandom(5 * SEGMENT), keyfile_credential)
    truncated = blob[: -(SEGMENT + 16)]
    with pytest.raises(IntegrityError):
        _decrypt(truncated, keyfile_credential)


def test_only_verified_segments_are_written_before_a_failure(keyfile_credential):
    data = os.urandom(3 * SEGMENT)
    blob = bytearray(_encrypt(data, keyfile_credential))
    blob[-1] ^= 0x01
    out = io.BytesIO()
    with pytest.raises(IntegrityError):
        crypto.decrypt_stream(io.BytesIO(bytes(blob)), out, keyfile_credential)
    assert out.getvalue() == data[: 2 * SEGMENT]


def test_segment_reorder_detected(keyfile_credential):
    blob = _encrypt(os.urandom(3 * SEGMENT), keyfile_credential)
    header = crypto.read_header(io.BytesIO(blob))
    body = blob[header.body_offset :]
    ct_seg = SEGMENT + 16
    seg0, seg1 = body[:ct_seg], body[ct_seg : 2 * ct_seg]
    swapped = blob[: header.body_offset] + seg1 + seg0 + body[2 * ct_seg :]
    with pytest.raises(IntegrityError):
        _decrypt(swapped, keyfile_credential)


def test_appended_segment_detected(keyfile_credential):
    blob = _encrypt(os.urandom(2 * SEGMENT), keyfile_credential)
    with pytest.raises(IntegrityError):
        _decrypt(blob + os.urandom(SEGMENT + 16), keyfile_credential)


def test_not_a_container():
    with pytest.raises(UnsupportedFormatError):
        crypto.read_header(io.BytesIO(b"just some bytes, not a container at all"))


def _with_header(body: bytes) -> bytes:
    return crypto.MAGIC + struct.pack(">H", len(body)) + body


@pytest.mark.parametrize("body", [b"{\xff}", b"[" * 8000, b"[]", b"1", b'"text"', b"{}"])
def test_header_that_is_not_the_expected_json_is_rejected(body):
    with pytest.raises(UnsupportedFormatError):
        crypto.parse_header(_with_header(body))


@pytest.mark.parametrize(
    "field, value",
    [
        ("version", float("inf")),
        ("key_id", "0123"),
        ("key_id", "ação56789abcdef0"),
        ("key_id", "\x1b[2J56789abcdef"),
        ("stream", None),
        ("stream", {"segment": 1, "hkdf_salt": 1, "nonce_prefix": ""}),
        ("kdf", ["scrypt"]),
        ("kdf", {"algo": "scrypt", "n": 4096, "r": 8, "p": 1}),
        ("kdf", {"algo": "scrypt", "n": 4096, "r": 8, "p": 1, "salt": 1}),
        ("kdf", {"algo": "scrypt", "n": float("inf"), "r": 8, "p": 1, "salt": ""}),
        ("kdf", {"algo": "scrypt", "n": 1 << 23, "r": 8, "p": 1, "salt": ""}),
    ],
)
def test_malformed_header_field_is_rejected(field, value, passphrase_credential):
    prefix = _encrypt(b"", passphrase_credential)
    header = json.loads(prefix[10 : crypto.parse_header(prefix).body_offset])
    crypto.parse_header(_with_header(json.dumps(header).encode()))
    header[field] = value
    with pytest.raises(UnsupportedFormatError):
        crypto.parse_header(_with_header(json.dumps(header).encode()))


def test_random_header_damage_raises_only_the_documented_error(
    passphrase_credential, keyfile_credential
):
    rng = random.Random(1)
    for credential in (passphrase_credential, keyfile_credential):
        blob = _encrypt(b"", credential)
        prefix = blob[: crypto.parse_header(blob).body_offset]
        for _ in range(3000):
            damaged = bytearray(prefix)
            for _ in range(rng.randint(1, 3)):
                damaged[rng.randrange(len(prefix))] = rng.randrange(256)
            with contextlib.suppress(UnsupportedFormatError):
                crypto.parse_header(bytes(damaged))


def test_key_id_is_stable_and_distinct():
    key = os.urandom(32)
    assert crypto.key_fingerprint(key) == crypto.key_fingerprint(key)
    assert crypto.key_fingerprint(key) != crypto.key_fingerprint(os.urandom(32))
    assert len(crypto.key_fingerprint(key)) == 16


def test_header_reports_credential_type(passphrase_credential, keyfile_credential):
    pp = crypto.read_header(io.BytesIO(_encrypt(b"x", passphrase_credential)))
    kf = crypto.read_header(io.BytesIO(_encrypt(b"x", keyfile_credential)))
    assert pp.is_passphrase and pp.kdf is not None
    assert kf.is_keyfile and kf.kdf is None
    assert kf.key_id == keyfile_credential.key_id


def test_streaming_uses_bounded_memory(keyfile_credential):
    """Encryption must not slurp the whole input; it reads a piece at a time."""

    reads: list[int] = []

    class SpyReader(io.RawIOBase):
        def __init__(self, data):
            self._buf = io.BytesIO(data)

        def readable(self):
            return True

        def read(self, size=-1):
            chunk = self._buf.read(size)
            reads.append(len(chunk))
            return chunk

    data = os.urandom(10 * SEGMENT)
    out = io.BytesIO()
    with crypto.sealing_writer(out, keyfile_credential, segment_size=SEGMENT) as container:
        stream.copy(SpyReader(data), container, SEGMENT)
    assert max(reads) <= SEGMENT
    assert _decrypt(out.getvalue(), keyfile_credential) == data


def test_file_helpers_are_atomic_on_failure(tmp_path, keyfile_credential):
    src = tmp_path / "in.bin"
    src.write_bytes(os.urandom(2000))
    enc = tmp_path / "in.bin.mcz"
    containers.encrypt_file(src, enc, keyfile_credential)

    blob = bytearray(enc.read_bytes())
    blob[-1] ^= 0xFF
    enc.write_bytes(bytes(blob))

    dst = tmp_path / "out.bin"
    with pytest.raises(IntegrityError):
        containers.decrypt_file(enc, dst, keyfile_credential)
    assert not dst.exists()
    assert not any(p.name.startswith(".out.bin") for p in tmp_path.iterdir())


def test_legacy_fernet_decrypt(tmp_path):
    from cryptography.fernet import Fernet

    key = Fernet.generate_key()
    token = Fernet(key).encrypt(b"legacy memocry payload")
    out = io.BytesIO()
    crypto.decrypt_legacy_stream(io.BytesIO(token), out, key)
    assert out.getvalue() == b"legacy memocry payload"

    with pytest.raises(IntegrityError):
        crypto.decrypt_legacy_stream(io.BytesIO(token), io.BytesIO(), Fernet.generate_key())
