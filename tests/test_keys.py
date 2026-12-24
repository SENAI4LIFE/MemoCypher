from __future__ import annotations

import base64
import io
import os
import stat

import pytest
from cryptography.fernet import Fernet

from memocypher import agefile, containers, crypto, keys
from memocypher.errors import CollisionError, KeyFileError

CONTAINER_MADE_BY_1_0_0 = base64.b64decode(
    "TUNZUEhFUjEAvXsiY3JlZCI6ImtleWZpbGUiLCJrZXlfaWQiOiJlNmEyZmEwZGYzZDc3YzUyIiwic3RyZWFtIjp7ImFs"
    "Z28iOiJBRVMtMjU2LUdDTS1IS0RGLVNUUkVBTSIsImhrZGZfc2FsdCI6Im0xSEJWTUpSWFdrbGNDbEQyK1RQUkE9PSIs"
    "Im5vbmNlX3ByZWZpeCI6IjIva0tCajNNVmc9PSIsInNlZ21lbnQiOjEwNDg1NzZ9LCJ2ZXJzaW9uIjoxfR0//M8zoBnL"
    "Ck9SLZCrUzzOaX+AJVlgPR78fF67dOHF"
)
SECRET = agefile.X25519Key(bytes(range(32))).secret_text


def test_generate_load_roundtrip(tmp_path):
    ref = keys.generate_keyfile(tmp_path / "fam", label="family photos")
    assert ref.path.name == "fam.mckey"
    assert ref.label == "family photos"
    cred = keys.load_credential(ref.path)
    assert cred.key_id == ref.key_id
    assert crypto.format_key_id(ref.key_id).count(" ") == 3


def test_key_file_is_an_identity_file_of_the_age_format(tmp_path):
    ref = keys.generate_keyfile(tmp_path / "k", label=" fam\u00edlia\nSilva\u2028")
    created, label, public, secret = ref.path.read_text(encoding="utf-8").split("\n")[:-1]
    assert created == f"# created: {ref.created}"
    assert label == "# label: fam\u00edlia Silva"
    assert public.startswith("# public key: age1pq1")
    assert secret.startswith("AGE-SECRET-KEY-PQ-1")
    assert public.endswith(f" {agefile.parse_secret_key(secret).public_text}")
    assert keys.read_key_ref(ref.path) == ref


@pytest.mark.skipif(os.name != "posix", reason="needs POSIX permissions")
def test_only_the_owner_may_read_a_new_key_file(tmp_path):
    ref = keys.generate_keyfile(tmp_path / "k")
    assert stat.S_IMODE(ref.path.stat().st_mode) == 0o600


def test_generate_refuses_silent_overwrite(tmp_path):
    first = keys.generate_keyfile(tmp_path / "k")
    with pytest.raises(CollisionError):
        keys.generate_keyfile(tmp_path / "k")
    assert keys.generate_keyfile(tmp_path / "k", overwrite=True).key_id != first.key_id


def test_key_file_of_another_program_is_accepted(tmp_path):
    path = tmp_path / "key.txt"
    path.write_text(f"# created: 2026-01-01T00:00:00Z\n\n{SECRET}\n")
    ref = keys.read_key_ref(path)
    assert ref.created == "2026-01-01T00:00:00Z"
    assert ref.credential.age_key.secret_text == SECRET


@pytest.mark.parametrize(
    "content, reason",
    [
        ("", "holds no key"),
        ("a shopping list\n", "holds no key"),
        (f"# {SECRET}\n", "holds no key"),
        (f"{SECRET}\n{SECRET}\n", "several keys"),
        (f"{SECRET[:-1]}\n", "not complete"),
        (f"{SECRET.replace('Q', 'P', 1)}\n", "wrong character"),
        ("AGE-PLUGIN-X-1\n", "not complete"),
    ],
)
def test_a_file_without_one_whole_key_is_rejected(tmp_path, content, reason):
    path = tmp_path / "k.mckey"
    path.write_text(content)
    with pytest.raises(KeyFileError, match=reason) as caught:
        keys.load_credential(path)
    assert SECRET[20:] not in str(caught.value)
    ref = keys.read_key_ref(path)
    assert not ref.ok and ref.credential is None and ref.kind == "unknown"


def test_key_file_of_version_1_0_0_still_loads(v1_keyfile):
    ref = keys.read_key_ref(v1_keyfile)
    assert (ref.kind, ref.key_id) == ("memocypher", "e6a2fa0df3d77c52")
    assert (ref.label, ref.created) == ("fam\u00edlia", "2026-12-24T20:34:00Z")
    out = io.BytesIO()
    crypto.decrypt_stream(io.BytesIO(CONTAINER_MADE_BY_1_0_0), out, ref.credential)
    assert out.getvalue() == b"written by 1.0.0"


@pytest.mark.parametrize("key", ["A" * 43, "A" * 40, "A" * 41, None])
def test_tampered_key_line_is_rejected(v1_keyfile, key):
    lines = v1_keyfile.read_text(encoding="utf-8").splitlines()
    lines[2:3] = [] if key is None else [f"key: {key}"]
    v1_keyfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(KeyFileError):
        keys.load_credential(v1_keyfile)


def test_keyfile_saved_with_a_byte_order_mark_still_loads(tmp_path, v1_keyfile):
    new = keys.generate_keyfile(tmp_path / "k", label="fam\u00edlia")
    for ref in (new, keys.read_key_ref(v1_keyfile)):
        ref.path.write_text(ref.path.read_text(encoding="utf-8"), encoding="utf-8-sig")
        assert keys.load_credential(ref.path).key_id == ref.key_id
        assert keys.read_key_ref(ref.path) == ref


def test_binary_file_named_as_a_key_is_rejected(tmp_path):
    path = tmp_path / "k.mckey"
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(KeyFileError):
        keys.load_credential(path)


def test_a_legacy_key_is_told_from_other_files_with_its_name(tmp_path):
    legacy, other = tmp_path / "old.key", tmp_path / "server.key"
    legacy.write_bytes(Fernet.generate_key() + b"\n")
    other.write_text("-----BEGIN PRIVATE KEY-----\n")
    assert keys.read_key_ref(legacy) == keys.KeyRef(legacy, None, kind="legacy-fernet")
    assert keys.read_key_ref(other).error


def test_keystore_finds_the_key_that_opens_a_container(tmp_path, v1_keyfile):
    made = [
        keys.generate_keyfile(tmp_path / "a", label="alpha"),
        keys.generate_keyfile(tmp_path / "nested" / "b", label="bravo"),
        keys.read_key_ref(v1_keyfile),
    ]
    store = keys.KeyStore([tmp_path])
    assert {r.display_name for r in store.scan()} == {"alpha", "bravo", "fam\u00edlia"}
    for number, ref in enumerate(made):
        sealed = tmp_path / f"{number}.sealed"
        containers.encrypt_file(v1_keyfile, sealed, ref.credential)
        assert store.match(containers.read_header(sealed)) == [ref]


def test_no_key_opens_a_damaged_header(tmp_path):
    ref = keys.generate_keyfile(tmp_path / "k")
    stanza = agefile.Stanza("mlkem768x25519", ("AAAA",), bytes(32))
    assert not ref.opens(agefile.Header((stanza,), b"", b""))


def test_keystore_reaches_every_root_when_one_is_large(tmp_path):
    large = tmp_path / "large"
    large.mkdir()
    for i in range(5):
        (large / f"{i}.txt").write_text("x")
    ref = keys.generate_keyfile(tmp_path / "home" / "k")
    store = keys.KeyStore([large, tmp_path / "home"])
    assert [r.path for r in store.scan(max_files=3)] == [ref.path]


def test_keystore_reports_bad_keyfile_without_crashing(tmp_path):
    (tmp_path / "broken.mckey").write_text("not a real key file")
    store = keys.KeyStore([tmp_path])
    refs = store.scan()
    assert len(refs) == 1
    assert not refs[0].ok
    assert refs[0].error
