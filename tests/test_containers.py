from __future__ import annotations

import os

import pytest

from memocypher import agefile, containers, crypto
from memocypher.crypto import ContainerFormat
from memocypher.errors import UnsupportedFormatError, WrongCredentialError


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "letter.txt"
    path.write_bytes(os.urandom(200_000))
    return path


@pytest.mark.parametrize(
    "options, header_type",
    [
        ({}, agefile.Header),
        ({"container_format": ContainerFormat.AGE}, agefile.Header),
        ({"container_format": ContainerFormat.MCZ}, crypto.ContainerHeader),
    ],
)
def test_a_container_is_recognised_whatever_its_name(
    tmp_path, source, fast_scrypt, options, header_type
):
    sealed = tmp_path / "sealed"
    containers.encrypt_file(
        source, sealed, crypto.PassphraseCredential("caf\u00e9", fast_scrypt, **options)
    )
    assert containers.looks_like_container(sealed)
    assert isinstance(containers.read_header(sealed), header_type)

    typed_elsewhere = crypto.PassphraseCredential("cafe\u0301", fast_scrypt)
    containers.decrypt_file(sealed, tmp_path / "back", typed_elsewhere)
    assert (tmp_path / "back").read_bytes() == source.read_bytes()
    with pytest.raises(WrongCredentialError):
        containers.decrypt_file(
            sealed, tmp_path / "no", crypto.PassphraseCredential("cafe", fast_scrypt)
        )
    assert not (tmp_path / "no").exists()


def test_a_version_1_key_file_cannot_open_an_age_file(
    tmp_path, source, passphrase_credential, keyfile_credential
):
    sealed = tmp_path / "letter.txt.age"
    containers.encrypt_file(source, sealed, passphrase_credential)
    with pytest.raises(WrongCredentialError, match="only"):
        containers.decrypt_file(sealed, tmp_path / "back", keyfile_credential)


@pytest.mark.parametrize("content", [b"", b"age", b"MCYPHER", b"age-encryption is easy"])
def test_other_files_are_not_containers(tmp_path, content):
    path = tmp_path / "notes.age"
    path.write_bytes(content)
    assert not containers.looks_like_container(path)
    with pytest.raises(UnsupportedFormatError, match="Not a container"):
        containers.read_header(path)


@pytest.mark.parametrize(
    "content, reason",
    [
        (b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n", "armor"),
        (b"age-encryption.org/v2\n", "version"),
    ],
)
def test_an_age_file_of_another_kind_is_named_as_such(tmp_path, content, reason):
    path = tmp_path / "notes.age"
    path.write_bytes(content)
    assert containers.looks_like_container(path)
    with pytest.raises(UnsupportedFormatError, match=reason):
        containers.read_header(path)


def test_a_missing_file_is_no_container(tmp_path):
    assert not containers.looks_like_container(tmp_path / "missing.age")
