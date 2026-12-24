from __future__ import annotations

from pathlib import Path

import pytest

from memocypher import containers, keys, scanner
from memocypher.errors import MemocypherError


def test_scan_buckets(sample_tree, keyfile_credential):
    containers.encrypt_file(
        sample_tree / "notes.txt", sample_tree / "notes.txt.mcz", keyfile_credential
    )
    keys.generate_keyfile(sample_tree / "fam")

    ws = scanner.scan(sample_tree)

    def names(entries):
        return {e.name for e in entries}

    assert "notes.txt.mcz" in names(ws.encrypted)
    assert "notes.txt" in names(ws.plaintext)
    assert "fam.mckey" not in names(ws.plaintext)
    assert "fam.mckey" in names(ws.keyfiles)
    assert "sub" in names(ws.folders)
    assert "inner.md" in names(ws.plaintext)


def test_scan_non_recursive(sample_tree):
    ws = scanner.scan(sample_tree, recursive=False)
    assert "inner.md" not in {e.name for e in ws.plaintext}


def test_encrypted_entry_exposes_key_id(sample_tree, keyfile_credential):
    containers.encrypt_file(
        sample_tree / "photo.raw", sample_tree / "photo.raw.mcz", keyfile_credential
    )
    ws = scanner.scan(sample_tree)
    entry = next(e for e in ws.encrypted if e.name == "photo.raw.mcz")
    assert entry.cred_type == "keyfile"
    assert entry.key_id == keyfile_credential.key_id


def test_key_ref_for_links_entry_to_keyfile(sample_tree):
    ref = keys.generate_keyfile(sample_tree / "fam")
    cred = keys.load_credential(ref.path)
    containers.encrypt_file(sample_tree / "notes.txt", sample_tree / "notes.txt.mcz", cred)
    ws = scanner.scan(sample_tree)
    entry = next(e for e in ws.encrypted if e.name == "notes.txt.mcz")
    linked = ws.key_ref_for(entry)
    assert [r.path for r in linked] == [ref.path]


def test_filter(sample_tree):
    ws = scanner.scan(sample_tree)
    filtered = ws.filter("photo")
    assert {e.name for e in filtered.plaintext} == {"photo.raw"}
    assert filtered.plaintext and not filtered.folders


def test_scan_survives_entries_it_may_not_read(sample_tree, monkeypatch, lock_folder):
    (sample_tree / "locked.mcz").write_bytes(b"x")
    lock_folder(sample_tree / "sub")

    def deny(path):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(scanner, "read_header", deny)
    ws = scanner.scan(sample_tree)
    assert {e.name for e in ws.plaintext} == {"notes.txt", "photo.raw"}
    assert [e.cred_type for e in ws.encrypted] == ["unreadable"]
    assert "Permission denied" in ws.encrypted[0].container_error


def test_scan_survives_a_folder_it_may_not_search(unsearchable):
    ws = scanner.scan(unsearchable.parent)
    assert [e.name for e in ws.folders] == ["unsearchable"]
    assert not ws.plaintext and not ws.keyfiles and not ws.key_refs


def test_date_the_system_cannot_convert_is_left_blank():
    assert scanner.FileEntry(Path("odd.txt"), 0, 1e18, "plaintext").modified_str == ""


def test_scan_reports_an_unreadable_root(tmp_path, monkeypatch):
    def deny(_self):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(type(tmp_path), "iterdir", deny)
    with pytest.raises(MemocypherError, match="not readable"):
        scanner.scan(tmp_path)


@pytest.mark.parametrize("content", [b"MCYPHER1\x00\x05not json", b"MCYPHER1\x00\x02{\xff"])
def test_unreadable_container_is_flagged(sample_tree, content):
    (sample_tree / "bogus.mcz").write_bytes(content)
    ws = scanner.scan(sample_tree)
    entry = next(e for e in ws.encrypted if e.name == "bogus.mcz")
    assert entry.container_error
    assert entry.cred_type == "unreadable"
