from __future__ import annotations

import errno
import os
import tempfile
import zipfile

import pytest
from cryptography.fernet import Fernet

from memocypher import batch, containers, crypto, fsops
from memocypher.batch import ItemFinished, ItemProgress, ItemStatus, JobKind


def _sources(tmp_path, n=3):
    paths = []
    for i in range(n):
        p = tmp_path / f"f{i}.dat"
        p.write_bytes(os.urandom(1000 + i))
        paths.append(p)
    return paths


def test_encrypt_then_decrypt_roundtrip(tmp_path, keyfile_credential):
    sources = _sources(tmp_path)
    originals = {p.name: p.read_bytes() for p in sources}

    jobs, skipped = batch.plan_encrypt(sources, keyfile_credential, out_dir=tmp_path / "enc")
    assert not skipped
    summary = batch.run(jobs)
    assert summary.success and summary.ok_count == 3

    sealed = sorted((tmp_path / "enc").glob("*.mcz"))
    djobs, dskipped = batch.plan_decrypt(sealed, keyfile_credential, out_dir=tmp_path / "dec")
    assert not dskipped
    dsummary = batch.run(djobs)
    assert dsummary.success

    for name, data in originals.items():
        assert (tmp_path / "dec" / name).read_bytes() == data


@pytest.mark.parametrize("container_format", crypto.ContainerFormat)
def test_the_credential_decides_the_suffix_of_the_output(tmp_path, fast_scrypt, container_format):
    credential = crypto.PassphraseCredential(
        "right", fast_scrypt, container_format=container_format
    )
    folder = tmp_path / "album"
    folder.mkdir()
    src = _sources(tmp_path, 1)[0]
    jobs, _ = batch.plan_encrypt([src, folder], credential, out_dir=tmp_path / "out")
    assert batch.run(jobs).success
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        f"album.zip.{container_format}", f"f0.dat.{container_format}"
    ]


def test_a_container_name_with_other_content_is_skipped(tmp_path, passphrase_credential):
    contents = {
        "notes.age": b"notes about the age of the house",
        "other.enc": b"Salted__",
        "old.enc": Fernet(Fernet.generate_key()).encrypt(b"payload"),
    }
    for name, content in contents.items():
        (tmp_path / name).write_bytes(content)
    jobs, skipped = batch.plan_decrypt(
        [tmp_path / name for name in contents], passphrase_credential
    )
    assert not jobs
    assert [s.reason for s in skipped] == [
        "not a container that MemoCypher can read",
        "not a container that MemoCypher can read",
        "legacy whole-file .enc container; pass a legacy .key",
    ]


def test_delete_source_only_on_success(tmp_path, keyfile_credential):
    sources = _sources(tmp_path, 2)
    jobs, _ = batch.plan_encrypt(
        sources, keyfile_credential, out_dir=tmp_path / "enc", delete_source=True
    )
    batch.run(jobs)
    for p in sources:
        assert not p.exists()


def test_source_is_kept_when_the_output_did_not_reach_the_disk(
    tmp_path, keyfile_credential, monkeypatch
):
    def fail(_fd):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(fsops, "_fsync", fail)
    src = _sources(tmp_path, 1)[0]
    jobs, _ = batch.plan_encrypt([src], keyfile_credential, delete_source=True)
    summary = batch.run(jobs)
    assert summary.failed_count == 1
    assert list(tmp_path.iterdir()) == [src]


def test_source_that_cannot_be_deleted_is_reported(tmp_path, keyfile_credential, monkeypatch):
    def fail(path):
        raise PermissionError(errno.EACCES, "Permission denied", str(path))

    monkeypatch.setattr(fsops, "delete_file", fail)
    src = _sources(tmp_path, 1)[0]
    jobs, _ = batch.plan_encrypt([src], keyfile_credential, delete_source=True)
    summary = batch.run(jobs)
    assert summary.ok_count == 1
    assert [s.path for s in summary.skipped] == [src]
    assert "source not deleted" in summary.skipped[0].reason


def test_the_target_of_a_link_is_not_deleted(tmp_path, keyfile_credential, symlink):
    src = _sources(tmp_path, 1)[0]
    enc = tmp_path / "f0.dat.mcz"
    containers.encrypt_file(src, enc, keyfile_credential)
    key = Fernet.generate_key()
    old = tmp_path / "old.enc"
    old.write_bytes(Fernet(key).encrypt(b"payload"))
    for name, target in (("plain", src), ("sealed.mcz", enc), ("legacy.enc", old)):
        symlink(tmp_path / name, target)
    options = {"out_dir": tmp_path / "out", "delete_source": True}
    jobs, kept = batch.plan_encrypt([tmp_path / "plain"], keyfile_credential, **options)
    more_jobs, more_kept = batch.plan_decrypt(
        [tmp_path / "sealed.mcz", tmp_path / "legacy.enc"], keyfile_credential, legacy_key=key,
        **options,
    )
    assert batch.run(jobs + more_jobs).ok_count == 3
    kept += more_kept
    assert [s.path for s in kept] == [src, enc, old]
    assert all("through a link" in s.reason and s.path.exists() for s in kept)


def test_one_failure_does_not_abort_batch(tmp_path, keyfile_credential):
    good = tmp_path / "good.mcz"
    containers.encrypt_file(_sources(tmp_path, 1)[0], good, keyfile_credential)
    bad = tmp_path / "bad.mcz"
    bad.write_bytes(crypto.MAGIC + b"\x00\x04junk")

    jobs, _ = batch.plan_decrypt([good, bad], keyfile_credential, out_dir=tmp_path / "out")
    summary = batch.run(jobs)
    assert summary.ok_count == 1


def test_wrong_credential_fails_that_item_only(tmp_path):
    cred_a = crypto.KeyFileCredential(os.urandom(32))
    cred_b = crypto.KeyFileCredential(os.urandom(32))
    src = _sources(tmp_path, 1)[0]
    enc = tmp_path / "x.mcz"
    containers.encrypt_file(src, enc, cred_a)

    jobs, _ = batch.plan_decrypt([enc], cred_b, out_dir=tmp_path / "out")
    summary = batch.run(jobs)
    assert summary.failed_count == 1
    assert summary.results[0].wrong_credential
    assert not (tmp_path / "out" / "x").exists()


def test_collision_error_is_reported_as_skip(tmp_path, keyfile_credential):
    src = _sources(tmp_path, 1)[0]
    (tmp_path / "f0.dat.mcz").write_bytes(b"already here")
    jobs, skipped = batch.plan_encrypt([src], keyfile_credential)
    assert not jobs
    assert skipped and skipped[0].collision
    non_collision = batch.plan_encrypt([tmp_path / "missing.txt"], keyfile_credential)[1]
    assert non_collision and not non_collision[0].collision


def test_collision_rename_in_plan(tmp_path, keyfile_credential):
    src = _sources(tmp_path, 1)[0]
    (tmp_path / "f0.dat.mcz").write_bytes(b"already here")
    jobs, skipped = batch.plan_encrypt(
        [src], keyfile_credential, collision=fsops.CollisionPolicy.RENAME
    )
    assert not skipped
    assert jobs[0].dst.name == "f0 (2).dat.mcz"


def test_a_link_gives_its_name_to_the_output(tmp_path, keyfile_credential, symlink):
    src = _sources(tmp_path, 1)[0]
    enc = tmp_path / "out" / "budget.dat.mcz"
    symlink(tmp_path / "budget.dat", src)
    symlink(tmp_path / "vault.mcz", enc)
    jobs, _ = batch.plan_encrypt(
        [tmp_path / "budget.dat"], keyfile_credential, out_dir=enc.parent
    )
    assert batch.run(jobs).success and enc.is_file()
    jobs, _ = batch.plan_decrypt(
        [tmp_path / "vault.mcz"], keyfile_credential, out_dir=enc.parent
    )
    assert batch.run(jobs).success
    assert (enc.parent / "vault").read_bytes() == src.read_bytes()


@pytest.mark.parametrize("kind", ["file", "folder", "container", "legacy"])
def test_output_that_appears_after_planning_is_not_overwritten(tmp_path, keyfile_credential, kind):
    options = {"out_dir": tmp_path / "out", "delete_source": True}
    src = _sources(tmp_path, 1)[0]
    if kind == "folder":
        folder = tmp_path / "folder"
        folder.mkdir()
        jobs, _ = batch.plan_encrypt([folder], keyfile_credential, **options)
    elif kind == "container":
        enc = tmp_path / "f0.dat.mcz"
        containers.encrypt_file(src, enc, keyfile_credential)
        jobs, _ = batch.plan_decrypt([enc], keyfile_credential, **options)
    elif kind == "legacy":
        key = Fernet.generate_key()
        enc = tmp_path / "old.enc"
        enc.write_bytes(Fernet(key).encrypt(b"payload"))
        jobs, _ = batch.plan_decrypt([enc], None, legacy_key=key, **options)
    else:
        jobs, _ = batch.plan_encrypt([src], keyfile_credential, **options)

    jobs[0].dst.parent.mkdir()
    jobs[0].dst.write_bytes(b"written meanwhile")
    summary = batch.run(jobs)
    assert summary.failed_count == 1
    assert "already exists" in summary.results[0].message
    assert jobs[0].dst.read_bytes() == b"written meanwhile"
    assert jobs[0].src.exists()


def test_overwrite_policy_replaces_the_output(tmp_path, keyfile_credential):
    src = _sources(tmp_path, 1)[0]
    enc = tmp_path / "f0.dat.mcz"
    enc.write_bytes(b"already here")
    jobs, skipped = batch.plan_encrypt(
        [src], keyfile_credential, collision=fsops.CollisionPolicy.OVERWRITE
    )
    assert not skipped
    assert batch.run(jobs).success
    assert containers.read_header(enc).key_id == keyfile_credential.key_id


def test_two_inputs_same_output_name_do_not_both_win(tmp_path, keyfile_credential):
    a = tmp_path / "a" / "dup.txt"
    b = tmp_path / "b" / "dup.txt"
    a.parent.mkdir()
    b.parent.mkdir()
    a.write_text("A")
    b.write_text("B")
    jobs, skipped = batch.plan_encrypt(
        [a, b], keyfile_credential, out_dir=tmp_path / "out",
        collision=fsops.CollisionPolicy.RENAME,
    )
    dests = {j.dst.name for j in jobs}
    assert dests == {"dup.txt.mcz", "dup (2).txt.mcz"}


@pytest.mark.parametrize("names", [("A.txt", "a.txt"), ("caf\u00e9.txt", "cafe\u0301.txt")])
@pytest.mark.parametrize("drive_tells_them_apart", [True, False])
def test_a_run_never_replaces_its_own_output(
    tmp_path, keyfile_credential, names, drive_tells_them_apart
):
    jobs = []
    for folder, name in zip(("one", "two"), names, strict=True):
        source = tmp_path / folder / name
        source.parent.mkdir()
        source.write_text(folder)
        jobs += batch.plan_encrypt(
            [source], keyfile_credential, out_dir=tmp_path / "out", delete_source=True,
            collision=fsops.CollisionPolicy.OVERWRITE,
        )[0]
    first, second = (job.dst for job in jobs)

    def link_them(event):
        if isinstance(event, ItemFinished) and event.index == 0 and not second.exists():
            os.link(first, second)

    summary = batch.run(jobs, on_event=None if drive_tells_them_apart else link_them)
    containers.decrypt_file(first, tmp_path / "back", keyfile_credential)
    assert (tmp_path / "back").read_text() == "one"
    if first.samefile(second):
        assert [r.status for r in summary.results] == [ItemStatus.OK, ItemStatus.FAILED]
        assert "another file of this run" in summary.results[1].message
        assert jobs[1].src.read_text() == "two"
    else:
        assert drive_tells_them_apart and summary.success


def test_cancel_stops_remaining_jobs(tmp_path, keyfile_credential):
    sources = _sources(tmp_path, 5)
    jobs, _ = batch.plan_encrypt(sources, keyfile_credential, out_dir=tmp_path / "enc")

    calls = {"n": 0}

    def cancel_after_two():
        calls["n"] += 1
        return calls["n"] > 2

    finished: list = []
    summary = batch.run(
        jobs,
        cancel_check=cancel_after_two,
        on_event=lambda e: finished.append(e) if isinstance(e, ItemFinished) else None,
    )
    assert summary.cancelled
    assert summary.cancelled_count >= 1
    assert summary.ok_count < 5
    assert len(finished) == len(jobs)
    assert any(f.result.status is ItemStatus.CANCELLED for f in finished)


def test_encrypt_folder_as_archive_roundtrip(tmp_path, keyfile_credential):
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "src" / "main.py").write_text("print('hi')\n")
    (project / "README.md").write_text("# project\n")
    (project / "data.bin").write_bytes(os.urandom(5000))

    jobs, skipped = batch.plan_encrypt([project], keyfile_credential, out_dir=tmp_path / "out")
    assert not skipped
    assert jobs[0].kind is JobKind.ENCRYPT_ARCHIVE
    assert jobs[0].dst.name == "project.zip.mcz"

    summary = batch.run(jobs)
    assert summary.success
    container = tmp_path / "out" / "project.zip.mcz"
    assert container.is_file()
    assert not list(tmp_path.rglob("*.zip"))

    djobs, _ = batch.plan_decrypt([container], keyfile_credential, out_dir=tmp_path / "back")
    assert batch.run(djobs).success
    restored_zip = tmp_path / "back" / "project.zip"
    with zipfile.ZipFile(restored_zip) as zf:
        zf.extractall(tmp_path / "unpacked")
    assert (tmp_path / "unpacked" / "src" / "main.py").read_text() == "print('hi')\n"
    assert (tmp_path / "unpacked" / "data.bin").read_bytes() == (project / "data.bin").read_bytes()


def test_archive_job_writes_nothing_readable(tmp_path, keyfile_credential, monkeypatch):
    folder = tmp_path / "project"
    folder.mkdir()
    secret = os.urandom(3_000_000)
    (folder / "secret.bin").write_bytes(secret)
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    progress = []

    def watch(event):
        if isinstance(event, ItemProgress):
            progress.append((event.done_bytes, event.total_bytes))
            assert not list(temp.iterdir())
            (partial,) = (tmp_path / "out").iterdir()
            assert partial.suffix == ".part"
            assert secret[:64] not in partial.read_bytes()

    jobs, _ = batch.plan_encrypt([folder], keyfile_credential, out_dir=tmp_path / "out")
    assert batch.run(jobs, on_event=watch).success
    assert len(progress) == 3
    assert progress[-1] == (len(secret), len(secret))
    assert [p.name for p in (tmp_path / "out").iterdir()] == ["project.zip.mcz"]


def test_archive_job_with_its_output_inside_the_folder(tmp_path, keyfile_credential):
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "f.txt").write_text("stored")
    jobs, _ = batch.plan_encrypt([folder], keyfile_credential, out_dir=folder / "vault")
    assert batch.run(jobs).success
    back = tmp_path / "project.zip"
    containers.decrypt_file(folder / "vault" / "project.zip.mcz", back, keyfile_credential)
    with zipfile.ZipFile(back) as zf:
        assert zf.namelist() == ["f.txt"]


def test_cancelled_archive_job_leaves_nothing_behind(tmp_path, keyfile_credential):
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "big.bin").write_bytes(os.urandom(3_000_000))
    jobs, _ = batch.plan_encrypt([folder], keyfile_credential, out_dir=tmp_path / "out")
    begun = []
    summary = batch.run(
        jobs,
        on_event=lambda e: begun.append(e) if isinstance(e, ItemProgress) else None,
        cancel_check=lambda: bool(begun),
    )
    assert summary.cancelled_count == 1
    assert not list((tmp_path / "out").iterdir())


def test_archive_job_fails_when_part_of_the_folder_is_unreadable(
    tmp_path, keyfile_credential, lock_folder
):
    folder = tmp_path / "project"
    (folder / "private").mkdir(parents=True)
    (folder / "f.txt").write_text("readable")
    lock_folder(folder / "private")
    jobs, _ = batch.plan_encrypt([folder], keyfile_credential)
    summary = batch.run(jobs)
    assert summary.failed_count == 1
    assert "private" in summary.results[0].message
    assert not jobs[0].dst.exists()


def test_archive_job_reports_what_it_left_out(tmp_path, keyfile_credential, symlink):
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "f.txt").write_text("stored")
    symlink(folder / "photos", tmp_path)
    jobs, skipped = batch.plan_encrypt([folder], keyfile_credential)
    assert not skipped
    summary = batch.run(jobs)
    assert summary.ok_count == 1
    assert [s.reason for s in summary.skipped] == ["left out photos: link to a folder"]


def test_archive_job_keeps_the_folder_and_says_so(tmp_path, keyfile_credential):
    folder = tmp_path / "keepme"
    folder.mkdir()
    (folder / "f.txt").write_text("stay")
    jobs, skipped = batch.plan_encrypt(
        [folder], keyfile_credential, out_dir=tmp_path / "out", delete_source=True
    )
    assert jobs[0].delete_source is False
    assert [s.path for s in skipped] == [folder]
    assert "source not deleted" in skipped[0].reason
    batch.run(jobs)
    assert folder.is_dir() and (folder / "f.txt").exists()


def test_legacy_job_planned_when_legacy_key_supplied(tmp_path):
    key = Fernet.generate_key()
    blob = Fernet(key).encrypt(b"payload")
    enc = tmp_path / "old.enc"
    enc.write_bytes(blob)
    keyfile = tmp_path / "old.key"
    keyfile.write_bytes(key)

    jobs, skipped = batch.plan_decrypt(
        [enc], None, out_dir=tmp_path / "out", legacy_key=key
    )
    assert jobs and jobs[0].kind is JobKind.DECRYPT_LEGACY
    summary = batch.run(jobs)
    assert summary.success
    assert (tmp_path / "out" / "old").read_bytes() == b"payload"
