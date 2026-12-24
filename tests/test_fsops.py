from __future__ import annotations

import contextlib
import errno
import os
import stat
from pathlib import Path

import pytest

from memocypher import fsops
from memocypher.errors import CollisionError


def test_atomic_writer_replaces_on_success(tmp_path):
    target = tmp_path / "data.bin"
    target.write_bytes(b"old")
    with fsops.atomic_writer(target) as fh:
        fh.write(b"new content")
    assert target.read_bytes() == b"new content"
    assert list(tmp_path.iterdir()) == [target]


def test_atomic_writer_leaves_original_on_error(tmp_path):
    target = tmp_path / "data.bin"
    target.write_bytes(b"original")
    with pytest.raises(RuntimeError), fsops.atomic_writer(target) as fh:
        fh.write(b"partial")
        raise RuntimeError("boom")
    assert target.read_bytes() == b"original"
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.parametrize("step", ["flush", "close"])
def test_atomic_writer_reports_an_error_the_system_delivers_late(tmp_path, monkeypatch, step):
    def fail(*_args):
        raise OSError(errno.ENOSPC, "No space left on device")

    def fdopen(fd, mode, open_fd=os.fdopen):
        handle = open_fd(fd, mode)
        close = handle.close
        handle.close = lambda: (close(), fail())
        return handle

    if step == "flush":
        monkeypatch.setattr(fsops, "_fsync", fail)
    else:
        monkeypatch.setattr(os, "fdopen", fdopen)
    target = tmp_path / "data.bin"
    target.write_bytes(b"original")
    with pytest.raises(OSError, match="No space left"), fsops.atomic_writer(target) as fh:
        fh.write(b"new content")
    assert target.read_bytes() == b"original"
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.skipif(os.name == "nt", reason="POSIX error codes")
def test_only_a_filesystem_without_fsync_is_forgiven(tmp_path, monkeypatch):
    def fail(code):
        def fsync(_fd):
            raise OSError(code, os.strerror(code))

        monkeypatch.setattr(os, "fsync", fsync)

    with open(tmp_path / "f", "wb") as fh:
        fail(errno.EINVAL)
        fsops._fsync(fh.fileno())
        fail(errno.EIO)
        with pytest.raises(OSError):
            fsops._fsync(fh.fileno())


@pytest.mark.skipif(os.name != "nt", reason="Windows system call")
def test_a_failed_flush_names_its_cause_on_windows(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"x")
    with open(path, "rb") as read_only, pytest.raises(PermissionError):
        fsops._fsync(read_only.fileno())


@pytest.mark.skipif(os.name != "posix", reason="only POSIX systems flush a folder")
@pytest.mark.parametrize(
    "code, reported", [(errno.EBADF, False), (errno.EACCES, False), (errno.EIO, True)]
)
def test_atomic_writer_when_the_folder_does_not_flush(tmp_path, monkeypatch, code, reported):
    def fsync(fd, flush=os.fsync):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(code, os.strerror(code))
        flush(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    target = tmp_path / "data.bin"
    outcome = pytest.raises(OSError) if reported else contextlib.nullcontext()
    with outcome, fsops.atomic_writer(target) as fh:
        fh.write(b"complete")
    assert target.read_bytes() == b"complete"
    assert list(tmp_path.iterdir()) == [target]


def test_atomic_writer_creates_parent_dirs(tmp_path):
    target = tmp_path / "a" / "b" / "c.txt"
    with fsops.atomic_writer(target) as fh:
        fh.write(b"hi")
    assert target.read_bytes() == b"hi"


def test_resolve_collision_error(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hi")
    with pytest.raises(CollisionError):
        fsops.resolve_collision(p, fsops.CollisionPolicy.ERROR)


def test_resolve_collision_skip(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hi")
    assert fsops.resolve_collision(p, fsops.CollisionPolicy.SKIP) is None


def test_resolve_collision_overwrite(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hi")
    assert fsops.resolve_collision(p, fsops.CollisionPolicy.OVERWRITE) == p


def test_resolve_collision_rename_sequence(tmp_path):
    (tmp_path / "x.txt").write_text("1")
    first = fsops.resolve_collision(tmp_path / "x.txt", fsops.CollisionPolicy.RENAME)
    assert first.name == "x (2).txt"
    first.write_text("2")
    second = fsops.resolve_collision(tmp_path / "x.txt", fsops.CollisionPolicy.RENAME)
    assert second.name == "x (3).txt"


def test_resolve_collision_rename_keeps_container_suffix(tmp_path):
    for suffix in (".age", ".mcz"):
        taken = tmp_path / f"report.pdf{suffix}"
        taken.write_text("1")
        renamed = fsops.resolve_collision(taken, fsops.CollisionPolicy.RENAME)
        assert renamed.name == f"report (2).pdf{suffix}"


def test_name_helpers():
    assert fsops.decrypted_name(Path("a/b/photo.jpg.age")) == "photo.jpg"
    assert fsops.decrypted_name(Path("PHOTO.JPG.MCZ")) == "PHOTO.JPG"
    assert fsops.decrypted_name(Path("legacy.enc")) == "legacy"
    assert fsops.decrypted_name(Path("mystery")).endswith(".decrypted")


def test_resolve_collision_custom_taken_predicate(tmp_path):
    p = tmp_path / "x.txt"
    reserved = {p, tmp_path / "x (2).txt"}
    got = fsops.resolve_collision(
        p, fsops.CollisionPolicy.RENAME, taken=lambda c: c in reserved
    )
    assert got.name == "x (3).txt"


def test_atomic_writer_is_seekable_for_zipfile(tmp_path):
    import zipfile

    target = tmp_path / "bundle.zip"
    with fsops.atomic_writer(target) as fh, zipfile.ZipFile(fh, "w") as zf:
        zf.writestr("hello.txt", b"hi there")
    with zipfile.ZipFile(target) as zf:
        assert zf.read("hello.txt") == b"hi there"


def test_delete_file(tmp_path):
    p = tmp_path / "gone.txt"
    p.write_text("bye")
    fsops.delete_file(p)
    assert not p.exists()
    fsops.delete_file(p)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_atomic_writer_sets_mode(tmp_path):
    target = tmp_path / "k.mckey"
    with fsops.atomic_writer(target, mode=0o600) as fh:
        fh.write(b"secret")
    assert (target.stat().st_mode & 0o777) == 0o600


def test_list_tree_accounts_for_every_entry(tmp_path, symlink, lock_folder):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "c.txt").write_text("c")
    root = tmp_path / "root"
    for folder in ("empty", "locked", "sub"):
        (root / folder).mkdir(parents=True)
    (root / "a.txt").write_text("a")
    (root / "sub" / "b.txt").write_text("b")
    symlink(root / "file-link", outside / "c.txt")
    symlink(root / "folder-link", outside)
    symlink(root / "sub" / "broken", tmp_path / "missing")
    lock_folder(root / "locked")

    tree = fsops.list_tree(root)

    assert tree.files == [root / "a.txt", root / "file-link", root / "sub" / "b.txt"]
    assert tree.empty_dirs == [root / "empty"]
    assert [path for path, _ in tree.left_out] == [root / "folder-link", root / "sub" / "broken"]
    assert [error.filename for error in tree.unreadable] == [str(root / "locked")]


def test_list_tree_reports_files_it_may_not_open(unsearchable):
    tree = fsops.list_tree(unsearchable.parent)
    assert not tree.files
    assert [error.filename for error in tree.unreadable] == [
        str(unsearchable / "a.txt"), str(unsearchable / "b.mckey")
    ]


def test_list_tree_does_not_enter_a_junction(tmp_path, monkeypatch):
    (tmp_path / "junction").mkdir()
    (tmp_path / "junction" / "elsewhere.txt").write_text("x")
    monkeypatch.setattr(fsops, "_is_junction", lambda path: Path(path).name == "junction")

    tree = fsops.list_tree(tmp_path)

    assert tree == fsops.Tree(left_out=[(tmp_path / "junction", "link to a folder")])


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions")
def test_list_tree_recognises_every_junction(tmp_path, lock_folder):
    import _winapi

    target = tmp_path / "target"
    target.mkdir()
    (target / "t.txt").write_text("t")
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.txt").write_text("a")
    for name, folder in (("cycle", root), ("locked", target), ("open", target)):
        _winapi.CreateJunction(str(folder), str(root / name))
    lock_folder(root / "locked")

    tree = fsops.list_tree(root)

    assert tree.files == [root / "a.txt"]
    assert [path.name for path, _ in tree.left_out] == ["cycle", "locked", "open"]
    assert not tree.unreadable
