from __future__ import annotations

import errno
import os
import time
import zipfile

import pytest

from memocypher import archive, fsops
from memocypher.errors import CancelledError, MemocypherError


class _WriteOnly:
    """What a container that is being sealed offers: no way to seek or tell."""

    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        self.data += data
        return len(data)

    def flush(self):
        pass


def _zip(folder, dest, **options):
    out = _WriteOnly()
    tree = archive.list_folder(folder)
    archive.write_zip(folder, tree, out, **options)
    dest.write_bytes(out.data)
    return tree


def _make_tree(root):
    (root / "a.txt").write_text("alpha")
    (root / "nested").mkdir()
    (root / "nested" / "b.bin").write_bytes(b"\x00\x01\x02\x03")
    (root / "nested" / "deep").mkdir()
    (root / "nested" / "deep" / "c.md").write_text("# c")
    (root / "empty").mkdir()


def test_zip_roundtrip(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)

    dest = tmp_path / "out.zip"
    _zip(src, dest)

    out = tmp_path / "unpacked"
    with zipfile.ZipFile(dest) as zf:
        assert zf.testzip() is None
        zf.extractall(out)

    assert (out / "a.txt").read_text() == "alpha"
    assert (out / "nested" / "b.bin").read_bytes() == b"\x00\x01\x02\x03"
    assert (out / "nested" / "deep" / "c.md").read_text() == "# c"
    assert (out / "empty").is_dir()


@pytest.mark.parametrize(
    "modified, stored",
    [(-473_385_600, (1980, 1, 1)), (86_400, (1980, 1, 1)), (5_000_000_000, (2107, 12, 31))],
)
def test_zip_accepts_dates_the_format_cannot_hold(tmp_path, monkeypatch, modified, stored):
    def localtime(seconds=None, convert=time.localtime):
        if seconds is not None and seconds < 0:
            raise OSError(errno.EINVAL, "Invalid argument, as on Windows")
        return convert(seconds)

    monkeypatch.setattr(time, "localtime", localtime)
    src = tmp_path / "src"
    src.mkdir()
    (src / "old.txt").write_text("from an old camera")
    os.utime(src / "old.txt", (modified, modified))
    dest = tmp_path / "out.zip"
    _zip(src, dest)
    with zipfile.ZipFile(dest) as zf:
        assert zf.getinfo("old.txt").date_time[:3] == stored
        assert zf.read("old.txt") == b"from an old camera"


def test_zip_stores_files_as_the_zipfile_module_does(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    ours, theirs = tmp_path / "ours.zip", tmp_path / "theirs.zip"
    _zip(src, ours)
    with zipfile.ZipFile(theirs, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in ("a.txt", "nested/b.bin", "nested/deep/c.md"):
            zf.write(src / name, name)
    with zipfile.ZipFile(ours) as zf, zipfile.ZipFile(theirs) as expected:
        for info in expected.infolist():
            assert repr(zf.getinfo(info.filename)) == repr(info)
            assert zf.getinfo(info.filename).date_time == info.date_time


def test_zip_is_deterministic(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    first = tmp_path / "1.zip"
    second = tmp_path / "2.zip"
    _zip(src, first)
    _zip(src, second)
    with zipfile.ZipFile(first) as a, zipfile.ZipFile(second) as b:
        assert a.namelist() == b.namelist()


def test_only_a_folder_can_be_listed(tmp_path):
    lonely = tmp_path / "file.txt"
    lonely.write_text("x")
    with pytest.raises(MemocypherError):
        archive.list_folder(lonely)


def test_zip_reports_the_bytes_read(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "_CHUNK_SIZE", 4)
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(b"123456")
    (src / "b.txt").write_bytes(b"")
    (src / "c.txt").write_bytes(b"789")
    seen = []
    _zip(src, tmp_path / "out.zip", progress=seen.append)
    assert seen == [4, 6, 9]


@pytest.mark.parametrize("checks", [0, 1, 2])
def test_zip_can_be_cancelled_between_files_and_inside_one(tmp_path, monkeypatch, checks):
    monkeypatch.setattr(archive, "_CHUNK_SIZE", 4)
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(b"123456")
    answers = iter([False] * checks + [True])
    seen = []
    with pytest.raises(CancelledError):
        _zip(src, tmp_path / "out.zip", cancel=lambda: next(answers), progress=seen.append)
    assert seen == [4, 6][:checks]


def test_a_folder_that_cannot_be_read_completely_is_refused(tmp_path, lock_folder):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    lock_folder(src / "nested" / "deep")
    with pytest.raises(PermissionError):
        archive.list_folder(src)


def test_a_whole_drive_is_listed_with_what_cannot_be_read(tmp_path, monkeypatch, lock_folder):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    lock_folder(src / "nested" / "deep")
    monkeypatch.setattr(os.path, "ismount", lambda _path: True)
    tree = _zip(src, tmp_path / "out.zip")
    assert tree.missing == [(src / "nested" / "deep", "Permission denied")]
    with zipfile.ZipFile(tmp_path / "out.zip") as zf:
        assert zf.namelist() == ["empty/", "a.txt", "nested/b.bin"]


def test_a_listing_names_what_it_leaves_out(tmp_path, symlink):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    symlink(src / "nested" / "elsewhere", tmp_path)
    tree = archive.list_folder(src)
    assert isinstance(tree, fsops.Tree)
    assert len(tree.files) == 3
    assert tree.missing == [(src / "nested" / "elsewhere", "link to a folder")]
