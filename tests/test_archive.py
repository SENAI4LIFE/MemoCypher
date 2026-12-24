from __future__ import annotations

import errno
import os
import time
import zipfile

import pytest

from memocypher import archive
from memocypher.errors import CancelledError, MemocypherError


def _make_tree(root):
    (root / "a.txt").write_text("alpha")
    (root / "nested").mkdir()
    (root / "nested" / "b.bin").write_bytes(b"\x00\x01\x02\x03")
    (root / "nested" / "deep").mkdir()
    (root / "nested" / "deep" / "c.md").write_text("# c")
    (root / "empty").mkdir()


def test_zip_directory_roundtrip(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)

    dest = tmp_path / "out.zip"
    written = archive.zip_directory(src, dest)
    assert written == 3

    out = tmp_path / "unpacked"
    with zipfile.ZipFile(dest) as zf:
        zf.extractall(out)

    assert (out / "a.txt").read_text() == "alpha"
    assert (out / "nested" / "b.bin").read_bytes() == b"\x00\x01\x02\x03"
    assert (out / "nested" / "deep" / "c.md").read_text() == "# c"
    assert (out / "empty").is_dir()


@pytest.mark.parametrize(
    "modified, stored",
    [(-473_385_600, (1980, 1, 1)), (86_400, (1980, 1, 1)), (5_000_000_000, (2107, 12, 31))],
)
def test_zip_directory_accepts_dates_the_format_cannot_hold(
    tmp_path, monkeypatch, modified, stored
):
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
    assert archive.zip_directory(src, dest) == 1
    with zipfile.ZipFile(dest) as zf:
        assert zf.getinfo("old.txt").date_time[:3] == stored
        assert zf.read("old.txt") == b"from an old camera"


def test_zip_directory_stores_files_as_the_zipfile_module_does(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    ours, theirs = tmp_path / "ours.zip", tmp_path / "theirs.zip"
    archive.zip_directory(src, ours)
    with zipfile.ZipFile(theirs, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in ("a.txt", "nested/b.bin", "nested/deep/c.md"):
            zf.write(src / name, name)
    with zipfile.ZipFile(ours) as zf, zipfile.ZipFile(theirs) as expected:
        for info in expected.infolist():
            assert repr(zf.getinfo(info.filename)) == repr(info)
            assert zf.getinfo(info.filename).date_time == info.date_time


def test_zip_directory_is_deterministic(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    first = tmp_path / "1.zip"
    second = tmp_path / "2.zip"
    archive.zip_directory(src, first)
    archive.zip_directory(src, second)
    with zipfile.ZipFile(first) as a, zipfile.ZipFile(second) as b:
        assert a.namelist() == b.namelist()


def test_zip_directory_rejects_non_directory(tmp_path):
    lonely = tmp_path / "file.txt"
    lonely.write_text("x")
    with pytest.raises(MemocypherError):
        archive.zip_directory(lonely, tmp_path / "out.zip")


def test_zip_directory_honours_cancel(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    for i in range(20):
        (src / f"f{i}.txt").write_text(str(i))
    dest = tmp_path / "out.zip"
    with pytest.raises(CancelledError):
        archive.zip_directory(src, dest, cancel=lambda: True)
    assert not dest.exists()


def test_zip_directory_refuses_a_partial_archive(tmp_path, lock_folder):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    lock_folder(src / "nested" / "deep")
    dest = tmp_path / "out.zip"
    with pytest.raises(PermissionError):
        archive.zip_directory(src, dest)
    assert not dest.exists()


def test_zip_directory_of_a_whole_drive_reports_what_it_cannot_read(
    tmp_path, monkeypatch, lock_folder
):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    lock_folder(src / "nested" / "deep")
    monkeypatch.setattr(os.path, "ismount", lambda _path: True)
    left_out = []
    written = archive.zip_directory(
        src, tmp_path / "out.zip", on_left_out=lambda path, reason: left_out.append((path, reason))
    )
    assert written == 2
    assert left_out == [(src / "nested" / "deep", "Permission denied")]


def test_zip_directory_reports_what_it_leaves_out(tmp_path, symlink):
    src = tmp_path / "src"
    src.mkdir()
    _make_tree(src)
    symlink(src / "nested" / "elsewhere", tmp_path)
    left_out = []
    written = archive.zip_directory(
        src, tmp_path / "out.zip", on_left_out=lambda path, reason: left_out.append((path, reason))
    )
    assert written == 3
    assert left_out == [(src / "nested" / "elsewhere", "link to a folder")]
