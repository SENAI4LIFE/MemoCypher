from __future__ import annotations

import errno
import os

import pytest

from memocypher import agefile, crypto

KEY_FILE_MADE_BY_1_0_0 = """\
memocypher-key/1
id: e6a2fa0df3d77c52
key: rWgNjnvdnnRhliPKeTpXSlZgk4cGl6SXC8hEKM9mW7E
created: 2026-12-24T20:34:00Z
label: fam\u00edlia
"""


@pytest.fixture
def fast_scrypt(monkeypatch):
    """Shrink the scrypt cost of both formats, so passphrase tests take milliseconds."""

    monkeypatch.setattr(agefile, "WORK_FACTOR", 4)
    return crypto.ScryptParams(n=1 << 12, r=8, p=1)


@pytest.fixture
def passphrase_credential(fast_scrypt):
    return crypto.PassphraseCredential("correct horse battery staple", fast_scrypt)


@pytest.fixture
def keyfile_credential():
    return crypto.KeyFileCredential(os.urandom(32))


@pytest.fixture
def v1_keyfile(tmp_path):
    path = tmp_path / "old.mckey"
    path.write_text(KEY_FILE_MADE_BY_1_0_0, encoding="utf-8")
    return path


@pytest.fixture
def sample_tree(tmp_path):
    (tmp_path / "notes.txt").write_text("plain notes\n" * 20)
    (tmp_path / "photo.raw").write_bytes(os.urandom(200_000))
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "inner.md").write_text("# inner\n")
    return tmp_path


@pytest.fixture
def lock_folder(monkeypatch):
    """Make a folder impossible to list, on every platform and for every user."""

    locked: set[str] = set()
    scandir = os.scandir

    def guarded(path="."):
        if str(path) in locked:
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return scandir(path)

    monkeypatch.setattr(os, "scandir", guarded)
    return lambda folder: locked.add(str(folder))


@pytest.fixture
def symlink():
    """Create a symbolic link, or skip the test where that is not allowed."""

    def create(link, target):
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except OSError as exc:
            pytest.skip(f"cannot create symbolic links: {exc}")

    return create


@pytest.fixture
def unsearchable(tmp_path):
    """A folder whose names can be listed but whose entries cannot be opened."""

    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("needs POSIX permissions and an ordinary user")
    folder = tmp_path / "unsearchable"
    folder.mkdir()
    for name in ("a.txt", "b.mckey"):
        (folder / name).write_text("x")
    folder.chmod(0o444)
    yield folder
    folder.chmod(0o755)
