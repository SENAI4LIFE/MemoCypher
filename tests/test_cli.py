from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from memocypher import cli, keys


@pytest.fixture
def passfile(tmp_path):
    p = tmp_path / "pp.txt"
    p.write_text("a decent test passphrase")
    return p


@pytest.fixture
def keyfile(tmp_path):
    return str(keys.generate_keyfile(tmp_path / "k").path)


def _files(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def test_keygen_then_keyinfo(tmp_path, capsys):
    keypath = tmp_path / "k.mckey"
    assert cli.main(["keygen", "-o", str(keypath), "--label", "demo"]) == 0
    out = capsys.readouterr().out
    assert "key id:" in out
    assert keypath.exists()

    assert cli.main(["keyinfo", str(keypath)]) == 0
    assert "demo" in capsys.readouterr().out


def test_encrypt_decrypt_directory_roundtrip_keyfile(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "one.txt").write_text("hello one")
    (src / "two.bin").write_bytes(os.urandom(4096))
    (src / "nested" / "deep").mkdir(parents=True)
    (src / "nested" / "one.txt").write_text("another one")
    (src / "nested" / "deep" / "three.md").write_text("# three")

    keypath = tmp_path / "k.mckey"
    cli.main(["keygen", "-o", str(keypath)])
    capsys.readouterr()

    enc = tmp_path / "enc"
    rc = cli.main(["encrypt", str(src), "-r", "--keyfile", str(keypath), "-o", str(enc)])
    assert rc == 0
    assert _files(enc) == [
        "nested/deep/three.md.age", "nested/one.txt.age", "one.txt.age", "two.bin.age"
    ]

    dec = tmp_path / "dec"
    rc = cli.main(["decrypt", str(enc), "-r", "--keyfile", str(keypath), "-o", str(dec)])
    assert rc == 0
    assert _files(dec) == _files(src)
    assert all((dec / name).read_bytes() == (src / name).read_bytes() for name in _files(src))


def test_overlapping_inputs_are_processed_once(tmp_path, keyfile, monkeypatch):
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    (src / "nested").mkdir(parents=True)
    (src / "nested" / "one.txt").write_text("one")
    paths = [str(src), str(src / "nested" / "one.txt"), "src/nested/../nested/one.txt"]
    enc = tmp_path / "enc"
    assert cli.main(["encrypt", *paths, "-r", "--keyfile", keyfile, "-o", str(enc)]) == 0
    assert _files(enc) == ["nested/one.txt.age"]


def test_encrypt_directory_without_recursive_makes_one_archive(tmp_path, capsys):
    import zipfile

    src = tmp_path / "album"
    (src / "sub").mkdir(parents=True)
    (src / "a.txt").write_text("a")
    (src / "sub" / "b.txt").write_text("b")

    keypath = tmp_path / "k.mckey"
    cli.main(["keygen", "-o", str(keypath)])
    capsys.readouterr()

    assert cli.main(["encrypt", str(src), "--keyfile", str(keypath), "-o", str(tmp_path / "e")]) == 0
    container = tmp_path / "e" / "album.zip.age"
    assert container.is_file()

    dec = tmp_path / "d"
    assert cli.main(["decrypt", str(container), "--keyfile", str(keypath), "-o", str(dec)]) == 0
    with zipfile.ZipFile(dec / "album.zip") as zf:
        zf.extractall(dec / "x")
    assert (dec / "x" / "a.txt").read_text() == "a"
    assert (dec / "x" / "sub" / "b.txt").read_text() == "b"


def test_recursive_run_reports_what_it_could_not_reach(
    tmp_path, keyfile, capsys, lock_folder, symlink
):
    src = tmp_path / "src"
    (src / "private").mkdir(parents=True)
    (src / "one.txt").write_text("one")
    symlink(src / "elsewhere", tmp_path)
    symlink(src / "broken", tmp_path / "missing")
    lock_folder(src / "private")

    assert cli.main(["encrypt", str(src), "-r", "--keyfile", keyfile]) == 1
    assert (src / "one.txt.age").is_file()
    err = capsys.readouterr().err
    assert "left out private: Permission denied" in err
    assert "left out elsewhere: link to a folder" in err
    assert "left out broken: link not followed" in err

    (src / "one.txt").unlink()
    assert cli.main(["decrypt", str(src), "-r", "--keyfile", keyfile]) == 1
    assert (src / "one.txt").read_text() == "one"
    err = capsys.readouterr().err
    assert "left out private" in err and "left out elsewhere" in err
    assert "broken" not in err


def test_recursive_run_reports_the_files_it_skips_by_name(tmp_path, keyfile, capsys):
    src = tmp_path / "src"
    src.mkdir()
    for name in ("a.txt", "middle.age", "talk.key", "voice.enc", "own.mckey"):
        (src / name).write_text(name)

    def left_out(*options):
        command = ["encrypt", str(src), "-r", "--keyfile", keyfile, "--on-collision", "overwrite"]
        assert cli.main([*command, *options]) == 1
        lines = capsys.readouterr().err.splitlines()
        return [line.split("left out ")[1].split(":")[0] for line in lines]

    for _ in range(2):
        assert left_out() == ["middle.age", "talk.key", "voice.enc"]
    everything = ["a.txt.age", "middle.age", "own.mckey", "talk.key", "voice.enc"]
    assert left_out("-o", str(src / "vault")) == everything
    assert left_out("-o", str(src / "vault")) == everything


def test_input_in_a_closed_folder_does_not_stop_the_run(tmp_path, keyfile, capsys, unsearchable):
    (tmp_path / "good.txt").write_text("x")
    paths = [str(unsearchable / "a.txt"), str(tmp_path / "good.txt")]
    assert cli.main(["encrypt", *paths, "--keyfile", keyfile]) == 1
    assert (tmp_path / "good.txt.age").is_file()
    assert "a.txt  does not exist or cannot be accessed" in capsys.readouterr().err


def test_missing_input_is_reported_and_exits_1(tmp_path, keyfile, capsys):
    (tmp_path / "here.txt").write_text("x")
    paths = [str(tmp_path / "here.txt"), str(tmp_path / "missing.txt")]
    assert cli.main(["encrypt", *paths, "--keyfile", keyfile]) == 1
    assert (tmp_path / "here.txt.age").is_file()
    assert "missing.txt  does not exist" in capsys.readouterr().err
    assert cli.main(["encrypt", paths[1], "--keyfile", keyfile]) == 2


@pytest.mark.parametrize("option, suffix", [([], ".age"), (["--format", "mcz"], ".mcz")])
def test_passphrase_file_roundtrip(tmp_path, passfile, fast_scrypt, option, suffix):
    data = tmp_path / "secret.txt"
    data.write_text("top secret")

    secret = ["--passphrase-file", str(passfile)]
    assert cli.main(["encrypt", str(data), *secret, *option, "-o", str(tmp_path / "e")]) == 0
    container = tmp_path / "e" / f"secret.txt{suffix}"
    assert cli.main(["decrypt", str(container), *secret, "-o", str(tmp_path / "d")]) == 0
    assert (tmp_path / "d" / "secret.txt").read_text() == "top secret"


def test_a_key_file_decides_the_format(tmp_path, keyfile, v1_keyfile, capsys):
    data = tmp_path / "secret.txt"
    data.write_text("top secret")
    for path, own, other in ((keyfile, "age", "mcz"), (str(v1_keyfile), "mcz", "age")):
        command = ["encrypt", str(data), "--keyfile", path]
        assert cli.main([*command, "--format", other]) == 2
        assert f"can only write .{own} files" in capsys.readouterr().err
        for option in ([], ["--format", own]):
            assert cli.main([*command, *option, "--on-collision", "overwrite"]) == 0
            assert not (tmp_path / f"secret.txt.{other}").exists()
        (tmp_path / f"secret.txt.{own}").unlink()


def test_age_file_is_described_without_a_key_id(tmp_path, passfile, fast_scrypt, capsys):
    data = tmp_path / "secret.txt"
    data.write_text("top secret")
    out = tmp_path / "out"
    cli.main(["encrypt", str(data), "--passphrase-file", str(passfile), "-o", str(out)])
    container = str(out / "secret.txt.age")

    def output_of(*command):
        capsys.readouterr()
        assert cli.main(list(command)) == 0
        return capsys.readouterr().out

    assert "key id" not in output_of("keyinfo", container)
    assert "key id" not in output_of("identify", container)
    assert json.loads(output_of("identify", container, "--json")) == [
        {"path": container, "type": "age", "cred": "passphrase", "key_id": None, "matches": []}
    ]
    assert json.loads(output_of("scan", str(out), "--json"))["encrypted"] == [
        {"path": container, "cred": "passphrase", "key_id": None}
    ]


def test_passphrase_file_with_a_byte_order_mark(tmp_path, passfile, fast_scrypt):
    marked = tmp_path / "marked.txt"
    marked.write_text(passfile.read_text() + "\n", encoding="utf-8-sig")
    data = tmp_path / "secret.txt"
    data.write_text("top secret")
    out = ["-o", str(tmp_path / "out")]
    assert cli.main(["encrypt", str(data), "--passphrase-file", str(marked), *out]) == 0
    container = str(tmp_path / "out" / "secret.txt.age")
    assert cli.main(["decrypt", container, "--passphrase-file", str(passfile), *out]) == 0
    assert (tmp_path / "out" / "secret.txt").read_text() == "top secret"


@pytest.mark.parametrize(
    "command, option, content",
    [
        ("encrypt", "--passphrase-file", None),
        ("encrypt", "--passphrase-file", "senha\n".encode("utf-16")),
        ("encrypt", "--passphrase-file", b"\xef\xbb\xbf"),
        ("encrypt", "--keyfile", None),
        ("encrypt", "--keyfile", b"\xff\xfe"),
        ("decrypt", "--legacy-key", None),
    ],
)
def test_unusable_credential_file_is_a_usage_error(tmp_path, capsys, command, option, content):
    (tmp_path / "data.enc").write_bytes(b"x")
    credential = tmp_path / "credential.mckey"
    if content is not None:
        credential.write_bytes(content)
    assert cli.main([command, str(tmp_path / "data.enc"), option, str(credential)]) == 2
    assert capsys.readouterr().err.startswith("error: ")
    assert not list(tmp_path.glob("data.enc.*"))


def test_file_error_is_a_message_not_a_traceback(tmp_path, capsys):
    assert cli.main(["keyinfo", str(tmp_path / "missing.mcz")]) == 1
    assert "missing.mcz" in capsys.readouterr().err


def test_collision_default_is_error_exit_1(tmp_path, capsys):
    data = tmp_path / "f.txt"
    data.write_text("x")
    keypath = tmp_path / "k.mckey"
    cli.main(["keygen", "-o", str(keypath)])
    capsys.readouterr()

    assert cli.main(["encrypt", str(data), "--keyfile", str(keypath)]) == 0
    capsys.readouterr()
    rc = cli.main(["encrypt", str(data), "--keyfile", str(keypath)])
    assert rc == 1
    assert "exists" in capsys.readouterr().err


def test_identify_points_at_matching_key(tmp_path, capsys, monkeypatch, keyfile, v1_keyfile):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "doc.txt").write_text("content")
    cli.main(["keygen", "-o", "other.mckey"])
    for path, container in ((keyfile, "doc.txt.age"), (str(v1_keyfile), "doc.txt.mcz")):
        cli.main(["encrypt", "doc.txt", "--keyfile", path])
        capsys.readouterr()

        assert cli.main(["identify", container]) == 0
        out = capsys.readouterr().out
        assert "keyfile" in out
        assert Path(path).name in out
        assert out.count(".mckey") == 1


@pytest.mark.parametrize("folder", [".", ".memocypher/keys"])
def test_identify_searches_the_home_folder(tmp_path, capsys, monkeypatch, folder):
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    ref = keys.generate_keyfile(tmp_path / "home" / folder / "k")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    (work / "doc.txt").write_text("content")
    cli.main(["encrypt", "doc.txt", "--keyfile", str(ref.path)])
    capsys.readouterr()

    assert cli.main(["identify", "doc.txt.age"]) == 0
    assert str(ref.path) in capsys.readouterr().out


def test_scan_json(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.txt").write_text("a")
    cli.main(["keygen", "-o", "k.mckey"])
    cli.main(["encrypt", "a.txt", "--keyfile", "k.mckey"])
    capsys.readouterr()

    assert cli.main(["scan", str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["root"] == str(tmp_path)
    assert any(e["path"].endswith("a.txt.age") for e in payload["encrypted"])


def test_interactive_passphrase_prompt_roundtrip(tmp_path, monkeypatch, fast_scrypt):
    prompts = iter(["prompted secret", "prompted secret", "prompted secret"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda _p="": next(prompts))

    class _TTY:
        def isatty(self):
            return True

    monkeypatch.setattr(cli.sys, "stdin", _TTY())

    data = tmp_path / "note.txt"
    data.write_text("via prompt")
    assert cli.main(["encrypt", str(data), "-o", str(tmp_path / "e")]) == 0
    container = next((tmp_path / "e").glob("*.age"))
    assert cli.main(["decrypt", str(container), "-o", str(tmp_path / "d")]) == 0
    assert (tmp_path / "d" / "note.txt").read_text() == "via prompt"


def test_pipe_passphrase_when_not_a_tty(tmp_path, monkeypatch, fast_scrypt):
    import io

    data = tmp_path / "note.txt"
    data.write_text("via pipe")

    monkeypatch.setattr(cli.sys, "stdin", io.StringIO("streamed-pass\n"))
    assert cli.main(["encrypt", str(data), "-o", str(tmp_path / "e")]) == 0
    container = next((tmp_path / "e").glob("*.age"))
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO("streamed-pass\n"))
    assert cli.main(["decrypt", str(container), "-o", str(tmp_path / "d")]) == 0
    assert (tmp_path / "d" / "note.txt").read_text() == "via pipe"


def test_decrypt_wrong_keyfile_exit_1(tmp_path, capsys):
    monkeypatch_dir = tmp_path
    (monkeypatch_dir / "x.txt").write_text("secret")
    good = tmp_path / "good.mckey"
    bad = tmp_path / "bad.mckey"
    cli.main(["keygen", "-o", str(good)])
    cli.main(["keygen", "-o", str(bad)])
    cli.main(["encrypt", str(tmp_path / "x.txt"), "--keyfile", str(good), "-o", str(tmp_path / "e")])
    capsys.readouterr()

    container = next((tmp_path / "e").glob("*.age"))
    rc = cli.main(["decrypt", str(container), "--keyfile", str(bad), "-o", str(tmp_path / "d")])
    assert rc == 1
    assert not (tmp_path / "d" / "x.txt").exists()


def test_cli_import_leaves_tk_and_gui_untouched():
    probe = (
        "import sys, memocypher.cli;"
        "loaded = [m for m in sys.modules if m == 'tkinter' or m.startswith('memocypher.gui')];"
        "sys.exit(repr(loaded) if loaded else 0)"
    )
    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
