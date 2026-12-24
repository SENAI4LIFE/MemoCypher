"""Installs, uses and removes the program, as a user of Windows would.

For CI: an installation of the machine it runs on is replaced and then removed. Build the
installer first.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import time
import winreg
import zipfile
from ctypes import wintypes
from pathlib import Path

import pytest

FOLDER = Path(os.environ["LOCALAPPDATA"], "Programs", "MemoCypher")
START_MENU = Path(os.environ["APPDATA"], "Microsoft", "Windows", "Start Menu", "Programs")
SILENT = ("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
SYNCHRONIZE = 0x00100000
WM_CLOSE = 0x0010


@pytest.fixture(scope="module")
def program():
    """The installed command line program. The installer runs twice, the second time to update."""

    (setup,) = Path(__file__).parents[1].glob("dist/memocypher-*-setup.exe")
    _run(setup, *SILENT)
    (FOLDER / "_internal" / "old.dll").touch()
    _run(setup, *SILENT)
    return FOLDER / "memocypher.exe"


def _run(*command) -> None:
    subprocess.run(list(map(str, command)), check=True, timeout=300)


def _wait_for(condition):
    deadline = time.monotonic() + 60
    while not (result := condition()):
        assert time.monotonic() < deadline, "nothing happened for a minute"
        time.sleep(0.2)
    return result


def _close_window() -> None:
    """Close the window of the program, once it is there, and wait for the end of its process."""

    user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
    user32.FindWindowW.restype = kernel32.OpenProcess.restype = wintypes.HANDLE
    window = wintypes.HANDLE(_wait_for(lambda: user32.FindWindowW("TkTopLevel", "MemoCypher")))
    process_id = wintypes.DWORD()
    user32.GetWindowThreadProcessId(window, ctypes.byref(process_id))
    process = wintypes.HANDLE(kernel32.OpenProcess(SYNCHRONIZE, False, process_id))
    user32.PostMessageW(window, WM_CLOSE, 0, 0)
    assert kernel32.WaitForSingleObject(process, 60_000) == 0
    kernel32.CloseHandle(process)


def test_an_update_leaves_no_old_library(program):
    assert not (FOLDER / "_internal" / "old.dll").exists()


@pytest.mark.parametrize(
    "options",
    [
        ("--keyfile", "k.mckey"),
        ("--passphrase-file", "word.txt"),
        ("--passphrase-file", "word.txt", "--format", "mcz"),
    ],
    ids=["key file", "passphrase", "mcz"],
)
def test_the_command_line_restores_what_it_encrypts(program, tmp_path, monkeypatch, options):
    monkeypatch.chdir(tmp_path)
    _run(program, "keygen", "-o", "k.mckey")
    Path("word.txt").write_text("three words here", encoding="utf-8")
    Path("contas").mkdir()
    Path("contas", "relat\u00f3rio.txt").write_text("conte\u00fado", encoding="utf-8")
    _run(program, "encrypt", "contas", "-o", "out", *options)
    _run(program, "decrypt", *Path("out").iterdir(), "-o", "back", *options[:2])
    with zipfile.ZipFile("back/contas.zip") as archive:
        assert archive.read("relat\u00f3rio.txt").decode() == "conte\u00fado"


def test_a_double_click_on_an_encrypted_file_decrypts_it(program, tmp_path):
    note = tmp_path / "relat\u00f3rio.txt"
    note.write_text("conte\u00fado", encoding="utf-8")
    _run(program, "keygen", "-o", tmp_path / "k.mckey")
    _run(program, "encrypt", note, "--keyfile", tmp_path / "k.mckey")
    note.unlink()
    os.startfile(tmp_path / "relat\u00f3rio.txt.age")
    _wait_for(note.exists)
    assert note.read_text(encoding="utf-8") == "conte\u00fado"
    _close_window()


def test_the_start_menu_opens_the_window(program):
    os.startfile(START_MENU / "MemoCypher.lnk")
    _close_window()


def test_the_removal_leaves_nothing_behind(program):
    _run(FOLDER / "unins000.exe", *SILENT)
    _wait_for(lambda: not FOLDER.exists())
    assert not (START_MENU / "MemoCypher.lnk").exists()
    for name in (".age", ".mcz", "MemoCypher.EncryptedFile"):
        with pytest.raises(FileNotFoundError):
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{name}")
