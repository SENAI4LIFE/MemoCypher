"""Puts the program, Python and the libraries into one folder: dist/MemoCypher.

The folder holds two executables that share all the rest: memocypher-gui.exe opens the
window, memocypher.exe is the command line. A single file would have to unpack itself at
every start.

Build it with Python 3.14. The official Python 3.15 for Windows keeps a library that
cryptography needs there, python3t.dll, in a folder where PyInstaller 6.22 does not look.
"""

import struct
import sys
from importlib.metadata import distribution, packages_distributions
from pathlib import Path

from PyInstaller.utils.win32 import versioninfo

ROOT = Path(SPECPATH).parent
ASSETS = ROOT / "memocypher" / "gui" / "assets"
LICENSE = (ROOT / "LICENSE").read_bytes()
sys.path.insert(0, str(ROOT))

from memocypher import __version__


def make_icon():
    """Join the pictures of the icon into an .ico file, which may hold them as PNG."""

    pictures = [(size, (ASSETS / f"memocypher-{size}.png").read_bytes()) for size in (16, 32, 256)]
    index = struct.pack("<HHH", 0, 1, len(pictures))
    offset = len(index) + 16 * len(pictures)
    for size, data in pictures:
        index += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    path = Path(workpath) / "memocypher.ico"
    path.write_bytes(index + b"".join(data for _, data in pictures))
    return str(path)


def make_version():
    """What Windows shows as the properties of the executables."""

    numbers = (*map(int, __version__.split(".")), 0)
    texts = {
        "CompanyName": "SENAI4LIFE",
        "FileDescription": "MemoCypher",
        "FileVersion": __version__,
        "LegalCopyright": LICENSE.decode().splitlines()[2],
        "ProductName": "MemoCypher",
        "ProductVersion": __version__,
    }
    table = [versioninfo.StringStruct(*text) for text in texts.items()]
    return versioninfo.VSVersionInfo(
        versioninfo.FixedFileInfo(numbers, numbers),
        [
            versioninfo.StringFileInfo([versioninfo.StringTable("040904B0", table)]),
            versioninfo.VarFileInfo([versioninfo.VarStruct("Translation", [0x0409, 1200])]),
        ],
    )


def write_licenses(modules):
    """Write the licences of all that is in the folder to licenses.txt, for the installer."""

    python = Path(sys.base_prefix, "LICENSE.txt").read_bytes()
    texts = [("MemoCypher", LICENSE), (f"Python {sys.version.split()[0]}", python)]
    owners = packages_distributions()
    packages = {owner for module in modules for owner in owners.get(module.split(".")[0], ())}
    for package in map(distribution, sorted(packages)):
        for file in package.files:
            if file.name.startswith(("LICENSE", "COPYING", "NOTICE")):
                title = f"{package.name} {package.version}, {file.name}"
                texts.append((title, file.read_binary()))
    line = b"=" * 80
    parts = (b"\n".join((line, title.encode(), line, b"", text)) for title, text in texts)
    Path(workpath, "licenses.txt").write_bytes(b"\n\n".join(parts))


analysis = Analysis(
    [str(Path(SPECPATH) / "launcher.py")],
    pathex=[str(ROOT)],
    datas=[(str(ASSETS), "memocypher/gui/assets")],
)
write_licenses(name for name, _, _ in (*analysis.pure, *analysis.binaries))
modules = PYZ(analysis.pure)
icon = make_icon()
version = make_version()
programs = [
    EXE(
        modules,
        analysis.scripts,
        exclude_binaries=True,
        name=name,
        console=console,
        icon=icon,
        version=version,
        upx=False,
    )
    for name, console in (("memocypher", True), ("memocypher-gui", False))
]
COLLECT(*programs, analysis.binaries, analysis.datas, name="MemoCypher", upx=False)
