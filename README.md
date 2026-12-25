<p align="center">
  <img src="memocypher/gui/assets/memocypher-256.png" width="96" alt="MemoCypher icon">
</p>

# MemoCypher

Authenticated file encryption with a desktop GUI and a command-line interface.

[![CI](https://github.com/SENAI4LIFE/MemoCypher/actions/workflows/ci.yml/badge.svg)](https://github.com/SENAI4LIFE/MemoCypher/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/downloads/)
[![Lint: Ruff](https://img.shields.io/badge/lint-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#requirements)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

MemoCypher encrypts a file, or packs a whole folder into one encrypted zip, with
a passphrase or a key file. The result is in the
[age format](https://age-encryption.org/v1), whose specification is public, so
other programs can open it as well. The content is sealed in segments, so files
of any size are processed with constant memory and any truncation, reordering or
modification of the ciphertext is detected: the output file appears only after
the last segment has been verified. The `.mcz` containers and key files of
version 1.0.0 still work.

Whoever receives such a file can also open it [in a browser](#in-a-browser),
with nothing to install.

<p align="center">
  <img src="docs/encrypt.gif" alt="The window of MemoCypher. contract.pdf is selected, a passphrase is typed twice, and contract.pdf.age appears in the list.">
</p>

Here a file is encrypted with a passphrase. This and the other pictures show the
program on Linux, with invented files.

## Requirements

The [installer for Windows](#windows-without-python) needs Windows 10 or newer in
its 64-bit edition and brings everything else. Any other installation needs:

- Python 3.11 or newer on Windows, macOS or Linux
- [`cryptography`](https://cryptography.io/) (installed automatically)
- For the GUI only: Tkinter and a graphical session. Tkinter ships with the
  official Python installers on Windows and macOS. On Linux it is a separate
  system package: `sudo apt install python3-tk` on Debian/Ubuntu, or your
  distribution's Tkinter package for Python 3 elsewhere. Check with
  `python3 -c "import tkinter"`.
- The command-line interface needs neither Tkinter nor a display, so it works
  on headless systems.
- Optional: `tkinterdnd2` for drag-and-drop into the window.

## Installation

### Windows, without Python

Download the installer from the
[latest release](https://github.com/SENAI4LIFE/MemoCypher/releases/latest), where
its name ends in `-setup.exe`, and start it.

It brings the program with Python and the libraries. It speaks English and
Brazilian Portuguese, installs for the current user, which takes no
administrator, and adds MemoCypher to the Start menu. From then on a double click
on an `.age` or `.mcz` file decrypts it: the window asks for the passphrase, or
uses the key file that fits if it has found it.

- The installer carries no signature, so Windows warns of an unknown publisher.
  **More info** and then **Run anyway** start it. Windows 11 may block it
  altogether while Smart App Control is on, which allows no exception for a
  single program.
- The release shows the SHA-256 of each file. `Get-FileHash` in PowerShell gives
  that of the download, to compare the two.
- The command line is `memocypher.exe` in the folder of the program, by default
  `%LOCALAPPDATA%\Programs\MemoCypher`.
- Removing the program leaves the settings and key files in `~/.memocypher`.

### With Python

Install from a checkout with pipx (recommended) or pip:

```
pipx install .
python -m pip install .
```

This provides two entry points: `memocypher` (the CLI, and the GUI when run
with no arguments) and `memocypher-gui` (the GUI without a console window).

On Linux the interpreter is usually called `python3`, and Debian/Ubuntu and
other distributions do not allow `pip install` into the system Python, so use
pipx or a virtual environment. Tested on Ubuntu 24.04:

```
sudo apt install python3-venv python3-tk    # python3-tk only for the GUI
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

Inside the activated environment `python` and `pip` refer to it, so the other
commands in this README apply unchanged. With pipx (`sudo apt install pipx`,
then `pipx install .`) the entry points land in `~/.local/bin`; run
`pipx ensurepath` if they are not found. pipx builds on the system
interpreter, so the GUI still needs `python3-tk`.

Drag-and-drop is an optional extra:

```
python -m pip install ".[dnd]"
```

To run straight from a checkout without installing:

```
python -m pip install "cryptography>=48"
python -m memocypher            # GUI
python -m memocypher --help     # CLI
```

## Usage

### Graphical interface

```
memocypher
```

`memocypher-gui`, `memocypher gui` and `python -m memocypher` open the same
window. On Linux it needs an X11 display (Wayland desktops provide one through
XWayland); without a display the command prints an error and exits with status
1. *Reveal in file manager* uses `xdg-open` on Linux.

The window can start with a folder or with files: `memocypher gui ./documents`,
`memocypher-gui report.pdf.age`. The folder becomes the workspace. Files are
selected in the list, and encrypted ones are decrypted at once.

The window is in English or in Brazilian Portuguese. It starts in the language
of the system. **View > Language** changes it at once and keeps the choice in
`~/.memocypher/settings.json`. The command line is in English.

1. Set the **workspace** to the folder you want to work in. Its contents are
   listed and grouped as folders, plaintext, encrypted and key files.
2. Choose a **credential**: set a passphrase, or select a `.mckey` key file
   (generate one with **New...** or from the Keys menu).
3. Select rows in the list, or drag files and folders onto the window, then
   click **Encrypt selection** or **Decrypt selection**. To decrypt, the window
   goes by what a file needs: it asks for the passphrase, or takes the key file
   that fits if it has found it.
4. Progress shows in the status bar; per-item outcomes appear in the Results
   panel. Select one to read its whole reason in the status bar.

Keyboard: `Ctrl+O` open workspace, `Ctrl+I` add files, `F5` refresh,
`Ctrl+F` search, `Ctrl+E` encrypt, `Ctrl+D` decrypt, `Ctrl+G` generate key,
`Delete` remove an added item from the list, `Enter` acts on the selection.

A double click on a file in the list encrypts it, or decrypts it if it is
encrypted:

<p align="center">
  <img src="docs/decrypt.gif" alt="A double click on contract.pdf.age asks for the passphrase. Once it is typed, contract.pdf appears in the list.">
</p>

A key file takes the place of a passphrase. Here a new one encrypts a folder,
which becomes a single file, and opens it again:

<p align="center">
  <img src="docs/key-file.gif" alt="The key file family.mckey is generated. The folder Contracts becomes Contracts.zip.age, and that is decrypted to Contracts.zip.">
</p>

One of the three files in the next run was modified after it had been encrypted,
so it is reported and not decrypted. The window is shown in its light theme and
in Portuguese:

<p align="center">
  <img src="docs/window-light.png" width="49%" alt="The window in its light theme. Two files are decrypted, and the third is reported as modified.">
  <img src="docs/window-portuguese.png" width="49%" alt="The same in Portuguese and in the dark theme.">
</p>

### Command line

```
memocypher keygen -o family.mckey --label "family photos"
memocypher encrypt ./report.pdf --keyfile family.mckey
memocypher encrypt ./project --keyfile family.mckey          # -> project.zip.age
memocypher encrypt ./documents -r --keyfile family.mckey -o ./vault
memocypher decrypt ./vault -r --keyfile family.mckey -o ./restored
memocypher identify ./vault/*.age
memocypher keyinfo ./family.mckey
memocypher scan ./vault --json
```

<p align="center">
  <img src="docs/command-line.gif" alt="A terminal. keygen makes a key file, encrypt uses it on a file and a folder, identify finds it again, and decrypt restores the file in another folder.">
</p>

A passphrase is the default when `--keyfile` is omitted; it is requested
interactively. For automation, `--passphrase-file FILE` reads it from the first
line of a UTF-8 file (weaker, because the passphrase touches disk). The age
format stretches the passphrase for every file anew, which takes about a second
each. For a folder with many small files, pack the folder into one archive, or
pass `--format mcz`, which stretches it once per run.

Collision handling is explicit. By default an existing output is an error; pass
`--on-collision rename|overwrite|skip` to change that. `--delete-source`
removes each input only after its output has been written and flushed. It
applies to files: a folder packed into one archive, and a file reached through
a link, are kept and reported as skipped.

Exit codes: `0` success, `1` one or more items failed or were skipped, `2`
usage error.

### In a browser

**<https://senai4life.github.io/MemoCypher/>** opens `.age` files for people who
cannot install a program, on a computer or on a phone. The page speaks English
and Brazilian Portuguese. It asks for the passphrase or the key file, opens the
file on the device and offers the content for saving. It forbids itself every
connection, so neither the file nor the passphrase is sent anywhere. It only
opens files, and does not read `.mcz` containers.

<p align="center">
  <img src="docs/browser.gif" width="320" alt="The page at the size of a phone. contract.pdf.age is chosen, its passphrase is typed, and contract.pdf is offered for saving.">
</p>

The page is a single HTML file. Each
[release](https://github.com/SENAI4LIFE/MemoCypher/releases/latest) holds it as
`memocypher-reader.html`, to open from a folder or to put on a web server of your
own. It is built with Node.js 22 or newer:

```
cd web
npm ci --ignore-scripts
npm run build          # -> web/dist/memocypher-reader.html
```

- A viewer that runs no scripts, such as the preview of an attachment on some
  phones, shows only a note. The page then has to come from a web server.
- While the page is open, Chromium and Firefox keep the opened content on disk,
  so large files need little memory. Only a private window of Chromium keeps it
  in memory, and stops at 2 GB. WebKit, the engine of Safari, needs about four
  times the size of the file in memory.

## Workflows

**Single file.** Encrypting `report.pdf` produces `report.pdf.age` beside it
(or in `--out`). Decrypting restores `report.pdf`; if that name is taken,
`rename` writes `report (2).pdf` instead of overwriting.

**Whole folder as one archive.** Selecting a folder in the GUI, or passing a
directory to `memocypher encrypt` without `-r`, packs the tree into a single
`.zip.age`. The zip is encrypted while it is being written, so no readable copy
of the folder reaches the disk. Decrypting yields the `.zip`, which you then
extract. If any file or subfolder cannot be read, no archive is written. A
whole drive is the exception, because it holds folders reserved for the system:
what cannot be read there is reported as skipped. Links to other folders, on
Windows also junctions, are not followed but reported as skipped.

**Every file in a folder separately.** `memocypher encrypt DIR -r` walks the
tree and encrypts each file separately, except containers (`.age`, `.mcz`,
`.enc`) and key files (`.mckey`, `.key`). `memocypher decrypt DIR -r` restores
every container it finds. With `--out`, both recreate the subfolders of `DIR`
in the output folder, except empty ones; without it, each output goes beside its
source. Subfolders that cannot be read and links to other folders are reported
as skipped. So are the containers and key files passed over by `encrypt`: with
`--out` all of them, because the output folder lacks them, otherwise only those
that may be something else: `.enc` and `.key`, because other programs use these
names too, and an `.age` or `.mcz` file without the content of a container.

**Batches.** Any selection runs as one batch. A failure on one item does not
stop the rest, and every outcome is reported. A long run can be cancelled;
work already completed is kept and the unfinished file is removed. Closing the
window during a run cancels it the same way.

**Identifying keys.** `memocypher identify` and the GUI's Identify action find
the `.mckey` file that opens a container, so you do not have to guess. An `.age`
file does not name its key, so they try each key file on it; a `.mcz` container
records the key id in its header. They search the current directory (in the GUI,
the workspace) with its subfolders, and the files directly in your home
directory and in `~/.memocypher/keys`. On the command line, `--keys DIR` adds
more folders.

**Files and keys of version 1.0.0.** `.mcz` containers open as before, with
their passphrase or key file. The format is recognised by the content of a file,
not by its name. The key files of that version hold a kind of key that has no
place in an `.age` file, so what they encrypt is still a `.mcz` container.
Generate a new key file to write `.age`.

**Legacy `.enc` files.** Whole-file Fernet containers from the predecessor
tool are read with `memocypher decrypt secret.txt.enc --legacy-key
secret.txt.key`. There is no legacy re-encryption; re-encrypt with a current
credential.

## Architecture

MemoCypher is a small Python package with a firm boundary between the
cryptographic core and the interfaces.

```
memocypher/
  stream.py     Cut a file into sealed segments and put it together again.
  agefile.py    The age format: header, passphrase and key types, segments.
  crypto.py     The .mcz format, AES-256-GCM-HKDF STREAM, scrypt, key ids,
                credentials, legacy Fernet reader. No filesystem or UI code.
  containers.py Recognise the format of a file, encrypt and decrypt files.
  archive.py    Deflate a directory tree into one zip for archive encryption.
  keys.py       Key files: formats, generation, KeyStore discovery and matching.
  fsops.py      Atomic writes, collision policies, output naming, path checks.
  scanner.py    Scan a workspace into folder / plaintext / encrypted / key rows.
  batch.py      Plan jobs with collisions resolved up front, then run them with
                progress events and cancellation. Threaded wrapper for the GUI.
  messages.py   Texts for the user that keep their parts, to be translated.
  cli.py        argparse command-line interface.
  gui/          Tkinter application: theme tokens, widgets, dialogs, drag-drop,
                icons, and the texts in Portuguese.
web/            The page for browsers. build.js puts the sources and the library
                age-encryption, from the author of age, into one HTML file.
windows/        The installer for Windows. PyInstaller puts the program, Python and
                the libraries into a folder, Inno Setup packs it.
docs/           The pictures of this file.
```

### File formats

`.age` files follow the [specification](https://age-encryption.org/v1) of the
format. The original program opens them with `age -d report.pdf.age`, or
`age -d -i family.mckey report.pdf.age` if a key file was used, which takes
version 1.3.0 or newer. MemoCypher in turn opens what other programs encrypted
with a passphrase, or for the public key in a key file, but not the variant that
is stored as text (armor). The passphrase is used in Unicode NFC form encoded as
UTF-8.

A `.mckey` file is an identity file of the age format, a short text with the
creation date, the label, the public key and the secret key. The key is of the
type `mlkem768x25519`: ML-KEM-768 combined with X25519, so that a file stays
closed even if a quantum computer breaks X25519 one day. Key files that other
programs made are accepted under any name if they hold one key, of this type or
of the type X25519.

The `.mcz` containers of version 1.0.0 have a format of their own,
`memocypher/1`. `--format mcz` still writes it with a passphrase:

```
magic        8 bytes   "MCYPHER1"
header_len   2 bytes   big-endian uint16
header       JSON      version, credential type, scrypt parameters + salt,
                       key id, STREAM segment size, HKDF salt, nonce prefix
body         segments  AES-256-GCM sealed 1 MiB plaintext segments
```

The master key is the key file's 256 bits, or scrypt over the passphrase in
Unicode NFC form encoded as UTF-8. A per-file content key is derived from it
with HKDF-SHA256, salted, and bound to the exact header bytes. Each segment's
nonce is a random per-file prefix plus the segment index plus a final-segment
flag; the flag and the positional index make truncation, reordering and
extension fail authentication.

## Security

What MemoCypher provides:

- **Confidentiality and integrity.** Every segment is encrypted and
  authenticated, with ChaCha20-Poly1305 in an age file and AES-256-GCM in a
  `.mcz` container. A wrong passphrase or key file, or any change to the header
  or ciphertext, aborts decryption with an error and without an output file.
- **Truncation resistance.** Removing, appending or reordering segments is
  detected, not silently accepted.
- **Bounded memory.** Files stream a segment at a time; a multi-gigabyte file
  does not need multi-gigabyte RAM.
- **No partial or clobbered files.** Output is written to a temporary file,
  flushed and fsynced, then atomically renamed. Existing files are overwritten
  only when you ask for it.
- **Passphrase stretching.** scrypt with r = 8, p = 1 and N = 2^18 in an age
  file or 2^17 in a `.mcz` container; the parameters live in each header so they
  can be raised later without breaking old files. A header that asks for more
  than 1 GiB of memory is rejected, so a crafted file cannot exhaust the machine.

What it deliberately does not claim:

- **No secure erase of plaintext.** On SSDs (wear levelling, over-provisioning)
  and on journaling or copy-on-write filesystems, overwriting a file's visible
  blocks does not reliably destroy the data. MemoCypher does a normal delete
  and nothing more. Protect data at rest with full-disk encryption. The same
  applies to the temporary file beside an output: decryption writes each
  segment to it once verified, and deletes it if a later segment is damaged.
- **No in-memory key protection.** Python cannot reliably zero secrets in
  memory, so no such guarantee is made.
- **Metadata is not hidden.** A container reveals its size, its format and
  whether it uses a passphrase or a key file. A `.mcz` container also reveals the
  key id in key-file mode, and those encrypted with a passphrase in the same run
  share a salt, which shows that they belong together. Original file names are
  not stored in the container.
- **No proof of the sender.** Whoever has the public key of a key file can
  encrypt a file for it. That a file opens says nothing about who made it.
- **Not transport security.** It protects files at rest, not data in transit.
- **No protection of a weak passphrase.** Whoever has the encrypted file can try
  passphrases on it without end. The stretching makes each attempt slow, which
  does not save a short or well-known one. Several random words do.
- **No protection on a computer that is not yours alone.** A program that runs
  under your account can read the files before they are encrypted, the key files,
  and the passphrase while it is typed.
- **No protection from an altered page.** Whoever can change the browser page can
  make it give away what is typed into it. Get it from a source you trust, not
  from the message that brings the encrypted file. The same source always gives
  the same file, so a copy can be compared with one you build. What its address
  delivers can change from one visit to the next. A saved copy stays as it is.

Key management:

- Losing a key file, or forgetting a passphrase, means the data is
  unrecoverable. There is no backdoor.
- Back up every key file to separate, secure storage the moment you create it.
- A key file is plaintext key material. Keep it away from the data it protects.

[SECURITY.md](SECURITY.md) says how to report a vulnerability.

## Development

```
python -m pip install -e ".[dev]"
python -m pytest
ruff check .
```

The same commands apply on every platform; on Linux run them inside the
virtual environment from [Installation](#installation). CI runs the suite on
Ubuntu and Windows, and on demand also on macOS, with Python 3.11 and
3.15, the oldest and the newest supported version. The GUI tests build a real
window and skip themselves when no display is available, so the rest of the suite
runs headless.

The suite covers both formats (round trips, tamper / truncation / reorder
detection, wrong credentials, and the official test files of the age format),
archive packing, key files and matching, atomic writes and collision policies,
workspace scanning, batch planning and execution including cancellation, the
CLI, and a GUI check that drives a real window without entering the main loop.

The page for browsers has tests of its own, which open it in a real browser:

```
cd web
npm ci --ignore-scripts
npx playwright install chromium
npm test
```

They use Chromium, unless the variable `MEMOCYPHER_BROWSER` says `firefox` or
`webkit`.

The installer is built on Windows, with Python 3.14 and
[Inno Setup](https://jrsoftware.org/isinfo.php) 6.7:

```
python -m pip install --require-hashes -r windows/requirements.txt
python -m PyInstaller --noconfirm windows/memocypher.spec
iscc windows/memocypher.iss            # -> dist/memocypher-VERSION-setup.exe
python -m pytest windows
```

The last command tests it by installing, using and removing the program, so it
also removes a version that was installed before.

[CONTRIBUTING.md](CONTRIBUTING.md) holds the rules for changes.

## License

MemoCypher is released under the [MIT License](LICENSE).
