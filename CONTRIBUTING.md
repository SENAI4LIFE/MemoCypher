# Contributing to MemoCypher

The README says how to install and test the project under
[Development](README.md#development), and what each file does under
[Architecture](README.md#architecture). This file holds the rules that the code
does not show by itself. Report a vulnerability in private, as
[SECURITY.md](SECURITY.md) explains.

## Files

- Every file is written through `fsops.atomic_writer`. It appears under its name
  only when it is complete, and a failed or cancelled run leaves nothing behind.
- Nothing readable reaches the disk except the output that was asked for. A
  folder is therefore packed while it is being encrypted, not before.
- What is left out is reported. A file that cannot be read, or a link that is not
  followed, appears in the results and turns the exit code into 1. A backup that
  silently lacks a file is worse than one that fails.

## Formats

- `.age` files follow the [specification](https://age-encryption.org/v1). Its
  official test files in `tests/vectors` decide what is right, for the program
  and for the page.
- The `.mcz` containers and key files of version 1.0.0 stay readable, and their
  format does not change any more.
- Whatever a file states about itself is checked against a limit before it is
  used, so that a crafted file cannot exhaust the machine.
- The cryptography comes from `cryptography` and, in the page, from
  `age-encryption`. No primitive is written here.

## Code

- `stream.py`, `agefile.py` and `crypto.py` open no files and know no interface.
  The window and the command line both plan and run their work with `batch.py`,
  so that they give the same results.
- Every error that a user can cause derives from `MemocypherError` and says what
  happened, in words for the user.
- The window is written in English and passes each text through `tr()`. The
  translation goes into `memocypher/gui/portuguese.py`, and a test fails when one
  is missing or no longer used. The texts of the page are in `web/src/texts.js`,
  in both languages.
- The page stays one file that opens no connection, and the same source always
  gives the same file.

## Dependencies

- The program needs only `cryptography`. Another dependency has to do what the
  standard library cannot, and its commit says why.
- The versions of the page are locked in `web/package-lock.json`, those of the
  installer in `windows/requirements.txt`, whose second line is the command that
  renews it.
- The workflow names each action by the hash of its commit, with the version in a
  comment.

## Changes

- A commit has one purpose and passes all checks: `python -m pytest`,
  `ruff check .` and, for a change in `web/`, `npm test` in that folder. CI
  repeats them on Windows and Linux.
- A change is merged once its pull request is green. macOS is left out there:
  GitHub often has no free machine for it, and then marks the commit as failed
  although no test has run. Before a release, and for a change that concerns
  macOS, start CI by hand on the branch (Actions, CI, "Run workflow"), and merge
  once that run is green too.
- A correction brings a test that fails without it.
- The subject of a commit is an English sentence in the imperative, such as "Show
  the headings of the lists in full", of about 60 characters. The body says why,
  in lines of up to 72 characters.
- Look at a change of the window in both languages and in its smallest size. CI
  keeps a picture from Windows among its artifacts.
