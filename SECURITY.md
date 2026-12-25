# Security policy

## Reporting a vulnerability

Report it in private, with the
[form for vulnerabilities](https://github.com/SENAI4LIFE/MemoCypher/security/advisories/new)
of the repository. It takes an account on GitHub, and only the maintainer reads
it. Please open no public issue or pull request, because everyone who has
encrypted files is at risk until there is a correction.

A useful report names the version and the system, the steps, and what an attacker
gains. A file that shows the problem helps, if it was made for the report. Never
send a file, a key file or a passphrase that is in use.

## Supported versions

Only the latest release. A correction is published as a new release, which also
replaces the page at <https://senai4life.github.io/MemoCypher/>.

## What is a vulnerability

The README lists what the program promises, and what it does not, under
[Security](README.md#security). Whatever breaks one of the promises is a
vulnerability, for example:

- the content of a file, a passphrase or a key becomes known to someone who has
  only the encrypted file;
- a file that was changed, shortened or put together from others is decrypted
  without an error;
- a crafted file makes the program write outside the chosen folder, run
  something, or use up the memory;
- readable content stays on the disk without a notice;
- the page for browsers opens a connection.

A limit that the README names is no vulnerability. A proposal to remove it is
welcome as an issue.
