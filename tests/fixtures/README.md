# Test fixtures

Throwaway vaults made by earlier versions of sejf. They check that files from
those versions still open. They hold only test data, and `tests/cli.py` has
their passwords.

- `legacy-nul-v1.bin`: written by 0.1, with a binary entry in the old form.
- `devkey-v0.2.1`, `.key`, `.state`: written by 0.2.1, with a device secret.
  The `.key` file is part of the test and protects nothing.
