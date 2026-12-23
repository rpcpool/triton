# Guest secret smoke test

Writes and reads a random secret from the host and from an attested guest, then removes it. Use a disposable account.

```bash
GUEST_RUNNER=<program> tests/guest-secrets/run.sh --run <series> <account ID>
```

`GUEST_RUNNER` runs its arguments in the guest with stdin, stdout and the exit status unchanged. The guest needs `triton` and `curl`.
