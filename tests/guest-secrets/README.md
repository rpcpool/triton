# Guest secret smoke test

Writes and reads the secret `smoke-test` from the host and from an attested guest, then removes it. Use a disposable account, and create the guest with `--secret smoke-test`.

```bash
GUEST_RUNNER=<program> tests/guest-secrets/run.sh --run <series> <account ID>
```

`GUEST_RUNNER` runs its arguments in the guest with stdin, stdout and the exit status unchanged. The guest needs `triton` and `curl`.
