# Guest secret smoke test

Stores the secret `smoke-test` from the host and an own secret with the same name from an attested guest. The guest reads both, and then the test removes them. Use a disposable account, and create the guest with `--secret smoke-test`.

```bash
GUEST_RUNNER=<program> tests/guest-secrets/run.sh --run <series> <account ID>
```

`GUEST_RUNNER` runs its arguments in the guest with stdin, stdout and the exit status unchanged. The guest needs `triton` and `curl`.
