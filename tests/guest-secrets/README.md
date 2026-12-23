# Guest secret smoke test

Use a disposable account and an attested machine on the same KBS series. Install the updated CLI on both sides. Authenticate only the local CLI. Set `GUEST_RUNNER` to an executable that runs its arguments as an exact argument vector in the guest over an authenticated, confidential channel. It must forward stdin and stdout unchanged, return the command status and keep streams out of logs. Disable terminal allocation. The guest needs CDH, a POSIX shell and `mktemp`.

```bash
tests/guest-secrets/run.sh --run a "$TRITON_ACCOUNT_ID" read
tests/guest-secrets/run.sh --run a "$TRITON_ACCOUNT_ID" delegate
```

Each run creates a random secret, compares the bytes from the guest and removes the secret on exit. The delegate mode also pipes a five-minute ticket into the guest, replaces the value there and checks the result. It requires scoped ticket support on the API and writer. If cleanup fails, check the reported name with `triton secret ls` and remove it with `triton secret rm` on the same series.
