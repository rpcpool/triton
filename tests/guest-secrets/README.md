# Guest secret smoke test

Use a disposable account. Choose a fresh name before creating an attested guest on the same KBS series. Pass `--allow-secret-write "$name"` to `triton machine create`. Install the updated CLI on both sides and curl in the guest. Authenticate only the local CLI.

```bash
name="smoke-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
```

Set `GUEST_RUNNER` to an executable that runs its arguments as an exact argument vector in the guest over an authenticated, confidential channel. It must forward stdin and stdout unchanged, return the command status and keep streams out of logs. Disable terminal allocation.

```bash
tests/guest-secrets/run.sh --run a "$TRITON_ACCOUNT_ID" "$name"
```

The test writes disposable bytes from the host, reads them through guest CDH, replaces the value through an attested guest write and checks the bytes again. It removes the secret on exit. If cleanup fails, check the reported name with `triton secret ls` and remove it with `triton secret rm` on the same series.
