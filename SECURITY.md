# Security policy

## Supported versions

| Component | Supported |
|---|---|
| KBS (`kbs-v*` releases) | The latest release. A fix ships as a new `kbs-v*` release. |
| `triton` CLI | The `main` branch. No CLI release exists. |
| `triton-attest` | The `main` branch. |

Pre-releases, such as `kbs-v0.1.0-rc.1`, are for testing. They get no fixes.

## Reporting a vulnerability

Report a vulnerability privately through GitHub. Open the repository's **Security** tab and select **Report a vulnerability**. Do not open a public issue for a security problem.

Include the affected component (`triton shreds`, `triton machine`, `triton kbs`, `triton-attest` or the KBS image), the version or commit, and the steps to reproduce.

## Response

- The maintainers confirm the report within 3 business days.
- They send a first assessment within 10 business days.
- They keep you informed until a fix is released, and agree the disclosure date with you.
- They credit you in the advisory unless you ask them not to.

## Scope

This repository holds the `triton` CLI, the SEV-SNP attestation crate and the confidential key broker (KBS) image. The KBS trust model and its current limitations are at https://docs.triton.one/triton-machines. The limitations listed there are known and are not vulnerabilities.
