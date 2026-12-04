#!/usr/bin/env bash
# Writes VERIFY.md into the release assets folder and the release notes for a kbs-v* tag.
# Usage: kbs/release-notes.sh <tag> <assets-dir> <notes-file>
set -euo pipefail

tag=$1 assets=$2 notes=$3
repo=${GITHUB_REPOSITORY:-rpcpool/triton}
workflow=.github/workflows/kbs-release.yml
identity="https://github.com/$repo/$workflow@refs/tags/$tag"
issuer=https://token.actions.githubusercontent.com
m=$assets/measurements.json

test -s "$m"
test -s "$assets/launch.json"
test -s "$assets/cmdline"

vcpus=$(jq -r .launch.vcpus "$m")
mode=$(jq -r .launch.mode "$m")
vmm=$(jq -r .launch.vmm_type "$m")
features=$(jq -r .launch.guest_features "$m")
policy=$(jq -r .launch.policy "$m")
host_data=$(jq -r .launch.host_data "$m")
tool=$(jq -r .tool "$m")
tool_version=$(sed -n 's/.* \([0-9][0-9.]*\)$/\1/p' <<<"$tool")
test -n "$tool_version"
types=$(jq -r '.launch.vcpu_types | join(" ")' "$m")
cmdline=$(cat "$assets/cmdline")

measurements_table() {
  # shellcheck disable=SC2016
  echo '| vCPU type | `MEASUREMENT` |'
  echo '|---|---|'
  jq -r '.measurements | to_entries[] | "| \(.key) | `\(.value)` |"' "$m"
}

cat > "$assets/VERIFY.md" <<EOF
# Verify triton KBS $tag

Run these steps in a folder that holds the downloaded release assets.

## 1. Check the checksums

\`SHA256SUMS\` covers the image files. \`triton-kbs-checksums.txt\` covers every packaged asset, \`SHA256SUMS\` included.

\`\`\`bash
sha256sum -c SHA256SUMS
sha256sum -c --ignore-missing triton-kbs-checksums.txt
\`\`\`

## 2. Verify the signatures

The release workflow signs both checksum files with cosign keyless signing. The certificate names the workflow and the tag. Rekor, the public Sigstore transparency log, records each signature.

\`\`\`bash
for f in SHA256SUMS triton-kbs-checksums.txt; do
  cosign verify-blob "\$f" --bundle "\$f.sigstore.json" \\
    --certificate-identity '$identity' \\
    --certificate-oidc-issuer '$issuer'
done
\`\`\`

## 3. Verify the build provenance

Each asset has a SLSA build provenance attestation from GitHub Actions. \`triton-kbs-provenance.sigstore.json\` holds the same attestation.

\`\`\`bash
for f in *; do
  [ -f "\$f" ] || continue
  case \$f in *.sigstore.json) continue ;; esac
  gh attestation verify "\$f" --repo $repo \\
    --signer-workflow $repo/$workflow --source-ref refs/tags/$tag
done
\`\`\`

Add \`--bundle triton-kbs-provenance.sigstore.json\` to check against the bundle from the release instead of the GitHub attestation API.

## 4. Rebuild from source

The build is reproducible. A rebuild at the tag gives the same bytes. It needs Nix with flakes on x86_64 Linux.

\`\`\`bash
git clone --branch $tag https://github.com/$repo.git triton-src
cd triton-src
nix --extra-experimental-features 'nix-command flakes' build .#kbs-image
diff result/SHA256SUMS ../SHA256SUMS
nix --extra-experimental-features 'nix-command flakes' build .#kbs -o kbs
test "\$(sha256sum < kbs/bin/triton-kbs-init)" = "\$(sha256sum < ../triton-kbs-init)"
\`\`\`

## 5. Recompute the launch measurement

This step needs Python and no Nix. Use the same \`sev-snp-measure\` version as the release.

\`\`\`bash
python3 -m pip install sev-snp-measure==$tool_version
for t in $types; do
  sev-snp-measure --mode $mode --vcpus $vcpus --vcpu-type "\$t" --vmm-type $vmm --guest-features $features \\
    --ovmf OVMF.fd --kernel bzImage --initrd initrd.cpio --append "\$(cat cmdline)" --output-format hex
done
\`\`\`

Each value must equal the entry in \`measurements.json\` and the \`MEASUREMENT\` field of an attestation report from the running KBS.

$(measurements_table)

## Launch parameters

\`launch.json\` holds the launch parameters. The host must launch the VM with exactly these values.

| Parameter | Value |
|---|---|
| vCPUs | $vcpus |
| vCPU model | one of: $types |
| Kernel command line | \`$cmdline\` |
| Guest features | \`$features\` |
| Guest policy | \`$policy\` |
| \`HOST_DATA\` | \`$host_data\` |
| VMM | $vmm |

The guest policy and \`HOST_DATA\` are not part of \`MEASUREMENT\`. A verifier checks them separately in the attestation report. \`kbs/image/README.md\` in the repository describes the full QEMU command line.
EOF

cat > "$notes" <<EOF
Confidential KBS image $tag, built twice from source on clean runners with identical results.

## Launch measurements

$vcpus vCPUs, \`$tool\`.

$(measurements_table)

Kernel command line: \`$cmdline\`. Guest policy: \`$policy\`.

## SHA256SUMS

\`\`\`
$(cat "$assets/SHA256SUMS")
\`\`\`

## Verify

\`\`\`bash
sha256sum -c SHA256SUMS
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \\
  --certificate-identity '$identity' \\
  --certificate-oidc-issuer '$issuer'
gh attestation verify bzImage --repo $repo --signer-workflow $repo/$workflow --source-ref refs/tags/$tag
\`\`\`

\`VERIFY.md\` describes every step, including the rebuild from source and the measurement check.
EOF
