#!/usr/bin/env bash
# Writes VERIFY.md into the release assets folder and the release notes for a kbs-v* tag.
# Usage: kbs/release-notes.sh <tag> <assets-dir> <notes-file>. KBS_VM_IMAGE and KBS_SNP_CHECK_IMAGE name the release images.
set -euo pipefail

tag=$1 assets=$2 notes=$3
repo=${GITHUB_REPOSITORY:-rpcpool/triton}
vm_image=${KBS_VM_IMAGE:-<release image repository>/triton-kbs-vm}
snp_image=${KBS_SNP_CHECK_IMAGE:-<release image repository>/triton-kbs-snp-check}
nix_file=$(dirname "$0")/image/default.nix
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
# The sha256 of the sev-snp-measure wheel that the image build pins, in hex for pip.
test "$(sed -n '/pname = "sev-snp-measure";/{n;s/^ *version = "\(.*\)";$/\1/p}' "$nix_file")" = "$tool_version"
wheel_sri=$(sed -n '/sev_snp_measure-/{n;s/^ *hash = "sha256-\(.*\)";$/\1/p}' "$nix_file")
wheel_sha256=$(base64 -d <<<"$wheel_sri" | od -An -v -tx1 | tr -d ' \n')
[[ $wheel_sha256 =~ ^[0-9a-f]{64}$ ]]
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

Run these steps in a folder that holds the release assets: \`gh release download $tag -R $repo\`.

## 1. Checksums

\`\`\`bash
sha256sum -c SHA256SUMS
sha256sum -c --ignore-missing triton-kbs-checksums.txt
\`\`\`

\`SHA256SUMS\` covers the image files. \`triton-kbs-checksums.txt\` adds \`triton-kbs-keyd\` and \`SHA256SUMS\`. The provenance in step 3 covers every asset, including this file and the image digest files.

## 2. Signatures

\`\`\`bash
for f in SHA256SUMS triton-kbs-checksums.txt kbs-images.txt; do
  cosign verify-blob "\$f" --bundle "\$f.sigstore.json" \\
    --certificate-identity '$identity' \\
    --certificate-oidc-issuer '$issuer' \\
    --certificate-github-workflow-trigger push
done
\`\`\`

## 3. Provenance

\`\`\`bash
for f in *; do
  case \$f in *.sigstore.json) continue ;; esac
  gh attestation verify "\$f" --repo $repo \\
    --signer-workflow $repo/$workflow --source-ref refs/tags/$tag
done
\`\`\`

## 4. Rebuild from source

Needs Nix with flakes on x86_64 Linux.

\`\`\`bash
nix --extra-experimental-features 'nix-command flakes' build github:$repo/$tag#kbs-image
diff result/SHA256SUMS SHA256SUMS
\`\`\`

The release builds every KBS part from source. Unmodified nixpkgs packages, such as tini, OpenSSL and QEMU, can come from the NixOS binary cache. Add \`--option substitute false\` to rebuild those too; it takes many hours.

## 5. Launch measurement

Needs Python. The \`sev-snp-measure\` wheel is pinned by sha256 \`$wheel_sha256\`.

\`\`\`bash
python3 -m venv snp-measure && . snp-measure/bin/activate
echo 'sev-snp-measure==$tool_version --hash=sha256:$wheel_sha256' > snp-measure.txt
python3 -m pip install --require-hashes --no-deps -r snp-measure.txt
python3 -m pip install cryptography
for t in $types; do
  sev-snp-measure --mode $mode --vcpus $vcpus --vcpu-type "\$t" --vmm-type $vmm --guest-features $features \\
    --ovmf OVMF.fd --kernel bzImage --initrd initrd.cpio --append "\$(cat cmdline)" --output-format hex
done
\`\`\`

Each value must match \`measurements.json\` and the \`MEASUREMENT\` in a report from the running KBS.

$(measurements_table)

Launch parameters: $vcpus vCPUs, guest features \`$features\`, guest policy \`$policy\`, \`HOST_DATA\` \`$host_data\`, VMM $vmm. The policy and \`HOST_DATA\` are checked separately from \`MEASUREMENT\`.

## 6. Images

The VM image \`$vm_image\` runs the KBS. The SNP hardware check image \`$snp_image\` checks the KBS on an SNP host.

\`kbs-images.txt\` names both images by digest, one \`<name>@<digest>\` per line. Step 2 checks its signature, which uses an ECDSA P-384 key. That signed file binds the images to this release. Pull and run the images by the digests in it.

\`\`\`bash
cat kbs-images.txt
grep -qxF '$vm_image'@\$(cat kbs-vm-image.txt) kbs-images.txt
grep -qxF '$snp_image'@\$(cat kbs-snp-check-image.txt) kbs-images.txt
\`\`\`

\`cosign verify\` and the provenance attestation are two more checks of the images. Both use an ECDSA P-256 key. Use cosign v3.1.6 or later. An older \`cosign verify\` can accept the provenance attestation alone as an image signature ([GHSA-8984-84r5-8mvx](https://github.com/sigstore/cosign/security/advisories/GHSA-8984-84r5-8mvx)).

\`\`\`bash
for ref in \$(cat kbs-images.txt); do
  cosign verify "\$ref" \\
    --certificate-identity '$identity' \\
    --certificate-oidc-issuer '$issuer' \\
    --certificate-github-workflow-trigger push
  gh attestation verify "oci://\$ref" --repo $repo \\
    --signer-workflow $repo/$workflow --source-ref refs/tags/$tag
done
\`\`\`

To check that the VM image holds these release files, unpack it with [crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane):

\`\`\`bash
ref='$vm_image'@\$(cat kbs-vm-image.txt)
mkdir vm-root && crane export "\$ref" - | tar -x -C vm-root
dir=vm-root\$(crane config "\$ref" | jq -r '.config.Entrypoint[3]')
for f in SHA256SUMS \$(awk '{print \$2}' SHA256SUMS); do cmp "\$dir/\$f" "\$f"; done
\`\`\`

A rebuild of \`.#kbs-vm\` or \`.#kbs-snp-check-oci\` at the tag gives the same image config and layers (\`crane config\`).
EOF

cat > "$notes" <<EOF
Confidential KBS image $tag, built twice from source on clean runners with identical results. Unmodified nixpkgs packages can come from the NixOS binary cache; \`VERIFY.md\` describes a full rebuild.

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
  --certificate-oidc-issuer '$issuer' \\
  --certificate-github-workflow-trigger push
gh attestation verify bzImage --repo $repo --signer-workflow $repo/$workflow --source-ref refs/tags/$tag
\`\`\`

\`VERIFY.md\` describes every step, including the rebuild from source and the measurement check.
EOF
