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

Run these steps in a folder that holds the downloaded release assets.

## 1. Check the checksums

\`SHA256SUMS\` covers the image files: \`OVMF.fd\`, \`bzImage\`, \`initrd.cpio\`, \`cmdline\`, \`kernel.config\`, \`launch.json\` and \`measurements.json\`. \`triton-kbs-checksums.txt\` covers those files, \`triton-kbs-init\` and \`SHA256SUMS\`. Neither file covers \`VERIFY.md\`, \`kbs-vm-image.txt\`, \`kbs-snp-check-image.txt\` or the \`*.sigstore.json\` bundles. The build provenance in step 3 covers \`VERIFY.md\` and both image digest files.

\`\`\`bash
sha256sum -c SHA256SUMS
sha256sum -c --ignore-missing triton-kbs-checksums.txt
\`\`\`

## 2. Verify the signatures

The release workflow signs both checksum files with cosign keyless signing. The certificate names the workflow, the tag and the push trigger. Rekor, the public Sigstore transparency log, records each signature.

\`\`\`bash
for f in SHA256SUMS triton-kbs-checksums.txt; do
  cosign verify-blob "\$f" --bundle "\$f.sigstore.json" \\
    --certificate-identity '$identity' \\
    --certificate-oidc-issuer '$issuer' \\
    --certificate-github-workflow-trigger push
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

The release builds every KBS part from source: the init, Trustee, the kernel, OVMF, the static disk tools, the initrd and the image. Unmodified nixpkgs packages, such as tini, OpenSSL, QEMU, Python and the C and Rust toolchains, can come from the NixOS binary cache (\`cache.nixos.org\`), signed with the NixOS cache key. Add \`--option substitute false\` to the build commands to rebuild those from source too. That build takes many hours.

\`\`\`bash
git clone --branch $tag https://github.com/$repo.git triton-src
cd triton-src
nix --extra-experimental-features 'nix-command flakes' build .#kbs-image
diff result/SHA256SUMS ../SHA256SUMS
nix --extra-experimental-features 'nix-command flakes' build .#kbs -o kbs
test "\$(sha256sum < kbs/bin/triton-kbs-init)" = "\$(sha256sum < ../triton-kbs-init)"
\`\`\`

## 5. Recompute the launch measurement

This step needs Python and no Nix. It installs the same \`sev-snp-measure\` wheel as the release build, pinned by its sha256 \`$wheel_sha256\`. Its dependency \`cryptography\` comes from PyPI without a pin.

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

## Verify the VM image

The VM image \`$vm_image\` runs the KBS VM with the launcher and QEMU. \`kbs-vm-image.txt\` holds its manifest digest. The release workflow signs the image by digest with the same cosign identity as the checksum files. It also attests the image's build provenance in the registry and in the GitHub attestation API. Pull and run the image by digest.

\`\`\`bash
ref='$vm_image'@\$(cat kbs-vm-image.txt)
cosign verify "\$ref" \\
  --certificate-identity '$identity' \\
  --certificate-oidc-issuer '$issuer' \\
  --certificate-github-workflow-trigger push
gh attestation verify "oci://\$ref" --repo $repo \\
  --signer-workflow $repo/$workflow --source-ref refs/tags/$tag
\`\`\`

The image entrypoint names the folder that holds the image files. These commands use [crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane) to unpack the image, then compare that folder with the release files:

\`\`\`bash
mkdir vm-root
crane export "\$ref" - | tar -x -C vm-root
dir=vm-root\$(crane config "\$ref" | jq -r '.config.Entrypoint[3]')
cmp "\$dir/SHA256SUMS" SHA256SUMS
for f in \$(awk '{print \$2}' SHA256SUMS); do cmp "\$dir/\$f" "\$f"; done
\`\`\`

The image config lists the uncompressed digest of each layer in \`rootfs.diff_ids\`. A rebuild of \`.#kbs-vm\` at the tag gives the same layers and the same config:

\`\`\`bash
nix --extra-experimental-features 'nix-command flakes' build .#kbs-vm -o kbs-vm.tar.gz
config=\$(tar -xzOf kbs-vm.tar.gz manifest.json | jq -r '.[0].Config')
diff <(tar -xzOf kbs-vm.tar.gz "\$config" | jq -S '{config, rootfs}') <(crane config "\$ref" | jq -S '{config, rootfs}')
\`\`\`

## Verify the SNP check image

The SNP hardware check image \`$snp_image\` boots the release image and a diagnostic image on an SNP host. It checks the measurement, the sealing key, genesis and the evidence endpoint. It is a diagnostic tool, not a KBS. \`kbs-snp-check-image.txt\` holds its manifest digest. The release workflow builds it from scratch on both build legs, from the same commit as the release, and signs and attests it like the VM image.

\`\`\`bash
ref='$snp_image'@\$(cat kbs-snp-check-image.txt)
cosign verify "\$ref" \\
  --certificate-identity '$identity' \\
  --certificate-oidc-issuer '$issuer' \\
  --certificate-github-workflow-trigger push
gh attestation verify "oci://\$ref" --repo $repo \\
  --signer-workflow $repo/$workflow --source-ref refs/tags/$tag
\`\`\`

A rebuild of \`.#kbs-snp-check-oci\` at the tag gives the same config and layers, as for the VM image.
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
