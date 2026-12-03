"""Compute the expected SNP launch MEASUREMENT for each vCPU type in launch.json.

Usage: measure.py <launch.json> <OVMF.fd> <bzImage> <initrd> <init-label> <trustee-tag> <trustee-commit>
    </initrd/path>=<file>... > measurements.json
"""

import hashlib
import json
import subprocess
import sys


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def tool_version():
    out = subprocess.run(["sev-snp-measure", "--version"], check=True, capture_output=True, text=True)
    return (out.stdout + out.stderr).strip()


def measure(launch, vcpu_type, ovmf, kernel, initrd):
    cmd = [
        "sev-snp-measure",
        "--mode", launch["mode"],
        "--vcpus", str(launch["vcpus"]),
        "--vcpu-type", vcpu_type,
        "--vmm-type", launch["vmm_type"],
        "--guest-features", launch["guest_features"],
        "--ovmf", ovmf,
        "--kernel", kernel,
        "--initrd", initrd,
        "--append", launch["cmdline"],
        "--output-format", "hex",
    ]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.split()
    value = out[-1]
    if len(value) != 96:
        raise SystemExit(f"unexpected sev-snp-measure output: {out!r}")
    return value


def main():
    launch_path, ovmf, kernel, initrd, init_label, trustee_tag, trustee_commit = sys.argv[1:8]
    files = dict(arg.split("=", 1) for arg in sys.argv[8:])
    with open(launch_path) as f:
        launch = json.load(f)
    doc = {
        "artifacts": {
            "OVMF.fd": sha256(ovmf),
            "bzImage": sha256(kernel),
            "initrd.cpio": sha256(initrd),
        },
        "init": init_label,
        "initrd_files": {path: sha256(f) for path, f in sorted(files.items())},
        "launch": launch,
        "measurements": {
            t: measure(launch, t, ovmf, kernel, initrd) for t in launch["vcpu_types"]
        },
        "tool": tool_version(),
        "trustee": {"commit": trustee_commit, "tag": trustee_tag},
    }
    json.dump(doc, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
