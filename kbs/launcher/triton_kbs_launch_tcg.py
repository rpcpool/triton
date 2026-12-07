#!/usr/bin/env python3
"""TEST BUILD ONLY. Runs the KBS VM image under QEMU TCG with no SEV-SNP and a given certificate
table, for the VM image boot smoke. The release VM image never contains this file; CI checks it."""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import triton_kbs_launch as L  # noqa: E402

MARKER = "INSECURE TEST LAUNCHER"


def tcg_argv(argv):
    """Turns the measured SNP command into a TCG command: no KVM, no SEV-SNP object, no OVMF
    (direct kernel boot) and the max vCPU model. Every other argument stays."""
    out, i = [], 0
    while i < len(argv):
        arg = argv[i]
        value = argv[i + 1] if i + 1 < len(argv) else None
        if arg == "-enable-kvm":
            out += ["-accel", "tcg"]
            i += 1
            continue
        if arg == "-machine":
            out += [arg, "q35,memory-backend=ram0"]
        elif arg == "-cpu":
            out += [arg, "max"]
        elif arg == "-object" and value.startswith("sev-snp-guest,"):
            pass
        elif arg == "-bios":
            pass
        else:
            out.append(arg)
            i += 1
            continue
        i += 2
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    r.add_argument("--image", required=True)
    r.add_argument("--disk", default=os.environ.get("TRITON_KBS_DISK"))
    r.add_argument("--certs", required=True, help="a certificate table file, passed as is")
    r.add_argument("--memory", type=int, default=512)
    r.add_argument("--host-port", type=int, default=443)
    r.add_argument("--bind", default="")
    r.add_argument("--qemu", default="qemu-system-x86_64")
    args = p.parse_args(argv)
    L.log(f"{MARKER}: TCG, no SEV-SNP, certificate table {args.certs}")
    try:
        if not args.disk:
            raise L.LaunchError("no data disk: pass --disk or set TRITON_KBS_DISK")
        sums = L.verify_image(args.image)
        L.log(f"image {args.image} matches SHA256SUMS {sums}")
        with open(os.path.join(args.image, "launch.json")) as f:
            launch = L.json.load(f)
        product = next(p for p, cpu in L.CPU_MODEL.items() if cpu in launch["vcpu_types"])
        snp = L.qemu_argv(launch, args.image, product, args.certs, args.disk, args.memory, args.host_port, args.bind, args.qemu)
        argv = tcg_argv(snp)
        L.log("qemu " + L.shlex.join(argv))
        sys.stdout.flush()
        os.execvp(argv[0], argv)
    except (L.LaunchError, OSError, ValueError, KeyError, StopIteration) as e:
        L.log(f"fatal: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
