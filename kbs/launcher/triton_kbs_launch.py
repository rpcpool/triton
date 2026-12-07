#!/usr/bin/env python3
"""Launches the KBS VM: checks the image files against SHA256SUMS, reads the chip ID and reported
TCB from /dev/sev, fetches the VCEK, ASK and ARK from AMD KDS (cached by chip and TCB), writes them
as a GHCB certificate table and starts QEMU with the table in fw_cfg and the launch parameters
from launch.json. See kbs/README.md."""

import argparse
import base64
import ctypes
import fcntl
import hashlib
import json
import os
import shlex
import signal
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

KDS = "https://kdsintf.amd.com"
FW_CFG_NAME = "opt/one.triton/snp-certs"

# GHCB certificate table GUIDs in RFC 4122 byte order, as the sev crate writes them.
GUID_VCEK = bytes.fromhex("63da758de6644564adc5f4b93be8accd")
GUID_ASK = bytes.fromhex("4ab7b379bbac4fe4a02f05aef327c782")
GUID_ARK = bytes.fromhex("c0b406a4a803495297433fb6014cd0ae")
ENTRY_LEN = 24
MAX_CERT_LEN = 4096

# linux/psp-sev.h: _IOWR('S', 0x0, struct sev_issue_cmd), a packed {u32 cmd; u64 data; u32 error}.
SEV_ISSUE_CMD = 0xC0105300
SEV_GET_ID2 = 8
SNP_PLATFORM_STATUS = 9

# The vCPU model for each product. launch.json lists the measured ones.
CPU_MODEL = {"Milan": "EPYC-Milan", "Genoa": "EPYC-Genoa", "Turin": "EPYC-Turin"}

# Exit code when the reported TCB changes under a running VM.
EXIT_TCB_CHANGED = 75

# The image files that QEMU reads. SHA256SUMS must list each of them.
IMAGE_FILES = ("OVMF.fd", "bzImage", "initrd.cpio", "cmdline", "launch.json")


class LaunchError(Exception):
    pass


def log(msg):
    print(f"triton-kbs-launch: {msg}", file=sys.stderr, flush=True)


# --- TCB and KDS -------------------------------------------------------------------------------


def parse_tcb(raw, turin):
    """Parses a raw 8-byte TCB_VERSION. Turin puts the FMC SVN first."""
    if len(raw) != 8:
        raise LaunchError(f"TCB_VERSION is {len(raw)} bytes")
    if turin:
        tcb = {"fmc": raw[0], "bl": raw[1], "tee": raw[2], "snp": raw[3], "ucode": raw[7]}
        reserved = raw[4:7]
    else:
        tcb = {"bl": raw[0], "tee": raw[1], "snp": raw[6], "ucode": raw[7]}
        reserved = raw[2:6]
    if any(reserved):
        raise LaunchError(f"TCB_VERSION {raw.hex()} has nonzero reserved bytes")
    return tcb


def hw_id(product, chip_id):
    """The KDS hardware ID: the first 8 bytes of CHIP_ID on Turin, all 64 bytes before."""
    if len(chip_id) != 64:
        raise LaunchError(f"chip ID is {len(chip_id)} bytes")
    if not any(chip_id):
        raise LaunchError("chip ID is all zeros: the host masks it (MASK_CHIP_ID)")
    return (chip_id[:8] if product == "Turin" else chip_id).hex()


def tcb_prefix(tcb):
    """The TCB part of cache paths, as Trustee's offline store names VCEK files."""
    s = "bl{bl:02}_tee{tee:02}_snp{snp:02}_ucode{ucode:02}".format(**tcb)
    if "fmc" in tcb:
        s += "_fmc{fmc:02}".format(**tcb)
    return s


def vcek_url(product, chip_id, tcb, base=KDS):
    """The KDS VCEK URL, in the same form as triton-attest's kds_vcek_urls."""
    url = "{}/vcek/v1/{}/{}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}".format(
        base, product, hw_id(product, chip_id), tcb["bl"], tcb["tee"], tcb["snp"], tcb["ucode"]
    )
    if "fmc" in tcb:
        url += "&fmcSPL={:02}".format(tcb["fmc"])
    return url


def chain_url(product, base=KDS):
    return f"{base}/vcek/v1/{product}/cert_chain"


def pem_blocks(text):
    """The DER of each CERTIFICATE block in a PEM text, in order."""
    out, body = [], None
    for line in text.splitlines():
        line = line.strip()
        if line == "-----BEGIN CERTIFICATE-----":
            body = []
        elif line == "-----END CERTIFICATE-----":
            if body is None:
                raise LaunchError("PEM END without BEGIN")
            out.append(base64.b64decode("".join(body), validate=True))
            body = None
        elif body is not None:
            body.append(line)
    if body is not None:
        raise LaunchError("PEM BEGIN without END")
    return out


def der(data):
    """Accepts one DER certificate or one PEM certificate and returns DER."""
    if data.lstrip().startswith(b"-----BEGIN"):
        blocks = pem_blocks(data.decode("ascii"))
        if len(blocks) != 1:
            raise LaunchError(f"expected one PEM certificate, found {len(blocks)}")
        data = blocks[0]
    check_der(data)
    return data


def check_der(data):
    if not data or data[0] != 0x30 or len(data) > MAX_CERT_LEN:
        raise LaunchError(f"not a DER certificate of at most {MAX_CERT_LEN} bytes")


def cert_table(vcek, ask, ark):
    """A GHCB certificate table: VCEK, ASK, ARK entries, a zero entry, then the DER bytes."""
    certs = [(GUID_VCEK, vcek), (GUID_ASK, ask), (GUID_ARK, ark)]
    out = bytearray()
    offset = (len(certs) + 1) * ENTRY_LEN
    for guid, data in certs:
        check_der(data)
        out += guid + struct.pack("<II", offset, len(data))
        offset += len(data)
    out += bytes(ENTRY_LEN)
    for _, data in certs:
        out += data
    return bytes(out)


# --- /dev/sev ----------------------------------------------------------------------------------


def _issue(fd, cmd, buf):
    arg = bytearray(struct.pack("<IQI", cmd, ctypes.addressof(buf), 0))
    try:
        fcntl.ioctl(fd, SEV_ISSUE_CMD, arg, True)
    except OSError as e:
        error = struct.unpack("<IQI", arg)[2]
        raise LaunchError(f"/dev/sev command {cmd}: {e.strerror}, firmware error {error:#x}") from e


def read_platform(device="/dev/sev"):
    """Returns (chip_id, reported_tcb_raw). Both commands work on a read-only descriptor."""
    fd = os.open(device, os.O_RDONLY | os.O_CLOEXEC)
    try:
        # sev_user_data_get_id: socket1[64], socket2[64]. SNP reports carry socket 1's ID.
        ids = ctypes.create_string_buffer(128)
        get_id = ctypes.create_string_buffer(struct.pack("<QI", ctypes.addressof(ids), 128), 12)
        _issue(fd, SEV_GET_ID2, get_id)
        # sev_user_data_snp_status: REPORTED_TCB_VERSION is the u64 at offset 24.
        status = ctypes.create_string_buffer(32)
        _issue(fd, SNP_PLATFORM_STATUS, status)
        return ids.raw[:64], status.raw[24:32]
    finally:
        os.close(fd)


def detect_product(cpuinfo="/proc/cpuinfo"):
    family = model = None
    with open(cpuinfo) as f:
        for line in f:
            key, _, value = line.partition(":")
            key = key.strip()
            if key == "cpu family" and family is None:
                family = int(value)
            elif key == "model" and model is None:
                model = int(value)
    return product_of(family, model)


def product_of(family, model):
    if family == 0x19 and model is not None and model < 0x10:
        return "Milan"
    if family == 0x19 and model is not None and (0x10 <= model < 0x20 or 0xA0 <= model < 0xB0):
        return "Genoa"
    if family == 0x1A:
        return "Turin"
    raise LaunchError(f"unknown SEV-SNP product: CPU family {family} model {model}")


# --- KDS fetch and cache -----------------------------------------------------------------------


def fetch(url, attempts=3):
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                return r.read(64 * 1024)
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or attempt == attempts:
                raise LaunchError(f"GET {url}: HTTP {e.code}") from e
        except urllib.error.URLError as e:
            if attempt == attempts:
                raise LaunchError(f"GET {url}: {e.reason}") from e
        time.sleep(2**attempt)
    raise LaunchError(f"GET {url}: no answer")


def write_atomic(path, data):
    tmp = f"{path}.tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def certificates(cache, product, chip_id, tcb, get=fetch):
    """Returns the certificate table for the chip and TCB, from the cache or from KDS."""
    folder = os.path.join(cache, product, hw_id(product, chip_id), tcb_prefix(tcb))
    blob = os.path.join(folder, "snp-certs.bin")
    if os.path.exists(blob):
        log(f"certificates from the cache {folder}")
        return blob
    os.makedirs(folder, exist_ok=True)
    vcek = get(vcek_url(product, chip_id, tcb))
    check_der(vcek)
    chain = pem_blocks(get(chain_url(product)).decode("ascii"))
    if len(chain) != 2:
        raise LaunchError(f"the KDS cert_chain holds {len(chain)} certificates, not ASK and ARK")
    ask, ark = chain
    write_atomic(os.path.join(folder, "vcek.der"), vcek)
    write_atomic(blob, cert_table(vcek, ask, ark))
    log(f"certificates from AMD KDS into {folder}")
    return blob


# --- Image -------------------------------------------------------------------------------------


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_image(image):
    """Checks every file in the image's SHA256SUMS and returns the sha256 of SHA256SUMS.
    SHA256SUMS must list each file in IMAGE_FILES by its plain name."""
    sums = os.path.join(image, "SHA256SUMS")
    listed = {}
    with open(sums) as f:
        for n, line in enumerate(f, 1):
            digest, sep, name = line.rstrip("\n").partition("  ")
            if not sep or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise LaunchError(f"SHA256SUMS line {n} is not '<sha256>  <name>'")
            if not name or "/" in name or name in (".", "..") or name in listed:
                raise LaunchError(f"SHA256SUMS line {n} names {name!r}")
            listed[name] = digest
    missing = [name for name in IMAGE_FILES if name not in listed]
    if missing:
        raise LaunchError(f"SHA256SUMS does not list {' '.join(missing)}")
    for name, digest in listed.items():
        if sha256_file(os.path.join(image, name)) != digest:
            raise LaunchError(f"{name} does not match SHA256SUMS")
    return sha256_file(sums)


# --- QEMU --------------------------------------------------------------------------------------


def qemu_argv(launch, image, product, certs, disk, memory=2048, host_port=443, bind="", qemu="qemu-system-x86_64"):
    """The QEMU command line for the measured launch in launch.json, with the data disk, the
    user-mode network and the certificate table. Outbound guest traffic is blocked."""
    cpu = CPU_MODEL[product]
    if cpu not in launch["vcpu_types"]:
        raise LaunchError(f"{cpu} is not a measured vCPU type")
    if launch["guest_features"] != "0x1" or launch["mode"] != "snp" or launch["vmm_type"] != "QEMU":
        raise LaunchError("launch.json asks for a launch this tool does not make")
    if any(c not in "0" for c in launch["host_data"]):
        raise LaunchError("launch.json sets HOST_DATA, which this tool does not pass")
    net = launch["net"]
    prefix = int(net["prefix"])
    vcpus = int(launch["vcpus"])
    with open(os.path.join(image, "cmdline")) as f:
        cmdline = f.read()
    if cmdline != launch["cmdline"]:
        raise LaunchError("the image cmdline is not the launch.json cmdline")
    subnet = network_of(net["address"], prefix)
    return [
        qemu,
        "-enable-kvm", "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot",
        "-machine", "q35,confidential-guest-support=sev0,memory-backend=ram0",
        "-cpu", cpu,
        "-smp", f"{vcpus},maxcpus={vcpus}",
        "-m", str(memory),
        "-object", f"memory-backend-memfd,id=ram0,size={memory}M,share=true,prealloc=false",
        "-object", f"sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy={launch['policy']},kernel-hashes=on",
        "-bios", os.path.join(image, "OVMF.fd"),
        "-kernel", os.path.join(image, "bzImage"),
        "-initrd", os.path.join(image, "initrd.cpio"),
        "-append", cmdline,
        "-drive", f"file={disk},if=none,format=raw,id=data0",
        "-device", "virtio-blk-pci,drive=data0,disable-legacy=on,iommu_platform=on",
        "-netdev", f"user,id=n0,restrict=on,net={subnet}/{prefix},host={net['gateway']},"
        f"hostfwd=tcp:{bind}:{host_port}-{net['address']}:{net['port']}",
        "-device", "virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile=",
        "-fw_cfg", f"name={FW_CFG_NAME},file={certs}",
        "-serial", "stdio",
    ]


def network_of(address, prefix):
    a = struct.unpack(">I", bytes(int(p) for p in address.split(".")))[0]
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return ".".join(str(b) for b in struct.pack(">I", a & mask))


def stop(child, grace=30):
    """Terminates `child` if it still runs and reaps it, killing it after `grace` seconds."""
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def supervise(argv, read_tcb, initial, interval, grace=30):
    """Runs QEMU and returns its exit code, or EXIT_TCB_CHANGED after it stops QEMU for a moved
    TCB. Any error, such as a failed TCB read, also stops and reaps QEMU before it propagates."""
    child = subprocess.Popen(argv)

    def forward(signum, _frame):
        child.send_signal(signum)

    previous = {s: signal.signal(s, forward) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        while True:
            try:
                return child.wait(timeout=interval)
            except subprocess.TimeoutExpired:
                pass
            now = read_tcb()
            if now != initial:
                log(f"reported TCB changed from {initial.hex()} to {now.hex()}; stopping QEMU")
                return EXIT_TCB_CHANGED
    finally:
        stop(child, grace)
        for s, handler in previous.items():
            signal.signal(s, handler)


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    b = sub.add_parser("blob", help="write a certificate table from VCEK, ASK and ARK files")
    for name in ("vcek", "ask", "ark"):
        b.add_argument(f"--{name}", required=True, help="DER or PEM file")
    b.add_argument("-o", "--output", required=True)
    c = sub.add_parser("certs", help="fetch the certificate table for this chip and print its path")
    run_common(c)
    r = sub.add_parser("run", help="fetch the certificates and run QEMU")
    run_common(r)
    r.add_argument("--image", required=True, help="the kbs-image folder")
    r.add_argument("--disk", default=os.environ.get("TRITON_KBS_DISK"), help="the raw data disk; default $TRITON_KBS_DISK")
    r.add_argument("--memory", type=int, default=2048, help="MiB")
    r.add_argument("--host-port", type=int, default=443)
    r.add_argument("--bind", default="", help="host address for the forwarded port; default all")
    r.add_argument("--qemu", default="qemu-system-x86_64")
    r.add_argument("--tcb-interval", type=float, default=300, help="seconds between TCB checks")
    r.add_argument("--dry-run", action="store_true", help="print the QEMU command and exit")
    return p


def run_common(p):
    p.add_argument(
        "--cache",
        default=os.environ.get("TRITON_KBS_CACHE", "/var/cache/triton-kbs-launch"),
        help="the certificate cache folder; default $TRITON_KBS_CACHE or /var/cache/triton-kbs-launch",
    )
    p.add_argument("--device", default="/dev/sev")
    p.add_argument("--product", choices=sorted(CPU_MODEL), help="default: from /proc/cpuinfo")


def platform_certs(args):
    """Reads the chip and TCB and returns (product, raw TCB, certificate table path)."""
    product = args.product or detect_product()
    chip_id, tcb_raw = read_platform(args.device)
    tcb = parse_tcb(tcb_raw, product == "Turin")
    log(f"{product} chip {hw_id(product, chip_id)} reported TCB {tcb_prefix(tcb)}")
    return product, tcb_raw, certificates(args.cache, product, chip_id, tcb)


def run(args):
    if not args.disk:
        raise LaunchError("no data disk: pass --disk or set TRITON_KBS_DISK")
    sums = verify_image(args.image)
    log(f"image {args.image} matches SHA256SUMS {sums}")
    with open(os.path.join(args.image, "launch.json")) as f:
        launch = json.load(f)
    product, tcb_raw, certs = platform_certs(args)
    argv = qemu_argv(launch, args.image, product, certs, args.disk, args.memory, args.host_port, args.bind, args.qemu)
    if args.dry_run:
        print(shlex.join(argv))
        return 0
    return supervise(argv, lambda: read_platform(args.device)[1], tcb_raw, args.tcb_interval)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "blob":
            data = [der(open(getattr(args, n), "rb").read()) for n in ("vcek", "ask", "ark")]
            write_atomic(args.output, cert_table(*data))
            return 0
        if args.command == "certs":
            print(platform_certs(args)[2])
            return 0
        return run(args)
    except (LaunchError, OSError, ValueError, KeyError) as e:
        log(f"fatal: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
