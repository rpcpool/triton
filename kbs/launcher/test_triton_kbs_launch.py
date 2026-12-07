"""Unit tests for triton_kbs_launch. Run: python3 -m unittest discover -s kbs/launcher"""

import json
import os
import struct
import sys
import tempfile
import unittest

import triton_kbs_launch as L
import triton_kbs_launch_tcg as T

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DATA = os.path.join(ROOT, "crates", "triton-attest", "tests", "data")
LAUNCH = os.path.join(ROOT, "kbs", "image", "launch.json")


def read(name):
    with open(os.path.join(DATA, name), "rb") as f:
        return f.read()


CHIP = bytes(range(1, 65))
MILAN_TCB = {"bl": 3, "tee": 0, "snp": 8, "ucode": 115}
TURIN_TCB = {"fmc": 1, "bl": 2, "tee": 0, "snp": 5, "ucode": 9}


class CertTable(unittest.TestCase):
    def test_matches_the_rust_golden_table(self):
        # triton-attest parses and verifies the same file, so both sides agree on the layout.
        blob = L.cert_table(L.der(read("test-vcek.der")), L.der(read("test-ask.pem")), L.der(read("test-ark.pem")))
        self.assertEqual(blob, read("test-cert-table.bin"))

    def test_layout(self):
        vcek, ask, ark = b"\x30" + b"v" * 9, b"\x30" + b"s" * 19, b"\x30" + b"r" * 29
        blob = L.cert_table(vcek, ask, ark)
        self.assertEqual(len(blob), 4 * 24 + 60)
        entries = [struct.unpack_from("<16sII", blob, i * 24) for i in range(4)]
        self.assertEqual(entries[0], (L.GUID_VCEK, 96, 10))
        self.assertEqual(entries[1], (L.GUID_ASK, 106, 20))
        self.assertEqual(entries[2], (L.GUID_ARK, 126, 30))
        self.assertEqual(blob[72:96], bytes(24))
        self.assertEqual(blob[96:], vcek + ask + ark)

    def test_rejects_non_der_and_oversized(self):
        for bad in (b"", b"\x31abc", b"\x30" + bytes(L.MAX_CERT_LEN)):
            with self.assertRaises(L.LaunchError):
                L.cert_table(bad, b"\x30", b"\x30")

    def test_pem_parsing(self):
        two = read("test-ask.pem") + read("test-ark.pem")
        self.assertEqual(len(L.pem_blocks(two.decode())), 2)
        with self.assertRaises(L.LaunchError):
            L.der(two)
        with self.assertRaises(L.LaunchError):
            L.pem_blocks("-----BEGIN CERTIFICATE-----\nAAAA\n")


class Kds(unittest.TestCase):
    def test_milan_url(self):
        self.assertEqual(
            L.vcek_url("Milan", CHIP, MILAN_TCB),
            "https://kdsintf.amd.com/vcek/v1/Milan/" + CHIP.hex() + "?blSPL=03&teeSPL=00&snpSPL=08&ucodeSPL=115",
        )

    def test_turin_url_uses_eight_bytes_and_fmc(self):
        self.assertEqual(
            L.vcek_url("Turin", CHIP, TURIN_TCB),
            "https://kdsintf.amd.com/vcek/v1/Turin/0102030405060708?blSPL=02&teeSPL=00&snpSPL=05&ucodeSPL=09&fmcSPL=01",
        )

    def test_masked_or_short_chip_ids_fail(self):
        with self.assertRaises(L.LaunchError):
            L.hw_id("Milan", bytes(64))
        with self.assertRaises(L.LaunchError):
            L.hw_id("Milan", CHIP[:8])

    def test_tcb_parsing(self):
        self.assertEqual(L.parse_tcb(bytes([3, 0, 0, 0, 0, 0, 8, 115]), False), MILAN_TCB)
        self.assertEqual(L.parse_tcb(bytes([1, 2, 0, 5, 0, 0, 0, 9]), True), TURIN_TCB)
        with self.assertRaises(L.LaunchError):
            L.parse_tcb(bytes([3, 0, 1, 0, 0, 0, 8, 115]), False)
        with self.assertRaises(L.LaunchError):
            L.parse_tcb(bytes([1, 2, 0, 5, 1, 0, 0, 9]), True)

    def test_tcb_prefix_matches_trustee(self):
        self.assertEqual(L.tcb_prefix(MILAN_TCB), "bl03_tee00_snp08_ucode115")
        self.assertEqual(L.tcb_prefix(TURIN_TCB), "bl02_tee00_snp05_ucode09_fmc01")

    def test_products(self):
        self.assertEqual(L.product_of(0x19, 0x01), "Milan")
        self.assertEqual(L.product_of(0x19, 0x11), "Genoa")
        self.assertEqual(L.product_of(0x19, 0xA0), "Genoa")
        self.assertEqual(L.product_of(0x1A, 0x02), "Turin")
        with self.assertRaises(L.LaunchError):
            L.product_of(0x17, 0x31)

    def test_cache_fetches_once(self):
        calls = []
        chain = (read("test-ask.pem") + read("test-ark.pem"))

        def get(url):
            calls.append(url)
            return chain if url.endswith("/cert_chain") else read("test-vcek.der")

        with tempfile.TemporaryDirectory() as cache:
            first = L.certificates(cache, "Milan", CHIP, MILAN_TCB, get)
            again = L.certificates(cache, "Milan", CHIP, MILAN_TCB, get)
            self.assertEqual(first, again)
            self.assertEqual(len(calls), 2)
            with open(first, "rb") as f:
                self.assertEqual(f.read(), read("test-cert-table.bin"))
            other = L.certificates(cache, "Milan", CHIP, dict(MILAN_TCB, snp=9), get)
            self.assertNotEqual(first, other)
            self.assertEqual(len(calls), 4)


class Image(unittest.TestCase):
    def setUp(self):
        self.image = tempfile.mkdtemp()
        for name in L.IMAGE_FILES + ("measurements.json",):
            with open(os.path.join(self.image, name), "w") as f:
                f.write(name)
        self.write_sums(L.IMAGE_FILES + ("measurements.json",))

    def write_sums(self, names, extra=""):
        with open(os.path.join(self.image, "SHA256SUMS"), "w") as f:
            for name in names:
                f.write(f"{L.sha256_file(os.path.join(self.image, name))}  {name}\n")
            f.write(extra)

    def test_a_matching_image_passes(self):
        self.assertEqual(len(L.verify_image(self.image)), 64)

    def test_a_changed_file_fails(self):
        for name in ("initrd.cpio", "measurements.json"):
            with open(os.path.join(self.image, name), "a") as f:
                f.write("x")
            with self.assertRaisesRegex(L.LaunchError, f"{name} does not match"):
                L.verify_image(self.image)
            self.write_sums(L.IMAGE_FILES + ("measurements.json",))

    def test_an_unlisted_launch_file_fails(self):
        self.write_sums([n for n in L.IMAGE_FILES if n != "bzImage"])
        with self.assertRaisesRegex(L.LaunchError, "does not list bzImage"):
            L.verify_image(self.image)

    def test_malformed_lines_fail(self):
        good = L.sha256_file(os.path.join(self.image, "cmdline"))
        for extra in (f"{good} cmdline\n", f"{good}  ../cmdline\n", f"{good.upper()}  cmdline2\n", f"{good}  cmdline\n"):
            self.write_sums(L.IMAGE_FILES, extra)
            with self.assertRaises(L.LaunchError, msg=extra):
                L.verify_image(self.image)

    def test_run_needs_a_disk(self):
        args = L.parser().parse_args(["run", "--image", self.image])
        args.disk = None
        with self.assertRaisesRegex(L.LaunchError, "no data disk"):
            L.run(args)


class TcgLauncher(unittest.TestCase):
    def test_the_default_qemu_is_found_on_path(self):
        image = tempfile.mkdtemp()
        with open(LAUNCH) as f:
            launch = f.read()
        files = {"OVMF.fd": "", "bzImage": "", "initrd.cpio": "", "cmdline": json.loads(launch)["cmdline"], "launch.json": launch}
        for name, body in files.items():
            with open(os.path.join(image, name), "w") as f:
                f.write(body)
        with open(os.path.join(image, "SHA256SUMS"), "w") as f:
            for name in files:
                f.write(f"{L.sha256_file(os.path.join(image, name))}  {name}\n")
        calls = []

        def execvp(path, argv):
            calls.append((path, argv))
            raise OSError("stop")

        real = T.os.execvp
        T.os.execvp = execvp
        try:
            code = T.main(["run", "--image", image, "--disk", "/d/data.img", "--certs", "/c/certs.bin"])
        finally:
            T.os.execvp = real
        self.assertEqual(code, 1)
        self.assertEqual(calls[0][0], "qemu-system-x86_64")
        self.assertEqual(calls[0][1][:3], ["qemu-system-x86_64", "-accel", "tcg"])


class Qemu(unittest.TestCase):
    def setUp(self):
        with open(LAUNCH) as f:
            self.launch = json.load(f)
        self.image = tempfile.mkdtemp()
        with open(os.path.join(self.image, "cmdline"), "w") as f:
            f.write(self.launch["cmdline"])

    def argv(self, **kw):
        return L.qemu_argv(self.launch, self.image, "Turin", "/c/snp-certs.bin", "/d/data.img", **kw)

    def test_network_is_user_mode_with_outbound_blocked(self):
        argv = self.argv()
        net = argv[argv.index("-netdev") + 1]
        self.assertEqual(
            net, "user,id=n0,restrict=on,net=10.0.2.0/24,host=10.0.2.2,hostfwd=tcp::443-10.0.2.15:443"
        )
        self.assertIn("virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile=", argv)
        net = self.argv(host_port=8443, bind="127.0.0.1")
        self.assertIn("hostfwd=tcp:127.0.0.1:8443-10.0.2.15:443", net[net.index("-netdev") + 1])

    def test_measured_parameters_come_from_launch_json(self):
        argv = self.argv()
        self.assertEqual(argv[argv.index("-cpu") + 1], "EPYC-Turin")
        self.assertEqual(argv[argv.index("-smp") + 1], "4,maxcpus=4")
        self.assertEqual(argv[argv.index("-append") + 1], self.launch["cmdline"])
        self.assertIn("sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy=0x30000,kernel-hashes=on", argv)
        self.assertEqual(argv[argv.index("-fw_cfg") + 1], "name=opt/one.triton/snp-certs,file=/c/snp-certs.bin")

    def test_a_changed_cmdline_or_host_data_fails(self):
        with open(os.path.join(self.image, "cmdline"), "w") as f:
            f.write(self.launch["cmdline"] + " x")
        with self.assertRaises(L.LaunchError):
            self.argv()
        with open(os.path.join(self.image, "cmdline"), "w") as f:
            f.write(self.launch["cmdline"])
        self.launch["host_data"] = "01" + self.launch["host_data"][2:]
        with self.assertRaises(L.LaunchError):
            self.argv()

    def test_tcg_mode_drops_only_kvm_snp_and_firmware(self):
        snp = self.argv()
        tcg = T.tcg_argv(snp)
        self.assertEqual(tcg[1:3], ["-accel", "tcg"])
        self.assertEqual(tcg[tcg.index("-machine") + 1], "q35,memory-backend=ram0")
        self.assertEqual(tcg[tcg.index("-cpu") + 1], "max")
        for gone in ("-enable-kvm", "-bios"):
            self.assertNotIn(gone, tcg)
        self.assertFalse(any(a.startswith("sev-snp-guest") for a in tcg))
        kept = list(snp)
        for flag, value in (("-object", "sev-snp-guest,"), ("-bios", "")):
            i = next(i for i, a in enumerate(kept) if a == flag and kept[i + 1].startswith(value))
            del kept[i : i + 2]
        kept.remove("-enable-kvm")
        for flag in ("-machine", "-cpu"):
            del kept[kept.index(flag) : kept.index(flag) + 2]
        rest = list(tcg)
        for flag in ("-accel", "-machine", "-cpu"):
            del rest[rest.index(flag) : rest.index(flag) + 2]
        self.assertEqual(rest, kept)

    def test_the_release_launcher_has_no_test_mode(self):
        with open(os.path.join(HERE, "triton_kbs_launch.py")) as f:
            source = f.read()
        self.assertNotIn(T.MARKER, source)
        self.assertNotIn("tcg", source.lower())

    def test_network_of(self):
        self.assertEqual(L.network_of("10.0.2.15", 24), "10.0.2.0")
        self.assertEqual(L.network_of("192.168.7.9", 28), "192.168.7.0")


class Supervise(unittest.TestCase):
    CHILD = [sys.executable, "-c", "import time; time.sleep(60)"]

    def test_a_failed_tcb_read_stops_and_reaps_qemu(self):
        children = []
        real = L.subprocess.Popen

        def popen(argv):
            children.append(real(argv))
            return children[-1]

        def fail():
            raise OSError("read /dev/sev")

        L.subprocess.Popen = popen
        try:
            with self.assertRaises(OSError):
                L.supervise(self.CHILD, fail, b"\0" * 8, 0.1, grace=5)
        finally:
            L.subprocess.Popen = real
        self.assertIsNotNone(children[0].returncode)

    def test_a_moved_tcb_stops_qemu(self):
        code = L.supervise(self.CHILD, lambda: b"\1" * 8, b"\0" * 8, 0.1, grace=5)
        self.assertEqual(code, L.EXIT_TCB_CHANGED)

    def test_the_qemu_exit_code_is_returned(self):
        code = L.supervise([sys.executable, "-c", "raise SystemExit(3)"], lambda: b"", b"", 30)
        self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
