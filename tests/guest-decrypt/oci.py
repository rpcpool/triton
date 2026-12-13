#!/usr/bin/env python3
"""Test helper for the guest decrypt proof: builds a small OCI image, pushes OCI layouts
to a plain-HTTP registry, tampers with blobs and compares unpacked trees. Stdlib only."""

import argparse
import gzip
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import urllib.error
import urllib.request

MTIME = 1_700_000_000
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CONFIG = "application/vnd.docker.container.image.v1+json"
TYPES = {
    "oci": {"tar": "application/vnd.oci.image.layer.v1.tar", "gzip": "application/vnd.oci.image.layer.v1.tar+gzip"},
    "docker": {"tar": "application/vnd.docker.image.rootfs.diff.tar", "gzip": "application/vnd.docker.image.rootfs.diff.tar.gzip"},
}


def sha256(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def noise(seed, size):
    """Deterministic incompressible bytes."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


# Each entry: (path, kind, data-or-target, mode). Kinds: dir, file, symlink, hardlink.
def layers(whiteouts):
    l1 = [
        ("bin", "dir", None, 0o755),
        ("bin/hello", "file", b"#!/bin/sh\necho hello from an encrypted layer\n", 0o755),
        ("etc", "dir", None, 0o755),
        ("etc/hostname", "file", b"layer-one\n", 0o644),
        ("etc/link", "symlink", "hostname", 0o777),
        ("data", "dir", None, 0o755),
        ("data/blob1", "file", noise("blob1", 3 << 20), 0o600),
        ("opt", "dir", None, 0o755),
        ("opt/gone.txt", "file", b"removed by a whiteout in layer two\n", 0o644),
        ("opt/keep.txt", "file", b"kept\n", 0o644),
        ("opt/dir", "dir", None, 0o750),
        ("opt/dir/old.txt", "file", b"hidden by an opaque whiteout\n", 0o644),
    ]
    l2 = [
        ("opt", "dir", None, 0o755),
        ("opt/dir", "dir", None, 0o750),
        ("opt/dir/new.txt", "file", b"new in layer two\n", 0o644),
        ("data", "dir", None, 0o755),
        ("data/blob2", "file", noise("blob2", 2 << 20), 0o644),
        ("data/blob2-link", "hardlink", "data/blob2", 0o644),
    ]
    if whiteouts:
        l2 += [("opt/.wh.gone.txt", "file", b"", 0o644), ("opt/dir/.wh..wh..opq", "file", b"", 0o644)]
    l3 = [
        ("etc", "dir", None, 0o755),
        ("etc/hostname", "file", b"layer-three\n", 0o644),
        ("data", "dir", None, 0o755),
        ("data/small", "file", noise("small", 4096), 0o644),
    ]
    return [(l1, "gzip"), (l2, "tar"), (l3, "gzip")]


def make_tar(entries, uid, gid):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for path, kind, data, mode in entries:
            ti = tarfile.TarInfo(path)
            ti.mtime, ti.mode, ti.uid, ti.gid = MTIME, mode, uid, gid
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                t.addfile(ti)
            elif kind == "symlink":
                ti.type, ti.linkname = tarfile.SYMTYPE, data
                t.addfile(ti)
            elif kind == "hardlink":
                ti.type, ti.linkname = tarfile.LNKTYPE, data
                t.addfile(ti)
            else:
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def apply_layer(tree, entries):
    """Applies one layer to an expected tree. Whiteouts hide lower layers only, so they go first."""
    entries = sorted(entries, key=lambda e: not os.path.basename(e[0]).startswith(".wh."))
    for path, kind, data, mode in entries:
        parent, name = os.path.split(path)
        if name == ".wh..wh..opq":
            for p in [p for p in tree if p.startswith(parent + "/")]:
                del tree[p]
            continue
        if name.startswith(".wh."):
            gone = os.path.join(parent, name[4:])
            for p in [p for p in tree if p == gone or p.startswith(gone + "/")]:
                del tree[p]
            continue
        if kind == "dir":
            tree[path] = ["dir", mode, None]
        elif kind == "symlink":
            tree[path] = ["symlink", None, data]
        elif kind == "hardlink":
            tree[path] = ["hardlink", None, data]
        else:
            tree[path] = ["file", mode, hashlib.sha256(data).hexdigest()]


def write_blob(layout, data):
    d = sha256(data)
    with open(os.path.join(layout, "blobs", "sha256", d[7:]), "wb") as f:
        f.write(data)
    return d


def cmd_mkimage(a):
    os.makedirs(os.path.join(a.layout, "blobs", "sha256"))
    kinds = TYPES[a.types]
    descs, diff_ids, tree, per_layer = [], [], {}, []
    for entries, comp in layers(a.whiteouts):
        raw = make_tar(entries, a.uid, a.gid)
        blob = gzip.compress(raw, mtime=0) if comp == "gzip" else raw
        descs.append({"mediaType": kinds[comp], "digest": write_blob(a.layout, blob), "size": len(blob)})
        diff_ids.append(sha256(raw))
        apply_layer(tree, entries)
        one = {}
        apply_layer(one, [e for e in entries if not os.path.basename(e[0]).startswith(".wh.")])
        per_layer.append(one)
    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {"Cmd": ["/bin/hello"], "Env": ["PATH=/bin"], "WorkingDir": "/"},
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
        "history": [{"created_by": "guest-decrypt test layer"} for _ in diff_ids],
    }
    cbytes = json.dumps(config, sort_keys=True).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST if a.types == "oci" else DOCKER_MANIFEST,
        "config": {"mediaType": OCI_CONFIG if a.types == "oci" else DOCKER_CONFIG, "digest": write_blob(a.layout, cbytes), "size": len(cbytes)},
        "layers": descs,
    }
    mbytes = json.dumps(manifest, sort_keys=True).encode()
    md = write_blob(a.layout, mbytes)
    index = {"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [{"mediaType": manifest["mediaType"], "digest": md, "size": len(mbytes)}]}
    with open(os.path.join(a.layout, "index.json"), "w") as f:
        json.dump(index, f)
    with open(os.path.join(a.layout, "oci-layout"), "w") as f:
        f.write('{"imageLayoutVersion":"1.0.0"}')
    with open(a.expect, "w") as f:
        json.dump({"rootfs": tree, "layers": per_layer}, f, indent=1, sort_keys=True)
    print(md)


def request(method, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {url}: HTTP {e.code}: {e.read()[:500]!r}")


def upload(base, repo, data):
    d = sha256(data)
    _, h, _ = request("POST", f"{base}/v2/{repo}/blobs/uploads/")
    loc = h["Location"]
    loc = loc if loc.startswith("http") else base + loc
    sep = "&" if "?" in loc else "?"
    request("PUT", f"{loc}{sep}digest={d}", data, {"Content-Type": "application/octet-stream", "Content-Length": str(len(data))})
    return d


def put_manifest(base, repo, tag, mbytes, media_type):
    _, h, _ = request("PUT", f"{base}/v2/{repo}/manifests/{tag}", mbytes, {"Content-Type": media_type})
    return h.get("Docker-Content-Digest")


def read_layout(layout):
    with open(os.path.join(layout, "index.json")) as f:
        desc = json.load(f)["manifests"][0]
    with open(os.path.join(layout, "blobs", "sha256", desc["digest"][7:]), "rb") as f:
        mbytes = f.read()
    return desc, mbytes, json.loads(mbytes)


def blob(layout, digest):
    with open(os.path.join(layout, "blobs", "sha256", digest[7:]), "rb") as f:
        return f.read()


def cmd_push(a):
    """Uploads the blobs and the manifest bytes of an OCI layout unchanged."""
    desc, mbytes, m = read_layout(a.layout)
    base = f"http://{a.registry}"
    for b in [m["config"]] + m["layers"]:
        upload(base, a.repo, blob(a.layout, b["digest"]))
    stored = put_manifest(base, a.repo, a.tag, mbytes, m.get("mediaType", desc["mediaType"]))
    if stored != desc["digest"]:
        sys.exit(f"registry stored {stored}, layout has {desc['digest']}")
    print(desc["digest"])


def cmd_tamper_hmac(a):
    """Flips one ciphertext byte of a layer and re-points the manifest at it, so the blob
    digest matches and only the HMAC in pubopts can catch it."""
    _, _, m = read_layout(a.layout)
    layer = m["layers"][a.layer]
    data = bytearray(blob(a.layout, layer["digest"]))
    data[len(data) // 2] ^= 0x01
    base = f"http://{a.registry}"
    for b in [m["config"]] + m["layers"]:
        upload(base, a.repo, blob(a.layout, b["digest"]))
    layer["digest"], layer["size"] = upload(base, a.repo, bytes(data)), len(data)
    mbytes = json.dumps(m, sort_keys=True).encode()
    print(put_manifest(base, a.repo, a.tag, mbytes, m["mediaType"]))


def cmd_tamper_storage(a):
    """Flips one byte of a stored blob in the registry's filesystem storage."""
    hexd = a.digest[7:]
    p = os.path.join(a.root, "docker", "registry", "v2", "blobs", "sha256", hexd[:2], hexd, "data")
    with open(p, "r+b") as f:
        f.seek(os.path.getsize(p) // 2)
        b = f.read(1)
        f.seek(-1, os.SEEK_CUR)
        f.write(bytes([b[0] ^ 0x01]))


def listing(root):
    out, inodes = {}, {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for n in sorted(dirnames + filenames):
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, root)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ["symlink", None, os.readlink(p)]
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ["dir", stat.S_IMODE(st.st_mode), None]
            elif stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) in inodes:
                # A later path on the same device and inode is a hardlink to the first one.
                out[rel] = ["hardlink", None, inodes[(st.st_dev, st.st_ino)]]
            elif stat.S_ISREG(st.st_mode):
                inodes[(st.st_dev, st.st_ino)] = rel
                with open(p, "rb") as f:
                    out[rel] = ["file", stat.S_IMODE(st.st_mode), hashlib.sha256(f.read()).hexdigest()]
            else:
                out[rel] = ["other", stat.S_IMODE(st.st_mode), None]
    return out


def diff(want, got):
    bad = []
    for p in sorted(set(want) | set(got)):
        if want.get(p) != got.get(p):
            bad.append(f"  {p}: want {want.get(p)} got {got.get(p)}")
    return bad


def cmd_compare(a):
    """Compares a merged rootfs, or each unpacked layer directory, with the expected trees."""
    with open(a.expect) as f:
        exp = json.load(f)
    if a.rootfs:
        bad = diff(exp["rootfs"], listing(a.rootfs))
        if bad:
            sys.exit("rootfs differs from the source image:\n" + "\n".join(bad))
        print(f"rootfs matches the source image: {len(exp['rootfs'])} entries")
        return
    dirs = [os.path.join(a.layers, d) for d in sorted(os.listdir(a.layers))]
    # Whiteouts become character devices in a layer directory; the merged view hides them.
    got = [{k: v for k, v in listing(d).items() if v[0] != "other"} for d in dirs]
    for i, want in enumerate(exp["layers"]):
        if not any(not diff(want, g) for g in got):
            sys.exit(f"no unpacked layer directory matches source layer {i}")
        print(f"layer {i} matches an unpacked layer directory: {len(want)} entries")


def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="cmd", required=True)
    m = s.add_parser("mkimage")
    m.add_argument("layout")
    m.add_argument("expect")
    m.add_argument("--uid", type=int, default=0)
    m.add_argument("--gid", type=int, default=0)
    m.add_argument("--types", choices=["oci", "docker"], default="oci")
    m.add_argument("--no-whiteouts", dest="whiteouts", action="store_false")
    m.set_defaults(fn=cmd_mkimage)
    for name, fn in [("push", cmd_push), ("tamper-hmac", cmd_tamper_hmac)]:
        x = s.add_parser(name)
        x.add_argument("layout")
        x.add_argument("registry")
        x.add_argument("repo")
        x.add_argument("tag")
        x.add_argument("--layer", type=int, default=0)
        x.set_defaults(fn=fn)
    t = s.add_parser("tamper-storage")
    t.add_argument("root")
    t.add_argument("digest")
    t.set_defaults(fn=cmd_tamper_storage)
    c = s.add_parser("compare")
    c.add_argument("expect")
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--rootfs")
    g.add_argument("--layers")
    c.set_defaults(fn=cmd_compare)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
