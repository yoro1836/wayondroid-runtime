#!/usr/bin/env python3
"""Extract flattened APEX payloads into <rootfs>/apex/<name>@<version>.

This is a host-side fixture helper for the prototype while the runtime does not
implement real loop-device mounts. It reads each /system/apex/*.apex archive,
gets the package name/version from apex_manifest.pb, and extracts its
apex_payload.img with debugfs.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile


def read_varint(data, offset):
    result = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7


def parse_manifest(data):
    name = None
    version = None
    offset = 0
    while offset < len(data):
        key, offset = read_varint(data, offset)
        field = key >> 3
        wire = key & 7
        if wire == 0:
            value, offset = read_varint(data, offset)
            if field == 2:
                version = value
        elif wire == 1:
            offset += 8
        elif wire == 2:
            length, offset = read_varint(data, offset)
            value = data[offset:offset + length]
            offset += length
            if field == 1:
                name = value.decode()
        elif wire == 5:
            offset += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
    if name is None or version is None:
        raise ValueError("manifest has no name/version")
    return name, version


def extract_one(rootfs, apex_path):
    with zipfile.ZipFile(apex_path) as archive:
        name, version = parse_manifest(archive.read("apex_manifest.pb"))
        target = os.path.join(rootfs, "apex_payload", f"{name}@{version}")
        mount_point = os.path.join(rootfs, "apex", f"{name}@{version}")
        with tempfile.TemporaryDirectory() as tmp:
            archive.extract("apex_payload.img", tmp)
            image = os.path.join(tmp, "apex_payload.img")
            if os.path.isdir(target):
                shutil.rmtree(target)
            os.makedirs(target)
            if os.path.isdir(mount_point):
                shutil.rmtree(mount_point)
            os.makedirs(mount_point)
            subprocess.run(
                ["/usr/sbin/debugfs", "-R", f"rdump / {target}", image],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )
        return name, version


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <rootfs>", file=sys.stderr)
        return 2
    rootfs = sys.argv[1]
    apex_dir = os.path.join(rootfs, "system", "apex")
    count = 0
    for entry in sorted(os.listdir(apex_dir)):
        if not entry.endswith(".apex"):
            continue
        path = os.path.join(apex_dir, entry)
        name, version = extract_one(rootfs, path)
        print(f"{entry}: {name}@{version}")
        count += 1
    print(f"extracted {count} APEX payloads")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
