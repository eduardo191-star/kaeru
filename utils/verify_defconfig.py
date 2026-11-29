#!/usr/bin/env python3
"""
Cross-check the addresses utils/parse.py wrote into a defconfig against an
authoritative function list, so a wrong guess fails the CI job instead of
producing a bootloader that bricks the phone.

The function list is one hex address per line, taken from a decompilation of
*that same* LK image (see validated/README.md). Data symbols (bootmode, boot
command line buffers) and call sites (CONFIG_*_CALLER) are expected not to be
function starts and are reported separately.

Usage:
    utils/verify_defconfig.py <defconfig> <lk_image> <starts_file> [--strict]

Exit code is 1 when a *_ADDRESS entry is outside the image, or when --strict is
given and a required configuration key is missing.
"""
import os
import re
import struct
import sys

DATA_KEYS = {
    "CONFIG_BOOTLOADER_BASE",
    "CONFIG_BOOTLOADER_SIZE",
}
DATA_SUFFIXES = ("_CALLER",)
DATA_NAMES = (
    "CONFIG_BOOTMODE_ADDRESS",
    "CONFIG_RECOVERY_CMDLINE1_ADDRESS",
    "CONFIG_RECOVERY_CMDLINE2_ADDRESS",
)

# Without these three the patcher (utils/patch.py) exits immediately.
REQUIRED_KEYS = (
    "CONFIG_BOOTLOADER_BASE",
    "CONFIG_BOOTLOADER_SIZE",
    "CONFIG_PLATFORM_INIT_CALLER",
)

MTK_MAGIC = 0x58881688


def load_image(path):
    raw = open(path, "rb").read()
    if len(raw) >= 8 and struct.unpack_from("<I", raw, 0)[0] == MTK_MAGIC:
        size = struct.unpack_from("<I", raw, 4)[0]
        return raw[0x200:0x200 + size]
    return raw


def main():
    if len(sys.argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2

    cfg_path, lk_path, starts_path = sys.argv[1:4]
    strict = "--strict" in sys.argv

    blob = load_image(lk_path)
    starts = set()
    with open(starts_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            starts.add(int(line, 16))

    base = None
    entries = []
    for line in open(cfg_path):
        m = re.match(r"^(CONFIG_\w+)=0x([0-9A-Fa-f]+)\s*$", line.strip())
        if not m:
            continue
        entries.append((m.group(1), int(m.group(2), 16)))

    for key, value in entries:
        if key == "CONFIG_BOOTLOADER_BASE":
            base = value
    if base is None:
        print("fatal: CONFIG_BOOTLOADER_BASE missing from %s" % cfg_path,
              file=sys.stderr)
        return 2

    # A defconfig produced by utils/parse.py must at least locate the
    # essentials, otherwise the patcher refuses to run and the failure is
    # better reported here than thirty minutes into the build.
    missing = [k for k in REQUIRED_KEYS if not any(e[0] == k for e in entries)]

    end = base + len(blob)
    ok, data, callers, bad = [], [], [], []

    for key, value in entries:
        if key in DATA_KEYS:
            continue
        if key.endswith(DATA_SUFFIXES):
            if base <= value < end:
                callers.append((key, value))
            else:
                bad.append((key, value, "outside image %#x..%#x" % (base, end)))
            continue
        # Runtime variables (bootmode, recovery command lines) live in .bss,
        # which is not part of the flashed payload; they can only be checked
        # for being above the image, not inside it.
        if key in DATA_NAMES:
            if value >= end:
                data.append((key, value, "outside image (.bss), expected"))
            elif base <= value < end:
                data.append((key, value, "inside image, verify by hand"))
            else:
                bad.append((key, value, "below CONFIG_BOOTLOADER_BASE"))
            continue
        if not (base <= value < end):
            bad.append((key, value, "outside image %#x..%#x" % (base, end)))
            continue
        if value in starts:
            ok.append((key, value))
        else:
            bad.append((key, value, "not a known function start"))

    print("defconfig : %s" % cfg_path)
    print("image     : %s (%#x bytes, base %#x)" % (lk_path, len(blob), base))
    print("reference : %d known function starts" % len(starts))
    print()
    print("functions verified : %d" % len(ok))
    print("data symbols       : %d" % len(data))
    print("call sites         : %d" % len(callers))
    print("missing keys       : %d" % len(missing))
    print("failures           : %d" % len(bad))
    print()
    for key, value in ok:
        print("  OK   %-40s %#010x" % (key, value))
    for key, value, why in data:
        print("  DATA %-40s %#010x  %s" % (key, value, why))
    for key, value in callers:
        print("  CALL %-40s %#010x" % (key, value))
    for key in missing:
        print("  MISS %-40s (absent from defconfig)" % key)
    for key, value, why in bad:
        print("  FAIL %-40s %#010x  %s" % (key, value, why))

    if bad or (strict and missing):
        print()
        if bad:
            print("::error::%d address(es) failed verification" % len(bad))
        if strict and missing:
            print("::error::%d required key(s) missing (strict)" % len(missing))
        return 1
    if missing:
        print()
        print("warning: %d required key(s) missing; run without --strict to "
              "ignore, or fix the defconfig" % len(missing))
    return 0


if __name__ == "__main__":
    sys.exit(main())
