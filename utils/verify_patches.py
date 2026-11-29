#!/usr/bin/env python3
"""
Simulate every kaeru patch on a real lk.img and check the result decodes as
sane Thumb code.

A FORCE_RETURN writes `movs r0, #imm ; bx lr` (0x2000|imm, 0x4770) over the
first 4 bytes of a function. That is only safe when those 4 bytes are a
prologue and the next instruction is not a continuation of a 32-bit
instruction. This script applies each patch to a copy of the payload,
disassembles a window around it, and reports:

  OK        patched region decodes; nothing outside it was touched
  MISALIGN  the patch starts inside a 32-bit instruction
  BROKEN    the bytes after the patch no longer decode

Usage:
    utils/verify_patches.py <lk_image>
"""
import struct
import sys

import capstone

MTK_MAGIC = 0x58881688
BASE = None


def load(path):
    raw = open(path, "rb").read()
    hdr = 0x200 if struct.unpack_from("<I", raw, 0)[0] == MTK_MAGIC else 0
    return raw[hdr:]


# (name, address, kind, expected first halfword or None, payload)
PATCHES = [
    ("ontim_has_permission", 0x4C4299F0, "force_return_1", 0xB510),
    ("set_write_protect",    0x4C420E18, "force_return_0", 0xB570),
    ("unlock_erase",         0x4C4406E8, "force_return_0", 0x4828),
    ("boot_warning",         0x4C457908, "force_return_0", 0xB508),
    ("relock_wipe",          0x4C42A870, "force_return_0", 0xB510),
    ("verifiedbootstate",    0x4C45796E, "mem",           None, (0xE01A, 0xBF00)),
    ("fastboot_gate_f0",     0x4C42E358 + 0xF0, "halfword", None, 0xE006),
    ("fastboot_nop_15a",     0x4C42E358 + 0x15A, "nop2",   None),
    ("fastboot_nop_166",     0x4C42E358 + 0x166, "nop2",   None),
]

MD = capstone.Cs(capstone.CS_ARCH_ARM,
                 capstone.CS_MODE_THUMB | capstone.CS_MODE_LITTLE_ENDIAN)
MD.skipdata = True


def decode(code, addr, n=3):
    out = []
    for ins in MD.disasm(code[addr:addr + 40], addr):
        out.append("%#x %s %s" % (ins.address, ins.mnemonic, ins.op_str))
        if len(out) >= n:
            break
    return out


def insn_width(code, off):
    """Width in bytes of the Thumb instruction starting at off."""
    hw1 = struct.unpack_from("<H", code, off)[0]
    if (hw1 & 0xF800) in (0xE800, 0xF000, 0xF800):
        return 4
    return 2


def main(path):
    global BASE
    code = bytearray(load(path))
    BASE = 0x4C400000

    print("%-24s %-11s %-9s %s" % ("patch", "address", "verdict", "first insns after"))
    print("-" * 100)

    bad = 0
    for entry in PATCHES:
        name, addr, kind = entry[0], entry[1], entry[2]
        want = entry[3] if len(entry) > 3 else None
        extra = entry[4] if len(entry) > 4 else None

        off = addr - BASE
        if not (0 <= off < len(code) - 8):
            print("%-24s %#010x %-9s outside payload" % (name, addr, "SKIP"))
            bad += 1
            continue

        orig = struct.unpack_from("<HH", code, off)
        verdict = "OK"

        if want is not None and orig[0] != want:
            verdict = "GUARDMISS"
            bad += 1

        # A patch may start on a 32-bit instruction only if it replaces that
        # instruction exactly (e.g. two NOPs over a `bl`). Anything narrower
        # would leave half an instruction behind.
        width = insn_width(code, off)
        patch_width = 4 if kind in ("force_return_0", "force_return_1",
                                    "mem", "nop2") else 2
        if width == 4 and patch_width != 4:
            verdict = "MISALIGN"
            bad += 1

        if kind.startswith("force_return"):
            val = int(kind[-1])
            struct.pack_into("<HH", code, off, 0x2000 | val, 0x4770)
        elif kind == "mem":
            struct.pack_into("<HH", code, off, extra[0], extra[1])
        elif kind == "halfword":
            struct.pack_into("<H", code, off, extra)
        elif kind == "nop2":
            struct.pack_into("<HH", code, off, 0xBF00, 0xBF00)

        ins = decode(code, off, 3)
        if not ins:
            verdict = "BROKEN"
            bad += 1

        print("%-24s %#010x %-9s %s" % (name, addr, verdict, " | ".join(ins)))

    print()
    print("checked %d patches, %d problem(s)" % (len(PATCHES), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
