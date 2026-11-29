#!/usr/bin/env python3
"""
Check the SEARCH_PATTERN / SEARCH_STRING/RAM literals in a board file against
a real LK image, before the payload is built.

These patterns are hard-coded byte signatures: they are only valid for the
exact bootloader build they were written against. A missing or ambiguous
pattern does not fail the build, it just silently skips the patch at runtime,
which is the worst possible outcome (the device boots with the stock check
still in place).

Findings are classified as:

  OK       exactly one match
  AMBIG    several matches; SEARCH_PATTERN returns the first one, so the
           patch may land on the wrong function
  MISSING  no match; the patch is silently skipped

Usage:
    utils/check_board_patterns.py board/motorola/board-lagos.c <lk_image> \
        [--fail-on-ambiguous] [--fail-on-missing]

Exit code is 1 when a counted finding reaches the requested severity.
"""
import re
import struct
import sys

MTK_MAGIC = 0x58881688

PATTERN_RE = re.compile(
    r"SEARCH_PATTERN\(\s*LK_START\s*,\s*LK_END\s*,((?:\s*0x[0-9A-Fa-f]+\s*,?)+)\)")
STRING_RE = re.compile(r'SEARCH_STRING\(\s*"((?:[^"\\]|\\.)*)"\s*\)')


def load_payload(path):
    raw = open(path, "rb").read()
    if len(raw) >= 8 and struct.unpack_from("<I", raw, 0)[0] == MTK_MAGIC:
        return raw[0x200:]
    return raw


def unescape_c(s):
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            out.append({"n": 10, "r": 13, "t": 9, "0": 0,
                        "\\": 92, '"': 34, "'": 39}.get(nxt, ord(nxt)))
            i += 2
            continue
        out.append(ord(s[i]))
        i += 1
    return bytes(out)


def find_all(blob, needle):
    hits = []
    i = blob.find(needle)
    while i >= 0:
        hits.append(i)
        i = blob.find(needle, i + 1)
    return hits


def main():
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2

    board_path, image_path = sys.argv[1:3]
    fail_ambiguous = "--fail-on-ambiguous" in sys.argv
    fail_missing = "--fail-on-missing" in sys.argv

    base = None
    import os
    base = int(os.environ.get("LK_BASE", "0"), 16) or None
    if base is None:
        # fall back to the defconfig sitting in the tree
        for cand in ("configs/motorola/lagos_defconfig",):
            if os.path.exists(cand):
                for line in open(cand):
                    if line.startswith("CONFIG_BOOTLOADER_BASE="):
                        base = int(line.split("=", 1)[1], 16)
    if base is None:
        base = 0x4C400000

    blob = load_payload(image_path)
    lines = open(board_path, errors="replace").read().splitlines()

    results = []
    for lineno, line in enumerate(lines, 1):
        m = PATTERN_RE.search(line)
        if m:
            halfwords = [int(x, 16) & 0xFFFF
                         for x in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
            needle = b"".join(struct.pack("<H", h) for h in halfwords)
            hits = find_all(blob, needle)
            results.append((lineno, "pattern",
                            " ".join("%04x" % h for h in halfwords), hits))
            continue
        m = STRING_RE.search(line)
        if m:
            needle = unescape_c(m.group(1))
            hits = find_all(blob, needle)
            results.append((lineno, "string", m.group(1)[:46], hits))

    ok = ambig = missing = 0
    print("%-5s %-8s %-52s %-5s %-9s %s"
          % ("line", "kind", "literal", "hits", "state", "address(es)"))
    print("-" * 112)
    for lineno, kind, label, hits in results:
        if len(hits) == 1:
            state = "OK"
            ok += 1
        elif hits:
            state = "AMBIG"
            ambig += 1
        else:
            state = "MISSING"
            missing += 1
        if len(hits) == 1:
            where = "%#010x" % (base + hits[0])
        elif hits:
            where = ", ".join("%#010x" % (base + h) for h in hits[:3])
            if len(hits) > 3:
                where += " (+%d)" % (len(hits) - 3)
        else:
            where = "-"
        print("%-5d %-8s %-52s %-5d %-9s %s"
              % (lineno, kind, label, len(hits), state, where))

    print()
    print("unique : %d" % ok)
    print("ambiguous: %d" % ambig)
    print("missing  : %d" % missing)

    status = 0
    if fail_missing and missing:
        print("::error::%d board pattern(s) not found in this bootloader"
              % missing)
        status = 1
    if fail_ambiguous and ambig:
        print("::error::%d board pattern(s) match several addresses"
              % ambig)
        status = 1
    if not status and (missing or ambig):
        print()
        print("note: these patches will be silently skipped or may land on "
              "the wrong function; re-derive them for this LK build.")
    return status


if __name__ == "__main__":
    sys.exit(main())
