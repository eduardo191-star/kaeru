# lagos (MT6768 / Moto G05-G06) — analysis and status

Image analysed: `lk.img`, MD5 `dee20a2e43977ed7c10ec6a934de5dc9`
Build: `VVOBS35.78-158`, load base `0x4C400000`, `code_size = 0x17B270`.

## 1. Defconfig is now generated, not guessed

`configs/motorola/lagos_defconfig` is produced by `utils/gen_defconfig.sh`,
which only wraps `utils/parse.py` (the same call `utils/setup.sh` makes for a
new device) and appends the two selector symbols. Nothing else writes
addresses.

The tracked file had one stale value:

| key | before | after |
|---|---|---|
| `CONFIG_BOOTLOADER_SIZE` | `0x17B1F4` | `0x17B270` |

`0x17B270` is the container's own `code_size` field. `0x17B1F4` truncated the
payload by `0x7C` bytes, which pulls `LK_END` 124 bytes early — every
`SEARCH_STRING`/`SEARCH_PATTERN` that runs near the end of the image could
have failed to match.

`utils/verify_defconfig.py` confirms:

```
functions verified : 20
data symbols       : 3   (bootmode, recovery cmdline 1/2 - live in .bss)
call sites         : 2
missing keys       : 0
failures           : 0
```

The three "failures" seen earlier were the verifier being wrong, not the
config: `CONFIG_BOOTMODE_ADDRESS` and the two `CONFIG_RECOVERY_CMDLINE*`
point into `.bss`, past the end of the flashed payload. They are now
classified as `DATA ... outside image (.bss), expected`.

## 2. Board patterns checked against the real image

`utils/check_board_patterns.py board/motorola/board-lagos.c lk.img`

Result: 16 unique, 1 ambiguous, 2 missing.

### Missing — these patches are silently skipped at runtime

| line | literal | consequence |
|---|---|---|
| 131 | `mtk_printk_ctrl.disable_uart=1` | string does not exist in this build; only `mtk_printk_ctrl.disable_uart=0` (`0x4c4ad614`) is present, so the UART-enable rewrite is a no-op (the default is already `0`) |
| 224 | `f47f ae6b e688 f8dd` | the whole `load_and_verify_vbmeta` block never runs: the two `NOP`s and the `movs r3,#1` at `addr+0x72` are never applied |

### Ambiguous — `SEARCH_PATTERN` returns the first hit

`4b05 447b 681b 681b` (labelled "get_facmode") matches **6** sites:
`0x4c4044b0`, `0x4c40457c`, `0x4c41a88c`, `0x4c43ca0c`, `0x4c43ca28`,
`0x4c43cfe6`.

The one that actually patches is the first, `FUN_4c4044b0`:

```c
bool FUN_4c4044b0(void) {
  return *(int *)(**(int **)(FUN_4c4044b0 + DAT_4c4044c8 + 6) + 4) == 100;
}
```

`FORCE_RETURN(addr, 0)` turns this into "return false" for a function that
compares a field against `100` — not a factory-mode getter. The hit labelled
`FUN_4c41a88c` looks closer to the real thing (it compares a global to `0`
and returns one of two strings), and `0x4c4b45b0` /
`androidboot.facmode=%d` is the string that would confirm it. This patch
needs re-deriving rather than trusting the signature.

## 3. The image is fully position-independent

Literal pools do not hold absolute VAs. They hold **offsets added to the PC**,
which Ghidra prints as `DAT_<pool> + <constant>`:

```
FUN_4c4433bc(DAT_4c42a8d4 + 0x4c42a884)   -> "Lock device when signature was
                                             not detected on the efuse device"
FUN_4c4433bc(DAT_4c42a8d8 + 0x4c42a89c)   -> "Run normal boot process when user
                                             version and non-efuse device"
```

So any search for "which code references this string" must resolve
`word_at(pool) + constant`, not look for `struct.pack('<I', va)`. Searching
for absolute pointers returns 0 hits for every string in the image and is not
evidence that the code is dead. All strings are live.

## 4. What this LK actually verifies

`FUN_4c417acc` is the policy getter patched by `board_early_init`:

```
push {r3, lr}
bl    0x4c417998        ; seccfg_get_vfy_policy
ubfx  r0, r0, #1, #1    ; return bit 1
pop  {r3, pc}
```

`FORCE_RETURN(addr, 0)` forces it to return 0, which is the "verification
disabled" policy for every partition.

It is called from **63 places** — every partition authentication path goes
through it. That is the switch that matters for flashing modified images.

The `(ab)normal boot` messages in `FUN_4c42a870` are the two visible
outcomes of the lock decision:

* signature detected on efuse device -> keep current lock state
* signature **not** detected -> "Lock device"

so the efuse/certificate presence, not a fastboot flag, decides the lock.

## 5. The AVB key-check block

The `FUN_4c4433bc(...)` strings for the key checks are all reachable, so the
libavb code is live. But with the pattern at line 224 missing, none of the
three patches in that block are applied, and the lock/spoof path is only
covered by:

* `PATCH_CALL(addr, post_env_process)` on `env_init_done`
* the `lock function` `FORCE_RETURN(0)` at `0x4c42a870`
* the `secure_state_check` `FORCE_RETURN(0)` at `0x4c43c160`
  (this is what gates `"[secure] not allow"` for flash/erase/lock/unlock)

## 6. Bootloader spoofing (kernel sees "locked")

LK contains the four state strings:

```
0x4c4c00c8  androidboot.verifiedbootstate=orange
0x4c4c00f0  androidboot.verifiedbootstate=yellow
0x4c4c0118  androidboot.verifiedbootstate=red
0x4c4c0140  androidboot.verifiedbootstate=green
```

The kernel trusts whichever one is appended to the cmdline. To make a
modified ROM report `green`/`locked` while `seccfg` says unlocked, the
selection has to be forced — which is what `PATCH_CALL(...,
handle_recovery_boot)` does on `board-fogorow.c`, together with `NOP`ing the
libavb "locked vs unlocked" string pick. `board-lagos.c` has no such patch
yet; `cmdline_append` exists but is only used for the UART console.

`fastboot oem bldr_spoof on|off|status` is registered
(`FASTBOOT_CMD(bldr_spoof, "oem bldr_spoof", ...)`), and `lib/spoof.c`
implements it by returning `LKS_LOCK` from `get_lock_state()`. That only
covers callers that go through the spoofed getter; the 63 `FUN_4c417acc`
callers are not among them.

## 7. Build status

`kaeru` compiles and links for ARMv7 with clang (17,328 bytes). Verified with

```
clang --target=armv7a-none-eabi -march=armv7-a -mthumb
```

`stage1` needs GNU libgcc (`__aeabi_memclr8`), which CI provides via
`arm-linux-gnueabihf-gcc`; that is why the local check stops there.

## 8. Open items

1. Re-derive the `load_and_verify_vbmeta` signature and the facmode getter
   for this exact build (both currently miss or hit the wrong function).
2. Confirm whether `FUN_4c42a870` is the "relock" routine the comment claims.
3. Add a verifiedbootstate force for lagos if spoofing must survive a
   locked `seccfg`.
