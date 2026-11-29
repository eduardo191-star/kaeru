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
0x4c4c013c  androidboot.verifiedbootstate=green
```

`FUN_4c45796c` (size 66) appends one of them to the kernel cmdline. It reads
the boot state, bounds-checks it against 3 and dispatches with
`tbb [pc, r3]` at `0x4c45797a`. The four case bodies were resolved by
following each `ldr r0,[pc,#imm]` to its literal pool and adding the pc
alignment:

| body | pool | resolved string |
|---|---|---|
| `0x4c457982` | `0x4c4579b8` | `androidboot.verifiedbootstate=yellow` |
| `0x4c45798e` | `0x4c4579bc` | `androidboot.verifiedbootstate=red` |
| `0x4c45799a` | `0x4c4579c0` | `androidboot.verifiedbootstate=orange` |
| `0x4c4579a6` | `0x4c4579c4` | `androidboot.verifiedbootstate=green` |

**Applied patch** (`board_late_init`, only when spoofing is enabled):

```
0x4c45796e:  1b 68 1b 68   ->  1a e0 00 bf
             ldr;ldr          b 0x4c4579a6 ; nop
```

The branch is computed as `target - (site + 4)` = `0x4c4579a6 - 0x4c457972`
= `0x34`, `imm11 = 0x1a`, halfword `e01a`. Verified by re-disassembling the
patched bytes: the function now calls `cmdline_append` with the green
string and skips the dispatch entirely, so the kernel sees
`verifiedbootstate=green` while `seccfg` stays unlocked. Because it sits
behind `is_spoofing_enabled()`, `fastboot oem bldr_spoof off` restores the
real state.

Note: the guard is `cmp r3, #3` at `0x4c457976` followed by `tbb`. Writing a
32-bit `movs r3,#0` there would overwrite the first half of the `tbb`, so the
patch deliberately branches past the whole dispatcher instead.

## 6b. Two patches in the original board file were wrong

| line | what it claimed | what it really did |
|---|---|---|
| 131 | rewrite `mtk_printk_ctrl.disable_uart=1` | no such string; the build only has `...=0` at `0x4c4ad614`. Fixed to rewrite the string that exists. |
| 304 | `FORCE_RETURN(get_facmode)` | the signature matched 6 functions; the first, `0x4C4044B0`, is `return *(...)==100` and unrelated. The real factory-data parser is `FUN_4c43bce8`, which reaches `androidboot.facmode=%d` via `add r0,pc + 2` at `0x4c43bd6e`. Retargeted with a prologue check (`push {r4-r8,sb,lr}` = `e92d`). |

After those fixes the board file reports **17 unique, 0 ambiguous, 1
missing** patterns.

## 6c. The fastboot security gate — verified and applied

`FUN_4c42e358` logs `not support on security` (reached from `0x4C42E4B0`) and
`not allowed in locked state` (`0x4C42E4BC`). The original patch is correct,
and was confirmed instruction by instruction:

```
0x4c42e448  cbz r0, #0x4c42e492     <- 0xE006 at +0xF0 lands here and
                                       jumps over the redundant path
0x4c42e4b2  bl  #0x4c42e348         <- NOPped, "not support on security"
0x4c42e4be  bl  #0x4c42e348         <- NOPped, "not allowed in locked state"
```

`0x4C42E358 + 0xF0 = 0x4c42e448`, the `cbz` that is patched to `b +0xC` so
control reaches the real dispatcher instead of the fallback. The two NOPs
remove only the failure-reporting calls, leaving `b #0x4c42e3b4` intact, so
fastboot keeps processing commands.

An earlier attempt here to write `movs r4,#0` at `0x4c42e3b4` was rejected
because that address holds `cmp r4, #3` followed two bytes later by `beq`,
and a 32-bit write would corrupt the branch. The existing NOP-based patch
achieves the same goal without touching it.

## 6f. Boot warning and unlock without data loss

### Yellow/orange warning and the 5 second wait — `FUN_4c457908`

Disassembled as shipped:

```
0x4c457908  push {r3, lr}
0x4c45790a  ldr  r3, [pc, #0x38]      ; boot state
0x4c457912  cmp  r3, #2
0x4c457914  beq  0x4c45792e            ; orange
0x4c457916  cmp  r3, #3
0x4c457918  beq  0x4c457922            ; red
0x4c45791a  cmp  r3, #1
0x4c45791c  beq  0x4c457922            ; yellow
0x4c45791e  movs r0, #0                ; <-- green: return 0, no delay
0x4c457920  pop  {r3, pc}
...
0x4c457932  b.w  0x4c4577e8            ; orange painter
0x4c45781a  movw r0, #0x1388           ; 5000 ms
0x4c45781e  bl   0x4c4642e0
0x4c457826  movs r0, #0
```

Both the warning painter (`0x4c4577e8`, orange) and `FUN_4c457838` (yellow/red)
end in `thunk_FUN_4c4642c4(5000)`.

**Patch:** `FORCE_RETURN(0x4C457908, 0)`.

This is not an invented exit path: green state already takes exactly those two
instructions (`movs r0, #0; pop {r3, pc}`). The single caller `FUN_4c47a268`
does `bl FUN_4c457908; cbz r0, ...`, so returning 0 makes it continue booting.
Returning 0xff there would have produced `0x10007001` instead.

### Unlocking without wiping userdata — `unlock_erase` / `FUN_4c4406E8`

`FUN_4c4408E8` is the `flashing unlock` handler:

```
iVar1 = FUN_4c4299f0();          // permission
if (iVar1 != 1) { fail("...not allowed..."); return; }
iVar1 = FUN_4c4406E8();          // unlock_erase
if (iVar1 == 0) {
    ...                         // success: env + FUN_4c483b5c(0)
    fastboot_okay("Unlock Pass...return to fastboot in 3s");
}
// otherwise: fastboot_fail("Unlock failed")
```

`FUN_4c4406E8` erases, in order, `userdata`, `metadata`, `md_udc` and `cache`
through `FUN_4c460B98`, then writes `unlock_erase=pass`. Its own strings are
`unlock_erase`, `userdata`, `metadata`, `md_udc`, `cache`.

**Patch:** `FORCE_RETURN(0x4C4406E8, 0)`.

The caller then proceeds with the success path, which is
`FUN_4c483B5C(0)` — that is `seccfg_set_lock_state(3)` plus the
`fastboot_publish` calls. The unlock is really written; only the four erases
are skipped, so existing data survives.

Entry bytes are `ldr r0, [pc, #0xa0]` = `0x4828`, not a `push`, so the guard
checks that halfword.

## 6g. Full verified patch table

All addresses below were re-checked against `lk.img` **accounting for the
`0x200`-byte MTK header** (payload base `0x4C400000`, code starts at file
offset `0x200`). Every guard in the table was read back from the image.

| mechanism | address | guard | effect |
|---|---|---|---|
| `ontim_has_permission` -> 1 | `0x4C4299F0` | `b510` | allows flash/erase, replaces "No permission..." |
| `set_write_protect` -> 0 | `0x4C420E18` | `b570` | no region becomes read-only |
| `get_vfy_policy` -> 0 | pattern | - | certificate verification off, 63 callers |
| `secure_state_check` -> 0 | pattern | - | no "[secure] not allow" |
| `unlock_erase` -> 0 | `0x4C4406E8` | `4828` | fastboot unlock keeps userdata |
| efuse signature wipe -> 0 | `0x4C42A870` | `b510` | boot-time wipe of userdata/metadata |
| boot warning -> 0 | `0x4C457908` | `b508` | no yellow/orange screen, no 5 s wait |
| `verifiedbootstate=green` | `0x4C45796E` | `4b11447b` | kernel sees locked (spoof-gated) |
| seccfg unlock | patterns 43/50 | - | writes lock state 3 |
| fastboot gate | `0x4C42E358` + 0xF0/0x15A/0x166 | pattern | skips security checks for every command |
| `cmdline_pre_process` hook | `0x4C42C3C4` | pattern | recovery cmdline |
| AVB vbmeta key check | `avb_validate_vbmeta_public_key` `0x4c4740f0` | **not patched**, covered by `get_vfy_policy` |

## 6g.1 The second wipe path — `0x4C42A870`

This was the missing piece for "unlock without wiping userdata". The wipe is
not only in the fastboot unlock handler:

```
FUN_4c42D794   (boot chain)
  bl  FUN_4c42A870
        bl  FUN_4c487D28   ; efuse device check (_DAT_11ce0060 bits 1..2)
        bl  FUN_4c42A3AC   ; signature present?
        bl  FUN_4c485364   ; lock state == 3 (LKS_UNLOCK) ?
        beq 0x4c42A8BA
           ; -> FUN_4c43E328("userdata")
           ; -> FUN_4c43E328("metadata")
           ; -> FUN_4c483B5C(1)      (writes the locked state back)
```

`FUN_4c43E328` logs `ontim_partition_erase` and runs `mmc erase` on the
named partition. Because `seccfg_unlock()` stores `LKS_UNLOCK` (3),
`FUN_4c485364` returns true and this path erased `userdata` and `metadata`
**on the first boot after an unlock**, then relocked the device. That, not
the fastboot flow, is what made a data-preserving unlock impossible.

Forcing `FUN_4c42A870` to return 0 at its entry stops the erase and the
relock; the rest of the function is only logging.

This function is also what the original "lock function" block found through
`b510 f05d fa59 b160`: the pattern is unique in the image (one hit,
`0x4C42A870`), but the earlier comment described it as a post-`app()`
relock without noticing the erase it performs.

## 6g.2 The fastboot gate really is open — verified

`0x4C42E358` is `fastboot_command_loop`. The three patched words are:

| offset | address | original | patched | meaning |
|---|---|---|---|---|
| `+0xF0` | `0x4C42E448` | `b318 68fb` (`cbz r0, ...`) | `E006` | `b 0x4C42E458`, jump into the handler call |
| `+0x15A` | `0x4C42E4B2` | `f7ff ff49` (`bl 0x4c42e348`) | NOPs | drops "not support on security" |
| `+0x166` | `0x4C42E4BE` | `f7ff ff43` (`bl 0x4c42e348`) | NOPs | drops "not allowed in locked state" |

`0x4C42E348` is `fastboot_fail` (CONFIG_FASTBOOT_FAIL_ADDRESS), so both
`bl` targets are the failure reporter, not a gate that runs the command.
The gate itself is `bl 0x4c4819c8` at `0x4C42E444` (`sec_boot` /
`img_auth` check, returns 0 when an image must not be accepted). The
`E006` encoding resolves as: `imm11=6`, `offset=12`, target `0x4C42E458`,
i.e. `0x4C42E658` in the earlier off-by-0x200 notes — it lands on the
`blx r3` handler dispatch, which is exactly the intended skip.

## 6g.3 `RECOVERY_CMDLINE*` addresses are real buffers

Both addresses are **outside the payload** (`code_size = 0x17B270`, so code
ends at `0x4C57B270`) and live in `.bss`: `0x4C5817D0` is the kernel cmdline
buffer itself, with the cursor at `0x4C4DCC1C` and the hard end at
`0x4C582050` (`+0x880`). `cmdline_append()` at `0x4C430BC8` resolves it as
`0x150bd8 + pc + 0x880`, and 9 separate `add rX, pc` sites point at it, so
the address is right and the recovery hook does write the real cmdline.

`0x4C580DCC` resolves to `0x4C57XXXX`-range data as well but no `add pc` site
was found for it; it is unused by the hook as long as the first address is
validated (the loop breaks on the first hit, and `0x4C580DCC` comes first, so
it fails validation and `0x4C5817D0` wins).

An intermediate attempt to "fix" this in `lib/recovery.c` added a
`LK_START..LK_END` bounds check that **rejected both** addresses (`.bss` is
past `LK_END`), silently disabling the whole recovery cmdline patch. That
change was reverted; the shipped code keeps the original direct write.



## 6e. Patch audit — every site checked against the decompiled C

Each patch was resolved to its instruction and read back. Result:

| line | claim | reality | verdict |
|---|---|---|---|
| 43/50 | `seccfg_get/set_lock_state` | correct prologues, read/write `+0xc` of the seccfg struct | OK |
| 161 | `seccfg_get_lock_state` thunk | 4-byte thunk, `PATCH_BRANCH` retargets it | OK |
| 123 | UART `putchar` | NOPs land on the three `cbz` UART guards | OK (after the `=1` fix) |
| 176 | fastboot processor | `0xE006` at `+0xF0` jumps to the `blx r3` handler; the two NOPs cover the `bl 0x4c42e348` failure paths for "not support on security" / "not allowed in locked state" | OK |
| 215 | `cmdline_pre_process` | `PATCH_CALL` site is a real `bl`, target is `0x4c42c3c4` | OK |
| 285 | `get_vfy_policy` | 12-byte function, `FORCE_RETURN` fits | OK |
| 297 | `lock function` | `FUN_4c42a870`, `FORCE_RETURN` at entry, 3 callers | OK |
| 309 | `secure_state_check` | `FUN_4c43c160`, returns `false` | OK |
| 366 | `orange_state_warning` | `FUN_4c457908`, shows the warning when state == 2 | OK |
| 204 | "AVB cmdline function" | **wrong**: `FUN_4c4740f0` is `avb_validate_vbmeta_public_key`; caller `FUN_4c477e30` is `avb_slot_verify` (`ops->validate_vbmeta_public_key`, `avb_strcmp(...vbmeta_images[0]..., "boot")`) | **removed** |
| 304 | `get_facmode` | matched 6 functions, patched a `== 100` comparison | retargeted to `FUN_4c43bce8` |

### Why the line-204 patch was harmful

`NOP(addr + 0x9C, 4)` writes **eight** bytes:

```
0x4c47418c  beq  #0x4c474178    <- erased
0x4c47418e  cbnz r0, #0x4c4741ba <- erased
0x4c474190  ldr  r3, [sp, #0x24] <- erased
0x4c474192  cbnz r3, #0x4c4741e4 <- erased
0x4c474194  ldr  r2, [pc, #0x244]  <- resumes here, half a ldr/add sequence
```

Execution resumed mid-sequence with `r2` never loaded, so the following
`FUN_4c473eb8` compares against a garbage pointer. And because the function
was not the cmdline one, the intended "force locked string" effect was never
achievable from that site.

The real cmdline state conversion is `FUN_4c45796c`, already patched at
`0x4c45796e` in `board_late_init`.



| mechanism | address | state |
|---|---|---|
| `get_vfy_policy` -> 0 | `0x4c417acc` | verified, 63 call sites, applied |
| `secure_state_check` -> false | pattern `b508 f7ff fff9 b908` | verified, applied |
| `seccfg_unlock` via `seccfg_get/set_lock_state` | patterns at lines 43/50 | verified, applied |
| `verifiedbootstate=green` | `0x4c45796e` -> `0x4c4579a6` | verified, applied (spoof-gated) |
| AVB vbmeta key check | signature absent | **not applied**, see below |

## 7. How to verify a built artifact

kaeru does **not** rewrite the patched instructions when it builds
`lagos-kaeru.bin`. It injects a payload that runs at boot and applies the
patches in RAM. Comparing `0x4C4299F0` in the artifact against the stock
`lk.img` therefore shows "no change" and proves nothing.

The correct check is that the injected code is present:

```
$ python3 - <<'PY'
raw = open('lagos-kaeru.bin','rb').read()
for s in (b'Neutralising set_write_protect',
          b'Granting fastboot flash permission',
          b'Keeping userdata on unlock',
          b'Disabling unlocked-state warning',
          b'Spoofing verifiedbootstate as green'):
    print(raw.find(s) >= 0, s)
PY
```

On run `46232032908` all five are found, at offsets around `0x1a44f8` to
`0x1a47b1` — past the original payload, in the appended region.

Container facts for that build:

| field | value |
|---|---|
| magic | `0x58881688` |
| `code_size` | `0x17b5a0` (was `0x17b270`, +`0x330`) |
| file size | `0x1a50c0` (was `0x1a08f0`) |

Memory verification at boot: the `printf` lines in `board_late_init` and
`board_early_init` report each site it patched, so a UART capture shows
which ones actually matched.

### Local compile check

`kaeru` compiles and links for ARMv7 with clang (19,208 bytes):

```
clang --target=armv7a-none-eabi -march=armv7-a -mthumb
```

`stage1` needs GNU libgcc (`__aeabi_memclr8`), which CI provides via
`arm-linux-gnueabihf-gcc`; that is why the local check stops there.

## 8. Open items

1. **Eligibility is still unconfirmed for this unit.** Everything above assumes
   the preloader accepts an unsigned/modified `lk`. The refusal path logs
   `[%s] img auth fail(0x%x)` and falls back to BootROM. Until this is
   confirmed on XT2535-2 (`VVOBS35.78-202-5`), nothing should be flashed.

2. **Recovery still forces `orange`.** `handle_recovery_boot()` in
   `lib/recovery.c` rewrites `verifiedbootstate` to `orange` when booting
   recovery with spoofing on, so adbd/fastbootd work there. That is
   intentional, but it means the "locked" spoof does not apply in recovery.
   The green spoof applies to normal boots.

3. **The AVB key check is not patched directly.** `FUN_4c4740f0` is
   `avb_validate_vbmeta_public_key`; the original signature for it does not
   exist in this build and the old patch was removed as harmful. Coverage
   comes from forcing `get_vfy_policy` to 0. If a boot still reports a key
   rejection, that function is the next place to look.

4. **`unlock_erase` bypass keeps existing data.** This is the requested
   behaviour, but note a locked-to-unlocked transition with verity still
   enforcing can leave the OS unable to boot because the verified userdata
   was never reset. If that happens, a wipe is unavoidable.

5. **A cold analysis trap: the 0x200 header.** `lk.img` starts with an MTK
   header (`0x58881688` + size), and the payload begins at file offset
   `0x200`. Reading `lk.img[addr - 0x4C400000]` directly therefore reads
   the wrong bytes for every address from `0x4C400200` onward. This is how
   an earlier pass "found" `0xB318` at the boot warning and `0xD3D9` at
   `ontim_has_permission` while the real prologues are `0xB508`/`0xB510`.
   Always subtract `0x200` from the file offset:
   `code = open('lk.img','rb').read()[0x200:]` then index `addr - 0x4C400000`.

6. **`lk.INDEX.tsv` is not complete.** Several functions (e.g.
   `FUN_4c42A870`, `FUN_4c43E528`) are absent from the index even though
   they exist in the image and are reachable. Searching for callers only
   through the index therefore returns false negatives; scan the raw `bl`
   encoding instead.


