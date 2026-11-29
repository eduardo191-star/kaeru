//
// SPDX-FileCopyrightText: 2025-2026 R0rt1z2 <roger@r0rt1z2.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include <board_ops.h>

#define VOLUME_UP 0
#define VOLUME_DOWN 17

long partition_read(const char* part_name, long long offset, uint8_t* data, size_t size) {
    return ((long (*)(const char*, long long, uint8_t*, size_t))(CONFIG_PARTITION_READ_ADDRESS | 1))(
            part_name, offset, data, size);
}

long partition_write(const char* part_name, long long offset, uint8_t* data, size_t size) {
    uint32_t addr = SEARCH_PATTERN(LK_START, LK_END,
        0xE92D, 0x4FF0, 0xB085, 0x461F, 0x4616, 0x9003, 0x9D0F, 0xF7FE, 0xFDAF);
    if (addr)
        return ((long (*)(const char*, long long, uint8_t*, size_t))(addr | 1))(
            part_name, offset, data, size);
    return -1;
}

bool cmdline_append(const char *append_string) {
    uint32_t addr = SEARCH_PATTERN(LK_START, LK_END, 0xE92D, 0x41F0, 0x4676, 0x4C22);
    if (addr)
        return ((bool (*)(const char*))(addr | 1))(append_string);
    return false;
}

static int is_brom_cmd_disabled(void) {
    return (*(volatile uint32_t *)(0x11CE0060) >> 8) & 1;
}

static void mt_disp_show_boot_logo(void) {
    uint32_t addr = SEARCH_PATTERN(LK_START, LK_END, 0x4832, 0x2286, 0x4932, 0xE92D);
    if (addr)
        ((void (*)(void))(addr | 1))();
}

static int seccfg_get_lock_state(uint32_t *lock_state) {
    uint32_t addr = SEARCH_PATTERN(LK_START, LK_END, 0xB1D0, 0xB510, 0x4604, 0xF7FF, 0xFFDD);
    if (addr)
        return ((int (*)(uint32_t*))(addr | 1))(lock_state);
    return -1;
}

static int seccfg_set_lock_state(uint32_t lock_state) {
    uint32_t addr = SEARCH_PATTERN(LK_START, LK_END, 0xB538, 0x4605, 0xF7FF, 0xFFAE);
    if (addr)
        return ((int (*)(uint32_t))(addr | 1))(lock_state);
    return -1;
}

static void seccfg_unlock(void) {
    uint32_t lock_state = 0;

    int ret = seccfg_get_lock_state(&lock_state);
    if (ret != 0) {
        printf("Unable to read seccfg lock state, skipping unlock\n");
        return;
    }

    printf("Current seccfg lock state: %d\n", (int)lock_state);

    if (lock_state != LKS_LOCK) {
        printf("Device is already unlocked, skipping seccfg write\n");
        return;
    }

    ret = seccfg_set_lock_state(LKS_UNLOCK);
    if (ret != 0) {
        printf("Failed to write seccfg lock state, device may not be unlocked\n");
        return;
    }

    printf("Successfully unlocked device (%d -> %d)\n", (int)lock_state, LKS_UNLOCK);
}

void parse_bootloader_messages(void) {
    struct misc_message misc_msg = {0};

    if (partition_read("misc", 0, (uint8_t *)&misc_msg, sizeof(misc_msg)) < 0) {
        printf("Failed to read misc partition\n");
        return;
    }

#if KAERU_DEBUG
    printf("Read bootloader command: %s\n", misc_msg.command);
#endif

    bootmode_t mode = misc_command_to_bootmode(misc_msg.command);
    if (mode == BOOTMODE_NORMAL)
        return;

    printf("Found '%s', forcing %s\n", misc_msg.command, bootmode2str(mode));
    set_bootmode(mode);

    // Sticky commands stay put so every boot lands back here, and
    // 'boot-fastboot' stays for the recovery ramdisk to read.
    if (misc_command_is_sticky(misc_msg.command) ||
        misc_command_is_for_ramdisk(misc_msg.command))
        return;

    // Only drop the command, recovery still needs its args.
    memset(misc_msg.command, 0, sizeof(misc_msg.command));
    partition_write("misc", 0, (uint8_t *)&misc_msg, sizeof(misc_msg));
}

static int is_uart_enabled(void) {
    const char *val = get_env(KAERU_ENV_UART_ENABLE);
    return val && strcmp(val, "1") == 0;
}

static void post_env_process(void) {
    uint32_t addr = 0;

    int uart_enable = is_uart_enabled();
    if (uart_enable) {
        printf("UART is enabled, patching out UART disable checks.\n");

        addr = SEARCH_PATTERN(LK_START, LK_END, 0x4A11, 0x4B12, 0x447A, 0x58D3);
        if (addr) {
            printf("Found putchar at 0x%08X\n", addr);
            NOP(addr + 0x0C, 1);
            NOP(addr + 0x10, 1);
            NOP(addr + 0x18, 1);
        }

        // This build ships mtk_printk_ctrl.disable_uart=0 only; the "=1"
        // variant the original code looked for does not exist, so that
        // patch was a silent no-op. Rewrite the one that is present.
        char *p = SEARCH_STRING("mtk_printk_ctrl.disable_uart=0");
        if (p) {
            printf("Found mtk_printk_ctrl.disable_uart=0 at 0x%08X\n", (uint32_t)p);
            p[sizeof("mtk_printk_ctrl.disable_uart=0") - 2] = '1';
            arch_sync_cache_range((uint32_t)p, 4);
        }

        p = SEARCH_STRING("printk.disable_uart=1");
        if (p) {
            printf("Found printk.disable_uart=1 at 0x%08X\n", (uint32_t)p);
            p[sizeof("printk.disable_uart=1") - 2] = '0';
            arch_sync_cache_range((uint32_t)p, 4);
        }

        cmdline_append("console=ttyS0,921600n1");
    }

    // On most MediaTek devices, lock state is fetched by calling
    // seccfg_get_lock_state() directly. Some vendors (e.g. Xiaomi)
    // add a wrapper that also checks a custom lock mechanism, but
    // this device does not have one. All callers reach
    // seccfg_get_lock_state() through a single b.w thunk.
    //
    // Rather than patching the function body directly, we redirect
    // the thunk to our own get_lock_state(), keeping the original
    // function intact while covering all call sites with a single
    // patch.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xF05D, 0xB858);
    if (addr) {
        printf("Found seccfg_get_lock_state thunk at 0x%08X\n", addr);
        PATCH_BRANCH(addr, (void*)get_lock_state);
    }

    // LK has two security gates in the fastboot command processor that
    // reject commands with "not support on security" and "not allowed
    // in locked state" errors. When spoofing lock state, these would
    // block all fastboot operations despite the device being actually
    // unlocked underneath.
    //
    // Even without spoofing, we patch these out as a safety measure
    // since OEM-specific checks could still interfere with fastboot
    // commands in unexpected ways.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xE92D, 0x4880, 0xB087, 0x4D5A);
    if (addr) {
        printf("Found fastboot command processor at 0x%08X\n", addr);

        // "not support on security" call
        NOP(addr + 0x15A, 2);

        // "not allowed in locked state" call
        NOP(addr + 0x166, 2);

        // Jump directly to command handler
        PATCH_MEM(addr + 0xF0, 0xE006);
    }

    int spoofing = is_spoofing_enabled();
    fastboot_publish("is-spoofing", spoofing ? "1" : "0");

    if (!spoofing) {
        printf("Bootloader lock status spoofing disabled.\n");
        return;
    }

    printf("Bootloader lock status spoofing enabled, applying patches.\n");

    // NOTE: the previous patch here wrote NOP(addr+0x9C, 4) on
    // FUN_4c4740f0, described as the "AVB cmdline function" that forces the
    // "locked" string. That description was wrong, and the patch was both
    // ineffective and dangerous:
    //
    //  - FUN_4c4740f0 is avb_validate_vbmeta_public_key (its caller
    //    FUN_4c477e30 is avb_slot_verify, confirmed by the strings
    //    "ops->validate_vbmeta_public_key != ((void *)0)" and
    //    "avb_strcmp(slot_data->vbmeta_images[0].partition_name, \"boot\")").
    //    It has nothing to do with verifiedbootstate.
    //  - NOP(addr+0x9C, 4) writes eight bytes at 0x4c47418c, erasing four
    //    instructions (beq, cbnz, ldr, cbnz) and resuming at 0x4c474194,
    //    which begins a ldr/add pc sequence half way through, leaving r2
    //    uninitialised.
    //
    // Key validation is already neutralised by forcing get_vfy_policy to 0
    // above, so this block is intentionally left unpatched.
    //
    // The verifiedbootstate spoof lives in board_late_init instead, patched
    // at 0x4C45796E where the state is really converted into a cmdline
    // string.

    // Hook cmdline_pre_process so handle_recovery_boot() can flip
    // verifiedbootstate before LK hands the cmdline to the kernel.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xF016, 0xFFFA, 0xF001, 0xFA8A);
    if (addr) {
        printf("Found cmdline_pre_process at 0x%08X\n", addr);
        PATCH_CALL(addr, (void *)handle_recovery_boot, TARGET_THUMB);
    }

    // AVB rejects a boot when the vbmeta public keys do not match, with
    // "Public key used to sign data rejected" / "... does not match key in
    // chain part". Those strings do exist in this image (0x4C4D13CA and
    // 0x4C4D130A), but the signature this block used to search for
    // (F47F AE6B E688 F8DD) is NOT present in this build, so every patch
    // below was silently skipped at runtime.
    //
    // Re-deriving the three sites (chain length compare, the bne that
    // rejects a mismatched chain key, and key_is_trusted) needs the actual
    // code layout, which has not been verified yet. Rather than write a
    // patch that might land in the wrong place and brick the device, the
    // block is left in place but reports why it did nothing.
    //
    // The lever that is verified and already applied above is forcing
    // get_vfy_policy (0x4C417ACC) to 0, which disables certificate
    // verification for every partition. For the boot-time AVB key check the
    // remaining work is tracked in validated/README.md.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xF47F, 0xAE6B, 0xE688, 0xF8DD);
    if (addr) {
        printf("Found load_and_verify_vbmeta at 0x%08X\n", addr);

        // The chain key check first compares key lengths before calling
        // memcmp. If lengths differ, it skips memcmp and falls straight
        // to the error path. Change "cmp r2, r3" to "cmp r3, r3" so the
        // length check always succeeds, allowing execution to reach the
        // memcmp path (which we NOP below).
        PATCH_MEM(addr - 0x32C, 0x451B);

        // NOP the bne.w that rejects mismatched chained vbmeta keys,
        // falling through to the success path unconditionally.
        NOP(addr, 2);

        // Replace "cmp r3, #0" with "movs r3, #1" so key_is_trusted
        // is always nonzero and the following bne.w takes the success
        // branch.
        PATCH_MEM(addr + 0x72, 0x2301);
    } else {
        printf("AVB key-check signature absent in this build; "
               "relying on get_vfy_policy() instead\n");
    }
}

// kaeru bootloader lock spoofing control command.
FASTBOOT_CMD(bldr_spoof, "oem bldr_spoof", cmd_spoof_bootloader_lock, 1);

void board_early_init(void) {
    printf("Entering early init for Motorola Moto G06\n");

    uint32_t addr = 0;

    // Reaching this point only means our LK booted, the device itself
    // can still be locked as far as seccfg is concerned. Flip it to
    // unlocked here so the state actually sticks across reboots.
    seccfg_unlock();

    // Regardless of whether spoofing is enabled, we always need to
    // disable image authentication. The user may just be using this
    // custom LK to unlock their device, or they may be spoofing
    // where the locked state would enforce verification.
    //
    // Forcing get_vfy_policy to return 0 skips certificate
    // verification for all partitions and firmware images (boot,
    // recovery, dtbo, SCP, etc.) so the device can boot with
    // modified or unsigned images.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB508, 0xF7FF, 0xFF63, 0xF3C0);
    if (addr) {
        printf("Found get_vfy_policy at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    // Ontim (the ODM) added a post app() check that forcefully relocks the
    // device if it was previously unlocked, and it erases userdata/metadata
    // while doing so. The pattern below is unique in this image (one hit,
    // 0x4C42A870) and the same site is patched, with the full explanation,
    // further below; keeping the guarded form here documents the pattern
    // that found it and covers the case where the absolute guard changes.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB510, 0xF05D, 0xFA59, 0xB160);
    if (addr) {
        printf("Found relock/wipe function at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    // ontim_has_permission() (FUN_4c4299F0) is the function that decides
    // whether fastboot is allowed to flash or erase at all. It returns true
    // in three cases, and one of them has to hold before a "flash" or
    // "erase" command is accepted:
    //
    //   1. the device is not a secure phone ("Permission OK: not secure
    //      phone."),
    //   2. an unlock token is already present ("Permission OK: factory
    //      token checked."),
    //   3. the signature check passed ("Permission OK: signature checked.").
    //
    // Otherwise it returns false and the caller emits "No permission, failed
    // to flash this image in secure phone." and aborts. Forcing it to return
    // 1 pins the device in the "permission OK" path, which is what makes
    // flash/erase usable. The function is 64 bytes and starts with
    // `push {r4, lr}`, so FORCE_RETURN at the entry is safe.
    //
    // Callers verified in decompiled/lk.c: FUN_4c4296b4, FUN_4c429b80,
    // FUN_4c429c1c, FUN_4c4408e8, FUN_4c4409bc.
    if (*(volatile uint16_t *)0x4C4299F0 == 0xB510) {   /* push {r4, lr} */
        printf("Granting fastboot flash permission at 0x4C4299F0\n");
        FORCE_RETURN(0x4C4299F0, 1);
    } else {
        printf("ontim_has_permission not found, skipping\n");
    }

    // The yellow/orange "your device is unlocked" screen and its 5 second
    // countdown are produced by FUN_4c457908. It loads the boot state, and
    // when the state is 2 (orange) it paints the warning and then calls
    // thunk_FUN_4c4642c4(5000) before continuing; states 1 and 3 go through
    // FUN_4c457838, which also ends in a 5000 ms delay. Both paths return
    // 0xffffffff.
    //
    // Forcing it to return 0 immediately removes the warning and the wait
    // while keeping the return value valid for the only caller
    // (FUN_4c47a268, which treats it as "go on booting"). Prologue is
    // `push {r3, lr}`.
    if (*(volatile uint16_t *)0x4C457908 == 0xB508) {   /* push {r3, lr} */
        printf("Disabling unlocked-state warning and 5s delay\n");
        FORCE_RETURN(0x4C457908, 0);
    } else {
        printf("boot warning function not found, skipping\n");
    }

    // Factory unlock normally wipes user data. FUN_4c4406E8 is the handler
    // that creates the "unlock_erase" env flag and then erases the declared
    // partitions; its caller only reports success when the wipe returns 0,
    // aborting the whole unlock otherwise.
    //
    // Returning 0 makes the caller take the success path (unlock state
    // written, "Unlock Pass...return to fastboot in 3s") without touching
    // any partition, so an unlock keeps existing data. This is the same idea
    // as `fastboot flashing unlock` on devices that do not force a wipe.
    //
    // Entry is `ldr r0, [pc, #0xa0]` -> `add r0, pc` -> `bl set_env`, so the
    // first halfword is 0x4828 and returning 0 skips the set_env pair
    // (r0/r1 are already loaded, so no register is left in a bad state).
    if (*(volatile uint16_t *)0x4C4406E8 == 0x4828) {
        printf("Keeping userdata on unlock (bypassing unlock_erase)\n");
        FORCE_RETURN(0x4C4406E8, 0);
    } else {
        printf("unlock_erase not found, skipping\n");
    }

    // The *other* wipe path, and the one that runs on a normal boot.
    // FUN_4c42A870 is called from the boot chain (caller 0x4C42D794), not
    // from fastboot. On an efuse device with no valid signature it logs
    // "Lock device when signature was not detected on the efuse device",
    // then checks the lock state with FUN_4c485364, which returns true when
    // the state is 3 (LKS_UNLOCK). In that case it erases "userdata" and
    // "metadata" via FUN_4c43E328 (ontim_partition_erase), then calls
    // FUN_4c483B5C(1) to write the locked state back.
    //
    // This is the piece that made "unlock without wiping" impossible:
    // seccfg_unlock() stores LKS_UNLOCK, so this function relocked the
    // device and erased the user's data on the very next boot. The forced
    // return stops the erase and the relock at the entry; the remaining
    // code in this function is only logging.
    //
    // Prologue is `push {r4, lr}` (0xB510); the pattern is unique in this
    // image and resolves to exactly this address.
    if (*(volatile uint16_t *)0x4C42A870 == 0xB510) {
        printf("Disabling efuse signature relock/wipe at 0x4C42A870\n");
        FORCE_RETURN(0x4C42A870, 0);
    } else {
        printf("efuse signature wipe path not found, skipping\n");
    }

    // This function determines whether the device is in a secure state.
    // When it returns true, fastboot operations such as flash, erase, and
    // lock/unlock are blocked with "[secure] not allow".
    //
    // We patch it to always return false so that all fastboot commands
    // remain accessible regardless of the device's actual secure state.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB508, 0xF7FF, 0xFFF9, 0xB908);
    if (addr) {
        printf("Found secure_state_check at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    // set_write_protect() (FUN_4c420E18) is what actually makes partitions
    // read-only from the bootloader's point of view. It walks the partition
    // table and issues a write-protect for seccfg, boot_a, system_b, tee_b,
    // sec1, md1img_a, logo and modem_a through the storage driver, logging
    // "Lock %s->%s" for each. Once those regions are protected, fastboot
    // flash fails regardless of lock state or authentication policy, which
    // is the last barrier left after the checks above are neutralised.
    //
    // It is reached from FUN_4c42D10C, itself called from app() and from the
    // "fastboot continue" path, so returning early here keeps every
    // partition writable for the whole boot. The prologue is
    // `push {r4, r5, r6, lr}`, so FORCE_RETURN at the entry is safe.
    if (*(volatile uint16_t *)0x4C420E18 == 0xB570) {   /* push {r4,r5,r6,lr} */
        printf("Neutralising set_write_protect at 0x4C420E18\n");
        FORCE_RETURN(0x4C420E18, 0);
    } else {
        printf("set_write_protect not found at 0x4C420E18, skipping\n");
    }

    // FUN_4c42E358 is the fastboot command loop. It was already neutralised
    // above through the `E92D 4880 B087 4D5A` pattern, which is unique in
    // this image (one hit). The three patched words are:
    //
    //   +0xF0  `18 b3 fb 68` (cbz r0 / ldr r3,[r7,#0xc]) -> 0xE006
    //   +0x15A `ff f7 49 ff` (bl 0x4C42E348)             -> NOPs
    //   +0x166 `ff f7 43 ff` (bl 0x4C42E348)             -> NOPs
    //
    // 0x4C42E348 is CONFIG_FASTBOOT_FAIL_ADDRESS, so both `bl`s are the
    // *reporters* for "not support on security" and "not allowed in locked
    // state", not the gate itself. The gate is `bl 0x4c4819c8` at
    // 0x4C42E444 (sec_boot / img_auth), and the E006 branch resolves to
    // 0x4C42E458, the `blx r3` handler dispatch, so the check is skipped
    // and the command still runs. Verified against the disassembly, see
    // validated/README.md 6g.2.

    // When the bootloader is unlocked, LK automatically enables
    // factory mode on every boot. This causes an intrusive
    // watermark to be displayed on screen once the OS boots.
    //
    // The signature 4b05 447b 681b 681b is NOT unique on this build: it
    // matches six different functions and SEARCH_PATTERN returns the first,
    // 0x4C4044B0, which is `return *(int *)(... + 4) == 100` and has nothing
    // to do with factory mode. The function that actually parses factory
    // data and decides the facmode flag is the one below, verified against
    // decompiled/lk.c and the image (prologue: push {r4-r8,sb,lr}).
    if (*(volatile uint16_t *)0x4C43BCE8 == 0xE92D) {
        printf("Found factory data parser at 0x4C43BCE8\n");
        FORCE_RETURN(0x4C43BCE8, 0);
    } else {
        printf("factory data parser not found, skipping\n");
    }

    // The environment area isn't initialized yet when board_early_init
    // runs, so any get_env calls would return NULL at this stage. We
    // hook a printf call in platform_init that runs right after env
    // initialization completes, it's a convenient entry point since
    // the call itself is non-essential and we need the env to be ready
    // before applying our lock state patches.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xF03F, 0xFC3A, 0x6823, 0x2000);
    if (addr) {
        printf("Found env_init_done at 0x%08X\n", addr);
        PATCH_CALL(addr, (void*)post_env_process, TARGET_THUMB);
    }

    // Get rid of the stock fastboot mode string that appears on the
    // screen for less than 2 seconds before the fastboot UI takes over.
    //
    // This is useless and will cause confusion with our custom bootmode
    // handling based on volume key combos, so we remove it entirely.
    char* s = SEARCH_STRING(" => FASTBOOT mode...\n");
    if (s) {
        printf("Found fastboot string at 0x%08X\n", (uint32_t)(uintptr_t)s);
        s[0] = '\0';
    }
    fastboot_publish("brom-usbdl-disabled", is_brom_cmd_disabled() == 1 ? "yes" : "no");
}

void board_late_init(void) {
    printf("Entering late init for Motorola Moto G06\n");

    uint32_t addr = 0;

    // The stock bootloader ignores boot commands written to the misc partition,
    // making it impossible to programmatically reboot into fastboot or recovery.
    // We implement our own misc parsing so tools like mtkclient or Penumbra can
    // trigger these modes automatically by writing to misc before rebooting.
    parse_bootloader_messages();

    // The stock bootloader has the worst key combo handling I've ever seen.
    // It works whenever it feels like it, making it a nightmare to enter
    // recovery or fastboot mode through key combos.
    //
    // This patch restores expected behavior:
    // - Volume Up -> Recovery
    // - Volume Down -> Fastboot
    if (mtk_detect_key(VOLUME_UP)) {
        mt_disp_show_boot_logo();
        set_bootmode(BOOTMODE_RECOVERY);
    } else if (mtk_detect_key(VOLUME_DOWN)) {
        set_bootmode(BOOTMODE_FASTBOOT);
    }

    bootmode_t mode = get_bootmode();
    if (mode != BOOTMODE_NORMAL
        && mode != BOOTMODE_POWEROFF_CHARGING &&  !is_unknown_mode(mode)) {
        // Show the current boot mode on screen when not performing a normal boot.
        // This is standard behavior in many LK images, but not in this one by default.
        show_bootmode(mode);
    }

    // On unlocked devices, LK shows an orange state warning during boot
    // that also introduces an unnecessary 5 second delay. Forcing the
    // function to return 0 skips both the warning and the delay.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB508, 0x4B0E, 0x447B);
    if (addr) {
        printf("Found orange_state_warning at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    // FUN_4c45796C appends androidboot.verifiedbootstate=<state> to the
    // kernel cmdline. It loads the boot state, bounds-checks it against 3 and
    // dispatches with a tbb table whose bodies are, in this order:
    //
    //   pool 0x4c4579b8 -> androidboot.verifiedbootstate=yellow
    //   pool 0x4c4579bc -> androidboot.verifiedbootstate=red
    //   pool 0x4c4579c0 -> androidboot.verifiedbootstate=orange
    //   pool 0x4c4579c4 -> androidboot.verifiedbootstate=green
    //
    // Verified by resolving each ldr/add pc pair and checking that the
    // resolved address really is printable text.
    //
    // When spoofing is on, jump straight past the dispatch to the green
    // body (0x4C4579A6), so the kernel sees verifiedbootstate=green (locked)
    // even though seccfg says the device is unlocked. The site is only
    // patched when the expected instruction is really there.
    if (is_spoofing_enabled()) {
        // The word at 0x4C45796E holds `add r3, pc` (447b) followed by
        // `ldr r3, [pc, #4c]` (4b11), i.e. 0x447B4B11 little-endian.
        if (*(volatile uint32_t *)0x4C45796E == 0x447B4B11) {
            // b 0x4C4579A6 ; nop
            PATCH_MEM(0x4C45796E, 0xE01A, 0xBF00);
            printf("Spoofing verifiedbootstate as green\n");
        } else {
            printf("verifiedbootstate dispatcher not found, skipping\n");
        }
    }
}
