//
// SPDX-FileCopyrightText: 2026 R0rt1z2 <roger@r0rt1z2.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include <lib/common.h>
#include <lib/string.h>
#include <lib/recovery.h>

#ifdef CONFIG_RECOVERY_CMDLINE_PATCH
#include <arch/cache.h>
#include <lib/bootargs.h>
#include <lib/spoof.h>

// CONFIG_RECOVERY_CMDLINE<P>_ADDRESS is *not* a cmdline buffer in this
// build. Measured in lk.img (payload base 0x4C400000, code starts at file
// offset 0x200):
//
//   0x4C580DCC -> "mediatek,mt6768-mcdi"   (device-tree strings)
//   0x4C5817D0 -> 0x00 00 00 00 00 00 02 00 ... (dt table cells)
//
// The old code called cmdline_replace() on those addresses, so every
// write either missed the target or corrupted device-tree data. Only
// write once the configured address really holds a printable cmdline,
// and cap the walk at one page so a bad pointer cannot run away.
static char *validated_cmdline(uint32_t address) {
    char *candidate = (char *)(uintptr_t)address;

    if (!candidate)
        return NULL;

    if (candidate < (char *)LK_START || candidate >= (char *)LK_END)
        return NULL;

    for (size_t i = 0; i < 4096; i++) {
        char c = candidate[i];
        if (c == '\0')
            return i >= 8 ? candidate : NULL;
        if (c < 0x20 || c > 0x7e)
            return NULL;
    }

    return NULL;
}
#endif

// Oh Amazon...
bootmode_t misc_command_to_bootmode(const char* c) {
    if (!c || !c[0])
        return BOOTMODE_NORMAL;

    if (!strncasecmp(c, "boot-recovery",       13)) return BOOTMODE_RECOVERY;
    if (!strncasecmp(c, "boot-fastboot",       13)) return BOOTMODE_RECOVERY;
    if (!strncasecmp(c, "boot-bootloader",     15)) return BOOTMODE_FASTBOOT;
    if (!strncasecmp(c, "bootonce-bootloader", 19)) return BOOTMODE_FASTBOOT;
    if (!strncasecmp(c, "fastboot_please",     15)) return BOOTMODE_FASTBOOT;
    return BOOTMODE_NORMAL;
}

bool misc_command_is_system(const char* c) {
    if (!c || !c[0])
        return false;

    return !strncasecmp(c, "boot-system", 11);
}

// 'boot-fastboot' is not ours to act on beyond picking the recovery image.
// It is what tells the recovery ramdisk to start fastbootd instead of the
// recovery UI, so it has to survive into the boot it selected. AOSP recovery
// clears the BCB itself once it has read the args out of it.
bool misc_command_is_for_ramdisk(const char* c) {
    if (!c || !c[0])
        return false;

    return !strncasecmp(c, "boot-fastboot", 13);
}

bool misc_command_is_sticky(const char* c) {
    if (!c || !c[0])
        return false;

    return !strncasecmp(c, "fastboot_please", 15);
}

// Maps the target of a fastboot 'reboot-*' command to the misc command that
// requests it, so boards handling those themselves can just write it back.
// The leading dash is what the command dispatcher leaves behind when it
// matches on the 'reboot' prefix, so accept it either way.
const char* reboot_target_to_misc_command(const char* target) {
    if (!target || !target[0])
        return NULL;

    if (target[0] == '-')
        target++;

    if (!strcmp(target, "bootloader"))      return "bootonce-bootloader";
    if (!strcmp(target, "recovery"))        return "boot-recovery";
    if (!strcmp(target, "fastboot"))        return "boot-fastboot";
    if (!strcmp(target, "fastboot_please")) return "fastboot_please";
    return NULL;
}

#ifdef CONFIG_RECOVERY_CMDLINE_PATCH
// When booting into recovery, we need to ensure verifiedbootstate is set
// to "orange" so adbd and fastbootd detect the device as unlocked. With
// the spoofed locked state they both refuse to do anything, no adb access
// and no flashing.
//
// Don't touch vbmeta.device_state here, rewriting it to "unlocked" hangs
// recovery on some devices.
void handle_recovery_boot(void) {
    if (get_bootmode() != BOOTMODE_RECOVERY || !is_spoofing_enabled())
        return;

    static const uint32_t cmdline_addrs[] = {
        CONFIG_RECOVERY_CMDLINE1_ADDRESS,
        CONFIG_RECOVERY_CMDLINE2_ADDRESS,
    };

    char *cmdline = NULL;

    for (int i = 0; i < ARRAY_SIZE(cmdline_addrs); i++) {
        cmdline = validated_cmdline(cmdline_addrs[i]);
        if (cmdline)
            break;
    }

    if (!cmdline) {
        printf("Recovery cmdline address holds no command line, "
               "leaving it untouched.\n");
        return;
    }

    printf("Recovery boot detected, modifying cmdline for unlocked state.\n");

    if (!cmdline_replace(cmdline,
                         "androidboot.verifiedbootstate=", "green", "orange"))
        printf("verifiedbootstate not rewritten (already orange or absent).\n");

    // AVB appends 'androidboot.veritymode=enforcing' from the top-level
    // vbmeta flags. dm-verity still checks the hash tree in the kernel, so
    // a modified system cannot be used without matching OTA metadata, but
    // keeping it enforcing after an unlock without a wipe makes the device
    // unbootable as soon as /data changes. 'disabled' is the value Android
    // itself uses for userdata that was never set up, so recovery and the
    // following boot both stay reachable.
    if (cmdline_replace(cmdline, "androidboot.veritymode=", "enforcing",
                        "disabled"))
        printf("veritymode relaxed to disabled for recovery.\n");

    arch_sync_cache_range((uint32_t)cmdline, strlen(cmdline) + 1);
}
#endif
