#!/usr/bin/env bash
#
# Generate a device defconfig from an LK image, the same way utils/setup.py
# does it internally for a new device:
#
#   1. run utils/parse.py, which detects base/size/function addresses by
#      signature and rewrites them in the target defconfig;
#   2. append the two selector symbols the build system needs
#      (CONFIG_<VENDOR>_<CODENAME>=y and CONFIG_MEDIATEK_<SOC>=y).
#
# Nothing here invents addresses: every value comes from parse.py.
#
# Usage:
#   utils/gen_defconfig.sh <lk_image> <defconfig> <vendor> <codename> <soc>
#
# Example:
#   utils/gen_defconfig.sh lk.img configs/motorola/lagos_defconfig \
#       motorola lagos MT6768

set -euo pipefail

if [ $# -ne 5 ]; then
    echo "usage: $0 <lk_image> <defconfig> <vendor> <codename> <soc>" >&2
    exit 1
fi

LK="$1"
CFG="$2"
VENDOR="$3"
CODENAME="$4"
SOC="$5"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ -f "$LK" ] || { echo "lk image not found: $LK" >&2; exit 1; }
[ -f "$CFG" ] || { echo "defconfig not found: $CFG" >&2; exit 1; }

echo "[gen] parsing $LK -> $CFG"
python3 "${SCRIPT_DIR}/parse.py" "$LK" "$CFG"

VENDOR_UP=$(echo "$VENDOR" | tr '[:lower:]-' '[:upper:]_')
CODENAME_UP=$(echo "$CODENAME" | tr '[:lower:]-' '[:upper:]_')

echo "[gen] ensuring selectors are present"
grep -qx "CONFIG_${VENDOR_UP}_${CODENAME_UP}=y" "$CFG" || \
    echo "CONFIG_${VENDOR_UP}_${CODENAME_UP}=y" >> "$CFG"
grep -qx "CONFIG_MEDIATEK_${SOC}=y" "$CFG" || \
    echo "CONFIG_MEDIATEK_${SOC}=y" >> "$CFG"

echo "[gen] done"
grep -E "^CONFIG_" "$CFG" | sort
